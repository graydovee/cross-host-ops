use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;
use tonic::{Status, Streaming};
use tracing::{info, warn};
use uuid::Uuid;

use crate::config::{AppConfig, ReviewAction, RiskLevel};
use crate::oversight::audit;
use crate::oversight::{
    AuditEvent, Caller, Operation, OperationDetail, OperationKind, ReviewDecision, ReviewOutcome,
    SessionKind,
};
use crate::protocol::{self, ServerEvent, rpc as proto_rpc};
use crate::types::CopyDirection;

use super::gateway::{GatewayKind, Route};
use super::state::DaemonState;

/// Default maximum time to wait for an interactive confirmation response when
/// no explicit request timeout was specified.
const DEFAULT_CONFIRM_TIMEOUT: Duration = Duration::from_secs(300);

/// RAII guard that aborts a spawned task if its owning scope exits early
/// (e.g. client disconnect, timeout, or error before completion).
pub(crate) struct AbortOnDrop(Option<AbortHandle>);

impl AbortOnDrop {
    pub(crate) fn new(handle: AbortHandle) -> Self {
        Self(Some(handle))
    }

    pub(crate) fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// RAII audit finalizer shared by `exec`, `copy`, and `open_session` RPCs.
///
/// Guarantees that every `"started"` audit record receives a matching terminal
/// audit event with `duration_ms` populated — even on early `?` returns, client
/// disconnects, or task aborts.
pub(crate) struct OperationAuditFinalizer {
    op_kind: OperationKind,
    caller: Caller,
    route: Route,
    gateway_kind: Option<GatewayKind>,
    execution_id: String,
    target_input: Option<String>,
    timeout_ms: Option<u64>,
    started_at: Instant,
    recorded: bool,
}

impl OperationAuditFinalizer {
    pub(crate) fn new(
        op_kind: OperationKind,
        caller: Caller,
        route: Route,
        gateway_kind: Option<GatewayKind>,
        execution_id: String,
        target_input: Option<String>,
        timeout_ms: Option<u64>,
    ) -> Self {
        Self {
            op_kind,
            caller,
            route,
            gateway_kind,
            execution_id,
            target_input,
            timeout_ms,
            started_at: Instant::now(),
            recorded: false,
        }
    }

    fn emit(&mut self, status: &'static str, exit_code: Option<i32>, error: Option<&str>) {
        if self.recorded {
            return;
        }
        self.recorded = true;
        let mut event = audit_event_result(
            self.op_kind,
            &self.caller,
            &self.route,
            self.gateway_kind,
            &self.execution_id,
            self.target_input.as_deref(),
            self.timeout_ms,
            status,
            exit_code,
            error,
        );
        event.duration_ms = Some(self.started_at.elapsed().as_millis() as u64);
        audit::record(&event);
    }

    pub(crate) fn record_completed(mut self, code: i32) {
        self.emit("completed", Some(code), None);
    }

    pub(crate) fn record_timeout(mut self) {
        self.emit("timeout", Some(124), Some("operation timed out"));
    }

    pub(crate) fn record_denied(mut self, reason: &str) {
        self.emit("denied", None, Some(reason));
    }

    pub(crate) fn record_failed(mut self, error: &str) {
        self.emit("failed", None, Some(error));
    }

    pub(crate) fn record_aborted(mut self, reason: &str) {
        self.emit("aborted", None, Some(reason));
    }
}

impl Drop for OperationAuditFinalizer {
    fn drop(&mut self) {
        if !self.recorded {
            self.emit("aborted", None, Some("operation ended unexpectedly"));
        }
    }
}

/// Result of enforcing a review decision.
pub(crate) enum Enforced {
    Proceed,
    Confirm(String),
    Denied(String),
}

pub(crate) async fn review_session_request(
    state: &DaemonState,
    caller: &Caller,
    route: &Route,
    gateway_kind: Option<super::gateway::GatewayKind>,
    execution_id: Option<&str>,
    session_kind: SessionKind,
    command_or_name: &str,
) -> Result<(), String> {
    let config = state.config.read().await.clone();
    let detail = OperationDetail::SessionOp {
        session_kind,
        command_or_name,
    };
    match run_review(
        state,
        &config,
        OperationKind::Session,
        caller,
        route,
        gateway_kind,
        execution_id,
        None,
        &detail,
    )
    .await
    {
        Enforced::Proceed => Ok(()),
        Enforced::Confirm(reason) => Err(format!(
            "session operation requires confirmation, which this transport cannot provide: {reason}"
        )),
        Enforced::Denied(reason) => Err(format!("session operation denied: {reason}")),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_review(
    state: &DaemonState,
    config: &AppConfig,
    kind: OperationKind,
    caller: &Caller,
    route: &Route,
    gateway_kind: Option<super::gateway::GatewayKind>,
    execution_id: Option<&str>,
    timeout_ms: Option<u64>,
    detail: &OperationDetail<'_>,
) -> Enforced {
    let op_kind_str = kind.as_str();
    let operation = Operation {
        kind,
        route,
        gateway_kind,
        caller,
        detail: *detail,
        execution_id,
        timeout_ms,
    };
    let review_fut = state.oversight.review(config, &operation);
    let outcome = match timeout_ms.filter(|&ms| ms > 0) {
        Some(ms) => match tokio::time::timeout(Duration::from_millis(ms), review_fut).await {
            Ok(outcome) => outcome,
            Err(_) => ReviewOutcome::Failed(anyhow!("review timed out after {ms}ms")),
        },
        None => review_fut.await,
    };

    match outcome {
        ReviewOutcome::Skipped => Enforced::Proceed,
        ReviewOutcome::Failed(error) => {
            warn!(op = op_kind_str, error = %format!("{error:#}"), "review failed");
            let action = config.review.failure_action;
            audit::record(&audit_event_review(
                kind,
                caller,
                route,
                gateway_kind,
                execution_id,
                Some(RiskLevel::Dangerous),
                Some(action),
                Some(&format!("review failed: {error:#}")),
            ));
            match action {
                ReviewAction::Allow | ReviewAction::Warn => Enforced::Proceed,
                ReviewAction::Confirm => {
                    Enforced::Confirm(format!("review service failed: {error:#}"))
                }
                ReviewAction::Deny => {
                    Enforced::Denied(format!("review failed and policy is deny: {error:#}"))
                }
            }
        }
        ReviewOutcome::Decision(decision) => {
            run_decision(kind, caller, route, gateway_kind, execution_id, decision)
        }
    }
}

/// Run AI review while racing against client stream disconnection (`sender.closed()`).
/// Returns `Err` if the client disconnects before review finishes so the caller
/// aborts instead of executing an orphaned command.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_review_cancellable<T>(
    state: &DaemonState,
    config: &AppConfig,
    kind: OperationKind,
    caller: &Caller,
    route: &Route,
    gateway_kind: Option<super::gateway::GatewayKind>,
    execution_id: Option<&str>,
    timeout_ms: Option<u64>,
    detail: &OperationDetail<'_>,
    sender: &mpsc::Sender<T>,
) -> Result<Enforced> {
    tokio::select! {
        _ = sender.closed() => bail!("client receive stream closed during review"),
        enforced = run_review(
            state,
            config,
            kind,
            caller,
            route,
            gateway_kind,
            execution_id,
            timeout_ms,
            detail,
        ) => Ok(enforced),
    }
}

pub(crate) fn run_decision(
    kind: OperationKind,
    caller: &Caller,
    route: &Route,
    gateway_kind: Option<super::gateway::GatewayKind>,
    execution_id: Option<&str>,
    decision: ReviewDecision,
) -> Enforced {
    info!(
        op = kind.as_str(),
        risk_level = %decision.risk_level,
        action = %decision.action,
        matched_whitelist_reason = decision.matched_whitelist_reason.as_deref().unwrap_or(""),
        "review completed"
    );
    audit::record(&audit_event_review(
        kind,
        caller,
        route,
        gateway_kind,
        execution_id,
        Some(decision.risk_level),
        Some(decision.action),
        Some(&decision.reason),
    ));
    match decision.action {
        ReviewAction::Allow | ReviewAction::Warn => Enforced::Proceed,
        ReviewAction::Confirm => Enforced::Confirm(decision.reason.clone()),
        ReviewAction::Deny => Enforced::Denied(decision.reason.clone()),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn audit_started(
    kind: OperationKind,
    caller: &Caller,
    route: &Route,
    gateway_kind: Option<super::gateway::GatewayKind>,
    execution_id: &str,
    target_input: Option<&str>,
    timeout_ms: Option<u64>,
    detail: &OperationDetail<'_>,
) {
    let mut event = AuditEvent::new(caller.source, kind.as_str(), "started");
    event.execution_id = Some(execution_id.to_string());
    event.target_input = target_input.map(str::to_string);
    event.gateway = Some(route.gateway_name.clone());
    event.end_target = Some(route.end_target.clone());
    event.gateway_kind = gateway_kind.map(|k| k.to_string());
    event.timeout_ms = timeout_ms;
    fill_caller(&mut event, caller);
    fill_detail(&mut event, detail);
    audit::record(&event);
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn audit_event_result(
    kind: OperationKind,
    caller: &Caller,
    route: &Route,
    gateway_kind: Option<super::gateway::GatewayKind>,
    execution_id: &str,
    target_input: Option<&str>,
    timeout_ms: Option<u64>,
    status: &'static str,
    exit_code: Option<i32>,
    error: Option<&str>,
) -> AuditEvent {
    let mut event = AuditEvent::new(caller.source, kind.as_str(), status);
    event.execution_id = Some(execution_id.to_string());
    event.target_input = target_input.map(str::to_string);
    event.gateway = Some(route.gateway_name.clone());
    event.end_target = Some(route.end_target.clone());
    event.gateway_kind = gateway_kind.map(|k| k.to_string());
    event.timeout_ms = timeout_ms;
    event.exit_code = exit_code;
    event.error = error.map(str::to_string);
    fill_caller(&mut event, caller);
    event
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn audit_event_review(
    kind: OperationKind,
    caller: &Caller,
    route: &Route,
    gateway_kind: Option<super::gateway::GatewayKind>,
    execution_id: Option<&str>,
    risk: Option<RiskLevel>,
    action: Option<ReviewAction>,
    reason: Option<&str>,
) -> AuditEvent {
    let mut event = AuditEvent::new(caller.source, kind.as_str(), "reviewed");
    event.execution_id = execution_id.map(str::to_string);
    event.gateway = Some(route.gateway_name.clone());
    event.end_target = Some(route.end_target.clone());
    event.gateway_kind = gateway_kind.map(|k| k.to_string());
    event.review_risk = risk.map(|r| r.to_string());
    event.review_action = action.map(|a| a.to_string());
    event.review_reason = reason.map(str::to_string);
    fill_caller(&mut event, caller);
    event
}

fn fill_caller(event: &mut AuditEvent, caller: &Caller) {
    if !audit::include_identity() {
        return;
    }
    event.caller_source = Some(caller.source.to_string());
    event.caller_peer = caller.peer_addr.clone();
    event.caller_ssh_user = caller.ssh_user.clone();
    event.caller_key_fingerprint = caller.key_fingerprint.clone();
    event.caller_via_token = Some(caller.via_token);
}

fn fill_detail(event: &mut AuditEvent, detail: &OperationDetail<'_>) {
    match detail {
        OperationDetail::Exec {
            argv,
            command,
            interactive,
            tty,
            shell,
            no_shell,
        } => {
            event.argv = Some(argv.to_vec());
            event.command = Some(command.to_string());
            event.interactive = Some(*interactive);
            event.tty = Some(*tty);
            event.shell = Some(*shell);
            event.no_shell = Some(*no_shell);
        }
        OperationDetail::Copy {
            direction,
            remote_path,
            recursive,
            source_name,
        } => {
            event.direction = Some(direction_label(*direction).to_string());
            event.remote_path = Some(remote_path.to_string());
            event.recursive = Some(*recursive);
            event.source_name = Some(source_name.to_string());
        }
        OperationDetail::SessionOp {
            session_kind,
            command_or_name,
        } => {
            event.session_kind = Some(session_kind.as_str().to_string());
            event.command = Some(command_or_name.to_string());
        }
    }
}

fn direction_label(direction: CopyDirection) -> &'static str {
    match direction {
        CopyDirection::Upload => "upload",
        CopyDirection::Download => "download",
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn audit_session_op(
    execution_id: &str,
    caller: &Caller,
    route: &Route,
    gateway_kind: Option<super::gateway::GatewayKind>,
    target_input: &str,
    session_kind: SessionKind,
    command_or_name: &str,
    status: &'static str,
) {
    let mut event = AuditEvent::new(caller.source, OperationKind::Session.as_str(), status);
    event.execution_id = Some(execution_id.to_string());
    event.target_input = Some(target_input.to_string());
    event.gateway = Some(route.gateway_name.clone());
    event.end_target = Some(route.end_target.clone());
    event.gateway_kind = gateway_kind.map(|k| k.to_string());
    event.session_kind = Some(session_kind.as_str().to_string());
    event.command = Some(command_or_name.to_string());
    fill_caller(&mut event, caller);
    audit::record(&event);
}

fn confirm_timeout_duration(timeout_ms: u64) -> Duration {
    if timeout_ms > 0 {
        Duration::from_millis(timeout_ms)
    } else {
        DEFAULT_CONFIRM_TIMEOUT
    }
}

pub(crate) async fn wait_for_confirmation(
    execution_id: Uuid,
    inbound: &mut Streaming<proto_rpc::ExecuteRequest>,
    sender: &mpsc::Sender<Result<proto_rpc::ExecuteResponse, Status>>,
    reason: &str,
    timeout_ms: u64,
) -> Result<()> {
    sender
        .send(Ok(protocol::server_event_to_rpc(
            ServerEvent::ConfirmRequired {
                execution_id,
                reason: reason.to_string(),
            },
        )))
        .await
        .map_err(|_| anyhow!("client receive stream closed"))?;

    let deadline = tokio::time::sleep(confirm_timeout_duration(timeout_ms));
    let message = tokio::select! {
        _ = sender.closed() => bail!("client receive stream closed before confirmation"),
        _ = deadline => bail!("timed out waiting for execution confirmation"),
        res = inbound.message() => match res? {
            Some(msg) => msg,
            None => bail!("client disconnected before confirmation"),
        },
    };

    match message.request {
        Some(proto_rpc::execute_request::Request::Confirm(confirm)) => {
            let response_id = protocol::parse_execution_id(&confirm.execution_id)?;
            if response_id == execution_id && confirm.allow {
                Ok(())
            } else {
                bail!("execution not confirmed");
            }
        }
        _ => bail!("unexpected request while awaiting confirmation"),
    }
}

pub(crate) async fn wait_for_copy_confirmation(
    execution_id: Uuid,
    inbound: &mut Streaming<proto_rpc::CopyRequest>,
    sender: &mpsc::Sender<Result<proto_rpc::CopyResponse, Status>>,
    reason: &str,
    timeout_ms: u64,
) -> Result<()> {
    sender
        .send(Ok(protocol::copy_confirm_required_response(
            execution_id,
            reason,
        )))
        .await
        .map_err(|_| anyhow!("copy client stream closed"))?;

    let deadline = tokio::time::sleep(confirm_timeout_duration(timeout_ms));
    let message = tokio::select! {
        _ = sender.closed() => bail!("copy client stream closed before confirmation"),
        _ = deadline => bail!("timed out waiting for copy confirmation"),
        res = inbound.message() => match res? {
            Some(msg) => msg,
            None => bail!("client disconnected before copy confirmation"),
        },
    };

    match message.request {
        Some(proto_rpc::copy_request::Request::Confirm(confirm)) => {
            let response_id = protocol::parse_execution_id(&confirm.execution_id)?;
            if response_id == execution_id && confirm.allow {
                Ok(())
            } else {
                bail!("copy not confirmed");
            }
        }
        _ => bail!("unexpected request while awaiting copy confirmation"),
    }
}
