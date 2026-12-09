use anyhow::{Result, anyhow, bail};
use tokio::sync::mpsc;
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

use super::gateway::Route;
use super::state::DaemonState;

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
        None,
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
    let outcome = state
        .oversight
        .review(
            config,
            &Operation {
                kind,
                route,
                gateway_kind,
                caller,
                detail: *detail,
                execution_id,
                timeout_ms,
            },
        )
        .await;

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

pub(crate) async fn wait_for_confirmation(
    execution_id: Uuid,
    inbound: &mut Streaming<proto_rpc::ExecuteRequest>,
    sender: &mpsc::Sender<Result<proto_rpc::ExecuteResponse, Status>>,
    reason: &str,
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

    let Some(message) = inbound.message().await? else {
        bail!("client disconnected before confirmation");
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
) -> Result<()> {
    sender
        .send(Ok(protocol::copy_confirm_required_response(
            execution_id,
            reason,
        )))
        .await
        .map_err(|_| anyhow!("copy client stream closed"))?;

    let Some(message) = inbound.message().await? else {
        bail!("client disconnected before copy confirmation");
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
