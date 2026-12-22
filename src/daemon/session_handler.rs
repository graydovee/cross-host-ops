//! Streaming `OpenSession` RPC handler (multi-hop tunnel uplink/downlink,
//! host-key trust, structured `SessionError.kind`, bounded drain, and RAII audit).

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tonic::{Status, Streaming};
use tracing::warn;
use uuid::Uuid;

use crate::oversight::{Caller, OperationKind, SessionKind};
use crate::protocol::rpc as proto_rpc;

use super::gateway;
use super::host_key;
use super::oversight_glue::{
    AbortOnDrop, OperationAuditFinalizer, audit_session_op, review_session_request,
};
use super::session;
use super::state::{DaemonState, resolve_target_with_merged_view};

pub(crate) async fn process_open_session(
    state: &DaemonState,
    mut inbound: Streaming<proto_rpc::SessionRequest>,
    sender: &mpsc::Sender<Result<proto_rpc::SessionResponse, Status>>,
    caller: Caller,
) -> Result<()> {
    let _active_exec_guard = state.runtime_status.track_execution();

    // First message must be SessionOpen{target}.
    let first = inbound
        .message()
        .await?
        .ok_or_else(|| anyhow!("open_session: missing open request"))?;
    let open = match first.msg {
        Some(proto_rpc::session_request::Msg::Open(open)) => open,
        _ => bail!("open_session: first message must be SessionOpen"),
    };
    let target = open.target.clone();

    let resolved = resolve_target_with_merged_view(state, &target).await?;
    let route = resolved
        .routes
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("no route for target '{target}'"))?;
    let gateway_kind = state
        .find_gateway_any(&route.gateway_name)
        .await
        .map(|g| g.kind());

    // Host-key trust ([ssh] host_key_policy = "ask"): tunnels have no
    // interactive channel — unknown keys are refused with the `xho host trust` hint.
    host_key::ensure_route_trusted(state, &route, &target, host_key::TrustPrompt::None).await?;

    let (sess, mut pending_exec) = if open.argv.is_empty() {
        (session::open_target_session(state, &route).await?, None)
    } else {
        let (sess, spec) = session::open_exec_session(
            state,
            &route,
            &open.argv,
            &open.shell,
            open.no_shell,
            open.shell_command,
            open.allocate_pty,
        )
        .await?;
        (sess, Some(spec))
    };
    let (writer, mut events) = sess.split();

    // Acknowledge the open. Exec/shell/subsystem arrive as later requests and
    // drive the session start.
    if send_session_msg(
        sender,
        proto_rpc::session_response::Msg::Started(proto_rpc::SessionStarted {}),
    )
    .await
    {
        bail!("open_session: client stream closed")
    }

    let session_audit_id = Uuid::new_v4().to_string();
    let session_audit = Arc::new(parking_lot::Mutex::new(
        Option::<OperationAuditFinalizer>::None,
    ));
    let downlink_done = CancellationToken::new();

    // Downlink: session events -> response stream. Runs as its own task so a
    // stalled gRPC consumer only pauses this direction — the uplink loop below
    // keeps consuming client requests, preventing bidirectional deadlock.
    let downlink_sender = sender.clone();
    let mut downlink = {
        let session_audit = session_audit.clone();
        let downlink_done = downlink_done.clone();
        tokio::spawn(async move {
            struct CancelOnDrop(CancellationToken);
            impl Drop for CancelOnDrop {
                fn drop(&mut self) {
                    self.0.cancel();
                }
            }
            let _done_guard = CancelOnDrop(downlink_done);

            while let Some(ev) = events.next().await {
                match ev {
                    session::SessionEvent::Stdout(d) => {
                        if send_session_msg(
                            &downlink_sender,
                            proto_rpc::session_response::Msg::Data(proto_rpc::SessionData {
                                data: d,
                            }),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    session::SessionEvent::Stderr(d) => {
                        if send_session_msg(
                            &downlink_sender,
                            proto_rpc::session_response::Msg::Stderr(
                                proto_rpc::SessionExtendedData { data: d },
                            ),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    session::SessionEvent::ExitStatus(c) => {
                        if let Some(fin) = session_audit.lock().take() {
                            fin.record_completed(c);
                        }
                        let _ = send_session_msg(
                            &downlink_sender,
                            proto_rpc::session_response::Msg::ExitStatus(
                                proto_rpc::SessionExitStatus { code: c },
                            ),
                        )
                        .await;
                        let _ = send_session_msg(
                            &downlink_sender,
                            proto_rpc::session_response::Msg::Eof(
                                proto_rpc::SessionEofIndication {},
                            ),
                        )
                        .await;
                        break;
                    }
                    session::SessionEvent::ExitSignal(s) => {
                        if let Some(fin) = session_audit.lock().take() {
                            fin.record_failed(&format!("killed by signal {s}"));
                        }
                        let _ = send_session_msg(
                            &downlink_sender,
                            proto_rpc::session_response::Msg::ExitSignal(
                                proto_rpc::SessionExitSignal { signal: s },
                            ),
                        )
                        .await;
                        break;
                    }
                    session::SessionEvent::Eof => {
                        if send_session_msg(
                            &downlink_sender,
                            proto_rpc::session_response::Msg::Eof(
                                proto_rpc::SessionEofIndication {},
                            ),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    session::SessionEvent::HostKeyRejected { message } => {
                        if let Some(fin) = session_audit.lock().take() {
                            fin.record_denied(&message);
                        }
                        // Relay host-key rejections with Authorization kind so
                        // multi-hop chains surface exit 126 at the CLI.
                        let _ = send_session_msg(
                            &downlink_sender,
                            proto_rpc::session_response::Msg::Error(proto_rpc::SessionError {
                                message,
                                kind: proto_rpc::ErrorKind::Authorization as i32,
                            }),
                        )
                        .await;
                        break;
                    }
                }
            }
        })
    };
    let mut downlink_guard = AbortOnDrop::new(downlink.abort_handle());

    // Uplink: client requests -> session writer, watching both `sender.closed()`
    // and `downlink_done` so the uplink never hangs after the downlink or
    // response stream terminates.
    loop {
        let req = tokio::select! {
            _ = sender.closed() => break,
            _ = downlink_done.cancelled() => break,
            msg = inbound.message() => match msg {
                Ok(Some(r)) => r,
                Ok(None) | Err(_) => break,
            },
        };
        match req.msg {
            Some(proto_rpc::session_request::Msg::Pty(p)) => {
                let _ = writer.request_pty(&p.term, p.cols, p.rows, &[]).await;
            }
            Some(proto_rpc::session_request::Msg::Env(e)) => {
                let _ = writer.set_env(&e.key, &e.value).await;
            }
            Some(proto_rpc::session_request::Msg::Exec(e)) => {
                let resolved_spec = pending_exec.take();
                let effective_cmd = resolved_spec
                    .as_ref()
                    .map(|s| s.display_command())
                    .unwrap_or_else(|| e.command.clone());
                if let Err(reason) = review_session_request(
                    state,
                    &caller,
                    &route,
                    gateway_kind,
                    Some(&session_audit_id),
                    SessionKind::Exec,
                    &effective_cmd,
                )
                .await
                {
                    try_send_session_error(sender, &reason, proto_rpc::ErrorKind::Authorization);
                    break;
                }
                audit_session_op(
                    &session_audit_id,
                    &caller,
                    &route,
                    gateway_kind,
                    &target,
                    SessionKind::Exec,
                    &effective_cmd,
                    "started",
                );
                *session_audit.lock() = Some(OperationAuditFinalizer::new(
                    OperationKind::Session,
                    caller.clone(),
                    route.clone(),
                    gateway_kind,
                    session_audit_id.clone(),
                    Some(target.clone()),
                    None,
                ));
                let exec_result = if let Some(spec) = resolved_spec {
                    writer.exec_spec(&spec).await
                } else {
                    writer.exec(&e.command).await
                };
                if let Err(er) = exec_result {
                    if let Some(fin) = session_audit.lock().take() {
                        fin.record_failed(&er.to_string());
                    }
                    try_send_session_error(
                        sender,
                        &er.to_string(),
                        proto_rpc::ErrorKind::Execution,
                    );
                    break;
                }
            }
            Some(proto_rpc::session_request::Msg::Shell(_)) => {
                if let Err(reason) = review_session_request(
                    state,
                    &caller,
                    &route,
                    gateway_kind,
                    Some(&session_audit_id),
                    SessionKind::Shell,
                    "(interactive)",
                )
                .await
                {
                    try_send_session_error(sender, &reason, proto_rpc::ErrorKind::Authorization);
                    break;
                }
                audit_session_op(
                    &session_audit_id,
                    &caller,
                    &route,
                    gateway_kind,
                    &target,
                    SessionKind::Shell,
                    "(interactive)",
                    "started",
                );
                *session_audit.lock() = Some(OperationAuditFinalizer::new(
                    OperationKind::Session,
                    caller.clone(),
                    route.clone(),
                    gateway_kind,
                    session_audit_id.clone(),
                    Some(target.clone()),
                    None,
                ));
                if let Err(er) = writer.shell().await {
                    if let Some(fin) = session_audit.lock().take() {
                        fin.record_failed(&er.to_string());
                    }
                    try_send_session_error(
                        sender,
                        &er.to_string(),
                        proto_rpc::ErrorKind::Execution,
                    );
                    break;
                }
            }
            Some(proto_rpc::session_request::Msg::Subsystem(s)) => {
                if let Err(reason) = review_session_request(
                    state,
                    &caller,
                    &route,
                    gateway_kind,
                    Some(&session_audit_id),
                    SessionKind::Subsystem,
                    &s.name,
                )
                .await
                {
                    try_send_session_error(sender, &reason, proto_rpc::ErrorKind::Authorization);
                    break;
                }
                audit_session_op(
                    &session_audit_id,
                    &caller,
                    &route,
                    gateway_kind,
                    &target,
                    SessionKind::Subsystem,
                    &s.name,
                    "started",
                );
                *session_audit.lock() = Some(OperationAuditFinalizer::new(
                    OperationKind::Session,
                    caller.clone(),
                    route.clone(),
                    gateway_kind,
                    session_audit_id.clone(),
                    Some(target.clone()),
                    None,
                ));
                if let Err(er) = writer.subsystem(&s.name).await {
                    if let Some(fin) = session_audit.lock().take() {
                        fin.record_failed(&er.to_string());
                    }
                    try_send_session_error(
                        sender,
                        &er.to_string(),
                        proto_rpc::ErrorKind::Execution,
                    );
                    break;
                }
            }
            Some(proto_rpc::session_request::Msg::Resize(r)) => {
                let _ = writer.window_change(r.cols, r.rows).await;
            }
            Some(proto_rpc::session_request::Msg::Signal(s)) => {
                let _ = writer.signal(&s.signal).await;
            }
            Some(proto_rpc::session_request::Msg::Data(d)) => {
                let _ = writer.write_stdin(&d.data).await;
            }
            Some(proto_rpc::session_request::Msg::Eof(_)) => {
                let _ = writer.eof().await;
            }
            Some(proto_rpc::session_request::Msg::Open(_)) | None => break,
        }
    }

    // Dropping the writer closes the session's stdin side; bound the downlink
    // drain so a wedged session never leaks this task.
    drop(writer);
    if tokio::time::timeout(Duration::from_secs(5), &mut downlink)
        .await
        .is_ok()
    {
        downlink_guard.disarm();
    } else {
        warn!(
            session_audit_id = %session_audit_id,
            "open_session downlink drain timed out after 5s; aborting"
        );
        downlink.abort();
    }
    if let Some(fin) = session_audit.lock().take() {
        fin.record_aborted("session closed");
    }
    Ok(())
}

/// Send a `SessionResponse` over an OpenSession stream. Returns `true` when the
/// receiver has been dropped (caller should stop driving the session).
pub(crate) async fn send_session_msg(
    sender: &mpsc::Sender<Result<proto_rpc::SessionResponse, Status>>,
    msg: proto_rpc::session_response::Msg,
) -> bool {
    sender
        .send(Ok(proto_rpc::SessionResponse { msg: Some(msg) }))
        .await
        .is_err()
}

/// Best-effort, non-blocking error delivery from the uplink task: a full
/// channel must never park the read loop.
fn try_send_session_error(
    sender: &mpsc::Sender<Result<proto_rpc::SessionResponse, Status>>,
    message: &str,
    kind: proto_rpc::ErrorKind,
) {
    let _ = sender.try_send(Ok(proto_rpc::SessionResponse {
        msg: Some(proto_rpc::session_response::Msg::Error(
            proto_rpc::SessionError {
                message: message.to_string(),
                kind: kind as i32,
            },
        )),
    }));
}

/// Classify a session-open error into a structured wire `ErrorKind` so
/// multi-hop `OpenSession` tunnels preserve exit-code semantics.
pub(crate) fn classify_session_error(error: &anyhow::Error) -> proto_rpc::ErrorKind {
    if error
        .downcast_ref::<gateway::auth::HostKeyRejection>()
        .is_some()
    {
        return proto_rpc::ErrorKind::Authorization;
    }
    if let Some(gw_err) = error.downcast_ref::<gateway::GatewayError>() {
        return match gw_err.kind {
            gateway::ErrorKind::Resolution => proto_rpc::ErrorKind::Resolution,
            gateway::ErrorKind::Transport => proto_rpc::ErrorKind::Transport,
            gateway::ErrorKind::Execution => proto_rpc::ErrorKind::Execution,
            gateway::ErrorKind::Unsupported => proto_rpc::ErrorKind::Unsupported,
            gateway::ErrorKind::HostKey => proto_rpc::ErrorKind::Authorization,
        };
    }
    let msg = error.to_string();
    if msg.contains("[host key]") || msg.contains("denied") {
        proto_rpc::ErrorKind::Authorization
    } else if msg.contains("no route") || msg.contains("not found") {
        proto_rpc::ErrorKind::Resolution
    } else if msg.contains("unsupported") {
        proto_rpc::ErrorKind::Unsupported
    } else {
        proto_rpc::ErrorKind::Unspecified
    }
}
