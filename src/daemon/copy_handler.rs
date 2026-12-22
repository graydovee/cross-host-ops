//! Streaming `Copy` RPC handler (upload/download relay, review, host-key trust,
//! resume negotiation, timeout enforcement, and RAII audit finalization).

use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use tokio::sync::{mpsc, oneshot};
use tonic::{Status, Streaming};
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::oversight::{Caller, OperationDetail, OperationKind};
use crate::protocol::{self, rpc as proto_rpc};
use crate::types::{CopyDirection, CopyFrame, CopySpec};

use super::host_key;
use super::oversight_glue::{
    AbortOnDrop, Enforced, OperationAuditFinalizer, audit_started, run_review_cancellable,
    wait_for_copy_confirmation,
};
use super::session;
use super::state::{DaemonState, resolve_target_with_merged_view};

pub(crate) async fn process_copy(
    state: &DaemonState,
    mut inbound: Streaming<proto_rpc::CopyRequest>,
    sender: &mpsc::Sender<Result<proto_rpc::CopyResponse, Status>>,
    caller: Caller,
) -> Result<()> {
    let _active_exec_guard = state.runtime_status.track_execution();

    let Some(first) = inbound.message().await? else {
        bail!("client disconnected before copy start request");
    };
    let Some(proto_rpc::copy_request::Request::Start(start)) = first.request else {
        bail!("first copy stream message must be start");
    };

    let (target_input, mut spec, timeout_ms): (String, CopySpec, u64) =
        protocol::copy_spec_from_rpc(start)?;
    let resolved = resolve_target_with_merged_view(state, &target_input).await?;
    let route = resolved
        .routes
        .first()
        .ok_or_else(|| anyhow!("no resolved target candidates"))?
        .clone();
    if let Some(warning) = resolved.warning {
        sender
            .send(Ok(protocol::copy_info_response(warning)))
            .await
            .map_err(|_| anyhow!("copy client stream closed"))?;
    }
    let gateway_kind = state
        .find_gateway_any(&route.gateway_name)
        .await
        .map(|g| g.kind());
    let execution_id = Uuid::new_v4();
    info!(
        execution_id = %execution_id,
        target = %route.end_target,
        gateway = %route.gateway_name,
        direction = ?spec.direction,
        remote_path = %spec.remote_path,
        recursive = spec.recursive,
        source_name = %spec.source_name,
        timeout_ms,
        "copy request"
    );

    // Audit: copy started + RAII finalizer guaranteeing a closing event with
    // `duration_ms` on every exit/error/disconnect path.
    audit_started(
        OperationKind::Copy,
        &caller,
        &route,
        gateway_kind,
        &execution_id.to_string(),
        Some(&target_input),
        Some(timeout_ms),
        &OperationDetail::Copy {
            direction: spec.direction,
            remote_path: &spec.remote_path,
            recursive: spec.recursive,
            source_name: &spec.source_name,
        },
    );
    let audit_finalizer = OperationAuditFinalizer::new(
        OperationKind::Copy,
        caller.clone(),
        route.clone(),
        gateway_kind,
        execution_id.to_string(),
        Some(target_input.clone()),
        Some(timeout_ms),
    );

    // Oversight: AI review (copy of sensitive dirs), cancelled if the client
    // disconnects before review finishes.
    let config = state.config.read().await.clone();
    match run_review_cancellable(
        state,
        &config,
        OperationKind::Copy,
        &caller,
        &route,
        gateway_kind,
        Some(&execution_id.to_string()),
        Some(timeout_ms),
        &OperationDetail::Copy {
            direction: spec.direction,
            remote_path: &spec.remote_path,
            recursive: spec.recursive,
            source_name: &spec.source_name,
        },
        sender,
    )
    .await?
    {
        Enforced::Proceed => {}
        Enforced::Confirm(reason) => {
            if let Err(err) =
                wait_for_copy_confirmation(execution_id, &mut inbound, sender, &reason, timeout_ms)
                    .await
            {
                audit_finalizer.record_denied(&err.to_string());
                return Err(err);
            }
        }
        Enforced::Denied(reason) => {
            audit_finalizer.record_denied(&reason);
            sender
                .send(Ok(protocol::copy_error_response(format!(
                    "copy denied: {}",
                    reason
                ))))
                .await
                .map_err(|_| anyhow!("copy client stream closed"))?;
            return Ok(());
        }
    }

    // Host-key trust ([ssh] host_key_policy = "ask"): confirm unknown keys
    // with the user before the transfer opens SSH.
    if let Err(err) = host_key::ensure_route_trusted(
        state,
        &route,
        &target_input,
        host_key::TrustPrompt::Copy(host_key::CopyTrustPrompt {
            sender,
            inbound: &mut inbound,
        }),
    )
    .await
    {
        audit_finalizer.record_failed(&err.to_string());
        return Err(err);
    }

    // Signal that all pre-transfer checks (review, confirmation, host-key trust)
    // succeeded so non-resume upload clients can safely begin streaming frames
    // without deadlocking prompts.
    sender
        .send(Ok(proto_rpc::CopyResponse {
            event: Some(proto_rpc::copy_response::Event::Started(
                proto_rpc::CopyStarted {},
            )),
        }))
        .await
        .map_err(|_| anyhow!("copy client stream closed"))?;

    // Upload resume: validate the CLI's hints against remote partial state and
    // tell it the effective offsets BEFORE it streams frames.
    if spec.direction == CopyDirection::Upload && !spec.resume.is_empty() {
        let effective = match session::probe_upload_resume(state, &route, &mut spec).await {
            Ok(entries) => entries,
            Err(e) => {
                warn!(
                    error = %format!("{e:#}"),
                    "upload resume probe failed; transferring fresh"
                );
                spec.resume
                    .iter()
                    .map(|e| crate::types::ResumeEntry {
                        offset: 0,
                        ..e.clone()
                    })
                    .collect()
            }
        };
        spec.resume = effective.clone();
        sender
            .send(Ok(protocol::copy_resume_ack_response(effective)))
            .await
            .map_err(|_| anyhow!("copy client stream closed"))?;
    }

    let mut _upload_relay_guard: Option<AbortOnDrop> = None;
    let mut download_relay_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut _download_relay_guard: Option<AbortOnDrop> = None;
    let mut upload_err_rx: Option<oneshot::Receiver<anyhow::Error>> = None;

    match spec.direction {
        CopyDirection::Upload => {
            let (upload_tx, upload_rx) = mpsc::channel::<CopyFrame>(16);
            let (err_tx, err_rx) = oneshot::channel::<anyhow::Error>();
            spec.upload_rx = Some(upload_rx);
            upload_err_rx = Some(err_rx);

            let relay = tokio::spawn(async move {
                while let Ok(Some(msg)) = inbound.message().await {
                    match msg.request {
                        Some(proto_rpc::copy_request::Request::Frame(frame)) => {
                            let frame = match protocol::copy_frame_from_rpc(frame) {
                                Ok(f) => f,
                                Err(err) => {
                                    let _ = err_tx.send(err);
                                    break;
                                }
                            };
                            let eof = matches!(frame, CopyFrame::EndOfStream);
                            if upload_tx.send(frame).await.is_err() || eof {
                                break;
                            }
                        }
                        Some(proto_rpc::copy_request::Request::AuthInput(_))
                        | Some(proto_rpc::copy_request::Request::Confirm(_))
                        | Some(proto_rpc::copy_request::Request::Start(_))
                        | None => {}
                    }
                }
            });
            _upload_relay_guard = Some(AbortOnDrop::new(relay.abort_handle()));
        }
        CopyDirection::Download => {
            let (download_tx, mut download_rx) = mpsc::channel::<CopyFrame>(16);
            spec.download_tx = Some(download_tx);

            let sender_clone = sender.clone();
            let relay_task = tokio::spawn(async move {
                while let Some(frame) = download_rx.recv().await {
                    let eof = matches!(frame, CopyFrame::EndOfStream);
                    let response = protocol::copy_frame_response(frame);
                    if sender_clone.send(Ok(response)).await.is_err() || eof {
                        break;
                    }
                }
            });
            _download_relay_guard = Some(AbortOnDrop::new(relay_task.abort_handle()));
            download_relay_task = Some(relay_task);
        }
    }

    let copy_timeout = if timeout_ms > 0 {
        Some(tokio::time::sleep(Duration::from_millis(timeout_ms)))
    } else {
        None
    };
    tokio::pin!(copy_timeout);

    let copy_task: tokio::task::JoinHandle<Result<()>> = {
        let state = state.clone();
        let route_clone = route.clone();
        tokio::spawn(async move { session::copy_via_session(&state, &route_clone, spec).await })
    };
    let mut copy_guard = AbortOnDrop::new(copy_task.abort_handle());
    tokio::pin!(copy_task);

    loop {
        tokio::select! {
            // Client disconnect cancellation: abort transfer immediately.
            _ = sender.closed() => {
                debug!(execution_id = %execution_id, "copy client receive stream closed; aborting transfer");
                copy_task.abort();
                let _ = (&mut copy_task).await;
                copy_guard.disarm();
                audit_finalizer.record_aborted("copy client stream closed");
                break;
            }
            // Propagate upload frame decode errors instead of silent premature EOF.
            decode_err = async {
                match upload_err_rx.as_mut() {
                    Some(rx) => rx.await,
                    None => std::future::pending().await,
                }
            } => {
                match decode_err {
                    Ok(err) => {
                        warn!(execution_id = %execution_id, error = %format!("{err:#}"), "invalid copy frame from client");
                        copy_task.abort();
                        let _ = (&mut copy_task).await;
                        copy_guard.disarm();
                        audit_finalizer.record_failed(&err.to_string());
                        sender
                            .send(Ok(protocol::copy_error_response(err.to_string())))
                            .await
                            .map_err(|_| anyhow!("copy client stream closed"))?;
                        break;
                    }
                    Err(_) => {
                        // Upload relay finished normally without decode errors; keep waiting on copy_task.
                        upload_err_rx = None;
                    }
                }
            }
            // Timeout enforcement: abort copy with exit code 124.
            _ = async {
                match copy_timeout.as_mut().as_pin_mut() {
                    Some(deadline) => deadline.await,
                    None => std::future::pending().await,
                }
            } => {
                warn!(timeout_ms, "copy timed out");
                copy_task.abort();
                let _ = (&mut copy_task).await;
                copy_guard.disarm();
                audit_finalizer.record_timeout();
                sender
                    .send(Ok(protocol::copy_error_response("copy timed out (exit code 124)")))
                    .await
                    .map_err(|_| anyhow!("copy client stream closed"))?;
                break;
            }
            result = &mut copy_task => {
                copy_guard.disarm();
                _upload_relay_guard.take();
                if let Err(e) = result? {
                    _download_relay_guard.take();
                    audit_finalizer.record_failed(&e.to_string());
                    sender
                        .send(Ok(protocol::copy_error_response(e.to_string())))
                        .await
                        .map_err(|_| anyhow!("copy client stream closed"))?;
                    break;
                }
                if let Some(relay_task) = download_relay_task.take() {
                    if let Some(ref mut g) = _download_relay_guard {
                        g.disarm();
                    }
                    let _ = relay_task.await;
                }
                audit_finalizer.record_completed(0);
                sender
                    .send(Ok(protocol::copy_complete_response(String::new())))
                    .await
                    .map_err(|_| anyhow!("copy client stream closed"))?;
                break;
            }
        }
    }
    Ok(())
}
