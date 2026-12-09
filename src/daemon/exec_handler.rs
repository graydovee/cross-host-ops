use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use tokio::sync::mpsc;
use tonic::{Status, Streaming};
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::oversight::audit;
use crate::oversight::{Caller, OperationDetail, OperationKind};
use crate::protocol::{ExecRequest, ServerEvent, rpc as proto_rpc};

use super::gateway::{GatewayKind, Route};
use super::host_key;
use super::oversight_glue::{
    Enforced, audit_event_result, audit_started, run_review, wait_for_confirmation,
};
use super::session;
use super::shell::build_final_command;
use super::state::{DaemonState, resolve_target_with_merged_view};

struct PreparedExec {
    execution_id: Uuid,
    route: Route,
    gateway_kind: Option<GatewayKind>,
}

async fn prepare_exec_context(
    request: &ExecRequest,
    state: &DaemonState,
    inbound: &mut Streaming<proto_rpc::ExecuteRequest>,
    sender: &mpsc::Sender<Result<proto_rpc::ExecuteResponse, Status>>,
    caller: &Caller,
    op_kind: OperationKind,
    interactive: bool,
    stdin_tx: Option<&mpsc::Sender<Vec<u8>>>,
) -> Result<Option<PreparedExec>> {
    let execution_id = Uuid::new_v4();
    let config = state.config.read().await.clone();
    let resolved = resolve_target_with_merged_view(state, &request.target).await?;
    let route = resolved
        .routes
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("no resolved target candidates"))?;
    if let Some(warning) = resolved.warning {
        send_execute_event(sender, ServerEvent::Info { message: warning }).await?;
    }

    let review_command = build_final_command(
        &request.argv,
        &request.shell,
        request.shell_command,
        interactive,
    );
    let gateway_kind = state
        .find_gateway_any(&route.gateway_name)
        .await
        .map(|g| g.kind());

    info!(
        execution_id = %execution_id,
        input = %request.target,
        end_target = %route.end_target,
        gateway = %route.gateway_name,
        interactive,
        "resolved target"
    );

    let detail = OperationDetail::Exec {
        argv: &request.argv,
        command: &review_command,
        interactive,
        tty: request.tty,
        shell: !request.shell.is_empty(),
        no_shell: request.no_shell,
    };
    audit_started(
        op_kind,
        caller,
        &route,
        gateway_kind,
        &execution_id.to_string(),
        Some(&request.target),
        Some(request.timeout_ms),
        &detail,
    );

    match run_review(
        state,
        &config,
        op_kind,
        caller,
        &route,
        gateway_kind,
        Some(&execution_id.to_string()),
        Some(request.timeout_ms),
        &detail,
    )
    .await
    {
        Enforced::Proceed => {}
        Enforced::Confirm(reason) => {
            debug!(execution_id = %execution_id, interactive, "waiting for confirmation");
            if let Err(err) = wait_for_confirmation(execution_id, inbound, sender, &reason).await {
                audit::record(&audit_event_result(
                    op_kind,
                    caller,
                    &route,
                    gateway_kind,
                    &execution_id.to_string(),
                    Some(&request.target),
                    Some(request.timeout_ms),
                    "denied",
                    None,
                    Some(&err.to_string()),
                ));
                return Err(err);
            }
        }
        Enforced::Denied(reason) => {
            warn!(execution_id = %execution_id, interactive, "execution denied by review");
            audit::record(&audit_event_result(
                op_kind,
                caller,
                &route,
                gateway_kind,
                &execution_id.to_string(),
                Some(&request.target),
                Some(request.timeout_ms),
                "denied",
                None,
                Some(&reason),
            ));
            send_execute_event(
                sender,
                ServerEvent::Error {
                    message: format!("command denied: {}", reason),
                },
            )
            .await?;
            return Ok(None);
        }
    }

    if let Err(err) = host_key::ensure_route_trusted(
        state,
        &route,
        &request.target,
        host_key::TrustPrompt::Exec(host_key::ExecTrustPrompt {
            sender,
            inbound,
            stdin: stdin_tx,
        }),
    )
    .await
    {
        audit::record(&audit_event_result(
            op_kind,
            caller,
            &route,
            gateway_kind,
            &execution_id.to_string(),
            Some(&request.target),
            Some(request.timeout_ms),
            "failed",
            None,
            Some(&err.to_string()),
        ));
        return Err(err);
    }

    Ok(Some(PreparedExec {
        execution_id,
        route,
        gateway_kind,
    }))
}

pub(crate) async fn process_execute(
    request: ExecRequest,
    state: &DaemonState,
    inbound: &mut Streaming<proto_rpc::ExecuteRequest>,
    sender: &mpsc::Sender<Result<proto_rpc::ExecuteResponse, Status>>,
    caller: Caller,
) -> Result<()> {
    if request.argv.is_empty() {
        bail!("argv must not be empty");
    }

    if request.interactive {
        if !request.tty {
            send_execute_event(
                sender,
                ServerEvent::Error {
                    message: "interactive mode requires tty (--tty)".to_string(),
                },
            )
            .await?;
            return Ok(());
        }
        if request.term_cols == 0 || request.term_rows == 0 {
            send_execute_event(
                sender,
                ServerEvent::Error {
                    message: "interactive mode requires term_cols > 0 and term_rows > 0"
                        .to_string(),
                },
            )
            .await?;
            return Ok(());
        }
        return process_interactive_execute(request, state, inbound, sender, caller).await;
    }

    let (mut stdin_tx, stdin_rx) = if request.stdin {
        let (tx, rx) = mpsc::channel::<Vec<u8>>(32);
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };

    let Some(prepared) = prepare_exec_context(
        &request,
        state,
        inbound,
        sender,
        &caller,
        OperationKind::Exec,
        false,
        stdin_tx.as_ref(),
    )
    .await?
    else {
        return Ok(());
    };
    let execution_id = prepared.execution_id;
    let route = &prepared.route;
    let gateway_kind = prepared.gateway_kind;

    let (event_tx, mut event_rx) = mpsc::unbounded_channel();
    let timeout_ms = request.timeout_ms;
    let stdin_enabled = request.stdin;

    let exec_task: tokio::task::JoinHandle<Result<i32, anyhow::Error>> = {
        let state = state.clone();
        let route = route.clone();
        let argv = request.argv.clone();
        let cli_shell = request.shell.clone();
        let no_shell = request.no_shell;
        let shell_command = request.shell_command;
        let tty = request.tty;
        let cols = request.term_cols;
        let rows = request.term_rows;
        tokio::spawn(async move {
            let (sess, spec) = session::open_exec_session(
                &state,
                &route,
                &argv,
                &cli_shell,
                no_shell,
                shell_command,
                tty,
            )
            .await?;
            session::drive_exec(sess, spec, tty, cols, rows, event_tx, stdin_rx).await
        })
    };
    send_execute_event(sender, ServerEvent::Started).await?;
    tokio::pin!(exec_task);

    let timeout_deadline =
        (timeout_ms > 0).then(|| tokio::time::sleep(Duration::from_millis(timeout_ms)));
    tokio::pin!(timeout_deadline);

    let mut inbound_closed = false;

    loop {
        tokio::select! {
            Some(event) = event_rx.recv() => {
                if let Err(error) = send_execute_event(sender, event).await {
                    debug!(
                        execution_id = %execution_id,
                        error = %format!("{error:#}"),
                        "client receive stream closed; aborting execution"
                    );
                    stdin_tx.take();
                    exec_task.abort();
                    let _ = (&mut exec_task).await;
                    return Ok(());
                }
            }
            _ = sender.closed() => {
                debug!(execution_id = %execution_id, "client receive stream closed; aborting execution");
                stdin_tx.take();
                exec_task.abort();
                let _ = (&mut exec_task).await;
                return Ok(());
            }
            msg = inbound.message(), if !inbound_closed => {
                match msg {
                    Ok(Some(message)) => {
                        if let Some(proto_rpc::execute_request::Request::StdinData(stdin_data)) = message.request {
                            if stdin_enabled {
                                if stdin_data.data.is_empty() {
                                    info!(execution_id = %execution_id, "received explicit stdin EOF sentinel");
                                    stdin_tx.take();
                                } else if let Some(ref tx) = stdin_tx {
                                    let _ = tx.send(stdin_data.data).await;
                                }
                            }
                        }
                    }
                    Ok(None) => {
                        debug!(execution_id = %execution_id, "client inbound stream closed");
                        stdin_tx.take();
                        inbound_closed = true;
                    }
                    Err(e) => {
                        debug!(execution_id = %execution_id, error = %e, "inbound stream error");
                        stdin_tx.take();
                        inbound_closed = true;
                    }
                }
            }
            _ = async {
                match timeout_deadline.as_mut().as_pin_mut() {
                    Some(deadline) => deadline.await,
                    None => std::future::pending().await,
                }
            } => {
                warn!(execution_id = %execution_id, timeout_ms, "execution timed out");
                stdin_tx.take();
                exec_task.abort();
                let _ = (&mut exec_task).await;
                while let Ok(event) = event_rx.try_recv() {
                    if send_execute_event(sender, event).await.is_err() {
                        return Ok(());
                    }
                }
                audit::record(&audit_event_result(
                    OperationKind::Exec,
                    &caller,
                    route,
                    gateway_kind,
                    &execution_id.to_string(),
                    Some(&request.target),
                    Some(timeout_ms),
                    "timeout",
                    Some(124),
                    None,
                ));
                let _ = send_execute_event(sender, ServerEvent::ExitStatus { code: 124 }).await;
                break;
            }
            result = &mut exec_task => {
                let code = match result? {
                    Ok(c) => c,
                    Err(e) => {
                        audit::record(&audit_event_result(
                            OperationKind::Exec,
                            &caller,
                            route,
                            gateway_kind,
                            &execution_id.to_string(),
                            Some(&request.target),
                            Some(timeout_ms),
                            "failed",
                            None,
                            Some(&e.to_string()),
                        ));
                        let _ = send_execute_event(sender, ServerEvent::Error { message: e.to_string() }).await;
                        return Ok(());
                    }
                };
                while let Ok(event) = event_rx.try_recv() {
                    if send_execute_event(sender, event).await.is_err() {
                        return Ok(());
                    }
                }
                info!(execution_id = %execution_id, code, "execution finished");
                audit::record(&audit_event_result(
                    OperationKind::Exec,
                    &caller,
                    route,
                    gateway_kind,
                    &execution_id.to_string(),
                    Some(&request.target),
                    Some(timeout_ms),
                    "completed",
                    Some(code),
                    None,
                ));
                let _ = send_execute_event(sender, ServerEvent::ExitStatus { code }).await;
                break;
            }
        }
    }

    Ok(())
}

async fn process_interactive_execute(
    request: ExecRequest,
    state: &DaemonState,
    inbound: &mut Streaming<proto_rpc::ExecuteRequest>,
    sender: &mpsc::Sender<Result<proto_rpc::ExecuteResponse, Status>>,
    caller: Caller,
) -> Result<()> {
    let Some(prepared) = prepare_exec_context(
        &request,
        state,
        inbound,
        sender,
        &caller,
        OperationKind::ExecInteractive,
        true,
        None,
    )
    .await?
    else {
        return Ok(());
    };
    let execution_id = prepared.execution_id;
    let route = &prepared.route;
    let gateway_kind = prepared.gateway_kind;

    let mut handle: session::InteractiveHandle = {
        let (sess, spec) = session::open_exec_session(
            state,
            route,
            &request.argv,
            &request.shell,
            request.no_shell,
            request.shell_command,
            true,
        )
        .await?;
        let exec_command = if request.argv.is_empty() {
            None
        } else {
            Some(spec)
        };
        session::drive_interactive(sess, exec_command, request.term_cols, request.term_rows).await?
    };

    send_execute_event(sender, ServerEvent::Started).await?;
    info!(execution_id = %execution_id, "interactive session started");

    let timeout_ms = request.timeout_ms;
    let timeout_deadline =
        (timeout_ms > 0).then(|| tokio::time::sleep(Duration::from_millis(timeout_ms)));
    tokio::pin!(timeout_deadline);

    loop {
        tokio::select! {
            data = handle.stdout_rx.recv() => {
                match data {
                    Some(bytes) => {
                        if send_execute_event(sender, ServerEvent::Stdout { data: bytes }).await.is_err() {
                            debug!(execution_id = %execution_id, "client receive stream closed (interactive)");
                            abort_interactive_handles(&handle.abort_handles);
                            break;
                        }
                    }
                    None => {
                        debug!(execution_id = %execution_id, "stdout channel closed; awaiting exit code");
                        let code = (&mut handle.exit_rx).await.unwrap_or(255);
                        info!(execution_id = %execution_id, code, "interactive session exited (after stdout close)");
                        while let Ok(bytes) = handle.stdout_rx.try_recv() {
                            if send_execute_event(sender, ServerEvent::Stdout { data: bytes }).await.is_err() {
                                return Ok(());
                            }
                        }
                        audit::record(&audit_event_result(
                            OperationKind::ExecInteractive,
                            &caller,
                            route,
                            gateway_kind,
                            &execution_id.to_string(),
                            Some(&request.target),
                            Some(timeout_ms),
                            "completed",
                            Some(code),
                            None,
                        ));
                        let _ = send_execute_event(sender, ServerEvent::ExitStatus { code }).await;
                        break;
                    }
                }
            }
            msg = inbound.message() => {
                match msg {
                    Ok(Some(message)) => {
                        match message.request {
                            Some(proto_rpc::execute_request::Request::StdinData(stdin)) => {
                                if handle.stdin_tx.send(stdin.data).await.is_err() {
                                    debug!(execution_id = %execution_id, "stdin_tx closed");
                                    abort_interactive_handles(&handle.abort_handles);
                                    let code = (&mut handle.exit_rx).await.unwrap_or(255);
                                    while let Ok(bytes) = handle.stdout_rx.try_recv() {
                                        if send_execute_event(sender, ServerEvent::Stdout { data: bytes }).await.is_err() {
                                            return Ok(());
                                        }
                                    }
                                    let _ = send_execute_event(sender, ServerEvent::ExitStatus { code }).await;
                                    break;
                                }
                            }
                            Some(proto_rpc::execute_request::Request::WindowResize(resize)) => {
                                let _ = handle.resize_tx.send((resize.cols, resize.rows)).await;
                            }
                            _ => {}
                        }
                    }
                    Ok(None) => {
                        debug!(execution_id = %execution_id, "client disconnected (interactive)");
                        abort_interactive_handles(&handle.abort_handles);
                        break;
                    }
                    Err(e) => {
                        warn!(execution_id = %execution_id, error = %e, "inbound stream error (interactive)");
                        abort_interactive_handles(&handle.abort_handles);
                        break;
                    }
                }
            }
            _ = async {
                match timeout_deadline.as_mut().as_pin_mut() {
                    Some(deadline) => deadline.await,
                    None => std::future::pending().await,
                }
            } => {
                warn!(execution_id = %execution_id, timeout_ms, "interactive execution timed out");
                abort_interactive_handles(&handle.abort_handles);
                while let Ok(bytes) = handle.stdout_rx.try_recv() {
                    if send_execute_event(sender, ServerEvent::Stdout { data: bytes }).await.is_err() {
                        return Ok(());
                    }
                }
                audit::record(&audit_event_result(
                    OperationKind::ExecInteractive,
                    &caller,
                    route,
                    gateway_kind,
                    &execution_id.to_string(),
                    Some(&request.target),
                    Some(timeout_ms),
                    "timeout",
                    Some(124),
                    None,
                ));
                let _ = send_execute_event(sender, ServerEvent::ExitStatus { code: 124 }).await;
                break;
            }
            exit_result = &mut handle.exit_rx => {
                let code = exit_result.unwrap_or(255);
                info!(execution_id = %execution_id, code, "interactive session exited");
                while let Ok(bytes) = handle.stdout_rx.try_recv() {
                    if send_execute_event(sender, ServerEvent::Stdout { data: bytes }).await.is_err() {
                        return Ok(());
                    }
                }
                audit::record(&audit_event_result(
                    OperationKind::ExecInteractive,
                    &caller,
                    route,
                    gateway_kind,
                    &execution_id.to_string(),
                    Some(&request.target),
                    Some(timeout_ms),
                    "completed",
                    Some(code),
                    None,
                ));
                let _ = send_execute_event(sender, ServerEvent::ExitStatus { code }).await;
                break;
            }
        }
    }

    Ok(())
}

fn abort_interactive_handles(handles: &[tokio::task::AbortHandle]) {
    for handle in handles {
        handle.abort();
    }
}

pub(crate) async fn send_execute_event(
    sender: &mpsc::Sender<Result<proto_rpc::ExecuteResponse, Status>>,
    event: ServerEvent,
) -> Result<()> {
    sender
        .send(Ok(crate::protocol::server_event_to_rpc(event)))
        .await
        .map_err(|_| anyhow!("client receive stream closed"))?;
    Ok(())
}
