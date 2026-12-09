use std::env;
use std::ffi::OsStr;
use std::io::{self, IsTerminal, Write};

use anyhow::{Result, anyhow};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use crate::cli::tty::{self, set_raw_mode_stdin};
use crate::config::AppConfig;
use crate::exit_codes::cap_remote_exit_code;
use crate::protocol::rpc;
use crate::types::{FlagIntent, should_use_interactive_mode};

use super::client::{ClientAccess, connect_data_client};
use super::prompt::{confirm_host_key, prompt_for_auth_input, prompt_for_confirmation};

/// Get the current terminal size as (cols, rows).
/// Falls back to (80, 24) if the terminal size cannot be determined.
pub(crate) fn get_terminal_size() -> (u16, u16) {
    terminal_size::terminal_size()
        .map(|(w, h)| (w.0, h.0))
        .unwrap_or((80, 24))
}

/// Set the terminal to raw mode for a specific file descriptor (Unix only).
///
/// Provided for backwards compatibility with tests that exercise raw-mode
/// behavior on arbitrary fds. On Windows this entry point is absent.
#[cfg(unix)]
pub fn set_raw_mode(fd: std::os::unix::io::RawFd) -> Result<crate::cli::tty::RawModeGuard> {
    crate::cli::tty::tty_unix::set_raw_mode(fd)
}

fn raw_mode_diagnostic_bytes(message: &str) -> Vec<u8> {
    let message = message.trim_end_matches(['\r', '\n']);
    if message.is_empty() {
        return Vec::new();
    }

    let normalized = message.replace("\r\n", "\n").replace('\r', "\n");
    let mut bytes = normalized.replace('\n', "\r\n").into_bytes();
    bytes.extend_from_slice(b"\r\n");
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_mode_diagnostic_bytes_uses_carriage_return_newline() {
        assert_eq!(
            raw_mode_diagnostic_bytes("warning: target matched"),
            b"warning: target matched\r\n".to_vec()
        );
    }

    #[test]
    fn raw_mode_diagnostic_bytes_normalizes_multiline_messages() {
        assert_eq!(
            raw_mode_diagnostic_bytes("first\nsecond\r\nthird\r"),
            b"first\r\nsecond\r\nthird\r\n".to_vec()
        );
    }

    #[test]
    fn raw_mode_diagnostic_bytes_skips_empty_messages() {
        assert!(raw_mode_diagnostic_bytes("").is_empty());
        assert!(raw_mode_diagnostic_bytes("\n\r").is_empty());
    }
}

fn write_raw_mode_diagnostic(message: &str) -> Result<()> {
    let bytes = raw_mode_diagnostic_bytes(message);
    if bytes.is_empty() {
        return Ok(());
    }

    let mut stderr = io::stderr();
    stderr.write_all(&bytes)?;
    stderr.flush()?;
    Ok(())
}

/// Detect whether a `--` separator was used between the target and the first cmd token.
///
/// Scans `std::env::args_os()` for a literal `--` immediately after the target
/// positional argument, skipping known value-taking options (`--timeout`, `--shell`).
pub(crate) fn detect_double_dash_separator(target: &str) -> bool {
    let raw_args: Vec<_> = env::args_os().collect();
    let target_os = OsStr::new(target);

    // Find the position of "exec" subcommand in raw args (skip global options).
    let mut i = 1;
    let mut exec_pos = None;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == OsStr::new("exec") {
            exec_pos = Some(i);
            break;
        }
        if arg == OsStr::new("--output") {
            i += 2;
            continue;
        }
        i += 1;
    }
    let Some(exec_pos) = exec_pos else {
        return false;
    };

    // Scan tokens after "exec" to find the target positional argument.
    let mut j = exec_pos + 1;
    while j < raw_args.len() {
        let arg = &raw_args[j];
        if arg == OsStr::new("--") {
            return false;
        }
        if arg == OsStr::new("--timeout") || arg == OsStr::new("--shell") {
            j += 2;
            continue;
        }
        if arg.to_string_lossy().starts_with('-') {
            j += 1;
            continue;
        }
        if arg == target_os {
            return raw_args
                .get(j + 1)
                .map(|a| a == OsStr::new("--"))
                .unwrap_or(false);
        }
        return false;
    }
    false
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_command(
    target: String,
    argv: Vec<String>,
    shell_command: bool,
    resolved_tty: bool,
    tty_intent: FlagIntent,
    resolved_stdin: bool,
    stdin_intent: FlagIntent,
    timeout_ms: u64,
    shell: Option<String>,
    no_shell: bool,
    _config: &AppConfig,
    yes: bool,
) -> Result<i32> {
    // Pass raw CLI flags to daemon; daemon resolves effective shell from server.toml.
    let cli_shell = shell.unwrap_or_default();

    // Check if we should use interactive mode (all 4 conditions must be true).
    let stdin_is_tty = io::stdin().is_terminal();
    let stdout_is_tty = io::stdout().is_terminal();

    if should_use_interactive_mode(resolved_tty, resolved_stdin, stdin_is_tty, stdout_is_tty) {
        return run_interactive(
            target,
            argv,
            shell_command,
            timeout_ms,
            cli_shell,
            no_shell,
            tty_intent,
            stdin_intent,
            yes,
        )
        .await;
    }

    let (term_cols, term_rows) = if resolved_tty {
        let (c, r) = get_terminal_size();
        (c as u32, r as u32)
    } else {
        (0, 0)
    };

    // Batch execution path.
    let mut client = connect_data_client(ClientAccess::AutoStart).await?;

    let (tx, rx) = mpsc::channel(8);
    tx.send(rpc::ExecuteRequest {
        request: Some(rpc::execute_request::Request::Start(rpc::StartRequest {
            target,
            argv,
            tty: resolved_tty,
            tty_intent: rpc::FlagIntent::from(tty_intent) as i32,
            stdin: resolved_stdin,
            stdin_intent: rpc::FlagIntent::from(stdin_intent) as i32,
            timeout_ms,
            interactive: false,
            term_cols,
            term_rows,
            shell: cli_shell,
            no_shell,
            shell_command,
        })),
    })
    .await
    .map_err(|_| anyhow!("failed to send execute request"))?;

    let response = client.execute(ReceiverStream::new(rx)).await?;
    let mut stream = response.into_inner();
    let mut exit_code = 1;
    let mut stdin_spawned = false;

    loop {
        let message = match stream.message().await {
            Ok(Some(msg)) => msg,
            Ok(None) => break,
            Err(e) => {
                return Err(
                    crate::exit_codes::XhoError::Internal(format!("connection lost: {e}")).into(),
                );
            }
        };
        match message
            .event
            .ok_or_else(|| anyhow!("execute stream returned empty event"))?
        {
            rpc::execute_response::Event::Started(_) => {
                // Start forwarding stdin only after review/confirmation/host-key
                // prompts have completed so prompts never race with piped stdin.
                if resolved_stdin && !stdin_spawned {
                    stdin_spawned = true;
                    let stdin_tx = tx.clone();
                    tokio::spawn(async move {
                        let mut tokio_stdin = tokio::io::stdin();
                        let mut buf = [0u8; 4096];
                        loop {
                            match tokio_stdin.read(&mut buf).await {
                                Ok(0) => {
                                    let eof_msg = rpc::ExecuteRequest {
                                        request: Some(rpc::execute_request::Request::StdinData(
                                            rpc::StdinData { data: Vec::new() },
                                        )),
                                    };
                                    let _ = stdin_tx.send(eof_msg).await;
                                    break;
                                }
                                Ok(n) => {
                                    let msg = rpc::ExecuteRequest {
                                        request: Some(rpc::execute_request::Request::StdinData(
                                            rpc::StdinData {
                                                data: buf[..n].to_vec(),
                                            },
                                        )),
                                    };
                                    if stdin_tx.send(msg).await.is_err() {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    });
                }
            }
            rpc::execute_response::Event::Stdout(chunk) => {
                io::stdout().write_all(&chunk.data)?;
                io::stdout().flush()?;
            }
            rpc::execute_response::Event::Stderr(chunk) => {
                io::stderr().write_all(&chunk.data)?;
                io::stderr().flush()?;
            }
            rpc::execute_response::Event::ReviewResult(_result) => {}
            rpc::execute_response::Event::ConfirmRequired(confirm) => {
                let allow = prompt_for_confirmation(&confirm.reason, yes)?;
                tx.send(rpc::ExecuteRequest {
                    request: Some(rpc::execute_request::Request::Confirm(
                        rpc::ConfirmRequest {
                            execution_id: confirm.execution_id,
                            allow,
                        },
                    )),
                })
                .await
                .map_err(|_| anyhow!("failed to send confirmation request"))?;
            }
            rpc::execute_response::Event::AuthPrompt(prompt) => {
                let value = if prompt.kind == "host_key" {
                    if yes {
                        // -y approves unknown host keys (changed keys are
                        // still refused).
                        "y".to_string()
                    } else {
                        // Confirm on the controlling terminal: stdin may be
                        // a pipe carrying the exec payload.
                        match confirm_host_key(&prompt.message, false) {
                            Ok(true) => "y".to_string(),
                            Ok(false) | Err(_) => "n".to_string(),
                        }
                    }
                } else {
                    prompt_for_auth_input(&prompt.message, prompt.secret)?
                };
                tx.send(crate::protocol::execute_auth_input_request(
                    prompt.prompt_id,
                    value,
                ))
                .await
                .map_err(|_| anyhow!("failed to send auth input request"))?;
            }
            rpc::execute_response::Event::ExitStatus(status) => {
                exit_code = status.code;
                break;
            }
            rpc::execute_response::Event::Info(info) => {
                eprintln!("{}", info.message);
            }
            rpc::execute_response::Event::Error(error) => {
                return Err(super::classify_daemon_error_kind(
                    rpc::ErrorKind::try_from(error.kind).unwrap_or(rpc::ErrorKind::Unspecified),
                    &error.message,
                )
                .into());
            }
        }
    }

    // Exit code 124 from the daemon means timeout fired. If the client
    // requested a timeout, pass 124 through directly (it's xho's own
    // semantic, not a remote process exit code). Otherwise cap normally.
    if exit_code == 124 && timeout_ms > 0 {
        Ok(124)
    } else {
        Ok(cap_remote_exit_code(exit_code))
    }
}

/// Run a command in interactive PTY mode with raw terminal, bidirectional
/// byte streaming, and SIGWINCH forwarding.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_interactive(
    target: String,
    argv: Vec<String>,
    shell_command: bool,
    timeout_ms: u64,
    shell: String,
    no_shell: bool,
    tty_intent: FlagIntent,
    stdin_intent: FlagIntent,
    yes: bool,
) -> Result<i32> {
    // Step 1: Get initial terminal size.
    let (cols, rows) = get_terminal_size();

    // Step 2: Connect to daemon and send StartRequest with interactive=true.
    let mut client = connect_data_client(ClientAccess::AutoStart).await?;
    let (tx, rx) = mpsc::channel(32);
    tx.send(rpc::ExecuteRequest {
        request: Some(rpc::execute_request::Request::Start(rpc::StartRequest {
            target,
            argv,
            tty: true,
            tty_intent: rpc::FlagIntent::from(tty_intent) as i32,
            stdin: true,
            stdin_intent: rpc::FlagIntent::from(stdin_intent) as i32,
            timeout_ms,
            interactive: true,
            term_cols: cols as u32,
            term_rows: rows as u32,
            shell,
            no_shell,
            shell_command,
        })),
    })
    .await
    .map_err(|_| anyhow!("failed to send execute request"))?;

    let response = client.execute(ReceiverStream::new(rx)).await?;
    let mut stream = response.into_inner();

    // Defer entering raw mode and spawning stdin/resize tasks until the daemon
    // confirms Started (after review, confirmation, and host-key prompts).
    let mut _raw_guard: Option<crate::cli::tty::RawModeGuard> = None;
    let mut stdin_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut sigwinch_task: Option<tokio::task::JoinHandle<()>> = None;

    // Process response stream — write stdout/stderr, handle prompts & exit.
    let mut exit_code = 1;
    loop {
        let message = match stream.message().await {
            Ok(Some(msg)) => msg,
            Ok(None) => break,
            Err(e) => {
                if let Some(t) = stdin_task.take() {
                    t.abort();
                }
                if let Some(t) = sigwinch_task.take() {
                    t.abort();
                }
                return Err(
                    crate::exit_codes::XhoError::Internal(format!("connection lost: {e}")).into(),
                );
            }
        };
        match message
            .event
            .ok_or_else(|| anyhow!("execute stream returned empty event"))?
        {
            rpc::execute_response::Event::Started(_) => {
                if _raw_guard.is_none() {
                    _raw_guard = Some(set_raw_mode_stdin()?);
                    let stdin_tx = tx.clone();
                    stdin_task = Some(tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        let mut stdin = tokio::io::stdin();
                        loop {
                            match stdin.read(&mut buf).await {
                                Ok(0) => break,
                                Ok(n) => {
                                    let msg = rpc::ExecuteRequest {
                                        request: Some(rpc::execute_request::Request::StdinData(
                                            rpc::StdinData {
                                                data: buf[..n].to_vec(),
                                            },
                                        )),
                                    };
                                    if stdin_tx.send(msg).await.is_err() {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    }));

                    let (resize_notice_tx, mut resize_notice_rx) = mpsc::channel::<(u16, u16)>(8);
                    tty::spawn_resize_watcher(resize_notice_tx);
                    let resize_rpc_tx = tx.clone();
                    sigwinch_task = Some(tokio::spawn(async move {
                        while let Some((cols, rows)) = resize_notice_rx.recv().await {
                            let msg = rpc::ExecuteRequest {
                                request: Some(rpc::execute_request::Request::WindowResize(
                                    rpc::WindowResize {
                                        cols: cols as u32,
                                        rows: rows as u32,
                                    },
                                )),
                            };
                            if resize_rpc_tx.send(msg).await.is_err() {
                                break;
                            }
                        }
                    }));
                }
            }
            rpc::execute_response::Event::Stdout(chunk) => {
                io::stdout().write_all(&chunk.data)?;
                io::stdout().flush()?;
            }
            rpc::execute_response::Event::Stderr(chunk) => {
                io::stderr().write_all(&chunk.data)?;
                io::stderr().flush()?;
            }
            rpc::execute_response::Event::ExitStatus(status) => {
                exit_code = status.code;
                break;
            }
            rpc::execute_response::Event::Error(error) => {
                if let Some(t) = stdin_task.take() {
                    t.abort();
                }
                if let Some(t) = sigwinch_task.take() {
                    t.abort();
                }
                return Err(super::classify_daemon_error_kind(
                    rpc::ErrorKind::try_from(error.kind).unwrap_or(rpc::ErrorKind::Unspecified),
                    &error.message,
                )
                .into());
            }
            rpc::execute_response::Event::Info(info) => {
                if _raw_guard.is_some() {
                    write_raw_mode_diagnostic(&info.message)?;
                } else {
                    eprintln!("{}", info.message);
                }
            }
            rpc::execute_response::Event::AuthPrompt(prompt) => {
                let is_raw = _raw_guard.is_some();
                let value = if prompt.kind == "host_key" {
                    if yes {
                        "y".to_string()
                    } else {
                        match confirm_host_key(&prompt.message, is_raw) {
                            Ok(true) => "y".to_string(),
                            Ok(false) | Err(_) => "n".to_string(),
                        }
                    }
                } else {
                    prompt_for_auth_input(&prompt.message, prompt.secret)?
                };
                tx.send(crate::protocol::execute_auth_input_request(
                    prompt.prompt_id,
                    value,
                ))
                .await
                .map_err(|_| anyhow!("failed to send auth input request"))?;
            }
            rpc::execute_response::Event::ConfirmRequired(confirm) => {
                let allow = prompt_for_confirmation(&confirm.reason, yes)?;
                tx.send(rpc::ExecuteRequest {
                    request: Some(rpc::execute_request::Request::Confirm(
                        rpc::ConfirmRequest {
                            execution_id: confirm.execution_id,
                            allow,
                        },
                    )),
                })
                .await
                .map_err(|_| anyhow!("failed to send confirmation request"))?;
            }
            _ => {}
        }
    }

    if let Some(t) = stdin_task.take() {
        t.abort();
    }
    if let Some(t) = sigwinch_task.take() {
        t.abort();
    }
    if exit_code == 124 && timeout_ms > 0 {
        Ok(124)
    } else {
        Ok(cap_remote_exit_code(exit_code))
    }
}
