use std::env;
use std::ffi::{OsStr, OsString};
use std::io::{self, IsTerminal, Write};

use anyhow::{Result, anyhow};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;

use crate::cli::args::OutputFormat;
use crate::cli::tty::{self, ResizeWatcherGuard, set_raw_mode_stdin};
use crate::exit_codes::{XhoError, cap_remote_exit_code};
use crate::output::{CliEvent, CliOutputSink, OutputSink};
use crate::protocol::rpc;
use crate::types::{FlagIntent, should_use_interactive_mode};

use super::client::{ClientAccess, connect_data_client};
use super::prompt::{confirm_host_key, prompt_for_auth_input, prompt_for_confirmation};

/// RAII guard that aborts a spawned background task on drop.
struct AbortOnDrop(Option<JoinHandle<()>>);

impl AbortOnDrop {
    fn new(handle: JoinHandle<()>) -> Self {
        Self(Some(handle))
    }

    fn abort(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.abort();
    }
}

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

/// Write raw output bytes, returning `Ok(true)` if the stream hit `BrokenPipe`
/// so callers (e.g. `xho exec host cat big | head -n 1`) can exit cleanly
/// without emitting an ugly broken-pipe error.
fn write_stream_bytes(mut writer: impl Write, data: &[u8]) -> Result<bool> {
    match writer.write_all(data).and_then(|()| writer.flush()) {
        Ok(()) => Ok(false),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(true),
        Err(err) => Err(err.into()),
    }
}

/// Detect whether a `--` separator was used between the target and the first cmd token.
pub(crate) fn detect_double_dash_separator(target: &str) -> bool {
    let raw_args: Vec<OsString> = env::args_os().collect();
    detect_double_dash_in_args(&raw_args, target)
}

/// Pure, testable double-dash detector operating on an explicit argv slice.
///
/// Handles both `--flag value` and `--flag=value` forms for global (`--output`)
/// and subcommand (`--timeout`, `--shell`) options without misidentifying a
/// target named `"exec"`.
pub(crate) fn detect_double_dash_in_args(raw_args: &[OsString], target: &str) -> bool {
    let target_os = OsStr::new(target);

    // Locate the `exec` subcommand after any global flags before it.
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
        if arg.to_string_lossy().starts_with("--output=") {
            i += 1;
            continue;
        }
        i += 1;
    }
    let Some(exec_pos) = exec_pos else {
        return false;
    };

    // Scan tokens after `exec` to find the target positional argument.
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
        let lossy = arg.to_string_lossy();
        if lossy.starts_with("--timeout=") || lossy.starts_with("--shell=") {
            j += 1;
            continue;
        }
        if lossy.starts_with('-') {
            j += 1;
            continue;
        }
        if arg == target_os {
            return raw_args
                .get(j + 1)
                .is_some_and(|next| next == OsStr::new("--"));
        }
        return false;
    }
    false
}

pub(crate) struct ExecRunOptions {
    pub target: String,
    pub argv: Vec<String>,
    pub shell_command: bool,
    pub resolved_tty: bool,
    pub tty_intent: FlagIntent,
    pub resolved_stdin: bool,
    pub stdin_intent: FlagIntent,
    pub timeout_ms: u64,
    pub shell: Option<String>,
    pub no_shell: bool,
    pub yes: bool,
    pub output_format: OutputFormat,
}

pub(crate) async fn run_command(opts: ExecRunOptions) -> Result<i32> {
    let ExecRunOptions {
        target,
        argv,
        shell_command,
        resolved_tty,
        tty_intent,
        resolved_stdin,
        stdin_intent,
        timeout_ms,
        shell,
        no_shell,
        yes,
        output_format,
    } = opts;
    let cli_shell = shell.unwrap_or_default();
    let sink = CliOutputSink::for_format(output_format);

    // Interactive raw PTY mode only engages in text mode when all 4 TTY
    // conditions hold; JSON mode always stays on the structured NDJSON path.
    let stdin_is_tty = io::stdin().is_terminal();
    let stdout_is_tty = io::stdout().is_terminal();

    if !sink.is_json()
        && should_use_interactive_mode(resolved_tty, resolved_stdin, stdin_is_tty, stdout_is_tty)
    {
        return run_interactive(InteractiveRunOptions {
            target,
            argv,
            shell_command,
            timeout_ms,
            shell: cli_shell,
            no_shell,
            tty_intent,
            stdin_intent,
            yes,
        })
        .await;
    }

    let (term_cols, term_rows) = if resolved_tty {
        let (c, r) = get_terminal_size();
        (c as u32, r as u32)
    } else {
        (0, 0)
    };

    // Batch / NDJSON execution path.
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
    let mut exit_code: Option<i32> = None;
    let mut broken_pipe = false;
    let mut _stdin_guard: Option<AbortOnDrop> = None;

    loop {
        let message = match stream.message().await {
            Ok(Some(msg)) => msg,
            Ok(None) => break,
            Err(e) => {
                return Err(XhoError::Internal(format!("connection lost: {e}")).into());
            }
        };
        match message
            .event
            .ok_or_else(|| anyhow!("execute stream returned empty event"))?
        {
            rpc::execute_response::Event::Started(_) => {
                // Start forwarding stdin only after review/confirmation/host-key
                // prompts have completed so prompts never race with piped stdin.
                if resolved_stdin && _stdin_guard.is_none() {
                    let stdin_tx = tx.clone();
                    _stdin_guard = Some(AbortOnDrop::new(tokio::spawn(async move {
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
                    })));
                }
            }
            rpc::execute_response::Event::Stdout(chunk) => {
                if sink.is_json() {
                    sink.emit(&CliEvent::stdout(&chunk.data));
                } else if write_stream_bytes(io::stdout(), &chunk.data)? {
                    broken_pipe = true;
                    break;
                }
            }
            rpc::execute_response::Event::Stderr(chunk) => {
                if sink.is_json() {
                    sink.emit(&CliEvent::stderr(&chunk.data));
                } else if write_stream_bytes(io::stderr(), &chunk.data)? {
                    broken_pipe = true;
                    break;
                }
            }
            rpc::execute_response::Event::ReviewResult(result) => {
                if sink.is_json() {
                    sink.emit(&CliEvent::ReviewResult {
                        action: result.action,
                        reason: result.reason,
                    });
                }
            }
            rpc::execute_response::Event::ConfirmRequired(confirm) => {
                if sink.is_json() {
                    sink.emit(&CliEvent::ConfirmRequired {
                        execution_id: confirm.execution_id.clone(),
                        reason: confirm.reason.clone(),
                    });
                }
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
                if sink.is_json() {
                    sink.emit(&CliEvent::AuthPrompt {
                        prompt_id: prompt.prompt_id.clone(),
                        target_label: prompt.target_label.clone(),
                        kind: prompt.kind.clone(),
                        secret: prompt.secret,
                        message: prompt.message.clone(),
                    });
                }
                let value = if prompt.kind == "host_key" {
                    if yes {
                        "y".to_string()
                    } else {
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
                exit_code = Some(status.code);
                break;
            }
            rpc::execute_response::Event::Info(info) => {
                sink.emit(&CliEvent::info(info.message));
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

    if broken_pipe {
        sink.finish();
        return Ok(0);
    }

    let raw_code = exit_code.ok_or_else(|| {
        XhoError::Internal("execution stream ended unexpectedly without exit status".to_string())
    })?;
    let final_code = resolve_final_exit_code(raw_code, timeout_ms);
    if sink.is_json() {
        sink.emit(&CliEvent::exit_status(final_code));
    }
    sink.finish();
    Ok(final_code)
}

fn resolve_final_exit_code(raw_code: i32, timeout_ms: u64) -> i32 {
    // Exit code 124 from the daemon when `--timeout` was requested is xho's
    // documented timeout sentinel; all other remote exit codes are capped to
    // 0..=123 so they never collide with xho's reserved 124..=127 band.
    if raw_code == 124 && timeout_ms > 0 {
        124
    } else {
        cap_remote_exit_code(raw_code)
    }
}

struct InteractiveRunOptions {
    target: String,
    argv: Vec<String>,
    shell_command: bool,
    timeout_ms: u64,
    shell: String,
    no_shell: bool,
    tty_intent: FlagIntent,
    stdin_intent: FlagIntent,
    yes: bool,
}

/// Run a command in interactive PTY mode with raw terminal, bidirectional
/// byte streaming, and SIGWINCH/resize forwarding.
async fn run_interactive(opts: InteractiveRunOptions) -> Result<i32> {
    let InteractiveRunOptions {
        target,
        argv,
        shell_command,
        timeout_ms,
        shell,
        no_shell,
        tty_intent,
        stdin_intent,
        yes,
    } = opts;
    let (cols, rows) = get_terminal_size();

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
    let mut _stdin_guard: Option<AbortOnDrop> = None;
    let mut _resize_watcher_guard: Option<ResizeWatcherGuard> = None;
    let mut _resize_forward_guard: Option<AbortOnDrop> = None;

    let mut exit_code: Option<i32> = None;
    let mut broken_pipe = false;
    loop {
        let message = match stream.message().await {
            Ok(Some(msg)) => msg,
            Ok(None) => break,
            Err(e) => {
                return Err(XhoError::Internal(format!("connection lost: {e}")).into());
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
                    _stdin_guard = Some(AbortOnDrop::new(tokio::spawn(async move {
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
                    })));

                    let (resize_notice_tx, mut resize_notice_rx) = mpsc::channel::<(u16, u16)>(8);
                    _resize_watcher_guard = Some(tty::spawn_resize_watcher(resize_notice_tx));
                    let resize_rpc_tx = tx.clone();
                    _resize_forward_guard = Some(AbortOnDrop::new(tokio::spawn(async move {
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
                    })));
                }
            }
            rpc::execute_response::Event::Stdout(chunk) => {
                if write_stream_bytes(io::stdout(), &chunk.data)? {
                    broken_pipe = true;
                    break;
                }
            }
            rpc::execute_response::Event::Stderr(chunk) => {
                if write_stream_bytes(io::stderr(), &chunk.data)? {
                    broken_pipe = true;
                    break;
                }
            }
            rpc::execute_response::Event::ExitStatus(status) => {
                exit_code = Some(status.code);
                break;
            }
            rpc::execute_response::Event::Error(error) => {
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

    if broken_pipe {
        return Ok(0);
    }

    let raw_code = exit_code.ok_or_else(|| {
        XhoError::Internal("interactive stream ended unexpectedly without exit status".to_string())
    })?;
    Ok(resolve_final_exit_code(raw_code, timeout_ms))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os_args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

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

    #[test]
    fn detect_double_dash_handles_equals_flags_and_target_named_exec() {
        assert!(detect_double_dash_in_args(
            &os_args(&["xho", "--output=json", "exec", "web01", "--", "ls", "-la"]),
            "web01"
        ));
        assert!(detect_double_dash_in_args(
            &os_args(&[
                "xho",
                "--output",
                "json",
                "exec",
                "--timeout=30s",
                "--shell=bash",
                "exec",
                "--",
                "echo",
                "hi"
            ]),
            "exec"
        ));
        assert!(!detect_double_dash_in_args(
            &os_args(&["xho", "exec", "web01", "ls -la"]),
            "web01"
        ));
    }

    #[test]
    fn write_stream_bytes_treats_broken_pipe_as_clean_stop() {
        struct BrokenWriter;
        impl Write for BrokenWriter {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        assert!(write_stream_bytes(BrokenWriter, b"hello").unwrap());
    }
}
