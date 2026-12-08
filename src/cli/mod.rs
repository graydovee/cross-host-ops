mod args;
mod bootstrap;
mod client;
mod copy;
mod daemon;
mod exec;
mod host;
mod local_conn;
mod output;
mod progress;
mod prompt;
mod secret;
mod token;
mod tty;

use std::io::IsTerminal;

use anyhow::Result;

pub use args::{ArunCli, ArunCommand, DaemonCommand, HostCommand, OutputFormat, TokenCommand};
pub use output::print_version_json;
pub use tty::{RawModeGuard, set_raw_mode_stdin};

// Unix-only entry point kept for tests that exercise raw-mode on arbitrary fds.
#[cfg(unix)]
pub use exec::set_raw_mode;

use crate::exit_codes::XhoError;

use crate::config::{AppConfig, parse_duration};
use crate::types::{
    ExecStdinFlags, ExecTtyFlags, effective_stdin_decision, effective_tty_decision,
    stdin_intent_from_flags, tty_intent_from_flags,
};

use self::copy::run_copy;
use self::daemon::run_daemon_command;
use self::exec::{detect_double_dash_separator, run_command};
use self::host::run_host_command;
use self::output::{list_servers, list_servers_json, status, status_json};
use self::secret::run_secret_command;
use self::token::run_token_command;

/// Classify a daemon error message into a typed [`XhoError`] with the correct
/// exit code. The daemon's `GatewayError` prefixes messages with `[kind]`
/// (e.g. `[transport] channel closed`, `[resolution] target not found`).
/// This maps those prefixes (and common phrasings) to the documented exit-code
/// taxonomy so callers can distinguish failure modes without parsing prose.
pub(crate) fn classify_daemon_error(message: &str) -> XhoError {
    let lower = message.to_ascii_lowercase();
    if lower.contains("[resolution]")
        || lower.contains("not found")
        || lower.contains("unknown target")
        || lower.contains("[unsupported]")
        || lower.contains("no route")
    {
        XhoError::TargetNotFound(message.to_string())
    } else if lower.contains("auth")
        || lower.contains("denied")
        || lower.contains("review")
        || lower.contains("host key")
        || lower.contains("permission denied")
    {
        XhoError::CannotExecute(message.to_string())
    } else if lower.contains("timed out") || lower.contains("timeout") {
        XhoError::Timeout(message.to_string())
    } else if lower.contains("[transport]") || lower.contains("connection") {
        XhoError::Internal(message.to_string())
    } else {
        XhoError::General(message.to_string())
    }
}

pub(crate) fn classify_daemon_error_kind(
    kind: crate::protocol::rpc::ErrorKind,
    message: &str,
) -> XhoError {
    use crate::protocol::rpc::ErrorKind;
    match kind {
        ErrorKind::Resolution | ErrorKind::Unsupported => {
            XhoError::TargetNotFound(message.to_string())
        }
        ErrorKind::Authorization => XhoError::CannotExecute(message.to_string()),
        ErrorKind::Timeout => XhoError::Timeout(message.to_string()),
        ErrorKind::Transport | ErrorKind::Internal => XhoError::Internal(message.to_string()),
        ErrorKind::Execution => XhoError::General(message.to_string()),
        ErrorKind::Unspecified => classify_daemon_error(message),
    }
}

pub async fn run_cli(cli: ArunCli) -> Result<i32> {
    let yes = cli.yes;
    let output_format = cli.output_format;
    match cli.command {
        ArunCommand::Exec {
            target,
            cmd,
            timeout,
            tty,
            no_tty,
            stdin,
            no_stdin,
            shell,
            no_shell,
        } => {
            let Some(timeout_ms) = parse_timeout_ms(timeout.as_deref())? else {
                return Ok(125);
            };

            if cmd.is_empty() {
                eprintln!("error: at least one command argument is required");
                return Ok(125);
            }

            let has_separator = detect_double_dash_separator(&target);
            if !has_separator && cmd.len() > 1 {
                eprintln!(
                    "error: multiple command arguments require a `--` separator or quoting as a single string"
                );
                return Ok(125);
            }

            let argv = if !has_separator && cmd.len() == 1 {
                // Single-quoted command (no `--`): wrap in a shell so the
                // command string is executed as a shell command. Prefer $SHELL
                // (POSIX shells, or Git-Bash bash.exe on Windows), else the
                // platform default (sh on Unix, cmd.exe on Windows).
                #[cfg(unix)]
                {
                    let shell = std::env::var("SHELL").unwrap_or_else(|_| "sh".to_string());
                    vec![shell, "-c".to_string(), cmd[0].clone()]
                }
                #[cfg(not(unix))]
                {
                    let shell = std::env::var("SHELL")
                        .ok()
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| {
                            std::env::var("COMSPEC").unwrap_or_else(|_| "cmd.exe".to_string())
                        });
                    // Match the flag to the shell: bash/sh take -c, cmd.exe /c.
                    let lower = shell.to_ascii_lowercase();
                    let is_cmd = lower.ends_with("cmd.exe") || lower.ends_with("cmd");
                    let flag = if is_cmd { "/c" } else { "-c" };
                    vec![shell, flag.to_string(), cmd[0].clone()]
                }
            } else {
                cmd
            };

            let stdout_is_tty = std::io::stdout().is_terminal();
            let config = AppConfig::load(None).unwrap_or_default();
            let tty_flags = ExecTtyFlags {
                force_tty: tty,
                force_no_tty: no_tty,
            };
            let stdin_flags = ExecStdinFlags {
                force_stdin: stdin,
                force_no_stdin: no_stdin,
            };
            let resolved_tty = effective_tty_decision(&tty_flags, &config.ssh, stdout_is_tty);
            let resolved_stdin = effective_stdin_decision(&stdin_flags, &config.ssh);
            let tty_intent = tty_intent_from_flags(&tty_flags);
            let stdin_intent = stdin_intent_from_flags(&stdin_flags);

            run_command(
                target,
                argv,
                resolved_tty,
                tty_intent,
                resolved_stdin,
                stdin_intent,
                timeout_ms,
                shell,
                no_shell,
                &config,
                yes,
            )
            .await
        }
        ArunCommand::Cp {
            recursive,
            resume,
            quiet,
            source,
            dest,
            timeout,
        } => {
            let Some(timeout_ms) = parse_timeout_ms(timeout.as_deref())? else {
                return Ok(125);
            };
            run_copy(recursive, resume, quiet, yes, source, dest, timeout_ms).await
        }
        ArunCommand::Status => {
            if matches!(output_format, OutputFormat::Json) {
                status_json().await
            } else {
                status().await
            }
        }
        ArunCommand::Ls { refresh } => {
            if matches!(output_format, OutputFormat::Json) {
                list_servers_json(refresh).await
            } else {
                list_servers(refresh).await
            }
        }
        ArunCommand::Host { command } => run_host_command(command).await,
        ArunCommand::Daemon { command } => run_daemon_command(command).await,
        ArunCommand::Token { command } => run_token_command(command).await,
        ArunCommand::Secret { config, command } => run_secret_command(config.as_deref(), command),
    }
}

fn parse_timeout_ms(timeout: Option<&str>) -> Result<Option<u64>> {
    let Some(timeout_str) = timeout else {
        return Ok(Some(0));
    };
    match parse_duration(timeout_str) {
        Ok(dur) => {
            let secs = dur.as_secs();
            if secs < 1 || secs > 86400 {
                eprintln!("error: timeout must be between 1s and 86400s");
                return Ok(None);
            }
            Ok(Some(dur.as_millis() as u64))
        }
        Err(e) => {
            eprintln!("error: invalid timeout '{}': {}", timeout_str, e);
            Ok(None)
        }
    }
}

#[cfg(test)]
mod host_key_classification_tests {
    use super::*;
    use crate::protocol::rpc;

    #[test]
    fn host_key_text_maps_to_cannot_execute() {
        let message = "[host key] host key for nas2:22 is not trusted (offered ssh-ed25519 SHA256:abc)\n  trust it with: xho host trust nas2";
        match classify_daemon_error(message) {
            XhoError::CannotExecute(text) => assert!(text.contains("xho host trust nas2")),
            other => panic!("expected CannotExecute, got {other:?}"),
        }
    }

    #[test]
    fn authorization_kind_maps_to_cannot_execute() {
        match classify_daemon_error_kind(rpc::ErrorKind::Authorization, "denied") {
            XhoError::CannotExecute(_) => {}
            other => panic!("expected CannotExecute, got {other:?}"),
        }
    }
}
