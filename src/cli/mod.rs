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

pub use args::{DaemonCommand, HostCommand, OutputFormat, TokenCommand, XhoCli, XhoCommand};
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

use self::copy::{CopyRequestOptions, run_copy};
use self::daemon::run_daemon_command;
use self::exec::{ExecRunOptions, detect_double_dash_separator, run_command};
use self::host::run_host_command;
use self::output::{list_servers, list_servers_json, status, status_json};
use self::secret::run_secret_command;
use self::token::run_token_command;

/// Classify a daemon error message into a typed [`XhoError`] with the correct
/// exit code when `ErrorKind::Unspecified` is received.
///
/// Prefers explicit structured prefixes (`[resolution]`, `[unsupported]`,
/// `[host key]`, `[transport]`, `[timeout]`, `[authorization]`) and uses
/// specific phrases rather than broad words like `"auth"`, `"review"`, or
/// `"not found"` so unrelated remote output is not misclassified.
pub(crate) fn classify_daemon_error(message: &str) -> XhoError {
    let lower = message.to_ascii_lowercase();
    if lower.contains("[resolution]")
        || lower.contains("[unsupported]")
        || lower.contains("unknown target")
        || lower.contains("target not found")
        || lower.contains("no route")
        || lower.contains("no gateway named")
        || lower.contains("unsupported capability")
    {
        XhoError::TargetNotFound(message.to_string())
    } else if lower.contains("[host key]")
        || lower.contains("[authorization]")
        || lower.contains("host key")
        || lower.contains("permission denied")
        || lower.contains("authentication failed")
        || lower.contains("auth failed")
        || lower.contains("review denied")
        || lower.contains("copy denied")
        || lower.contains("command denied")
        || lower.contains("access denied")
    {
        XhoError::CannotExecute(message.to_string())
    } else if lower.contains("[timeout]")
        || lower.contains("timed out")
        || lower.contains("deadline exceeded")
        || lower.contains("operation timeout")
    {
        XhoError::Timeout(message.to_string())
    } else if lower.contains("[transport]")
        || lower.contains("connection refused")
        || lower.contains("connection reset")
        || lower.contains("connection lost")
        || lower.contains("connection closed")
        || lower.contains("broken pipe")
        || lower.contains("daemon unreachable")
    {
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

pub async fn run_cli(cli: XhoCli) -> Result<i32> {
    let yes = cli.yes;
    let output_format = cli.output_format;
    match cli.command {
        XhoCommand::Exec {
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
            let timeout_ms = parse_timeout_ms(timeout.as_deref())?;

            if cmd.is_empty() {
                return Err(XhoError::UsageError(
                    "at least one command argument is required".to_string(),
                )
                .into());
            }

            let has_separator = detect_double_dash_separator(&target);
            if !has_separator && cmd.len() > 1 {
                return Err(XhoError::UsageError(
                    "multiple command arguments require a `--` separator or quoting as a single string"
                        .to_string(),
                )
                .into());
            }

            let shell_command = !has_separator && cmd.len() == 1;
            let argv = cmd;

            let stdout_is_tty = std::io::stdout().is_terminal();
            // Propagate syntax/permission errors; AppConfig::load already returns
            // defaults when `~/.xho/config.toml` does not exist.
            let config = AppConfig::load(None)?;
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

            run_command(ExecRunOptions {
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
            })
            .await
        }
        XhoCommand::Cp {
            recursive,
            resume,
            quiet,
            source,
            dest,
            timeout,
        } => {
            let timeout_ms = parse_timeout_ms(timeout.as_deref())?;
            run_copy(CopyRequestOptions {
                recursive,
                resume,
                quiet,
                yes,
                source,
                dest,
                timeout_ms,
                output_format,
            })
            .await
        }
        XhoCommand::Status => {
            if matches!(output_format, OutputFormat::Json) {
                status_json().await
            } else {
                status().await
            }
        }
        XhoCommand::Ls { refresh } => {
            if matches!(output_format, OutputFormat::Json) {
                list_servers_json(refresh).await
            } else {
                list_servers(refresh).await
            }
        }
        XhoCommand::Host { command } => run_host_command(command, output_format).await,
        XhoCommand::Daemon { command } => run_daemon_command(command, output_format).await,
        XhoCommand::Token { command } => run_token_command(command, output_format).await,
        XhoCommand::Secret { config, command } => {
            run_secret_command(config.as_deref(), command, output_format)
        }
    }
}

fn parse_timeout_ms(timeout: Option<&str>) -> Result<u64> {
    let Some(timeout_str) = timeout else {
        return Ok(0);
    };
    match parse_duration(timeout_str) {
        Ok(dur) => {
            let secs = dur.as_secs();
            if !(1..=86400).contains(&secs) {
                return Err(XhoError::UsageError(
                    "timeout must be between 1s and 86400s".to_string(),
                )
                .into());
            }
            Ok(dur.as_millis() as u64)
        }
        Err(e) => {
            Err(XhoError::UsageError(format!("invalid timeout '{}': {}", timeout_str, e)).into())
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

    #[test]
    fn unrelated_prose_is_not_misclassified() {
        assert!(matches!(
            classify_daemon_error("author field missing in manifest"),
            XhoError::General(_)
        ));
        assert!(matches!(
            classify_daemon_error("preview generation failed"),
            XhoError::General(_)
        ));
        assert!(matches!(
            classify_daemon_error("grep: /tmp/foo: file not found"),
            XhoError::General(_)
        ));
    }

    #[test]
    fn parse_timeout_ms_returns_usage_error_exit_code_2() {
        let err = parse_timeout_ms(Some("0s")).unwrap_err();
        let xho_err = err.downcast_ref::<XhoError>().unwrap();
        assert_eq!(xho_err.exit_code(), 2);

        let err = parse_timeout_ms(Some("not-a-duration")).unwrap_err();
        let xho_err = err.downcast_ref::<XhoError>().unwrap();
        assert_eq!(xho_err.exit_code(), 2);
    }
}
