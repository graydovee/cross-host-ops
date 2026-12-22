// LocalhostGateway — executes operations on the local machine directly.
//
// Backed by `LocalSession`: shell/exec run on a pseudo-terminal (or pipes), and
// the sftp subsystem is served by spawning the OS `sftp-server`. This gives the
// transparent proxy and `xho cp` a uniform path to the local host (`_self`).

use anyhow::{Result, anyhow};
use async_trait::async_trait;
use std::path::PathBuf;

use crate::config::DirectAuth;
use crate::daemon::session::TargetSession;
use crate::daemon::session::local::LocalSession;
use crate::daemon::shell::{
    SessionExecSpec, ShellDialect, build_interactive_shell_command, build_remote_command,
    build_remote_command_for_dialect, resolve_local_shell, safe_local_shell_path, shell_flags,
};
use crate::protocol::ServerListRow;
use crate::types::ServerListSource;

use super::{Capabilities, Gateway, GatewayError, GatewayKind};

/// The reserved gateway name for local host access.
pub const SELF_GATEWAY_NAME: &str = "_self";

pub struct LocalhostGateway {
    /// Default shell (from config or $SHELL).
    shell: String,
    /// Execution user (from config or $USER).
    user: String,
    /// This machine's hostname.
    hostname: String,
    /// Optional explicit sftp-server path (from config); probed when None.
    sftp_server_path: Option<String>,
    /// Working directory for spawned shell/exec children; `None` inherits the
    /// daemon's cwd (used by tests).
    workdir: Option<PathBuf>,
}

impl LocalhostGateway {
    pub fn new(
        shell: Option<String>,
        user: Option<String>,
        sftp_server_path: Option<String>,
        workdir: Option<PathBuf>,
    ) -> Self {
        Self {
            shell: shell
                .or_else(|| std::env::var("SHELL").ok())
                .unwrap_or_else(default_shell),
            user: user
                .or_else(|| std::env::var("USER").ok())
                .or_else(|| std::env::var("LOGNAME").ok())
                .or_else(|| std::env::var("USERNAME").ok())
                .unwrap_or_else(|| "unknown".to_string()),
            hostname: get_hostname(),
            sftp_server_path,
            workdir,
        }
    }

    fn new_session(&self) -> Box<dyn TargetSession> {
        Box::new(LocalSession::new(
            self.shell.clone(),
            self.sftp_server_path.clone(),
            self.workdir.clone(),
        )) as Box<dyn TargetSession>
    }
}

fn get_hostname() -> String {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        let ret = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
        if ret == 0 {
            let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            String::from_utf8_lossy(&buf[..len]).to_string()
        } else {
            "localhost".to_string()
        }
    }
    #[cfg(not(unix))]
    {
        // Win32 `gethostname` operates on sockets and is awkward to reach from
        // `libc` here; the `COMPUTERNAME` env var is the reliable, dependency-
        // free way to get the machine name on Windows.
        std::env::var("COMPUTERNAME").unwrap_or_else(|_| "localhost".to_string())
    }
}

/// Platform-default login shell for the `_self` gateway.
///
/// Unix falls back to `/bin/sh` (or `$SHELL`); Windows prefers `$COMSPEC`
/// (typically `C:\Windows\System32\cmd.exe`) since there is no `SHELL` analog.
fn default_shell() -> String {
    #[cfg(unix)]
    {
        "/bin/sh".to_string()
    }
    #[cfg(not(unix))]
    {
        std::env::var("COMSPEC").unwrap_or_else(|_| "cmd.exe".to_string())
    }
}

#[async_trait]
impl Gateway for LocalhostGateway {
    fn name(&self) -> &str {
        SELF_GATEWAY_NAME
    }

    fn kind(&self) -> GatewayKind {
        GatewayKind::Localhost
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::EXEC | Capabilities::COPY | Capabilities::PROXY | Capabilities::LIST
    }

    async fn open_exec_session(
        &self,
        _target: &str,
        argv: &[String],
        shell: &str,
        no_shell: bool,
        shell_command: bool,
        allocate_pty: bool,
    ) -> Result<(Box<dyn TargetSession>, SessionExecSpec), GatewayError> {
        let cli_shell = (!shell.is_empty()).then_some(shell);
        if !no_shell
            && let Some(name) = cli_shell
            && name != "false"
            && safe_local_shell_path(name).is_none()
        {
            return Err(GatewayError::execution(anyhow!(
                "invalid or unsafe --shell value: {name:?}"
            )));
        }
        let eff_shell = resolve_local_shell(cli_shell, no_shell, &self.shell);
        let spec = if shell_command && argv.len() == 1 {
            let run_shell = eff_shell.unwrap_or_else(|| self.shell.clone());
            let flag = shell_flags(&run_shell, allocate_pty).to_string();
            SessionExecSpec::ShellArgv {
                shell: run_shell,
                flag,
                command: argv[0].clone(),
            }
        } else if let Some(run_shell) = eff_shell {
            let dialect = ShellDialect::from_shell_name(&run_shell);
            let inner = match dialect {
                ShellDialect::Posix => {
                    if allocate_pty {
                        build_interactive_shell_command(argv)
                    } else {
                        build_remote_command(argv)
                    }
                }
                ShellDialect::Cmd => build_remote_command_for_dialect(argv, ShellDialect::Cmd),
                ShellDialect::PowerShell => {
                    let invoke = build_remote_command_for_dialect(argv, ShellDialect::PowerShell);
                    if allocate_pty {
                        invoke
                    } else {
                        format!(
                            "$global:LASTEXITCODE = 0; {invoke}; if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }} elseif (-not $?) {{ exit 1 }}"
                        )
                    }
                }
            };
            let flag = shell_flags(&run_shell, allocate_pty).to_string();
            SessionExecSpec::ShellArgv {
                shell: run_shell,
                flag,
                command: inner,
            }
        } else {
            SessionExecSpec::DirectArgv(argv.to_vec())
        };
        Ok((self.new_session(), spec))
    }

    async fn open_session(&self, _target: &str) -> Result<Box<dyn TargetSession>, GatewayError> {
        Ok(self.new_session())
    }

    fn host_key_trust_targets(
        &self,
        _end_target: &str,
        _input_target: &str,
    ) -> Vec<(String, String)> {
        Vec::new()
    }

    async fn list_servers(&self) -> Result<Vec<ServerListRow>, GatewayError> {
        Ok(vec![ServerListRow {
            source: ServerListSource::Local,
            server: crate::config::ServerEntry {
                alias: SELF_GATEWAY_NAME.to_string(),
                host: self.hostname.clone(),
                port: 0,
                user: self.user.clone(),
                auth: DirectAuth::None,
            },
        }])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::gateway::ErrorKind;

    #[tokio::test]
    async fn localhost_preserves_full_shell_paths_and_rejects_unsafe_cli_shell() {
        let gw = LocalhostGateway::new(
            Some("/opt/homebrew/bin/zsh".to_string()),
            Some("tester".to_string()),
            None,
            None,
        );

        let (_sess, spec) = gw
            .open_exec_session(
                "_self",
                &["echo".to_string(), "hello world".to_string()],
                "",
                false,
                false,
                false,
            )
            .await
            .unwrap();
        assert_eq!(
            spec,
            SessionExecSpec::ShellArgv {
                shell: "/opt/homebrew/bin/zsh".to_string(),
                flag: "-c".to_string(),
                command: "'echo' 'hello world'".to_string(),
            }
        );

        // Unsafe explicit --shell must return an execution error instead of
        // silently falling through to DirectArgv.
        let err = match gw
            .open_exec_session(
                "_self",
                &["echo".to_string(), "hi".to_string()],
                "sh;touch /tmp/pwned",
                false,
                false,
                false,
            )
            .await
        {
            Ok(_) => panic!("unsafe --shell should be rejected"),
            Err(err) => err,
        };
        assert_eq!(err.kind, ErrorKind::Execution);

        // --no-shell uses DirectArgv.
        let (_sess, direct) = gw
            .open_exec_session(
                "_self",
                &["echo".to_string(), "hi".to_string()],
                "",
                true,
                false,
                false,
            )
            .await
            .unwrap();
        assert_eq!(
            direct,
            SessionExecSpec::DirectArgv(vec!["echo".to_string(), "hi".to_string()])
        );
    }

    #[tokio::test]
    async fn localhost_dispatches_windows_cmd_and_powershell_dialects() {
        let cmd_gw = LocalhostGateway::new(
            Some(r"C:\Windows\System32\cmd.exe".to_string()),
            Some("grayd".to_string()),
            None,
            None,
        );
        let (_sess, cmd_spec) = cmd_gw
            .open_exec_session(
                "_self",
                &[
                    "echo".to_string(),
                    "hello world".to_string(),
                    "a&b".to_string(),
                ],
                "",
                false,
                false,
                false,
            )
            .await
            .unwrap();
        assert_eq!(
            cmd_spec,
            SessionExecSpec::ShellArgv {
                shell: r"C:\Windows\System32\cmd.exe".to_string(),
                flag: "/c".to_string(),
                command: "echo \"hello world\" \"a&b\"".to_string(),
            }
        );

        let (_sess, ps_spec) = cmd_gw
            .open_exec_session(
                "_self",
                &["git".to_string(), "status".to_string()],
                r"C:\Program Files\PowerShell\7\pwsh.exe",
                false,
                false,
                false,
            )
            .await
            .unwrap();
        match ps_spec {
            SessionExecSpec::ShellArgv {
                shell,
                flag,
                command,
            } => {
                assert_eq!(shell, r"C:\Program Files\PowerShell\7\pwsh.exe");
                assert_eq!(flag, "-Command");
                assert!(command.contains("& 'git' 'status'"));
                assert!(command.contains("LASTEXITCODE"));
            }
            other => panic!("expected ShellArgv, got {other:?}"),
        }
    }
}
