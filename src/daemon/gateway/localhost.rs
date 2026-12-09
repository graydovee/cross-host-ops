// LocalhostGateway — executes operations on the local machine directly.
//
// Backed by `LocalSession`: shell/exec run on a pseudo-terminal (or pipes), and
// the sftp subsystem is served by spawning the OS `sftp-server`. This gives the
// transparent proxy and `xho cp` a uniform path to the local host (`_self`).

use anyhow::Result;
use async_trait::async_trait;
use std::path::PathBuf;

use crate::config::DirectAuth;
use crate::daemon::session::TargetSession;
use crate::daemon::session::local::LocalSession;
use crate::daemon::shell::{
    SessionExecSpec, build_interactive_shell_command, build_remote_command, resolve_shell,
    shell_flags,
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
        let eff_shell =
            resolve_shell(cli_shell, no_shell, Some(self.shell.as_str()), "").unwrap_or_default();
        let spec = if shell_command && argv.len() == 1 {
            let run_shell = if eff_shell.is_empty() {
                self.shell.clone()
            } else {
                eff_shell
            };
            let flag = shell_flags(&run_shell, allocate_pty).to_string();
            SessionExecSpec::ShellArgv {
                shell: run_shell,
                flag,
                command: argv[0].clone(),
            }
        } else if eff_shell.is_empty() {
            SessionExecSpec::DirectArgv(argv.to_vec())
        } else {
            let inner = if allocate_pty {
                build_interactive_shell_command(argv)
            } else {
                build_remote_command(argv)
            };
            let flag = shell_flags(&eff_shell, allocate_pty).to_string();
            SessionExecSpec::ShellArgv {
                shell: eff_shell,
                flag,
                command: inner,
            }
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
