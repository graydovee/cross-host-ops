// Gateway trait and supporting types.
//
// `Gateway` is THE high-level abstraction for every connection backend (direct
// SSH, localhost, a remote xhod, a reverse-proxy node, a jumpserver bastion).
// A gateway knows how to:
//   - open a low-level [`TargetSession`] to one of its end targets
//     (`open_session`) — used by the transparent proxy, the `OpenSession`
//     tunnel, and `xho cp`;
//   - open a session for the CLI exec path together with the kind-aware command
//     string to run (`open_exec_session`);
//   - enumerate its reachable servers (`list_servers`).
//
// Backends declare which operations they support via [`Capabilities`]. Callers
// gate generically on the advertised capabilities — there is no per-kind
// special-casing outside a gateway's own implementation. A backend that cannot
// realise an operation simply does not advertise the capability (and its
// default trait method returns an `Unsupported` error).

pub mod auth;
pub mod direct;
pub mod jumpserver;
pub mod localhost;
pub mod xhod;

use std::fmt;
use std::sync::Arc;

use anyhow::anyhow;
use async_trait::async_trait;
use bitflags::bitflags;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::config::GatewayConfig;
use crate::daemon::connection_manager::ConnectionStatusSnapshot;
use crate::daemon::session::TargetSession;
use crate::daemon::shell::SessionExecSpec;
use crate::protocol::ServerListRow;

use self::auth::AuthPrompter;
use self::direct::DirectGateway;
use self::jumpserver::JumpserverGateway;
use self::xhod::XhodGateway;

// ---------------------------------------------------------------------------
// Capabilities
// ---------------------------------------------------------------------------

bitflags! {
    /// The set of high-level operations a gateway supports. Callers check the
    /// relevant flag before invoking an operation, so a backend can implement a
    /// subset of functionality and the rest reports a clear `Unsupported` error.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Capabilities: u32 {
        /// `open_exec_session` — run a command (CLI `xho exec`, including `-it`).
        const EXEC = 1 << 0;
        /// `open_session` + sftp subsystem for `xho cp`.
        const COPY = 1 << 1;
        /// `open_session` as a transparent SSH proxy backend (`ssh node@xhod`).
        const PROXY = 1 << 2;
        /// `list_servers` — enumerate reachable servers.
        const LIST = 1 << 3;
    }
}

// ---------------------------------------------------------------------------
// Gateway trait
// ---------------------------------------------------------------------------

#[async_trait]
pub trait Gateway: Send + Sync {
    /// The configured name of this gateway (e.g., "local", "remote-xhod").
    fn name(&self) -> &str;

    /// The concrete kind of this gateway.
    fn kind(&self) -> GatewayKind;

    /// The set of operations this gateway supports.
    fn capabilities(&self) -> Capabilities;

    /// Open a [`TargetSession`] to `target` for the CLI exec path, returning the
    /// session plus the command string to run on it. Command construction is
    /// kind-aware (each backend builds with the shell it resolves), which is why
    /// this is distinct from [`Gateway::open_session`].
    ///
    /// Requires [`Capabilities::EXEC`].
    #[allow(clippy::too_many_arguments)]
    async fn open_exec_session(
        &self,
        target: &str,
        argv: &[String],
        shell: &str,
        no_shell: bool,
        shell_command: bool,
        allocate_pty: bool,
    ) -> Result<(Box<dyn TargetSession>, SessionExecSpec), GatewayError>;

    /// Open a bare [`TargetSession`] to `target`. Used by the transparent proxy,
    /// the multi-hop tunnel, and `xho cp` (which then drives the sftp subsystem).
    ///
    /// Requires [`Capabilities::PROXY`] or [`Capabilities::COPY`] depending on
    /// the caller.
    async fn open_session(&self, target: &str) -> Result<Box<dyn TargetSession>, GatewayError>;

    /// Run a file copy operation. Default: open a session, start its sftp
    /// subsystem, and upload/download via SFTP. Jumpserver overrides this
    /// with shell-based copy (base64/tar over PTY) to avoid the sftp-server
    /// dependency and preserve the navigated shell for session cache reuse.
    ///
    /// Requires [`Capabilities::COPY`].
    async fn copy(
        &self,
        target: &str,
        mut spec: crate::types::CopySpec,
    ) -> Result<(), GatewayError> {
        for attempt in 0..=2u8 {
            let result = async {
                let sess = self.open_session(target).await?;
                let sftp = crate::daemon::session::sftp_copy::open_sftp(sess)
                    .await
                    .map_err(classify_sftp_error)?;
                crate::daemon::session::sftp_copy::run(&sftp, &mut spec)
                    .await
                    .map_err(classify_sftp_error)
            }
            .await;
            match result {
                Ok(()) => return Ok(()),
                // Transport-class failures are worth a fresh session — for
                // DOWNLOADS only: the frame sender is restored on failure and
                // resume hints stay in the spec. Upload frame streams are
                // push-based and partially consumed; a retry would desync.
                Err(e)
                    if attempt < 2
                        && spec.direction == crate::types::CopyDirection::Download
                        && matches!(e.kind, ErrorKind::Transport) =>
                {
                    tracing::debug!(gateway = %self.name(), attempt,
                        "transport error during sftp copy, retrying: {}", e);
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!("sftp copy retry loop is bounded")
    }

    /// Validate CLI resume hints (`xho cp --resume`) against remote
    /// partial-upload state and return entries with effective offsets filled
    /// in (0 = transfer fresh). Called for uploads before the client streams
    /// frames; the daemon relays the result back as a `resume_ack`.
    ///
    /// Default: probe `<dest>.xho_tmp` over the sftp subsystem; jumpserver
    /// overrides with a shell-based probe. Requires [`Capabilities::COPY`].
    async fn probe_upload_resume(
        &self,
        target: &str,
        spec: &mut crate::types::CopySpec,
    ) -> Result<Vec<crate::types::ResumeEntry>, GatewayError> {
        if spec.resume.is_empty() || spec.recursive {
            return Ok(fresh_resume_entries(&spec.resume));
        }
        let sess = self.open_session(target).await?;
        let sftp = crate::daemon::session::sftp_copy::open_sftp(sess)
            .await
            .map_err(classify_sftp_error)?;
        Ok(crate::daemon::session::sftp_copy::probe_upload_resume(&sftp, spec).await)
    }

    /// List servers reachable through this gateway. Default: `Unsupported`.
    async fn list_servers(&self) -> Result<Vec<ServerListRow>, GatewayError> {
        Err(GatewayError::unsupported(anyhow!(
            "gateway '{}' does not support list_servers",
            self.name()
        )))
    }

    /// List servers reachable through this gateway with recursion options.
    async fn list_servers_with_options(
        &self,
        _options: ListServersOptions,
    ) -> Result<Vec<ServerListRow>, GatewayError> {
        self.list_servers().await
    }

    /// Return `(trust_target, hint_target)` pairs to check under `[ssh] host_key_policy = "ask"`.
    /// Default: `[(end_target, input_target)]`.
    fn host_key_trust_targets(
        &self,
        end_target: &str,
        input_target: &str,
    ) -> Vec<(String, String)> {
        if end_target == "_self" {
            Vec::new()
        } else {
            vec![(end_target.to_string(), input_target.to_string())]
        }
    }

    /// Inspect or record the host key for `target`, resolved exactly like an
    /// exec target. Forwarding gateways (xhod, reverse proxy) relay the request
    /// to the remote daemon so the trust is written where the outbound SSH
    /// connection is actually opened. Requires no capability flag — every
    /// gateway that owns an outbound endpoint implements it.
    async fn trust_host_key(
        &self,
        target: &str,
        request: crate::protocol::TrustHostKeyParams,
    ) -> Result<crate::protocol::TrustOutcome, GatewayError> {
        let _ = (target, request);
        Err(GatewayError::unsupported(anyhow!(
            "gateway '{}' does not support host-key trust",
            self.name()
        )))
    }

    /// Snapshot of this gateway's connection pool, for `xho status`.
    /// Default: no pools.
    async fn pool_status(&self) -> Vec<ConnectionStatusSnapshot> {
        Vec::new()
    }

    /// Prune idle connections. Called by the daemon's reaper timer. Default: no-op.
    async fn prune_idle(&self) {}
}

/// Options controlling [`Gateway::list_servers_with_options`].
#[derive(Clone, Copy, Debug, Default)]
pub struct ListServersOptions {
    /// True when the incoming `ListServers` RPC already crossed another `xhod`
    /// hop (`xho-no-recurse` metadata present). Forward `xhod` gateways must
    /// short-circuit without calling out to prevent bidirectional loops with
    /// reverse proxies.
    pub no_recurse: bool,
}

// ---------------------------------------------------------------------------
// Supporting types
// ---------------------------------------------------------------------------

/// Identifies the concrete type of a Gateway.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayKind {
    Xhod,
    Jumpserver,
    Direct,
    ReverseProxy,
    Localhost,
}

impl std::fmt::Display for GatewayKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GatewayKind::Direct => write!(f, "direct"),
            GatewayKind::Jumpserver => write!(f, "jumpserver"),
            GatewayKind::Xhod => write!(f, "xhod"),
            GatewayKind::ReverseProxy => write!(f, "reverse_proxy"),
            GatewayKind::Localhost => write!(f, "localhost"),
        }
    }
}

/// A resolved route from the Resolver: which gateway to use and what
/// end target to pass to it.
#[derive(Clone, Debug)]
pub struct Route {
    pub gateway_name: String,
    pub end_target: String,
}

// ---------------------------------------------------------------------------
// Error types
// ---------------------------------------------------------------------------

/// Structured error type for Gateway operations.
/// The `kind` field drives retry and fallback logic.
#[derive(Debug)]
pub struct GatewayError {
    pub kind: ErrorKind,
    pub source: anyhow::Error,
}

/// Classification of Gateway errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorKind {
    /// Target cannot be found or resolved by this Gateway.
    Resolution,
    /// Network connection failed (SSH disconnect, gRPC stream broken, timeout).
    Transport,
    /// Remote command execution failed.
    Execution,
    /// Gateway does not support the requested operation.
    Unsupported,
    /// Outbound SSH host key was refused (unknown, changed, or
    /// unverifiable known_hosts).
    HostKey,
}

impl fmt::Display for GatewayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.kind, self.source)
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErrorKind::Resolution => write!(f, "resolution"),
            ErrorKind::Transport => write!(f, "transport"),
            ErrorKind::Execution => write!(f, "execution"),
            ErrorKind::Unsupported => write!(f, "unsupported"),
            ErrorKind::HostKey => write!(f, "host key"),
        }
    }
}

impl std::error::Error for GatewayError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.source()
    }
}

impl GatewayError {
    /// Create a Resolution error from any error source.
    pub fn resolution(source: impl Into<anyhow::Error>) -> Self {
        Self {
            kind: ErrorKind::Resolution,
            source: source.into(),
        }
    }

    /// Create a Transport error from any error source.
    pub fn transport(source: impl Into<anyhow::Error>) -> Self {
        Self {
            kind: ErrorKind::Transport,
            source: source.into(),
        }
    }

    /// Create an Execution error from any error source.
    pub fn execution(source: impl Into<anyhow::Error>) -> Self {
        Self {
            kind: ErrorKind::Execution,
            source: source.into(),
        }
    }

    /// Create an Unsupported error from any error source.
    pub fn unsupported(source: impl Into<anyhow::Error>) -> Self {
        Self {
            kind: ErrorKind::Unsupported,
            source: source.into(),
        }
    }

    /// Create a HostKey error from any error source.
    pub fn host_key(source: impl Into<anyhow::Error>) -> Self {
        Self {
            kind: ErrorKind::HostKey,
            source: source.into(),
        }
    }

    /// Format the error for CLI users.
    pub fn user_message(&self) -> String {
        let message = self.to_string();
        if self.kind == ErrorKind::Transport {
            format!("{message}; please retry the operation to open a fresh connection")
        } else {
            message
        }
    }
}

/// Classify an SFTP error as transport vs execution so download retries trigger on transport failures.
fn classify_sftp_error(error: anyhow::Error) -> GatewayError {
    if is_transport_error(&error) {
        GatewayError::transport(error)
    } else {
        GatewayError::execution(error)
    }
}

/// Classify an error from [`auth::trust_endpoint`] into the right [`ErrorKind`]:
/// fingerprint mismatches are [`ErrorKind::HostKey`], local `known_hosts` I/O
/// failures are [`ErrorKind::Execution`], and network/probe failures stay
/// [`ErrorKind::Transport`].
pub(crate) fn classify_trust_endpoint_error(error: anyhow::Error) -> GatewayError {
    let msg = error.to_string().to_ascii_lowercase();
    if msg.contains("fingerprint mismatch") {
        GatewayError::host_key(error)
    } else if msg.contains("known_hosts")
        || msg.contains("failed to read")
        || msg.contains("failed to write")
        || msg.contains("failed to replace")
        || msg.contains("failed to serialize public key")
    {
        GatewayError::execution(error)
    } else {
        GatewayError::transport(error)
    }
}

/// Zero out the offsets of resume entries (a fresh transfer decision).
pub(crate) fn fresh_resume_entries(
    entries: &[crate::types::ResumeEntry],
) -> Vec<crate::types::ResumeEntry> {
    entries
        .iter()
        .map(|e| crate::types::ResumeEntry {
            offset: 0,
            ..e.clone()
        })
        .collect()
}

/// Classify an anyhow::Error as transport or not, by inspecting the error chain.
pub fn is_transport_error(error: &anyhow::Error) -> bool {
    if let Some(status) = error.downcast_ref::<tonic::Status>() {
        matches!(
            status.code(),
            tonic::Code::Unavailable
                | tonic::Code::Cancelled
                | tonic::Code::Unknown
                | tonic::Code::Internal
        )
    } else if error.downcast_ref::<russh::Error>().is_some() {
        true
    } else {
        let msg = error.to_string().to_ascii_lowercase();
        msg.contains("channel closed")
            || msg.contains("closed unexpectedly")
            || msg.contains("broken pipe")
            || msg.contains("connection reset")
            || msg.contains("send error")
    }
}

/// Classify an anyhow::Error as a resolution error.
pub fn is_resolution_error(error: &anyhow::Error) -> bool {
    let msg = error.to_string().to_ascii_lowercase();
    msg.contains("not found") || msg.contains("no match") || msg.contains("unknown target")
}

// ---------------------------------------------------------------------------
// Gateway factory
// ---------------------------------------------------------------------------

/// Read the SSH config fields from the shared `AppConfig` lock without
/// panicking inside a Tokio worker or silently falling back on transient
/// reload contention.
fn snapshot_ssh_config(config: &RwLock<crate::config::AppConfig>) -> crate::config::SshConfig {
    for _ in 0..32 {
        if let Ok(cfg) = config.try_read() {
            return cfg.ssh.clone();
        }
        std::thread::yield_now();
    }
    tracing::warn!(
        "config lock contended while building gateways; falling back to default SSH pool limits"
    );
    crate::config::SshConfig::default()
}

/// Construct all Gateways from the loaded configuration.
/// Always creates one DirectGateway named "local".
/// Creates one XhodGateway, JumpserverGateway, or DirectGateway per
/// `[[gateways]]` entry. No network connections are established here.
pub fn build_gateways(
    config: Arc<RwLock<crate::config::AppConfig>>,
    server_config_path: &str,
    gateways_config: &[GatewayConfig],
    auth_prompter: Arc<AuthPrompter>,
) -> Vec<(String, Arc<dyn Gateway>)> {
    let mut gateways: Vec<(String, Arc<dyn Gateway>)> = Vec::new();
    let ssh_cfg = snapshot_ssh_config(&config);
    let max_connections_per_address = ssh_cfg.max_connections_per_ip;
    let max_idle_time = ssh_cfg.max_idle_time;
    let keepalive_interval = ssh_cfg.keepalive_interval;

    gateways.push((
        "local".to_string(),
        Arc::new(DirectGateway::new_with_known_hosts(
            "local".to_string(),
            config.clone(),
            server_config_path.to_string(),
            auth_prompter.clone(),
            max_connections_per_address,
            max_idle_time,
            String::new(),
        )),
    ));

    for gc in gateways_config {
        let gateway: Arc<dyn Gateway> = match gc {
            GatewayConfig::Xhod(c) => Arc::new(XhodGateway::new(
                c.name.clone(),
                c.address.clone(),
                c.identity_file.clone(),
                c.known_hosts_path.clone(),
                auth_prompter.clone(),
                max_idle_time,
                keepalive_interval,
                config.clone(),
            )),
            GatewayConfig::Jumpserver(c) => Arc::new(JumpserverGateway::new(
                c.name.clone(),
                config.clone(),
                c.clone(),
                auth_prompter.clone(),
                max_idle_time,
            )),
            GatewayConfig::Direct(c) => Arc::new(DirectGateway::new_configured(
                c.name.clone(),
                config.clone(),
                server_config_path.to_string(),
                auth_prompter.clone(),
                max_connections_per_address,
                max_idle_time,
                c.clone(),
            )),
        };
        gateways.push((gc.name().to_string(), gateway));
    }

    gateways
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_user_message_includes_retry_hint() {
        let error = GatewayError::transport(anyhow::anyhow!("channel closed"));
        assert_eq!(
            error.user_message(),
            "[transport] channel closed; please retry the operation to open a fresh connection"
        );
    }

    #[test]
    fn non_transport_user_message_is_unchanged() {
        let error = GatewayError::execution(anyhow::anyhow!("command failed"));
        assert_eq!(error.user_message(), "[execution] command failed");
    }

    #[test]
    fn trust_endpoint_error_classification_separates_host_key_io_and_transport() {
        assert_eq!(
            classify_trust_endpoint_error(anyhow::anyhow!(
                "host key fingerprint mismatch: expected SHA256:a, offered SHA256:b"
            ))
            .kind,
            ErrorKind::HostKey
        );
        assert_eq!(
            classify_trust_endpoint_error(anyhow::anyhow!(
                "failed to write known_hosts: permission denied"
            ))
            .kind,
            ErrorKind::Execution
        );
        assert_eq!(
            classify_trust_endpoint_error(anyhow::anyhow!(
                "timed out fetching host key from 10.0.0.1:22"
            ))
            .kind,
            ErrorKind::Transport
        );
    }
}
