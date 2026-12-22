// DirectGateway implementation.
//
// Manages direct SSH connections with per-endpoint connection pooling. The
// pooled resource is an authenticated `ssh_transport::SshConnection`: the
// expensive TCP + SSH + auth handshake is performed once and reused, while each
// operation opens a fresh session channel on the handle. This is what makes a
// second `xho exec` to the same host fast.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use async_trait::async_trait;
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use tracing::debug;
use zeroize::Zeroizing;

use crate::config::{
    AppConfig, DirectAuth, DirectGatewayConfig, ServerEntry, TargetOs, default_known_hosts_path,
    list_server_entries, load_server_config, parse_ssh_config, resolve_server_entry,
    resolve_ssh_host,
};
use crate::daemon::connection_manager::{ConnectionStatusSnapshot, ManagedPool, PoolLease};
use crate::daemon::resolver::derive_target_ip;
use crate::daemon::session::TargetSession;
use crate::daemon::session::direct::DirectSshSession;
use crate::daemon::shell::{
    SessionExecSpec, ShellDialect, build_final_command_for_dialect, resolve_shell,
};
use crate::daemon::ssh_transport::{
    SshConnectOptions, SshConnection, authenticate_password_timeout,
    authenticate_publickey_timeout, connect_ssh, open_session_channel_timeout,
};
use crate::protocol::ServerListRow;
use crate::types::ServerListSource;

use super::auth::{AuthPrompter, EndpointTrustRequest, HostKeyRejection, trust_endpoint};
use super::{Capabilities, Gateway, GatewayError, GatewayKind, classify_trust_endpoint_error};

// ---------------------------------------------------------------------------
// Internal types
// ---------------------------------------------------------------------------

/// Resolved authentication credentials with zeroized password storage.
enum ResolvedAuth {
    Key { identity_file: String },
    Password(Zeroizing<String>),
    None,
    ReverseProxy,
}

impl From<DirectAuth> for ResolvedAuth {
    fn from(auth: DirectAuth) -> Self {
        match auth {
            DirectAuth::Key { identity_file } => Self::Key { identity_file },
            DirectAuth::Password { password } => Self::Password(Zeroizing::new(password)),
            DirectAuth::None => Self::None,
            DirectAuth::ReverseProxy => Self::ReverseProxy,
        }
    }
}

/// A resolved target from configured endpoint, server.toml, or `~/.ssh/config`.
struct ResolvedTarget {
    host: String,
    port: u16,
    user: String,
    auth: ResolvedAuth,
    shell: Option<String>,
    defaults_shell: String,
    os: Option<TargetOs>,
    pubkey_accepted_algorithms: Option<String>,
}

/// An authenticated, pooled SSH connection. New session channels are opened on
/// it for each operation; the handshake is paid once and reused.
///
/// Dropping an evicted or discarded handle aborts its underlying cancellable
/// stream so the background `russh` session task and TCP socket close promptly.
pub(crate) struct PooledHandle {
    conn: SshConnection,
}

impl PooledHandle {
    fn is_alive(&self) -> bool {
        !self.conn.is_closed()
    }

    fn remote_is_windows(&self) -> bool {
        self.conn.remote_is_windows()
    }
}

impl Drop for PooledHandle {
    fn drop(&mut self) {
        self.conn.abort_transport();
    }
}

/// Pool identity for a direct SSH transport.
///
/// The auth fingerprint is part of equality/hash so different users or
/// credentials never share a transport by accident. Passwords are hashed with
/// SHA-256 so plaintext secrets are never stored in the pool map key.
#[derive(Clone, Eq, Hash, PartialEq)]
struct DirectPoolKey {
    host: String,
    port: u16,
    user: String,
    auth_kind: &'static str,
    auth_fingerprint: String,
}

impl std::fmt::Debug for DirectPoolKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectPoolKey")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("auth_kind", &self.auth_kind)
            .field("auth_fingerprint", &"<redacted>")
            .finish()
    }
}

impl DirectPoolKey {
    fn from_resolved(resolved: &ResolvedTarget) -> Self {
        let (auth_kind, auth_fingerprint) = match &resolved.auth {
            ResolvedAuth::Key { identity_file } => ("key", format!("key:{identity_file}")),
            ResolvedAuth::Password(password) => {
                let digest = Sha256::digest(password.as_bytes());
                let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
                ("password", format!("password:sha256:{hex}"))
            }
            ResolvedAuth::None => ("none", "none".to_string()),
            ResolvedAuth::ReverseProxy => ("reverse_proxy", "none".to_string()),
        };
        Self {
            host: resolved.host.clone(),
            port: resolved.port,
            user: resolved.user.clone(),
            auth_kind,
            auth_fingerprint,
        }
    }

    fn label(&self) -> String {
        format!(
            "{}@{}:{} ({})",
            self.user, self.host, self.port, self.auth_kind
        )
    }
}

// ---------------------------------------------------------------------------
// DirectGateway
// ---------------------------------------------------------------------------

pub struct DirectGateway {
    gateway_name: String,
    config: Arc<RwLock<AppConfig>>,
    server_config_path: String,
    /// Explicit known_hosts override (from DirectGatewayConfig or constructor).
    /// When `None`, resolves dynamically from `AppConfig::ssh.known_hosts_path`.
    known_hosts_override: Option<String>,
    configured_endpoint: Option<DirectGatewayConfig>,
    #[allow(dead_code)]
    auth_prompter: Arc<AuthPrompter>,
    /// Pool of authenticated SSH handles, keyed by endpoint + user + auth.
    pool: Arc<ManagedPool<DirectPoolKey, PooledHandle>>,
    #[cfg_attr(not(test), allow(dead_code))]
    max_connections_per_address: usize,
}

impl DirectGateway {
    /// Construct a new DirectGateway. No connections are established.
    pub fn new(
        gateway_name: String,
        config: Arc<RwLock<AppConfig>>,
        server_config_path: String,
        auth_prompter: Arc<AuthPrompter>,
        max_connections_per_address: usize,
        max_idle_time: Duration,
    ) -> Self {
        Self::new_with_known_hosts(
            gateway_name,
            config,
            server_config_path,
            auth_prompter,
            max_connections_per_address,
            max_idle_time,
            String::new(),
        )
    }

    /// Construct a direct gateway with an explicit known_hosts file (or empty
    /// string to follow `AppConfig::ssh.known_hosts_path` dynamically).
    pub fn new_with_known_hosts(
        gateway_name: String,
        config: Arc<RwLock<AppConfig>>,
        server_config_path: String,
        auth_prompter: Arc<AuthPrompter>,
        max_connections_per_address: usize,
        max_idle_time: Duration,
        known_hosts_path: String,
    ) -> Self {
        let known_hosts_override =
            (!known_hosts_path.trim().is_empty()).then_some(known_hosts_path);
        Self {
            gateway_name,
            config,
            server_config_path,
            known_hosts_override,
            configured_endpoint: None,
            auth_prompter,
            pool: Arc::new(ManagedPool::new(max_connections_per_address, max_idle_time)),
            max_connections_per_address,
        }
    }

    pub fn new_configured(
        gateway_name: String,
        config: Arc<RwLock<AppConfig>>,
        server_config_path: String,
        auth_prompter: Arc<AuthPrompter>,
        max_connections_per_address: usize,
        max_idle_time: Duration,
        fields: DirectGatewayConfig,
    ) -> Self {
        let known_hosts_path = fields.known_hosts_path.clone();
        let mut gateway = Self::new_with_known_hosts(
            gateway_name,
            config,
            server_config_path,
            auth_prompter,
            max_connections_per_address,
            max_idle_time,
            known_hosts_path,
        );
        gateway.configured_endpoint = Some(fields);
        gateway
    }

    async fn effective_known_hosts_path(&self) -> PathBuf {
        if let Some(path) = &self.known_hosts_override {
            return PathBuf::from(path);
        }
        let configured = self.config.read().await.ssh.known_hosts_path.clone();
        if configured.trim().is_empty() {
            default_known_hosts_path()
        } else {
            PathBuf::from(configured)
        }
    }

    /// Resolve a target string to host, port, user, and auth credentials.
    ///
    /// Configured `[[gateways]] type = "direct"` gateways only serve `_self`
    /// (isolated from the `local` gateway's `server.toml`). The `local` gateway
    /// resolves from `server.toml` first, then falls back to `~/.ssh/config`
    /// for zero-config operation.
    async fn resolve_target(&self, target: &str) -> Result<ResolvedTarget, GatewayError> {
        if let Some(fields) = &self.configured_endpoint {
            if target != "_self" {
                return Err(GatewayError::resolution(anyhow!(
                    "direct gateway '{}' only serves '_self', not '{}'",
                    self.gateway_name,
                    target
                )));
            }
            let fields = fields.clone();
            let app_config = self.config.read().await.clone();
            return tokio::task::spawn_blocking(move || {
                let auth = if let Some(password) = &fields.password {
                    let resolver = app_config.secret_resolver(None);
                    let value = password.resolve(&resolver).map_err(|e| {
                        GatewayError::execution(anyhow!(
                            "failed to resolve direct gateway password: {e}"
                        ))
                    })?;
                    ResolvedAuth::Password(value)
                } else if !fields.identity_file.is_empty() {
                    ResolvedAuth::Key {
                        identity_file: fields.identity_file.clone(),
                    }
                } else {
                    ResolvedAuth::None
                };
                Ok(ResolvedTarget {
                    host: fields.host,
                    port: fields.port,
                    user: fields.user,
                    auth,
                    shell: None,
                    defaults_shell: String::new(),
                    os: None,
                    pubkey_accepted_algorithms: None,
                })
            })
            .await
            .map_err(|e| {
                GatewayError::execution(anyhow!("target resolution task panicked: {e}"))
            })?;
        }

        let server_config_path = PathBuf::from(&self.server_config_path);
        let app_config = self.config.read().await.clone();
        let target_owned = target.to_string();

        tokio::task::spawn_blocking(move || {
            let server_config = load_server_config(&server_config_path).map_err(|e| {
                GatewayError::resolution(anyhow!("failed to load server config: {}", e))
            })?;

            if let Some(server_host_config) = server_config.servers.get(&target_owned) {
                let resolver =
                    app_config.secret_resolver(server_config.defaults.identity_file.as_deref());
                let entry = resolve_server_entry(
                    &target_owned,
                    server_host_config,
                    &server_config.defaults,
                    Some(&resolver),
                )
                .map_err(|e| {
                    GatewayError::resolution(anyhow!(
                        "failed to resolve target '{}': {}",
                        target_owned,
                        e
                    ))
                })?;

                return Ok(ResolvedTarget {
                    host: entry.host,
                    port: entry.port,
                    user: entry.user,
                    auth: entry.auth.into(),
                    shell: server_host_config.shell.clone(),
                    defaults_shell: server_config.defaults.shell,
                    os: server_host_config.effective_os(),
                    pubkey_accepted_algorithms: None,
                });
            }

            // Zero-config fallback: look up target (or its derived IP) in ~/.ssh/config.
            let ssh_config_path = Path::new(&app_config.ssh.ssh_config_path);
            let ssh_entries = parse_ssh_config(ssh_config_path).map_err(|e| {
                GatewayError::resolution(anyhow!("failed to parse SSH config: {}", e))
            })?;
            let derived_ip = derive_target_ip(&target_owned);
            let matched = resolve_ssh_host(&ssh_entries, &target_owned).or_else(|| {
                (derived_ip != target_owned)
                    .then(|| resolve_ssh_host(&ssh_entries, &derived_ip))
                    .flatten()
            });

            if let Some(entry) = matched {
                if entry.proxy_command.is_some() {
                    return Err(GatewayError::unsupported(anyhow!(
                        "ProxyCommand is not supported for direct SSH target '{}'",
                        target_owned
                    )));
                }
                let user = entry.user.ok_or_else(|| {
                    GatewayError::resolution(anyhow!(
                        "SSH config entry '{}' is missing User",
                        target_owned
                    ))
                })?;
                let identity_file = entry
                    .identity_file
                    .or_else(|| server_config.defaults.identity_file.clone())
                    .ok_or_else(|| {
                        GatewayError::resolution(anyhow!(
                            "SSH config entry '{}' is missing IdentityFile",
                            target_owned
                        ))
                    })?;
                return Ok(ResolvedTarget {
                    host: entry.host_name.unwrap_or(target_owned),
                    port: entry.port.unwrap_or(22),
                    user,
                    auth: ResolvedAuth::Key { identity_file },
                    shell: None,
                    defaults_shell: server_config.defaults.shell,
                    os: None,
                    pubkey_accepted_algorithms: entry.pubkey_accepted_algorithms,
                });
            }

            Err(GatewayError::resolution(anyhow!(
                "target '{}' not found",
                target_owned
            )))
        })
        .await
        .map_err(|e| GatewayError::execution(anyhow!("target resolution task panicked: {e}")))?
    }

    fn effective_shell_for_os(
        cli_shell: &str,
        no_shell: bool,
        resolved: &ResolvedTarget,
        effective_os: Option<TargetOs>,
    ) -> String {
        let cli_shell = (!cli_shell.is_empty()).then_some(cli_shell);
        // When the target is Windows (configured or detected from the SSH
        // banner), never apply a global POSIX `[defaults] shell` like `bash`:
        // Windows OpenSSH already invokes its configured DefaultShell. Explicit
        // `--shell` and per-server `shell` still apply as normal.
        let defaults_shell = if effective_os == Some(TargetOs::Windows) {
            ""
        } else {
            &resolved.defaults_shell
        };
        resolve_shell(
            cli_shell,
            no_shell,
            resolved.shell.as_deref(),
            defaults_shell,
        )
        .unwrap_or_default()
    }

    /// Connect and authenticate a fresh `SshConnection` using the unified
    /// `ssh_transport` layer (OS TCP keepalive, cancellable stream, banner
    /// capture, per-phase timeouts).
    async fn connect_authenticated(
        &self,
        resolved: &ResolvedTarget,
        app_config: &AppConfig,
        known_hosts_path: &Path,
    ) -> Result<SshConnection> {
        let opts = SshConnectOptions::from_app_config(
            &resolved.host,
            resolved.port,
            app_config,
            known_hosts_path,
        );
        let mut conn = connect_ssh(&opts).await?;
        let phase_timeout = app_config.ssh.connect_timeout;

        let auth_result = match &resolved.auth {
            ResolvedAuth::Key { identity_file } => {
                authenticate_publickey_timeout(
                    &mut conn,
                    &resolved.user,
                    identity_file,
                    &self.gateway_name,
                    None,
                    resolved.pubkey_accepted_algorithms.as_deref(),
                    None,
                    phase_timeout,
                )
                .await
            }
            ResolvedAuth::Password(password) => {
                authenticate_password_timeout(
                    &mut conn,
                    &resolved.user,
                    password.as_str(),
                    phase_timeout,
                )
                .await
            }
            ResolvedAuth::None | ResolvedAuth::ReverseProxy => {
                Err(anyhow!("direct SSH requires key or password auth"))
            }
        };

        if let Err(err) = auth_result {
            conn.abort_transport();
            return Err(err);
        }
        Ok(conn)
    }

    /// Acquire (or create) a pooled handle lease for the resolved target,
    /// discarding a dead handle and retrying once. `target_hint` is the
    /// user-facing target string used in host-key trust guidance.
    async fn checkout_handle(
        &self,
        resolved: &ResolvedTarget,
        target_hint: &str,
    ) -> Result<PoolLease<DirectPoolKey, PooledHandle>, GatewayError> {
        let key = DirectPoolKey::from_resolved(resolved);
        let known_hosts_path = self.effective_known_hosts_path().await;

        for attempt in 0..=1 {
            let key_for_error = key.clone();
            let app_config = self.config.read().await.clone();
            let connect_timeout = app_config.ssh.connect_timeout;
            let kh_path = known_hosts_path.clone();

            let lease = tokio::time::timeout(
                connect_timeout,
                self.pool.checkout_or_create_with(key.clone(), || async {
                    let conn =
                        self.connect_authenticated(resolved, &app_config, &kh_path)
                            .await
                            .map_err(|e| {
                                if let Some(rejection) = e.downcast_ref::<HostKeyRejection>() {
                                    GatewayError::host_key(anyhow!(rejection.user_message(Some(
                                        &format!("xho host trust {target_hint}")
                                    ))))
                                } else {
                                    GatewayError::transport(anyhow!(
                                        "failed to connect to {}: {}",
                                        key_for_error.label(),
                                        e
                                    ))
                                }
                            })?;
                    Ok::<PooledHandle, GatewayError>(PooledHandle { conn })
                }),
            )
            .await
            .map_err(|_| {
                GatewayError::transport(anyhow!("timed out waiting for direct connection pool"))
            })?;

            let lease = match lease {
                Ok(lease) => lease,
                Err(e) if attempt == 0 && e.kind == super::ErrorKind::Transport => {
                    debug!(gateway = %self.gateway_name, target = %key.label(),
                        "transport error creating direct SSH handle, retrying: {}", e);
                    continue;
                }
                Err(e) => return Err(e),
            };

            if lease.resource().is_alive() {
                return Ok(lease);
            }
            debug!(gateway = %self.gateway_name, target = %key.label(),
                generation = %lease.generation(), "discarding stale direct SSH handle");
            self.pool.discard(lease);
            if attempt == 1 {
                return Err(GatewayError::transport(anyhow!(
                    "direct SSH handle for {} is not alive after refresh",
                    key.label()
                )));
            }
        }
        unreachable!("direct handle checkout loop is bounded")
    }

    /// Open a session channel on a pooled handle and wrap it as a
    /// `DirectSshSession`, also reporting whether the remote SSH banner
    /// identified OpenSSH for Windows.
    async fn open_pooled_session_with_os(
        &self,
        resolved: &ResolvedTarget,
        target_hint: &str,
    ) -> Result<(Box<dyn TargetSession>, bool), GatewayError> {
        let lease = self.checkout_handle(resolved, target_hint).await?;
        let connect_timeout = self.config.read().await.ssh.connect_timeout;
        let channel =
            match open_session_channel_timeout(&lease.resource().conn, connect_timeout).await {
                Ok(channel) => channel,
                Err(e) => {
                    self.pool.discard(lease);
                    return Err(GatewayError::transport(anyhow!(
                        "failed to open direct SSH channel: {}",
                        e
                    )));
                }
            };
        let remote_is_windows = lease.resource().remote_is_windows();
        let exit_codes = lease.resource().conn.exit_codes();
        let pool = self.pool.clone();
        let on_done = Box::new(move || {
            if lease.resource().is_alive() {
                pool.return_healthy(lease);
            } else {
                pool.discard(lease);
            }
        });
        let session =
            Box::new(DirectSshSession::new(channel, exit_codes, on_done)) as Box<dyn TargetSession>;
        Ok((session, remote_is_windows))
    }
}

// ---------------------------------------------------------------------------
// Gateway trait implementation
// ---------------------------------------------------------------------------

#[async_trait]
impl Gateway for DirectGateway {
    fn name(&self) -> &str {
        &self.gateway_name
    }

    fn kind(&self) -> GatewayKind {
        GatewayKind::Direct
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::EXEC | Capabilities::COPY | Capabilities::PROXY | Capabilities::LIST
    }

    async fn open_exec_session(
        &self,
        target: &str,
        argv: &[String],
        shell: &str,
        no_shell: bool,
        shell_command: bool,
        allocate_pty: bool,
    ) -> Result<(Box<dyn TargetSession>, SessionExecSpec), GatewayError> {
        let resolved = self.resolve_target(target).await?;
        let (session, remote_is_windows) =
            self.open_pooled_session_with_os(&resolved, target).await?;
        let effective_os = resolved
            .os
            .or_else(|| remote_is_windows.then_some(TargetOs::Windows));
        let eff_shell = Self::effective_shell_for_os(shell, no_shell, &resolved, effective_os);
        let dialect = ShellDialect::for_target(
            (!eff_shell.is_empty()).then_some(eff_shell.as_str()),
            effective_os,
        );
        let command =
            build_final_command_for_dialect(argv, &eff_shell, shell_command, allocate_pty, dialect);
        Ok((session, SessionExecSpec::Command(command)))
    }

    async fn open_session(&self, target: &str) -> Result<Box<dyn TargetSession>, GatewayError> {
        let resolved = self.resolve_target(target).await?;
        let (session, _) = self.open_pooled_session_with_os(&resolved, target).await?;
        Ok(session)
    }

    async fn list_servers(&self) -> Result<Vec<ServerListRow>, GatewayError> {
        if let Some(fields) = &self.configured_endpoint {
            let auth = if fields.password.is_some() {
                DirectAuth::Password {
                    password: String::new(),
                }
            } else if !fields.identity_file.is_empty() {
                DirectAuth::Key {
                    identity_file: fields.identity_file.clone(),
                }
            } else {
                DirectAuth::None
            };
            return Ok(vec![ServerListRow {
                source: ServerListSource::Gateway(self.gateway_name.clone()),
                server: ServerEntry {
                    alias: "_self".to_string(),
                    host: fields.host.clone(),
                    port: fields.port,
                    user: fields.user.clone(),
                    auth,
                },
            }]);
        }

        let path = PathBuf::from(&self.server_config_path);
        let entries = tokio::task::spawn_blocking(move || list_server_entries(&path))
            .await
            .map_err(|e| GatewayError::execution(anyhow!("list_servers task panicked: {e}")))?
            .map_err(|e| GatewayError::resolution(anyhow!("failed to list servers: {}", e)))?;
        let rows = entries
            .into_iter()
            .map(|server| ServerListRow {
                source: ServerListSource::Local,
                server,
            })
            .collect();
        Ok(rows)
    }

    async fn pool_status(&self) -> Vec<ConnectionStatusSnapshot> {
        self.pool.status_snapshot_with(|key| key.label())
    }

    async fn prune_idle(&self) {
        self.pool.prune_idle_with(|conn| conn.is_alive());
    }

    async fn trust_host_key(
        &self,
        target: &str,
        request: crate::protocol::TrustHostKeyParams,
    ) -> Result<crate::protocol::TrustOutcome, GatewayError> {
        let resolved = self.resolve_target(target).await?;
        let connect_timeout = self.config.read().await.ssh.connect_timeout;
        let known_hosts_path = self.effective_known_hosts_path().await;
        let outcome = trust_endpoint(
            &resolved.host,
            resolved.port,
            &known_hosts_path,
            connect_timeout,
            EndpointTrustRequest {
                fingerprint: request.fingerprint,
                accept_new: request.accept_new,
                replace: request.replace,
            },
        )
        .await
        .map_err(classify_trust_endpoint_error)?;
        let (state, algorithm, fingerprint, known_fingerprint) = outcome.into_parts();
        Ok(crate::protocol::TrustOutcome {
            state,
            host: resolved.host,
            port: resolved.port,
            algorithm,
            fingerprint,
            known_fingerprint,
            known_hosts_path: known_hosts_path.display().to_string(),
        })
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::gateway::ErrorKind;

    fn resolved_with_auth(auth: DirectAuth) -> ResolvedTarget {
        ResolvedTarget {
            host: "127.0.0.1".to_string(),
            port: 22,
            user: "admin".to_string(),
            auth: auth.into(),
            shell: None,
            defaults_shell: String::new(),
            os: None,
            pubkey_accepted_algorithms: None,
        }
    }

    #[test]
    fn effective_shell_uses_cli_server_defaults_precedence_and_bypasses_posix_defaults_on_windows()
    {
        let mut resolved = resolved_with_auth(DirectAuth::Password {
            password: "one".to_string(),
        });
        resolved.shell = Some("zsh".to_string());
        resolved.defaults_shell = "bash".to_string();

        assert_eq!(
            DirectGateway::effective_shell_for_os("", false, &resolved, None),
            "zsh"
        );
        assert_eq!(
            DirectGateway::effective_shell_for_os("fish", false, &resolved, None),
            "fish"
        );
        assert_eq!(
            DirectGateway::effective_shell_for_os("", true, &resolved, None),
            ""
        );

        resolved.shell = None;
        assert_eq!(
            DirectGateway::effective_shell_for_os("", false, &resolved, None),
            "bash"
        );
        // Windows target bypasses global POSIX defaults.shell ("bash"), while
        // still honoring explicit CLI --shell.
        assert_eq!(
            DirectGateway::effective_shell_for_os("", false, &resolved, Some(TargetOs::Windows)),
            ""
        );
        assert_eq!(
            DirectGateway::effective_shell_for_os(
                "pwsh",
                false,
                &resolved,
                Some(TargetOs::Windows)
            ),
            "pwsh"
        );
    }

    #[test]
    fn direct_pool_key_hashes_password_instead_of_storing_plaintext() {
        let secret = "super-secret-password-value";
        let password_key =
            DirectPoolKey::from_resolved(&resolved_with_auth(DirectAuth::Password {
                password: secret.to_string(),
            }));
        let different_password_key =
            DirectPoolKey::from_resolved(&resolved_with_auth(DirectAuth::Password {
                password: "two".to_string(),
            }));
        let key_auth = DirectPoolKey::from_resolved(&resolved_with_auth(DirectAuth::Key {
            identity_file: "~/.ssh/id_rsa".to_string(),
        }));
        let different_user_key = DirectPoolKey::from_resolved(&ResolvedTarget {
            user: "root".to_string(),
            ..resolved_with_auth(DirectAuth::Password {
                password: secret.to_string(),
            })
        });

        assert_ne!(password_key, different_password_key);
        assert_ne!(password_key, key_auth);
        assert_ne!(password_key, different_user_key);
        assert!(
            password_key
                .auth_fingerprint
                .starts_with("password:sha256:"),
            "expected hashed fingerprint, got {}",
            password_key.auth_fingerprint
        );
        assert!(!password_key.auth_fingerprint.contains(secret));
    }

    #[test]
    fn direct_pool_key_label_does_not_expose_auth_secret() {
        let key = DirectPoolKey::from_resolved(&resolved_with_auth(DirectAuth::Password {
            password: "very-secret".to_string(),
        }));
        let label = key.label();

        assert!(label.contains("admin@127.0.0.1:22"));
        assert!(label.contains("password"));
        assert!(!label.contains("very-secret"));
    }

    #[tokio::test]
    async fn configured_direct_gateway_is_isolated_from_local_server_toml() {
        let dir = tempfile::tempdir().unwrap();
        let server_toml = dir.path().join("server.toml");
        std::fs::write(
            &server_toml,
            r#"
[defaults]
identity_file = "/tmp/key"

[servers.local-only]
host = "10.0.0.1"
user = "alice"
"#,
        )
        .unwrap();

        let config = Arc::new(RwLock::new(AppConfig::default()));
        let auth_prompter: Arc<AuthPrompter> = Arc::new(|_| Box::pin(async { Ok(String::new()) }));
        let gw = DirectGateway::new_configured(
            "win-direct".to_string(),
            config,
            server_toml.display().to_string(),
            auth_prompter,
            2,
            Duration::from_secs(60),
            DirectGatewayConfig {
                name: "win-direct".to_string(),
                host: "192.168.5.127".to_string(),
                port: 22,
                user: "grayd".to_string(),
                identity_file: "/tmp/win_key".to_string(),
                password: None,
                known_hosts_path: String::new(),
            },
        );

        // Must reject targets other than "_self" instead of falling through to local server.toml.
        let err = gw
            .resolve_target("local-only")
            .await
            .err()
            .expect("configured direct gateway should reject non-_self target");
        assert_eq!(err.kind, ErrorKind::Resolution);

        // "_self" resolves to the configured endpoint.
        let resolved = gw.resolve_target("_self").await.unwrap();
        assert_eq!(resolved.host, "192.168.5.127");
        assert_eq!(resolved.user, "grayd");

        // list_servers emits only the configured endpoint under Gateway("win-direct").
        let rows = gw.list_servers().await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].source,
            ServerListSource::Gateway("win-direct".to_string())
        );
        assert_eq!(rows[0].server.alias, "_self");
        assert_eq!(rows[0].server.host, "192.168.5.127");
    }

    #[tokio::test]
    async fn local_direct_gateway_falls_back_to_ssh_config() {
        let dir = tempfile::tempdir().unwrap();
        let ssh_cfg = dir.path().join("ssh_config");
        std::fs::write(
            &ssh_cfg,
            "Host win-box\n  HostName 192.168.5.127\n  Port 2222\n  User grayd\n  IdentityFile /tmp/id_ed25519\n",
        )
        .unwrap();

        let mut app_cfg = AppConfig::default();
        app_cfg.ssh.ssh_config_path = ssh_cfg.display().to_string();
        let config = Arc::new(RwLock::new(app_cfg));
        let auth_prompter: Arc<AuthPrompter> = Arc::new(|_| Box::pin(async { Ok(String::new()) }));
        let gw = DirectGateway::new(
            "local".to_string(),
            config,
            dir.path().join("missing_server.toml").display().to_string(),
            auth_prompter,
            2,
            Duration::from_secs(60),
        );

        let resolved = gw.resolve_target("win-box").await.unwrap();
        assert_eq!(resolved.host, "192.168.5.127");
        assert_eq!(resolved.port, 2222);
        assert_eq!(resolved.user, "grayd");
        match resolved.auth {
            ResolvedAuth::Key { identity_file } => assert_eq!(identity_file, "/tmp/id_ed25519"),
            _ => panic!("expected key auth from ssh config"),
        }
    }

    #[tokio::test]
    async fn real_gateway_pool_starts_empty_with_configured_capacity() {
        let config = Arc::new(RwLock::new(AppConfig::default()));
        let auth_prompter: Arc<AuthPrompter> = Arc::new(|_| Box::pin(async { Ok(String::new()) }));
        let gateway = DirectGateway::new(
            "test".to_string(),
            config,
            "/nonexistent/server.toml".to_string(),
            auth_prompter,
            3,
            Duration::from_secs(300),
        );

        assert_eq!(gateway.max_connections_per_address, 3);
        assert!(
            gateway
                .pool
                .status_snapshot_with(|key| key.label())
                .is_empty()
        );
    }
}
