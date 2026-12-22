// XhodGateway implementation.
//
// Forwards operations to a remote xhod daemon over a gRPC channel multiplexed
// on an SSH `xho-rpc` subsystem. The gRPC client is lazily established on first
// use and shared across all concurrent operations (so a second `xho exec`
// through this gateway reuses the channel). On transport errors the client is
// discarded and re-established on the next operation.
//
// Both `open_session` and `open_exec_session` build a `TunneledSession` that
// drives the remote daemon's `OpenSession` RPC while holding the client
// `SingletonLease` and an invalidation callback; the remote xhod recursively
// opens its own `TargetSession` to the end machine, so multi-hop is uniform.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Result, anyhow};
use async_trait::async_trait;
use hyper_util::rt::TokioIo;
use russh::ChannelStream;
use russh::client;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;
use tracing::{debug, info};
use zeroize::Zeroizing;

use crate::config::AppConfig;
use crate::daemon::connection_manager::{ManagedSingleton, SingletonLease};
use crate::daemon::rpc::prefix_source;
use crate::daemon::session::TargetSession;
use crate::daemon::session::tunnel::TunneledSession;
use crate::daemon::ssh_server::remote_subsystem_name;
use crate::daemon::ssh_transport::{
    SshConnectOptions, authenticate_password_timeout, authenticate_publickey_timeout, connect_ssh,
    open_session_channel_timeout, request_subsystem_timeout,
};
use crate::protocol::{self, ServerListRow, rpc};
use crate::types::ServerListSource;

use super::auth::{
    AuthPrompter, EndpointTrustRequest, HostKeyRejection, SharedHostKeyRejection,
    new_shared_rejection, normalize_paths, parse_remote_target, trust_endpoint,
};
use super::{
    Capabilities, ErrorKind, Gateway, GatewayError, GatewayKind, classify_trust_endpoint_error,
};

type XhoRpcClient = rpc::xho_rpc_client::XhoRpcClient<Channel>;
type XhoRpcStream = TokioIo<SshRpcStream>;

/// Wraps the SSH `xho-rpc` channel stream together with the underlying SSH
/// transport's cancellation token. When tonic closes or drops the HTTP/2
/// transport (e.g. on reconnect, invalidation, or idle prune), dropping this
/// wrapper immediately cancels the SSH transport so no background `russh` task
/// or TCP socket leaks.
struct SshRpcStream {
    stream: ChannelStream<client::Msg>,
    cancel: CancellationToken,
}

impl Drop for SshRpcStream {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl AsyncRead for SshRpcStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for SshRpcStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[derive(Clone)]
struct XhodConnectorConfig {
    gateway_name: String,
    address: String,
    identity_file: String,
    known_hosts_path: String,
    auth_prompter: Arc<AuthPrompter>,
    /// Shared daemon config read fresh on every connect/reconnect so SIGHUP
    /// updates to host-key policy, timeouts, and keepalive take effect immediately.
    config: Arc<RwLock<AppConfig>>,
    rejection: SharedHostKeyRejection,
}

// ---------------------------------------------------------------------------
// XhodGateway
// ---------------------------------------------------------------------------

pub struct XhodGateway {
    gateway_name: String,
    address: String,
    identity_file: String,
    known_hosts_path: String,
    auth_prompter: Arc<AuthPrompter>,
    max_idle_time: Duration,
    #[allow(dead_code)]
    keepalive_interval: Duration,
    /// Shared daemon configuration, read per connection attempt so reloads
    /// apply to subsequent connects and tonic reconnects.
    config: Arc<RwLock<AppConfig>>,
    /// Single shared gRPC client (lazily connected).
    client: Arc<ManagedSingleton<XhoRpcClient>>,
}

impl XhodGateway {
    /// Construct a new XhodGateway. No connections are established.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        gateway_name: String,
        address: String,
        identity_file: String,
        known_hosts_path: String,
        auth_prompter: Arc<AuthPrompter>,
        max_idle_time: Duration,
        keepalive_interval: Duration,
        config: Arc<RwLock<AppConfig>>,
    ) -> Self {
        Self {
            gateway_name,
            address,
            identity_file,
            known_hosts_path,
            auth_prompter,
            max_idle_time,
            keepalive_interval,
            config,
            client: Arc::new(ManagedSingleton::new()),
        }
    }

    async fn ensure_client(&self) -> Result<SingletonLease<XhoRpcClient>, GatewayError> {
        for attempt in 0..=1 {
            let result = self
                .client
                .checkout_or_insert_with(|| async { self.connect_client().await })
                .await;
            match result {
                Ok(lease) => return Ok(lease),
                Err(e) if attempt == 0 && matches!(e.kind, ErrorKind::Transport) => {
                    debug!(gateway = %self.gateway_name,
                        "transport error creating xhod client, retrying: {}", e);
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!("xhod client checkout loop is bounded")
    }

    fn make_invalidate_hook(&self, generation: u64) -> Box<dyn FnOnce() + Send> {
        let client = self.client.clone();
        let gateway_name = self.gateway_name.clone();
        Box::new(move || {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    if client.invalidate_generation(generation).await {
                        debug!(
                            gateway = %gateway_name,
                            generation = %generation,
                            "discarded xhod gRPC client after session transport error"
                        );
                    }
                });
            }
        })
    }

    fn connector_config(&self) -> XhodConnectorConfig {
        XhodConnectorConfig {
            gateway_name: self.gateway_name.clone(),
            address: self.address.clone(),
            identity_file: self.identity_file.clone(),
            known_hosts_path: self.known_hosts_path.clone(),
            auth_prompter: self.auth_prompter.clone(),
            config: self.config.clone(),
            rejection: new_shared_rejection(),
        }
    }

    /// Create a tonic gRPC client. The connector opens a fresh SSH `xho-rpc`
    /// subsystem every time tonic needs a new underlying transport, reading the
    /// latest `AppConfig` on each attempt.
    async fn connect_client(&self) -> Result<XhoRpcClient, GatewayError> {
        let connector_config = Arc::new(self.connector_config());
        let keepalive_interval = self.config.read().await.ssh.keepalive_interval;
        let rejection = connector_config.rejection.clone();

        // Each SSH phase inside `open_rpc_stream` is bounded by
        // `AppConfig::ssh.connect_timeout`; avoid putting a short global
        // wrapper timeout here that would abort interactive password prompts.
        let endpoint = Endpoint::from_static("http://[::]:50051")
            // h2-level liveness: without this, a silently dead SSH transport
            // leaves in-flight OpenSession streams parked forever (the user's
            // terminal freezes instead of erroring) because nothing below h2
            // notices the death until russh's slow keepalives fire.
            .http2_keep_alive_interval(keepalive_interval)
            .keep_alive_while_idle(true)
            .keep_alive_timeout(keepalive_interval * 2);
        let tonic_channel: Channel = endpoint
            .connect_with_connector(service_fn(move |_: Uri| {
                let connector_config = connector_config.clone();
                async move { Self::open_rpc_stream(connector_config).await }
            }))
            .await
            .map_err(|e| {
                match rejection
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take()
                {
                    Some(rejection) => GatewayError::host_key(anyhow!(
                        rejection
                            .user_message(Some(&format!("xho host trust {}", self.gateway_name)))
                    )),
                    None => GatewayError::transport(anyhow!(
                        "failed to establish gRPC channel over SSH for {}: {}",
                        self.gateway_name,
                        e
                    )),
                }
            })?;

        info!(gateway = %self.gateway_name, "gRPC-over-SSH channel established");
        Ok(rpc::xho_rpc_client::XhoRpcClient::new(tonic_channel))
    }

    async fn open_rpc_stream(config: Arc<XhodConnectorConfig>) -> io::Result<XhoRpcStream> {
        Self::open_rpc_stream_inner(config)
            .await
            .map(TokioIo::new)
            .map_err(io::Error::other)
    }

    async fn open_rpc_stream_inner(config: Arc<XhodConnectorConfig>) -> Result<SshRpcStream> {
        let target = parse_remote_target(&config.address)
            .map_err(|e| anyhow!("failed to parse xhod address {:?}: {}", config.address, e))?;

        let app_config = config.config.read().await.clone();
        let phase_timeout = app_config.ssh.connect_timeout;

        let id_opt = (!config.identity_file.is_empty()).then_some(config.identity_file.as_str());
        let kh_opt = (!config.known_hosts_path.is_empty())
            .then_some(config.known_hosts_path.as_str())
            .or_else(|| {
                (!app_config.ssh.known_hosts_path.is_empty())
                    .then_some(app_config.ssh.known_hosts_path.as_str())
            });
        let (identity_file, known_hosts_path) = normalize_paths(id_opt, kh_opt).map_err(|e| {
            anyhow!(
                "failed to normalize paths for {}: {}",
                config.gateway_name,
                e
            )
        })?;

        info!(
            gateway = %config.gateway_name,
            host = %target.host,
            port = %target.port,
            user = %target.user,
            "opening xho-rpc subsystem"
        );

        let opts = SshConnectOptions::from_app_config(
            &target.host,
            target.port,
            &app_config,
            &known_hosts_path,
        );
        let mut conn = match connect_ssh(&opts).await {
            Ok(conn) => conn,
            Err(err) => {
                if let Some(rej) = err.downcast_ref::<HostKeyRejection>() {
                    *config
                        .rejection
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(rej.clone());
                    return Err(anyhow!(
                        "SSH connection to {}:{} refused",
                        target.host,
                        target.port
                    ));
                }
                return Err(anyhow!(
                    "SSH connection to {}:{} failed: {}",
                    target.host,
                    target.port,
                    err
                ));
            }
        };

        let pubkey_result = authenticate_publickey_timeout(
            &mut conn,
            &target.user,
            &identity_file,
            &config.gateway_name,
            None,
            None,
            None,
            phase_timeout,
        )
        .await;
        if let Err(e) = pubkey_result {
            debug!(
                gateway = %config.gateway_name,
                "publickey auth failed, trying password via AuthPrompter: {}",
                e
            );
            let password = match (config.auth_prompter)(super::auth::AuthPrompt {
                gateway_name: config.gateway_name.clone(),
                message: format!(
                    "Password for {}@{}:{}",
                    target.user, target.host, target.port
                ),
                secret: true,
            })
            .await
            {
                Ok(pw) => Zeroizing::new(pw),
                Err(prompt_err) => {
                    conn.abort_transport();
                    return Err(anyhow!(
                        "AuthPrompter failed for {}@{}:{}: {}",
                        target.user,
                        target.host,
                        target.port,
                        prompt_err
                    ));
                }
            };

            if let Err(pw_err) = authenticate_password_timeout(
                &mut conn,
                &target.user,
                password.as_str(),
                phase_timeout,
            )
            .await
            {
                conn.abort_transport();
                return Err(anyhow!(
                    "password auth failed for {}@{}:{}: {}",
                    target.user,
                    target.host,
                    target.port,
                    pw_err
                ));
            }
        }

        let mut ssh_channel = match open_session_channel_timeout(&conn, phase_timeout).await {
            Ok(ch) => ch,
            Err(e) => {
                conn.abort_transport();
                return Err(anyhow!(
                    "failed to open session channel on {}:{}: {}",
                    target.host,
                    target.port,
                    e
                ));
            }
        };
        if let Err(e) =
            request_subsystem_timeout(&mut ssh_channel, remote_subsystem_name(), phase_timeout)
                .await
        {
            conn.abort_transport();
            return Err(anyhow!(
                "failed to start xho-rpc subsystem on {}:{}: {}",
                target.host,
                target.port,
                e
            ));
        }

        let cancel = conn.cancel_token();
        Ok(SshRpcStream {
            stream: ssh_channel.into_stream(),
            cancel,
        })
    }

    async fn invalidate_client(&self, generation: u64) {
        if self.client.invalidate_generation(generation).await {
            debug!(gateway = %self.gateway_name, generation = %generation,
                "discarded xhod gRPC client, will reconnect on next use");
        }
    }

    async fn list_servers_with_client(
        &self,
        mut client: XhoRpcClient,
    ) -> Result<Vec<ServerListRow>, GatewayError> {
        // Always mark outgoing cross-daemon list_servers RPCs with
        // xho-no-recurse so downstream daemons suppress their own forward
        // XhodGateways and cannot loop back into us via reverse proxies.
        let mut request = tonic::Request::new(rpc::ServerListRequest { refresh: false });
        request
            .metadata_mut()
            .insert("xho-no-recurse", "true".parse().unwrap());

        let response = client
            .list_servers(request)
            .await
            .map_err(|e| GatewayError::transport(anyhow!("list_servers RPC failed: {}", e)))?
            .into_inner();

        if let Some(ref merged) = response.merged
            && !merged.rows.is_empty()
        {
            let rows = merged
                .rows
                .iter()
                .filter_map(|rpc_row| {
                    let server = protocol::server_entry_from_rpc(rpc_row.server.clone()?);
                    let source = prefix_source(&self.gateway_name, &rpc_row.source);
                    Some(ServerListRow { source, server })
                })
                .collect();
            return Ok(rows);
        }

        let rows = response
            .servers
            .into_iter()
            .map(|s| {
                let server = protocol::server_entry_from_rpc(s);
                ServerListRow {
                    source: ServerListSource::Gateway(self.gateway_name.clone()),
                    server,
                }
            })
            .collect();
        Ok(rows)
    }
}

fn classify_remote_trust_status(status: tonic::Status) -> (GatewayError, bool) {
    match status.code() {
        tonic::Code::Unimplemented => (
            GatewayError::unsupported(anyhow!(
                "remote xhod does not support host-key trust; upgrade it"
            )),
            false,
        ),
        tonic::Code::NotFound => (
            GatewayError::resolution(anyhow!("trust_host_key RPC failed: {}", status)),
            false,
        ),
        tonic::Code::PermissionDenied | tonic::Code::FailedPrecondition => (
            GatewayError::host_key(anyhow!("trust_host_key RPC failed: {}", status)),
            false,
        ),
        tonic::Code::InvalidArgument => (
            GatewayError::execution(anyhow!("trust_host_key RPC failed: {}", status)),
            false,
        ),
        tonic::Code::Unavailable
        | tonic::Code::Cancelled
        | tonic::Code::Unknown
        | tonic::Code::Internal
        | tonic::Code::DeadlineExceeded => (
            GatewayError::transport(anyhow!("trust_host_key RPC failed: {}", status)),
            true,
        ),
        _ => (
            GatewayError::execution(anyhow!("trust_host_key RPC failed: {}", status)),
            false,
        ),
    }
}

// ---------------------------------------------------------------------------
// Gateway trait implementation
// ---------------------------------------------------------------------------

#[async_trait]
impl Gateway for XhodGateway {
    fn name(&self) -> &str {
        &self.gateway_name
    }

    fn kind(&self) -> GatewayKind {
        GatewayKind::Xhod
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
    ) -> Result<
        (
            Box<dyn TargetSession>,
            crate::daemon::shell::SessionExecSpec,
        ),
        GatewayError,
    > {
        // The remote xhod builds the final command for its own end target via
        // the OpenSession tunnel, so we forward raw argv + shell_command +
        // allocate_pty and let the next hop resolve the shell.
        let lease = self.ensure_client().await?;
        let client = (*lease.resource()).clone();
        let on_transport_error = self.make_invalidate_hook(lease.generation());
        let command =
            crate::daemon::shell::build_final_command(argv, "", shell_command, allocate_pty);
        let session = Box::new(TunneledSession::new_with_exec_and_hooks(
            client,
            target.to_string(),
            argv.to_vec(),
            shell.to_string(),
            no_shell,
            shell_command,
            allocate_pty,
            Some(Box::new(lease) as Box<dyn Send>),
            Some(on_transport_error),
        )) as Box<dyn TargetSession>;
        Ok((
            session,
            crate::daemon::shell::SessionExecSpec::Command(command),
        ))
    }

    async fn open_session(&self, target: &str) -> Result<Box<dyn TargetSession>, GatewayError> {
        let lease = self.ensure_client().await?;
        let client = (*lease.resource()).clone();
        let on_transport_error = self.make_invalidate_hook(lease.generation());
        Ok(Box::new(TunneledSession::new_with_hooks(
            client,
            target.to_string(),
            Some(Box::new(lease) as Box<dyn Send>),
            Some(on_transport_error),
        )) as Box<dyn TargetSession>)
    }

    fn host_key_trust_targets(
        &self,
        end_target: &str,
        input_target: &str,
    ) -> Vec<(String, String)> {
        let mut targets = vec![("_self".to_string(), self.gateway_name.clone())];
        if end_target != "_self" {
            targets.push((end_target.to_string(), input_target.to_string()));
        }
        targets
    }

    async fn list_servers(&self) -> Result<Vec<ServerListRow>, GatewayError> {
        self.list_servers_with_options(super::ListServersOptions::default())
            .await
    }

    async fn list_servers_with_options(
        &self,
        options: super::ListServersOptions,
    ) -> Result<Vec<ServerListRow>, GatewayError> {
        // When the incoming ListServers call already crossed another xhod
        // hop, do not forward to another xhod — otherwise a daemon paired with
        // a reverse proxy bounces list_servers back and forth until timeout.
        if options.no_recurse {
            return Ok(Vec::new());
        }

        let lease = self.ensure_client().await?;
        let client = (*lease.resource()).clone();

        match self.list_servers_with_client(client).await {
            Ok(rows) => Ok(rows),
            Err(e) if matches!(e.kind, ErrorKind::Transport) => {
                debug!(gateway = %self.gateway_name,
                    "transport error on list_servers, retrying: {}", e);
                self.invalidate_client(lease.generation()).await;

                let new_lease = self.ensure_client().await?;
                let new_client = (*new_lease.resource()).clone();
                match self.list_servers_with_client(new_client).await {
                    Ok(rows) => Ok(rows),
                    Err(e) => {
                        if matches!(e.kind, ErrorKind::Transport) {
                            self.invalidate_client(new_lease.generation()).await;
                        }
                        Err(e)
                    }
                }
            }
            Err(e) => Err(e),
        }
    }

    async fn pool_status(
        &self,
    ) -> Vec<crate::daemon::connection_manager::ConnectionStatusSnapshot> {
        vec![self.client.status_snapshot(self.gateway_name.clone()).await]
    }

    async fn prune_idle(&self) {
        let _ = self.client.prune_idle(self.max_idle_time).await;
    }

    async fn trust_host_key(
        &self,
        target: &str,
        request: crate::protocol::TrustHostKeyParams,
    ) -> Result<crate::protocol::TrustOutcome, GatewayError> {
        if target == "_self" {
            // Trust the remote daemon's own SSH endpoint in this gateway's
            // known_hosts file — the key this gateway verifies at handshake.
            let target_addr = parse_remote_target(&self.address).map_err(|e| {
                GatewayError::resolution(anyhow!(
                    "failed to parse xhod address {:?}: {}",
                    self.address,
                    e
                ))
            })?;
            let app_config = self.config.read().await.clone();
            let id_opt = (!self.identity_file.is_empty()).then_some(self.identity_file.as_str());
            let kh_opt = (!self.known_hosts_path.is_empty())
                .then_some(self.known_hosts_path.as_str())
                .or_else(|| {
                    (!app_config.ssh.known_hosts_path.is_empty())
                        .then_some(app_config.ssh.known_hosts_path.as_str())
                });
            let (_identity_file, known_hosts_path) =
                normalize_paths(id_opt, kh_opt).map_err(|e| {
                    GatewayError::resolution(anyhow!(
                        "failed to normalize paths for {}: {}",
                        self.gateway_name,
                        e
                    ))
                })?;
            let outcome = trust_endpoint(
                &target_addr.host,
                target_addr.port,
                std::path::Path::new(&known_hosts_path),
                app_config.ssh.connect_timeout,
                EndpointTrustRequest {
                    fingerprint: request.fingerprint,
                    accept_new: request.accept_new,
                    replace: request.replace,
                },
            )
            .await
            .map_err(classify_trust_endpoint_error)?;
            let (state, algorithm, fingerprint, known_fingerprint) = outcome.into_parts();
            return Ok(crate::protocol::TrustOutcome {
                state,
                host: target_addr.host,
                port: target_addr.port,
                algorithm,
                fingerprint,
                known_fingerprint,
                known_hosts_path,
            });
        }

        // Forward to the remote daemon so trust is written where the outbound
        // SSH connection to the end target is actually opened. Hold the lease
        // across the call and invalidate on transport failure.
        let lease = self.ensure_client().await?;
        let mut client = (*lease.resource()).clone();
        let response = match client
            .trust_host_key(rpc::TrustHostKeyRequest {
                target: target.to_string(),
                fingerprint: request.fingerprint.unwrap_or_default(),
                accept_new: request.accept_new,
                replace: request.replace,
            })
            .await
        {
            Ok(resp) => resp.into_inner(),
            Err(status) => {
                let (err, should_invalidate) = classify_remote_trust_status(status);
                if should_invalidate {
                    self.invalidate_client(lease.generation()).await;
                }
                return Err(err);
            }
        };
        Ok(protocol::trust_outcome_from_rpc(response))
    }
}

#[cfg(test)]
impl XhodGateway {
    /// Construct an `XhodGateway` pre-populated with an in-process gRPC client
    /// so tests can exercise forwarding and loop-suppression without SSH.
    pub(crate) async fn new_with_test_client(gateway_name: String, client: XhoRpcClient) -> Self {
        let gateway = Self::new(
            gateway_name,
            "xho@127.0.0.1:0".to_string(),
            String::new(),
            String::new(),
            Arc::new(|_| Box::pin(async { Err(anyhow!("unexpected auth prompt in test")) })),
            Duration::from_secs(60),
            Duration::from_secs(30),
            Arc::new(RwLock::new(crate::config::AppConfig::default())),
        );
        let _ = gateway
            .client
            .checkout_or_insert_with(|| async { Ok::<_, GatewayError>(client) })
            .await;
        gateway
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::gateway::ListServersOptions;

    #[tokio::test]
    async fn list_servers_no_recurse_short_circuits_without_connecting() {
        let gateway = XhodGateway::new(
            "remote-hub".to_string(),
            "xho@192.0.2.1:12222".to_string(),
            String::new(),
            String::new(),
            Arc::new(|_| Box::pin(async { panic!("should not prompt when no_recurse is set") })),
            Duration::from_secs(60),
            Duration::from_secs(30),
            Arc::new(RwLock::new(crate::config::AppConfig::default())),
        );

        let rows = gateway
            .list_servers_with_options(ListServersOptions { no_recurse: true })
            .await
            .expect("no_recurse list_servers should succeed with empty result");

        assert!(rows.is_empty());
        assert_eq!(gateway.client.current_generation().await, None);
    }

    #[test]
    fn remote_trust_status_classification_separates_resolution_host_key_and_transport() {
        let (err, inv) = classify_remote_trust_status(tonic::Status::not_found("no such host"));
        assert_eq!(err.kind, ErrorKind::Resolution);
        assert!(!inv);

        let (err, inv) =
            classify_remote_trust_status(tonic::Status::permission_denied("fingerprint mismatch"));
        assert_eq!(err.kind, ErrorKind::HostKey);
        assert!(!inv);

        let (err, inv) = classify_remote_trust_status(tonic::Status::invalid_argument("bad arg"));
        assert_eq!(err.kind, ErrorKind::Execution);
        assert!(!inv);

        let (err, inv) = classify_remote_trust_status(tonic::Status::unimplemented("old xhod"));
        assert_eq!(err.kind, ErrorKind::Unsupported);
        assert!(!inv);

        let (err, inv) = classify_remote_trust_status(tonic::Status::unavailable("broken pipe"));
        assert_eq!(err.kind, ErrorKind::Transport);
        assert!(inv);
    }
}
