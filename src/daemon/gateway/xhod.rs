// XhodGateway implementation.
//
// Forwards operations to a remote xhod daemon over a gRPC channel multiplexed
// on an SSH `xho-rpc` subsystem. The gRPC client is lazily established on first
// use and shared across all concurrent operations (so a second `xho exec`
// through this gateway reuses the channel). On transport errors the client is
// discarded and re-established on the next operation.
//
// Both `open_session` and `open_exec_session` build a `TunneledSession` that
// drives the remote daemon's `OpenSession` RPC; the remote xhod recursively
// opens its own `TargetSession` to the end machine, so multi-hop is uniform.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use async_trait::async_trait;
use hyper_util::rt::TokioIo;
use russh::ChannelStream;
use russh::client;
use russh::keys::{PrivateKeyWithHashAlg, load_secret_key};
use tokio::sync::RwLock;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;
use tracing::{debug, info};

use crate::config::{AppConfig, HostKeyPolicy};
use crate::daemon::connection_manager::{ManagedSingleton, SingletonLease};
use crate::daemon::rpc::prefix_source;
use crate::daemon::session::TargetSession;
use crate::daemon::session::tunnel::TunneledSession;
use crate::daemon::ssh_server::remote_subsystem_name;
use crate::protocol::{self, ServerListRow, rpc};
use crate::types::ServerListSource;

use super::auth::{
    AuthPrompter, ClientHandler, EndpointTrustRequest, SharedHostKeyRejection,
    new_shared_rejection, normalize_paths, parse_remote_target, trust_endpoint,
};
use super::{Capabilities, ErrorKind, Gateway, GatewayError, GatewayKind};

type XhoRpcClient = rpc::xho_rpc_client::XhoRpcClient<Channel>;
type XhoRpcStream = TokioIo<ChannelStream<client::Msg>>;

#[derive(Clone)]
struct XhodConnectorConfig {
    gateway_name: String,
    address: String,
    identity_file: String,
    known_hosts_path: String,
    host_key_policy: HostKeyPolicy,
    auth_prompter: Arc<AuthPrompter>,
    keepalive_interval: Duration,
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
    keepalive_interval: Duration,
    /// Shared daemon configuration, read per connection attempt so the
    /// host-key policy follows config reloads.
    config: Arc<RwLock<AppConfig>>,
    /// Single shared gRPC client (lazily connected).
    client: ManagedSingleton<XhoRpcClient>,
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
            client: ManagedSingleton::new(),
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

    /// Get a cloned gRPC client, used to construct a `TunneledSession`.
    async fn client(&self) -> Result<XhoRpcClient, GatewayError> {
        let lease = self.ensure_client().await?;
        Ok((*lease.resource()).clone())
    }

    async fn connector_config(&self) -> XhodConnectorConfig {
        let host_key_policy = self.config.read().await.ssh.host_key_policy;
        XhodConnectorConfig {
            gateway_name: self.gateway_name.clone(),
            address: self.address.clone(),
            identity_file: self.identity_file.clone(),
            known_hosts_path: self.known_hosts_path.clone(),
            host_key_policy,
            auth_prompter: self.auth_prompter.clone(),
            keepalive_interval: self.keepalive_interval,
            rejection: new_shared_rejection(),
        }
    }

    /// Create a tonic gRPC client. The connector opens a fresh SSH `xho-rpc`
    /// subsystem every time tonic needs a new underlying transport.
    async fn connect_client(&self) -> Result<XhoRpcClient, GatewayError> {
        let connector_config = Arc::new(self.connector_config().await);
        let keepalive_interval = connector_config.keepalive_interval;
        let rejection = connector_config.rejection.clone();

        let endpoint = Endpoint::from_static("http://[::]:50051")
            // h2-level liveness: without this, a silently dead SSH transport
            // leaves in-flight OpenSession streams parked forever (the user's
            // terminal freezes instead of erroring) because nothing below h2
            // notices the death until russh's slow keepalives fire.
            .http2_keep_alive_interval(keepalive_interval)
            .keep_alive_while_idle(true)
            .keep_alive_timeout(keepalive_interval * 2)
            .connect_timeout(std::time::Duration::from_secs(10));
        let tonic_channel: Channel = endpoint
            .connect_with_connector(service_fn(move |_: Uri| {
                let connector_config = connector_config.clone();
                async move { Self::open_rpc_stream(connector_config).await }
            }))
            .await
            .map_err(
                |e| match rejection.lock().expect("host key mutex poisoned").take() {
                    Some(rejection) => GatewayError::host_key(anyhow!(
                        rejection
                            .user_message(Some(&format!("xho host trust {}", self.gateway_name)))
                    )),
                    None => GatewayError::transport(anyhow!(
                        "failed to establish gRPC channel over SSH for {}: {}",
                        self.gateway_name,
                        e
                    )),
                },
            )?;

        info!(gateway = %self.gateway_name, "gRPC-over-SSH channel established");
        Ok(rpc::xho_rpc_client::XhoRpcClient::new(tonic_channel))
    }

    async fn open_rpc_stream(config: Arc<XhodConnectorConfig>) -> std::io::Result<XhoRpcStream> {
        // Bound the whole connect/auth/subsystem sequence: a half-dead
        // network otherwise parks the connector indefinitely.
        let timeout = std::time::Duration::from_secs(10);
        tokio::time::timeout(timeout, Self::open_rpc_stream_inner(config))
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "xho-rpc stream setup timed out",
                )
            })?
            .map(TokioIo::new)
            .map_err(std::io::Error::other)
    }

    async fn open_rpc_stream_inner(
        config: Arc<XhodConnectorConfig>,
    ) -> Result<ChannelStream<client::Msg>> {
        let target = parse_remote_target(&config.address)
            .map_err(|e| anyhow!("failed to parse xhod address {:?}: {}", config.address, e))?;

        let id_opt = (!config.identity_file.is_empty()).then_some(config.identity_file.as_str());
        let kh_opt =
            (!config.known_hosts_path.is_empty()).then_some(config.known_hosts_path.as_str());
        let (identity_file, _known_hosts_path) = normalize_paths(id_opt, kh_opt).map_err(|e| {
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

        let client_config = client::Config {
            // Keep the gRPC-over-SSH tunnel alive through long idle periods
            // (e.g. an interactive `xho exec -it` shell sitting at a prompt)
            // so neither an intermediate NAT nor a server-side idle timer
            // drops the connection and surfaces a BrokenPipe on the next
            // keystroke. Mirrors the direct/gateway client path.
            keepalive_interval: Some(config.keepalive_interval),
            ..Default::default()
        };
        let mut handle = client::connect(
            Arc::new(client_config),
            (target.host.as_str(), target.port),
            ClientHandler::with_policy(
                &target.host,
                target.port,
                &_known_hosts_path,
                config.host_key_policy,
                config.rejection.clone(),
            ),
        )
        .await
        .map_err(|e| {
            if config
                .rejection
                .lock()
                .expect("host key mutex poisoned")
                .is_some()
            {
                // The typed rejection is surfaced by connect_client via the
                // shared slot; keep this layer's message lean.
                anyhow!("SSH connection to {}:{} refused", target.host, target.port)
            } else {
                anyhow!(
                    "SSH connection to {}:{} failed: {}",
                    target.host,
                    target.port,
                    e
                )
            }
        })?;

        let auth_result = Self::authenticate_ssh(&mut handle, &target.user, &identity_file).await;
        if let Err(e) = auth_result {
            debug!(gateway = %config.gateway_name,
                "publickey auth failed, trying password via AuthPrompter: {}", e);
            let password = (config.auth_prompter)(super::auth::AuthPrompt {
                gateway_name: config.gateway_name.clone(),
                message: format!(
                    "Password for {}@{}:{}",
                    target.user, target.host, target.port
                ),
                secret: true,
            })
            .await
            .map_err(|e| {
                anyhow!(
                    "AuthPrompter failed for {}@{}:{}: {}",
                    target.user,
                    target.host,
                    target.port,
                    e
                )
            })?;

            super::auth::authenticate_with_password(&mut handle, &target.user, &password)
                .await
                .map_err(|e| {
                    anyhow!(
                        "password auth failed for {}@{}:{}: {}",
                        target.user,
                        target.host,
                        target.port,
                        e
                    )
                })?;
        }

        let ssh_channel = handle.channel_open_session().await.map_err(|e| {
            anyhow!(
                "failed to open session channel on {}:{}: {}",
                target.host,
                target.port,
                e
            )
        })?;
        ssh_channel
            .request_subsystem(true, remote_subsystem_name())
            .await
            .map_err(|e| {
                anyhow!(
                    "failed to start xho-rpc subsystem on {}:{}: {}",
                    target.host,
                    target.port,
                    e
                )
            })?;

        Ok(ssh_channel.into_stream())
    }

    async fn authenticate_ssh(
        handle: &mut client::Handle<ClientHandler>,
        user: &str,
        identity_file: &str,
    ) -> Result<()> {
        let key = load_secret_key(identity_file, None)
            .map_err(|e| anyhow!("failed to load key {}: {}", identity_file, e))?;
        let hash_alg = handle.best_supported_rsa_hash().await?.flatten();
        let auth = handle
            .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg))
            .await?;
        if auth.success() {
            Ok(())
        } else {
            Err(anyhow!(
                "publickey authentication failed for {} using {}",
                user,
                identity_file
            ))
        }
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
        let mut request = tonic::Request::new(rpc::ServerListRequest {});
        request
            .metadata_mut()
            .insert("xho-no-recurse", "true".parse().unwrap());

        let response = client
            .list_servers(request)
            .await
            .map_err(|e| GatewayError::transport(anyhow!("list_servers RPC failed: {}", e)))?
            .into_inner();

        if let Some(ref merged) = response.merged {
            if !merged.rows.is_empty() {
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
        let client = self.client().await?;
        let command =
            crate::daemon::shell::build_final_command(argv, "", shell_command, allocate_pty);
        let session = Box::new(TunneledSession::new_with_exec(
            client,
            target.to_string(),
            argv.to_vec(),
            shell.to_string(),
            no_shell,
            shell_command,
            allocate_pty,
        )) as Box<dyn TargetSession>;
        Ok((
            session,
            crate::daemon::shell::SessionExecSpec::Command(command),
        ))
    }

    async fn open_session(&self, target: &str) -> Result<Box<dyn TargetSession>, GatewayError> {
        let client = self.client().await?;
        Ok(Box::new(TunneledSession::new(client, target.to_string())) as Box<dyn TargetSession>)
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
            let id_opt = (!self.identity_file.is_empty()).then_some(self.identity_file.as_str());
            let kh_opt =
                (!self.known_hosts_path.is_empty()).then_some(self.known_hosts_path.as_str());
            let (_identity_file, known_hosts_path) =
                normalize_paths(id_opt, kh_opt).map_err(|e| {
                    GatewayError::resolution(anyhow!(
                        "failed to normalize paths for {}: {}",
                        self.gateway_name,
                        e
                    ))
                })?;
            let connect_timeout = self.config.read().await.ssh.connect_timeout;
            let outcome = trust_endpoint(
                &target_addr.host,
                target_addr.port,
                std::path::Path::new(&known_hosts_path),
                connect_timeout,
                EndpointTrustRequest {
                    fingerprint: request.fingerprint,
                    accept_new: request.accept_new,
                    replace: request.replace,
                },
            )
            .await
            .map_err(GatewayError::transport)?;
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
        // SSH connection to the end target is actually opened.
        let mut client = self.client().await?;
        let response = client
            .trust_host_key(rpc::TrustHostKeyRequest {
                target: target.to_string(),
                fingerprint: request.fingerprint.unwrap_or_default(),
                accept_new: request.accept_new,
                replace: request.replace,
            })
            .await
            .map_err(|status| {
                if status.code() == tonic::Code::Unimplemented {
                    GatewayError::unsupported(anyhow!(
                        "remote xhod does not support host-key trust; upgrade it"
                    ))
                } else {
                    GatewayError::transport(anyhow!("trust_host_key RPC failed: {}", status))
                }
            })?
            .into_inner();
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
}
