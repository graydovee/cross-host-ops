// Reverse proxy registry — manages dynamic gateways from reverse proxy nodes.
//
// When a node xhod (without a public IP) connects to this server xhod via
// the `xho-reverse` SSH subsystem, it registers here as a dynamic gateway.
// The registered gateway wraps a pre-established gRPC client over the SSH
// channel from the node.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::SystemTime;

use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use hyper_util::rt::TokioIo;
use russh::ChannelStream;
use tokio::sync::RwLock;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;
use tracing::info;

use crate::daemon::gateway::{Capabilities, Gateway, GatewayError, GatewayKind};
use crate::daemon::rpc::prefix_source;
use crate::daemon::session::TargetSession;
use crate::daemon::session::tunnel::TunneledSession;
use crate::daemon::ssh_server::ReverseProxyHandshake;
use crate::protocol::{self, ServerListRow, rpc};
use crate::types::ServerListSource;

/// Subsystem name for reverse proxy connections.
pub const REVERSE_SUBSYSTEM_NAME: &str = "xho-reverse";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// Metadata about a connected reverse proxy node.
#[derive(Clone, Debug)]
pub struct ReverseProxyNodeInfo {
    pub name: String,
    pub peer_addr: Option<SocketAddr>,
    pub fingerprint: String,
    pub connected_at: SystemTime,
    /// Hostname reported by the node (from list_servers).
    pub hostname: String,
    /// Execution user reported by the node.
    pub user: String,
}

/// A registered reverse proxy node: its gateway + metadata.
struct RegisteredNode {
    gateway: Arc<dyn Gateway>,
    info: ReverseProxyNodeInfo,
}

/// Snapshot of a node's status for RPC responses.
#[derive(Clone, Debug)]
pub struct ReverseProxyNodeStatus {
    pub name: String,
    pub peer_addr: String,
    pub fingerprint: String,
    pub connected_at: u64,
    pub hostname: String,
    pub user: String,
}

// ---------------------------------------------------------------------------
// ReverseProxyRegistry
// ---------------------------------------------------------------------------

/// Thread-safe registry of dynamically registered reverse proxy nodes.
///
/// Each node connects via the `xho-reverse` SSH subsystem and registers
/// under a unique name. The name becomes a dynamic gateway name usable
/// in target strings (e.g. `node-2:web01`).
pub struct ReverseProxyRegistry {
    inner: Arc<RwLock<HashMap<String, RegisteredNode>>>,
}

impl ReverseProxyRegistry {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Returns `true` if a node with this name is currently registered.
    pub async fn contains(&self, name: &str) -> bool {
        self.inner.read().await.contains_key(name)
    }

    /// Look up a registered node's gateway by name.
    pub async fn get(&self, name: &str) -> Option<Arc<dyn Gateway>> {
        self.inner.read().await.get(name).map(|n| n.gateway.clone())
    }

    /// List all registered node names.
    pub async fn list_names(&self) -> Vec<String> {
        self.inner.read().await.keys().cloned().collect()
    }

    /// List all registered nodes with their status info.
    pub async fn list_nodes(&self) -> Vec<ReverseProxyNodeStatus> {
        self.inner
            .read()
            .await
            .values()
            .map(|n| ReverseProxyNodeStatus {
                name: n.info.name.clone(),
                peer_addr: n.info.peer_addr.map(|a| a.to_string()).unwrap_or_default(),
                fingerprint: n.info.fingerprint.clone(),
                connected_at: n
                    .info
                    .connected_at
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
                hostname: n.info.hostname.clone(),
                user: n.info.user.clone(),
            })
            .collect()
    }

    /// Try to register a node. Returns an error if the name is already taken.
    pub async fn register(
        &self,
        name: &str,
        gateway: Arc<dyn Gateway>,
        info: ReverseProxyNodeInfo,
    ) -> Result<()> {
        let mut map = self.inner.write().await;
        if map.contains_key(name) {
            bail!(
                "reverse proxy node name '{}' is already registered; refusing new connection",
                name
            );
        }
        info!(node = %name, "registered reverse proxy node");
        map.insert(name.to_string(), RegisteredNode { gateway, info });
        Ok(())
    }

    /// Unregister a node by name (e.g. after connection drop or CLI disconnect).
    pub async fn unregister(&self, name: &str) {
        let mut map = self.inner.write().await;
        if map.remove(name).is_some() {
            info!(node = %name, "unregistered reverse proxy node");
        }
    }

    /// Update a node's hostname and user from health check data.
    pub async fn update_node_info(&self, name: &str, hostname: String, user: String) {
        if let Some(node) = self.inner.write().await.get_mut(name) {
            if !hostname.is_empty() {
                node.info.hostname = hostname;
            }
            if !user.is_empty() {
                node.info.user = user;
            }
        }
    }

    /// Number of registered nodes.
    pub async fn len(&self) -> usize {
        self.inner.read().await.len()
    }

    /// Whether the registry has no nodes.
    pub async fn is_empty(&self) -> bool {
        self.inner.read().await.is_empty()
    }
}

impl Default for ReverseProxyRegistry {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Handshake processing
// ---------------------------------------------------------------------------

/// Process a reverse proxy connection on the server side.
///
/// The node name is parsed from the SSH subsystem name (`xho-reverse:<name>`).
/// The channel stream goes directly to gRPC — no text handshake.
/// 3. Send ack (`{"status":"ok"}\n` or error).
/// 4. Create a gRPC client over the channel.
/// 5. Register the node in the registry.
///
/// This function blocks until the connection ends (the gRPC client stays
/// alive as long as the channel is open). When the channel drops, the
/// caller should `unregister` the node.
pub(super) async fn process_reverse_handshake(
    registry: &Arc<ReverseProxyRegistry>,
    reserved_names: &[String],
    handshake: ReverseProxyHandshake,
) -> Result<()> {
    let ReverseProxyHandshake {
        stream,
        node_name,
        info,
    } = handshake;

    // Node name was parsed from the subsystem name: "xho-reverse:<name>".
    validate_node_name(&node_name, reserved_names)?;

    // Check for name conflict before proceeding.
    if registry.contains(&node_name).await {
        bail!(
            "reverse proxy node name '{}' is already registered; refusing new connection",
            node_name
        );
    }

    info!(node = %node_name, "reverse proxy handshake accepted");

    // Stream goes directly to gRPC — no text handshake, no BufReader.

    // Create a tonic gRPC client over the SSH channel stream (lazy connection).
    let client = create_grpc_client_over_stream(stream);

    // Clone for health monitoring (tonic Channel is cheaply cloneable).
    let health_client = client.clone();

    // Create the gateway wrapping this gRPC client.
    let gateway = Arc::new(ReverseProxyGateway::new(
        node_name.clone(),
        client,
        registry.clone(),
    ));

    let node_info = ReverseProxyNodeInfo {
        name: node_name.clone(),
        peer_addr: info.peer_addr,
        fingerprint: info.public_key_fingerprint,
        connected_at: SystemTime::now(),
        hostname: String::new(),
        user: String::new(),
    };

    // Register the node.
    registry.register(&node_name, gateway, node_info).await?;

    // Health monitoring: periodically poll the node. When the SSH channel
    // breaks, the RPC will fail and we deregister the node. The first poll
    // also collects the node's hostname and user from list_servers.
    let monitor_registry = registry.clone();
    let monitor_name = node_name.clone();
    let mut first_check = true;
    loop {
        if !first_check {
            tokio::time::sleep(std::time::Duration::from_secs(15)).await;
        }
        first_check = false;
        if !monitor_registry.contains(&monitor_name).await {
            break;
        }
        let mut hc_request = tonic::Request::new(rpc::ServerListRequest {});
        hc_request
            .metadata_mut()
            .insert("xho-no-recurse", "true".parse().unwrap());
        let result = match tokio::time::timeout(
            std::time::Duration::from_secs(10),
            health_client.clone().list_servers(hc_request),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(tonic::Status::deadline_exceeded("health check failed")),
        };
        match result {
            Ok(resp) => {
                // Parse node info from the _self entry in the response.
                if let Some(ref merged) = resp.into_inner().merged {
                    if let Some(row) = merged
                        .rows
                        .iter()
                        .find(|r| r.server.as_ref().is_some_and(|s| s.alias == "_self"))
                    {
                        if let Some(srv) = &row.server {
                            monitor_registry
                                .update_node_info(&monitor_name, srv.host.clone(), srv.user.clone())
                                .await;
                        }
                    }
                }
            }
            Err(_) => {
                info!(
                    node = %monitor_name,
                    "reverse proxy health check failed; deregistering"
                );
                monitor_registry.unregister(&monitor_name).await;
                break;
            }
        }
    }

    Ok(())
}

fn validate_node_name(name: &str, reserved_names: &[String]) -> Result<()> {
    if name.is_empty() {
        bail!("reverse proxy node name is empty (subsystem must be xho-reverse:<name>)");
    }
    if name.len() > 128
        || !name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
    {
        bail!(
            "reverse proxy node name '{}' contains unsupported characters",
            name
        );
    }
    if crate::config::RESERVED_NAMES.contains(&name) || name == "_self" {
        bail!("reverse proxy node name '{}' is reserved", name);
    }
    if reserved_names.iter().any(|reserved| reserved == name) {
        bail!(
            "reverse proxy node name '{}' conflicts with a gateway",
            name
        );
    }
    Ok(())
}

/// Create a tonic gRPC client (`XhoRpcClient<Channel>`) over an SSH channel
/// stream. Uses `connect_with_connector_lazy` so the HTTP/2 handshake is
/// deferred to the first RPC — avoids timing issues where the client-side
/// tonic server hasn't started yet.
fn create_grpc_client_over_stream(
    stream: ChannelStream<russh::server::Msg>,
) -> rpc::xho_rpc_client::XhoRpcClient<Channel> {
    let io = TokioIo::new(stream);

    let cell = Arc::new(tokio::sync::Mutex::new(Some(io)));
    let endpoint = Endpoint::from_static("http://[::]:50051");
    let channel = endpoint.connect_with_connector_lazy(service_fn(move |_: Uri| {
        let cell = cell.clone();
        async move {
            match cell.lock().await.take() {
                Some(io) => Ok(io),
                None => Err(std::io::Error::new(
                    std::io::ErrorKind::NotConnected,
                    "reverse proxy stream already consumed",
                )),
            }
        }
    }));
    rpc::xho_rpc_client::XhoRpcClient::new(channel)
}

// ---------------------------------------------------------------------------
// ReverseProxyGateway — wraps a pre-established gRPC client as a Gateway
// ---------------------------------------------------------------------------

/// A Gateway backed by a reverse proxy connection.
///
/// Unlike `XhodGateway` (which initiates SSH connections), this gateway
/// wraps a gRPC client that was created over a node-initiated SSH channel.
/// On transport errors, it triggers deregistration from the registry
/// instead of attempting to reconnect.
pub struct ReverseProxyGateway {
    name: String,
    client: rpc::xho_rpc_client::XhoRpcClient<Channel>,
    registry: Arc<ReverseProxyRegistry>,
}

impl ReverseProxyGateway {
    pub fn new(
        name: String,
        client: rpc::xho_rpc_client::XhoRpcClient<Channel>,
        registry: Arc<ReverseProxyRegistry>,
    ) -> Self {
        Self {
            name,
            client,
            registry,
        }
    }
}

#[async_trait]
impl Gateway for ReverseProxyGateway {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> GatewayKind {
        GatewayKind::ReverseProxy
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
        let client = self.client.clone();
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
        let client = self.client.clone();
        Ok(Box::new(TunneledSession::new(client, target.to_string())) as Box<dyn TargetSession>)
    }

    async fn list_servers(&self) -> Result<Vec<ServerListRow>, GatewayError> {
        self.list_servers_with_options(super::gateway::ListServersOptions::default())
            .await
    }

    async fn list_servers_with_options(
        &self,
        _options: super::gateway::ListServersOptions,
    ) -> Result<Vec<ServerListRow>, GatewayError> {
        let mut client = self.client.clone();

        // Always mark outgoing list_servers RPCs with xho-no-recurse so the
        // reverse-proxied peer skips its forward XhodGateways and cannot
        // loop back into this daemon.
        let mut request = tonic::Request::new(rpc::ServerListRequest {});
        request
            .metadata_mut()
            .insert("xho-no-recurse", "true".parse().unwrap());

        let response = match client.list_servers(request).await {
            Ok(resp) => resp.into_inner(),
            Err(e) => {
                self.registry.unregister(&self.name).await;
                return Err(GatewayError::transport(anyhow!(
                    "list_servers RPC failed: {}",
                    e
                )));
            }
        };

        // Prefer merged.rows if available and non-empty.
        if let Some(ref merged) = response.merged {
            if !merged.rows.is_empty() {
                let rows = merged
                    .rows
                    .iter()
                    .filter_map(|rpc_row| {
                        let server = protocol::server_entry_from_rpc(rpc_row.server.clone()?);
                        let source = prefix_source(&self.name, &rpc_row.source);
                        Some(ServerListRow { source, server })
                    })
                    .collect();
                return Ok(rows);
            }
        }

        // Fallback: flat servers field.
        let rows = response
            .servers
            .into_iter()
            .map(|s| {
                let server = protocol::server_entry_from_rpc(s);
                ServerListRow {
                    source: ServerListSource::Gateway(self.name.clone()),
                    server,
                }
            })
            .collect();
        Ok(rows)
    }

    async fn prune_idle(&self) {
        // No-op: the reverse proxy connection lifetime is managed by the
        // SSH channel, not by idle pruning.
    }

    async fn trust_host_key(
        &self,
        target: &str,
        request: crate::protocol::TrustHostKeyParams,
    ) -> Result<crate::protocol::TrustOutcome, GatewayError> {
        // Always forward: the node daemon opens every outbound connection,
        // including its own control-plane dial to the hub.
        let mut client = self.client.clone();
        let response = match client
            .trust_host_key(protocol::rpc::TrustHostKeyRequest {
                target: target.to_string(),
                fingerprint: request.fingerprint.unwrap_or_default(),
                accept_new: request.accept_new,
                replace: request.replace,
            })
            .await
        {
            Ok(resp) => resp.into_inner(),
            Err(status) if status.code() == tonic::Code::Unimplemented => {
                return Err(GatewayError::unsupported(anyhow!(
                    "reverse proxy node does not support host-key trust; upgrade it"
                )));
            }
            Err(status) => {
                self.registry.unregister(&self.name).await;
                return Err(GatewayError::transport(anyhow!(
                    "trust_host_key RPC failed: {}",
                    status
                )));
            }
        };
        Ok(protocol::trust_outcome_from_rpc(response))
    }
}

#[cfg(test)]
mod tests {
    use super::validate_node_name;

    #[test]
    fn reverse_node_names_are_restricted() {
        let reserved = vec!["prod".to_string()];
        assert!(validate_node_name("node-1", &reserved).is_ok());
        assert!(validate_node_name("", &reserved).is_err());
        assert!(validate_node_name("node:target", &reserved).is_err());
        assert!(validate_node_name("node@target", &reserved).is_err());
        assert!(validate_node_name("_self", &reserved).is_err());
        assert!(validate_node_name("prod", &reserved).is_err());
    }
}
