// Reverse proxy registry — manages dynamic gateways from reverse proxy nodes.
//
// When a node xhod (without a public IP) connects to this server xhod via
// the `xho-reverse:<node>` SSH subsystem, `RemoteSshHandler::subsystem_request`
// validates the node name and atomically reserves a generation-tagged slot in
// [`ReverseProxyRegistry`] *before* sending `SSH_MSG_CHANNEL_SUCCESS`. If the
// same authenticated key fingerprint reconnects while an older session is still
// registered, the registry probes the older session for 2 seconds and evicts it
// if dead (preventing 10s reconnect storms after network switches) or rejects
// the duplicate if genuinely alive.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use hyper_util::rt::TokioIo;
use parking_lot::RwLock;
use russh::ChannelStream;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;
use tracing::{info, warn};

use crate::daemon::gateway::{Capabilities, Gateway, GatewayError, GatewayKind};
use crate::daemon::rpc::prefix_source;
use crate::daemon::session::TargetSession;
use crate::daemon::session::tunnel::TunneledSession;
use crate::daemon::ssh_server::ReverseProxyHandshake;
use crate::protocol::{self, ServerListRow, rpc};
use crate::types::ServerListSource;

/// Subsystem name for reverse proxy connections.
pub const REVERSE_SUBSYSTEM_NAME: &str = "xho-reverse";

/// Maximum duration to probe an existing same-fingerprint session before
/// treating it as dead and allowing atomic takeover.
const SAME_FINGERPRINT_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const HEALTH_CHECK_INTERVAL: Duration = Duration::from_secs(15);
const HEALTH_CHECK_TIMEOUT: Duration = Duration::from_secs(10);
const LIST_SERVERS_RPC_TIMEOUT: Duration = Duration::from_secs(15);
const TRUST_HOST_KEY_RPC_TIMEOUT: Duration = Duration::from_secs(30);
const HTTP2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const HTTP2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(20);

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

/// A registered reverse proxy node: generation-tagged gateway + health client +
/// cancellation token + metadata.
struct RegisteredNode {
    generation: u64,
    gateway: Arc<dyn Gateway>,
    info: ReverseProxyNodeInfo,
    /// Present for live SSH-backed sessions (used by same-fingerprint probes);
    /// `None` for legacy unit-test registrations via [`ReverseProxyRegistry::register`].
    health_client: Option<rpc::xho_rpc_client::XhoRpcClient<Channel>>,
    cancel: CancellationToken,
}

/// Slot state inside [`ReverseProxyRegistry`].
enum NodeSlot {
    /// Reserved during `subsystem_request` before `channel_success` is sent;
    /// transitioned to `Active` once the gRPC client & health monitor start.
    Pending {
        generation: u64,
        peer_addr: Option<SocketAddr>,
    },
    Active(Box<RegisteredNode>),
}

/// RAII reservation returned by [`ReverseProxyRegistry::try_reserve`].
///
/// Dropping an uncommitted reservation immediately frees the pending slot so
/// a failed channel handoff can never wedge a node name.
pub(super) struct ReverseReservation {
    name: String,
    generation: u64,
    registry: Arc<ReverseProxyRegistry>,
    committed: bool,
}

impl ReverseReservation {
    pub(super) fn generation(&self) -> u64 {
        self.generation
    }
}

impl Drop for ReverseReservation {
    fn drop(&mut self) {
        if !self.committed {
            self.registry.release_pending(&self.name, self.generation);
        }
    }
}

/// Reason a reverse proxy registration was rejected before `channel_success`.
#[derive(Debug)]
pub(super) enum ReserveError {
    InvalidName(anyhow::Error),
    ConflictAlive {
        node_name: String,
        existing_peer: Option<SocketAddr>,
        existing_fingerprint: String,
    },
    ConflictPending {
        node_name: String,
        existing_peer: Option<SocketAddr>,
    },
}

impl fmt::Display for ReserveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName(err) => write!(f, "{err}"),
            Self::ConflictAlive {
                node_name,
                existing_peer,
                ..
            } => write!(
                f,
                "reverse proxy node '{}' is already active (peer={:?})",
                node_name, existing_peer
            ),
            Self::ConflictPending {
                node_name,
                existing_peer,
            } => write!(
                f,
                "reverse proxy node '{}' already has a handshake in progress (peer={:?})",
                node_name, existing_peer
            ),
        }
    }
}

impl std::error::Error for ReserveError {}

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
/// Each node connects via the `xho-reverse:<name>` SSH subsystem and registers
/// under a unique name. The name becomes a dynamic gateway name usable in
/// target strings (e.g. `node-2:web01`).
pub struct ReverseProxyRegistry {
    inner: RwLock<HashMap<String, NodeSlot>>,
    next_generation: AtomicU64,
}

impl ReverseProxyRegistry {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(HashMap::new()),
            next_generation: AtomicU64::new(1),
        }
    }

    fn allocate_generation(&self) -> u64 {
        self.next_generation.fetch_add(1, Ordering::Relaxed)
    }

    fn release_pending(&self, name: &str, generation: u64) {
        let mut map = self.inner.write();
        let should_remove = matches!(
            map.get(name),
            Some(NodeSlot::Pending { generation: g, .. }) if *g == generation
        );
        if should_remove {
            map.remove(name);
        }
    }

    /// Validate `name` and atomically reserve a slot before `channel_success`.
    ///
    /// If `name` is currently occupied by an active node with the **same**
    /// authenticated public-key fingerprint, probes that existing session for
    /// 2 seconds: if dead, atomically cancels and evicts the stale node and
    /// grants the reservation; if alive, rejects with [`ReserveError::ConflictAlive`].
    pub(super) async fn try_reserve(
        self: &Arc<Self>,
        name: &str,
        reserved_names: &[String],
        fingerprint: &str,
        peer_addr: Option<SocketAddr>,
    ) -> Result<ReverseReservation, ReserveError> {
        validate_node_name(name, reserved_names).map_err(ReserveError::InvalidName)?;

        let probe_target = {
            let mut map = self.inner.write();
            match map.get(name) {
                None => {
                    let generation = self.allocate_generation();
                    map.insert(
                        name.to_string(),
                        NodeSlot::Pending {
                            generation,
                            peer_addr,
                        },
                    );
                    return Ok(ReverseReservation {
                        name: name.to_string(),
                        generation,
                        registry: Arc::clone(self),
                        committed: false,
                    });
                }
                Some(NodeSlot::Pending {
                    peer_addr: existing_peer,
                    ..
                }) => {
                    return Err(ReserveError::ConflictPending {
                        node_name: name.to_string(),
                        existing_peer: *existing_peer,
                    });
                }
                Some(NodeSlot::Active(existing)) => {
                    let can_probe = !fingerprint.is_empty()
                        && existing.info.fingerprint == fingerprint
                        && existing.health_client.is_some();
                    if !can_probe {
                        return Err(ReserveError::ConflictAlive {
                            node_name: name.to_string(),
                            existing_peer: existing.info.peer_addr,
                            existing_fingerprint: existing.info.fingerprint.clone(),
                        });
                    }
                    (
                        existing.generation,
                        existing.info.peer_addr,
                        existing.info.fingerprint.clone(),
                        existing.health_client.clone().expect("checked is_some"),
                    )
                }
            }
        };

        let (existing_gen, existing_peer, existing_fingerprint, existing_client) = probe_target;
        match probe_node_liveness(&existing_client, SAME_FINGERPRINT_PROBE_TIMEOUT).await {
            Ok(()) => {
                // Existing same-fingerprint session is genuinely alive (e.g. duplicate daemon).
                Err(ReserveError::ConflictAlive {
                    node_name: name.to_string(),
                    existing_peer,
                    existing_fingerprint,
                })
            }
            Err(probe_err) => {
                let evicted_cancel = {
                    let mut map = self.inner.write();
                    match map.get(name) {
                        Some(NodeSlot::Active(cur)) if cur.generation == existing_gen => {
                            let old = match map.remove(name) {
                                Some(NodeSlot::Active(node)) => Some(node.cancel),
                                _ => None,
                            };
                            let generation = self.allocate_generation();
                            map.insert(
                                name.to_string(),
                                NodeSlot::Pending {
                                    generation,
                                    peer_addr,
                                },
                            );
                            (old, Ok(generation))
                        }
                        None => {
                            let generation = self.allocate_generation();
                            map.insert(
                                name.to_string(),
                                NodeSlot::Pending {
                                    generation,
                                    peer_addr,
                                },
                            );
                            (None, Ok(generation))
                        }
                        Some(NodeSlot::Pending {
                            peer_addr: cur_peer,
                            ..
                        }) => (
                            None,
                            Err(ReserveError::ConflictPending {
                                node_name: name.to_string(),
                                existing_peer: *cur_peer,
                            }),
                        ),
                        Some(NodeSlot::Active(cur)) => (
                            None,
                            Err(ReserveError::ConflictAlive {
                                node_name: name.to_string(),
                                existing_peer: cur.info.peer_addr,
                                existing_fingerprint: cur.info.fingerprint.clone(),
                            }),
                        ),
                    }
                };

                if let Some(old_cancel) = evicted_cancel.0 {
                    old_cancel.cancel();
                }

                let generation = evicted_cancel.1?;
                info!(
                    node = %name,
                    old_generation = existing_gen,
                    new_generation = generation,
                    old_peer = ?existing_peer,
                    new_peer = ?peer_addr,
                    probe_error = %probe_err,
                    "evicted unresponsive reverse proxy node on same-fingerprint reconnect"
                );
                Ok(ReverseReservation {
                    name: name.to_string(),
                    generation,
                    registry: Arc::clone(self),
                    committed: false,
                })
            }
        }
    }

    /// Promote a [`ReverseReservation`] into an active [`RegisteredNode`].
    async fn activate(
        &self,
        mut reservation: ReverseReservation,
        gateway: Arc<dyn Gateway>,
        info: ReverseProxyNodeInfo,
        health_client: rpc::xho_rpc_client::XhoRpcClient<Channel>,
        cancel: CancellationToken,
    ) -> Result<u64> {
        let mut map = self.inner.write();
        match map.get(&reservation.name) {
            Some(NodeSlot::Pending { generation, .. }) if *generation == reservation.generation => {
            }
            _ => {
                bail!(
                    "reverse proxy reservation for '{}' (gen {}) is no longer valid",
                    reservation.name,
                    reservation.generation
                );
            }
        }
        let generation = reservation.generation;
        info!(
            node = %reservation.name,
            generation,
            peer = ?info.peer_addr,
            "registered reverse proxy node"
        );
        map.insert(
            reservation.name.clone(),
            NodeSlot::Active(Box::new(RegisteredNode {
                generation,
                gateway,
                info,
                health_client: Some(health_client),
                cancel,
            })),
        );
        reservation.committed = true;
        Ok(generation)
    }

    /// Returns `true` if a node with this name is currently registered and active.
    pub async fn contains(&self, name: &str) -> bool {
        matches!(self.inner.read().get(name), Some(NodeSlot::Active(_)))
    }

    /// Look up an active registered node's gateway by name.
    pub async fn get(&self, name: &str) -> Option<Arc<dyn Gateway>> {
        match self.inner.read().get(name) {
            Some(NodeSlot::Active(node)) => Some(node.gateway.clone()),
            _ => None,
        }
    }

    /// List all active registered node names.
    pub async fn list_names(&self) -> Vec<String> {
        self.inner
            .read()
            .iter()
            .filter(|(_, slot)| matches!(slot, NodeSlot::Active(_)))
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// List all active registered nodes with their status info.
    pub async fn list_nodes(&self) -> Vec<ReverseProxyNodeStatus> {
        self.inner
            .read()
            .values()
            .filter_map(|slot| match slot {
                NodeSlot::Active(n) => Some(ReverseProxyNodeStatus {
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
                }),
                NodeSlot::Pending { .. } => None,
            })
            .collect()
    }

    /// Directly register a node (primarily used by tests). Returns an error if
    /// the name is already taken.
    pub async fn register(
        &self,
        name: &str,
        gateway: Arc<dyn Gateway>,
        info: ReverseProxyNodeInfo,
    ) -> Result<()> {
        let mut map = self.inner.write();
        if map.contains_key(name) {
            bail!(
                "reverse proxy node name '{}' is already registered; refusing new connection",
                name
            );
        }
        let generation = self.allocate_generation();
        info!(node = %name, generation, "registered reverse proxy node");
        map.insert(
            name.to_string(),
            NodeSlot::Active(Box::new(RegisteredNode {
                generation,
                gateway,
                info,
                health_client: None,
                cancel: CancellationToken::new(),
            })),
        );
        Ok(())
    }

    /// Unregister a node unconditionally by name (e.g. CLI disconnect RPC),
    /// cancelling its monitor loop and SSH channel immediately.
    pub async fn unregister(&self, name: &str) {
        let removed = self.inner.write().remove(name);
        if let Some(NodeSlot::Active(node)) = removed {
            node.cancel.cancel();
            info!(
                node = %name,
                generation = node.generation,
                "unregistered reverse proxy node"
            );
        }
    }

    /// Generation-checked unregister (eliminates ABA races where an older
    /// session's failing RPC or health check unregisters a newer session).
    pub async fn unregister_if(&self, name: &str, generation: u64) -> bool {
        let removed = {
            let mut map = self.inner.write();
            let matches_gen = match map.get(name) {
                Some(NodeSlot::Active(node)) => node.generation == generation,
                Some(NodeSlot::Pending { generation: g, .. }) => *g == generation,
                None => false,
            };
            if matches_gen { map.remove(name) } else { None }
        };
        if let Some(slot) = removed {
            if let NodeSlot::Active(node) = slot {
                node.cancel.cancel();
                info!(node = %name, generation, "unregistered reverse proxy node");
            }
            true
        } else {
            false
        }
    }

    /// Update an active node's hostname and user from health check data.
    pub async fn update_node_info(
        &self,
        name: &str,
        generation: u64,
        hostname: String,
        user: String,
    ) {
        if let Some(NodeSlot::Active(node)) = self.inner.write().get_mut(name)
            && node.generation == generation
        {
            if !hostname.is_empty() {
                node.info.hostname = hostname;
            }
            if !user.is_empty() {
                node.info.user = user;
            }
        }
    }

    /// Number of active registered nodes.
    pub async fn len(&self) -> usize {
        self.inner
            .read()
            .values()
            .filter(|slot| matches!(slot, NodeSlot::Active(_)))
            .count()
    }

    /// Whether the registry has no active nodes.
    pub async fn is_empty(&self) -> bool {
        self.len().await == 0
    }
}

impl Default for ReverseProxyRegistry {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Reverse session driver
// ---------------------------------------------------------------------------

/// Drive an already-validated and reserved reverse proxy session on the hub.
///
/// Builds the tonic gRPC client over the SSH channel stream, activates the
/// node in [`ReverseProxyRegistry`], and monitors liveness until either the
/// health check fails or the node's [`CancellationToken`] is cancelled (e.g.
/// on explicit disconnect, eviction, or daemon shutdown).
pub(super) async fn run_reverse_session(
    registry: &Arc<ReverseProxyRegistry>,
    handshake: ReverseProxyHandshake,
) -> Result<()> {
    let ReverseProxyHandshake {
        stream,
        node_name,
        info,
        reservation,
    } = handshake;

    let generation = reservation.generation();
    info!(
        node = %node_name,
        generation,
        peer = ?info.peer_addr,
        "reverse proxy session starting"
    );

    let client = create_grpc_client_over_stream(stream);
    let health_client = client.clone();
    let cancel = CancellationToken::new();

    let gateway = Arc::new(ReverseProxyGateway::new_with_generation(
        node_name.clone(),
        generation,
        client,
        Arc::clone(registry),
    ));

    let node_info = ReverseProxyNodeInfo {
        name: node_name.clone(),
        peer_addr: info.peer_addr,
        fingerprint: info.public_key_fingerprint,
        connected_at: SystemTime::now(),
        hostname: String::new(),
        user: String::new(),
    };

    registry
        .activate(
            reservation,
            gateway,
            node_info,
            health_client.clone(),
            cancel.clone(),
        )
        .await?;

    let mut first_check = true;
    loop {
        if !first_check {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(HEALTH_CHECK_INTERVAL) => {}
            }
        }
        first_check = false;

        if cancel.is_cancelled() {
            break;
        }

        let probe_res = tokio::select! {
            _ = cancel.cancelled() => break,
            res = run_health_check(&health_client, HEALTH_CHECK_TIMEOUT) => res,
        };

        match probe_res {
            Ok((hostname, user)) => {
                registry
                    .update_node_info(&node_name, generation, hostname, user)
                    .await;
            }
            Err(status) => {
                warn!(
                    node = %node_name,
                    generation,
                    error = %status,
                    "reverse proxy health check failed; deregistering"
                );
                registry.unregister_if(&node_name, generation).await;
                break;
            }
        }
    }

    // Ensure cleanup if cancelled externally or loop exited abnormally.
    registry.unregister_if(&node_name, generation).await;
    Ok(())
}

async fn run_health_check(
    client: &rpc::xho_rpc_client::XhoRpcClient<Channel>,
    probe_timeout: Duration,
) -> std::result::Result<(String, String), tonic::Status> {
    let mut hc_request = tonic::Request::new(rpc::ServerListRequest { refresh: false });
    hc_request
        .metadata_mut()
        .insert("xho-no-recurse", "true".parse().unwrap());
    let resp = match timeout(probe_timeout, client.clone().list_servers(hc_request)).await {
        Ok(result) => result?,
        Err(_) => {
            return Err(tonic::Status::deadline_exceeded(format!(
                "health check timed out after {probe_timeout:?}"
            )));
        }
    };
    let mut hostname = String::new();
    let mut user = String::new();
    if let Some(ref merged) = resp.into_inner().merged
        && let Some(row) = merged
            .rows
            .iter()
            .find(|r| r.server.as_ref().is_some_and(|s| s.alias == "_self"))
        && let Some(srv) = &row.server
    {
        hostname = srv.host.clone();
        user = srv.user.clone();
    }
    Ok((hostname, user))
}

async fn probe_node_liveness(
    client: &rpc::xho_rpc_client::XhoRpcClient<Channel>,
    probe_timeout: Duration,
) -> std::result::Result<(), tonic::Status> {
    run_health_check(client, probe_timeout).await.map(|_| ())
}

pub(super) fn validate_node_name(name: &str, reserved_names: &[String]) -> Result<()> {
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
/// stream with HTTP/2 keepalive enabled. Uses `connect_with_connector_lazy`
/// so the HTTP/2 handshake starts on the first RPC after the node-side server
/// is ready.
fn create_grpc_client_over_stream(
    stream: ChannelStream<russh::server::Msg>,
) -> rpc::xho_rpc_client::XhoRpcClient<Channel> {
    let io = TokioIo::new(stream);

    let cell = Arc::new(tokio::sync::Mutex::new(Some(io)));
    let endpoint = Endpoint::from_static("http://[::]:50051")
        .http2_keep_alive_interval(HTTP2_KEEPALIVE_INTERVAL)
        .keep_alive_while_idle(true)
        .keep_alive_timeout(HTTP2_KEEPALIVE_TIMEOUT);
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

/// Returns `true` when a tonic `Status` indicates a broken underlying transport
/// (HTTP/2 disconnect, broken pipe, reset) rather than an application-level RPC
/// error returned by the remote node.
fn is_transport_status(status: &tonic::Status) -> bool {
    matches!(
        status.code(),
        tonic::Code::Unavailable | tonic::Code::Unknown
    )
}

// ---------------------------------------------------------------------------
// ReverseProxyGateway — wraps a pre-established gRPC client as a Gateway
// ---------------------------------------------------------------------------

/// A Gateway backed by a reverse proxy connection.
///
/// Unlike `XhodGateway` (which initiates SSH connections), this gateway
/// wraps a gRPC client created over a node-initiated SSH channel. On genuine
/// transport errors it triggers generation-checked deregistration from the
/// registry instead of attempting to reconnect.
pub struct ReverseProxyGateway {
    name: String,
    generation: u64,
    client: rpc::xho_rpc_client::XhoRpcClient<Channel>,
    registry: Arc<ReverseProxyRegistry>,
}

impl ReverseProxyGateway {
    pub fn new(
        name: String,
        client: rpc::xho_rpc_client::XhoRpcClient<Channel>,
        registry: Arc<ReverseProxyRegistry>,
    ) -> Self {
        Self::new_with_generation(name, 0, client, registry)
    }

    pub fn new_with_generation(
        name: String,
        generation: u64,
        client: rpc::xho_rpc_client::XhoRpcClient<Channel>,
        registry: Arc<ReverseProxyRegistry>,
    ) -> Self {
        Self {
            name,
            generation,
            client,
            registry,
        }
    }

    async fn unregister_self(&self) {
        if self.generation == 0 {
            self.registry.unregister(&self.name).await;
        } else {
            self.registry
                .unregister_if(&self.name, self.generation)
                .await;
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
        let mut request = tonic::Request::new(rpc::ServerListRequest { refresh: false });
        request
            .metadata_mut()
            .insert("xho-no-recurse", "true".parse().unwrap());

        let rpc_result = timeout(LIST_SERVERS_RPC_TIMEOUT, client.list_servers(request)).await;
        let response = match rpc_result {
            Ok(Ok(resp)) => resp.into_inner(),
            Ok(Err(status)) if is_transport_status(&status) => {
                self.unregister_self().await;
                return Err(GatewayError::transport(anyhow!(
                    "list_servers RPC transport error: {}",
                    status
                )));
            }
            Ok(Err(status)) => {
                return Err(GatewayError::execution(anyhow!(
                    "list_servers RPC failed: {}",
                    status
                )));
            }
            Err(_) => {
                self.unregister_self().await;
                return Err(GatewayError::transport(anyhow!(
                    "list_servers RPC timed out after {:?}",
                    LIST_SERVERS_RPC_TIMEOUT
                )));
            }
        };

        // Prefer merged.rows if available and non-empty.
        if let Some(ref merged) = response.merged
            && !merged.rows.is_empty()
        {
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
        let rpc_call = client.trust_host_key(protocol::rpc::TrustHostKeyRequest {
            target: target.to_string(),
            fingerprint: request.fingerprint.unwrap_or_default(),
            accept_new: request.accept_new,
            replace: request.replace,
        });
        let response = match timeout(TRUST_HOST_KEY_RPC_TIMEOUT, rpc_call).await {
            Ok(Ok(resp)) => resp.into_inner(),
            Ok(Err(status)) if status.code() == tonic::Code::Unimplemented => {
                return Err(GatewayError::unsupported(anyhow!(
                    "reverse proxy node does not support host-key trust; upgrade it"
                )));
            }
            Ok(Err(status)) if is_transport_status(&status) => {
                self.unregister_self().await;
                return Err(GatewayError::transport(anyhow!(
                    "trust_host_key RPC transport error: {}",
                    status
                )));
            }
            Ok(Err(status)) => {
                // Application error (e.g. invalid target, fingerprint mismatch) —
                // never evict a healthy reverse proxy node for a per-request error.
                return Err(GatewayError::execution(anyhow!(
                    "trust_host_key RPC failed: {}",
                    status
                )));
            }
            Err(_) => {
                return Err(GatewayError::transport(anyhow!(
                    "trust_host_key RPC timed out after {:?}",
                    TRUST_HOST_KEY_RPC_TIMEOUT
                )));
            }
        };
        Ok(protocol::trust_outcome_from_rpc(response))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::gateway::localhost::LocalhostGateway;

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

    #[test]
    fn transport_status_classification_ignores_application_errors() {
        assert!(is_transport_status(&tonic::Status::unavailable("broken")));
        assert!(is_transport_status(&tonic::Status::unknown("h2 reset")));
        assert!(!is_transport_status(&tonic::Status::invalid_argument(
            "bad target"
        )));
        assert!(!is_transport_status(&tonic::Status::failed_precondition(
            "fingerprint mismatch"
        )));
        assert!(!is_transport_status(&tonic::Status::permission_denied(
            "denied"
        )));
    }

    #[tokio::test]
    async fn reservation_drop_releases_pending_slot() {
        let registry = Arc::new(ReverseProxyRegistry::new());
        let reservation = registry
            .try_reserve("node-a", &[], "SHA256:fp1", None)
            .await
            .expect("first reserve should succeed");
        assert!(!registry.contains("node-a").await);

        // Concurrent reserve while pending must be rejected.
        let conflict = registry
            .try_reserve("node-a", &[], "SHA256:fp1", None)
            .await;
        assert!(matches!(
            conflict,
            Err(ReserveError::ConflictPending { .. })
        ));

        // Dropping uncommitted reservation frees the slot immediately.
        drop(reservation);
        let second = registry
            .try_reserve("node-a", &[], "SHA256:fp1", None)
            .await;
        assert!(second.is_ok());
    }

    #[tokio::test]
    async fn unregister_if_prevents_aba_removal_of_newer_generation() {
        let registry = Arc::new(ReverseProxyRegistry::new());
        let gw1: Arc<dyn Gateway> = Arc::new(LocalhostGateway::new(None, None, None, None));
        let info1 = ReverseProxyNodeInfo {
            name: "mbp1".to_string(),
            peer_addr: None,
            fingerprint: "SHA256:fp1".to_string(),
            connected_at: SystemTime::now(),
            hostname: "mbp1".to_string(),
            user: "alice".to_string(),
        };
        registry.register("mbp1", gw1, info1.clone()).await.unwrap();
        // Generation 1 is active; unregistering wrong generation 99 must be a no-op.
        assert!(!registry.unregister_if("mbp1", 99).await);
        assert!(registry.contains("mbp1").await);

        // Unregistering matching generation 1 succeeds.
        assert!(registry.unregister_if("mbp1", 1).await);
        assert!(!registry.contains("mbp1").await);

        // Re-register gets generation 2; stale generation 1 cannot evict it.
        let gw2: Arc<dyn Gateway> = Arc::new(LocalhostGateway::new(None, None, None, None));
        registry.register("mbp1", gw2, info1).await.unwrap();
        assert!(!registry.unregister_if("mbp1", 1).await);
        assert!(registry.contains("mbp1").await);
    }
}
