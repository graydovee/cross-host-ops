// SSH server infrastructure for the daemon.
//
// Contains RemoteSshServer, RemoteSshHandler, IncomingConn, RemoteConnectInfo,
// ReverseProxyHandshake, and RemoteChannelStream types with their trait
// implementations (Connected, AsyncRead, AsyncWrite, server::Server,
// server::Handler).

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use russh::keys::ssh_key::{self, HashAlg};
use russh::server::{self, Auth, Msg};
use russh::{Channel, ChannelId, ChannelOpenFailure, Disconnect};
use subtle::ConstantTimeEq;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tonic::transport::server::Connected;
use tracing::{debug, info, warn};

use super::DaemonState;
use super::reverse_proxy::{ReserveError, ReverseReservation};
use super::ssh_transport::{TcpKeepaliveConfig, apply_tcp_keepalive};
use crate::config::Secret;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const REMOTE_SUBSYSTEM_NAME: &str = "xho-rpc";
const REVERSE_PROXY_SUBSYSTEM_NAME: &str = "xho-reverse";

/// Hard upper bound for SSH banner + KEX + authentication before a client is
/// disconnected (prevents unauthenticated Slowloris FD exhaustion even when
/// post-auth `inactivity_timeout` is `None`).
const PRE_AUTH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum concurrent incoming SSH TCP connections served by `RemoteSshServer`.
const MAX_CONCURRENT_SSH_CONNECTIONS: usize = 256;
/// Maximum open unconsumed session channels tracked per SSH connection.
const MAX_OPEN_CHANNELS_PER_SESSION: usize = 64;

/// Returns the SSH subsystem name used for xho gRPC-over-SSH connections.
pub(crate) fn remote_subsystem_name() -> &'static str {
    REMOTE_SUBSYSTEM_NAME
}

/// Returns the SSH subsystem name used for reverse proxy connections.
pub(crate) fn reverse_proxy_subsystem_name() -> &'static str {
    REVERSE_PROXY_SUBSYSTEM_NAME
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// A connection on the local control channel.
///
/// `Unix` is used when `server.local.transport = "unix"`; `Tcp` when
/// `transport = "tcp"` (default on Windows). Both implement AsyncRead/AsyncWrite
/// so [`LocalConn`] can be driven uniformly.
pub(super) enum LocalConn {
    #[cfg(unix)]
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl tokio::io::AsyncRead for LocalConn {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match &mut *self {
            #[cfg(unix)]
            LocalConn::Unix(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            LocalConn::Tcp(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for LocalConn {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        match &mut *self {
            #[cfg(unix)]
            LocalConn::Unix(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            LocalConn::Tcp(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match &mut *self {
            #[cfg(unix)]
            LocalConn::Unix(s) => std::pin::Pin::new(s).poll_flush(cx),
            LocalConn::Tcp(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match &mut *self {
            #[cfg(unix)]
            LocalConn::Unix(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            LocalConn::Tcp(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Represents an incoming gRPC transport connection, either from a local
/// control channel (`LocalConn`) or a remote `xho-rpc` SSH subsystem channel.
pub(super) enum IncomingConn {
    Local(LocalConn),
    Remote(Box<RemoteChannelStream>),
}

/// A validated and pre-reserved reverse proxy handshake handed off from
/// `RemoteSshHandler::subsystem_request` over a dedicated channel.
pub(super) struct ReverseProxyHandshake {
    pub stream: russh::ChannelStream<russh::server::Msg>,
    pub node_name: String,
    pub info: RemoteConnectInfo,
    pub reservation: ReverseReservation,
}

/// Metadata about a remote SSH connection (peer address, user, key fingerprint).
#[derive(Clone, Debug)]
pub(crate) struct RemoteConnectInfo {
    pub peer_addr: Option<SocketAddr>,
    pub ssh_user: String,
    pub public_key_fingerprint: String,
    /// `true` when the connection authenticated via a dynamic/bootstrap token
    /// (password auth) rather than an authorized public key.
    pub via_token: bool,
}

/// Wraps a russh channel stream with connection metadata.
pub(super) struct RemoteChannelStream {
    pub stream: russh::ChannelStream<russh::server::Msg>,
    pub info: RemoteConnectInfo,
}

/// The SSH server that accepts incoming remote connections, handing `xho-rpc`
/// channels to the tonic gRPC server (`accepted_tx`) and validated
/// `xho-reverse:<node>` sessions to the reverse-proxy runner (`reverse_tx`).
#[derive(Clone)]
pub(super) struct RemoteSshServer {
    pub state: DaemonState,
    pub accepted_tx: mpsc::Sender<IncomingConn>,
    pub reverse_tx: mpsc::Sender<ReverseProxyHandshake>,
}

impl RemoteSshServer {
    /// Supervised accept loop enforcing OS TCP keepalive, max concurrent
    /// connections, a strict 15-second pre-auth/handshake timeout, and clean
    /// cancellation on daemon shutdown.
    pub(super) async fn serve_on_listener(
        self,
        config: Arc<server::Config>,
        listener: TcpListener,
        cancel: CancellationToken,
    ) -> io::Result<()> {
        let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_SSH_CONNECTIONS));
        loop {
            let (socket, peer_addr) = tokio::select! {
                _ = cancel.cancelled() => {
                    debug!("remote SSH server shutting down");
                    return Ok(());
                }
                res = listener.accept() => match res {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(error = %err, "remote SSH accept error");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                }
            };

            let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                warn!(
                    peer = %peer_addr,
                    limit = MAX_CONCURRENT_SSH_CONNECTIONS,
                    "rejecting remote SSH connection: max concurrent connections reached"
                );
                drop(socket);
                continue;
            };

            if let Err(err) = apply_tcp_keepalive(&socket, TcpKeepaliveConfig::default()) {
                debug!(peer = %peer_addr, error = %err, "failed to apply TCP keepalive on accepted remote SSH socket");
            }

            let config = Arc::clone(&config);
            let authed = Arc::new(AtomicBool::new(false));
            let handler = self.new_handler(Some(peer_addr), Arc::clone(&authed));
            let conn_cancel = cancel.child_token();

            tokio::spawn(async move {
                let _permit = permit;
                let started = Instant::now();

                let session = match timeout(
                    PRE_AUTH_HANDSHAKE_TIMEOUT,
                    server::run_stream(config, socket, handler),
                )
                .await
                {
                    Ok(Ok(session)) => session,
                    Ok(Err(err)) => {
                        debug!(peer = %peer_addr, error = %err, "remote SSH connection setup failed");
                        return;
                    }
                    Err(_) => {
                        warn!(peer = %peer_addr, "remote SSH banner handshake timed out");
                        return;
                    }
                };

                let handle = session.handle();
                let remaining_pre_auth =
                    PRE_AUTH_HANDSHAKE_TIMEOUT.saturating_sub(started.elapsed());
                let pre_auth_timer = tokio::time::sleep(remaining_pre_auth);
                tokio::pin!(pre_auth_timer);
                tokio::pin!(session);
                let mut pre_auth_checked = false;

                loop {
                    tokio::select! {
                        result = &mut session => {
                            if let Err(err) = result {
                                debug!(peer = %peer_addr, error = %err, "remote SSH session ended with error");
                            }
                            break;
                        }
                        _ = conn_cancel.cancelled() => {
                            let _ = handle
                                .disconnect(
                                    Disconnect::ByApplication,
                                    "server shutting down".to_string(),
                                    String::new(),
                                )
                                .await;
                            break;
                        }
                        _ = &mut pre_auth_timer, if !pre_auth_checked => {
                            pre_auth_checked = true;
                            if !authed.load(Ordering::Acquire) {
                                warn!(
                                    peer = %peer_addr,
                                    "remote SSH client failed to authenticate within {:?}",
                                    PRE_AUTH_HANDSHAKE_TIMEOUT
                                );
                                let _ = handle
                                    .disconnect(
                                        Disconnect::ByApplication,
                                        "authentication timeout".to_string(),
                                        String::new(),
                                    )
                                    .await;
                                break;
                            }
                        }
                    }
                }
            });
        }
    }

    fn new_handler(
        &self,
        peer_addr: Option<SocketAddr>,
        authed: Arc<AtomicBool>,
    ) -> RemoteSshHandler {
        RemoteSshHandler {
            state: self.state.clone(),
            accepted_tx: self.accepted_tx.clone(),
            reverse_tx: self.reverse_tx.clone(),
            peer_addr,
            authed,
            accepted_user: None,
            accepted_fingerprint: None,
            authed_via_token: false,
            channels: HashMap::new(),
        }
    }
}

/// Per-connection handler for the SSH server.
pub(super) struct RemoteSshHandler {
    state: DaemonState,
    accepted_tx: mpsc::Sender<IncomingConn>,
    reverse_tx: mpsc::Sender<ReverseProxyHandshake>,
    peer_addr: Option<SocketAddr>,
    authed: Arc<AtomicBool>,
    accepted_user: Option<String>,
    accepted_fingerprint: Option<String>,
    /// True when auth succeeded via a bootstrap token (password auth) rather
    /// than an authorized public key.
    authed_via_token: bool,
    channels: HashMap<ChannelId, Channel<Msg>>,
}

// ---------------------------------------------------------------------------
// Connected impl (tonic transport integration)
// ---------------------------------------------------------------------------

impl Connected for IncomingConn {
    type ConnectInfo = Option<RemoteConnectInfo>;

    fn connect_info(&self) -> Self::ConnectInfo {
        match self {
            Self::Local(_) => None,
            Self::Remote(stream) => Some(stream.info.clone()),
        }
    }
}

// ---------------------------------------------------------------------------
// AsyncRead / AsyncWrite for IncomingConn
// ---------------------------------------------------------------------------

impl tokio::io::AsyncRead for IncomingConn {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match &mut *self {
            IncomingConn::Local(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
            IncomingConn::Remote(stream) => {
                std::pin::Pin::new(&mut stream.stream).poll_read(cx, buf)
            }
        }
    }
}

impl tokio::io::AsyncWrite for IncomingConn {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        match &mut *self {
            IncomingConn::Local(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
            IncomingConn::Remote(stream) => {
                std::pin::Pin::new(&mut stream.stream).poll_write(cx, buf)
            }
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match &mut *self {
            IncomingConn::Local(stream) => std::pin::Pin::new(stream).poll_flush(cx),
            IncomingConn::Remote(stream) => std::pin::Pin::new(&mut stream.stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match &mut *self {
            IncomingConn::Local(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
            IncomingConn::Remote(stream) => {
                std::pin::Pin::new(&mut stream.stream).poll_shutdown(cx)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// server::Server impl
// ---------------------------------------------------------------------------

impl server::Server for RemoteSshServer {
    type Handler = RemoteSshHandler;

    fn new_client(&mut self, peer_addr: Option<SocketAddr>) -> Self::Handler {
        self.new_handler(peer_addr, Arc::new(AtomicBool::new(false)))
    }
}

// ---------------------------------------------------------------------------
// server::Handler impl
// ---------------------------------------------------------------------------

impl server::Handler for RemoteSshHandler {
    type Error = anyhow::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let (expected_user, authorized_keys_path) = {
            let config = self.state.config.read().await;
            (
                config.server.remote.user.clone(),
                PathBuf::from(&config.server.remote.authorized_keys_path),
            )
        };
        if user != expected_user {
            return Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            });
        }
        let candidate = key.public_key.clone();
        let authorized = tokio::task::spawn_blocking(move || {
            super::authorized_keys::is_authorized_key(&authorized_keys_path, &candidate)
        })
        .await
        .map_err(|e| anyhow!("authorized_keys check panicked: {e}"))??;
        if !authorized {
            return Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            });
        }
        self.authed.store(true, Ordering::Release);
        self.accepted_user = Some(user.to_string());
        self.accepted_fingerprint = Some(key.public_key.fingerprint(HashAlg::Sha256).to_string());
        Ok(Auth::Accept)
    }

    /// Token-based bootstrap auth. The client passes a short-lived token
    /// (issued by `xho token gen`) or matches the configured `bootstrap_token`
    /// as the SSH password. Accepting here lets the client open a gRPC channel
    /// and call `BootstrapAuthorize` to register its public key.
    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        let (expected_user, bootstrap_token, resolver) = {
            let config = self.state.config.read().await;
            let expected = config.server.remote.user.clone();
            let bt = config.server.remote.bootstrap_token.clone();
            let resolver = bt.as_ref().map(|_| config.secret_resolver(None));
            (expected, bt, resolver)
        };
        if user != expected_user {
            return Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            });
        }
        // Dynamic tokens issued by `xho token gen` (also sweeps expired ones).
        if self.state.token_store.validate(password).await {
            self.authed.store(true, Ordering::Release);
            self.authed_via_token = true;
            self.accepted_user = Some(user.to_string());
            self.accepted_fingerprint = Some("token".to_string());
            info!(peer = ?self.peer_addr, user = %user, "SSH auth via dynamic token");
            return Ok(Auth::Accept);
        }
        // Fixed bootstrap_token from config — supports plaintext + vault:/env:/file:.
        if let (Some(bt), Some(resolver)) = (bootstrap_token, resolver) {
            let resolved_res = tokio::task::spawn_blocking(move || {
                let secret = Secret::from_reference(&bt);
                secret.resolve(&resolver)
            })
            .await
            .map_err(|e| anyhow!("bootstrap_token resolution panicked: {e}"))?;
            match resolved_res {
                Ok(resolved) if !resolved.is_empty() => {
                    let ok: bool = password.as_bytes().ct_eq(resolved.as_bytes()).into();
                    if ok {
                        self.authed.store(true, Ordering::Release);
                        self.authed_via_token = true;
                        self.accepted_user = Some(user.to_string());
                        self.accepted_fingerprint = Some("bootstrap-token".to_string());
                        info!(peer = ?self.peer_addr, user = %user, "SSH auth via bootstrap_token");
                        return Ok(Auth::Accept);
                    }
                }
                Ok(_) => {} // empty resolved value, treat as no match
                Err(e) => {
                    warn!(peer = ?self.peer_addr, error = %e, "failed to resolve bootstrap_token");
                }
            }
        }
        Ok(Auth::Reject {
            proceed_with_methods: None,
            partial_success: false,
        })
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if self.channels.len() >= MAX_OPEN_CHANNELS_PER_SESSION {
            warn!(
                peer = ?self.peer_addr,
                limit = MAX_OPEN_CHANNELS_PER_SESSION,
                "rejecting SSH session channel: per-connection channel limit reached"
            );
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        }
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&channel);
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&channel);
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&channel);
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        // Determine if this is a reverse proxy subsystem request.
        let reverse_enabled = {
            let config = self.state.config.read().await;
            config.server.remote.reverse_proxy_enable
        };
        // Check for reverse proxy subsystem: "xho-reverse" or "xho-reverse:<node_name>"
        let reverse_prefix = format!("{}:", reverse_proxy_subsystem_name());
        let (is_reverse, rp_node_name) = if name == reverse_proxy_subsystem_name() {
            (true, String::new())
        } else if let Some(rest) = name.strip_prefix(&reverse_prefix) {
            (true, rest.to_string())
        } else {
            (false, String::new())
        };

        if name != remote_subsystem_name() && !(is_reverse && reverse_enabled) {
            self.channels.remove(&channel);
            session.channel_failure(channel)?;
            return Ok(());
        }

        if is_reverse && self.authed_via_token {
            warn!(
                peer = ?self.peer_addr,
                user = ?self.accepted_user,
                "rejecting reverse proxy registration authenticated by token"
            );
            self.channels.remove(&channel);
            session.channel_failure(channel)?;
            return Ok(());
        }

        let Some(channel_stream) = self.channels.remove(&channel) else {
            session.channel_failure(channel)?;
            return Ok(());
        };

        let fingerprint = self.accepted_fingerprint.clone().unwrap_or_default();
        let info = RemoteConnectInfo {
            peer_addr: self.peer_addr,
            ssh_user: self.accepted_user.clone().unwrap_or_default(),
            public_key_fingerprint: fingerprint.clone(),
            via_token: self.authed_via_token,
        };

        if is_reverse {
            // Validate node name against live static gateways and atomically
            // reserve (or probe & evict dead same-fingerprint predecessor)
            // BEFORE sending `channel_success` so conflicts fail cleanly.
            let reserved_names = self.state.static_gateway_names().await;
            let reservation = match self
                .state
                .reverse_proxy_registry
                .try_reserve(&rp_node_name, &reserved_names, &fingerprint, self.peer_addr)
                .await
            {
                Ok(res) => res,
                Err(ReserveError::ConflictAlive {
                    node_name,
                    existing_peer,
                    existing_fingerprint,
                }) => {
                    warn!(
                        node = %node_name,
                        existing_peer = ?existing_peer,
                        incoming_peer = ?self.peer_addr,
                        same_key = (existing_fingerprint == fingerprint),
                        "rejecting duplicate reverse proxy node; existing connection is alive"
                    );
                    session.channel_failure(channel)?;
                    return Ok(());
                }
                Err(err) => {
                    warn!(
                        node = %rp_node_name,
                        peer = ?self.peer_addr,
                        error = %err,
                        "rejecting reverse proxy subsystem request"
                    );
                    session.channel_failure(channel)?;
                    return Ok(());
                }
            };

            session.channel_success(channel)?;
            self.reverse_tx
                .send(ReverseProxyHandshake {
                    stream: channel_stream.into_stream(),
                    node_name: rp_node_name,
                    info,
                    reservation,
                })
                .await
                .map_err(|_| anyhow!("reverse proxy incoming queue closed"))?;
        } else {
            session.channel_success(channel)?;
            self.accepted_tx
                .send(IncomingConn::Remote(Box::new(RemoteChannelStream {
                    stream: channel_stream.into_stream(),
                    info,
                })))
                .await
                .map_err(|_| anyhow!("remote incoming queue closed"))?;
        }
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        _address: &str,
        _port: &mut u32,
        _session: &mut server::Session,
    ) -> Result<bool, Self::Error> {
        Ok(false)
    }

    async fn streamlocal_forward(
        &mut self,
        _socket_path: &str,
        _session: &mut server::Session,
    ) -> Result<bool, Self::Error> {
        Ok(false)
    }
}

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

/// Load host keys from the specified file path.
pub(super) fn load_host_keys(path: &Path) -> Result<Vec<ssh_key::PrivateKey>> {
    use anyhow::Context;

    Ok(vec![
        ssh_key::PrivateKey::read_openssh_file(path)
            .with_context(|| format!("failed to read host key {}", path.display()))?,
    ])
}
