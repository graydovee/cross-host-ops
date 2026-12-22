// Unified outbound SSH transport layer.
//
// Centralizes TCP connection setup (with OS SO_KEEPALIVE + TCP_NODELAY),
// cancellable stream wrapping (so KEX/auth timeouts immediately terminate any
// detached russh Session::run task and close the TCP socket), unified client
// handler (host-key verification via spawn_blocking, remote SSH banner capture,
// and per-channel exit-status tracking), explicit per-phase timeouts, and
// best-effort off-lock disconnection.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use parking_lot::Mutex;
use russh::client::{self, AuthResult, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::{
    HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate, load_secret_key, ssh_key,
};
use russh::{Channel, ChannelId, ChannelMsg, MethodKind, Sig};
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::config::{AppConfig, HostKeyPolicy, MfaConfig};
use crate::daemon::gateway::auth::{
    AuthPrompt, AuthPrompter, SharedHostKeyRejection, generate_totp, new_shared_rejection,
    verify_host_key,
};

/// Default idle duration before OS TCP keepalive probes start.
pub const DEFAULT_TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
/// Default interval between OS TCP keepalive probes.
pub const DEFAULT_TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
/// Default maximum failed OS TCP keepalive probes before kernel drops the socket.
pub const DEFAULT_TCP_KEEPALIVE_RETRIES: u32 = 3;
/// Default maximum unanswered SSH keepalive pings before russh closes the session.
pub const DEFAULT_SSH_KEEPALIVE_MAX: usize = 3;
/// Cap on keyboard-interactive authentication challenge/response rounds.
pub const DEFAULT_KBD_INTERACTIVE_MAX_ROUNDS: usize = 8;
/// Maximum time spent sending a polite SSH_MSG_DISCONNECT before forcing teardown.
pub const DEFAULT_DISCONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Shared per-channel exit-status map populated by [`SshClientHandler`].
pub type ChannelExitMap = Arc<Mutex<HashMap<ChannelId, u32>>>;

// ---------------------------------------------------------------------------
// OS TCP keepalive helpers
// ---------------------------------------------------------------------------

/// OS-level TCP keepalive parameters applied via `socket2::TcpKeepalive`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpKeepaliveConfig {
    pub idle: Duration,
    pub interval: Duration,
    pub retries: u32,
}

impl Default for TcpKeepaliveConfig {
    fn default() -> Self {
        Self {
            idle: DEFAULT_TCP_KEEPALIVE_IDLE,
            interval: DEFAULT_TCP_KEEPALIVE_INTERVAL,
            retries: DEFAULT_TCP_KEEPALIVE_RETRIES,
        }
    }
}

/// Enable `TCP_NODELAY` and OS-level `SO_KEEPALIVE` probes on a Tokio `TcpStream`.
///
/// Works on both outbound client sockets and server-accepted sockets so half-open
/// connections (sleep, Wi-Fi switch, NAT blackhole) are reaped by the OS kernel
/// even when no application-layer traffic is flowing.
pub fn apply_tcp_keepalive(stream: &TcpStream, cfg: TcpKeepaliveConfig) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let sock_ref = SockRef::from(stream);
    let keepalive = TcpKeepalive::new().with_time(cfg.idle);

    #[cfg(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_os = "illumos",
        target_os = "ios",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "windows",
        target_os = "cygwin",
    ))]
    let keepalive = keepalive.with_interval(cfg.interval);

    #[cfg(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_os = "illumos",
        target_os = "ios",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "windows",
        target_os = "cygwin",
    ))]
    let keepalive = keepalive.with_retries(cfg.retries);

    sock_ref.set_tcp_keepalive(&keepalive)
}

/// Open a TCP connection to `host:port` within `connect_timeout`, enabling
/// `TCP_NODELAY` and OS `SO_KEEPALIVE`.
pub async fn connect_tcp_with_keepalive(
    host: &str,
    port: u16,
    connect_timeout: Duration,
    keepalive: TcpKeepaliveConfig,
) -> Result<TcpStream> {
    let stream = timeout(connect_timeout, TcpStream::connect((host, port)))
        .await
        .map_err(|_| {
            anyhow!("timed out connecting TCP to {host}:{port} after {connect_timeout:?}")
        })?
        .with_context(|| format!("failed to connect TCP to {host}:{port}"))?;

    if let Err(error) = stream.set_nodelay(true) {
        warn!(host, port, error = %error, "failed to enable TCP_NODELAY");
    }
    if let Err(error) = apply_tcp_keepalive(&stream, keepalive) {
        warn!(host, port, error = %error, "failed to configure OS TCP keepalive");
    }
    Ok(stream)
}

// ---------------------------------------------------------------------------
// CancellableStream: guarantees russh Session::run exits on cancel/timeout
// ---------------------------------------------------------------------------

/// Wraps an async byte stream (typically [`TcpStream`]) with a [`CancellationToken`].
///
/// When `cancel` is triggered, every pending or future `poll_read` / `poll_write` /
/// `poll_flush` / `poll_shutdown` immediately wakes and returns
/// `io::ErrorKind::ConnectionAborted`. Passing this wrapper into
/// `russh::client::connect_stream` ensures that cancelling a handshake or auth
/// future (e.g. via `tokio::time::timeout`) immediately tears down the detached
/// `russh::client::Session::run` task and closes the underlying TCP socket.
pub struct CancellableStream<S = TcpStream> {
    inner: S,
    cancel: CancellationToken,
    cancelled_fut: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl<S> CancellableStream<S> {
    pub fn new(inner: S, cancel: CancellationToken) -> Self {
        let cancelled_fut = Box::pin(cancel.clone().cancelled_owned());
        Self {
            inner,
            cancel,
            cancelled_fut,
        }
    }

    pub fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    fn poll_cancelled(&mut self, cx: &mut TaskContext<'_>) -> Option<io::Error> {
        if self.cancel.is_cancelled() || self.cancelled_fut.as_mut().poll(cx).is_ready() {
            Some(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "SSH transport cancelled",
            ))
        } else {
            None
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CancellableStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(err) = self.poll_cancelled(cx) {
            return Poll::Ready(Err(err));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CancellableStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(err) = self.poll_cancelled(cx) {
            return Poll::Ready(Err(err));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if let Some(err) = self.poll_cancelled(cx) {
            return Poll::Ready(Err(err));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if let Some(err) = self.poll_cancelled(cx) {
            return Poll::Ready(Err(err));
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// RAII guard that cancels a [`CancellationToken`] on drop unless explicitly disarmed.
struct CancelOnDrop {
    token: CancellationToken,
    armed: bool,
}

impl CancelOnDrop {
    fn new(token: CancellationToken) -> Self {
        Self { token, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if self.armed {
            self.token.cancel();
        }
    }
}

// ---------------------------------------------------------------------------
// Remote SSH banner detection
// ---------------------------------------------------------------------------

/// Returns `true` when an SSH server identification banner indicates OpenSSH on
/// Windows (e.g. `SSH-2.0-OpenSSH_for_Windows_9.5`).
pub fn is_windows_ssh_banner(banner: &str) -> bool {
    banner.to_ascii_lowercase().contains("openssh_for_windows")
}

/// Byte-slice convenience wrapper around [`is_windows_ssh_banner`].
pub fn is_windows_ssh_banner_bytes(raw: &[u8]) -> bool {
    let text = String::from_utf8_lossy(raw);
    is_windows_ssh_banner(&text)
}

// ---------------------------------------------------------------------------
// Unified SshClientHandler
// ---------------------------------------------------------------------------

enum HostKeyMode {
    Policy {
        host: String,
        port: u16,
        known_hosts_path: PathBuf,
        policy: HostKeyPolicy,
        rejection: SharedHostKeyRejection,
    },
    Capture {
        captured: Arc<Mutex<Option<ssh_key::PublicKey>>>,
    },
}

/// Unified `russh::client::Handler` enforcing host-key verification (via
/// `spawn_blocking` so `known_hosts` disk I/O never stalls async workers),
/// capturing the remote server SSH identification banner, and recording channel
/// exit statuses.
pub struct SshClientHandler {
    host_key_mode: HostKeyMode,
    remote_banner: Arc<Mutex<Option<String>>>,
    exit_codes: ChannelExitMap,
}

impl SshClientHandler {
    /// Construct a policy-enforcing client handler.
    pub fn with_policy(
        host: impl Into<String>,
        port: u16,
        known_hosts_path: impl Into<PathBuf>,
        policy: HostKeyPolicy,
        rejection: SharedHostKeyRejection,
        remote_banner: Arc<Mutex<Option<String>>>,
        exit_codes: ChannelExitMap,
    ) -> Self {
        Self {
            host_key_mode: HostKeyMode::Policy {
                host: host.into(),
                port,
                known_hosts_path: known_hosts_path.into(),
                policy,
                rejection,
            },
            remote_banner,
            exit_codes,
        }
    }

    /// Construct a capture-only handler for `fetch_host_key` probes.
    pub fn capture_only(
        captured: Arc<Mutex<Option<ssh_key::PublicKey>>>,
        remote_banner: Arc<Mutex<Option<String>>>,
    ) -> Self {
        Self {
            host_key_mode: HostKeyMode::Capture { captured },
            remote_banner,
            exit_codes: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl client::Handler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let key = server_public_key.public_key();
        match &self.host_key_mode {
            HostKeyMode::Capture { captured } => {
                *captured.lock() = Some(key);
                Ok(true)
            }
            HostKeyMode::Policy {
                host,
                port,
                known_hosts_path,
                policy,
                rejection,
            } => {
                let host = host.clone();
                let port = *port;
                let known_hosts_path = known_hosts_path.clone();
                let policy = *policy;
                let verify_result = tokio::task::spawn_blocking(move || {
                    verify_host_key(&host, port, &key, &known_hosts_path, policy)
                })
                .await;

                match verify_result {
                    Ok(Ok(())) => Ok(true),
                    Ok(Err(rej)) => {
                        *rejection.lock().expect("host key mutex poisoned") = Some(rej);
                        Ok(false)
                    }
                    Err(join_err) => {
                        warn!(error = %join_err, "host-key verification blocking task failed");
                        Ok(false)
                    }
                }
            }
        }
    }

    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        _names: &russh::Names,
        session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let banner = String::from_utf8_lossy(session.remote_sshid())
            .trim()
            .to_string();
        if !banner.is_empty() {
            *self.remote_banner.lock() = Some(banner);
        }
        Ok(())
    }

    async fn exit_status(
        &mut self,
        channel: ChannelId,
        exit_status: u32,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.exit_codes.lock().insert(channel, exit_status);
        Ok(())
    }

    async fn exit_signal(
        &mut self,
        channel: ChannelId,
        _signal_name: Sig,
        _core_dumped: bool,
        _error_message: &str,
        _lang_tag: &str,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.exit_codes.lock().insert(channel, 255);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Connection establishment & lifecycle
// ---------------------------------------------------------------------------

/// Configuration for establishing an outbound SSH connection.
#[derive(Clone, Debug)]
pub struct SshConnectOptions {
    pub host: String,
    pub port: u16,
    pub connect_timeout: Duration,
    pub keepalive_interval: Option<Duration>,
    pub keepalive_max: usize,
    pub inactivity_timeout: Option<Duration>,
    pub tcp_keepalive: TcpKeepaliveConfig,
    pub known_hosts_path: PathBuf,
    pub host_key_policy: HostKeyPolicy,
}

impl SshConnectOptions {
    /// Build options from daemon [`AppConfig`] and an explicit `known_hosts_path`.
    pub fn from_app_config(
        host: impl Into<String>,
        port: u16,
        config: &AppConfig,
        known_hosts_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            host: host.into(),
            port,
            connect_timeout: config.ssh.connect_timeout,
            keepalive_interval: Some(config.ssh.keepalive_interval),
            keepalive_max: DEFAULT_SSH_KEEPALIVE_MAX,
            inactivity_timeout: config.ssh.inactivity_timeout,
            tcp_keepalive: TcpKeepaliveConfig {
                idle: config.ssh.keepalive_interval,
                ..TcpKeepaliveConfig::default()
            },
            known_hosts_path: known_hosts_path.into(),
            host_key_policy: config.ssh.host_key_policy,
        }
    }
}

/// An established outbound SSH connection owning its `russh` handle, transport
/// cancellation token, captured remote banner, and per-channel exit-status map.
pub struct SshConnection {
    pub handle: Handle<SshClientHandler>,
    cancel: CancellationToken,
    remote_banner: Arc<Mutex<Option<String>>>,
    exit_codes: ChannelExitMap,
}

impl std::fmt::Debug for SshConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshConnection")
            .field("is_closed", &self.is_closed())
            .field("remote_banner", &self.remote_banner())
            .finish()
    }
}

impl SshConnection {
    pub fn handle(&self) -> &Handle<SshClientHandler> {
        &self.handle
    }

    pub fn handle_mut(&mut self) -> &mut Handle<SshClientHandler> {
        &mut self.handle
    }

    pub fn is_closed(&self) -> bool {
        self.handle.is_closed() || self.cancel.is_cancelled()
    }

    pub fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    /// Returns the remote server's SSH identification banner captured during KEX
    /// (e.g. `SSH-2.0-OpenSSH_for_Windows_9.5`).
    pub fn remote_banner(&self) -> Option<String> {
        self.remote_banner.lock().clone()
    }

    /// Returns `true` if the remote SSH server identified itself as `OpenSSH_for_Windows`.
    pub fn remote_is_windows(&self) -> bool {
        self.remote_banner
            .lock()
            .as_deref()
            .is_some_and(is_windows_ssh_banner)
    }

    /// Shared map populated with exit codes for channels opened on this handle.
    pub fn exit_codes(&self) -> ChannelExitMap {
        self.exit_codes.clone()
    }

    /// Immediately cancel the underlying transport stream so the background
    /// `russh` session task exits and closes its TCP socket.
    pub fn abort_transport(&self) {
        self.cancel.cancel();
    }

    /// Gracefully disconnect (best-effort, bounded by [`DEFAULT_DISCONNECT_TIMEOUT`])
    /// and cancel the underlying stream so no task or FD lingers.
    pub async fn disconnect_best_effort(self) {
        disconnect_handle_best_effort(&self.handle, Some(&self.cancel)).await;
    }

    /// Split into raw parts when a caller needs independent ownership of the
    /// handle, exit map, and transport cancel token.
    pub fn into_parts(
        self,
    ) -> (
        Handle<SshClientHandler>,
        ChannelExitMap,
        CancellationToken,
        Option<String>,
    ) {
        let banner = self.remote_banner();
        (self.handle, self.exit_codes, self.cancel, banner)
    }
}

/// Establish an outbound SSH transport (TCP + OS keepalive + KEX + host-key check)
/// with strict cancellation cleanup on timeout or error.
pub async fn connect_ssh(opts: &SshConnectOptions) -> Result<SshConnection> {
    let tcp = connect_tcp_with_keepalive(
        &opts.host,
        opts.port,
        opts.connect_timeout,
        opts.tcp_keepalive,
    )
    .await?;

    let cancel = CancellationToken::new();
    let mut guard = CancelOnDrop::new(cancel.clone());
    let stream = CancellableStream::new(tcp, cancel.clone());

    let rejection = new_shared_rejection();
    let remote_banner = Arc::new(Mutex::new(None));
    let exit_codes = Arc::new(Mutex::new(HashMap::new()));
    let handler = SshClientHandler::with_policy(
        &opts.host,
        opts.port,
        &opts.known_hosts_path,
        opts.host_key_policy,
        rejection.clone(),
        remote_banner.clone(),
        exit_codes.clone(),
    );

    let client_config = client::Config {
        keepalive_interval: opts.keepalive_interval,
        keepalive_max: opts.keepalive_max,
        inactivity_timeout: opts.inactivity_timeout,
        nodelay: true,
        ..Default::default()
    };

    let handle = match timeout(
        opts.connect_timeout,
        client::connect_stream(Arc::new(client_config), stream, handler),
    )
    .await
    {
        Err(_) => bail!(
            "timed out completing SSH handshake with {}:{} after {:?}",
            opts.host,
            opts.port,
            opts.connect_timeout
        ),
        Ok(Err(error)) => {
            if let Some(rej) = rejection.lock().expect("host key mutex poisoned").take() {
                return Err(anyhow::Error::new(rej));
            }
            return Err(error)
                .with_context(|| format!("SSH handshake failed with {}:{}", opts.host, opts.port));
        }
        Ok(Ok(handle)) => handle,
    };

    // Handshake succeeded; hand cancellation ownership to SshConnection.
    guard.disarm();
    Ok(SshConnection {
        handle,
        cancel,
        remote_banner,
        exit_codes,
    })
}

/// Perform a handshake-only SSH probe to retrieve a remote endpoint's public
/// host key within `connect_timeout`, guaranteeing zero leaked tasks or sockets.
pub async fn fetch_host_key_with_timeout(
    host: &str,
    port: u16,
    connect_timeout: Duration,
) -> Result<ssh_key::PublicKey> {
    let tcp =
        connect_tcp_with_keepalive(host, port, connect_timeout, TcpKeepaliveConfig::default())
            .await?;

    let cancel = CancellationToken::new();
    let _guard = CancelOnDrop::new(cancel.clone());
    let stream = CancellableStream::new(tcp, cancel.clone());

    let captured = Arc::new(Mutex::new(None));
    let remote_banner = Arc::new(Mutex::new(None));
    let handler = SshClientHandler::capture_only(captured.clone(), remote_banner);

    let client_config = client::Config {
        inactivity_timeout: Some(connect_timeout),
        nodelay: true,
        ..Default::default()
    };

    let handle = timeout(
        connect_timeout,
        client::connect_stream(Arc::new(client_config), stream, handler),
    )
    .await
    .map_err(|_| anyhow!("timed out fetching host key from {host}:{port}"))?
    .with_context(|| format!("failed to connect to {host}:{port}"))?;

    let host_key = captured
        .lock()
        .clone()
        .ok_or_else(|| anyhow!("server {host}:{port} did not present a host key"))?;

    disconnect_handle_best_effort(&handle, Some(&cancel)).await;
    Ok(host_key)
}

// ---------------------------------------------------------------------------
// Per-phase timeout helpers for authentication & channel setup
// ---------------------------------------------------------------------------

/// Query the server's preferred RSA signature hash algorithm within `phase_timeout`.
pub async fn best_supported_rsa_hash_timeout(
    handle: &Handle<SshClientHandler>,
    pubkey_accepted_algorithms: Option<&str>,
    phase_timeout: Duration,
) -> Result<Option<HashAlg>> {
    if wants_legacy_ssh_rsa(pubkey_accepted_algorithms) {
        return Ok(None);
    }
    let alg = timeout(phase_timeout, handle.best_supported_rsa_hash())
        .await
        .map_err(|_| anyhow!("timed out negotiating RSA hash algorithm after {phase_timeout:?}"))?
        .context("failed to query server RSA hash support")?
        .flatten();
    Ok(alg)
}

/// Authenticate with an SSH private key (loaded off the async runtime via
/// `spawn_blocking`), falling through to keyboard-interactive MFA on partial
/// success. Every SSH protocol round-trip is bounded by `phase_timeout`.
#[allow(clippy::too_many_arguments)]
pub async fn authenticate_publickey_timeout(
    conn: &mut SshConnection,
    user: &str,
    identity_file: &str,
    gateway_name: &str,
    mfa: Option<&MfaConfig>,
    pubkey_accepted_algorithms: Option<&str>,
    auth_prompter: Option<&AuthPrompter>,
    phase_timeout: Duration,
) -> Result<()> {
    let key_path = identity_file.to_string();
    let key = tokio::task::spawn_blocking(move || load_secret_key(&key_path, None))
        .await
        .context("secret key loader task panicked")?
        .with_context(|| format!("failed to load key {identity_file}"))?;

    let hash_alg =
        best_supported_rsa_hash_timeout(&conn.handle, pubkey_accepted_algorithms, phase_timeout)
            .await?;

    let auth = timeout(
        phase_timeout,
        conn.handle
            .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg)),
    )
    .await
    .map_err(|_| anyhow!("timed out during SSH publickey authentication after {phase_timeout:?}"))?
    .context("SSH publickey authentication error")?;

    if auth.success() {
        return Ok(());
    }

    match auth {
        AuthResult::Failure {
            remaining_methods,
            partial_success,
        } if partial_success && remaining_methods.contains(&MethodKind::KeyboardInteractive) => {
            authenticate_keyboard_interactive_timeout(
                &mut conn.handle,
                user,
                gateway_name,
                mfa,
                auth_prompter,
                phase_timeout,
                DEFAULT_KBD_INTERACTIVE_MAX_ROUNDS,
            )
            .await?;
            info!(user = %user, "SSH keyboard-interactive MFA succeeded");
            Ok(())
        }
        _ => bail!("SSH publickey authentication failed for {user}"),
    }
}

/// Authenticate with a plaintext password within `phase_timeout`.
pub async fn authenticate_password_timeout(
    conn: &mut SshConnection,
    user: &str,
    password: &str,
    phase_timeout: Duration,
) -> Result<()> {
    let auth = timeout(
        phase_timeout,
        conn.handle.authenticate_password(user, password),
    )
    .await
    .map_err(|_| anyhow!("timed out during SSH password authentication after {phase_timeout:?}"))?
    .context("SSH password authentication error")?;

    if auth.success() {
        return Ok(());
    }
    bail!("SSH password authentication failed for {user}")
}

/// Run keyboard-interactive authentication (typically MFA) with a hard cap on
/// challenge rounds (`max_rounds`), `Zeroizing<String>` response handling, and
/// `phase_timeout` on every SSH protocol exchange.
pub async fn authenticate_keyboard_interactive_timeout(
    handle: &mut Handle<SshClientHandler>,
    user: &str,
    gateway_name: &str,
    mfa: Option<&MfaConfig>,
    auth_prompter: Option<&AuthPrompter>,
    phase_timeout: Duration,
    max_rounds: usize,
) -> Result<()> {
    let mut reply = timeout(
        phase_timeout,
        handle.authenticate_keyboard_interactive_start(user, Option::<String>::None),
    )
    .await
    .map_err(|_| {
        anyhow!("timed out starting SSH keyboard-interactive auth after {phase_timeout:?}")
    })?
    .context("SSH keyboard-interactive start error")?;

    let cap = max_rounds.max(1);
    for round in 0..cap {
        match reply {
            KeyboardInteractiveAuthResponse::Success => return Ok(()),
            KeyboardInteractiveAuthResponse::Failure { .. } => {
                bail!("SSH keyboard-interactive authentication failed for {user}");
            }
            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                let mut responses: Vec<Zeroizing<String>> = Vec::with_capacity(prompts.len());
                for prompt in prompts {
                    let answer = if let Some(mfa) = mfa {
                        if !mfa.totp_secret_base32.is_empty() && round == 0 {
                            Zeroizing::new(generate_totp(mfa)?)
                        } else if let Some(prompter) = auth_prompter {
                            Zeroizing::new(
                                prompter(AuthPrompt {
                                    gateway_name: gateway_name.to_string(),
                                    message: prompt.prompt.to_string(),
                                    secret: !prompt.echo,
                                })
                                .await?,
                            )
                        } else if !mfa.totp_secret_base32.is_empty() {
                            bail!(
                                "SSH keyboard-interactive MFA rejected configured TOTP code for {user}"
                            );
                        } else {
                            bail!("keyboard-interactive MFA requires an auth prompt handler");
                        }
                    } else if let Some(prompter) = auth_prompter {
                        Zeroizing::new(
                            prompter(AuthPrompt {
                                gateway_name: gateway_name.to_string(),
                                message: prompt.prompt.to_string(),
                                secret: !prompt.echo,
                            })
                            .await?,
                        )
                    } else {
                        bail!("keyboard-interactive MFA requires an auth prompt handler");
                    };
                    responses.push(answer);
                }

                // russh expects Vec<String>; clone out just for the send call and
                // drop the Zeroizing guards immediately afterward.
                let wire_responses: Vec<String> =
                    responses.iter().map(|s| s.as_str().to_string()).collect();
                drop(responses);

                reply = timeout(
                    phase_timeout,
                    handle.authenticate_keyboard_interactive_respond(wire_responses),
                )
                .await
                .map_err(|_| {
                    anyhow!(
                        "timed out waiting for SSH keyboard-interactive reply after {phase_timeout:?}"
                    )
                })?
                .context("SSH keyboard-interactive respond error")?;
            }
        }
    }

    bail!("SSH keyboard-interactive authentication exceeded maximum rounds ({cap}) for {user}")
}

/// Open a session channel within `phase_timeout`.
pub async fn open_session_channel_timeout(
    conn: &SshConnection,
    phase_timeout: Duration,
) -> Result<Channel<client::Msg>> {
    timeout(phase_timeout, conn.handle.channel_open_session())
        .await
        .map_err(|_| anyhow!("timed out opening SSH session channel after {phase_timeout:?}"))?
        .context("failed to open SSH session channel")
}

/// Request an SSH subsystem on an open channel and wait for the server's
/// `SSH_MSG_CHANNEL_SUCCESS` / `SSH_MSG_CHANNEL_FAILURE` reply within
/// `phase_timeout`.
pub async fn request_subsystem_timeout(
    channel: &mut Channel<client::Msg>,
    subsystem: &str,
    phase_timeout: Duration,
) -> Result<()> {
    timeout(phase_timeout, async {
        channel
            .request_subsystem(true, subsystem)
            .await
            .with_context(|| format!("failed to send SSH subsystem request '{subsystem}'"))?;
        loop {
            match channel.wait().await {
                Some(ChannelMsg::Success) => return Ok(()),
                Some(ChannelMsg::Failure) => {
                    bail!("SSH server rejected subsystem '{subsystem}' (ChannelFailure)");
                }
                Some(ChannelMsg::Close) | None => {
                    bail!("SSH channel closed while starting subsystem '{subsystem}'");
                }
                Some(ChannelMsg::WindowAdjusted { .. }) => continue,
                Some(other) => {
                    warn!(
                        subsystem,
                        msg = ?other,
                        "unexpected SSH channel message while awaiting subsystem reply"
                    );
                }
            }
        }
    })
    .await
    .map_err(|_| {
        anyhow!("timed out waiting for SSH subsystem '{subsystem}' reply after {phase_timeout:?}")
    })?
}

/// Send a polite `SSH_MSG_DISCONNECT` off-lock (bounded by
/// [`DEFAULT_DISCONNECT_TIMEOUT`]), then trigger `cancel` (if provided) so the
/// underlying stream and `Session::run` task exit promptly even on a dead link.
pub async fn disconnect_handle_best_effort<H: client::Handler>(
    handle: &Handle<H>,
    cancel: Option<&CancellationToken>,
) {
    if !handle.is_closed() {
        let _ = timeout(
            DEFAULT_DISCONNECT_TIMEOUT,
            handle.disconnect(russh::Disconnect::ByApplication, "closing", "en"),
        )
        .await;
    }
    if let Some(token) = cancel {
        token.cancel();
    }
}

fn wants_legacy_ssh_rsa(pubkey_accepted_algorithms: Option<&str>) -> bool {
    let Some(value) = pubkey_accepted_algorithms else {
        return false;
    };
    value
        .split(',')
        .map(str::trim)
        .any(|item| item == "ssh-rsa" || item == "+ssh-rsa")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn detects_windows_openssh_banner() {
        assert!(is_windows_ssh_banner("SSH-2.0-OpenSSH_for_Windows_9.5"));
        assert!(is_windows_ssh_banner("SSH-2.0-openssh_for_windows_8.1"));
        assert!(is_windows_ssh_banner_bytes(
            b"SSH-2.0-OpenSSH_for_Windows_9.5\r\n"
        ));
        assert!(!is_windows_ssh_banner("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3"));
        assert!(!is_windows_ssh_banner("SSH-2.0-russh_0.66.2"));
    }

    #[tokio::test]
    async fn cancellable_stream_aborts_blocked_read_immediately() {
        let (mut writer, reader) = tokio::io::duplex(64);
        let cancel = CancellationToken::new();
        let mut cancellable = CancellableStream::new(reader, cancel.clone());

        let read_task = tokio::spawn(async move {
            let mut buf = [0u8; 16];
            cancellable.read(&mut buf).await
        });

        tokio::task::yield_now().await;
        assert!(!read_task.is_finished());

        cancel.cancel();

        let err = timeout(Duration::from_secs(1), read_task)
            .await
            .expect("cancelled read must wake immediately")
            .expect("task should not panic")
            .expect_err("cancelled read must return ConnectionAborted");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);

        // Keep writer alive until after cancellation check so EOF wasn't the trigger.
        let _ = writer.shutdown().await;
    }

    #[tokio::test]
    async fn connect_tcp_with_keepalive_succeeds_on_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let accept_task = tokio::spawn(async move { listener.accept().await });
        let client = connect_tcp_with_keepalive(
            "127.0.0.1",
            addr.port(),
            Duration::from_secs(2),
            TcpKeepaliveConfig::default(),
        )
        .await
        .expect("loopback TCP connect with keepalive should succeed");
        assert!(client.nodelay().unwrap_or(false));

        let (server_stream, _) = accept_task.await.unwrap().unwrap();
        apply_tcp_keepalive(&server_stream, TcpKeepaliveConfig::default())
            .expect("applying keepalive on accepted socket should succeed");
    }

    #[tokio::test]
    async fn connect_ssh_kex_timeout_cancels_transport_and_closes_socket() {
        // Server accepts TCP and sends an SSH banner, then stalls mid-KEX.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (peer_closed_tx, peer_closed_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await;
            // Read client KEXINIT and then wait until client drops/closes socket.
            let mut buf = [0u8; 4096];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => {
                        let _ = peer_closed_tx.send(());
                        break;
                    }
                    Ok(_) => {}
                }
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let opts = SshConnectOptions {
            host: "127.0.0.1".to_string(),
            port: addr.port(),
            connect_timeout: Duration::from_millis(150),
            keepalive_interval: Some(Duration::from_millis(50)),
            keepalive_max: 3,
            inactivity_timeout: None,
            tcp_keepalive: TcpKeepaliveConfig::default(),
            known_hosts_path: dir.path().join("known_hosts"),
            host_key_policy: HostKeyPolicy::Strict,
        };

        let err = connect_ssh(&opts)
            .await
            .expect_err("stalled KEX must time out");
        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err:#}"
        );

        // Verify the detached russh Session::run task exited and closed the TCP socket
        // instead of leaking FD/spinning.
        timeout(Duration::from_secs(2), peer_closed_rx)
            .await
            .expect("TCP socket must close promptly after KEX timeout")
            .expect("peer close channel should fire");
    }
}
