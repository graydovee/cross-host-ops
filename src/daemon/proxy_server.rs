// Transparent SSH proxy server.
//
// Listens on the proxy port (default 127.0.0.1:2222). A human runs
// `ssh <node>@<xhod> -p 2222`; the SSH username selects the target. After
// public-key auth against the proxy's authorized_keys, each session channel is
// bridged to a unified [`TargetSession`] obtained via
// [`crate::daemon::session::open_target_session`]: inbound SSH channel
// messages (`Data`, `WindowChange`, `Signal`, `Eof`, `Close`) are consumed
// directly from the bounded `ChannelReadHalf` to preserve RFC 4254 window flow
// control end-to-end, and session events are written back over the inbound
// channel (buffering `ExitStatus`/`ExitSignal` until `Eof` for ConPTY drain).

use std::collections::HashMap;
use std::future::Future;
use std::io::{self, Cursor};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use russh::keys::ssh_key::HashAlg;
use russh::server::{self, Auth, Msg};
use russh::{
    Channel, ChannelId, ChannelMsg, ChannelOpenFailure, ChannelReadHalf, ChannelWriteHalf,
    Disconnect, Pty, Sig,
};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use super::DaemonState;
use super::gateway::auth::HostKeyRejection;
use super::gateway::{GatewayKind, Route};
use super::session::{self, SessionEvent, SessionStream, SessionWriter};
use super::ssh_transport::{TcpKeepaliveConfig, apply_tcp_keepalive};

// -----------------------------------------------------------------------
// Limits & constants
// -----------------------------------------------------------------------

const PRE_AUTH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CONCURRENT_PROXY_CONNECTIONS: usize = 256;
const MAX_OPEN_CHANNELS_PER_SESSION: usize = 64;
const MAX_ENV_VARS_PER_CHANNEL: usize = 64;
/// Upper bound on pre-start buffered input while `prepare_session` is pending.
const MAX_PENDING_SETUP_BYTES: usize = 4 * 1024 * 1024;
const WRITER_CLOSE_TIMEOUT: Duration = Duration::from_millis(500);

// -----------------------------------------------------------------------
// Server + Handler types
// -----------------------------------------------------------------------

#[derive(Clone)]
pub(super) struct ProxySshServer {
    pub state: DaemonState,
    /// Initial/fallback authorized_keys path; `auth_publickey` prefers the live
    /// path from `state.config` (SIGHUP-aware) whenever non-empty.
    pub authorized_keys_path: String,
}

impl ProxySshServer {
    /// Supervised accept loop enforcing OS TCP keepalive, max concurrent
    /// connections, a strict 15-second pre-auth/handshake timeout, and clean
    /// cancellation on daemon shutdown.
    pub(super) async fn serve_on_listener(
        self,
        config: Arc<server::Config>,
        listener: TcpListener,
        cancel: CancellationToken,
    ) -> io::Result<()> {
        let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_PROXY_CONNECTIONS));
        loop {
            let (socket, peer_addr) = tokio::select! {
                _ = cancel.cancelled() => {
                    debug!("proxy SSH server shutting down");
                    return Ok(());
                }
                res = listener.accept() => match res {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(error = %err, "proxy SSH accept error");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                }
            };

            let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                warn!(
                    peer = %peer_addr,
                    limit = MAX_CONCURRENT_PROXY_CONNECTIONS,
                    "rejecting proxy SSH connection: max concurrent connections reached"
                );
                drop(socket);
                continue;
            };

            if let Err(err) = apply_tcp_keepalive(&socket, TcpKeepaliveConfig::default()) {
                debug!(peer = %peer_addr, error = %err, "failed to apply TCP keepalive on accepted proxy SSH socket");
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
                        debug!(peer = %peer_addr, error = %err, "proxy SSH connection setup failed");
                        return;
                    }
                    Err(_) => {
                        warn!(peer = %peer_addr, "proxy SSH banner handshake timed out");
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
                                debug!(peer = %peer_addr, error = %err, "proxy SSH session ended with error");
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
                                    "proxy SSH client failed to authenticate within {:?}",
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
    ) -> ProxySshHandler {
        ProxySshHandler {
            state: self.state.clone(),
            authorized_keys_path: self.authorized_keys_path.clone(),
            peer: peer_addr,
            authed,
            user: None,
            accepted_fingerprint: None,
            channels: HashMap::new(),
            bridges: HashMap::new(),
        }
    }
}

#[derive(Clone)]
struct PtyParams {
    term: String,
    cols: u32,
    rows: u32,
    modes: Vec<(Pty, u32)>,
}

/// Messages buffered during `await_setup` before the downstream `TargetSession`
/// is ready.
enum ProxyMsg {
    Data(Vec<u8>),
    Resize(u32, u32),
    Signal(String),
    Eof,
}

struct ChannelEntry {
    channel: Channel<Msg>,
    options: SessionOptions,
}

struct SessionOptions {
    pty: Option<PtyParams>,
    env: Vec<(String, String)>,
}

/// Dropping a channel or its connection cancels the bridge task (and its RAII
/// audit finalizer / session writer cleanup).
struct Bridge {
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.task.abort();
    }
}

pub(super) struct ProxySshHandler {
    state: DaemonState,
    authorized_keys_path: String,
    peer: Option<SocketAddr>,
    authed: Arc<AtomicBool>,
    user: Option<String>,
    /// SHA-256 fingerprint of the accepted public key (for audit logging).
    accepted_fingerprint: Option<String>,
    channels: HashMap<ChannelId, ChannelEntry>,
    /// Running bridge tasks, keyed by channel id.
    bridges: HashMap<ChannelId, Bridge>,
}

impl server::Server for ProxySshServer {
    type Handler = ProxySshHandler;

    fn new_client(&mut self, peer_addr: Option<SocketAddr>) -> Self::Handler {
        self.new_handler(peer_addr, Arc::new(AtomicBool::new(false)))
    }
}

// -----------------------------------------------------------------------
// Signal name conversion helpers
// -----------------------------------------------------------------------

fn sig_to_name(signal: &Sig) -> String {
    match signal {
        Sig::ABRT => "ABRT".to_string(),
        Sig::ALRM => "ALRM".to_string(),
        Sig::FPE => "FPE".to_string(),
        Sig::HUP => "HUP".to_string(),
        Sig::ILL => "ILL".to_string(),
        Sig::INT => "INT".to_string(),
        Sig::KILL => "KILL".to_string(),
        Sig::PIPE => "PIPE".to_string(),
        Sig::QUIT => "QUIT".to_string(),
        Sig::SEGV => "SEGV".to_string(),
        Sig::TERM => "TERM".to_string(),
        Sig::USR1 => "USR1".to_string(),
        Sig::Custom(name) => name.clone(),
    }
}

fn sig_from_name(name: &str) -> Sig {
    let trimmed = name.trim().strip_prefix("SIG").unwrap_or(name.trim());
    match trimmed.to_ascii_uppercase().as_str() {
        "ABRT" => Sig::ABRT,
        "ALRM" => Sig::ALRM,
        "FPE" => Sig::FPE,
        "HUP" => Sig::HUP,
        "ILL" => Sig::ILL,
        "INT" => Sig::INT,
        "KILL" => Sig::KILL,
        "PIPE" => Sig::PIPE,
        "QUIT" => Sig::QUIT,
        "SEGV" => Sig::SEGV,
        "TERM" => Sig::TERM,
        "USR1" => Sig::USR1,
        _ => Sig::Custom(trimmed.to_string()),
    }
}

// -----------------------------------------------------------------------
// RAII audit finalizer (guarantees `completed` + `duration_ms` on all exits)
// -----------------------------------------------------------------------

struct ProxyAuditFinalizer {
    caller_source: &'static str,
    target_input: String,
    gateway: String,
    end_target: String,
    gateway_kind: Option<String>,
    session_kind: &'static str,
    started_at: Instant,
    exit_code: Option<i32>,
    error: Option<String>,
    recorded: bool,
}

impl ProxyAuditFinalizer {
    fn set_exit_code(&mut self, code: i32) {
        self.exit_code = Some(code);
    }

    fn set_error(&mut self, err: String) {
        self.error = Some(err);
    }

    fn record_now(&mut self) {
        if self.recorded {
            return;
        }
        self.recorded = true;
        let mut ev = crate::oversight::AuditEvent::new(
            self.caller_source,
            crate::oversight::OperationKind::Proxy.as_str(),
            "completed",
        );
        ev.target_input = Some(self.target_input.clone());
        ev.gateway = Some(self.gateway.clone());
        ev.end_target = Some(self.end_target.clone());
        ev.gateway_kind = self.gateway_kind.clone();
        ev.session_kind = Some(self.session_kind.to_string());
        ev.exit_code = self.exit_code;
        ev.duration_ms = Some(self.started_at.elapsed().as_millis() as u64);
        ev.error = self.error.clone();
        crate::oversight::audit::record(&ev);
    }
}

impl Drop for ProxyAuditFinalizer {
    fn drop(&mut self) {
        self.record_now();
    }
}

// -----------------------------------------------------------------------
// Bridge: drives a TargetSession directly from ChannelReadHalf
// -----------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn spawn_bridge(
    state: &DaemonState,
    user: &str,
    entry: ChannelEntry,
    channel_id: ChannelId,
    server_handle: server::Handle,
    start: SessionStart,
    caller: crate::oversight::Caller,
    bridges: &mut HashMap<ChannelId, Bridge>,
) {
    let state = state.clone();
    let user = user.to_string();
    let cancel = CancellationToken::new();
    let task_cancel = cancel.clone();
    let task = tokio::spawn(async move {
        let (mut channel_read, channel_write) = entry.channel.split();
        run_bridge(
            &state,
            &user,
            &mut channel_read,
            &channel_write,
            &server_handle,
            entry.options,
            start,
            caller,
            task_cancel,
        )
        .await;
    });
    // Prune finished bridges from prior multiplexed channels before inserting.
    bridges.retain(|_, b| !b.task.is_finished());
    bridges.insert(channel_id, Bridge { cancel, task });
}

struct PreparedSession {
    writer: SessionWriter,
    events: SessionStream,
    route: Route,
    gateway_kind: Option<GatewayKind>,
}

#[derive(Debug)]
struct ProxyDeniedError(String);

impl std::fmt::Display for ProxyDeniedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ProxyDeniedError {}

async fn prepare_session(
    state: &DaemonState,
    user: &str,
    pty: &Option<PtyParams>,
    env: &[(String, String)],
    start: &SessionStart,
    caller: &crate::oversight::Caller,
) -> Result<PreparedSession> {
    let resolved = super::state::resolve_target_with_merged_view(state, user)
        .await
        .context("failed to resolve target")?;
    let route = resolved
        .routes
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("no route for target"))?;
    let gateway_kind = state
        .find_gateway_any(&route.gateway_name)
        .await
        .map(|g| g.kind());

    // Oversight review MUST run BEFORE opening or executing anything on the target.
    let command_or_name: String = match start {
        SessionStart::Exec(cmd) => cmd.clone(),
        SessionStart::Shell => "(interactive)".to_string(),
        SessionStart::Subsystem(name) => name.clone(),
    };
    let review_kind = match start {
        SessionStart::Exec(_) => crate::oversight::SessionKind::Exec,
        SessionStart::Shell => crate::oversight::SessionKind::Shell,
        SessionStart::Subsystem(_) => crate::oversight::SessionKind::Subsystem,
    };
    let review_detail = crate::oversight::OperationDetail::SessionOp {
        session_kind: review_kind,
        command_or_name: &command_or_name,
    };
    let review_config = state.config.read().await.clone();
    match state
        .oversight
        .review(
            &review_config,
            &crate::oversight::Operation {
                kind: crate::oversight::OperationKind::Proxy,
                route: &route,
                gateway_kind,
                caller,
                detail: review_detail,
                execution_id: None,
                timeout_ms: None,
            },
        )
        .await
    {
        crate::oversight::ReviewOutcome::Decision(decision)
            if matches!(
                decision.action,
                crate::config::ReviewAction::Deny | crate::config::ReviewAction::Confirm
            ) =>
        {
            let reason = if matches!(decision.action, crate::config::ReviewAction::Confirm) {
                format!("proxy operation requires confirmation: {}", decision.reason)
            } else {
                format!("proxy operation denied: {}", decision.reason)
            };
            return Err(anyhow::Error::new(ProxyDeniedError(reason)));
        }
        crate::oversight::ReviewOutcome::Failed(error)
            if review_config.review.failure_action == crate::config::ReviewAction::Deny =>
        {
            return Err(anyhow::Error::new(ProxyDeniedError(format!(
                "review failed: {error}"
            ))));
        }
        _ => {}
    }

    // Host-key trust ([ssh] host_key_policy = "ask"): proxy sessions have no
    // interactive channel — unknown keys are refused with the
    // `xho host trust` hint.
    super::host_key::ensure_route_trusted(state, &route, user, super::host_key::TrustPrompt::None)
        .await
        .context("failed to verify host key")?;

    let sess = session::open_target_session(state, &route)
        .await
        .context("failed to open session")?;
    let (writer, events) = sess.split();
    if let Some(pty) = pty {
        writer
            .request_pty(&pty.term, pty.cols, pty.rows, &pty.modes)
            .await
            .context("failed to request PTY")?;
    }
    for (k, v) in env {
        // Environment requests are optional, as with a regular SSH server.
        let _ = writer.set_env(k, v).await;
    }
    match start {
        SessionStart::Exec(cmd) => writer.exec(cmd).await,
        SessionStart::Shell => writer.shell().await,
        SessionStart::Subsystem(name) => writer.subsystem(name).await,
    }
    .context("failed to start session")?;
    Ok(PreparedSession {
        writer,
        events,
        route,
        gateway_kind,
    })
}

#[derive(Debug)]
enum SetupError {
    Failed(anyhow::Error),
    Timeout,
    Cancelled,
    Disconnected,
}

/// Drain the bounded `ChannelReadHalf` while setup is pending (up to
/// [`MAX_PENDING_SETUP_BYTES`]), treating ETX (when a PTY was requested) or
/// `Sig::INT` as setup cancellation and `ChannelMsg::Close` as disconnect.
async fn await_setup<T>(
    setup: impl Future<Output = Result<T>>,
    channel_read: &mut ChannelReadHalf,
    has_pty: bool,
    setup_timeout: Duration,
    cancel: &CancellationToken,
) -> Result<(T, Vec<ProxyMsg>), SetupError> {
    let setup = tokio::time::timeout(setup_timeout, setup);
    tokio::pin!(setup);
    let mut buffered = Vec::new();
    let mut buffered_bytes = 0usize;
    let mut read_paused = false;

    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Err(SetupError::Disconnected),
            result = &mut setup => return match result {
                Ok(Ok(session)) => Ok((session, buffered)),
                Ok(Err(e)) => Err(SetupError::Failed(e)),
                Err(_) => Err(SetupError::Timeout),
            },
            msg = channel_read.wait(), if !read_paused => match msg {
                Some(ChannelMsg::Data { data }) => {
                    if has_pty && data.contains(&3) {
                        return Err(SetupError::Cancelled);
                    }
                    if buffered_bytes.saturating_add(data.len()) <= MAX_PENDING_SETUP_BYTES {
                        buffered_bytes += data.len();
                        buffered.push(ProxyMsg::Data(data.to_vec()));
                    } else {
                        // Buffer cap reached: pause reading so SSH window flow
                        // control applies backpressure to the client.
                        read_paused = true;
                    }
                }
                Some(ChannelMsg::WindowChange { col_width, row_height, .. }) => {
                    buffered.push(ProxyMsg::Resize(col_width, row_height));
                }
                Some(ChannelMsg::Signal { signal }) => {
                    let name = sig_to_name(&signal);
                    if name.eq_ignore_ascii_case("INT") {
                        return Err(SetupError::Cancelled);
                    }
                    buffered.push(ProxyMsg::Signal(name));
                }
                Some(ChannelMsg::Eof) => {
                    buffered.push(ProxyMsg::Eof);
                }
                Some(ChannelMsg::Close) | None => return Err(SetupError::Disconnected),
                Some(_) => {}
            },
        }
    }
}

async fn close_channel(channel: &ChannelWriteHalf<Msg>, eof_already_sent: bool) {
    if !eof_already_sent {
        let _ = channel.eof().await;
    }
    let _ = channel.close().await;
}

fn is_host_key_error(err: &anyhow::Error) -> bool {
    if err.chain().any(|cause| cause.is::<HostKeyRejection>()) {
        return true;
    }
    // Fallback for cross-hop string errors returned by older remote xhod nodes.
    format!("{err:#}").contains("[host key]")
}

enum UplinkOutcome {
    /// Client sent EOF (half-close); downlink must finish draining stdout + exit status.
    Eof,
    /// Client closed the channel or disconnected; tear down downstream session.
    Closed,
    /// Downstream writer returned an error (e.g. target closed stdin early).
    WriterError(anyhow::Error),
}

enum PendingExit {
    Status(i32),
    Signal(String),
}

#[allow(clippy::too_many_arguments)]
async fn run_bridge(
    state: &DaemonState,
    user: &str,
    channel_read: &mut ChannelReadHalf,
    channel: &ChannelWriteHalf<Msg>,
    server_handle: &server::Handle,
    options: SessionOptions,
    start: SessionStart,
    caller: crate::oversight::Caller,
    cancel: CancellationToken,
) {
    let setup_timeout = state.config.read().await.ssh.connect_timeout;
    let setup = prepare_session(state, user, &options.pty, &options.env, &start, &caller);
    let (prepared, buffered) = match await_setup(
        setup,
        channel_read,
        options.pty.is_some(),
        setup_timeout,
        &cancel,
    )
    .await
    {
        Ok(ready) => ready,
        Err(SetupError::Disconnected) => return,
        Err(error) => {
            let (code, is_denied, reason) = match error {
                SetupError::Failed(e) => {
                    if let Some(denied) = e.downcast_ref::<ProxyDeniedError>() {
                        (126, true, denied.0.clone())
                    } else {
                        let code = if is_host_key_error(&e) { 126 } else { 255 };
                        (code, false, format!("{e:#}"))
                    }
                }
                SetupError::Timeout => (
                    124,
                    false,
                    format!("session setup timed out after {setup_timeout:?}"),
                ),
                SetupError::Cancelled => (130, false, "session setup cancelled".to_string()),
                SetupError::Disconnected => unreachable!(),
            };
            warn!(target = %user, error = %reason, "proxy: session setup failed");
            let message = if is_denied {
                format!("xhod: {reason}\r\n")
            } else {
                format!("xhod: target '{user}': {reason}\r\n")
            };
            let _ = channel.extended_data(1, Cursor::new(message)).await;
            let _ = channel.exit_status(code).await;
            close_channel(channel, false).await;
            return;
        }
    };
    let PreparedSession {
        writer,
        mut events,
        route,
        gateway_kind,
    } = prepared;
    let (session_kind, command_or_name): (&'static str, String) = match &start {
        SessionStart::Exec(cmd) => ("exec", cmd.clone()),
        SessionStart::Shell => ("shell", "(interactive)".to_string()),
        SessionStart::Subsystem(name) => ("subsystem", name.clone()),
    };
    let mut started_event = crate::oversight::AuditEvent::new(
        caller.source,
        crate::oversight::OperationKind::Proxy.as_str(),
        "started",
    );
    started_event.target_input = Some(user.to_string());
    started_event.gateway = Some(route.gateway_name.clone());
    started_event.end_target = Some(route.end_target.clone());
    started_event.gateway_kind = gateway_kind.map(|k| k.to_string());
    started_event.session_kind = Some(session_kind.to_string());
    started_event.command = Some(command_or_name);
    if crate::oversight::audit::include_identity() {
        started_event.caller_source = Some(caller.source.to_string());
        started_event.caller_peer = caller.peer_addr.clone();
        started_event.caller_ssh_user = caller.ssh_user.clone();
        started_event.caller_key_fingerprint = caller.key_fingerprint.clone();
        started_event.caller_via_token = Some(caller.via_token);
    }
    crate::oversight::audit::record(&started_event);

    let mut audit_finalizer = ProxyAuditFinalizer {
        caller_source: caller.source,
        target_input: user.to_string(),
        gateway: route.gateway_name.clone(),
        end_target: route.end_target.clone(),
        gateway_kind: gateway_kind.map(|k| k.to_string()),
        session_kind,
        started_at: Instant::now(),
        exit_code: None,
        error: None,
        recorded: false,
    };

    let mut eof_sent = false;
    let result = {
        // Independent futures keep flow control in one direction from blocking
        // the other, while reading directly from `channel_read` preserves SSH
        // window backpressure end-to-end.
        let uplink = async {
            for msg in buffered {
                if let Err(err) = forward_to_session(&writer, msg).await {
                    return UplinkOutcome::WriterError(err);
                }
            }
            loop {
                match channel_read.wait().await {
                    Some(ChannelMsg::Data { data }) => {
                        if let Err(err) = writer.write_stdin(&data).await {
                            return UplinkOutcome::WriterError(err);
                        }
                    }
                    Some(ChannelMsg::WindowChange {
                        col_width,
                        row_height,
                        ..
                    }) => {
                        if let Err(err) = writer.window_change(col_width, row_height).await {
                            return UplinkOutcome::WriterError(err);
                        }
                    }
                    Some(ChannelMsg::Signal { signal }) => {
                        let name = sig_to_name(&signal);
                        if let Err(err) = writer.signal(&name).await {
                            return UplinkOutcome::WriterError(err);
                        }
                    }
                    Some(ChannelMsg::Eof) => {
                        if let Err(err) = writer.eof().await {
                            return UplinkOutcome::WriterError(err);
                        }
                        // Continue waiting for `ChannelMsg::Close` so client cancel
                        // during downlink drain still tears down promptly.
                        loop {
                            match channel_read.wait().await {
                                Some(ChannelMsg::Close) | None => return UplinkOutcome::Eof,
                                Some(ChannelMsg::Signal { signal }) => {
                                    let _ = writer.signal(&sig_to_name(&signal)).await;
                                }
                                Some(ChannelMsg::WindowChange {
                                    col_width,
                                    row_height,
                                    ..
                                }) => {
                                    let _ = writer.window_change(col_width, row_height).await;
                                }
                                Some(_) => {}
                            }
                        }
                    }
                    Some(ChannelMsg::Close) | None => return UplinkOutcome::Closed,
                    Some(_) => {}
                }
            }
        };

        let downlink = async {
            let mut pending_exit: Option<PendingExit> = None;
            let mut eof_sent = false;
            let mut exit_code_for_audit: Option<i32> = None;

            while let Some(ev) = events.next().await {
                match ev {
                    SessionEvent::Stdout(d) => channel.data(Cursor::new(d)).await?,
                    SessionEvent::Stderr(d) => channel.extended_data(1, Cursor::new(d)).await?,
                    SessionEvent::ExitStatus(c) => {
                        // Buffer ExitStatus until Eof / stream close so trailing
                        // stdout (e.g. Win32-OpenSSH ConPTY) is never truncated.
                        pending_exit = Some(PendingExit::Status(c));
                    }
                    SessionEvent::ExitSignal(sig) => {
                        pending_exit = Some(PendingExit::Signal(sig));
                    }
                    SessionEvent::Eof => {
                        if !eof_sent {
                            channel.eof().await?;
                            eof_sent = true;
                        }
                        if let Some(exit) = pending_exit.take() {
                            exit_code_for_audit =
                                Some(emit_exit(channel, server_handle, exit).await?);
                            break;
                        }
                    }
                    SessionEvent::HostKeyRejected { message } => {
                        exit_code_for_audit = Some(126);
                        channel
                            .extended_data(1, Cursor::new(format!("{message}\r\n")))
                            .await?;
                        channel.exit_status(126).await?;
                        break;
                    }
                }
            }

            if let Some(exit) = pending_exit.take() {
                exit_code_for_audit = Some(emit_exit(channel, server_handle, exit).await?);
            }

            Ok::<(bool, Option<i32>), anyhow::Error>((eof_sent, exit_code_for_audit))
        };

        tokio::pin!(uplink);
        tokio::pin!(downlink);
        let mut uplink_done = false;

        loop {
            tokio::select! {
                _ = cancel.cancelled() => break Ok(()),
                outcome = &mut uplink, if !uplink_done => {
                    uplink_done = true;
                    match outcome {
                        UplinkOutcome::Closed => break Ok(()),
                        UplinkOutcome::Eof => {}
                        UplinkOutcome::WriterError(e) => {
                            // Target closed stdin early; keep draining downlink so
                            // buffered output and exit status still reach the client.
                            debug!(target = %user, error = %e, "proxy: uplink ended");
                        }
                    }
                }
                res = &mut downlink => {
                    match res {
                        Ok((sent_eof, audit_code)) => {
                            eof_sent = sent_eof;
                            if let Some(code) = audit_code {
                                audit_finalizer.set_exit_code(code);
                            }
                            break Ok(());
                        }
                        Err(err) => break Err(err),
                    }
                }
            }
        }
    };

    if let Err(e) = result {
        warn!(target = %user, error = %e, "proxy: session forwarding failed");
        audit_finalizer.set_error(format!("{e:#}"));
    }

    let _ = timeout(WRITER_CLOSE_TIMEOUT, writer.eof()).await;
    drop(writer);
    drop(events);
    close_channel(channel, eof_sent).await;
    audit_finalizer.record_now();
}

async fn emit_exit(
    channel: &ChannelWriteHalf<Msg>,
    server_handle: &server::Handle,
    exit: PendingExit,
) -> Result<i32> {
    match exit {
        PendingExit::Status(c) => {
            channel.exit_status(c as u32).await?;
            Ok(c)
        }
        PendingExit::Signal(sig) => {
            let _ = server_handle
                .exit_signal_request(
                    channel.id(),
                    sig_from_name(&sig),
                    false,
                    String::new(),
                    String::new(),
                )
                .await;
            Ok(255)
        }
    }
}

async fn forward_to_session(writer: &SessionWriter, msg: ProxyMsg) -> Result<()> {
    match msg {
        ProxyMsg::Data(d) => writer.write_stdin(&d).await,
        ProxyMsg::Resize(c, r) => writer.window_change(c, r).await,
        ProxyMsg::Signal(s) => writer.signal(&s).await,
        ProxyMsg::Eof => writer.eof().await,
    }
}

#[derive(Clone)]
enum SessionStart {
    Exec(String),
    Shell,
    Subsystem(String),
}

// -----------------------------------------------------------------------
// Handler impl
// -----------------------------------------------------------------------

impl server::Handler for ProxySshHandler {
    type Error = anyhow::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        // Read authorized_keys_path dynamically from config (SIGHUP-aware),
        // falling back to the construction-time path if config is empty.
        let auth_keys_path = {
            let live = self
                .state
                .config
                .read()
                .await
                .server
                .proxy
                .authorized_keys_path
                .clone();
            if live.trim().is_empty() {
                PathBuf::from(&self.authorized_keys_path)
            } else {
                PathBuf::from(live)
            }
        };

        // The username selects the target; auth is by proxy authorized_keys.
        let ok = match super::authorized_keys::is_authorized_key_async(
            auth_keys_path.clone(),
            key.public_key.clone(),
        )
        .await
        {
            Ok(ok) => ok,
            Err(err) => {
                warn!(
                    peer = ?self.peer,
                    path = %auth_keys_path.display(),
                    error = %format!("{err:#}"),
                    "proxy: failed to verify authorized_keys"
                );
                false
            }
        };
        if ok {
            self.authed.store(true, Ordering::Release);
            self.user = Some(user.to_string());
            self.accepted_fingerprint =
                Some(key.public_key.fingerprint(HashAlg::Sha256).to_string());
            info!(peer = ?self.peer, ssh_user = %user, "proxy: accepted publickey");
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            })
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.bridges.retain(|_, b| !b.task.is_finished());
        if self.channels.len() + self.bridges.len() >= MAX_OPEN_CHANNELS_PER_SESSION {
            warn!(
                peer = ?self.peer,
                limit = MAX_OPEN_CHANNELS_PER_SESSION,
                "proxy: rejecting session channel; per-connection channel limit reached"
            );
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        }
        self.channels.insert(
            channel.id(),
            ChannelEntry {
                channel,
                options: SessionOptions {
                    pty: None,
                    env: Vec::new(),
                },
            },
        );
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        modes: &[(Pty, u32)],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if let Some(entry) = self.channels.get_mut(&channel) {
            entry.options.pty = Some(PtyParams {
                term: term.to_string(),
                cols: col_width,
                rows: row_height,
                modes: modes.to_vec(),
            });
            let _ = session.channel_success(channel);
        } else {
            let _ = session.channel_failure(channel);
        }
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if let Some(entry) = self.channels.get_mut(&channel) {
            if entry.options.env.len() >= MAX_ENV_VARS_PER_CHANNEL {
                let _ = session.channel_failure(channel);
                return Ok(());
            }
            entry
                .options
                .env
                .push((variable_name.to_string(), variable_value.to_string()));
            let _ = session.channel_success(channel);
        } else {
            let _ = session.channel_failure(channel);
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        let ok = self.start_session(channel, session.handle(), SessionStart::Shell);
        reply(session, channel, ok);
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).to_string();
        let ok = self.start_session(channel, session.handle(), SessionStart::Exec(command));
        reply(session, channel, ok);
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        let ok = self.start_session(
            channel,
            session.handle(),
            SessionStart::Subsystem(name.to_string()),
        );
        reply(session, channel, ok);
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&channel);
        self.bridges.remove(&channel);
        Ok(())
    }
}

impl ProxySshHandler {
    fn start_session(
        &mut self,
        channel: ChannelId,
        server_handle: server::Handle,
        start: SessionStart,
    ) -> bool {
        let user = match &self.user {
            Some(u) => u.clone(),
            None => return false,
        };
        let caller = crate::oversight::Caller::proxy(
            self.peer.map(|a| a.to_string()),
            user.clone(),
            self.accepted_fingerprint.clone(),
        );
        let Some(entry) = self.channels.remove(&channel) else {
            return false;
        };
        spawn_bridge(
            &self.state,
            &user,
            entry,
            channel,
            server_handle,
            start,
            caller,
            &mut self.bridges,
        );
        true
    }
}

fn reply(session: &mut server::Session, channel: ChannelId, ok: bool) {
    let _ = if ok {
        session.channel_success(channel)
    } else {
        session.channel_failure(channel)
    };
}

#[cfg(test)]
mod tests;
