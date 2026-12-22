//! Daemon bootstrap, listener binding, SIGHUP reconciliation, and graceful
//! shutdown orchestration.

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[cfg(not(unix))]
use anyhow::bail;
use anyhow::{Context, Result};
use russh::server;
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Mutex, RwLock, mpsc};
use tokio::time::sleep;
use tokio_stream::wrappers::ReceiverStream;
#[cfg(unix)]
use tokio_stream::wrappers::UnixListenerStream;
use tokio_util::sync::CancellationToken;
use tonic::transport::Server;
use tracing::{debug, error, info, warn};

use crate::config::{AppConfig, ReverseProxyClientConfig, default_config_path};
#[cfg(unix)]
use crate::logging::reopen_log_output_async;
use crate::logging::{LogGuard, init_logging};
use crate::oversight::Oversight;
#[cfg(unix)]
use crate::oversight::audit;
use crate::protocol::rpc as proto_rpc;

use super::config_store::{ensure_host_key_file, ensure_remote_host_key, ensure_remote_parent};
use super::lock::InstanceLock;
use super::proxy_server;
use super::reverse_client;
use super::reverse_proxy;
use super::rpc_service::XhoRpcService;
use super::ssh_server::{
    IncomingConn, LocalConn, RemoteSshServer, ReverseProxyHandshake, load_host_keys,
};
#[cfg(unix)]
use super::state::reverse_proxy_config_changed;
use super::state::{CliStartOptions, DaemonOrigin, DaemonState, build_daemon_gateways};
use super::supervisor::{self, DaemonSupervisor, ReverseClientState, RuntimeStatus};
use super::token_store;

// ---------------------------------------------------------------------------
// Background startup readiness notification
// ---------------------------------------------------------------------------

/// One-shot readiness notification channel passed from `xhod --daemon` to the
/// background child process so startup failures (lock held, port conflict,
/// invalid config) are surfaced to the launcher instead of being swallowed.
pub struct ReadinessNotifier {
    #[cfg(unix)]
    fd: Option<std::os::unix::io::OwnedFd>,
}

impl ReadinessNotifier {
    /// Wrap a raw pipe write FD inherited from the `--daemon` launcher.
    ///
    /// # Safety / Contract
    /// `raw_fd` must be a valid, uniquely owned open file descriptor passed
    /// exclusively for readiness signaling.
    #[cfg(unix)]
    pub fn from_raw_fd(raw_fd: i32) -> Self {
        use std::os::unix::io::{FromRawFd, OwnedFd};
        // SAFETY: caller transfers ownership of the inherited pipe write end.
        let fd = if raw_fd >= 0 {
            Some(unsafe { OwnedFd::from_raw_fd(raw_fd) })
        } else {
            None
        };
        Self { fd }
    }

    /// Signal successful startup (lock acquired and all enabled listeners bound).
    pub fn notify_ok(mut self) {
        self.write_and_close(b"OK\n");
    }

    /// Signal a fatal startup failure before readiness was reached.
    pub fn notify_err(mut self, error: &anyhow::Error) {
        let msg = format!("ERR:{error:#}\n");
        self.write_and_close(msg.as_bytes());
    }

    fn write_and_close(&mut self, bytes: &[u8]) {
        #[cfg(unix)]
        if let Some(fd) = self.fd.take() {
            use std::io::Write;
            let mut file = std::fs::File::from(fd);
            let _ = file.write_all(bytes);
            let _ = file.flush();
        }
        #[cfg(not(unix))]
        {
            let _ = bytes;
        }
    }
}

/// Active reverse-proxy client supervisor handle enabling dynamic start, stop,
/// and restart on SIGHUP whenever `[reverse_proxy]` changes.
#[cfg_attr(not(unix), allow(dead_code))]
struct ReverseClientHandle {
    config: ReverseProxyClientConfig,
    cancel: CancellationToken,
}

fn spawn_reverse_client_if_enabled(
    supervisor: &DaemonSupervisor,
    config: ReverseProxyClientConfig,
    state: DaemonState,
    runtime_status: Arc<RuntimeStatus>,
) -> Option<ReverseClientHandle> {
    if !config.enable {
        runtime_status.set_reverse_client_state(ReverseClientState::Disabled);
        return None;
    }
    let child_cancel = supervisor.child_token();
    let task_cancel = child_cancel.clone();
    let task_config = config.clone();
    supervisor.spawn("reverse-proxy-client", async move {
        reverse_client::run_reverse_proxy_client(task_config, state, runtime_status, task_cancel)
            .await;
    });
    Some(ReverseClientHandle {
        config,
        cancel: child_cancel,
    })
}

#[cfg(unix)]
async fn reconcile_reverse_client(
    handle_slot: &Mutex<Option<ReverseClientHandle>>,
    supervisor: &DaemonSupervisor,
    state: &DaemonState,
    runtime_status: &Arc<RuntimeStatus>,
    new_rp: ReverseProxyClientConfig,
) {
    let mut slot = handle_slot.lock().await;
    let needs_change = match slot.as_ref() {
        Some(active) => reverse_proxy_config_changed(&active.config, &new_rp),
        None => new_rp.enable,
    };
    if !needs_change {
        return;
    }
    if let Some(active) = slot.take() {
        info!("restarting or stopping reverse proxy client after SIGHUP");
        active.cancel.cancel();
    }
    *slot = spawn_reverse_client_if_enabled(
        supervisor,
        new_rp,
        state.clone(),
        Arc::clone(runtime_status),
    );
}

// ---------------------------------------------------------------------------
// Daemon entrypoints
// ---------------------------------------------------------------------------

pub async fn run(config_path: Option<PathBuf>) -> Result<()> {
    run_with_overrides(
        config_path,
        None,
        DaemonOrigin::External,
        CliStartOptions::default(),
    )
    .await
}

pub async fn run_with_overrides(
    config_path: Option<PathBuf>,
    log_level_override: Option<String>,
    origin: DaemonOrigin,
    cli_start_options: CliStartOptions,
) -> Result<()> {
    run_with_readiness(
        config_path,
        log_level_override,
        origin,
        cli_start_options,
        None,
    )
    .await
}

pub async fn run_with_readiness(
    config_path: Option<PathBuf>,
    log_level_override: Option<String>,
    origin: DaemonOrigin,
    cli_start_options: CliStartOptions,
    mut readiness: Option<ReadinessNotifier>,
) -> Result<()> {
    let result = run_inner(
        config_path,
        log_level_override,
        origin,
        cli_start_options,
        &mut readiness,
    )
    .await;

    if let Err(ref error) = result
        && let Some(notifier) = readiness.take()
    {
        notifier.notify_err(error);
    }
    result
}

async fn run_inner(
    config_path: Option<PathBuf>,
    log_level_override: Option<String>,
    origin: DaemonOrigin,
    cli_start_options: CliStartOptions,
    readiness: &mut Option<ReadinessNotifier>,
) -> Result<()> {
    let config_path = config_path.unwrap_or_else(default_config_path);
    let mut loaded = AppConfig::load(Some(&config_path))?;
    if let Some(level) = log_level_override {
        loaded.server.log_level = level;
    }

    // Validate local control transport & derive lock path BEFORE acquiring
    // any resources or opening log/audit files.
    let local_config = loaded.server.local.clone();
    let (lock_path, endpoint_desc) = if local_config.enable {
        match local_config.transport {
            crate::config::LocalTransport::Unix => {
                #[cfg(unix)]
                {
                    let socket_path = PathBuf::from(&local_config.socket_path);
                    let lock_path = InstanceLock::lock_path_for(&socket_path);
                    (lock_path, format!("unix://{}", socket_path.display()))
                }
                #[cfg(not(unix))]
                {
                    bail!(
                        "server.local.transport = \"unix\" is not supported on Windows; \
                         set transport = \"tcp\" or disable server.local"
                    );
                }
            }
            crate::config::LocalTransport::Tcp => {
                let bind_addr: SocketAddr = local_config.tcp_bind.parse().with_context(|| {
                    format!(
                        "invalid server.local.tcp_bind address '{}'",
                        local_config.tcp_bind
                    )
                })?;
                if !bind_addr.ip().is_loopback() {
                    anyhow::bail!(
                        "server.local.tcp_bind '{}' must be a loopback address",
                        local_config.tcp_bind
                    );
                }
                let marker_path = PathBuf::from(&local_config.tcp_lock_file);
                let lock_path = InstanceLock::lock_path_for(&marker_path);
                (lock_path, format!("tcp://{}", local_config.tcp_bind))
            }
        }
    } else {
        (
            InstanceLock::lock_path_for(&config_path),
            "disabled".to_string(),
        )
    };

    // Acquire exclusive OS-level instance lock BEFORE touching sockets, logs,
    // audit files, or TCP ports. Prevents duplicate daemons unconditionally.
    let mut instance_lock = InstanceLock::acquire(&lock_path, &config_path, &endpoint_desc)
        .map_err(anyhow::Error::from)?;

    // TOKIO_CONSOLE=1 swaps file logging for the tokio-console task inspector
    // when compiled with `--features tokio-console` (diagnostics only).
    let console_mode = std::env::var("TOKIO_CONSOLE").as_deref() == Ok("1");
    let log_guard: LogGuard = if console_mode {
        #[cfg(feature = "tokio-console")]
        {
            console_subscriber::init();
            info!("tokio-console: task inspector active on 127.0.0.1:6669");
            LogGuard::none()
        }
        #[cfg(not(feature = "tokio-console"))]
        {
            let guard = init_logging(loaded.server.log_path.clone(), &loaded.server.log_level)?;
            warn!(
                "TOKIO_CONSOLE=1 requested, but xhod was built without `--features tokio-console`; using standard logging"
            );
            guard
        }
    } else {
        init_logging(loaded.server.log_path.clone(), &loaded.server.log_level)?
    };

    info!(
        pid = std::process::id(),
        config_path = %config_path.display(),
        lock_path = %instance_lock.lock_path().display(),
        "starting xhod"
    );

    let supervisor = DaemonSupervisor::new();
    let runtime_status = RuntimeStatus::new(config_path.clone());
    let config = Arc::new(RwLock::new(loaded.clone()));

    let gateways = build_daemon_gateways(&config, &loaded);
    if (loaded.reverse_proxy.enable && loaded.reverse_proxy.allow_host_access)
        || loaded.server.proxy.enable
    {
        info!("_self (localhost) gateway registered");
    }

    let oversight = Oversight::new()?;
    let audit_guard = oversight.init_audit(&loaded)?;

    // Bind ALL enabled listeners up front and fail fast on any bind/key error
    // so a half-baked daemon can never keep running with silently disabled ports.
    #[cfg(unix)]
    let mut bound_unix_listener: Option<(UnixListener, PathBuf)> = None;
    let mut bound_tcp_listener: Option<(TcpListener, SocketAddr)> = None;
    let mut local_tcp_token: Option<Arc<zeroize::Zeroizing<String>>> = None;

    if local_config.enable {
        match local_config.transport {
            crate::config::LocalTransport::Unix => {
                #[cfg(unix)]
                {
                    let socket_path = PathBuf::from(&local_config.socket_path);
                    instance_lock
                        .prepare_unix_socket(&socket_path)
                        .with_context(|| {
                            format!("failed to prepare unix socket {}", socket_path.display())
                        })?;
                    let listener = UnixListener::bind(&socket_path)
                        .with_context(|| format!("failed to bind {}", socket_path.display()))?;
                    instance_lock
                        .register_bound_unix_socket(&socket_path)
                        .with_context(|| {
                            format!(
                                "failed to secure bound unix socket {}",
                                socket_path.display()
                            )
                        })?;
                    bound_unix_listener = Some((listener, socket_path));
                }
            }
            crate::config::LocalTransport::Tcp => {
                let marker_path = PathBuf::from(&local_config.tcp_lock_file);
                let listener = TcpListener::bind(&local_config.tcp_bind)
                    .await
                    .with_context(|| format!("failed to bind {}", local_config.tcp_bind))?;
                let actual_addr = listener.local_addr().with_context(|| {
                    format!("failed to resolve local addr for {}", local_config.tcp_bind)
                })?;
                let token = instance_lock
                    .write_tcp_marker(&marker_path, actual_addr)
                    .with_context(|| {
                        format!("failed to write TCP marker file {}", marker_path.display())
                    })?;
                runtime_status.set_local_tcp_addr(Some(actual_addr));
                local_tcp_token = Some(Arc::new(token));
                bound_tcp_listener = Some((listener, actual_addr));
            }
        }
    }

    let bound_remote = if loaded.server.remote.enable {
        let remote_config = loaded.server.remote.clone();
        ensure_remote_parent(&remote_config).await?;
        ensure_remote_host_key(&remote_config).await?;
        let host_keys = load_host_keys(Path::new(&remote_config.host_key_path))?;
        let listener = TcpListener::bind(&remote_config.listen_addr)
            .await
            .with_context(|| format!("failed to bind {}", remote_config.listen_addr))?;
        let actual_addr = listener.local_addr().with_context(|| {
            format!(
                "failed to resolve local addr for {}",
                remote_config.listen_addr
            )
        })?;
        Some((listener, actual_addr, host_keys))
    } else {
        None
    };

    let bound_proxy = if loaded.server.proxy.enable {
        let proxy_config = loaded.server.proxy.clone();
        let proxy_key_path = Path::new(&proxy_config.host_key_path);
        ensure_host_key_file(proxy_key_path, "xhod proxy host key")
            .await
            .context("proxy: failed to prepare host key")?;
        let host_keys = load_host_keys(proxy_key_path).context("proxy: failed to load host key")?;
        let listener = TcpListener::bind(&proxy_config.listen_addr)
            .await
            .with_context(|| format!("proxy: failed to bind {}", proxy_config.listen_addr))?;
        let actual_addr = listener.local_addr().with_context(|| {
            format!(
                "proxy: failed to resolve local addr for {}",
                proxy_config.listen_addr
            )
        })?;
        Some((listener, actual_addr, host_keys, proxy_config))
    } else {
        None
    };

    let state = DaemonState {
        config_path,
        config: config.clone(),
        gateways: Arc::new(RwLock::new(gateways)),
        oversight,
        shutdown_token: supervisor.token(),
        origin,
        cli_start_options,
        token_store: token_store::TokenStore::new(),
        authorized_keys_lock: Arc::new(Mutex::new(())),
        reverse_proxy_registry: Arc::new(reverse_proxy::ReverseProxyRegistry::new()),
        runtime_status: runtime_status.clone(),
        local_tcp_token,
    };

    let (incoming_tx, incoming_rx) = mpsc::channel::<IncomingConn>(32);

    // Spawn local control accept loop.
    #[cfg(unix)]
    if let Some((listener, socket_path)) = bound_unix_listener {
        info!(socket_path = %socket_path.display(), "listening on local socket");
        let local_tx = incoming_tx.clone();
        supervisor.spawn_with_token("local-unix-accept", move |cancel| async move {
            use tokio_stream::StreamExt;
            let mut incoming = UnixListenerStream::new(listener);
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    item = incoming.next() => {
                        let Some(result) = item else { break; };
                        match result {
                            Ok(stream) => {
                                if local_tx
                                    .send(IncomingConn::Local(LocalConn::Unix(stream)))
                                    .await
                                    .is_err()
                                {
                                    debug!("local unix accept loop stopping: gRPC receiver closed");
                                    break;
                                }
                            }
                            Err(error) => {
                                warn!(error = %error, "failed to accept local socket connection");
                            }
                        }
                    }
                }
            }
        });
    }

    if let Some((listener, actual_addr)) = bound_tcp_listener {
        info!(
            listen_addr = %actual_addr,
            lock_file = %local_config.tcp_lock_file,
            "listening on local TCP control channel"
        );
        let local_tx = incoming_tx.clone();
        let status = runtime_status.clone();
        supervisor.spawn_with_token("local-tcp-accept", move |cancel| async move {
            use tokio_stream::StreamExt;
            let mut incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    item = incoming.next() => {
                        let Some(result) = item else { break; };
                        match result {
                            Ok(stream) => {
                                if local_tx
                                    .send(IncomingConn::Local(LocalConn::Tcp(stream)))
                                    .await
                                    .is_err()
                                {
                                    debug!("local TCP accept loop stopping: gRPC receiver closed");
                                    break;
                                }
                            }
                            Err(error) => {
                                warn!(error = %error, "failed to accept local TCP connection");
                            }
                        }
                    }
                }
            }
            status.set_local_tcp_addr(None);
        });
    }

    // Spawn remote SSH control-plane listener + reverse-proxy session dispatcher.
    if let Some((listener, actual_addr, host_keys)) = bound_remote {
        let server_cfg = state.config.read().await.server.clone();
        let keepalive_interval = state.config.read().await.ssh.keepalive_interval;
        let (reverse_tx, mut reverse_rx) = mpsc::channel::<ReverseProxyHandshake>(32);

        let rp_registry = state.reverse_proxy_registry.clone();
        let rp_supervisor = supervisor.clone();
        supervisor.spawn_with_token("reverse-proxy-dispatcher", move |cancel| async move {
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    maybe_hs = reverse_rx.recv() => {
                        let Some(handshake) = maybe_hs else { break; };
                        let registry = rp_registry.clone();
                        rp_supervisor.spawn("reverse-proxy-session", async move {
                            if let Err(e) = reverse_proxy::run_reverse_session(&registry, handshake).await {
                                warn!(error = %format!("{e:#}"), "reverse proxy session failed");
                            }
                        });
                    }
                }
            }
        });

        let server = RemoteSshServer {
            state: state.clone(),
            accepted_tx: incoming_tx.clone(),
            reverse_tx,
        };
        let ssh_config = Arc::new(server::Config {
            auth_rejection_time: Duration::from_secs(1),
            auth_rejection_time_initial: Some(Duration::from_secs(0)),
            keys: host_keys,
            inactivity_timeout: server_cfg.inactivity_timeout,
            keepalive_interval: Some(keepalive_interval),
            ..Default::default()
        });
        info!(listen_addr = %actual_addr, "listening on remote SSH");
        runtime_status.set_remote_listening(Some(actual_addr));
        let status = runtime_status.clone();
        supervisor.spawn_with_token("remote-ssh-server", move |cancel| async move {
            if let Err(error) = server.serve_on_listener(ssh_config, listener, cancel).await {
                error!(error = %error, "remote SSH listener stopped");
            }
            status.set_remote_listening(None);
        });
    }

    // Spawn transparent SSH proxy listener (human-facing `ssh node@xhod`).
    if let Some((listener, actual_addr, host_keys, proxy_config)) = bound_proxy {
        let server_cfg = state.config.read().await.server.clone();
        let keepalive_interval = state.config.read().await.ssh.keepalive_interval;
        let server = proxy_server::ProxySshServer {
            state: state.clone(),
            authorized_keys_path: proxy_config.authorized_keys_path.clone(),
        };
        let ssh_config = Arc::new(server::Config {
            auth_rejection_time: Duration::from_secs(1),
            auth_rejection_time_initial: Some(Duration::from_secs(0)),
            keys: host_keys,
            inactivity_timeout: server_cfg.inactivity_timeout,
            keepalive_interval: Some(keepalive_interval),
            ..Default::default()
        });
        info!(listen_addr = %actual_addr, "listening on transparent proxy SSH");
        runtime_status.set_proxy_listening(Some(actual_addr));
        let status = runtime_status.clone();
        supervisor.spawn_with_token("proxy-ssh-server", move |cancel| async move {
            if let Err(error) = server.serve_on_listener(ssh_config, listener, cancel).await {
                error!(error = %error, "proxy SSH listener stopped");
            }
            status.set_proxy_listening(None);
        });
    }

    // Spawn idle reaper for all gateways.
    let reaper_state = state.clone();
    supervisor.spawn_with_token("idle-reaper", move |cancel| async move {
        loop {
            let interval = reaper_state.config.read().await.server.reaper_interval;
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = sleep(interval) => {
                    for (_name, gw) in reaper_state.static_gateways_snapshot().await {
                        gw.prune_idle().await;
                    }
                    debug!("idle connection reaper tick");
                }
            }
        }
    });

    // Spawn reverse proxy client if enabled, tracked by a child CancellationToken
    // so SIGHUP can dynamically start, stop, or restart it.
    let rp_handle = Arc::new(Mutex::new(spawn_reverse_client_if_enabled(
        &supervisor,
        loaded.reverse_proxy.clone(),
        state.clone(),
        runtime_status.clone(),
    )));

    // Spawn SIGHUP handler for differential config reload, reverse-client
    // reconciliation, and log/audit reopen (Unix only).
    #[cfg(unix)]
    {
        let sighup_state = state.clone();
        let sighup_supervisor = supervisor.clone();
        let sighup_status = runtime_status.clone();
        let sighup_rp = rp_handle.clone();
        supervisor.spawn_with_token("sighup-handler", move |cancel| async move {
            let Ok(mut sighup) = signal(SignalKind::hangup()) else {
                return;
            };
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    sig = sighup.recv() => {
                        if sig.is_none() {
                            break;
                        }
                        if let Some(outcome) = sighup_state.reload_config().await {
                            reconcile_reverse_client(
                                &sighup_rp,
                                &sighup_supervisor,
                                &sighup_state,
                                &sighup_status,
                                outcome.reverse_proxy,
                            )
                            .await;
                            match reopen_log_output_async(outcome.log_path, Some(outcome.log_level))
                                .await
                            {
                                Ok(()) => info!("reopened log output after SIGHUP"),
                                Err(error) => {
                                    warn!(error = %format!("{error:#}"), "failed to reopen log output after SIGHUP")
                                }
                            }
                            match audit::reopen_audit_output_async(&outcome.audit).await {
                                Ok(()) => info!("reopened audit output after SIGHUP"),
                                Err(error) => {
                                    warn!(error = %format!("{error:#}"), "failed to reopen audit output after SIGHUP")
                                }
                            }
                        } else {
                            // Config reload failed; still reopen existing log/audit
                            // files so external logrotate workflows keep working.
                            let (log_path, log_level, audit_cfg) = {
                                let cfg = sighup_state.config.read().await;
                                (
                                    cfg.server.log_path.clone(),
                                    cfg.server.log_level.clone(),
                                    cfg.audit.clone(),
                                )
                            };
                            let _ = reopen_log_output_async(log_path, Some(log_level)).await;
                            let _ = audit::reopen_audit_output_async(&audit_cfg).await;
                        }
                    }
                }
            }
        });
    }
    #[cfg(not(unix))]
    let _ = &rp_handle;

    // Spawn OS termination signal watcher (SIGTERM/SIGINT on Unix;
    // CTRL_C/CTRL_CLOSE/CTRL_BREAK/CTRL_SHUTDOWN on Windows).
    let signal_root_cancel = supervisor.token();
    supervisor.spawn_with_token("shutdown-signal-watcher", move |cancel| async move {
        tokio::select! {
            _ = cancel.cancelled() => {}
            sig = supervisor::wait_for_shutdown_signal() => {
                info!(signal = sig, "received OS shutdown signal; initiating graceful shutdown");
                signal_root_cancel.cancel();
            }
        }
    });

    let incoming = ReceiverStream::new(relay_incoming(&supervisor, incoming_rx));

    // All locks are held, all listeners are bound, and all subsystems are armed:
    // notify `--daemon` launcher of readiness before entering the gRPC server loop.
    if let Some(notifier) = readiness.take() {
        notifier.notify_ok();
    }

    drop(incoming_tx);

    let shutdown_token = supervisor.token();
    let serve_fut = Server::builder()
        .add_service(proto_rpc::xho_rpc_server::XhoRpcServer::new(
            XhoRpcService {
                state: state.clone(),
            },
        ))
        .serve_with_incoming_shutdown(incoming, async move {
            shutdown_token.cancelled().await;
        });

    let drain_trigger = supervisor.token();
    let serve_result = tokio::select! {
        res = serve_fut => res.map_err(anyhow::Error::from),
        _ = async move {
            drain_trigger.cancelled().await;
            sleep(Duration::from_secs(5)).await;
        } => {
            warn!("gRPC server graceful shutdown timed out after 5s; forcing drain");
            Ok(())
        }
    };

    // Cancel and drain all supervised tasks within a 5s bound, aborting any
    // stragglers, then clean up local endpoints while still holding InstanceLock.
    let _report = supervisor.shutdown_and_drain(Duration::from_secs(5)).await;
    instance_lock.cleanup_endpoints();
    drop(instance_lock);

    // Deterministically flush and join background audit & log writer threads
    // before exiting so shutdown events and final audit lines are never lost.
    info!("xhod shutdown complete");
    drop(audit_guard);
    drop(log_guard);

    serve_result
}

fn relay_incoming(
    supervisor: &DaemonSupervisor,
    mut receiver: mpsc::Receiver<IncomingConn>,
) -> mpsc::Receiver<Result<IncomingConn, io::Error>> {
    let (tx, rx) = mpsc::channel(32);
    supervisor.spawn_with_token("incoming-relay", move |cancel| async move {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                item = receiver.recv() => {
                    let Some(conn) = item else { break; };
                    if tx.send(Ok(conn)).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    rx
}
