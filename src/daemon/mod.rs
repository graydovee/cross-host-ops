#[allow(dead_code)]
pub mod authorized_keys;
#[allow(dead_code)]
pub mod connection_manager;
#[allow(dead_code)]
pub mod gateway;
#[allow(dead_code)]
pub mod host_key;
#[allow(dead_code)]
pub mod jumpserver_engine;
#[allow(dead_code)]
pub mod proxy_server;
#[allow(dead_code)]
pub mod resolver;
#[allow(dead_code)]
pub mod reverse_client;
#[allow(dead_code)]
pub mod reverse_proxy;
#[allow(dead_code)]
pub mod rpc;
#[allow(dead_code)]
mod rpc_auth;
#[allow(dead_code)]
pub mod session;
#[allow(dead_code)]
pub mod shell;
#[allow(dead_code)]
pub mod ssh_server;
#[allow(dead_code)]
pub mod token_store;

use std::io;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use russh::keys::ssh_key::{self, LineEnding};
use russh::server::{self, Server as _};
use tokio::fs;
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{RwLock, mpsc};
use tokio::time::sleep;
use tokio_stream::wrappers::ReceiverStream;
#[cfg(unix)]
use tokio_stream::wrappers::UnixListenerStream;
use tonic::transport::Server;
use tonic::{Request, Response, Status, Streaming};
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use self::ssh_server::{IncomingConn, LocalConn, RemoteSshServer, load_host_keys};
use crate::config::{
    AppConfig, GatewayConfig, ReviewAction, RiskLevel, default_config_path, load_server_config,
    validate_gateways,
};
use crate::logging::init_logging;
#[cfg(unix)]
use crate::logging::reopen_log_output;
use crate::oversight::audit;
use crate::oversight::{
    AuditEvent, Caller, Operation, OperationDetail, OperationKind, Oversight, ReviewDecision,
    ReviewOutcome, SessionKind, extract_caller,
};
use crate::protocol::{self, ExecRequest, ServerEvent, rpc as proto_rpc};
use crate::types::{CopyDirection, CopyFrame, CopySpec};

use self::gateway::Gateway;
use self::gateway::Route;
use self::gateway::auth::{
    AuthPrompter, EndpointTrustRequest, parse_remote_target, trust_endpoint,
};
use self::resolver::{ResolveResult, Resolver};
use self::shell::build_final_command;

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DaemonOrigin {
    CliSpawned,
    External,
}

impl DaemonOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CliSpawned => "cli_spawned",
            Self::External => "external",
        }
    }

    pub fn cli_controllable(self) -> bool {
        matches!(self, Self::CliSpawned)
    }
}

#[derive(Clone, Debug, Default)]
pub struct CliStartOptions {
    pub config_path: Option<String>,
    pub log_level: Option<String>,
}

// ---------------------------------------------------------------------------
// DaemonState — Gateway-based (the only daemon state)
// ---------------------------------------------------------------------------

/// The daemon state backed by the Gateway architecture.
/// Each gateway manages its own connections internally.
#[derive(Clone)]
pub struct DaemonState {
    pub config_path: PathBuf,
    pub config: Arc<RwLock<AppConfig>>,
    /// All gateways, ordered by config declaration. "local" is always first.
    pub gateways: Vec<(String, Arc<dyn Gateway>)>,
    pub oversight: Oversight,
    pub shutdown_tx: mpsc::Sender<()>,
    pub origin: DaemonOrigin,
    pub cli_start_options: CliStartOptions,
    /// Short-lived tokens issued by `xho token gen`, accepted by `auth_password`.
    pub token_store: token_store::TokenStore,
    /// Serializes authorized_keys appends from concurrent bootstrap RPCs.
    pub authorized_keys_lock: Arc<tokio::sync::Mutex<()>>,
    /// Dynamic gateways from reverse proxy connections.
    pub reverse_proxy_registry: Arc<reverse_proxy::ReverseProxyRegistry>,
}

impl DaemonState {
    /// Reload the gateways configuration from disk.
    ///
    /// Re-reads the config file, runs `validate_gateways` on the new
    /// `gateways` list, and on success swaps the active config inside
    /// `Arc<RwLock<AppConfig>>`. On failure, logs the error and keeps the
    /// prior configuration unchanged.
    ///
    /// Note: swaps the `gateways`, `audit`, and `ssh` sections. Gateways are
    /// NOT rebuilt here — a full restart is needed for gateway topology
    /// changes; the `ssh` section is picked up per connection attempt.
    pub async fn reload_config(&self) {
        let new_config = match AppConfig::load(Some(&self.config_path)) {
            Ok(cfg) => cfg,
            Err(error) => {
                warn!(
                    error = %format!("{error:#}"),
                    config_path = %self.config_path.display(),
                    "failed to read config during reload; keeping prior config"
                );
                return;
            }
        };

        if let Err(error) = validate_gateways(&new_config.gateways) {
            warn!(
                error = %format!("{error}"),
                config_path = %self.config_path.display(),
                "gateways validation failed during reload; keeping prior config"
            );
            return;
        }

        let mut config = self.config.write().await;
        config.gateways = new_config.gateways;
        config.audit = new_config.audit;
        config.ssh = new_config.ssh;
        self.oversight.apply_config(&config);
        info!(
            config_path = %self.config_path.display(),
            "gateways reloaded successfully"
        );
    }

    /// Find a gateway by name in the ordered list.
    pub fn find_gateway(&self, name: &str) -> Option<&Arc<dyn Gateway>> {
        self.gateways
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, gw)| gw)
    }

    /// Find a gateway by name, checking both static config gateways and
    /// dynamic reverse proxy gateways.
    pub async fn find_gateway_any(&self, name: &str) -> Option<Arc<dyn Gateway>> {
        if let Some((_, gw)) = self.gateways.iter().find(|(n, _)| n == name) {
            return Some(gw.clone());
        }
        self.reverse_proxy_registry.get(name).await
    }

    /// Collect all gateway names: static + dynamic reverse proxy.
    pub async fn all_gateway_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.gateways.iter().map(|(n, _)| n.clone()).collect();
        names.extend(self.reverse_proxy_registry.list_names().await);
        names
    }
}

async fn resolve_target_with_merged_view(
    state: &DaemonState,
    target: &str,
) -> Result<ResolveResult> {
    // Fast path: dynamic gateway names and _self don't need list_servers.
    let dynamic_names = state.reverse_proxy_registry.list_names().await;
    let all_static_names: Vec<String> = state.gateways.iter().map(|(n, _)| n.clone()).collect();
    let is_gateway_name =
        all_static_names.iter().any(|n| n == target) || dynamic_names.iter().any(|n| n == target);

    if is_gateway_name && target != "local" {
        return Ok(ResolveResult {
            routes: vec![Route {
                gateway_name: target.to_string(),
                end_target: "_self".to_string(),
            }],
            warning: None,
        });
    }

    let config = state.config.read().await.clone();
    let server_config = load_server_config(std::path::Path::new(&config.ssh.server_config_path))
        .unwrap_or_default();

    // Fast path for explicitly qualified targets (gateway:server):
    // skip the expensive list_servers aggregation that would recurse
    // through reverse proxy connections.
    if target.contains(':') && !target.starts_with('[') {
        let resolver = Resolver::new(&config, &server_config, &config.gateways)
            .with_dynamic_gateways(&dynamic_names);
        return resolver.resolve_with_warning(target);
    }

    // Full path with merged view for bare alias disambiguation.
    let (tagged_entries, source_status) = rpc::process_list_servers(state, false).await;
    let merged_rows = tagged_entries
        .into_iter()
        .map(|(server, source)| protocol::ServerListRow { source, server })
        .collect::<Vec<_>>();
    let dynamic_names = state.reverse_proxy_registry.list_names().await;
    let resolver = Resolver::with_merged_view(
        &config,
        &server_config,
        &config.gateways,
        &merged_rows,
        &source_status,
    )
    .with_dynamic_gateways(&dynamic_names);
    resolver.resolve_with_warning(target)
}

// ---------------------------------------------------------------------------
// RPC service
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct XhoRpcService {
    state: DaemonState,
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
    let config_path = config_path.unwrap_or_else(default_config_path);
    let mut loaded = AppConfig::load(Some(&config_path))?;
    if let Some(level) = log_level_override {
        loaded.server.log_level = level;
    }
    // TOKIO_CONSOLE=1 swaps file logging for the tokio-console task inspector
    // (both want the global tracing subscriber; diagnostics only).
    let console_mode = std::env::var("TOKIO_CONSOLE").as_deref() == Ok("1");
    let _log_guard = if console_mode {
        console_subscriber::init();
        eprintln!("tokio-console: task inspector active on 127.0.0.1:6669");
        None
    } else {
        init_logging(loaded.server.log_path.clone(), &loaded.server.log_level)?
    };

    info!(config_path = %config_path.display(), "starting xhod");

    let config = Arc::new(RwLock::new(loaded.clone()));
    let (shutdown_tx, mut shutdown_rx) = mpsc::channel(1);

    // Build all gateways from the configuration.
    let auth_prompter: Arc<AuthPrompter> = Arc::new(|_req| Box::pin(async { Ok(String::new()) }));
    let mut gateways = gateway::build_gateways(
        config.clone(),
        &loaded.ssh.server_config_path,
        &loaded.gateways,
        auth_prompter,
    );

    // Register LocalhostGateway (_self) when host access is reachable: via the
    // reverse-proxy allow_host_access flag, or whenever the transparent proxy
    // is enabled (so `ssh _self@<xhod>` resolves).
    if (loaded.reverse_proxy.enable && loaded.reverse_proxy.allow_host_access)
        || loaded.server.proxy.enable
    {
        // Sessions on this node start in the configured workdir, falling back
        // to the user's home directory (sshd parity) rather than inheriting
        // the daemon's cwd.
        let workdir = loaded
            .reverse_proxy
            .workdir
            .clone()
            .map(PathBuf::from)
            .or_else(|| home::home_dir());
        if let Some(dir) = &workdir {
            if !dir.is_dir() {
                warn!(
                    workdir = %dir.display(),
                    "reverse_proxy.workdir does not exist; local sessions will fail to start"
                );
            }
        }
        gateways.push((
            gateway::localhost::SELF_GATEWAY_NAME.to_string(),
            Arc::new(gateway::localhost::LocalhostGateway::new(
                loaded.reverse_proxy.shell.clone(),
                loaded.reverse_proxy.user.clone(),
                loaded.server.proxy.sftp_server_path.clone(),
                workdir,
            )),
        ));
        info!("_self (localhost) gateway registered");
    }

    let oversight = Oversight::new()?;
    oversight.init_audit(&loaded)?;
    let state = DaemonState {
        config_path,
        config: config.clone(),
        gateways,
        oversight,
        shutdown_tx,
        origin,
        cli_start_options,
        token_store: token_store::TokenStore::new(),
        authorized_keys_lock: Arc::new(tokio::sync::Mutex::new(())),
        reverse_proxy_registry: Arc::new(reverse_proxy::ReverseProxyRegistry::new()),
    };

    // Local control channel: Unix-domain socket or TCP loopback, per config.
    // `local_endpoint_cleanup` holds the path (socket file or TCP lock file)
    // to remove on shutdown.
    let local_config = state.config.read().await.server.local.clone();
    let local_endpoint_cleanup: Option<PathBuf> = if local_config.enable {
        match local_config.transport {
            crate::config::LocalTransport::Unix => {
                #[cfg(unix)]
                {
                    let socket_path = PathBuf::from(local_config.socket_path.clone());
                    ensure_socket_parent(&socket_path).await?;
                    if socket_path.exists() {
                        let _ = fs::remove_file(&socket_path).await;
                    }
                    Some(socket_path)
                }
                #[cfg(not(unix))]
                {
                    let _ = local_config.socket_path;
                    warn!(
                        "server.local.transport = \"unix\" is not supported on Windows; \
                         set transport = \"tcp\" or disable server.local"
                    );
                    None
                }
            }
            crate::config::LocalTransport::Tcp => {
                let lock_file = PathBuf::from(local_config.tcp_lock_file.clone());
                ensure_socket_parent(&lock_file).await?;
                Some(lock_file)
            }
        }
    } else {
        None
    };

    let remote_listener = if state.config.read().await.server.remote.enable {
        let remote_config = state.config.read().await.server.remote.clone();
        ensure_remote_parent(&remote_config).await?;
        ensure_remote_host_key(&remote_config).await?;
        Some(
            TcpListener::bind(&remote_config.listen_addr)
                .await
                .with_context(|| format!("failed to bind {}", remote_config.listen_addr))?,
        )
    } else {
        None
    };

    let (incoming_tx, incoming_rx) = mpsc::channel::<IncomingConn>(32);

    // Bind the local control listener per transport.
    if local_config.enable {
        match local_config.transport {
            crate::config::LocalTransport::Unix => {
                #[cfg(unix)]
                {
                    let socket_path = PathBuf::from(local_config.socket_path.clone());
                    let listener = UnixListener::bind(&socket_path)
                        .with_context(|| format!("failed to bind {}", socket_path.display()))?;
                    info!(socket_path = %socket_path.display(), "listening on local socket");
                    let local_tx = incoming_tx.clone();
                    tokio::spawn(async move {
                        let mut incoming = UnixListenerStream::new(listener);
                        use tokio_stream::StreamExt;
                        while let Some(result) = incoming.next().await {
                            match result {
                                Ok(stream) => {
                                    if local_tx
                                        .send(IncomingConn::Local(LocalConn::Unix(stream)))
                                        .await
                                        .is_err()
                                    {
                                        warn!("failed to hand off local socket connection");
                                    }
                                }
                                Err(error) => {
                                    warn!(error = %error, "failed to accept local socket connection");
                                }
                            }
                        }
                    });
                }
                // #[cfg(not(unix))] case handled above (warned + no listener).
            }
            crate::config::LocalTransport::Tcp => {
                let lock_file = PathBuf::from(local_config.tcp_lock_file.clone());
                let listener = TcpListener::bind(&local_config.tcp_bind)
                    .await
                    .with_context(|| format!("failed to bind {}", local_config.tcp_bind))?;
                let actual_addr = listener.local_addr().with_context(|| {
                    format!("failed to resolve local addr for {}", local_config.tcp_bind)
                })?;
                // Publish the actual address + PID to the lock file for clients.
                let pid = std::process::id();
                let lock_content = format!("{actual_addr}\n{pid}\n");
                if let Some(parent) = lock_file.parent() {
                    let _ = tokio::fs::create_dir_all(parent).await;
                }
                tokio::fs::write(&lock_file, lock_content)
                    .await
                    .with_context(|| {
                        format!("failed to write TCP lock file {}", lock_file.display())
                    })?;
                info!(
                    listen_addr = %actual_addr,
                    lock_file = %lock_file.display(),
                    "listening on local TCP control channel"
                );
                let local_tx = incoming_tx.clone();
                tokio::spawn(async move {
                    use tokio_stream::StreamExt;
                    let mut incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
                    while let Some(result) = incoming.next().await {
                        match result {
                            Ok(stream) => {
                                if local_tx
                                    .send(IncomingConn::Local(LocalConn::Tcp(stream)))
                                    .await
                                    .is_err()
                                {
                                    warn!("failed to hand off local TCP connection");
                                }
                            }
                            Err(error) => {
                                warn!(error = %error, "failed to accept local TCP connection");
                            }
                        }
                    }
                });
            }
        }
    }

    if let Some(listener) = remote_listener {
        let server_cfg = state.config.read().await.server.clone();
        let remote_config = server_cfg.remote.clone();
        let host_keys = load_host_keys(Path::new(&remote_config.host_key_path))?;
        let mut server = RemoteSshServer {
            state: state.clone(),
            accepted_tx: incoming_tx.clone(),
        };
        let config = Arc::new(server::Config {
            auth_rejection_time: Duration::from_secs(1),
            auth_rejection_time_initial: Some(Duration::from_secs(0)),
            keys: host_keys,
            inactivity_timeout: server_cfg.inactivity_timeout,
            // Probe clients so half-open connections are reaped (and reverse
            // node registrations freed) instead of lingering forever.
            keepalive_interval: Some(state.config.read().await.ssh.keepalive_interval),
            ..Default::default()
        });
        info!(listen_addr = %remote_config.listen_addr, "listening on remote SSH");
        let running = async move {
            let listener = listener;
            server.run_on_socket(config, &listener).await
        };
        tokio::spawn(async move {
            if let Err(error) = running.await {
                error!(error = %error, "remote SSH listener stopped");
            }
        });
    }

    // Transparent SSH proxy listener (human-facing `ssh node@xhod`, default 2222).
    if state.config.read().await.server.proxy.enable {
        let server_cfg = state.config.read().await.server.clone();
        let proxy_config = server_cfg.proxy.clone();
        match TcpListener::bind(&proxy_config.listen_addr).await {
            Ok(listener) => match load_host_keys(Path::new(&proxy_config.host_key_path)) {
                Ok(host_keys) => {
                    let mut server = proxy_server::ProxySshServer {
                        state: state.clone(),
                        authorized_keys_path: proxy_config.authorized_keys_path.clone(),
                    };
                    let config = Arc::new(server::Config {
                        auth_rejection_time: Duration::from_secs(1),
                        auth_rejection_time_initial: Some(Duration::from_secs(0)),
                        keys: host_keys,
                        inactivity_timeout: server_cfg.inactivity_timeout,
                        keepalive_interval: Some(state.config.read().await.ssh.keepalive_interval),
                        ..Default::default()
                    });
                    info!(
                        listen_addr = %proxy_config.listen_addr,
                        "listening on transparent proxy SSH"
                    );
                    tokio::spawn(async move {
                        if let Err(error) = server.run_on_socket(config, &listener).await {
                            error!(error = %error, "proxy SSH listener stopped");
                        }
                    });
                }
                Err(error) => warn!(
                    error = %error,
                    "proxy: failed to load host key; proxy listener disabled"
                ),
            },
            Err(error) => warn!(
                error = %error,
                addr = %proxy_config.listen_addr,
                "proxy: failed to bind; proxy listener disabled"
            ),
        }
    }

    // Spawn idle reaper for all gateways.
    let reaper_state = state.clone();
    tokio::spawn(async move {
        loop {
            let interval = reaper_state.config.read().await.server.reaper_interval;
            sleep(interval).await;
            for (_name, gw) in &reaper_state.gateways {
                gw.prune_idle().await;
            }
            debug!("idle connection reaper tick");
        }
    });

    // Spawn reverse proxy client if enabled.
    // The shutdown sender is held in _rp_shutdown until the tonic server
    // future completes (end of function), then drops to signal shutdown.
    let _rp_shutdown = if loaded.reverse_proxy.enable {
        let rp_config = loaded.reverse_proxy.clone();
        let rp_state = state.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            reverse_client::run_reverse_proxy_client(rp_config, rp_state, rx).await;
        });
        Some(tx)
    } else {
        None
    };

    // Spawn SIGHUP handler for config reload + log reopen (Unix only).
    // Windows has no SIGHUP; config reload there is via restart or a future
    // control-surface command.
    #[cfg(unix)]
    {
        let sighup_state = state.clone();
        tokio::spawn(async move {
            let Ok(mut sighup) = signal(SignalKind::hangup()) else {
                return;
            };
            while sighup.recv().await.is_some() {
                match reopen_log_output() {
                    Ok(()) => info!("reopened log output after SIGHUP"),
                    Err(error) => {
                        warn!(error = %format!("{error:#}"), "failed to reopen log output after SIGHUP")
                    }
                }
                match audit::reopen_audit_output() {
                    Ok(()) => info!("reopened audit output after SIGHUP"),
                    Err(error) => {
                        warn!(error = %format!("{error:#}"), "failed to reopen audit output after SIGHUP")
                    }
                }
                sighup_state.reload_config().await;
            }
        });
    }

    let mut reserved_gateway_names: Vec<String> = state
        .gateways
        .iter()
        .map(|(name, _)| name.clone())
        .collect();
    if let Ok(server_config) =
        load_server_config(Path::new(&state.config.read().await.ssh.server_config_path))
    {
        reserved_gateway_names.extend(server_config.servers.keys().cloned());
    }
    let incoming = ReceiverStream::new(receiver_map_incoming(
        incoming_rx,
        state.reverse_proxy_registry.clone(),
        reserved_gateway_names,
    ));
    Server::builder()
        .add_service(proto_rpc::xho_rpc_server::XhoRpcServer::new(
            XhoRpcService {
                state: state.clone(),
            },
        ))
        .serve_with_incoming_shutdown(incoming, async move {
            let _ = shutdown_rx.recv().await;
        })
        .await?;
    if let Some(path) = local_endpoint_cleanup {
        if path.exists() {
            let _ = fs::remove_file(&path).await;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// RPC trait implementation
// ---------------------------------------------------------------------------

#[tonic::async_trait]
impl proto_rpc::xho_rpc_server::XhoRpc for XhoRpcService {
    type ExecuteStream = ReceiverStream<Result<proto_rpc::ExecuteResponse, Status>>;
    type CopyStream = ReceiverStream<Result<proto_rpc::CopyResponse, Status>>;
    type OpenSessionStream = ReceiverStream<Result<proto_rpc::SessionResponse, Status>>;

    async fn execute(
        &self,
        request: Request<Streaming<proto_rpc::ExecuteRequest>>,
    ) -> Result<Response<Self::ExecuteStream>, Status> {
        rpc_auth::authorize(&request, rpc_auth::RpcClass::Business)?;
        info!("accepted execute stream");
        let caller = extract_caller(&request);
        let mut inbound = request.into_inner();
        let state = self.state.clone();
        let (sender, receiver) = mpsc::channel(64);

        tokio::spawn(async move {
            let result = async {
                let Some(first) = inbound.message().await? else {
                    bail!("client disconnected before start request");
                };
                let Some(proto_rpc::execute_request::Request::Start(start)) = first.request else {
                    bail!("first execute stream message must be start");
                };
                let exec = ExecRequest {
                    target: start.target,
                    argv: start.argv,
                    tty: start.tty,
                    tty_intent: proto_rpc::FlagIntent::try_from(start.tty_intent)
                        .unwrap_or(proto_rpc::FlagIntent::Default)
                        .into(),
                    stdin: start.stdin,
                    stdin_intent: proto_rpc::FlagIntent::try_from(start.stdin_intent)
                        .unwrap_or(proto_rpc::FlagIntent::Default)
                        .into(),
                    timeout_ms: start.timeout_ms,
                    interactive: start.interactive,
                    term_cols: start.term_cols,
                    term_rows: start.term_rows,
                    shell: start.shell,
                    no_shell: start.no_shell,
                };
                process_execute(exec, &state, &mut inbound, &sender, caller).await
            }
            .await;

            if let Err(error) = result {
                error!(error = %format!("{error:#}"), "execute stream failed");
                let _ = sender
                    .send(Ok(protocol::error_response(error.to_string())))
                    .await;
            }
        });

        Ok(Response::new(ReceiverStream::new(receiver)))
    }

    async fn copy(
        &self,
        request: Request<Streaming<proto_rpc::CopyRequest>>,
    ) -> Result<Response<Self::CopyStream>, Status> {
        rpc_auth::authorize(&request, rpc_auth::RpcClass::Business)?;
        let caller = extract_caller(&request);
        let mut inbound = request.into_inner();
        let state = self.state.clone();
        let (sender, receiver) = mpsc::channel(16);

        tokio::spawn(async move {
            let result = async {
                let Some(first) = inbound.message().await? else {
                    bail!("client disconnected before copy start request");
                };
                let Some(proto_rpc::copy_request::Request::Start(start)) = first.request else {
                    bail!("first copy stream message must be start");
                };

                let (target_input, mut spec, timeout_ms): (String, CopySpec, u64) = protocol::copy_spec_from_rpc(start)?;
                let resolved = resolve_target_with_merged_view(&state, &target_input).await?;
                let route = resolved.routes
                    .first()
                    .ok_or_else(|| anyhow!("no resolved target candidates"))?
                    .clone();
                if let Some(warning) = resolved.warning {
                    sender
                        .send(Ok(protocol::copy_info_response(warning)))
                        .await
                        .map_err(|_| anyhow!("copy client stream closed"))?;
                }
                let gateway_kind = state
                    .find_gateway_any(&route.gateway_name)
                    .await
                    .map(|g| g.kind());
                let execution_id = Uuid::new_v4();
                info!(
                    execution_id = %execution_id,
                    target = %route.end_target,
                    gateway = %route.gateway_name,
                    direction = ?spec.direction,
                    remote_path = %spec.remote_path,
                    recursive = spec.recursive,
                    source_name = %spec.source_name,
                    timeout_ms,
                    "copy request"
                );

                // Audit: copy started.
                audit_started(
                    OperationKind::Copy,
                    &caller,
                    &route,
                    gateway_kind,
                    &execution_id.to_string(),
                    Some(&target_input),
                    Some(timeout_ms),
                    &OperationDetail::Copy {
                        direction: spec.direction,
                        remote_path: &spec.remote_path,
                        recursive: spec.recursive,
                        source_name: &spec.source_name,
                    },
                );

                // Oversight: AI review (copy of sensitive dirs).
                let config = state.config.read().await.clone();
                match run_review(
                    &state,
                    &config,
                    OperationKind::Copy,
                    &caller,
                    &route,
                    gateway_kind,
                    Some(&execution_id.to_string()),
                    Some(timeout_ms),
                    &OperationDetail::Copy {
                        direction: spec.direction,
                        remote_path: &spec.remote_path,
                        recursive: spec.recursive,
                        source_name: &spec.source_name,
                    },
                )
                .await
                {
                    Enforced::Proceed => {}
                    Enforced::Confirm(reason) => {
                        wait_for_copy_confirmation(
                            execution_id, &mut inbound, &sender, &reason,
                        )
                        .await?;
                    }
                    Enforced::Denied(reason) => {
                        audit::record(&audit_event_result(
                            OperationKind::Copy, &caller, &route, gateway_kind,
                            &execution_id.to_string(), Some(&target_input), Some(timeout_ms),
                            "denied", None, Some(&reason),
                        ));
                        sender
                            .send(Ok(protocol::copy_error_response(format!("copy denied: {}", reason))))
                            .await
                            .map_err(|_| anyhow!("copy client stream closed"))?;
                        return Ok::<(), anyhow::Error>(());
                    }
                }

                // Host-key trust ([ssh] host_key_policy = "ask"): confirm
                // unknown keys with the user before the transfer opens SSH.
                host_key::ensure_route_trusted(
                    &state,
                    &route,
                    &target_input,
                    host_key::TrustPrompt::Copy(host_key::CopyTrustPrompt {
                        sender: &sender,
                        inbound: &mut inbound,
                    }),
                )
                .await?;

                // Upload resume: validate the CLI's hints against remote
                // partial state and tell it the effective offsets BEFORE it
                // streams frames (the CLI waits for this ack).
                if spec.direction == CopyDirection::Upload && !spec.resume.is_empty() {
                    let effective = match session::probe_upload_resume(&state, &route, &mut spec).await
                    {
                        Ok(entries) => entries,
                        Err(e) => {
                            warn!(error = %format!("{e:#}"),
                                "upload resume probe failed; transferring fresh");
                            spec.resume
                                .iter()
                                .map(|e| crate::types::ResumeEntry {
                                    offset: 0,
                                    ..e.clone()
                                })
                                .collect()
                        }
                    };
                    spec.resume = effective.clone();
                    sender
                        .send(Ok(protocol::copy_resume_ack_response(effective)))
                        .await
                        .map_err(|_| anyhow!("copy client stream closed"))?;
                }

                let mut download_relay_task: Option<tokio::task::JoinHandle<()>> = None;
                match spec.direction {
                    CopyDirection::Upload => {
                        let (upload_tx, upload_rx) = mpsc::channel::<CopyFrame>(16);
                        spec.upload_rx = Some(upload_rx);

                        tokio::spawn(async move {
                            while let Ok(Some(msg)) = inbound.message().await {
                                match msg.request {
                                    Some(proto_rpc::copy_request::Request::Frame(frame)) => {
                                        let Ok(frame) = protocol::copy_frame_from_rpc(frame) else {
                                            break;
                                        };
                                        let eof = matches!(frame, CopyFrame::EndOfStream);
                                        if upload_tx.send(frame).await.is_err() {
                                            break;
                                        }
                                        if eof {
                                            break;
                                        }
                                    }
                                    Some(proto_rpc::copy_request::Request::AuthInput(_)) => {}
                                    Some(proto_rpc::copy_request::Request::Confirm(_)) => {}
                                    Some(proto_rpc::copy_request::Request::Start(_)) | None => {}
                                }
                            }
                        });
                    }
                    CopyDirection::Download => {
                        let (download_tx, mut download_rx) = mpsc::channel::<CopyFrame>(16);
                        spec.download_tx = Some(download_tx);

                        let sender_clone = sender.clone();
                        let relay_task = tokio::spawn(async move {
                            while let Some(frame) = download_rx.recv().await {
                                let eof = matches!(frame, CopyFrame::EndOfStream);
                                let response = protocol::copy_frame_response(frame);
                                if sender_clone.send(Ok(response)).await.is_err() {
                                    break;
                                }
                                if eof {
                                    break;
                                }
                            }
                        });
                        download_relay_task = Some(relay_task);
                    }
                }

                // If timeout is specified, create a deadline future.
                let copy_timeout = if timeout_ms > 0 {
                    Some(tokio::time::sleep(Duration::from_millis(timeout_ms)))
                } else {
                    None
                };
                tokio::pin!(copy_timeout);

                let copy_task: tokio::task::JoinHandle<Result<(), anyhow::Error>> = {
                    let state = state.clone();
                    let route_clone = route.clone();
                    tokio::spawn(async move { session::copy_via_session(&state, &route_clone, spec).await })
                };
                tokio::pin!(copy_task);

                loop {
                    tokio::select! {
                        // Timeout enforcement: abort copy with exit code 124
                        _ = async {
                            match copy_timeout.as_mut().as_pin_mut() {
                                Some(deadline) => deadline.await,
                                None => std::future::pending().await,
                            }
                        } => {
                            warn!(timeout_ms, "copy timed out");
                            copy_task.abort();
                            audit::record(&audit_event_result(
                                OperationKind::Copy, &caller, &route, gateway_kind,
                                &execution_id.to_string(), Some(&target_input), Some(timeout_ms),
                                "timeout", None, Some("copy timed out"),
                            ));
                            sender
                                .send(Ok(protocol::copy_error_response("copy timed out (exit code 124)")))
                                .await
                                .map_err(|_| anyhow!("copy client stream closed"))?;
                            break;
                        }
                        result = &mut copy_task => {
                            if let Err(e) = result? {
                                audit::record(&audit_event_result(
                                    OperationKind::Copy, &caller, &route, gateway_kind,
                                    &execution_id.to_string(), Some(&target_input), Some(timeout_ms),
                                    "failed", None, Some(&e.to_string()),
                                ));
                                sender
                                    .send(Ok(protocol::copy_error_response(e.to_string())))
                                    .await
                                    .map_err(|_| anyhow!("copy client stream closed"))?;
                                break;
                            }
                            if let Some(relay_task) = download_relay_task.take() {
                                let _ = relay_task.await;
                            }
                            audit::record(&audit_event_result(
                                OperationKind::Copy, &caller, &route, gateway_kind,
                                &execution_id.to_string(), Some(&target_input), Some(timeout_ms),
                                "completed", Some(0), None,
                            ));
                            sender
                                .send(Ok(protocol::copy_complete_response(String::new())))
                                .await
                                .map_err(|_| anyhow!("copy client stream closed"))?;
                            break;
                        }
                    }
                }
                Ok::<(), anyhow::Error>(())
            }
            .await;

            if let Err(error) = result {
                error!(error = %format!("{error:#}"), "copy stream failed");
                let _ = sender
                    .send(Ok(protocol::copy_error_response(error.to_string())))
                    .await;
            }
        });

        Ok(Response::new(ReceiverStream::new(receiver)))
    }

    async fn status(
        &self,
        request: Request<proto_rpc::StatusRequest>,
    ) -> Result<Response<proto_rpc::StatusResponse>, Status> {
        rpc_auth::authorize(&request, rpc_auth::RpcClass::Admin)?;
        info!("status request");
        let config = self.state.config.read().await.clone();
        let socket_path = config.server.local.socket_path.clone();
        let gateways: Vec<proto_rpc::GatewayStatus> = config
            .gateways
            .iter()
            .map(|entry| {
                let (name, kind, address) = match entry {
                    GatewayConfig::Xhod(c) => {
                        (c.name.clone(), "xhod".to_string(), c.address.clone())
                    }
                    GatewayConfig::Jumpserver(c) => (
                        c.name.clone(),
                        "jumpserver".to_string(),
                        format!("{}:{}", c.host, c.port),
                    ),
                    GatewayConfig::Direct(c) => (
                        c.name.clone(),
                        "direct".to_string(),
                        format!("{}:{}", c.host, c.port),
                    ),
                };
                proto_rpc::GatewayStatus {
                    name,
                    kind,
                    address,
                    sub_status: None,
                }
            })
            .collect();
        let rp_nodes = self
            .state
            .reverse_proxy_registry
            .list_nodes()
            .await
            .into_iter()
            .map(|n| proto_rpc::ReverseProxyNodeStatus {
                name: n.name,
                peer_addr: n.peer_addr,
                fingerprint: n.fingerprint,
                connected_at: n.connected_at,
            })
            .collect();

        // Aggregate per-gateway connection pool snapshots (real reuse status).
        let mut pools: Vec<proto_rpc::PoolStatus> = Vec::new();
        for (_name, gw) in &self.state.gateways {
            for snap in gw.pool_status().await {
                pools.push(proto_rpc::PoolStatus {
                    key: snap.key,
                    total: (snap.active + snap.idle) as u64,
                    busy: snap.active as u64,
                    idle: snap.idle as u64,
                    queued: 0,
                });
            }
        }

        let response = proto_rpc::StatusResponse {
            daemon_running: true,
            local_socket_path: socket_path,
            active_executions: 0,
            pools,
            daemon_origin: self.state.origin.as_str().to_string(),
            cli_controllable: self.state.origin.cli_controllable(),
            cli_start_config_path: self
                .state
                .cli_start_options
                .config_path
                .clone()
                .unwrap_or_default(),
            cli_start_log_level: self
                .state
                .cli_start_options
                .log_level
                .clone()
                .unwrap_or_default(),
            gateways,
            remote_listening: config.server.remote.enable,
            remote_addr: if config.server.remote.enable {
                config.server.remote.listen_addr.clone()
            } else {
                String::new()
            },
            remote_ssh_user: if config.server.remote.enable {
                config.server.remote.user.clone()
            } else {
                String::new()
            },
            reverse_proxy_server_enabled: config.server.remote.reverse_proxy_enable,
            reverse_proxy_nodes: rp_nodes,
            reverse_proxy_client_enabled: config.reverse_proxy.enable,
            reverse_proxy_client_target: if config.reverse_proxy.enable {
                config.reverse_proxy.server_address.clone()
            } else {
                String::new()
            },
            reverse_proxy_client_status: if config.reverse_proxy.enable {
                "active".to_string()
            } else {
                "disabled".to_string()
            },
            proxy_listening: config.server.proxy.enable,
            proxy_addr: if config.server.proxy.enable {
                config.server.proxy.listen_addr.clone()
            } else {
                String::new()
            },
        };
        Ok(Response::new(response))
    }

    async fn list_servers(
        &self,
        request: Request<proto_rpc::ServerListRequest>,
    ) -> Result<Response<proto_rpc::ServerListResponse>, Status> {
        rpc_auth::authorize(&request, rpc_auth::RpcClass::Business)?;
        let config = self.state.config.read().await.clone();
        let path = PathBuf::from(&config.ssh.server_config_path);

        // When called from another xhod (forward gateway or reverse proxy),
        // propagate no_recurse so forward XhodGateways short-circuit instead of
        // looping back through reverse proxy connections.
        let no_recurse = request.metadata().get("xho-no-recurse").is_some();
        let (tagged_entries, source_status) =
            rpc::process_list_servers(&self.state, no_recurse).await;

        // Convert entries to RPC format (flat list without source).
        // Mark reverse proxy entries with auth_kind = "reverse_proxy".
        let rp_names = self.state.reverse_proxy_registry.list_names().await;
        let servers: Vec<proto_rpc::ServerEntry> = tagged_entries
            .iter()
            .map(|(entry, _source)| {
                let mut rpc_entry = protocol::server_entry_to_rpc(entry.clone());
                if rp_names.contains(&entry.alias) {
                    rpc_entry.auth_kind = "reverse_proxy".to_string();
                }
                rpc_entry
            })
            .collect();

        // Build merged RPC representation with correct source tags.
        let rows: Vec<crate::protocol::ServerListRow> = tagged_entries
            .into_iter()
            .map(|(entry, source)| crate::protocol::ServerListRow {
                server: entry,
                source,
            })
            .collect();
        let merged = crate::protocol::MergedServerList {
            rows,
            source_status,
        };
        let merged_rpc = protocol::merged_server_list_to_rpc(merged);

        Ok(Response::new(proto_rpc::ServerListResponse {
            server_config_path: path.display().to_string(),
            servers,
            merged: Some(merged_rpc),
        }))
    }

    async fn open_session(
        &self,
        request: Request<Streaming<proto_rpc::SessionRequest>>,
    ) -> Result<Response<Self::OpenSessionStream>, Status> {
        rpc_auth::authorize(&request, rpc_auth::RpcClass::Business)?;
        let caller = extract_caller(&request);
        let mut inbound = request.into_inner();
        let state = self.state.clone();
        let (sender, receiver) = mpsc::channel(64);

        tokio::spawn(async move {
            let result = async {
                // First message must be SessionOpen{target}.
                let first = inbound
                    .message()
                    .await?
                    .ok_or_else(|| anyhow!("open_session: missing open request"))?;
                let open = match first.msg {
                    Some(proto_rpc::session_request::Msg::Open(open)) => open,
                    _ => bail!("open_session: first message must be SessionOpen"),
                };
                let target = open.target.clone();

                let resolved = resolve_target_with_merged_view(&state, &target).await?;
                let route = resolved
                    .routes
                    .into_iter()
                    .next()
                    .ok_or_else(|| anyhow!("no route for target '{target}'"))?;
                let gateway_kind = state
                    .find_gateway_any(&route.gateway_name)
                    .await
                    .map(|g| g.kind());

                // Host-key trust ([ssh] host_key_policy = "ask"): tunnels have
                // no interactive channel — unknown keys are refused with the
                // `xho host trust` hint.
                host_key::ensure_route_trusted(
                    &state,
                    &route,
                    &target,
                    host_key::TrustPrompt::None,
                )
                .await?;

                let (sess, mut pending_exec) = if open.argv.is_empty() {
                    (session::open_target_session(&state, &route).await?, None)
                } else {
                    let (sess, command) = session::open_exec_session(
                        &state,
                        &route,
                        &open.argv,
                        &open.shell,
                        open.no_shell,
                    )
                    .await?;
                    (sess, Some(command))
                };
                let (writer, mut events) = sess.split();

                // Acknowledge the open. Exec/shell/subsystem arrive as later
                // requests and drive the session start.
                if send_session_msg(
                    &sender,
                    proto_rpc::session_response::Msg::Started(proto_rpc::SessionStarted {}),
                )
                .await
                {
                    bail!("open_session: client stream closed")
                }

                // Downlink: session events → response stream. Runs as its own
                // task so a stalled gRPC consumer only pauses this direction —
                // the uplink task below keeps reading client requests, which
                // is what prevents the historical bidirectional deadlock.
                let downlink_sender = sender.clone();
                let downlink = {
                    let caller = caller.clone();
                    let route = route.clone();
                    let target = target.clone();
                    tokio::spawn(async move {
                        while let Some(ev) = events.next().await {
                            match ev {
                                session::SessionEvent::Stdout(d) => {
                                    if send_session_msg(
                                        &downlink_sender,
                                        proto_rpc::session_response::Msg::Data(
                                            proto_rpc::SessionData { data: d },
                                        ),
                                    )
                                    .await
                                    {
                                        break;
                                    }
                                }
                                session::SessionEvent::Stderr(d) => {
                                    if send_session_msg(
                                        &downlink_sender,
                                        proto_rpc::session_response::Msg::Stderr(
                                            proto_rpc::SessionExtendedData { data: d },
                                        ),
                                    )
                                    .await
                                    {
                                        break;
                                    }
                                }
                                session::SessionEvent::ExitStatus(c) => {
                                    audit::record(&audit_event_result(
                                        OperationKind::Session,
                                        &caller,
                                        &route,
                                        gateway_kind,
                                        &Uuid::new_v4().to_string(),
                                        Some(&target),
                                        None,
                                        "completed",
                                        Some(c),
                                        None,
                                    ));
                                    let _ = send_session_msg(
                                        &downlink_sender,
                                        proto_rpc::session_response::Msg::ExitStatus(
                                            proto_rpc::SessionExitStatus { code: c },
                                        ),
                                    )
                                    .await;
                                    let _ = send_session_msg(
                                        &downlink_sender,
                                        proto_rpc::session_response::Msg::Eof(
                                            proto_rpc::SessionEofIndication {},
                                        ),
                                    )
                                    .await;
                                    break;
                                }
                                session::SessionEvent::ExitSignal(s) => {
                                    let _ = send_session_msg(
                                        &downlink_sender,
                                        proto_rpc::session_response::Msg::ExitSignal(
                                            proto_rpc::SessionExitSignal { signal: s },
                                        ),
                                    )
                                    .await;
                                    break;
                                }
                                session::SessionEvent::Eof => {
                                    let _ = send_session_msg(
                                        &downlink_sender,
                                        proto_rpc::session_response::Msg::Eof(
                                            proto_rpc::SessionEofIndication {},
                                        ),
                                    )
                                    .await;
                                    break;
                                }
                                session::SessionEvent::HostKeyRejected { message } => {
                                    // Keep relaying host-key rejections as
                                    // SessionError so multi-hop chains surface
                                    // them at the originating CLI with exit 126.
                                    let _ = send_session_msg(
                                        &downlink_sender,
                                        proto_rpc::session_response::Msg::Error(
                                            proto_rpc::SessionError { message },
                                        ),
                                    )
                                    .await;
                                    break;
                                }
                            }
                        }
                    })
                };

                // Uplink: client requests → session writer. Start-op failures
                // are reported best-effort with a non-blocking send (the
                // downlink task owns orderly delivery).
                loop {
                    let req = match inbound.message().await {
                        Ok(Some(r)) => r,
                        Ok(None) => break,
                        Err(_) => break,
                    };
                    match req.msg {
                        Some(proto_rpc::session_request::Msg::Pty(p)) => {
                            let _ = writer.request_pty(&p.term, p.cols, p.rows, &[]).await;
                        }
                        Some(proto_rpc::session_request::Msg::Env(e)) => {
                            let _ = writer.set_env(&e.key, &e.value).await;
                        }
                        Some(proto_rpc::session_request::Msg::Exec(e)) => {
                            if let Err(reason) = review_session_request(
                                &state,
                                &caller,
                                &route,
                                gateway_kind,
                                SessionKind::Exec,
                                &e.command,
                            )
                            .await
                            {
                                try_send_session_error(&sender, &reason);
                                continue;
                            }
                            audit_session_op(
                                &caller,
                                &route,
                                gateway_kind,
                                &target,
                                SessionKind::Exec,
                                &e.command,
                                "started",
                            );
                            let command = pending_exec.take().unwrap_or(e.command);
                            if let Err(er) = writer.exec(&command).await {
                                try_send_session_error(&sender, &er.to_string());
                            }
                        }
                        Some(proto_rpc::session_request::Msg::Shell(_)) => {
                            if let Err(reason) = review_session_request(
                                &state,
                                &caller,
                                &route,
                                gateway_kind,
                                SessionKind::Shell,
                                "(interactive)",
                            )
                            .await
                            {
                                try_send_session_error(&sender, &reason);
                                continue;
                            }
                            audit_session_op(
                                &caller,
                                &route,
                                gateway_kind,
                                &target,
                                SessionKind::Shell,
                                "(interactive)",
                                "started",
                            );
                            if let Err(er) = writer.shell().await {
                                try_send_session_error(&sender, &er.to_string());
                            }
                        }
                        Some(proto_rpc::session_request::Msg::Subsystem(s)) => {
                            if let Err(reason) = review_session_request(
                                &state,
                                &caller,
                                &route,
                                gateway_kind,
                                SessionKind::Subsystem,
                                &s.name,
                            )
                            .await
                            {
                                try_send_session_error(&sender, &reason);
                                continue;
                            }
                            audit_session_op(
                                &caller,
                                &route,
                                gateway_kind,
                                &target,
                                SessionKind::Subsystem,
                                &s.name,
                                "started",
                            );
                            if let Err(er) = writer.subsystem(&s.name).await {
                                try_send_session_error(&sender, &er.to_string());
                            }
                        }
                        Some(proto_rpc::session_request::Msg::Resize(r)) => {
                            let _ = writer.window_change(r.cols, r.rows).await;
                        }
                        Some(proto_rpc::session_request::Msg::Signal(s)) => {
                            let _ = writer.signal(&s.signal).await;
                        }
                        Some(proto_rpc::session_request::Msg::Data(d)) => {
                            let _ = writer.write_stdin(&d.data).await;
                        }
                        Some(proto_rpc::session_request::Msg::Eof(_)) => {
                            let _ = writer.eof().await;
                        }
                        Some(proto_rpc::session_request::Msg::Open(_)) | None => break,
                    }
                }
                // Dropping the writer closes the session's stdin side; the
                // downlink task drains trailing events (including the exit
                // status) before the response stream ends.
                drop(writer);
                let _ = downlink.await;
                Ok::<(), anyhow::Error>(())
            }
            .await;
            if let Err(error) = result {
                error!(error = %format!("{error:#}"), "open_session stream failed");
                let _ = send_session_msg(
                    &sender,
                    proto_rpc::session_response::Msg::Error(proto_rpc::SessionError {
                        message: error.to_string(),
                    }),
                )
                .await;
            }
        });

        Ok(Response::new(ReceiverStream::new(receiver)))
    }

    async fn shutdown(
        &self,
        request: Request<proto_rpc::ShutdownRequest>,
    ) -> Result<Response<proto_rpc::InfoResponse>, Status> {
        rpc_auth::authorize(&request, rpc_auth::RpcClass::Admin)?;
        shutdown_daemon(&self.state)
            .await
            .map_err(|error| Status::internal(error.to_string()))?;
        Ok(Response::new(proto_rpc::InfoResponse {
            message: "daemon shutting down".to_string(),
        }))
    }

    async fn update_config(
        &self,
        request: Request<proto_rpc::UpdateConfigRequest>,
    ) -> Result<Response<proto_rpc::UpdateConfigResponse>, Status> {
        rpc_auth::authorize(&request, rpc_auth::RpcClass::Admin)?;
        let req = request.into_inner();
        match req.mutation_type.as_str() {
            "add_gateway" => {
                let alias = req.name.trim().to_string();
                if alias.is_empty() {
                    return Ok(Response::new(proto_rpc::UpdateConfigResponse {
                        success: false,
                        message: "name must not be empty".to_string(),
                    }));
                }
                if crate::config::RESERVED_NAMES.contains(&alias.as_str()) {
                    return Ok(Response::new(proto_rpc::UpdateConfigResponse {
                        success: false,
                        message: format!(
                            "name '{}' is reserved (reserved names: {:?})",
                            alias,
                            crate::config::RESERVED_NAMES
                        ),
                    }));
                }
                // Check for collision with existing gateways
                {
                    let config = self.state.config.read().await;
                    if config.gateways.iter().any(|g| g.name() == alias) {
                        return Ok(Response::new(proto_rpc::UpdateConfigResponse {
                            success: false,
                            message: format!(
                                "name '{}' is already used by an existing gateway",
                                alias
                            ),
                        }));
                    }
                }

                let kind_str = req.kind.trim().to_string();
                match kind_str.as_str() {
                    "xhod" => {
                        let new_entry = GatewayConfig::Xhod(crate::config::XhodGatewayConfig {
                            name: alias.clone(),
                            address: req.address.clone(),
                            identity_file: req.identity_file.clone(),
                            known_hosts_path: req.known_hosts_path.clone(),
                        });

                        // Add to in-memory config
                        {
                            let mut config = self.state.config.write().await;
                            config.gateways.push(new_entry);
                        }
                        if let Err(e) = atomic_write_config(&self.state).await {
                            // Rollback the in-memory change
                            let mut config = self.state.config.write().await;
                            config.gateways.retain(|g| g.name() != alias);
                            return Ok(Response::new(proto_rpc::UpdateConfigResponse {
                                success: false,
                                message: format!("failed to write config: {}", e),
                            }));
                        }

                        // Hot-reload to validate
                        self.state.reload_config().await;

                        info!(name = %alias, "added gateway via UpdateConfig");
                        Ok(Response::new(proto_rpc::UpdateConfigResponse {
                            success: true,
                            message: format!("gateway '{}' added successfully", alias),
                        }))
                    }
                    other => Ok(Response::new(proto_rpc::UpdateConfigResponse {
                        success: false,
                        message: format!(
                            "add_gateway via RPC only supports kind 'xhod', got '{}'",
                            other
                        ),
                    })),
                }
            }
            "remove_gateway" => {
                let alias = req.name.trim().to_string();
                if alias.is_empty() {
                    return Ok(Response::new(proto_rpc::UpdateConfigResponse {
                        success: false,
                        message: "name must not be empty".to_string(),
                    }));
                }

                // Find and remove the entry
                let removed = {
                    let mut config = self.state.config.write().await;
                    let before_len = config.gateways.len();
                    config.gateways.retain(|g| g.name() != alias);
                    before_len != config.gateways.len()
                };

                if !removed {
                    return Ok(Response::new(proto_rpc::UpdateConfigResponse {
                        success: false,
                        message: format!("gateway '{}' not found", alias),
                    }));
                }

                if let Err(e) = atomic_write_config(&self.state).await {
                    // Reload from disk to restore consistency
                    self.state.reload_config().await;
                    return Ok(Response::new(proto_rpc::UpdateConfigResponse {
                        success: false,
                        message: format!("failed to write config: {}", e),
                    }));
                }

                // Hot-reload to ensure consistency
                self.state.reload_config().await;

                info!(name = %alias, "removed gateway via UpdateConfig");
                Ok(Response::new(proto_rpc::UpdateConfigResponse {
                    success: true,
                    message: format!("gateway '{}' removed successfully", alias),
                }))
            }
            other => Ok(Response::new(proto_rpc::UpdateConfigResponse {
                success: false,
                message: format!("unknown mutation_type: '{}'", other),
            })),
        }
    }

    async fn list_gateways(
        &self,
        request: Request<proto_rpc::ListGatewaysRequest>,
    ) -> Result<Response<proto_rpc::ListGatewaysResponse>, Status> {
        rpc_auth::authorize(&request, rpc_auth::RpcClass::Admin)?;
        let config = self.state.config.read().await.clone();
        let gateways: Vec<proto_rpc::GatewayStatus> = config
            .gateways
            .iter()
            .map(|entry| {
                let (name, kind, address) = match entry {
                    GatewayConfig::Xhod(c) => {
                        (c.name.clone(), "xhod".to_string(), c.address.clone())
                    }
                    GatewayConfig::Jumpserver(c) => (
                        c.name.clone(),
                        "jumpserver".to_string(),
                        format!("{}:{}", c.host, c.port),
                    ),
                    GatewayConfig::Direct(c) => (
                        c.name.clone(),
                        "direct".to_string(),
                        format!("{}:{}", c.host, c.port),
                    ),
                };
                proto_rpc::GatewayStatus {
                    name,
                    kind,
                    address,
                    sub_status: None,
                }
            })
            .collect();
        Ok(Response::new(proto_rpc::ListGatewaysResponse { gateways }))
    }

    async fn token_gen(
        &self,
        request: Request<proto_rpc::TokenGenRequest>,
    ) -> Result<Response<proto_rpc::TokenGenResponse>, Status> {
        rpc_auth::authorize(&request, rpc_auth::RpcClass::Admin)?;
        let req = request.into_inner();
        let ttl = if req.ttl_secs == 0 {
            Duration::from_secs(300)
        } else {
            Duration::from_secs(req.ttl_secs)
        };
        let label = req
            .label
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_string());
        let token = self.state.token_store.generate(ttl, req.once, label).await;
        let expires_at = std::time::SystemTime::now()
            .checked_add(ttl)
            .unwrap_or(std::time::UNIX_EPOCH);
        let expires_at_str = token_store::format_rfc3339_utc(expires_at);
        info!(
            once = req.once,
            ttl_secs = req.ttl_secs,
            "issued bootstrap token"
        );
        Ok(Response::new(proto_rpc::TokenGenResponse {
            token,
            expires_at: expires_at_str,
            once: req.once,
        }))
    }

    async fn token_list(
        &self,
        request: Request<proto_rpc::TokenListRequest>,
    ) -> Result<Response<proto_rpc::TokenListResponse>, Status> {
        rpc_auth::authorize(&request, rpc_auth::RpcClass::Admin)?;
        let entries = self.state.token_store.list().await;
        let tokens = entries
            .into_iter()
            .map(|e| {
                let expires_at = e.expires_at_rfc3339();
                let created_at = e.created_at_rfc3339();
                proto_rpc::TokenInfo {
                    prefix: e.prefix,
                    expires_at,
                    once: e.once,
                    consumed: e.consumed,
                    created_at,
                    label: e.label,
                }
            })
            .collect();
        Ok(Response::new(proto_rpc::TokenListResponse { tokens }))
    }

    async fn token_invalidate(
        &self,
        request: Request<proto_rpc::TokenInvalidateRequest>,
    ) -> Result<Response<proto_rpc::TokenInvalidateResponse>, Status> {
        rpc_auth::authorize(&request, rpc_auth::RpcClass::Admin)?;
        let req = request.into_inner();
        let invalidated = self
            .state
            .token_store
            .invalidate(&req.token_or_prefix)
            .await;
        if invalidated {
            info!(prefix = req.token_or_prefix, "invalidated bootstrap token");
        }
        Ok(Response::new(proto_rpc::TokenInvalidateResponse {
            invalidated,
        }))
    }

    async fn bootstrap_authorize(
        &self,
        request: Request<proto_rpc::BootstrapAuthorizeRequest>,
    ) -> Result<Response<proto_rpc::BootstrapAuthorizeResponse>, Status> {
        rpc_auth::authorize(&request, rpc_auth::RpcClass::Bootstrap)?;
        let req = request.into_inner();
        let key = russh::keys::ssh_key::PublicKey::from_openssh(req.public_key.trim())
            .map_err(|e| Status::invalid_argument(format!("invalid public key: {e}")))?;
        let fingerprint = key
            .fingerprint(russh::keys::ssh_key::HashAlg::Sha256)
            .to_string();
        let path_str = {
            let config = self.state.config.read().await;
            config.server.remote.authorized_keys_path.clone()
        };
        let path = PathBuf::from(path_str);
        // Serialize concurrent bootstraps so two RPCs racing for the same key
        // can't both write (the dedup check inside is_authorized_key is
        // non-atomic with the append otherwise).
        let _guard = self.state.authorized_keys_lock.lock().await;
        let (appended, already_present) = authorized_keys::append_authorized_key(&path, &key)
            .await
            .map_err(|e| Status::internal(format!("failed to append authorized_keys: {e}")))?;
        info!(
            fingerprint = %fingerprint,
            appended, already_present,
            "bootstrap_authorize completed"
        );
        Ok(Response::new(proto_rpc::BootstrapAuthorizeResponse {
            appended,
            already_present,
            fingerprint,
        }))
    }

    async fn trust_host_key(
        &self,
        request: Request<proto_rpc::TrustHostKeyRequest>,
    ) -> Result<Response<proto_rpc::TrustHostKeyResponse>, Status> {
        rpc_auth::authorize(&request, rpc_auth::RpcClass::Business)?;
        let req = request.into_inner();
        let state = self.state.clone();

        let params = protocol::TrustHostKeyParams {
            fingerprint: (!req.fingerprint.is_empty()).then_some(req.fingerprint),
            accept_new: req.accept_new,
            replace: req.replace,
        };

        match resolve_trust_target(&state, &req.target).await {
            Ok(TrustTarget::Route(route)) => {
                let gateway = state
                    .find_gateway_any(&route.gateway_name)
                    .await
                    .ok_or_else(|| {
                        Status::not_found(format!("gateway '{}' not found", route.gateway_name))
                    })?;
                let outcome = gateway
                    .trust_host_key(&route.end_target, params)
                    .await
                    .map_err(|e| Status::unknown(e.user_message()))?;
                Ok(Response::new(protocol::trust_outcome_to_rpc(outcome)))
            }
            Ok(TrustTarget::Endpoint(endpoint)) => {
                // `user@host[:port]` targets trust against the daemon's own
                // known_hosts file.
                let config = state.config.read().await.clone();
                let known_hosts_path = std::path::PathBuf::from(&config.ssh.known_hosts_path);
                let outcome = trust_endpoint(
                    &endpoint.host,
                    endpoint.port,
                    &known_hosts_path,
                    config.ssh.connect_timeout,
                    EndpointTrustRequest {
                        fingerprint: params.fingerprint,
                        accept_new: params.accept_new,
                        replace: params.replace,
                    },
                )
                .await
                .map_err(|e| Status::unknown(format!("{e:#}")))?;
                let (trust_state, algorithm, fingerprint, known_fingerprint) = outcome.into_parts();
                Ok(Response::new(protocol::trust_outcome_to_rpc(
                    protocol::TrustOutcome {
                        state: trust_state,
                        host: endpoint.host,
                        port: endpoint.port,
                        algorithm,
                        fingerprint,
                        known_fingerprint,
                        known_hosts_path: known_hosts_path.display().to_string(),
                    },
                )))
            }
            Err(e) => Err(Status::not_found(format!("{e:#}"))),
        }
    }
}

/// A host-key trust target: either a resolved exec-style route or a raw
/// `user@host[:port]` endpoint.
enum TrustTarget {
    Route(Route),
    Endpoint(self::gateway::auth::RemoteTarget),
}

/// Resolve a trust target the same way `xho exec` resolves it; a raw
/// `user@host[:port]` target always names an SSH endpoint directly and never
/// routes through a gateway (fallback resolution would otherwise claim it).
async fn resolve_trust_target(state: &DaemonState, target: &str) -> anyhow::Result<TrustTarget> {
    if target.contains('@') {
        let endpoint = parse_remote_target(target)
            .with_context(|| format!("invalid trust target '{target}'"))?;
        return Ok(TrustTarget::Endpoint(endpoint));
    }
    match resolve_target_with_merged_view(state, target).await {
        Ok(resolved) => {
            let route = resolved
                .routes
                .into_iter()
                .next()
                .ok_or_else(|| anyhow!("no route for target '{target}'"))?;
            Ok(TrustTarget::Route(route))
        }
        Err(resolve_error) => Err(resolve_error),
    }
}

// ---------------------------------------------------------------------------
// Execute / Interactive request processing (gateway-based)
// ---------------------------------------------------------------------------

/// Process an execute request using the gateway architecture.
async fn process_execute(
    request: ExecRequest,
    state: &DaemonState,
    inbound: &mut Streaming<proto_rpc::ExecuteRequest>,
    sender: &mpsc::Sender<Result<proto_rpc::ExecuteResponse, Status>>,
    caller: Caller,
) -> Result<()> {
    if request.argv.is_empty() {
        bail!("argv must not be empty");
    }

    // Dispatch to interactive execution path when requested.
    if request.interactive {
        if !request.tty {
            send_execute_event(
                sender,
                ServerEvent::Error {
                    message: "interactive mode requires tty (--tty)".to_string(),
                },
            )
            .await?;
            return Ok(());
        }
        if request.term_cols == 0 || request.term_rows == 0 {
            send_execute_event(
                sender,
                ServerEvent::Error {
                    message: "interactive mode requires term_cols > 0 and term_rows > 0"
                        .to_string(),
                },
            )
            .await?;
            return Ok(());
        }
        return process_interactive_execute(request, state, inbound, sender, caller).await;
    }

    let execution_id = Uuid::new_v4();
    let config = state.config.read().await.clone();
    let resolved = resolve_target_with_merged_view(state, &request.target).await?;
    let route = resolved
        .routes
        .first()
        .ok_or_else(|| anyhow!("no resolved target candidates"))?;
    if let Some(warning) = resolved.warning {
        send_execute_event(sender, ServerEvent::Info { message: warning }).await?;
    }

    let review_command = build_final_command(&request.argv, &request.shell);
    let gateway_kind = state
        .find_gateway_any(&route.gateway_name)
        .await
        .map(|g| g.kind());

    info!(
        execution_id = %execution_id,
        input = %request.target,
        end_target = %route.end_target,
        gateway = %route.gateway_name,
        "resolved target"
    );

    // Audit: operation started.
    audit_started(
        OperationKind::Exec,
        &caller,
        route,
        gateway_kind,
        &execution_id.to_string(),
        Some(&request.target),
        Some(request.timeout_ms),
        &OperationDetail::Exec {
            argv: &request.argv,
            command: &review_command,
            interactive: false,
            tty: request.tty,
            shell: !request.shell.is_empty(),
            no_shell: request.no_shell,
        },
    );

    // Oversight: AI review (exec).
    match run_review(
        state,
        &config,
        OperationKind::Exec,
        &caller,
        route,
        gateway_kind,
        Some(&execution_id.to_string()),
        Some(request.timeout_ms),
        &OperationDetail::Exec {
            argv: &request.argv,
            command: &review_command,
            interactive: false,
            tty: request.tty,
            shell: !request.shell.is_empty(),
            no_shell: request.no_shell,
        },
    )
    .await
    {
        Enforced::Proceed => {}
        Enforced::Confirm(reason) => {
            wait_for_confirmation(execution_id, inbound, sender, &reason).await?;
        }
        Enforced::Denied(reason) => {
            send_execute_event(
                sender,
                ServerEvent::Error {
                    message: format!("command denied: {}", reason),
                },
            )
            .await?;
            return Ok(());
        }
    }

    // Execute via the unified TargetSession abstraction (all gateway kinds,
    // including jumpserver via JumpserverSession).
    let (event_tx, mut event_rx) = mpsc::unbounded_channel();

    // Create stdin forwarding channel when the client requests stdin.
    let (mut stdin_tx, stdin_rx) = if request.stdin {
        let (tx, rx) = mpsc::channel::<Vec<u8>>(32);
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };

    // Host-key trust ([ssh] host_key_policy = "ask"): confirm unknown keys
    // with the user before the SSH handshake runs.
    host_key::ensure_route_trusted(
        state,
        &route,
        &request.target,
        host_key::TrustPrompt::Exec(host_key::ExecTrustPrompt {
            sender,
            inbound,
            stdin: stdin_tx.as_ref(),
        }),
    )
    .await?;

    let timeout_ms = request.timeout_ms;
    let stdin_enabled = request.stdin;

    let exec_task: tokio::task::JoinHandle<Result<i32, anyhow::Error>> = {
        let state = state.clone();
        let route = route.clone();
        let argv = request.argv.clone();
        let cli_shell = request.shell.clone();
        let no_shell = request.no_shell;
        let tty = request.tty;
        let cols = request.term_cols;
        let rows = request.term_rows;
        tokio::spawn(async move {
            let (sess, command) =
                session::open_exec_session(&state, &route, &argv, &cli_shell, no_shell).await?;
            session::drive_exec(sess, command, tty, cols, rows, event_tx, stdin_rx).await
        })
    };
    tokio::pin!(exec_task);

    // If timeout is specified, create a deadline future.
    let timeout_deadline = if timeout_ms > 0 {
        Some(tokio::time::sleep(Duration::from_millis(timeout_ms)))
    } else {
        None
    };
    tokio::pin!(timeout_deadline);

    // Track whether the client's inbound stream has closed.  Once it has,
    // `inbound.message()` returns `Ok(None)` immediately on every poll, which
    // would otherwise turn the select! loop into a tight busy-loop spamming
    // logs and starving the exec_task from making progress.
    let mut inbound_closed = false;

    loop {
        tokio::select! {
            Some(event) = event_rx.recv() => {
                if let Err(error) = send_execute_event(sender, event).await {
                    debug!(
                        execution_id = %execution_id,
                        error = %format!("{error:#}"),
                        "client receive stream closed; aborting execution"
                    );
                    stdin_tx.take();
                    exec_task.abort();
                    let _ = (&mut exec_task).await;
                    return Ok(());
                }
            }
            _ = sender.closed() => {
                debug!(execution_id = %execution_id, "client receive stream closed; aborting execution");
                stdin_tx.take();
                exec_task.abort();
                let _ = (&mut exec_task).await;
                return Ok(());
            }
            // Handle inbound client messages (StdinData forwarding).  Disabled
            // once the stream has closed to avoid a busy-loop on Ok(None).
            msg = inbound.message(), if !inbound_closed => {
                match msg {
                    Ok(Some(message)) => {
                        match message.request {
                            Some(proto_rpc::execute_request::Request::StdinData(stdin_data)) => {
                                if stdin_enabled {
                                    if stdin_data.data.is_empty() {
                                        // Explicit EOF sentinel: drop stdin sender
                                        // to signal EOF to the gateway/connection layer.
                                        // We do NOT close the inbound branch — keep
                                        // the bidirectional stream alive so the remote
                                        // can still send stdout/stderr/ExitStatus.
                                        info!(execution_id = %execution_id, "received explicit stdin EOF sentinel");
                                        stdin_tx.take();
                                    } else if let Some(ref tx) = stdin_tx {
                                        // Forward stdin bytes to gateway; ignore send errors
                                        // (channel may be closed if process exited).
                                        info!(execution_id = %execution_id, bytes = stdin_data.data.len(), "forwarding stdin to gateway");
                                        let _ = tx.send(stdin_data.data).await;
                                    }
                                }
                                // When stdin is not enabled, silently ignore StdinData messages.
                            }
                            _ => {
                                // Ignore other message types in non-interactive mode.
                            }
                        }
                    }
                    Ok(None) => {
                        debug!(execution_id = %execution_id, "client inbound stream closed");
                        // Drop the stdin sender to signal EOF to the gateway.
                        stdin_tx.take();
                        // Disable this select branch — without this guard, the
                        // closed stream would yield Ok(None) immediately on
                        // every poll and the loop would burn CPU and disk I/O.
                        inbound_closed = true;
                    }
                    Err(e) => {
                        debug!(execution_id = %execution_id, error = %e, "inbound stream error");
                        // Treat transport errors the same as a clean close so
                        // we don't spin on a permanently failed stream.
                        stdin_tx.take();
                        inbound_closed = true;
                    }
                }
            }
            // Timeout enforcement: abort execution with exit code 124
            _ = async {
                match timeout_deadline.as_mut().as_pin_mut() {
                    Some(deadline) => deadline.await,
                    None => std::future::pending().await,
                }
            } => {
                warn!(execution_id = %execution_id, timeout_ms, "execution timed out");
                stdin_tx.take();
                exec_task.abort();
                let _ = (&mut exec_task).await;
                // Drain any remaining events
                while let Ok(event) = event_rx.try_recv() {
                    if send_execute_event(sender, event).await.is_err() {
                        return Ok(());
                    }
                }
                audit::record(&audit_event_result(
                    OperationKind::Exec,
                    &caller,
                    route,
                    gateway_kind,
                    &execution_id.to_string(),
                    Some(&request.target),
                    Some(timeout_ms),
                    "timeout",
                    Some(124),
                    None,
                ));
                let _ = send_execute_event(sender, ServerEvent::ExitStatus { code: 124 }).await;
                break;
            }
            result = &mut exec_task => {
                let code = match result? {
                    Ok(c) => c,
                    Err(e) => {
                        audit::record(&audit_event_result(
                            OperationKind::Exec,
                            &caller,
                            route,
                            gateway_kind,
                            &execution_id.to_string(),
                            Some(&request.target),
                            Some(timeout_ms),
                            "failed",
                            None,
                            Some(&e.to_string()),
                        ));
                        let _ = send_execute_event(sender, ServerEvent::Error { message: e.to_string() }).await;
                        return Ok(());
                    }
                };
                while let Ok(event) = event_rx.try_recv() {
                    if send_execute_event(sender, event).await.is_err() {
                        return Ok(());
                    }
                }
                info!(execution_id = %execution_id, code, "execution finished");
                audit::record(&audit_event_result(
                    OperationKind::Exec,
                    &caller,
                    route,
                    gateway_kind,
                    &execution_id.to_string(),
                    Some(&request.target),
                    Some(timeout_ms),
                    "completed",
                    Some(code),
                    None,
                ));
                let _ = send_execute_event(sender, ServerEvent::ExitStatus { code }).await;
                break;
            }
        }
    }

    Ok(())
}

/// Process an interactive execute request using the gateway architecture.
async fn process_interactive_execute(
    request: ExecRequest,
    state: &DaemonState,
    inbound: &mut Streaming<proto_rpc::ExecuteRequest>,
    sender: &mpsc::Sender<Result<proto_rpc::ExecuteResponse, Status>>,
    caller: Caller,
) -> Result<()> {
    let execution_id = Uuid::new_v4();
    let config = state.config.read().await.clone();
    let resolved = resolve_target_with_merged_view(state, &request.target).await?;
    let route = resolved
        .routes
        .first()
        .ok_or_else(|| anyhow!("no resolved target candidates"))?;
    if let Some(warning) = resolved.warning {
        send_execute_event(sender, ServerEvent::Info { message: warning }).await?;
    }

    let review_command = build_final_command(&request.argv, &request.shell);
    let gateway_kind = state
        .find_gateway_any(&route.gateway_name)
        .await
        .map(|g| g.kind());

    info!(
        execution_id = %execution_id,
        input = %request.target,
        end_target = %route.end_target,
        gateway = %route.gateway_name,
        interactive = true,
        "resolved target (interactive)"
    );

    // Audit: operation started.
    audit_started(
        OperationKind::ExecInteractive,
        &caller,
        route,
        gateway_kind,
        &execution_id.to_string(),
        Some(&request.target),
        Some(request.timeout_ms),
        &OperationDetail::Exec {
            argv: &request.argv,
            command: &review_command,
            interactive: true,
            tty: request.tty,
            shell: !request.shell.is_empty(),
            no_shell: request.no_shell,
        },
    );

    // Oversight: AI review (exec).
    match run_review(
        state,
        &config,
        OperationKind::ExecInteractive,
        &caller,
        route,
        gateway_kind,
        Some(&execution_id.to_string()),
        Some(request.timeout_ms),
        &OperationDetail::Exec {
            argv: &request.argv,
            command: &review_command,
            interactive: true,
            tty: request.tty,
            shell: !request.shell.is_empty(),
            no_shell: request.no_shell,
        },
    )
    .await
    {
        Enforced::Proceed => {}
        Enforced::Confirm(reason) => {
            debug!(execution_id = %execution_id, "waiting for confirmation (interactive)");
            wait_for_confirmation(execution_id, inbound, sender, &reason).await?;
        }
        Enforced::Denied(reason) => {
            warn!(execution_id = %execution_id, "execution denied by review (interactive)");
            send_execute_event(
                sender,
                ServerEvent::Error {
                    message: format!("command denied: {}", reason),
                },
            )
            .await?;
            return Ok(());
        }
    }

    // Host-key trust ([ssh] host_key_policy = "ask"): confirm unknown keys
    // with the user before the SSH handshake runs.
    host_key::ensure_route_trusted(
        state,
        &route,
        &request.target,
        host_key::TrustPrompt::Exec(host_key::ExecTrustPrompt {
            sender,
            inbound,
            stdin: None,
        }),
    )
    .await?;

    // Open interactive session via the unified TargetSession abstraction.
    let mut handle: session::InteractiveHandle = {
        let (sess, command) = session::open_exec_session(
            state,
            route,
            &request.argv,
            &request.shell,
            request.no_shell,
        )
        .await?;
        let exec_command = if request.argv.is_empty() {
            None
        } else {
            Some(command)
        };
        session::drive_interactive(sess, exec_command, request.term_cols, request.term_rows).await?
    };

    info!(execution_id = %execution_id, "interactive session started");

    // Bidirectional forwarding loop
    loop {
        tokio::select! {
            // Remote stdout → client
            data = handle.stdout_rx.recv() => {
                match data {
                    Some(bytes) => {
                        if send_execute_event(sender, ServerEvent::Stdout { data: bytes }).await.is_err() {
                            debug!(execution_id = %execution_id, "client receive stream closed (interactive)");
                            abort_interactive_handles(&handle.abort_handles);
                            break;
                        }
                    }
                    None => {
                        // stdout closed; the exit code follows immediately (the
                        // passthrough task sends it right after closing stdout).
                        // Await it so the client always receives the terminal
                        // ExitStatus rather than a bare stream end — otherwise
                        // races between stdout-close and exit-delivery drop the
                        // exit code (e.g. `xho exec -it -- ls` would lose it).
                        debug!(execution_id = %execution_id, "stdout channel closed; awaiting exit code");
                        let code = (&mut handle.exit_rx).await.unwrap_or(255);
                        info!(execution_id = %execution_id, code, "interactive session exited (after stdout close)");
                        while let Ok(bytes) = handle.stdout_rx.try_recv() {
                            if send_execute_event(sender, ServerEvent::Stdout { data: bytes }).await.is_err() {
                                return Ok(());
                            }
                        }
                        audit::record(&audit_event_result(
                            OperationKind::ExecInteractive,
                            &caller,
                            route,
                            gateway_kind,
                            &execution_id.to_string(),
                            Some(&request.target),
                            Some(request.timeout_ms),
                            "completed",
                            Some(code),
                            None,
                        ));
                        let _ = send_execute_event(sender, ServerEvent::ExitStatus { code }).await;
                        break;
                    }
                }
            }
            // Client messages → remote
            msg = inbound.message() => {
                match msg {
                    Ok(Some(message)) => {
                        match message.request {
                            Some(proto_rpc::execute_request::Request::StdinData(stdin)) => {
                                if handle.stdin_tx.send(stdin.data).await.is_err() {
                                    debug!(execution_id = %execution_id, "stdin_tx closed");
                                    break;
                                }
                            }
                            Some(proto_rpc::execute_request::Request::WindowResize(resize)) => {
                                if handle.resize_tx.send((resize.cols, resize.rows)).await.is_err() {
                                    debug!(execution_id = %execution_id, "resize_tx closed");
                                }
                            }
                            _ => {
                                // Ignore other message types
                            }
                        }
                    }
                    Ok(None) => {
                        debug!(execution_id = %execution_id, "client disconnected (interactive)");
                        abort_interactive_handles(&handle.abort_handles);
                        break;
                    }
                    Err(e) => {
                        warn!(execution_id = %execution_id, error = %e, "inbound stream error (interactive)");
                        abort_interactive_handles(&handle.abort_handles);
                        break;
                    }
                }
            }
            // Process exit
            exit_result = &mut handle.exit_rx => {
                let code = exit_result.unwrap_or(255);
                info!(execution_id = %execution_id, code, "interactive session exited");
                // Drain any remaining stdout
                while let Ok(bytes) = handle.stdout_rx.try_recv() {
                    if send_execute_event(sender, ServerEvent::Stdout { data: bytes }).await.is_err() {
                        return Ok(());
                    }
                }
                audit::record(&audit_event_result(
                    OperationKind::ExecInteractive,
                    &caller,
                    route,
                    gateway_kind,
                    &execution_id.to_string(),
                    Some(&request.target),
                    Some(request.timeout_ms),
                    "completed",
                    Some(code),
                    None,
                ));
                let _ = send_execute_event(sender, ServerEvent::ExitStatus { code }).await;
                break;
            }
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

/// Result of enforcing a review decision.
enum Enforced {
    /// Proceed with the operation.
    Proceed,
    /// The review requires interactive confirmation; the caller must await it
    /// (the `reason` has already been surfaced to the user as a review result).
    Confirm(String),
    /// The operation was denied; the `reason` has been surfaced to the user.
    Denied(String),
}

async fn review_session_request(
    state: &DaemonState,
    caller: &Caller,
    route: &Route,
    gateway_kind: Option<crate::daemon::gateway::GatewayKind>,
    session_kind: SessionKind,
    command_or_name: &str,
) -> Result<(), String> {
    let config = state.config.read().await.clone();
    let detail = OperationDetail::SessionOp {
        session_kind,
        command_or_name,
    };
    match run_review(
        state,
        &config,
        OperationKind::Session,
        caller,
        route,
        gateway_kind,
        None,
        None,
        &detail,
    )
    .await
    {
        Enforced::Proceed => Ok(()),
        Enforced::Confirm(reason) => Err(format!(
            "session operation requires confirmation, which this transport cannot provide: {reason}"
        )),
        Enforced::Denied(reason) => Err(format!("session operation denied: {reason}")),
    }
}

/// Run oversight review for an operation and enforce the resulting action.
/// Emits the appropriate `ReviewResult` event to the client and records the
/// review outcome in the audit log. Returns the enforcement result the caller
/// must obey.
#[allow(clippy::too_many_arguments)]
async fn run_review(
    state: &DaemonState,
    config: &AppConfig,
    kind: OperationKind,
    caller: &Caller,
    route: &Route,
    gateway_kind: Option<crate::daemon::gateway::GatewayKind>,
    execution_id: Option<&str>,
    timeout_ms: Option<u64>,
    detail: &OperationDetail<'_>,
) -> Enforced {
    let op_kind_str = kind.as_str();
    let outcome = state
        .oversight
        .review(
            config,
            &Operation {
                kind,
                route,
                gateway_kind,
                caller,
                detail: *detail,
                execution_id,
                timeout_ms,
            },
        )
        .await;

    match outcome {
        ReviewOutcome::Skipped => Enforced::Proceed,
        ReviewOutcome::Failed(error) => {
            warn!(op = op_kind_str, error = %format!("{error:#}"), "review failed");
            let action = config.review.failure_action;
            audit::record(&audit_event_review(
                kind,
                caller,
                route,
                gateway_kind,
                execution_id,
                Some(RiskLevel::Dangerous),
                Some(action),
                Some(&format!("review failed: {error:#}")),
            ));
            match action {
                ReviewAction::Allow | ReviewAction::Warn => Enforced::Proceed,
                ReviewAction::Confirm => {
                    Enforced::Confirm(format!("review service failed: {error:#}"))
                }
                ReviewAction::Deny => {
                    Enforced::Denied(format!("review failed and policy is deny: {error:#}"))
                }
            }
        }
        ReviewOutcome::Decision(decision) => {
            run_decision(kind, caller, route, gateway_kind, execution_id, decision)
        }
    }
}

/// Enforce a concrete [`ReviewDecision`]. Shared by exec and copy.
fn run_decision(
    kind: OperationKind,
    caller: &Caller,
    route: &Route,
    gateway_kind: Option<crate::daemon::gateway::GatewayKind>,
    execution_id: Option<&str>,
    decision: ReviewDecision,
) -> Enforced {
    info!(
        op = kind.as_str(),
        risk_level = %decision.risk_level,
        action = %decision.action,
        matched_whitelist_reason = decision.matched_whitelist_reason.as_deref().unwrap_or(""),
        "review completed"
    );
    audit::record(&audit_event_review(
        kind,
        caller,
        route,
        gateway_kind,
        execution_id,
        Some(decision.risk_level),
        Some(decision.action),
        Some(&decision.reason),
    ));
    match decision.action {
        ReviewAction::Allow | ReviewAction::Warn => Enforced::Proceed,
        ReviewAction::Confirm => Enforced::Confirm(decision.reason.clone()),
        ReviewAction::Deny => Enforced::Denied(decision.reason.clone()),
    }
}

/// Record an audit "started" event for an operation.
#[allow(clippy::too_many_arguments)]
fn audit_started(
    kind: OperationKind,
    caller: &Caller,
    route: &Route,
    gateway_kind: Option<crate::daemon::gateway::GatewayKind>,
    execution_id: &str,
    target_input: Option<&str>,
    timeout_ms: Option<u64>,
    detail: &OperationDetail<'_>,
) {
    let mut event = AuditEvent::new(caller.source, kind.as_str(), "started");
    event.execution_id = Some(execution_id.to_string());
    event.target_input = target_input.map(str::to_string);
    event.gateway = Some(route.gateway_name.clone());
    event.end_target = Some(route.end_target.clone());
    event.gateway_kind = gateway_kind.map(|k| k.to_string());
    event.timeout_ms = timeout_ms;
    fill_caller(&mut event, caller);
    fill_detail(&mut event, detail);
    audit::record(&event);
}

/// Build an audit event for a result (completed/failed/timeout).
#[allow(clippy::too_many_arguments)]
fn audit_event_result(
    kind: OperationKind,
    caller: &Caller,
    route: &Route,
    gateway_kind: Option<crate::daemon::gateway::GatewayKind>,
    execution_id: &str,
    target_input: Option<&str>,
    timeout_ms: Option<u64>,
    status: &'static str,
    exit_code: Option<i32>,
    error: Option<&str>,
) -> AuditEvent {
    let mut event = AuditEvent::new(caller.source, kind.as_str(), status);
    event.execution_id = Some(execution_id.to_string());
    event.target_input = target_input.map(str::to_string);
    event.gateway = Some(route.gateway_name.clone());
    event.end_target = Some(route.end_target.clone());
    event.gateway_kind = gateway_kind.map(|k| k.to_string());
    event.timeout_ms = timeout_ms;
    event.exit_code = exit_code;
    event.error = error.map(str::to_string);
    fill_caller(&mut event, caller);
    event
}

/// Build an audit event recording a review decision.
#[allow(clippy::too_many_arguments)]
fn audit_event_review(
    kind: OperationKind,
    caller: &Caller,
    route: &Route,
    gateway_kind: Option<crate::daemon::gateway::GatewayKind>,
    execution_id: Option<&str>,
    risk: Option<RiskLevel>,
    action: Option<ReviewAction>,
    reason: Option<&str>,
) -> AuditEvent {
    let mut event = AuditEvent::new(caller.source, kind.as_str(), "reviewed");
    event.execution_id = execution_id.map(str::to_string);
    event.gateway = Some(route.gateway_name.clone());
    event.end_target = Some(route.end_target.clone());
    event.gateway_kind = gateway_kind.map(|k| k.to_string());
    event.review_risk = risk.map(|r| r.to_string());
    event.review_action = action.map(|a| a.to_string());
    event.review_reason = reason.map(str::to_string);
    fill_caller(&mut event, caller);
    event
}

/// Fill caller-identity fields of an audit event (when enabled).
fn fill_caller(event: &mut AuditEvent, caller: &Caller) {
    if !audit::include_identity() {
        return;
    }
    event.caller_source = Some(caller.source.to_string());
    event.caller_peer = caller.peer_addr.clone();
    event.caller_ssh_user = caller.ssh_user.clone();
    event.caller_key_fingerprint = caller.key_fingerprint.clone();
    event.caller_via_token = Some(caller.via_token);
}

/// Fill operation-detail fields of an audit event.
fn fill_detail(event: &mut AuditEvent, detail: &OperationDetail<'_>) {
    match detail {
        OperationDetail::Exec {
            argv,
            command,
            interactive,
            tty,
            shell,
            no_shell,
        } => {
            event.argv = Some(argv.to_vec());
            event.command = Some(command.to_string());
            event.interactive = Some(*interactive);
            event.tty = Some(*tty);
            event.shell = Some(*shell);
            event.no_shell = Some(*no_shell);
        }
        OperationDetail::Copy {
            direction,
            remote_path,
            recursive,
            source_name,
        } => {
            event.direction = Some(direction_label(*direction).to_string());
            event.remote_path = Some(remote_path.to_string());
            event.recursive = Some(*recursive);
            event.source_name = Some(source_name.to_string());
        }
        OperationDetail::SessionOp {
            session_kind,
            command_or_name,
        } => {
            event.session_kind = Some(session_kind.as_str().to_string());
            event.command = Some(command_or_name.to_string());
        }
    }
}

fn direction_label(direction: CopyDirection) -> &'static str {
    match direction {
        CopyDirection::Upload => "upload",
        CopyDirection::Download => "download",
    }
}

/// Record an audit event for an inner session/proxy operation (exec/shell/
/// subsystem). Used by the open_session tunnel (audit-only, no review).
fn audit_session_op(
    caller: &Caller,
    route: &Route,
    gateway_kind: Option<crate::daemon::gateway::GatewayKind>,
    target_input: &str,
    session_kind: SessionKind,
    command_or_name: &str,
    status: &'static str,
) {
    let mut event = AuditEvent::new(caller.source, OperationKind::Session.as_str(), status);
    event.execution_id = Some(Uuid::new_v4().to_string());
    event.target_input = Some(target_input.to_string());
    event.gateway = Some(route.gateway_name.clone());
    event.end_target = Some(route.end_target.clone());
    event.gateway_kind = gateway_kind.map(|k| k.to_string());
    event.session_kind = Some(session_kind.as_str().to_string());
    event.command = Some(command_or_name.to_string());
    fill_caller(&mut event, caller);
    audit::record(&event);
}

fn abort_interactive_handles(handles: &[tokio::task::AbortHandle]) {
    for handle in handles {
        handle.abort();
    }
}

async fn wait_for_confirmation(
    execution_id: Uuid,
    inbound: &mut Streaming<proto_rpc::ExecuteRequest>,
    sender: &mpsc::Sender<Result<proto_rpc::ExecuteResponse, Status>>,
    reason: &str,
) -> Result<()> {
    send_execute_event(
        sender,
        ServerEvent::ConfirmRequired {
            execution_id,
            reason: reason.to_string(),
        },
    )
    .await?;

    let Some(message) = inbound.message().await? else {
        bail!("client disconnected before confirmation");
    };

    match message.request {
        Some(proto_rpc::execute_request::Request::Confirm(confirm)) => {
            let response_id = protocol::parse_execution_id(&confirm.execution_id)?;
            if response_id == execution_id && confirm.allow {
                Ok(())
            } else {
                bail!("execution not confirmed");
            }
        }
        _ => bail!("unexpected request while awaiting confirmation"),
    }
}

/// Await a copy confirmation from the client stream (mirrors
/// [`wait_for_confirmation`] but for the copy protocol).
async fn wait_for_copy_confirmation(
    execution_id: Uuid,
    inbound: &mut Streaming<proto_rpc::CopyRequest>,
    sender: &mpsc::Sender<Result<proto_rpc::CopyResponse, Status>>,
    reason: &str,
) -> Result<()> {
    sender
        .send(Ok(protocol::copy_confirm_required_response(
            execution_id,
            reason,
        )))
        .await
        .map_err(|_| anyhow!("copy client stream closed"))?;

    let Some(message) = inbound.message().await? else {
        bail!("client disconnected before copy confirmation");
    };
    match message.request {
        Some(proto_rpc::copy_request::Request::Confirm(confirm)) => {
            let response_id = protocol::parse_execution_id(&confirm.execution_id)?;
            if response_id == execution_id && confirm.allow {
                Ok(())
            } else {
                bail!("copy not confirmed");
            }
        }
        _ => bail!("unexpected request while awaiting copy confirmation"),
    }
}

async fn send_execute_event(
    sender: &mpsc::Sender<Result<proto_rpc::ExecuteResponse, Status>>,
    event: ServerEvent,
) -> Result<()> {
    sender
        .send(Ok(protocol::server_event_to_rpc(event)))
        .await
        .map_err(|_| anyhow!("client receive stream closed"))?;
    Ok(())
}

/// Send a `SessionResponse` over an OpenSession stream. Returns `true` when the
/// receiver has been dropped (caller should stop driving the session).
async fn send_session_msg(
    sender: &mpsc::Sender<Result<proto_rpc::SessionResponse, Status>>,
    msg: proto_rpc::session_response::Msg,
) -> bool {
    // Only the downlink task calls this. Parking here (gRPC flow control
    // while the peer pauses reading) pauses event delivery only — the uplink
    // task keeps consuming client requests, so this can never deadlock.
    sender
        .send(Ok(proto_rpc::SessionResponse { msg: Some(msg) }))
        .await
        .is_err()
}

/// Best-effort, non-blocking error delivery from the uplink task: the
/// downlink task owns orderly sends; a full channel must never park the read
/// loop (that is the deadlock this design eliminates).
fn try_send_session_error(
    sender: &mpsc::Sender<Result<proto_rpc::SessionResponse, Status>>,
    message: &str,
) {
    let _ = sender.try_send(Ok(proto_rpc::SessionResponse {
        msg: Some(proto_rpc::session_response::Msg::Error(
            proto_rpc::SessionError {
                message: message.to_string(),
            },
        )),
    }));
}

#[allow(dead_code)] // reused by the TCP control channel in stage 2 (lock-file parent dir).
async fn ensure_socket_parent(socket_path: &Path) -> Result<()> {
    let parent = socket_path
        .parent()
        .ok_or_else(|| anyhow!("invalid socket path {}", socket_path.display()))?;
    fs::create_dir_all(parent).await?;
    Ok(())
}

async fn shutdown_daemon(state: &DaemonState) -> Result<()> {
    if !state.origin.cli_controllable() {
        bail!("daemon is externally managed and cannot be stopped/restarted by CLI");
    }
    let _ = state.shutdown_tx.send(()).await;
    Ok(())
}

fn receiver_map_incoming(
    receiver: mpsc::Receiver<IncomingConn>,
    reverse_proxy_registry: Arc<reverse_proxy::ReverseProxyRegistry>,
    reserved_gateway_names: Vec<String>,
) -> mpsc::Receiver<Result<IncomingConn, io::Error>> {
    let (tx, rx) = mpsc::channel(32);
    tokio::spawn(async move {
        let mut receiver = receiver;
        while let Some(conn) = receiver.recv().await {
            match conn {
                IncomingConn::ReverseProxy(handshake) => {
                    let registry = reverse_proxy_registry.clone();
                    let reserved_gateway_names = reserved_gateway_names.clone();
                    tokio::spawn(async move {
                        if let Err(e) = reverse_proxy::process_reverse_handshake(
                            &registry,
                            &reserved_gateway_names,
                            handshake,
                        )
                        .await
                        {
                            warn!(error = %format!("{e:#}"), "reverse proxy handshake failed");
                        }
                    });
                }
                other => {
                    if tx.send(Ok(other)).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    rx
}

async fn ensure_remote_parent(config: &crate::config::RemoteServerConfig) -> Result<()> {
    let host_parent = Path::new(&config.host_key_path)
        .parent()
        .ok_or_else(|| anyhow!("invalid host key path {}", config.host_key_path))?;
    fs::create_dir_all(host_parent).await?;
    let auth_parent = Path::new(&config.authorized_keys_path)
        .parent()
        .ok_or_else(|| {
            anyhow!(
                "invalid authorized_keys path {}",
                config.authorized_keys_path
            )
        })?;
    fs::create_dir_all(auth_parent).await?;
    Ok(())
}

async fn ensure_remote_host_key(config: &crate::config::RemoteServerConfig) -> Result<()> {
    let path = Path::new(&config.host_key_path);
    if path.exists() {
        return Ok(());
    }
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let mut key = ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519)
        .context("failed to generate Ed25519 host key")?;
    key.set_comment("xhod host key");
    key.write_openssh_file(path, LineEnding::LF)
        .with_context(|| format!("failed to write host key {}", path.display()))?;
    #[cfg(unix)]
    {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed to set permissions on {}", path.display()))?;
    }
    Ok(())
}

/// Atomically writes the current in-memory config to disk using a temp file + rename.
async fn atomic_write_config(state: &DaemonState) -> Result<()> {
    let config = state.config.read().await.clone();
    let toml_str = toml::to_string_pretty(&config).context("failed to serialize config to TOML")?;

    let config_path = &state.config_path;
    let parent = config_path
        .parent()
        .ok_or_else(|| anyhow!("config path has no parent directory"))?;

    // Write to a temp file in the same directory (same filesystem for atomic rename)
    let tmp_path = parent.join(format!(".config.toml.tmp.{}", std::process::id()));
    fs::write(&tmp_path, toml_str.as_bytes())
        .await
        .with_context(|| format!("failed to write temp config {}", tmp_path.display()))?;

    // Atomic rename
    fs::rename(&tmp_path, config_path).await.with_context(|| {
        format!(
            "failed to rename {} to {}",
            tmp_path.display(),
            config_path.display()
        )
    })?;

    info!(config_path = %config_path.display(), "config written atomically");
    Ok(())
}

// ---------------------------------------------------------------------------
// Test support
// ---------------------------------------------------------------------------

/// Test support: exposes the ability to create an `XhoRpcServer` service
/// backed by a given `AppConfig` and config path, suitable for serving over
/// an in-process transport (e.g. `tokio::io::duplex`).
pub mod test_support {
    use super::*;

    /// Creates a tonic `XhoRpcServer` service instance backed by the given
    /// config. The returned service can be added to a `tonic::transport::Server`
    /// and served over any async I/O transport.
    pub fn make_test_rpc_service(
        config: AppConfig,
        config_path: PathBuf,
    ) -> proto_rpc::xho_rpc_server::XhoRpcServer<impl proto_rpc::xho_rpc_server::XhoRpc> {
        let config_clone = config.clone();
        let config = Arc::new(RwLock::new(config_clone.clone()));
        let (shutdown_tx, _shutdown_rx) = mpsc::channel(1);

        // Build gateways from config for test.
        let auth_prompter: Arc<AuthPrompter> =
            Arc::new(|_req| Box::pin(async { Ok(String::new()) }));
        let mut gateways = gateway::build_gateways(
            config.clone(),
            &config_clone.ssh.server_config_path,
            &config_clone.gateways,
            auth_prompter,
        );
        // Register the localhost gateway so e2e tests can drive copy against
        // the daemon's own host through the real LocalSession/sftp path.
        gateways.push((
            gateway::localhost::SELF_GATEWAY_NAME.to_string(),
            std::sync::Arc::new(gateway::localhost::LocalhostGateway::new(
                config_clone.reverse_proxy.shell.clone(),
                config_clone.reverse_proxy.user.clone(),
                config_clone.server.proxy.sftp_server_path.clone(),
                // Keep tests hermetic: children inherit the test process cwd.
                None,
            )),
        ));

        let state = DaemonState {
            config_path,
            config,
            gateways,
            oversight: Oversight::disabled(),
            shutdown_tx,
            origin: DaemonOrigin::External,
            cli_start_options: CliStartOptions::default(),
            token_store: token_store::TokenStore::new(),
            authorized_keys_lock: Arc::new(tokio::sync::Mutex::new(())),
            reverse_proxy_registry: Arc::new(reverse_proxy::ReverseProxyRegistry::new()),
        };
        proto_rpc::xho_rpc_server::XhoRpcServer::new(XhoRpcService { state })
    }
}

#[cfg(test)]
mod list_servers_loop_tests {
    use super::*;
    use crate::config::{DirectGatewayConfig, XhodGatewayConfig};
    use std::time::SystemTime;

    use hyper_util::rt::TokioIo;
    use tonic::transport::{Channel, Endpoint, Server, Uri};
    use tower::service_fn;

    use self::gateway::Gateway;
    use self::gateway::direct::DirectGateway;
    use self::gateway::localhost::{LocalhostGateway, SELF_GATEWAY_NAME};
    use self::gateway::xhod::XhodGateway;
    use self::reverse_proxy::{ReverseProxyGateway, ReverseProxyNodeInfo, ReverseProxyRegistry};
    use crate::protocol::rpc::xho_rpc_client::XhoRpcClient;

    async fn spawn_in_process_daemon(
        state: DaemonState,
    ) -> mpsc::Sender<Result<tokio::io::DuplexStream, std::io::Error>> {
        let (tx, rx) = mpsc::channel(16);
        let service = proto_rpc::xho_rpc_server::XhoRpcServer::new(XhoRpcService { state });
        tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(service)
                .serve_with_incoming(ReceiverStream::new(rx))
                .await;
        });
        tx
    }

    async fn connect_in_process_client(
        server_tx: &mpsc::Sender<Result<tokio::io::DuplexStream, std::io::Error>>,
    ) -> XhoRpcClient<Channel> {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        server_tx
            .send(Ok(server_io))
            .await
            .expect("test gRPC server task exited");

        let cell = Arc::new(tokio::sync::Mutex::new(Some(TokioIo::new(client_io))));
        let channel = Endpoint::from_static("http://[::]:50051")
            .connect_with_connector(service_fn(move |_: Uri| {
                let cell = cell.clone();
                async move {
                    cell.lock().await.take().ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::NotConnected,
                            "test duplex stream already consumed",
                        )
                    })
                }
            }))
            .await
            .expect("failed to connect in-process gRPC client");
        XhoRpcClient::new(channel)
    }

    fn make_daemon_state(
        server_toml_path: &Path,
        extra_gateways: Vec<(String, Arc<dyn Gateway>)>,
        config_gateways: Vec<GatewayConfig>,
        reverse_proxy_registry: Arc<ReverseProxyRegistry>,
    ) -> DaemonState {
        let mut config = AppConfig::default();
        config.ssh.server_config_path = server_toml_path.display().to_string();
        config.server.local.enable = false;
        config.server.remote.enable = false;
        config.review.exec.enable = false;
        config.gateways = config_gateways;

        let config_arc = Arc::new(RwLock::new(config));
        let auth_prompter: Arc<AuthPrompter> =
            Arc::new(|_| Box::pin(async { Err(anyhow!("unexpected auth prompt")) }));

        let mut gateways: Vec<(String, Arc<dyn Gateway>)> = vec![
            (
                "local".to_string(),
                Arc::new(DirectGateway::new(
                    "local".to_string(),
                    config_arc.clone(),
                    server_toml_path.display().to_string(),
                    auth_prompter,
                    4,
                    Duration::from_secs(60),
                )),
            ),
            (
                SELF_GATEWAY_NAME.to_string(),
                Arc::new(LocalhostGateway::new(None, None, None, None)),
            ),
        ];
        gateways.extend(extra_gateways);

        let (shutdown_tx, _shutdown_rx) = mpsc::channel(1);
        DaemonState {
            config_path: server_toml_path.with_file_name("config.toml"),
            config: config_arc,
            gateways,
            oversight: Oversight::disabled(),
            shutdown_tx,
            origin: DaemonOrigin::External,
            cli_start_options: CliStartOptions::default(),
            token_store: token_store::TokenStore::new(),
            authorized_keys_lock: Arc::new(tokio::sync::Mutex::new(())),
            reverse_proxy_registry,
        }
    }

    #[tokio::test]
    async fn bidirectional_xhod_and_reverse_proxy_list_servers_does_not_loop() {
        let tmp = tempfile::tempdir().expect("create tempdir");
        let hub_servers = tmp.path().join("hub_server.toml");
        let edge_servers = tmp.path().join("edge_server.toml");
        std::fs::write(
            &hub_servers,
            "[defaults]\nidentity_file = \"/dev/null\"\n\n[servers.hub-srv]\nhost = \"10.0.0.1\"\nport = 22\nuser = \"root\"\n",
        )
        .unwrap();
        std::fs::write(
            &edge_servers,
            "[defaults]\nidentity_file = \"/dev/null\"\n\n[servers.edge-srv]\nhost = \"10.0.0.2\"\nport = 22\nuser = \"dev\"\n",
        )
        .unwrap();

        // 1. Start the hub daemon (`ali-xhod`) with an empty reverse proxy registry.
        let hub_rp_registry = Arc::new(ReverseProxyRegistry::new());
        let hub_state = make_daemon_state(
            &hub_servers,
            Vec::new(),
            Vec::new(),
            hub_rp_registry.clone(),
        );
        let hub_tx = spawn_in_process_daemon(hub_state).await;

        // 2. Start the edge daemon (`mbp1`) with a forward XhodGateway pointing to `ali-xhod`.
        let edge_to_hub_client = connect_in_process_client(&hub_tx).await;
        let xhod_gw = Arc::new(
            XhodGateway::new_with_test_client("ali-xhod".to_string(), edge_to_hub_client).await,
        );
        let edge_state = make_daemon_state(
            &edge_servers,
            vec![("ali-xhod".to_string(), xhod_gw.clone())],
            Vec::new(),
            Arc::new(ReverseProxyRegistry::new()),
        );
        let edge_tx = spawn_in_process_daemon(edge_state).await;

        // 3. Register `mbp1` as a reverse proxy node on `ali-xhod`, completing the bidirectional pair.
        let hub_to_edge_client = connect_in_process_client(&edge_tx).await;
        let rp_gw: Arc<dyn Gateway> = Arc::new(ReverseProxyGateway::new(
            "mbp1".to_string(),
            hub_to_edge_client,
            hub_rp_registry.clone(),
        ));
        hub_rp_registry
            .register(
                "mbp1",
                rp_gw,
                ReverseProxyNodeInfo {
                    name: "mbp1".to_string(),
                    peer_addr: None,
                    fingerprint: "SHA256:test".to_string(),
                    connected_at: SystemTime::now(),
                    hostname: "mbp1.local".to_string(),
                    user: "dev".to_string(),
                },
            )
            .await
            .unwrap();

        let mut edge_cli = connect_in_process_client(&edge_tx).await;
        let mut hub_cli = connect_in_process_client(&hub_tx).await;

        // Case A: local `xho ls` on the edge node (`mbp1` -> `ali-xhod` -> `mbp1` stops).
        let edge_resp = tokio::time::timeout(
            Duration::from_secs(2),
            edge_cli.list_servers(proto_rpc::ServerListRequest {}),
        )
        .await
        .expect("edge list_servers must not time out in a recursion loop")
        .expect("edge list_servers RPC failed")
        .into_inner();
        let edge_merged = edge_resp.merged.expect("merged list missing");
        assert!(
            edge_merged.source_status.iter().all(|s| s.status == "ok"),
            "unexpected non-ok source_status on edge: {:?}",
            edge_merged.source_status
        );
        let edge_pairs: Vec<(String, String)> = edge_merged
            .rows
            .iter()
            .filter_map(|r| Some((r.source.clone(), r.server.as_ref()?.alias.clone())))
            .collect();
        assert!(
            edge_pairs.contains(&("local".to_string(), "edge-srv".to_string())),
            "missing local edge-srv: {:?}",
            edge_pairs
        );
        assert!(
            edge_pairs.contains(&("ali-xhod".to_string(), "hub-srv".to_string())),
            "missing hub-srv via ali-xhod: {:?}",
            edge_pairs
        );
        assert!(
            edge_pairs.contains(&("ali-xhod".to_string(), "mbp1".to_string())),
            "missing reverse proxy node mbp1 via ali-xhod: {:?}",
            edge_pairs
        );
        assert!(
            edge_pairs.contains(&("ali-xhod:mbp1".to_string(), "edge-srv".to_string())),
            "missing edge-srv via ali-xhod:mbp1: {:?}",
            edge_pairs
        );

        // Case B: local `xho ls` on the hub (`ali-xhod` -> `mbp1` stops, does not call back to `ali-xhod`).
        let hub_resp = tokio::time::timeout(
            Duration::from_secs(2),
            hub_cli.list_servers(proto_rpc::ServerListRequest {}),
        )
        .await
        .expect("hub list_servers must not time out in a recursion loop")
        .expect("hub list_servers RPC failed")
        .into_inner();
        let hub_merged = hub_resp.merged.expect("merged list missing");
        assert!(
            hub_merged.source_status.iter().all(|s| s.status == "ok"),
            "unexpected non-ok source_status on hub: {:?}",
            hub_merged.source_status
        );
        let hub_pairs: Vec<(String, String)> = hub_merged
            .rows
            .iter()
            .filter_map(|r| Some((r.source.clone(), r.server.as_ref()?.alias.clone())))
            .collect();
        assert!(
            hub_pairs.contains(&("local".to_string(), "hub-srv".to_string())),
            "missing hub-srv on hub: {:?}",
            hub_pairs
        );
        assert!(
            hub_pairs.contains(&("mbp1".to_string(), "edge-srv".to_string())),
            "missing edge-srv via mbp1 on hub: {:?}",
            hub_pairs
        );
        assert!(
            !hub_pairs.iter().any(|(src, _)| src.contains("ali-xhod")),
            "hub list_servers must not recurse back into ali-xhod: {:?}",
            hub_pairs
        );

        // Case C: reverse proxy health check (`xho-no-recurse: true` sent to edge).
        let mut hc_req = tonic::Request::new(proto_rpc::ServerListRequest {});
        hc_req
            .metadata_mut()
            .insert("xho-no-recurse", "true".parse().unwrap());
        let hc_resp = tokio::time::timeout(Duration::from_secs(2), edge_cli.list_servers(hc_req))
            .await
            .expect("health-check list_servers timed out")
            .expect("health-check list_servers RPC failed")
            .into_inner();
        let hc_merged = hc_resp.merged.expect("merged list missing");
        assert!(
            hc_merged.source_status.iter().all(|s| s.status == "ok"),
            "unexpected non-ok source_status on health check: {:?}",
            hc_merged.source_status
        );
        assert!(
            !hc_merged
                .rows
                .iter()
                .any(|r| r.source.starts_with("ali-xhod")),
            "no-recurse request must skip forward XhodGateway: {:?}",
            hc_merged.rows
        );

        // Verify no leaked active leases remain on the XhodGateway singleton.
        let pool = xhod_gw.pool_status().await;
        assert_eq!(pool.len(), 1);
        assert_eq!(pool[0].active, 0);
    }

    /// A gateway whose trust answers are scripted, mirroring a real gateway:
    /// recording requests evolve the returned state.
    struct TrustStubGateway {
        gateway_name: String,
        kind: gateway::GatewayKind,
        state: std::sync::Mutex<protocol::TrustState>,
        last_request: std::sync::Mutex<Option<protocol::TrustHostKeyParams>>,
    }

    impl TrustStubGateway {
        fn new(gateway_name: &str, state: protocol::TrustState) -> Self {
            Self {
                gateway_name: gateway_name.to_string(),
                kind: gateway::GatewayKind::Direct,
                state: std::sync::Mutex::new(state),
                last_request: std::sync::Mutex::new(None),
            }
        }
    }

    #[async_trait::async_trait]
    impl Gateway for TrustStubGateway {
        fn name(&self) -> &str {
            &self.gateway_name
        }

        fn kind(&self) -> gateway::GatewayKind {
            self.kind
        }

        fn capabilities(&self) -> gateway::Capabilities {
            gateway::Capabilities::EXEC
        }

        async fn open_exec_session(
            &self,
            _target: &str,
            _argv: &[String],
            _shell: &str,
            _no_shell: bool,
        ) -> Result<(Box<dyn session::TargetSession>, String), gateway::GatewayError> {
            unimplemented!("not needed for trust forwarding tests")
        }

        async fn open_session(
            &self,
            _target: &str,
        ) -> Result<Box<dyn session::TargetSession>, gateway::GatewayError> {
            unimplemented!("not needed for trust forwarding tests")
        }

        async fn trust_host_key(
            &self,
            _target: &str,
            request: protocol::TrustHostKeyParams,
        ) -> Result<protocol::TrustOutcome, gateway::GatewayError> {
            let accept_new = request.accept_new;
            let replace = request.replace;
            *self.last_request.lock().unwrap() = Some(request);
            let mut state = *self.state.lock().unwrap();
            if state == protocol::TrustState::Unknown && accept_new {
                state = protocol::TrustState::Added;
            }
            if state == protocol::TrustState::Changed && replace {
                state = protocol::TrustState::Replaced;
            }
            *self.state.lock().unwrap() = state;
            Ok(protocol::TrustOutcome {
                state,
                host: "10.0.0.9".to_string(),
                port: 22,
                algorithm: "ssh-ed25519".to_string(),
                fingerprint: "SHA256:offered".to_string(),
                known_fingerprint: "SHA256:recorded".to_string(),
                known_hosts_path: "/tmp/kh".to_string(),
            })
        }
    }

    #[tokio::test]
    async fn trust_host_key_forwards_across_xhod_gateway() {
        let tmp = tempfile::tempdir().expect("create tempdir");
        let hub_servers = tmp.path().join("hub_server.toml");
        std::fs::write(&hub_servers, "").unwrap();

        let hub_stub = Arc::new(TrustStubGateway::new("srv", protocol::TrustState::Unknown));
        let hub_config_gateways = vec![GatewayConfig::Direct(DirectGatewayConfig {
            name: "srv".to_string(),
            host: "10.0.0.9".to_string(),
            port: 22,
            user: "root".to_string(),
            identity_file: String::new(),
            password: None,
            known_hosts_path: String::new(),
        })];
        let hub_state = make_daemon_state(
            &hub_servers,
            vec![("srv".to_string(), hub_stub.clone() as Arc<dyn Gateway>)],
            hub_config_gateways,
            Arc::new(ReverseProxyRegistry::new()),
        );
        let hub_tx = spawn_in_process_daemon(hub_state).await;

        let edge_to_hub = connect_in_process_client(&hub_tx).await;
        let xhod_gw =
            Arc::new(XhodGateway::new_with_test_client("ali-xhod".to_string(), edge_to_hub).await);
        let edge_servers = tmp.path().join("edge_server.toml");
        std::fs::write(&edge_servers, "").unwrap();
        let edge_config_gateways = vec![GatewayConfig::Xhod(XhodGatewayConfig {
            name: "ali-xhod".to_string(),
            address: "xho@127.0.0.1:0".to_string(),
            identity_file: String::new(),
            known_hosts_path: String::new(),
        })];
        let edge_state = make_daemon_state(
            &edge_servers,
            vec![("ali-xhod".to_string(), xhod_gw)],
            edge_config_gateways,
            Arc::new(ReverseProxyRegistry::new()),
        );
        let edge_tx = spawn_in_process_daemon(edge_state).await;
        let mut edge_cli = connect_in_process_client(&edge_tx).await;

        // Query: forwarded to the hub's stub, Unknown comes back with the
        // stub's endpoint details.
        let query = edge_cli
            .trust_host_key(proto_rpc::TrustHostKeyRequest {
                target: "ali-xhod:srv".to_string(),
                fingerprint: String::new(),
                accept_new: false,
                replace: false,
            })
            .await
            .expect("trust query must succeed")
            .into_inner();
        assert_eq!(query.state, proto_rpc::TrustState::Unknown as i32);
        assert_eq!(query.host, "10.0.0.9");
        assert_eq!(query.port, 22);
        assert_eq!(query.fingerprint, "SHA256:offered");

        // Record: accept_new + pinned fingerprint are forwarded intact.
        let recorded = edge_cli
            .trust_host_key(proto_rpc::TrustHostKeyRequest {
                target: "ali-xhod:srv".to_string(),
                fingerprint: "SHA256:offered".to_string(),
                accept_new: true,
                replace: false,
            })
            .await
            .expect("trust record must succeed")
            .into_inner();
        assert_eq!(recorded.state, proto_rpc::TrustState::Added as i32);
        let forwarded = hub_stub.last_request.lock().unwrap().clone().unwrap();
        assert_eq!(forwarded.fingerprint.as_deref(), Some("SHA256:offered"));
        assert!(forwarded.accept_new);
        assert!(!forwarded.replace);
    }

    #[tokio::test]
    async fn trust_host_key_forwards_across_reverse_proxy() {
        let tmp = tempfile::tempdir().expect("create tempdir");
        let edge_servers = tmp.path().join("edge_server.toml");
        std::fs::write(&edge_servers, "").unwrap();

        let edge_stub = Arc::new(TrustStubGateway::new("srv", protocol::TrustState::Unknown));
        let edge_config_gateways = vec![GatewayConfig::Direct(DirectGatewayConfig {
            name: "srv".to_string(),
            host: "10.0.0.9".to_string(),
            port: 22,
            user: "root".to_string(),
            identity_file: String::new(),
            password: None,
            known_hosts_path: String::new(),
        })];
        let edge_state = make_daemon_state(
            &edge_servers,
            vec![("srv".to_string(), edge_stub.clone() as Arc<dyn Gateway>)],
            edge_config_gateways,
            Arc::new(ReverseProxyRegistry::new()),
        );
        let edge_tx = spawn_in_process_daemon(edge_state).await;

        // Register the edge as a reverse proxy node on the hub.
        let hub_rp_registry = Arc::new(ReverseProxyRegistry::new());
        let hub_servers = tmp.path().join("hub_server.toml");
        std::fs::write(&hub_servers, "").unwrap();
        let hub_state = make_daemon_state(
            &hub_servers,
            Vec::new(),
            Vec::new(),
            hub_rp_registry.clone(),
        );
        let hub_tx = spawn_in_process_daemon(hub_state).await;

        let hub_to_edge = connect_in_process_client(&edge_tx).await;
        let rp_gw: Arc<dyn Gateway> = Arc::new(reverse_proxy::ReverseProxyGateway::new(
            "mbp1".to_string(),
            hub_to_edge,
            hub_rp_registry.clone(),
        ));
        hub_rp_registry
            .register(
                "mbp1",
                rp_gw,
                ReverseProxyNodeInfo {
                    name: "mbp1".to_string(),
                    peer_addr: None,
                    fingerprint: "SHA256:test".to_string(),
                    connected_at: std::time::SystemTime::now(),
                    hostname: "mbp1.local".to_string(),
                    user: "dev".to_string(),
                },
            )
            .await
            .unwrap();

        let mut hub_cli = connect_in_process_client(&hub_tx).await;
        let response = hub_cli
            .trust_host_key(proto_rpc::TrustHostKeyRequest {
                target: "mbp1:srv".to_string(),
                fingerprint: String::new(),
                accept_new: true,
                replace: false,
            })
            .await
            .expect("trust via reverse proxy must succeed")
            .into_inner();
        assert_eq!(response.state, proto_rpc::TrustState::Added as i32);
        assert_eq!(response.host, "10.0.0.9");
        let forwarded = edge_stub.last_request.lock().unwrap().clone().unwrap();
        assert!(forwarded.accept_new);
    }
}
