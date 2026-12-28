//! Local control-channel connection (transport-agnostic).
//!
//! The CLI talks to the local daemon over either a Unix-domain socket or a
//! TCP loopback listener (chosen by `local.transport` in the config). This
//! module hides the difference behind [`LocalEndpoint`] so callers do not
//! branch on transport.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Child;

use anyhow::{Context, Result, anyhow, bail};
#[cfg(unix)]
use hyper_util::rt::TokioIo;
use tokio::time::{Duration, sleep, timeout};
use tonic::metadata::{Ascii, MetadataValue};
use tonic::service::interceptor::{InterceptedService, Interceptor};
use tonic::transport::{Channel, Endpoint};
#[cfg(unix)]
use tower::service_fn;

use crate::config::{
    AppConfig, ClientConfig, LocalTransport, default_client_config_path, default_config_path,
};
use crate::protocol::rpc;

/// gRPC metadata header carrying the per-instance local TCP bearer token.
pub(crate) const LOCAL_AUTH_TOKEN_HEADER: &str = "x-xho-local-token";

/// Concrete gRPC client type returned by local control-channel helpers.
pub(crate) type LocalRpcClient =
    rpc::xho_rpc_client::XhoRpcClient<InterceptedService<Channel, LocalAuthInterceptor>>;

/// Tonic interceptor that attaches the optional local TCP auth token header.
#[derive(Clone, Default)]
pub(crate) struct LocalAuthInterceptor {
    token: Option<MetadataValue<Ascii>>,
}

impl LocalAuthInterceptor {
    #[cfg(any(unix, test))]
    pub(crate) fn none() -> Self {
        Self { token: None }
    }

    pub(crate) fn from_token(token: Option<&str>) -> Result<Self> {
        let value = match token {
            Some(raw) if !raw.trim().is_empty() => Some(
                MetadataValue::try_from(raw.trim())
                    .context("local auth token is not valid ASCII metadata")?,
            ),
            _ => None,
        };
        Ok(Self { token: value })
    }
}

impl Interceptor for LocalAuthInterceptor {
    fn call(
        &mut self,
        mut request: tonic::Request<()>,
    ) -> std::result::Result<tonic::Request<()>, tonic::Status> {
        if let Some(ref token) = self.token {
            request
                .metadata_mut()
                .insert(LOCAL_AUTH_TOKEN_HEADER, token.clone());
        }
        Ok(request)
    }
}

/// Classification of local daemon connection failures.
///
/// Auto-start MUST ONLY trigger on [`ConnectError::DaemonNotRunning`]. Any
/// other failure (permission error, overloaded/hung live daemon, HTTP/2
/// handshake error, invalid address) returns [`ConnectError::Other`] so the
/// CLI never spawns a duplicate daemon alongside a live one.
#[derive(Debug)]
pub(crate) enum ConnectError {
    /// Confirmed absence of a live daemon (missing socket/lockfile,
    /// `ECONNREFUSED`, or dead PID in the TCP lock file).
    DaemonNotRunning(anyhow::Error),
    /// Daemon may already be running or configuration/permissions are invalid.
    Other(anyhow::Error),
}

impl ConnectError {
    pub(crate) fn is_daemon_not_running(&self) -> bool {
        matches!(self, Self::DaemonNotRunning(_))
    }

    pub(crate) fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::DaemonNotRunning(err) | Self::Other(err) => err,
        }
    }
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DaemonNotRunning(err) | Self::Other(err) => write!(f, "{err}"),
        }
    }
}

/// Parsed contents of the local TCP lock/marker file (`xhod.tcp`).
///
/// Format:
/// - Line 1: `host:port` (loopback `SocketAddr`)
/// - Line 2: daemon PID (optional on legacy files)
/// - Line 3: per-instance random bearer token (optional for 2-line back-compat)
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TcpLockInfo {
    pub(crate) addr: String,
    pub(crate) pid: Option<u32>,
    pub(crate) token: Option<String>,
}

/// A resolved local control endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LocalEndpoint {
    /// Unix-domain socket at this filesystem path.
    #[cfg(unix)]
    Unix(PathBuf),
    /// TCP loopback; the daemon publishes its actual address/PID/token in this file.
    Tcp(PathBuf),
}

impl LocalEndpoint {
    /// Resolve the endpoint strictly from [`ClientConfig`].
    pub(crate) fn from_config(client_config: &ClientConfig) -> Result<Self> {
        Self::from_parts(
            client_config.local.transport,
            &client_config.local.socket_path,
            &client_config.local.tcp_lock_file,
        )
    }

    /// Resolve the local endpoint unifying `client.toml` and `config.toml`.
    ///
    /// Precedence:
    /// 1. Explicit `daemon_config_override` (e.g. `xho daemon start --config ...`):
    ///    reads `[server.local]` from that daemon config directly.
    /// 2. Explicit fields in `client.toml` under `[local]`.
    /// 3. `[server.local]` from `config.toml` when `client.toml` is absent or
    ///    leaves transport/socket_path/tcp_lock_file unset.
    /// 4. Built-in defaults from `client_config`.
    pub(crate) fn resolve(
        client_config: &ClientConfig,
        daemon_config_override: Option<&Path>,
    ) -> Result<Self> {
        let client_path = default_client_config_path();
        let (daemon_path, explicit) = match daemon_config_override {
            Some(path) => (path.to_path_buf(), true),
            None => (default_config_path(), false),
        };
        resolve_local_endpoint_from_paths(client_config, &client_path, &daemon_path, explicit)
    }

    fn from_parts(
        transport: LocalTransport,
        socket_path: &str,
        tcp_lock_file: &str,
    ) -> Result<Self> {
        #[cfg(not(unix))]
        let _ = socket_path;
        match transport {
            #[cfg(unix)]
            LocalTransport::Unix => Ok(Self::Unix(PathBuf::from(socket_path))),
            #[cfg(not(unix))]
            LocalTransport::Unix => Err(anyhow!(
                "local transport \"unix\" is not supported on Windows; \
                 set transport = \"tcp\" in client.toml or config.toml"
            )),
            LocalTransport::Tcp => Ok(Self::Tcp(PathBuf::from(tcp_lock_file))),
        }
    }

    /// The filesystem artifact backing this endpoint (socket path or TCP marker file).
    pub(crate) fn path(&self) -> &PathBuf {
        match self {
            #[cfg(unix)]
            Self::Unix(p) => p,
            Self::Tcp(p) => p,
        }
    }

    /// Parent directory holding this endpoint's filesystem artifacts.
    pub(crate) fn data_dir(&self) -> PathBuf {
        self.path()
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    }

    /// Advisory lock file used by CLI processes to serialize daemon spawning.
    pub(crate) fn spawn_lock_path(&self) -> PathBuf {
        self.data_dir().join("xhod.spawn.lock")
    }

    /// Daemon lifetime instance lock file path (`xhod.lock`).
    pub(crate) fn daemon_lock_path(&self) -> PathBuf {
        self.data_dir().join("xhod.lock")
    }

    /// Human-readable description for diagnostics.
    pub(crate) fn describe_internal(&self) -> String {
        match self {
            #[cfg(unix)]
            Self::Unix(p) => format!("unix socket {}", p.display()),
            Self::Tcp(p) => format!("TCP lock file {}", p.display()),
        }
    }
}

fn resolve_local_endpoint_from_paths(
    client_config: &ClientConfig,
    client_config_path: &Path,
    daemon_config_path: &Path,
    daemon_config_explicit: bool,
) -> Result<LocalEndpoint> {
    if daemon_config_explicit {
        let app = AppConfig::load(Some(daemon_config_path))?;
        return LocalEndpoint::from_parts(
            app.server.local.transport,
            &app.server.local.socket_path,
            &app.server.local.tcp_lock_file,
        );
    }

    if !client_config_path.exists() {
        if daemon_config_path.exists() {
            let app = AppConfig::load(Some(daemon_config_path))?;
            return LocalEndpoint::from_parts(
                app.server.local.transport,
                &app.server.local.socket_path,
                &app.server.local.tcp_lock_file,
            );
        }
        return LocalEndpoint::from_config(client_config);
    }

    // Inspect which `[local]` keys were explicitly set in `client.toml`.
    // Any omitted key falls back to `config.toml`'s `[server.local]` so CLI
    // and daemon agree even when `client.toml` only overrides `auto_start`.
    let explicit_keys = inspect_client_local_keys(client_config_path);
    let mut transport = client_config.local.transport;
    let mut socket_path = client_config.local.socket_path.clone();
    let mut tcp_lock_file = client_config.local.tcp_lock_file.clone();

    if (!explicit_keys.transport || !explicit_keys.socket_path || !explicit_keys.tcp_lock_file)
        && daemon_config_path.exists()
    {
        let app = AppConfig::load(Some(daemon_config_path))?;
        if !explicit_keys.transport {
            transport = app.server.local.transport;
        }
        if !explicit_keys.socket_path {
            socket_path = app.server.local.socket_path;
        }
        if !explicit_keys.tcp_lock_file {
            tcp_lock_file = app.server.local.tcp_lock_file;
        }
    }

    LocalEndpoint::from_parts(transport, &socket_path, &tcp_lock_file)
}

#[derive(Default)]
struct ExplicitClientLocalKeys {
    transport: bool,
    socket_path: bool,
    tcp_lock_file: bool,
}

fn inspect_client_local_keys(path: &Path) -> ExplicitClientLocalKeys {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return ExplicitClientLocalKeys::default();
    };
    let Ok(value) = toml::from_str::<toml::Value>(&raw) else {
        return ExplicitClientLocalKeys::default();
    };
    let Some(local) = value.get("local").and_then(|v| v.as_table()) else {
        return ExplicitClientLocalKeys::default();
    };
    ExplicitClientLocalKeys {
        transport: local.contains_key("transport"),
        socket_path: local.contains_key("socket_path"),
        tcp_lock_file: local.contains_key("tcp_lock_file"),
    }
}

/// Connect to the local daemon control channel, returning a tonic gRPC client
/// with structured error classification for safe auto-start decisions.
pub(crate) async fn connect(
    endpoint: &LocalEndpoint,
) -> std::result::Result<LocalRpcClient, ConnectError> {
    match endpoint {
        #[cfg(unix)]
        LocalEndpoint::Unix(path) => connect_unix(path).await,
        LocalEndpoint::Tcp(lock_file) => connect_tcp(lock_file).await,
    }
}

const LOCAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const LOCAL_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);

#[cfg(unix)]
async fn connect_unix(path: &Path) -> std::result::Result<LocalRpcClient, ConnectError> {
    // Connect the Unix stream directly first so we observe the exact OS error
    // kind before tonic wraps it in an opaque transport error.
    let initial_stream =
        match timeout(LOCAL_CONNECT_TIMEOUT, tokio::net::UnixStream::connect(path)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(io_err)) => {
                let wrapped = anyhow!(
                    "failed to connect to unix socket {}: {io_err}",
                    path.display()
                );
                return match io_err.kind() {
                    ErrorKind::NotFound | ErrorKind::ConnectionRefused => {
                        Err(ConnectError::DaemonNotRunning(wrapped))
                    }
                    _ => Err(ConnectError::Other(wrapped)),
                };
            }
            Err(_) => {
                return Err(ConnectError::Other(anyhow!(
                    "timed out connecting to unix socket {}",
                    path.display()
                )));
            }
        };

    // Hand the already-connected stream to tonic on the first connect call.
    let initial = std::sync::Arc::new(parking_lot::Mutex::new(Some(initial_stream)));
    let reconnect_path = path.to_path_buf();
    let endpoint = Endpoint::from_static("http://[::]:50051");
    let channel = match timeout(
        LOCAL_HANDSHAKE_TIMEOUT,
        endpoint.connect_with_connector(service_fn(move |_: http::Uri| {
            let initial = initial.clone();
            let path = reconnect_path.clone();
            async move {
                if let Some(stream) = initial.lock().take() {
                    return Ok(TokioIo::new(stream));
                }
                tokio::net::UnixStream::connect(path)
                    .await
                    .map(TokioIo::new)
            }
        })),
    )
    .await
    {
        Ok(Ok(channel)) => channel,
        Ok(Err(err)) => {
            // The Unix socket accepted our connection, so a daemon is present
            // (or busy/incompatible); never trigger a duplicate spawn here.
            return Err(ConnectError::Other(anyhow!(
                "gRPC handshake failed on unix socket {}: {err}",
                path.display()
            )));
        }
        Err(_) => {
            return Err(ConnectError::Other(anyhow!(
                "timed out during gRPC handshake on unix socket {}",
                path.display()
            )));
        }
    };

    Ok(rpc::xho_rpc_client::XhoRpcClient::with_interceptor(
        channel,
        LocalAuthInterceptor::none(),
    ))
}

async fn connect_tcp(lock_file: &Path) -> std::result::Result<LocalRpcClient, ConnectError> {
    let info = read_lock_file_info(lock_file).await?;
    let interceptor =
        LocalAuthInterceptor::from_token(info.token.as_deref()).map_err(ConnectError::Other)?;

    // Probe TCP connectivity directly to distinguish refused (stale marker)
    // from timeout/reset against a live daemon.
    match timeout(
        LOCAL_CONNECT_TIMEOUT,
        tokio::net::TcpStream::connect(&info.addr),
    )
    .await
    {
        Ok(Ok(probe)) => drop(probe),
        Ok(Err(io_err)) => {
            let wrapped = anyhow!(
                "failed to connect to local TCP daemon {} (from {}): {io_err}",
                info.addr,
                lock_file.display()
            );
            return match io_err.kind() {
                ErrorKind::ConnectionRefused => Err(ConnectError::DaemonNotRunning(wrapped)),
                _ => Err(ConnectError::Other(wrapped)),
            };
        }
        Err(_) => {
            return Err(ConnectError::Other(anyhow!(
                "timed out connecting to local TCP daemon {} (from {})",
                info.addr,
                lock_file.display()
            )));
        }
    }

    let endpoint = Endpoint::from_shared(format!("http://{}", info.addr)).map_err(|e| {
        ConnectError::Other(anyhow!("invalid local TCP endpoint {}: {e}", info.addr))
    })?;
    let channel = match timeout(LOCAL_HANDSHAKE_TIMEOUT, endpoint.connect()).await {
        Ok(Ok(channel)) => channel,
        Ok(Err(err)) => {
            return Err(ConnectError::Other(anyhow!(
                "gRPC handshake failed on local TCP daemon {}: {err}",
                info.addr
            )));
        }
        Err(_) => {
            return Err(ConnectError::Other(anyhow!(
                "timed out during gRPC handshake on local TCP daemon {}",
                info.addr
            )));
        }
    };

    Ok(rpc::xho_rpc_client::XhoRpcClient::with_interceptor(
        channel,
        interceptor,
    ))
}

/// Read the daemon's TCP address, optional PID, and optional bearer token from
/// its marker file (`xhod.tcp`).
///
/// Format:
/// - Line 1: `host:port` (must parse as a loopback `SocketAddr`)
/// - Line 2: PID (optional; if present and not alive, treated as stale)
/// - Line 3: auth token (optional for 2-line back-compat)
pub(crate) async fn read_lock_file_info(
    lock_file: &Path,
) -> std::result::Result<TcpLockInfo, ConnectError> {
    let content = match tokio::fs::read_to_string(lock_file).await {
        Ok(content) => content,
        Err(io_err) if io_err.kind() == ErrorKind::NotFound => {
            return Err(ConnectError::DaemonNotRunning(anyhow!(
                "TCP lock file {} does not exist",
                lock_file.display()
            )));
        }
        Err(io_err) => {
            return Err(ConnectError::Other(anyhow!(
                "failed to read TCP lock file {}: {io_err}",
                lock_file.display()
            )));
        }
    };

    let mut lines = content.lines();
    let addr = match lines.next().map(str::trim) {
        Some(line) if !line.is_empty() => line.to_string(),
        _ => {
            return Err(ConnectError::DaemonNotRunning(anyhow!(
                "TCP lock file {} is empty",
                lock_file.display()
            )));
        }
    };

    let parsed_addr: SocketAddr = addr.parse().map_err(|_| {
        ConnectError::Other(anyhow!(
            "TCP lock file {} contains invalid address {:?}",
            lock_file.display(),
            addr
        ))
    })?;
    if !parsed_addr.ip().is_loopback() {
        return Err(ConnectError::Other(anyhow!(
            "TCP lock file {} points to non-loopback address {}",
            lock_file.display(),
            parsed_addr
        )));
    }

    let pid = match lines.next().map(str::trim) {
        Some(pid_line) if !pid_line.is_empty() => match pid_line.parse::<u32>() {
            Ok(pid) => {
                if !is_process_alive(pid) {
                    return Err(ConnectError::DaemonNotRunning(anyhow!(
                        "TCP lock file {} is stale (daemon PID {} not running)",
                        lock_file.display(),
                        pid
                    )));
                }
                Some(pid)
            }
            Err(_) => {
                return Err(ConnectError::Other(anyhow!(
                    "TCP lock file {} has invalid PID {:?}",
                    lock_file.display(),
                    pid_line
                )));
            }
        },
        _ => None,
    };

    let token = lines
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    Ok(TcpLockInfo { addr, pid, token })
}

/// Poll until the local endpoint is connectable (up to ~5 seconds), returning
/// the ready client directly to avoid opening a redundant second connection.
///
/// When `launcher_child` is provided (from spawning `xhod --daemon`), exits
/// early with captured stderr if the launcher terminates with a non-zero status.
pub(crate) async fn wait_for_ready_with_child(
    endpoint: &LocalEndpoint,
    mut launcher_child: Option<&mut Child>,
) -> Result<LocalRpcClient> {
    let mut last_error: Option<anyhow::Error> = None;

    for _ in 0..50 {
        if let Some(child) = launcher_child.as_deref_mut()
            && let Ok(Some(status)) = child.try_wait()
        {
            if !status.success() {
                let stderr = read_child_stderr(child);
                if stderr.is_empty() {
                    bail!("xhod launcher exited immediately with status {status}");
                }
                bail!("xhod launcher exited with status {status}: {stderr}");
            }
            // Launcher exited cleanly after detaching the background daemon.
            launcher_child = None;
        }

        match connect(endpoint).await {
            Ok(client) => {
                // Best-effort reap if the launcher already exited.
                if let Some(child) = launcher_child.as_deref_mut() {
                    let _ = child.try_wait();
                }
                return Ok(client);
            }
            Err(err) => {
                last_error = Some(err.into_anyhow());
            }
        }
        sleep(Duration::from_millis(100)).await;
    }

    match last_error {
        Some(err) => Err(anyhow!(
            "timed out waiting for local daemon at {}: {err}",
            endpoint.describe_internal()
        )),
        None => Err(anyhow!(
            "timed out waiting for local daemon at {}",
            endpoint.describe_internal()
        )),
    }
}

fn read_child_stderr(child: &mut Child) -> String {
    use std::io::Read;
    let Some(mut stderr) = child.stderr.take() else {
        return String::new();
    };
    let mut buf = String::new();
    let _ = stderr.read_to_string(&mut buf);
    buf.trim().to_string()
}

/// Best-effort lookup of the running daemon's PID from the TCP marker file or
/// the daemon instance lock file (`xhod.lock`).
pub(crate) fn read_known_daemon_pid(endpoint: &LocalEndpoint) -> Option<u32> {
    if let LocalEndpoint::Tcp(lock_file) = endpoint
        && let Ok(content) = std::fs::read_to_string(lock_file)
        && let Some(pid) = content
            .lines()
            .nth(1)
            .and_then(|line| line.trim().parse::<u32>().ok())
    {
        return Some(pid);
    }
    read_pid_from_instance_lock(&endpoint.daemon_lock_path())
}

/// Parse a PID from `xhod.lock.meta` (or legacy `xhod.lock`), supporting JSON
/// `{"pid": N}`, TOML `pid = N`, or a bare numeric line.
pub(crate) fn read_pid_from_instance_lock(lock_path: &Path) -> Option<u32> {
    let meta_path = crate::daemon::lock::lock_metadata_path(lock_path);
    let content = std::fs::read_to_string(&meta_path)
        .or_else(|_| std::fs::read_to_string(lock_path))
        .ok()?;
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(pid) = trimmed.parse::<u32>() {
        return Some(pid);
    }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
        && let Some(pid) = val.get("pid").and_then(|v| v.as_u64())
    {
        return u32::try_from(pid).ok();
    }
    if let Ok(val) = toml::from_str::<toml::Value>(trimmed)
        && let Some(pid) = val.get("pid").and_then(|v| v.as_integer())
    {
        return u32::try_from(pid).ok();
    }
    None
}

/// Non-blocking probe checking whether another process currently holds an
/// exclusive lock on `lock_path` (e.g. `xhod.lock`).
pub(crate) fn is_lock_file_held(lock_path: &Path) -> bool {
    let Ok(file) = OpenOptions::new().read(true).write(true).open(lock_path) else {
        return false;
    };
    match file.try_lock() {
        Ok(()) => {
            // Drop immediately releases the lock.
            drop(file);
            false
        }
        Err(TryLockError::WouldBlock) => true,
        Err(_) => false,
    }
}

/// Acquire a blocking exclusive advisory lock on `lock_path` for serializing
/// daemon spawn attempts across concurrent CLI processes.
pub(crate) async fn acquire_spawn_lock(lock_path: PathBuf) -> Result<File> {
    tokio::task::spawn_blocking(move || {
        if let Some(parent) = lock_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create lock directory {}", parent.display()))?;
        }
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .with_context(|| {
                format!(
                    "failed to open spawn lock {}",
                    lock_file_display(&lock_path)
                )
            })?;
        file.lock()
            .with_context(|| format!("failed to lock {}", lock_file_display(&lock_path)))?;
        Ok(file)
    })
    .await
    .context("spawn lock task panicked")?
}

fn lock_file_display(path: &Path) -> std::path::Display<'_> {
    path.display()
}

/// Check whether a process with `pid` is currently alive.
///
/// Permission errors (`EPERM` on Unix, `ERROR_ACCESS_DENIED` on Windows)
/// indicate the process *exists* under another privilege level and MUST return
/// `true` so a non-privileged CLI does not mistake a live privileged daemon for
/// a stale lockfile.
#[cfg(unix)]
pub(crate) fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let ret = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if ret == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(not(unix))]
pub(crate) fn is_process_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, GetLastError, HANDLE, STILL_ACTIVE,
    };
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if pid == 0 {
        return false;
    }
    unsafe {
        let handle: HANDLE = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return GetLastError() == ERROR_ACCESS_DENIED;
        }
        let mut exit_code: u32 = 0;
        let ok = GetExitCodeProcess(handle, &mut exit_code);
        CloseHandle(handle);
        ok != 0 && exit_code == STILL_ACTIVE as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tcp_lock_file_parses_three_line_authenticated_format() {
        let dir = tempfile::tempdir().unwrap();
        let lock_file = dir.path().join("xhod.tcp");
        let pid = std::process::id();
        std::fs::write(
            &lock_file,
            format!("127.0.0.1:45123\n{pid}\ndeadbeef1234\n"),
        )
        .unwrap();

        let info = read_lock_file_info(&lock_file).await.unwrap();
        assert_eq!(info.addr, "127.0.0.1:45123");
        assert_eq!(info.pid, Some(pid));
        assert_eq!(info.token.as_deref(), Some("deadbeef1234"));
    }

    #[tokio::test]
    async fn tcp_lock_file_parses_legacy_two_line_format() {
        let dir = tempfile::tempdir().unwrap();
        let lock_file = dir.path().join("xhod.tcp");
        let pid = std::process::id();
        std::fs::write(&lock_file, format!("127.0.0.1:45124\n{pid}\n")).unwrap();

        let info = read_lock_file_info(&lock_file).await.unwrap();
        assert_eq!(info.addr, "127.0.0.1:45124");
        assert_eq!(info.pid, Some(pid));
        assert_eq!(info.token, None);
    }

    #[tokio::test]
    async fn tcp_lock_file_missing_is_daemon_not_running() {
        let dir = tempfile::tempdir().unwrap();
        let lock_file = dir.path().join("missing.tcp");
        let err = read_lock_file_info(&lock_file).await.unwrap_err();
        assert!(err.is_daemon_not_running());
    }

    #[tokio::test]
    async fn tcp_lock_file_rejects_non_loopback_address_as_other_error() {
        let dir = tempfile::tempdir().unwrap();
        let lock_file = dir.path().join("xhod.tcp");
        let pid = std::process::id();
        std::fs::write(&lock_file, format!("192.0.2.10:1234\n{pid}\ntoken\n")).unwrap();

        let err = read_lock_file_info(&lock_file).await.unwrap_err();
        assert!(!err.is_daemon_not_running());
    }

    #[test]
    fn interceptor_attaches_local_auth_header_when_present() {
        let mut interceptor = LocalAuthInterceptor::from_token(Some("secret-token")).unwrap();
        let req = interceptor.call(tonic::Request::new(())).unwrap();
        assert_eq!(
            req.metadata()
                .get(LOCAL_AUTH_TOKEN_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some("secret-token")
        );

        let mut empty = LocalAuthInterceptor::none();
        let req = empty.call(tonic::Request::new(())).unwrap();
        assert!(req.metadata().get(LOCAL_AUTH_TOKEN_HEADER).is_none());
    }

    #[test]
    fn resolve_inherits_daemon_config_when_client_config_absent() {
        let dir = tempfile::tempdir().unwrap();
        let client_path = dir.path().join("client.toml");
        let daemon_path = dir.path().join("config.toml");
        let custom_tcp = dir.path().join("custom.tcp");
        std::fs::write(
            &daemon_path,
            format!(
                "[server.local]\ntransport = \"tcp\"\ntcp_lock_file = '{}'\n",
                custom_tcp.display()
            ),
        )
        .unwrap();

        let endpoint = resolve_local_endpoint_from_paths(
            &ClientConfig::default(),
            &client_path,
            &daemon_path,
            false,
        )
        .unwrap();
        assert_eq!(endpoint, LocalEndpoint::Tcp(custom_tcp));
    }

    #[test]
    fn resolve_merges_unset_client_keys_from_daemon_config() {
        let dir = tempfile::tempdir().unwrap();
        let client_path = dir.path().join("client.toml");
        let daemon_path = dir.path().join("config.toml");
        let custom_tcp = dir.path().join("merged.tcp");
        std::fs::write(&client_path, "[local]\nauto_start = false\n").unwrap();
        std::fs::write(
            &daemon_path,
            format!(
                "[server.local]\ntransport = \"tcp\"\ntcp_lock_file = '{}'\n",
                custom_tcp.display()
            ),
        )
        .unwrap();

        let client_cfg = ClientConfig::load_from_path(&client_path).unwrap();
        let endpoint =
            resolve_local_endpoint_from_paths(&client_cfg, &client_path, &daemon_path, false)
                .unwrap();
        assert_eq!(endpoint, LocalEndpoint::Tcp(custom_tcp));
    }

    #[test]
    fn resolve_preserves_explicit_client_override() {
        let dir = tempfile::tempdir().unwrap();
        let client_path = dir.path().join("client.toml");
        let daemon_path = dir.path().join("config.toml");
        let client_tcp = dir.path().join("client.tcp");
        let daemon_tcp = dir.path().join("daemon.tcp");
        std::fs::write(
            &client_path,
            format!(
                "[local]\ntransport = \"tcp\"\ntcp_lock_file = '{}'\n",
                client_tcp.display()
            ),
        )
        .unwrap();
        std::fs::write(
            &daemon_path,
            format!(
                "[server.local]\ntransport = \"tcp\"\ntcp_lock_file = '{}'\n",
                daemon_tcp.display()
            ),
        )
        .unwrap();

        let client_cfg = ClientConfig::load_from_path(&client_path).unwrap();
        let endpoint =
            resolve_local_endpoint_from_paths(&client_cfg, &client_path, &daemon_path, false)
                .unwrap();
        assert_eq!(endpoint, LocalEndpoint::Tcp(client_tcp));
    }

    #[test]
    fn instance_lock_pid_parses_json_and_toml() {
        let dir = tempfile::tempdir().unwrap();
        let json_lock = dir.path().join("json.lock");
        std::fs::write(&json_lock, r#"{"pid": 12345, "endpoint": "x"}"#).unwrap();
        assert_eq!(read_pid_from_instance_lock(&json_lock), Some(12345));

        let toml_lock = dir.path().join("toml.lock");
        std::fs::write(&toml_lock, "pid = 54321\n").unwrap();
        assert_eq!(read_pid_from_instance_lock(&toml_lock), Some(54321));
    }

    #[test]
    fn is_process_alive_true_for_self_and_false_for_zero() {
        assert!(is_process_alive(std::process::id()));
        assert!(!is_process_alive(0));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_connect_missing_socket_is_daemon_not_running() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("nonexistent.sock");
        let err = connect(&LocalEndpoint::Unix(sock)).await.unwrap_err();
        assert!(err.is_daemon_not_running());
    }
}
