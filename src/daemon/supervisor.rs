//! Structured background-task supervision, OS shutdown signals, and live
//! runtime status tracking for `xhod`.
//!
//! [`DaemonSupervisor`] replaces untracked `tokio::spawn` calls with a root
//! [`CancellationToken`] and [`TaskTracker`] plus per-task abort handles so
//! graceful shutdown cancels every subsystem, waits up to a bounded drain
//! timeout, and forcibly aborts any stragglers before the daemon exits.
//!
//! [`RuntimeStatus`] tracks real observed daemon state (active executions,
//! bound listener addresses, and live reverse-proxy client state) rather than
//! echoing static configuration flags.

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use parking_lot::{Mutex, RwLock};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::task::{AbortHandle, JoinHandle};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, info, warn};

/// Observed runtime state of the reverse-proxy client subsystem.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReverseClientState {
    Disabled,
    Connecting {
        target: String,
    },
    Connected {
        target: String,
        connected_at: SystemTime,
    },
    Reconnecting {
        target: String,
        last_error: String,
    },
    Stopped,
}

impl ReverseClientState {
    /// Human-readable status string reported in `StatusResponse`.
    pub fn status_label(&self) -> String {
        match self {
            Self::Disabled => "disabled".to_string(),
            Self::Connecting { .. } => "connecting".to_string(),
            Self::Connected { .. } => "connected".to_string(),
            Self::Reconnecting { last_error, .. } => {
                if last_error.is_empty() {
                    "reconnecting".to_string()
                } else {
                    format!("reconnecting ({last_error})")
                }
            }
            Self::Stopped => "stopped".to_string(),
        }
    }

    /// Target hub address if configured/active.
    pub fn target(&self) -> Option<&str> {
        match self {
            Self::Connecting { target }
            | Self::Connected { target, .. }
            | Self::Reconnecting { target, .. } => Some(target.as_str()),
            Self::Disabled | Self::Stopped => None,
        }
    }
}

/// Live, observed runtime metrics and listener state for `xhod`.
pub struct RuntimeStatus {
    pid: u32,
    version: String,
    started_at: SystemTime,
    config_path: PathBuf,
    active_executions: AtomicUsize,
    remote_listening: AtomicBool,
    remote_addr: RwLock<Option<SocketAddr>>,
    proxy_listening: AtomicBool,
    proxy_addr: RwLock<Option<SocketAddr>>,
    local_tcp_addr: RwLock<Option<SocketAddr>>,
    reverse_client: RwLock<ReverseClientState>,
    config_mutation_lock: tokio::sync::Mutex<()>,
}

impl RuntimeStatus {
    /// Create a new [`RuntimeStatus`] anchored at process startup.
    pub fn new(config_path: PathBuf) -> Arc<Self> {
        let version = option_env!("XHO_BUILD_VERSION")
            .unwrap_or(env!("CARGO_PKG_VERSION"))
            .to_string();
        Arc::new(Self {
            pid: std::process::id(),
            version,
            started_at: SystemTime::now(),
            config_path,
            active_executions: AtomicUsize::new(0),
            remote_listening: AtomicBool::new(false),
            remote_addr: RwLock::new(None),
            proxy_listening: AtomicBool::new(false),
            proxy_addr: RwLock::new(None),
            local_tcp_addr: RwLock::new(None),
            reverse_client: RwLock::new(ReverseClientState::Disabled),
            config_mutation_lock: tokio::sync::Mutex::new(()),
        })
    }

    /// Acquire the per-daemon serialization lock protecting config file edits
    /// and SIGHUP hot-reloads against concurrent races.
    pub async fn lock_config_mutation(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.config_mutation_lock.lock().await
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn started_at(&self) -> SystemTime {
        self.started_at
    }

    pub fn started_at_rfc3339(&self) -> String {
        OffsetDateTime::from(self.started_at)
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    /// Number of currently running executions/operations tracked via
    /// [`Self::track_execution`].
    pub fn active_executions(&self) -> usize {
        self.active_executions.load(Ordering::Relaxed)
    }

    /// Increment `active_executions` and return an RAII guard that decrements
    /// it automatically when dropped.
    pub fn track_execution(self: &Arc<Self>) -> ActiveExecutionGuard {
        self.active_executions.fetch_add(1, Ordering::Relaxed);
        ActiveExecutionGuard {
            status: Arc::clone(self),
        }
    }

    /// Record whether the remote SSH listener (`RemoteSshServer`) is actually
    /// bound and serving, along with its bound address.
    pub fn set_remote_listening(&self, addr: Option<SocketAddr>) {
        self.remote_listening
            .store(addr.is_some(), Ordering::Release);
        *self.remote_addr.write() = addr;
    }

    pub fn is_remote_listening(&self) -> bool {
        self.remote_listening.load(Ordering::Acquire)
    }

    pub fn remote_addr(&self) -> Option<SocketAddr> {
        *self.remote_addr.read()
    }

    /// Record whether the transparent SSH proxy listener (`ProxySshServer`) is
    /// actually bound and serving, along with its bound address.
    pub fn set_proxy_listening(&self, addr: Option<SocketAddr>) {
        self.proxy_listening
            .store(addr.is_some(), Ordering::Release);
        *self.proxy_addr.write() = addr;
    }

    pub fn is_proxy_listening(&self) -> bool {
        self.proxy_listening.load(Ordering::Acquire)
    }

    pub fn proxy_addr(&self) -> Option<SocketAddr> {
        *self.proxy_addr.read()
    }

    /// Record the bound address of the local TCP control listener, if active.
    pub fn set_local_tcp_addr(&self, addr: Option<SocketAddr>) {
        *self.local_tcp_addr.write() = addr;
    }

    pub fn local_tcp_addr(&self) -> Option<SocketAddr> {
        *self.local_tcp_addr.read()
    }

    /// Update the live state of the reverse-proxy client.
    pub fn set_reverse_client_state(&self, state: ReverseClientState) {
        *self.reverse_client.write() = state;
    }

    pub fn reverse_client_state(&self) -> ReverseClientState {
        self.reverse_client.read().clone()
    }

    pub fn reverse_client_status_label(&self) -> String {
        self.reverse_client.read().status_label()
    }
}

/// RAII guard that decrements [`RuntimeStatus::active_executions`] on drop.
pub struct ActiveExecutionGuard {
    status: Arc<RuntimeStatus>,
}

impl Drop for ActiveExecutionGuard {
    fn drop(&mut self) {
        self.status
            .active_executions
            .fetch_sub(1, Ordering::Relaxed);
    }
}

/// Summary returned by [`DaemonSupervisor::shutdown_and_drain`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrainReport {
    /// `true` if one or more tracked tasks failed to exit within the drain
    /// timeout and had to be forcibly aborted.
    pub timed_out: bool,
    /// Names of tasks that were forcibly aborted after the timeout elapsed.
    pub aborted_tasks: Vec<&'static str>,
}

/// Drop guard that removes a task's abort handle from the supervisor registry
/// as soon as the task exits (normally, by cancellation, or by panic).
struct TaskRegistryGuard {
    id: u64,
    registry: Arc<Mutex<HashMap<u64, (&'static str, AbortHandle)>>>,
}

impl Drop for TaskRegistryGuard {
    fn drop(&mut self) {
        self.registry.lock().remove(&self.id);
    }
}

/// Structured supervisor for daemon background subsystems and RPC tasks.
#[derive(Clone)]
pub struct DaemonSupervisor {
    root_token: CancellationToken,
    tracker: TaskTracker,
    next_task_id: Arc<AtomicU64>,
    abort_handles: Arc<Mutex<HashMap<u64, (&'static str, AbortHandle)>>>,
}

impl Default for DaemonSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl DaemonSupervisor {
    /// Create a fresh supervisor with an active root cancellation token.
    pub fn new() -> Self {
        Self {
            root_token: CancellationToken::new(),
            tracker: TaskTracker::new(),
            next_task_id: Arc::new(AtomicU64::new(1)),
            abort_handles: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Clone the root cancellation token (cancelled when daemon shutdown begins).
    pub fn token(&self) -> CancellationToken {
        self.root_token.clone()
    }

    /// Derive a child cancellation token linked to the root token.
    ///
    /// Cancelling the child stops only that subsystem (e.g. restarting the
    /// reverse-proxy client on SIGHUP) while cancelling the root stops all
    /// children automatically.
    pub fn child_token(&self) -> CancellationToken {
        self.root_token.child_token()
    }

    /// Trigger idempotent daemon-wide cancellation.
    pub fn cancel(&self) {
        self.root_token.cancel();
    }

    /// Whether shutdown cancellation has been triggered.
    pub fn is_cancelled(&self) -> bool {
        self.root_token.is_cancelled()
    }

    /// Number of tracked tasks currently alive.
    pub fn active_task_count(&self) -> usize {
        self.tracker.len()
    }

    /// Spawn a tracked background task under this supervisor.
    ///
    /// The task is registered in both the [`TaskTracker`] and an internal
    /// abort-handle map; when the task finishes, its registry entry is removed
    /// automatically.
    pub fn spawn<F>(&self, name: &'static str, future: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let id = self.next_task_id.fetch_add(1, Ordering::Relaxed);
        let registry = Arc::clone(&self.abort_handles);

        // Lock around spawn + insert so the task cannot complete and attempt
        // to remove `id` before the handle has been inserted.
        let mut locked = self.abort_handles.lock();
        let handle = self.tracker.spawn(async move {
            let _guard = TaskRegistryGuard { id, registry };
            future.await
        });
        locked.insert(id, (name, handle.abort_handle()));
        handle
    }

    /// Spawn a tracked task receiving a freshly derived child
    /// [`CancellationToken`].
    pub fn spawn_with_token<F, Fut>(&self, name: &'static str, f: F) -> JoinHandle<Fut::Output>
    where
        F: FnOnce(CancellationToken) -> Fut,
        Fut: Future + Send + 'static,
        Fut::Output: Send + 'static,
    {
        let token = self.child_token();
        self.spawn(name, f(token))
    }

    /// Cancel the root token, close the tracker, await all tracked tasks up to
    /// `timeout`, and forcibly abort any stragglers that did not exit in time.
    pub async fn shutdown_and_drain(&self, timeout: Duration) -> DrainReport {
        self.root_token.cancel();
        self.tracker.close();

        let remaining_initial = self.tracker.len();
        debug!(
            remaining_tasks = remaining_initial,
            timeout_ms = timeout.as_millis() as u64,
            "supervisor beginning shutdown drain"
        );

        if tokio::time::timeout(timeout, self.tracker.wait())
            .await
            .is_ok()
        {
            info!("all supervised daemon tasks drained cleanly");
            return DrainReport {
                timed_out: false,
                aborted_tasks: Vec::new(),
            };
        }

        let stragglers: Vec<(&'static str, AbortHandle)> = {
            let guard = self.abort_handles.lock();
            guard.values().cloned().collect()
        };
        let aborted_tasks: Vec<&'static str> = stragglers.iter().map(|(name, _)| *name).collect();
        warn!(
            count = aborted_tasks.len(),
            tasks = ?aborted_tasks,
            "daemon shutdown drain timed out; aborting straggler tasks"
        );

        for (_name, handle) in stragglers {
            handle.abort();
        }

        // Give aborted tasks a short grace window to run Drop handlers cleanly.
        let _ = tokio::time::timeout(Duration::from_millis(500), self.tracker.wait()).await;

        DrainReport {
            timed_out: true,
            aborted_tasks,
        }
    }
}

/// Wait for an OS termination signal and return its human-readable name.
///
/// - Unix: listens for `SIGTERM` and `SIGINT`.
/// - Windows: listens for `CTRL_C`, `CTRL_CLOSE`, `CTRL_BREAK`, and
///   `CTRL_SHUTDOWN`.
pub async fn wait_for_shutdown_signal() -> &'static str {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let sigterm = signal(SignalKind::terminate());
        let sigint = signal(SignalKind::interrupt());

        match (sigterm, sigint) {
            (Ok(mut term), Ok(mut int)) => {
                tokio::select! {
                    _ = term.recv() => "SIGTERM",
                    _ = int.recv() => "SIGINT",
                }
            }
            (Ok(mut term), Err(_)) => {
                let _ = term.recv().await;
                "SIGTERM"
            }
            (Err(_), Ok(mut int)) => {
                let _ = int.recv().await;
                "SIGINT"
            }
            (Err(_), Err(_)) => {
                let _ = tokio::signal::ctrl_c().await;
                "SIGINT"
            }
        }
    }

    #[cfg(windows)]
    {
        use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close, ctrl_shutdown};

        let mut sig_c = ctrl_c().ok();
        let mut sig_close = ctrl_close().ok();
        let mut sig_break = ctrl_break().ok();
        let mut sig_shutdown = ctrl_shutdown().ok();

        if sig_c.is_none() && sig_close.is_none() && sig_break.is_none() && sig_shutdown.is_none() {
            let _ = tokio::signal::ctrl_c().await;
            return "CTRL_C";
        }

        tokio::select! {
            _ = async {
                match sig_c.as_mut() {
                    Some(s) => { let _ = s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => "CTRL_C",
            _ = async {
                match sig_close.as_mut() {
                    Some(s) => { let _ = s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => "CTRL_CLOSE",
            _ = async {
                match sig_break.as_mut() {
                    Some(s) => { let _ = s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => "CTRL_BREAK",
            _ = async {
                match sig_shutdown.as_mut() {
                    Some(s) => { let _ = s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => "CTRL_SHUTDOWN",
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = tokio::signal::ctrl_c().await;
        "CTRL_C"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn supervisor_drains_cooperative_tasks_cleanly() {
        let sup = DaemonSupervisor::new();
        let completed = Arc::new(AtomicBool::new(false));
        let completed_flag = Arc::clone(&completed);

        sup.spawn_with_token("cooperative-worker", |token| async move {
            token.cancelled().await;
            completed_flag.store(true, Ordering::SeqCst);
        });

        assert_eq!(sup.active_task_count(), 1);
        let report = sup.shutdown_and_drain(Duration::from_secs(2)).await;
        assert!(!report.timed_out);
        assert!(report.aborted_tasks.is_empty());
        assert!(completed.load(Ordering::SeqCst));
        assert_eq!(sup.active_task_count(), 0);
    }

    #[tokio::test]
    async fn supervisor_aborts_stragglers_after_timeout() {
        let sup = DaemonSupervisor::new();
        let dropped = Arc::new(AtomicBool::new(false));
        let dropped_flag = Arc::clone(&dropped);

        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        sup.spawn("stubborn-worker", async move {
            let _flag = DropFlag(dropped_flag);
            // Ignores cancellation token forever.
            std::future::pending::<()>().await;
        });

        let report = sup.shutdown_and_drain(Duration::from_millis(50)).await;
        assert!(report.timed_out);
        assert_eq!(report.aborted_tasks, vec!["stubborn-worker"]);
        assert!(dropped.load(Ordering::SeqCst));
        assert_eq!(sup.active_task_count(), 0);
    }

    #[tokio::test]
    async fn child_token_cancels_subsystem_without_cancelling_root() {
        let sup = DaemonSupervisor::new();
        let child = sup.child_token();

        child.cancel();
        assert!(child.is_cancelled());
        assert!(!sup.is_cancelled());

        sup.cancel();
        assert!(sup.is_cancelled());
    }

    #[test]
    fn runtime_status_tracks_executions_and_listeners() {
        let status = RuntimeStatus::new(PathBuf::from("/tmp/config.toml"));
        assert_eq!(status.pid(), std::process::id());
        assert_eq!(status.active_executions(), 0);
        assert!(!status.is_remote_listening());
        assert!(!status.is_proxy_listening());
        assert_eq!(status.reverse_client_status_label(), "disabled");

        {
            let _g1 = status.track_execution();
            let _g2 = status.track_execution();
            assert_eq!(status.active_executions(), 2);
        }
        assert_eq!(status.active_executions(), 0);

        let proxy_addr: SocketAddr = "127.0.0.1:2222".parse().unwrap();
        status.set_proxy_listening(Some(proxy_addr));
        assert!(status.is_proxy_listening());
        assert_eq!(status.proxy_addr(), Some(proxy_addr));

        status.set_reverse_client_state(ReverseClientState::Reconnecting {
            target: "hub:12222".to_string(),
            last_error: "connection refused".to_string(),
        });
        assert_eq!(
            status.reverse_client_status_label(),
            "reconnecting (connection refused)"
        );
    }
}
