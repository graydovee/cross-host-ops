//! Audit logging: a JSON-Lines record of every machine operation the daemon
//! performs (exec, copy, session tunnel, transparent proxy), including source
//! identity (peer address, SSH user, key fingerprint) and result.
//!
//! The audit sink uses a dedicated bounded background writer thread (`xho-audit`)
//! with built-in size-based rotation (20 MiB, 5 backups), owner-only file
//! permissions (`0o600` / Windows SDDL), drop counting with rate-limited
//! warnings, SIGHUP reopen (including dynamic path updates), and an owned
//! [`AuditGuard`] that deterministically flushes and joins the worker thread
//! on shutdown.

use std::io::Write;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow};
use parking_lot::Mutex;
use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::config::AuditConfig;
use crate::logging::{DEFAULT_MAX_LOG_BACKUPS, DEFAULT_MAX_LOG_BYTES, RotatingFileWriter};

/// Bounded queue depth between async RPC handlers and the background audit
/// writer thread.
const AUDIT_QUEUE_CAPACITY: usize = 4096;

/// One audit record. Serialized as a single JSON line. All optional fields use
/// `skip_serializing_if` so records stay compact.
#[derive(Serialize)]
pub struct AuditEvent {
    pub ts_epoch_ms: i64,
    pub ts: String,
    pub event_id: String,
    pub source: &'static str,
    pub op: &'static str,
    pub status: &'static str,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_input: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway_kind: Option<String>,

    // exec
    #[serde(skip_serializing_if = "Option::is_none")]
    pub argv: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interactive: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tty: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shell: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub no_shell: Option<bool>,

    // copy
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recursive: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_name: Option<String>,

    // session / proxy
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_kind: Option<String>,

    // result
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,

    // caller identity
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caller_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caller_peer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caller_ssh_user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caller_key_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caller_via_token: Option<bool>,

    // review outcome (when reviewed)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub review_risk: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub review_action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub review_reason: Option<String>,
}

impl AuditEvent {
    /// Build a fresh event with timestamp + id filled. Other fields default to
    /// `None` via the builder-style helper methods below.
    pub fn new(source: &'static str, op: &'static str, status: &'static str) -> Self {
        let now = SystemTime::now();
        let ts_epoch_ms = now
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let ts = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_default();
        Self {
            ts_epoch_ms,
            ts,
            event_id: Uuid::new_v4().to_string(),
            source,
            op,
            status,
            execution_id: None,
            target_input: None,
            gateway: None,
            end_target: None,
            gateway_kind: None,
            argv: None,
            command: None,
            interactive: None,
            tty: None,
            shell: None,
            no_shell: None,
            direction: None,
            remote_path: None,
            recursive: None,
            source_name: None,
            session_kind: None,
            exit_code: None,
            duration_ms: None,
            timeout_ms: None,
            error: None,
            caller_source: None,
            caller_peer: None,
            caller_ssh_user: None,
            caller_key_fingerprint: None,
            caller_via_token: None,
            review_risk: None,
            review_action: None,
            review_reason: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Background audit worker & owned AuditGuard
// ---------------------------------------------------------------------------

enum AuditMsg {
    Line(Vec<u8>),
    Shutdown,
}

struct AuditSinkHandle {
    tx: SyncSender<AuditMsg>,
    writer: RotatingFileWriter,
    path: PathBuf,
    generation: u64,
}

static AUDIT_SINK: OnceLock<Mutex<Option<AuditSinkHandle>>> = OnceLock::new();
static AUDIT_ENABLED: AtomicBool = AtomicBool::new(false);
static AUDIT_INCLUDE_IDENTITY: AtomicBool = AtomicBool::new(true);
static AUDIT_DROPPED_EVENTS: AtomicU64 = AtomicU64::new(0);
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

fn sink_cell() -> &'static Mutex<Option<AuditSinkHandle>> {
    AUDIT_SINK.get_or_init(|| Mutex::new(None))
}

/// Owned guard for the active audit worker thread.
///
/// Dropping this guard removes the sink handle, signals the background writer
/// thread to drain and flush every queued record, and joins the thread before
/// returning.
pub struct AuditGuard {
    generation: u64,
    tx: Option<SyncSender<AuditMsg>>,
    worker: Option<JoinHandle<()>>,
}

impl AuditGuard {
    /// A no-op guard for tests or disabled audit sinks.
    pub fn none() -> Self {
        Self {
            generation: 0,
            tx: None,
            worker: None,
        }
    }
}

impl Drop for AuditGuard {
    fn drop(&mut self) {
        // Clear the global handle if it still belongs to this generation.
        if self.generation != 0 {
            let mut slot = sink_cell().lock();
            if slot
                .as_ref()
                .is_some_and(|h| h.generation == self.generation)
            {
                *slot = None;
            }
        }
        if let Some(tx) = self.tx.take() {
            // Best-effort shutdown sentinel; dropping `tx` also closes the channel.
            let _ = tx.send(AuditMsg::Shutdown);
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Initialize the audit sink from configuration and return an owned
/// [`AuditGuard`].
///
/// The caller must retain the guard until daemon shutdown so all buffered
/// audit records are flushed deterministically on exit.
pub fn init_audit(config: &AuditConfig) -> Result<AuditGuard> {
    let resolved_path = resolve_audit_path(config)?;
    let writer = RotatingFileWriter::open(
        resolved_path.clone(),
        DEFAULT_MAX_LOG_BYTES,
        DEFAULT_MAX_LOG_BACKUPS,
        true,
    )
    .with_context(|| format!("failed to open audit log {}", resolved_path.display()))?;

    let (tx, rx) = mpsc::sync_channel::<AuditMsg>(AUDIT_QUEUE_CAPACITY);
    let mut worker_writer = writer.clone();
    let worker = thread::Builder::new()
        .name("xho-audit".to_string())
        .spawn(move || {
            while let Ok(msg) = rx.recv() {
                match msg {
                    AuditMsg::Line(bytes) => {
                        let _ = worker_writer.write_all(&bytes);
                        let _ = worker_writer.flush();
                    }
                    AuditMsg::Shutdown => {
                        // Drain any remaining lines queued before Shutdown.
                        while let Ok(AuditMsg::Line(bytes)) = rx.try_recv() {
                            let _ = worker_writer.write_all(&bytes);
                        }
                        let _ = worker_writer.flush();
                        break;
                    }
                }
            }
            let _ = worker_writer.flush();
        })
        .context("failed to spawn xho-audit worker thread")?;

    let generation = NEXT_GENERATION.fetch_add(1, Ordering::Relaxed);
    AUDIT_ENABLED.store(config.enabled, Ordering::Relaxed);
    AUDIT_INCLUDE_IDENTITY.store(config.include_identity, Ordering::Relaxed);

    let handle = AuditSinkHandle {
        tx: tx.clone(),
        writer,
        path: resolved_path.clone(),
        generation,
    };
    *sink_cell().lock() = Some(handle);

    tracing::info!(
        enabled = config.enabled,
        path = %resolved_path.display(),
        "audit sink initialized"
    );
    Ok(AuditGuard {
        generation,
        tx: Some(tx),
        worker: Some(worker),
    })
}

/// Re-open the audit file at its stored path (or switch to `new_path` if
/// provided). Safe for SIGHUP logrotate workflows.
pub fn reopen_audit_output_with(new_path: Option<PathBuf>) -> Result<()> {
    let (writer, target_path) = {
        let mut slot = sink_cell().lock();
        let handle = slot
            .as_mut()
            .ok_or_else(|| anyhow!("audit is not initialized"))?;
        if let Some(ref p) = new_path {
            handle.path = p.clone();
        }
        (handle.writer.clone(), handle.path.clone())
    };
    writer
        .reopen(Some(target_path.clone()))
        .with_context(|| format!("failed to reopen audit log {}", target_path.display()))?;
    Ok(())
}

/// Re-open the audit file at the stored path (SIGHUP rotation hook).
pub fn reopen_audit_output() -> Result<()> {
    reopen_audit_output_with(None)
}

/// Async SIGHUP helper that runs audit file reopen on Tokio's blocking pool,
/// applying any updated `audit.path` from the reloaded configuration.
pub async fn reopen_audit_output_async(config: &AuditConfig) -> Result<()> {
    let new_path = resolve_audit_path(config)?;
    tokio::task::spawn_blocking(move || reopen_audit_output_with(Some(new_path)))
        .await
        .context("audit reopen task failed")?
}

/// Update the enabled and identity flags from a hot-reloaded config.
pub fn apply_config(config: &AuditConfig) {
    AUDIT_ENABLED.store(config.enabled, Ordering::Relaxed);
    AUDIT_INCLUDE_IDENTITY.store(config.include_identity, Ordering::Relaxed);
    if let Ok(resolved) = resolve_audit_path(config) {
        let mut slot = sink_cell().lock();
        if let Some(handle) = slot.as_mut() {
            handle.path = resolved;
        }
    }
}

/// Whether audit recording is currently active. Checked by [`record`] and by
/// call sites deciding whether to build an event at all.
pub fn is_enabled() -> bool {
    AUDIT_ENABLED.load(Ordering::Relaxed)
}

/// Total number of audit events dropped due to queue saturation since startup.
pub fn dropped_event_count() -> u64 {
    AUDIT_DROPPED_EVENTS.load(Ordering::Relaxed)
}

/// Record one audit event as a JSON line. No-op when audit is disabled.
///
/// Uses a non-blocking send to the dedicated writer thread; if the queue is
/// saturated, increments [`dropped_event_count`] and emits a rate-limited
/// warning rather than dropping silently.
pub fn record(event: &AuditEvent) {
    if !is_enabled() {
        return;
    }
    let tx = {
        let slot = sink_cell().lock();
        let Some(handle) = slot.as_ref() else {
            return;
        };
        handle.tx.clone()
    };
    let Ok(mut line) = serde_json::to_string(event) else {
        return;
    };
    line.push('\n');
    if let Err(err) = tx.try_send(AuditMsg::Line(line.into_bytes())) {
        let total = AUDIT_DROPPED_EVENTS.fetch_add(1, Ordering::Relaxed) + 1;
        // Log on the first drop and every power-of-two / 1000th drop to avoid
        // flooding logs during a burst.
        if total == 1 || total.is_power_of_two() || total.is_multiple_of(1000) {
            let reason = match err {
                TrySendError::Full(_) => "queue full",
                TrySendError::Disconnected(_) => "worker disconnected",
            };
            tracing::warn!(dropped_total = total, reason, "audit event dropped");
        }
    }
}

/// Globally accessible lock-free helper for callers checking whether caller
/// identity fields should be recorded.
pub fn include_identity() -> bool {
    AUDIT_INCLUDE_IDENTITY.load(Ordering::Relaxed)
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

fn resolve_audit_path(config: &AuditConfig) -> Result<PathBuf> {
    let raw = config
        .path
        .clone()
        .filter(|p| !p.trim().is_empty())
        .unwrap_or_else(crate::config::default_audit_log_path);
    // Config-loaded paths are already tilde-expanded in `AppConfig::expand_paths`;
    // the zero-config default ("~/.xho/audit.jsonl") is not, so expand here too —
    // otherwise a literal "~" directory appears in the daemon's working directory.
    Ok(PathBuf::from(crate::config::expand_tilde(&raw)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AuditConfig;

    #[test]
    fn zero_config_audit_path_expands_tilde() {
        let path = resolve_audit_path(&AuditConfig::default()).unwrap();
        assert!(!path.starts_with("~"));
        assert!(path.ends_with(".xho/audit.jsonl"));

        let configured = AuditConfig {
            path: Some("~/logs/audit.jsonl".to_string()),
            ..AuditConfig::default()
        };
        assert!(
            resolve_audit_path(&configured)
                .unwrap()
                .ends_with("logs/audit.jsonl")
        );

        let absolute = AuditConfig {
            path: Some("/var/log/xho/audit.jsonl".to_string()),
            ..AuditConfig::default()
        };
        assert_eq!(
            resolve_audit_path(&absolute).unwrap(),
            PathBuf::from("/var/log/xho/audit.jsonl")
        );

        let blank = AuditConfig {
            path: Some("   ".to_string()),
            ..AuditConfig::default()
        };
        assert!(!resolve_audit_path(&blank).unwrap().starts_with("~"));
    }

    #[test]
    fn event_serializes_to_json_and_skips_none() {
        let mut ev = AuditEvent::new("control-plane", "exec", "started");
        ev.execution_id = Some("abc".to_string());
        ev.command = Some("ls -l".to_string());
        let json = serde_json::to_string(&ev).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["op"], "exec");
        assert_eq!(v["status"], "started");
        assert_eq!(v["execution_id"], "abc");
        assert_eq!(v["command"], "ls -l");
        assert!(v.get("exit_code").is_none());
        assert!(v.get("direction").is_none());
        assert!(v["ts"].is_string());
        assert!(v["event_id"].is_string());
    }

    #[test]
    fn record_is_noop_when_disabled() {
        AUDIT_ENABLED.store(false, Ordering::Relaxed);
        let ev = AuditEvent::new("control-plane", "exec", "completed");
        record(&ev);
    }

    #[test]
    fn audit_config_defaults() {
        let c = AuditConfig::default();
        assert!(c.enabled);
        assert!(c.include_identity);
        assert!(c.path.is_none());
    }

    #[test]
    fn init_record_and_drop_guard_flushes_deterministically() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let cfg = AuditConfig {
            path: Some(path.display().to_string()),
            enabled: true,
            include_identity: true,
        };
        {
            let _guard = init_audit(&cfg).expect("init");
            assert!(include_identity());

            let mut ev = AuditEvent::new("control-plane", "exec", "completed");
            ev.execution_id = Some("test-123".to_string());
            ev.exit_code = Some(0);
            ev.duration_ms = Some(42);
            ev.caller_peer = Some("127.0.0.1:12345".to_string());
            ev.caller_ssh_user = Some("alice".to_string());
            record(&ev);
            // Dropping `_guard` joins the worker thread after flushing!
        }

        let content = std::fs::read_to_string(&path).expect("audit file written");
        let line = content.lines().next().expect("at least one line");
        let v: serde_json::Value = serde_json::from_str(line).expect("valid JSON line");
        assert_eq!(v["op"], "exec");
        assert_eq!(v["status"], "completed");
        assert_eq!(v["execution_id"], "test-123");
        assert_eq!(v["exit_code"], 0);
        assert_eq!(v["duration_ms"], 42);
        assert_eq!(v["caller_peer"], "127.0.0.1:12345");
        assert_eq!(v["caller_ssh_user"], "alice");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
