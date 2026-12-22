use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use anyhow::{Context, Result, anyhow};
use parking_lot::Mutex;
use tracing::Level;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt;
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use tracing_subscriber::prelude::*;
use tracing_subscriber::reload;

use crate::secure_fs;

/// Default maximum size of a log file before rotating (20 MiB).
pub const DEFAULT_MAX_LOG_BYTES: u64 = 20 * 1024 * 1024;
/// Default number of rotated backup files retained alongside the active log.
pub const DEFAULT_MAX_LOG_BACKUPS: usize = 5;

type FmtLayer = fmt::Layer<
    tracing_subscriber::Registry,
    fmt::format::DefaultFields,
    fmt::format::Format,
    BoxMakeWriter,
>;
type FilteredFmtLayer =
    tracing_subscriber::filter::Filtered<FmtLayer, LevelFilter, tracing_subscriber::Registry>;
type ReloadHandle = reload::Handle<FilteredFmtLayer, tracing_subscriber::Registry>;

/// Owned guard returned by [`init_logging`]. Dropping this guard flushes and
/// joins the background non-blocking log writer thread deterministically.
pub struct LogGuard {
    _guard: Option<WorkerGuard>,
}

impl LogGuard {
    pub fn none() -> Self {
        Self { _guard: None }
    }
}

/// Shared, size-rotating file sink supporting in-place SIGHUP reopen without
/// replacing the `tracing_appender::non_blocking` worker thread or its guard.
#[derive(Clone)]
pub(crate) struct RotatingFileWriter {
    inner: Arc<Mutex<RotatingFileInner>>,
}

struct RotatingFileInner {
    path: PathBuf,
    file: Option<File>,
    current_size: u64,
    max_bytes: u64,
    max_backups: usize,
    owner_only: bool,
}

impl RotatingFileWriter {
    pub(crate) fn open(
        path: PathBuf,
        max_bytes: u64,
        max_backups: usize,
        owner_only: bool,
    ) -> io::Result<Self> {
        let (file, current_size) = open_append_file(&path, owner_only)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(RotatingFileInner {
                path,
                file: Some(file),
                current_size,
                max_bytes,
                max_backups,
                owner_only,
            })),
        })
    }

    /// Reopen the underlying file (optionally switching to `new_path`) so
    /// external `logrotate` + `SIGHUP` or config path changes take effect
    /// immediately without dropping the worker thread.
    pub(crate) fn reopen(&self, new_path: Option<PathBuf>) -> io::Result<()> {
        let mut inner = self.inner.lock();
        if let Some(path) = new_path {
            inner.path = path;
        }
        // Drop old handle first (especially important on Windows before reopen).
        inner.file = None;
        let (file, size) = open_append_file(&inner.path, inner.owner_only)?;
        inner.file = Some(file);
        inner.current_size = size;
        Ok(())
    }

    pub(crate) fn path(&self) -> PathBuf {
        self.inner.lock().path.clone()
    }
}

impl Write for RotatingFileWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut inner = self.inner.lock();
        if inner.max_bytes > 0
            && inner.current_size.saturating_add(buf.len() as u64) > inner.max_bytes
            && inner.current_size > 0
        {
            rotate_files(&mut inner)?;
        }
        if inner.file.is_none() {
            let (file, size) = open_append_file(&inner.path, inner.owner_only)?;
            inner.file = Some(file);
            inner.current_size = size;
        }
        let file = inner
            .file
            .as_mut()
            .expect("rotating file handle initialized");
        let n = file.write(buf)?;
        inner.current_size = inner.current_size.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut inner = self.inner.lock();
        if let Some(file) = inner.file.as_mut() {
            file.flush()?;
        }
        Ok(())
    }
}

fn open_append_file(path: &Path, owner_only: bool) -> io::Result<(File, u64)> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    if owner_only {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    if owner_only {
        // Ensure existing files are also tightened (and apply Windows SDDL DACL).
        let _ = secure_fs::set_owner_only_file(path);
    }
    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    Ok((file, size))
}

fn rotate_files(inner: &mut RotatingFileInner) -> io::Result<()> {
    // Flush and close the active file handle before renaming (required on Windows).
    if let Some(mut f) = inner.file.take() {
        let _ = f.flush();
    }

    if inner.max_backups == 0 {
        let _ = fs::remove_file(&inner.path);
    } else {
        // Remove the oldest backup if present.
        let oldest = backup_path(&inner.path, inner.max_backups);
        if oldest.exists() {
            let _ = fs::remove_file(&oldest);
        }
        // Shift .(i) -> .(i+1) from oldest down to .1.
        for i in (1..inner.max_backups).rev() {
            let from = backup_path(&inner.path, i);
            let to = backup_path(&inner.path, i + 1);
            if from.exists() {
                let _ = fs::rename(&from, &to);
            }
        }
        // Rename active file -> .1.
        let first_backup = backup_path(&inner.path, 1);
        if inner.path.exists() {
            let _ = fs::rename(&inner.path, &first_backup);
        }
    }

    let (file, size) = open_append_file(&inner.path, inner.owner_only)?;
    inner.file = Some(file);
    inner.current_size = size;
    Ok(())
}

fn backup_path(base: &Path, index: usize) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{index}"));
    PathBuf::from(os)
}

struct LoggingState {
    handle: ReloadHandle,
    rotating_writer: Option<RotatingFileWriter>,
    log_level: Level,
}

static LOGGING_STATE: OnceLock<Mutex<LoggingState>> = OnceLock::new();

/// Initialize the global tracing subscriber and return an owned [`LogGuard`].
///
/// The guard is NOT trapped inside global static state: the caller (typically
/// `daemon::run_inner`) must hold it until shutdown and drop it before exiting
/// so buffered log records are flushed deterministically.
pub fn init_logging(log_path: Option<String>, log_level: &str) -> Result<LogGuard> {
    let level = parse_level(log_level)?;
    let (writer, guard, rotating_writer, is_file) = build_writer(log_path)?;

    let layer = fmt::layer()
        .with_target(false)
        .with_ansi(!is_file)
        .with_writer(writer)
        .with_filter(LevelFilter::from_level(level));
    let (layer, handle) = reload::Layer::new(layer);

    tracing_subscriber::registry()
        .with(layer)
        .try_init()
        .map_err(|error| anyhow!("failed to initialize tracing subscriber: {error}"))?;

    let state = LoggingState {
        handle,
        rotating_writer,
        log_level: level,
    };
    let _ = LOGGING_STATE.set(Mutex::new(state));
    Ok(LogGuard { _guard: guard })
}

/// Reopen the active log file in-place (SIGHUP rotation hook) and optionally
/// apply updated `log_path` and/or `log_level` from a reloaded config.
pub fn reopen_log_output_with(
    new_log_path: Option<String>,
    new_log_level: Option<&str>,
) -> Result<()> {
    let state = LOGGING_STATE
        .get()
        .ok_or_else(|| anyhow!("logging is not initialized"))?;

    let rotating = {
        let mut guard = state.lock();
        if let Some(level_str) = new_log_level {
            let level = parse_level(level_str)?;
            guard.log_level = level;
            guard
                .handle
                .modify(|layer| {
                    *layer.filter_mut() = LevelFilter::from_level(level);
                })
                .map_err(|error| anyhow!("failed to reload log level: {error}"))?;
        }
        guard.rotating_writer.clone()
    };

    if let Some(writer) = rotating {
        let target_path = new_log_path
            .filter(|p| !p.trim().is_empty())
            .map(PathBuf::from);
        writer
            .reopen(target_path)
            .with_context(|| format!("failed to reopen log file {}", writer.path().display()))?;
    }
    Ok(())
}

/// Reopen the active log file at its existing path (backwards-compatible hook).
pub fn reopen_log_output() -> Result<()> {
    reopen_log_output_with(None, None)
}

/// Async SIGHUP helper that runs blocking log-file reopen on Tokio's blocking
/// pool and applies any updated log level dynamically.
pub async fn reopen_log_output_async(
    new_log_path: Option<String>,
    new_log_level: Option<String>,
) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        reopen_log_output_with(new_log_path, new_log_level.as_deref())
    })
    .await
    .context("log reopen task failed")?
}

fn build_writer(
    log_path: Option<String>,
) -> Result<(
    BoxMakeWriter,
    Option<WorkerGuard>,
    Option<RotatingFileWriter>,
    bool,
)> {
    if let Some(path) = log_path.filter(|path| !path.trim().is_empty()) {
        let expanded = crate::config::expand_tilde(&path).unwrap_or(path);
        let path = PathBuf::from(expanded);
        let rotating = RotatingFileWriter::open(
            path.clone(),
            DEFAULT_MAX_LOG_BYTES,
            DEFAULT_MAX_LOG_BACKUPS,
            true,
        )
        .with_context(|| format!("failed to open log file {}", path.display()))?;
        let (writer, guard) = tracing_appender::non_blocking(rotating.clone());
        return Ok((
            BoxMakeWriter::new(writer),
            Some(guard),
            Some(rotating),
            true,
        ));
    }

    Ok((BoxMakeWriter::new(std::io::stdout), None, None, false))
}

fn parse_level(value: &str) -> Result<Level> {
    match value.trim().to_ascii_lowercase().as_str() {
        "trace" => Ok(Level::TRACE),
        "debug" => Ok(Level::DEBUG),
        "info" => Ok(Level::INFO),
        "warn" => Ok(Level::WARN),
        "error" => Ok(Level::ERROR),
        other => Err(anyhow!("invalid log level {}", other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotating_file_writer_rotates_on_size_and_caps_backups() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("xhod.log");

        let mut writer =
            RotatingFileWriter::open(log_path.clone(), 32, 2, true).expect("open rotating log");
        writer.write_all(b"0123456789abcdef0123456789\n").unwrap(); // 27 bytes
        writer.write_all(b"second-entry-triggers-rot\n").unwrap(); // rotates -> .1
        writer.write_all(b"third-entry-triggers-rot2\n").unwrap(); // rotates -> .2
        writer.write_all(b"fourth-entry-drops-oldest\n").unwrap(); // caps at .2
        writer.flush().unwrap();

        assert!(log_path.exists());
        assert!(backup_path(&log_path, 1).exists());
        assert!(backup_path(&log_path, 2).exists());
        assert!(!backup_path(&log_path, 3).exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn rotating_file_writer_reopen_creates_new_file_after_external_rename() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("xhod.log");
        let rotated = dir.path().join("xhod.log.old");

        let mut writer =
            RotatingFileWriter::open(log_path.clone(), DEFAULT_MAX_LOG_BYTES, 2, true).unwrap();
        writer.write_all(b"before\n").unwrap();
        writer.flush().unwrap();

        fs::rename(&log_path, &rotated).unwrap();
        writer.reopen(None).unwrap();
        writer.write_all(b"after\n").unwrap();
        writer.flush().unwrap();

        assert_eq!(fs::read_to_string(&rotated).unwrap(), "before\n");
        assert_eq!(fs::read_to_string(&log_path).unwrap(), "after\n");
    }
}
