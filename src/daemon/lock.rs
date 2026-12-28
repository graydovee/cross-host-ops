//! Single-instance daemon lock and safe local-endpoint ownership.
//!
//! [`InstanceLock`] enforces that at most one `xhod` instance can run against a
//! given data directory / lock file at a time. It acquires an OS-level
//! exclusive advisory lock (`flock(2)` / `LockFileEx`) **before** the daemon
//! unlinks any stale Unix socket, opens log files, or binds TCP ports.
//!
//! Endpoint artifacts (Unix socket files and local TCP markers) are created and
//! cleaned up exclusively while the lock is held. For Unix sockets, the bound
//! `(dev, ino)` pair is recorded after `bind()` so shutdown never unlinks a
//! socket owned by a newer daemon.

use std::fs::{self, File};
use std::io;
#[cfg(unix)]
use std::io::{Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
#[cfg(unix)]
use tracing::debug;
use tracing::warn;
use zeroize::Zeroizing;

use crate::secure_fs;

/// gRPC metadata header carrying the per-instance bearer token for
/// `LocalTransport::Tcp` control connections.
pub const LOCAL_TOKEN_HEADER: &str = "x-xho-local-token";

/// Byte length of the random bearer token generated for local TCP IPC (256 bits).
const LOCAL_TCP_TOKEN_BYTES: usize = 32;

/// Metadata written inside `xhod.lock` by the active daemon instance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockMetadata {
    pub pid: u32,
    pub config_path: String,
    pub endpoint: String,
    pub started_at: String,
}

/// Errors returned while acquiring or managing [`InstanceLock`].
#[derive(Debug, Error)]
pub enum InstanceLockError {
    #[error("{}", format_already_running(.lock_path, .holder.as_ref()))]
    AlreadyRunning {
        lock_path: PathBuf,
        holder: Option<LockMetadata>,
    },
    #[error("instance lock I/O error at {}: {source}", lock_path.display())]
    Io {
        lock_path: PathBuf,
        #[source]
        source: io::Error,
    },
}

fn format_already_running(lock_path: &Path, holder: Option<&LockMetadata>) -> String {
    match holder {
        Some(meta) => format!(
            "another xhod instance is already running (pid={}, endpoint={}, config={}, started_at={}, lock={})",
            meta.pid,
            meta.endpoint,
            meta.config_path,
            meta.started_at,
            lock_path.display()
        ),
        None => format!(
            "another xhod instance already holds lock {}",
            lock_path.display()
        ),
    }
}

/// Recorded filesystem identity of a bound Unix socket owned by this daemon.
#[cfg(unix)]
#[derive(Clone, Debug)]
struct UnixSocketOwnership {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

/// Exclusive lifetime lock for a running `xhod` process.
///
/// The OS lock is held by `_file` for the entire lifetime of this struct.
/// On `Drop`, registered local endpoint artifacts (Unix socket verified by
/// `(dev, ino)` and local TCP marker file) are removed *before* `_file` is
/// closed and the OS lock is released. The lock file itself is intentionally
/// kept on disk to preserve POSIX `flock` inode stability.
pub struct InstanceLock {
    lock_path: PathBuf,
    metadata: LockMetadata,
    #[cfg(unix)]
    unix_socket: Option<UnixSocketOwnership>,
    tcp_marker_path: Option<PathBuf>,
    local_tcp_token: Option<Zeroizing<String>>,
    // Declared last so Drop::drop finishes endpoint cleanup while the OS lock
    // is still held, and the lock is released only when `_file` drops after.
    _file: File,
}

impl InstanceLock {
    /// Compute the standard lock file path (`<data_dir>/xhod.lock`).
    pub fn default_lock_path(data_dir: &Path) -> PathBuf {
        data_dir.join("xhod.lock")
    }

    /// Derive a lock path in the same directory as the local endpoint artifact
    /// (falling back to the config file directory when local control is disabled).
    pub fn lock_path_for(endpoint_or_config_path: &Path) -> PathBuf {
        let dir = endpoint_or_config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        Self::default_lock_path(dir)
    }

    /// Acquire the exclusive instance lock without blocking.
    ///
    /// Fails with [`InstanceLockError::AlreadyRunning`] if another process
    /// already holds `lock_path`.
    pub fn acquire(
        lock_path: &Path,
        config_path: &Path,
        endpoint: &str,
    ) -> Result<Self, InstanceLockError> {
        let maybe_file = secure_fs::try_acquire_exclusive_lock(lock_path).map_err(|source| {
            InstanceLockError::Io {
                lock_path: lock_path.to_path_buf(),
                source,
            }
        })?;

        let mut file = match maybe_file {
            Some(file) => file,
            None => {
                let holder = read_lock_metadata(lock_path);
                return Err(InstanceLockError::AlreadyRunning {
                    lock_path: lock_path.to_path_buf(),
                    holder,
                });
            }
        };

        let started_at = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
        let metadata = LockMetadata {
            pid: std::process::id(),
            config_path: config_path.display().to_string(),
            endpoint: endpoint.to_string(),
            started_at,
        };

        write_lock_metadata(lock_path, &mut file, &metadata).map_err(|source| {
            InstanceLockError::Io {
                lock_path: lock_path.to_path_buf(),
                source,
            }
        })?;

        Ok(Self {
            lock_path: lock_path.to_path_buf(),
            metadata,
            #[cfg(unix)]
            unix_socket: None,
            tcp_marker_path: None,
            local_tcp_token: None,
            _file: file,
        })
    }

    /// Path to the held lock file.
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    /// Metadata recorded in the lock file for this instance.
    pub fn metadata(&self) -> &LockMetadata {
        &self.metadata
    }

    /// Bearer token for `LocalTransport::Tcp`, if one was written via
    /// [`Self::write_tcp_marker`].
    pub fn local_tcp_token(&self) -> Option<&str> {
        self.local_tcp_token.as_deref().map(String::as_str)
    }

    /// Prepare the Unix socket path before calling `UnixListener::bind`.
    ///
    /// Safe because `&mut self` proves this process holds the exclusive
    /// [`InstanceLock`]. Ensures the parent directory exists (restricting its
    /// mode to `0o700` when owned by us) and removes any stale socket file left
    /// behind by a crashed previous daemon.
    #[cfg(unix)]
    pub fn prepare_unix_socket(&mut self, socket_path: &Path) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        if let Some(parent) = socket_path.parent()
            && !parent.as_os_str().is_empty()
        {
            if !parent.exists() {
                secure_fs::ensure_secure_dir(parent)?;
            } else {
                // Do not tighten permissions on shared sticky directories
                // (such as `/tmp` or `/var/tmp`), even when running as root.
                let is_sticky = fs::metadata(parent)
                    .map(|m| m.permissions().mode() & 0o1000 != 0)
                    .unwrap_or(false);
                if !is_sticky
                    && let Err(err) = secure_fs::ensure_secure_dir(parent)
                    && err.kind() != io::ErrorKind::PermissionDenied
                {
                    return Err(err);
                }
            }
        }

        if fs::symlink_metadata(socket_path).is_ok() {
            debug!(
                socket_path = %socket_path.display(),
                "removing stale unix socket while holding instance lock"
            );
            fs::remove_file(socket_path)?;
        }
        Ok(())
    }

    /// Restrict the newly bound Unix socket to `0o600` and record its `(dev, ino)`
    /// pair so shutdown cleanup only removes the exact socket inode we bound.
    #[cfg(unix)]
    pub fn register_bound_unix_socket(&mut self, socket_path: &Path) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;

        secure_fs::set_owner_only_file(socket_path)?;
        let meta = fs::symlink_metadata(socket_path)?;
        self.unix_socket = Some(UnixSocketOwnership {
            path: socket_path.to_path_buf(),
            dev: meta.dev(),
            ino: meta.ino(),
        });
        Ok(())
    }

    /// Remove the registered Unix socket **only** if its current `(dev, ino)`
    /// matches the inode recorded when this daemon bound it.
    #[cfg(unix)]
    pub fn cleanup_unix_socket(&mut self) {
        use std::os::unix::fs::MetadataExt;

        let Some(owned) = self.unix_socket.take() else {
            return;
        };
        match fs::symlink_metadata(&owned.path) {
            Ok(meta) if meta.dev() == owned.dev && meta.ino() == owned.ino => {
                if let Err(err) = fs::remove_file(&owned.path) {
                    warn!(
                        socket_path = %owned.path.display(),
                        error = %err,
                        "failed to remove owned unix socket on shutdown"
                    );
                }
            }
            Ok(meta) => {
                warn!(
                    socket_path = %owned.path.display(),
                    expected_dev = owned.dev,
                    expected_ino = owned.ino,
                    actual_dev = meta.dev(),
                    actual_ino = meta.ino(),
                    "skipping unix socket removal: inode changed"
                );
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                warn!(
                    socket_path = %owned.path.display(),
                    error = %err,
                    "failed to stat unix socket during shutdown cleanup"
                );
            }
        }
    }

    /// Generate a fresh 256-bit random hex bearer token and atomically write
    /// the local TCP marker file (`{addr}\n{pid}\n{token}\n`) with owner-only
    /// permissions.
    pub fn write_tcp_marker(
        &mut self,
        marker_path: &Path,
        actual_addr: SocketAddr,
    ) -> io::Result<Zeroizing<String>> {
        let token = generate_local_tcp_token();
        let content = Zeroizing::new(format!(
            "{actual_addr}\n{}\n{}\n",
            std::process::id(),
            *token
        ));
        secure_fs::atomic_write_secure(marker_path, content.as_bytes())?;
        self.tcp_marker_path = Some(marker_path.to_path_buf());
        self.local_tcp_token = Some(token.clone());
        Ok(token)
    }

    /// Remove the local TCP marker file while still holding [`InstanceLock`].
    pub fn cleanup_tcp_marker(&mut self) {
        let Some(path) = self.tcp_marker_path.take() else {
            return;
        };
        if let Err(err) = fs::remove_file(&path)
            && err.kind() != io::ErrorKind::NotFound
        {
            warn!(
                marker_path = %path.display(),
                error = %err,
                "failed to remove TCP marker file on shutdown"
            );
        }
    }

    /// Remove all registered local endpoint artifacts while holding the lock.
    pub fn cleanup_endpoints(&mut self) {
        #[cfg(unix)]
        self.cleanup_unix_socket();
        self.cleanup_tcp_marker();
        let meta_path = lock_metadata_path(&self.lock_path);
        let _ = fs::remove_file(meta_path);
    }
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        self.cleanup_endpoints();
    }
}

/// Companion metadata path for an instance lock file (`xhod.lock.meta`).
///
/// Storing metadata in a sibling file allows other processes to read the active
/// holder PID on Windows, where `LockFileEx` imposes mandatory read locks on
/// `xhod.lock` itself.
pub fn lock_metadata_path(lock_path: &Path) -> PathBuf {
    let mut name = lock_path.as_os_str().to_os_string();
    name.push(".meta");
    PathBuf::from(name)
}

/// Best-effort read of the [`LockMetadata`] stored for an existing lock file.
pub fn read_lock_metadata(lock_path: &Path) -> Option<LockMetadata> {
    let meta_path = lock_metadata_path(lock_path);
    if let Ok(raw) = fs::read_to_string(&meta_path)
        && let Ok(meta) = serde_json::from_str(&raw)
    {
        return Some(meta);
    }
    let raw = fs::read_to_string(lock_path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn write_lock_metadata(
    lock_path: &Path,
    file: &mut File,
    metadata: &LockMetadata,
) -> io::Result<()> {
    let mut json = serde_json::to_string_pretty(metadata)
        .map_err(|err| io::Error::other(format!("failed to serialize lock metadata: {err}")))?;
    json.push('\n');
    let meta_path = lock_metadata_path(lock_path);
    secure_fs::atomic_write_secure(&meta_path, json.as_bytes())?;
    // Also mirror metadata into the lock file itself on Unix for backwards
    // compatibility with tooling inspecting `xhod.lock` directly.
    #[cfg(unix)]
    {
        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(json.as_bytes())?;
        file.flush()?;
    }
    #[cfg(not(unix))]
    let _ = file;
    Ok(())
}

fn generate_local_tcp_token() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; LOCAL_TCP_TOKEN_BYTES]);
    rand::thread_rng().fill_bytes(raw.as_mut());
    Zeroizing::new(data_encoding::HEXLOWER.encode(raw.as_ref()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instance_lock_prevents_second_instance_and_reports_holder() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lock_path = InstanceLock::default_lock_path(dir.path());
        let cfg_path = dir.path().join("config.toml");

        let lock1 = InstanceLock::acquire(&lock_path, &cfg_path, "unix:///tmp/xhod.sock")
            .expect("first lock acquire");
        assert_eq!(lock1.metadata().pid, std::process::id());
        assert_eq!(lock1.metadata().endpoint, "unix:///tmp/xhod.sock");

        let err = InstanceLock::acquire(&lock_path, &cfg_path, "unix:///tmp/xhod.sock")
            .err()
            .expect("second lock acquire must fail");
        match err {
            InstanceLockError::AlreadyRunning { holder, .. } => {
                let holder = holder.expect("metadata should be readable");
                assert_eq!(holder.pid, std::process::id());
                assert_eq!(holder.endpoint, "unix:///tmp/xhod.sock");
            }
            other => panic!("expected AlreadyRunning, got {other:?}"),
        }

        drop(lock1);

        let lock2 = InstanceLock::acquire(&lock_path, &cfg_path, "unix:///tmp/xhod.sock")
            .expect("lock acquire after drop");
        drop(lock2);
    }

    #[test]
    fn tcp_marker_writes_three_lines_and_cleans_up_on_drop() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lock_path = InstanceLock::default_lock_path(dir.path());
        let marker_path = dir.path().join("xhod.tcp");
        let cfg_path = dir.path().join("config.toml");
        let addr: SocketAddr = "127.0.0.1:45678".parse().unwrap();

        let token = {
            let mut lock =
                InstanceLock::acquire(&lock_path, &cfg_path, "tcp://127.0.0.1:45678").unwrap();
            let tok = lock.write_tcp_marker(&marker_path, addr).unwrap();
            assert_eq!(tok.len(), LOCAL_TCP_TOKEN_BYTES * 2);
            assert_eq!(lock.local_tcp_token(), Some(tok.as_str()));

            let raw = fs::read_to_string(&marker_path).unwrap();
            let lines: Vec<&str> = raw.lines().collect();
            assert_eq!(lines.len(), 3);
            assert_eq!(lines[0], "127.0.0.1:45678");
            assert_eq!(lines[1], std::process::id().to_string());
            assert_eq!(lines[2], tok.as_str());

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&marker_path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }
            tok
        };

        // Marker file must be removed when InstanceLock drops.
        assert!(!marker_path.exists());
        assert!(!token.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_cleanup_verifies_inode_before_unlinking() {
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().expect("tempdir");
        let lock_path = InstanceLock::default_lock_path(dir.path());
        let sock_path = dir.path().join("xhod.sock");
        let cfg_path = dir.path().join("config.toml");

        // Case 1: Normal lifecycle — owned inode is removed on drop.
        {
            let mut lock =
                InstanceLock::acquire(&lock_path, &cfg_path, &sock_path.display().to_string())
                    .unwrap();
            lock.prepare_unix_socket(&sock_path).unwrap();
            let _listener = UnixListener::bind(&sock_path).unwrap();
            lock.register_bound_unix_socket(&sock_path).unwrap();
            assert!(sock_path.exists());
        }
        assert!(!sock_path.exists());

        // Case 2: Path replaced by a different inode — must NOT be unlinked.
        {
            let mut lock =
                InstanceLock::acquire(&lock_path, &cfg_path, &sock_path.display().to_string())
                    .unwrap();
            lock.prepare_unix_socket(&sock_path).unwrap();
            let _listener1 = UnixListener::bind(&sock_path).unwrap();
            lock.register_bound_unix_socket(&sock_path).unwrap();

            // Simulate external replacement with a brand-new inode.
            fs::remove_file(&sock_path).unwrap();
            let _listener2 = UnixListener::bind(&sock_path).unwrap();
            assert!(sock_path.exists());
            // Drop `lock` — must detect inode mismatch and leave `_listener2`'s socket intact.
        }
        assert!(
            sock_path.exists(),
            "socket replaced with a different inode must not be removed"
        );
    }
}
