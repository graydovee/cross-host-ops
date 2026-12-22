//! Cross-platform filesystem-metadata helpers.
//!
//! `CopyFrame` carries Unix-style `mode`/`mtime` fields that the daemon uses to
//! reproduce file permissions/timestamps on the (typically Unix) target. On the
//! *client* side we may run on Windows, where `MetadataExt`/`PermissionsExt`
//! don't exist. This module adapts the two platforms behind a single API:
//!
//! - reading: [`entry_mode`]/[`entry_mtime`] return a best-effort value
//!   (real on Unix, a sensible default on Windows) so the protocol fields are
//!   always populated.
//! - writing: [`apply_mode`] is a no-op on Windows, since `chmod`-style mode
//!   bits have no direct equivalent.
//! - symlinks: [`create_symlink`] maps to the platform's native symlink call.

use std::fs::Metadata;
use std::path::Path;
#[cfg(not(unix))]
use std::time::SystemTime;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

/// Best-effort Unix mode bits for a metadata entry.
///
/// On Unix this is the real st_mode. On Windows there is no equivalent, so we
/// return a conventional default: `0o755` for directories, `0o644` for files.
/// These are advisory; the receiving Unix side applies them when non-zero.
pub fn entry_mode(metadata: &Metadata) -> u32 {
    #[cfg(unix)]
    {
        metadata.permissions().mode()
    }
    #[cfg(not(unix))]
    {
        if metadata.is_dir() { 0o755 } else { 0o644 }
    }
}

/// Best-effort modification time, as seconds since the Unix epoch.
///
/// On Unix this is st_mtime directly. On Windows we fall back to
/// `SystemTime::modified()` converted to epoch seconds (or 0 on failure).
pub fn entry_mtime(metadata: &Metadata) -> i64 {
    #[cfg(unix)]
    {
        metadata.mtime()
    }
    #[cfg(not(unix))]
    {
        metadata.modified().ok().and_then(epoch_secs).unwrap_or(0)
    }
}

#[cfg(not(unix))]
fn epoch_secs(t: SystemTime) -> Option<i64> {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs() as i64)
}

/// Apply a Unix mode to a path, if the platform supports it.
///
/// No-op on Windows (mode bits have no direct equivalent; ACLs would be the
/// proper mechanism but are out of scope for copy fidelity).
pub fn apply_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    if mode == 0 {
        return Ok(());
    }
    #[cfg(unix)]
    {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// Remove an existing file or symlink (including Windows directory symlinks).
pub fn remove_existing_link_or_file(path: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            #[cfg(windows)]
            {
                // On Windows, a directory symlink must be removed via `remove_dir`.
                if meta.is_dir() {
                    return std::fs::remove_dir(path);
                }
            }
            let _ = meta;
            std::fs::remove_file(path)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Create a symbolic link `target` at `link`, using the platform's native call.
///
/// On Windows, inspects whether `target` resolves to an existing directory
/// before choosing `symlink_dir` vs `symlink_file` (avoiding creating broken
/// file-typed symlinks to directories), and surfaces a clear Developer Mode
/// hint on `ERROR_PRIVILEGE_NOT_HELD` (1314).
pub fn create_symlink(target: &Path, link: &Path) -> std::io::Result<()> {
    create_symlink_with_hint(target, link, None)
}

/// Create a symbolic link with an optional explicit directory-target hint.
pub fn create_symlink_with_hint(
    target: &Path,
    link: &Path,
    is_dir_hint: Option<bool>,
) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let _ = is_dir_hint;
        std::os::unix::fs::symlink(target, link)
    }
    #[cfg(windows)]
    {
        const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;

        let target_is_dir = is_dir_hint.unwrap_or_else(|| resolve_target_is_dir(target, link));
        let res = if target_is_dir {
            std::os::windows::fs::symlink_dir(target, link)
        } else {
            std::os::windows::fs::symlink_file(target, link)
        };
        res.map_err(|err| {
            if err.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD) {
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "failed to create symlink {} -> {} (ERROR_PRIVILEGE_NOT_HELD): \
                         enable Windows Developer Mode or grant SeCreateSymbolicLinkPrivilege",
                        link.display(),
                        target.display()
                    ),
                )
            } else {
                err
            }
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (target, link, is_dir_hint);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "symlinks are not supported on this platform",
        ))
    }
}

#[cfg(windows)]
fn resolve_target_is_dir(target: &Path, link: &Path) -> bool {
    let resolved = if target.is_absolute() {
        target.to_path_buf()
    } else if let Some(parent) = link.parent() {
        parent.join(target)
    } else {
        target.to_path_buf()
    };
    std::fs::metadata(&resolved)
        .map(|meta| meta.is_dir())
        .unwrap_or(false)
}
