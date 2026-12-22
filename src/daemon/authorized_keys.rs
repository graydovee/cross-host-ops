//! Shared authorized_keys file helpers.
//!
//! Used by the SSH `auth_publickey` handlers (read-only membership check) and
//! the `BootstrapAuthorize` RPC (idempotent append). Centralizing the parser
//! keeps both paths consistent, skips malformed or option-bearing lines with a
//! warning instead of locking out all users, and serializes writes via
//! [`crate::secure_fs`] (`0o600`/SDDL atomic writes + OS file locks).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use russh::keys::ssh_key;
use tracing::warn;

use crate::secure_fs;

/// Check if a candidate public key is present in an authorized_keys file.
///
/// Returns `Ok(false)` if the file does not exist. Malformed lines or lines
/// carrying unsupported OpenSSH key options (`command=...`, `from=...`, etc.)
/// are logged and skipped rather than rejecting every valid key in the file.
pub(super) fn is_authorized_key(path: &Path, candidate: &ssh_key::PublicKey) -> Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(first) = line.split_whitespace().next() else {
            continue;
        };
        if first.contains('=') || first.contains(',') {
            warn!(
                path = %path.display(),
                line = idx + 1,
                "skipping authorized_keys line with unsupported OpenSSH options"
            );
            continue;
        }
        let parsed = match ssh_key::PublicKey::from_openssh(line) {
            Ok(parsed) => parsed,
            Err(err) => {
                warn!(
                    path = %path.display(),
                    line = idx + 1,
                    error = %err,
                    "skipping malformed authorized_keys line"
                );
                continue;
            }
        };
        if parsed.key_data() == candidate.key_data() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Async `spawn_blocking` wrapper around [`is_authorized_key`].
pub(super) async fn is_authorized_key_async(
    path: PathBuf,
    candidate: ssh_key::PublicKey,
) -> Result<bool> {
    tokio::task::spawn_blocking(move || is_authorized_key(&path, &candidate))
        .await
        .context("authorized_keys verification task panicked")?
}

/// Sibling lockfile path used to serialize cross-process `authorized_keys`
/// updates without interfering with atomic `rename` replacement.
fn lock_path_for(path: &Path) -> PathBuf {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("authorized_keys");
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    parent.join(format!(".{file_name}.lock"))
}

fn append_authorized_key_sync(path: &Path, key: &ssh_key::PublicKey) -> Result<(bool, bool)> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        secure_fs::ensure_secure_dir(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }

    let lock_path = lock_path_for(path);
    let _lock = secure_fs::acquire_exclusive_lock(&lock_path)
        .with_context(|| format!("failed to lock {}", lock_path.display()))?;

    if is_authorized_key(path, key)? {
        return Ok((false, true));
    }

    let key_line = key.to_openssh().context("failed to serialize public key")?;
    let mut updated = if path.exists() {
        std::fs::read_to_string(path)
            .with_context(|| format!("failed to read {}", path.display()))?
    } else {
        String::new()
    };

    // Ensure the new key starts on a fresh line so an existing file without a
    // trailing newline is never corrupted by concatenation.
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(&key_line);
    updated.push('\n');

    secure_fs::atomic_write_secure(path, updated.as_bytes())
        .with_context(|| format!("failed to write {}", path.display()))?;
    Ok((true, false))
}

/// Append a public key to an `authorized_keys` file if it is not already
/// present. Runs off the async runtime via `spawn_blocking`, acquires an
/// OS-level exclusive lock, ensures a leading newline if missing, and writes
/// atomically with owner-only (`0o600`/SDDL) permissions at creation time.
///
/// Returns `(appended, already_present)`.
pub(super) async fn append_authorized_key(
    path: &Path,
    key: &ssh_key::PublicKey,
) -> Result<(bool, bool)> {
    append_authorized_key_async(path.to_path_buf(), key.clone()).await
}

/// Owned-argument async helper for appending a key via `spawn_blocking`.
pub(super) async fn append_authorized_key_async(
    path: PathBuf,
    key: ssh_key::PublicKey,
) -> Result<(bool, bool)> {
    tokio::task::spawn_blocking(move || append_authorized_key_sync(&path, &key))
        .await
        .context("authorized_keys append task panicked")?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn random_key() -> ssh_key::PublicKey {
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519)
            .expect("generate ed25519 key")
            .public_key()
            .clone()
    }

    #[tokio::test]
    async fn append_handles_missing_trailing_newline_and_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("authorized_keys");
        let k1 = random_key();
        let k2 = random_key();

        // Seed file WITHOUT trailing newline.
        std::fs::write(&path, k1.to_openssh().unwrap()).unwrap();

        let (appended, present) = append_authorized_key(&path, &k2).await.unwrap();
        assert!(appended && !present);

        // Both original and appended keys must authorize cleanly.
        assert!(
            is_authorized_key_async(path.clone(), k1.clone())
                .await
                .unwrap()
        );
        assert!(
            is_authorized_key_async(path.clone(), k2.clone())
                .await
                .unwrap()
        );

        // Second append of same key is idempotent.
        let (appended2, present2) = append_authorized_key(&path, &k2).await.unwrap();
        assert!(!appended2 && present2);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn skips_option_bearing_and_malformed_lines_without_locking_out_valid_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("authorized_keys");
        let valid_key = random_key();
        let other_key = random_key();

        let content = format!(
            "# comment\n\
             command=\"/bin/false\",no-pty {}\n\
             not-a-valid-key-line\n\
             {}\n",
            other_key.to_openssh().unwrap(),
            valid_key.to_openssh().unwrap(),
        );
        std::fs::write(&path, content).unwrap();

        assert!(is_authorized_key(&path, &valid_key).unwrap());
        assert!(!is_authorized_key(&path, &other_key).unwrap());
    }
}
