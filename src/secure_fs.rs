//! Cross-platform secure filesystem primitives.
//!
//! Provides owner-only directory and file creation, atomic file writes without
//! a world-readable permission window, and OS-level advisory file locking
//! (`flock(2)` on Unix, `LockFileEx` on Windows via `std::fs::File::lock`).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use uuid::Uuid;

/// Create `path` (and any missing parents) and restrict `path` to owner-only
/// access (`0o700` on Unix; owner + SYSTEM + Administrators DACL on Windows).
///
/// If `path` already exists and is a shared/system directory (e.g. `/tmp`,
/// `/var/tmp`, `$TMPDIR`, a sticky-bit directory, or owned by another user),
/// its permissions are left untouched rather than failing with `EPERM` or
/// mutating system directory modes.
pub fn ensure_secure_dir(path: &Path) -> io::Result<()> {
    let already_exists = path.exists();
    fs::create_dir_all(path)?;
    if !already_exists {
        return set_owner_only_dir(path);
    }
    if is_shared_or_system_dir(path) {
        return Ok(());
    }
    match set_owner_only_dir(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        Err(err) => Err(err),
    }
}

fn is_shared_or_system_dir(path: &Path) -> bool {
    let temp = std::env::temp_dir();
    if path == temp {
        return true;
    }
    if let (Ok(canon_path), Ok(canon_temp)) = (fs::canonicalize(path), fs::canonicalize(&temp))
        && canon_path == canon_temp
    {
        return true;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        const SYSTEM_DIRS: &[&str] = &[
            "/",
            "/tmp",
            "/private/tmp",
            "/var/tmp",
            "/private/var/tmp",
            "/var/run",
            "/private/var/run",
            "/run",
            "/etc",
            "/var/log",
        ];
        if let Some(s) = path.to_str() {
            let trimmed = s.trim_end_matches('/');
            if trimmed.is_empty() || SYSTEM_DIRS.contains(&trimmed) {
                return true;
            }
        }
        if let Ok(meta) = fs::metadata(path) {
            if meta.permissions().mode() & 0o1000 != 0 {
                return true;
            }
            if meta.uid() != unsafe { libc::geteuid() } {
                return true;
            }
        }
    }

    false
}

/// Restrict an existing file to owner-only access (`0o600` on Unix;
/// owner + SYSTEM + Administrators DACL on Windows).
pub fn set_owner_only_file(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
    }
    #[cfg(windows)]
    {
        apply_windows_owner_only_dacl(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(())
    }
}

/// Restrict an existing directory to owner-only access (`0o700` on Unix;
/// owner + SYSTEM + Administrators DACL on Windows).
fn set_owner_only_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
    }
    #[cfg(windows)]
    {
        apply_windows_owner_only_dacl(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(())
    }
}

/// Atomically write `bytes` to `path` with owner-only permissions.
///
/// Creates a unique temporary file in the same parent directory with owner-only
/// mode at creation time (avoiding any world-readable TOCTOU window on Unix),
/// writes and flushes the payload, closes the file handle before renaming, and
/// atomically replaces `path`. On Windows, transient `ERROR_SHARING_VIOLATION`
/// errors during rename are retried briefly. On any error, the temporary file
/// is removed best-effort.
pub fn atomic_write_secure(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path has no parent directory: {}", path.display()),
        )
    })?;
    if !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent)?;
    }

    let base_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp_path = parent.join(format!(
        ".{base_name}.tmp.{}.{}",
        std::process::id(),
        Uuid::new_v4()
    ));

    let write_result = (|| -> io::Result<()> {
        let mut file = create_new_owner_only(&tmp_path)?;
        file.write_all(bytes)?;
        file.flush()?;
        // Best-effort sync for durability; ignore unsupported errors on
        // virtual/memory filesystems.
        let _ = file.sync_all();
        // Explicitly close the handle before renaming (required on Windows).
        drop(file);

        #[cfg(windows)]
        set_owner_only_file(&tmp_path)?;

        rename_with_retry(&tmp_path, path)?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_result
}

/// Async wrapper around [`atomic_write_secure`] that runs filesystem I/O on
/// Tokio's blocking thread pool.
pub async fn atomic_write_secure_async(path: std::path::PathBuf, bytes: Vec<u8>) -> io::Result<()> {
    tokio::task::spawn_blocking(move || atomic_write_secure(&path, &bytes))
        .await
        .map_err(|err| io::Error::other(format!("blocking write task failed: {err}")))?
}

/// Acquire a blocking exclusive advisory lock on `path`.
///
/// The lock remains held until the returned [`File`] is dropped. Callers must
/// not unlink the lock file while holding the lock.
pub fn acquire_exclusive_lock(path: &Path) -> io::Result<File> {
    let file = open_lock_file(path)?;
    file.lock()?;
    Ok(file)
}

/// Attempt to acquire a non-blocking exclusive advisory lock on `path`.
///
/// Returns `Ok(Some(file))` if the lock was acquired, `Ok(None)` if another
/// process currently holds the lock, or `Err(err)` on an I/O failure.
pub fn try_acquire_exclusive_lock(path: &Path) -> io::Result<Option<File>> {
    let file = open_lock_file(path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(err)) => Err(err),
    }
}

fn open_lock_file(path: &Path) -> io::Result<File> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    // Enforce 0o600 / owner-only DACL even if the file already existed with
    // broader permissions.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    #[cfg(windows)]
    {
        let _ = apply_windows_owner_only_dacl(path);
    }
    Ok(file)
}

fn create_new_owner_only(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn rename_with_retry(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::thread;
        use std::time::Duration;
        use windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION;

        const MAX_ATTEMPTS: usize = 6;
        let mut backoff_ms = 10u64;
        for attempt in 0..MAX_ATTEMPTS {
            match fs::rename(from, to) {
                Ok(()) => return Ok(()),
                Err(err)
                    if attempt + 1 < MAX_ATTEMPTS
                        && err.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) =>
                {
                    thread::sleep(Duration::from_millis(backoff_ms));
                    backoff_ms = (backoff_ms * 2).min(200);
                }
                Err(err) => return Err(err),
            }
        }
        unreachable!("rename retry loop always returns on the final attempt")
    }
    #[cfg(not(windows))]
    {
        fs::rename(from, to)
    }
}

/// Resolve the current process user's Windows SID string (e.g. `S-1-5-21-...`)
/// so protected DACLs grant Full Access to the actual user account rather than
/// `OW` (`CREATOR OWNER`, `S-1-3-0`), which is only an inheritable template on
/// directories and does not grant file access to a non-elevated owner.
#[cfg(windows)]
fn current_windows_user_sid() -> io::Result<String> {
    use std::ptr;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    let mut token: HANDLE = ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 || token.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _token_guard = HandleGuard(token);

    let mut needed: u32 = 0;
    unsafe {
        let _ = GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }

    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut _,
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

    let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let mut sid_ptr: *mut u16 = ptr::null_mut();
    let ok = unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_ptr) };
    if ok == 0 || sid_ptr.is_null() {
        return Err(io::Error::last_os_error());
    }

    let sid = unsafe {
        let mut len = 0usize;
        while *sid_ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(sid_ptr, len);
        let s = String::from_utf16_lossy(slice);
        LocalFree(sid_ptr as HLOCAL);
        s
    };
    Ok(sid)
}

/// Apply a protected owner-only DACL on Windows granting Full Access only to
/// the current user SID, Local System (`SY`), and Administrators (`BA`).
#[cfg(windows)]
fn apply_windows_owner_only_dacl(path: &Path) -> io::Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use windows_sys::Win32::Foundation::{BOOL, ERROR_SUCCESS, HLOCAL, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
        SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };

    let user_sid = current_windows_user_sid()?;
    let is_dir = fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false);
    let sddl = if is_dir {
        format!("D:P(A;OICI;FA;;;{user_sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
    } else {
        format!("D:P(A;;FA;;;{user_sid})(A;;FA;;;SY)(A;;FA;;;BA)")
    };

    struct LocalFreeGuard(PSECURITY_DESCRIPTOR);
    impl Drop for LocalFreeGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0 as HLOCAL);
                }
            }
        }
    }

    let sddl_wide: Vec<u16> = OsStr::new(&sddl)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut path_wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _sd_guard = LocalFreeGuard(sd);

    let mut dacl_present: BOOL = 0;
    let mut dacl_defaulted: BOOL = 0;
    let mut dacl: *mut ACL = ptr::null_mut();
    let dacl_ok =
        unsafe { GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted) };
    if dacl_ok == 0 || dacl_present == 0 || dacl.is_null() {
        return Err(io::Error::last_os_error());
    }

    let status = unsafe {
        SetNamedSecurityInfoW(
            path_wide.as_mut_ptr() as _,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl as _,
            ptr::null_mut(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_secure_writes_and_replaces_with_owner_only_perms() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("secret.toml");

        atomic_write_secure(&target, b"first").expect("first write");
        assert_eq!(fs::read(&target).unwrap(), b"first");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        atomic_write_secure(&target, b"second").expect("second write");
        assert_eq!(fs::read(&target).unwrap(), b"second");

        // Ensure no leftover temporary files remain.
        let entries: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn ensure_secure_dir_creates_owner_only_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nested = dir.path().join("a").join("private");

        ensure_secure_dir(&nested).expect("ensure_secure_dir");
        assert!(nested.is_dir());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&nested).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
    }

    #[test]
    fn ensure_secure_dir_preserves_existing_system_temp_dir() {
        let temp_dir = std::env::temp_dir();
        #[cfg(unix)]
        let before_mode = {
            use std::os::unix::fs::PermissionsExt;
            fs::metadata(&temp_dir).unwrap().permissions().mode()
        };

        ensure_secure_dir(&temp_dir).expect("ensure_secure_dir on temp_dir must succeed");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let after_mode = fs::metadata(&temp_dir).unwrap().permissions().mode();
            assert_eq!(
                before_mode, after_mode,
                "system temp dir permissions must not be altered"
            );
        }
    }

    #[test]
    fn exclusive_lock_blocks_second_try_lock_until_dropped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lock_path = dir.path().join("test.lock");

        let guard = try_acquire_exclusive_lock(&lock_path)
            .expect("first try_lock")
            .expect("lock should be acquired");

        // Second non-blocking attempt from another handle must report WouldBlock -> None.
        let second = try_acquire_exclusive_lock(&lock_path).expect("second try_lock");
        assert!(
            second.is_none(),
            "second try_lock must not acquire held lock"
        );

        drop(guard);

        // Once dropped, a subsequent lock succeeds.
        let third = try_acquire_exclusive_lock(&lock_path)
            .expect("third try_lock")
            .expect("lock should be re-acquired after drop");
        drop(third);
    }
}
