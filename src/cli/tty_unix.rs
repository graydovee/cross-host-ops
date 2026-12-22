//! Unix terminal raw-mode via termios + async-signal-safe restore + SIGWINCH watcher.

use std::cell::UnsafeCell;
use std::io;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use anyhow::{Result, anyhow};
use tokio::signal::unix::SignalKind;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

struct SavedTermios {
    active: AtomicBool,
    fd: AtomicI32,
    termios: UnsafeCell<libc::termios>,
}

// SAFETY: `termios` is written strictly before `active` is published with
// `Ordering::Release`, and only read inside the signal handler when `active`
// transitions `true -> false` via `swap(false, Ordering::AcqRel)` or in `Drop`.
unsafe impl Sync for SavedTermios {}

static SAVED_RAW_MODE: SavedTermios = SavedTermios {
    active: AtomicBool::new(false),
    fd: AtomicI32::new(-1),
    termios: UnsafeCell::new(unsafe { std::mem::zeroed() }),
};

extern "C" fn restore_raw_mode_on_signal(sig: libc::c_int) {
    if SAVED_RAW_MODE.active.swap(false, Ordering::AcqRel) {
        let fd = SAVED_RAW_MODE.fd.load(Ordering::Acquire);
        if fd >= 0 {
            unsafe {
                // `tcsetattr` is async-signal-safe per POSIX.1-2008.
                libc::tcsetattr(fd, libc::TCSANOW, SAVED_RAW_MODE.termios.get());
            }
        }
    }
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

fn install_signal_restore_handlers() {
    unsafe {
        for sig in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT] {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = restore_raw_mode_on_signal as *const () as usize;
            action.sa_flags = libc::SA_RESETHAND;
            libc::sigemptyset(&mut action.sa_mask);
            libc::sigaction(sig, &action, std::ptr::null_mut());
        }
    }
}

fn reset_signal_restore_handlers() {
    unsafe {
        for sig in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT] {
            libc::signal(sig, libc::SIG_DFL);
        }
    }
}

/// RAII guard that restores terminal to original mode on drop and on
/// termination signals (`SIGTERM`, `SIGHUP`, `SIGINT`).
pub struct RawModeGuard {
    original_termios: libc::termios,
    fd: RawFd,
    signal_registered: bool,
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        if self.signal_registered {
            SAVED_RAW_MODE.active.store(false, Ordering::Release);
            reset_signal_restore_handlers();
        }
        // Restore original terminal settings unconditionally.
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.original_termios);
        }
    }
}

/// Set the terminal to raw mode and return a guard that restores it on drop.
///
/// If raw mode setup fails (e.g., fd is not a terminal), returns an error
/// so the caller can fall back to non-interactive mode.
pub fn set_raw_mode(fd: RawFd) -> Result<RawModeGuard> {
    unsafe {
        let mut original_termios: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(fd, &mut original_termios) != 0 {
            return Err(anyhow!("tcgetattr failed: {}", io::Error::last_os_error()));
        }

        let mut raw = original_termios;
        libc::cfmakeraw(&mut raw);

        // Register async-signal-safe restoration for stdin raw mode before
        // switching termios so an arriving signal never leaves raw mode stuck.
        let signal_registered =
            if fd == libc::STDIN_FILENO && !SAVED_RAW_MODE.active.load(Ordering::Acquire) {
                *SAVED_RAW_MODE.termios.get() = original_termios;
                SAVED_RAW_MODE.fd.store(fd, Ordering::Release);
                SAVED_RAW_MODE.active.store(true, Ordering::Release);
                install_signal_restore_handlers();
                true
            } else {
                false
            };

        if libc::tcsetattr(fd, libc::TCSANOW, &raw) != 0 {
            if signal_registered {
                SAVED_RAW_MODE.active.store(false, Ordering::Release);
                reset_signal_restore_handlers();
            }
            return Err(anyhow!("tcsetattr failed: {}", io::Error::last_os_error()));
        }

        Ok(RawModeGuard {
            original_termios,
            fd,
            signal_registered,
        })
    }
}

/// Spawn a SIGWINCH watcher that sends the new (cols, rows) terminal size on
/// each window change. The returned `JoinHandle` should be wrapped in
/// [`super::ResizeWatcherGuard`] so it is aborted when the session ends.
pub fn spawn_resize_watcher(resize_tx: mpsc::Sender<(u16, u16)>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut signal = match tokio::signal::unix::signal(SignalKind::window_change()) {
            Ok(s) => s,
            Err(_) => return,
        };
        loop {
            tokio::select! {
                _ = resize_tx.closed() => break,
                sig = signal.recv() => {
                    if sig.is_none() {
                        break;
                    }
                    let (cols, rows) = crate::cli::exec::get_terminal_size();
                    if resize_tx.send((cols, rows)).await.is_err() {
                        break;
                    }
                }
            }
        }
    })
}
