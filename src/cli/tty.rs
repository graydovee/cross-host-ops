//! Terminal raw-mode + window-resize abstraction, platform-split.
//!
//! Two public entry points:
//! - [`set_raw_mode_stdin`]: put *this process's stdin* into raw mode, returning
//!   a guard that restores it on drop (and via OS signal/ctrl handlers).
//! - [`spawn_resize_watcher`]: deliver terminal size changes to a channel,
//!   returning a [`ResizeWatcherGuard`] that aborts the watcher task on drop.
//!
//! Implementations live in `tty_unix` / `tty_windows`.

use tokio::task::JoinHandle;

#[cfg(unix)]
#[path = "tty_unix.rs"]
pub(crate) mod tty_unix;
#[cfg(unix)]
pub use tty_unix::RawModeGuard;

#[cfg(windows)]
#[path = "tty_windows.rs"]
pub(crate) mod tty_windows;
#[cfg(windows)]
pub use tty_windows::RawModeGuard;

/// RAII guard that aborts the spawned terminal-resize watcher task on drop.
pub struct ResizeWatcherGuard {
    handle: Option<JoinHandle<()>>,
}

impl ResizeWatcherGuard {
    pub(crate) fn new(handle: JoinHandle<()>) -> Self {
        Self {
            handle: Some(handle),
        }
    }
}

impl Drop for ResizeWatcherGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

/// Put this process's stdin into raw mode; the returned guard restores the
/// original mode on drop and on termination signals.
pub fn set_raw_mode_stdin() -> anyhow::Result<RawModeGuard> {
    #[cfg(unix)]
    {
        tty_unix::set_raw_mode(libc::STDIN_FILENO)
    }
    #[cfg(windows)]
    {
        tty_windows::set_raw_mode()
    }
}

/// Spawn a terminal-resize watcher that sends (cols, rows) on each change.
///
/// Unix listens for SIGWINCH; Windows polls `terminal_size` periodically while
/// selecting on `resize_tx.closed()`. Dropping the returned guard aborts the task.
pub fn spawn_resize_watcher(
    resize_tx: tokio::sync::mpsc::Sender<(u16, u16)>,
) -> ResizeWatcherGuard {
    #[cfg(unix)]
    {
        ResizeWatcherGuard::new(tty_unix::spawn_resize_watcher(resize_tx))
    }
    #[cfg(windows)]
    {
        ResizeWatcherGuard::new(tty_windows::spawn_resize_watcher(resize_tx))
    }
}
