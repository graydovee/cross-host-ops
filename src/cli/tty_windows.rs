//! Windows terminal raw-mode via the Win32 Console API + ctrl-handler restore
//! + cancellable resize watcher.
//!
//! Raw mode configures both `STD_INPUT_HANDLE` (disabling echo, line buffering,
//! signal processing, and quick-edit while enabling virtual-terminal input) and
//! `STD_OUTPUT_HANDLE` (enabling `ENABLE_VIRTUAL_TERMINAL_PROCESSING` so remote
//! ANSI/VT escape sequences render cleanly even under legacy `conhost.exe`).

use std::io;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};

use anyhow::{Result, anyhow};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use windows_sys::Win32::Foundation::{BOOL, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Console::{
    CONSOLE_MODE, ENABLE_ECHO_INPUT, ENABLE_EXTENDED_FLAGS, ENABLE_INSERT_MODE, ENABLE_LINE_INPUT,
    ENABLE_PROCESSED_INPUT, ENABLE_QUICK_EDIT_MODE, ENABLE_VIRTUAL_TERMINAL_INPUT,
    ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE,
    STD_OUTPUT_HANDLE, SetConsoleCtrlHandler, SetConsoleMode,
};

static SAVED_RAW_ACTIVE: AtomicBool = AtomicBool::new(false);
static SAVED_IN_HANDLE: AtomicIsize = AtomicIsize::new(0);
static SAVED_IN_MODE: AtomicU32 = AtomicU32::new(0);
static SAVED_OUT_VALID: AtomicBool = AtomicBool::new(false);
static SAVED_OUT_HANDLE: AtomicIsize = AtomicIsize::new(0);
static SAVED_OUT_MODE: AtomicU32 = AtomicU32::new(0);

unsafe extern "system" fn restore_console_on_ctrl(_ctrl_type: u32) -> BOOL {
    if SAVED_RAW_ACTIVE.swap(false, Ordering::AcqRel) {
        let in_h = SAVED_IN_HANDLE.load(Ordering::Acquire) as HANDLE;
        let in_mode = SAVED_IN_MODE.load(Ordering::Acquire);
        if !in_h.is_null() && in_h != INVALID_HANDLE_VALUE {
            unsafe {
                SetConsoleMode(in_h, in_mode);
            }
        }
        if SAVED_OUT_VALID.swap(false, Ordering::AcqRel) {
            let out_h = SAVED_OUT_HANDLE.load(Ordering::Acquire) as HANDLE;
            let out_mode = SAVED_OUT_MODE.load(Ordering::Acquire);
            if !out_h.is_null() && out_h != INVALID_HANDLE_VALUE {
                unsafe {
                    SetConsoleMode(out_h, out_mode);
                }
            }
        }
    }
    // Return 0 (FALSE) so the default handler terminates the process normally
    // after we have restored console settings.
    0
}

/// RAII guard that restores original stdin and stdout console modes on drop.
pub struct RawModeGuard {
    in_handle: HANDLE,
    original_in_mode: CONSOLE_MODE,
    out_state: Option<(HANDLE, CONSOLE_MODE)>,
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        SAVED_RAW_ACTIVE.store(false, Ordering::Release);
        SAVED_OUT_VALID.store(false, Ordering::Release);
        unsafe {
            SetConsoleCtrlHandler(Some(restore_console_on_ctrl), 0);
            SetConsoleMode(self.in_handle, self.original_in_mode);
            if let Some((out_handle, original_out_mode)) = self.out_state {
                SetConsoleMode(out_handle, original_out_mode);
            }
        }
    }
}

/// Set the console's stdin to raw mode and enable virtual-terminal processing
/// on stdout, returning a guard that restores both modes on drop or Ctrl exit.
pub fn set_raw_mode() -> Result<RawModeGuard> {
    unsafe {
        let in_handle = GetStdHandle(STD_INPUT_HANDLE);
        if in_handle.is_null() || in_handle == INVALID_HANDLE_VALUE {
            return Err(anyhow!(
                "failed to get stdin handle: {}",
                io::Error::last_os_error()
            ));
        }

        let mut original_in_mode: CONSOLE_MODE = 0;
        if GetConsoleMode(in_handle, &mut original_in_mode) == 0 {
            return Err(anyhow!("stdin is not a console (mode unavailable)"));
        }

        // Build raw input mode: disable echo, line buffering, signal processing,
        // and quick-edit/insert; always set ENABLE_EXTENDED_FLAGS so clearing
        // ENABLE_QUICK_EDIT_MODE takes effect per Win32 Console API rules.
        let mut raw_in = original_in_mode;
        raw_in &= !(ENABLE_ECHO_INPUT
            | ENABLE_LINE_INPUT
            | ENABLE_PROCESSED_INPUT
            | ENABLE_QUICK_EDIT_MODE
            | ENABLE_INSERT_MODE);
        raw_in |= ENABLE_EXTENDED_FLAGS | ENABLE_VIRTUAL_TERMINAL_INPUT;

        // Best-effort enable ENABLE_VIRTUAL_TERMINAL_PROCESSING on stdout so
        // ANSI/VT sequences render cleanly in conhost.exe / legacy PowerShell.
        let out_state = {
            let out_handle = GetStdHandle(STD_OUTPUT_HANDLE);
            if !out_handle.is_null() && out_handle != INVALID_HANDLE_VALUE {
                let mut original_out_mode: CONSOLE_MODE = 0;
                if GetConsoleMode(out_handle, &mut original_out_mode) != 0 {
                    let _ = SetConsoleMode(
                        out_handle,
                        original_out_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING,
                    );
                    Some((out_handle, original_out_mode))
                } else {
                    None
                }
            } else {
                None
            }
        };

        SAVED_IN_HANDLE.store(in_handle as isize, Ordering::Release);
        SAVED_IN_MODE.store(original_in_mode, Ordering::Release);
        if let Some((out_h, out_mode)) = out_state {
            SAVED_OUT_HANDLE.store(out_h as isize, Ordering::Release);
            SAVED_OUT_MODE.store(out_mode, Ordering::Release);
            SAVED_OUT_VALID.store(true, Ordering::Release);
        }
        SAVED_RAW_ACTIVE.store(true, Ordering::Release);
        SetConsoleCtrlHandler(Some(restore_console_on_ctrl), 1);

        if SetConsoleMode(in_handle, raw_in) == 0 {
            SAVED_RAW_ACTIVE.store(false, Ordering::Release);
            SAVED_OUT_VALID.store(false, Ordering::Release);
            SetConsoleCtrlHandler(Some(restore_console_on_ctrl), 0);
            if let Some((out_h, out_mode)) = out_state {
                SetConsoleMode(out_h, out_mode);
            }
            return Err(anyhow!(
                "SetConsoleMode failed: {}",
                io::Error::last_os_error()
            ));
        }

        Ok(RawModeGuard {
            in_handle,
            original_in_mode,
            out_state,
        })
    }
}

/// Spawn a watcher that polls `terminal_size` and sends `(cols, rows)` when the
/// console window changes, exiting promptly when `resize_tx` closes.
pub fn spawn_resize_watcher(resize_tx: mpsc::Sender<(u16, u16)>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut last = crate::cli::exec::get_terminal_size();
        loop {
            tokio::select! {
                _ = resize_tx.closed() => break,
                _ = tokio::time::sleep(std::time::Duration::from_millis(200)) => {
                    let current = crate::cli::exec::get_terminal_size();
                    if current != last {
                        last = current;
                        if resize_tx.send(current).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    })
}
