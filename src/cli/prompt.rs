use std::io::{BufRead, Write};

#[cfg(unix)]
use std::os::fd::AsRawFd;

use anyhow::Result;
#[cfg(any(unix, windows))]
use anyhow::anyhow;

/// Prompt the user to confirm a review-required operation. When `auto_yes`
/// is true (e.g. `-y`/`--yes` flag), skips the interactive prompt and returns
/// `Ok(true)` immediately.
pub(crate) fn prompt_for_confirmation(reason: &str, auto_yes: bool) -> Result<bool> {
    if auto_yes {
        eprintln!("confirmation required (auto-confirmed): {}", reason);
        return Ok(true);
    }
    eprintln!("confirmation required: {}", reason);
    let mut tty = open_controlling_terminal_pair()?;
    write!(tty.write, "Continue? [y/N] ")?;
    tty.write.flush()?;
    let mut input = String::new();
    std::io::BufReader::new(tty.read).read_line(&mut input)?;
    Ok(matches!(input.trim(), "y" | "Y" | "yes" | "YES"))
}

pub(crate) fn prompt_for_auth_input(message: &str, secret: bool) -> Result<String> {
    let mut tty = open_controlling_terminal_pair()?;
    write!(tty.write, "{}: ", message)?;
    tty.write.flush()?;
    if secret {
        read_secret_line(&mut tty.read, &mut tty.write)
    } else {
        let mut input = String::new();
        std::io::BufReader::new(tty.read).read_line(&mut input)?;
        Ok(input.trim_end().to_string())
    }
}

/// Confirm an SSH host-key fingerprint on the controlling terminal.
///
/// Reads from `/dev/tty` (Unix) or the console (Windows) so a piped stdin is
/// never consumed by the prompt. `raw` reads byte-by-byte with manual echo for
/// a terminal whose line discipline is switched off (interactive mode).
/// Returns `false` when no controlling terminal is available.
pub(crate) fn confirm_host_key(message: &str, raw: bool) -> Result<bool> {
    let mut tty = open_controlling_terminal_pair()?;
    let question = format!("{message}\r\nTrust this host key? [y/N] ");
    if raw {
        use std::io::{BufReader, Read};
        write!(tty.write, "{question}")?;
        tty.write.flush()?;
        let mut tty_reader = BufReader::new(tty.read);
        let mut line = String::new();
        let mut buf = [0u8; 1];
        loop {
            let read = tty_reader.read(&mut buf)?;
            if read == 0 {
                break;
            }
            match buf[0] {
                b'\n' | b'\r' => {
                    write!(tty.write, "\r\n")?;
                    break;
                }
                3 => {
                    // Ctrl+C: refuse, mirroring an empty answer.
                    write!(tty.write, "^C\r\n")?;
                    break;
                }
                127 | 8 => {
                    if line.pop().is_some() {
                        write!(tty.write, "\x08 \x08")?;
                    }
                }
                byte if byte.is_ascii_graphic() || byte == b' ' => {
                    line.push(byte as char);
                    write!(tty.write, "{}", byte as char)?;
                }
                _ => {}
            }
        }
        tty.write.flush()?;
        Ok(matches!(line.trim(), "y" | "Y" | "yes" | "YES"))
    } else {
        write!(tty.write, "{question}")?;
        tty.write.flush()?;
        let mut line = String::new();
        std::io::BufReader::new(tty.read).read_line(&mut line)?;
        Ok(matches!(line.trim(), "y" | "Y" | "yes" | "YES"))
    }
}

struct ControllingTerminal {
    read: std::fs::File,
    write: std::fs::File,
}

#[cfg(unix)]
fn open_controlling_terminal_pair() -> Result<ControllingTerminal> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|e| anyhow!("no controlling terminal: {e}"))?;
    let write = file.try_clone()?;
    Ok(ControllingTerminal { read: file, write })
}

#[cfg(windows)]
fn open_controlling_terminal_pair() -> Result<ControllingTerminal> {
    // Open CONIN$ with GENERIC_READ | GENERIC_WRITE so SetConsoleMode succeeds
    // when toggling ENABLE_ECHO_INPUT for secret prompts.
    let read = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("CONIN$")
        .map_err(|e| anyhow!("no console input available: {e}"))?;
    let write = std::fs::OpenOptions::new()
        .write(true)
        .open("CONOUT$")
        .map_err(|e| anyhow!("no console output available: {e}"))?;
    Ok(ControllingTerminal { read, write })
}

#[cfg(not(any(unix, windows)))]
fn open_controlling_terminal_pair() -> Result<ControllingTerminal> {
    anyhow::bail!("no controlling terminal")
}

#[cfg(unix)]
mod unix_no_echo {
    use std::cell::UnsafeCell;
    use std::os::unix::io::RawFd;
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

    use anyhow::{Result, anyhow};

    struct SavedNoEcho {
        active: AtomicBool,
        fd: AtomicI32,
        termios: UnsafeCell<libc::termios>,
    }

    // SAFETY: `termios` is initialized before `active` is published with
    // `Ordering::Release` and read only after `swap(false, Ordering::AcqRel)`.
    unsafe impl Sync for SavedNoEcho {}

    static SAVED_NO_ECHO: SavedNoEcho = SavedNoEcho {
        active: AtomicBool::new(false),
        fd: AtomicI32::new(-1),
        termios: UnsafeCell::new(unsafe { std::mem::zeroed() }),
    };

    extern "C" fn restore_echo_on_signal(sig: libc::c_int) {
        if SAVED_NO_ECHO.active.swap(false, Ordering::AcqRel) {
            let fd = SAVED_NO_ECHO.fd.load(Ordering::Acquire);
            if fd >= 0 {
                unsafe {
                    libc::tcsetattr(fd, libc::TCSANOW, SAVED_NO_ECHO.termios.get());
                }
            }
        }
        unsafe {
            libc::signal(sig, libc::SIG_DFL);
            libc::raise(sig);
        }
    }

    pub(super) struct NoEchoGuard {
        fd: RawFd,
        original: libc::termios,
    }

    impl NoEchoGuard {
        pub(super) fn enter(fd: RawFd) -> Result<Self> {
            unsafe {
                let mut term = std::mem::MaybeUninit::<libc::termios>::uninit();
                if libc::tcgetattr(fd, term.as_mut_ptr()) != 0 {
                    return Err(anyhow!("failed to read terminal attributes"));
                }
                let original = term.assume_init();
                let mut masked = original;
                masked.c_lflag &= !libc::ECHO;

                *SAVED_NO_ECHO.termios.get() = original;
                SAVED_NO_ECHO.fd.store(fd, Ordering::Release);
                SAVED_NO_ECHO.active.store(true, Ordering::Release);
                for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
                    let mut action: libc::sigaction = std::mem::zeroed();
                    action.sa_sigaction = restore_echo_on_signal as *const () as usize;
                    action.sa_flags = libc::SA_RESETHAND;
                    libc::sigemptyset(&mut action.sa_mask);
                    libc::sigaction(sig, &action, std::ptr::null_mut());
                }

                if libc::tcsetattr(fd, libc::TCSANOW, &masked) != 0 {
                    SAVED_NO_ECHO.active.store(false, Ordering::Release);
                    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
                        libc::signal(sig, libc::SIG_DFL);
                    }
                    return Err(anyhow!("failed to disable terminal echo"));
                }
                Ok(Self { fd, original })
            }
        }
    }

    impl Drop for NoEchoGuard {
        fn drop(&mut self) {
            SAVED_NO_ECHO.active.store(false, Ordering::Release);
            unsafe {
                for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
                    libc::signal(sig, libc::SIG_DFL);
                }
                libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
            }
        }
    }
}

#[cfg(unix)]
fn read_secret_line(read: &mut std::fs::File, write: &mut std::fs::File) -> Result<String> {
    let _guard = unix_no_echo::NoEchoGuard::enter(read.as_raw_fd())?;
    let mut input = String::new();
    let read_result = std::io::BufReader::new(read).read_line(&mut input);
    drop(_guard);
    let _ = writeln!(write);
    read_result?;
    Ok(input.trim_end().to_string())
}

#[cfg(windows)]
mod windows_no_echo {
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};

    use anyhow::{Result, anyhow};
    use windows_sys::Win32::Foundation::{BOOL, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Console::{
        CONSOLE_MODE, ENABLE_ECHO_INPUT, GetConsoleMode, SetConsoleCtrlHandler, SetConsoleMode,
    };

    static SAVED_NO_ECHO_ACTIVE: AtomicBool = AtomicBool::new(false);
    static SAVED_NO_ECHO_HANDLE: AtomicIsize = AtomicIsize::new(0);
    static SAVED_NO_ECHO_MODE: AtomicU32 = AtomicU32::new(0);

    unsafe extern "system" fn restore_echo_on_ctrl(_ctrl_type: u32) -> BOOL {
        if SAVED_NO_ECHO_ACTIVE.swap(false, Ordering::AcqRel) {
            let handle = SAVED_NO_ECHO_HANDLE.load(Ordering::Acquire) as HANDLE;
            let mode = SAVED_NO_ECHO_MODE.load(Ordering::Acquire);
            if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
                unsafe {
                    SetConsoleMode(handle, mode);
                }
            }
        }
        0
    }

    pub(super) struct NoEchoGuard {
        handle: HANDLE,
        original: CONSOLE_MODE,
    }

    impl NoEchoGuard {
        pub(super) fn enter(file: &std::fs::File) -> Result<Self> {
            let handle = file.as_raw_handle() as HANDLE;
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                return Err(anyhow!("invalid console input handle"));
            }
            unsafe {
                let mut original: CONSOLE_MODE = 0;
                if GetConsoleMode(handle, &mut original) == 0 {
                    return Err(anyhow!(
                        "GetConsoleMode failed: {}",
                        io::Error::last_os_error()
                    ));
                }
                let masked = original & !ENABLE_ECHO_INPUT;
                SAVED_NO_ECHO_HANDLE.store(handle as isize, Ordering::Release);
                SAVED_NO_ECHO_MODE.store(original, Ordering::Release);
                SAVED_NO_ECHO_ACTIVE.store(true, Ordering::Release);
                SetConsoleCtrlHandler(Some(restore_echo_on_ctrl), 1);

                if SetConsoleMode(handle, masked) == 0 {
                    SAVED_NO_ECHO_ACTIVE.store(false, Ordering::Release);
                    SetConsoleCtrlHandler(Some(restore_echo_on_ctrl), 0);
                    return Err(anyhow!(
                        "failed to disable console echo: {}",
                        io::Error::last_os_error()
                    ));
                }
                Ok(Self { handle, original })
            }
        }
    }

    impl Drop for NoEchoGuard {
        fn drop(&mut self) {
            SAVED_NO_ECHO_ACTIVE.store(false, Ordering::Release);
            unsafe {
                SetConsoleCtrlHandler(Some(restore_echo_on_ctrl), 0);
                SetConsoleMode(self.handle, self.original);
            }
        }
    }
}

#[cfg(windows)]
fn read_secret_line(read: &mut std::fs::File, write: &mut std::fs::File) -> Result<String> {
    let _guard = windows_no_echo::NoEchoGuard::enter(read)?;
    let mut input = String::new();
    let read_result = std::io::BufReader::new(read).read_line(&mut input);
    drop(_guard);
    let _ = writeln!(write);
    read_result?;
    Ok(input.trim_end().to_string())
}

#[cfg(not(any(unix, windows)))]
fn read_secret_line(read: &mut std::fs::File, _write: &mut std::fs::File) -> Result<String> {
    let mut input = String::new();
    std::io::BufReader::new(read).read_line(&mut input)?;
    Ok(input.trim_end().to_string())
}
