use std::io::{self, Write};

#[cfg(unix)]
use std::os::fd::AsRawFd;

use anyhow::Result;
#[cfg(unix)]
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
    eprint!("Continue? [y/N] ");
    io::stderr().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    Ok(matches!(input.trim(), "y" | "Y" | "yes" | "YES"))
}

pub(crate) fn prompt_for_auth_input(message: &str, secret: bool) -> Result<String> {
    eprint!("{}: ", message);
    io::stderr().flush()?;
    if secret {
        read_secret_line()
    } else {
        let mut input = String::new();
        io::stdin().read_line(&mut input)?;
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
    let mut tty = open_controlling_terminal()?;
    let question = format!("{message}\r\nTrust this host key? [y/N] ");
    if raw {
        use std::io::{BufReader, Read, Write};
        write!(tty, "{question}")?;
        tty.flush()?;
        let mut tty_reader = BufReader::new(tty.try_clone()?);
        let mut line = String::new();
        let mut buf = [0u8; 1];
        loop {
            let read = tty_reader.read(&mut buf)?;
            if read == 0 {
                break;
            }
            match buf[0] {
                b'\n' | b'\r' => {
                    write!(tty, "\r\n")?;
                    break;
                }
                3 => {
                    // Ctrl+C: refuse, mirroring an empty answer.
                    write!(tty, "^C\r\n")?;
                    break;
                }
                127 | 8 => {
                    if line.pop().is_some() {
                        write!(tty, "\x08 \x08")?;
                    }
                }
                byte if byte.is_ascii_graphic() || byte == b' ' => {
                    line.push(byte as char);
                    write!(tty, "{}", byte as char)?;
                }
                _ => {}
            }
        }
        tty.flush()?;
        Ok(matches!(line.trim(), "y" | "Y" | "yes" | "YES"))
    } else {
        use std::io::BufRead;
        write!(tty, "{question}")?;
        tty.flush()?;
        let mut line = String::new();
        std::io::BufReader::new(tty).read_line(&mut line)?;
        Ok(matches!(line.trim(), "y" | "Y" | "yes" | "YES"))
    }
}

#[cfg(unix)]
fn open_controlling_terminal() -> Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|e| anyhow!("no controlling terminal: {e}"))
}

#[cfg(windows)]
fn open_controlling_terminal() -> Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("CONIN$")
        .map_err(|e| anyhow!("no console available: {e}"))
}

#[cfg(not(any(unix, windows)))]
fn open_controlling_terminal() -> Result<std::fs::File> {
    anyhow::bail!("no controlling terminal")
}

#[cfg(unix)]
fn read_secret_line() -> Result<String> {
    let stdin = io::stdin();
    let fd = stdin.as_raw_fd();
    let mut term = std::mem::MaybeUninit::<libc::termios>::uninit();
    unsafe {
        if libc::tcgetattr(fd, term.as_mut_ptr()) != 0 {
            return Err(anyhow!("failed to read terminal attributes"));
        }
        let original = term.assume_init();
        let mut masked = original;
        masked.c_lflag &= !libc::ECHO;
        if libc::tcsetattr(fd, libc::TCSANOW, &masked) != 0 {
            return Err(anyhow!("failed to disable terminal echo"));
        }
        let mut input = String::new();
        let read_result = io::stdin().read_line(&mut input);
        let restore_result = libc::tcsetattr(fd, libc::TCSANOW, &original);
        eprintln!();
        if restore_result != 0 {
            return Err(anyhow!("failed to restore terminal echo"));
        }
        read_result?;
        Ok(input.trim_end().to_string())
    }
}

/// Windows fallback for secret input: terminal echo is not masked.
///
/// The Win32 Console API path (GetConsoleMode/SetConsoleMode toggling
/// ENABLE_ECHO_INPUT) lands alongside the full raw-mode implementation. For
/// now the secret is read plainly; users who need echo suppression can pipe
/// the value in or set it via the secret vault.
#[cfg(not(unix))]
fn read_secret_line() -> Result<String> {
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    Ok(input.trim_end().to_string())
}
