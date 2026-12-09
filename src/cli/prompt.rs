use std::io::{BufRead, Write};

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
        use std::io::{BufReader, Read, Write};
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
        use std::io::BufRead;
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
    let read = std::fs::OpenOptions::new()
        .read(true)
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
fn read_secret_line(read: &mut std::fs::File, write: &mut std::fs::File) -> Result<String> {
    use std::io::BufRead;
    let fd = read.as_raw_fd();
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
        let read_result = std::io::BufReader::new(read).read_line(&mut input);
        let restore_result = libc::tcsetattr(fd, libc::TCSANOW, &original);
        let _ = writeln!(write);
        if restore_result != 0 {
            return Err(anyhow!("failed to restore terminal echo"));
        }
        read_result?;
        Ok(input.trim_end().to_string())
    }
}

/// Windows fallback for secret input: terminal echo is not masked.
#[cfg(not(unix))]
fn read_secret_line(read: &mut std::fs::File, _write: &mut std::fs::File) -> Result<String> {
    use std::io::BufRead;
    let mut input = String::new();
    std::io::BufReader::new(read).read_line(&mut input)?;
    Ok(input.trim_end().to_string())
}
