use std::path::PathBuf;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, anyhow, bail};
use clap::Parser;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
#[cfg(windows)]
use std::os::windows::process::CommandExt;

use xho::daemon::{CliStartOptions, DaemonOrigin, ReadinessNotifier};

#[derive(Debug, Parser)]
#[command(name = "xhod")]
#[command(
    about = "xho daemon",
    version = option_env!("XHO_BUILD_VERSION").unwrap_or(env!("CARGO_PKG_VERSION")),
)]
struct XhodCli {
    #[arg(short = 'c', long = "config", value_name = "FILE")]
    config: Option<PathBuf>,
    #[arg(long = "log-level", value_name = "LEVEL")]
    log_level: Option<String>,
    #[arg(long)]
    daemon: bool,
    #[arg(long = "origin", value_name = "ORIGIN", default_value = "external")]
    origin: String,
    /// Internal readiness notification pipe fd passed from `xhod --daemon`.
    #[cfg(unix)]
    #[arg(long = "ready-fd", hide = true)]
    ready_fd: Option<i32>,
}

fn main() {
    let cli = XhodCli::parse();
    let origin = match parse_origin(&cli.origin) {
        Ok(origin) => origin,
        Err(error) => {
            eprintln!("{error:#}");
            std::process::exit(2);
        }
    };

    // Handle `--daemon` BEFORE initializing the multi-threaded Tokio runtime
    // so the launcher process does not pay runtime startup cost.
    if cli.daemon {
        if let Err(error) = spawn_background(cli.config.clone(), cli.log_level.clone(), origin) {
            eprintln!("{error:#}");
            std::process::exit(1);
        }
        return;
    }

    let cli_start_options = CliStartOptions {
        config_path: cli.config.as_ref().map(|value| value.display().to_string()),
        log_level: cli.log_level.clone(),
    };

    #[cfg(unix)]
    let readiness = cli.ready_fd.map(ReadinessNotifier::from_raw_fd);
    #[cfg(not(unix))]
    let readiness: Option<ReadinessNotifier> = None;

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(error) => {
            let err = anyhow!("failed to initialize Tokio runtime: {error}");
            if let Some(notifier) = readiness {
                notifier.notify_err(&err);
            }
            eprintln!("{err:#}");
            std::process::exit(1);
        }
    };

    let result = runtime.block_on(xho::daemon::run_with_readiness(
        cli.config,
        cli.log_level,
        origin,
        cli_start_options,
        readiness,
    ));

    if let Err(error) = result {
        eprintln!("{error:#}");
        std::process::exit(1);
    }
}

fn spawn_background(
    config: Option<PathBuf>,
    log_level: Option<String>,
    origin: DaemonOrigin,
) -> Result<()> {
    let current = std::env::current_exe().context("failed to locate xhod executable")?;
    let mut command = Command::new(current);
    if let Some(config) = config {
        command.arg("--config").arg(config);
    }
    if let Some(log_level) = log_level {
        command.arg("--log-level").arg(log_level);
    }
    command.arg("--origin").arg(origin.as_str());

    #[cfg(unix)]
    {
        use std::os::unix::io::{FromRawFd, OwnedFd};

        let mut fds = [0 as libc::c_int; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error()).context("failed to create readiness pipe");
        }
        // SAFETY: `pipe(2)` succeeded and returned two freshly opened unique FDs.
        let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let write_raw = fds[1];

        // Mark only the read end CLOEXEC so the child inherits the write end.
        unsafe {
            let flags = libc::fcntl(fds[0], libc::F_GETFD);
            if flags != -1 {
                libc::fcntl(fds[0], libc::F_SETFD, flags | libc::FD_CLOEXEC);
            }
            let wflags = libc::fcntl(write_raw, libc::F_GETFD);
            if wflags != -1 {
                libc::fcntl(write_raw, libc::F_SETFD, wflags & !libc::FD_CLOEXEC);
            }
        }

        command.arg("--ready-fd").arg(write_raw.to_string());

        unsafe {
            command.pre_exec(move || {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                let wflags = libc::fcntl(write_raw, libc::F_GETFD);
                if wflags != -1 && (wflags & libc::FD_CLOEXEC) != 0 {
                    libc::fcntl(write_raw, libc::F_SETFD, wflags & !libc::FD_CLOEXEC);
                }
                Ok(())
            });
        }

        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let mut child = command.spawn().context("failed to spawn background xhod")?;
        // Close parent's write end immediately so EOF is observed if child dies.
        drop(write_fd);

        let message = read_readiness_pipe(read_fd, 10_000)?;
        if message.starts_with("OK") {
            return Ok(());
        }
        if let Some(err_msg) = message.strip_prefix("ERR:") {
            let _ = child.wait();
            bail!("{}", err_msg.trim());
        }
        let status = child.try_wait().ok().flatten();
        match status {
            Some(st) => bail!("background xhod exited before becoming ready ({st})"),
            None => bail!("background xhod closed readiness channel unexpectedly"),
        }
    }

    #[cfg(windows)]
    {
        // Do not combine CREATE_NO_WINDOW with DETACHED_PROCESS (Win32 rejects
        // the combination with ERROR_INVALID_PARAMETER).
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

        command.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("failed to spawn background xhod")?;
        Ok(())
    }

    #[cfg(not(any(unix, windows)))]
    {
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("failed to spawn background xhod")?;
        Ok(())
    }
}

#[cfg(unix)]
fn read_readiness_pipe(read_fd: std::os::unix::io::OwnedFd, timeout_ms: i32) -> Result<String> {
    use std::io::Read;
    use std::os::unix::io::AsRawFd;

    let mut pfd = libc::pollfd {
        fd: read_fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    if rc == 0 {
        bail!("timed out waiting for background xhod to become ready");
    }
    if rc < 0 {
        return Err(std::io::Error::last_os_error()).context("poll failed on readiness pipe");
    }
    let file = std::fs::File::from(read_fd);
    let mut buf = Vec::with_capacity(256);
    file.take(4096)
        .read_to_end(&mut buf)
        .context("failed to read readiness status from background xhod")?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn parse_origin(value: &str) -> Result<DaemonOrigin> {
    match value {
        "cli_spawned" => Ok(DaemonOrigin::CliSpawned),
        "external" => Ok(DaemonOrigin::External),
        other => bail!("invalid --origin '{other}': expected 'cli_spawned' or 'external'"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_origin_rejects_unknown_values() {
        assert_eq!(
            parse_origin("cli_spawned").unwrap(),
            DaemonOrigin::CliSpawned
        );
        assert_eq!(parse_origin("external").unwrap(), DaemonOrigin::External);
        assert!(parse_origin("unknown").is_err());
        assert!(parse_origin("").is_err());
    }
}
