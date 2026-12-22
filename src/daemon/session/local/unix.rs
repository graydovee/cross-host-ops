// Unix backend for `LocalSession`.
//
// Uses a SINGLE `Arc<AsyncFd<OwnedFd>>` for the PTY master (read, write, and
// TIOCSWINSZ resize) with `FD_CLOEXEC` set immediately on both master and slave
// after `openpty`. Every spawned child (PTY, pipe, sftp-server) is placed in
// its own process group (`setsid` for PTY, `setpgid(0, 0)` for pipe/sftp) so
// termination cleanly signals the entire process tree.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::Result;
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::super::SessionEvent;
use super::{SpawnedBackend, StdinOp, drain_or_abort_readers};

/// Grace period between SIGHUP/SIGTERM and SIGKILL when force-terminating a
/// local process tree on disconnect or timeout.
const TERMINATE_GRACE: Duration = Duration::from_millis(200);
/// Upper bound waiting for the waiter task to reap the process after SIGKILL.
const REAP_AFTER_KILL_TIMEOUT: Duration = Duration::from_millis(500);

pub(super) enum WriteHandle {
    Pty(Arc<AsyncFd<OwnedFd>>),
    Pipe(Option<ChildStdin>),
}

pub(super) struct ProcessControl {
    /// Single shared PTY master FD for ioctl(TIOCSWINSZ); `None` for pipes.
    /// Dropped first in `terminate()` so the kernel delivers SIGHUP when all
    /// reader/writer clones drop.
    pty_master: Option<Arc<AsyncFd<OwnedFd>>>,
    pid: u32,
    is_pty: bool,
}

impl ProcessControl {
    pub(super) fn resize(&self, cols: u32, rows: u32) {
        if let Some(master) = self.pty_master.as_ref() {
            pty_resize(master.as_raw_fd(), cols, rows);
        }
    }

    pub(super) fn signal(&self, name: &str) {
        if self.pid == 0 {
            return;
        }
        let sig = match name.to_ascii_uppercase().as_str() {
            "HUP" => libc::SIGHUP,
            "INT" => libc::SIGINT,
            "QUIT" => libc::SIGQUIT,
            "TERM" => libc::SIGTERM,
            "KILL" => libc::SIGKILL,
            "USR1" => libc::SIGUSR1,
            "USR2" => libc::SIGUSR2,
            _ => libc::SIGTERM,
        };
        kill_process_group(self.pid, sig);
    }

    /// Close the PTY master handle first (triggering kernel SIGHUP), then
    /// escalate SIGHUP -> SIGTERM -> SIGKILL against `-pgid` if the child has
    /// not already exited.
    pub(super) async fn terminate(
        mut self,
        child_exited: bool,
        mut child_done_rx: oneshot::Receiver<()>,
    ) {
        // Drop our master reference FIRST so once reader & writer tasks unwind,
        // the single /dev/ptmx FD closes immediately.
        self.pty_master.take();

        if child_exited || self.pid == 0 {
            return;
        }

        if self.is_pty {
            kill_process_group(self.pid, libc::SIGHUP);
        }
        kill_process_group(self.pid, libc::SIGTERM);

        if tokio::time::timeout(TERMINATE_GRACE, &mut child_done_rx)
            .await
            .is_ok()
        {
            return;
        }

        kill_process_group(self.pid, libc::SIGKILL);
        let _ = tokio::time::timeout(REAP_AFTER_KILL_TIMEOUT, child_done_rx).await;
    }
}

pub(super) fn sftp_server_candidates() -> Vec<PathBuf> {
    vec![
        PathBuf::from("/usr/lib/openssh/sftp-server"),
        PathBuf::from("/usr/libexec/openssh/sftp-server"),
        PathBuf::from("/usr/libexec/sftp-server"),
        PathBuf::from("/usr/lib/ssh/sftp-server"),
    ]
}

pub(super) fn sftp_server_exe_name() -> &'static str {
    "sftp-server"
}

pub(super) async fn spawn(
    pty: &Option<(String, u32, u32)>,
    env: &[(String, String)],
    argv: &[String],
    workdir: Option<&PathBuf>,
    events_tx: &mpsc::Sender<SessionEvent>,
    cancel: CancellationToken,
) -> Result<SpawnedBackend> {
    let program = argv
        .first()
        .ok_or_else(|| anyhow::anyhow!("empty argv"))?
        .clone();
    let args = &argv[1..];

    if let Some((term, cols, rows)) = pty {
        spawn_pty(
            term, *cols, *rows, program, args, env, workdir, events_tx, cancel,
        )
        .await
    } else {
        spawn_pipe(program, args, env, workdir, events_tx, cancel).await
    }
}

#[allow(clippy::too_many_arguments)]
async fn spawn_pty(
    term: &str,
    cols: u32,
    rows: u32,
    program: String,
    args: &[String],
    env: &[(String, String)],
    workdir: Option<&PathBuf>,
    events_tx: &mpsc::Sender<SessionEvent>,
    cancel: CancellationToken,
) -> Result<SpawnedBackend> {
    let (master, slave) = openpty_pair()?;
    if cols > 0 && rows > 0 {
        pty_resize(slave.as_raw_fd(), cols, rows);
    }
    set_nonblocking(master.as_raw_fd())?;
    let master = Arc::new(AsyncFd::new(master)?);

    let slave_file = std::fs::File::from(slave);
    let stdin = std::process::Stdio::from(slave_file.try_clone()?);
    let stdout = std::process::Stdio::from(slave_file.try_clone()?);
    let stderr = std::process::Stdio::from(slave_file);

    let mut cmd = Command::new(&program);
    cmd.args(args).stdin(stdin).stdout(stdout).stderr(stderr);
    if let Some(dir) = workdir {
        cmd.current_dir(dir);
    }
    cmd.env(
        "TERM",
        if term.is_empty() {
            "xterm-256color"
        } else {
            term
        },
    );
    for (k, v) in env {
        cmd.env(k, v);
    }
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            libc::ioctl(0, libc::TIOCSCTTY as _, 0i32);
            Ok(())
        });
    }
    let child = cmd.spawn()?;
    let pid = child.id().unwrap_or(0);
    let progress = Arc::new(AtomicU64::new(0));

    let pty_reader = spawn_pty_reader(master.clone(), events_tx.clone(), cancel, progress.clone());
    let reader_aborts = vec![pty_reader.abort_handle()];
    let child_done_rx = spawn_waiter(child, vec![pty_reader], progress, events_tx.clone());

    Ok(SpawnedBackend {
        write_handle: WriteHandle::Pty(master.clone()),
        control: ProcessControl {
            pty_master: Some(master),
            pid,
            is_pty: true,
        },
        reader_aborts,
        child_done_rx,
        is_pty: true,
    })
}

async fn spawn_pipe(
    program: String,
    args: &[String],
    env: &[(String, String)],
    workdir: Option<&PathBuf>,
    events_tx: &mpsc::Sender<SessionEvent>,
    cancel: CancellationToken,
) -> Result<SpawnedBackend> {
    let mut cmd = Command::new(&program);
    cmd.args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    if let Some(dir) = workdir {
        cmd.current_dir(dir);
    }
    for (k, v) in env {
        cmd.env(k, v);
    }
    unsafe {
        cmd.pre_exec(|| {
            libc::setpgid(0, 0);
            Ok(())
        });
    }
    let mut child = cmd.spawn()?;
    let progress = Arc::new(AtomicU64::new(0));
    let mut readers = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        readers.push(spawn_pipe_reader(
            stdout,
            events_tx.clone(),
            false,
            cancel.clone(),
            progress.clone(),
        ));
    }
    if let Some(stderr) = child.stderr.take() {
        readers.push(spawn_pipe_reader(
            stderr,
            events_tx.clone(),
            true,
            cancel,
            progress.clone(),
        ));
    }
    let reader_aborts = readers.iter().map(JoinHandle::abort_handle).collect();
    let pid = child.id().unwrap_or(0);
    let stdin = child.stdin.take();
    let child_done_rx = spawn_waiter(child, readers, progress, events_tx.clone());

    Ok(SpawnedBackend {
        write_handle: WriteHandle::Pipe(stdin),
        control: ProcessControl {
            pty_master: None,
            pid,
            is_pty: false,
        },
        reader_aborts,
        child_done_rx,
        is_pty: false,
    })
}

pub(super) async fn spawn_sftp(
    path: &Path,
    events_tx: &mpsc::Sender<SessionEvent>,
    cancel: CancellationToken,
) -> Result<SpawnedBackend> {
    let mut cmd = Command::new(path);
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    unsafe {
        cmd.pre_exec(|| {
            libc::setpgid(0, 0);
            Ok(())
        });
    }
    let mut child = cmd.spawn()?;
    let progress = Arc::new(AtomicU64::new(0));
    let mut readers = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        readers.push(spawn_pipe_reader(
            stdout,
            events_tx.clone(),
            false,
            cancel,
            progress.clone(),
        ));
    }
    let reader_aborts = readers.iter().map(JoinHandle::abort_handle).collect();
    let pid = child.id().unwrap_or(0);
    let stdin = child.stdin.take();
    let child_done_rx = spawn_waiter(child, readers, progress, events_tx.clone());

    Ok(SpawnedBackend {
        write_handle: WriteHandle::Pipe(stdin),
        control: ProcessControl {
            pty_master: None,
            pid,
            is_pty: false,
        },
        reader_aborts,
        child_done_rx,
        is_pty: false,
    })
}

pub(super) async fn run_stdin_writer(
    mut handle: WriteHandle,
    mut stdin_rx: mpsc::Receiver<StdinOp>,
    cancel: CancellationToken,
) {
    loop {
        let op = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            op = stdin_rx.recv() => match op {
                Some(op) => op,
                None => break,
            },
        };
        match op {
            StdinOp::Data(bytes) => {
                if !write_all(&mut handle, &bytes, &cancel).await {
                    break;
                }
            }
            StdinOp::Eof => {
                send_eof(&mut handle, &cancel).await;
                break;
            }
        }
    }
}

async fn write_all(handle: &mut WriteHandle, data: &[u8], cancel: &CancellationToken) -> bool {
    match handle {
        WriteHandle::Pty(fd) => {
            let mut offset = 0;
            while offset < data.len() {
                let mut guard = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return false,
                    res = fd.writable() => match res {
                        Ok(g) => g,
                        Err(_) => return false,
                    },
                };
                match guard.try_io(|inner| raw_write(inner.get_ref().as_raw_fd(), &data[offset..]))
                {
                    Ok(Ok(0)) => return false,
                    Ok(Ok(n)) => offset += n,
                    Ok(Err(_)) => return false,
                    Err(_would_block) => continue,
                }
            }
            true
        }
        WriteHandle::Pipe(Some(stdin)) => {
            let ok = tokio::select! {
                biased;
                _ = cancel.cancelled() => false,
                res = stdin.write_all(data) => res.is_ok(),
            };
            if !ok {
                *handle = WriteHandle::Pipe(None);
            }
            ok
        }
        WriteHandle::Pipe(None) => false,
    }
}

async fn send_eof(handle: &mut WriteHandle, cancel: &CancellationToken) {
    match handle {
        WriteHandle::Pty(fd) => {
            let _ = write_all(&mut WriteHandle::Pty(fd.clone()), b"\x04", cancel).await;
        }
        WriteHandle::Pipe(stdin) => {
            stdin.take();
        }
    }
}

fn spawn_pty_reader(
    fd: Arc<AsyncFd<OwnedFd>>,
    events_tx: mpsc::Sender<SessionEvent>,
    cancel: CancellationToken,
    progress: Arc<AtomicU64>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        loop {
            let mut guard = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = events_tx.closed() => break,
                res = fd.readable() => match res {
                    Ok(g) => g,
                    Err(_) => break,
                },
            };
            match guard.try_io(|inner| raw_read(inner.get_ref().as_raw_fd(), &mut buf)) {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    progress.fetch_add(1, Ordering::Relaxed);
                    let sent = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => false,
                        res = events_tx.send(SessionEvent::Stdout(buf[..n].to_vec())) => res.is_ok(),
                    };
                    if !sent {
                        break;
                    }
                    progress.fetch_add(1, Ordering::Relaxed);
                }
                Ok(Err(_)) => break,
                Err(_would_block) => continue,
            }
        }
    })
}

fn spawn_pipe_reader<R: AsyncRead + Unpin + Send + 'static>(
    mut stream: R,
    events_tx: mpsc::Sender<SessionEvent>,
    is_stderr: bool,
    cancel: CancellationToken,
    progress: Arc<AtomicU64>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        loop {
            let read_res = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = events_tx.closed() => break,
                res = stream.read(&mut buf) => res,
            };
            match read_res {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    progress.fetch_add(1, Ordering::Relaxed);
                    let evt = if is_stderr {
                        SessionEvent::Stderr(buf[..n].to_vec())
                    } else {
                        SessionEvent::Stdout(buf[..n].to_vec())
                    };
                    let sent = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => false,
                        res = events_tx.send(evt) => res.is_ok(),
                    };
                    if !sent {
                        break;
                    }
                    progress.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    })
}

fn spawn_waiter(
    mut child: Child,
    readers: Vec<JoinHandle<()>>,
    progress: Arc<AtomicU64>,
    events_tx: mpsc::Sender<SessionEvent>,
) -> oneshot::Receiver<()> {
    let (done_tx, done_rx) = oneshot::channel();
    tokio::spawn(async move {
        let status = child.wait().await.ok();
        drain_or_abort_readers(readers, progress).await;

        let event = match status {
            Some(s) => {
                if let Some(code) = s.code() {
                    SessionEvent::ExitStatus(code)
                } else if let Some(sig) = s.signal() {
                    SessionEvent::ExitSignal(format!("SIG{sig}"))
                } else {
                    SessionEvent::ExitStatus(1)
                }
            }
            None => SessionEvent::ExitStatus(1),
        };
        let _ = events_tx.send(event).await;
        let _ = events_tx.send(SessionEvent::Eof).await;
        let _ = done_tx.send(());
    });
    done_rx
}

fn openpty_pair() -> Result<(OwnedFd, OwnedFd)> {
    let mut master: libc::c_int = -1;
    let mut slave: libc::c_int = -1;
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        return Err(anyhow::anyhow!(
            "openpty: {}",
            std::io::Error::last_os_error()
        ));
    }
    let master = unsafe { OwnedFd::from_raw_fd(master) };
    let slave = unsafe { OwnedFd::from_raw_fd(slave) };
    // Prevent child processes (and concurrent spawns) from inheriting the
    // master or extra slave FDs across exec.
    set_cloexec(master.as_raw_fd())?;
    set_cloexec(slave.as_raw_fd())?;
    Ok((master, slave))
}

fn set_cloexec(fd: RawFd) -> Result<()> {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    Ok(())
}

fn set_nonblocking(fd: RawFd) -> Result<()> {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    Ok(())
}

fn pty_resize(fd: RawFd, cols: u32, rows: u32) {
    let ws = libc::winsize {
        ws_row: rows as u16,
        ws_col: cols as u16,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // Cast request generic `as _` for Linux musl / glibc / Darwin libc parity.
    unsafe { libc::ioctl(fd, libc::TIOCSWINSZ as _, &ws) };
}

fn kill_process_group(pid: u32, sig: libc::c_int) {
    if pid == 0 {
        return;
    }
    unsafe {
        let pgid = -(pid as libc::pid_t);
        if libc::kill(pgid, sig) != 0 {
            let _ = libc::kill(pid as libc::pid_t, sig);
        }
    }
}

fn raw_read(fd: RawFd, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

fn raw_write(fd: RawFd, buf: &[u8]) -> std::io::Result<usize> {
    loop {
        let n = unsafe { libc::write(fd, buf.as_ptr() as *const libc::c_void, buf.len()) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}
