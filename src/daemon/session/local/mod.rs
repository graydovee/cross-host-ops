// LocalSession — a `TargetSession` backed by a local process.
//
// Shell/exec run on a pseudo-terminal (Unix openpty / Windows ConPTY) or pipes
// when no PTY was requested. The `sftp` subsystem spawns the OS `sftp-server`
// binary and bridges its stdio.
//
// All spawned tasks (stdin writer, stdout/stderr/pty readers, process waiter)
// are supervised under a per-backend `CancellationToken` + `JoinSet` so
// dropping the consumer (`SessionStream`) deterministically closes the PTY
// master FD / ConPTY, aborts reader tasks, and terminates the child process
// group / Windows Job Object without leaking FDs or orphan processes.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
use unix as platform;
#[cfg(windows)]
use windows as platform;

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::Result;
use tokio::sync::{mpsc, oneshot};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;

use super::{
    SessionCommand, SessionEvent, SessionStream, SessionWriter, TargetSession,
    session_event_channel,
};

/// Cap pre-start buffered stdin to prevent unbounded memory growth if a client
/// sends data frames before issuing exec/shell/subsystem.
const MAX_PENDING_STDIN_BYTES: usize = 4 * 1024 * 1024;

/// Maximum idle time (with zero read/send progress) the process waiter waits
/// for output readers to hit EOF after the direct child exits before explicitly
/// aborting them.
const READER_DRAIN_IDLE_TIMEOUT: Duration = Duration::from_millis(250);
/// Hard upper bound on reader draining after child exit even while making
/// progress, preventing a runaway grandchild from holding a session open forever.
const READER_DRAIN_MAX_TIMEOUT: Duration = Duration::from_secs(5);
/// Polling granularity for checking idle progress during reader drain.
const READER_DRAIN_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Operations forwarded to the dedicated stdin writer task so a full PTY/pipe
/// write buffer never blocks the control driver from handling resize, signals,
/// or cancellation.
enum StdinOp {
    Data(Vec<u8>),
    Eof,
}

/// Platform-spawned process bundle handed back to the shared driver.
struct SpawnedBackend {
    write_handle: platform::WriteHandle,
    control: platform::ProcessControl,
    reader_aborts: Vec<AbortHandle>,
    child_done_rx: oneshot::Receiver<()>,
    is_pty: bool,
}

/// Live backend owned by the session driver task.
struct RunningBackend {
    stdin_tx: Option<mpsc::Sender<StdinOp>>,
    control: platform::ProcessControl,
    cancel: CancellationToken,
    tasks: JoinSet<()>,
    reader_aborts: Vec<AbortHandle>,
    child_done_rx: oneshot::Receiver<()>,
    is_pty: bool,
}

impl RunningBackend {
    fn from_spawned(spawned: SpawnedBackend, cancel: CancellationToken) -> Self {
        let (stdin_tx, stdin_rx) = mpsc::channel::<StdinOp>(64);
        let mut tasks = JoinSet::new();
        let writer_cancel = cancel.clone();
        let write_handle = spawned.write_handle;
        tasks.spawn(async move {
            platform::run_stdin_writer(write_handle, stdin_rx, writer_cancel).await;
        });
        Self {
            stdin_tx: Some(stdin_tx),
            control: spawned.control,
            cancel,
            tasks,
            reader_aborts: spawned.reader_aborts,
            child_done_rx: spawned.child_done_rx,
            is_pty: spawned.is_pty,
        }
    }

    fn send_stdin_nonblocking_or_queue(&self) -> Option<mpsc::Sender<StdinOp>> {
        self.stdin_tx.clone()
    }
}

/// Tear down a running backend deterministically:
/// 1. Cancel tokens and drop the stdin channel.
/// 2. Abort and drain the stdin writer task so it releases its PTY/pipe handle.
/// 3. Abort any still-running reader tasks so they release their PTY/pipe handles.
/// 4. Delegate to `ProcessControl::terminate` to close the master handle first
///    and terminate the child process group / Windows Job Object if still alive.
async fn shutdown_backend(mut running: RunningBackend, child_exited: bool) {
    running.stdin_tx.take();
    running.cancel.cancel();
    running.tasks.abort_all();
    while running.tasks.join_next().await.is_some() {}
    for abort in &running.reader_aborts {
        abort.abort();
    }
    running
        .control
        .terminate(child_exited, running.child_done_rx)
        .await;
}

/// Drain output reader handles while they are actively making progress (reading
/// or forwarding chunks), aborting them once [`READER_DRAIN_IDLE_TIMEOUT`]
/// elapses with zero progress or [`READER_DRAIN_MAX_TIMEOUT`] is reached.
///
/// This distinguishes a silent grandchild holding the slave PTY/pipe open
/// (zero progress -> aborted promptly after 250ms) from a fast child whose
/// buffered output is actively draining under bounded-channel backpressure.
async fn drain_or_abort_readers(mut readers: Vec<JoinHandle<()>>, progress: Arc<AtomicU64>) {
    if readers.is_empty() {
        return;
    }
    let aborts: Vec<AbortHandle> = readers.iter().map(JoinHandle::abort_handle).collect();
    let drain_all = async {
        for reader in &mut readers {
            let _ = reader.await;
        }
    };
    let idle_watchdog = async {
        let start = tokio::time::Instant::now();
        let mut last_progress = progress.load(Ordering::Relaxed);
        let mut last_advance = start;
        loop {
            tokio::time::sleep(READER_DRAIN_POLL_INTERVAL).await;
            let now = tokio::time::Instant::now();
            let cur = progress.load(Ordering::Relaxed);
            if cur != last_progress {
                last_progress = cur;
                last_advance = now;
            }
            if now.duration_since(last_advance) >= READER_DRAIN_IDLE_TIMEOUT
                || now.duration_since(start) >= READER_DRAIN_MAX_TIMEOUT
            {
                break;
            }
        }
    };

    tokio::pin!(drain_all);
    tokio::pin!(idle_watchdog);
    let timed_out = tokio::select! {
        biased;
        _ = &mut drain_all => false,
        _ = &mut idle_watchdog => true,
    };
    if timed_out {
        for abort in &aborts {
            abort.abort();
        }
        // Let aborted reader tasks unwind and drop their owned FDs promptly.
        for reader in readers {
            let _ = reader.await;
        }
    }
}

/// Resolve the `sftp-server` binary off the async runtime.
async fn resolve_sftp_server(configured: Option<String>) -> Option<PathBuf> {
    tokio::task::spawn_blocking(move || resolve_sftp_server_sync(configured.as_deref()))
        .await
        .ok()
        .flatten()
}

fn resolve_sftp_server_sync(configured: Option<&str>) -> Option<PathBuf> {
    if let Some(p) = configured {
        let expanded = crate::config::expand_tilde(p).unwrap_or_else(|_| p.to_string());
        return Some(PathBuf::from(expanded));
    }
    for candidate in platform::sftp_server_candidates() {
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    let exe_name = platform::sftp_server_exe_name();
    std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path).find_map(|dir| {
            let full = dir.join(exe_name);
            full.is_file().then_some(full)
        })
    })
}

/// The "run a single command" flag for a given shell program path.
fn shell_exec_flag(shell: &str) -> &'static str {
    crate::daemon::shell::shell_flags(shell, false)
}

/// Escape a single argument according to Microsoft `CommandLineToArgvW` / CRT
/// quoting rules. Pure helper kept platform-independent so it is unit-tested on
/// all platforms.
#[cfg(any(windows, test))]
pub(crate) fn escape_win32_arg(arg: &str) -> String {
    if arg.is_empty() {
        return "\"\"".to_string();
    }
    if !arg
        .chars()
        .any(|c| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '"'))
    {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            // Double preceding backslashes and escape the quote itself.
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            out.push(ch);
            backslashes = 0;
        }
    }
    // Double any trailing backslashes so they do not escape the closing quote.
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Build a Win32 command line from `program` + `args` using `escape_win32_arg`.
#[cfg(any(windows, test))]
pub(crate) fn build_win32_command_line(program: &str, args: &[String]) -> String {
    let mut cmdline = escape_win32_arg(program);
    for arg in args {
        cmdline.push(' ');
        cmdline.push_str(&escape_win32_arg(arg));
    }
    cmdline
}

/// Build a Win32 `CREATE_UNICODE_ENVIRONMENT` UTF-16 block by merging `base`
/// environment pairs with `term` (default `"xterm-256color"`) and `overrides`,
/// deduplicating keys case-insensitively and sorting case-insensitively as
/// required by `CreateProcessW`.
#[cfg(any(windows, test))]
pub(crate) fn build_win32_env_block(
    base: impl IntoIterator<Item = (String, String)>,
    term: &str,
    overrides: &[(String, String)],
) -> Vec<u16> {
    let mut entries: Vec<(String, String)> = base.into_iter().collect();

    let upsert = |entries: &mut Vec<(String, String)>, key: &str, val: &str| {
        if let Some(existing) = entries
            .iter_mut()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
        {
            existing.1 = val.to_string();
        } else {
            entries.push((key.to_string(), val.to_string()));
        }
    };

    let term_value = if term.is_empty() {
        "xterm-256color"
    } else {
        term
    };
    upsert(&mut entries, "TERM", term_value);
    for (k, v) in overrides {
        upsert(&mut entries, k, v);
    }

    entries.sort_by(|(a, _), (b, _)| {
        a.to_ascii_uppercase()
            .encode_utf16()
            .cmp(b.to_ascii_uppercase().encode_utf16())
    });

    let mut block: Vec<u16> = Vec::new();
    for (k, v) in entries {
        block.extend(k.encode_utf16());
        block.push(b'=' as u16);
        block.extend(v.encode_utf16());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

pub struct LocalSession {
    writer: Option<SessionWriter>,
    stream: Option<SessionStream>,
}

impl LocalSession {
    pub fn new(shell: String, sftp_server_path: Option<String>, workdir: Option<PathBuf>) -> Self {
        // Control and stdin share ONE ordered channel so eof/data cannot
        // overtake the exec/subsystem start; pre-start stdin is buffered by the
        // driver up to MAX_PENDING_STDIN_BYTES.
        let (cmd_tx, cmd_rx) = mpsc::channel::<SessionCommand>(64);
        let (events_tx, stream) = session_event_channel();
        tokio::spawn(driver(shell, sftp_server_path, workdir, cmd_rx, events_tx));
        Self {
            writer: Some(SessionWriter { tx: cmd_tx }),
            stream: Some(stream),
        }
    }
}

impl TargetSession for LocalSession {
    fn split(mut self: Box<Self>) -> (SessionWriter, SessionStream) {
        (
            self.writer.take().expect("local session split twice"),
            self.stream.take().expect("local session split twice"),
        )
    }
}

async fn driver(
    shell: String,
    sftp_server_path: Option<String>,
    workdir: Option<PathBuf>,
    mut cmd_rx: mpsc::Receiver<SessionCommand>,
    events_tx: mpsc::Sender<SessionEvent>,
) {
    let mut pty: Option<(String, u32, u32)> = None;
    let mut env: Vec<(String, String)> = Vec::new();
    let mut backend: Option<RunningBackend> = None;
    let mut cmd_closed = false;
    let mut pending_stdin: VecDeque<Vec<u8>> = VecDeque::new();
    let mut pending_stdin_bytes: usize = 0;
    let mut pending_eof = false;

    loop {
        tokio::select! {
            biased;
            _ = events_tx.closed() => {
                // Consumer dropped SessionStream (disconnect/timeout/abort):
                // tear down the child and close all PTY/pipe FDs immediately.
                if let Some(running) = backend.take() {
                    shutdown_backend(running, false).await;
                }
                break;
            }
            _ = async {
                match backend.as_mut() {
                    Some(running) => {
                        let _ = (&mut running.child_done_rx).await;
                    }
                    None => std::future::pending::<()>().await,
                }
            }, if backend.is_some() => {
                // Child exited and waiter already drained readers and sent
                // ExitStatus + Eof. Release backend resources promptly.
                if let Some(running) = backend.take() {
                    shutdown_backend(running, true).await;
                }
                break;
            }
            cmd = cmd_rx.recv(), if !cmd_closed => match cmd {
                Some(SessionCommand::Pty { term, cols, rows, reply, .. }) => {
                    pty = Some((term, cols, rows));
                    let _ = reply.send(Ok(()));
                }
                Some(SessionCommand::Env { key, value, reply }) => {
                    env.push((key, value));
                    let _ = reply.send(Ok(()));
                }
                Some(SessionCommand::Exec { command, reply }) => {
                    if backend.is_some() {
                        let _ = reply.send(Err(anyhow::anyhow!("session already running")));
                        continue;
                    }
                    let argv = vec![shell.clone(), shell_exec_flag(&shell).to_string(), command];
                    start_process(
                        &pty,
                        &env,
                        &argv,
                        &workdir,
                        &events_tx,
                        &mut backend,
                        &mut pending_stdin,
                        &mut pending_stdin_bytes,
                        &mut pending_eof,
                        reply,
                    )
                    .await;
                }
                Some(SessionCommand::ExecDirect { argv, reply }) => {
                    if backend.is_some() {
                        let _ = reply.send(Err(anyhow::anyhow!("session already running")));
                        continue;
                    }
                    if argv.is_empty() {
                        let _ = reply.send(Err(anyhow::anyhow!("empty argv")));
                        continue;
                    }
                    start_process(
                        &pty,
                        &env,
                        &argv,
                        &workdir,
                        &events_tx,
                        &mut backend,
                        &mut pending_stdin,
                        &mut pending_stdin_bytes,
                        &mut pending_eof,
                        reply,
                    )
                    .await;
                }
                Some(SessionCommand::ExecShell { shell: exec_shell, flag, command, reply }) => {
                    if backend.is_some() {
                        let _ = reply.send(Err(anyhow::anyhow!("session already running")));
                        continue;
                    }
                    let argv = vec![exec_shell, flag, command];
                    start_process(
                        &pty,
                        &env,
                        &argv,
                        &workdir,
                        &events_tx,
                        &mut backend,
                        &mut pending_stdin,
                        &mut pending_stdin_bytes,
                        &mut pending_eof,
                        reply,
                    )
                    .await;
                }
                Some(SessionCommand::Shell { reply }) => {
                    if backend.is_some() {
                        let _ = reply.send(Err(anyhow::anyhow!("session already running")));
                        continue;
                    }
                    let argv = vec![shell.clone()];
                    start_process(
                        &pty,
                        &env,
                        &argv,
                        &workdir,
                        &events_tx,
                        &mut backend,
                        &mut pending_stdin,
                        &mut pending_stdin_bytes,
                        &mut pending_eof,
                        reply,
                    )
                    .await;
                }
                Some(SessionCommand::Subsystem { name, reply }) => {
                    if backend.is_some() {
                        let _ = reply.send(Err(anyhow::anyhow!("session already running")));
                        continue;
                    }
                    if name != "sftp" {
                        let _ = reply.send(Err(super::unsupported(&format!("subsystem {name}"))));
                        continue;
                    }
                    let Some(sftp) = resolve_sftp_server(sftp_server_path.clone()).await else {
                        let _ = reply.send(Err(anyhow::anyhow!("sftp-server binary not found")));
                        continue;
                    };
                    let cancel = CancellationToken::new();
                    match platform::spawn_sftp(&sftp, &events_tx, cancel.clone()).await {
                        Ok(spawned) => {
                            let running = RunningBackend::from_spawned(spawned, cancel);
                            backend = Some(running);
                            flush_pending_stdin(
                                &mut backend,
                                &mut pending_stdin,
                                &mut pending_stdin_bytes,
                                &mut pending_eof,
                            );
                            let _ = reply.send(Ok(()));
                        }
                        Err(e) => {
                            let _ = reply.send(Err(e));
                        }
                    }
                }
                Some(SessionCommand::Resize { cols, rows }) => {
                    if let Some(running) = backend.as_ref() {
                        running.control.resize(cols, rows);
                    }
                }
                Some(SessionCommand::Signal { signal }) => {
                    if let Some(running) = backend.as_ref() {
                        // On Windows ConPTY, INT is delivered in-band as ETX
                        // (0x03) over the ConPTY input pipe rather than via
                        // GenerateConsoleCtrlEvent(0) (which targets xhod's
                        // own console).
                        #[cfg(windows)]
                        if running.is_pty && signal.eq_ignore_ascii_case("INT") {
                            if let Some(tx) = running.send_stdin_nonblocking_or_queue() {
                                let _ = tx.try_send(StdinOp::Data(vec![0x03]));
                            }
                            continue;
                        }
                        let _ = running.is_pty;
                        running.control.signal(&signal);
                    }
                }
                Some(SessionCommand::Eof) => {
                    if let Some(running) = backend.as_mut() {
                        if let Some(tx) = running.stdin_tx.take() {
                            // Best-effort enqueue EOF before closing the writer
                            // channel; if full, dropping `tx` still signals EOF.
                            let _ = tx.try_send(StdinOp::Eof);
                        }
                    } else {
                        pending_eof = true;
                    }
                }
                Some(SessionCommand::Data { bytes }) => {
                    if let Some(running) = backend.as_ref() {
                        if let Some(tx) = running.send_stdin_nonblocking_or_queue() {
                            // Never block the control loop indefinitely on a
                            // stalled PTY/pipe write: select against cancel /
                            // consumer drop while delivering backpressure.
                            tokio::select! {
                                biased;
                                _ = events_tx.closed() => {
                                    if let Some(running) = backend.take() {
                                        shutdown_backend(running, false).await;
                                    }
                                    break;
                                }
                                _ = tx.send(StdinOp::Data(bytes)) => {}
                            }
                        }
                    } else if pending_stdin_bytes.saturating_add(bytes.len()) <= MAX_PENDING_STDIN_BYTES {
                        pending_stdin_bytes += bytes.len();
                        pending_stdin.push_back(bytes);
                    }
                }
                None => {
                    cmd_closed = true;
                    if let Some(running) = backend.as_mut() {
                        // Writer side closed (e.g. non-interactive exec dropped
                        // SessionWriter after sending Eof). Close stdin but keep
                        // running until child exits or SessionStream is dropped.
                        if let Some(tx) = running.stdin_tx.take() {
                            let _ = tx.try_send(StdinOp::Eof);
                        }
                    } else {
                        // Nothing was ever started; exit cleanly.
                        break;
                    }
                }
            },
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn start_process(
    pty: &Option<(String, u32, u32)>,
    env: &[(String, String)],
    argv: &[String],
    workdir: &Option<PathBuf>,
    events_tx: &mpsc::Sender<SessionEvent>,
    backend: &mut Option<RunningBackend>,
    pending_stdin: &mut VecDeque<Vec<u8>>,
    pending_stdin_bytes: &mut usize,
    pending_eof: &mut bool,
    reply: oneshot::Sender<Result<()>>,
) {
    let cancel = CancellationToken::new();
    match platform::spawn(pty, env, argv, workdir.as_ref(), events_tx, cancel.clone()).await {
        Ok(spawned) => {
            let running = RunningBackend::from_spawned(spawned, cancel);
            *backend = Some(running);
            flush_pending_stdin(backend, pending_stdin, pending_stdin_bytes, pending_eof);
            let _ = reply.send(Ok(()));
        }
        Err(e) => {
            let _ = reply.send(Err(e));
        }
    }
}

fn flush_pending_stdin(
    backend: &mut Option<RunningBackend>,
    pending: &mut VecDeque<Vec<u8>>,
    pending_bytes: &mut usize,
    pending_eof: &mut bool,
) {
    let Some(running) = backend.as_mut() else {
        return;
    };
    let Some(tx) = running.stdin_tx.clone() else {
        pending.clear();
        *pending_bytes = 0;
        *pending_eof = false;
        return;
    };
    let queued: Vec<Vec<u8>> = pending.drain(..).collect();
    *pending_bytes = 0;
    let send_eof = *pending_eof;
    *pending_eof = false;
    if send_eof {
        running.stdin_tx.take();
    }
    if queued.is_empty() && !send_eof {
        return;
    }
    running.tasks.spawn(async move {
        for bytes in queued {
            if tx.send(StdinOp::Data(bytes)).await.is_err() {
                return;
            }
        }
        if send_eof {
            let _ = tx.send(StdinOp::Eof).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn split_exec_streams_output_and_exit_code() {
        let sess: Box<dyn TargetSession> =
            Box::new(LocalSession::new("/bin/sh".to_string(), None, None));
        let (writer, mut stream) = sess.split();
        writer
            .exec("printf hello; echo err 1>&2; exit 7")
            .await
            .unwrap();

        let mut stdout = Vec::new();
        let mut code = None;
        while let Some(ev) = stream.next().await {
            match ev {
                SessionEvent::Stdout(d) => stdout.extend_from_slice(&d),
                SessionEvent::Stderr(_) => {}
                SessionEvent::ExitStatus(c) => {
                    code = Some(c);
                }
                SessionEvent::ExitSignal(_) | SessionEvent::HostKeyRejected { .. } => break,
                SessionEvent::Eof => {
                    if code.is_some() {
                        break;
                    }
                }
            }
        }
        assert_eq!(stdout, b"hello");
        assert_eq!(code, Some(7));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn split_carries_stdin_through_writer() {
        let sess: Box<dyn TargetSession> =
            Box::new(LocalSession::new("/bin/sh".to_string(), None, None));
        let (writer, mut stream) = sess.split();
        writer.exec("cat").await.unwrap();
        writer.write_stdin(b"ping").await.unwrap();
        writer.eof().await.unwrap();

        let mut stdout = Vec::new();
        while let Some(ev) = stream.next().await {
            match ev {
                SessionEvent::Stdout(d) => stdout.extend_from_slice(&d),
                SessionEvent::ExitStatus(_) | SessionEvent::Eof => break,
                _ => {}
            }
        }
        assert_eq!(stdout, b"ping");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exec_runs_in_configured_workdir() {
        let dir = std::env::temp_dir().join(format!(
            "xho-local-workdir-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sess: Box<dyn TargetSession> = Box::new(LocalSession::new(
            "/bin/sh".to_string(),
            None,
            Some(dir.clone()),
        ));
        let (writer, mut stream) = sess.split();
        writer.exec("pwd -P").await.unwrap();

        let mut stdout = Vec::new();
        while let Some(ev) = stream.next().await {
            match ev {
                SessionEvent::Stdout(d) => stdout.extend_from_slice(&d),
                SessionEvent::ExitStatus(_) | SessionEvent::Eof => break,
                _ => {}
            }
        }
        let expected = std::fs::canonicalize(&dir).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            String::from_utf8_lossy(&stdout).trim(),
            expected.to_str().unwrap()
        );
    }

    /// Regression: dropping SessionWriter immediately after `eof()` (as
    /// `drive_exec` does when stdin is disabled) must NOT kill a running child.
    #[cfg(unix)]
    #[tokio::test]
    async fn dropping_writer_does_not_kill_running_command() {
        let sess: Box<dyn TargetSession> =
            Box::new(LocalSession::new("/bin/sh".to_string(), None, None));
        let (writer, mut stream) = sess.split();
        writer
            .exec("sleep 0.15; printf survived; exit 3")
            .await
            .unwrap();
        writer.eof().await.unwrap();
        drop(writer);

        let mut stdout = Vec::new();
        let mut code = None;
        while let Some(ev) = stream.next().await {
            match ev {
                SessionEvent::Stdout(d) => stdout.extend_from_slice(&d),
                SessionEvent::ExitStatus(c) => code = Some(c),
                SessionEvent::Eof if code.is_some() => break,
                _ => {}
            }
        }
        assert_eq!(stdout, b"survived");
        assert_eq!(code, Some(3));
    }

    /// Regression for the macOS incident: dropping an interactive PTY session
    /// (including a shell that ignores SIGTERM) must leak ZERO `/dev/ptmx` FDs
    /// and leave ZERO orphan shell processes behind.
    #[cfg(unix)]
    #[tokio::test]
    async fn dropping_pty_session_leaks_no_ptmx_or_orphan_shell() {
        /// Count open `/dev/ptmx` FDs in this process so sibling unit tests
        /// running in parallel (opening temp files/sockets) cannot cause false
        /// FD-leak positives.
        fn count_open_ptmx_fds() -> usize {
            #[cfg(target_os = "linux")]
            {
                let Ok(entries) = std::fs::read_dir("/proc/self/fd") else {
                    return 0;
                };
                entries
                    .flatten()
                    .filter(|entry| {
                        std::fs::read_link(entry.path())
                            .map(|target| target.to_string_lossy().ends_with("/ptmx"))
                            .unwrap_or(false)
                    })
                    .count()
            }
            #[cfg(target_os = "macos")]
            {
                let Ok(entries) = std::fs::read_dir("/dev/fd") else {
                    return 0;
                };
                entries
                    .flatten()
                    .filter(|entry| {
                        let Ok(fd) = entry.file_name().to_string_lossy().parse::<libc::c_int>()
                        else {
                            return false;
                        };
                        let mut buf = [0u8; libc::PATH_MAX as usize];
                        let rc = unsafe { libc::fcntl(fd, libc::F_GETPATH, buf.as_mut_ptr()) };
                        if rc != 0 {
                            return false;
                        }
                        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
                        std::str::from_utf8(&buf[..end])
                            .map(|s| s.ends_with("/ptmx"))
                            .unwrap_or(false)
                    })
                    .count()
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            {
                for dir in ["/dev/fd", "/proc/self/fd"] {
                    if let Ok(entries) = std::fs::read_dir(dir) {
                        return entries.count();
                    }
                }
                0
            }
        }

        // Warm up once to avoid one-time runtime/libc FD allocations skewing
        // the baseline.
        {
            let sess: Box<dyn TargetSession> =
                Box::new(LocalSession::new("/bin/sh".to_string(), None, None));
            let (writer, mut stream) = sess.split();
            writer
                .request_pty("xterm-256color", 80, 24, &[])
                .await
                .unwrap();
            writer.exec("true").await.unwrap();
            while stream.next().await.is_some() {}
            drop(writer);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let baseline_ptmx = count_open_ptmx_fds();
        let pid_file = std::env::temp_dir().join(format!(
            "xho-ptmx-leak-test-{}.pid",
            uuid::Uuid::new_v4().simple()
        ));

        {
            let sess: Box<dyn TargetSession> =
                Box::new(LocalSession::new("/bin/sh".to_string(), None, None));
            let (writer, mut stream) = sess.split();
            writer
                .request_pty("xterm-256color", 80, 24, &[])
                .await
                .unwrap();
            // Simulate an interactive shell that traps/ignores SIGTERM and
            // blocks idle waiting for input.
            let cmd = format!(
                "trap '' TERM; echo $$ > '{}'; echo READY; exec sleep 60",
                pid_file.display()
            );
            writer.exec(&cmd).await.unwrap();

            // Wait until the child has printed READY so we know it is running
            // with SIGTERM ignored.
            let mut seen = String::new();
            let ready = tokio::time::timeout(Duration::from_secs(5), async {
                while let Some(ev) = stream.next().await {
                    if let SessionEvent::Stdout(d) = ev {
                        seen.push_str(&String::from_utf8_lossy(&d));
                        if seen.contains("READY") {
                            break;
                        }
                    }
                }
            })
            .await;
            assert!(ready.is_ok(), "timed out waiting for PTY child READY");
            // Drop both writer and stream abruptly (client disconnect).
        }

        // Wait for driver's SIGHUP/SIGTERM/SIGKILL cleanup & reaping to finish.
        tokio::time::sleep(Duration::from_millis(450)).await;

        let child_pid: i32 = std::fs::read_to_string(&pid_file)
            .expect("pid file written by child")
            .trim()
            .parse()
            .expect("valid pid");
        let _ = std::fs::remove_file(&pid_file);

        // Child process must no longer be alive.
        let alive = unsafe { libc::kill(child_pid as libc::pid_t, 0) } == 0;
        assert!(
            !alive,
            "orphan PTY child pid {child_pid} survived session drop"
        );

        let after_ptmx = count_open_ptmx_fds();
        assert!(
            after_ptmx <= baseline_ptmx,
            "PTY master FD leak detected after session drop: baseline={baseline_ptmx}, after={after_ptmx}"
        );
    }

    #[test]
    fn win32_arg_escaping_handles_spaces_quotes_and_backslashes() {
        assert_eq!(escape_win32_arg(""), "\"\"");
        assert_eq!(escape_win32_arg("plain"), "plain");
        assert_eq!(escape_win32_arg("hello world"), "\"hello world\"");
        assert_eq!(
            escape_win32_arg(r"C:\Program Files\"),
            r#""C:\Program Files\\""#
        );
        assert_eq!(escape_win32_arg(r#"a"b"#), r#""a\"b""#);
        assert_eq!(escape_win32_arg(r#"a\"b"#), r#""a\\\"b""#);
        assert_eq!(
            build_win32_command_line("cmd.exe", &["/c".into(), "echo hi".into()]),
            "cmd.exe /c \"echo hi\""
        );
    }

    #[test]
    fn win32_env_block_inherits_merges_and_sorts_case_insensitively() {
        let base = vec![
            ("SystemRoot".to_string(), r"C:\Windows".to_string()),
            ("Path".to_string(), r"C:\Windows\System32".to_string()),
            ("TERM".to_string(), "dumb".to_string()),
        ];
        let overrides = vec![("foo".to_string(), "bar".to_string())];
        let block = build_win32_env_block(base, "xterm-256color", &overrides);
        let decoded = String::from_utf16(&block).unwrap();
        let vars: Vec<&str> = decoded.split('\0').filter(|s| !s.is_empty()).collect();
        assert_eq!(
            vars,
            vec![
                "foo=bar",
                r"Path=C:\Windows\System32",
                r"SystemRoot=C:\Windows",
                "TERM=xterm-256color",
            ]
        );
        assert!(block.ends_with(&[0, 0]));
    }
}

#[cfg(test)]
mod deadlock_tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn stdin_backpressure_does_not_stall_output() {
        let (event_tx, mut event_rx) = tokio::sync::mpsc::channel(128);
        let (stdin_tx, stdin_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);

        let flood = tokio::spawn(async move {
            let stdin_tx = stdin_tx;
            for _ in 0..64 {
                if stdin_tx.send(vec![b'x'; 65536]).await.is_err() {
                    break;
                }
            }
        });

        let sess: Box<dyn TargetSession> =
            Box::new(LocalSession::new("/bin/sh".to_string(), None, None));
        let handle = tokio::spawn(super::super::drive_exec(
            sess,
            crate::daemon::shell::SessionExecSpec::Command(
                "echo alive-during-flood; exit 9".to_string(),
            ),
            false,
            0,
            0,
            event_tx,
            Some(stdin_rx),
        ));

        let mut saw_alive = false;
        let deadline = tokio::time::timeout(Duration::from_secs(20), async {
            while let Some(ev) = event_rx.recv().await {
                match ev {
                    crate::protocol::ServerEvent::Stdout { data } => {
                        if String::from_utf8_lossy(&data).contains("alive-during-flood") {
                            saw_alive = true;
                        }
                    }
                    crate::protocol::ServerEvent::ExitStatus { .. } => break,
                    _ => {}
                }
            }
        })
        .await;
        assert!(deadline.is_ok(), "session froze under stdin backpressure");
        assert!(saw_alive, "output never arrived while stdin was saturated");
        let code = tokio::time::timeout(Duration::from_secs(20), handle)
            .await
            .expect("drive_exec never finished")
            .unwrap()
            .unwrap();
        assert_eq!(code, 9);
        let _ = flood.await;
    }

    #[test]
    fn shell_exec_flag_matches_shell_name() {
        assert_eq!(shell_exec_flag("/bin/sh"), "-c");
        assert_eq!(shell_exec_flag("/usr/bin/bash"), "-c");
        assert_eq!(shell_exec_flag("bash"), "-c");
        assert_eq!(shell_exec_flag("zsh"), "-c");
        assert_eq!(shell_exec_flag(r"C:\Windows\System32\cmd.exe"), "/c");
        assert_eq!(shell_exec_flag("cmd.exe"), "/c");
        assert_eq!(shell_exec_flag("powershell"), "-Command");
        assert_eq!(shell_exec_flag("powershell.exe"), "-Command");
        assert_eq!(shell_exec_flag("CMD.EXE"), "/c");
    }
}
