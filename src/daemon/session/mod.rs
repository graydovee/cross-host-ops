// Unified session abstraction.
//
// `TargetSession` is THE single low-level abstraction every operation goes
// through — CLI `xho exec`/`xho cp`, the transparent SSH proxy
// (`ssh node@xhod`), and the multi-hop `OpenSession` tunnel all drive a
// `TargetSession`. It models SSH "session channel" semantics so exec, shell,
// pty, the sftp subsystem, and raw data streaming are all expressible through
// one contract.
//
// There is one implementation per *transport* (not per *feature*):
//   - `DirectSshSession`  — raw russh client channel to a direct SSH target.
//   - `LocalSession`      — local process on a PTY (+ in-process sftp server).
//   - `TunneledSession`   — drives an `OpenSession` RPC over the control plane.
//
// Third-party gateways (e.g. jumpserver) implement the trait but return
// `Unsupported` errors for methods they cannot realize.

pub mod b64;
pub mod direct;
pub mod jumpserver;
pub mod local;
pub mod sftp_copy;
pub mod shell_copy;
pub mod tunnel;

use anyhow::Result;
use russh::Pty;
use tokio::sync::{mpsc, oneshot};

/// An event produced by a backend session, polled via [`SessionStream::next`].
#[derive(Debug)]
pub enum SessionEvent {
    /// Bytes written to stdout by the remote program.
    Stdout(Vec<u8>),
    /// Bytes written to stderr by the remote program.
    Stderr(Vec<u8>),
    /// The remote program exited with this status code.
    ExitStatus(i32),
    /// The remote program was terminated by a signal (named).
    ExitSignal(String),
    /// The peer signaled end-of-file on the channel.
    Eof,
    /// The operation was refused on host-key grounds; the message carries the
    /// daemon-side `[host key]` text.
    HostKeyRejected { message: String },
}

/// A request sent to a session's write half. "Start" operations (pty, env,
/// exec, shell, subsystem) carry a oneshot reply so callers can observe
/// transport failures; data/resize/signal/eof are fire-and-forget.
pub(crate) enum SessionCommand {
    Pty {
        term: String,
        cols: u32,
        rows: u32,
        modes: Vec<(Pty, u32)>,
        reply: oneshot::Sender<Result<()>>,
    },
    Env {
        key: String,
        value: String,
        reply: oneshot::Sender<Result<()>>,
    },
    Exec {
        command: String,
        reply: oneshot::Sender<Result<()>>,
    },
    ExecDirect {
        argv: Vec<String>,
        reply: oneshot::Sender<Result<()>>,
    },
    ExecShell {
        shell: String,
        flag: String,
        command: String,
        reply: oneshot::Sender<Result<()>>,
    },
    Shell {
        reply: oneshot::Sender<Result<()>>,
    },
    Subsystem {
        name: String,
        reply: oneshot::Sender<Result<()>>,
    },
    Resize {
        cols: u32,
        rows: u32,
    },
    Signal {
        signal: String,
    },
    Data {
        bytes: Vec<u8>,
    },
    Eof,
}

/// The write half of a session: sends requests (start, stdin, resize, signal)
/// without owning the event stream, so the two halves can live in separate
/// tasks. Backpressure applies only to this half.
pub struct SessionWriter {
    pub(crate) tx: mpsc::Sender<SessionCommand>,
}

/// Cloning is safe and preserves FIFO ordering: all clones share one
/// command channel, so concurrent holders (e.g. separate stdin/resize tasks)
/// cannot reorder relative to a previously established sequence.
impl Clone for SessionWriter {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
        }
    }
}

impl SessionWriter {
    fn check(send: Result<(), mpsc::error::SendError<SessionCommand>>) -> Result<()> {
        send.map_err(|_| anyhow!("session closed"))
    }

    async fn request(
        &self,
        build: impl FnOnce(oneshot::Sender<Result<()>>) -> SessionCommand,
    ) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        Self::check(self.tx.send(build(reply_tx)).await)?;
        reply_rx
            .await
            .unwrap_or_else(|_| Err(anyhow!("session closed")))
    }

    pub(crate) async fn request_pty(
        &self,
        term: &str,
        cols: u32,
        rows: u32,
        modes: &[(Pty, u32)],
    ) -> Result<()> {
        self.request(|reply| SessionCommand::Pty {
            term: term.to_string(),
            cols,
            rows,
            modes: modes.to_vec(),
            reply,
        })
        .await
    }

    pub(crate) async fn set_env(&self, key: &str, value: &str) -> Result<()> {
        self.request(|reply| SessionCommand::Env {
            key: key.to_string(),
            value: value.to_string(),
            reply,
        })
        .await
    }

    pub async fn exec(&self, command: &str) -> Result<()> {
        self.request(|reply| SessionCommand::Exec {
            command: command.to_string(),
            reply,
        })
        .await
    }

    pub async fn exec_spec(&self, spec: &crate::daemon::shell::SessionExecSpec) -> Result<()> {
        match spec {
            crate::daemon::shell::SessionExecSpec::Command(cmd) => self.exec(cmd).await,
            crate::daemon::shell::SessionExecSpec::DirectArgv(argv) => {
                self.request(|reply| SessionCommand::ExecDirect {
                    argv: argv.clone(),
                    reply,
                })
                .await
            }
            crate::daemon::shell::SessionExecSpec::ShellArgv {
                shell,
                flag,
                command,
            } => {
                self.request(|reply| SessionCommand::ExecShell {
                    shell: shell.clone(),
                    flag: flag.clone(),
                    command: command.clone(),
                    reply,
                })
                .await
            }
        }
    }

    pub(crate) async fn shell(&self) -> Result<()> {
        self.request(|reply| SessionCommand::Shell { reply }).await
    }

    pub(crate) async fn subsystem(&self, name: &str) -> Result<()> {
        self.request(|reply| SessionCommand::Subsystem {
            name: name.to_string(),
            reply,
        })
        .await
    }

    pub(crate) async fn window_change(&self, cols: u32, rows: u32) -> Result<()> {
        Self::check(self.tx.send(SessionCommand::Resize { cols, rows }).await)
    }

    pub(crate) async fn signal(&self, signal: &str) -> Result<()> {
        Self::check(
            self.tx
                .send(SessionCommand::Signal {
                    signal: signal.to_string(),
                })
                .await,
        )
    }

    pub async fn write_stdin(&self, data: &[u8]) -> Result<()> {
        Self::check(
            self.tx
                .send(SessionCommand::Data {
                    bytes: data.to_vec(),
                })
                .await,
        )
    }

    pub async fn eof(&self) -> Result<()> {
        Self::check(self.tx.send(SessionCommand::Eof).await)
    }
}

/// Bounded capacity for [`SessionStream`] event channels, enforcing
/// end-to-end backpressure from slow consumers back to the transport.
pub(crate) const SESSION_EVENT_CHANNEL_CAPACITY: usize = 128;

/// Construct a bounded event sender paired with a [`SessionStream`].
pub(crate) fn session_event_channel() -> (mpsc::Sender<SessionEvent>, SessionStream) {
    let (tx, rx) = mpsc::channel::<SessionEvent>(SESSION_EVENT_CHANNEL_CAPACITY);
    (tx, SessionStream { rx })
}

/// The read half of a session: yields events until the session ends.
pub struct SessionStream {
    pub(crate) rx: mpsc::Receiver<SessionEvent>,
}

impl SessionStream {
    pub async fn next(&mut self) -> Option<SessionEvent> {
        self.rx.recv().await
    }
}

/// The unified session-channel contract.
///
/// Consuming a session via [`TargetSession::split`] separates the request
/// (write) half from the event (read) half so streaming callers run each
/// direction in its own task — a send that parks on flow control in one
/// direction never freezes the other.
pub trait TargetSession: Send {
    /// Consume the session and split it into independent halves.
    fn split(self: Box<Self>) -> (SessionWriter, SessionStream);
}

/// Build an "unsupported" error for a transport that cannot realize an
/// operation. Carries the canonical `[unsupported]` prefix so downstream error
/// classifiers map it cleanly to `ErrorKind::Unsupported`.
pub fn unsupported(what: &str) -> anyhow::Error {
    anyhow::anyhow!("[unsupported] unsupported operation for this transport: {what}")
}

use anyhow::anyhow;

use tokio::task::AbortHandle;

use crate::protocol::ServerEvent;
use crate::types::CopySpec;

use super::DaemonState;
use super::gateway::{Capabilities, Route};

/// Handle for driving an interactive session: stdin/resize in, stdout out, plus
/// an exit-code oneshot and abort handles for the bridging tasks.
pub struct InteractiveHandle {
    pub stdin_tx: mpsc::Sender<Vec<u8>>,
    pub resize_tx: mpsc::Sender<(u32, u32)>,
    pub stdout_rx: mpsc::Receiver<Vec<u8>>,
    pub exit_rx: oneshot::Receiver<i32>,
    pub abort_handles: Vec<AbortHandle>,
}

impl Drop for InteractiveHandle {
    fn drop(&mut self) {
        for handle in &self.abort_handles {
            handle.abort();
        }
    }
}

/// RAII guard that aborts a spawned task if the owning future is dropped or
/// cancelled before completion.
struct AbortOnDrop(Option<AbortHandle>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// Convert a typed [`super::gateway::GatewayError`] into an `anyhow::Error`
/// that preserves both the formatted user message (`Display`) and the original
/// typed `GatewayError` in its error chain for structured downcasting.
fn wrap_gateway_error(error: super::gateway::GatewayError) -> anyhow::Error {
    let message = error.user_message();
    anyhow::Error::new(error).context(message)
}

/// Resolve a route's gateway and confirm it advertises `needed`. Every consumer
/// gates generically on the capability flag — there is no per-kind branching.
async fn gateway_with_capability(
    state: &DaemonState,
    route: &Route,
    needed: Capabilities,
) -> Result<std::sync::Arc<dyn super::gateway::Gateway>> {
    let gateway = state
        .find_gateway_any(&route.gateway_name)
        .await
        .ok_or_else(|| {
            wrap_gateway_error(super::gateway::GatewayError::resolution(anyhow!(
                "gateway '{}' not found",
                route.gateway_name
            )))
        })?;
    if !gateway.capabilities().contains(needed) {
        return Err(wrap_gateway_error(
            super::gateway::GatewayError::unsupported(anyhow!(
                "gateway '{}' ({}) does not support this operation",
                gateway.name(),
                gateway.kind()
            )),
        ));
    }
    Ok(gateway)
}

/// Run a copy (`xho cp`) over the gateway. Each gateway decides its own copy
/// strategy: the default uses the sftp subsystem; jumpserver overrides with
/// shell-based copy (base64 over the navigated PTY). Gateways that do not
/// advertise [`Capabilities::COPY`] return a clear `unsupported` error.
pub async fn copy_via_session(state: &DaemonState, route: &Route, spec: CopySpec) -> Result<()> {
    let gateway = gateway_with_capability(state, route, Capabilities::COPY).await?;
    gateway
        .copy(&route.end_target, spec)
        .await
        .map_err(wrap_gateway_error)
}

/// Validate CLI resume hints against remote partial-upload state; returns
/// entries with effective offsets (0 = fresh). Used by the daemon's copy
/// handler to build the `resume_ack` the CLI waits for before streaming
/// upload frames. Requires [`Capabilities::COPY`].
pub async fn probe_upload_resume(
    state: &DaemonState,
    route: &Route,
    spec: &mut CopySpec,
) -> Result<Vec<crate::types::ResumeEntry>> {
    let gateway = gateway_with_capability(state, route, Capabilities::COPY).await?;
    gateway
        .probe_upload_resume(&route.end_target, spec)
        .await
        .map_err(wrap_gateway_error)
}

/// Open a bare [`TargetSession`] to a target. This is the single entry point the
/// transparent proxy and the `OpenSession` tunnel use; dispatch lives entirely
/// inside the gateway's `open_session`. Requires [`Capabilities::PROXY`].
pub async fn open_target_session(
    state: &DaemonState,
    route: &Route,
) -> Result<Box<dyn TargetSession>> {
    let gateway = gateway_with_capability(state, route, Capabilities::PROXY).await?;
    gateway
        .open_session(&route.end_target)
        .await
        .map_err(wrap_gateway_error)
}

/// Open a `TargetSession` for the CLI exec path plus the command string to run.
/// Command construction is kind-aware inside each gateway's `open_exec_session`.
/// Requires [`Capabilities::EXEC`].
#[allow(clippy::too_many_arguments)]
pub async fn open_exec_session(
    state: &DaemonState,
    route: &Route,
    argv: &[String],
    cli_shell: &str,
    no_shell: bool,
    shell_command: bool,
    allocate_pty: bool,
) -> Result<(
    Box<dyn TargetSession>,
    crate::daemon::shell::SessionExecSpec,
)> {
    let gateway = gateway_with_capability(state, route, Capabilities::EXEC).await?;
    gateway
        .open_exec_session(
            &route.end_target,
            argv,
            cli_shell,
            no_shell,
            shell_command,
            allocate_pty,
        )
        .await
        .map_err(wrap_gateway_error)
}

/// Drive a `TargetSession` for a non-interactive exec: optional PTY, exec,
/// then pump events to `sender` and forward stdin until exit. Returns the exit
/// code. Reused by the Execute RPC handler (replacing the old gateway.exec).
pub async fn drive_exec(
    sess: Box<dyn TargetSession>,
    spec: crate::daemon::shell::SessionExecSpec,
    tty: bool,
    cols: u32,
    rows: u32,
    sender: tokio::sync::mpsc::Sender<ServerEvent>,
    mut stdin_rx: Option<tokio::sync::mpsc::Receiver<Vec<u8>>>,
) -> Result<i32> {
    let (writer, mut stream) = sess.split();
    if tty {
        let pty_cols = if cols > 0 { cols } else { 80 };
        let pty_rows = if rows > 0 { rows } else { 24 };
        let _ = writer
            .request_pty("xterm-256color", pty_cols, pty_rows, &[])
            .await;
    }
    writer.exec_spec(&spec).await?;
    // Stdin forwarding runs as its own task: a parked `write_stdin` (remote
    // stopped reading stdin) must not stop event consumption below, or the
    // remote can never drain its output and resume. Wrapped in `AbortOnDrop` so
    // cancelling/aborting `drive_exec` never leaves the stdin task detached.
    let _stdin_guard = if let Some(mut stdin_rx) = stdin_rx.take() {
        let task = tokio::spawn(async move {
            while let Some(d) = stdin_rx.recv().await {
                if writer.write_stdin(&d).await.is_err() {
                    return;
                }
            }
            let _ = writer.eof().await;
        });
        AbortOnDrop(Some(task.abort_handle()))
    } else {
        // No stdin channel — signal EOF immediately so the session's spawned
        // exec task knows not to wait for stdin data.
        let _ = writer.eof().await;
        drop(writer);
        AbortOnDrop(None)
    };
    // Buffer ExitStatus/ExitSignal until EOF or stream close so trailing
    // stdout/stderr delivered after exit-status (common on Win32-OpenSSH
    // ConPTY) is never truncated.
    let mut pending_exit: Option<i32> = None;
    let mut saw_eof = false;
    while let Some(ev) = stream.next().await {
        match ev {
            SessionEvent::Stdout(d) => {
                if sender.send(ServerEvent::Stdout { data: d }).await.is_err() {
                    break;
                }
            }
            SessionEvent::Stderr(d) => {
                if sender.send(ServerEvent::Stderr { data: d }).await.is_err() {
                    break;
                }
            }
            SessionEvent::ExitStatus(c) => {
                pending_exit = Some(c);
                if saw_eof {
                    break;
                }
            }
            SessionEvent::ExitSignal(s) => {
                let _ = sender
                    .send(ServerEvent::Stderr {
                        data: format!("killed by signal {s}\n").into_bytes(),
                    })
                    .await;
                pending_exit = Some(255);
                if saw_eof {
                    break;
                }
            }
            // EOF only closes the output side. SSH may deliver exit-status
            // after EOF, or trailing data after exit-status before EOF.
            SessionEvent::Eof => {
                saw_eof = true;
                if pending_exit.is_some() {
                    break;
                }
            }
            SessionEvent::HostKeyRejected { message } => {
                return Err(anyhow!(message));
            }
        }
    }
    Ok(pending_exit.unwrap_or(255))
}

/// Drive a `TargetSession` for an interactive (`xho exec -it`) session: request
/// a PTY, start the command (or a login shell when `exec_command` is `None`),
/// then bridge stdin/stdout/resize/exit into a [`InteractiveHandle`] that the
/// Execute RPC handler drives exactly as it did for the legacy gateway path.
pub async fn drive_interactive(
    sess: Box<dyn TargetSession>,
    exec_command: Option<crate::daemon::shell::SessionExecSpec>,
    cols: u32,
    rows: u32,
) -> Result<InteractiveHandle> {
    use tokio::sync::{mpsc, oneshot};

    let (writer, mut stream) = sess.split();
    writer
        .request_pty("xterm-256color", cols, rows, &[])
        .await?;
    match exec_command {
        Some(spec) => writer.exec_spec(&spec).await?,
        None => writer.shell().await?,
    }

    let (stdin_tx, mut stdin_rx) = mpsc::channel::<Vec<u8>>(32);
    let (resize_tx, mut resize_rx) = mpsc::channel::<(u32, u32)>(8);
    let (stdout_tx, stdout_rx) = mpsc::channel::<Vec<u8>>(SESSION_EVENT_CHANNEL_CAPACITY);
    let (exit_tx, exit_rx) = oneshot::channel::<i32>();

    // Input forwarding (stdin + resize) runs as its own task so a parked
    // `write_stdin` cannot stall the output pump — the same directional
    // independence the transport drivers guarantee.
    let writer2 = writer.clone();
    let input_task = tokio::spawn(async move {
        let mut resize_open = true;
        loop {
            tokio::select! {
                stdin = stdin_rx.recv() => match stdin {
                    Some(d) => { if writer.write_stdin(&d).await.is_err() { break; } }
                    None => { let _ = writer.eof().await; break; }
                },
                resize = resize_rx.recv(), if resize_open => match resize {
                    Some((c, r)) => { let _ = writer.window_change(c, r).await; }
                    None => { resize_open = false; }
                },
            }
        }
    });
    let task = tokio::spawn(async move {
        let _ = writer2;
        let mut pending_exit: Option<i32> = None;
        let mut saw_eof = false;
        while let Some(ev) = stream.next().await {
            match ev {
                SessionEvent::Stdout(d) => {
                    if stdout_tx.send(d).await.is_err() {
                        break;
                    }
                }
                SessionEvent::Stderr(d) => {
                    if stdout_tx.send(d).await.is_err() {
                        break;
                    }
                }
                SessionEvent::ExitStatus(c) => {
                    pending_exit = Some(c);
                    if saw_eof {
                        break;
                    }
                }
                SessionEvent::ExitSignal(_) => {
                    pending_exit = Some(255);
                    if saw_eof {
                        break;
                    }
                }
                SessionEvent::Eof => {
                    saw_eof = true;
                    if pending_exit.is_some() {
                        break;
                    }
                }
                SessionEvent::HostKeyRejected { message } => {
                    let _ = stdout_tx.send(format!("{message}\n").into_bytes()).await;
                    let _ = exit_tx.send(255);
                    return;
                }
            }
        }
        let _ = exit_tx.send(pending_exit.unwrap_or(255));
    });
    let input_abort = input_task.abort_handle();
    Ok(InteractiveHandle {
        stdin_tx,
        resize_tx,
        stdout_rx,
        exit_rx,
        abort_handles: vec![task.abort_handle(), input_abort],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    struct ScriptedSession {
        events: Vec<SessionEvent>,
    }

    impl TargetSession for ScriptedSession {
        fn split(self: Box<Self>) -> (SessionWriter, SessionStream) {
            let (cmd_tx, mut cmd_rx) = mpsc::channel::<SessionCommand>(16);
            let (ev_tx, stream) = session_event_channel();
            let events = self.events;
            tokio::spawn(async move {
                while let Some(cmd) = cmd_rx.recv().await {
                    match cmd {
                        SessionCommand::Pty { reply, .. }
                        | SessionCommand::Env { reply, .. }
                        | SessionCommand::Exec { reply, .. }
                        | SessionCommand::ExecDirect { reply, .. }
                        | SessionCommand::ExecShell { reply, .. }
                        | SessionCommand::Shell { reply, .. }
                        | SessionCommand::Subsystem { reply, .. } => {
                            let _ = reply.send(Ok(()));
                            break;
                        }
                        _ => {}
                    }
                }
                for ev in events {
                    if ev_tx.send(ev).await.is_err() {
                        break;
                    }
                }
            });
            (SessionWriter { tx: cmd_tx }, stream)
        }
    }

    /// Regression for Win32-OpenSSH ConPTY: trailing stdout delivered after
    /// `ExitStatus` and before `Eof` must not be truncated.
    #[tokio::test]
    async fn drive_exec_drains_trailing_output_after_exit_status_before_eof() {
        let sess: Box<dyn TargetSession> = Box::new(ScriptedSession {
            events: vec![
                SessionEvent::Stdout(b"head-".to_vec()),
                SessionEvent::ExitStatus(42),
                SessionEvent::Stdout(b"tail".to_vec()),
                SessionEvent::Eof,
            ],
        });
        let (tx, mut rx) = mpsc::channel(128);
        let code = drive_exec(
            sess,
            crate::daemon::shell::SessionExecSpec::Command("echo".to_string()),
            false,
            0,
            0,
            tx,
            None,
        )
        .await
        .unwrap();
        assert_eq!(code, 42);
        let mut out = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            if let ServerEvent::Stdout { data } = ev {
                out.extend_from_slice(&data);
            }
        }
        assert_eq!(out, b"head-tail");
    }

    /// Standard RFC 4254 order: `Eof` arrives before `ExitStatus`.
    #[tokio::test]
    async fn drive_exec_handles_eof_before_exit_status() {
        let sess: Box<dyn TargetSession> = Box::new(ScriptedSession {
            events: vec![
                SessionEvent::Stdout(b"ok".to_vec()),
                SessionEvent::Eof,
                SessionEvent::ExitStatus(0),
            ],
        });
        let (tx, mut rx) = mpsc::channel(128);
        let code = drive_exec(
            sess,
            crate::daemon::shell::SessionExecSpec::Command("echo".to_string()),
            false,
            0,
            0,
            tx,
            None,
        )
        .await
        .unwrap();
        assert_eq!(code, 0);
        let mut out = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            if let ServerEvent::Stdout { data } = ev {
                out.extend_from_slice(&data);
            }
        }
        assert_eq!(out, b"ok");
    }

    /// Regression for P0 busy-spin: dropping `resize_tx` while `stdin_tx` stays
    /// open must not spin `drive_interactive`'s input task or stall stdin.
    #[tokio::test]
    async fn drive_interactive_dropping_resize_does_not_spin() {
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<SessionCommand>(16);
        let (ev_tx, stream) = session_event_channel();
        let echo_task = tokio::spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                match cmd {
                    SessionCommand::Pty { reply, .. } | SessionCommand::Shell { reply } => {
                        let _ = reply.send(Ok(()));
                    }
                    SessionCommand::Data { bytes } => {
                        let _ = ev_tx.send(SessionEvent::Stdout(bytes)).await;
                    }
                    SessionCommand::Eof => {
                        let _ = ev_tx.send(SessionEvent::ExitStatus(0)).await;
                        let _ = ev_tx.send(SessionEvent::Eof).await;
                        break;
                    }
                    _ => {}
                }
            }
        });

        struct EchoSession(Option<SessionWriter>, Option<SessionStream>);
        impl TargetSession for EchoSession {
            fn split(mut self: Box<Self>) -> (SessionWriter, SessionStream) {
                (self.0.take().unwrap(), self.1.take().unwrap())
            }
        }

        let mut handle = drive_interactive(
            Box::new(EchoSession(
                Some(SessionWriter { tx: cmd_tx }),
                Some(stream),
            )),
            None,
            80,
            24,
        )
        .await
        .unwrap();

        // Drop the real resize_tx early while stdin_tx stays open.
        let (dummy_resize, _) = mpsc::channel(1);
        drop(std::mem::replace(&mut handle.resize_tx, dummy_resize));
        tokio::time::sleep(Duration::from_millis(20)).await;

        handle.stdin_tx.send(b"hello".to_vec()).await.unwrap();
        let received = tokio::time::timeout(Duration::from_secs(2), handle.stdout_rx.recv())
            .await
            .expect("stdout timed out after resize_tx drop")
            .expect("stdout closed prematurely");
        assert_eq!(received, b"hello");

        // Close stdin_tx while keeping handle alive to observe exit_rx.
        let (dummy_stdin, _) = mpsc::channel(1);
        drop(std::mem::replace(&mut handle.stdin_tx, dummy_stdin));
        let code = tokio::time::timeout(Duration::from_secs(2), &mut handle.exit_rx)
            .await
            .expect("exit timed out")
            .unwrap();
        assert_eq!(code, 0);
        drop(handle);
        let _ = echo_task.await;
    }
}
