// JumpserverSession — a `TargetSession` backed by a navigated bastion PTY.
//
// The gateway hands this session a `PtyShell` already navigated to the asset
// shell prompt (plus a transport keepalive guard). From there:
//   - `exec(command)` streams stdout until the asset prompt reappears and
//     reports exit 0 (a menu bastion PTY exposes no native exit status);
//   - `shell()` switches the PTY to raw bidirectional passthrough;
//   - `subsystem("sftp")` launches `sftp-server` on the asset in raw mode and
//     bridges SFTP bytes — giving `xho cp` the same sftp path as every backend.
//
// All driving runs in a spawned task; trait methods are thin senders and
// `next_event` pulls from the active backend.

use anyhow::Result;
use tokio::sync::{mpsc, oneshot};

use crate::daemon::jumpserver_engine::{PtyShell, make_marker};

use super::{
    SessionCommand, SessionEvent, SessionStream, SessionWriter, TargetSession, unsupported,
};

/// Shell snippet that locates `sftp-server`, switches the PTY to raw mode, and
/// execs the server so SFTP framing passes through untranslated.
const SFTP_LAUNCH: &str = "P=$(command -v sftp-server 2>/dev/null || \
for c in /usr/lib/openssh/sftp-server /usr/libexec/openssh/sftp-server \
/usr/libexec/sftp-server /usr/lib/ssh/sftp-server; do [ -x \"$c\" ] && echo \"$c\" && break; done); \
stty raw -echo 2>/dev/null; exec \"$P\"";

pub(crate) struct JumpserverSession {
    /// The navigated shell, taken when a backend starts.
    shell: Option<PtyShell>,
    cols: u32,
    rows: u32,
    /// True when `request_pty` was explicitly called (interactive mode).
    /// Drives the exec() branch: interactive → raw passthrough; non-interactive
    /// → prompt-based exec with optional stdin forwarding.
    pty_requested: bool,
    backend: Backend,
    exited: bool,
    /// Captured exit code for a Raw session, held until stdout is fully drained
    /// so trailing output is never lost to a stdout/exit race.
    pending_exit: Option<i32>,
    /// Keeps the bastion transport lease alive for the session's lifetime.
    _transport_guard: Box<dyn Send>,
    /// Called with the surviving `PtyShell` when `exec` succeeds (the shell is
    /// still at the asset prompt). The gateway uses this to return the shell to
    /// the session cache for reuse. `None` after `start_raw` — raw passthrough
    /// (interactive shell / sftp subsystem) closes the channel, so the shell is
    /// not reusable.
    return_shell: Option<Box<dyn FnOnce(PtyShell) + Send>>,
}

enum Backend {
    /// No backend started yet.
    None,
    /// `exec` (non-interactive): streaming stdout with optional stdin
    /// forwarding, then a synthetic exit code.
    Exec {
        stdout_rx: mpsc::UnboundedReceiver<Vec<u8>>,
        exit_rx: oneshot::Receiver<i32>,
        exit_seen: bool,
        stdin_tx: mpsc::Sender<Vec<u8>>,
    },
    /// `shell`/`subsystem`/interactive-`exec`: raw bidirectional passthrough
    /// with dynamic terminal resize support.
    Raw {
        stdin_tx: mpsc::Sender<Vec<u8>>,
        stdout_rx: mpsc::UnboundedReceiver<Vec<u8>>,
        exit_rx: oneshot::Receiver<i32>,
        resize_tx: mpsc::Sender<(u32, u32)>,
    },
}

impl JumpserverSession {
    /// Wrap a navigated `shell` (at the asset prompt). `transport_guard` keeps
    /// the bastion connection alive while this session is in use. `return_shell`
    /// is invoked with the surviving shell when `exec` completes successfully,
    /// allowing the gateway to cache it for reuse.
    pub(crate) fn new(
        shell: PtyShell,
        transport_guard: Box<dyn Send>,
        return_shell: Option<Box<dyn FnOnce(PtyShell) + Send>>,
    ) -> Self {
        Self {
            shell: Some(shell),
            cols: 80,
            rows: 24,
            pty_requested: false,
            backend: Backend::None,
            exited: false,
            pending_exit: None,
            _transport_guard: transport_guard,
            return_shell,
        }
    }

    fn start_raw(&mut self, sentinel: Option<Vec<u8>>) -> Result<()> {
        let shell = self
            .shell
            .take()
            .ok_or_else(|| anyhow::anyhow!("jumpserver session already started"))?;
        // In sentinel mode (interactive exec), `run_raw_passthrough` RETURNS the
        // still-open shell (at the asset prompt) when the wrapped command
        // completes — we hand it back to the session cache for reuse, so the
        // next `xho exec -it` skips the ~3-8s menu navigation. Non-sentinel
        // mode (`shell()` / sftp) consumes the channel and yields `None`.
        let return_fn = self.return_shell.take();
        let (stdin_tx, stdin_rx) = mpsc::channel::<Vec<u8>>(64);
        let (stdout_tx, stdout_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (exit_tx, exit_rx) = oneshot::channel::<i32>();
        let (resize_tx, resize_rx) = mpsc::channel::<(u32, u32)>(8);
        tokio::spawn(async move {
            let (code, maybe_shell) = shell
                .run_raw_passthrough(stdin_rx, stdout_tx, resize_rx, sentinel)
                .await;
            if let (Some(shell), Some(f)) = (maybe_shell, return_fn) {
                f(shell);
            }
            let _ = exit_tx.send(code);
        });
        self.backend = Backend::Raw {
            stdin_tx,
            stdout_rx,
            exit_rx,
            resize_tx,
        };
        Ok(())
    }
}

impl TargetSession for JumpserverSession {
    fn split(self: Box<Self>) -> (SessionWriter, SessionStream) {
        let (cmd_tx, cmd_rx) = mpsc::channel::<SessionCommand>(64);
        let (events_tx, events_rx) = mpsc::unbounded_channel::<SessionEvent>();
        tokio::spawn(run_jumpserver_driver(*self, cmd_rx, events_tx));
        (
            SessionWriter { tx: cmd_tx },
            SessionStream { rx: events_rx },
        )
    }
}

async fn run_jumpserver_driver(
    mut sess: JumpserverSession,
    mut cmd_rx: mpsc::Receiver<SessionCommand>,
    events_tx: mpsc::UnboundedSender<SessionEvent>,
) {
    let mut cmd_closed = false;
    let mut pending_stdin: std::collections::VecDeque<Vec<u8>> = Default::default();
    let mut pending_eof = false;

    loop {
        tokio::select! {
            cmd = cmd_rx.recv(), if !cmd_closed => match cmd {
                Some(SessionCommand::Pty { cols, rows, reply, .. }) => {
                    let _ = reply.send(sess.request_pty(cols, rows).await);
                }
                Some(SessionCommand::Env { reply, .. }) => {
                    let _ = reply.send(Err(unsupported("jumpserver set_env")));
                }
                Some(SessionCommand::Exec { command, reply }) => {
                    let res = sess.exec(&command).await;
                    if res.is_ok() {
                        flush_js_pending(&mut sess, &mut pending_stdin, &mut pending_eof).await;
                    }
                    let _ = reply.send(res);
                }
                Some(SessionCommand::ExecDirect { reply, .. })
                | Some(SessionCommand::ExecShell { reply, .. }) => {
                    let _ = reply.send(Err(unsupported("direct/shell argv exec")));
                }
                Some(SessionCommand::Shell { reply }) => {
                    let res = sess.shell().await;
                    if res.is_ok() {
                        flush_js_pending(&mut sess, &mut pending_stdin, &mut pending_eof).await;
                    }
                    let _ = reply.send(res);
                }
                Some(SessionCommand::Subsystem { name, reply }) => {
                    let res = sess.subsystem(&name).await;
                    if res.is_ok() {
                        flush_js_pending(&mut sess, &mut pending_stdin, &mut pending_eof).await;
                    }
                    let _ = reply.send(res);
                }
                Some(SessionCommand::Resize { cols, rows }) => {
                    let _ = sess.window_change(cols, rows).await;
                }
                Some(SessionCommand::Signal { .. }) => {}
                Some(SessionCommand::Data { bytes }) => {
                    if matches!(sess.backend, Backend::None) {
                        pending_stdin.push_back(bytes);
                    } else {
                        let _ = sess.write_stdin(&bytes).await;
                    }
                }
                Some(SessionCommand::Eof) => {
                    if matches!(sess.backend, Backend::None) {
                        pending_eof = true;
                    } else {
                        let _ = sess.eof().await;
                    }
                }
                None => {
                    cmd_closed = true;
                    if matches!(sess.backend, Backend::None) {
                        break;
                    }
                    let _ = sess.eof().await;
                }
            },
            ev = sess.next_event() => match ev {
                Some(e) => {
                    if events_tx.send(e).is_err() {
                        break;
                    }
                }
                None => break,
            },
        }
    }
}

async fn flush_js_pending(
    sess: &mut JumpserverSession,
    pending_stdin: &mut std::collections::VecDeque<Vec<u8>>,
    pending_eof: &mut bool,
) {
    while let Some(bytes) = pending_stdin.pop_front() {
        let _ = sess.write_stdin(&bytes).await;
    }
    if *pending_eof {
        let _ = sess.eof().await;
        *pending_eof = false;
    }
}

impl JumpserverSession {
    async fn request_pty(&mut self, cols: u32, rows: u32) -> Result<()> {
        if cols > 0 {
            self.cols = cols;
        }
        if rows > 0 {
            self.rows = rows;
        }
        self.pty_requested = true;
        Ok(())
    }

    async fn exec(&mut self, command: &str) -> Result<()> {
        let mut shell = self
            .shell
            .take()
            .ok_or_else(|| anyhow::anyhow!("jumpserver session already started"))?;

        if self.pty_requested {
            // Interactive exec (-it): resize PTY, send the command with a UUID
            // marker, drain the PTY's echo of the command line (so the user
            // doesn't see the injected command), then start raw passthrough with
            // sentinel scanning. When the marker appears the channel closes —
            // the user never sees the marker, the post-command prompt, or the
            // JumpServer menu.
            //
            // No stty changes: the PTY keeps its default echo + canonical mode.
            // This means bash/vim/htop get proper terminal settings — echo and
            // colors work naturally. Interactive programs override stty with
            // their own terminal setup; the drain only removes the one echoed
            // command line, not the program's output.
            let marker = make_marker();
            let marker_bytes = marker.as_bytes().to_vec();
            shell.window_change(self.cols, self.rows).await;
            shell.clear_pending();
            let wrapped =
                format!("{{ {command}; }}; status=$?; printf '{marker}:%s\\n' \"$status\"");
            shell.write_line(&wrapped).await?;
            shell.drain_echo_line(3000).await?;
            self.shell = Some(shell);
            return self.start_raw(Some(marker_bytes));
        }

        // Non-interactive exec: prompt-based execution with optional stdin
        // forwarding (for `xho exec -i`). run_command_plain wraps the command
        // with the exit-code sentinel internally and returns the real exit
        // code. On success the shell is still at the asset prompt — return it
        // to the cache for reuse.
        let return_fn = self.return_shell.take();
        let command = command.to_string();
        let (stdout_tx, stdout_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (exit_tx, exit_rx) = oneshot::channel::<i32>();
        let (stdin_tx, mut stdin_rx) = mpsc::channel::<Vec<u8>>(64);
        tokio::spawn(async move {
            // Buffer all stdin data until EOF.
            let mut stdin_data = Vec::new();
            while let Some(chunk) = stdin_rx.recv().await {
                stdin_data.extend_from_slice(&chunk);
            }

            let code = if stdin_data.is_empty() {
                // No stdin — run the command directly.
                match shell.run_command_plain(&command, &stdout_tx).await {
                    Ok(code) => {
                        if let Some(f) = return_fn {
                            f(shell);
                        }
                        code
                    }
                    Err(_) => 255,
                }
            } else {
                // Pipe stdin data via base64 to avoid Ctrl+D issues on the
                // bastion PTY. printf avoids heredoc's secondary prompt (PS2).
                use base64::Engine;
                let encoded = base64::engine::general_purpose::STANDARD.encode(&stdin_data);
                let piped = format!("printf '%s' '{}' | base64 -d | {{ {}; }}", encoded, command);
                match shell.run_command_plain(&piped, &stdout_tx).await {
                    Ok(code) => {
                        if let Some(f) = return_fn {
                            f(shell);
                        }
                        code
                    }
                    Err(_) => 255,
                }
            };
            let _ = exit_tx.send(code);
        });
        self.backend = Backend::Exec {
            stdout_rx,
            exit_rx,
            exit_seen: false,
            stdin_tx,
        };
        Ok(())
    }

    async fn shell(&mut self) -> Result<()> {
        if let Some(shell) = self.shell.as_mut() {
            if self.pty_requested || (self.cols > 0 && self.rows > 0) {
                shell.window_change(self.cols, self.rows).await;
            }
        }
        self.start_raw(None)
    }

    async fn subsystem(&mut self, name: &str) -> Result<()> {
        if name != "sftp" {
            return Err(unsupported(&format!("jumpserver subsystem {name}")));
        }
        // Launch sftp-server on the asset in raw mode, then passthrough SFTP.
        if let Some(shell) = self.shell.as_mut() {
            // Clear any leftover data (e.g. shell prompt from a prior exec on
            // a cached shell) so it doesn't corrupt the SFTP byte stream.
            shell.clear_pending();
            shell
                .write_raw(format!("{SFTP_LAUNCH}\r").as_bytes())
                .await?;
        }
        self.start_raw(None)
    }

    async fn window_change(&mut self, cols: u32, rows: u32) -> Result<()> {
        match &self.backend {
            Backend::Raw { resize_tx, .. } => {
                let _ = resize_tx.send((cols, rows)).await;
            }
            _ => {
                // Pre-exec: apply directly to the shell.
                if let Some(shell) = self.shell.as_mut() {
                    shell.window_change(cols, rows).await;
                }
            }
        }
        Ok(())
    }

    async fn write_stdin(&mut self, data: &[u8]) -> Result<()> {
        match &self.backend {
            Backend::Raw { stdin_tx, .. } | Backend::Exec { stdin_tx, .. } => {
                stdin_tx
                    .send(data.to_vec())
                    .await
                    .map_err(|_| anyhow::anyhow!("jumpserver session closed"))?;
            }
            Backend::None => {}
        }
        Ok(())
    }

    async fn eof(&mut self) -> Result<()> {
        // Dropping the stdin sender signals EOF to the spawned task.
        // For Exec mode, the task receives None on stdin_rx and sends Ctrl+D.
        // For Raw mode, the task receives None and sends channel eof.
        match &mut self.backend {
            Backend::Raw { stdin_tx, .. } | Backend::Exec { stdin_tx, .. } => {
                let (closed_tx, _) = mpsc::channel::<Vec<u8>>(1);
                *stdin_tx = closed_tx;
            }
            Backend::None => {}
        }
        Ok(())
    }

    async fn next_event(&mut self) -> Option<SessionEvent> {
        if self.exited {
            return None;
        }
        match &mut self.backend {
            // No backend yet: hold (the trait contract says `None` means the
            // session has ended, and adapters poll from the start).
            Backend::None => std::future::pending::<Option<SessionEvent>>().await,
            Backend::Exec {
                stdout_rx,
                exit_rx,
                exit_seen,
                ..
            } => {
                if let Some(data) = stdout_rx.recv().await {
                    return Some(SessionEvent::Stdout(data));
                }
                // Stdout drained: emit the exit code once, then end.
                if *exit_seen {
                    self.exited = true;
                    return None;
                }
                *exit_seen = true;
                let code = (&mut *exit_rx).await.unwrap_or(255);
                Some(SessionEvent::ExitStatus(code))
            }
            Backend::Raw {
                stdout_rx, exit_rx, ..
            } => {
                // If we already captured the exit code, drain remaining stdout
                // before emitting it (a Raw passthrough can deliver stdout and
                // exit back-to-back; we must not let exit preempt buffered
                // output).
                if self.pending_exit.is_none() {
                    match stdout_rx.try_recv() {
                        Ok(data) => return Some(SessionEvent::Stdout(data)),
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            self.exited = true;
                            let code = (&mut *exit_rx).await.unwrap_or(0);
                            return Some(SessionEvent::ExitStatus(code));
                        }
                        Err(mpsc::error::TryRecvError::Empty) => {}
                    }
                    tokio::select! {
                        data = stdout_rx.recv() => match data {
                            Some(data) => return Some(SessionEvent::Stdout(data)),
                            None => {
                                self.exited = true;
                                let code = (&mut *exit_rx).await.unwrap_or(0);
                                return Some(SessionEvent::ExitStatus(code));
                            }
                        },
                        code = &mut *exit_rx => {
                            self.pending_exit = Some(code.unwrap_or(0));
                        }
                    }
                }
                // Exit captured — keep draining stdout until it closes.
                match stdout_rx.try_recv() {
                    Ok(data) => Some(SessionEvent::Stdout(data)),
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        self.exited = true;
                        Some(SessionEvent::ExitStatus(
                            self.pending_exit.take().unwrap_or(0),
                        ))
                    }
                    Err(mpsc::error::TryRecvError::Empty) => match stdout_rx.recv().await {
                        Some(data) => Some(SessionEvent::Stdout(data)),
                        None => {
                            self.exited = true;
                            Some(SessionEvent::ExitStatus(
                                self.pending_exit.take().unwrap_or(0),
                            ))
                        }
                    },
                }
            }
        }
    }
}
