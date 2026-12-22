// DirectSshSession — a `TargetSession` backed by a raw russh client channel.
//
// This is the byte-perfect transport: every request (pty/exec/shell/subsystem/
// data/resize/signal) is forwarded verbatim to the outbound SSH channel, and
// every channel message (data/extended-data/exit-status/exit-signal/eof) is
// surfaced as a `SessionEvent`. Because the payload is never interpreted, scp
// (both sftp-mode and legacy `-O`), sftp, exec, and pty all work transparently.
//
// An internal task owns the `Channel` (so `wait()`/`data()` borrows never
// conflict) and is driven through control/stdin channels; trait methods send a
// control message and await the result.

use std::io::Cursor;
use std::time::Duration;

use russh::Channel;
use russh::ChannelId;
use russh::ChannelMsg;
use russh::client;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::daemon::ssh_transport::ChannelExitMap;

use super::{
    SessionCommand, SessionEvent, SessionStream, SessionWriter, TargetSession,
    session_event_channel,
};

// -----------------------------------------------------------------------
// Session: writer/stream halves over a pooled channel
// -----------------------------------------------------------------------

/// A `TargetSession` backed by a raw outbound russh client channel, split into
/// its writer/stream halves.
///
/// The channel is split into read/write halves driven by two independent
/// tasks. This matters for flow control: when the remote stalls reading stdin
/// (e.g. a shell blocked writing output), a parked `data()` send must not
/// stop the reader from consuming output — a single `select!` over both
/// directions re-creates the mutual deadlock the split architecture removes.
pub(crate) struct DirectSshSession {
    writer: Option<SessionWriter>,
    stream: Option<SessionStream>,
}

impl DirectSshSession {
    /// Wrap a channel opened on a *pooled* handle. `on_done` is invoked after
    /// both driver tasks terminate — the gateway uses it to return or discard
    /// the handle lease.
    pub(crate) fn new(
        channel: Channel<client::Msg>,
        exit_codes: ChannelExitMap,
        on_done: Box<dyn FnOnce() + Send>,
    ) -> Self {
        let channel_id = channel.id();
        exit_codes.lock().remove(&channel_id);
        // Commands and stdin payload deliberately share ONE ordered channel:
        // the API contract is "start before data, data before eof". Two
        // separate channels consumed by `select!` reorder messages at random —
        // data or eof can reach the SSH channel before the exec / subsystem
        // request, hanging the session or dropping stdin.
        let (cmd_tx, cmd_rx) = mpsc::channel::<SessionCommand>(64);
        let (events_tx, stream) = session_event_channel();
        let aborted = CancellationToken::new();
        let reader_done = CancellationToken::new();

        let (read_half, write_half) = channel.split();
        let writer = tokio::spawn(write_driver(
            write_half,
            cmd_rx,
            aborted.clone(),
            reader_done.clone(),
        ));
        let reader = tokio::spawn(read_driver(
            read_half,
            events_tx,
            exit_codes,
            channel_id,
            aborted,
            reader_done,
        ));
        tokio::spawn(async move {
            let _ = writer.await;
            let _ = reader.await;
            on_done();
        });

        Self {
            writer: Some(SessionWriter { tx: cmd_tx }),
            stream: Some(stream),
        }
    }
}

impl TargetSession for DirectSshSession {
    fn split(mut self: Box<Self>) -> (SessionWriter, SessionStream) {
        (
            self.writer.take().expect("direct session split twice"),
            self.stream.take().expect("direct session split twice"),
        )
    }
}

/// Write half: consume commands in FIFO order and forward them to the SSH
/// channel. Parking here (remote window exhausted because the peer stopped
/// reading stdin) pauses stdin only — the read driver keeps consuming output,
/// which is exactly what lets the peer eventually resume.
///
/// When the consumer drops `SessionStream` (`aborted`), sends
/// `SSH_MSG_CHANNEL_CLOSE` with a bounded timeout so the remote process exits
/// and the pooled SSH handle lease is returned promptly.
async fn write_driver(
    write_half: russh::ChannelWriteHalf<client::Msg>,
    mut cmd_rx: mpsc::Receiver<SessionCommand>,
    aborted: CancellationToken,
    reader_done: CancellationToken,
) {
    let mut stdin_open = true;
    let mut cmd_closed = false;
    loop {
        tokio::select! {
            biased;
            _ = aborted.cancelled() => {
                let _ = timeout(Duration::from_secs(2), write_half.close()).await;
                break;
            }
            _ = reader_done.cancelled() => {
                break;
            }
            cmd = cmd_rx.recv(), if !cmd_closed => match cmd {
                Some(SessionCommand::Pty {
                    term,
                    cols,
                    rows,
                    modes,
                    reply,
                }) => {
                    let r = write_half
                        .request_pty(true, &term, cols, rows, 0, 0, &modes)
                        .await;
                    let _ = reply.send(r.map_err(Into::into));
                }
                Some(SessionCommand::Env { key, value, reply }) => {
                    let r = write_half.set_env(true, key, value).await;
                    let _ = reply.send(r.map_err(Into::into));
                }
                Some(SessionCommand::Exec { command, reply }) => {
                    let r = write_half.exec(true, command).await;
                    let _ = reply.send(r.map_err(Into::into));
                }
                Some(SessionCommand::ExecDirect { reply, .. })
                | Some(SessionCommand::ExecShell { reply, .. }) => {
                    let _ = reply.send(Err(super::unsupported("direct/shell argv exec")));
                }
                Some(SessionCommand::Shell { reply }) => {
                    let r = write_half.request_shell(true).await;
                    let _ = reply.send(r.map_err(Into::into));
                }
                Some(SessionCommand::Subsystem { name, reply }) => {
                    let r = write_half.request_subsystem(true, name).await;
                    let _ = reply.send(r.map_err(Into::into));
                }
                Some(SessionCommand::Resize { cols, rows }) => {
                    let _ = write_half.window_change(cols, rows, 0, 0).await;
                }
                Some(SessionCommand::Signal { signal }) => {
                    let _ = write_half.signal(parse_sig(&signal)).await;
                }
                Some(SessionCommand::Eof) => {
                    let _ = write_half.eof().await;
                    stdin_open = false;
                }
                Some(SessionCommand::Data { bytes }) if stdin_open => {
                    if write_half.data(Cursor::new(bytes)).await.is_err() {
                        break;
                    }
                }
                Some(SessionCommand::Data { .. }) => {}
                None => {
                    // Writer closed (e.g. non-interactive exec dropped writer
                    // after Eof); stay parked until reader finishes or aborts
                    // so we can send CHANNEL_CLOSE if the consumer disconnects.
                    cmd_closed = true;
                }
            },
        }
    }
}

/// Read half: surface channel messages as session events until the channel
/// closes or the consumer drops `SessionStream`.
async fn read_driver(
    mut read_half: russh::ChannelReadHalf,
    events_tx: mpsc::Sender<SessionEvent>,
    exit_codes: ChannelExitMap,
    channel_id: ChannelId,
    aborted: CancellationToken,
    reader_done: CancellationToken,
) {
    let mut exit_sent = false;
    let mut consumer_closed = false;
    loop {
        let msg = tokio::select! {
            biased;
            _ = events_tx.closed() => {
                consumer_closed = true;
                aborted.cancel();
                break;
            }
            msg = read_half.wait() => msg,
        };
        let Some(msg) = msg else {
            break;
        };
        match msg {
            ChannelMsg::Data { data } => {
                if events_tx
                    .send(SessionEvent::Stdout(data.to_vec()))
                    .await
                    .is_err()
                {
                    consumer_closed = true;
                    aborted.cancel();
                    break;
                }
            }
            ChannelMsg::ExtendedData { data, .. } => {
                if events_tx
                    .send(SessionEvent::Stderr(data.to_vec()))
                    .await
                    .is_err()
                {
                    consumer_closed = true;
                    aborted.cancel();
                    break;
                }
            }
            ChannelMsg::ExitStatus { exit_status } => {
                exit_sent = true;
                let _ = events_tx
                    .send(SessionEvent::ExitStatus(exit_status as i32))
                    .await;
            }
            ChannelMsg::ExitSignal { signal_name, .. } => {
                exit_sent = true;
                let _ = events_tx
                    .send(SessionEvent::ExitSignal(format!("{signal_name:?}")))
                    .await;
            }
            ChannelMsg::Eof => {
                // Per RFC 4254, SSH_MSG_CHANNEL_EOF often precedes exit-status
                // and SSH_MSG_CHANNEL_CLOSE. Keep reading until Close.
                let _ = events_tx.send(SessionEvent::Eof).await;
            }
            ChannelMsg::Close => {
                break;
            }
            _ => {}
        }
    }
    let captured = exit_codes.lock().remove(&channel_id);
    if !consumer_closed && !exit_sent {
        if let Some(code) = captured {
            let _ = events_tx.send(SessionEvent::ExitStatus(code as i32)).await;
        } else {
            let _ = events_tx.send(SessionEvent::Eof).await;
        }
    }
    reader_done.cancel();
}

fn parse_sig(name: &str) -> russh::Sig {
    // russh exposes a limited POSIX signal set; anything else is carried as
    // a custom signal name.
    use russh::Sig::*;
    match name.to_ascii_uppercase().as_str() {
        "HUP" => HUP,
        "INT" => INT,
        "QUIT" => QUIT,
        "ILL" => ILL,
        "ABRT" | "IOT" => ABRT,
        "FPE" => FPE,
        "KILL" => KILL,
        "PIPE" => PIPE,
        "ALRM" => ALRM,
        "TERM" => TERM,
        "SEGV" => SEGV,
        "USR1" => USR1,
        other => Custom(other.to_string()),
    }
}
