// `PtyShell` — manages a navigated bastion PTY channel for cooked commands,
// raw base64 streaming, uploads, and bidirectional passthrough.

use std::io::Cursor;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use russh::ChannelMsg;
use russh::client;
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::daemon::session::b64;

use super::menu::{looks_like_prompt, prompt_output_split, strip_leading_shell_noise};
use super::sentinel::{
    SentinelScanner, extract_marker, find_subslice, make_marker, wrap_isolated_exec_command,
};

/// Maximum buffered bytes retained in `PtyShell::pending` during menu
/// navigation or prompt waiting so noisy banners cannot grow unboundedly.
const MAX_PENDING_BYTES: usize = 256 * 1024;

// 256-color so the asset shell's rc (e.g. the default `~/.bashrc`) enables its
// `ls --color=auto` alias, which it gates on `TERM` matching `*-256color`.
// Matches what every other backend requests (see `drive_exec`/`drive_interactive`).
const DEFAULT_PTY_TERM: &str = "xterm-256color";
const DEFAULT_PTY_COLS: u32 = 80;
const DEFAULT_PTY_ROWS: u32 = 24;

/// Payload framing for the raw-mode command runner: raw passthrough, or a
/// base64-encoded region between the begin and end markers.
enum RawPayload {
    Plain,
    Base64 { decode_len: u64 },
}

/// A PTY shell session on the bastion: a russh channel with a pending-buffer +
/// prompt model for menu navigation and command streaming.
///
/// Dropping a live `PtyShell` (e.g. on cache eviction, idle pruning, or failed
/// liveness probe) spawns a best-effort `SSH_MSG_CHANNEL_CLOSE` so the bastion
/// releases its PTY session promptly instead of leaking channels.
pub(crate) struct PtyShell {
    channel: Option<russh::Channel<client::Msg>>,
    pending: Vec<u8>,
    prompt_suffixes: Vec<String>,
    shell_timeout: Duration,
}

impl Drop for PtyShell {
    fn drop(&mut self) {
        if let Some(channel) = self.channel.take()
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            rt.spawn(async move {
                let _ = timeout(Duration::from_secs(2), channel.close()).await;
            });
        }
    }
}

impl PtyShell {
    pub(crate) fn new(
        channel: russh::Channel<client::Msg>,
        prompt_suffixes: Vec<String>,
        shell_timeout: Duration,
    ) -> Self {
        Self {
            channel: Some(channel),
            pending: Vec::new(),
            prompt_suffixes,
            shell_timeout,
        }
    }

    fn channel(&self) -> Result<&russh::Channel<client::Msg>> {
        self.channel
            .as_ref()
            .ok_or_else(|| anyhow!("shell channel already closed"))
    }

    fn channel_mut(&mut self) -> Result<&mut russh::Channel<client::Msg>> {
        self.channel
            .as_mut()
            .ok_or_else(|| anyhow!("shell channel already closed"))
    }

    pub(crate) async fn request_shell(&self) -> Result<()> {
        let ch = self.channel()?;
        timeout(self.shell_timeout, ch.request_shell(true))
            .await
            .map_err(|_| anyhow!("timed out starting jumpserver shell"))??;
        Ok(())
    }

    pub(crate) fn pending_text(&self) -> String {
        String::from_utf8_lossy(&self.pending).to_string()
    }

    pub(crate) fn pending_has_prompt(&self) -> bool {
        looks_like_prompt(&self.pending, &self.prompt_suffixes)
    }

    pub(crate) fn clear_pending(&mut self) {
        self.pending.clear();
    }

    pub(crate) fn extend_pending(&mut self, chunk: &[u8]) {
        self.pending.extend_from_slice(chunk);
        if self.pending.len() > MAX_PENDING_BYTES {
            let excess = self.pending.len() - MAX_PENDING_BYTES;
            self.pending.drain(..excess);
        }
    }

    pub(crate) fn clear_prompt_remainder(&mut self) {
        if looks_like_prompt(&self.pending, &self.prompt_suffixes) {
            self.pending.clear();
        }
    }

    pub(crate) async fn write_line(&mut self, line: &str) -> Result<()> {
        let payload = format!("{line}\r").into_bytes();
        self.channel_mut()?.data(Cursor::new(payload)).await?;
        Ok(())
    }

    pub(crate) async fn write_raw(&mut self, payload: &[u8]) -> Result<()> {
        self.channel_mut()?
            .data(Cursor::new(payload.to_vec()))
            .await?;
        Ok(())
    }

    /// After `write_line`, the PTY echoes the typed command back. This drains
    /// everything up to and including the first newline byte (0x0A) in the
    /// output — the echoed command line — so the user never sees it. Remaining
    /// data (command output) stays in `pending` for the caller or passthrough.
    ///
    /// Times out after `timeout_ms` to avoid blocking if echo doesn't arrive.
    /// On timeout/EOF the pending bytes are LEFT INTACT (not cleared): the
    /// strict `SentinelScanner` downstream tolerates a leftover echo line (it
    /// only matches `marker:<digits>\n`, never the echoed `marker:%s`), so a
    /// slow echo degrades to "user sees the command line" instead of "output
    /// destroyed → empty result".
    pub(crate) async fn drain_echo_line(&mut self, timeout_ms: u64) -> Result<()> {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
        loop {
            if let Some(pos) = self.pending.iter().position(|&b| b == b'\n') {
                self.pending.drain(..=pos);
                return Ok(());
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Ok(());
            }
            match tokio::time::timeout(deadline - now, self.read_chunk()).await {
                Ok(Ok(chunk)) => self.pending.extend_from_slice(&chunk),
                Ok(Err(_)) | Err(_) => return Ok(()),
            }
        }
    }

    pub(crate) async fn read_chunk(&mut self) -> Result<Vec<u8>> {
        let shell_timeout = self.shell_timeout;
        let ch = self.channel_mut()?;
        let message = timeout(shell_timeout, ch.wait())
            .await
            .context("timed out waiting for shell output")?;
        let Some(message) = message else {
            bail!("shell closed unexpectedly");
        };
        match message {
            ChannelMsg::Data { data } => Ok(data.to_vec()),
            ChannelMsg::ExtendedData { data, .. } => Ok(data.to_vec()),
            ChannelMsg::Close | ChannelMsg::Eof => bail!("shell closed unexpectedly"),
            _ => Ok(Vec::new()),
        }
    }

    pub(crate) async fn window_change(&mut self, cols: u32, rows: u32) {
        if let Some(ch) = self.channel.as_mut() {
            let _ = ch.window_change(cols, rows, 0, 0).await;
        }
    }

    /// Return the current per-read PTY timeout.
    pub(crate) fn read_timeout(&self) -> Duration {
        self.shell_timeout
    }

    /// Override the PTY read timeout (used to separate fast menu navigation /
    /// liveness probes from long-running user commands and copy transfers).
    pub(crate) fn set_read_timeout(&mut self, timeout: Duration) {
        self.shell_timeout = timeout;
    }

    /// Cheap liveness check: run `true` through the cooked-mode machinery
    /// and expect the exit marker + prompt back. A wedged relay produces no
    /// output at all, so with a shortened read timeout this fails in seconds
    /// instead of burning a full operation on a dead shell.
    pub(crate) async fn probe_alive(&mut self) -> bool {
        let saved = self.shell_timeout;
        self.shell_timeout = Duration::from_secs(5);
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let result = self.run_command_plain("true", &tx).await;
        drop(tx);
        while rx.recv().await.is_some() {}
        self.shell_timeout = saved;
        result.is_ok()
    }

    /// Execute a user `command` isolated in a subshell (`( eval '...' )`) so
    /// `cd`, `export`, `set -e`, `exit`, trailing `# comments`, or multiline
    /// scripts never pollute, terminate, or wedge the cached asset shell.
    ///
    /// Streams stdout to `sender` until the prompt reappears, then returns the
    /// exit code captured via a unique UUID marker. The prompt is KEPT in
    /// `pending` so a subsequent command resolves fast.
    pub(crate) async fn run_command_plain(
        &mut self,
        command: &str,
        sender: &mpsc::UnboundedSender<Vec<u8>>,
    ) -> Result<i32> {
        let marker = make_marker();
        let wrapped = wrap_isolated_exec_command(command, &marker);
        self.run_wrapped_cooked(&wrapped, &marker, sender).await
    }

    /// Execute a trusted internal single-line command directly in the current
    /// asset shell (NOT in a subshell). Use ONLY for commands that must mutate
    /// the cached shell itself (`suppress_history`, `stty raw -echo`).
    pub(crate) async fn run_command_in_shell(
        &mut self,
        command: &str,
        sender: &mpsc::UnboundedSender<Vec<u8>>,
    ) -> Result<i32> {
        let marker = make_marker();
        let wrapped = format!("{{ {command}; }}; status=$?; printf '{marker}:%s\\n' \"$status\"");
        self.run_wrapped_cooked(&wrapped, &marker, sender).await
    }

    async fn run_wrapped_cooked(
        &mut self,
        wrapped: &str,
        marker: &str,
        sender: &mpsc::UnboundedSender<Vec<u8>>,
    ) -> Result<i32> {
        self.clear_prompt_remainder();
        self.write_line(wrapped).await?;
        self.drain_echo_line(3000).await?;
        let marker_bytes = marker.as_bytes();
        let keep = marker_bytes.len() + 32;
        let mut first_output = true;
        loop {
            let chunk = self.read_chunk().await?;
            self.pending.extend_from_slice(&chunk);
            if let Some(split) = prompt_output_split(&self.pending, &self.prompt_suffixes) {
                let raw = &self.pending[..split];
                let (exit_code, clean) = extract_marker(raw, marker_bytes);
                let out = if first_output {
                    strip_leading_shell_noise(clean)
                } else {
                    clean
                };
                if !out.is_empty() {
                    let _ = sender.send(out.to_vec());
                }
                self.pending.drain(..split);
                return Ok(exit_code);
            }
            if self.pending.len() > keep {
                let safe_len = self.pending.len() - keep;
                let data = if first_output {
                    first_output = false;
                    strip_leading_shell_noise(&self.pending[..safe_len]).to_vec()
                } else {
                    self.pending[..safe_len].to_vec()
                };
                self.pending.drain(..safe_len);
                if !data.is_empty() {
                    let _ = sender.send(data);
                }
            }
        }
    }

    /// Like [`Self::run_command_raw`], but the payload between the begin and
    /// end markers is base64 text (see [`crate::daemon::session::b64`]): it
    /// is decoded incrementally and forwarded to `sender` as binary, while
    /// the raw stream is scanned for the end marker. The marker's leading `_`
    /// is outside the base64 alphabet, giving a natural payload boundary;
    /// `decode_len` (the expected decoded byte count) catches short/overlong
    /// payloads instead of passing corruption silently.
    pub(crate) async fn run_command_raw_b64(
        &mut self,
        command: &str,
        decode_len: u64,
        sender: &mpsc::UnboundedSender<Vec<u8>>,
    ) -> Result<i32> {
        self.run_command_raw_impl(command, sender, RawPayload::Base64 { decode_len })
            .await
    }

    pub(crate) async fn run_command_raw(
        &mut self,
        command: &str,
        sender: &mpsc::UnboundedSender<Vec<u8>>,
    ) -> Result<i32> {
        self.run_command_raw_impl(command, sender, RawPayload::Plain)
            .await
    }

    /// Shared raw-mode command runner: begin marker, optionally base64
    /// payload, then the end sentinel.
    async fn run_command_raw_impl(
        &mut self,
        command: &str,
        sender: &mpsc::UnboundedSender<Vec<u8>>,
        payload: RawPayload,
    ) -> Result<i32> {
        let begin_marker = make_marker();
        let end_marker = make_marker();
        let begin_bytes = begin_marker.as_bytes().to_vec();
        let end_bytes = end_marker.as_bytes().to_vec();
        let wrapped = format!(
            "printf '{begin_marker}'; {{ {command}; }}; status=$?; printf '{end_marker}:%s\\n' \"$status\""
        );
        self.clear_prompt_remainder();
        self.write_line(&wrapped).await?;

        // Phase 1: discard everything until the begin marker appears.
        let mut discard_buf = Vec::new();
        loop {
            let chunk = self.read_chunk().await?;
            discard_buf.extend_from_slice(&chunk);
            if let Some(pos) = find_subslice(&discard_buf, &begin_bytes) {
                let after_begin = &discard_buf[pos + begin_bytes.len()..];
                if !after_begin.is_empty() {
                    self.pending.extend_from_slice(after_begin);
                }
                break;
            }
            if discard_buf.len() > begin_bytes.len() * 2 {
                let keep_from = discard_buf.len() - begin_bytes.len() * 2;
                discard_buf = discard_buf[keep_from..].to_vec();
            }
        }

        // Phase 2: emit the payload (raw passthrough or base64-decoded), then
        // scan for the end sentinel.
        let mut decoder = match payload {
            RawPayload::Plain => None,
            RawPayload::Base64 { decode_len } => Some(b64::B64Decoder::new(decode_len)),
        };
        let mut scanner = SentinelScanner::new(end_bytes);
        let pending = std::mem::take(&mut self.pending);
        if !pending.is_empty()
            && let Some(code) = self.feed_raw_chunk(&pending, sender, &mut decoder, &mut scanner)?
        {
            let leftover = scanner.take_leftover();
            if !leftover.is_empty() {
                self.pending.extend_from_slice(&leftover);
            }
            if let Some(d) = decoder.as_ref() {
                d.finish()?;
            }
            return Ok(code);
        }
        loop {
            let chunk = self.read_chunk().await?;
            if let Some(code) = self.feed_raw_chunk(&chunk, sender, &mut decoder, &mut scanner)? {
                let leftover = scanner.take_leftover();
                if !leftover.is_empty() {
                    self.pending.extend_from_slice(&leftover);
                }
                if let Some(d) = decoder.as_ref() {
                    d.finish()?;
                }
                return Ok(code);
            }
        }
    }

    fn feed_raw_chunk(
        &mut self,
        chunk: &[u8],
        sender: &mpsc::UnboundedSender<Vec<u8>>,
        decoder: &mut Option<b64::B64Decoder>,
        scanner: &mut SentinelScanner,
    ) -> Result<Option<i32>> {
        if let Some(d) = decoder.as_mut() {
            let decoded = d.feed(chunk)?;
            if !decoded.is_empty() {
                let _ = sender.send(decoded);
            }
            let (_, done) = scanner.feed(chunk);
            if done {
                return Ok(Some(scanner.exit_code()));
            }
            return Ok(None);
        }
        let (forward, done) = scanner.feed(chunk);
        if !forward.is_empty() {
            let _ = sender.send(forward);
        }
        if done {
            return Ok(Some(scanner.exit_code()));
        }
        Ok(None)
    }

    /// Non-blocking drain of immediately-available output, fed through the
    /// scanner. Returns `Some(exit_code)` when the end sentinel already
    /// matched (used during the upload write phase to fast-fail a dead
    /// receiver). Buffered leftover bytes are stashed in `pending`.
    async fn drain_and_scan_early(&mut self, scanner: &mut SentinelScanner) -> Result<Option<i32>> {
        loop {
            let ch = self.channel_mut()?;
            let message = match tokio::time::timeout(Duration::from_millis(0), ch.wait()).await {
                Ok(message) => message,
                Err(_) => return Ok(None),
            };
            let Some(message) = message else {
                bail!("shell closed unexpectedly");
            };
            match message {
                ChannelMsg::Data { data } => {
                    let (_, done) = scanner.feed(&data);
                    if done {
                        let leftover = scanner.take_leftover();
                        if !leftover.is_empty() {
                            self.pending.extend_from_slice(&leftover);
                        }
                        return Ok(Some(scanner.exit_code()));
                    }
                }
                ChannelMsg::Close | ChannelMsg::Eof => bail!("shell closed unexpectedly"),
                _ => {}
            }
        }
    }

    /// Upload binary data via a three-phase protocol designed for raw PTY mode:
    ///
    /// 1. Send `command` (e.g. `head -c <size> | base64 -d > tmp`) and wait for
    ///    `ready_marker` confirming the receiver is reading stdin.
    /// 2. Write data chunks from `data_rx` to the PTY while checking for early
    ///    receiver exit or a 60s relay wedge.
    /// 3. Wait for `end_marker` to confirm completion and capture the exit code.
    pub(crate) async fn upload_binary(
        &mut self,
        command: &str,
        ready_marker: &[u8],
        end_marker: &[u8],
        mut data_rx: mpsc::Receiver<Vec<u8>>,
    ) -> Result<i32> {
        self.clear_prompt_remainder();
        self.write_line(command).await?;

        // Phase 1: discard output until the ready marker appears.
        let mut buf = Vec::new();
        loop {
            let chunk = self.read_chunk().await?;
            buf.extend_from_slice(&chunk);
            if let Some(pos) = find_subslice(&buf, ready_marker) {
                let after = &buf[pos + ready_marker.len()..];
                self.pending.extend_from_slice(after);
                break;
            }
            if buf.len() > ready_marker.len() * 4 {
                let keep = buf.len() - ready_marker.len() * 2;
                buf = buf[keep..].to_vec();
            }
        }

        // Phase 2: feed data chunks to the PTY while opportunistically draining
        // output to catch early receiver failure or a wedged relay.
        let mut scanner = SentinelScanner::new(end_marker.to_vec());
        while let Some(chunk) = data_rx.recv().await {
            tokio::time::timeout(Duration::from_secs(60), self.write_raw(&chunk))
                .await
                .map_err(|_| {
                    anyhow::anyhow!("upload stalled: bastion stopped accepting data for 60s")
                })??;
            if let Some(code) = self.drain_and_scan_early(&mut scanner).await? {
                bail!(
                    "remote receiver exited early with code {code} (wire rejected or receiver died)"
                );
            }
        }

        // Phase 3: wait for the end sentinel (UUID-based, strict match).
        let pending = std::mem::take(&mut self.pending);
        if !pending.is_empty() {
            let (_, done) = scanner.feed(&pending);
            if done {
                let leftover = scanner.take_leftover();
                if !leftover.is_empty() {
                    self.pending.extend_from_slice(&leftover);
                }
                return Ok(scanner.exit_code());
            }
        }
        loop {
            let chunk = self.read_chunk().await?;
            let (_, done) = scanner.feed(&chunk);
            if done {
                let leftover = scanner.take_leftover();
                if !leftover.is_empty() {
                    self.pending.extend_from_slice(&leftover);
                }
                return Ok(scanner.exit_code());
            }
        }
    }

    /// Force-close the underlying channel with a timeout. Used for cleanup when
    /// the shell is in an unrecoverable state (e.g. raw mode + failed transfer).
    /// After this, the shell must be discarded — never returned to the cache.
    pub(crate) async fn force_close(&mut self) {
        if let Some(channel) = self.channel.take() {
            let _ = tokio::time::timeout(Duration::from_secs(3), channel.close()).await;
        }
    }

    /// Send a Ctrl-C to the PTY (interrupt a potentially stuck command).
    /// Best-effort, no await on output.
    pub(crate) async fn send_interrupt(&mut self) {
        if let Some(ch) = self.channel.as_mut() {
            let _ = ch.data(Cursor::new(b"\x03")).await;
        }
    }

    /// Byte-for-byte bidirectional passthrough: forward `stdin_rx` to the PTY and
    /// PTY output to `stdout_tx` until either side closes. `resize_rx` carries
    /// terminal resize events (cols, rows) applied to the PTY channel.
    ///
    /// Returns `(exit_code, Some(shell))` when the channel is still reusable
    /// (sentinel completed), else `(exit_code, None)` (channel closed/dead).
    pub(crate) async fn run_raw_passthrough(
        mut self,
        mut stdin_rx: mpsc::Receiver<Vec<u8>>,
        stdout_tx: mpsc::UnboundedSender<Vec<u8>>,
        mut resize_rx: mpsc::Receiver<(u32, u32)>,
        sentinel: Option<Vec<u8>>,
    ) -> (i32, Option<PtyShell>) {
        let mut exit_code = 0;
        let mut stdin_open = true;
        let mut resize_open = true;
        let mut scanner = sentinel.clone().map(SentinelScanner::new);
        let mut reusable = scanner.is_some();

        let pending = std::mem::take(&mut self.pending);
        if let Some(sc) = scanner.as_mut() {
            if !pending.is_empty() {
                let (forward, done) = sc.feed(&pending);
                if !forward.is_empty() {
                    let _ = stdout_tx.send(forward);
                }
                if done {
                    exit_code = sc.exit_code();
                    self.pending = sc.take_leftover();
                    return self.finish_passthrough(exit_code, reusable).await;
                }
            }
        } else if !pending.is_empty() {
            let _ = stdout_tx.send(pending);
        }

        loop {
            let Some(channel) = self.channel.as_mut() else {
                reusable = false;
                break;
            };
            tokio::select! {
                stdin = stdin_rx.recv(), if stdin_open => match stdin {
                    Some(data) => {
                        if channel.data(Cursor::new(data)).await.is_err() {
                            reusable = false;
                            break;
                        }
                    }
                    None => {
                        let _ = channel.eof().await;
                        stdin_open = false;
                    }
                },
                resize = resize_rx.recv(), if resize_open => match resize {
                    Some((cols, rows)) => {
                        let _ = channel.window_change(cols, rows, 0, 0).await;
                    }
                    None => resize_open = false,
                },
                msg = channel.wait() => match msg {
                    Some(ChannelMsg::Data { data }) => {
                        let chunk = data.to_vec();
                        if let Some(sc) = scanner.as_mut() {
                            let (forward, done) = sc.feed(&chunk);
                            if !forward.is_empty() && stdout_tx.send(forward).is_err() {
                                reusable = false;
                                break;
                            }
                            if done {
                                exit_code = sc.exit_code();
                                let leftover = sc.take_leftover();
                                self.pending = leftover;
                                return self.finish_passthrough(exit_code, reusable).await;
                            }
                        } else if stdout_tx.send(chunk).is_err() {
                            reusable = false;
                            break;
                        }
                    }
                    Some(ChannelMsg::ExtendedData { data, .. }) => {
                        if stdout_tx.send(data.to_vec()).is_err() {
                            reusable = false;
                            break;
                        }
                    }
                    Some(ChannelMsg::ExitStatus { exit_status }) => {
                        exit_code = exit_status as i32;
                    }
                    Some(ChannelMsg::ExitSignal { .. }) => {
                        exit_code = 255;
                        reusable = false;
                    }
                    Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => {
                        reusable = false;
                        break;
                    }
                    _ => {}
                },
            }
        }

        self.finish_passthrough(exit_code, reusable).await
    }

    async fn finish_passthrough(
        mut self,
        exit_code: i32,
        reusable: bool,
    ) -> (i32, Option<PtyShell>) {
        if reusable {
            (exit_code, Some(self))
        } else {
            if let Some(channel) = self.channel.take() {
                let _ = tokio::time::timeout(Duration::from_secs(3), channel.close()).await;
            }
            (exit_code, None)
        }
    }
}

pub(crate) async fn request_default_pty(
    channel: &russh::Channel<client::Msg>,
    phase_timeout: Duration,
) -> Result<()> {
    timeout(
        phase_timeout,
        channel.request_pty(
            true,
            DEFAULT_PTY_TERM,
            DEFAULT_PTY_COLS,
            DEFAULT_PTY_ROWS,
            0,
            0,
            &[],
        ),
    )
    .await
    .map_err(|_| anyhow!("timed out requesting jumpserver PTY"))??;
    Ok(())
}
