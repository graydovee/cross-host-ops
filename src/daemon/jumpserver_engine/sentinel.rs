// Exit-code sentinels, subshell command isolation, and strict streaming
// `SentinelScanner` for jumpserver PTY sessions.

use base64::Engine as _;

/// Wrap an arbitrary user command in an isolated subshell so `cd`, `export`,
/// `set -e`, `exit`, trailing `# comments`, and multiline commands can neither
/// mutate/kill the cached shell nor swallow the exit-status sentinel.
pub(super) fn wrap_isolated_exec_command(command: &str, marker: &str) -> String {
    if command.contains('\n') || command.contains('\r') {
        let encoded = base64::engine::general_purpose::STANDARD.encode(command.as_bytes());
        format!(
            "( eval \"$(printf '%s' '{encoded}' | base64 -d)\" ); status=$?; printf '{marker}:%s\\n' \"$status\""
        )
    } else {
        let escaped = command.replace('\'', "'\\''");
        format!("( eval '{escaped}' ); status=$?; printf '{marker}:%s\\n' \"$status\"")
    }
}

/// Generate a unique exit-code marker: `__XHO_E_{uuid}__`.
/// The UUID guarantees the marker cannot appear in user output.
pub(crate) fn make_marker() -> String {
    format!("__XHO_E_{}__", uuid::Uuid::new_v4().simple())
}

/// Search `buf` for `{marker}:{exit_code}\n`. Returns `(exit_code, cleaned_buf)`
/// where `cleaned_buf` is everything before the marker. If the marker is not
/// found, returns `(0, buf)`.
pub(super) fn extract_marker<'a>(buf: &'a [u8], marker: &[u8]) -> (i32, &'a [u8]) {
    if let Some(pos) = find_subslice(buf, marker)
        && let Some(status_start) = buf[pos + marker.len()..].strip_prefix(b":")
    {
        let line_end = status_start
            .iter()
            .position(|&b| b == b'\n')
            .unwrap_or(status_start.len());
        let code_str = std::str::from_utf8(&status_start[..line_end])
            .unwrap_or("0")
            .trim();
        let code = code_str.parse::<i32>().unwrap_or(0);
        return (code, &buf[..pos]);
    }
    (0, buf)
}

/// Find the first occurrence of `needle` in `haystack`.
pub(super) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Returns the length of the longest suffix of `buf` that is also a prefix of
/// `pattern`. This determines how many bytes to retain at a chunk boundary for
/// a potential marker match — e.g. if `buf` ends with `__` and `pattern` starts
/// with `__XHO_E_`, returns 2. Only non-zero when `buf` ends with characters
/// that begin the pattern, so in practice the hold is 0 for most chunks.
fn partial_suffix_match(buf: &[u8], pattern: &[u8]) -> usize {
    if pattern.len() <= 1 || buf.is_empty() {
        return 0;
    }
    let max = buf.len().min(pattern.len() - 1);
    (1..=max)
        .rev()
        .find(|&len| buf[buf.len() - len..] == pattern[..len])
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// SentinelScanner — strict streaming match for `marker:<digits>\n`
// ---------------------------------------------------------------------------

/// A streaming scanner that matches a sentinel `marker:<digits>\n` across an
/// arbitrary byte stream, forwarding everything before it and parsing the exit
/// code. Pure (no I/O) so it is unit-testable; `run_raw_passthrough` drives it.
///
/// The match is **strict**: the marker counts only when immediately followed by
/// `:` + one or more ASCII digits + `\n`. This is what keeps the echoed command
/// line — which contains the literal marker followed by `:%s` (printf format)
/// — from being mistaken for the real sentinel. A false occurrence is skipped
/// and scanning continues, so an incomplete echo drain degrades to "the user
/// sees the command line" rather than "empty output / premature exit".
pub(super) struct SentinelScanner {
    marker: Vec<u8>,
    hold: Vec<u8>,
    leftover: Vec<u8>,
    done: bool,
    exit_code: i32,
}

impl SentinelScanner {
    pub(super) fn new(marker: Vec<u8>) -> Self {
        Self {
            marker,
            hold: Vec::new(),
            leftover: Vec::new(),
            done: false,
            exit_code: 0,
        }
    }

    /// Feed one chunk of output. Returns `(bytes safe to forward now, done)`.
    /// When `done` is true the sentinel matched and [`Self::exit_code`] /
    /// [`Self::take_leftover`] are available.
    pub(super) fn feed(&mut self, chunk: &[u8]) -> (Vec<u8>, bool) {
        if self.done {
            return (Vec::new(), true);
        }
        self.hold.extend_from_slice(chunk);
        match find_sentinel(&self.hold, &self.marker) {
            SentinelFind::Confirmed { pos, code, end } => {
                let forward = self.hold[..pos].to_vec();
                self.leftover = self.hold[end..].to_vec();
                self.hold.clear();
                self.exit_code = code;
                self.done = true;
                (forward, true)
            }
            // A candidate marker is present but its `:digits\n` lookahead is
            // incomplete — hold back from the marker until more bytes arrive.
            SentinelFind::Incomplete(pos) => {
                let forward = self.hold[..pos].to_vec();
                self.hold.drain(..pos);
                (forward, false)
            }
            // No marker candidate; hold back only a possible partial-prefix suffix.
            SentinelFind::None => {
                let pm = partial_suffix_match(&self.hold, &self.marker);
                let safe = self.hold.len().saturating_sub(pm);
                let forward = self.hold[..safe].to_vec();
                self.hold.drain(..safe);
                (forward, false)
            }
        }
    }

    pub(super) fn exit_code(&self) -> i32 {
        self.exit_code
    }

    /// Bytes after the sentinel (e.g. the post-command shell prompt), used to
    /// return the shell to the session cache in a known state.
    pub(super) fn take_leftover(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.leftover)
    }
}

enum SentinelFind {
    /// Confirmed sentinel at `pos`; exit `code`; total consumed length is `end`.
    Confirmed { pos: usize, code: i32, end: usize },
    /// Marker at `pos` but the lookahead is incomplete (need more bytes).
    Incomplete(usize),
    /// No confirmed sentinel (no marker, or only false occurrences).
    None,
}

/// Search `buf` for the first confirmed `marker:digits\n`. False marker
/// occurrences (e.g. the echo, where the marker is followed by `:%s`) are
/// skipped so scanning can continue to the real sentinel.
fn find_sentinel(buf: &[u8], marker: &[u8]) -> SentinelFind {
    if marker.is_empty() {
        return SentinelFind::None;
    }
    let mut search_from = 0;
    while let Some(rel) = find_subslice(&buf[search_from..], marker) {
        let pos = search_from + rel;
        let after = &buf[pos + marker.len()..];
        match lookahead_sentinel(after) {
            Lookahead::Confirmed { code, consumed } => {
                return SentinelFind::Confirmed {
                    pos,
                    code,
                    end: pos + marker.len() + consumed,
                };
            }
            Lookahead::Incomplete => return SentinelFind::Incomplete(pos),
            Lookahead::Mismatch => {
                // False occurrence — skip past it and keep searching.
                search_from = pos + marker.len();
            }
        }
    }
    SentinelFind::None
}

enum Lookahead {
    Confirmed { code: i32, consumed: usize },
    Incomplete,
    Mismatch,
}

/// Inspect the bytes immediately following a marker occurrence (`after`).
fn lookahead_sentinel(after: &[u8]) -> Lookahead {
    match after.first() {
        None => return Lookahead::Incomplete,
        Some(&b':') => {}
        Some(_) => return Lookahead::Mismatch,
    }
    // Collect ASCII digits after the colon.
    let mut i = 1;
    while i < after.len() && after[i].is_ascii_digit() {
        i += 1;
    }
    let digit_count = i - 1;
    if digit_count == 0 {
        // No digit after ':'. Mismatch if more bytes follow, else incomplete.
        return if i < after.len() {
            Lookahead::Mismatch
        } else {
            Lookahead::Incomplete
        };
    }
    if i >= after.len() {
        return Lookahead::Incomplete; // digits present, waiting for the terminator
    }
    // Terminator: `\n` OR `\r\n`. A PTY translates `\n` -> `\r\n` (onlcr), so a
    // real bastion emits `marker:0\r\n`; requiring a bare `\n` here would reject
    // the CRLF form, leak the marker, and leave the session attached.
    let (term_len, matched) = match after[i] {
        b'\n' => (1, true),
        b'\r' if after.get(i + 1) == Some(&b'\n') => (2, true),
        // `\r` at the buffer boundary: wait for the following `\n` to confirm.
        b'\r' if i + 1 >= after.len() => return Lookahead::Incomplete,
        _ => (0, false),
    };
    if !matched {
        return Lookahead::Mismatch; // e.g. ":12x" or ":12:"
    }
    let code = std::str::from_utf8(&after[1..i])
        .ok()
        .and_then(|s| s.parse::<i32>().ok())
        .unwrap_or(0);
    // consumed = ':' + digits + terminator ('\n' or '\r\n')
    Lookahead::Confirmed {
        code,
        consumed: i + term_len,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(marker: &[u8], chunks: &[&[u8]]) -> (Vec<u8>, i32, Vec<u8>) {
        let mut sc = SentinelScanner::new(marker.to_vec());
        let mut out = Vec::new();
        let mut done = false;
        for chunk in chunks {
            if done {
                break;
            }
            let (forward, d) = sc.feed(chunk);
            out.extend_from_slice(&forward);
            done = d;
        }
        let code = if done { sc.exit_code() } else { -1 };
        let leftover = sc.take_leftover();
        (out, code, leftover)
    }

    #[test]
    fn scanner_strips_marker_present_in_first_chunk() {
        let marker = b"__XHO_E_test__";
        let feed = b"file1 file2\n__XHO_E_test__:0\ndevops@host:~$ ";
        let (out, code, leftover) = scan(marker, &[feed]);
        assert_eq!(out, b"file1 file2\n");
        assert_eq!(code, 0);
        assert_eq!(leftover, b"devops@host:~$ ");
    }

    #[test]
    fn scanner_matches_marker_split_across_chunks() {
        let marker = b"__XHO_E_test__";
        let (out, code, _leftover) =
            scan(marker, &[b"file1\n__XHO_E_t", b"est__:42\ndevops@host:~$ "]);
        assert_eq!(out, b"file1\n");
        assert_eq!(code, 42);
    }

    #[test]
    fn scanner_lookahead_split_across_chunks() {
        let marker = b"__XHO_E_test__";
        let (out, code, _leftover) = scan(marker, &[b"out__XHO_E_test__", b":7\nprompt$ "]);
        assert_eq!(out, b"out");
        assert_eq!(code, 7);
    }

    #[test]
    fn scanner_ignores_marker_in_echoed_command_line() {
        let marker = b"__XHO_E_test__";
        let echo = b"{ ls; }; status=$?; printf '__XHO_E_test__:%s\\n' \"$status\"\r\n";
        let output = b"file1\n__XHO_E_test__:0\n$ ";
        let (out, code, _leftover) = scan(marker, &[echo, output]);
        assert!(out.ends_with(b"file1\n"));
        assert!(find_subslice(&out, marker).is_some());
        assert_eq!(code, 0);
    }

    #[test]
    fn scanner_parses_nonzero_exit_codes() {
        let marker = b"__XHO_E_test__";
        let (_, code1, _) = scan(marker, &[b"__XHO_E_test__:1\n"]);
        assert_eq!(code1, 1);
        let (_, code255, _) = scan(marker, &[b"__XHO_E_test__:255\n"]);
        assert_eq!(code255, 255);
    }

    #[test]
    fn scanner_matches_crlf_terminator() {
        let marker = b"__XHO_E_test__";
        let (out, code, leftover) =
            scan(marker, &[b"file1\r\n__XHO_E_test__:0\r\ndevops@host:~$ "]);
        assert_eq!(out, b"file1\r\n");
        assert_eq!(code, 0);
        assert_eq!(leftover, b"devops@host:~$ ");
    }

    #[test]
    fn scanner_matches_crlf_split_before_newline() {
        let marker = b"__XHO_E_test__";
        let (out, code, _) = scan(marker, &[b"out__XHO_E_test__:0\r", b"\n$ "]);
        assert_eq!(out, b"out");
        assert_eq!(code, 0);
    }

    #[test]
    fn scanner_marker_at_start_forwards_nothing() {
        let marker = b"__XHO_E_test__";
        let (out, code, leftover) = scan(marker, &[b"__XHO_E_test__:0\nafter$ "]);
        assert!(out.is_empty());
        assert_eq!(code, 0);
        assert_eq!(leftover, b"after$ ");
    }

    #[test]
    fn scanner_without_marker_forwards_everything() {
        let marker = b"__XHO_E_test__";
        let (out, code, _) = scan(marker, &[b"abc", b"def", b"ghi"]);
        assert_eq!(out, b"abcdefghi");
        assert_eq!(code, -1);
    }

    #[test]
    fn scanner_holds_partial_marker_suffix() {
        let marker = b"__XHO_E_test__";
        let (out, code, _leftover) = scan(marker, &[b"data __XHO_E", b"_test__:0\n"]);
        assert_eq!(out, b"data ");
        assert_eq!(code, 0);
    }

    #[test]
    fn wrap_isolated_exec_command_isolates_comments_quotes_and_multiline() {
        let marker = "__XHO_E_m__";
        let with_comment = wrap_isolated_exec_command("cd /tmp && exit 7 # trailing", marker);
        assert_eq!(
            with_comment,
            "( eval 'cd /tmp && exit 7 # trailing' ); status=$?; printf '__XHO_E_m__:%s\\n' \"$status\""
        );

        let with_quote = wrap_isolated_exec_command("echo 'a b'", marker);
        assert_eq!(
            with_quote,
            "( eval 'echo '\\''a b'\\''' ); status=$?; printf '__XHO_E_m__:%s\\n' \"$status\""
        );

        let multiline = wrap_isolated_exec_command("echo line1\necho line2", marker);
        assert!(!multiline.contains('\n'));
        assert!(multiline.starts_with("( eval \"$(printf '%s' '"));
        assert!(multiline.contains("| base64 -d)\" ); status=$?; printf '__XHO_E_m__:%s\\n'"));
    }
}
