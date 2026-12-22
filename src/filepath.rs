//! Unified, OS-agnostic path handling.
//!
//! Paths flow between three contexts that each have different separator
//! expectations:
//!
//! - **Local filesystem** — must use the running OS's native separator
//!   (`\` on Windows, `/` on Unix). `std::path` handles this; we expose it via
//!   [`NormalizedPath::to_local`] and the [`local`] helpers.
//! - **Wire / remote** — a path string crossing to another host (the copy
//!   protocol frames, SFTP paths, jumpserver shell commands). The on-wire form
//!   is always forward-slash; the remote OS re-materializes it itself. We
//!   expose this via [`NormalizedPath::to_string_normalized`].
//! - **`host:path` operand** — the `xho cp`/`xho exec` target syntax parsed by
//!   [`spec::parse_remote`].
//!
//! [`NormalizedPath`] is the OS-neutral intermediate representation: a vector
//! of segments plus a kind (absolute / relative / Windows drive). It never
//! guesses the source OS from path content; the caller picks the construction
//! entry point that matches where the path came from.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};

// ---------------------------------------------------------------------------
// NormalizedPath
// ---------------------------------------------------------------------------

/// The structural "kind" of a path, independent of its segments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathKind {
    /// `/foo/bar` — POSIX-absolute.
    Absolute,
    /// `foo/bar` — no leading root.
    Relative,
    /// `C:\foo`, `C:/foo`, or `/C:/foo` — a Windows drive-absolute path. The
    /// drive letter is retained so the path can be re-materialized on Windows
    /// (`C:\…`), emitted as a normalized `C:/…` wire string, or formatted for
    /// Win32-OpenSSH SFTP (`/C:/…`).
    WindowsDrive(char),
    /// `\\server\share\foo` — a Windows UNC network share path.
    WindowsUnc { server: String, share: String },
}

/// An OS-agnostic path held as ordered segments plus a kind.
///
/// Construct from a string ([`Self::from_str`], heuristic separator detection)
/// or from a local [`Path`] ([`Self::from_local`], authoritative split by the
/// running OS). Re-materialize to the local filesystem ([`Self::to_local`]) or
/// to a wire string ([`Self::to_string_normalized`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NormalizedPath {
    pub(crate) segments: Vec<String>,
    pub(crate) kind: PathKind,
}

impl NormalizedPath {
    /// Parse a path string with heuristic separator detection (no OS hint).
    ///
    /// Prefix detection:
    /// - `\\server\share\…` → `WindowsUnc`
    /// - `/<letter>:` / `/<letter>:/…` / `/<letter>:\…` → `WindowsDrive` (Win32-OpenSSH SFTP form)
    /// - `<letter>:` / `<letter>:/…` / `<letter>:\…` → `WindowsDrive`
    /// - `/…` → `Absolute`
    /// - otherwise `Relative` (stripping a leading `./` or `.\`).
    pub fn from_str(s: &str) -> Self {
        if s.is_empty() {
            return Self {
                segments: Vec::new(),
                kind: PathKind::Relative,
            };
        }

        // Windows UNC path: `\\server\share[\rest]`.
        if let Some(rest) = s.strip_prefix(r"\\") {
            let mut parts = split_windows_segments(rest).into_iter();
            if let (Some(server), Some(share)) = (parts.next(), parts.next()) {
                return Self {
                    segments: parts.collect(),
                    kind: PathKind::WindowsUnc { server, share },
                };
            }
        }

        let bytes = s.as_bytes();

        // Win32-OpenSSH SFTP canonical drive prefix: `/C:/…`, `/C:\…`, or `/C:`.
        if bytes.len() >= 3
            && bytes[0] == b'/'
            && bytes[1].is_ascii_alphabetic()
            && bytes[2] == b':'
            && (bytes.len() == 3 || bytes[3] == b'/' || bytes[3] == b'\\')
        {
            let drive = bytes[1].to_ascii_uppercase() as char;
            let rest = &s[3..];
            return Self {
                segments: split_windows_segments(rest),
                kind: PathKind::WindowsDrive(drive),
            };
        }

        // Windows drive prefix: `C:\…`, `C:/…`, or bare `C:`.
        if bytes.len() >= 2
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes.len() == 2 || bytes[2] == b'\\' || bytes[2] == b'/')
        {
            let drive = bytes[0].to_ascii_uppercase() as char;
            let rest = &s[2..];
            return Self {
                segments: split_windows_segments(rest),
                kind: PathKind::WindowsDrive(drive),
            };
        }

        // Absolute POSIX: `/…`.
        if s.starts_with('/') {
            return Self {
                segments: split_segments(s),
                kind: PathKind::Absolute,
            };
        }

        // Strip a leading `.\` / `./` (current-dir prefix) before splitting.
        let s = if (s.starts_with("./") || s.starts_with(".\\")) && s.len() > 2 {
            &s[2..]
        } else {
            s
        };
        Self {
            segments: split_segments(s),
            kind: PathKind::Relative,
        }
    }

    /// Build from a local [`Path`], rejecting non-UTF-8 path components instead
    /// of silently dropping them.
    pub fn try_from_local(path: &Path) -> Result<Self> {
        use std::path::{Component, Prefix};

        let mut segments: Vec<String> = Vec::new();
        let mut kind = PathKind::Relative;
        for component in path.components() {
            match component {
                Component::Prefix(prefix) => match prefix.kind() {
                    Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => {
                        kind = PathKind::WindowsDrive((drive as char).to_ascii_uppercase());
                    }
                    Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
                        let server = server
                            .to_str()
                            .ok_or_else(|| {
                                anyhow!(
                                    "local UNC path contains non-UTF-8 server: {}",
                                    path.display()
                                )
                            })?
                            .to_string();
                        let share = share
                            .to_str()
                            .ok_or_else(|| {
                                anyhow!(
                                    "local UNC path contains non-UTF-8 share: {}",
                                    path.display()
                                )
                            })?
                            .to_string();
                        kind = PathKind::WindowsUnc { server, share };
                    }
                    _ => {
                        if let Some(s) = prefix.as_os_str().to_str() {
                            let s = s.trim_end_matches(':');
                            if s.len() == 1 && s.chars().next().unwrap().is_ascii_alphabetic() {
                                kind = PathKind::WindowsDrive(
                                    s.chars().next().unwrap().to_ascii_uppercase(),
                                );
                            }
                        }
                    }
                },
                Component::RootDir => {
                    if matches!(kind, PathKind::Relative) {
                        kind = PathKind::Absolute;
                    }
                }
                Component::CurDir => {}
                Component::ParentDir => segments.push("..".to_string()),
                Component::Normal(name) => {
                    let s = name.to_str().ok_or_else(|| {
                        anyhow!("local path contains non-UTF-8 segment: {}", path.display())
                    })?;
                    segments.push(s.to_string());
                }
            }
        }
        Ok(Self { segments, kind })
    }

    /// Build from a local [`Path`], split authoritatively by the running OS's
    /// `Path::components()`. Kept for backwards compatibility; prefer
    /// [`Self::try_from_local`] so non-UTF-8 segments surface as errors.
    pub fn from_local(path: &Path) -> Self {
        use std::path::{Component, Prefix};

        let mut segments: Vec<String> = Vec::new();
        let mut kind = PathKind::Relative;
        for component in path.components() {
            match component {
                Component::Prefix(prefix) => match prefix.kind() {
                    Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => {
                        kind = PathKind::WindowsDrive((drive as char).to_ascii_uppercase());
                    }
                    Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
                        if let (Some(server), Some(share)) = (server.to_str(), share.to_str()) {
                            kind = PathKind::WindowsUnc {
                                server: server.to_string(),
                                share: share.to_string(),
                            };
                        }
                    }
                    _ => {
                        if let Some(s) = prefix.as_os_str().to_str() {
                            let s = s.trim_end_matches(':');
                            if s.len() == 1 && s.chars().next().unwrap().is_ascii_alphabetic() {
                                kind = PathKind::WindowsDrive(
                                    s.chars().next().unwrap().to_ascii_uppercase(),
                                );
                            }
                        }
                    }
                },
                Component::RootDir => {
                    if matches!(kind, PathKind::Relative) {
                        kind = PathKind::Absolute;
                    }
                }
                Component::CurDir => {}
                Component::ParentDir => segments.push("..".to_string()),
                Component::Normal(name) => {
                    if let Some(s) = name.to_str() {
                        segments.push(s.to_string());
                    }
                }
            }
        }
        Self { segments, kind }
    }

    /// Re-materialize to the local filesystem using the running OS's native
    /// separator. Use this immediately before any local fs operation.
    pub fn to_local(&self) -> PathBuf {
        let mut pb = match &self.kind {
            PathKind::WindowsDrive(drive) => {
                #[cfg(windows)]
                {
                    PathBuf::from(format!("{drive}:\\"))
                }
                #[cfg(not(windows))]
                {
                    PathBuf::from(format!("{drive}:/"))
                }
            }
            PathKind::WindowsUnc { server, share } => {
                #[cfg(windows)]
                {
                    PathBuf::from(format!("\\\\{server}\\{share}\\"))
                }
                #[cfg(not(windows))]
                {
                    PathBuf::from(format!("//{server}/{share}"))
                }
            }
            PathKind::Absolute => {
                #[cfg(windows)]
                {
                    PathBuf::from("\\")
                }
                #[cfg(not(windows))]
                {
                    PathBuf::from("/")
                }
            }
            PathKind::Relative => PathBuf::new(),
        };
        for seg in &self.segments {
            if seg == ".." {
                if matches!(self.kind, PathKind::Relative)
                    && (pb.as_os_str().is_empty()
                        || pb.components().next_back() == Some(std::path::Component::ParentDir))
                {
                    pb.push("..");
                } else {
                    pb.pop();
                }
            } else if !seg.is_empty() {
                pb.push(seg);
            }
        }
        pb
    }

    /// Emit the wire/remote form: always forward-slash, regardless of host OS.
    pub fn to_string_normalized(&self) -> String {
        let mut out = String::new();
        match &self.kind {
            PathKind::WindowsDrive(drive) => {
                out.push(*drive);
                out.push(':');
                if self.segments.is_empty() {
                    out.push('/');
                    return out;
                }
                // Each segment is prefixed with '/', so `C:` + `/foo` = `C:/foo`.
                for seg in &self.segments {
                    out.push('/');
                    out.push_str(seg);
                }
                return out;
            }
            PathKind::WindowsUnc { server, share } => {
                out.push_str("//");
                out.push_str(server);
                out.push('/');
                out.push_str(share);
                for seg in &self.segments {
                    out.push('/');
                    out.push_str(seg);
                }
                return out;
            }
            PathKind::Absolute => out.push('/'),
            PathKind::Relative => {}
        }
        for (i, seg) in self.segments.iter().enumerate() {
            if i > 0 {
                out.push('/');
            }
            out.push_str(seg);
        }
        out
    }

    /// Emit the SFTP wire path. Windows drive paths use Win32-OpenSSH's
    /// canonical leading-slash form (`/C:/Users/…`, `/C:/`); all other paths
    /// use [`Self::to_string_normalized`].
    pub fn to_sftp_path(&self) -> String {
        match &self.kind {
            PathKind::WindowsDrive(_) => format!("/{}", self.to_string_normalized()),
            _ => self.to_string_normalized(),
        }
    }

    /// True when this path represents a Windows drive root (`C:/`) or UNC
    /// share root (`//server/share`) with no sub-segments — callers creating
    /// remote ancestor directories must stop before attempting `mkdir` on it.
    pub fn is_drive_root(&self) -> bool {
        matches!(
            self.kind,
            PathKind::WindowsDrive(_) | PathKind::WindowsUnc { .. }
        ) && self.segments.is_empty()
    }

    /// Append a segment (string join; does not use `Path::join`).
    #[must_use]
    pub fn join(mut self, other: &str) -> Self {
        let extra = Self::from_str(other);
        self.segments.extend(extra.segments);
        self
    }

    /// The final segment, if any.
    pub fn basename(&self) -> Option<&str> {
        self.segments.last().map(String::as_str)
    }

    /// The path minus its final segment, if there was one.
    pub fn parent(&self) -> Option<Self> {
        if self.segments.is_empty() {
            return None;
        }
        let mut clone = self.clone();
        clone.segments.pop();
        Some(clone)
    }

    /// Whether the path is rooted (absolute, Windows drive, or UNC share).
    pub fn is_absolute(&self) -> bool {
        matches!(
            self.kind,
            PathKind::Absolute | PathKind::WindowsDrive(_) | PathKind::WindowsUnc { .. }
        )
    }

    /// Validate that this path is a *relative* wire path (no `..`, not rooted).
    /// Used by the copy-frame protocol to reject traversal/escape.
    pub fn validate_relative(&self) -> Result<()> {
        if !matches!(self.kind, PathKind::Relative) {
            bail!(
                "copy frame relative path must not be absolute: {}",
                self.to_string_normalized()
            );
        }
        if self.segments.iter().any(|s| s == "..") {
            bail!(
                "copy frame relative path must not contain `..`: {}",
                self.to_string_normalized()
            );
        }
        Ok(())
    }

    /// Number of segments (mainly for tests/diagnostics).
    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }
}

/// Validate a path received from the copy wire protocol.
///
/// Wire paths are slash-separated. Backslashes and drive-relative forms are
/// rejected as well so a path cannot become traversable when it is materialized
/// on a Windows host.
pub fn validate_wire_relative_path(path: &str) -> Result<()> {
    if path.starts_with('/') || path.starts_with('\\') {
        bail!("copy frame relative path must not be rooted: {path}");
    }
    if path.len() >= 2 && path.as_bytes()[0].is_ascii_alphabetic() && path.as_bytes()[1] == b':' {
        bail!("copy frame relative path must not contain a drive prefix: {path}");
    }
    if path.split(['/', '\\']).any(|segment| segment == "..") {
        bail!("copy frame relative path must not contain `..`: {path}");
    }
    if path.contains('\0') {
        bail!("copy frame relative path must not contain NUL");
    }
    NormalizedPath::from_str(path).validate_relative()
}

/// Validate a symlink target received from the copy wire protocol.
pub fn validate_wire_symlink_target(target: &str) -> Result<()> {
    if target.is_empty() {
        bail!("copy frame symlink target must not be empty");
    }
    validate_wire_relative_path(target)
}

/// Validate that a relative wire path's segments are safe to materialize on a
/// Windows filesystem (no reserved DOS device names, no illegal Windows
/// filename characters, no trailing dots/spaces).
#[allow(dead_code)] // used for Windows target/host materialization validation.
pub fn validate_windows_materializable_path(path: &str) -> Result<()> {
    for segment in path.split(['/', '\\']).filter(|s| !s.is_empty()) {
        if segment.ends_with('.') || segment.ends_with(' ') {
            bail!("path segment has trailing dot or space invalid on Windows: {segment:?}");
        }
        if segment
            .chars()
            .any(|c| (c as u32) < 0x20 || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
        {
            bail!("path segment contains character invalid on Windows: {segment:?}");
        }
        let stem = segment.split('.').next().unwrap_or(segment);
        let upper = stem.to_ascii_uppercase();
        let is_reserved = matches!(
            upper.as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        );
        if is_reserved {
            bail!("path segment uses a Windows reserved device name: {segment:?}");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Copy-protocol helpers (migrated from copy_frames.rs)
// ---------------------------------------------------------------------------

/// Return a trimmed value, falling back to `fallback` when empty/whitespace.
pub fn non_empty_name(value: &str, fallback: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

/// The basename of a copy-frame entry name (the last segment of a wire
/// relative path), falling back to `source_name` / `fallback` when empty.
pub fn copy_entry_name(relative_path: &str, source_name: &str, fallback: &str) -> String {
    NormalizedPath::from_str(relative_path)
        .basename()
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .or_else(|| (!source_name.trim().is_empty()).then(|| source_name.trim().to_string()))
        .unwrap_or_else(|| fallback.to_string())
}

/// The basename of a local path string.
pub fn local_basename(path: &Path) -> Result<String> {
    path.file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .map(ToString::to_string)
        .ok_or_else(|| anyhow!("failed to derive basename from {}", path.display()))
}

/// Whether a local path exists and is a directory.
pub async fn path_is_existing_dir(path: &Path) -> Result<bool> {
    match tokio::fs::metadata(path).await {
        Ok(metadata) => Ok(metadata.is_dir()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("failed to inspect {}", path.display())),
    }
}

/// Validate that a local upload source exists (and is not a non-recursive dir).
pub async fn validate_upload_source(path: &Path, recursive: bool) -> Result<()> {
    let metadata = tokio::fs::symlink_metadata(path)
        .await
        .with_context(|| format!("failed to inspect upload source {}", path.display()))?;
    if metadata.is_dir() && !recursive {
        bail!(
            "{} is a directory; use -r to copy directories",
            path.display()
        );
    }
    Ok(())
}

/// Split a Windows path remainder on both `\` and `/` uniformly.
fn split_windows_segments(s: &str) -> Vec<String> {
    s.split(['\\', '/'])
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect()
}

/// Split a separator-bearing string into segments per the heuristic:
/// backslash-only → split on `\`; forward-slash present → split on `/` only.
fn split_segments(s: &str) -> Vec<String> {
    let has_forward = s.contains('/');
    let has_back = s.contains('\\');
    if has_back && !has_forward {
        // Backslash is the separator.
        s.split('\\')
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect()
    } else {
        // Forward slash is the separator (whether or not backslashes appear).
        // Backslashes inside a segment are preserved verbatim.
        s.split('/')
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect()
    }
}

// ---------------------------------------------------------------------------
// spec: host:path operand parsing
// ---------------------------------------------------------------------------

pub mod spec {
    use super::NormalizedPath;

    /// A parsed `host:path` / `gateway:host:path` operand.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct RemoteSpec {
        /// The target — a bare host alias or a multi-hop `gateway:host`.
        pub target: String,
        /// The path portion, as a [`NormalizedPath`].
        pub path: NormalizedPath,
    }

    /// Parse a `host:path` / `gw:host:path` / `user@host:path` operand string.
    ///
    /// Returns `None` when `value` is a local path:
    /// - Windows drive paths (`C:\…`, `C:/…`, `C:foo`, `C:~\foo`)
    /// - Windows UNC paths (`\\server\share`)
    /// - POSIX absolute paths (`/…`)
    /// - Explicit relative local paths (`./…`, `.\…`, `../…`, `..\…`)
    ///
    /// Otherwise prefers the rightmost `:` (outside IPv6 `[...]`) whose right
    /// side begins an unambiguous path (`/`, `~`, `<letter>:[/\]`, `./`, `.\`,
    /// `../`, `..\`) and whose left side is a valid target chain. If none
    /// matches, falls back to the rightmost `:` whose left side is a valid
    /// multi-char target chain and right side is a non-empty relative path
    /// (supporting `win:test.txt`, `grayd@192.168.5.127:Desktop\a.txt`,
    /// `gw:win:sub/file`).
    pub fn parse_remote(value: &str) -> Option<RemoteSpec> {
        if value.is_empty() {
            return None;
        }
        let bytes = value.as_bytes();

        // Reject unambiguous local paths first:
        // - POSIX absolute `/...`
        // - Windows UNC `\\...`
        // - Explicit relative `./`, `.\`, `../`, `..\`
        // - Windows drive-absolute or drive-relative (`C:\...`, `C:/...`, `C:foo`, `C:~\foo`)
        if bytes[0] == b'/' || value.starts_with(r"\\") {
            return None;
        }
        if value.starts_with("./")
            || value.starts_with(r".\")
            || value.starts_with("../")
            || value.starts_with(r"..\")
        {
            return None;
        }
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return None;
        }

        // Collect all colon indices outside bracketed IPv6 literals (`[...]`).
        let colons = colons_outside_brackets(value);
        if colons.is_empty() {
            return None;
        }

        // Pass 1: scan from right for the last colon whose right side starts
        // with an unambiguous path indicator and whose left side is a valid target.
        // Skip the colon inside a Windows drive prefix (`:<letter>:/` or `:<letter>:\`)
        // so `win:C:/Users/...` splits at `win` rather than `win:C`.
        for &idx in colons.iter().rev() {
            if is_windows_drive_colon(value, idx) {
                continue;
            }
            let target = &value[..idx];
            let rest = &value[idx + 1..];
            if !rest.is_empty()
                && looks_like_unambiguous_path_start(rest)
                && is_valid_target(target)
            {
                return Some(RemoteSpec {
                    target: target.to_string(),
                    path: NormalizedPath::from_str(rest),
                });
            }
        }

        // Pass 2: fallback for relative remote paths (`win:file.txt`,
        // `grayd@192.168.5.127:Desktop\a.txt`, `gw:win:sub/file`). Split at
        // the rightmost colon where the left side is a valid target chain.
        let &last_colon = colons.last()?;
        let target = &value[..last_colon];
        let rest = &value[last_colon + 1..];
        if rest.is_empty() || !is_valid_target(target) {
            return None;
        }
        Some(RemoteSpec {
            target: target.to_string(),
            path: NormalizedPath::from_str(rest),
        })
    }

    fn colons_outside_brackets(s: &str) -> Vec<usize> {
        let mut out = Vec::new();
        let mut in_brackets = false;
        for (idx, b) in s.bytes().enumerate() {
            match b {
                b'[' => in_brackets = true,
                b']' => in_brackets = false,
                b':' if !in_brackets => out.push(idx),
                _ => {}
            }
        }
        out
    }

    /// True when the colon at `colon_idx` is the drive-letter separator of a
    /// remote Windows path (`:<letter>:/...` or `:<letter>:\...`) rather than
    /// a target/path delimiter.
    fn is_windows_drive_colon(value: &str, colon_idx: usize) -> bool {
        let bytes = value.as_bytes();
        colon_idx >= 2
            && bytes[colon_idx - 2] == b':'
            && bytes[colon_idx - 1].is_ascii_alphabetic()
            && bytes
                .get(colon_idx + 1)
                .is_some_and(|&b| b == b'/' || b == b'\\')
    }

    /// Whether a string begins with an unambiguous path indicator:
    /// `/` (POSIX absolute or Win32-OpenSSH `/C:/…`), `~` (home),
    /// `<letter>:[/\]` (Windows drive), or `./` / `.\` / `../` / `..\`.
    fn looks_like_unambiguous_path_start(s: &str) -> bool {
        let bytes = s.as_bytes();
        if bytes.is_empty() {
            return false;
        }
        if bytes[0] == b'/' || bytes[0] == b'~' {
            return true;
        }
        if s.starts_with("./")
            || s.starts_with(r".\")
            || s.starts_with("../")
            || s.starts_with(r"..\")
        {
            return true;
        }
        // `<letter>:\` or `<letter>:/`
        bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/')
    }

    /// A target is a non-empty chain of `[user@]host` hops separated by `:`
    /// (allowing bracketed IPv6 hosts `[::1]`). It must not contain `/` or `\`.
    fn is_valid_target(target: &str) -> bool {
        if target.is_empty() || target == "." || target == ".." {
            return false;
        }
        if target.contains('/') || target.contains('\\') {
            return false;
        }
        // Split hops on colons outside `[...]` brackets.
        let mut hops = Vec::new();
        let mut start = 0usize;
        let mut in_brackets = false;
        for (idx, b) in target.bytes().enumerate() {
            match b {
                b'[' => in_brackets = true,
                b']' => in_brackets = false,
                b':' if !in_brackets => {
                    hops.push(&target[start..idx]);
                    start = idx + 1;
                }
                _ => {}
            }
        }
        if in_brackets {
            return false;
        }
        hops.push(&target[start..]);
        hops.iter().all(|hop| is_valid_hop(hop))
    }

    fn is_valid_hop(hop: &str) -> bool {
        if hop.is_empty() {
            return false;
        }
        let host = match hop.split_once('@') {
            Some((user, host)) => {
                if user.is_empty() || !user.chars().all(is_host_char) {
                    return false;
                }
                host
            }
            None => hop,
        };
        if host.is_empty() {
            return false;
        }
        if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            !inner.is_empty()
                && inner
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.' | '%'))
        } else {
            host.chars().all(is_host_char)
        }
    }

    fn is_host_char(c: char) -> bool {
        c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')
    }
}

// ---------------------------------------------------------------------------
// local: filesystem-default helpers (config paths, tilde expansion)
// ---------------------------------------------------------------------------

pub mod local {
    use std::path::PathBuf;

    use anyhow::{Result, anyhow};
    use home::home_dir;

    /// `~`-expansion of a config path string (`~` → home, `~/x` or `~\x` → home/x).
    pub fn expand_tilde(value: &str) -> Result<String> {
        if value == "~" {
            return Ok(home_dir()
                .ok_or_else(|| anyhow!("home directory not found"))?
                .display()
                .to_string());
        }
        if let Some(rest) = value
            .strip_prefix("~/")
            .or_else(|| value.strip_prefix(r"~\"))
        {
            let mut joined = home_dir().ok_or_else(|| anyhow!("home directory not found"))?;
            for seg in rest.split(['/', '\\']).filter(|s| !s.is_empty()) {
                joined.push(seg);
            }
            return Ok(joined.display().to_string());
        }
        Ok(value.to_string())
    }

    /// The current user's home directory, if known.
    #[allow(dead_code)] // part of the public path API; used by future helpers.
    pub fn home_root() -> Option<PathBuf> {
        home_dir()
    }

    pub fn default_xho_root() -> PathBuf {
        home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".xho")
    }

    /// Alias retained for callers expecting the historical name.
    pub fn default_root_dir() -> PathBuf {
        default_xho_root()
    }

    pub fn default_config_path() -> PathBuf {
        default_xho_root().join("config.toml")
    }

    pub fn default_client_config_path() -> PathBuf {
        default_xho_root().join("client.toml")
    }

    pub fn default_known_hosts_path() -> PathBuf {
        default_xho_root().join("known_hosts")
    }

    pub fn default_vault_path() -> PathBuf {
        default_xho_root().join("secrets")
    }

    pub fn default_tcp_lock_file() -> String {
        "~/.xho/xhod.tcp".to_string()
    }

    /// Default Unix-domain socket path (Unix only; empty placeholder on Windows
    /// where the TCP control channel is the default transport).
    #[cfg(unix)]
    pub fn default_socket_path() -> String {
        if unsafe { libc::geteuid() } == 0 {
            "/var/run/xho/xhod.sock".to_string()
        } else {
            "~/.xho/xhod.sock".to_string()
        }
    }

    #[cfg(not(unix))]
    pub fn default_socket_path() -> String {
        String::new()
    }

    /// The basename of a path string, splitting on either separator.
    #[allow(dead_code)] // part of the public path API.
    pub fn basename(path: &str) -> &str {
        path.rsplit(['/', '\\'])
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(path)
    }
}

// ---------------------------------------------------------------------------
// quote: legacy re-export shim for shell_quote (canonical home: daemon::shell)
// ---------------------------------------------------------------------------

pub mod quote {
    pub fn shell_quote(arg: &str) -> String {
        crate::daemon::shell::shell_quote(arg)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use PathKind::*;

    fn segs(parts: &[&str], kind: PathKind) -> NormalizedPath {
        NormalizedPath {
            segments: parts.iter().map(|s| s.to_string()).collect(),
            kind,
        }
    }

    // --- from_str separator heuristics ---

    #[test]
    fn from_str_backslash_only_splits_on_backslash() {
        assert_eq!(
            NormalizedPath::from_str(r"foo\bar"),
            segs(&["foo", "bar"], Relative)
        );
    }

    #[test]
    fn from_str_forward_only_splits_on_forward() {
        assert_eq!(
            NormalizedPath::from_str("foo/bar"),
            segs(&["foo", "bar"], Relative)
        );
    }

    #[test]
    fn from_str_both_uses_forward_keeps_backslash_in_segment() {
        // `foo/bar\baz` → [foo, bar\baz] — the backslash stays in the segment.
        assert_eq!(
            NormalizedPath::from_str(r"foo/bar\baz"),
            segs(&["foo", r"bar\baz"], Relative)
        );
    }

    #[test]
    fn from_strips_dot_slash_prefix() {
        assert_eq!(
            NormalizedPath::from_str("./x/y"),
            segs(&["x", "y"], Relative)
        );
        assert_eq!(
            NormalizedPath::from_str(r".\x\y"),
            segs(&["x", "y"], Relative)
        );
    }

    #[test]
    fn from_str_windows_drive_absolute() {
        assert_eq!(
            NormalizedPath::from_str(r"C:\foo"),
            segs(&["foo"], WindowsDrive('C'))
        );
        assert_eq!(
            NormalizedPath::from_str("D:/bar/baz"),
            segs(&["bar", "baz"], WindowsDrive('D'))
        );
    }

    #[test]
    fn from_str_posix_absolute() {
        assert_eq!(
            NormalizedPath::from_str("/tmp/x"),
            segs(&["tmp", "x"], Absolute)
        );
    }

    #[test]
    fn from_str_empty() {
        assert_eq!(NormalizedPath::from_str(""), segs(&[], Relative));
    }

    // --- accessors ---

    #[test]
    fn basename_and_parent() {
        let p = NormalizedPath::from_str("/a/b/c");
        assert_eq!(p.basename(), Some("c"));
        assert_eq!(p.parent(), Some(segs(&["a", "b"], Absolute)));
        assert_eq!(p.parent().unwrap().parent(), Some(segs(&["a"], Absolute)));
    }

    #[test]
    fn join_pushes_segments() {
        let p = NormalizedPath::from_str("/a").join("b/c");
        assert_eq!(p, segs(&["a", "b", "c"], Absolute));
    }

    // --- materialization ---

    #[test]
    fn to_string_normalized_always_forward() {
        assert_eq!(
            NormalizedPath::from_str(r"a\b").to_string_normalized(),
            "a/b"
        );
        assert_eq!(
            NormalizedPath::from_str(r"C:\foo").to_string_normalized(),
            "C:/foo"
        );
        assert_eq!(
            NormalizedPath::from_str("/a/b").to_string_normalized(),
            "/a/b"
        );
    }

    #[test]
    fn validate_relative_rejects_absolute_and_parent() {
        assert!(NormalizedPath::from_str("a/b").validate_relative().is_ok());
        assert!(
            NormalizedPath::from_str("../a")
                .validate_relative()
                .is_err()
        );
        assert!(NormalizedPath::from_str("/a").validate_relative().is_err());
        assert!(
            NormalizedPath::from_str(r"C:\a")
                .validate_relative()
                .is_err()
        );
    }

    #[test]
    fn wire_copy_paths_reject_cross_platform_traversal() {
        assert!(validate_wire_relative_path("safe/file").is_ok());
        assert!(validate_wire_relative_path("../outside").is_err());
        assert!(validate_wire_relative_path("safe/../../outside").is_err());
        assert!(validate_wire_relative_path(r"..\outside").is_err());
        assert!(validate_wire_relative_path("C:/outside").is_err());
        assert!(validate_wire_symlink_target("/outside").is_err());
        assert!(validate_wire_symlink_target("safe/../outside").is_err());
    }

    // --- spec::parse_remote ---

    #[test]
    fn parse_remote_single_hop() {
        let r = spec::parse_remote("host1:/tmp/x").unwrap();
        assert_eq!(r.target, "host1");
        assert_eq!(r.path, segs(&["tmp", "x"], Absolute));
    }

    #[test]
    fn parse_remote_multi_hop_keeps_interior_colon() {
        let r = spec::parse_remote("gw:host1:/tmp/x").unwrap();
        assert_eq!(r.target, "gw:host1");
        assert_eq!(r.path, segs(&["tmp", "x"], Absolute));
    }

    #[test]
    fn parse_remote_local_windows_drive_is_none() {
        assert!(spec::parse_remote(r"C:\Users\me").is_none());
        assert!(spec::parse_remote("C:/Users/me").is_none());
        assert!(spec::parse_remote(r"D:\tmp").is_none());
    }

    #[test]
    fn parse_remote_host_windows_path() {
        let r = spec::parse_remote(r"win-srv:C:\Users\x").unwrap();
        assert_eq!(r.target, "win-srv");
        assert_eq!(r.path.kind, WindowsDrive('C'));
        assert_eq!(r.path.to_string_normalized(), "C:/Users/x");
    }

    #[test]
    fn parse_remote_rejects_bad_target() {
        assert!(spec::parse_remote("/tmp/x:foo").is_none()); // target contains /
        assert!(spec::parse_remote("host:").is_none()); // empty path
        assert!(spec::parse_remote(":/x").is_none()); // empty target
    }

    // --- quote ---

    #[test]
    fn shell_quote_escapes() {
        assert_eq!(quote::shell_quote("plain"), "'plain'");
        assert_eq!(quote::shell_quote("a'b"), "'a'\\''b'");
        assert_eq!(quote::shell_quote(""), "''");
    }

    #[test]
    fn shell_basename_works() {
        assert_eq!(
            crate::daemon::shell::shell_basename("/usr/bin/bash"),
            "bash"
        );
        assert_eq!(
            crate::daemon::shell::shell_basename(r"C:\dir\cmd.exe"),
            "cmd.exe"
        );
    }

    // --- local ---

    #[test]
    fn local_basename_splits_either_separator() {
        assert_eq!(local::basename("/a/b"), "b");
        assert_eq!(local::basename(r"a\b"), "b");
        assert_eq!(local::basename("plain"), "plain");
    }

    #[test]
    fn defaults_live_under_xho_root() {
        assert!(local::default_config_path().ends_with(".xho/config.toml"));
        assert!(local::default_known_hosts_path().ends_with(".xho/known_hosts"));
        assert_eq!(local::default_tcp_lock_file(), "~/.xho/xhod.tcp");
    }

    #[test]
    fn windows_drive_and_sftp_forms_normalize_and_materialize() {
        let win = NormalizedPath::from_str(r"C:\Users\grayd\a.txt");
        assert_eq!(win, segs(&["Users", "grayd", "a.txt"], WindowsDrive('C')));
        assert_eq!(win.to_string_normalized(), "C:/Users/grayd/a.txt");
        assert_eq!(win.to_sftp_path(), "/C:/Users/grayd/a.txt");

        // Win32-OpenSSH SFTP leading-slash drive form.
        let sftp_win = NormalizedPath::from_str("/C:/Users/grayd/a.txt");
        assert_eq!(sftp_win, win);

        // Mixed separators inside a Windows drive path.
        let mixed = NormalizedPath::from_str(r"c:\Users/grayd\sub/file.bin");
        assert_eq!(
            mixed,
            segs(&["Users", "grayd", "sub", "file.bin"], WindowsDrive('C'))
        );

        // Empty drive root emits `C:/` (never drive-relative `C:`) and is_drive_root.
        let root = NormalizedPath::from_str(r"C:\");
        assert!(root.is_drive_root());
        assert_eq!(root.to_string_normalized(), "C:/");
        assert_eq!(root.to_sftp_path(), "/C:/");

        // `to_local` never emits drive-relative `C:Users`.
        let local_str = win.to_local().to_string_lossy().to_string();
        #[cfg(windows)]
        assert_eq!(local_str, r"C:\Users\grayd\a.txt");
        #[cfg(not(windows))]
        assert_eq!(local_str, "C:/Users/grayd/a.txt");
    }

    #[test]
    fn windows_unc_paths_parse_and_roundtrip() {
        let unc = NormalizedPath::from_str(r"\\filesrv\share\dir\a.txt");
        assert_eq!(
            unc.kind,
            WindowsUnc {
                server: "filesrv".to_string(),
                share: "share".to_string(),
            }
        );
        assert_eq!(unc.segments, vec!["dir", "a.txt"]);
        assert!(unc.is_absolute());
        assert!(!unc.is_drive_root());
        assert_eq!(unc.to_string_normalized(), "//filesrv/share/dir/a.txt");

        let unc_root = NormalizedPath::from_str(r"\\filesrv\share");
        assert!(unc_root.is_drive_root());
        assert_eq!(unc_root.to_string_normalized(), "//filesrv/share");
    }

    #[test]
    fn parse_remote_handles_windows_targets_user_at_host_and_relative_paths() {
        // user@ip + Windows drive path (both backslash and forward-slash forms)
        let r = spec::parse_remote(r"grayd@192.168.5.127:C:\Users\grayd\a.txt").unwrap();
        assert_eq!(r.target, "grayd@192.168.5.127");
        assert_eq!(
            r.path,
            segs(&["Users", "grayd", "a.txt"], WindowsDrive('C'))
        );

        let r = spec::parse_remote("grayd@192.168.5.127:C:/Users/grayd/b.txt").unwrap();
        assert_eq!(r.target, "grayd@192.168.5.127");
        assert_eq!(
            r.path,
            segs(&["Users", "grayd", "b.txt"], WindowsDrive('C'))
        );

        // Single-hop and multi-hop forward-slash Windows drive paths (must not
        // mis-split as target="win:C", path="/Users/...").
        let r = spec::parse_remote("win:C:/Users/grayd/b.txt").unwrap();
        assert_eq!(r.target, "win");
        assert_eq!(
            r.path,
            segs(&["Users", "grayd", "b.txt"], WindowsDrive('C'))
        );

        let r = spec::parse_remote("gw:win:C:/Users/grayd/b.txt").unwrap();
        assert_eq!(r.target, "gw:win");
        assert_eq!(
            r.path,
            segs(&["Users", "grayd", "b.txt"], WindowsDrive('C'))
        );

        // Win32-OpenSSH leading-slash SFTP drive form.
        let r = spec::parse_remote("win:/C:/Users/grayd/c.txt").unwrap();
        assert_eq!(r.target, "win");
        assert_eq!(
            r.path,
            segs(&["Users", "grayd", "c.txt"], WindowsDrive('C'))
        );

        // multi-hop + Windows backslash drive path
        let r = spec::parse_remote(r"gw:winhost:C:\Users\grayd\a.txt").unwrap();
        assert_eq!(r.target, "gw:winhost");
        assert_eq!(
            r.path,
            segs(&["Users", "grayd", "a.txt"], WindowsDrive('C'))
        );

        // relative remote paths
        let r = spec::parse_remote("win:test.txt").unwrap();
        assert_eq!(r.target, "win");
        assert_eq!(r.path, segs(&["test.txt"], Relative));

        let r = spec::parse_remote(r"grayd@192.168.5.127:Desktop\a.txt").unwrap();
        assert_eq!(r.target, "grayd@192.168.5.127");
        assert_eq!(r.path, segs(&["Desktop", "a.txt"], Relative));

        let r = spec::parse_remote("gw:win:sub/file").unwrap();
        assert_eq!(r.target, "gw:win");
        assert_eq!(r.path, segs(&["sub", "file"], Relative));

        // IPv6 host
        let r = spec::parse_remote("[::1]:/tmp/x").unwrap();
        assert_eq!(r.target, "[::1]");
        assert_eq!(r.path, segs(&["tmp", "x"], Absolute));

        // Local paths must return None
        assert!(spec::parse_remote(r"C:foo").is_none());
        assert!(spec::parse_remote(r"C:~\foo").is_none());
        assert!(spec::parse_remote(r"\\server\share\a.txt").is_none());
        assert!(spec::parse_remote("./foo:bar").is_none());
        assert!(spec::parse_remote(r".\foo:bar").is_none());
        assert!(spec::parse_remote("../foo:bar").is_none());
    }

    #[test]
    fn expand_tilde_handles_backslash_and_forward_slash() {
        let forward = local::expand_tilde("~/.ssh/id_ed25519").unwrap();
        let backward = local::expand_tilde(r"~\.ssh\id_ed25519").unwrap();
        assert_eq!(forward, backward);
        assert!(!backward.starts_with('~'));
    }

    #[test]
    fn windows_materializable_path_validation_rejects_reserved_and_illegal_chars() {
        assert!(validate_windows_materializable_path("dir/safe_file.txt").is_ok());
        assert!(validate_windows_materializable_path("dir/CON").is_err());
        assert!(validate_windows_materializable_path("dir/nul.txt").is_err());
        assert!(validate_windows_materializable_path("dir/COM1").is_err());
        assert!(validate_windows_materializable_path("dir/a:b").is_err());
        assert!(validate_windows_materializable_path("dir/a?b").is_err());
        assert!(validate_windows_materializable_path("dir/trailing.").is_err());
        assert!(validate_windows_materializable_path("dir/trailing ").is_err());
    }
}
