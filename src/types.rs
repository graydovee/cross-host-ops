// Shared types used across the crate.
// Migrated from connection/types.rs and jump/types.rs to provide a
// stable, module-independent home for types that outlive the legacy modules.

/// Direction of a file copy operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyDirection {
    Upload,
    Download,
}

/// A normalized filesystem entry stream used by all copy implementations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CopyFrame {
    BeginFile {
        relative_path: String,
        mode: u32,
        size: u64,
        mtime: i64,
        /// Byte offset the transfer starts from (resume); 0 = whole file.
        start_offset: u64,
    },
    FileData {
        data: Vec<u8>,
    },
    EndFile,
    BeginDirectory {
        relative_path: String,
        mode: u32,
        mtime: i64,
    },
    Symlink {
        relative_path: String,
        target: String,
    },
    EndOfStream,
}

/// Resume state for one file of a copy operation (see `proto/xho.proto`
/// `CopyResumeEntry` for the wire contract).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResumeEntry {
    pub relative_path: String,
    pub offset: u64,
    pub size: u64,
    pub mtime: i64,
    /// Upload ack only: sha256 (hex) of the ENTIRE remote partial. The client
    /// verifies it against its own source prefix before appending — a head
    /// fingerprint cannot distinguish append-growth from a same-header
    /// rewrite, so the full prefix is the correctness criterion.
    pub partial_sha256: String,
}

/// Specification for a remote side copy operation.
///
/// The CLI and gateways adapt their local filesystems into `CopyFrame` streams.
/// The daemon only resolves the target and relays frames; it never treats
/// client-side paths as daemon-local paths.
pub struct CopySpec {
    pub direction: CopyDirection,
    pub remote_path: String,
    pub recursive: bool,
    pub source_name: String,
    pub upload_rx: Option<tokio::sync::mpsc::Receiver<CopyFrame>>,
    pub download_tx: Option<tokio::sync::mpsc::Sender<CopyFrame>>,
    /// Resume hints (opt-in `--resume`): validated against remote state
    /// before use; entries may be updated by failed attempts so an
    /// in-invocation retry continues from the forwarded byte count.
    pub resume: Vec<ResumeEntry>,
}

impl Clone for CopySpec {
    fn clone(&self) -> Self {
        // Frame channels are not clonable; cloning drops them (used only in retry paths
        // before channels are populated, so this is safe in practice).
        Self {
            direction: self.direction,
            remote_path: self.remote_path.clone(),
            recursive: self.recursive,
            source_name: self.source_name.clone(),
            upload_rx: None,
            download_tx: None,
            resume: self.resume.clone(),
        }
    }
}

impl std::fmt::Debug for CopySpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CopySpec")
            .field("direction", &self.direction)
            .field("remote_path", &self.remote_path)
            .field("recursive", &self.recursive)
            .field("source_name", &self.source_name)
            .field("upload_rx", &self.upload_rx.is_some())
            .field("download_tx", &self.download_tx.is_some())
            .field("resume", &self.resume)
            .finish()
    }
}

/// Identifies the source of server-list entries.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum ServerListSource {
    /// Entries from the local daemon's own server.toml.
    Local,
    /// Entries from a configured gateway.
    Gateway(String), // the gateway alias
}

// --- Address parsing (migrated from jump/address.rs) ---

use anyhow::{Result, bail};

/// Defaults applied when the input string omits user or port.
#[derive(Clone, Debug)]
pub struct AddressDefaults {
    pub user: String,
    pub port: u16,
}

/// A structured SSH-style remote address with explicit user, host, and port.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct RemoteAddress {
    pub user: String,
    pub host: String,
    pub port: u16,
}

impl RemoteAddress {
    /// Parse `[user@]host[:port]`, including bracketed IPv6 literals
    /// (`[::1]:22`, `user@[2001:db8::1]:2222`, `[::1]`) and bare IPv6 literals
    /// (`2001:db8::1`).
    ///
    /// - Empty input is rejected.
    /// - Empty host (e.g. `user@`, `user@:22`, `[]`) is rejected.
    /// - If `user` is missing, fills `defaults.user`.
    /// - If `port` is missing, fills `defaults.port`.
    pub fn parse(input: &str, defaults: &AddressDefaults) -> Result<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            bail!("address input is empty: {:?}", input);
        }

        let (user, host_port) = if let Some((user_part, rest)) = trimmed.rsplit_once('@') {
            (user_part.to_string(), rest)
        } else {
            (String::new(), trimmed)
        };

        let (host, port) = if let Some(after_open) = host_port.strip_prefix('[') {
            let close_idx = after_open
                .find(']')
                .ok_or_else(|| anyhow::anyhow!("unclosed '[' in address {:?}", input))?;
            let host_part = &after_open[..close_idx];
            let rest = &after_open[close_idx + 1..];
            let port = if rest.is_empty() {
                None
            } else if let Some(port_str) = rest.strip_prefix(':') {
                let port: u16 = port_str
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid port in address {:?}", input))?;
                Some(port)
            } else {
                bail!("unexpected suffix after ']' in address {:?}", input);
            };
            (host_part.to_string(), port)
        } else if host_port.matches(':').count() > 1 {
            // Unbracketed IPv6 literal (e.g. `::1` or `2001:db8::1`), no port.
            (host_port.to_string(), None)
        } else if let Some((host_part, port_str)) = host_port.rsplit_once(':') {
            let port: u16 = port_str
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid port in address {:?}", input))?;
            (host_part.to_string(), Some(port))
        } else {
            (host_port.to_string(), None)
        };

        if host.is_empty() {
            bail!("empty host in address {:?}", input);
        }

        let effective_user = if user.is_empty() {
            defaults.user.clone()
        } else {
            user
        };

        let effective_port = port.unwrap_or(defaults.port);

        Ok(RemoteAddress {
            user: effective_user,
            host,
            port: effective_port,
        })
    }

    /// Produces the canonical `user@host:port` (or `user@[ipv6]:port`) form.
    ///
    /// Round-trips with `parse` when `user` is non-empty.
    pub fn format(&self) -> String {
        if self.host.contains(':') {
            format!("{}@[{}]:{}", self.user, self.host, self.port)
        } else {
            format!("{}@{}:{}", self.user, self.host, self.port)
        }
    }
}

// --- TTY / stdin decision logic ---

use crate::config::SshConfig;

/// Flags derived from the CLI's --tty / --no-tty arguments.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecTtyFlags {
    /// --tty or -t was passed.
    pub force_tty: bool,
    /// --no-tty was passed.
    pub force_no_tty: bool,
}

/// Flags derived from the CLI's --stdin / --no-stdin arguments.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecStdinFlags {
    /// --stdin or -i was passed.
    pub force_stdin: bool,
    /// --no-stdin was passed.
    pub force_no_stdin: bool,
}

/// Explicit user intent for a boolean execution flag.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FlagIntent {
    #[default]
    Default,
    Enable,
    Disable,
}

impl FlagIntent {
    pub fn from_force_pair(enable: bool, disable: bool) -> Self {
        if disable {
            Self::Disable
        } else if enable {
            Self::Enable
        } else {
            Self::Default
        }
    }

    pub fn is_disable(self) -> bool {
        matches!(self, Self::Disable)
    }
}

pub fn tty_intent_from_flags(flags: &ExecTtyFlags) -> FlagIntent {
    FlagIntent::from_force_pair(flags.force_tty, flags.force_no_tty)
}

pub fn stdin_intent_from_flags(flags: &ExecStdinFlags) -> FlagIntent {
    FlagIntent::from_force_pair(flags.force_stdin, flags.force_no_stdin)
}

/// Compute the effective TTY decision.
///
/// Priority (each step short-circuits):
/// 1. --no-tty → false
/// 2. --tty → true
/// 3. auto_tty_detect && !stdout_is_tty → false
/// 4. Otherwise → ssh_config.tty
///
/// Note: (force_tty=true, force_no_tty=true) is unreachable because clap's
/// `conflicts_with` rejects it at parse time. If somehow both are true,
/// force_no_tty wins (it is checked first).
pub fn effective_tty_decision(
    flags: &ExecTtyFlags,
    ssh_config: &SshConfig,
    stdout_is_tty: bool,
) -> bool {
    if flags.force_no_tty {
        return false;
    }
    if flags.force_tty {
        return true;
    }
    if ssh_config.auto_tty_detect && !stdout_is_tty {
        return false;
    }
    ssh_config.tty
}

/// Compute the effective stdin decision.
///
/// Priority (each step short-circuits):
/// 1. --no-stdin → false
/// 2. --stdin → true
/// 3. Otherwise → ssh_config.stdin
pub fn effective_stdin_decision(flags: &ExecStdinFlags, ssh_config: &SshConfig) -> bool {
    if flags.force_no_stdin {
        return false;
    }
    if flags.force_stdin {
        return true;
    }
    ssh_config.stdin
}

/// Determine if the current execution should enter full interactive mode.
///
/// Interactive mode requires ALL of:
/// - tty allocation is enabled (resolved_tty = true)
/// - stdin forwarding is enabled (resolved_stdin = true)
/// - stdin is a TTY device
/// - stdout is a TTY device
pub fn should_use_interactive_mode(
    resolved_tty: bool,
    resolved_stdin: bool,
    stdin_is_tty: bool,
    stdout_is_tty: bool,
) -> bool {
    resolved_tty && resolved_stdin && stdin_is_tty && stdout_is_tty
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_intent_from_force_pair_matches_cli_precedence() {
        assert_eq!(
            FlagIntent::from_force_pair(false, false),
            FlagIntent::Default
        );
        assert_eq!(FlagIntent::from_force_pair(true, false), FlagIntent::Enable);
        assert_eq!(
            FlagIntent::from_force_pair(false, true),
            FlagIntent::Disable
        );
        assert_eq!(FlagIntent::from_force_pair(true, true), FlagIntent::Disable);
    }

    #[test]
    fn tty_and_stdin_intents_are_derived_from_flags() {
        assert_eq!(
            tty_intent_from_flags(&ExecTtyFlags {
                force_tty: true,
                force_no_tty: false,
            }),
            FlagIntent::Enable
        );
        assert_eq!(
            stdin_intent_from_flags(&ExecStdinFlags {
                force_stdin: false,
                force_no_stdin: true,
            }),
            FlagIntent::Disable
        );
    }

    #[test]
    fn remote_address_parses_and_formats_ipv6_literals() {
        let defaults = AddressDefaults {
            user: "xho".to_string(),
            port: 12222,
        };

        let loopback = RemoteAddress::parse("[::1]:22", &defaults).unwrap();
        assert_eq!(loopback.user, "xho");
        assert_eq!(loopback.host, "::1");
        assert_eq!(loopback.port, 22);
        assert_eq!(loopback.format(), "xho@[::1]:22");
        assert_eq!(
            RemoteAddress::parse(&loopback.format(), &defaults).unwrap(),
            loopback
        );

        let full = RemoteAddress::parse("alice@[2001:db8::1]:2222", &defaults).unwrap();
        assert_eq!(full.user, "alice");
        assert_eq!(full.host, "2001:db8::1");
        assert_eq!(full.port, 2222);
        assert_eq!(full.format(), "alice@[2001:db8::1]:2222");

        let bracketed_no_port = RemoteAddress::parse("[::1]", &defaults).unwrap();
        assert_eq!(bracketed_no_port.host, "::1");
        assert_eq!(bracketed_no_port.port, 12222);

        let bare_v6 = RemoteAddress::parse("2001:db8::1", &defaults).unwrap();
        assert_eq!(bare_v6.host, "2001:db8::1");
        assert_eq!(bare_v6.port, 12222);

        assert!(RemoteAddress::parse("[::1", &defaults).is_err());
        assert!(RemoteAddress::parse("[]", &defaults).is_err());
        assert!(RemoteAddress::parse("[::1]:abc", &defaults).is_err());
        assert!(RemoteAddress::parse("[::1]extra", &defaults).is_err());
    }
}
