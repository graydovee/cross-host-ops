//! Re-export layer over [`crate::filepath`] plus config path expansion helpers.
//!
//! The path/default helpers consolidated in `filepath`; this module keeps the
//! historical `crate::config::path::…` import paths working and provides
//! Windows-aware config path expansion (`~\...`, `%APPDATA%`, `%LOCALAPPDATA%`).

use std::path::PathBuf;

use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};

pub use crate::filepath::local::{
    default_client_config_path, default_config_path, default_known_hosts_path, default_root_dir,
    default_socket_path, default_tcp_lock_file, default_vault_path, expand_tilde,
};

/// Default control-channel transport for the local daemon.
///
/// Unix keeps the traditional Unix-domain socket; Windows defaults to a
/// TCP loopback listener (OS-assigned port advertised via a lock file) since
/// Windows socket-path semantics differ and named-pipe support in tonic is
/// less ergonomic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LocalTransport {
    Unix,
    Tcp,
}

impl Default for LocalTransport {
    fn default() -> Self {
        default_local_transport()
    }
}

pub fn default_local_transport() -> LocalTransport {
    if cfg!(unix) {
        LocalTransport::Unix
    } else {
        LocalTransport::Tcp
    }
}

/// Default audit-log path. Root daemons write to `/var/log/xho/audit.jsonl`
/// (standard syslog area); non-root daemons write to `~/.xho/audit.jsonl`.
pub fn default_audit_log_path() -> String {
    #[cfg(unix)]
    {
        if unsafe { libc::geteuid() } == 0 {
            return "/var/log/xho/audit.jsonl".to_string();
        }
    }
    "~/.xho/audit.jsonl".to_string()
}

/// Resolve a fallback Windows application data directory (`%LOCALAPPDATA%`
/// then `%APPDATA%`) for environments where `USERPROFILE`/`HOME` is absent.
pub fn default_windows_data_dir() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("APPDATA").filter(|v| !v.is_empty()))
        .map(PathBuf::from)
}

/// Expand a configuration path supporting Unix `~/...`, Windows `~\...`, and
/// leading Windows environment variables (`%LOCALAPPDATA%`, `%APPDATA%`,
/// `%USERPROFILE%`).
pub fn expand_config_path(value: &str) -> Result<String> {
    if let Some(expanded) = expand_leading_windows_env(value)? {
        return Ok(expanded);
    }

    if value == "~" {
        let home = resolve_home_dir()?;
        return Ok(home.display().to_string());
    }

    if let Some(rest) = value
        .strip_prefix("~/")
        .or_else(|| value.strip_prefix("~\\"))
    {
        let mut base = resolve_home_dir()?;
        push_segments(&mut base, rest);
        return Ok(base.display().to_string());
    }

    Ok(value.to_string())
}

fn resolve_home_dir() -> Result<PathBuf> {
    home::home_dir()
        .or_else(default_windows_data_dir)
        .ok_or_else(|| anyhow!("home directory not found"))
}

fn expand_leading_windows_env(value: &str) -> Result<Option<String>> {
    const VARS: [&str; 3] = ["LOCALAPPDATA", "APPDATA", "USERPROFILE"];
    for var in VARS {
        let token = format!("%{var}%");
        if value.len() >= token.len() && value[..token.len()].eq_ignore_ascii_case(&token) {
            let tail = &value[token.len()..];
            if !tail.is_empty() && !tail.starts_with('/') && !tail.starts_with('\\') {
                continue;
            }
            let base_raw = std::env::var_os(var)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| anyhow!("environment variable %{var}% is not set"))?;
            let mut base = PathBuf::from(base_raw);
            let rest = tail.trim_start_matches(['/', '\\']);
            if !rest.is_empty() {
                push_segments(&mut base, rest);
            }
            return Ok(Some(base.display().to_string()));
        }
    }
    Ok(None)
}

fn push_segments(base: &mut PathBuf, rest: &str) {
    for seg in rest.split(['/', '\\']) {
        if !seg.is_empty() {
            base.push(seg);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_config_path_handles_forward_and_backslash_tilde() {
        let forward = expand_config_path("~/.xho/config.toml").unwrap();
        let backward = expand_config_path(r"~\.xho\config.toml").unwrap();
        assert!(!forward.contains('~'));
        assert!(!backward.contains('~'));
        assert_eq!(forward, backward);
    }

    #[test]
    fn expand_config_path_expands_windows_env_vars() {
        // SAFETY: dedicated unique test env value in unit test.
        let prev = std::env::var_os("LOCALAPPDATA");
        unsafe {
            std::env::set_var("LOCALAPPDATA", "/tmp/test-localappdata");
        }
        let expanded = expand_config_path(r"%LOCALAPPDATA%\xho\config.toml").unwrap();
        let expected = PathBuf::from("/tmp/test-localappdata")
            .join("xho")
            .join("config.toml")
            .display()
            .to_string();
        assert_eq!(expanded, expected);
        // Case-insensitive match
        let lower = expand_config_path("%localappdata%/xho").unwrap();
        assert_eq!(
            lower,
            PathBuf::from("/tmp/test-localappdata")
                .join("xho")
                .display()
                .to_string()
        );
        unsafe {
            match prev {
                Some(v) => std::env::set_var("LOCALAPPDATA", v),
                None => std::env::remove_var("LOCALAPPDATA"),
            }
        }
    }
}
