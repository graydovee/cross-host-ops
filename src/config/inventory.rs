use std::collections::HashMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use super::path::expand_tilde;
use super::secret::{Secret, SecretResolver};

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct ServerConfigFile {
    pub defaults: ServerDefaults,
    pub servers: HashMap<String, ServerHostConfig>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct ServerDefaults {
    pub identity_file: Option<String>,
    pub shell: String,
}

/// Target operating system hint for a server entry.
///
/// Controls default shell dialect when `shell` is unset (e.g. `cmd.exe` on
/// Windows OpenSSH vs POSIX `sh` on Unix).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetOs {
    Posix,
    Windows,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct ServerHostConfig {
    pub host: String,
    pub port: Option<u16>,
    pub user: String,
    pub identity_file: Option<String>,
    pub password: Option<Secret>,
    pub shell: Option<String>,
    #[serde(default)]
    pub os: Option<TargetOs>,
}

impl ServerHostConfig {
    /// Effective target OS hint: an explicit `os` wins; otherwise infer
    /// `TargetOs::Windows` when the per-server `shell` names a Windows shell
    /// (`cmd`, `powershell`, `pwsh`).
    pub fn effective_os(&self) -> Option<TargetOs> {
        if let Some(os) = self.os {
            return Some(os);
        }
        self.shell.as_deref().and_then(infer_os_from_shell)
    }
}

fn infer_os_from_shell(shell: &str) -> Option<TargetOs> {
    let basename = shell
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(shell)
        .to_ascii_lowercase();
    match basename.as_str() {
        "cmd" | "cmd.exe" | "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe" => {
            Some(TargetOs::Windows)
        }
        _ => None,
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectAuth {
    Key { identity_file: String },
    Password { password: String },
    None,
    ReverseProxy,
}

impl std::fmt::Debug for DirectAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Key { .. } => f.write_str("Key { identity_file: <redacted> }"),
            Self::Password { .. } => f.write_str("Password { password: <redacted> }"),
            Self::None => f.write_str("None"),
            Self::ReverseProxy => f.write_str("ReverseProxy"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerEntry {
    pub alias: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub auth: DirectAuth,
}

impl ServerEntry {
    pub fn auth_kind(&self) -> &'static str {
        match self.auth {
            DirectAuth::Key { .. } => "key",
            DirectAuth::Password { .. } => "password",
            DirectAuth::None => "none",
            DirectAuth::ReverseProxy => "reverse_proxy",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SshHostEntry {
    pub patterns: Vec<String>,
    pub host_name: Option<String>,
    pub port: Option<u16>,
    pub user: Option<String>,
    pub identity_file: Option<String>,
    pub proxy_command: Option<String>,
    pub pubkey_accepted_algorithms: Option<String>,
}

impl SshHostEntry {
    pub fn matches(&self, host: &str) -> bool {
        self.patterns
            .iter()
            .any(|pattern| glob_match(pattern, host))
    }
}

pub fn parse_ssh_config(path: &Path) -> Result<Vec<SshHostEntry>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let content =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    let mut entries = Vec::new();
    let mut current = SshHostEntry::default();

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let key = parts.next().unwrap_or_default();
        let value = parts.next().unwrap_or_default().trim();
        if key.eq_ignore_ascii_case("Host") {
            if !current.patterns.is_empty() {
                entries.push(current);
            }
            current = SshHostEntry {
                patterns: value.split_whitespace().map(str::to_string).collect(),
                ..Default::default()
            };
            continue;
        }
        match key.to_ascii_lowercase().as_str() {
            "hostname" => current.host_name = Some(unquote_ssh_config_value(value).to_string()),
            "port" => current.port = unquote_ssh_config_value(value).parse::<u16>().ok(),
            "user" => current.user = Some(unquote_ssh_config_value(value).to_string()),
            "identityfile" => {
                let unquoted = unquote_ssh_config_value(value);
                current.identity_file = Some(expand_tilde(unquoted)?);
            }
            "proxycommand" => current.proxy_command = Some(value.to_string()),
            "pubkeyacceptedalgorithms" => {
                current.pubkey_accepted_algorithms =
                    Some(unquote_ssh_config_value(value).to_string())
            }
            _ => {}
        }
    }
    if !current.patterns.is_empty() {
        entries.push(current);
    }
    Ok(entries)
}

pub fn load_server_config(path: &Path) -> Result<ServerConfigFile> {
    if !path.exists() {
        return Ok(ServerConfigFile::default());
    }
    let raw =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    let mut config: ServerConfigFile =
        toml::from_str(&raw).with_context(|| format!("failed to parse {}", path.display()))?;
    expand_server_config_paths(&mut config)?;
    validate_server_config(&config)?;
    Ok(config)
}

fn expand_server_config_paths(config: &mut ServerConfigFile) -> Result<()> {
    if let Some(identity_file) = &config.defaults.identity_file {
        config.defaults.identity_file = Some(expand_tilde(identity_file)?);
    }
    for server in config.servers.values_mut() {
        if let Some(identity_file) = &server.identity_file {
            server.identity_file = Some(expand_tilde(identity_file)?);
        }
    }
    Ok(())
}

fn validate_server_config(config: &ServerConfigFile) -> Result<()> {
    for (alias, server) in &config.servers {
        if server.host.trim().is_empty() {
            bail!("server entry {} is missing host", alias);
        }
        if server.user.trim().is_empty() {
            bail!("server entry {} is missing user", alias);
        }
        if server.password.is_some() && server.identity_file.is_some() {
            bail!(
                "server entry {} cannot set both password and identity_file",
                alias
            );
        }
        // Validate auth shape without resolving secrets (no env/file/vault
        // access at load time).
        resolve_server_entry(alias, server, &config.defaults, None)?;
    }
    Ok(())
}

/// Resolve a server entry to host/port/user/auth.
///
/// When `resolver` is `Some`, a `password` secret is resolved to plaintext (the
/// connection path). When `None`, password entries yield a placeholder so that
/// listing and validation never touch env vars, files, or the vault — only the
/// auth *kind* is meaningful in that case.
pub fn resolve_server_entry(
    alias: &str,
    server: &ServerHostConfig,
    defaults: &ServerDefaults,
    resolver: Option<&SecretResolver>,
) -> Result<ServerEntry> {
    let auth = if let Some(password) = &server.password {
        let plaintext = match resolver {
            Some(resolver) => password
                .resolve(resolver)
                .with_context(|| format!("failed to resolve password for server entry {alias}"))?,
            None => Default::default(),
        };
        DirectAuth::Password {
            password: plaintext.to_string(),
        }
    } else if let Some(identity_file) = server.identity_file.clone() {
        DirectAuth::Key { identity_file }
    } else if let Some(identity_file) = defaults.identity_file.clone() {
        DirectAuth::Key { identity_file }
    } else {
        bail!(
            "server entry {} is missing authentication; set password, identity_file, or defaults.identity_file",
            alias
        );
    };

    Ok(ServerEntry {
        alias: alias.to_string(),
        host: server.host.clone(),
        port: server.port.unwrap_or(22),
        user: server.user.clone(),
        auth,
    })
}

pub fn list_server_entries(path: &Path) -> Result<Vec<ServerEntry>> {
    let config = load_server_config(path)?;
    let mut entries = config
        .servers
        .iter()
        .map(|(alias, server)| resolve_server_entry(alias, server, &config.defaults, None))
        .collect::<Result<Vec<_>>>()?;
    entries.sort_by(|a, b| a.alias.cmp(&b.alias));
    Ok(entries)
}

pub fn resolve_ssh_host(entries: &[SshHostEntry], host: &str) -> Option<SshHostEntry> {
    let mut resolved = SshHostEntry {
        patterns: vec![host.to_string()],
        ..Default::default()
    };
    let mut matched = false;
    for entry in entries.iter().filter(|entry| entry.matches(host)) {
        matched = true;
        if resolved.host_name.is_none() {
            resolved.host_name = entry.host_name.clone();
        }
        if resolved.port.is_none() {
            resolved.port = entry.port;
        }
        if resolved.user.is_none() {
            resolved.user = entry.user.clone();
        }
        if resolved.identity_file.is_none() {
            resolved.identity_file = entry.identity_file.clone();
        }
        if resolved.proxy_command.is_none() {
            resolved.proxy_command = entry.proxy_command.clone();
        }
        if resolved.pubkey_accepted_algorithms.is_none() {
            resolved.pubkey_accepted_algorithms = entry.pubkey_accepted_algorithms.clone();
        }
    }
    matched.then_some(resolved)
}

/// Strip matching surrounding double or single quotes from an SSH config value
/// (e.g. `IdentityFile "C:\Program Files\keys\id_ed25519"`).
fn unquote_ssh_config_value(value: &str) -> &str {
    let trimmed = value.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}

/// Linear two-pointer wildcard matcher supporting `*` and `?` in O(n * m)
/// worst-case time without recursion (immune to ReDoS backtracking).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.chars().collect();
    let txt: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < txt.len() {
        if pi < pat.len() && (pat[pi] == '?' || pat[pi] == txt[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp + 1;
        } else {
            return false;
        }
    }

    while pi < pat.len() && pat[pi] == '*' {
        pi += 1;
    }
    pi == pat.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_os_deserializes_and_infers_from_windows_shell() {
        let win: ServerHostConfig = toml::from_str(
            r#"
            host = "192.168.5.127"
            user = "grayd"
            os = "windows"
            "#,
        )
        .unwrap();
        assert_eq!(win.os, Some(TargetOs::Windows));
        assert_eq!(win.effective_os(), Some(TargetOs::Windows));

        let inferred: ServerHostConfig = toml::from_str(
            r#"
            host = "192.168.5.127"
            user = "grayd"
            shell = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
            "#,
        )
        .unwrap();
        assert_eq!(inferred.os, None);
        assert_eq!(inferred.effective_os(), Some(TargetOs::Windows));

        let explicit_posix: ServerHostConfig = toml::from_str(
            r#"
            host = "10.0.0.1"
            user = "root"
            os = "posix"
            shell = "pwsh"
            "#,
        )
        .unwrap();
        assert_eq!(explicit_posix.effective_os(), Some(TargetOs::Posix));

        let default_host: ServerHostConfig = toml::from_str(
            r#"
            host = "10.0.0.2"
            user = "root"
            "#,
        )
        .unwrap();
        assert_eq!(default_host.effective_os(), None);
    }

    #[test]
    fn parse_ssh_config_handles_quoted_windows_identity_and_backslash_tilde() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config");
        fs::write(
            &cfg_path,
            "Host win-box\n  HostName \"192.168.5.127\"\n  User grayd\n  IdentityFile \"C:\\Program Files\\keys\\id_ed25519\"\n\nHost win-tilde\n  HostName 192.168.5.128\n  User grayd\n  IdentityFile ~\\.ssh\\id_ed25519\n",
        )
        .unwrap();

        let entries = parse_ssh_config(&cfg_path).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].host_name.as_deref(), Some("192.168.5.127"));
        assert_eq!(
            entries[0].identity_file.as_deref(),
            Some(r"C:\Program Files\keys\id_ed25519")
        );
        let tilde_id = entries[1].identity_file.as_deref().unwrap();
        assert!(
            !tilde_id.starts_with('~'),
            "tilde was not expanded: {tilde_id}"
        );
        assert!(
            tilde_id.ends_with("id_ed25519"),
            "unexpected path: {tilde_id}"
        );
    }

    #[test]
    fn glob_match_is_accurate_and_linear_on_pathological_patterns() {
        assert!(glob_match("*.example.com", "a.example.com"));
        assert!(glob_match("web-??", "web-01"));
        assert!(!glob_match("web-??", "web-001"));
        assert!(glob_match("***", "anything"));
        assert!(glob_match("", ""));
        assert!(!glob_match("", "a"));

        // Exponential for naive recursive backtracking; completes instantly here.
        let evil_pat = "*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b";
        let evil_text = "a".repeat(200);
        assert!(!glob_match(evil_pat, &evil_text));
    }
}
