mod audit;
mod client;
mod copy;
mod duration;
mod gateway;
mod inventory;
mod mfa;
mod path;
mod reverse_proxy;
mod review;
mod secret;
mod server;
mod ssh;

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};

pub use self::audit::AuditConfig;
pub use self::client::{ClientConfig, LocalClientConfig};
pub use self::copy::CopyConfig;
pub use self::duration::parse_duration;
pub use self::gateway::{
    DirectGatewayConfig, GatewayConfig, GatewayValidationError, JumpserverGatewayConfig,
    RESERVED_NAMES, XhodGatewayConfig, validate_fallback_references, validate_gateways,
};
pub use self::inventory::{
    DirectAuth, ServerConfigFile, ServerDefaults, ServerEntry, ServerHostConfig, SshHostEntry,
    TargetOs, glob_match, list_server_entries, load_server_config, parse_ssh_config,
    resolve_server_entry, resolve_ssh_host,
};
pub use self::mfa::MfaConfig;
pub use self::path::{
    LocalTransport, default_audit_log_path, default_client_config_path, default_config_path,
    default_known_hosts_path, default_local_transport, default_root_dir, default_tcp_lock_file,
    default_vault_path, default_windows_data_dir, expand_config_path, expand_tilde,
};
pub use self::reverse_proxy::ReverseProxyClientConfig;
pub use self::review::{
    FastAllowlistConfig, ReviewAction, ReviewConfig, ReviewCopyConfig, ReviewCopyPrompts,
    ReviewExecConfig, ReviewPolicy, ReviewPrompts, RiskLevel, SemanticWhitelistEntry,
    default_copy_blocklist, default_copy_review_system_prompt, default_copy_review_template,
    default_review_api_key, default_review_endpoint, default_review_model,
    default_review_system_prompt, default_review_template, default_semantic_whitelist,
};
pub use self::secret::{Secret, SecretConfig, SecretResolver, SecretSource};
pub use self::server::{LocalServerConfig, ProxyServerConfig, RemoteServerConfig, ServerConfig};
pub use self::ssh::{FallbackEntry, HostKeyPolicy, SshConfig};

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub ssh: SshConfig,
    pub copy: CopyConfig,
    pub review: ReviewConfig,
    #[serde(default)]
    pub audit: AuditConfig,
    #[serde(default)]
    pub secret: SecretConfig,
    #[serde(default)]
    pub gateways: Vec<GatewayConfig>,
    #[serde(default)]
    pub reverse_proxy: ReverseProxyClientConfig,
    /// Directory the config was loaded from (not serialized). The vault lives
    /// here by default so it follows the config file — e.g. `/etc/xho/secrets`
    /// when loaded from `/etc/xho/config.toml`.
    #[serde(skip)]
    pub config_dir: Option<PathBuf>,
}

impl AppConfig {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let path = path.map(PathBuf::from).unwrap_or_else(default_config_path);
        if !path.exists() {
            let mut config = Self {
                config_dir: path.parent().map(PathBuf::from),
                ..Self::default()
            };
            config.expand_paths()?;
            config.validate()?;
            return Ok(config);
        }
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("failed to read config {}", path.display()))?;
        warn_unknown_config_keys(&raw, &path);
        let mut config: AppConfig =
            toml::from_str(&raw).with_context(|| format!("failed to parse {}", path.display()))?;
        config.config_dir = path.parent().map(PathBuf::from);
        config.expand_paths()?;
        config.validate()?;
        Ok(config)
    }

    pub fn expand_paths(&mut self) -> Result<()> {
        if let Some(log_path) = &self.server.log_path {
            self.server.log_path = Some(expand_config_path(log_path)?);
        }
        if let Some(audit_path) = &self.audit.path {
            self.audit.path = Some(expand_config_path(audit_path)?);
        }
        self.server.local.socket_path = expand_config_path(&self.server.local.socket_path)?;
        self.server.local.tcp_lock_file = expand_config_path(&self.server.local.tcp_lock_file)?;
        self.server.remote.host_key_path = expand_config_path(&self.server.remote.host_key_path)?;
        self.server.remote.authorized_keys_path =
            expand_config_path(&self.server.remote.authorized_keys_path)?;
        self.server.proxy.host_key_path = expand_config_path(&self.server.proxy.host_key_path)?;
        self.server.proxy.authorized_keys_path =
            expand_config_path(&self.server.proxy.authorized_keys_path)?;
        if let Some(p) = &self.server.proxy.sftp_server_path {
            self.server.proxy.sftp_server_path = Some(expand_config_path(p)?);
        }
        self.ssh.ssh_config_path = expand_config_path(&self.ssh.ssh_config_path)?;
        self.ssh.server_config_path = expand_config_path(&self.ssh.server_config_path)?;
        self.ssh.known_hosts_path = expand_config_path(&self.ssh.known_hosts_path)?;
        if let Some(vault_path) = &self.secret.vault_path {
            self.secret.vault_path = Some(expand_config_path(vault_path)?);
        }
        if let Some(key_source) = &self.secret.key_source {
            self.secret.key_source = Some(expand_config_path(key_source)?);
        }

        for gw in &mut self.gateways {
            match gw {
                GatewayConfig::Xhod(c) => {
                    c.identity_file = expand_config_path(&c.identity_file)?;
                    c.known_hosts_path = expand_config_path(&c.known_hosts_path)?;
                }
                GatewayConfig::Jumpserver(c) => {
                    c.identity_file = expand_config_path(&c.identity_file)?;
                    c.known_hosts_path = expand_config_path(&c.known_hosts_path)?;
                }
                GatewayConfig::Direct(c) => {
                    c.identity_file = expand_config_path(&c.identity_file)?;
                    c.known_hosts_path = expand_config_path(&c.known_hosts_path)?;
                }
            }
        }

        self.reverse_proxy.identity_file = expand_config_path(&self.reverse_proxy.identity_file)?;
        self.reverse_proxy.known_hosts_path =
            expand_config_path(&self.reverse_proxy.known_hosts_path)?;
        if let Some(w) = &self.reverse_proxy.workdir {
            self.reverse_proxy.workdir = Some(expand_config_path(w)?);
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        self.server.validate()?;
        if self.ssh.max_connections_per_ip == 0 {
            bail!("ssh.max_connections_per_ip must be greater than 0");
        }
        if self.ssh.connect_timeout.is_zero() {
            bail!("ssh.connect_timeout must be greater than 0");
        }
        if self.ssh.keepalive_interval.is_zero() {
            bail!("ssh.keepalive_interval must be greater than 0");
        }
        if matches!(self.ssh.inactivity_timeout, Some(d) if d.is_zero()) {
            bail!("ssh.inactivity_timeout must be greater than 0 when set");
        }
        if self.ssh.max_idle_time.is_zero() {
            bail!("ssh.max_idle_time must be greater than 0");
        }
        self.review.validate()?;
        validate_gateways(&self.gateways)?;
        validate_fallback_references(&self.ssh.fallback, &self.gateways)?;
        self.reverse_proxy.validate()?;
        self.reverse_proxy
            .validate_against_gateways(&self.gateways)?;
        Ok(())
    }

    /// Build a [`SecretResolver`] for resolving `vault:` secrets.
    ///
    /// Key source precedence:
    /// 1. `[secret].key_source` (explicit)
    /// 2. the daemon's own SSH host key (`[server.remote].host_key_path`) when
    ///    remote is enabled — it always exists, is unencrypted, and is
    ///    daemon-owned, so vault works with zero extra configuration
    /// 3. `fallback_identity` (typically `server.toml`'s `[defaults]
    ///    .identity_file`) for local-only setups with no host key
    ///
    /// Paths are expected to be already expanded.
    pub fn secret_resolver(&self, fallback_identity: Option<&str>) -> SecretResolver {
        let vault_path = self.vault_path();
        let key_source = self
            .secret
            .key_source
            .clone()
            .or_else(|| {
                if self.server.remote.enable {
                    Some(self.server.remote.host_key_path.clone())
                } else {
                    None
                }
            })
            .or_else(|| fallback_identity.map(str::to_string));
        SecretResolver::new(Some(vault_path), key_source)
    }

    /// Resolve the vault identity using the same precedence for CLI and daemon
    /// callers: explicit secret key, daemon host key, then server.toml default.
    pub fn default_secret_key_source(&self) -> Result<String> {
        if let Some(key_source) = &self.secret.key_source {
            return Ok(key_source.clone());
        }
        if self.server.remote.enable {
            return Ok(self.server.remote.host_key_path.clone());
        }
        let server = load_server_config(Path::new(&self.ssh.server_config_path))?;
        server
            .defaults
            .identity_file
            .ok_or_else(|| anyhow!("no vault key source configured"))
    }

    pub fn default_secret_resolver(&self) -> SecretResolver {
        let fallback = load_server_config(Path::new(&self.ssh.server_config_path))
            .ok()
            .and_then(|server| server.defaults.identity_file);
        self.secret_resolver(fallback.as_deref())
    }

    /// Resolve the vault file path. Uses `[secret].vault_path` if set, else
    /// defaults to `<config_dir>/secrets` so the vault follows the config file
    /// (e.g. `/etc/xho/secrets` for `/etc/xho/config.toml`), falling back to
    /// `~/.xho/secrets` when the config directory is unknown.
    pub fn vault_path(&self) -> PathBuf {
        if let Some(vault_path) = &self.secret.vault_path {
            return PathBuf::from(vault_path);
        }
        if let Some(dir) = &self.config_dir {
            return dir.join("secrets");
        }
        crate::config::path::default_vault_path()
    }
}

/// Emit non-fatal `tracing::warn!` logs for unrecognized keys in `config.toml`
/// so typos like `keepalive_intervals` are surfaced instead of silently ignored.
fn warn_unknown_config_keys(raw: &str, path: &Path) {
    for key in find_unknown_config_keys(raw) {
        tracing::warn!(
            path = %path.display(),
            key = %key,
            "unrecognized configuration key (ignored)"
        );
    }
}

/// Inspect a raw `config.toml` string and return dot-qualified paths of any
/// unrecognized keys under known tables.
pub fn find_unknown_config_keys(raw: &str) -> Vec<String> {
    let Ok(toml::Value::Table(root)) = toml::from_str::<toml::Value>(raw) else {
        return Vec::new();
    };
    let mut unknown = Vec::new();

    const TOP_KEYS: &[&str] = &[
        "server",
        "ssh",
        "copy",
        "review",
        "audit",
        "secret",
        "gateways",
        "reverse_proxy",
    ];
    check_table_keys(&root, "", TOP_KEYS, &mut unknown);

    if let Some(toml::Value::Table(server)) = root.get("server") {
        check_table_keys(
            server,
            "server",
            &[
                "log_path",
                "log_level",
                "reaper_interval",
                "inactivity_timeout",
                "local",
                "remote",
                "proxy",
            ],
            &mut unknown,
        );
        if let Some(toml::Value::Table(local)) = server.get("local") {
            check_table_keys(
                local,
                "server.local",
                &[
                    "enable",
                    "transport",
                    "socket_path",
                    "tcp_bind",
                    "tcp_lock_file",
                ],
                &mut unknown,
            );
        }
        if let Some(toml::Value::Table(remote)) = server.get("remote") {
            check_table_keys(
                remote,
                "server.remote",
                &[
                    "enable",
                    "listen_addr",
                    "user",
                    "host_key_path",
                    "authorized_keys_path",
                    "bootstrap_token",
                    "reverse_proxy_enable",
                ],
                &mut unknown,
            );
        }
        if let Some(toml::Value::Table(proxy)) = server.get("proxy") {
            check_table_keys(
                proxy,
                "server.proxy",
                &[
                    "enable",
                    "listen_addr",
                    "host_key_path",
                    "authorized_keys_path",
                    "sftp_server_path",
                ],
                &mut unknown,
            );
        }
    }

    if let Some(toml::Value::Table(ssh)) = root.get("ssh") {
        check_table_keys(
            ssh,
            "ssh",
            &[
                "ssh_config_path",
                "server_config_path",
                "known_hosts_path",
                "host_key_policy",
                "fallback",
                "tty",
                "stdin",
                "auto_tty_detect",
                "connect_timeout",
                "keepalive_interval",
                "inactivity_timeout",
                "max_idle_time",
                "max_connections_per_ip",
            ],
            &mut unknown,
        );
    }

    if let Some(toml::Value::Table(copy)) = root.get("copy") {
        check_table_keys(copy, "copy", &["preserve_mode"], &mut unknown);
    }

    if let Some(toml::Value::Table(audit)) = root.get("audit") {
        check_table_keys(
            audit,
            "audit",
            &["enabled", "path", "include_identity"],
            &mut unknown,
        );
    }

    if let Some(toml::Value::Table(secret)) = root.get("secret") {
        check_table_keys(
            secret,
            "secret",
            &["vault_path", "key_source"],
            &mut unknown,
        );
    }

    if let Some(toml::Value::Table(rp)) = root.get("reverse_proxy") {
        check_table_keys(
            rp,
            "reverse_proxy",
            &[
                "enable",
                "server_address",
                "identity_file",
                "known_hosts_path",
                "node_name",
                "allow_host_access",
                "shell",
                "user",
                "workdir",
                "reconnect_delay",
                "keepalive_interval",
                "max_idle_time",
            ],
            &mut unknown,
        );
    }

    if let Some(toml::Value::Table(review)) = root.get("review") {
        check_table_keys(
            review,
            "review",
            &[
                "endpoint",
                "model",
                "api_key",
                "timeout",
                "headers",
                "failure_action",
                "exec",
                "copy",
            ],
            &mut unknown,
        );
        if let Some(toml::Value::Table(exec)) = review.get("exec") {
            check_table_keys(
                exec,
                "review.exec",
                &[
                    "enable",
                    "prompts",
                    "policy",
                    "fast_allowlist",
                    "semantic_whitelist",
                ],
                &mut unknown,
            );
            if let Some(toml::Value::Table(prompts)) = exec.get("prompts") {
                check_table_keys(
                    prompts,
                    "review.exec.prompts",
                    &["system", "template"],
                    &mut unknown,
                );
            }
            if let Some(toml::Value::Table(policy)) = exec.get("policy") {
                check_table_keys(
                    policy,
                    "review.exec.policy",
                    &["safe", "risky", "dangerous"],
                    &mut unknown,
                );
            }
            if let Some(toml::Value::Table(fast)) = exec.get("fast_allowlist") {
                check_table_keys(
                    fast,
                    "review.exec.fast_allowlist",
                    &["enable", "commands"],
                    &mut unknown,
                );
            }
        }
        if let Some(toml::Value::Table(copy)) = review.get("copy") {
            check_table_keys(
                copy,
                "review.copy",
                &["enable", "prompts", "policy", "allowlist", "blocklist"],
                &mut unknown,
            );
            if let Some(toml::Value::Table(prompts)) = copy.get("prompts") {
                check_table_keys(
                    prompts,
                    "review.copy.prompts",
                    &["system", "template"],
                    &mut unknown,
                );
            }
            if let Some(toml::Value::Table(policy)) = copy.get("policy") {
                check_table_keys(
                    policy,
                    "review.copy.policy",
                    &["safe", "risky", "dangerous"],
                    &mut unknown,
                );
            }
        }
    }

    if let Some(toml::Value::Array(gateways)) = root.get("gateways") {
        for (idx, item) in gateways.iter().enumerate() {
            let Some(table) = item.as_table() else {
                continue;
            };
            let prefix = format!("gateways[{idx}]");
            match table.get("kind").and_then(|v| v.as_str()) {
                Some("xhod") => check_table_keys(
                    table,
                    &prefix,
                    &[
                        "kind",
                        "name",
                        "address",
                        "identity_file",
                        "known_hosts_path",
                    ],
                    &mut unknown,
                ),
                Some("jumpserver") => check_table_keys(
                    table,
                    &prefix,
                    &[
                        "kind",
                        "name",
                        "host",
                        "port",
                        "user",
                        "identity_file",
                        "known_hosts_path",
                        "pubkey_accepted_algorithms",
                        "totp_secret_base32",
                        "totp_digits",
                        "totp_period",
                        "max_cached_sessions",
                        "session_idle_timeout",
                        "suppress_history",
                    ],
                    &mut unknown,
                ),
                Some("direct") => check_table_keys(
                    table,
                    &prefix,
                    &[
                        "kind",
                        "name",
                        "host",
                        "port",
                        "user",
                        "identity_file",
                        "password",
                        "known_hosts_path",
                    ],
                    &mut unknown,
                ),
                _ => {}
            }
        }
    }

    unknown
}

fn check_table_keys(
    table: &toml::map::Map<String, toml::Value>,
    prefix: &str,
    allowed: &[&str],
    unknown: &mut Vec<String>,
) {
    for key in table.keys() {
        if !allowed.contains(&key.as_str()) {
            let qualified = if prefix.is_empty() {
                key.clone()
            } else {
                format!("{prefix}.{key}")
            };
            unknown.push(qualified);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AppConfig, ClientConfig, FallbackEntry, SshHostEntry, default_client_config_path,
        default_config_path, default_known_hosts_path, glob_match, parse_duration,
        resolve_ssh_host,
    };
    use crate::config::path::default_socket_path;
    use proptest::prelude::*;
    use serde::{Deserialize, Serialize};

    #[test]
    fn parses_duration() {
        assert_eq!(parse_duration("30s").unwrap().as_secs(), 30);
        assert_eq!(parse_duration("10m").unwrap().as_secs(), 600);
        assert_eq!(parse_duration("2h").unwrap().as_secs(), 7200);
    }

    #[test]
    fn matches_glob() {
        assert!(glob_match("192.0.2.*", "192.0.2.163"));
        assert!(glob_match("192.0.2.16?", "192.0.2.163"));
        assert!(!glob_match("192.0.2.16?", "192.0.2.16"));
    }

    #[test]
    fn resolves_first_matching_values() {
        let entries = vec![
            SshHostEntry {
                patterns: vec!["192.0.2.*".into()],
                user: Some("root".into()),
                ..Default::default()
            },
            SshHostEntry {
                patterns: vec!["192.0.2.163".into()],
                port: Some(2222),
                identity_file: Some("/tmp/key".into()),
                ..Default::default()
            },
        ];
        let resolved = resolve_ssh_host(&entries, "192.0.2.163").unwrap();
        assert_eq!(resolved.user.as_deref(), Some("root"));
        assert_eq!(resolved.port, Some(2222));
        assert_eq!(resolved.identity_file.as_deref(), Some("/tmp/key"));
    }

    #[test]
    fn defaults_use_xho_paths() {
        assert!(default_config_path().ends_with(".xho/config.toml"));
        assert!(default_client_config_path().ends_with(".xho/client.toml"));
        assert!(default_known_hosts_path().ends_with(".xho/known_hosts"));
        let config = AppConfig::default();
        assert_eq!(config.server.local.socket_path, default_socket_path());
        assert_eq!(config.server.remote.host_key_path, "~/.xho/host_key");
        assert_eq!(
            config.server.remote.authorized_keys_path,
            "~/.xho/authorized_keys"
        );
        assert!(config.copy.preserve_mode);
        let client = ClientConfig::default();
        assert_eq!(client.local.socket_path, default_socket_path());
    }

    #[test]
    fn validates_at_least_one_server_listener() {
        let mut config = AppConfig::default();
        config.server.local.enable = false;
        config.server.remote.enable = false;
        config.server.proxy.enable = false;
        assert!(config.validate().is_err());
    }

    #[test]
    fn audit_defaults_enabled_with_fallback_path() {
        let config = AppConfig::default();
        assert!(config.audit.enabled, "audit should be enabled by default");
        assert!(config.audit.include_identity);
        assert!(
            config.audit.path.is_none(),
            "path defaults to code fallback"
        );
        // review sub-configs default to disabled, independent of each other
        assert!(!config.review.exec.enable);
        assert!(!config.review.copy.enable);
        // copy blocklist has sensible defaults
        assert!(!config.review.copy.blocklist.is_empty());
    }

    #[test]
    fn audit_path_tilde_expansion() {
        let mut config = AppConfig::default();
        config.audit.path = Some("~/audit-test.jsonl".to_string());
        config.expand_paths().expect("expand");
        assert!(
            !config.audit.path.as_ref().unwrap().contains('~'),
            "tilde should be expanded"
        );
    }

    #[test]
    fn review_exec_and_copy_independent_toggles() {
        let config: AppConfig = toml::from_str(
            r#"
[review.exec]
enable = true
[review.copy]
enable = false
"#,
        )
        .expect("parse");
        assert!(config.review.exec.enable);
        assert!(!config.review.copy.enable);
    }

    #[test]
    fn reverse_proxy_workdir_defaults_and_overrides() {
        // Absent → None (resolved to the home directory at gateway setup).
        assert_eq!(AppConfig::default().reverse_proxy.workdir, None);
        // Explicit override is honored.
        let config: AppConfig =
            toml::from_str("[reverse_proxy]\nworkdir = \"/tmp/xho-sessions\"\n").expect("parse");
        assert_eq!(
            config.reverse_proxy.workdir.as_deref(),
            Some("/tmp/xho-sessions")
        );
    }

    #[test]
    fn reverse_proxy_workdir_tilde_expansion() {
        let mut config = AppConfig::default();
        config.reverse_proxy.workdir = Some("~/xho-sessions".to_string());
        config.expand_paths().expect("expand");
        let workdir = config.reverse_proxy.workdir.unwrap();
        assert!(!workdir.contains('~'), "tilde should be expanded");
        assert!(workdir.ends_with("xho-sessions"));
    }

    #[test]
    fn server_inactivity_timeout_defaults_and_overrides() {
        use std::time::Duration;
        // Absent [server] table → None (no idle timeout).
        assert_eq!(AppConfig::default().server.inactivity_timeout, None);
        // Partial [server] table without the field → None as well.
        let config: AppConfig = toml::from_str("[server]\nlog_level = \"debug\"\n").expect("parse");
        assert_eq!(config.server.inactivity_timeout, None);
        // Explicit override is honored.
        let config: AppConfig =
            toml::from_str("[server]\ninactivity_timeout = \"30m\"\n").expect("parse");
        assert_eq!(
            config.server.inactivity_timeout,
            Some(Duration::from_secs(1800))
        );
        // Integer seconds are accepted as well (TOML i64).
        let config_int: AppConfig =
            toml::from_str("[server]\ninactivity_timeout = 300\n[ssh]\ninactivity_timeout = 600\n")
                .expect("parse integer optional durations");
        assert_eq!(
            config_int.server.inactivity_timeout,
            Some(Duration::from_secs(300))
        );
        assert_eq!(
            config_int.ssh.inactivity_timeout,
            Some(Duration::from_secs(600))
        );
    }

    #[test]
    fn app_config_validates_ssh_review_and_reverse_proxy_cross_checks() {
        use std::time::Duration;

        let mut bad_max_conn = AppConfig::default();
        bad_max_conn.ssh.max_connections_per_ip = 0;
        assert!(bad_max_conn.validate().is_err());

        let mut bad_connect = AppConfig::default();
        bad_connect.ssh.connect_timeout = Duration::ZERO;
        assert!(bad_connect.validate().is_err());

        let mut bad_keepalive = AppConfig::default();
        bad_keepalive.ssh.keepalive_interval = Duration::ZERO;
        assert!(bad_keepalive.validate().is_err());

        let mut bad_idle = AppConfig::default();
        bad_idle.ssh.max_idle_time = Duration::ZERO;
        assert!(bad_idle.validate().is_err());

        let mut bad_review_timeout = AppConfig::default();
        bad_review_timeout.review.timeout = Duration::ZERO;
        assert!(bad_review_timeout.validate().is_err());

        let colliding: AppConfig = toml::from_str(
            r#"
[[gateways]]
kind = "xhod"
name = "edge-1"
address = "xho@10.0.0.1:12222"

[reverse_proxy]
enable = true
server_address = "xho@hub.example.com:12222"
node_name = "edge-1"
"#,
        )
        .expect("parse");
        assert!(colliding.validate().is_err());
    }

    #[test]
    fn find_unknown_config_keys_flags_typos_and_accepts_valid_config() {
        let valid = r#"
[server]
log_level = "info"
reaper_interval = "30s"
[server.local]
enable = true
[ssh]
keepalive_interval = "30s"
[review]
timeout = "10s"
[review.exec]
enable = false
[[gateways]]
kind = "jumpserver"
name = "corp"
host = "bastion.example.com"
user = "alice"
session_idle_timeout = "5m"
"#;
        assert!(super::find_unknown_config_keys(valid).is_empty());

        let with_typos = r#"
extra_root = true
[ssh]
keepalive_intervals = "30s"
[[gateways]]
kind = "xhod"
name = "prod"
address = "xho@prod:12222"
typo_field = 1
"#;
        let unknown = super::find_unknown_config_keys(with_typos);
        assert!(unknown.contains(&"extra_root".to_string()));
        assert!(unknown.contains(&"ssh.keepalive_intervals".to_string()));
        assert!(unknown.contains(&"gateways[0].typo_field".to_string()));
    }

    // -----------------------------------------------------------------------
    // FallbackEntry property-based tests
    // -----------------------------------------------------------------------

    /// Wrapper struct for TOML round-trip testing since TOML requires a top-level table.
    #[derive(Debug, Serialize, Deserialize, PartialEq)]
    struct FallbackWrapper {
        fallback: Vec<FallbackEntry>,
    }

    /// Strategy to generate a valid `FallbackEntry`.
    fn arb_fallback_entry() -> impl Strategy<Value = FallbackEntry> {
        prop_oneof![
            Just(FallbackEntry::Local),
            // Non-empty alphanumeric strings that are not "local"
            "[a-zA-Z][a-zA-Z0-9_-]{0,19}"
                .prop_filter("must not be 'local'", |s| s != "local")
                .prop_map(FallbackEntry::Gateway),
        ]
    }

    /// Strategy to generate a `Vec<FallbackEntry>` of 0–8 entries.
    fn arb_fallback_vec() -> impl Strategy<Value = Vec<FallbackEntry>> {
        proptest::collection::vec(arb_fallback_entry(), 0..=8)
    }

    /// Strategy to generate a non-empty string that is not "local".
    fn arb_non_local_string() -> impl Strategy<Value = String> {
        "[a-zA-Z][a-zA-Z0-9_-]{0,19}".prop_filter("must not be 'local'", |s| s != "local")
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 100, .. ProptestConfig::default() })]

        // Feature: remove-deprecated-jumpserver-config, Property 1: FallbackEntry serialization round-trip
        /// **Validates: Requirements 1.3, 1.7**
        ///
        /// For any valid `Vec<FallbackEntry>`, serializing to TOML then deserializing
        /// produces an equivalent vector.
        #[test]
        fn prop_fallback_entry_round_trip(entries in arb_fallback_vec()) {
            let wrapper = FallbackWrapper { fallback: entries.clone() };
            let toml_str = toml::to_string(&wrapper).expect("serialize to TOML");
            let deserialized: FallbackWrapper = toml::from_str(&toml_str).expect("deserialize from TOML");
            prop_assert_eq!(deserialized.fallback, entries);
        }

        // Feature: config-and-legacy-cleanup, Property 2: Non-"local" strings deserialize as Gateway
        /// **Validates: Requirements 1.3, 1.7**
        ///
        /// For any non-empty string that is not "local", deserializing it as a
        /// `FallbackEntry` produces `FallbackEntry::Gateway(value)`.
        #[test]
        fn prop_non_local_string_deserializes_as_gateway(value in arb_non_local_string()) {
            // Wrap in a TOML table with a single-element array
            let toml_str = format!("fallback = [\"{}\"]", value);
            let deserialized: FallbackWrapper = toml::from_str(&toml_str).expect("deserialize from TOML");
            prop_assert_eq!(deserialized.fallback.len(), 1);
            prop_assert_eq!(&deserialized.fallback[0], &FallbackEntry::Gateway(value));
        }
    }
}
