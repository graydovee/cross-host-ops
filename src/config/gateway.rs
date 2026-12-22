use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use super::duration::{deserialize_duration, serialize_duration};
use super::secret::Secret;
use super::ssh::FallbackEntry;

/// Names reserved by the system that cannot be assigned to any gateway entry.
/// Currently only `"local"` is reserved (it names the local daemon's own
/// server.toml source).
pub const RESERVED_NAMES: &[&str] = &["local"];

// ---------------------------------------------------------------------------
// New gateway validation (task 2.2)
// ---------------------------------------------------------------------------

/// Validation errors for the `[[gateways]]` configuration section.
#[derive(Debug, thiserror::Error)]
pub enum GatewayValidationError {
    #[error("gateway name must not be empty")]
    EmptyName,

    #[error("gateway name '{name}' is reserved (reserved names: {reserved:?})")]
    ReservedName {
        name: String,
        reserved: &'static [&'static str],
    },

    #[error("gateway name '{name}' is already used by a {existing_kind:?} gateway")]
    NameCollision {
        name: String,
        existing_kind: crate::daemon::gateway::GatewayKind,
    },

    #[error("gateway '{name}' has empty required field '{field}'")]
    EmptyRequiredField { name: String, field: String },

    #[error("gateway '{name}' has invalid field '{field}': {reason}")]
    InvalidField {
        name: String,
        field: String,
        reason: String,
    },
}

/// Validates the `[[gateways]]` entries in the daemon configuration.
///
/// Checks:
/// - name must not be empty
/// - name must not be in `RESERVED_NAMES`
/// - name must not duplicate any other entry's name (regardless of kind)
/// - kind-specific required fields must not be empty
pub fn validate_gateways(gateways: &[GatewayConfig]) -> Result<(), GatewayValidationError> {
    use crate::daemon::gateway::GatewayKind;
    let mut seen: HashMap<&str, GatewayKind> = HashMap::new();

    for entry in gateways {
        let name = entry.name();

        // Empty name check
        if name.is_empty() {
            return Err(GatewayValidationError::EmptyName);
        }

        // Reserved name check
        if RESERVED_NAMES.contains(&name) {
            return Err(GatewayValidationError::ReservedName {
                name: name.to_string(),
                reserved: RESERVED_NAMES,
            });
        }

        // Duplicate name check
        if let Some(&existing_kind) = seen.get(name) {
            return Err(GatewayValidationError::NameCollision {
                name: name.to_string(),
                existing_kind,
            });
        }
        seen.insert(name, entry.gateway_kind());

        // Kind-specific required field and value validation
        match entry {
            GatewayConfig::Xhod(c) => {
                if c.address.trim().is_empty() {
                    return Err(GatewayValidationError::EmptyRequiredField {
                        name: c.name.clone(),
                        field: "address".to_string(),
                    });
                }
                let defaults = crate::types::AddressDefaults {
                    user: "xho".to_string(),
                    port: 12222,
                };
                match crate::types::RemoteAddress::parse(&c.address, &defaults) {
                    Ok(parsed) => {
                        if parsed.port == 0 {
                            return Err(GatewayValidationError::InvalidField {
                                name: c.name.clone(),
                                field: "address".to_string(),
                                reason: "port must be greater than 0".to_string(),
                            });
                        }
                        if parsed.host.chars().any(char::is_whitespace) {
                            return Err(GatewayValidationError::InvalidField {
                                name: c.name.clone(),
                                field: "address".to_string(),
                                reason: "host must not contain whitespace".to_string(),
                            });
                        }
                    }
                    Err(err) => {
                        return Err(GatewayValidationError::InvalidField {
                            name: c.name.clone(),
                            field: "address".to_string(),
                            reason: err.to_string(),
                        });
                    }
                }
            }
            GatewayConfig::Jumpserver(c) => {
                if c.host.trim().is_empty() {
                    return Err(GatewayValidationError::EmptyRequiredField {
                        name: c.name.clone(),
                        field: "host".to_string(),
                    });
                }
                if c.user.trim().is_empty() {
                    return Err(GatewayValidationError::EmptyRequiredField {
                        name: c.name.clone(),
                        field: "user".to_string(),
                    });
                }
                if c.totp_period == 0 {
                    return Err(GatewayValidationError::InvalidField {
                        name: c.name.clone(),
                        field: "totp_period".to_string(),
                        reason: "must be greater than 0".to_string(),
                    });
                }
                if c.totp_digits == 0 {
                    return Err(GatewayValidationError::InvalidField {
                        name: c.name.clone(),
                        field: "totp_digits".to_string(),
                        reason: "must be greater than 0".to_string(),
                    });
                }
                if c.session_idle_timeout.is_zero() {
                    return Err(GatewayValidationError::InvalidField {
                        name: c.name.clone(),
                        field: "session_idle_timeout".to_string(),
                        reason: "must be greater than 0".to_string(),
                    });
                }
            }
            GatewayConfig::Direct(c) => {
                if c.host.trim().is_empty() {
                    return Err(GatewayValidationError::EmptyRequiredField {
                        name: c.name.clone(),
                        field: "host".to_string(),
                    });
                }
                if c.user.trim().is_empty() {
                    return Err(GatewayValidationError::EmptyRequiredField {
                        name: c.name.clone(),
                        field: "user".to_string(),
                    });
                }
            }
        }
    }

    Ok(())
}

/// Validates that all `ssh.fallback` entries of type `Gateway(name)` reference
/// either `"local"` or a name present in the gateways list.
pub fn validate_fallback_references(
    fallback: &[FallbackEntry],
    gateways: &[GatewayConfig],
) -> Result<()> {
    for entry in fallback {
        if let FallbackEntry::Gateway(name) = entry {
            // "local" is always valid as a fallback reference
            if name == "local" {
                continue;
            }
            // Check if the name matches any gateway entry
            let found = gateways.iter().any(|g| g.name() == name);
            if !found {
                bail!(
                    "ssh.fallback references gateway '{}' which is not defined in [[gateways]]",
                    name
                );
            }
        }
    }
    Ok(())
}

fn default_port() -> u16 {
    22
}

fn default_totp_digits() -> u32 {
    6
}

fn default_totp_period() -> u64 {
    30
}

fn default_session_idle_timeout() -> Duration {
    Duration::from_secs(300)
}

fn default_suppress_history() -> bool {
    true
}

// ---------------------------------------------------------------------------
// New gateway configuration types (task 2.1)
// ---------------------------------------------------------------------------

/// Tagged dispatch on `kind` field for gateway configuration.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GatewayConfig {
    Xhod(XhodGatewayConfig),
    Jumpserver(JumpserverGatewayConfig),
    Direct(DirectGatewayConfig),
}

impl GatewayConfig {
    /// Returns the name of this gateway entry.
    pub fn name(&self) -> &str {
        match self {
            Self::Xhod(c) => &c.name,
            Self::Jumpserver(c) => &c.name,
            Self::Direct(c) => &c.name,
        }
    }

    /// Returns the GatewayKind for this config variant.
    pub fn gateway_kind(&self) -> crate::daemon::gateway::GatewayKind {
        use crate::daemon::gateway::GatewayKind;
        match self {
            Self::Xhod(_) => GatewayKind::Xhod,
            Self::Jumpserver(_) => GatewayKind::Jumpserver,
            Self::Direct(_) => GatewayKind::Direct,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct XhodGatewayConfig {
    pub name: String,
    pub address: String,
    #[serde(default)]
    pub identity_file: String,
    #[serde(default)]
    pub known_hosts_path: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct JumpserverGatewayConfig {
    pub name: String,
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub user: String,
    #[serde(default)]
    pub identity_file: String,
    #[serde(default)]
    pub known_hosts_path: String,
    #[serde(default)]
    pub pubkey_accepted_algorithms: Option<String>,
    // Flat MFA/TOTP fields (no nested sub-table)
    #[serde(default)]
    pub totp_secret_base32: String,
    #[serde(default = "default_totp_digits")]
    pub totp_digits: u32,
    #[serde(default = "default_totp_period")]
    pub totp_period: u64,
    // Session cache: reuse navigated PTY shells across operations to the same
    // target IP, eliminating ~3-5s menu navigation overhead on cache hit.
    /// Maximum number of cached (idle) navigated shells across all targets.
    /// Each shell is one PTY channel on the bastion. `None` = unlimited.
    #[serde(default)]
    pub max_cached_sessions: Option<usize>,
    /// Per-shell idle timeout. A cached shell unused for this duration is
    /// pruned by the reaper. The SSH keepalive keeps the connection alive
    /// while cached. Default: 5 minutes.
    #[serde(
        default = "default_session_idle_timeout",
        deserialize_with = "deserialize_duration",
        serialize_with = "serialize_duration"
    )]
    pub session_idle_timeout: Duration,
    /// Suppress shell history on the target after navigation. When true
    /// (default), xho sends `HISTFILE=/dev/null; HISTSIZE=0; ...` once per
    /// navigated shell so its own exec/copy commands don't pollute the
    /// target's `~/.bash_history`. Only affects the jumpserver path (the
    /// PTY-driven shell); direct/localhost use the SSH exec channel, which
    /// doesn't write history without a TTY.
    #[serde(default = "default_suppress_history")]
    pub suppress_history: bool,
}

impl fmt::Debug for JumpserverGatewayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let totp_display = if self.totp_secret_base32.is_empty() {
            ""
        } else {
            "<redacted>"
        };
        f.debug_struct("JumpserverGatewayConfig")
            .field("name", &self.name)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("identity_file", &self.identity_file)
            .field("known_hosts_path", &self.known_hosts_path)
            .field(
                "pubkey_accepted_algorithms",
                &self.pubkey_accepted_algorithms,
            )
            .field("totp_secret_base32", &totp_display)
            .field("totp_digits", &self.totp_digits)
            .field("totp_period", &self.totp_period)
            .field("max_cached_sessions", &self.max_cached_sessions)
            .field("session_idle_timeout", &self.session_idle_timeout)
            .field("suppress_history", &self.suppress_history)
            .finish()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct DirectGatewayConfig {
    pub name: String,
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub user: String,
    #[serde(default)]
    pub identity_file: String,
    #[serde(default)]
    pub password: Option<Secret>,
    #[serde(default)]
    pub known_hosts_path: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jumpserver_session_idle_timeout_parses_duration_string() {
        let cfg: GatewayConfig = toml::from_str(
            r#"
kind = "jumpserver"
name = "corp"
host = "bastion.example.com"
user = "alice"
session_idle_timeout = "5m"
"#,
        )
        .expect("parse jumpserver gateway with duration string");
        match cfg {
            GatewayConfig::Jumpserver(js) => {
                assert_eq!(js.session_idle_timeout, Duration::from_secs(300));
                let encoded = toml::to_string(&GatewayConfig::Jumpserver(js)).unwrap();
                assert!(encoded.contains("session_idle_timeout = \"300s\""));
            }
            _ => panic!("expected Jumpserver"),
        }
    }

    #[test]
    fn jumpserver_debug_redacts_totp_secret() {
        let js: JumpserverGatewayConfig = toml::from_str(
            r#"
name = "corp"
host = "bastion.example.com"
user = "alice"
totp_secret_base32 = "JBSWY3DPEHPK3PXP"
"#,
        )
        .unwrap();
        let rendered = format!("{js:?}");
        assert!(!rendered.contains("JBSWY3DPEHPK3PXP"));
        assert!(rendered.contains("<redacted>"));
    }

    #[test]
    fn validate_gateways_rejects_invalid_fields() {
        // Invalid Xhod address (bad port)
        let bad_addr = vec![GatewayConfig::Xhod(XhodGatewayConfig {
            name: "prod".into(),
            address: "xho@host:notaport".into(),
            identity_file: String::new(),
            known_hosts_path: String::new(),
        })];
        assert!(matches!(
            validate_gateways(&bad_addr),
            Err(GatewayValidationError::InvalidField { field, .. }) if field == "address"
        ));

        // Direct empty user
        let empty_direct_user = vec![GatewayConfig::Direct(DirectGatewayConfig {
            name: "lab".into(),
            host: "10.0.0.1".into(),
            port: 22,
            user: " ".into(),
            identity_file: String::new(),
            password: None,
            known_hosts_path: String::new(),
        })];
        assert!(matches!(
            validate_gateways(&empty_direct_user),
            Err(GatewayValidationError::EmptyRequiredField { field, .. }) if field == "user"
        ));

        // Jumpserver zero totp_period & zero session_idle_timeout
        let mut js: JumpserverGatewayConfig = toml::from_str(
            r#"
name = "corp"
host = "bastion.example.com"
user = "alice"
"#,
        )
        .unwrap();
        assert!(validate_gateways(&[GatewayConfig::Jumpserver(js.clone())]).is_ok());

        js.totp_period = 0;
        assert!(matches!(
            validate_gateways(&[GatewayConfig::Jumpserver(js.clone())]),
            Err(GatewayValidationError::InvalidField { field, .. }) if field == "totp_period"
        ));

        js.totp_period = 30;
        js.session_idle_timeout = Duration::ZERO;
        assert!(matches!(
            validate_gateways(&[GatewayConfig::Jumpserver(js)]),
            Err(GatewayValidationError::InvalidField { field, .. }) if field == "session_idle_timeout"
        ));
    }
}
