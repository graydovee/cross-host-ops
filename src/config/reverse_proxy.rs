use std::time::Duration;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use super::duration::{deserialize_duration, serialize_duration};
use super::gateway::{GatewayConfig, RESERVED_NAMES};

/// Client-side reverse proxy configuration.
///
/// When enabled, this xhod connects (as an SSH client) to a server xhod
/// with a public IP and registers itself as a dynamic gateway. This allows
/// xho clients on other machines to reach this node through the server.
///
/// The connection reuses the server xhod's control-plane SSH port (e.g. 12222)
/// and authenticates via the same `authorized_keys` mechanism.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct ReverseProxyClientConfig {
    /// Master switch. When `false` (default) no reverse proxy client is started.
    pub enable: bool,

    /// Target server xhod address: `[user@]host[:port]`.
    /// Defaults: user = "xho", port = 12222.
    pub server_address: String,

    /// SSH private key for authenticating to the server xhod.
    pub identity_file: String,

    /// SSH known_hosts file for verifying the server xhod's host key.
    pub known_hosts_path: String,

    /// Name under which this node registers on the server.
    /// Becomes a gateway name usable in target strings (e.g. `node-1:web01`).
    /// Must be unique on the server; a conflict causes rejection.
    pub node_name: String,

    /// Whether upstream clients may operate this machine directly.
    pub allow_host_access: bool,

    /// Default shell for `-tty` interactive mode on this node.
    /// When `None`, auto-detects from `$SHELL` environment variable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shell: Option<String>,

    /// Execution user for commands on this node.
    /// When `None`, auto-detects from `$USER` environment variable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,

    /// Default working directory for sessions executed on this node
    /// (interactive shells and exec on the `_self`/localhost target,
    /// including sessions entering via the transparent proxy).
    /// `~` is expanded. When `None`, defaults to the user's home directory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,

    #[serde(
        deserialize_with = "deserialize_duration",
        serialize_with = "serialize_duration"
    )]
    pub reconnect_delay: Duration,

    #[serde(
        deserialize_with = "deserialize_duration",
        serialize_with = "serialize_duration"
    )]
    pub keepalive_interval: Duration,

    #[serde(
        deserialize_with = "deserialize_duration",
        serialize_with = "serialize_duration"
    )]
    pub max_idle_time: Duration,
}

impl Default for ReverseProxyClientConfig {
    fn default() -> Self {
        Self {
            enable: false,
            server_address: String::new(),
            identity_file: "~/.ssh/id_ed25519".to_string(),
            known_hosts_path: "~/.xho/known_hosts".to_string(),
            node_name: String::new(),
            allow_host_access: false,
            shell: None,
            user: None,
            workdir: None,
            reconnect_delay: Duration::from_secs(10),
            keepalive_interval: Duration::from_secs(30),
            max_idle_time: Duration::from_secs(600),
        }
    }
}

impl ReverseProxyClientConfig {
    pub fn validate(&self) -> Result<()> {
        if !self.enable {
            return Ok(());
        }
        if self.server_address.trim().is_empty() {
            bail!("reverse_proxy.server_address must not be empty when reverse_proxy is enabled");
        }
        let node = self.node_name.trim();
        if node.is_empty() {
            bail!("reverse_proxy.node_name must not be empty when reverse_proxy is enabled");
        }
        if node.contains(':') {
            bail!(
                "reverse_proxy.node_name must not contain ':' (got {:?})",
                node
            );
        }
        if RESERVED_NAMES.contains(&node) {
            bail!(
                "reverse_proxy.node_name '{}' is reserved (reserved names: {:?})",
                node,
                RESERVED_NAMES
            );
        }
        if self.identity_file.trim().is_empty() {
            bail!("reverse_proxy.identity_file must not be empty when reverse_proxy is enabled");
        }
        if self.known_hosts_path.trim().is_empty() {
            bail!("reverse_proxy.known_hosts_path must not be empty when reverse_proxy is enabled");
        }
        if self.reconnect_delay.is_zero() {
            bail!("reverse_proxy.reconnect_delay must be greater than 0");
        }
        if self.keepalive_interval.is_zero() {
            bail!("reverse_proxy.keepalive_interval must be greater than 0");
        }
        if self.max_idle_time.is_zero() {
            bail!("reverse_proxy.max_idle_time must be greater than 0");
        }
        Ok(())
    }

    /// Reject `node_name` collisions against statically configured `[[gateways]]`.
    pub fn validate_against_gateways(&self, gateways: &[GatewayConfig]) -> Result<()> {
        if !self.enable {
            return Ok(());
        }
        let node = self.node_name.trim();
        if gateways.iter().any(|g| g.name() == node) {
            bail!(
                "reverse_proxy.node_name '{}' collides with a configured [[gateways]] entry",
                node
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::XhodGatewayConfig;

    fn enabled_cfg() -> ReverseProxyClientConfig {
        ReverseProxyClientConfig {
            enable: true,
            server_address: "xho@hub.example.com:12222".into(),
            node_name: "edge-1".into(),
            ..Default::default()
        }
    }

    #[test]
    fn validate_rejects_zero_durations_and_bad_node_names() {
        assert!(enabled_cfg().validate().is_ok());

        let mut bad_colon = enabled_cfg();
        bad_colon.node_name = "a:b".into();
        assert!(bad_colon.validate().is_err());

        let mut reserved = enabled_cfg();
        reserved.node_name = "local".into();
        assert!(reserved.validate().is_err());

        let mut zero_reconnect = enabled_cfg();
        zero_reconnect.reconnect_delay = Duration::ZERO;
        assert!(zero_reconnect.validate().is_err());

        let mut zero_keepalive = enabled_cfg();
        zero_keepalive.keepalive_interval = Duration::ZERO;
        assert!(zero_keepalive.validate().is_err());
    }

    #[test]
    fn validate_rejects_gateway_name_collision() {
        let cfg = enabled_cfg();
        let gateways = vec![GatewayConfig::Xhod(XhodGatewayConfig {
            name: "edge-1".into(),
            address: "xho@10.0.0.1:12222".into(),
            identity_file: String::new(),
            known_hosts_path: String::new(),
        })];
        assert!(cfg.validate_against_gateways(&gateways).is_err());
    }
}
