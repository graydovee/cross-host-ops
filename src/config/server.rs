use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use super::duration::{
    deserialize_duration, deserialize_optional_duration, serialize_duration,
    serialize_optional_duration,
};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct ServerConfig {
    pub log_path: Option<String>,
    pub log_level: String,
    #[serde(
        deserialize_with = "deserialize_duration",
        serialize_with = "serialize_duration"
    )]
    pub reaper_interval: Duration,
    /// Server-side SSH inactivity timeout shared by every SSH listener
    /// (`server.remote` control plane + `server.proxy` transparent proxy):
    /// drop the connection if no data is received from the client for this
    /// long. `None` (the default) means no idle timeout — listeners stay up
    /// until the client disconnects. Applied to
    /// `russh::server::Config::inactivity_timeout`.
    #[serde(
        default,
        deserialize_with = "deserialize_optional_duration",
        serialize_with = "serialize_optional_duration"
    )]
    pub inactivity_timeout: Option<Duration>,
    pub local: LocalServerConfig,
    pub remote: RemoteServerConfig,
    pub proxy: ProxyServerConfig,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            log_path: None,
            log_level: "info".to_string(),
            reaper_interval: Duration::from_secs(30),
            inactivity_timeout: None,
            local: LocalServerConfig::default(),
            remote: RemoteServerConfig::default(),
            proxy: ProxyServerConfig::default(),
        }
    }
}

impl ServerConfig {
    pub fn validate(&self) -> Result<()> {
        if self.reaper_interval.is_zero() {
            bail!("server.reaper_interval must be greater than 0");
        }
        if matches!(self.inactivity_timeout, Some(d) if d.is_zero()) {
            bail!("server.inactivity_timeout must be greater than 0 when set");
        }
        if !self.local.enable && !self.remote.enable && !self.proxy.enable {
            bail!(
                "at least one of server.local.enable, server.remote.enable, or server.proxy.enable must be true"
            );
        }
        if self.local.enable {
            match self.local.transport {
                super::path::LocalTransport::Unix => {
                    if self.local.socket_path.trim().is_empty() {
                        bail!("server.local.socket_path must not be empty when transport = unix");
                    }
                }
                super::path::LocalTransport::Tcp => {
                    if self.local.tcp_bind.trim().is_empty() {
                        bail!("server.local.tcp_bind must not be empty when transport = tcp");
                    }
                    let bind_addr: SocketAddr = self.local.tcp_bind.parse().map_err(|_| {
                        anyhow::anyhow!(
                            "server.local.tcp_bind is not a valid socket address: {}",
                            self.local.tcp_bind
                        )
                    })?;
                    if !bind_addr.ip().is_loopback() {
                        bail!(
                            "server.local.tcp_bind must use a loopback address (got {})",
                            bind_addr
                        );
                    }
                    if self.local.tcp_lock_file.trim().is_empty() {
                        bail!("server.local.tcp_lock_file must not be empty when transport = tcp");
                    }
                }
            }
        }
        if self.remote.reverse_proxy_enable && !self.remote.enable {
            bail!("server.remote.reverse_proxy_enable requires server.remote.enable = true");
        }
        if self.remote.enable {
            if self.remote.user.trim().is_empty() {
                bail!("server.remote.user must not be empty");
            }
            if self.remote.listen_addr.parse::<SocketAddr>().is_err() {
                bail!(
                    "server.remote.listen_addr is invalid: {}",
                    self.remote.listen_addr
                );
            }
            if self.remote.host_key_path.trim().is_empty() {
                bail!("server.remote.host_key_path must not be empty");
            }
            if self.remote.authorized_keys_path.trim().is_empty() {
                bail!("server.remote.authorized_keys_path must not be empty");
            }
        }
        if self.proxy.enable {
            if self.proxy.listen_addr.parse::<SocketAddr>().is_err() {
                bail!(
                    "server.proxy.listen_addr is invalid: {}",
                    self.proxy.listen_addr
                );
            }
            if self.proxy.host_key_path.trim().is_empty() {
                bail!("server.proxy.host_key_path must not be empty");
            }
            if self.proxy.authorized_keys_path.trim().is_empty() {
                bail!("server.proxy.authorized_keys_path must not be empty");
            }
            if self.remote.enable && self.proxy.listen_addr == self.remote.listen_addr {
                bail!("server.proxy.listen_addr must differ from server.remote.listen_addr");
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct LocalServerConfig {
    pub enable: bool,
    /// Control-channel transport. Defaults to Unix-domain socket on Unix and
    /// TCP loopback on Windows.
    #[serde(default)]
    pub transport: super::path::LocalTransport,
    /// Unix-domain socket path (used when `transport = "unix"`).
    pub socket_path: String,
    /// Loopback bind address used when `transport = "tcp"`. Use port `0` to let
    /// the OS assign a free port; the actual address is written to
    /// `tcp_lock_file` for clients to discover.
    pub tcp_bind: String,
    /// Lock file recording the daemon's actual TCP address + PID, used by
    /// clients to discover the port when `transport = "tcp"`.
    pub tcp_lock_file: String,
}

impl Default for LocalServerConfig {
    fn default() -> Self {
        Self {
            enable: true,
            transport: super::path::default_local_transport(),
            socket_path: crate::config::path::default_socket_path(),
            tcp_bind: "127.0.0.1:0".to_string(),
            tcp_lock_file: crate::config::path::default_tcp_lock_file(),
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct RemoteServerConfig {
    pub enable: bool,
    pub listen_addr: String,
    pub user: String,
    pub host_key_path: String,
    pub authorized_keys_path: String,
    /// Optional long-lived token accepted by `auth_password` as a fallback
    /// when no dynamic token matches. Accepts plaintext or any reference
    /// supported by the secret resolver (`vault:NAME`, `env:VAR`, `file:PATH`).
    /// Storing plaintext here is a security risk — prefer `vault:` references.
    pub bootstrap_token: Option<String>,
    /// When `true`, accept reverse proxy connections (the `xho-reverse` SSH
    /// subsystem) from nodes without public IPs. Nodes authenticate via the
    /// same `authorized_keys_path` and register as dynamic gateways.
    /// Requires `enable = true`.
    pub reverse_proxy_enable: bool,
}

impl fmt::Debug for RemoteServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteServerConfig")
            .field("enable", &self.enable)
            .field("listen_addr", &self.listen_addr)
            .field("user", &self.user)
            .field("host_key_path", &self.host_key_path)
            .field("authorized_keys_path", &self.authorized_keys_path)
            .field(
                "bootstrap_token",
                &self.bootstrap_token.as_ref().map(|_| "<redacted>"),
            )
            .field("reverse_proxy_enable", &self.reverse_proxy_enable)
            .finish()
    }
}

impl Default for RemoteServerConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen_addr: "0.0.0.0:12222".to_string(),
            user: "xho".to_string(),
            host_key_path: "~/.xho/host_key".to_string(),
            authorized_keys_path: "~/.xho/authorized_keys".to_string(),
            bootstrap_token: None,
            reverse_proxy_enable: false,
        }
    }
}

/// Transparent SSH proxy listener (human-facing `ssh node@xhod`).
///
/// Distinct from the control plane (`remote`): the proxy authenticates humans by
/// public key with `username = target node`, while the control plane
/// authenticates machines by `authorized_keys` under a single `user`. Keeping
/// them on separate ports with separate key stores prevents a human key from
/// granting machine-to-machine control-plane access.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct ProxyServerConfig {
    pub enable: bool,
    pub listen_addr: String,
    pub host_key_path: String,
    pub authorized_keys_path: String,
    /// Optional explicit path to the `sftp-server` binary used to serve the
    /// sftp subsystem for localhost targets. When `None`, common locations and
    /// `PATH` are probed at runtime.
    pub sftp_server_path: Option<String>,
}

impl Default for ProxyServerConfig {
    fn default() -> Self {
        Self {
            enable: true,
            listen_addr: "127.0.0.1:2222".to_string(),
            host_key_path: "~/.xho/host_key".to_string(),
            authorized_keys_path: "~/.xho/proxy_authorized_keys".to_string(),
            sftp_server_path: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::path::LocalTransport;

    #[test]
    fn proxy_default_enabled_on_loopback() {
        let cfg = ProxyServerConfig::default();
        assert!(cfg.enable);
        assert_eq!(cfg.listen_addr, "127.0.0.1:2222");
    }

    #[test]
    fn remote_debug_redacts_bootstrap_token() {
        let cfg = RemoteServerConfig {
            bootstrap_token: Some("super-secret-bootstrap-token".to_string()),
            ..Default::default()
        };
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("super-secret-bootstrap-token"));
        assert!(rendered.contains("<redacted>"));
    }

    #[test]
    fn validate_rejects_zero_reaper_interval() {
        let cfg = ServerConfig {
            reaper_interval: Duration::ZERO,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_zero_inactivity_timeout() {
        let cfg = ServerConfig {
            inactivity_timeout: Some(Duration::ZERO),
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_tcp_bind_requires_valid_loopback_socket_addr() {
        let mut cfg = ServerConfig::default();
        cfg.local.enable = true;
        cfg.local.transport = LocalTransport::Tcp;

        cfg.local.tcp_bind = "garbage:0".to_string();
        assert!(cfg.validate().is_err());

        cfg.local.tcp_bind = "0.0.0.0:12345".to_string();
        assert!(cfg.validate().is_err());

        cfg.local.tcp_bind = "127.0.0.1:0".to_string();
        assert!(cfg.validate().is_ok());

        cfg.local.tcp_bind = "[::1]:0".to_string();
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn validate_rejects_reverse_proxy_when_remote_disabled() {
        let mut cfg = ServerConfig::default();
        cfg.remote.enable = false;
        cfg.remote.reverse_proxy_enable = true;
        assert!(cfg.validate().is_err());
    }
}
