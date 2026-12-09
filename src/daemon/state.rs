use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use tokio::sync::{RwLock, mpsc};
use tracing::{info, warn};

use crate::config::{AppConfig, load_server_config, validate_gateways};
use crate::oversight::Oversight;
use crate::protocol;

use super::gateway::auth::AuthPrompter;
use super::gateway::{self, Gateway};
use super::resolver::{ResolveResult, Resolver};
use super::{reverse_proxy, rpc, token_store};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DaemonOrigin {
    CliSpawned,
    External,
}

impl DaemonOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CliSpawned => "cli_spawned",
            Self::External => "external",
        }
    }

    pub fn cli_controllable(self) -> bool {
        matches!(self, Self::CliSpawned)
    }
}

#[derive(Clone, Debug, Default)]
pub struct CliStartOptions {
    pub config_path: Option<String>,
    pub log_level: Option<String>,
}

/// The daemon state backed by the Gateway architecture.
/// Each gateway manages its own connections internally.
#[derive(Clone)]
pub struct DaemonState {
    pub config_path: PathBuf,
    pub config: Arc<RwLock<AppConfig>>,
    /// All static gateways, ordered by config declaration. "local" is always first.
    pub gateways: Arc<RwLock<Vec<(String, Arc<dyn Gateway>)>>>,
    pub oversight: Oversight,
    pub shutdown_tx: mpsc::Sender<()>,
    pub origin: DaemonOrigin,
    pub cli_start_options: CliStartOptions,
    /// Short-lived tokens issued by `xho token gen`, accepted by `auth_password`.
    pub token_store: token_store::TokenStore,
    /// Serializes authorized_keys appends from concurrent bootstrap RPCs.
    pub authorized_keys_lock: Arc<tokio::sync::Mutex<()>>,
    /// Dynamic gateways from reverse proxy connections.
    pub reverse_proxy_registry: Arc<reverse_proxy::ReverseProxyRegistry>,
}

pub(crate) fn build_daemon_gateways(
    config: &Arc<RwLock<AppConfig>>,
    snapshot: &AppConfig,
) -> Vec<(String, Arc<dyn Gateway>)> {
    let auth_prompter: Arc<AuthPrompter> = Arc::new(|_req| Box::pin(async { Ok(String::new()) }));
    let mut gateways = gateway::build_gateways(
        config.clone(),
        &snapshot.ssh.server_config_path,
        &snapshot.gateways,
        auth_prompter,
    );

    if (snapshot.reverse_proxy.enable && snapshot.reverse_proxy.allow_host_access)
        || snapshot.server.proxy.enable
    {
        let workdir = snapshot
            .reverse_proxy
            .workdir
            .clone()
            .map(PathBuf::from)
            .or_else(home::home_dir);
        if let Some(dir) = &workdir {
            if !dir.is_dir() {
                warn!(
                    workdir = %dir.display(),
                    "reverse_proxy.workdir does not exist; local sessions will fail to start"
                );
            }
        }
        gateways.push((
            gateway::localhost::SELF_GATEWAY_NAME.to_string(),
            Arc::new(gateway::localhost::LocalhostGateway::new(
                snapshot.reverse_proxy.shell.clone(),
                snapshot.reverse_proxy.user.clone(),
                snapshot.server.proxy.sftp_server_path.clone(),
                workdir,
            )),
        ));
    }
    gateways
}

impl DaemonState {
    /// Reload configuration from disk, validating gateways and updating
    /// `gateways`, `audit`, `ssh`, `review`, and runtime gateway instances.
    pub async fn reload_config(&self) {
        let new_config = match AppConfig::load(Some(&self.config_path)) {
            Ok(cfg) => cfg,
            Err(error) => {
                warn!(
                    error = %format!("{error:#}"),
                    config_path = %self.config_path.display(),
                    "failed to read config during reload; keeping prior config"
                );
                return;
            }
        };

        if let Err(error) = validate_gateways(&new_config.gateways) {
            warn!(
                error = %format!("{error}"),
                config_path = %self.config_path.display(),
                "gateways validation failed during reload; keeping prior config"
            );
            return;
        }

        let snapshot = {
            let mut config = self.config.write().await;
            config.gateways = new_config.gateways;
            config.audit = new_config.audit;
            config.ssh = new_config.ssh;
            config.review = new_config.review;
            self.oversight.apply_config(&config);
            config.clone()
        };

        let rebuilt = build_daemon_gateways(&self.config, &snapshot);
        *self.gateways.write().await = rebuilt;

        info!(
            config_path = %self.config_path.display(),
            "configuration and gateways reloaded successfully"
        );
    }

    /// Find a gateway by name in the static gateway list.
    pub async fn find_gateway(&self, name: &str) -> Option<Arc<dyn Gateway>> {
        self.gateways
            .read()
            .await
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, gw)| gw.clone())
    }

    /// Find a gateway by name, checking both static config gateways and
    /// dynamic reverse proxy gateways.
    pub async fn find_gateway_any(&self, name: &str) -> Option<Arc<dyn Gateway>> {
        if let Some(gw) = self.find_gateway(name).await {
            return Some(gw);
        }
        self.reverse_proxy_registry.get(name).await
    }

    /// Snapshot static gateways (name, instance) for iteration without holding the lock across awaits.
    pub async fn static_gateways_snapshot(&self) -> Vec<(String, Arc<dyn Gateway>)> {
        self.gateways.read().await.clone()
    }

    /// Collect static gateway names.
    pub async fn static_gateway_names(&self) -> Vec<String> {
        self.gateways
            .read()
            .await
            .iter()
            .map(|(n, _)| n.clone())
            .collect()
    }

    /// Collect all gateway names: static + dynamic reverse proxy.
    pub async fn all_gateway_names(&self) -> Vec<String> {
        let mut names = self.static_gateway_names().await;
        names.extend(self.reverse_proxy_registry.list_names().await);
        names
    }
}

pub(crate) async fn resolve_target_with_merged_view(
    state: &DaemonState,
    target: &str,
) -> Result<ResolveResult> {
    let dynamic_names = state.reverse_proxy_registry.list_names().await;
    let all_static_names = state.static_gateway_names().await;
    let is_gateway_name =
        all_static_names.iter().any(|n| n == target) || dynamic_names.iter().any(|n| n == target);

    if is_gateway_name && target != "local" {
        return Ok(ResolveResult {
            routes: vec![super::gateway::Route {
                gateway_name: target.to_string(),
                end_target: "_self".to_string(),
            }],
            warning: None,
        });
    }

    let config = state.config.read().await.clone();
    let server_config = load_server_config(std::path::Path::new(&config.ssh.server_config_path))
        .unwrap_or_default();

    // Fast path for explicitly qualified targets (gateway:server):
    // skip the expensive list_servers aggregation that would recurse
    // through reverse proxy connections.
    if target.contains(':') && !target.starts_with('[') {
        let resolver = Resolver::new(&config, &server_config, &config.gateways)
            .with_dynamic_gateways(&dynamic_names);
        return resolver.resolve_with_warning(target);
    }

    // Full path with merged view for bare alias disambiguation.
    let (tagged_entries, source_status) = rpc::process_list_servers(state, false).await;
    let merged_rows = tagged_entries
        .into_iter()
        .map(|(server, source)| protocol::ServerListRow { source, server })
        .collect::<Vec<_>>();
    let dynamic_names = state.reverse_proxy_registry.list_names().await;
    let resolver = Resolver::with_merged_view(
        &config,
        &server_config,
        &config.gateways,
        &merged_rows,
        &source_status,
    )
    .with_dynamic_gateways(&dynamic_names);
    resolver.resolve_with_warning(target)
}
