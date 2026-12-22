use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::config::{
    AppConfig, GatewayConfig, ReverseProxyClientConfig, load_server_config, validate_gateways,
};
use crate::oversight::Oversight;
use crate::protocol;

use super::gateway::auth::AuthPrompter;
use super::gateway::{self, Gateway};
use super::resolver::{ResolveResult, Resolver};
use super::supervisor::RuntimeStatus;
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

/// Ordered list of named static gateways registered in the daemon.
pub type GatewayList = Vec<(String, Arc<dyn Gateway>)>;

/// The daemon state backed by the Gateway architecture.
/// Each gateway manages its own connections internally.
#[derive(Clone)]
pub struct DaemonState {
    pub config_path: PathBuf,
    pub config: Arc<RwLock<AppConfig>>,
    /// All static gateways, ordered by config declaration. "local" is always first.
    pub gateways: Arc<RwLock<GatewayList>>,
    pub oversight: Oversight,
    /// Root cancellation token for non-blocking, idempotent daemon shutdown.
    pub shutdown_token: CancellationToken,
    pub origin: DaemonOrigin,
    pub cli_start_options: CliStartOptions,
    /// Short-lived tokens issued by `xho token gen`, accepted by `auth_password`.
    pub token_store: token_store::TokenStore,
    /// Serializes authorized_keys appends from concurrent bootstrap RPCs.
    pub authorized_keys_lock: Arc<tokio::sync::Mutex<()>>,
    /// Dynamic gateways from reverse proxy connections.
    pub reverse_proxy_registry: Arc<reverse_proxy::ReverseProxyRegistry>,
    /// Live observed daemon runtime metrics and listener states.
    pub runtime_status: Arc<RuntimeStatus>,
    /// Per-instance bearer token required for `LocalTransport::Tcp` callers.
    pub local_tcp_token: Option<Arc<Zeroizing<String>>>,
}

#[derive(Clone, PartialEq, Eq)]
struct LocalhostGatewayParams {
    enabled: bool,
    shell: Option<String>,
    user: Option<String>,
    sftp_server_path: Option<String>,
    workdir: Option<PathBuf>,
}

impl LocalhostGatewayParams {
    fn from_config(snapshot: &AppConfig) -> Self {
        let enabled = (snapshot.reverse_proxy.enable && snapshot.reverse_proxy.allow_host_access)
            || snapshot.server.proxy.enable;
        let workdir = snapshot
            .reverse_proxy
            .workdir
            .clone()
            .map(PathBuf::from)
            .or_else(home::home_dir);
        Self {
            enabled,
            shell: snapshot.reverse_proxy.shell.clone(),
            user: snapshot.reverse_proxy.user.clone(),
            sftp_server_path: snapshot.server.proxy.sftp_server_path.clone(),
            workdir,
        }
    }

    fn build(&self) -> Arc<dyn Gateway> {
        if let Some(dir) = &self.workdir
            && !dir.is_dir()
        {
            warn!(
                workdir = %dir.display(),
                "reverse_proxy.workdir does not exist; local sessions will fail to start"
            );
        }
        Arc::new(gateway::localhost::LocalhostGateway::new(
            self.shell.clone(),
            self.user.clone(),
            self.sftp_server_path.clone(),
            self.workdir.clone(),
        ))
    }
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

    let localhost = LocalhostGatewayParams::from_config(snapshot);
    if localhost.enabled {
        gateways.push((
            gateway::localhost::SELF_GATEWAY_NAME.to_string(),
            localhost.build(),
        ));
    }
    gateways
}

/// Reconcile static gateways differentially between `old_config` and
/// `new_config`, reusing existing `Arc<dyn Gateway>` instances (and their warm
/// SSH connection pools) for every unchanged gateway.
fn reconcile_daemon_gateways(
    config: &Arc<RwLock<AppConfig>>,
    old_config: &AppConfig,
    new_config: &AppConfig,
    existing: &[(String, Arc<dyn Gateway>)],
) -> (GatewayList, usize, usize, usize) {
    let existing_by_name: HashMap<&str, Arc<dyn Gateway>> = existing
        .iter()
        .map(|(name, gw)| (name.as_str(), Arc::clone(gw)))
        .collect();
    let old_cfg_by_name: HashMap<&str, &GatewayConfig> = old_config
        .gateways
        .iter()
        .map(|cfg| (cfg.name(), cfg))
        .collect();

    let auth_prompter: Arc<AuthPrompter> = Arc::new(|_req| Box::pin(async { Ok(String::new()) }));

    let mut reconciled: Vec<(String, Arc<dyn Gateway>)> = Vec::with_capacity(existing.len() + 1);
    let mut reused = 0usize;
    let mut rebuilt = 0usize;

    // 1. `"local"` gateway: reuse if `server_config_path` is unchanged (all
    //    other SSH fields are read dynamically from `Arc<RwLock<AppConfig>>`).
    if old_config.ssh.server_config_path == new_config.ssh.server_config_path
        && let Some(local_gw) = existing_by_name.get("local")
    {
        reconciled.push(("local".to_string(), Arc::clone(local_gw)));
        reused += 1;
    } else {
        let built = gateway::build_gateways(
            config.clone(),
            &new_config.ssh.server_config_path,
            &[],
            auth_prompter.clone(),
        );
        if let Some(local_entry) = built.into_iter().find(|(n, _)| n == "local") {
            reconciled.push(local_entry);
            rebuilt += 1;
        }
    }

    // 2. Configured `[[gateways]]`: preserve existing instance whenever config
    //    is identical; build only newly added or modified entries.
    let mut new_names = std::collections::HashSet::with_capacity(new_config.gateways.len() + 2);
    new_names.insert("local");
    for gw_cfg in &new_config.gateways {
        let name = gw_cfg.name();
        new_names.insert(name);
        let unchanged = old_cfg_by_name
            .get(name)
            .is_some_and(|old_cfg| *old_cfg == gw_cfg);
        if unchanged && let Some(existing_gw) = existing_by_name.get(name) {
            reconciled.push((name.to_string(), Arc::clone(existing_gw)));
            reused += 1;
            continue;
        }
        let built = gateway::build_gateways(
            config.clone(),
            &new_config.ssh.server_config_path,
            std::slice::from_ref(gw_cfg),
            auth_prompter.clone(),
        );
        if let Some(entry) = built.into_iter().find(|(n, _)| n == name) {
            reconciled.push(entry);
            rebuilt += 1;
        }
    }

    // 3. `"_self"` (`LocalhostGateway`): reuse if still enabled with identical params.
    let old_self = LocalhostGatewayParams::from_config(old_config);
    let new_self = LocalhostGatewayParams::from_config(new_config);
    if new_self.enabled {
        new_names.insert(gateway::localhost::SELF_GATEWAY_NAME);
        if old_self == new_self
            && let Some(existing_self) = existing_by_name.get(gateway::localhost::SELF_GATEWAY_NAME)
        {
            reconciled.push((
                gateway::localhost::SELF_GATEWAY_NAME.to_string(),
                Arc::clone(existing_self),
            ));
            reused += 1;
        } else {
            reconciled.push((
                gateway::localhost::SELF_GATEWAY_NAME.to_string(),
                new_self.build(),
            ));
            rebuilt += 1;
        }
    }

    let removed = existing
        .iter()
        .filter(|(name, _)| !new_names.contains(name.as_str()))
        .count();

    (reconciled, reused, rebuilt, removed)
}

/// Compare two [`ReverseProxyClientConfig`] values field-by-field to detect
/// whether SIGHUP needs to start, stop, or restart the reverse-proxy client.
#[cfg(any(unix, test))]
pub(crate) fn reverse_proxy_config_changed(
    old: &ReverseProxyClientConfig,
    new: &ReverseProxyClientConfig,
) -> bool {
    old.enable != new.enable
        || old.server_address != new.server_address
        || old.identity_file != new.identity_file
        || old.known_hosts_path != new.known_hosts_path
        || old.node_name != new.node_name
        || old.allow_host_access != new.allow_host_access
        || old.shell != new.shell
        || old.user != new.user
        || old.workdir != new.workdir
        || old.reconnect_delay != new.reconnect_delay
        || old.keepalive_interval != new.keepalive_interval
        || old.max_idle_time != new.max_idle_time
}

/// Summary returned by [`DaemonState::reload_config`] so the SIGHUP loop can
/// apply log/audit reopen and dynamically reconcile `reverse_client`.
#[derive(Clone, Debug)]
pub struct ReloadOutcome {
    pub log_path: Option<String>,
    pub log_level: String,
    pub audit: crate::config::AuditConfig,
    pub reverse_proxy: ReverseProxyClientConfig,
}

impl DaemonState {
    /// Acquire the serialization lock protecting config writes and hot-reloads.
    pub async fn lock_config_mutation(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.runtime_status.lock_config_mutation().await
    }

    /// Reload configuration from disk, validating gateways & reverse-proxy
    /// settings, updating `gateways`, `audit`, `ssh`, `review`, `reverse_proxy`,
    /// `server.log_level`, `server.log_path`, and reconciling static gateways
    /// differentially so unchanged pools stay warm.
    pub async fn reload_config(&self) -> Option<ReloadOutcome> {
        let _guard = self.lock_config_mutation().await;
        self.reload_config_unlocked().await
    }

    /// Internal reload helper called while holding `lock_config_mutation()`.
    pub(crate) async fn reload_config_unlocked(&self) -> Option<ReloadOutcome> {
        let new_config = match AppConfig::load(Some(&self.config_path)) {
            Ok(cfg) => cfg,
            Err(error) => {
                warn!(
                    error = %format!("{error:#}"),
                    config_path = %self.config_path.display(),
                    "failed to read config during reload; keeping prior config"
                );
                return None;
            }
        };

        if let Err(error) = validate_gateways(&new_config.gateways) {
            warn!(
                error = %format!("{error}"),
                config_path = %self.config_path.display(),
                "gateways validation failed during reload; keeping prior config"
            );
            return None;
        }
        if let Err(error) = new_config.reverse_proxy.validate().and_then(|()| {
            new_config
                .reverse_proxy
                .validate_against_gateways(&new_config.gateways)
        }) {
            warn!(
                error = %format!("{error:#}"),
                config_path = %self.config_path.display(),
                "reverse_proxy validation failed during reload; keeping prior config"
            );
            return None;
        }

        let (old_snapshot, new_snapshot) = {
            let mut config = self.config.write().await;
            let old = config.clone();
            config.gateways = new_config.gateways;
            config.audit = new_config.audit;
            config.ssh = new_config.ssh;
            config.review = new_config.review;
            config.reverse_proxy = new_config.reverse_proxy;
            config.server.log_level = new_config.server.log_level;
            config.server.log_path = new_config.server.log_path;
            self.oversight.apply_config(&config);
            (old, config.clone())
        };

        let (reconciled, reused, rebuilt, removed) = {
            let existing = self.gateways.read().await;
            reconcile_daemon_gateways(&self.config, &old_snapshot, &new_snapshot, &existing)
        };
        *self.gateways.write().await = reconciled;

        info!(
            config_path = %self.config_path.display(),
            reused,
            rebuilt,
            removed,
            "configuration and gateways reloaded differentially"
        );

        Some(ReloadOutcome {
            log_path: new_snapshot.server.log_path.clone(),
            log_level: new_snapshot.server.log_level.clone(),
            audit: new_snapshot.audit.clone(),
            reverse_proxy: new_snapshot.reverse_proxy.clone(),
        })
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

    /// Compute the live set of reserved names that reverse-proxy nodes may not
    /// claim (static gateways + configured server aliases).
    pub async fn reserved_gateway_names(&self) -> Vec<String> {
        let mut names = self.static_gateway_names().await;
        let server_config_path = self.config.read().await.ssh.server_config_path.clone();
        if let Ok(server_config) = load_server_config(std::path::Path::new(&server_config_path)) {
            names.extend(server_config.servers.keys().cloned());
        }
        names
    }

    /// Expected local TCP bearer token, if the daemon's local control channel
    /// uses authenticated TCP loopback IPC.
    pub fn expected_local_tcp_token(&self) -> Option<&str> {
        self.local_tcp_token.as_deref().map(|t| t.as_str())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::XhodGatewayConfig;

    #[tokio::test]
    async fn reload_config_reuses_unchanged_gateways_and_rebuilds_modified() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join("config.toml");
        let initial_toml = r#"
[server]
log_level = "info"

[[gateways]]
name = "stay"
kind = "xhod"
address = "xho@10.0.0.1:12222"

[[gateways]]
name = "change"
kind = "xhod"
address = "xho@10.0.0.2:12222"

[[gateways]]
name = "remove"
kind = "xhod"
address = "xho@10.0.0.3:12222"
"#;
        std::fs::write(&cfg_path, initial_toml).unwrap();

        let loaded = AppConfig::load(Some(&cfg_path)).unwrap();
        let config = Arc::new(RwLock::new(loaded.clone()));
        let gateways = build_daemon_gateways(&config, &loaded);
        let state = DaemonState {
            config_path: cfg_path.clone(),
            config,
            gateways: Arc::new(RwLock::new(gateways)),
            oversight: Oversight::disabled(),
            shutdown_token: CancellationToken::new(),
            origin: DaemonOrigin::External,
            cli_start_options: CliStartOptions::default(),
            token_store: token_store::TokenStore::new(),
            authorized_keys_lock: Arc::new(tokio::sync::Mutex::new(())),
            reverse_proxy_registry: Arc::new(reverse_proxy::ReverseProxyRegistry::new()),
            runtime_status: RuntimeStatus::new(cfg_path.clone()),
            local_tcp_token: None,
        };

        let local_before = state.find_gateway("local").await.unwrap();
        let stay_before = state.find_gateway("stay").await.unwrap();
        let change_before = state.find_gateway("change").await.unwrap();
        assert!(state.find_gateway("remove").await.is_some());

        // Modify `change`, remove `remove`, keep `stay`, and add `added`.
        let updated_toml = r#"
[server]
log_level = "debug"

[[gateways]]
name = "stay"
kind = "xhod"
address = "xho@10.0.0.1:12222"

[[gateways]]
name = "change"
kind = "xhod"
address = "xho@10.0.0.99:12222"

[[gateways]]
name = "added"
kind = "xhod"
address = "xho@10.0.0.4:12222"
"#;
        std::fs::write(&cfg_path, updated_toml).unwrap();

        let outcome = state.reload_config().await.expect("reload must succeed");
        assert_eq!(outcome.log_level, "debug");

        let local_after = state.find_gateway("local").await.unwrap();
        let stay_after = state.find_gateway("stay").await.unwrap();
        let change_after = state.find_gateway("change").await.unwrap();
        assert!(state.find_gateway("added").await.is_some());
        assert!(state.find_gateway("remove").await.is_none());

        // Unchanged gateways must retain exact Arc identity (warm pools preserved).
        assert!(Arc::ptr_eq(&local_before, &local_after));
        assert!(Arc::ptr_eq(&stay_before, &stay_after));
        // Modified gateway must be rebuilt.
        assert!(!Arc::ptr_eq(&change_before, &change_after));
    }

    #[test]
    fn reverse_proxy_config_changed_detects_field_updates() {
        let a = ReverseProxyClientConfig::default();
        let mut b = a.clone();
        assert!(!reverse_proxy_config_changed(&a, &b));
        b.enable = true;
        assert!(reverse_proxy_config_changed(&a, &b));
        let _ = XhodGatewayConfig {
            name: "n".into(),
            address: "xho@127.0.0.1:12222".into(),
            identity_file: String::new(),
            known_hosts_path: String::new(),
        };
    }
}
