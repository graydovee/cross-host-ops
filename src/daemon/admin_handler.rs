//! Unary administrative and control-plane RPC handlers (`status`,
//! `list_servers`, `list_gateways`, `update_config`, `shutdown`, `token_*`,
//! `bootstrap_authorize`, `trust_host_key`).

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use tonic::{Response, Status};
use tracing::{debug, info};

use crate::config::GatewayConfig;
use crate::protocol::{self, rpc as proto_rpc};

use super::authorized_keys;
use super::config_store::{add_xhod_gateway_to_config_file, remove_gateway_from_config_file};
use super::gateway::Route;
use super::gateway::auth::{
    EndpointTrustRequest, RemoteTarget, parse_remote_target, trust_endpoint,
};
use super::rpc;
use super::rpc_auth::CallerScope;
use super::state::{DaemonState, resolve_target_with_merged_view};
use super::token_store;

pub(crate) async fn handle_status(
    state: &DaemonState,
) -> Result<Response<proto_rpc::StatusResponse>, Status> {
    info!("status request");
    let config = state.config.read().await.clone();
    let socket_path = config.server.local.socket_path.clone();
    let gateways: Vec<proto_rpc::GatewayStatus> = config
        .gateways
        .iter()
        .map(gateway_config_to_status)
        .collect();
    let rp_nodes = state
        .reverse_proxy_registry
        .list_nodes()
        .await
        .into_iter()
        .map(|n| proto_rpc::ReverseProxyNodeStatus {
            name: n.name,
            peer_addr: n.peer_addr,
            fingerprint: n.fingerprint,
            connected_at: n.connected_at,
        })
        .collect();

    // Aggregate per-gateway connection pool snapshots (real reuse status).
    let mut pools: Vec<proto_rpc::PoolStatus> = Vec::new();
    for (_name, gw) in state.static_gateways_snapshot().await {
        for snap in gw.pool_status().await {
            pools.push(proto_rpc::PoolStatus {
                key: snap.key,
                total: (snap.active + snap.idle) as u64,
                busy: snap.active as u64,
                idle: snap.idle as u64,
                queued: 0,
            });
        }
    }

    let runtime = &state.runtime_status;
    let remote_listening = runtime.is_remote_listening();
    let remote_addr = runtime
        .remote_addr()
        .map(|a| a.to_string())
        .unwrap_or_default();
    let proxy_listening = runtime.is_proxy_listening();
    let proxy_addr = runtime
        .proxy_addr()
        .map(|a| a.to_string())
        .unwrap_or_default();

    let response = proto_rpc::StatusResponse {
        daemon_running: true,
        local_socket_path: socket_path,
        active_executions: runtime.active_executions() as u64,
        pools,
        daemon_origin: state.origin.as_str().to_string(),
        cli_controllable: state.origin.cli_controllable(),
        cli_start_config_path: state
            .cli_start_options
            .config_path
            .clone()
            .unwrap_or_default(),
        cli_start_log_level: state
            .cli_start_options
            .log_level
            .clone()
            .unwrap_or_default(),
        gateways,
        remote_listening,
        remote_addr,
        remote_ssh_user: if remote_listening {
            config.server.remote.user.clone()
        } else {
            String::new()
        },
        reverse_proxy_server_enabled: remote_listening && config.server.remote.reverse_proxy_enable,
        reverse_proxy_nodes: rp_nodes,
        reverse_proxy_client_enabled: config.reverse_proxy.enable,
        reverse_proxy_client_target: if config.reverse_proxy.enable {
            config.reverse_proxy.server_address.clone()
        } else {
            String::new()
        },
        reverse_proxy_client_status: runtime.reverse_client_status_label(),
        proxy_listening,
        proxy_addr,
        pid: runtime.pid(),
        version: runtime.version().to_string(),
        started_at: runtime.started_at_rfc3339(),
        config_path: runtime.config_path().display().to_string(),
    };
    Ok(Response::new(response))
}

pub(crate) async fn handle_list_servers(
    state: &DaemonState,
    refresh: bool,
    no_recurse: bool,
) -> Result<Response<proto_rpc::ServerListResponse>, Status> {
    let config = state.config.read().await.clone();
    let path = PathBuf::from(&config.ssh.server_config_path);

    debug!(refresh, no_recurse, "list_servers request");
    let (tagged_entries, source_status) = rpc::process_list_servers(state, no_recurse).await;

    // Convert entries to RPC format (flat list without source).
    // Mark reverse proxy entries with auth_kind = "reverse_proxy".
    let rp_names = state.reverse_proxy_registry.list_names().await;
    let servers: Vec<proto_rpc::ServerEntry> = tagged_entries
        .iter()
        .map(|(entry, source)| {
            let mut rpc_entry = protocol::server_entry_to_rpc(entry.clone());
            let is_rp_source = matches!(
                source,
                crate::types::ServerListSource::Gateway(gw) if rp_names.contains(gw)
            );
            if is_rp_source
                || (rp_names.contains(&entry.alias) && entry.auth_kind() == "reverse_proxy")
            {
                rpc_entry.auth_kind = "reverse_proxy".to_string();
            }
            rpc_entry
        })
        .collect();

    let rows: Vec<crate::protocol::ServerListRow> = tagged_entries
        .into_iter()
        .map(|(entry, source)| crate::protocol::ServerListRow {
            server: entry,
            source,
        })
        .collect();
    let merged = crate::protocol::MergedServerList {
        rows,
        source_status,
    };
    let merged_rpc = protocol::merged_server_list_to_rpc(merged);

    Ok(Response::new(proto_rpc::ServerListResponse {
        server_config_path: path.display().to_string(),
        servers,
        merged: Some(merged_rpc),
    }))
}

pub(crate) async fn handle_shutdown(
    state: &DaemonState,
) -> Result<Response<proto_rpc::InfoResponse>, Status> {
    shutdown_daemon(state)
        .await
        .map_err(|error| Status::internal(error.to_string()))?;
    Ok(Response::new(proto_rpc::InfoResponse {
        message: "daemon shutting down".to_string(),
    }))
}

pub(crate) async fn shutdown_daemon(state: &DaemonState) -> Result<()> {
    if !state.origin.cli_controllable() {
        bail!("daemon is externally managed and cannot be stopped/restarted by CLI");
    }
    state.shutdown_token.cancel();
    Ok(())
}

pub(crate) async fn handle_update_config(
    state: &DaemonState,
    req: proto_rpc::UpdateConfigRequest,
) -> Result<Response<proto_rpc::UpdateConfigResponse>, Status> {
    let _mutation_guard = state.lock_config_mutation().await;
    match req.mutation_type.as_str() {
        "add_gateway" => {
            let alias = req.name.trim().to_string();
            if alias.is_empty() {
                return Ok(Response::new(proto_rpc::UpdateConfigResponse {
                    success: false,
                    message: "name must not be empty".to_string(),
                }));
            }
            if crate::config::RESERVED_NAMES.contains(&alias.as_str()) {
                return Ok(Response::new(proto_rpc::UpdateConfigResponse {
                    success: false,
                    message: format!(
                        "name '{}' is reserved (reserved names: {:?})",
                        alias,
                        crate::config::RESERVED_NAMES
                    ),
                }));
            }
            {
                let config = state.config.read().await;
                if config.gateways.iter().any(|g| g.name() == alias) {
                    return Ok(Response::new(proto_rpc::UpdateConfigResponse {
                        success: false,
                        message: format!("name '{}' is already used by an existing gateway", alias),
                    }));
                }
            }

            let kind_str = req.kind.trim().to_string();
            match kind_str.as_str() {
                "xhod" => {
                    let entry = crate::config::XhodGatewayConfig {
                        name: alias.clone(),
                        address: req.address.clone(),
                        identity_file: req.identity_file.clone(),
                        known_hosts_path: req.known_hosts_path.clone(),
                    };
                    if let Err(e) =
                        add_xhod_gateway_to_config_file(&state.config_path, &entry).await
                    {
                        return Ok(Response::new(proto_rpc::UpdateConfigResponse {
                            success: false,
                            message: format!("failed to write config: {e:#}"),
                        }));
                    }

                    // Reload under the same mutation lock so in-memory state
                    // and gateways stay strictly consistent with disk.
                    state.reload_config_unlocked().await;

                    info!(name = %alias, "added gateway via UpdateConfig");
                    Ok(Response::new(proto_rpc::UpdateConfigResponse {
                        success: true,
                        message: format!("gateway '{}' added successfully", alias),
                    }))
                }
                other => Ok(Response::new(proto_rpc::UpdateConfigResponse {
                    success: false,
                    message: format!(
                        "add_gateway via RPC only supports kind 'xhod', got '{}'",
                        other
                    ),
                })),
            }
        }
        "remove_gateway" => {
            let alias = req.name.trim().to_string();
            if alias.is_empty() {
                return Ok(Response::new(proto_rpc::UpdateConfigResponse {
                    success: false,
                    message: "name must not be empty".to_string(),
                }));
            }

            let removed = match remove_gateway_from_config_file(&state.config_path, &alias).await {
                Ok(removed) => removed,
                Err(e) => {
                    return Ok(Response::new(proto_rpc::UpdateConfigResponse {
                        success: false,
                        message: format!("failed to write config: {e:#}"),
                    }));
                }
            };

            if !removed {
                return Ok(Response::new(proto_rpc::UpdateConfigResponse {
                    success: false,
                    message: format!("gateway '{}' not found", alias),
                }));
            }

            state.reload_config_unlocked().await;

            info!(name = %alias, "removed gateway via UpdateConfig");
            Ok(Response::new(proto_rpc::UpdateConfigResponse {
                success: true,
                message: format!("gateway '{}' removed successfully", alias),
            }))
        }
        other => Ok(Response::new(proto_rpc::UpdateConfigResponse {
            success: false,
            message: format!("unknown mutation_type: '{}'", other),
        })),
    }
}

pub(crate) async fn handle_list_gateways(
    state: &DaemonState,
) -> Result<Response<proto_rpc::ListGatewaysResponse>, Status> {
    let config = state.config.read().await.clone();
    let gateways: Vec<proto_rpc::GatewayStatus> = config
        .gateways
        .iter()
        .map(gateway_config_to_status)
        .collect();
    Ok(Response::new(proto_rpc::ListGatewaysResponse { gateways }))
}

pub(crate) async fn handle_token_gen(
    state: &DaemonState,
    req: proto_rpc::TokenGenRequest,
) -> Result<Response<proto_rpc::TokenGenResponse>, Status> {
    let ttl = if req.ttl_secs == 0 {
        Duration::from_secs(300)
    } else {
        Duration::from_secs(req.ttl_secs)
    };
    let label = req
        .label
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().to_string());
    let token = state.token_store.generate(ttl, req.once, label).await;
    let expires_at = std::time::SystemTime::now()
        .checked_add(ttl)
        .unwrap_or(std::time::UNIX_EPOCH);
    let expires_at_str = token_store::format_rfc3339_utc(expires_at);
    info!(
        once = req.once,
        ttl_secs = req.ttl_secs,
        "issued bootstrap token"
    );
    Ok(Response::new(proto_rpc::TokenGenResponse {
        token: token.to_string(),
        expires_at: expires_at_str,
        once: req.once,
    }))
}

pub(crate) async fn handle_token_list(
    state: &DaemonState,
) -> Result<Response<proto_rpc::TokenListResponse>, Status> {
    let entries = state.token_store.list().await;
    let tokens = entries
        .into_iter()
        .map(|e| {
            let expires_at = e.expires_at_rfc3339();
            let created_at = e.created_at_rfc3339();
            proto_rpc::TokenInfo {
                prefix: e.prefix,
                expires_at,
                once: e.once,
                consumed: e.consumed,
                created_at,
                label: e.label,
            }
        })
        .collect();
    Ok(Response::new(proto_rpc::TokenListResponse { tokens }))
}

pub(crate) async fn handle_token_invalidate(
    state: &DaemonState,
    req: proto_rpc::TokenInvalidateRequest,
) -> Result<Response<proto_rpc::TokenInvalidateResponse>, Status> {
    let invalidated = state.token_store.invalidate(&req.token_or_prefix).await;
    if invalidated {
        // Redact raw tokens so a full secret passed to invalidate never lands in logs.
        let prefix_preview: String = req.token_or_prefix.trim().chars().take(8).collect();
        info!(prefix = %prefix_preview, "invalidated bootstrap token");
    }
    Ok(Response::new(proto_rpc::TokenInvalidateResponse {
        invalidated,
    }))
}

pub(crate) async fn handle_bootstrap_authorize(
    state: &DaemonState,
    req: proto_rpc::BootstrapAuthorizeRequest,
) -> Result<Response<proto_rpc::BootstrapAuthorizeResponse>, Status> {
    let key = russh::keys::ssh_key::PublicKey::from_openssh(req.public_key.trim())
        .map_err(|e| Status::invalid_argument(format!("invalid public key: {e}")))?;
    let fingerprint = key
        .fingerprint(russh::keys::ssh_key::HashAlg::Sha256)
        .to_string();
    let path_str = {
        let config = state.config.read().await;
        config.server.remote.authorized_keys_path.clone()
    };
    let path = PathBuf::from(path_str);
    let _guard = state.authorized_keys_lock.lock().await;
    let (appended, already_present) = authorized_keys::append_authorized_key(&path, &key)
        .await
        .map_err(|e| Status::internal(format!("failed to append authorized_keys: {e}")))?;
    info!(
        fingerprint = %fingerprint,
        appended, already_present,
        "bootstrap_authorize completed"
    );
    Ok(Response::new(proto_rpc::BootstrapAuthorizeResponse {
        appended,
        already_present,
        fingerprint,
    }))
}

pub(crate) async fn handle_trust_host_key(
    state: &DaemonState,
    caller_scope: CallerScope,
    req: proto_rpc::TrustHostKeyRequest,
) -> Result<Response<proto_rpc::TrustHostKeyResponse>, Status> {
    let params = protocol::TrustHostKeyParams {
        fingerprint: (!req.fingerprint.is_empty()).then_some(req.fingerprint),
        accept_new: req.accept_new,
        replace: req.replace,
    };

    match resolve_trust_target(state, &req.target).await {
        Ok(TrustTarget::Route(route)) => {
            let gateway = state
                .find_gateway_any(&route.gateway_name)
                .await
                .ok_or_else(|| {
                    Status::not_found(format!("gateway '{}' not found", route.gateway_name))
                })?;
            let outcome = gateway
                .trust_host_key(&route.end_target, params)
                .await
                .map_err(|e| Status::unknown(e.user_message()))?;
            Ok(Response::new(protocol::trust_outcome_to_rpc(outcome)))
        }
        Ok(TrustTarget::Endpoint(endpoint)) => {
            if caller_scope != CallerScope::Local {
                return Err(Status::permission_denied(
                    "remote callers may not trust arbitrary raw endpoints",
                ));
            }
            let config = state.config.read().await.clone();
            let known_hosts_path = PathBuf::from(&config.ssh.known_hosts_path);
            let outcome = trust_endpoint(
                &endpoint.host,
                endpoint.port,
                &known_hosts_path,
                config.ssh.connect_timeout,
                EndpointTrustRequest {
                    fingerprint: params.fingerprint,
                    accept_new: params.accept_new,
                    replace: params.replace,
                },
            )
            .await
            .map_err(|e| Status::unknown(format!("{e:#}")))?;
            let (trust_state, algorithm, fingerprint, known_fingerprint) = outcome.into_parts();
            Ok(Response::new(protocol::trust_outcome_to_rpc(
                protocol::TrustOutcome {
                    state: trust_state,
                    host: endpoint.host,
                    port: endpoint.port,
                    algorithm,
                    fingerprint,
                    known_fingerprint,
                    known_hosts_path: known_hosts_path.display().to_string(),
                },
            )))
        }
        Err(e) => Err(Status::not_found(format!("{e:#}"))),
    }
}

/// A host-key trust target: either a resolved exec-style route or a raw
/// `user@host[:port]` endpoint.
enum TrustTarget {
    Route(Route),
    Endpoint(RemoteTarget),
}

async fn resolve_trust_target(state: &DaemonState, target: &str) -> Result<TrustTarget> {
    if target.contains('@') {
        let endpoint = parse_remote_target(target)
            .with_context(|| format!("invalid trust target '{target}'"))?;
        return Ok(TrustTarget::Endpoint(endpoint));
    }
    let resolved = resolve_target_with_merged_view(state, target).await?;
    let route = resolved
        .routes
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("no route for target '{target}'"))?;
    Ok(TrustTarget::Route(route))
}

fn gateway_config_to_status(entry: &GatewayConfig) -> proto_rpc::GatewayStatus {
    let (name, kind, address) = match entry {
        GatewayConfig::Xhod(c) => (c.name.clone(), "xhod".to_string(), c.address.clone()),
        GatewayConfig::Jumpserver(c) => (
            c.name.clone(),
            "jumpserver".to_string(),
            format!("{}:{}", c.host, c.port),
        ),
        GatewayConfig::Direct(c) => (
            c.name.clone(),
            "direct".to_string(),
            format!("{}:{}", c.host, c.port),
        ),
    };
    proto_rpc::GatewayStatus {
        name,
        kind,
        address,
        sub_status: None,
    }
}
