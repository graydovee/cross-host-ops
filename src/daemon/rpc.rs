// Daemon RPC handler module.
//
// Contains `process_list_servers` (the parallel gateway list aggregator) and
// local-first fast-path helpers so local/explicit targets never block on
// unreachable remote gateways.

use std::time::Duration;

use tokio::task::JoinSet;
use tracing::warn;

use crate::config::{DirectAuth, ServerEntry};
use crate::protocol::ServerListSourceStatus;
use crate::types::ServerListSource;

use super::DaemonState;
use super::gateway::{Capabilities, ErrorKind, ListServersOptions};

/// Timeout for each gateway's `list_servers` call.
const LIST_SERVERS_TIMEOUT: Duration = Duration::from_secs(5);

/// Apply path prefix logic to a remote source string.
pub fn prefix_source(gateway_name: &str, remote_source: &str) -> ServerListSource {
    if remote_source == "local" || remote_source.is_empty() {
        ServerListSource::Gateway(gateway_name.to_string())
    } else {
        ServerListSource::Gateway(format!("{}:{}", gateway_name, remote_source))
    }
}

fn make_source_tag(name: &str) -> ServerListSource {
    if name == "local" {
        ServerListSource::Local
    } else {
        ServerListSource::Gateway(name.to_string())
    }
}

/// Process a `list_servers` request by querying all static gateways and dynamic
/// reverse-proxy nodes **in parallel**, then merging results in deterministic
/// declaration order.
///
/// `no_recurse`: when true, pass the recursion context into each gateway so
/// forwarding backends can suppress loops inside their own implementation.
pub async fn process_list_servers(
    state: &DaemonState,
    no_recurse: bool,
) -> (
    Vec<(ServerEntry, ServerListSource)>,
    Vec<(ServerListSource, ServerListSourceStatus)>,
) {
    let static_gateways: Vec<_> = state
        .static_gateways_snapshot()
        .await
        .into_iter()
        .filter(|(_, gw)| gw.capabilities().contains(Capabilities::LIST))
        .collect();

    let mut rp_nodes = state.reverse_proxy_registry.list_nodes().await;
    // Sort reverse-proxy nodes by name so merged output is deterministic across
    // HashMap iteration orders.
    rp_nodes.sort_by(|a, b| a.name.cmp(&b.name));

    let static_count = static_gateways.len();
    let total_slots = static_count + rp_nodes.len();

    struct SlotResult {
        rows: Vec<(ServerEntry, ServerListSource)>,
        status: (ServerListSource, ServerListSourceStatus),
    }

    let mut join_set: JoinSet<(usize, SlotResult)> = JoinSet::new();

    // Fan out static gateways concurrently.
    for (idx, (name, gateway)) in static_gateways.into_iter().enumerate() {
        join_set.spawn(async move {
            let source_tag = make_source_tag(&name);
            let mut rows = Vec::new();
            let status = match tokio::time::timeout(
                LIST_SERVERS_TIMEOUT,
                gateway.list_servers_with_options(ListServersOptions { no_recurse }),
            )
            .await
            {
                Ok(Ok(fetched)) => {
                    for row in fetched {
                        rows.push((row.server, row.source));
                    }
                    ServerListSourceStatus::Ok
                }
                Ok(Err(e)) if e.kind == ErrorKind::Unsupported => {
                    ServerListSourceStatus::Unsupported
                }
                Ok(Err(e)) => {
                    warn!(gateway = name.as_str(), error = %e, "list_servers failed");
                    ServerListSourceStatus::Error(e.to_string())
                }
                Err(_) => {
                    warn!(gateway = name.as_str(), "list_servers timed out");
                    ServerListSourceStatus::Error("timeout".to_string())
                }
            };
            (
                idx,
                SlotResult {
                    rows,
                    status: (source_tag, status),
                },
            )
        });
    }

    // Fan out dynamic reverse-proxy nodes concurrently alongside static gateways.
    for (offset, node) in rp_nodes.into_iter().enumerate() {
        let slot_idx = static_count + offset;
        let registry = state.reverse_proxy_registry.clone();
        join_set.spawn(async move {
            let source_tag = ServerListSource::Gateway(node.name.clone());
            let mut rows = vec![(
                ServerEntry {
                    alias: node.name.clone(),
                    host: if node.hostname.is_empty() {
                        node.name.clone()
                    } else {
                        node.hostname.clone()
                    },
                    port: 0,
                    user: node.user.clone(),
                    auth: DirectAuth::ReverseProxy,
                },
                ServerListSource::Local,
            )];

            let status = if let Some(gateway) = registry.get(&node.name).await {
                match tokio::time::timeout(
                    LIST_SERVERS_TIMEOUT,
                    gateway.list_servers_with_options(ListServersOptions { no_recurse }),
                )
                .await
                {
                    Ok(Ok(fetched)) => {
                        for row in fetched {
                            rows.push((row.server, row.source));
                        }
                        ServerListSourceStatus::Ok
                    }
                    Ok(Err(e)) => {
                        warn!(
                            gateway = node.name.as_str(),
                            error = %e,
                            "reverse proxy list_servers failed"
                        );
                        ServerListSourceStatus::Error(e.to_string())
                    }
                    Err(_) => {
                        warn!(
                            gateway = node.name.as_str(),
                            "reverse proxy list_servers timed out"
                        );
                        ServerListSourceStatus::Error("timeout".to_string())
                    }
                }
            } else {
                ServerListSourceStatus::Ok
            };

            (
                slot_idx,
                SlotResult {
                    rows,
                    status: (source_tag, status),
                },
            )
        });
    }

    let mut ordered: Vec<Option<SlotResult>> = (0..total_slots).map(|_| None).collect();
    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok((idx, slot)) if idx < ordered.len() => {
                ordered[idx] = Some(slot);
            }
            Ok(_) => {}
            Err(err) => {
                warn!(error = %err, "list_servers worker task failed");
            }
        }
    }

    let mut results: Vec<(ServerEntry, ServerListSource)> = Vec::new();
    let mut source_status: Vec<(ServerListSource, ServerListSourceStatus)> =
        Vec::with_capacity(total_slots);
    for slot in ordered.into_iter().flatten() {
        results.extend(slot.rows);
        source_status.push(slot.status);
    }

    (results, source_status)
}

/// Fast-path check for whether `target` matches a local entry (`server.toml`,
/// `~/.ssh/config`, or an explicit `local` gateway alias) without fanning out
/// to any remote gateways.
pub async fn has_local_target_fast(state: &DaemonState, target: &str) -> bool {
    let Some(local_gw) = state.find_gateway("local").await else {
        return false;
    };
    match tokio::time::timeout(
        Duration::from_secs(2),
        local_gw.list_servers_with_options(ListServersOptions { no_recurse: true }),
    )
    .await
    {
        Ok(Ok(rows)) => rows.iter().any(|row| row.server.alias == target),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Instant;

    use crate::config::AppConfig;
    use crate::daemon::gateway::{Gateway, GatewayError, GatewayKind};
    use crate::daemon::session::TargetSession;
    use crate::daemon::shell::SessionExecSpec;
    use crate::protocol::ServerListRow;

    struct DelayedListGateway {
        name: String,
        delay: Duration,
        alias: String,
    }

    #[async_trait]
    impl Gateway for DelayedListGateway {
        fn name(&self) -> &str {
            &self.name
        }

        fn kind(&self) -> GatewayKind {
            GatewayKind::Xhod
        }

        fn capabilities(&self) -> Capabilities {
            Capabilities::LIST
        }

        async fn open_exec_session(
            &self,
            _: &str,
            _: &[String],
            _: &str,
            _: bool,
            _: bool,
            _: bool,
        ) -> Result<(Box<dyn TargetSession>, SessionExecSpec), GatewayError> {
            unimplemented!()
        }

        async fn open_session(&self, _: &str) -> Result<Box<dyn TargetSession>, GatewayError> {
            unimplemented!()
        }

        async fn list_servers(&self) -> Result<Vec<ServerListRow>, GatewayError> {
            self.list_servers_with_options(ListServersOptions::default())
                .await
        }

        async fn list_servers_with_options(
            &self,
            _: ListServersOptions,
        ) -> Result<Vec<ServerListRow>, GatewayError> {
            tokio::time::sleep(self.delay).await;
            Ok(vec![ServerListRow {
                source: make_source_tag(&self.name),
                server: ServerEntry {
                    alias: self.alias.clone(),
                    host: "10.0.0.1".to_string(),
                    port: 22,
                    user: "root".to_string(),
                    auth: DirectAuth::None,
                },
            }])
        }
    }

    #[tokio::test]
    async fn process_list_servers_runs_gateways_in_parallel_and_preserves_order() {
        let config_path = PathBuf::from("/tmp/xho-rpc-test/config.toml");
        let gateways: Vec<(String, Arc<dyn Gateway>)> = vec![
            (
                "local".to_string(),
                Arc::new(DelayedListGateway {
                    name: "local".to_string(),
                    delay: Duration::from_millis(180),
                    alias: "srv-local".to_string(),
                }),
            ),
            (
                "gw-a".to_string(),
                Arc::new(DelayedListGateway {
                    name: "gw-a".to_string(),
                    delay: Duration::from_millis(180),
                    alias: "srv-a".to_string(),
                }),
            ),
            (
                "gw-b".to_string(),
                Arc::new(DelayedListGateway {
                    name: "gw-b".to_string(),
                    delay: Duration::from_millis(180),
                    alias: "srv-b".to_string(),
                }),
            ),
        ];

        let state = DaemonState {
            config_path: config_path.clone(),
            config: Arc::new(tokio::sync::RwLock::new(AppConfig::default())),
            gateways: Arc::new(tokio::sync::RwLock::new(gateways)),
            oversight: crate::oversight::Oversight::disabled(),
            shutdown_token: tokio_util::sync::CancellationToken::new(),
            origin: super::super::DaemonOrigin::External,
            cli_start_options: super::super::CliStartOptions::default(),
            token_store: super::super::token_store::TokenStore::new(),
            authorized_keys_lock: Arc::new(tokio::sync::Mutex::new(())),
            reverse_proxy_registry: Arc::new(
                super::super::reverse_proxy::ReverseProxyRegistry::new(),
            ),
            runtime_status: super::super::supervisor::RuntimeStatus::new(config_path),
            local_tcp_token: None,
        };

        let started = Instant::now();
        let (rows, statuses) = process_list_servers(&state, false).await;
        let elapsed = started.elapsed();

        // Serial execution would take >= 540ms; parallel execution finishes near 180ms.
        assert!(
            elapsed < Duration::from_millis(450),
            "expected parallel list_servers (<450ms), took {elapsed:?}"
        );

        let aliases: Vec<&str> = rows.iter().map(|(s, _)| s.alias.as_str()).collect();
        assert_eq!(aliases, vec!["srv-local", "srv-a", "srv-b"]);
        assert_eq!(statuses.len(), 3);
        assert!(has_local_target_fast(&state, "srv-local").await);
        assert!(!has_local_target_fast(&state, "missing").await);
    }
}
