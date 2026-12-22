//! Tonic `XhoRpc` gRPC service facade delegating to per-domain handlers,
//! plus in-process test support.

use anyhow::bail;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};
use tracing::{error, info};

use crate::oversight::extract_caller;
use crate::protocol::{self, ExecRequest, rpc as proto_rpc};

use super::admin_handler;
use super::copy_handler::process_copy;
use super::exec_handler::process_execute;
use super::rpc_auth;
use super::session_handler::{classify_session_error, process_open_session, send_session_msg};
use super::state::DaemonState;

#[derive(Clone)]
pub(crate) struct XhoRpcService {
    pub(crate) state: DaemonState,
}

impl XhoRpcService {
    fn authorize<T>(&self, request: &Request<T>, class: rpc_auth::RpcClass) -> Result<(), Status> {
        rpc_auth::authorize(request, class, self.state.expected_local_tcp_token())
    }
}

#[tonic::async_trait]
impl proto_rpc::xho_rpc_server::XhoRpc for XhoRpcService {
    type ExecuteStream = ReceiverStream<Result<proto_rpc::ExecuteResponse, Status>>;
    type CopyStream = ReceiverStream<Result<proto_rpc::CopyResponse, Status>>;
    type OpenSessionStream = ReceiverStream<Result<proto_rpc::SessionResponse, Status>>;

    async fn execute(
        &self,
        request: Request<Streaming<proto_rpc::ExecuteRequest>>,
    ) -> Result<Response<Self::ExecuteStream>, Status> {
        self.authorize(&request, rpc_auth::RpcClass::Business)?;
        info!("accepted execute stream");
        let caller = extract_caller(&request);
        let mut inbound = request.into_inner();
        let state = self.state.clone();
        let (sender, receiver) = mpsc::channel(64);

        tokio::spawn(async move {
            let result = async {
                let Some(first) = inbound.message().await? else {
                    bail!("client disconnected before start request");
                };
                let Some(proto_rpc::execute_request::Request::Start(start)) = first.request else {
                    bail!("first execute stream message must be start");
                };
                let exec = ExecRequest {
                    target: start.target,
                    argv: start.argv,
                    tty: start.tty,
                    tty_intent: proto_rpc::FlagIntent::try_from(start.tty_intent)
                        .unwrap_or(proto_rpc::FlagIntent::Default)
                        .into(),
                    stdin: start.stdin,
                    stdin_intent: proto_rpc::FlagIntent::try_from(start.stdin_intent)
                        .unwrap_or(proto_rpc::FlagIntent::Default)
                        .into(),
                    timeout_ms: start.timeout_ms,
                    interactive: start.interactive,
                    term_cols: start.term_cols,
                    term_rows: start.term_rows,
                    shell: start.shell,
                    no_shell: start.no_shell,
                    shell_command: start.shell_command,
                };
                process_execute(exec, &state, inbound, &sender, caller).await
            }
            .await;

            if let Err(error) = result {
                error!(error = %format!("{error:#}"), "execute stream failed");
                let _ = sender
                    .send(Ok(protocol::error_response(error.to_string())))
                    .await;
            }
        });

        Ok(Response::new(ReceiverStream::new(receiver)))
    }

    async fn copy(
        &self,
        request: Request<Streaming<proto_rpc::CopyRequest>>,
    ) -> Result<Response<Self::CopyStream>, Status> {
        self.authorize(&request, rpc_auth::RpcClass::Business)?;
        let caller = extract_caller(&request);
        let inbound = request.into_inner();
        let state = self.state.clone();
        let (sender, receiver) = mpsc::channel(16);

        tokio::spawn(async move {
            if let Err(error) = process_copy(&state, inbound, &sender, caller).await {
                error!(error = %format!("{error:#}"), "copy stream failed");
                let _ = sender
                    .send(Ok(protocol::copy_error_response(error.to_string())))
                    .await;
            }
        });

        Ok(Response::new(ReceiverStream::new(receiver)))
    }

    async fn status(
        &self,
        request: Request<proto_rpc::StatusRequest>,
    ) -> Result<Response<proto_rpc::StatusResponse>, Status> {
        self.authorize(&request, rpc_auth::RpcClass::Admin)?;
        admin_handler::handle_status(&self.state).await
    }

    async fn list_servers(
        &self,
        request: Request<proto_rpc::ServerListRequest>,
    ) -> Result<Response<proto_rpc::ServerListResponse>, Status> {
        self.authorize(&request, rpc_auth::RpcClass::Business)?;
        let refresh = request.get_ref().refresh;
        let no_recurse = request.metadata().get("xho-no-recurse").is_some();
        admin_handler::handle_list_servers(&self.state, refresh, no_recurse).await
    }

    async fn open_session(
        &self,
        request: Request<Streaming<proto_rpc::SessionRequest>>,
    ) -> Result<Response<Self::OpenSessionStream>, Status> {
        self.authorize(&request, rpc_auth::RpcClass::Business)?;
        let caller = extract_caller(&request);
        let inbound = request.into_inner();
        let state = self.state.clone();
        let (sender, receiver) = mpsc::channel(64);

        tokio::spawn(async move {
            if let Err(error) = process_open_session(&state, inbound, &sender, caller).await {
                error!(error = %format!("{error:#}"), "open_session stream failed");
                let kind = classify_session_error(&error);
                let _ = send_session_msg(
                    &sender,
                    proto_rpc::session_response::Msg::Error(proto_rpc::SessionError {
                        message: error.to_string(),
                        kind: kind as i32,
                    }),
                )
                .await;
            }
        });

        Ok(Response::new(ReceiverStream::new(receiver)))
    }

    async fn shutdown(
        &self,
        request: Request<proto_rpc::ShutdownRequest>,
    ) -> Result<Response<proto_rpc::InfoResponse>, Status> {
        self.authorize(&request, rpc_auth::RpcClass::Admin)?;
        admin_handler::handle_shutdown(&self.state).await
    }

    async fn update_config(
        &self,
        request: Request<proto_rpc::UpdateConfigRequest>,
    ) -> Result<Response<proto_rpc::UpdateConfigResponse>, Status> {
        self.authorize(&request, rpc_auth::RpcClass::Admin)?;
        admin_handler::handle_update_config(&self.state, request.into_inner()).await
    }

    async fn list_gateways(
        &self,
        request: Request<proto_rpc::ListGatewaysRequest>,
    ) -> Result<Response<proto_rpc::ListGatewaysResponse>, Status> {
        self.authorize(&request, rpc_auth::RpcClass::Admin)?;
        admin_handler::handle_list_gateways(&self.state).await
    }

    async fn token_gen(
        &self,
        request: Request<proto_rpc::TokenGenRequest>,
    ) -> Result<Response<proto_rpc::TokenGenResponse>, Status> {
        self.authorize(&request, rpc_auth::RpcClass::Admin)?;
        admin_handler::handle_token_gen(&self.state, request.into_inner()).await
    }

    async fn token_list(
        &self,
        request: Request<proto_rpc::TokenListRequest>,
    ) -> Result<Response<proto_rpc::TokenListResponse>, Status> {
        self.authorize(&request, rpc_auth::RpcClass::Admin)?;
        admin_handler::handle_token_list(&self.state).await
    }

    async fn token_invalidate(
        &self,
        request: Request<proto_rpc::TokenInvalidateRequest>,
    ) -> Result<Response<proto_rpc::TokenInvalidateResponse>, Status> {
        self.authorize(&request, rpc_auth::RpcClass::Admin)?;
        admin_handler::handle_token_invalidate(&self.state, request.into_inner()).await
    }

    async fn bootstrap_authorize(
        &self,
        request: Request<proto_rpc::BootstrapAuthorizeRequest>,
    ) -> Result<Response<proto_rpc::BootstrapAuthorizeResponse>, Status> {
        self.authorize(&request, rpc_auth::RpcClass::Bootstrap)?;
        admin_handler::handle_bootstrap_authorize(&self.state, request.into_inner()).await
    }

    async fn trust_host_key(
        &self,
        request: Request<proto_rpc::TrustHostKeyRequest>,
    ) -> Result<Response<proto_rpc::TrustHostKeyResponse>, Status> {
        self.authorize(&request, rpc_auth::RpcClass::Business)?;
        let caller_scope = rpc_auth::caller_scope(&request);
        admin_handler::handle_trust_host_key(&self.state, caller_scope, request.into_inner()).await
    }
}

// ---------------------------------------------------------------------------
// Test support
// ---------------------------------------------------------------------------

/// Test support: exposes the ability to create an `XhoRpcServer` service
/// backed by a given `AppConfig` and config path, suitable for serving over
/// an in-process transport (e.g. `tokio::io::duplex`).
pub mod test_support {
    use std::path::PathBuf;
    use std::sync::Arc;

    use tokio::sync::RwLock;
    use tokio_util::sync::CancellationToken;

    use super::*;
    use crate::config::AppConfig;
    use crate::daemon::gateway;
    use crate::daemon::gateway::auth::AuthPrompter;
    use crate::daemon::reverse_proxy;
    use crate::daemon::state::{CliStartOptions, DaemonOrigin};
    use crate::daemon::supervisor::RuntimeStatus;
    use crate::daemon::token_store;
    use crate::oversight::Oversight;

    /// Creates a tonic `XhoRpcServer` service instance backed by the given
    /// config. The returned service can be added to a `tonic::transport::Server`
    /// and served over any async I/O transport.
    pub fn make_test_rpc_service(
        config: AppConfig,
        config_path: PathBuf,
    ) -> proto_rpc::xho_rpc_server::XhoRpcServer<impl proto_rpc::xho_rpc_server::XhoRpc> {
        let config_clone = config.clone();
        let config = Arc::new(RwLock::new(config_clone.clone()));

        let auth_prompter: Arc<AuthPrompter> =
            Arc::new(|_req| Box::pin(async { Ok(String::new()) }));
        let mut gateways = gateway::build_gateways(
            config.clone(),
            &config_clone.ssh.server_config_path,
            &config_clone.gateways,
            auth_prompter,
        );
        gateways.push((
            gateway::localhost::SELF_GATEWAY_NAME.to_string(),
            Arc::new(gateway::localhost::LocalhostGateway::new(
                config_clone.reverse_proxy.shell.clone(),
                config_clone.reverse_proxy.user.clone(),
                config_clone.server.proxy.sftp_server_path.clone(),
                None,
            )),
        ));

        let state = DaemonState {
            config_path: config_path.clone(),
            config,
            gateways: Arc::new(RwLock::new(gateways)),
            oversight: Oversight::disabled(),
            shutdown_token: CancellationToken::new(),
            origin: DaemonOrigin::External,
            cli_start_options: CliStartOptions::default(),
            token_store: token_store::TokenStore::new(),
            authorized_keys_lock: Arc::new(tokio::sync::Mutex::new(())),
            reverse_proxy_registry: Arc::new(reverse_proxy::ReverseProxyRegistry::new()),
            runtime_status: RuntimeStatus::new(config_path),
            local_tcp_token: None,
        };
        proto_rpc::xho_rpc_server::XhoRpcServer::new(XhoRpcService { state })
    }
}

#[cfg(test)]
mod list_servers_loop_tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    use anyhow::anyhow;
    use hyper_util::rt::TokioIo;
    use tokio::sync::{RwLock, mpsc};
    use tokio_stream::wrappers::ReceiverStream;
    use tokio_util::sync::CancellationToken;
    use tonic::transport::{Channel, Endpoint, Server, Uri};
    use tower::service_fn;

    use super::*;
    use crate::config::{AppConfig, DirectGatewayConfig, GatewayConfig, XhodGatewayConfig};
    use crate::daemon::gateway::auth::AuthPrompter;
    use crate::daemon::gateway::direct::DirectGateway;
    use crate::daemon::gateway::localhost::{LocalhostGateway, SELF_GATEWAY_NAME};
    use crate::daemon::gateway::xhod::XhodGateway;
    use crate::daemon::gateway::{self, Gateway};
    use crate::daemon::reverse_proxy::{
        ReverseProxyGateway, ReverseProxyNodeInfo, ReverseProxyRegistry,
    };
    use crate::daemon::session;
    use crate::daemon::shell;
    use crate::daemon::state::{CliStartOptions, DaemonOrigin};
    use crate::daemon::supervisor::RuntimeStatus;
    use crate::daemon::token_store;
    use crate::oversight::Oversight;
    use crate::protocol::rpc::xho_rpc_client::XhoRpcClient;

    async fn spawn_in_process_daemon(
        state: DaemonState,
    ) -> mpsc::Sender<Result<tokio::io::DuplexStream, std::io::Error>> {
        let (tx, rx) = mpsc::channel(16);
        let service = proto_rpc::xho_rpc_server::XhoRpcServer::new(XhoRpcService { state });
        tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(service)
                .serve_with_incoming(ReceiverStream::new(rx))
                .await;
        });
        tx
    }

    async fn connect_in_process_client(
        server_tx: &mpsc::Sender<Result<tokio::io::DuplexStream, std::io::Error>>,
    ) -> XhoRpcClient<Channel> {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        server_tx
            .send(Ok(server_io))
            .await
            .expect("test gRPC server task exited");

        let cell = Arc::new(tokio::sync::Mutex::new(Some(TokioIo::new(client_io))));
        let channel = Endpoint::from_static("http://[::]:50051")
            .connect_with_connector(service_fn(move |_: Uri| {
                let cell = cell.clone();
                async move {
                    cell.lock().await.take().ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::NotConnected,
                            "test duplex stream already consumed",
                        )
                    })
                }
            }))
            .await
            .expect("failed to connect in-process gRPC client");
        XhoRpcClient::new(channel)
    }

    fn make_daemon_state(
        server_toml_path: &Path,
        extra_gateways: Vec<(String, Arc<dyn Gateway>)>,
        config_gateways: Vec<GatewayConfig>,
        reverse_proxy_registry: Arc<ReverseProxyRegistry>,
    ) -> DaemonState {
        let mut config = AppConfig::default();
        config.ssh.server_config_path = server_toml_path.display().to_string();
        config.server.local.enable = false;
        config.server.remote.enable = false;
        config.review.exec.enable = false;
        config.gateways = config_gateways;

        let config_arc = Arc::new(RwLock::new(config));
        let auth_prompter: Arc<AuthPrompter> =
            Arc::new(|_| Box::pin(async { Err(anyhow!("unexpected auth prompt")) }));

        let mut gateways: Vec<(String, Arc<dyn Gateway>)> = vec![
            (
                "local".to_string(),
                Arc::new(DirectGateway::new(
                    "local".to_string(),
                    config_arc.clone(),
                    server_toml_path.display().to_string(),
                    auth_prompter,
                    4,
                    Duration::from_secs(60),
                )),
            ),
            (
                SELF_GATEWAY_NAME.to_string(),
                Arc::new(LocalhostGateway::new(None, None, None, None)),
            ),
        ];
        gateways.extend(extra_gateways);

        let config_path = server_toml_path.with_file_name("config.toml");
        DaemonState {
            config_path: config_path.clone(),
            config: config_arc,
            gateways: Arc::new(RwLock::new(gateways)),
            oversight: Oversight::disabled(),
            shutdown_token: CancellationToken::new(),
            origin: DaemonOrigin::External,
            cli_start_options: CliStartOptions::default(),
            token_store: token_store::TokenStore::new(),
            authorized_keys_lock: Arc::new(tokio::sync::Mutex::new(())),
            reverse_proxy_registry,
            runtime_status: RuntimeStatus::new(config_path),
            local_tcp_token: None,
        }
    }

    #[tokio::test]
    async fn bidirectional_xhod_and_reverse_proxy_list_servers_does_not_loop() {
        let tmp = tempfile::tempdir().expect("create tempdir");
        let hub_servers = tmp.path().join("hub_server.toml");
        let edge_servers = tmp.path().join("edge_server.toml");
        std::fs::write(
            &hub_servers,
            "[defaults]\nidentity_file = \"/dev/null\"\n\n[servers.hub-srv]\nhost = \"10.0.0.1\"\nport = 22\nuser = \"root\"\n",
        )
        .unwrap();
        std::fs::write(
            &edge_servers,
            "[defaults]\nidentity_file = \"/dev/null\"\n\n[servers.edge-srv]\nhost = \"10.0.0.2\"\nport = 22\nuser = \"dev\"\n",
        )
        .unwrap();

        let hub_rp_registry = Arc::new(ReverseProxyRegistry::new());
        let hub_state = make_daemon_state(
            &hub_servers,
            Vec::new(),
            Vec::new(),
            hub_rp_registry.clone(),
        );
        let hub_tx = spawn_in_process_daemon(hub_state).await;

        let edge_to_hub_client = connect_in_process_client(&hub_tx).await;
        let xhod_gw = Arc::new(
            XhodGateway::new_with_test_client("ali-xhod".to_string(), edge_to_hub_client).await,
        );
        let edge_state = make_daemon_state(
            &edge_servers,
            vec![("ali-xhod".to_string(), xhod_gw.clone())],
            Vec::new(),
            Arc::new(ReverseProxyRegistry::new()),
        );
        let edge_tx = spawn_in_process_daemon(edge_state).await;

        let hub_to_edge_client = connect_in_process_client(&edge_tx).await;
        let rp_gw: Arc<dyn Gateway> = Arc::new(ReverseProxyGateway::new(
            "mbp1".to_string(),
            hub_to_edge_client,
            hub_rp_registry.clone(),
        ));
        hub_rp_registry
            .register(
                "mbp1",
                rp_gw,
                ReverseProxyNodeInfo {
                    name: "mbp1".to_string(),
                    peer_addr: None,
                    fingerprint: "SHA256:test".to_string(),
                    connected_at: SystemTime::now(),
                    hostname: "mbp1.local".to_string(),
                    user: "dev".to_string(),
                },
            )
            .await
            .unwrap();

        let mut edge_cli = connect_in_process_client(&edge_tx).await;
        let mut hub_cli = connect_in_process_client(&hub_tx).await;

        let edge_resp = tokio::time::timeout(
            Duration::from_secs(2),
            edge_cli.list_servers(proto_rpc::ServerListRequest { refresh: false }),
        )
        .await
        .expect("edge list_servers must not time out in a recursion loop")
        .expect("edge list_servers RPC failed")
        .into_inner();
        let edge_merged = edge_resp.merged.expect("merged list missing");
        assert!(
            edge_merged.source_status.iter().all(|s| s.status == "ok"),
            "unexpected non-ok source_status on edge: {:?}",
            edge_merged.source_status
        );
        let edge_pairs: Vec<(String, String)> = edge_merged
            .rows
            .iter()
            .filter_map(|r| Some((r.source.clone(), r.server.as_ref()?.alias.clone())))
            .collect();
        assert!(edge_pairs.contains(&("local".to_string(), "edge-srv".to_string())));
        assert!(edge_pairs.contains(&("ali-xhod".to_string(), "hub-srv".to_string())));
        assert!(edge_pairs.contains(&("ali-xhod".to_string(), "mbp1".to_string())));
        assert!(edge_pairs.contains(&("ali-xhod:mbp1".to_string(), "edge-srv".to_string())));

        let hub_resp = tokio::time::timeout(
            Duration::from_secs(2),
            hub_cli.list_servers(proto_rpc::ServerListRequest { refresh: false }),
        )
        .await
        .expect("hub list_servers must not time out in a recursion loop")
        .expect("hub list_servers RPC failed")
        .into_inner();
        let hub_merged = hub_resp.merged.expect("merged list missing");
        assert!(hub_merged.source_status.iter().all(|s| s.status == "ok"));
        let hub_pairs: Vec<(String, String)> = hub_merged
            .rows
            .iter()
            .filter_map(|r| Some((r.source.clone(), r.server.as_ref()?.alias.clone())))
            .collect();
        assert!(hub_pairs.contains(&("local".to_string(), "hub-srv".to_string())));
        assert!(hub_pairs.contains(&("mbp1".to_string(), "edge-srv".to_string())));
        assert!(!hub_pairs.iter().any(|(src, _)| src.contains("ali-xhod")));

        let mut hc_req = tonic::Request::new(proto_rpc::ServerListRequest { refresh: false });
        hc_req
            .metadata_mut()
            .insert("xho-no-recurse", "true".parse().unwrap());
        let hc_resp = tokio::time::timeout(Duration::from_secs(2), edge_cli.list_servers(hc_req))
            .await
            .expect("health-check list_servers timed out")
            .expect("health-check list_servers RPC failed")
            .into_inner();
        let hc_merged = hc_resp.merged.expect("merged list missing");
        assert!(hc_merged.source_status.iter().all(|s| s.status == "ok"));
        assert!(
            !hc_merged
                .rows
                .iter()
                .any(|r| r.source.starts_with("ali-xhod"))
        );

        let pool = xhod_gw.pool_status().await;
        assert_eq!(pool.len(), 1);
        assert_eq!(pool[0].active, 0);
    }

    struct TrustStubGateway {
        gateway_name: String,
        kind: gateway::GatewayKind,
        state: std::sync::Mutex<protocol::TrustState>,
        last_request: std::sync::Mutex<Option<protocol::TrustHostKeyParams>>,
    }

    impl TrustStubGateway {
        fn new(gateway_name: &str, state: protocol::TrustState) -> Self {
            Self {
                gateway_name: gateway_name.to_string(),
                kind: gateway::GatewayKind::Direct,
                state: std::sync::Mutex::new(state),
                last_request: std::sync::Mutex::new(None),
            }
        }
    }

    #[async_trait::async_trait]
    impl Gateway for TrustStubGateway {
        fn name(&self) -> &str {
            &self.gateway_name
        }

        fn kind(&self) -> gateway::GatewayKind {
            self.kind
        }

        fn capabilities(&self) -> gateway::Capabilities {
            gateway::Capabilities::EXEC
        }

        async fn open_exec_session(
            &self,
            _target: &str,
            _argv: &[String],
            _shell: &str,
            _no_shell: bool,
            _shell_command: bool,
            _allocate_pty: bool,
        ) -> Result<(Box<dyn session::TargetSession>, shell::SessionExecSpec), gateway::GatewayError>
        {
            unimplemented!("not needed for trust forwarding tests")
        }

        async fn open_session(
            &self,
            _target: &str,
        ) -> Result<Box<dyn session::TargetSession>, gateway::GatewayError> {
            unimplemented!("not needed for trust forwarding tests")
        }

        async fn trust_host_key(
            &self,
            _target: &str,
            request: protocol::TrustHostKeyParams,
        ) -> Result<protocol::TrustOutcome, gateway::GatewayError> {
            let accept_new = request.accept_new;
            let replace = request.replace;
            *self.last_request.lock().unwrap() = Some(request);
            let mut state = *self.state.lock().unwrap();
            if state == protocol::TrustState::Unknown && accept_new {
                state = protocol::TrustState::Added;
            }
            if state == protocol::TrustState::Changed && replace {
                state = protocol::TrustState::Replaced;
            }
            *self.state.lock().unwrap() = state;
            Ok(protocol::TrustOutcome {
                state,
                host: "10.0.0.9".to_string(),
                port: 22,
                algorithm: "ssh-ed25519".to_string(),
                fingerprint: "SHA256:offered".to_string(),
                known_fingerprint: "SHA256:recorded".to_string(),
                known_hosts_path: "/tmp/kh".to_string(),
            })
        }
    }

    #[tokio::test]
    async fn trust_host_key_forwards_across_xhod_gateway() {
        let tmp = tempfile::tempdir().expect("create tempdir");
        let hub_servers = tmp.path().join("hub_server.toml");
        std::fs::write(&hub_servers, "").unwrap();

        let hub_stub = Arc::new(TrustStubGateway::new("srv", protocol::TrustState::Unknown));
        let hub_config_gateways = vec![GatewayConfig::Direct(DirectGatewayConfig {
            name: "srv".to_string(),
            host: "10.0.0.9".to_string(),
            port: 22,
            user: "root".to_string(),
            identity_file: String::new(),
            password: None,
            known_hosts_path: String::new(),
        })];
        let hub_state = make_daemon_state(
            &hub_servers,
            vec![("srv".to_string(), hub_stub.clone() as Arc<dyn Gateway>)],
            hub_config_gateways,
            Arc::new(ReverseProxyRegistry::new()),
        );
        let hub_tx = spawn_in_process_daemon(hub_state).await;

        let edge_to_hub = connect_in_process_client(&hub_tx).await;
        let xhod_gw =
            Arc::new(XhodGateway::new_with_test_client("ali-xhod".to_string(), edge_to_hub).await);
        let edge_servers = tmp.path().join("edge_server.toml");
        std::fs::write(&edge_servers, "").unwrap();
        let edge_config_gateways = vec![GatewayConfig::Xhod(XhodGatewayConfig {
            name: "ali-xhod".to_string(),
            address: "xho@127.0.0.1:0".to_string(),
            identity_file: String::new(),
            known_hosts_path: String::new(),
        })];
        let edge_state = make_daemon_state(
            &edge_servers,
            vec![("ali-xhod".to_string(), xhod_gw)],
            edge_config_gateways,
            Arc::new(ReverseProxyRegistry::new()),
        );
        let edge_tx = spawn_in_process_daemon(edge_state).await;
        let mut edge_cli = connect_in_process_client(&edge_tx).await;

        let query = edge_cli
            .trust_host_key(proto_rpc::TrustHostKeyRequest {
                target: "ali-xhod:srv".to_string(),
                fingerprint: String::new(),
                accept_new: false,
                replace: false,
            })
            .await
            .expect("trust query must succeed")
            .into_inner();
        assert_eq!(query.state, proto_rpc::TrustState::Unknown as i32);
        assert_eq!(query.host, "10.0.0.9");
        assert_eq!(query.port, 22);
        assert_eq!(query.fingerprint, "SHA256:offered");

        let recorded = edge_cli
            .trust_host_key(proto_rpc::TrustHostKeyRequest {
                target: "ali-xhod:srv".to_string(),
                fingerprint: "SHA256:offered".to_string(),
                accept_new: true,
                replace: false,
            })
            .await
            .expect("trust record must succeed")
            .into_inner();
        assert_eq!(recorded.state, proto_rpc::TrustState::Added as i32);
        let forwarded = hub_stub.last_request.lock().unwrap().clone().unwrap();
        assert_eq!(forwarded.fingerprint.as_deref(), Some("SHA256:offered"));
        assert!(forwarded.accept_new);
        assert!(!forwarded.replace);
    }

    #[tokio::test]
    async fn trust_host_key_forwards_across_reverse_proxy() {
        let tmp = tempfile::tempdir().expect("create tempdir");
        let edge_servers = tmp.path().join("edge_server.toml");
        std::fs::write(&edge_servers, "").unwrap();

        let edge_stub = Arc::new(TrustStubGateway::new("srv", protocol::TrustState::Unknown));
        let edge_config_gateways = vec![GatewayConfig::Direct(DirectGatewayConfig {
            name: "srv".to_string(),
            host: "10.0.0.9".to_string(),
            port: 22,
            user: "root".to_string(),
            identity_file: String::new(),
            password: None,
            known_hosts_path: String::new(),
        })];
        let edge_state = make_daemon_state(
            &edge_servers,
            vec![("srv".to_string(), edge_stub.clone() as Arc<dyn Gateway>)],
            edge_config_gateways,
            Arc::new(ReverseProxyRegistry::new()),
        );
        let edge_tx = spawn_in_process_daemon(edge_state).await;

        let hub_rp_registry = Arc::new(ReverseProxyRegistry::new());
        let hub_servers = tmp.path().join("hub_server.toml");
        std::fs::write(&hub_servers, "").unwrap();
        let hub_state = make_daemon_state(
            &hub_servers,
            Vec::new(),
            Vec::new(),
            hub_rp_registry.clone(),
        );
        let hub_tx = spawn_in_process_daemon(hub_state).await;

        let hub_to_edge = connect_in_process_client(&edge_tx).await;
        let rp_gw: Arc<dyn Gateway> = Arc::new(ReverseProxyGateway::new(
            "mbp1".to_string(),
            hub_to_edge,
            hub_rp_registry.clone(),
        ));
        hub_rp_registry
            .register(
                "mbp1",
                rp_gw,
                ReverseProxyNodeInfo {
                    name: "mbp1".to_string(),
                    peer_addr: None,
                    fingerprint: "SHA256:test".to_string(),
                    connected_at: SystemTime::now(),
                    hostname: "mbp1.local".to_string(),
                    user: "dev".to_string(),
                },
            )
            .await
            .unwrap();

        let mut hub_cli = connect_in_process_client(&hub_tx).await;
        let response = hub_cli
            .trust_host_key(proto_rpc::TrustHostKeyRequest {
                target: "mbp1:srv".to_string(),
                fingerprint: String::new(),
                accept_new: true,
                replace: false,
            })
            .await
            .expect("trust via reverse proxy must succeed")
            .into_inner();
        assert_eq!(response.state, proto_rpc::TrustState::Added as i32);
        assert_eq!(response.host, "10.0.0.9");
        let forwarded = edge_stub.last_request.lock().unwrap().clone().unwrap();
        assert!(forwarded.accept_new);
    }
}
