// Pre-operation host-key trust enforcement.
//
// Under `[ssh] host_key_policy = "ask"` (the default), the daemon holding the
// user's terminal confirms an unknown host key with the user BEFORE the
// operation opens the SSH connection, and records it on approval. `accept-new`
// records keys at handshake and `strict` refuses them, so both skip this
// module entirely. Connections without an interactive channel (transparent
// proxy, forwarded tunnels) are refused with the `xho host trust` hint.

use anyhow::{Result, anyhow, bail};
use tokio::sync::mpsc;
use tonic::Status;
use tonic::Streaming;
use uuid::Uuid;

use super::DaemonState;
use super::gateway::{Gateway, Route};
use crate::config::HostKeyPolicy;
use crate::protocol::rpc as proto_rpc;
use crate::protocol::{self, AuthPromptMessage, TrustHostKeyParams, TrustState};

/// How a host-key confirmation reaches the user.
pub(crate) enum TrustPrompt<'a> {
    /// Interactive exec: prompt over the Execute stream and read the reply
    /// from the inbound stream, forwarding stdin bytes while waiting.
    Exec(ExecTrustPrompt<'a>),
    /// Copy: prompt over the Copy stream.
    Copy(CopyTrustPrompt<'a>),
    /// No interactive channel. Unknown keys are refused.
    None,
    /// Scripted answer, for tests.
    #[cfg(test)]
    Scripted(bool),
}

pub(crate) struct ExecTrustPrompt<'a> {
    pub sender: &'a mpsc::Sender<Result<proto_rpc::ExecuteResponse, Status>>,
    pub inbound: &'a mut Streaming<proto_rpc::ExecuteRequest>,
    /// Stdin bytes arriving while the prompt is open are forwarded here.
    pub stdin: Option<&'a mpsc::Sender<Vec<u8>>>,
}

pub(crate) struct CopyTrustPrompt<'a> {
    pub sender: &'a mpsc::Sender<Result<proto_rpc::CopyResponse, Status>>,
    pub inbound: &'a mut Streaming<proto_rpc::CopyRequest>,
}

impl TrustPrompt<'_> {
    fn interactive(&self) -> bool {
        !matches!(self, Self::None)
    }

    /// Send an AuthPrompt (kind `host_key`) and wait for the user's reply.
    /// Non-reply messages are forwarded or ignored so the client's stdin and
    /// window resizes never stall behind an open prompt.
    async fn confirm(&mut self, prompt_id: &str, message: &str) -> Result<bool> {
        #[cfg(test)]
        if let Self::Scripted(answer) = self {
            let _ = (prompt_id, message);
            return Ok(*answer);
        }
        match self {
            Self::Exec(prompt) => {
                prompt
                    .sender
                    .send(Ok(proto_rpc::ExecuteResponse {
                        event: Some(proto_rpc::execute_response::Event::AuthPrompt(
                            proto_rpc::AuthPrompt {
                                prompt_id: prompt_id.to_string(),
                                target_label: String::new(),
                                kind: "host_key".to_string(),
                                secret: false,
                                message: message.to_string(),
                            },
                        )),
                    }))
                    .await
                    .map_err(|_| anyhow!("client receive stream closed"))?;
                loop {
                    let message = prompt.inbound.message().await?.ok_or_else(|| {
                        anyhow!("client disconnected during host-key confirmation")
                    })?;
                    match message.request {
                        Some(proto_rpc::execute_request::Request::AuthInput(input)) => {
                            if input.prompt_id != prompt_id {
                                continue;
                            }
                            return Ok(matches!(
                                input.value.trim().to_ascii_lowercase().as_str(),
                                "y" | "yes"
                            ));
                        }
                        Some(proto_rpc::execute_request::Request::StdinData(data)) => {
                            if let Some(stdin) = prompt.stdin {
                                if !data.data.is_empty() {
                                    // Never block the prompt loop on a bounded channel.
                                    let _ = stdin.try_send(data.data);
                                }
                            }
                        }
                        Some(_) => {}
                        None => bail!("client disconnected during host-key confirmation"),
                    }
                }
            }
            Self::Copy(prompt) => {
                prompt
                    .sender
                    .send(Ok(protocol::copy_auth_prompt_response(AuthPromptMessage {
                        prompt_id: prompt_id.to_string(),
                        target_label: String::new(),
                        kind: "host_key".to_string(),
                        secret: false,
                        message: message.to_string(),
                    })))
                    .await
                    .map_err(|_| anyhow!("copy client stream closed"))?;
                loop {
                    let message = prompt.inbound.message().await?.ok_or_else(|| {
                        anyhow!("client disconnected during host-key confirmation")
                    })?;
                    match message.request {
                        Some(proto_rpc::copy_request::Request::AuthInput(input)) => {
                            if input.prompt_id != prompt_id {
                                continue;
                            }
                            return Ok(matches!(
                                input.value.trim().to_ascii_lowercase().as_str(),
                                "y" | "yes"
                            ));
                        }
                        Some(_) => {}
                        None => bail!("client disconnected during host-key confirmation"),
                    }
                }
            }
            Self::None => bail!("host-key confirmation requires an interactive channel"),
            #[cfg(test)]
            Self::Scripted(_) => unreachable!("scripted answers are handled before the match"),
        }
    }
}

/// Enforce the `ask` policy for `route`: confirm unknown host keys with the
/// user before the operation runs, recording them on approval. Non-`ask`
/// policies are enforced by the SSH handshake itself and skip this check.
pub(crate) async fn ensure_route_trusted(
    state: &DaemonState,
    route: &Route,
    input_target: &str,
    mut prompt: TrustPrompt<'_>,
) -> Result<()> {
    let policy = state.config.read().await.ssh.host_key_policy;
    if policy != HostKeyPolicy::Ask {
        return Ok(());
    }
    let gateway = match state.find_gateway_any(&route.gateway_name).await {
        Some(gateway) => gateway,
        // Handshake enforcement still applies without a gateway entry.
        None => return Ok(()),
    };

    for (trust_target, hint_target) in
        gateway.host_key_trust_targets(&route.end_target, input_target)
    {
        ensure_endpoint_trusted(&gateway, &trust_target, &hint_target, &mut prompt).await?;
    }
    Ok(())
}

/// Confirm (and record) the host key for `trust_target` on `gateway` when it
/// is not trusted yet. Gateways without trust support (localhost, older
/// remotes) are skipped — handshake enforcement still applies to them.
async fn ensure_endpoint_trusted(
    gateway: &std::sync::Arc<dyn Gateway>,
    trust_target: &str,
    hint_target: &str,
    prompt: &mut TrustPrompt<'_>,
) -> Result<()> {
    let hint = format!("xho host trust {hint_target}");
    let outcome = match gateway
        .trust_host_key(trust_target, TrustHostKeyParams::default())
        .await
    {
        Ok(outcome) => outcome,
        Err(e) if e.kind == super::gateway::ErrorKind::Unsupported => return Ok(()),
        Err(e) => return Err(anyhow!("{}", e.user_message())),
    };
    match outcome.state {
        TrustState::Known | TrustState::Added | TrustState::Replaced => Ok(()),
        TrustState::Changed => bail!("{}", changed_message(&outcome, &hint)),
        TrustState::Unknown => {
            let question = format!(
                "The authenticity of host '{}:{}' can't be established.\n{} key fingerprint is {}.",
                outcome.host, outcome.port, outcome.algorithm, outcome.fingerprint
            );
            let prompt_id = Uuid::new_v4().to_string();
            let accepted = if prompt.interactive() {
                prompt.confirm(&prompt_id, &question).await?
            } else {
                false
            };
            if !accepted {
                bail!("{}", untrusted_message(&outcome, &hint));
            }
            // Record with the fingerprint pinned to what the user approved.
            let recorded = gateway
                .trust_host_key(
                    trust_target,
                    TrustHostKeyParams {
                        fingerprint: Some(outcome.fingerprint.clone()),
                        accept_new: true,
                        replace: false,
                    },
                )
                .await
                .map_err(|e| anyhow!("failed to record host key: {e}"))?;
            match recorded.state {
                TrustState::Added | TrustState::Known | TrustState::Replaced => Ok(()),
                TrustState::Changed => bail!("{}", changed_message(&recorded, &hint)),
                TrustState::Unknown => bail!("{}", untrusted_message(&recorded, &hint)),
            }
        }
    }
}

fn untrusted_message(outcome: &protocol::TrustOutcome, hint: &str) -> String {
    format!(
        "[host key] host key for {}:{} is not trusted (offered {} {})\n  trust it with: {}",
        outcome.host, outcome.port, outcome.algorithm, outcome.fingerprint, hint
    )
}

fn changed_message(outcome: &protocol::TrustOutcome, hint: &str) -> String {
    format!(
        "[host key] host key for {}:{} changed: recorded {}, offered {} {}\n  re-trust with: {} --replace",
        outcome.host,
        outcome.port,
        outcome.known_fingerprint,
        outcome.algorithm,
        outcome.fingerprint,
        hint
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::super::gateway::{Capabilities, GatewayError, GatewayKind};
    use crate::config::AppConfig;

    /// A gateway whose trust answers are scripted; records call count and the
    /// last forwarded request so forwarding fidelity is assertable.
    struct StubGateway {
        gateway_name: String,
        kind: GatewayKind,
        outcome: protocol::TrustOutcome,
        calls: AtomicUsize,
        last_request: std::sync::Mutex<Option<TrustHostKeyParams>>,
    }

    impl StubGateway {
        fn new(gateway_name: &str, kind: GatewayKind, state: protocol::TrustState) -> Self {
            Self {
                gateway_name: gateway_name.to_string(),
                kind,
                outcome: protocol::TrustOutcome {
                    state,
                    host: "10.0.0.9".to_string(),
                    port: 22,
                    algorithm: "ssh-ed25519".to_string(),
                    fingerprint: "SHA256:offered".to_string(),
                    known_fingerprint: "SHA256:recorded".to_string(),
                    known_hosts_path: "/tmp/kh".to_string(),
                },
                calls: AtomicUsize::new(0),
                last_request: std::sync::Mutex::new(None),
            }
        }
    }

    #[async_trait]
    impl Gateway for StubGateway {
        fn name(&self) -> &str {
            &self.gateway_name
        }

        fn kind(&self) -> GatewayKind {
            self.kind
        }

        fn capabilities(&self) -> Capabilities {
            Capabilities::EXEC
        }

        fn host_key_trust_targets(
            &self,
            end_target: &str,
            input_target: &str,
        ) -> Vec<(String, String)> {
            match self.kind {
                GatewayKind::Localhost => Vec::new(),
                GatewayKind::Xhod => {
                    let mut out = vec![("_self".to_string(), self.gateway_name.clone())];
                    if end_target != "_self" {
                        out.push((end_target.to_string(), input_target.to_string()));
                    }
                    out
                }
                _ => {
                    if end_target == "_self" {
                        Vec::new()
                    } else {
                        vec![(end_target.to_string(), input_target.to_string())]
                    }
                }
            }
        }

        async fn open_exec_session(
            &self,
            _target: &str,
            _argv: &[String],
            _shell: &str,
            _no_shell: bool,
            _shell_command: bool,
            _allocate_pty: bool,
        ) -> Result<
            (
                Box<dyn super::super::session::TargetSession>,
                crate::daemon::shell::SessionExecSpec,
            ),
            GatewayError,
        > {
            unimplemented!("not needed for trust tests")
        }

        async fn open_session(
            &self,
            _target: &str,
        ) -> Result<Box<dyn super::super::session::TargetSession>, GatewayError> {
            unimplemented!("not needed for trust tests")
        }

        async fn trust_host_key(
            &self,
            _target: &str,
            request: TrustHostKeyParams,
        ) -> Result<protocol::TrustOutcome, GatewayError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let accept_new = request.accept_new;
            let replace = request.replace;
            *self.last_request.lock().unwrap() = Some(request);
            // Mirror a real gateway: recording requests evolve the state.
            let mut outcome = self.outcome.clone();
            if outcome.state == TrustState::Unknown && accept_new {
                outcome.state = TrustState::Added;
            }
            if outcome.state == TrustState::Changed && replace {
                outcome.state = TrustState::Replaced;
            }
            Ok(outcome)
        }
    }

    fn make_state(
        policy: HostKeyPolicy,
        gateways: Vec<(String, std::sync::Arc<dyn Gateway>)>,
    ) -> DaemonState {
        let mut config = AppConfig::default();
        config.ssh.host_key_policy = policy;
        DaemonState {
            config_path: PathBuf::from("/tmp/xho-host-key-test/config.toml"),
            config: Arc::new(tokio::sync::RwLock::new(config)),
            gateways: std::sync::Arc::new(tokio::sync::RwLock::new(gateways)),
            oversight: super::super::Oversight::disabled(),
            shutdown_tx: mpsc::channel(1).0,
            origin: super::super::DaemonOrigin::External,
            cli_start_options: super::super::CliStartOptions::default(),
            token_store: super::super::token_store::TokenStore::new(),
            authorized_keys_lock: Arc::new(tokio::sync::Mutex::new(())),
            reverse_proxy_registry: Arc::new(
                super::super::reverse_proxy::ReverseProxyRegistry::new(),
            ),
        }
    }

    fn route(gateway: &str, end_target: &str) -> Route {
        Route {
            gateway_name: gateway.to_string(),
            end_target: end_target.to_string(),
        }
    }

    #[tokio::test]
    async fn ask_policy_prompts_and_records_on_approval() {
        let stub = Arc::new(StubGateway::new(
            "nas2",
            GatewayKind::Direct,
            TrustState::Unknown,
        ));
        let state = make_state(
            HostKeyPolicy::Ask,
            vec![("nas2".to_string(), stub.clone() as Arc<dyn Gateway>)],
        );

        ensure_route_trusted(
            &state,
            &route("nas2", "nas2"),
            "nas2",
            TrustPrompt::Scripted(true),
        )
        .await
        .expect("approved trust must pass");

        // Query + record.
        assert_eq!(stub.calls.load(Ordering::SeqCst), 2);
        let recorded = stub.last_request.lock().unwrap().clone().unwrap();
        assert_eq!(recorded.fingerprint.as_deref(), Some("SHA256:offered"));
        assert!(recorded.accept_new);
        assert!(!recorded.replace);
    }

    #[tokio::test]
    async fn declined_confirmation_refuses_with_host_key_error() {
        let stub = Arc::new(StubGateway::new(
            "nas2",
            GatewayKind::Direct,
            TrustState::Unknown,
        ));
        let state = make_state(
            HostKeyPolicy::Ask,
            vec![("nas2".to_string(), stub.clone() as Arc<dyn Gateway>)],
        );

        let error = ensure_route_trusted(
            &state,
            &route("nas2", "nas2"),
            "nas2",
            TrustPrompt::Scripted(false),
        )
        .await
        .expect_err("declined trust must fail");
        let message = error.to_string();
        assert!(message.contains("[host key]"), "{message}");
        assert!(message.contains("xho host trust nas2"), "{message}");
        assert_eq!(stub.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn no_interactive_channel_refuses_unknown_key() {
        let stub = Arc::new(StubGateway::new(
            "nas2",
            GatewayKind::Direct,
            TrustState::Unknown,
        ));
        let state = make_state(
            HostKeyPolicy::Ask,
            vec![("nas2".to_string(), stub.clone() as Arc<dyn Gateway>)],
        );

        let error = ensure_route_trusted(&state, &route("nas2", "nas2"), "nas2", TrustPrompt::None)
            .await
            .expect_err("non-interactive unknown key must fail");
        assert!(error.to_string().contains("[host key]"));
    }

    #[tokio::test]
    async fn changed_key_refuses_without_recording() {
        let stub = Arc::new(StubGateway::new(
            "nas2",
            GatewayKind::Direct,
            TrustState::Changed,
        ));
        let state = make_state(
            HostKeyPolicy::Ask,
            vec![("nas2".to_string(), stub.clone() as Arc<dyn Gateway>)],
        );

        let error = ensure_route_trusted(
            &state,
            &route("nas2", "nas2"),
            "nas2",
            TrustPrompt::Scripted(true),
        )
        .await
        .expect_err("changed key must fail even with approval");
        let message = error.to_string();
        assert!(message.contains("[host key]"), "{message}");
        assert!(message.contains("--replace"), "{message}");
        assert!(message.contains("SHA256:recorded"), "{message}");
        assert_eq!(stub.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn known_key_passes_with_a_single_query() {
        let stub = Arc::new(StubGateway::new(
            "nas2",
            GatewayKind::Direct,
            TrustState::Known,
        ));
        let state = make_state(
            HostKeyPolicy::Ask,
            vec![("nas2".to_string(), stub.clone() as Arc<dyn Gateway>)],
        );

        ensure_route_trusted(
            &state,
            &route("nas2", "nas2"),
            "nas2",
            TrustPrompt::Scripted(true),
        )
        .await
        .expect("known key must pass");
        assert_eq!(stub.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn non_ask_policies_skip_the_pre_check() {
        for policy in [HostKeyPolicy::Strict, HostKeyPolicy::AcceptNew] {
            let stub = Arc::new(StubGateway::new(
                "nas2",
                GatewayKind::Direct,
                TrustState::Unknown,
            ));
            let state = make_state(
                policy,
                vec![("nas2".to_string(), stub.clone() as Arc<dyn Gateway>)],
            );
            ensure_route_trusted(
                &state,
                &route("nas2", "nas2"),
                "nas2",
                TrustPrompt::Scripted(false),
            )
            .await
            .expect("non-ask policies are enforced by the handshake");
            assert_eq!(stub.calls.load(Ordering::SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn localhost_gateway_is_not_queried() {
        let stub = Arc::new(StubGateway::new(
            "_self",
            GatewayKind::Localhost,
            TrustState::Unknown,
        ));
        let state = make_state(
            HostKeyPolicy::Ask,
            vec![("_self".to_string(), stub.clone() as Arc<dyn Gateway>)],
        );
        ensure_route_trusted(
            &state,
            &route("_self", "_self"),
            "_self",
            TrustPrompt::Scripted(false),
        )
        .await
        .expect("localhost targets do no outbound SSH");
        assert_eq!(stub.calls.load(Ordering::SeqCst), 0);
    }
}
