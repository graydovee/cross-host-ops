// Pre-operation host-key trust enforcement.
//
// Under `[ssh] host_key_policy = "ask"` (the default), the daemon holding the
// user's terminal confirms an unknown host key with the user BEFORE the
// operation opens the SSH connection, and records it on approval. `accept-new`
// records keys at handshake and `strict` refuses them, so both skip this
// module entirely.
//
// Fast-path optimization: when the target endpoint resolves locally and
// `known_hosts` already holds a recorded entry for `(host, port)`, we skip the
// redundant `fetch_host_key` probe so pooled commands perform zero extra SSH
// handshakes; the real handshake still enforces key match / MITM rejection.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use tokio::sync::mpsc;
use tokio::time::timeout;
use tonic::{Status, Streaming};
use tracing::debug;
use uuid::Uuid;

use super::DaemonState;
use super::gateway::auth::parse_remote_target;
use super::gateway::{Gateway, GatewayKind, Route};
use crate::config::{
    AppConfig, GatewayConfig, HostKeyPolicy, default_known_hosts_path, expand_tilde,
    load_server_config, parse_ssh_config, resolve_server_entry, resolve_ssh_host,
};
use crate::protocol::rpc as proto_rpc;
use crate::protocol::{self, AuthPromptMessage, TrustHostKeyParams, TrustState};

/// Maximum time to wait for an interactive user to answer a host-key prompt.
const HOST_KEY_PROMPT_TIMEOUT: Duration = Duration::from_secs(120);
/// Brief grace window when forwarding buffered stdin during an open prompt.
const STDIN_FORWARD_TIMEOUT: Duration = Duration::from_millis(50);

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

/// Normalized inbound event extracted from either `ExecuteRequest` or `CopyRequest`.
enum PromptInbound {
    AuthInput { prompt_id: String, value: String },
    Stdin(Vec<u8>),
    Other,
    Disconnected,
}

impl TrustPrompt<'_> {
    fn interactive(&self) -> bool {
        !matches!(self, Self::None)
    }

    async fn send_prompt(&self, prompt_id: &str, message: &str) -> Result<()> {
        match self {
            Self::Exec(prompt) => prompt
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
                .map_err(|_| anyhow!("client receive stream closed")),
            Self::Copy(prompt) => prompt
                .sender
                .send(Ok(protocol::copy_auth_prompt_response(AuthPromptMessage {
                    prompt_id: prompt_id.to_string(),
                    target_label: String::new(),
                    kind: "host_key".to_string(),
                    secret: false,
                    message: message.to_string(),
                })))
                .await
                .map_err(|_| anyhow!("copy client stream closed")),
            Self::None => bail!("host-key confirmation requires an interactive channel"),
            #[cfg(test)]
            Self::Scripted(_) => Ok(()),
        }
    }

    async fn recv_inbound(&mut self) -> Result<PromptInbound> {
        match self {
            Self::Exec(prompt) => {
                let Some(message) = prompt.inbound.message().await? else {
                    return Ok(PromptInbound::Disconnected);
                };
                Ok(match message.request {
                    Some(proto_rpc::execute_request::Request::AuthInput(input)) => {
                        PromptInbound::AuthInput {
                            prompt_id: input.prompt_id,
                            value: input.value,
                        }
                    }
                    Some(proto_rpc::execute_request::Request::StdinData(data)) => {
                        PromptInbound::Stdin(data.data)
                    }
                    Some(_) => PromptInbound::Other,
                    None => PromptInbound::Disconnected,
                })
            }
            Self::Copy(prompt) => {
                let Some(message) = prompt.inbound.message().await? else {
                    return Ok(PromptInbound::Disconnected);
                };
                Ok(match message.request {
                    Some(proto_rpc::copy_request::Request::AuthInput(input)) => {
                        PromptInbound::AuthInput {
                            prompt_id: input.prompt_id,
                            value: input.value,
                        }
                    }
                    Some(_) => PromptInbound::Other,
                    None => PromptInbound::Disconnected,
                })
            }
            Self::None => bail!("host-key confirmation requires an interactive channel"),
            #[cfg(test)]
            Self::Scripted(_) => unreachable!("scripted answers are handled before the loop"),
        }
    }

    async fn forward_stdin(&self, data: Vec<u8>) {
        if data.is_empty() {
            return;
        }
        if let Self::Exec(prompt) = self
            && let Some(stdin) = prompt.stdin
        {
            match timeout(STDIN_FORWARD_TIMEOUT, stdin.send(data)).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => {
                    debug!("stdin receiver closed while awaiting host-key confirmation");
                }
                Err(_) => {
                    debug!("stdin channel saturated while awaiting host-key confirmation");
                }
            }
        }
    }

    /// Send an AuthPrompt (kind `host_key`) and wait up to
    /// [`HOST_KEY_PROMPT_TIMEOUT`] for the user's reply. Non-reply messages
    /// are forwarded or ignored so the client's stdin and window resizes never
    /// stall behind an open prompt.
    async fn confirm(&mut self, prompt_id: &str, message: &str) -> Result<bool> {
        #[cfg(test)]
        if let Self::Scripted(answer) = self {
            let _ = (prompt_id, message);
            return Ok(*answer);
        }

        self.send_prompt(prompt_id, message).await?;

        let wait_reply = async {
            loop {
                match self.recv_inbound().await? {
                    PromptInbound::AuthInput {
                        prompt_id: got_id,
                        value,
                    } => {
                        if got_id != prompt_id {
                            continue;
                        }
                        return Ok(matches!(
                            value.trim().to_ascii_lowercase().as_str(),
                            "y" | "yes"
                        ));
                    }
                    PromptInbound::Stdin(data) => {
                        self.forward_stdin(data).await;
                    }
                    PromptInbound::Other => {}
                    PromptInbound::Disconnected => {
                        bail!("client disconnected during host-key confirmation");
                    }
                }
            }
        };

        timeout(HOST_KEY_PROMPT_TIMEOUT, wait_reply)
            .await
            .map_err(|_| {
                anyhow!(
                    "timed out waiting for host-key confirmation after {HOST_KEY_PROMPT_TIMEOUT:?}"
                )
            })?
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
    let config_snapshot = state.config.read().await.clone();
    if config_snapshot.ssh.host_key_policy != HostKeyPolicy::Ask {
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
        if is_locally_recorded_known_host(
            &config_snapshot,
            &route.gateway_name,
            gateway.kind(),
            &trust_target,
        )
        .await
        {
            debug!(
                gateway = %route.gateway_name,
                target = %trust_target,
                "skipping pre-flight fetch_host_key: endpoint already present in known_hosts"
            );
            continue;
        }
        ensure_endpoint_trusted(&gateway, &trust_target, &hint_target, &mut prompt).await?;
    }
    Ok(())
}

/// Check local `known_hosts` off the async runtime to see if `(host, port)`
/// already has a recorded entry. Returns `true` only when the endpoint resolves
/// locally and `known_hosts` already contains at least one key for it (so the
/// real SSH handshake handles key verification / MITM detection with zero
/// redundant pre-flight handshakes).
async fn is_locally_recorded_known_host(
    config: &AppConfig,
    gateway_name: &str,
    gateway_kind: GatewayKind,
    trust_target: &str,
) -> bool {
    let config = config.clone();
    let gateway_name = gateway_name.to_string();
    let trust_target = trust_target.to_string();
    tokio::task::spawn_blocking(move || {
        let Some((host, port, kh_path)) =
            resolve_local_endpoint_for_trust(&config, &gateway_name, gateway_kind, &trust_target)
        else {
            return false;
        };
        has_recorded_known_host(&host, port, &kh_path)
    })
    .await
    .unwrap_or(false)
}

fn expand_known_hosts_path(raw: &str) -> PathBuf {
    if raw.trim().is_empty() {
        return default_known_hosts_path();
    }
    expand_tilde(raw)
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(raw))
}

fn resolve_local_endpoint_for_trust(
    config: &AppConfig,
    gateway_name: &str,
    gateway_kind: GatewayKind,
    trust_target: &str,
) -> Option<(String, u16, PathBuf)> {
    match gateway_kind {
        GatewayKind::Direct => {
            if trust_target == "_self" {
                for gw in &config.gateways {
                    if let GatewayConfig::Direct(d) = gw
                        && d.name == gateway_name
                        && !d.host.is_empty()
                    {
                        return Some((
                            d.host.clone(),
                            d.port,
                            expand_known_hosts_path(&d.known_hosts_path),
                        ));
                    }
                }
                return None;
            }
            if gateway_name != "local" {
                return None;
            }
            let kh = expand_known_hosts_path(&config.ssh.known_hosts_path);
            if let Ok(server_cfg) = load_server_config(Path::new(&config.ssh.server_config_path))
                && let Some(host_cfg) = server_cfg.servers.get(trust_target)
                && let Ok(entry) =
                    resolve_server_entry(trust_target, host_cfg, &server_cfg.defaults, None)
            {
                return Some((entry.host, entry.port, kh));
            }
            if let Ok(ssh_entries) = parse_ssh_config(Path::new(&config.ssh.ssh_config_path))
                && let Some(entry) = resolve_ssh_host(&ssh_entries, trust_target)
                && entry.proxy_command.is_none()
            {
                let host = entry.host_name.unwrap_or_else(|| trust_target.to_string());
                let port = entry.port.unwrap_or(22);
                return Some((host, port, kh));
            }
            None
        }
        GatewayKind::Xhod if trust_target == "_self" => {
            for gw in &config.gateways {
                if let GatewayConfig::Xhod(x) = gw
                    && x.name == gateway_name
                {
                    let parsed = parse_remote_target(&x.address).ok()?;
                    return Some((
                        parsed.host,
                        parsed.port,
                        expand_known_hosts_path(&x.known_hosts_path),
                    ));
                }
            }
            None
        }
        GatewayKind::Jumpserver => {
            for gw in &config.gateways {
                if let GatewayConfig::Jumpserver(j) = gw
                    && j.name == gateway_name
                    && !j.host.is_empty()
                {
                    return Some((
                        j.host.clone(),
                        j.port,
                        expand_known_hosts_path(&j.known_hosts_path),
                    ));
                }
            }
            None
        }
        _ => None,
    }
}

fn has_recorded_known_host(host: &str, port: u16, path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    russh::keys::known_hosts::known_host_keys_path(host, port, path)
        .map(|keys| !keys.is_empty())
        .unwrap_or(false)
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
    use crate::config::{AppConfig, DirectGatewayConfig};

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
                        vec![("_self".to_string(), self.gateway_name.clone())]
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

    fn make_state_with_config(
        config: AppConfig,
        gateways: Vec<(String, std::sync::Arc<dyn Gateway>)>,
    ) -> DaemonState {
        let config_path = PathBuf::from("/tmp/xho-host-key-test/config.toml");
        DaemonState {
            config_path: config_path.clone(),
            config: Arc::new(tokio::sync::RwLock::new(config)),
            gateways: std::sync::Arc::new(tokio::sync::RwLock::new(gateways)),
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
        }
    }

    fn make_state(
        policy: HostKeyPolicy,
        gateways: Vec<(String, std::sync::Arc<dyn Gateway>)>,
    ) -> DaemonState {
        let mut config = AppConfig::default();
        config.ssh.host_key_policy = policy;
        make_state_with_config(config, gateways)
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
    async fn locally_known_host_skips_preflight_fetch_host_key_handshake() {
        let dir = tempfile::tempdir().unwrap();
        let kh_path = dir.path().join("known_hosts");
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let key = russh::keys::ssh_key::PrivateKey::random(
            &mut rng,
            russh::keys::ssh_key::Algorithm::Ed25519,
        )
        .unwrap()
        .public_key()
        .clone();
        super::super::gateway::auth::trust_known_host("10.0.0.9", 22, &key, &kh_path).unwrap();

        let stub = Arc::new(StubGateway::new(
            "nas2",
            GatewayKind::Direct,
            TrustState::Known,
        ));
        let mut config = AppConfig::default();
        config.ssh.host_key_policy = HostKeyPolicy::Ask;
        config
            .gateways
            .push(GatewayConfig::Direct(DirectGatewayConfig {
                name: "nas2".to_string(),
                host: "10.0.0.9".to_string(),
                port: 22,
                user: "alice".to_string(),
                identity_file: String::new(),
                password: None,
                known_hosts_path: kh_path.display().to_string(),
            }));
        let state = make_state_with_config(
            config,
            vec![("nas2".to_string(), stub.clone() as Arc<dyn Gateway>)],
        );

        ensure_route_trusted(
            &state,
            &route("nas2", "_self"),
            "nas2",
            TrustPrompt::Scripted(false),
        )
        .await
        .expect("already-recorded known_hosts entry must pass without probing");
        assert_eq!(
            stub.calls.load(Ordering::SeqCst),
            0,
            "expected zero extra fetch_host_key calls for locally known host"
        );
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
