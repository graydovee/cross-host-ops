use anyhow::{Result, anyhow};
use uuid::Uuid;

use crate::config::{ReviewAction, RiskLevel, ServerEntry};
use crate::types::{CopyDirection, CopyFrame, CopySpec, FlagIntent, ServerListSource};

pub mod rpc {
    tonic::include_proto!("xho.rpc");
}

#[derive(Clone, Debug)]
pub struct ExecRequest {
    pub target: String,
    pub argv: Vec<String>,
    pub tty: bool,
    pub tty_intent: FlagIntent,
    pub stdin: bool,
    pub stdin_intent: FlagIntent,
    pub timeout_ms: u64,
    pub interactive: bool,
    pub term_cols: u32,
    pub term_rows: u32,
    pub shell: String,
    pub no_shell: bool,
    pub shell_command: bool,
}

impl From<FlagIntent> for rpc::FlagIntent {
    fn from(value: FlagIntent) -> Self {
        match value {
            FlagIntent::Default => rpc::FlagIntent::Default,
            FlagIntent::Enable => rpc::FlagIntent::Enable,
            FlagIntent::Disable => rpc::FlagIntent::Disable,
        }
    }
}

impl From<rpc::FlagIntent> for FlagIntent {
    fn from(value: rpc::FlagIntent) -> Self {
        match value {
            rpc::FlagIntent::Enable => FlagIntent::Enable,
            rpc::FlagIntent::Disable => FlagIntent::Disable,
            rpc::FlagIntent::Default => FlagIntent::Default,
        }
    }
}

#[derive(Clone, Debug)]
pub struct AuthPromptMessage {
    pub prompt_id: String,
    pub target_label: String,
    pub kind: String,
    pub secret: bool,
    pub message: String,
}

// ---------------------------------------------------------------------------
// Host-key trust
// ---------------------------------------------------------------------------

/// Result of a host-key trust decision (see `xho host trust` and the
/// `TrustHostKey` RPC).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustState {
    /// The recorded key matches; nothing was written.
    Known,
    /// No recorded key and nothing was written (query without accept).
    Unknown,
    /// The key was recorded (first trust).
    Added,
    /// A changed key was replaced (replace requested).
    Replaced,
    /// The recorded key differs and nothing was written (no replace requested).
    Changed,
}

impl TrustState {
    pub fn from_rpc(state: rpc::TrustState) -> Self {
        match state {
            rpc::TrustState::Known => Self::Known,
            rpc::TrustState::Unknown => Self::Unknown,
            rpc::TrustState::Added => Self::Added,
            rpc::TrustState::Replaced => Self::Replaced,
            rpc::TrustState::Changed => Self::Changed,
            _ => Self::Unknown,
        }
    }

    pub fn to_rpc(self) -> rpc::TrustState {
        match self {
            Self::Known => rpc::TrustState::Known,
            Self::Unknown => rpc::TrustState::Unknown,
            Self::Added => rpc::TrustState::Added,
            Self::Replaced => rpc::TrustState::Replaced,
            Self::Changed => rpc::TrustState::Changed,
        }
    }
}

/// Parameters of a host-key trust operation against one target.
#[derive(Clone, Debug, Default)]
pub struct TrustHostKeyParams {
    /// Only record the offered key when its SHA-256 fingerprint equals this
    /// value (`SHA256:base64`).
    pub fingerprint: Option<String>,
    /// Record the key when the endpoint is currently unknown.
    pub accept_new: bool,
    /// Replace the recorded key when it changed.
    pub replace: bool,
}

/// Where and how a host-key trust decision was applied.
#[derive(Clone, Debug)]
pub struct TrustOutcome {
    pub state: TrustState,
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    pub fingerprint: String,
    pub known_fingerprint: String,
    pub known_hosts_path: String,
}

pub fn trust_outcome_to_rpc(outcome: TrustOutcome) -> rpc::TrustHostKeyResponse {
    rpc::TrustHostKeyResponse {
        state: outcome.state.to_rpc() as i32,
        host: outcome.host,
        port: outcome.port as u32,
        algorithm: outcome.algorithm,
        fingerprint: outcome.fingerprint,
        known_fingerprint: outcome.known_fingerprint,
        known_hosts_path: outcome.known_hosts_path,
    }
}

pub fn trust_outcome_from_rpc(response: rpc::TrustHostKeyResponse) -> TrustOutcome {
    TrustOutcome {
        state: TrustState::from_rpc(
            rpc::TrustState::try_from(response.state).unwrap_or(rpc::TrustState::Unspecified),
        ),
        host: response.host,
        port: response.port as u16,
        algorithm: response.algorithm,
        fingerprint: response.fingerprint,
        known_fingerprint: response.known_fingerprint,
        known_hosts_path: response.known_hosts_path,
    }
}

pub fn copy_spec_to_rpc(
    target: String,
    spec: &CopySpec,
    timeout_ms: u64,
    resume: &[crate::types::ResumeEntry],
) -> rpc::CopyRequest {
    rpc::CopyRequest {
        request: Some(rpc::copy_request::Request::Start(rpc::CopyStartRequest {
            target,
            remote_path: spec.remote_path.clone(),
            recursive: spec.recursive,
            direction: match spec.direction {
                CopyDirection::Upload => rpc::CopyDirection::Upload as i32,
                CopyDirection::Download => rpc::CopyDirection::Download as i32,
            },
            timeout_ms,
            source_name: spec.source_name.clone(),
            resume: resume.iter().cloned().map(resume_entry_to_rpc).collect(),
        })),
    }
}

fn resume_entry_to_rpc(entry: crate::types::ResumeEntry) -> rpc::CopyResumeEntry {
    rpc::CopyResumeEntry {
        relative_path: entry.relative_path,
        offset: entry.offset,
        size: entry.size,
        mtime: entry.mtime,
        partial_sha256: entry.partial_sha256,
    }
}

fn resume_entry_from_rpc(entry: rpc::CopyResumeEntry) -> crate::types::ResumeEntry {
    crate::types::ResumeEntry {
        relative_path: entry.relative_path,
        offset: entry.offset,
        size: entry.size,
        mtime: entry.mtime,
        partial_sha256: entry.partial_sha256,
    }
}

pub fn copy_spec_from_rpc(request: rpc::CopyStartRequest) -> Result<(String, CopySpec, u64)> {
    let direction = match rpc::CopyDirection::try_from(request.direction)
        .unwrap_or(rpc::CopyDirection::Unspecified)
    {
        rpc::CopyDirection::Upload => CopyDirection::Upload,
        rpc::CopyDirection::Download => CopyDirection::Download,
        rpc::CopyDirection::Unspecified => {
            return Err(anyhow!("copy direction is required"));
        }
    };
    Ok((
        request.target,
        CopySpec {
            direction,
            remote_path: request.remote_path,
            recursive: request.recursive,
            source_name: request.source_name,
            upload_rx: None,
            download_tx: None,
            resume: request
                .resume
                .into_iter()
                .map(resume_entry_from_rpc)
                .collect(),
        },
        request.timeout_ms,
    ))
}

pub fn copy_frame_to_rpc(frame: CopyFrame) -> rpc::CopyFrame {
    use rpc::copy_frame::Frame;
    let frame = match frame {
        CopyFrame::BeginFile {
            relative_path,
            mode,
            size,
            mtime,
            start_offset,
        } => Frame::BeginFile(rpc::CopyBeginFile {
            relative_path,
            mode,
            size,
            mtime,
            start_offset,
        }),
        CopyFrame::FileData { data } => Frame::FileData(rpc::CopyFileData { data }),
        CopyFrame::EndFile => Frame::EndFile(rpc::CopyEndFile {}),
        CopyFrame::BeginDirectory {
            relative_path,
            mode,
            mtime,
        } => Frame::BeginDirectory(rpc::CopyBeginDirectory {
            relative_path,
            mode,
            mtime,
        }),
        CopyFrame::Symlink {
            relative_path,
            target,
        } => Frame::Symlink(rpc::CopySymlink {
            relative_path,
            target,
        }),
        CopyFrame::EndOfStream => Frame::EndOfStream(rpc::CopyEndOfStream {}),
    };
    rpc::CopyFrame { frame: Some(frame) }
}

pub fn copy_frame_from_rpc(frame: rpc::CopyFrame) -> Result<CopyFrame> {
    use rpc::copy_frame::Frame;
    match frame.frame.ok_or_else(|| anyhow!("empty copy frame"))? {
        Frame::BeginFile(frame) => {
            crate::filepath::validate_wire_relative_path(&frame.relative_path)?;
            Ok(CopyFrame::BeginFile {
                relative_path: frame.relative_path,
                mode: frame.mode,
                size: frame.size,
                mtime: frame.mtime,
                start_offset: frame.start_offset,
            })
        }
        Frame::FileData(frame) => Ok(CopyFrame::FileData { data: frame.data }),
        Frame::EndFile(_) => Ok(CopyFrame::EndFile),
        Frame::BeginDirectory(frame) => {
            crate::filepath::validate_wire_relative_path(&frame.relative_path)?;
            Ok(CopyFrame::BeginDirectory {
                relative_path: frame.relative_path,
                mode: frame.mode,
                mtime: frame.mtime,
            })
        }
        Frame::Symlink(frame) => {
            crate::filepath::validate_wire_relative_path(&frame.relative_path)?;
            crate::filepath::validate_wire_symlink_target(&frame.target)?;
            Ok(CopyFrame::Symlink {
                relative_path: frame.relative_path,
                target: frame.target,
            })
        }
        Frame::EndOfStream(_) => Ok(CopyFrame::EndOfStream),
    }
}

pub fn copy_frame_request(frame: CopyFrame) -> rpc::CopyRequest {
    rpc::CopyRequest {
        request: Some(rpc::copy_request::Request::Frame(copy_frame_to_rpc(frame))),
    }
}

pub fn copy_frame_response(frame: CopyFrame) -> rpc::CopyResponse {
    rpc::CopyResponse {
        event: Some(rpc::copy_response::Event::Frame(copy_frame_to_rpc(frame))),
    }
}

#[derive(Debug)]
pub enum ServerEvent {
    ReviewResult {
        execution_id: Uuid,
        risk_level: RiskLevel,
        action: ReviewAction,
        reason: String,
        matched_whitelist_reason: Option<String>,
    },
    ConfirmRequired {
        execution_id: Uuid,
        reason: String,
    },
    AuthPrompt {
        prompt_id: String,
        target_label: String,
        kind: String,
        secret: bool,
        message: String,
    },
    Stdout {
        data: Vec<u8>,
    },
    Stderr {
        data: Vec<u8>,
    },
    ExitStatus {
        code: i32,
    },
    Started,
    Info {
        message: String,
    },
    Error {
        message: String,
    },
}

#[derive(Clone, Debug)]
pub struct PoolStatus {
    pub key: String,
    pub total: usize,
    pub busy: usize,
    pub idle: usize,
    pub queued: usize,
}

pub fn parse_execution_id(value: &str) -> Result<Uuid> {
    Uuid::parse_str(value).map_err(|error| anyhow!("invalid execution_id {}: {}", value, error))
}

pub fn server_event_to_rpc(event: ServerEvent) -> rpc::ExecuteResponse {
    use rpc::execute_response::Event;
    let event = match event {
        ServerEvent::ReviewResult {
            execution_id,
            risk_level,
            action,
            reason,
            matched_whitelist_reason,
        } => Event::ReviewResult(rpc::ReviewResult {
            execution_id: execution_id.to_string(),
            risk_level: risk_level.to_string(),
            action: action.to_string(),
            reason,
            matched_whitelist_reason: matched_whitelist_reason.unwrap_or_default(),
        }),
        ServerEvent::ConfirmRequired {
            execution_id,
            reason,
        } => Event::ConfirmRequired(rpc::ConfirmRequired {
            execution_id: execution_id.to_string(),
            reason,
        }),
        ServerEvent::AuthPrompt {
            prompt_id,
            target_label,
            kind,
            secret,
            message,
        } => Event::AuthPrompt(rpc::AuthPrompt {
            prompt_id,
            target_label,
            kind,
            secret,
            message,
        }),
        ServerEvent::Stdout { data } => Event::Stdout(rpc::OutputChunk { data }),
        ServerEvent::Stderr { data } => Event::Stderr(rpc::OutputChunk { data }),
        ServerEvent::ExitStatus { code } => Event::ExitStatus(rpc::ExitStatus { code }),
        ServerEvent::Started => Event::Started(rpc::Started {}),
        ServerEvent::Info { message } => Event::Info(rpc::InfoResponse { message }),
        ServerEvent::Error { message } => Event::Error(error_response_value(message)),
    };
    rpc::ExecuteResponse { event: Some(event) }
}

pub fn error_response(message: impl Into<String>) -> rpc::ExecuteResponse {
    let message = message.into();
    rpc::ExecuteResponse {
        event: Some(rpc::execute_response::Event::Error(error_response_value(
            message,
        ))),
    }
}

pub fn error_response_value(message: String) -> rpc::ErrorResponse {
    rpc::ErrorResponse {
        kind: error_kind_from_message(&message) as i32,
        message,
    }
}

/// Convert a structured [`crate::daemon::gateway::ErrorKind`] directly to the
/// RPC [`rpc::ErrorKind`] without re-parsing text.
pub fn error_kind_from_gateway(kind: crate::daemon::gateway::ErrorKind) -> rpc::ErrorKind {
    match kind {
        crate::daemon::gateway::ErrorKind::Resolution => rpc::ErrorKind::Resolution,
        crate::daemon::gateway::ErrorKind::Transport => rpc::ErrorKind::Transport,
        crate::daemon::gateway::ErrorKind::Execution => rpc::ErrorKind::Execution,
        crate::daemon::gateway::ErrorKind::Unsupported => rpc::ErrorKind::Unsupported,
        crate::daemon::gateway::ErrorKind::HostKey => rpc::ErrorKind::Authorization,
    }
}

/// Classify a daemon error message into an [`rpc::ErrorKind`].
///
/// Explicit bracketed tags emitted by `GatewayError` / `session::unsupported`
/// (`[host key]`, `[resolution]`, `[unsupported]`, `[execution]`, `[transport]`)
/// ALWAYS take priority over free-text heuristics so an `[execution]` error
/// whose payload mentions `"not found"` or `"connection"` is never misclassified
/// as `Resolution` (exit 127) or `Transport`.
pub fn error_kind_from_message(message: &str) -> rpc::ErrorKind {
    let lower = message.to_ascii_lowercase();
    // Phase 1: structured bracketed tags take unconditional precedence.
    if lower.contains("[host key]") {
        rpc::ErrorKind::Authorization
    } else if lower.contains("[resolution]") {
        rpc::ErrorKind::Resolution
    } else if lower.contains("[unsupported]") {
        rpc::ErrorKind::Unsupported
    } else if lower.contains("[execution]") {
        rpc::ErrorKind::Execution
    } else if lower.contains("[transport]") {
        rpc::ErrorKind::Transport
    } else if lower.contains("not found") {
        // Phase 2: fallback heuristics only for untagged messages.
        rpc::ErrorKind::Resolution
    } else if lower.contains("connection") {
        rpc::ErrorKind::Transport
    } else if lower.contains("no route") {
        rpc::ErrorKind::Unsupported
    } else if lower.contains("permission denied") || lower.contains("authorization") {
        rpc::ErrorKind::Authorization
    } else if lower.contains("timed out") || lower.contains("timeout") {
        rpc::ErrorKind::Timeout
    } else {
        rpc::ErrorKind::Internal
    }
}

pub fn pool_status_to_rpc(status: PoolStatus) -> rpc::PoolStatus {
    rpc::PoolStatus {
        key: status.key,
        total: status.total as u64,
        busy: status.busy as u64,
        idle: status.idle as u64,
        queued: status.queued as u64,
    }
}

pub fn execute_auth_input_request(prompt_id: String, value: String) -> rpc::ExecuteRequest {
    rpc::ExecuteRequest {
        request: Some(rpc::execute_request::Request::AuthInput(
            rpc::AuthInputRequest { prompt_id, value },
        )),
    }
}

pub fn copy_auth_input_request(prompt_id: String, value: String) -> rpc::CopyRequest {
    rpc::CopyRequest {
        request: Some(rpc::copy_request::Request::AuthInput(
            rpc::AuthInputRequest { prompt_id, value },
        )),
    }
}

pub fn auth_prompt_message_to_rpc(message: AuthPromptMessage) -> rpc::AuthPrompt {
    rpc::AuthPrompt {
        prompt_id: message.prompt_id,
        target_label: message.target_label,
        kind: message.kind,
        secret: message.secret,
        message: message.message,
    }
}

pub fn copy_auth_prompt_response(message: AuthPromptMessage) -> rpc::CopyResponse {
    rpc::CopyResponse {
        event: Some(rpc::copy_response::Event::AuthPrompt(
            auth_prompt_message_to_rpc(message),
        )),
    }
}

pub fn copy_complete_response(message: impl Into<String>) -> rpc::CopyResponse {
    rpc::CopyResponse {
        event: Some(rpc::copy_response::Event::Complete(rpc::CopyComplete {
            message: message.into(),
        })),
    }
}

/// Build a `resume_ack` event carrying the effective per-file offsets after
/// the daemon validated remote partial state (upload resume only).
pub fn copy_resume_ack_response(entries: Vec<crate::types::ResumeEntry>) -> rpc::CopyResponse {
    rpc::CopyResponse {
        event: Some(rpc::copy_response::Event::ResumeAck(rpc::CopyResumeAck {
            entries: entries.into_iter().map(resume_entry_to_rpc).collect(),
        })),
    }
}

pub fn copy_error_response(message: impl Into<String>) -> rpc::CopyResponse {
    let message = message.into();
    rpc::CopyResponse {
        event: Some(rpc::copy_response::Event::Error(error_response_value(
            message,
        ))),
    }
}

pub fn copy_info_response(message: impl Into<String>) -> rpc::CopyResponse {
    rpc::CopyResponse {
        event: Some(rpc::copy_response::Event::Info(rpc::InfoResponse {
            message: message.into(),
        })),
    }
}

pub fn copy_review_result_response(
    execution_id: Uuid,
    risk_level: RiskLevel,
    action: ReviewAction,
    reason: impl Into<String>,
    matched_whitelist_reason: Option<String>,
) -> rpc::CopyResponse {
    rpc::CopyResponse {
        event: Some(rpc::copy_response::Event::ReviewResult(rpc::ReviewResult {
            execution_id: execution_id.to_string(),
            risk_level: risk_level.to_string(),
            action: action.to_string(),
            reason: reason.into(),
            matched_whitelist_reason: matched_whitelist_reason.unwrap_or_default(),
        })),
    }
}

pub fn copy_confirm_required_response(
    execution_id: Uuid,
    reason: impl Into<String>,
) -> rpc::CopyResponse {
    rpc::CopyResponse {
        event: Some(rpc::copy_response::Event::ConfirmRequired(
            rpc::ConfirmRequired {
                execution_id: execution_id.to_string(),
                reason: reason.into(),
            },
        )),
    }
}

pub fn copy_confirm_request(execution_id: Uuid, allow: bool) -> rpc::CopyRequest {
    rpc::CopyRequest {
        request: Some(rpc::copy_request::Request::Confirm(rpc::ConfirmRequest {
            execution_id: execution_id.to_string(),
            allow,
        })),
    }
}

// --- GatewayStatus helpers ---

/// Domain representation of a gateway's status, including optional nested
/// sub-status from a remote daemon.
#[derive(Clone, Debug)]
pub struct GatewayStatus {
    pub name: String,
    pub kind: String,
    pub address: String,
    pub sub_status: Option<Box<rpc::StatusResponse>>,
}

pub fn gateway_status_to_rpc(status: GatewayStatus) -> rpc::GatewayStatus {
    rpc::GatewayStatus {
        name: status.name,
        kind: status.kind,
        address: status.address,
        sub_status: status.sub_status.map(|s| *s),
    }
}

pub fn gateway_status_from_rpc(rpc_status: rpc::GatewayStatus) -> GatewayStatus {
    GatewayStatus {
        name: rpc_status.name,
        kind: rpc_status.kind,
        address: rpc_status.address,
        sub_status: rpc_status.sub_status.map(Box::new),
    }
}

// --- ServerEntry helpers ---

pub fn server_entry_to_rpc(entry: ServerEntry) -> rpc::ServerEntry {
    let auth_kind = entry.auth_kind().to_string();
    rpc::ServerEntry {
        alias: entry.alias,
        host: entry.host,
        port: entry.port as u32,
        user: entry.user,
        auth_kind,
    }
}

pub fn server_entry_from_rpc(entry: rpc::ServerEntry) -> ServerEntry {
    use crate::config::DirectAuth;
    ServerEntry {
        alias: entry.alias,
        host: entry.host,
        port: entry.port as u16,
        user: entry.user,
        auth: match entry.auth_kind.as_str() {
            "password" => DirectAuth::Password {
                password: String::new(),
            },
            "none" => DirectAuth::None,
            "reverse_proxy" => DirectAuth::ReverseProxy,
            _ => DirectAuth::Key {
                identity_file: String::new(),
            },
        },
    }
}

// --- MergedServerList / ServerListRow / SourceStatus helpers ---

/// Domain representation of a source's status in the merged server list.
#[derive(Clone, Debug)]
pub enum ServerListSourceStatus {
    Ok,
    Unsupported,
    Error(String),
}

/// Domain representation of a single row in the merged server list.
#[derive(Clone, Debug)]
pub struct ServerListRow {
    pub source: ServerListSource,
    pub server: ServerEntry,
}

/// Domain representation of the merged server list response.
#[derive(Clone, Debug)]
pub struct MergedServerList {
    pub rows: Vec<ServerListRow>,
    pub source_status: Vec<(ServerListSource, ServerListSourceStatus)>,
}

pub fn server_list_source_to_string(source: &ServerListSource) -> String {
    match source {
        ServerListSource::Local => "local".to_string(),
        ServerListSource::Gateway(alias) => alias.clone(),
    }
}

pub fn server_list_source_from_string(s: &str) -> ServerListSource {
    if s == "local" {
        ServerListSource::Local
    } else {
        ServerListSource::Gateway(s.to_string())
    }
}

pub fn source_status_to_rpc(
    source: &ServerListSource,
    status: &ServerListSourceStatus,
) -> rpc::SourceStatus {
    let (status_str, detail) = match status {
        ServerListSourceStatus::Ok => ("ok".to_string(), String::new()),
        ServerListSourceStatus::Unsupported => ("unsupported".to_string(), String::new()),
        ServerListSourceStatus::Error(msg) => ("error".to_string(), msg.clone()),
    };
    rpc::SourceStatus {
        source: server_list_source_to_string(source),
        status: status_str,
        detail,
    }
}

pub fn source_status_from_rpc(
    rpc_status: rpc::SourceStatus,
) -> (ServerListSource, ServerListSourceStatus) {
    let source = server_list_source_from_string(&rpc_status.source);
    let status = match rpc_status.status.as_str() {
        "ok" => ServerListSourceStatus::Ok,
        "unsupported" => ServerListSourceStatus::Unsupported,
        _ => ServerListSourceStatus::Error(rpc_status.detail),
    };
    (source, status)
}

pub fn server_list_row_to_rpc(row: ServerListRow) -> rpc::ServerListRow {
    rpc::ServerListRow {
        server: Some(server_entry_to_rpc(row.server)),
        source: server_list_source_to_string(&row.source),
    }
}

pub fn server_list_row_from_rpc(rpc_row: rpc::ServerListRow) -> Option<ServerListRow> {
    let server_entry = rpc_row.server?;
    Some(ServerListRow {
        source: server_list_source_from_string(&rpc_row.source),
        server: server_entry_from_rpc(server_entry),
    })
}

pub fn merged_server_list_to_rpc(list: MergedServerList) -> rpc::MergedServerList {
    rpc::MergedServerList {
        rows: list.rows.into_iter().map(server_list_row_to_rpc).collect(),
        source_status: list
            .source_status
            .iter()
            .map(|(source, status)| source_status_to_rpc(source, status))
            .collect(),
    }
}

pub fn merged_server_list_from_rpc(rpc_list: rpc::MergedServerList) -> MergedServerList {
    MergedServerList {
        rows: rpc_list
            .rows
            .into_iter()
            .filter_map(server_list_row_from_rpc)
            .collect(),
        source_status: rpc_list
            .source_status
            .into_iter()
            .map(source_status_from_rpc)
            .collect(),
    }
}

#[cfg(test)]
mod host_key_classification_tests {
    use super::*;

    #[test]
    fn host_key_messages_classify_as_authorization() {
        let message =
            "[host key] host key for nas2:22 is not trusted (offered ssh-ed25519 SHA256:abc)";
        assert_eq!(
            error_kind_from_message(message),
            rpc::ErrorKind::Authorization
        );
    }

    #[test]
    fn host_key_messages_take_priority_over_other_phrasings() {
        // A changed-key message mentions the recorded and offered keys; the
        // [host key] prefix must win over any keyword heuristics below it.
        let message =
            "[host key] host key for h:22 changed: recorded SHA256:a, offered ssh-ed25519 SHA256:b";
        assert_eq!(
            error_kind_from_message(message),
            rpc::ErrorKind::Authorization
        );
    }

    #[test]
    fn explicit_bracketed_tags_override_keyword_heuristics() {
        assert_eq!(
            error_kind_from_message("[execution] remote file /tmp/missing not found"),
            rpc::ErrorKind::Execution
        );
        assert_eq!(
            error_kind_from_message("[execution] upstream connection refused by app"),
            rpc::ErrorKind::Execution
        );
        assert_eq!(
            error_kind_from_message("[unsupported] unsupported operation for this transport: sftp"),
            rpc::ErrorKind::Unsupported
        );
        assert_eq!(
            error_kind_from_message("[resolution] target 'web01' not found"),
            rpc::ErrorKind::Resolution
        );
        assert_eq!(
            error_kind_from_message("[transport] timed out waiting for ssh handshake"),
            rpc::ErrorKind::Transport
        );
        // Untagged messages still use fallback heuristics.
        assert_eq!(
            error_kind_from_message("target 'ghost' not found"),
            rpc::ErrorKind::Resolution
        );
        assert_eq!(
            error_kind_from_message("operation timed out after 30s"),
            rpc::ErrorKind::Timeout
        );
    }

    #[test]
    fn trust_state_round_trips_through_rpc() {
        for state in [
            TrustState::Known,
            TrustState::Unknown,
            TrustState::Added,
            TrustState::Replaced,
            TrustState::Changed,
        ] {
            let outcome = TrustOutcome {
                state,
                host: "h".to_string(),
                port: 2222,
                algorithm: "ssh-ed25519".to_string(),
                fingerprint: "SHA256:f".to_string(),
                known_fingerprint: "SHA256:k".to_string(),
                known_hosts_path: "/tmp/kh".to_string(),
            };
            let round_tripped = trust_outcome_from_rpc(trust_outcome_to_rpc(outcome.clone()));
            assert_eq!(round_tripped.state, state);
            assert_eq!(round_tripped.host, "h");
            assert_eq!(round_tripped.port, 2222);
            assert_eq!(round_tripped.fingerprint, "SHA256:f");
        }
    }

    #[test]
    fn copy_resume_entries_round_trip() {
        let mut spec = crate::types::CopySpec {
            direction: crate::types::CopyDirection::Download,
            remote_path: "/tmp/x".into(),
            recursive: false,
            source_name: "x".into(),
            upload_rx: None,
            download_tx: None,
            resume: Vec::new(),
        };
        let entries = vec![crate::types::ResumeEntry {
            relative_path: "x".into(),
            offset: 4096,
            size: 1 << 20,
            mtime: 1234567,
            partial_sha256: "ab".repeat(32),
        }];
        let request = match copy_spec_to_rpc("t".into(), &spec, 0, &entries)
            .request
            .unwrap()
        {
            rpc::copy_request::Request::Start(start) => start,
            other => panic!("unexpected request: {other:?}"),
        };
        assert_eq!(request.resume.len(), 1);
        spec.resume = Vec::new();
        let (_, parsed, _) = copy_spec_from_rpc(request).unwrap();
        assert_eq!(parsed.resume, entries);
    }

    #[test]
    fn flag_intent_round_trips_through_rpc_enum() {
        for intent in [FlagIntent::Default, FlagIntent::Enable, FlagIntent::Disable] {
            let rpc_intent = rpc::FlagIntent::from(intent);
            let decoded = FlagIntent::from(rpc_intent);
            assert_eq!(decoded, intent);
        }
    }
}
