// Gateway authentication module.
//
// Defines the AuthPrompter callback type, AuthPrompt payload struct,
// and shared SSH authentication helpers (key auth, password auth,
// known_hosts verification, TOTP generation) used by all Gateway
// implementations.

use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use russh::MethodKind;
use russh::client::{self, AuthResult, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, known_hosts, load_secret_key, ssh_key};
use sha1::Sha1;
use tokio::time::timeout;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::config::{AppConfig, HostKeyPolicy, MfaConfig, default_known_hosts_path, expand_tilde};

type HmacSha1 = Hmac<Sha1>;

// ---------------------------------------------------------------------------
// Remote target parsing
// ---------------------------------------------------------------------------

const DEFAULT_REMOTE_PORT: u16 = 12222;
const DEFAULT_REMOTE_USER: &str = "xho";

/// A parsed remote target (user@host:port).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteTarget {
    pub host: String,
    pub port: u16,
    pub user: String,
}

impl RemoteTarget {
    pub fn address(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// Parse a remote target string of the form `[user@]host[:port]` (supports IPv6 `[::1]:12222` or bare `2001:db8::1`).
/// Defaults to user "xho" and port 12222 when not specified.
pub fn parse_remote_target(input: &str) -> Result<RemoteTarget> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        bail!("remote target must not be empty");
    }

    let (user, host_port) = match trimmed.rsplit_once('@') {
        Some((user, host_port)) if !user.is_empty() => (user.to_string(), host_port),
        Some((_, _)) => bail!(
            "remote user before '@' must not be empty in target {}",
            input
        ),
        None => (DEFAULT_REMOTE_USER.to_string(), trimmed),
    };

    let (host, port) = if host_port.starts_with('[') {
        let close_idx = host_port
            .find(']')
            .ok_or_else(|| anyhow!("unclosed '[' in remote target {}", input))?;
        let inner_host = &host_port[1..close_idx];
        let rest = &host_port[close_idx + 1..];
        let port = if rest.is_empty() {
            DEFAULT_REMOTE_PORT
        } else if let Some(port_str) = rest.strip_prefix(':') {
            if port_str.is_empty() {
                bail!("empty port after ':' in target {}", input);
            }
            port_str
                .parse::<u16>()
                .with_context(|| format!("invalid remote port in target {}", input))?
        } else {
            bail!("unexpected suffix after ']' in target {}", input);
        };
        (inner_host.to_string(), port)
    } else if host_port.matches(':').count() > 1 {
        // Unbracketed IPv6 literal (e.g. `2001:db8::1`), no port.
        (host_port.to_string(), DEFAULT_REMOTE_PORT)
    } else if let Some((host, port_str)) = host_port.rsplit_once(':') {
        if port_str.is_empty() {
            bail!("empty port after ':' in target {}", input);
        }
        let port = port_str
            .parse::<u16>()
            .with_context(|| format!("invalid remote port in target {}", input))?;
        (host.to_string(), port)
    } else {
        (host_port.to_string(), DEFAULT_REMOTE_PORT)
    };

    if host.trim().is_empty() {
        bail!("remote host must not be empty");
    }

    Ok(RemoteTarget { host, port, user })
}

/// Connect to a remote target and retrieve its host key with a handshake-only
/// connection (no authentication). Used by the trust flows (`xho host trust`,
/// `xho host add`) to display and record the offered key.
pub async fn fetch_host_key(host: &str, port: u16) -> Result<ssh_key::PublicKey> {
    use std::sync::Mutex;

    struct CaptureHandler {
        capture: Arc<Mutex<Option<ssh_key::PublicKey>>>,
    }

    impl client::Handler for CaptureHandler {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            server_public_key: &ssh_key::PublicKey,
        ) -> Result<bool, Self::Error> {
            *self.capture.lock().expect("host key mutex poisoned") =
                Some(server_public_key.clone());
            // Accept all keys — we capture and verify externally.
            Ok(true)
        }
    }

    let capture = Arc::new(Mutex::new(None));
    let handler = CaptureHandler {
        capture: capture.clone(),
    };
    let handle = timeout(
        Duration::from_secs(10),
        client::connect(Arc::new(client::Config::default()), (host, port), handler),
    )
    .await
    .map_err(|_| anyhow!("timed out connecting to {host}:{port}"))?
    .with_context(|| format!("failed to connect to {host}:{port}"))?;

    let host_key = capture
        .lock()
        .expect("host key mutex poisoned")
        .clone()
        .ok_or_else(|| anyhow!("server did not present a host key"))?;
    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "done", "en")
        .await;
    Ok(host_key)
}

// ---------------------------------------------------------------------------
// AuthPrompter type alias and AuthPrompt struct
// ---------------------------------------------------------------------------

/// Callback for interactive authentication prompts.
/// Injected into Gateway at construction time.
pub type AuthPrompter =
    dyn Fn(AuthPrompt) -> Pin<Box<dyn Future<Output = Result<String>> + Send>> + Send + Sync;

/// Authentication prompt payload.
#[derive(Clone, Debug)]
pub struct AuthPrompt {
    /// Which gateway is requesting authentication.
    pub gateway_name: String,
    /// Human-readable prompt message.
    pub message: String,
    /// Whether the input should be hidden (password, MFA code).
    pub secret: bool,
}

// ---------------------------------------------------------------------------
// Known-hosts inspection and trust
// ---------------------------------------------------------------------------

/// The result of checking the known_hosts file for a server's host key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KnownHostState {
    /// The host key matches a previously-recorded entry.
    Known,
    /// The host key has never been seen before.
    Unknown {
        algorithm: String,
        fingerprint: String,
    },
    /// The host key differs from the previously-recorded entry (MITM warning).
    Changed {
        algorithm: String,
        fingerprint: String,
        /// Fingerprint of the key currently recorded in known_hosts.
        known_fingerprint: String,
    },
}

/// Inspect the known_hosts file for a given host+port and public key.
///
/// Returns `Unknown` when the file has no entry for the host, `Changed` with
/// the previously recorded fingerprint when the key differs, and an error when
/// the file itself cannot be read or parsed.
pub fn inspect_known_host(
    host: &str,
    port: u16,
    public_key: &ssh_key::PublicKey,
    path: &Path,
) -> std::io::Result<KnownHostState> {
    let algorithm = public_key.algorithm().to_string();
    let fingerprint = public_key.fingerprint(HashAlg::Sha256).to_string();
    match known_hosts::check_known_hosts_path(host, port, public_key, path) {
        Ok(true) => Ok(KnownHostState::Known),
        Ok(false) => Ok(KnownHostState::Unknown {
            algorithm,
            fingerprint,
        }),
        Err(russh::keys::Error::KeyChanged { .. }) => {
            let known_fingerprint = known_hosts::known_host_keys_path(host, port, path)
                .ok()
                .and_then(|keys| {
                    keys.first()
                        .map(|(_, key)| key.fingerprint(HashAlg::Sha256).to_string())
                })
                .unwrap_or_default();
            Ok(KnownHostState::Changed {
                algorithm,
                fingerprint,
                known_fingerprint,
            })
        }
        Err(error) => Err(std::io::Error::other(format!(
            "failed to read {}: {error}",
            path.display()
        ))),
    }
}

static KNOWN_HOSTS_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

/// Record a host key in the known_hosts file so future connections are trusted.
pub fn trust_known_host(
    host: &str,
    port: u16,
    public_key: &ssh_key::PublicKey,
    path: &Path,
) -> Result<()> {
    let _guard = KNOWN_HOSTS_LOCK.lock();
    known_hosts::learn_known_hosts_path(host, port, public_key, path)
        .map_err(|error| anyhow!("failed to write known_hosts: {}", error))
}

fn known_host_matches_token(token: &str, host: &str, port: u16) -> bool {
    if port == 22 {
        token == host
    } else {
        token == format!("[{host}]:{port}")
    }
}

/// Replace every recorded key for `host:port` with `public_key`.
///
/// Serialized with `KNOWN_HOSTS_LOCK` and written atomically via temp file +
/// rename. Multi-host comma-separated lines only strip the matching host token.
pub fn replace_known_host(
    host: &str,
    port: u16,
    public_key: &ssh_key::PublicKey,
    path: &Path,
) -> Result<()> {
    let _guard = KNOWN_HOSTS_LOCK.lock();
    let recorded = known_hosts::known_host_keys_path(host, port, path)?;
    let key_line = public_key
        .to_openssh()
        .map_err(|e| anyhow!("failed to serialize public key: {e}"))?;
    let host_field = if port == 22 {
        host.to_string()
    } else {
        format!("[{host}]:{port}")
    };
    let entry = format!("{host_field} {key_line}");

    let mut lines: Vec<String> = if path.exists() {
        std::fs::read_to_string(path)
            .with_context(|| format!("failed to read {}", path.display()))?
            .lines()
            .map(str::to_string)
            .collect()
    } else {
        Vec::new()
    };
    for (line_no, _) in recorded.iter().rev() {
        if *line_no >= 1 && *line_no <= lines.len() {
            let idx = line_no - 1;
            let line = &lines[idx];
            if let Some((hosts_col, rest)) = line.split_once(char::is_whitespace) {
                let remaining: Vec<&str> = hosts_col
                    .split(',')
                    .filter(|tok| !known_host_matches_token(tok.trim(), host, port))
                    .collect();
                if remaining.is_empty() {
                    lines.remove(idx);
                } else if remaining.len() != hosts_col.split(',').count() {
                    lines[idx] = format!("{} {}", remaining.join(","), rest);
                } else {
                    lines.remove(idx);
                }
            } else {
                lines.remove(idx);
            }
        }
    }
    lines.push(entry);

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("known_hosts"),
        std::process::id(),
        uuid::Uuid::new_v4()
    );
    let tmp_path = parent.join(tmp_name);
    let mut payload = lines.join("\n");
    if !payload.is_empty() {
        payload.push('\n');
    }
    std::fs::write(&tmp_path, payload)
        .with_context(|| format!("failed to write {}", tmp_path.display()))?;
    std::fs::rename(&tmp_path, path)
        .with_context(|| format!("failed to replace {}", path.display()))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Host-key policy enforcement
// ---------------------------------------------------------------------------

/// Why an outbound SSH handshake was refused, carrying the details needed to
/// report the offered key and the command that records it.
#[derive(Clone, Debug)]
pub enum HostKeyRejection {
    /// The host key has no entry in the known_hosts file.
    Unknown {
        host: String,
        port: u16,
        algorithm: String,
        fingerprint: String,
    },
    /// The host key differs from the recorded entry.
    Changed {
        host: String,
        port: u16,
        algorithm: String,
        fingerprint: String,
        known_fingerprint: String,
    },
    /// The known_hosts file could not be read or parsed.
    Unverifiable {
        host: String,
        port: u16,
        reason: String,
    },
}

impl std::error::Error for HostKeyRejection {}

impl fmt::Display for HostKeyRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown {
                host,
                port,
                algorithm,
                fingerprint,
            } => write!(
                f,
                "host key for {host}:{port} is not trusted (offered {algorithm} {fingerprint})"
            ),
            Self::Changed {
                host,
                port,
                algorithm,
                fingerprint,
                known_fingerprint,
            } => write!(
                f,
                "host key for {host}:{port} changed: recorded {known_fingerprint}, offered {algorithm} {fingerprint}"
            ),
            Self::Unverifiable { host, port, reason } => write!(
                f,
                "host key for {host}:{port} could not be verified: {reason}"
            ),
        }
    }
}

impl HostKeyRejection {
    /// The full daemon error text, prefixed with `[host key]` so the message
    /// classifier maps it to `AUTHORIZATION` and the CLI reports exit 126.
    pub fn user_message(&self, trust_hint: Option<&str>) -> String {
        let mut message = format!("[host key] {self}");
        if let Some(hint) = trust_hint {
            match self {
                Self::Unknown { .. } => message.push_str(&format!("\n  trust it with: {hint}")),
                Self::Changed { .. } => {
                    message.push_str(&format!("\n  re-trust with: {hint} --replace"))
                }
                Self::Unverifiable { .. } => {}
            }
        }
        message
    }
}

/// Shared slot a client handler writes a host-key rejection into so the
/// connection builder can surface a typed error when russh reports a generic
/// handshake failure.
pub type SharedHostKeyRejection = Arc<std::sync::Mutex<Option<HostKeyRejection>>>;

pub(crate) fn new_shared_rejection() -> SharedHostKeyRejection {
    Arc::new(std::sync::Mutex::new(None))
}

fn take_rejection(rejection: &SharedHostKeyRejection) -> Option<HostKeyRejection> {
    rejection.lock().expect("host key mutex poisoned").take()
}

/// Decide whether to accept `public_key` for `host:port` under `policy`.
///
/// Known keys are accepted; `AcceptNew` records unknown keys on first sight;
/// everything else is refused with a [`HostKeyRejection`]. Changed keys are
/// always refused.
pub fn verify_host_key(
    host: &str,
    port: u16,
    public_key: &ssh_key::PublicKey,
    known_hosts_path: &Path,
    policy: HostKeyPolicy,
) -> Result<(), HostKeyRejection> {
    match inspect_known_host(host, port, public_key, known_hosts_path) {
        Ok(KnownHostState::Known) => Ok(()),
        Ok(KnownHostState::Unknown {
            algorithm,
            fingerprint,
        }) => {
            let rejection = HostKeyRejection::Unknown {
                host: host.to_string(),
                port,
                algorithm: algorithm.clone(),
                fingerprint: fingerprint.clone(),
            };
            if policy == HostKeyPolicy::AcceptNew {
                match trust_known_host(host, port, public_key, known_hosts_path) {
                    Ok(()) => {
                        info!(host, port, algorithm = %algorithm, fingerprint = %fingerprint,
                            "learned new SSH host key (host_key_policy = accept-new)");
                        return Ok(());
                    }
                    Err(error) => {
                        warn!(host, port, error = %format!("{error:#}"),
                            "failed to record host key for accept-new policy");
                        return Err(HostKeyRejection::Unverifiable {
                            host: host.to_string(),
                            port,
                            reason: format!("failed to record host key: {error}"),
                        });
                    }
                }
            }
            Err(rejection)
        }
        Ok(KnownHostState::Changed {
            algorithm,
            fingerprint,
            known_fingerprint,
        }) => {
            warn!(host, port, algorithm = %algorithm, fingerprint = %fingerprint,
                known_fingerprint = %known_fingerprint, "refusing changed SSH host key");
            Err(HostKeyRejection::Changed {
                host: host.to_string(),
                port,
                algorithm,
                fingerprint,
                known_fingerprint,
            })
        }
        Err(error) => {
            warn!(host, port, error = %error, "refusing SSH host key; known_hosts unreadable");
            Err(HostKeyRejection::Unverifiable {
                host: host.to_string(),
                port,
                reason: error.to_string(),
            })
        }
    }
}

/// Trust operation for one endpoint, driving [`trust_endpoint`].
#[derive(Clone, Debug, Default)]
pub struct EndpointTrustRequest {
    /// Only record the offered key when its SHA-256 fingerprint equals this
    /// value (`SHA256:base64`).
    pub fingerprint: Option<String>,
    /// Record the key when the endpoint is currently unknown.
    pub accept_new: bool,
    /// Replace the recorded key when it changed.
    pub replace: bool,
}

/// Result of a [`trust_endpoint`] call.
#[derive(Clone, Debug)]
pub enum EndpointTrustOutcome {
    /// The recorded key matches; nothing was written.
    Known {
        algorithm: String,
        fingerprint: String,
    },
    /// No recorded key and `accept_new` was not requested.
    Unknown {
        algorithm: String,
        fingerprint: String,
    },
    /// The key was recorded.
    Added {
        algorithm: String,
        fingerprint: String,
    },
    /// The changed key was replaced.
    Replaced {
        algorithm: String,
        fingerprint: String,
    },
    /// The recorded key differs and `replace` was not requested.
    Changed {
        algorithm: String,
        fingerprint: String,
        known_fingerprint: String,
    },
}

impl EndpointTrustOutcome {
    /// Split into (state, algorithm, fingerprint, known_fingerprint) for
    /// building a protocol-level trust outcome.
    pub fn into_parts(self) -> (crate::protocol::TrustState, String, String, String) {
        use crate::protocol::TrustState;
        match self {
            Self::Known {
                algorithm,
                fingerprint,
            } => (TrustState::Known, algorithm, fingerprint, String::new()),
            Self::Unknown {
                algorithm,
                fingerprint,
            } => (TrustState::Unknown, algorithm, fingerprint, String::new()),
            Self::Added {
                algorithm,
                fingerprint,
            } => (TrustState::Added, algorithm, fingerprint, String::new()),
            Self::Replaced {
                algorithm,
                fingerprint,
            } => (TrustState::Replaced, algorithm, fingerprint, String::new()),
            Self::Changed {
                algorithm,
                fingerprint,
                known_fingerprint,
            } => (
                TrustState::Changed,
                algorithm,
                fingerprint,
                known_fingerprint,
            ),
        }
    }
}

/// Fetch the endpoint's host key, optionally verify a pinned fingerprint, and
/// record it per `request`. Returns the resulting trust state.
pub async fn trust_endpoint(
    host: &str,
    port: u16,
    known_hosts_path: &Path,
    connect_timeout: Duration,
    request: EndpointTrustRequest,
) -> Result<EndpointTrustOutcome> {
    let key = timeout(connect_timeout, fetch_host_key(host, port))
        .await
        .map_err(|_| anyhow!("timed out fetching host key from {host}:{port}"))??;
    let algorithm = key.algorithm().to_string();
    let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
    if let Some(expected) = &request.fingerprint {
        if expected != &fingerprint {
            bail!("host key fingerprint mismatch: expected {expected}, offered {fingerprint}");
        }
    }
    match inspect_known_host(host, port, &key, known_hosts_path)? {
        KnownHostState::Known => Ok(EndpointTrustOutcome::Known {
            algorithm,
            fingerprint,
        }),
        KnownHostState::Unknown { .. } => {
            if !request.accept_new {
                return Ok(EndpointTrustOutcome::Unknown {
                    algorithm,
                    fingerprint,
                });
            }
            trust_known_host(host, port, &key, known_hosts_path)?;
            Ok(EndpointTrustOutcome::Added {
                algorithm,
                fingerprint,
            })
        }
        KnownHostState::Changed {
            known_fingerprint, ..
        } => {
            if !request.replace {
                return Ok(EndpointTrustOutcome::Changed {
                    algorithm,
                    fingerprint,
                    known_fingerprint,
                });
            }
            replace_known_host(host, port, &key, known_hosts_path)?;
            Ok(EndpointTrustOutcome::Replaced {
                algorithm,
                fingerprint,
            })
        }
    }
}

/// Normalize identity_file and known_hosts_path, expanding ~ to the user's home.
/// Falls back to `~/.ssh/id_ed25519` and the default xho known_hosts path.
pub fn normalize_paths(
    identity_file: Option<&str>,
    known_hosts_path: Option<&str>,
) -> Result<(String, String)> {
    let identity_file = expand_tilde(identity_file.unwrap_or("~/.ssh/id_ed25519"))?;
    let known_hosts_default = default_known_hosts_path().display().to_string();
    let known_hosts_path = expand_tilde(known_hosts_path.unwrap_or(&known_hosts_default))?;
    Ok((identity_file, known_hosts_path))
}

// ---------------------------------------------------------------------------
// SSH client handler (policy-enforced known_hosts verification)
// ---------------------------------------------------------------------------

/// SSH client handler verifying server keys against the known_hosts file
/// under the configured [`HostKeyPolicy`].
pub(crate) struct ClientHandler {
    host: String,
    port: u16,
    known_hosts_path: PathBuf,
    policy: HostKeyPolicy,
    rejection: SharedHostKeyRejection,
}

impl ClientHandler {
    pub(crate) fn with_policy(
        host: &str,
        port: u16,
        known_hosts_path: &str,
        policy: HostKeyPolicy,
        rejection: SharedHostKeyRejection,
    ) -> Self {
        Self {
            host: host.to_string(),
            port,
            known_hosts_path: PathBuf::from(known_hosts_path),
            policy,
            rejection,
        }
    }
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &ssh_key::PublicKey,
    ) -> Result<bool, Self::Error> {
        match verify_host_key(
            &self.host,
            self.port,
            server_public_key,
            &self.known_hosts_path,
            self.policy,
        ) {
            Ok(()) => Ok(true),
            Err(rejection) => {
                *self.rejection.lock().expect("host key mutex poisoned") = Some(rejection);
                Ok(false)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// SSH connection establishment
// ---------------------------------------------------------------------------

/// Open an SSH connection to host:port using the given AppConfig for timeout,
/// keepalive, and host-key policy settings. Returns an opaque client handle.
pub(crate) async fn connect_handle_with_known_hosts(
    host: &str,
    port: u16,
    config: &AppConfig,
    known_hosts_path: &Path,
) -> Result<Handle<ClientHandler>> {
    let client_config = client::Config {
        // Keep idle transports (including jumpserver hops) alive with active
        // keepalive pings rather than letting inactivity_timeout drop them.
        keepalive_interval: Some(config.ssh.keepalive_interval),
        inactivity_timeout: config.ssh.inactivity_timeout,
        ..Default::default()
    };
    let rejection = new_shared_rejection();
    let handler = ClientHandler::with_policy(
        host,
        port,
        &known_hosts_path.display().to_string(),
        config.ssh.host_key_policy,
        rejection.clone(),
    );
    let connect = timeout(
        config.ssh.connect_timeout,
        client::connect(Arc::new(client_config), (host, port), handler),
    );
    match connect.await {
        Err(_) => Err(anyhow!("timed out opening SSH connection")),
        Ok(Err(error)) => match take_rejection(&rejection) {
            Some(rejection) => Err(anyhow::Error::new(rejection)),
            None => Err(error.into()),
        },
        Ok(Ok(handle)) => Ok(handle),
    }
}

// ---------------------------------------------------------------------------
// SSH authentication helpers
// ---------------------------------------------------------------------------

/// Authenticate using a public key. If partial success with
/// keyboard-interactive remaining (common for MFA), continue with
/// keyboard-interactive flow using the MFA config or AuthPrompter.
pub(crate) async fn authenticate_with_key(
    handle: &mut Handle<ClientHandler>,
    user: &str,
    identity_file: &str,
    gateway_name: &str,
    mfa: Option<&MfaConfig>,
    pubkey_accepted_algorithms: Option<&str>,
    auth_prompter: Option<&AuthPrompter>,
) -> Result<()> {
    let key = load_secret_key(identity_file, None)
        .with_context(|| format!("failed to load key {}", identity_file))?;
    let hash_alg = preferred_rsa_hash(pubkey_accepted_algorithms, handle).await?;
    let auth = handle
        .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg))
        .await?;
    if auth.success() {
        return Ok(());
    }
    match auth {
        AuthResult::Failure {
            remaining_methods,
            partial_success,
        } if partial_success && remaining_methods.contains(&MethodKind::KeyboardInteractive) => {
            authenticate_keyboard_interactive(handle, user, gateway_name, mfa, auth_prompter)
                .await?;
            info!(user = %user, "SSH keyboard-interactive MFA succeeded");
            Ok(())
        }
        _ => bail!("SSH publickey authentication failed for {}", user),
    }
}

/// Authenticate using a plaintext password.
pub(crate) async fn authenticate_with_password(
    handle: &mut Handle<ClientHandler>,
    user: &str,
    password: &str,
) -> Result<()> {
    let auth = handle.authenticate_password(user, password).await?;
    if auth.success() {
        return Ok(());
    }
    bail!("SSH password authentication failed for {}", user)
}

// ---------------------------------------------------------------------------
// Keyboard-interactive (MFA) flow
// ---------------------------------------------------------------------------

async fn authenticate_keyboard_interactive(
    handle: &mut Handle<ClientHandler>,
    user: &str,
    gateway_name: &str,
    mfa: Option<&MfaConfig>,
    auth_prompter: Option<&AuthPrompter>,
) -> Result<()> {
    let mut reply = handle
        .authenticate_keyboard_interactive_start(user, Option::<String>::None)
        .await?;
    loop {
        match reply {
            KeyboardInteractiveAuthResponse::Success => return Ok(()),
            KeyboardInteractiveAuthResponse::Failure { .. } => {
                bail!(
                    "SSH keyboard-interactive authentication failed for {}",
                    user
                )
            }
            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                let mut responses = Vec::with_capacity(prompts.len());
                for prompt in prompts {
                    let response = if let Some(mfa) = mfa {
                        if !mfa.totp_secret_base32.is_empty() {
                            generate_totp(mfa)?
                        } else if let Some(auth_prompter) = auth_prompter {
                            auth_prompter(AuthPrompt {
                                gateway_name: gateway_name.to_string(),
                                message: prompt.prompt.to_string(),
                                secret: !prompt.echo,
                            })
                            .await?
                        } else {
                            bail!("keyboard-interactive MFA requires an auth prompt handler")
                        }
                    } else if let Some(auth_prompter) = auth_prompter {
                        auth_prompter(AuthPrompt {
                            gateway_name: gateway_name.to_string(),
                            message: prompt.prompt.to_string(),
                            secret: !prompt.echo,
                        })
                        .await?
                    } else {
                        bail!("keyboard-interactive MFA requires an auth prompt handler")
                    };
                    responses.push(response);
                }
                reply = handle
                    .authenticate_keyboard_interactive_respond(responses)
                    .await?;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// TOTP generation
// ---------------------------------------------------------------------------

/// Generate a TOTP code from the given MFA configuration.
/// Only SHA-1 digest is supported (standard TOTP per RFC 6238).
pub fn generate_totp(config: &MfaConfig) -> Result<String> {
    if config.digest.to_ascii_lowercase() != "sha1" {
        bail!("only sha1 TOTP is supported");
    }
    if config.period == 0 {
        bail!("TOTP period must be greater than 0");
    }
    if config.digits == 0 || config.digits > 9 {
        bail!("TOTP digits must be between 1 and 9");
    }
    let secret = Zeroizing::new(
        BASE32_NOPAD
            .decode(config.totp_secret_base32.as_bytes())
            .context("invalid base32 TOTP secret")?,
    );
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before unix epoch")?;
    let counter = now.as_secs() / config.period;
    let mut message = [0u8; 8];
    message.copy_from_slice(&counter.to_be_bytes());
    let mut mac = HmacSha1::new_from_slice(&secret)?;
    mac.update(&message);
    let digest = mac.finalize().into_bytes();
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let value = ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let modulo = 10_u32.pow(config.digits);
    Ok(format!(
        "{:0width$}",
        value % modulo,
        width = config.digits as usize
    ))
}

// ---------------------------------------------------------------------------
// RSA hash negotiation helper
// ---------------------------------------------------------------------------

async fn preferred_rsa_hash(
    pubkey_accepted_algorithms: Option<&str>,
    handle: &Handle<ClientHandler>,
) -> Result<Option<HashAlg>> {
    if wants_legacy_ssh_rsa(pubkey_accepted_algorithms) {
        return Ok(None);
    }
    Ok(handle.best_supported_rsa_hash().await?.flatten())
}

fn wants_legacy_ssh_rsa(pubkey_accepted_algorithms: Option<&str>) -> bool {
    let Some(value) = pubkey_accepted_algorithms else {
        return false;
    };
    value
        .split(',')
        .map(str::trim)
        .any(|item| item == "ssh-rsa" || item == "+ssh-rsa")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_totp_code() {
        let config = MfaConfig {
            totp_secret_base32: "JBSWY3DPEHPK3PXP".to_string(),
            digits: 6,
            period: 30,
            digest: "sha1".to_string(),
        };
        let code = generate_totp(&config).unwrap();
        assert_eq!(code.len(), 6);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn totp_rejects_non_sha1_digest() {
        let config = MfaConfig {
            totp_secret_base32: "JBSWY3DPEHPK3PXP".to_string(),
            digits: 6,
            period: 30,
            digest: "sha256".to_string(),
        };
        let result = generate_totp(&config);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("sha1"));
    }

    #[test]
    fn totp_rejects_invalid_base32() {
        let config = MfaConfig {
            totp_secret_base32: "!!!invalid!!!".to_string(),
            digits: 6,
            period: 30,
            digest: "sha1".to_string(),
        };
        let result = generate_totp(&config);
        assert!(result.is_err());
    }

    #[test]
    fn normalize_paths_defaults() {
        let (id_file, kh_path) = normalize_paths(None, None).unwrap();
        assert!(id_file.contains(".ssh/id_ed25519"));
        assert!(!kh_path.is_empty());
    }

    #[test]
    fn normalize_paths_with_custom_values() {
        let (id_file, kh_path) =
            normalize_paths(Some("/tmp/my_key"), Some("/tmp/known_hosts")).unwrap();
        assert_eq!(id_file, "/tmp/my_key");
        assert_eq!(kh_path, "/tmp/known_hosts");
    }

    // -- Host-key policy enforcement --------------------------------------

    fn random_ed25519_key(_seed: u64) -> ssh_key::PublicKey {
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519)
            .expect("generate key")
            .public_key()
            .clone()
    }

    fn key_fingerprint(key: &ssh_key::PublicKey) -> String {
        key.fingerprint(HashAlg::Sha256).to_string()
    }

    fn key_recorded(path: &Path, key: &ssh_key::PublicKey) -> bool {
        let key_line = key.to_openssh().unwrap();
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .contains(&key_line)
    }

    #[test]
    fn verify_host_key_matrix_covers_policy_and_known_states() {
        let dir = tempfile::tempdir().unwrap();
        let kh = dir.path().join("known_hosts");
        let server_key = random_ed25519_key(1);
        let other_key = random_ed25519_key(2);

        // Unknown + strict: refused, nothing recorded.
        let rejection =
            verify_host_key("h1", 22, &server_key, &kh, HostKeyPolicy::Strict).unwrap_err();
        assert!(matches!(rejection, HostKeyRejection::Unknown { .. }));
        assert!(!key_recorded(&kh, &server_key));

        // Unknown + accept-new: accepted and recorded.
        verify_host_key("h1", 22, &server_key, &kh, HostKeyPolicy::AcceptNew).unwrap();
        assert!(key_recorded(&kh, &server_key));

        // Known under both policies.
        for policy in [HostKeyPolicy::Strict, HostKeyPolicy::AcceptNew] {
            verify_host_key("h1", 22, &server_key, &kh, policy).unwrap();
        }

        // Changed under accept-new: refused with the recorded fingerprint.
        // learn under a second host so h1's entry stays intact, then swap the
        // recorded entry for h1 by re-learning other_key via replace semantics
        // is NOT allowed here — write it directly to simulate a changed key.
        let entry = format!("h1 {}", other_key.to_openssh().unwrap());
        std::fs::write(&kh, format!("{entry}\n")).unwrap();
        let rejection =
            verify_host_key("h1", 22, &server_key, &kh, HostKeyPolicy::AcceptNew).unwrap_err();
        let HostKeyRejection::Changed {
            known_fingerprint,
            fingerprint,
            ..
        } = rejection
        else {
            panic!("expected Changed rejection");
        };
        assert_eq!(fingerprint, key_fingerprint(&server_key));
        assert_eq!(known_fingerprint, key_fingerprint(&other_key));
    }

    #[test]
    fn verify_host_key_reports_unreadable_known_hosts() {
        let dir = tempfile::tempdir().unwrap();
        // A directory where the known_hosts file should be makes every read
        // fail: the key must be refused as Unverifiable, not accepted.
        let kh = dir.path().join("known_hosts");
        std::fs::create_dir(&kh).unwrap();
        let server_key = random_ed25519_key(3);
        for policy in [HostKeyPolicy::Strict, HostKeyPolicy::AcceptNew] {
            let rejection = verify_host_key("h2", 22, &server_key, &kh, policy).unwrap_err();
            assert!(
                matches!(rejection, HostKeyRejection::Unverifiable { .. }),
                "expected Unverifiable under {policy:?}"
            );
        }
    }

    #[test]
    fn host_key_rejection_user_message_carries_prefix_and_hint() {
        let rejection = HostKeyRejection::Unknown {
            host: "nas2".to_string(),
            port: 22,
            algorithm: "ssh-ed25519".to_string(),
            fingerprint: "SHA256:abc".to_string(),
        };
        let message = rejection.user_message(Some("xho host trust nas2"));
        assert!(message.starts_with("[host key] "));
        assert!(message.contains("nas2:22"));
        assert!(message.contains("SHA256:abc"));
        assert!(message.contains("xho host trust nas2"));

        let changed = HostKeyRejection::Changed {
            host: "nas2".to_string(),
            port: 22,
            algorithm: "ssh-ed25519".to_string(),
            fingerprint: "SHA256:new".to_string(),
            known_fingerprint: "SHA256:old".to_string(),
        };
        let message = changed.user_message(Some("xho host trust nas2"));
        assert!(message.starts_with("[host key] "));
        assert!(message.contains("SHA256:old"));
        assert!(message.contains("SHA256:new"));
        assert!(message.contains("--replace"));
    }

    #[test]
    fn replace_known_host_rewrites_only_the_matching_host() {
        let dir = tempfile::tempdir().unwrap();
        let kh = dir.path().join("known_hosts");
        let server_key = random_ed25519_key(4);
        let stale_key = random_ed25519_key(5);
        let untouched_key = random_ed25519_key(6);
        trust_known_host("other", 22, &untouched_key, &kh).unwrap();
        trust_known_host("h3", 22, &stale_key, &kh).unwrap();

        replace_known_host("h3", 22, &server_key, &kh).unwrap();

        let content = std::fs::read_to_string(&kh).unwrap();
        assert!(content.contains(&server_key.to_openssh().unwrap()));
        assert!(!content.contains(&stale_key.to_openssh().unwrap()));
        assert!(content.contains(&untouched_key.to_openssh().unwrap()));
        // Re-inspecting now reports the new key as Known.
        assert_eq!(
            inspect_known_host("h3", 22, &server_key, &kh).unwrap(),
            KnownHostState::Known
        );
    }

    #[test]
    fn non_standard_ports_use_bracketed_known_hosts_entries() {
        let dir = tempfile::tempdir().unwrap();
        let kh = dir.path().join("known_hosts");
        let server_key = random_ed25519_key(7);
        trust_known_host("h4", 2222, &server_key, &kh).unwrap();
        let content = std::fs::read_to_string(&kh).unwrap();
        assert!(content.contains("[h4]:2222"));
        assert_eq!(
            inspect_known_host("h4", 2222, &server_key, &kh).unwrap(),
            KnownHostState::Known
        );
    }
}
