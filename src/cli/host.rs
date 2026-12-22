use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use russh::keys::ssh_key::HashAlg;
use toml_edit::{ArrayOfTables, DocumentMut, Item, Table, value};

use crate::config::{
    AppConfig, GatewayConfig, RESERVED_NAMES, XhodGatewayConfig, default_config_path,
};
use crate::daemon::gateway::GatewayKind;
use crate::daemon::gateway::auth::{
    KnownHostState, fetch_host_key, inspect_known_host, normalize_paths as normalize_remote_paths,
    parse_remote_target, trust_known_host,
};
use crate::exit_codes::XhoError;
use crate::protocol::{self, rpc};

use super::args::{HostCommand, OutputFormat};
use super::bootstrap::bootstrap_authorize;
use super::client::{ClientAccess, connect_data_client};
use super::prompt::{prompt_for_auth_input, prompt_for_confirmation};
use crate::types::{AddressDefaults, RemoteAddress};

pub(crate) async fn run_host_command(
    command: HostCommand,
    output_format: OutputFormat,
) -> Result<i32> {
    match command {
        HostCommand::Add {
            name,
            address,
            identity_file,
            known_hosts,
            accept_new_host_key,
            fingerprint,
            token,
        } => {
            remote_connect(RemoteConnectOptions {
                name,
                address,
                identity_file_override: identity_file,
                known_hosts_override: known_hosts,
                accept_new_host_key,
                expected_fingerprint: fingerprint,
                token_arg: token,
                output_format,
            })
            .await
        }
        HostCommand::Login { name, token } => remote_login(name, token, output_format).await,
        HostCommand::Remove { name } => remote_remove(name, output_format).await,
        HostCommand::List => remote_list(output_format),
        HostCommand::Trust {
            target,
            fingerprint,
            replace,
        } => remote_trust(target, fingerprint, replace, output_format).await,
    }
}

/// `xho host trust <TARGET>` — inspect a target's host-key trust state and,
/// after confirmation, record (or with `--replace`, replace) it in the
/// daemon's known_hosts file. The target resolves like `xho exec`.
async fn remote_trust(
    target: String,
    fingerprint: Option<String>,
    replace: bool,
    output_format: OutputFormat,
) -> Result<i32> {
    let mut client = connect_data_client(ClientAccess::AutoStart).await?;

    let query = client
        .trust_host_key(rpc::TrustHostKeyRequest {
            target: target.clone(),
            fingerprint: fingerprint.clone().unwrap_or_default(),
            accept_new: false,
            replace: false,
        })
        .await
        .map_err(|status| anyhow!(status.message().to_string()))?;
    let outcome = protocol::trust_outcome_from_rpc(query.into_inner());

    match outcome.state {
        protocol::TrustState::Known => {
            if matches!(output_format, OutputFormat::Json) {
                println!(
                    "{}",
                    serde_json::json!({
                        "state": "known",
                        "host": outcome.host,
                        "port": outcome.port,
                        "algorithm": outcome.algorithm,
                        "fingerprint": outcome.fingerprint,
                        "known_hosts_path": outcome.known_hosts_path,
                    })
                );
            } else {
                println!(
                    "trusted: {}:{} ({} {}) in {}",
                    outcome.host,
                    outcome.port,
                    outcome.algorithm,
                    outcome.fingerprint,
                    outcome.known_hosts_path
                );
            }
            Ok(0)
        }
        protocol::TrustState::Unknown => {
            eprintln!(
                "The authenticity of host '{}:{}' can't be established.",
                outcome.host, outcome.port
            );
            eprintln!(
                "{} key fingerprint is {}.",
                outcome.algorithm, outcome.fingerprint
            );
            if !prompt_for_confirmation("trust this host key", false)? {
                if matches!(output_format, OutputFormat::Json) {
                    println!("{}", serde_json::json!({ "state": "rejected" }));
                } else {
                    eprintln!("host key not trusted");
                }
                return Ok(1);
            }
            let recorded = client
                .trust_host_key(rpc::TrustHostKeyRequest {
                    target: target.clone(),
                    fingerprint: outcome.fingerprint.clone(),
                    accept_new: true,
                    replace: false,
                })
                .await
                .map_err(|status| anyhow!(status.message().to_string()))?;
            let recorded = protocol::trust_outcome_from_rpc(recorded.into_inner());
            if matches!(output_format, OutputFormat::Json) {
                println!(
                    "{}",
                    serde_json::json!({
                        "state": "added",
                        "host": recorded.host,
                        "port": recorded.port,
                        "algorithm": recorded.algorithm,
                        "fingerprint": recorded.fingerprint,
                        "known_hosts_path": recorded.known_hosts_path,
                    })
                );
            } else {
                println!(
                    "host key added: {}:{} ({} {}) in {}",
                    recorded.host,
                    recorded.port,
                    recorded.algorithm,
                    recorded.fingerprint,
                    recorded.known_hosts_path
                );
            }
            Ok(0)
        }
        protocol::TrustState::Changed => {
            eprintln!(
                "host key for {}:{} changed: recorded {}, offered {} {}",
                outcome.host,
                outcome.port,
                outcome.known_fingerprint,
                outcome.algorithm,
                outcome.fingerprint
            );
            if !replace {
                if matches!(output_format, OutputFormat::Json) {
                    println!(
                        "{}",
                        serde_json::json!({
                            "state": "changed",
                            "host": outcome.host,
                            "port": outcome.port,
                            "known_fingerprint": outcome.known_fingerprint,
                            "fingerprint": outcome.fingerprint,
                        })
                    );
                } else {
                    eprintln!("re-trust with: xho host trust {target} --replace");
                }
                return Ok(1);
            }
            if !prompt_for_confirmation("replace the recorded host key", false)? {
                if matches!(output_format, OutputFormat::Json) {
                    println!("{}", serde_json::json!({ "state": "rejected" }));
                } else {
                    eprintln!("host key not replaced");
                }
                return Ok(1);
            }
            let recorded = client
                .trust_host_key(rpc::TrustHostKeyRequest {
                    target: target.clone(),
                    fingerprint: outcome.fingerprint.clone(),
                    accept_new: false,
                    replace: true,
                })
                .await
                .map_err(|status| anyhow!(status.message().to_string()))?;
            let recorded = protocol::trust_outcome_from_rpc(recorded.into_inner());
            if matches!(output_format, OutputFormat::Json) {
                println!(
                    "{}",
                    serde_json::json!({
                        "state": "replaced",
                        "host": recorded.host,
                        "port": recorded.port,
                        "algorithm": recorded.algorithm,
                        "fingerprint": recorded.fingerprint,
                        "known_hosts_path": recorded.known_hosts_path,
                    })
                );
            } else {
                println!(
                    "host key replaced: {}:{} ({} {}) in {}",
                    recorded.host,
                    recorded.port,
                    recorded.algorithm,
                    recorded.fingerprint,
                    recorded.known_hosts_path
                );
            }
            Ok(0)
        }
        state @ (protocol::TrustState::Added | protocol::TrustState::Replaced) => {
            anyhow::bail!("unexpected trust state {state:?} for a query-only request")
        }
    }
}

/// Resolve a token: use `--token` if given, otherwise prompt interactively.
/// Empty / whitespace-only input maps to `None` (skip bootstrap).
fn resolve_token(token_arg: Option<String>, prompt_label: &str) -> Result<Option<String>> {
    match token_arg {
        Some(t) => {
            let trimmed = t.trim().to_string();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed))
            }
        }
        None => {
            let raw = prompt_for_auth_input(prompt_label, true)?;
            let trimmed = raw.trim().to_string();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed))
            }
        }
    }
}

struct RemoteConnectOptions {
    name: String,
    address: String,
    identity_file_override: Option<String>,
    known_hosts_override: Option<String>,
    accept_new_host_key: bool,
    expected_fingerprint: Option<String>,
    token_arg: Option<String>,
    output_format: OutputFormat,
}

async fn remote_connect(opts: RemoteConnectOptions) -> Result<i32> {
    let RemoteConnectOptions {
        name,
        address,
        identity_file_override,
        known_hosts_override,
        accept_new_host_key,
        expected_fingerprint,
        token_arg,
        output_format,
    } = opts;
    // --- Step 1: Validate <name> against RESERVED_NAMES ---
    if RESERVED_NAMES.contains(&name.as_str()) {
        return Err(XhoError::UsageError(format!(
            "name '{}' is reserved (reserved names: {:?})",
            name, RESERVED_NAMES
        ))
        .into());
    }

    // --- Step 2: Validate <name> against existing gateway names ---
    // Load the daemon config to check for name collisions (propagate parse errors).
    let config_path = default_config_path();
    let config = AppConfig::load(Some(&config_path))
        .with_context(|| format!("failed to load config {}", config_path.display()))?;
    if let Some(entry) = config.gateways.iter().find(|g| g.name() == name) {
        return Err(XhoError::UsageError(format!(
            "name '{}' is already used by a {:?} gateway",
            name,
            entry.gateway_kind()
        ))
        .into());
    }

    // --- Step 3: Parse <address> via RemoteAddress::parse ---
    let defaults = AddressDefaults {
        user: "xho".to_string(),
        port: 12222,
    };
    let remote_addr = RemoteAddress::parse(&address, &defaults)
        .map_err(|e| XhoError::UsageError(format!("invalid address '{}': {}", address, e)))?;

    // --- Step 4: SSH host-key trust flow ---
    let (identity_file, known_hosts_path) = normalize_remote_paths(
        identity_file_override.as_deref(),
        known_hosts_override.as_deref(),
    )?;

    let target = parse_remote_target(&remote_addr.format())?;
    let public_key = fetch_host_key(&target.host, target.port).await?;
    let state = inspect_known_host(
        &target.host,
        target.port,
        &public_key,
        &std::path::PathBuf::from(&known_hosts_path),
    )?;
    if let Some(expected) = expected_fingerprint.as_deref() {
        let actual = public_key.fingerprint(HashAlg::Sha256).to_string();
        if expected != actual {
            bail!(
                "host key fingerprint mismatch: expected {}, got {}",
                expected,
                actual
            );
        }
    }
    match state {
        KnownHostState::Known => {}
        KnownHostState::Unknown {
            algorithm,
            fingerprint: actual_fingerprint,
        } => {
            eprintln!(
                "The authenticity of host '{}' can't be established.",
                target.address()
            );
            eprintln!("{} key fingerprint is {}.", algorithm, actual_fingerprint);
            if expected_fingerprint.is_none()
                && !accept_new_host_key
                && !prompt_for_confirmation("trust this host key and continue", false)?
            {
                bail!("host key not trusted");
            }
            trust_known_host(
                &target.host,
                target.port,
                &public_key,
                &std::path::PathBuf::from(&known_hosts_path),
            )?;
        }
        KnownHostState::Changed {
            algorithm,
            fingerprint: actual_fingerprint,
            known_fingerprint,
        } => {
            bail!(
                "host key for {} changed: recorded {}, offered {} {}; re-trust with xho host trust {} --replace",
                target.address(),
                known_fingerprint,
                algorithm,
                actual_fingerprint,
                name,
            );
        }
    }

    // --- Step 5: Bootstrap (auto-append the local public key) ---
    // The bootstrap happens BEFORE we persist the gateway so a failed token
    // leaves the local config untouched (no half-configured entry).
    let token = resolve_token(token_arg, "token for remote xhod (empty to skip bootstrap)")?;
    if let Some(token) = token {
        bootstrap_authorize(
            &remote_addr.format(),
            &token,
            Path::new(&identity_file),
            Path::new(&known_hosts_path),
        )
        .await?;
    } else {
        eprintln!(
            "warning: no token provided; skipping authorized_keys bootstrap. \
             Future `xho exec`/`xho ls` calls will be rejected until the key is \
             added manually or via `xho host login`."
        );
    }

    // --- Step 6: Surgically persist the new entry using toml_edit ---
    let new_entry = XhodGatewayConfig {
        name: name.clone(),
        address: remote_addr.format(),
        identity_file: identity_file.clone(),
        known_hosts_path: known_hosts_path.clone(),
    };
    persist_added_xhod_gateway(&config_path, &new_entry)?;

    // --- Step 7: Best-effort live reload on a running daemon ---
    notify_daemon_gateway_added(&new_entry).await;

    if matches!(output_format, OutputFormat::Json) {
        println!(
            "{}",
            serde_json::json!({
                "action": "add",
                "name": name,
                "address": target.address(),
            })
        );
    } else {
        println!(
            "added remote '{}' at {} and trusted host key",
            name,
            target.address()
        );
    }
    Ok(0)
}

/// `xho host login <name>` — re-run the bootstrap against an existing gateway.
/// Reads the gateway's address/identity_file from config, prompts for a token
/// (or accepts `--token`), and calls `bootstrap_authorize`. Does not modify
/// the config file.
async fn remote_login(
    name: String,
    token_arg: Option<String>,
    output_format: OutputFormat,
) -> Result<i32> {
    let config_path = default_config_path();
    let config = AppConfig::load(Some(&config_path))
        .with_context(|| format!("failed to load config {}", config_path.display()))?;
    let entry = config.gateways.iter().find(|g| g.name() == name);
    let Some(entry) = entry else {
        return Err(XhoError::TargetNotFound(format!("no gateway named '{name}'")).into());
    };
    if entry.gateway_kind() != GatewayKind::Xhod {
        return Err(XhoError::UsageError(format!(
            "'{}' is a {:?} gateway; login only supports xhod",
            name,
            entry.gateway_kind()
        ))
        .into());
    }
    let GatewayConfig::Xhod(c) = entry else {
        unreachable!("gateway_kind == Xhod implies Xhod variant");
    };
    let address = c.address.clone();
    let identity_file = c.identity_file.clone();
    let known_hosts_path = if c.known_hosts_path.is_empty() {
        crate::config::default_known_hosts_path()
    } else {
        std::path::PathBuf::from(&c.known_hosts_path)
    };
    let token = resolve_token(token_arg, "token for remote xhod")?;
    let Some(token) = token else {
        eprintln!("error: a token is required for `host login` (empty input aborted)");
        return Ok(1);
    };
    bootstrap_authorize(
        &address,
        &token,
        Path::new(&identity_file),
        &known_hosts_path,
    )
    .await?;
    if matches!(output_format, OutputFormat::Json) {
        println!(
            "{}",
            serde_json::json!({ "action": "login", "name": name, "address": address })
        );
    }
    Ok(0)
}

async fn remote_remove(name: String, output_format: OutputFormat) -> Result<i32> {
    let config_path = default_config_path();
    let config = AppConfig::load(Some(&config_path))
        .with_context(|| format!("failed to load config {}", config_path.display()))?;

    // Find the entry with the given name
    let entry = config.gateways.iter().find(|g| g.name() == name);

    match entry {
        None => Err(XhoError::TargetNotFound(format!(
            "name '{}' not found in gateways configuration",
            name
        ))
        .into()),
        Some(entry) if entry.gateway_kind() != GatewayKind::Xhod => {
            Err(XhoError::UsageError(format!(
                "name '{}' is a {:?} gateway; quick-remove only manages xhod entries",
                name,
                entry.gateway_kind()
            ))
            .into())
        }
        Some(_) => {
            persist_removed_gateway(&config_path, &name)?;
            notify_daemon_gateway_removed(&name).await;
            if matches!(output_format, OutputFormat::Json) {
                println!(
                    "{}",
                    serde_json::json!({ "action": "remove", "name": name })
                );
            } else {
                println!("removed remote '{}'", name);
            }
            Ok(0)
        }
    }
}

fn remote_list(output_format: OutputFormat) -> Result<i32> {
    let config_path = default_config_path();
    let config = AppConfig::load(Some(&config_path))
        .with_context(|| format!("failed to load config {}", config_path.display()))?;

    if matches!(output_format, OutputFormat::Json) {
        let gateways: Vec<_> = config
            .gateways
            .iter()
            .map(|entry| {
                let address = match entry {
                    GatewayConfig::Xhod(c) => c.address.clone(),
                    GatewayConfig::Jumpserver(c) => format!("{}:{}", c.host, c.port),
                    GatewayConfig::Direct(c) => format!("{}:{}", c.host, c.port),
                };
                serde_json::json!({
                    "name": entry.name(),
                    "kind": entry.gateway_kind().to_string(),
                    "address": address,
                })
            })
            .collect();
        println!("{}", serde_json::json!({ "gateways": gateways }));
        return Ok(0);
    }

    if config.gateways.is_empty() {
        return Ok(0);
    }

    println!("{:<10}  {:<12}  ADDRESS", "NAME", "KIND");
    for entry in &config.gateways {
        let address = match entry {
            GatewayConfig::Xhod(c) => c.address.clone(),
            GatewayConfig::Jumpserver(c) => format!("{}:{}", c.host, c.port),
            GatewayConfig::Direct(c) => format!("{}:{}", c.host, c.port),
        };
        println!(
            "{:<10}  {:<12}  {}",
            entry.name(),
            entry.gateway_kind(),
            address
        );
    }

    Ok(0)
}

/// Surgically append an `[[gateways]]` entry of kind `xhod` to `config_path`
/// via `toml_edit`, preserving all existing comments/formatting and writing
/// atomically with owner-only permissions (never serializing `AppConfig` or
/// ambient env secrets).
fn persist_added_xhod_gateway(config_path: &Path, entry: &XhodGatewayConfig) -> Result<()> {
    let mut doc = load_or_create_doc(config_path)?;
    let mut table = Table::new();
    table["kind"] = value("xhod");
    table["name"] = value(entry.name.as_str());
    table["address"] = value(entry.address.as_str());
    if !entry.identity_file.is_empty() {
        table["identity_file"] = value(entry.identity_file.as_str());
    }
    if !entry.known_hosts_path.is_empty() {
        table["known_hosts_path"] = value(entry.known_hosts_path.as_str());
    }

    match doc.get_mut("gateways") {
        Some(Item::ArrayOfTables(arr)) => {
            arr.push(table);
        }
        _ => {
            let mut arr = ArrayOfTables::new();
            arr.push(table);
            doc["gateways"] = Item::ArrayOfTables(arr);
        }
    }

    crate::secure_fs::atomic_write_secure(config_path, doc.to_string().as_bytes())
        .with_context(|| format!("failed to write {}", config_path.display()))
}

/// Surgically remove a named `[[gateways]]` entry from `config_path` via
/// `toml_edit` and persist atomically with owner-only permissions.
fn persist_removed_gateway(config_path: &Path, name: &str) -> Result<()> {
    let mut doc = load_or_create_doc(config_path)?;
    if let Some(arr) = doc
        .get_mut("gateways")
        .and_then(Item::as_array_of_tables_mut)
    {
        arr.retain(|t| t.get("name").and_then(Item::as_str) != Some(name));
    }
    crate::secure_fs::atomic_write_secure(config_path, doc.to_string().as_bytes())
        .with_context(|| format!("failed to write {}", config_path.display()))
}

fn load_or_create_doc(path: &Path) -> Result<DocumentMut> {
    if !path.exists() {
        return Ok(DocumentMut::new());
    }
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    raw.parse::<DocumentMut>()
        .with_context(|| format!("failed to parse {}", path.display()))
}

async fn notify_daemon_gateway_added(entry: &XhodGatewayConfig) {
    if signal_running_daemon_sighup() {
        return;
    }
    if let Ok(mut client) = connect_data_client(ClientAccess::NoAutoStart).await {
        let _ = client
            .update_config(rpc::UpdateConfigRequest {
                mutation_type: "add_gateway".to_string(),
                name: entry.name.clone(),
                kind: "xhod".to_string(),
                address: entry.address.clone(),
                identity_file: entry.identity_file.clone(),
                known_hosts_path: entry.known_hosts_path.clone(),
            })
            .await;
    }
}

async fn notify_daemon_gateway_removed(name: &str) {
    if signal_running_daemon_sighup() {
        return;
    }
    if let Ok(mut client) = connect_data_client(ClientAccess::NoAutoStart).await {
        let _ = client
            .update_config(rpc::UpdateConfigRequest {
                mutation_type: "remove_gateway".to_string(),
                name: name.to_string(),
                kind: String::new(),
                address: String::new(),
                identity_file: String::new(),
                known_hosts_path: String::new(),
            })
            .await;
    }
}

/// On Unix, send `SIGHUP` to the running daemon (if its PID is recorded in
/// `xhod.lock` or `xhod.tcp`) so it reloads `config.toml` directly from disk.
#[cfg(unix)]
fn signal_running_daemon_sighup() -> bool {
    let Ok(client_cfg) = crate::config::ClientConfig::load() else {
        return false;
    };
    let Ok(endpoint) = super::local_conn::LocalEndpoint::resolve(&client_cfg, None) else {
        return false;
    };
    let Some(pid) = super::local_conn::read_known_daemon_pid(&endpoint) else {
        return false;
    };
    if !super::local_conn::is_process_alive(pid) {
        return false;
    }
    unsafe { libc::kill(pid as libc::pid_t, libc::SIGHUP) == 0 }
}

#[cfg(not(unix))]
fn signal_running_daemon_sighup() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_add_preserves_comments_and_never_leaks_openai_api_key() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            "# User header comment\n[server]\nlog_level = \"debug\" # keep this\n",
        )
        .unwrap();

        let prev = std::env::var_os("OPENAI_API_KEY");
        // SAFETY: test-only env variable check.
        unsafe {
            std::env::set_var("OPENAI_API_KEY", "sk-must-never-leak-into-config");
        }

        let entry = XhodGatewayConfig {
            name: "prod".to_string(),
            address: "xho@10.0.0.1:12222".to_string(),
            identity_file: "~/.ssh/id_ed25519".to_string(),
            known_hosts_path: "~/.xho/known_hosts".to_string(),
        };
        persist_added_xhod_gateway(&cfg_path, &entry).unwrap();

        unsafe {
            match prev {
                Some(v) => std::env::set_var("OPENAI_API_KEY", v),
                None => std::env::remove_var("OPENAI_API_KEY"),
            }
        }

        let updated = std::fs::read_to_string(&cfg_path).unwrap();
        assert!(updated.contains("# User header comment"));
        assert!(updated.contains("# keep this"));
        assert!(updated.contains("name = \"prod\""));
        assert!(updated.contains("address = \"xho@10.0.0.1:12222\""));
        assert!(!updated.contains("sk-must-never-leak-into-config"));
        assert!(!updated.contains("api_key"));
    }

    #[test]
    fn host_remove_preserves_comments_and_other_gateways() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            r#"# My config
[[gateways]]
kind = "xhod"
name = "keep-me"
address = "xho@10.0.0.1:12222"

[[gateways]]
kind = "xhod"
name = "drop-me"
address = "xho@10.0.0.2:12222"
"#,
        )
        .unwrap();

        persist_removed_gateway(&cfg_path, "drop-me").unwrap();
        let updated = std::fs::read_to_string(&cfg_path).unwrap();
        assert!(updated.contains("# My config"));
        assert!(updated.contains("keep-me"));
        assert!(!updated.contains("drop-me"));
    }
}
