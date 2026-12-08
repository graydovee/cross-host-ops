use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use russh::keys::ssh_key::HashAlg;

use crate::config::{
    AppConfig, GatewayConfig, RESERVED_NAMES, XhodGatewayConfig, default_config_path,
};
use crate::daemon::gateway::GatewayKind;
use crate::daemon::gateway::auth::{
    KnownHostState, fetch_host_key, inspect_known_host, normalize_paths as normalize_remote_paths,
    parse_remote_target, trust_known_host,
};
use crate::protocol::{self, rpc};

use super::args::HostCommand;
use super::bootstrap::bootstrap_authorize;
use super::client::{ClientAccess, connect_data_client};
use super::prompt::{prompt_for_auth_input, prompt_for_confirmation};
use crate::types::{AddressDefaults, RemoteAddress};

pub(crate) async fn run_host_command(command: HostCommand) -> Result<i32> {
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
            remote_connect(
                name,
                address,
                identity_file,
                known_hosts,
                accept_new_host_key,
                fingerprint,
                token,
            )
            .await
        }
        HostCommand::Login { name, token } => remote_login(name, token).await,
        HostCommand::Remove { name } => remote_remove(name).await,
        HostCommand::List => remote_list(),
        HostCommand::Trust {
            target,
            fingerprint,
            replace,
        } => remote_trust(target, fingerprint, replace).await,
    }
}

/// `xho host trust <TARGET>` — inspect a target's host-key trust state and,
/// after confirmation, record (or with `--replace`, replace) it in the
/// daemon's known_hosts file. The target resolves like `xho exec`.
async fn remote_trust(target: String, fingerprint: Option<String>, replace: bool) -> Result<i32> {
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
            println!(
                "trusted: {}:{} ({} {}) in {}",
                outcome.host,
                outcome.port,
                outcome.algorithm,
                outcome.fingerprint,
                outcome.known_hosts_path
            );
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
                eprintln!("host key not trusted");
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
            println!(
                "host key added: {}:{} ({} {}) in {}",
                recorded.host,
                recorded.port,
                recorded.algorithm,
                recorded.fingerprint,
                recorded.known_hosts_path
            );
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
                eprintln!("re-trust with: xho host trust {target} --replace");
                return Ok(1);
            }
            if !prompt_for_confirmation("replace the recorded host key", false)? {
                eprintln!("host key not replaced");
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
            println!(
                "host key replaced: {}:{} ({} {}) in {}",
                recorded.host,
                recorded.port,
                recorded.algorithm,
                recorded.fingerprint,
                recorded.known_hosts_path
            );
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

async fn remote_connect(
    name: String,
    address: String,
    identity_file_override: Option<String>,
    known_hosts_override: Option<String>,
    accept_new_host_key: bool,
    expected_fingerprint: Option<String>,
    token_arg: Option<String>,
) -> Result<i32> {
    // --- Step 1: Validate <name> against RESERVED_NAMES ---
    if RESERVED_NAMES.contains(&name.as_str()) {
        eprintln!(
            "error: name '{}' is reserved (reserved names: {:?})",
            name, RESERVED_NAMES
        );
        return Ok(1);
    }

    // --- Step 2: Validate <name> against existing gateway names ---
    // Load the daemon config to check for name collisions.
    let config_path = default_config_path();
    let config = AppConfig::load(Some(&config_path))
        .with_context(|| format!("failed to load config {}", config_path.display()))?;
    if let Some(entry) = config.gateways.iter().find(|g| g.name() == name) {
        eprintln!(
            "error: name '{}' is already used by a {:?} gateway",
            name,
            entry.gateway_kind()
        );
        return Ok(1);
    }

    // --- Step 3: Parse <address> via RemoteAddress::parse ---
    let defaults = AddressDefaults {
        user: "xho".to_string(),
        port: 12222,
    };
    let remote_addr = match RemoteAddress::parse(&address, &defaults) {
        Ok(addr) => addr,
        Err(e) => {
            eprintln!("error: invalid address '{}': {}", address, e);
            return Ok(1);
        }
    };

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

    // --- Step 6: Persist the new entry to the config file ---
    let new_entry = GatewayConfig::Xhod(XhodGatewayConfig {
        name: name.clone(),
        address: remote_addr.format(),
        identity_file: identity_file.clone(),
        known_hosts_path: known_hosts_path.clone(),
    });

    // Re-load config to persist (avoid stale state)
    let mut config = AppConfig::load(Some(&config_path))
        .with_context(|| format!("failed to reload config {}", config_path.display()))?;
    config.gateways.push(new_entry);

    // Write the updated config atomically
    let raw = toml::to_string_pretty(&config).context("failed to serialize config")?;
    if let Some(parent) = config_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    std::fs::write(&config_path, raw)
        .with_context(|| format!("failed to write {}", config_path.display()))?;

    println!(
        "added remote '{}' at {} and trusted host key",
        name,
        target.address()
    );
    Ok(0)
}

/// `xho host login <name>` — re-run the bootstrap against an existing gateway.
/// Reads the gateway's address/identity_file from config, prompts for a token
/// (or accepts `--token`), and calls `bootstrap_authorize`. Does not modify
/// the config file.
async fn remote_login(name: String, token_arg: Option<String>) -> Result<i32> {
    let config_path = default_config_path();
    let config = AppConfig::load(Some(&config_path)).unwrap_or_default();
    let entry = config.gateways.iter().find(|g| g.name() == name);
    let Some(entry) = entry else {
        eprintln!("error: no gateway named '{name}'");
        return Ok(127);
    };
    if entry.gateway_kind() != GatewayKind::Xhod {
        eprintln!(
            "error: '{}' is a {:?} gateway; login only supports xhod",
            name,
            entry.gateway_kind()
        );
        return Ok(1);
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
    Ok(0)
}

async fn remote_remove(name: String) -> Result<i32> {
    let config_path = default_config_path();
    let config = AppConfig::load(Some(&config_path)).unwrap_or_default();

    // Find the entry with the given name
    let entry = config.gateways.iter().find(|g| g.name() == name);

    match entry {
        None => {
            eprintln!("error: name '{}' not found in gateways configuration", name);
            Ok(1)
        }
        Some(entry) if entry.gateway_kind() != GatewayKind::Xhod => {
            eprintln!(
                "error: name '{}' is a {:?} gateway; quick-remove only manages xhod entries",
                name,
                entry.gateway_kind()
            );
            Ok(1)
        }
        Some(_) => {
            // Remove the entry and persist
            let mut config = config;
            config.gateways.retain(|g| g.name() != name);

            let raw = toml::to_string_pretty(&config).context("failed to serialize config")?;
            if let Some(parent) = config_path.parent() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("failed to create {}", parent.display()))?;
            }
            std::fs::write(&config_path, raw)
                .with_context(|| format!("failed to write {}", config_path.display()))?;

            println!("removed remote '{}'", name);
            Ok(0)
        }
    }
}

fn remote_list() -> Result<i32> {
    let config_path = default_config_path();
    let config = AppConfig::load(Some(&config_path)).unwrap_or_default();

    if config.gateways.is_empty() {
        return Ok(0);
    }

    println!("{:<10}  {:<12}  {}", "NAME", "KIND", "ADDRESS");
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
