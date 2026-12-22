use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use russh::keys::ssh_key::{self, LineEnding};
use tokio::fs;
use toml_edit::{ArrayOfTables, DocumentMut, Item, Table, value};
use tracing::info;
use zeroize::Zeroizing;

use crate::config::XhodGatewayConfig;
use crate::secure_fs;

pub(crate) async fn ensure_remote_parent(config: &crate::config::RemoteServerConfig) -> Result<()> {
    let host_parent = Path::new(&config.host_key_path)
        .parent()
        .ok_or_else(|| anyhow!("invalid host key path {}", config.host_key_path))?;
    fs::create_dir_all(host_parent).await?;
    let auth_parent = Path::new(&config.authorized_keys_path)
        .parent()
        .ok_or_else(|| {
            anyhow!(
                "invalid authorized_keys path {}",
                config.authorized_keys_path
            )
        })?;
    fs::create_dir_all(auth_parent).await?;
    Ok(())
}

/// Ensure an Ed25519 SSH host private key exists at `path`.
///
/// Generates the key in memory and writes it via [`secure_fs::atomic_write_secure_async`]
/// so the key file is created directly with owner-only permissions (`0o600` on
/// Unix, owner-only SDDL DACL on Windows) without any world-readable TOCTOU window.
pub(crate) async fn ensure_host_key_file(path: &Path, comment: &str) -> Result<()> {
    if path.exists() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).await?;
    }
    let comment = comment.to_string();
    let pem: Zeroizing<String> =
        tokio::task::spawn_blocking(move || -> Result<Zeroizing<String>> {
            let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
            let mut key = ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519)
                .context("failed to generate Ed25519 host key")?;
            key.set_comment(comment);
            key.to_openssh(LineEnding::LF)
                .context("failed to encode Ed25519 host key")
        })
        .await
        .context("host key generation task failed")??;

    // Re-check right before writing in case another process raced before the
    // instance lock or external setup created the key.
    if path.exists() {
        return Ok(());
    }
    secure_fs::atomic_write_secure_async(path.to_path_buf(), pem.as_bytes().to_vec())
        .await
        .with_context(|| format!("failed to write host key {}", path.display()))?;
    Ok(())
}

pub(crate) async fn ensure_remote_host_key(
    config: &crate::config::RemoteServerConfig,
) -> Result<()> {
    ensure_host_key_file(Path::new(&config.host_key_path), "xhod host key").await
}

/// Surgically append a `[[gateways]]` (`type = "xhod"`) entry to `config_path`
/// using `toml_edit`, preserving user comments, formatting, and unrelated
/// sections without serializing in-memory `AppConfig` defaults or env secrets.
pub(crate) async fn add_xhod_gateway_to_config_file(
    config_path: &Path,
    entry: &XhodGatewayConfig,
) -> Result<()> {
    let path = config_path.to_path_buf();
    let entry_owned = entry.clone();
    tokio::task::spawn_blocking(move || {
        edit_config_doc(&path, |doc| insert_xhod_gateway(doc, &entry_owned))
    })
    .await
    .context("config edit task failed")??;
    info!(
        config_path = %config_path.display(),
        gateway = %entry.name,
        "added xhod gateway to config atomically via toml_edit"
    );
    Ok(())
}

/// Surgically remove a named `[[gateways]]` entry from `config_path` using
/// `toml_edit`, preserving user comments, formatting, and unrelated sections.
/// Returns `Ok(true)` if an entry was removed, `Ok(false)` if not found.
pub(crate) async fn remove_gateway_from_config_file(
    config_path: &Path,
    name: &str,
) -> Result<bool> {
    let path = config_path.to_path_buf();
    let name_owned = name.to_string();
    let removed = tokio::task::spawn_blocking(move || {
        let mut did_remove = false;
        edit_config_doc(&path, |doc| {
            did_remove = remove_gateway_entry(doc, &name_owned);
            Ok(())
        })?;
        Ok::<bool, anyhow::Error>(did_remove)
    })
    .await
    .context("config edit task failed")??;
    if removed {
        info!(
            config_path = %config_path.display(),
            gateway = %name,
            "removed gateway from config atomically via toml_edit"
        );
    }
    Ok(removed)
}

fn edit_config_doc<F>(config_path: &Path, mutate: F) -> Result<()>
where
    F: FnOnce(&mut DocumentMut) -> Result<()>,
{
    let raw = match std::fs::read_to_string(config_path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("failed to read config {}", config_path.display()));
        }
    };
    let mut doc: DocumentMut = raw
        .parse()
        .with_context(|| format!("failed to parse config TOML {}", config_path.display()))?;
    mutate(&mut doc)?;
    let rendered = doc.to_string();
    secure_fs::atomic_write_secure(config_path, rendered.as_bytes())
        .with_context(|| format!("failed to write config {}", config_path.display()))?;
    Ok(())
}

fn insert_xhod_gateway(doc: &mut DocumentMut, entry: &XhodGatewayConfig) -> Result<()> {
    if let Some(arr) = doc.get("gateways").and_then(Item::as_array_of_tables)
        && arr
            .iter()
            .any(|t| t.get("name").and_then(Item::as_str) == Some(entry.name.as_str()))
    {
        bail!(
            "name '{}' is already used by an existing gateway",
            entry.name
        );
    }

    let mut table = Table::new();
    table.insert("name", value(entry.name.as_str()));
    table.insert("kind", value("xhod"));
    table.insert("address", value(entry.address.as_str()));
    if !entry.identity_file.is_empty() {
        table.insert("identity_file", value(entry.identity_file.as_str()));
    }
    if !entry.known_hosts_path.is_empty() {
        table.insert("known_hosts_path", value(entry.known_hosts_path.as_str()));
    }

    match doc.get_mut("gateways") {
        Some(Item::ArrayOfTables(arr)) => {
            arr.push(table);
        }
        None => {
            let mut arr = ArrayOfTables::new();
            arr.push(table);
            doc.insert("gateways", Item::ArrayOfTables(arr));
        }
        Some(_) => {
            bail!("existing 'gateways' key in config is not an array of tables");
        }
    }
    Ok(())
}

fn remove_gateway_entry(doc: &mut DocumentMut, name: &str) -> bool {
    let Some(Item::ArrayOfTables(arr)) = doc.get_mut("gateways") else {
        return false;
    };
    let before = arr.len();
    arr.retain(|table| table.get("name").and_then(Item::as_str) != Some(name));
    arr.len() != before
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn toml_edit_gateway_mutations_preserve_comments_and_never_leak_defaults() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join("config.toml");
        let original = "# Top-level user comment\n[server]\nlog_level = \"info\"\n";
        std::fs::write(&cfg_path, original).unwrap();

        let gw = XhodGatewayConfig {
            name: "hub".to_string(),
            address: "xho@10.0.0.1:12222".to_string(),
            identity_file: "~/.ssh/id_ed25519".to_string(),
            known_hosts_path: String::new(),
        };
        add_xhod_gateway_to_config_file(&cfg_path, &gw)
            .await
            .expect("add gateway");

        let after_add = std::fs::read_to_string(&cfg_path).unwrap();
        assert!(after_add.contains("# Top-level user comment"));
        assert!(after_add.contains("name = \"hub\""));
        assert!(after_add.contains("kind = \"xhod\""));
        assert!(
            !after_add.contains("[review]"),
            "must not serialize unrelated defaults"
        );
        // Verify the edited file parses cleanly through `AppConfig::load`.
        let loaded = crate::config::AppConfig::load(Some(&cfg_path)).expect("load edited config");
        assert_eq!(loaded.gateways.len(), 1);
        assert_eq!(loaded.gateways[0].name(), "hub");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Duplicate insert must fail without corrupting file.
        assert!(
            add_xhod_gateway_to_config_file(&cfg_path, &gw)
                .await
                .is_err()
        );

        // Removal preserves original comment and removes gateway cleanly.
        assert!(
            remove_gateway_from_config_file(&cfg_path, "hub")
                .await
                .unwrap()
        );
        assert!(
            !remove_gateway_from_config_file(&cfg_path, "hub")
                .await
                .unwrap()
        );
        let after_rm = std::fs::read_to_string(&cfg_path).unwrap();
        assert!(after_rm.contains("# Top-level user comment"));
        assert!(!after_rm.contains("name = \"hub\""));
    }

    #[tokio::test]
    async fn ensure_host_key_file_creates_owner_only_ed25519_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("keys").join("host_ed25519");
        ensure_host_key_file(&key_path, "test host key")
            .await
            .expect("generate host key");
        assert!(key_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let content = std::fs::read_to_string(&key_path).unwrap();
        assert!(content.contains("BEGIN OPENSSH PRIVATE KEY"));
    }
}
