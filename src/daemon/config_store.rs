use std::path::Path;

use anyhow::{Context, Result, anyhow};
use russh::keys::ssh_key::{self, LineEnding};
use tokio::fs;
use tracing::info;

use super::state::DaemonState;

pub(crate) async fn ensure_socket_parent(socket_path: &Path) -> Result<()> {
    let parent = socket_path
        .parent()
        .ok_or_else(|| anyhow!("invalid socket path {}", socket_path.display()))?;
    fs::create_dir_all(parent).await?;
    Ok(())
}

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

pub(crate) async fn ensure_host_key_file(path: &Path, comment: &str) -> Result<()> {
    if path.exists() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).await?;
    }
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let mut key = ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519)
        .context("failed to generate Ed25519 host key")?;
    key.set_comment(comment);
    key.write_openssh_file(path, LineEnding::LF)
        .with_context(|| format!("failed to write host key {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed to set permissions on {}", path.display()))?;
    }
    Ok(())
}

pub(crate) async fn ensure_remote_host_key(
    config: &crate::config::RemoteServerConfig,
) -> Result<()> {
    ensure_host_key_file(Path::new(&config.host_key_path), "xhod host key").await
}

/// Atomically writes the current in-memory config to disk using a unique temp file + rename.
pub(crate) async fn atomic_write_config(state: &DaemonState) -> Result<()> {
    let config = state.config.read().await.clone();
    let toml_str = toml::to_string_pretty(&config).context("failed to serialize config to TOML")?;

    let config_path = &state.config_path;
    let parent = config_path
        .parent()
        .ok_or_else(|| anyhow!("config path has no parent directory"))?;

    let tmp_path = parent.join(format!(
        ".config.toml.tmp.{}.{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    fs::write(&tmp_path, toml_str.as_bytes())
        .await
        .with_context(|| format!("failed to write temp config {}", tmp_path.display()))?;

    fs::rename(&tmp_path, config_path).await.with_context(|| {
        format!(
            "failed to rename {} to {}",
            tmp_path.display(),
            config_path.display()
        )
    })?;

    info!(config_path = %config_path.display(), "config written atomically");
    Ok(())
}
