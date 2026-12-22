//! `xho secret` — manage the local encrypted vault.
//!
//! All operations are local file operations on the daemon host; nothing goes
//! through the xhod RPC. Encryption requires the configuration files and the
//! identity file used to derive the vault key to be present on the same host,
//! so run this where the config lives (locally, or over SSH on a remote host).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use toml_edit::{DocumentMut, Item, TableLike};

use crate::config::{
    AppConfig, ServerConfigFile, default_config_path, expand_config_path, load_server_config,
};
use crate::secret::Vault;

use super::args::{OutputFormat, SecretCommand};
use super::prompt::prompt_for_auth_input;

pub(crate) fn run_secret_command(
    config_path: Option<&Path>,
    command: SecretCommand,
    output_format: OutputFormat,
) -> Result<i32> {
    match command {
        SecretCommand::Encrypt { dry_run } => encrypt(config_path, dry_run, output_format),
        SecretCommand::Set { name } => set(config_path, &name, output_format),
        SecretCommand::List => list(config_path, output_format),
        SecretCommand::Rekey { old, new } => rekey(config_path, &old, &new, output_format),
    }
}

/// Load the daemon config from the given path, or the default
/// `~/.xho/config.toml` when `config_path` is `None`.
///
/// Returns default config only when the file does not exist; syntax or
/// permission errors are propagated so `--config` never silently falls back to
/// the wrong vault path.
fn load_app(config_path: Option<&Path>) -> Result<AppConfig> {
    AppConfig::load(config_path)
}

/// Backends that indicate a value is already an indirection reference and
/// should be left untouched by `encrypt`.
const REFERENCE_PREFIXES: &[&str] = &["env:", "file:", "vault:"];

fn is_reference(value: &str) -> bool {
    REFERENCE_PREFIXES
        .iter()
        .any(|prefix| value.starts_with(prefix))
}

/// Resolve the vault path from the loaded config: `[secret].vault_path` if
/// set, else `<config_dir>/secrets` (so the vault follows the config file).
fn vault_path(config: &AppConfig) -> PathBuf {
    config.vault_path()
}

/// Resolve the identity file used to derive the vault key without re-reading
/// `server.toml` from disk.
///
/// Priority: `[secret].key_source` → the daemon's own host key (when remote is
/// enabled) → `server.toml`'s `[defaults].identity_file`.
fn key_source(config: &AppConfig, server_config: &ServerConfigFile) -> Result<String> {
    let raw = config
        .secret
        .key_source
        .clone()
        .or_else(|| {
            if config.server.remote.enable {
                Some(config.server.remote.host_key_path.clone())
            } else {
                None
            }
        })
        .or_else(|| server_config.defaults.identity_file.clone())
        .ok_or_else(|| {
            anyhow!(
                "no vault key source: set [secret].key_source in config.toml, \
                 enable [server.remote], or set [defaults].identity_file in server.toml"
            )
        })?;
    expand_config_path(&raw)
}

fn set(config_path: Option<&Path>, name: &str, output_format: OutputFormat) -> Result<i32> {
    let config = load_app(config_path)?;
    let server_config = load_server_config(Path::new(&config.ssh.server_config_path))?;
    let key = key_source(&config, &server_config)?;
    let path = vault_path(&config);

    let value = prompt_for_auth_input(&format!("Enter secret for '{name}'"), true)?;
    if value.is_empty() {
        bail!("empty secret; nothing stored");
    }

    let mut vault = Vault::open_or_init(&path, &key)?;
    let existed = vault.contains(name);
    vault.set(name, &value, &key)?;
    vault.save()?;

    if matches!(output_format, OutputFormat::Json) {
        println!(
            "{}",
            serde_json::json!({
                "action": if existed { "updated" } else { "stored" },
                "name": name,
                "vault_path": path.display().to_string(),
            })
        );
    } else if existed {
        println!("updated secret '{name}' in {}", path.display());
    } else {
        println!("stored secret '{name}' in {}", path.display());
    }
    Ok(0)
}

fn list(config_path: Option<&Path>, output_format: OutputFormat) -> Result<i32> {
    let config = load_app(config_path)?;
    let path = vault_path(&config);
    if !path.exists() {
        if matches!(output_format, OutputFormat::Json) {
            println!(
                "{}",
                serde_json::json!({ "vault_path": path.display().to_string(), "entries": [] })
            );
        } else {
            println!("no vault at {}", path.display());
        }
        return Ok(0);
    }
    let vault = Vault::open(&path)?;
    let names = vault.list();
    if matches!(output_format, OutputFormat::Json) {
        println!(
            "{}",
            serde_json::json!({ "vault_path": path.display().to_string(), "entries": names })
        );
        return Ok(0);
    }
    if names.is_empty() {
        println!("vault {} is empty", path.display());
        return Ok(0);
    }
    for name in names {
        println!("{name}");
    }
    Ok(0)
}

fn rekey(
    config_path: Option<&Path>,
    old: &str,
    new: &str,
    output_format: OutputFormat,
) -> Result<i32> {
    let config = load_app(config_path)?;
    let path = vault_path(&config);
    let old = expand_config_path(old)?;
    let new = expand_config_path(new)?;

    let mut vault = Vault::open(&path)?;
    vault.rekey(&old, &new)?;
    vault.save()?;
    if matches!(output_format, OutputFormat::Json) {
        println!(
            "{}",
            serde_json::json!({
                "action": "rekey",
                "vault_path": path.display().to_string(),
                "new_key_source": new,
            })
        );
    } else {
        println!("re-encrypted vault {} under {}", path.display(), new);
    }
    Ok(0)
}

/// A plaintext secret found in a config file, with its location for rewriting.
struct Found {
    /// Vault entry name to store it under (also the `vault:` reference suffix).
    entry: String,
    /// The plaintext value.
    plaintext: String,
    /// Which file it came from, for reporting.
    file: &'static str,
}

fn encrypt(
    config_path_arg: Option<&Path>,
    dry_run: bool,
    output_format: OutputFormat,
) -> Result<i32> {
    let config = load_app(config_path_arg)?;
    let server_config = load_server_config(Path::new(&config.ssh.server_config_path))?;
    // Resolve the config file path actually loaded, so rewriting targets the
    // same file `--config` pointed at (not always the default).
    let config_path = config_path_arg
        .map(PathBuf::from)
        .unwrap_or_else(default_config_path);
    let server_path = PathBuf::from(&config.ssh.server_config_path);

    // Parse both files with toml_edit so comments/formatting survive rewriting.
    let mut config_doc = read_doc(&config_path)?;
    let mut server_doc = read_doc(&server_path)?;

    let mut found: Vec<Found> = Vec::new();
    if let Some(doc) = server_doc.as_mut() {
        collect_server_secrets(doc, &mut found);
    }
    if let Some(doc) = config_doc.as_mut() {
        collect_config_secrets(doc, &mut found);
    }

    if found.is_empty() {
        if matches!(output_format, OutputFormat::Json) {
            println!(
                "{}",
                serde_json::json!({ "action": "encrypt", "dry_run": dry_run, "encrypted": [] })
            );
        } else {
            println!("no plaintext secrets found; nothing to encrypt");
        }
        return Ok(0);
    }

    if dry_run {
        if matches!(output_format, OutputFormat::Json) {
            let items: Vec<_> = found
                .iter()
                .map(|f| {
                    serde_json::json!({
                        "entry": f.entry,
                        "file": f.file,
                        "reference": format!("vault:{}", f.entry),
                    })
                })
                .collect();
            println!(
                "{}",
                serde_json::json!({ "action": "encrypt", "dry_run": true, "encrypted": items })
            );
        } else {
            println!("would encrypt {} secret(s):", found.len());
            for f in &found {
                println!("  {} ({}) -> vault:{}", f.entry, f.file, f.entry);
            }
            println!("(dry run; no files modified)");
        }
        return Ok(0);
    }

    let key = key_source(&config, &server_config)?;
    let vault_path = vault_path(&config);
    let mut vault = Vault::open_or_init(&vault_path, &key)?;
    for f in &found {
        vault.set(&f.entry, &f.plaintext, &key)?;
    }
    vault.save()?;

    // Atomically rewrite the documents in place now that the vault is
    // persisted. Do not leave plaintext `.bak` files behind on disk.
    if let Some(doc) = server_doc.as_mut() {
        rewrite_server_secrets(doc);
        write_config_secure(&server_path, &doc.to_string())?;
    }
    if let Some(doc) = config_doc.as_mut() {
        rewrite_config_secrets(doc);
        write_config_secure(&config_path, &doc.to_string())?;
    }

    if matches!(output_format, OutputFormat::Json) {
        let items: Vec<_> = found
            .iter()
            .map(|f| {
                serde_json::json!({
                    "entry": f.entry,
                    "file": f.file,
                    "reference": format!("vault:{}", f.entry),
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "action": "encrypt",
                "dry_run": false,
                "vault_path": vault_path.display().to_string(),
                "encrypted": items,
            })
        );
    } else {
        println!(
            "encrypted {} secret(s) into {}",
            found.len(),
            vault_path.display()
        );
        for f in &found {
            println!("  {} ({}) -> vault:{}", f.entry, f.file, f.entry);
        }
    }
    Ok(0)
}

fn read_doc(path: &Path) -> Result<Option<DocumentMut>> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    let doc = raw
        .parse::<DocumentMut>()
        .with_context(|| format!("failed to parse {}", path.display()))?;
    Ok(Some(doc))
}

/// Extract a plaintext string value at `table[key]`, if present and not already
/// an indirection reference.
fn plaintext_at(table: &dyn TableLike, key: &str) -> Option<String> {
    let value = table.get(key)?.as_str()?;
    (!value.is_empty() && !is_reference(value)).then(|| value.to_string())
}

fn collect_server_secrets(doc: &DocumentMut, found: &mut Vec<Found>) {
    let Some(servers) = doc.get("servers").and_then(Item::as_table) else {
        return;
    };
    for (alias, entry) in servers.iter() {
        if let Some(table) = entry.as_table_like()
            && let Some(plaintext) = plaintext_at(table, "password")
        {
            found.push(Found {
                entry: format!("server.{alias}.password"),
                plaintext,
                file: "server.toml",
            });
        }
    }
}

fn rewrite_server_secrets(doc: &mut DocumentMut) {
    let Some(servers) = doc.get_mut("servers").and_then(Item::as_table_mut) else {
        return;
    };
    let aliases: Vec<String> = servers.iter().map(|(k, _)| k.to_string()).collect();
    for alias in aliases {
        let Some(entry) = servers.get_mut(&alias).and_then(Item::as_table_like_mut) else {
            continue;
        };
        if entry
            .get("password")
            .and_then(Item::as_str)
            .is_some_and(|v| !v.is_empty() && !is_reference(v))
        {
            set_str_preserving_decor(entry, "password", &format!("vault:server.{alias}.password"));
        }
    }
}

fn collect_config_secrets(doc: &DocumentMut, found: &mut Vec<Found>) {
    // [server.remote].bootstrap_token
    if let Some(remote) = doc
        .get("server")
        .and_then(Item::as_table)
        .and_then(|s| s.get("remote"))
        .and_then(Item::as_table)
        && let Some(plaintext) = plaintext_at(remote, "bootstrap_token")
    {
        found.push(Found {
            entry: "server.remote.bootstrap_token".to_string(),
            plaintext,
            file: "config.toml",
        });
    }

    // review.api_key
    if let Some(review) = doc.get("review").and_then(Item::as_table) {
        if let Some(plaintext) = plaintext_at(review, "api_key") {
            found.push(Found {
                entry: "review.api_key".to_string(),
                plaintext,
                file: "config.toml",
            });
        }
        // review.headers.* values
        if let Some(headers) = review.get("headers").and_then(Item::as_table) {
            for (header, _) in headers.iter() {
                if let Some(plaintext) = plaintext_at(headers, header) {
                    found.push(Found {
                        entry: format!("review.header.{header}"),
                        plaintext,
                        file: "config.toml",
                    });
                }
            }
        }
    }

    // [[gateways]] password / totp_secret_base32
    if let Some(gateways) = doc.get("gateways").and_then(Item::as_array_of_tables) {
        for gw in gateways.iter() {
            let name = gw.get("name").and_then(Item::as_str).unwrap_or("unnamed");
            if let Some(plaintext) = plaintext_at(gw, "password") {
                found.push(Found {
                    entry: format!("gateway.{name}.password"),
                    plaintext,
                    file: "config.toml",
                });
            }
            // totp uses an empty string to mean "no MFA"; skip empties.
            if let Some(plaintext) = plaintext_at(gw, "totp_secret_base32") {
                found.push(Found {
                    entry: format!("gateway.{name}.totp"),
                    plaintext,
                    file: "config.toml",
                });
            }
        }
    }
}

fn rewrite_config_secrets(doc: &mut DocumentMut) {
    if let Some(remote) = doc
        .get_mut("server")
        .and_then(Item::as_table_mut)
        .and_then(|s| s.get_mut("remote"))
        .and_then(Item::as_table_mut)
        && let Some(value) = remote.get("bootstrap_token").and_then(Item::as_str)
        && !value.is_empty()
        && !is_reference(value)
    {
        set_str_preserving_decor(
            remote,
            "bootstrap_token",
            "vault:server.remote.bootstrap_token",
        );
    }

    if let Some(review) = doc.get_mut("review").and_then(Item::as_table_mut) {
        if let Some(value) = review.get("api_key").and_then(Item::as_str)
            && !value.is_empty()
            && !is_reference(value)
        {
            set_str_preserving_decor(review, "api_key", "vault:review.api_key");
        }
        if let Some(headers) = review.get_mut("headers").and_then(Item::as_table_mut) {
            let keys: Vec<String> = headers.iter().map(|(k, _)| k.to_string()).collect();
            for header in keys {
                if let Some(value) = headers.get(&header).and_then(Item::as_str)
                    && !value.is_empty()
                    && !is_reference(value)
                {
                    set_str_preserving_decor(
                        headers,
                        &header,
                        &format!("vault:review.header.{header}"),
                    );
                }
            }
        }
    }

    if let Some(gateways) = doc
        .get_mut("gateways")
        .and_then(Item::as_array_of_tables_mut)
    {
        for gw in gateways.iter_mut() {
            let name = gw
                .get("name")
                .and_then(Item::as_str)
                .unwrap_or("unnamed")
                .to_string();
            if let Some(value) = gw.get("password").and_then(Item::as_str)
                && !value.is_empty()
                && !is_reference(value)
            {
                set_str_preserving_decor(gw, "password", &format!("vault:gateway.{name}.password"));
            }
            if let Some(value) = gw.get("totp_secret_base32").and_then(Item::as_str)
                && !value.is_empty()
                && !is_reference(value)
            {
                set_str_preserving_decor(
                    gw,
                    "totp_secret_base32",
                    &format!("vault:gateway.{name}.totp"),
                );
            }
        }
    }
}

/// Replace the string value at `table[key]`, preserving the surrounding decor
/// (whitespace and any trailing inline comment). Using `toml_edit::value(...)`
/// would discard the decor and drop inline comments on the line.
fn set_str_preserving_decor(table: &mut dyn TableLike, key: &str, new_value: &str) {
    let Some(item) = table.get_mut(key) else {
        return;
    };
    let decor = item
        .as_value()
        .map(|v| v.decor().clone())
        .unwrap_or_default();
    let mut new = toml_edit::Value::from(new_value);
    *new.decor_mut() = decor;
    *item = Item::Value(new);
}

/// Atomically replace `path` using owner-only secure temporary file creation.
fn write_config_secure(path: &Path, contents: &str) -> Result<()> {
    crate::secure_fs::atomic_write_secure(path, contents.as_bytes())
        .with_context(|| format!("failed to atomically write {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_app_propagates_syntax_error_instead_of_defaulting() {
        let dir = tempfile::tempdir().unwrap();
        let bad_cfg = dir.path().join("config.toml");
        std::fs::write(&bad_cfg, "[server\ninvalid toml").unwrap();
        assert!(load_app(Some(&bad_cfg)).is_err());
    }

    #[test]
    fn collect_and_rewrite_encrypts_bootstrap_token_and_preserves_comments() {
        let raw = r#"
# Top comment
[server.remote]
enable = true
bootstrap_token = "plain-bootstrap-secret" # inline comment

[review]
api_key = "sk-plain"
"#;
        let mut doc = raw.parse::<DocumentMut>().unwrap();
        let mut found = Vec::new();
        collect_config_secrets(&doc, &mut found);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].entry, "server.remote.bootstrap_token");
        assert_eq!(found[0].plaintext, "plain-bootstrap-secret");
        assert_eq!(found[1].entry, "review.api_key");

        rewrite_config_secrets(&mut doc);
        let rewritten = doc.to_string();
        assert!(rewritten.contains("# Top comment"));
        assert!(rewritten.contains("# inline comment"));
        assert!(rewritten.contains("bootstrap_token = \"vault:server.remote.bootstrap_token\""));
        assert!(rewritten.contains("api_key = \"vault:review.api_key\""));
        assert!(!rewritten.contains("plain-bootstrap-secret"));
    }
}
