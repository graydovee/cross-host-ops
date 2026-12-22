//! Encrypted vault file format and crypto operations.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chacha20poly1305::aead::Aead;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use russh::keys::ssh_encoding::Encode;
use russh::keys::{HashAlg, PrivateKey, load_secret_key};

use crate::config::expand_tilde;
use crate::secure_fs;

const VERSION: u32 = 1;
const KDF: &str = "hkdf-sha256";
const AEAD: &str = "xchacha20poly1305";
const HKDF_INFO: &[u8] = b"xho-vault:xchacha20poly1305:v1";
const NONCE_LEN: usize = 24;
const SALT_LEN: usize = 32;
const KEY_LEN: usize = 32;

/// On-disk representation of the vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultFile {
    header: Header,
    #[serde(default)]
    entries: BTreeMap<String, Entry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Header {
    version: u32,
    kdf: String,
    aead: String,
    /// base64 HKDF salt.
    salt: String,
    /// SHA256 fingerprint of the identity used to derive the key, e.g.
    /// `SHA256:abc...`. Used to detect a mismatched identity file.
    key_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    /// base64 XChaCha20-Poly1305 nonce (24 bytes).
    nonce: String,
    /// base64 ciphertext (includes the Poly1305 tag).
    ciphertext: String,
}

/// An open vault, backed by a file on disk.
pub struct Vault {
    path: PathBuf,
    file: VaultFile,
}

impl Vault {
    /// Open an existing vault. Errors if the file does not exist or its header
    /// advertises an unsupported version, KDF, or AEAD algorithm.
    pub fn open(path: &Path) -> Result<Self> {
        if !path.exists() {
            bail!(
                "vault {} does not exist; create entries with `xho secret set <name>`",
                path.display()
            );
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read vault {}", path.display()))?;
        let file: VaultFile = toml::from_str(&raw)
            .with_context(|| format!("failed to parse vault {}", path.display()))?;
        validate_header(&file.header)?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
        })
    }

    /// Open an existing vault, or build an empty in-memory one whose header is
    /// initialized from `key_source` (a salt is freshly generated). The empty
    /// vault is not written until [`Vault::save`] is called.
    pub fn open_or_init(path: &Path, key_source: &str) -> Result<Self> {
        if path.exists() {
            return Self::open(path);
        }
        let mut salt = [0u8; SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        let key = load_identity(key_source)?;
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        Ok(Self {
            path: path.to_path_buf(),
            file: VaultFile {
                header: Header {
                    version: VERSION,
                    kdf: KDF.to_string(),
                    aead: AEAD.to_string(),
                    salt: BASE64.encode(salt),
                    key_fingerprint: fingerprint,
                },
                entries: BTreeMap::new(),
            },
        })
    }

    /// List entry names in sorted order.
    pub fn list(&self) -> Vec<String> {
        self.file.entries.keys().cloned().collect()
    }

    /// Whether an entry with the given name exists.
    pub fn contains(&self, name: &str) -> bool {
        self.file.entries.contains_key(name)
    }

    /// Decrypt and return the plaintext for `name`, deriving the key from
    /// `key_source` (loading and parsing the identity file once).
    pub fn get(&self, name: &str, key_source: &str) -> Result<Zeroizing<String>> {
        let entry = self
            .file
            .entries
            .get(name)
            .ok_or_else(|| anyhow!("vault has no entry `{name}`"))?;
        let key = self.derive_key(key_source)?;
        let cipher = XChaCha20Poly1305::new((&*key).into());
        decrypt_entry(&cipher, name, entry)
    }

    /// Encrypt `plaintext` and store it under `name`, replacing any existing
    /// entry. Does not write to disk; call [`Vault::save`] afterwards.
    pub fn set(&mut self, name: &str, plaintext: &str, key_source: &str) -> Result<()> {
        let key = self.derive_key(key_source)?;
        let cipher = XChaCha20Poly1305::new((&*key).into());
        let entry = encrypt_entry(&cipher, name, plaintext)?;
        self.file.entries.insert(name.to_string(), entry);
        Ok(())
    }

    /// Atomically re-encrypt every entry under a new identity file, updating
    /// the header salt and fingerprint only after all entries succeed.
    ///
    /// Loads each identity file once (instead of once per entry). Does not
    /// write to disk; call [`Vault::save`] afterwards.
    pub fn rekey(&mut self, old_key_source: &str, new_key_source: &str) -> Result<()> {
        // 1. Derive the old cipher ONCE and decrypt all entries.
        let old_key = self.derive_key(old_key_source)?;
        let old_cipher = XChaCha20Poly1305::new((&*old_key).into());
        let mut plaintexts: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
        for (name, entry) in &self.file.entries {
            plaintexts.insert(name.clone(), decrypt_entry(&old_cipher, name, entry)?);
        }

        // 2. Load the new identity ONCE, generate a fresh salt, and derive the
        //    new cipher before mutating `self.file`.
        let new_identity = load_identity(new_key_source)?;
        let new_fingerprint = new_identity.fingerprint(HashAlg::Sha256).to_string();
        let mut new_salt = [0u8; SALT_LEN];
        rand::thread_rng().fill_bytes(&mut new_salt);
        let new_sym_key = derive_key_from_identity(&new_identity, &new_salt)?;
        let new_cipher = XChaCha20Poly1305::new((&*new_sym_key).into());

        // 3. Re-encrypt all entries into a fresh map so an error leaves
        //    `self.file` untouched.
        let mut new_entries: BTreeMap<String, Entry> = BTreeMap::new();
        for (name, plaintext) in &plaintexts {
            new_entries.insert(name.clone(), encrypt_entry(&new_cipher, name, plaintext)?);
        }

        let new_header = Header {
            version: VERSION,
            kdf: KDF.to_string(),
            aead: AEAD.to_string(),
            salt: BASE64.encode(new_salt),
            key_fingerprint: new_fingerprint,
        };

        // 4. Commit atomically in memory.
        self.file.header = new_header;
        self.file.entries = new_entries;
        Ok(())
    }

    /// Atomically write the vault to disk with owner-only permissions (`0o600`
    /// on Unix, owner-only SDDL DACL on Windows) while holding an exclusive
    /// advisory lock on a sibling `.lock` file.
    pub fn save(&self) -> Result<()> {
        let lock_path = vault_lock_path(&self.path);
        let _lock = secure_fs::acquire_exclusive_lock(&lock_path)
            .with_context(|| format!("failed to lock vault {}", lock_path.display()))?;
        let serialized = toml::to_string_pretty(&self.file).context("failed to serialize vault")?;
        secure_fs::atomic_write_secure(&self.path, serialized.as_bytes())
            .with_context(|| format!("failed to write vault {}", self.path.display()))
    }

    /// Derive the 32-byte symmetric key from the identity file and stored salt
    /// in a single disk read/parse, verifying the identity matches the vault's
    /// recorded fingerprint.
    fn derive_key(&self, key_source: &str) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        let key = load_identity(key_source)?;
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        if fingerprint != self.file.header.key_fingerprint {
            bail!(
                "identity file {} (fingerprint {}) does not match the one used for this vault \
                 (fingerprint {}); use `xho secret rekey` to re-encrypt under a new identity",
                key_source,
                fingerprint,
                self.file.header.key_fingerprint
            );
        }
        let salt = BASE64
            .decode(&self.file.header.salt)
            .context("vault salt is not valid base64")?;
        derive_key_from_identity(&key, &salt)
    }
}

fn validate_header(header: &Header) -> Result<()> {
    if header.version != VERSION {
        bail!(
            "unsupported vault version {} (expected {})",
            header.version,
            VERSION
        );
    }
    if header.kdf != KDF {
        bail!(
            "unsupported vault KDF `{}` (expected `{}`)",
            header.kdf,
            KDF
        );
    }
    if header.aead != AEAD {
        bail!(
            "unsupported vault AEAD `{}` (expected `{}`)",
            header.aead,
            AEAD
        );
    }
    Ok(())
}

fn encrypt_entry(cipher: &XChaCha20Poly1305, name: &str, plaintext: &str) -> Result<Entry> {
    let mut nonce = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce), plaintext.as_bytes())
        .map_err(|_| anyhow!("failed to encrypt vault entry `{name}`"))?;
    Ok(Entry {
        nonce: BASE64.encode(nonce),
        ciphertext: BASE64.encode(ciphertext),
    })
}

fn decrypt_entry(
    cipher: &XChaCha20Poly1305,
    name: &str,
    entry: &Entry,
) -> Result<Zeroizing<String>> {
    let nonce_bytes = BASE64
        .decode(&entry.nonce)
        .context("vault entry nonce is not valid base64")?;
    if nonce_bytes.len() != NONCE_LEN {
        bail!("vault entry `{name}` has an invalid nonce length");
    }
    let ciphertext = BASE64
        .decode(&entry.ciphertext)
        .context("vault entry ciphertext is not valid base64")?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(XNonce::from_slice(&nonce_bytes), ciphertext.as_ref())
            .map_err(|_| {
                anyhow!(
                    "failed to decrypt vault entry `{name}`; \
                     the identity file may not match the one used to encrypt it"
                )
            })?,
    );
    let text = std::str::from_utf8(&plaintext)
        .map_err(|_| anyhow!("vault entry `{name}` did not decrypt to valid UTF-8"))?;
    Ok(Zeroizing::new(text.to_string()))
}

fn derive_key_from_identity(key: &PrivateKey, salt: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let ikm = encode_identity_ikm(key)?;
    let hk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let mut okm = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(HKDF_INFO, okm.as_mut())
        .map_err(|_| anyhow!("HKDF expand failed"))?;
    Ok(okm)
}

/// Load a private key, returning its parsed form. Surfaces a clear error if the
/// key is passphrase-protected (the vault requires an unencrypted identity).
fn load_identity(key_source: &str) -> Result<PrivateKey> {
    let path = expand_tilde(key_source)?;
    load_secret_key(&path, None).with_context(|| {
        format!(
            "failed to load identity {path} for vault key derivation \
             (passphrase-protected keys are not supported)"
        )
    })
}

/// Stable, secret input keying material derived from the parsed private key.
///
/// Uses the SSH wire encoding of `KeypairData`, which contains the algorithm
/// and private scalar(s) but *not* the comment or the per-save checkint, so it
/// stays constant across re-saves of the same key.
fn encode_identity_ikm(key: &PrivateKey) -> Result<Zeroizing<Vec<u8>>> {
    let mut ikm = Zeroizing::new(Vec::new());
    key.key_data()
        .encode(&mut *ikm)
        .map_err(|e| anyhow!("failed to encode key material: {e}"))?;
    Ok(ikm)
}

fn vault_lock_path(vault_path: &Path) -> PathBuf {
    let parent = vault_path.parent().unwrap_or_else(|| Path::new("."));
    let name = vault_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secrets");
    parent.join(format!(".{name}.lock"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::ssh_key::LineEnding;

    /// Generate a fresh unencrypted Ed25519 private key for tests.
    fn random_key() -> PrivateKey {
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        PrivateKey::random(&mut rng, russh::keys::Algorithm::Ed25519).expect("generate key")
    }

    /// Write a fresh unencrypted Ed25519 key to disk, returning its path.
    fn write_test_key(dir: &Path, name: &str) -> String {
        let key = random_key();
        let path = dir.join(name);
        key.write_openssh_file(&path, LineEnding::LF)
            .expect("write key");
        path.display().to_string()
    }

    #[test]
    fn set_get_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let key = write_test_key(dir.path(), "id_ed25519");
        let vault_path = dir.path().join("secrets");

        let mut vault = Vault::open_or_init(&vault_path, &key).unwrap();
        vault.set("db", "s3cr3t", &key).unwrap();
        vault.save().unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let reopened = Vault::open(&vault_path).unwrap();
        assert_eq!(&*reopened.get("db", &key).unwrap(), "s3cr3t");
        assert_eq!(reopened.list(), vec!["db".to_string()]);
    }

    #[test]
    fn wrong_identity_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let key = write_test_key(dir.path(), "id_a");
        let other = write_test_key(dir.path(), "id_b");
        let vault_path = dir.path().join("secrets");

        let mut vault = Vault::open_or_init(&vault_path, &key).unwrap();
        vault.set("db", "s3cr3t", &key).unwrap();
        vault.save().unwrap();

        let reopened = Vault::open(&vault_path).unwrap();
        assert!(reopened.get("db", &other).is_err());
    }

    #[test]
    fn rekey_migrates_entries_and_is_atomic_on_error() {
        let dir = tempfile::tempdir().unwrap();
        let old = write_test_key(dir.path(), "id_old");
        let new = write_test_key(dir.path(), "id_new");
        let vault_path = dir.path().join("secrets");

        let mut vault = Vault::open_or_init(&vault_path, &old).unwrap();
        vault.set("db", "s3cr3t", &old).unwrap();

        // Failing rekey (missing new identity) must leave in-memory vault intact.
        let missing = dir.path().join("does_not_exist").display().to_string();
        assert!(vault.rekey(&old, &missing).is_err());
        assert_eq!(&*vault.get("db", &old).unwrap(), "s3cr3t");

        vault.rekey(&old, &new).unwrap();
        vault.save().unwrap();

        let reopened = Vault::open(&vault_path).unwrap();
        assert!(reopened.get("db", &old).is_err());
        assert_eq!(&*reopened.get("db", &new).unwrap(), "s3cr3t");
    }

    #[test]
    fn open_rejects_unsupported_kdf_or_aead() {
        let dir = tempfile::tempdir().unwrap();
        let key = write_test_key(dir.path(), "id_ed25519");
        let vault_path = dir.path().join("secrets");

        let mut vault = Vault::open_or_init(&vault_path, &key).unwrap();
        vault.set("k", "v", &key).unwrap();
        vault.save().unwrap();

        let raw = fs::read_to_string(&vault_path).unwrap();
        let bad_kdf = raw.replace(KDF, "unknown-kdf");
        fs::write(&vault_path, bad_kdf).unwrap();
        assert!(Vault::open(&vault_path).is_err());

        let bad_aead = raw.replace(AEAD, "unknown-aead");
        fs::write(&vault_path, bad_aead).unwrap();
        assert!(Vault::open(&vault_path).is_err());
    }

    #[test]
    fn ikm_is_stable_across_resaves() {
        let dir = tempfile::tempdir().unwrap();
        let key = random_key();
        let p1 = dir.path().join("k1");
        let p2 = dir.path().join("k2");
        key.write_openssh_file(&p1, LineEnding::LF).unwrap();
        // Re-save the same key with a different comment; IKM must not change.
        let mut key2 = key.clone();
        key2.set_comment("different@comment");
        key2.write_openssh_file(&p2, LineEnding::LF).unwrap();

        let k1 = load_identity(&p1.display().to_string()).unwrap();
        let k2 = load_identity(&p2.display().to_string()).unwrap();
        let ikm1 = encode_identity_ikm(&k1).unwrap();
        let ikm2 = encode_identity_ikm(&k2).unwrap();
        assert_eq!(&*ikm1, &*ikm2);
    }
}
