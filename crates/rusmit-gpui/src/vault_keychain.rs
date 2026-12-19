use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use async_trait::async_trait;
use rand::RngCore;
use rusmit_core::{ErrorKind, KeychainStore, RusmitError, RusmitResult};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Mutex;

pub const VAULT_MASTER_SERVICE: &str = "rusmit.vault.master";
pub const VAULT_MASTER_ACCOUNT: &str = "default";
const VAULT_FORMAT_VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
struct EncryptedVaultFile {
    version: u32,
    nonce_hex: String,
    ciphertext_hex: String,
}

struct VaultRuntime {
    master_key: [u8; 32],
    entries: BTreeMap<String, String>,
    legacy_misses: BTreeSet<String>,
}

/// Encrypted AES-256-GCM secret store backed by a single master key.
///
/// On macOS, the single 256-bit master key is stored in the user's Login Keychain under
/// `rusmit.vault.master`, so all saved favorites and OAuth2 tokens share ONE Keychain entry
/// instead of prompting per favorite. Existing per-favorite macOS Keychain items and legacy
/// plaintext `keychain.json` files are transparently migrated into `secrets.vault.json`.
pub struct VaultKeychainStore {
    vault_path: PathBuf,
    fallback_key_path: PathBuf,
    legacy_json_path: PathBuf,
    master_key_store: Option<Arc<dyn KeychainStore>>,
    legacy_keychain: Option<Arc<dyn KeychainStore>>,
    runtime: Mutex<Option<VaultRuntime>>,
}

impl fmt::Debug for VaultKeychainStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultKeychainStore")
            .field("vault_path", &self.vault_path)
            .field("has_master_key_store", &self.master_key_store.is_some())
            .field("has_legacy_keychain", &self.legacy_keychain.is_some())
            .finish()
    }
}

impl VaultKeychainStore {
    pub fn new(
        storage_root: &Path,
        master_key_store: Option<Arc<dyn KeychainStore>>,
        legacy_keychain: Option<Arc<dyn KeychainStore>>,
    ) -> Self {
        Self {
            vault_path: storage_root.join("secrets.vault.json"),
            fallback_key_path: storage_root.join("vault.key"),
            legacy_json_path: storage_root.join("keychain.json"),
            master_key_store,
            legacy_keychain,
            runtime: Mutex::new(None),
        }
    }

    fn composite_key(service: &str, account: &str) -> String {
        format!("{service}\0{account}")
    }

    fn decode_hex_key(raw: &str) -> RusmitResult<[u8; 32]> {
        let bytes = hex::decode(raw.trim()).map_err(|e| {
            RusmitError::malformed_response(format!("invalid vault master key hex: {e}"))
        })?;
        if bytes.len() != 32 {
            return Err(RusmitError::malformed_response(format!(
                "invalid vault master key length: expected 32 bytes, got {}",
                bytes.len()
            )));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        Ok(key)
    }

    fn read_fallback_key(path: &Path) -> RusmitResult<Option<[u8; 32]>> {
        if !path.is_file() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(path)?;
        Ok(Some(Self::decode_hex_key(&raw)?))
    }

    fn write_restricted_file(path: &Path, contents: &[u8]) -> RusmitResult<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp_name = format!(
            "{}.tmp",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("vault")
        );
        let tmp = path.with_file_name(tmp_name);
        std::fs::write(&tmp, contents)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    fn write_fallback_key(path: &Path, key: &[u8; 32]) -> RusmitResult<()> {
        let encoded = hex::encode(key);
        Self::write_restricted_file(path, encoded.as_bytes())
    }

    fn encrypt_entries(key: &[u8; 32], entries: &BTreeMap<String, String>) -> RusmitResult<Vec<u8>> {
        let plaintext = serde_json::to_vec(entries).map_err(|e| {
            RusmitError::new(
                ErrorKind::Internal,
                format!("failed to serialize vault entries: {e}"),
            )
        })?;
        let mut nonce_bytes = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| {
            RusmitError::new(ErrorKind::Internal, format!("failed to init AES-256-GCM: {e}"))
        })?;
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_slice())
            .map_err(|e| {
                RusmitError::new(
                    ErrorKind::Internal,
                    format!("failed to encrypt secrets vault: {e}"),
                )
            })?;
        let envelope = EncryptedVaultFile {
            version: VAULT_FORMAT_VERSION,
            nonce_hex: hex::encode(nonce_bytes),
            ciphertext_hex: hex::encode(ciphertext),
        };
        serde_json::to_vec_pretty(&envelope).map_err(|e| {
            RusmitError::new(
                ErrorKind::Internal,
                format!("failed to encode encrypted vault envelope: {e}"),
            )
        })
    }

    fn decrypt_entries(key: &[u8; 32], raw: &[u8]) -> RusmitResult<BTreeMap<String, String>> {
        let envelope: EncryptedVaultFile = serde_json::from_slice(raw).map_err(|e| {
            RusmitError::malformed_response(format!("failed to parse encrypted vault envelope: {e}"))
        })?;
        if envelope.version != VAULT_FORMAT_VERSION {
            return Err(RusmitError::malformed_response(format!(
                "unsupported encrypted vault version {}",
                envelope.version
            )));
        }
        let nonce_bytes = hex::decode(&envelope.nonce_hex).map_err(|e| {
            RusmitError::malformed_response(format!("invalid vault nonce hex: {e}"))
        })?;
        if nonce_bytes.len() != 12 {
            return Err(RusmitError::malformed_response(format!(
                "invalid vault nonce length: {}",
                nonce_bytes.len()
            )));
        }
        let ciphertext = hex::decode(&envelope.ciphertext_hex).map_err(|e| {
            RusmitError::malformed_response(format!("invalid vault ciphertext hex: {e}"))
        })?;
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| {
            RusmitError::new(ErrorKind::Internal, format!("failed to init AES-256-GCM: {e}"))
        })?;
        let plaintext = cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_slice())
            .map_err(|_| {
                RusmitError::auth_failed(
                    "failed to decrypt secrets vault (master key mismatch or corrupted vault)",
                )
            })?;
        serde_json::from_slice(&plaintext).map_err(|e| {
            RusmitError::malformed_response(format!("failed to decode vault entries: {e}"))
        })
    }

    async fn resolve_or_create_master_key(&self) -> RusmitResult<[u8; 32]> {
        if let Some(ref master_store) = self.master_key_store {
            match master_store
                .get_secret(VAULT_MASTER_SERVICE, VAULT_MASTER_ACCOUNT)
                .await
            {
                Ok(Some(hex_key)) => return Self::decode_hex_key(&hex_key),
                Ok(None) => {
                    if let Some(fallback_key) = Self::read_fallback_key(&self.fallback_key_path)? {
                        return Ok(fallback_key);
                    }
                    if self.vault_path.is_file() {
                        return Err(RusmitError::auth_failed(
                            "encrypted secrets vault exists but master key is missing from Keychain",
                        ));
                    }
                    let mut generated = [0u8; 32];
                    rand::rngs::OsRng.fill_bytes(&mut generated);
                    let encoded = hex::encode(generated);
                    if master_store
                        .set_secret(VAULT_MASTER_SERVICE, VAULT_MASTER_ACCOUNT, &encoded)
                        .await
                        .is_err()
                    {
                        Self::write_fallback_key(&self.fallback_key_path, &generated)?;
                    }
                    return Ok(generated);
                }
                Err(err) => {
                    if let Some(fallback_key) = Self::read_fallback_key(&self.fallback_key_path)? {
                        return Ok(fallback_key);
                    }
                    return Err(err);
                }
            }
        }

        if let Some(existing) = Self::read_fallback_key(&self.fallback_key_path)? {
            return Ok(existing);
        }
        let mut generated = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut generated);
        Self::write_fallback_key(&self.fallback_key_path, &generated)?;
        Ok(generated)
    }

    fn persist_runtime(&self, rt: &VaultRuntime) -> RusmitResult<()> {
        let encrypted = Self::encrypt_entries(&rt.master_key, &rt.entries)?;
        Self::write_restricted_file(&self.vault_path, &encrypted)
    }

    async fn ensure_loaded<'a>(
        &self,
        guard: &'a mut Option<VaultRuntime>,
    ) -> RusmitResult<&'a mut VaultRuntime> {
        if guard.is_none() {
            let master_key = self.resolve_or_create_master_key().await?;
            let mut entries = if self.vault_path.is_file() {
                let raw = std::fs::read(&self.vault_path)?;
                Self::decrypt_entries(&master_key, &raw)?
            } else {
                BTreeMap::new()
            };

            let mut migrated_legacy_json = false;
            if self.legacy_json_path.is_file()
                && let Ok(raw) = std::fs::read_to_string(&self.legacy_json_path)
                && let Ok(legacy_map) = serde_json::from_str::<BTreeMap<String, String>>(&raw)
            {
                for (k, v) in legacy_map {
                    entries.entry(k).or_insert(v);
                }
                migrated_legacy_json = true;
            }

            let rt = VaultRuntime {
                master_key,
                entries,
                legacy_misses: BTreeSet::new(),
            };
            if migrated_legacy_json {
                self.persist_runtime(&rt)?;
                let _ = std::fs::remove_file(&self.legacy_json_path);
            }
            *guard = Some(rt);
        }
        guard
            .as_mut()
            .ok_or_else(|| RusmitError::new(ErrorKind::Internal, "vault runtime not initialized"))
    }
}

#[async_trait]
impl KeychainStore for VaultKeychainStore {
    async fn get_secret(&self, service: &str, account: &str) -> RusmitResult<Option<String>> {
        let mut guard = self.runtime.lock().await;
        let rt = self.ensure_loaded(&mut guard).await?;
        let key = Self::composite_key(service, account);
        if let Some(secret) = rt.entries.get(&key) {
            return Ok(Some(secret.clone()));
        }
        if rt.legacy_misses.contains(&key) {
            return Ok(None);
        }
        if let Some(ref legacy) = self.legacy_keychain {
            match legacy.get_secret(service, account).await {
                Ok(Some(secret)) => {
                    rt.entries.insert(key, secret.clone());
                    let _ = self.persist_runtime(rt);
                    return Ok(Some(secret));
                }
                Ok(None) => {
                    rt.legacy_misses.insert(key);
                }
                Err(err) => return Err(err),
            }
        }
        Ok(None)
    }

    async fn set_secret(&self, service: &str, account: &str, secret: &str) -> RusmitResult<()> {
        if service.trim().is_empty() || account.trim().is_empty() {
            return Err(RusmitError::configuration_invalid(
                "keychain service and account must be non-empty",
            ));
        }
        let mut guard = self.runtime.lock().await;
        let rt = self.ensure_loaded(&mut guard).await?;
        let key = Self::composite_key(service, account);
        rt.entries.insert(key.clone(), secret.to_string());
        rt.legacy_misses.remove(&key);
        self.persist_runtime(rt)
    }

    async fn delete_secret(&self, service: &str, account: &str) -> RusmitResult<bool> {
        let mut guard = self.runtime.lock().await;
        let rt = self.ensure_loaded(&mut guard).await?;
        let key = Self::composite_key(service, account);
        let removed = rt.entries.remove(&key).is_some();
        rt.legacy_misses.insert(key);
        if removed {
            self.persist_runtime(rt)?;
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusmit_core::InMemoryKeychainStore;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use uuid::Uuid;

    struct CountingKeychain {
        inner: InMemoryKeychainStore,
        get_calls: AtomicUsize,
    }

    impl CountingKeychain {
        fn new() -> Self {
            Self {
                inner: InMemoryKeychainStore::new(),
                get_calls: AtomicUsize::new(0),
            }
        }

        fn calls(&self) -> usize {
            self.get_calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl KeychainStore for CountingKeychain {
        async fn get_secret(&self, service: &str, account: &str) -> RusmitResult<Option<String>> {
            self.get_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.get_secret(service, account).await
        }

        async fn set_secret(&self, service: &str, account: &str, secret: &str) -> RusmitResult<()> {
            self.inner.set_secret(service, account, secret).await
        }

        async fn delete_secret(&self, service: &str, account: &str) -> RusmitResult<bool> {
            self.inner.delete_secret(service, account).await
        }
    }

    #[tokio::test]
    async fn vault_encrypts_at_rest_uses_single_master_key_and_migrates_legacy() {
        let dir = std::env::temp_dir().join(format!("rusmit_vault_test_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");

        // Seed legacy plaintext keychain.json + legacy per-item macOS keychain
        let mut legacy_json = BTreeMap::new();
        legacy_json.insert(
            VaultKeychainStore::composite_key("rusmit.favorite.sftp", "id-sftp"),
            "legacy-sftp-pw".to_string(),
        );
        std::fs::write(
            dir.join("keychain.json"),
            serde_json::to_string(&legacy_json).expect("json"),
        )
        .expect("write legacy json");

        let master = Arc::new(CountingKeychain::new());
        let legacy = Arc::new(CountingKeychain::new());
        legacy
            .set_secret("rusmit.favorite.dropbox", "id-dbx", "legacy-dbx-token")
            .await
            .expect("seed legacy dropbox");

        let vault = VaultKeychainStore::new(
            &dir,
            Some(master.clone() as Arc<dyn KeychainStore>),
            Some(legacy.clone() as Arc<dyn KeychainStore>),
        );

        // 1. Legacy plaintext json migrated and removed
        assert_eq!(
            vault
                .get_secret("rusmit.favorite.sftp", "id-sftp")
                .await
                .expect("get sftp")
                .as_deref(),
            Some("legacy-sftp-pw")
        );
        assert!(!dir.join("keychain.json").exists());
        assert_eq!(master.calls(), 1);

        // 2. Legacy per-item keychain migrated on first read, never queried again
        assert_eq!(
            vault
                .get_secret("rusmit.favorite.dropbox", "id-dbx")
                .await
                .expect("get dbx 1")
                .as_deref(),
            Some("legacy-dbx-token")
        );
        assert_eq!(legacy.calls(), 1);
        assert_eq!(
            vault
                .get_secret("rusmit.favorite.dropbox", "id-dbx")
                .await
                .expect("get dbx 2")
                .as_deref(),
            Some("legacy-dbx-token")
        );
        assert_eq!(legacy.calls(), 1);

        // 3. Ciphertext file on disk must not contain plaintext secrets
        let raw_on_disk =
            std::fs::read_to_string(dir.join("secrets.vault.json")).expect("read vault file");
        assert!(!raw_on_disk.contains("legacy-dbx-token"));
        assert!(!raw_on_disk.contains("legacy-sftp-pw"));

        // 4. Reloading a fresh VaultKeychainStore reads master key ONCE and decrypts all items without touching legacy
        let vault2 = VaultKeychainStore::new(
            &dir,
            Some(master.clone() as Arc<dyn KeychainStore>),
            Some(legacy.clone() as Arc<dyn KeychainStore>),
        );
        assert_eq!(
            vault2
                .get_secret("rusmit.favorite.dropbox", "id-dbx")
                .await
                .expect("get dbx after reload")
                .as_deref(),
            Some("legacy-dbx-token")
        );
        assert_eq!(
            vault2
                .get_secret("rusmit.favorite.sftp", "id-sftp")
                .await
                .expect("get sftp after reload")
                .as_deref(),
            Some("legacy-sftp-pw")
        );
        assert_eq!(master.calls(), 2); // 1 from vault1 init + 1 from vault2 init
        assert_eq!(legacy.calls(), 1); // legacy was NOT called again!

        // 5. Delete removes secret persistently
        assert!(
            vault2
                .delete_secret("rusmit.favorite.dropbox", "id-dbx")
                .await
                .expect("delete")
        );
        assert_eq!(
            vault2
                .get_secret("rusmit.favorite.dropbox", "id-dbx")
                .await
                .expect("get deleted"),
            None
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
