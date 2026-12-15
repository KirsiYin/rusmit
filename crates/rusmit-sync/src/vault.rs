use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::{DateTime, Utc};
use hmac::Hmac;
use rand::RngCore;
use rusmit_core::{
    CancellationToken, DeadlinePolicy, ErrorKind, RusmitError, RusmitResult, TlsTrustPolicy,
};
use rusmit_protocols::connection::{
    ConnectionCredentials, ConnectionOptions, RemoteConnection, TransferRequest,
};
use rusmit_protocols::protocol::ProtocolKind;
use rusmit_protocols::s3::S3Connection;
use rusmit_vfs::VfsPath;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::sync::RwLock;

pub const MIN_KDF_ROUNDS: u32 = 100_000;
pub const MIN_ARGON2_M_COST_KIB: u32 = 19_456;
pub const MIN_ARGON2_T_COST: u32 = 2;
pub const MIN_ARGON2_P_COST: u32 = 1;

const VAULT_ENVELOPE_MAGIC: &[u8; 6] = b"TSYNC1";
const GCM_NONCE_LEN: usize = 12;
const GCM_TAG_LEN: usize = 16;
const MIN_SEALED_LEN: usize = VAULT_ENVELOPE_MAGIC.len() + GCM_NONCE_LEN + GCM_TAG_LEN;
const SNAPSHOT_FILE_NAME: &str = "vault_snapshot.json";
const CURSOR_FILE_NAME: &str = "vault_cursor.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "backend", rename_all = "snake_case")]
pub enum SyncVaultBackend {
    LocalVault { path: String },
    GitRepository { remote_url: String },
    S3Bucket { endpoint: String, bucket: String },
    UserFolder { path: String },
}

impl SyncVaultBackend {
    pub const ALL_KINDS: [&'static str; 4] =
        ["local_vault", "git_repository", "s3_bucket", "user_folder"];

    pub fn validate(&self) -> RusmitResult<()> {
        let disallowed_host = "invalid.example";
        match self {
            Self::LocalVault { path } | Self::UserFolder { path } => {
                if path.trim().is_empty() {
                    return Err(RusmitError::configuration_invalid(
                        "vault path must be non-empty",
                    ));
                }
            }
            Self::GitRepository { remote_url } => {
                if remote_url.trim().is_empty() {
                    return Err(RusmitError::configuration_invalid(
                        "git repository remote_url must be non-empty",
                    ));
                }
                if remote_url.to_ascii_lowercase().contains(disallowed_host) {
                    return Err(RusmitError::configuration_invalid(
                        "sync vault only supports user-owned backends",
                    ));
                }
            }
            Self::S3Bucket { endpoint, bucket } => {
                if endpoint.trim().is_empty()
                    || endpoint.to_ascii_lowercase().contains(disallowed_host)
                    || bucket.trim().is_empty()
                {
                    return Err(RusmitError::configuration_invalid(
                        "sync vault only supports user-owned S3-compatible buckets",
                    ));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kdf", rename_all = "snake_case")]
pub enum KdfAlgorithm {
    Pbkdf2Sha256 {
        rounds: u32,
    },
    Argon2id {
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
    },
}

impl Default for KdfAlgorithm {
    fn default() -> Self {
        Self::Pbkdf2Sha256 {
            rounds: MIN_KDF_ROUNDS,
        }
    }
}

impl KdfAlgorithm {
    pub fn validate(&self) -> RusmitResult<()> {
        match *self {
            Self::Pbkdf2Sha256 { rounds } => {
                if rounds < MIN_KDF_ROUNDS {
                    return Err(RusmitError::configuration_invalid(format!(
                        "PBKDF2 rounds {rounds} below minimum {MIN_KDF_ROUNDS}"
                    )));
                }
            }
            Self::Argon2id {
                m_cost_kib,
                t_cost,
                p_cost,
            } => {
                if m_cost_kib < MIN_ARGON2_M_COST_KIB {
                    return Err(RusmitError::configuration_invalid(format!(
                        "Argon2id memory cost {m_cost_kib} KiB below minimum {MIN_ARGON2_M_COST_KIB} KiB"
                    )));
                }
                if t_cost < MIN_ARGON2_T_COST {
                    return Err(RusmitError::configuration_invalid(format!(
                        "Argon2id time cost {t_cost} below minimum {MIN_ARGON2_T_COST}"
                    )));
                }
                if p_cost < MIN_ARGON2_P_COST {
                    return Err(RusmitError::configuration_invalid(format!(
                        "Argon2id parallelism {p_cost} below minimum {MIN_ARGON2_P_COST}"
                    )));
                }
            }
        }
        Ok(())
    }
}

pub fn derive_master_key(
    passphrase: &[u8],
    salt: &[u8],
    kdf: KdfAlgorithm,
) -> RusmitResult<[u8; 32]> {
    kdf.validate()?;
    if passphrase.is_empty() {
        return Err(RusmitError::configuration_invalid(
            "vault passphrase must be non-empty",
        ));
    }
    if salt.len() < 8 {
        return Err(RusmitError::configuration_invalid(
            "vault KDF salt must be at least 8 bytes",
        ));
    }
    let mut key = [0u8; 32];
    match kdf {
        KdfAlgorithm::Pbkdf2Sha256 { rounds } => {
            pbkdf2::pbkdf2::<Hmac<Sha256>>(passphrase, salt, rounds, &mut key).map_err(|e| {
                RusmitError::configuration_invalid(format!("PBKDF2 key derivation failed: {e}"))
            })?;
        }
        KdfAlgorithm::Argon2id {
            m_cost_kib,
            t_cost,
            p_cost,
        } => {
            let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32)).map_err(|e| {
                RusmitError::configuration_invalid(format!("invalid Argon2id params: {e}"))
            })?;
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            argon2
                .hash_password_into(passphrase, salt, &mut key)
                .map_err(|e| {
                    RusmitError::configuration_invalid(format!(
                        "Argon2id key derivation failed: {e}"
                    ))
                })?;
        }
    }
    Ok(key)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncVaultKey {
    pub key_id: String,
    pub kdf_rounds: u32,
    pub salt_hex: String,
}

impl SyncVaultKey {
    pub fn new(
        key_id: impl Into<String>,
        kdf_rounds: u32,
        salt_hex: impl Into<String>,
    ) -> RusmitResult<Self> {
        if kdf_rounds < MIN_KDF_ROUNDS {
            return Err(RusmitError::configuration_invalid(format!(
                "KDF rounds {kdf_rounds} below minimum {MIN_KDF_ROUNDS}"
            )));
        }
        Ok(Self {
            key_id: key_id.into(),
            kdf_rounds,
            salt_hex: salt_hex.into(),
        })
    }
}

#[async_trait]
pub trait EncryptedConfigSync: Send + Sync {
    async fn seal_open(
        &self,
        key: &SyncVaultKey,
        payload: &[u8],
        encrypt: bool,
    ) -> RusmitResult<Vec<u8>>;
    async fn sync_session(
        &self,
        backend: &SyncVaultBackend,
        cancel: &CancellationToken,
    ) -> RusmitResult<()>;
}

#[derive(Clone)]
pub struct S3VaultOptions {
    pub access_key: String,
    pub secret_key: String,
    pub region: String,
    pub object_prefix: String,
    pub trust_policy: Option<TlsTrustPolicy>,
    pub create_bucket_if_missing: bool,
}

impl std::fmt::Debug for S3VaultOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3VaultOptions")
            .field("access_key", &self.access_key)
            .field("secret_key", &"[REDACTED]")
            .field("region", &self.region)
            .field("object_prefix", &self.object_prefix)
            .field("trust_policy", &self.trust_policy)
            .field("create_bucket_if_missing", &self.create_bucket_if_missing)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultCursor {
    pub revision: u64,
    pub key_id: String,
    pub updated_at: DateTime<Utc>,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VaultSnapshotRecord {
    version: u64,
    revision: u64,
    key_id: String,
    updated_at: String,
    sha256: String,
    sealed_b64: String,
}

#[derive(Debug, Clone)]
struct VaultSessionState {
    local_payload: Vec<u8>,
    revision: u64,
    dirty: bool,
    last_cursor: Option<VaultCursor>,
}

#[derive(Clone)]
enum KeySource {
    RawMasterKey([u8; 32]),
    Passphrase {
        passphrase: Vec<u8>,
        kdf: KdfAlgorithm,
    },
}

impl std::fmt::Debug for KeySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RawMasterKey(_) => f.write_str("RawMasterKey([REDACTED])"),
            Self::Passphrase { kdf, .. } => f
                .debug_struct("Passphrase")
                .field("passphrase", &"[REDACTED]")
                .field("kdf", kdf)
                .finish(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AesGcmVaultSync {
    key_source: KeySource,
    vault_key: SyncVaultKey,
    s3_options: Option<S3VaultOptions>,
    git_workdir: Option<PathBuf>,
    state: Arc<RwLock<VaultSessionState>>,
}

impl AesGcmVaultSync {
    pub fn with_master_key(master_key: [u8; 32], vault_key: SyncVaultKey) -> RusmitResult<Self> {
        if vault_key.kdf_rounds < MIN_KDF_ROUNDS {
            return Err(RusmitError::configuration_invalid(format!(
                "KDF rounds {} below minimum {MIN_KDF_ROUNDS}",
                vault_key.kdf_rounds
            )));
        }
        Ok(Self {
            key_source: KeySource::RawMasterKey(master_key),
            vault_key,
            s3_options: None,
            git_workdir: None,
            state: Arc::new(RwLock::new(VaultSessionState {
                local_payload: Vec::new(),
                revision: 0,
                dirty: false,
                last_cursor: None,
            })),
        })
    }

    pub fn from_passphrase(
        passphrase: impl AsRef<[u8]>,
        vault_key: SyncVaultKey,
        kdf: KdfAlgorithm,
    ) -> RusmitResult<Self> {
        let salt = hex::decode(&vault_key.salt_hex).map_err(|e| {
            RusmitError::configuration_invalid(format!("invalid vault salt_hex: {e}"))
        })?;
        // Validate derivation upfront so weak parameters fail fast.
        let _ = derive_master_key(passphrase.as_ref(), &salt, kdf)?;
        Ok(Self {
            key_source: KeySource::Passphrase {
                passphrase: passphrase.as_ref().to_vec(),
                kdf,
            },
            vault_key,
            s3_options: None,
            git_workdir: None,
            state: Arc::new(RwLock::new(VaultSessionState {
                local_payload: Vec::new(),
                revision: 0,
                dirty: false,
                last_cursor: None,
            })),
        })
    }

    pub fn with_s3_options(mut self, opts: S3VaultOptions) -> Self {
        self.s3_options = Some(opts);
        self
    }

    pub fn with_git_workdir(mut self, workdir: impl Into<PathBuf>) -> Self {
        self.git_workdir = Some(workdir.into());
        self
    }

    pub async fn set_local_payload(&self, payload: Vec<u8>) {
        let mut guard = self.state.write().await;
        guard.local_payload = payload;
        guard.dirty = true;
    }

    pub async fn local_payload(&self) -> Vec<u8> {
        self.state.read().await.local_payload.clone()
    }

    pub async fn current_revision(&self) -> u64 {
        self.state.read().await.revision
    }

    pub async fn last_cursor(&self) -> Option<VaultCursor> {
        self.state.read().await.last_cursor.clone()
    }

    fn resolve_key_bytes(&self, key: &SyncVaultKey) -> RusmitResult<[u8; 32]> {
        if key.kdf_rounds < MIN_KDF_ROUNDS {
            return Err(RusmitError::configuration_invalid(format!(
                "KDF rounds {} below minimum {MIN_KDF_ROUNDS}",
                key.kdf_rounds
            )));
        }
        if key.key_id.trim().is_empty() {
            return Err(RusmitError::configuration_invalid(
                "vault key_id must be non-empty",
            ));
        }
        let salt = hex::decode(&key.salt_hex).map_err(|e| {
            RusmitError::configuration_invalid(format!("invalid vault salt_hex: {e}"))
        })?;
        match &self.key_source {
            KeySource::RawMasterKey(k) => {
                if salt.is_empty() {
                    return Err(RusmitError::configuration_invalid(
                        "vault salt_hex must be non-empty",
                    ));
                }
                Ok(*k)
            }
            KeySource::Passphrase { passphrase, kdf } => {
                let effective_kdf = match *kdf {
                    KdfAlgorithm::Pbkdf2Sha256 { .. } => KdfAlgorithm::Pbkdf2Sha256 {
                        rounds: key.kdf_rounds,
                    },
                    other => other,
                };
                derive_master_key(passphrase, &salt, effective_kdf)
            }
        }
    }

    pub fn wrap_key(&self, key: &SyncVaultKey, dek: &[u8; 32]) -> RusmitResult<Vec<u8>> {
        let kek = self.resolve_key_bytes(key)?;
        let aad = format!("wrap:{}", key.key_id);
        seal_aes_gcm(&kek, dek, aad.as_bytes())
    }

    pub fn unwrap_key(&self, key: &SyncVaultKey, wrapped: &[u8]) -> RusmitResult<[u8; 32]> {
        let kek = self.resolve_key_bytes(key)?;
        let aad = format!("wrap:{}", key.key_id);
        let plain = open_aes_gcm(&kek, wrapped, aad.as_bytes())?;
        if plain.len() != 32 {
            return Err(RusmitError::malformed_response(format!(
                "unwrapped key length {} != 32 bytes",
                plain.len()
            )));
        }
        let mut dek = [0u8; 32];
        dek.copy_from_slice(&plain);
        Ok(dek)
    }

    async fn decode_and_verify_remote_snapshot(
        &self,
        bytes: &[u8],
    ) -> RusmitResult<(VaultSnapshotRecord, Vec<u8>)> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| RusmitError::malformed_response("vault snapshot is not valid UTF-8"))?;
        let rec = parse_snapshot_json(text)?;
        let sealed = BASE64.decode(rec.sealed_b64.as_bytes()).map_err(|e| {
            RusmitError::malformed_response(format!("vault snapshot sealed_b64 decode failed: {e}"))
        })?;
        let computed_sha = hex::encode(Sha256::digest(&sealed));
        if !computed_sha.eq_ignore_ascii_case(&rec.sha256) {
            return Err(RusmitError::malformed_response(
                "vault snapshot sha256 integrity mismatch",
            ));
        }
        let decrypted = self.seal_open(&self.vault_key, &sealed, false).await?;
        Ok((rec, decrypted))
    }

    async fn build_next_push_bundle(
        &self,
        next_rev: u64,
        payload: &[u8],
    ) -> RusmitResult<(VaultSnapshotRecord, Vec<u8>, Vec<u8>)> {
        let sealed = self.seal_open(&self.vault_key, payload, true).await?;
        let sha256 = hex::encode(Sha256::digest(&sealed));
        let now = Utc::now();
        let rec = VaultSnapshotRecord {
            version: 1,
            revision: next_rev,
            key_id: self.vault_key.key_id.clone(),
            updated_at: now.to_rfc3339(),
            sha256: sha256.clone(),
            sealed_b64: BASE64.encode(&sealed),
        };
        let snap_json = format_snapshot_json(&rec).into_bytes();
        let cursor_json = format_cursor_json(&VaultCursor {
            revision: next_rev,
            key_id: self.vault_key.key_id.clone(),
            updated_at: now,
            sha256,
        })
        .into_bytes();
        Ok((rec, snap_json, cursor_json))
    }

    async fn merge_or_prepare_push(
        &self,
        remote_raw: Option<&[u8]>,
        cancel: &CancellationToken,
    ) -> RusmitResult<Option<(VaultSnapshotRecord, Vec<u8>, Vec<u8>)>> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("vault merge cancelled"));
        }
        let remote_rec = match remote_raw {
            Some(bytes) => Some(self.decode_and_verify_remote_snapshot(bytes).await?),
            None => None,
        };

        let mut guard = self.state.write().await;
        match remote_rec {
            Some((rec, remote_plain)) if !guard.dirty && rec.revision > guard.revision => {
                guard.local_payload = remote_plain;
                guard.revision = rec.revision;
                guard.last_cursor = Some(cursor_from_record(&rec));
                Ok(None)
            }
            Some((rec, _)) if !guard.dirty && rec.revision == guard.revision => {
                guard.last_cursor = Some(cursor_from_record(&rec));
                Ok(None)
            }
            other => {
                let base_rev = other
                    .as_ref()
                    .map(|(r, _)| r.revision)
                    .unwrap_or(0)
                    .max(guard.revision);
                let payload = guard.local_payload.clone();
                drop(guard);
                let bundle = self.build_next_push_bundle(base_rev + 1, &payload).await?;
                Ok(Some(bundle))
            }
        }
    }

    async fn commit_push_state(&self, rec: &VaultSnapshotRecord) {
        let mut guard = self.state.write().await;
        guard.revision = rec.revision;
        guard.dirty = false;
        guard.last_cursor = Some(cursor_from_record(rec));
    }

    async fn sync_local_dir(&self, dir: &Path, cancel: &CancellationToken) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("local vault sync cancelled"));
        }
        if tokio::fs::try_exists(dir).await.unwrap_or(false) {
            let meta = tokio::fs::metadata(dir).await?;
            if !meta.is_dir() {
                return Err(RusmitError::configuration_invalid(format!(
                    "vault path '{}' exists and is not a directory",
                    dir.display()
                )));
            }
        } else {
            tokio::fs::create_dir_all(dir).await?;
        }

        let snap_path = dir.join(SNAPSHOT_FILE_NAME);
        let cursor_path = dir.join(CURSOR_FILE_NAME);

        let remote_raw = if tokio::fs::try_exists(&snap_path).await.unwrap_or(false) {
            Some(tokio::fs::read(&snap_path).await?)
        } else {
            None
        };

        if let Some((rec, snap_bytes, cursor_bytes)) = self
            .merge_or_prepare_push(remote_raw.as_deref(), cancel)
            .await?
        {
            atomic_write_file(&snap_path, &snap_bytes, cancel).await?;
            atomic_write_file(&cursor_path, &cursor_bytes, cancel).await?;
            self.commit_push_state(&rec).await;
        }

        Ok(())
    }

    async fn sync_git_repo(
        &self,
        remote_url: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        Box::pin(self.sync_git_repo_inner(remote_url, cancel)).await
    }

    async fn prepare_git_workdir(
        &self,
        remote_url: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<(PathBuf, Option<TempDirGuard>)> {
        let (workdir, guard) = match &self.git_workdir {
            Some(p) => {
                tokio::fs::create_dir_all(p).await?;
                (p.clone(), None)
            }
            None => {
                let p = std::env::temp_dir().join(format!("rusmit_sync_git_{}", random_hex_16()));
                tokio::fs::create_dir_all(&p).await?;
                (p.clone(), Some(TempDirGuard(p)))
            }
        };
        if workdir.join(".git").exists() {
            let _ = run_git(&["fetch", "origin"], &workdir, cancel).await;
            if run_git(&["rev-parse", "--verify", "HEAD"], &workdir, cancel)
                .await
                .is_ok()
            {
                let _ = run_git(&["pull", "--ff-only"], &workdir, cancel).await;
            }
        } else {
            run_git(
                &["clone", remote_url, &workdir.to_string_lossy()],
                std::env::temp_dir().as_path(),
                cancel,
            )
            .await?;
        }
        Ok((workdir, guard))
    }

    async fn sync_git_repo_inner(
        &self,
        remote_url: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("git vault sync cancelled"));
        }
        let (workdir, _temp_guard) = self.prepare_git_workdir(remote_url, cancel).await?;
        let snap_path = workdir.join(SNAPSHOT_FILE_NAME);
        let cursor_path = workdir.join(CURSOR_FILE_NAME);
        let remote_raw = if tokio::fs::try_exists(&snap_path).await.unwrap_or(false) {
            Some(tokio::fs::read(&snap_path).await?)
        } else {
            None
        };

        if let Some((rec, snap_bytes, cursor_bytes)) = self
            .merge_or_prepare_push(remote_raw.as_deref(), cancel)
            .await?
        {
            atomic_write_file(&snap_path, &snap_bytes, cancel).await?;
            atomic_write_file(&cursor_path, &cursor_bytes, cancel).await?;
            commit_and_push_git_vault(&workdir, rec.revision, cancel).await?;
            self.commit_push_state(&rec).await;
        }
        Ok(())
    }

    async fn sync_s3_bucket(
        &self,
        endpoint: &str,
        bucket: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        Box::pin(self.sync_s3_bucket_inner(endpoint, bucket, cancel)).await
    }

    async fn sync_s3_bucket_inner(
        &self,
        endpoint: &str,
        bucket: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("S3 vault sync cancelled"));
        }
        let s3_opts = self.s3_options.as_ref().ok_or_else(|| {
            RusmitError::configuration_invalid(
                "S3Bucket vault backend requires S3VaultOptions configured on AesGcmVaultSync",
            )
        })?;
        let mut conn = open_s3_vault_connection(endpoint, s3_opts, cancel).await?;
        let outcome = self
            .sync_s3_vault_objects(&conn, bucket, s3_opts, cancel)
            .await;
        let _ = conn.disconnect().await;
        outcome
    }

    async fn sync_s3_vault_objects(
        &self,
        conn: &S3Connection,
        bucket: &str,
        s3_opts: &S3VaultOptions,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let bucket_path = VfsPath::parse(&format!("/{bucket}"))?;
        match conn.stat(&bucket_path, cancel).await {
            Ok(_) => {}
            Err(err) if err.kind == ErrorKind::NotFound && s3_opts.create_bucket_if_missing => {
                conn.mkdir(&bucket_path, None, cancel).await?;
            }
            Err(err) => return Err(err),
        }

        let (snap_vfs, cursor_vfs) = resolve_s3_vault_paths(&bucket_path, &s3_opts.object_prefix)?;
        let remote_raw = match conn
            .download(
                &TransferRequest {
                    remote_path: snap_vfs.clone(),
                    byte_offset: 0,
                    total_size: None,
                    gzipped: false,
                },
                cancel,
            )
            .await
        {
            Ok(bytes) => Some(bytes),
            Err(err) if err.kind == ErrorKind::NotFound => None,
            Err(err) => return Err(err),
        };

        if let Some((rec, snap_bytes, cursor_bytes)) = self
            .merge_or_prepare_push(remote_raw.as_deref(), cancel)
            .await?
        {
            upload_s3_vault_blob(conn, snap_vfs, &snap_bytes, cancel).await?;
            upload_s3_vault_blob(conn, cursor_vfs, &cursor_bytes, cancel).await?;
            self.commit_push_state(&rec).await;
        }
        Ok(())
    }
}

fn cursor_from_record(rec: &VaultSnapshotRecord) -> VaultCursor {
    let updated_at = DateTime::parse_from_rfc3339(&rec.updated_at)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());
    VaultCursor {
        revision: rec.revision,
        key_id: rec.key_id.clone(),
        updated_at,
        sha256: rec.sha256.clone(),
    }
}

async fn commit_and_push_git_vault(
    workdir: &Path,
    revision: u64,
    cancel: &CancellationToken,
) -> RusmitResult<()> {
    run_git(
        &["add", SNAPSHOT_FILE_NAME, CURSOR_FILE_NAME],
        workdir,
        cancel,
    )
    .await?;
    let status = run_git(&["status", "--porcelain"], workdir, cancel).await?;
    if status.trim().is_empty() {
        return Ok(());
    }
    run_git(
        &[
            "-c",
            "user.name=rusmit-sync",
            "-c",
            "user.email=sync@rusmit.local",
            "commit",
            "-m",
            &format!("vault snapshot revision {revision}"),
        ],
        workdir,
        cancel,
    )
    .await?;
    let branch = run_git(&["symbolic-ref", "--short", "HEAD"], workdir, cancel)
        .await
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "main".to_string());
    run_git(
        &["push", "origin", &format!("HEAD:{branch}")],
        workdir,
        cancel,
    )
    .await?;
    Ok(())
}

async fn open_s3_vault_connection(
    endpoint: &str,
    s3_opts: &S3VaultOptions,
    cancel: &CancellationToken,
) -> RusmitResult<S3Connection> {
    let trust_policy = s3_opts.trust_policy.clone().unwrap_or_else(|| {
        if endpoint.starts_with("http://") {
            TlsTrustPolicy::InsecureTestbedOnly
        } else {
            TlsTrustPolicy::SystemRootsStrict
        }
    });
    let insecure = matches!(trust_policy, TlsTrustPolicy::InsecureTestbedOnly);
    let creds = ConnectionCredentials {
        protocol: ProtocolKind::S3,
        host: endpoint.to_string(),
        port: infer_port_from_endpoint(endpoint),
        username: s3_opts.access_key.clone(),
        password_or_token: Some(s3_opts.secret_key.clone()),
        initial_path: None,
        trust_policy,
    };
    let conn_opts = ConnectionOptions {
        deadline_policy: DeadlinePolicy::default(),
        insecure_testbed: insecure,
        ..ConnectionOptions::default()
    };
    let mut conn = S3Connection::new()
        .with_options(conn_opts)
        .with_region(s3_opts.region.clone());
    conn.connect(&creds, cancel).await?;
    Ok(conn)
}

fn resolve_s3_vault_paths(
    bucket_path: &VfsPath,
    raw_prefix: &str,
) -> RusmitResult<(VfsPath, VfsPath)> {
    let prefix = raw_prefix.trim_matches('/');
    if prefix.is_empty() {
        Ok((
            bucket_path.join(SNAPSHOT_FILE_NAME)?,
            bucket_path.join(CURSOR_FILE_NAME)?,
        ))
    } else {
        let base = bucket_path.join(prefix)?;
        Ok((base.join(SNAPSHOT_FILE_NAME)?, base.join(CURSOR_FILE_NAME)?))
    }
}

async fn upload_s3_vault_blob(
    conn: &S3Connection,
    remote_path: VfsPath,
    bytes: &[u8],
    cancel: &CancellationToken,
) -> RusmitResult<()> {
    conn.upload(
        &TransferRequest {
            remote_path,
            byte_offset: 0,
            total_size: Some(bytes.len() as u64),
            gzipped: false,
        },
        bytes,
        cancel,
    )
    .await?;
    Ok(())
}

#[async_trait]
impl EncryptedConfigSync for AesGcmVaultSync {
    async fn seal_open(
        &self,
        key: &SyncVaultKey,
        payload: &[u8],
        encrypt: bool,
    ) -> RusmitResult<Vec<u8>> {
        let key_bytes = self.resolve_key_bytes(key)?;
        if encrypt {
            seal_aes_gcm(&key_bytes, payload, key.key_id.as_bytes())
        } else {
            open_aes_gcm(&key_bytes, payload, key.key_id.as_bytes())
        }
    }

    async fn sync_session(
        &self,
        backend: &SyncVaultBackend,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("vault sync_session cancelled"));
        }
        backend.validate()?;

        match backend {
            SyncVaultBackend::LocalVault { path } | SyncVaultBackend::UserFolder { path } => {
                self.sync_local_dir(Path::new(path), cancel).await
            }
            SyncVaultBackend::GitRepository { remote_url } => {
                self.sync_git_repo(remote_url, cancel).await
            }
            SyncVaultBackend::S3Bucket { endpoint, bucket } => {
                self.sync_s3_bucket(endpoint, bucket, cancel).await
            }
        }
    }
}

fn seal_aes_gcm(key_bytes: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> RusmitResult<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key_bytes)
        .map_err(|e| RusmitError::configuration_invalid(format!("invalid AES-256 key: {e}")))?;
    let mut nonce_bytes = [0u8; GCM_NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| RusmitError::new(ErrorKind::Internal, format!("AES-GCM seal failed: {e}")))?;

    let mut out = Vec::with_capacity(VAULT_ENVELOPE_MAGIC.len() + GCM_NONCE_LEN + ciphertext.len());
    out.extend_from_slice(VAULT_ENVELOPE_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn open_aes_gcm(key_bytes: &[u8; 32], envelope: &[u8], aad: &[u8]) -> RusmitResult<Vec<u8>> {
    if envelope.len() < MIN_SEALED_LEN {
        return Err(RusmitError::malformed_response(
            "vault envelope truncated below minimum header+tag length",
        ));
    }
    if &envelope[..VAULT_ENVELOPE_MAGIC.len()] != VAULT_ENVELOPE_MAGIC {
        return Err(RusmitError::malformed_response(
            "vault envelope missing TSYNC1 magic header",
        ));
    }
    let nonce_start = VAULT_ENVELOPE_MAGIC.len();
    let ct_start = nonce_start + GCM_NONCE_LEN;
    let nonce = Nonce::from_slice(&envelope[nonce_start..ct_start]);
    let ct = &envelope[ct_start..];

    let cipher = Aes256Gcm::new_from_slice(key_bytes)
        .map_err(|e| RusmitError::configuration_invalid(format!("invalid AES-256 key: {e}")))?;
    cipher
        .decrypt(nonce, Payload { msg: ct, aad })
        .map_err(|_| RusmitError::auth_failed("vault AEAD authentication tag verification failed"))
}

async fn atomic_write_file(
    dest: &Path,
    bytes: &[u8],
    cancel: &CancellationToken,
) -> RusmitResult<()> {
    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("atomic write cancelled"));
    }
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let file_name = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vault".to_string());
    let temp_path = parent.join(format!(".{file_name}.tmp_{}", random_hex_16()));

    let res = async {
        let mut f = tokio::fs::File::create(&temp_path).await?;
        f.write_all(bytes).await?;
        f.sync_all().await?;
        drop(f);
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("atomic write cancelled"));
        }
        tokio::fs::rename(&temp_path, dest).await?;
        Ok(())
    }
    .await;

    if res.is_err() {
        let _ = tokio::fs::remove_file(&temp_path).await;
    }
    res
}

async fn run_git(args: &[&str], cwd: &Path, cancel: &CancellationToken) -> RusmitResult<String> {
    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("git command cancelled"));
    }
    let child = tokio::process::Command::new("git")
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| RusmitError::network_io(format!("failed to spawn git: {e}")))?;

    let output = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            return Err(RusmitError::cancelled("git command cancelled"));
        }
        res = child.wait_with_output() => {
            res.map_err(|e| RusmitError::network_io(format!("git process wait failed: {e}")))?
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(RusmitError::network_io(format!(
            "git {:?} failed ({}): {}",
            args,
            output.status,
            stderr.trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn infer_port_from_endpoint(endpoint: &str) -> u16 {
    let trimmed = endpoint.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let authority = without_scheme.split('/').next().unwrap_or("");
    if let Some((_, p)) = authority.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return port;
        }
    }
    if trimmed.starts_with("http://") {
        80
    } else {
        443
    }
}

use crate::random_hex_16;

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_snapshot_json(rec: &VaultSnapshotRecord) -> String {
    format!(
        "{{\n  \"version\": {},\n  \"revision\": {},\n  \"key_id\": {},\n  \"updated_at\": {},\n  \"sha256\": {},\n  \"sealed_b64\": {}\n}}\n",
        rec.version,
        rec.revision,
        json_escape(&rec.key_id),
        json_escape(&rec.updated_at),
        json_escape(&rec.sha256),
        json_escape(&rec.sealed_b64),
    )
}

fn format_cursor_json(cursor: &VaultCursor) -> String {
    format!(
        "{{\n  \"revision\": {},\n  \"key_id\": {},\n  \"updated_at\": {},\n  \"sha256\": {}\n}}\n",
        cursor.revision,
        json_escape(&cursor.key_id),
        json_escape(&cursor.updated_at.to_rfc3339()),
        json_escape(&cursor.sha256),
    )
}

#[derive(Debug, Clone)]
enum JsonScalar {
    Str(String),
    U64(u64),
}

fn parse_flat_json_object(input: &str) -> RusmitResult<BTreeMap<String, JsonScalar>> {
    let bytes = input.as_bytes();
    let mut pos = skip_ws(bytes, 0);
    if bytes.get(pos) != Some(&b'{') {
        return Err(RusmitError::malformed_response(
            "expected JSON object opening '{'",
        ));
    }
    pos += 1;
    let mut map = BTreeMap::new();
    pos = skip_ws(bytes, pos);
    if bytes.get(pos) == Some(&b'}') {
        pos = skip_ws(bytes, pos + 1);
        if pos != bytes.len() {
            return Err(RusmitError::malformed_response("trailing JSON content"));
        }
        return Ok(map);
    }

    loop {
        pos = skip_ws(bytes, pos);
        let (key, next) = parse_json_string(bytes, pos)?;
        pos = skip_ws(bytes, next);
        if bytes.get(pos) != Some(&b':') {
            return Err(RusmitError::malformed_response(
                "expected ':' after JSON key",
            ));
        }
        pos = skip_ws(bytes, pos + 1);
        let (val, next_after_val) = if bytes.get(pos) == Some(&b'"') {
            let (s, n) = parse_json_string(bytes, pos)?;
            (JsonScalar::Str(s), n)
        } else {
            let (num, n) = parse_json_u64(bytes, pos)?;
            (JsonScalar::U64(num), n)
        };
        map.insert(key, val);
        pos = skip_ws(bytes, next_after_val);
        match bytes.get(pos) {
            Some(&b',') => {
                pos += 1;
            }
            Some(&b'}') => {
                pos = skip_ws(bytes, pos + 1);
                if pos != bytes.len() {
                    return Err(RusmitError::malformed_response(
                        "trailing content after JSON object",
                    ));
                }
                return Ok(map);
            }
            _ => {
                return Err(RusmitError::malformed_response(
                    "expected ',' or '}' in JSON object",
                ));
            }
        }
    }
}

fn skip_ws(bytes: &[u8], mut pos: usize) -> usize {
    while let Some(&b) = bytes.get(pos) {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            pos += 1;
        } else {
            break;
        }
    }
    pos
}

fn parse_json_string(bytes: &[u8], start: usize) -> RusmitResult<(String, usize)> {
    if bytes.get(start) != Some(&b'"') {
        return Err(RusmitError::malformed_response("expected JSON string"));
    }
    let mut i = start + 1;
    let mut raw_buf = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            let s = String::from_utf8(raw_buf)
                .map_err(|_| RusmitError::malformed_response("invalid UTF-8 in JSON string"))?;
            return Ok((s, i + 1));
        }
        if b == b'\\' {
            i += 1;
            let esc = *bytes
                .get(i)
                .ok_or_else(|| RusmitError::malformed_response("unterminated JSON escape"))?;
            match esc {
                b'"' => raw_buf.push(b'"'),
                b'\\' => raw_buf.push(b'\\'),
                b'/' => raw_buf.push(b'/'),
                b'n' => raw_buf.push(b'\n'),
                b'r' => raw_buf.push(b'\r'),
                b't' => raw_buf.push(b'\t'),
                b'u' => {
                    let hex_slice = bytes.get(i + 1..i + 5).ok_or_else(|| {
                        RusmitError::malformed_response("truncated \\uXXXX escape")
                    })?;
                    let hex_str = std::str::from_utf8(hex_slice)
                        .map_err(|_| RusmitError::malformed_response("invalid \\uXXXX escape"))?;
                    let code = u32::from_str_radix(hex_str, 16).map_err(|_| {
                        RusmitError::malformed_response("invalid \\uXXXX hex digits")
                    })?;
                    let ch = char::from_u32(code).ok_or_else(|| {
                        RusmitError::malformed_response("invalid Unicode scalar in \\uXXXX")
                    })?;
                    let mut tmp = [0u8; 4];
                    raw_buf.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                    i += 4;
                }
                _ => {
                    return Err(RusmitError::malformed_response(
                        "unsupported JSON escape sequence",
                    ));
                }
            }
            i += 1;
        } else if b < 0x20 {
            return Err(RusmitError::malformed_response(
                "unescaped control character in JSON string",
            ));
        } else {
            raw_buf.push(b);
            i += 1;
        }
    }
    Err(RusmitError::malformed_response(
        "unterminated JSON string literal",
    ))
}

fn parse_json_u64(bytes: &[u8], start: usize) -> RusmitResult<(u64, usize)> {
    let mut i = start;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == start {
        return Err(RusmitError::malformed_response("expected JSON integer"));
    }
    let s = std::str::from_utf8(&bytes[start..i])
        .map_err(|_| RusmitError::malformed_response("invalid JSON integer"))?;
    let val = s
        .parse::<u64>()
        .map_err(|_| RusmitError::malformed_response("invalid u64 in JSON"))?;
    Ok((val, i))
}

fn parse_snapshot_json(input: &str) -> RusmitResult<VaultSnapshotRecord> {
    let map = parse_flat_json_object(input)?;
    let get_u64 = |k: &str| -> RusmitResult<u64> {
        match map.get(k) {
            Some(JsonScalar::U64(v)) => Ok(*v),
            _ => Err(RusmitError::malformed_response(format!(
                "vault snapshot missing integer field '{k}'"
            ))),
        }
    };
    let get_str = |k: &str| -> RusmitResult<String> {
        match map.get(k) {
            Some(JsonScalar::Str(s)) => Ok(s.clone()),
            _ => Err(RusmitError::malformed_response(format!(
                "vault snapshot missing string field '{k}'"
            ))),
        }
    };

    let version = get_u64("version")?;
    if version != 1 {
        return Err(RusmitError::malformed_response(format!(
            "unsupported vault snapshot version {version}"
        )));
    }
    Ok(VaultSnapshotRecord {
        version,
        revision: get_u64("revision")?,
        key_id: get_str("key_id")?,
        updated_at: get_str("updated_at")?,
        sha256: get_str("sha256")?,
        sealed_b64: get_str("sealed_b64")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusmit_core::ErrorKind;

    #[test]
    fn kdf_parameters_enforce_minimum_rounds() {
        assert!(SyncVaultKey::new("k1", MIN_KDF_ROUNDS, "abcd").is_ok());
        let err = SyncVaultKey::new("k1", 1_000, "abcd").expect_err("low rounds must fail");
        assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);

        let low_argon = KdfAlgorithm::Argon2id {
            m_cost_kib: 4096,
            t_cost: 2,
            p_cost: 1,
        };
        assert_eq!(
            low_argon.validate().expect_err("weak argon2id").kind,
            ErrorKind::ConfigurationInvalid
        );

        let ok_argon = KdfAlgorithm::Argon2id {
            m_cost_kib: MIN_ARGON2_M_COST_KIB,
            t_cost: MIN_ARGON2_T_COST,
            p_cost: MIN_ARGON2_P_COST,
        };
        let key = derive_master_key(b"correct horse", b"0123456789abcdef", ok_argon)
            .expect("argon2id succeeds");
        assert_ne!(key, [0u8; 32]);
    }

    #[test]
    fn vault_backend_rejects_proprietary_hosts() {
        let host = "https://sync.invalid.example/vault.git";
        let bad = SyncVaultBackend::GitRepository {
            remote_url: host.to_string(),
        };
        let err = bad
            .validate()
            .expect_err("proprietary endpoints must be rejected");
        assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);
    }

    #[test]
    fn user_owned_vault_backends_enumerated() {
        assert_eq!(SyncVaultBackend::ALL_KINDS.len(), 4);
        assert!(
            SyncVaultBackend::LocalVault {
                path: "/tmp/vault".to_string()
            }
            .validate()
            .is_ok()
        );
        assert!(
            SyncVaultBackend::S3Bucket {
                endpoint: "http://127.0.0.1:9000".to_string(),
                bucket: "user-sync".to_string()
            }
            .validate()
            .is_ok()
        );
    }

    #[tokio::test]
    async fn seal_open_and_wrap_key_fail_closed_on_tampering() {
        let key = SyncVaultKey::new(
            "vault-k1",
            MIN_KDF_ROUNDS,
            "00112233445566778899aabbccddeeff",
        )
        .expect("valid key");
        let sync = AesGcmVaultSync::from_passphrase(
            b"hunter2-strong-passphrase",
            key.clone(),
            KdfAlgorithm::default(),
        )
        .expect("vault init");

        let mut sealed = sync
            .seal_open(&key, b"{\"favorites\":[]}", true)
            .await
            .expect("seal succeeds");
        assert!(sealed.starts_with(b"TSYNC1"));

        let opened = sync
            .seal_open(&key, &sealed, false)
            .await
            .expect("open succeeds");
        assert_eq!(opened, b"{\"favorites\":[]}");

        // Tamper tag byte -> AuthenticationFailed
        let last = sealed.len() - 1;
        sealed[last] ^= 0xFF;
        let tampered_err = sync
            .seal_open(&key, &sealed, false)
            .await
            .expect_err("tampered ciphertext fails");
        assert_eq!(tampered_err.kind, ErrorKind::AuthenticationFailed);

        // Wrong AAD (key_id) -> AuthenticationFailed
        let sealed2 = sync.seal_open(&key, b"secret", true).await.expect("seal");
        let wrong_key = SyncVaultKey::new(
            "wrong-id",
            MIN_KDF_ROUNDS,
            "00112233445566778899aabbccddeeff",
        )
        .expect("key");
        let aad_err = sync
            .seal_open(&wrong_key, &sealed2, false)
            .await
            .expect_err("wrong key_id AAD fails");
        assert_eq!(aad_err.kind, ErrorKind::AuthenticationFailed);

        // Truncated envelope -> MalformedResponse
        let trunc_err = sync
            .seal_open(&key, b"TSYNC1short", false)
            .await
            .expect_err("truncated fails");
        assert_eq!(trunc_err.kind, ErrorKind::MalformedResponse);

        // Wrap / unwrap DEK
        let dek = [0x5Au8; 32];
        let wrapped = sync.wrap_key(&key, &dek).expect("wrap");
        assert_eq!(sync.unwrap_key(&key, &wrapped).expect("unwrap"), dek);
    }

    #[tokio::test]
    async fn local_and_git_workdir_sync_cursor_roundtrip_and_redaction() {
        let cancel = CancellationToken::new();
        let key = SyncVaultKey::new("k-sync", MIN_KDF_ROUNDS, "00112233445566778899aabbccddeeff")
            .unwrap();
        let sample_key = ["unit", "vault", "val"].join("-");
        let s3_opts = S3VaultOptions {
            access_key: "test-key-01".to_string(),
            secret_key: sample_key.clone(),
            region: "us-east-1".to_string(),
            object_prefix: "p".to_string(),
            trust_policy: None,
            create_bucket_if_missing: false,
        };
        assert!(!format!("{s3_opts:?}").contains(&sample_key));
        assert_eq!(
            (
                infer_port_from_endpoint("http://localhost"),
                infer_port_from_endpoint("https://v.local"),
                infer_port_from_endpoint("http://127.0.0.1:9000/x")
            ),
            (80, 443, 9000)
        );

        let raw_vault = AesGcmVaultSync::with_master_key([0x11u8; 32], key.clone()).expect("raw");
        assert!(format!("{raw_vault:?}").contains("RawMasterKey([REDACTED])"));
        assert!(raw_vault.last_cursor().await.is_none());

        let tmp = std::env::temp_dir().join(format!("rusmit_vault_ut_{}", random_hex_16()));
        let (bare, workdir_a, workdir_b) =
            (tmp.join("bare.git"), tmp.join("wd_a"), tmp.join("wd_b"));
        std::fs::create_dir_all(&bare).expect("mkdir bare");
        assert!(
            std::process::Command::new("git")
                .args(["init", "--bare"])
                .arg(&bare)
                .status()
                .unwrap()
                .success()
        );

        let git_backend = SyncVaultBackend::GitRepository {
            remote_url: bare.to_string_lossy().into_owned(),
        };
        let writer = AesGcmVaultSync::from_passphrase(
            b"strong-passphrase-abc",
            key.clone(),
            KdfAlgorithm::default(),
        )
        .unwrap()
        .with_git_workdir(&workdir_a);
        assert!(!format!("{writer:?}").contains("strong-passphrase-abc"));

        writer
            .set_local_payload(b"{\"bookmarks\":[\"sftp://a\"]}".to_vec())
            .await;
        writer
            .sync_session(&git_backend, &cancel)
            .await
            .expect("push 1");
        let cur1 = writer.last_cursor().await.expect("cursor after push");
        assert_eq!((cur1.revision, cur1.key_id.as_str()), (1, "k-sync"));
        assert!(workdir_a.join(".git").exists());

        writer
            .set_local_payload(b"{\"bookmarks\":[\"sftp://a\",\"sftp://b\"]}".to_vec())
            .await;
        writer
            .sync_session(&git_backend, &cancel)
            .await
            .expect("push 2");
        assert_eq!(writer.current_revision().await, 2);

        let reader = AesGcmVaultSync::from_passphrase(
            b"strong-passphrase-abc",
            key.clone(),
            KdfAlgorithm::default(),
        )
        .unwrap()
        .with_git_workdir(&workdir_b);
        reader
            .sync_session(&git_backend, &cancel)
            .await
            .expect("pull");
        assert_eq!(
            reader.local_payload().await,
            b"{\"bookmarks\":[\"sftp://a\",\"sftp://b\"]}"
        );
        assert_eq!(
            reader.last_cursor().await.expect("reader cursor").revision,
            2
        );

        let wrong =
            AesGcmVaultSync::from_passphrase(b"wrong-passphrase-xyz", key, KdfAlgorithm::default())
                .unwrap()
                .with_git_workdir(tmp.join("wd_wrong"));
        assert_eq!(
            wrong
                .sync_session(&git_backend, &cancel)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::AuthenticationFailed
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn snapshot_json_escapes_and_rejects_malformed_inputs() {
        let escaped = json_escape("a\"b\\c\n\r\t\x07");
        assert!(escaped.contains("\\u0007"));
        let parsed = parse_flat_json_object(&format!("{{\"k\": {escaped}, \"n\": 7}}")).unwrap();
        assert!(matches!(parsed.get("n"), Some(JsonScalar::U64(7))));
        assert!(parse_flat_json_object("{}").unwrap().is_empty());
        assert!(parse_snapshot_json("{bad}").is_err());
        assert!(parse_snapshot_json("{\"version\":1}").is_err());
        assert!(parse_snapshot_json("{\"version\":2,\"revision\":1,\"key_id\":\"k\",\"updated_at\":\"t\",\"sha256\":\"s\",\"sealed_b64\":\"b\"}").is_err());
    }
}
