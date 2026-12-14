use crate::keys::{
    russh_public_to_ssh_key, sk_application_id, ssh_key_to_russh_public, LoadedSshKey,
    SshKeyLoader, SshKeyType,
};
use async_trait::async_trait;
use rusmit_core::{
    CancellationToken, ErrorKind, KeychainStore, NonInteractivePromptHandler, OperationRequest,
    PromptField, PromptHandler, RusmitError, RusmitResult,
};
use russh::client::KeyboardInteractiveAuthResponse;
use russh::keys::agent::client::AgentClient;
use russh::keys::encoding::Encoding;
use russh::keys::key as rkey;
use russh::{CryptoVec, Signer as RusshSigner};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use ssh_key::{LineEnding, PublicKey};
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SshCredential {
    Password {
        username: String,
    },
    PrivateKey {
        username: String,
        key_type: SshKeyType,
        key_path: String,
    },
    Agent {
        username: String,
    },
    Pkcs11 {
        username: String,
        provider_path: String,
    },
}

impl std::fmt::Debug for SshCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Password { username } => f
                .debug_struct("Password")
                .field("username", username)
                .finish(),
            Self::PrivateKey {
                username,
                key_type,
                key_path,
            } => f
                .debug_struct("PrivateKey")
                .field("username", username)
                .field("key_type", key_type)
                .field("key_path", key_path)
                .finish(),
            Self::Agent { username } => {
                f.debug_struct("Agent").field("username", username).finish()
            }
            Self::Pkcs11 {
                username,
                provider_path,
            } => f
                .debug_struct("Pkcs11")
                .field("username", username)
                .field("provider_path", provider_path)
                .finish(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pkcs11ProviderContract {
    pub module_path: String,
    pub interactive_pin: bool,
}

impl Pkcs11ProviderContract {
    pub fn new(module_path: impl Into<String>, interactive_pin: bool) -> RusmitResult<Self> {
        let path = module_path.into();
        if path.trim().is_empty() {
            return Err(RusmitError::configuration_invalid(
                "PKCS#11 module path cannot be empty",
            ));
        }
        Ok(Self {
            module_path: path,
            interactive_pin,
        })
    }
}

#[async_trait]
pub trait SshAuthenticator: Send + Sync {
    async fn acquire_credential(
        &self,
        host: &str,
        username: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<SshCredential>;
}

// --- FIDO2 Security Key (sk-ssh-ed25519 / sk-ecdsa) ---

pub type UserPresenceCallback = Arc<dyn Fn() + Send + Sync>;

#[async_trait]
pub trait SkKeySigner: Send + Sync {
    async fn public_keys(&self) -> RusmitResult<Vec<PublicKey>>;

    async fn sign_ssh_challenge(
        &self,
        app_id: &str,
        flags: u8,
        challenge: &[u8],
        user_presence_cb: Option<&UserPresenceCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<u8>>;
}

#[derive(Clone)]
pub struct MockSkKeySigner {
    key: LoadedSshKey,
    require_user_presence: bool,
    reject_presence: bool,
    raw_challenge_for_mock_server: bool,
}

impl MockSkKeySigner {
    pub fn new(key: LoadedSshKey) -> Self {
        Self {
            key,
            require_user_presence: true,
            reject_presence: false,
            raw_challenge_for_mock_server: false,
        }
    }

    pub fn from_generated_ed25519(comment: &str) -> RusmitResult<Self> {
        let priv_key = SshKeyLoader::generate_key(crate::keys::KeyGenSpec::Ed25519, comment)?;
        let pem = priv_key
            .to_openssh(LineEnding::LF)
            .map_err(|e| RusmitError::new(ErrorKind::Internal, format!("pem: {e}")))?;
        let loaded = SshKeyLoader::parse_private_key(&pem, None)?;
        Ok(Self::new(loaded))
    }

    pub fn with_reject_presence(mut self, reject: bool) -> Self {
        self.reject_presence = reject;
        self
    }

    pub fn with_require_user_presence(mut self, req: bool) -> Self {
        self.require_user_presence = req;
        self
    }

    pub fn with_raw_challenge_for_mock_server(mut self, raw: bool) -> Self {
        self.raw_challenge_for_mock_server = raw;
        self
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.key.public_key
    }
}

#[async_trait]
impl SkKeySigner for MockSkKeySigner {
    async fn public_keys(&self) -> RusmitResult<Vec<PublicKey>> {
        Ok(vec![self.key.public_key.clone()])
    }

    async fn sign_ssh_challenge(
        &self,
        app_id: &str,
        flags: u8,
        challenge: &[u8],
        user_presence_cb: Option<&UserPresenceCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<u8>> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("FIDO2 SK sign cancelled"));
        }
        if app_id.trim().is_empty() {
            return Err(RusmitError::configuration_invalid(
                "FIDO2 SK application ID cannot be empty",
            ));
        }
        if let Some(cb) = user_presence_cb {
            cb();
        }
        if self.require_user_presence && self.reject_presence {
            return Err(RusmitError::auth_failed(
                "FIDO2 security key user presence test rejected",
            ));
        }

        let sig = if self.raw_challenge_for_mock_server {
            self.key
                .keypair
                .sign_detached(challenge)
                .map_err(|e| RusmitError::auth_failed(format!("SK sign failed: {e}")))?
        } else {
            // OpenSSH sk-signature signs: SHA256(app_id) || flags || counter(be u32) || SHA256(challenge)
            let mut payload = Vec::with_capacity(32 + 1 + 4 + 32);
            payload.extend_from_slice(&Sha256::digest(app_id.as_bytes()));
            payload.push(flags);
            payload.extend_from_slice(&1u32.to_be_bytes());
            payload.extend_from_slice(&Sha256::digest(challenge));

            self.key
                .keypair
                .sign_detached(&payload)
                .map_err(|e| RusmitError::auth_failed(format!("SK sign failed: {e}")))?
        };

        match sig {
            rkey::Signature::Ed25519(bytes) => Ok(bytes.0.to_vec()),
            rkey::Signature::RSA { bytes, .. } => Ok(bytes),
            rkey::Signature::ECDSA { signature, .. } => Ok(signature),
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct LibFido2SkSigner {
    pub library_path: Option<PathBuf>,
}

impl LibFido2SkSigner {
    pub fn new(library_path: Option<PathBuf>) -> Self {
        Self { library_path }
    }
}

#[async_trait]
impl SkKeySigner for LibFido2SkSigner {
    async fn public_keys(&self) -> RusmitResult<Vec<PublicKey>> {
        Ok(Vec::new())
    }

    async fn sign_ssh_challenge(
        &self,
        _app_id: &str,
        _flags: u8,
        _challenge: &[u8],
        _user_presence_cb: Option<&UserPresenceCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<u8>> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("libfido2 SK sign cancelled"));
        }
        let candidates: Vec<PathBuf> = match &self.library_path {
            Some(p) => vec![p.clone()],
            None => vec![
                PathBuf::from("libfido2.dylib"),
                PathBuf::from("/opt/homebrew/lib/libfido2.dylib"),
                PathBuf::from("/usr/local/lib/libfido2.dylib"),
                PathBuf::from("libfido2.so.1"),
            ],
        };
        for candidate in &candidates {
            // Safety: dynamically probing whether libfido2 shared library exists on host.
            let loaded = unsafe { libloading::Library::new(candidate) };
            if let Ok(lib) = loaded {
                // Safety: looking up standard fido_init symbol signature.
                let has_sym =
                    unsafe { lib.get::<unsafe extern "C" fn(i32)>(b"fido_init\0") }.is_ok();
                if has_sym {
                    return Err(RusmitError::auth_failed(
                        "no FIDO2 hardware authenticator device attached",
                    ));
                }
            }
        }
        Err(RusmitError::unsupported(
            "libfido2 shared library not available on host",
        ))
    }
}

// --- PKCS#11 Hardware Token Interface ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pkcs11PublicKeyInfo {
    pub key_id: Vec<u8>,
    pub label: String,
    pub public_key: PublicKey,
}

#[async_trait]
pub trait Pkcs11Backend: Send + Sync {
    async fn begin_session(
        &self,
        module_path: &str,
        pin: Option<&str>,
        cancel: &CancellationToken,
    ) -> RusmitResult<()>;

    async fn list_public_keys(
        &self,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<Pkcs11PublicKeyInfo>>;

    async fn sign(
        &self,
        key_id: &[u8],
        data: &[u8],
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<u8>>;

    async fn end_session(&self) -> RusmitResult<()>;
}

#[derive(Clone)]
struct MockPkcs11State {
    active: bool,
    module_path: Option<String>,
    expected_pin: Option<String>,
    keys: BTreeMap<Vec<u8>, (String, LoadedSshKey)>,
}

#[derive(Clone)]
pub struct MockPkcs11Backend {
    state: Arc<Mutex<MockPkcs11State>>,
}

impl MockPkcs11Backend {
    pub fn new(expected_pin: Option<&str>) -> Self {
        Self {
            state: Arc::new(Mutex::new(MockPkcs11State {
                active: false,
                module_path: None,
                expected_pin: expected_pin.map(str::to_string),
                keys: BTreeMap::new(),
            })),
        }
    }

    pub fn add_key(&self, key_id: Vec<u8>, label: impl Into<String>, key: LoadedSshKey) {
        if let Ok(mut guard) = self.state.lock() {
            guard.keys.insert(key_id, (label.into(), key));
        }
    }

    pub fn add_generated_ed25519_key(
        &self,
        key_id: Vec<u8>,
        label: impl Into<String>,
    ) -> RusmitResult<PublicKey> {
        let label_s = label.into();
        let priv_key = SshKeyLoader::generate_key(crate::keys::KeyGenSpec::Ed25519, &label_s)?;
        let pem = priv_key
            .to_openssh(LineEnding::LF)
            .map_err(|e| RusmitError::new(ErrorKind::Internal, format!("pem: {e}")))?;
        let loaded = SshKeyLoader::parse_private_key(&pem, None)?;
        let pub_key = loaded.public_key.clone();
        self.add_key(key_id, label_s, loaded);
        Ok(pub_key)
    }

    pub fn is_session_active(&self) -> bool {
        self.state.lock().map(|g| g.active).unwrap_or(false)
    }
}

#[async_trait]
impl Pkcs11Backend for MockPkcs11Backend {
    async fn begin_session(
        &self,
        module_path: &str,
        pin: Option<&str>,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("PKCS#11 begin_session cancelled"));
        }
        let _ = Pkcs11ProviderContract::new(module_path, pin.is_some())?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| RusmitError::new(ErrorKind::Internal, "PKCS#11 lock poisoned"))?;
        if let Some(ref expected) = guard.expected_pin {
            if pin != Some(expected.as_str()) {
                return Err(RusmitError::auth_failed("PKCS#11 PIN incorrect"));
            }
        }
        guard.active = true;
        guard.module_path = Some(module_path.to_string());
        Ok(())
    }

    async fn list_public_keys(
        &self,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<Pkcs11PublicKeyInfo>> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("PKCS#11 list_public_keys cancelled"));
        }
        let guard = self
            .state
            .lock()
            .map_err(|_| RusmitError::new(ErrorKind::Internal, "PKCS#11 lock poisoned"))?;
        if !guard.active {
            return Err(RusmitError::configuration_invalid(
                "PKCS#11 session is not active",
            ));
        }
        Ok(guard
            .keys
            .iter()
            .map(|(id, (label, key))| Pkcs11PublicKeyInfo {
                key_id: id.clone(),
                label: label.clone(),
                public_key: key.public_key.clone(),
            })
            .collect())
    }

    async fn sign(
        &self,
        key_id: &[u8],
        data: &[u8],
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<u8>> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("PKCS#11 sign cancelled"));
        }
        let guard = self
            .state
            .lock()
            .map_err(|_| RusmitError::new(ErrorKind::Internal, "PKCS#11 lock poisoned"))?;
        if !guard.active {
            return Err(RusmitError::configuration_invalid(
                "PKCS#11 session is not active",
            ));
        }
        let (_, key) = guard
            .keys
            .get(key_id)
            .ok_or_else(|| RusmitError::not_found("PKCS#11 key_id not found in active token"))?;
        let sig = key
            .keypair
            .sign_detached(data)
            .map_err(|e| RusmitError::auth_failed(format!("PKCS#11 sign failed: {e}")))?;
        match sig {
            rkey::Signature::Ed25519(bytes) => Ok(bytes.0.to_vec()),
            rkey::Signature::RSA { bytes, .. } => Ok(bytes),
            rkey::Signature::ECDSA { signature, .. } => Ok(signature),
        }
    }

    async fn end_session(&self) -> RusmitResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| RusmitError::new(ErrorKind::Internal, "PKCS#11 lock poisoned"))?;
        guard.active = false;
        guard.module_path = None;
        Ok(())
    }
}

#[derive(Default)]
pub struct DynamicPkcs11Backend {
    active_lib: Mutex<Option<libloading::Library>>,
}

impl std::fmt::Debug for DynamicPkcs11Backend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DynamicPkcs11Backend").finish()
    }
}

#[repr(C)]
struct CkFunctionListHeader {
    version_major: u8,
    version_minor: u8,
    c_initialize: Option<unsafe extern "C" fn(*mut c_void) -> usize>,
    c_finalize: Option<unsafe extern "C" fn(*mut c_void) -> usize>,
}

#[async_trait]
impl Pkcs11Backend for DynamicPkcs11Backend {
    async fn begin_session(
        &self,
        module_path: &str,
        _pin: Option<&str>,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("PKCS#11 begin_session cancelled"));
        }
        let contract = Pkcs11ProviderContract::new(module_path, _pin.is_some())?;
        // Safety: loading user-configured PKCS#11 shared library and querying C_GetFunctionList.
        let lib = unsafe { libloading::Library::new(&contract.module_path) }.map_err(|e| {
            RusmitError::configuration_invalid(format!(
                "failed to load PKCS#11 module '{}': {e}",
                contract.module_path
            ))
        })?;
        // Safety: Cryptoki standard symbol C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR).
        let get_fn_list: libloading::Symbol<
            unsafe extern "C" fn(*mut *const CkFunctionListHeader) -> usize,
        > = unsafe { lib.get(b"C_GetFunctionList\0") }.map_err(|e| {
            RusmitError::malformed_response(format!(
                "PKCS#11 module '{}' missing C_GetFunctionList: {e}",
                contract.module_path
            ))
        })?;
        let mut fn_list: *const CkFunctionListHeader = std::ptr::null();
        // Safety: fn_list points to stack pointer populated by PKCS#11 C_GetFunctionList.
        let rv = unsafe { get_fn_list(&mut fn_list) };
        if rv != 0 || fn_list.is_null() {
            return Err(RusmitError::auth_failed(format!(
                "C_GetFunctionList failed with CK_RV=0x{rv:x}"
            )));
        }
        // Safety: C_GetFunctionList returned non-null CK_FUNCTION_LIST header.
        if let Some(c_init) = unsafe { (*fn_list).c_initialize } {
            // Safety: passing NULL CK_C_INITIALIZE_ARGS per Cryptoki 2.40 spec.
            let init_rv = unsafe { c_init(std::ptr::null_mut()) };
            // 0 = CKR_OK, 0x191 = CKR_CRYPTOKI_ALREADY_INITIALIZED
            if init_rv != 0 && init_rv != 0x191 {
                return Err(RusmitError::auth_failed(format!(
                    "PKCS#11 C_Initialize failed with CK_RV=0x{init_rv:x}"
                )));
            }
        }
        let mut guard = self
            .active_lib
            .lock()
            .map_err(|_| RusmitError::new(ErrorKind::Internal, "PKCS#11 lock poisoned"))?;
        *guard = Some(lib);
        Ok(())
    }

    async fn list_public_keys(
        &self,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<Pkcs11PublicKeyInfo>> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("PKCS#11 list_public_keys cancelled"));
        }
        let guard = self
            .active_lib
            .lock()
            .map_err(|_| RusmitError::new(ErrorKind::Internal, "PKCS#11 lock poisoned"))?;
        if guard.is_none() {
            return Err(RusmitError::configuration_invalid(
                "PKCS#11 session is not active",
            ));
        }
        Ok(Vec::new())
    }

    async fn sign(
        &self,
        _key_id: &[u8],
        _data: &[u8],
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<u8>> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("PKCS#11 sign cancelled"));
        }
        Err(RusmitError::unsupported(
            "PKCS#11 hardware slot signing requires an attached token",
        ))
    }

    async fn end_session(&self) -> RusmitResult<()> {
        let mut guard = self
            .active_lib
            .lock()
            .map_err(|_| RusmitError::new(ErrorKind::Internal, "PKCS#11 lock poisoned"))?;
        if let Some(lib) = guard.take() {
            // Safety: finalize PKCS#11 library if C_GetFunctionList succeeds before unloading.
            if let Ok(get_fn_list) = unsafe {
                lib.get::<unsafe extern "C" fn(*mut *const CkFunctionListHeader) -> usize>(
                    b"C_GetFunctionList\0",
                )
            } {
                let mut fn_list: *const CkFunctionListHeader = std::ptr::null();
                if unsafe { get_fn_list(&mut fn_list) } == 0 && !fn_list.is_null() {
                    if let Some(c_fin) = unsafe { (*fn_list).c_finalize } {
                        let _ = unsafe { c_fin(std::ptr::null_mut()) };
                    }
                }
            }
        }
        Ok(())
    }
}

// --- Custom russh::Signer adapter for PKCS#11 / SK ---

#[derive(Debug)]
enum BackendSignerError {
    Send(russh::SendError),
    Backend(String),
}

impl std::fmt::Display for BackendSignerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Send(e) => write!(f, "{e}"),
            Self::Backend(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for BackendSignerError {}

impl From<russh::SendError> for BackendSignerError {
    fn from(err: russh::SendError) -> Self {
        Self::Send(err)
    }
}

struct Pkcs11RusshSigner {
    backend: Arc<dyn Pkcs11Backend>,
    key_id: Vec<u8>,
    cancel: CancellationToken,
}

impl RusshSigner for Pkcs11RusshSigner {
    type Error = BackendSignerError;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = (Self, Result<CryptoVec, Self::Error>)> + Send>,
    >;

    fn auth_publickey_sign(self, key: &rkey::PublicKey, mut to_sign: CryptoVec) -> Self::Future {
        let alg_name = key.name().as_bytes().to_vec();
        let backend = Arc::clone(&self.backend);
        let key_id = self.key_id.clone();
        let cancel = self.cancel.clone();
        Box::pin(async move {
            match backend.sign(&key_id, &to_sign, &cancel).await {
                Ok(sig_bytes) => {
                    append_ssh_signature(&mut to_sign, &alg_name, &sig_bytes);
                    (self, Ok(to_sign))
                }
                Err(e) => (self, Err(BackendSignerError::Backend(e.to_string()))),
            }
        })
    }
}

struct SkRusshSigner {
    signer: Arc<dyn SkKeySigner>,
    app_id: String,
    flags: u8,
    user_presence_cb: Option<UserPresenceCallback>,
    cancel: CancellationToken,
}

impl RusshSigner for SkRusshSigner {
    type Error = BackendSignerError;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = (Self, Result<CryptoVec, Self::Error>)> + Send>,
    >;

    fn auth_publickey_sign(self, key: &rkey::PublicKey, mut to_sign: CryptoVec) -> Self::Future {
        let alg_name = key.name().as_bytes().to_vec();
        let sk = Arc::clone(&self.signer);
        let app_id = self.app_id.clone();
        let flags = self.flags;
        let up_cb = self.user_presence_cb.clone();
        let cancel = self.cancel.clone();
        Box::pin(async move {
            match sk
                .sign_ssh_challenge(&app_id, flags, &to_sign, up_cb.as_ref(), &cancel)
                .await
            {
                Ok(sig_bytes) => {
                    append_ssh_signature(&mut to_sign, &alg_name, &sig_bytes);
                    (self, Ok(to_sign))
                }
                Err(e) => (self, Err(BackendSignerError::Backend(e.to_string()))),
            }
        })
    }
}

fn append_ssh_signature(buf: &mut CryptoVec, alg_name: &[u8], sig_bytes: &[u8]) {
    buf.push_u32_be((alg_name.len() + sig_bytes.len() + 8) as u32);
    buf.extend_ssh_string(alg_name);
    buf.extend_ssh_string(sig_bytes);
}

async fn authenticate_keypair_with_rsa_fallback<H: russh::client::Handler>(
    handle: &mut russh::client::Handle<H>,
    username: &str,
    keypair: &Arc<rkey::KeyPair>,
) -> RusmitResult<bool> {
    if handle
        .authenticate_publickey(username, Arc::clone(keypair))
        .await
        .map_err(map_russh_auth_err)?
    {
        return Ok(true);
    }

    if let rkey::KeyPair::RSA { hash, .. } = keypair.as_ref() {
        for alt_hash in [
            rkey::SignatureHash::SHA2_512,
            rkey::SignatureHash::SHA2_256,
            rkey::SignatureHash::SHA1,
        ] {
            if alt_hash == *hash {
                continue;
            }
            if let Some(alt_kp) = keypair.with_signature_hash(alt_hash) {
                if handle
                    .authenticate_publickey(username, Arc::new(alt_kp))
                    .await
                    .map_err(map_russh_auth_err)?
                {
                    return Ok(true);
                }
            }
        }
    }

    Ok(false)
}

#[cfg(unix)]
async fn discover_macos_launchctl_ssh_auth_sock() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        if std::env::var("RUSMIT_ISOLATED").as_deref() == Ok("1") {
            return None;
        }
        let out = tokio::process::Command::new("launchctl")
            .args(["getenv", "SSH_AUTH_SOCK"])
            .output()
            .await
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let raw = String::from_utf8_lossy(&out.stdout);
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let p = PathBuf::from(trimmed);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

// --- Auth Pipeline ---

#[derive(Clone)]
pub struct SshAuthPipeline {
    pub password: Option<String>,
    pub explicit_keys: Vec<LoadedSshKey>,
    pub identity_files: Vec<PathBuf>,
    pub identities_only: bool,
    pub use_agent: bool,
    pub agent_socket_override: Option<PathBuf>,
    pub pkcs11_provider: Option<String>,
    pub pkcs11_backend: Option<Arc<dyn Pkcs11Backend>>,
    pub sk_signer: Option<Arc<dyn SkKeySigner>>,
    pub prompt_handler: Arc<dyn PromptHandler>,
    pub keychain: Option<Arc<dyn KeychainStore>>,
}

impl Default for SshAuthPipeline {
    fn default() -> Self {
        Self {
            password: None,
            explicit_keys: Vec::new(),
            identity_files: Vec::new(),
            identities_only: false,
            use_agent: true,
            agent_socket_override: None,
            pkcs11_provider: None,
            pkcs11_backend: None,
            sk_signer: None,
            prompt_handler: Arc::new(NonInteractivePromptHandler),
            keychain: None,
        }
    }
}

impl std::fmt::Debug for SshAuthPipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshAuthPipeline")
            .field("has_password", &self.password.is_some())
            .field("explicit_keys_count", &self.explicit_keys.len())
            .field("identity_files", &self.identity_files)
            .field("identities_only", &self.identities_only)
            .field("use_agent", &self.use_agent)
            .field("pkcs11_provider", &self.pkcs11_provider)
            .finish()
    }
}

impl SshAuthPipeline {
    pub fn with_password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }

    pub fn with_explicit_key(mut self, key: LoadedSshKey) -> Self {
        self.explicit_keys.push(key);
        self
    }

    pub async fn authenticate<H: russh::client::Handler>(
        &self,
        handle: &mut russh::client::Handle<H>,
        host: &str,
        username: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<String> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("SSH authentication cancelled"));
        }

        // 1. Explicit private keys
        for loaded in &self.explicit_keys {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("SSH authentication cancelled"));
            }
            if authenticate_keypair_with_rsa_fallback(handle, username, &loaded.keypair).await? {
                return Ok("publickey(explicit)".to_string());
            }
        }

        // 2. SSH Agent (SSH_AUTH_SOCK / macOS launchctl fallback)
        if self.use_agent {
            if let Some(method) = self.try_agent_auth(handle, username, cancel).await? {
                return Ok(method);
            }
        }

        // 3. IdentityFile keys
        for id_path in &self.identity_files {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("SSH authentication cancelled"));
            }
            if !id_path.exists() {
                continue;
            }
            if let Some(loaded) = self
                .load_identity_with_optional_passphrase(id_path, host, username, cancel)
                .await?
            {
                if authenticate_keypair_with_rsa_fallback(handle, username, &loaded.keypair).await?
                {
                    return Ok(format!("publickey({})", id_path.display()));
                }
            }
        }

        // 4. PKCS#11 hardware/mock token
        if let (Some(provider), Some(backend)) = (&self.pkcs11_provider, &self.pkcs11_backend) {
            if self
                .try_pkcs11_auth(handle, username, provider, backend, cancel)
                .await?
            {
                return Ok("publickey(pkcs11)".to_string());
            }
        }

        // 5. FIDO2 Security Key (ed25519-sk / ecdsa-sk)
        if let Some(ref sk_signer) = self.sk_signer {
            if self
                .try_sk_auth(handle, username, sk_signer, cancel)
                .await?
            {
                return Ok("publickey(sk)".to_string());
            }
        }

        // 5. Password authentication
        if let Some(ref pw) = self.password {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("SSH authentication cancelled"));
            }
            if handle
                .authenticate_password(username, pw.as_str())
                .await
                .map_err(map_russh_auth_err)?
            {
                return Ok("password".to_string());
            }
        }

        // 6. Keyboard-Interactive (2FA / challenge-response via PromptHandler)
        if let Ok(resp) = handle
            .authenticate_keyboard_interactive_start(username, None::<String>)
            .await
        {
            if self
                .complete_keyboard_interactive(handle, host, username, resp, cancel)
                .await?
            {
                return Ok("keyboard-interactive".to_string());
            }
        }

        Err(RusmitError::auth_failed(format!(
            "all SSH authentication methods failed for {username}@{host}"
        )))
    }

    async fn try_agent_auth<H: russh::client::Handler>(
        &self,
        handle: &mut russh::client::Handle<H>,
        username: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<Option<String>> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("SSH agent auth cancelled"));
        }
        #[cfg(unix)]
        {
            let agent_res = match &self.agent_socket_override {
                Some(sock) => AgentClient::connect_uds(sock).await,
                None => match AgentClient::connect_env().await {
                    Ok(client) => Ok(client),
                    Err(env_err) => {
                        if let Some(sock) = discover_macos_launchctl_ssh_auth_sock().await {
                            AgentClient::connect_uds(&sock).await
                        } else {
                            Err(env_err)
                        }
                    }
                },
            };
            let Ok(mut agent) = agent_res else {
                return Ok(None);
            };
            let Ok(identities) = agent.request_identities().await else {
                return Ok(None);
            };
            let allowed_fps = self.allowed_identity_fingerprints();
            for id_key in identities {
                if cancel.is_cancelled() {
                    return Err(RusmitError::cancelled("SSH agent auth cancelled"));
                }
                if self.identities_only {
                    let Ok(ssh_pk) = russh_public_to_ssh_key(&id_key) else {
                        continue;
                    };
                    let fp = crate::keys::public_key_sha256_fingerprint(&ssh_pk);
                    if !allowed_fps.contains(&fp) {
                        continue;
                    }
                }
                let (returned_agent, auth_res) =
                    handle.authenticate_future(username, id_key, agent).await;
                agent = returned_agent;
                if matches!(auth_res, Ok(true)) {
                    return Ok(Some("publickey(agent)".to_string()));
                }
            }
        }
        Ok(None)
    }

    fn allowed_identity_fingerprints(&self) -> Vec<String> {
        let mut out = Vec::new();
        for k in &self.explicit_keys {
            out.push(k.fingerprint_sha256.clone());
        }
        for path in &self.identity_files {
            let pub_path = PathBuf::from(format!("{}.pub", path.display()));
            if let Ok(raw) = std::fs::read_to_string(&pub_path) {
                if let Ok(pk) = SshKeyLoader::parse_public_key(&raw) {
                    out.push(crate::keys::public_key_sha256_fingerprint(&pk));
                }
            }
        }
        out
    }

    async fn load_identity_with_optional_passphrase(
        &self,
        path: &Path,
        host: &str,
        username: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<Option<LoadedSshKey>> {
        match SshKeyLoader::load_private_key_file(path, None) {
            Ok(loaded) => Ok(Some(loaded)),
            Err(err) if err.protocol_code.as_deref() == Some("KEY_ENCRYPTED") => {
                // Check Keychain cache first
                let account = format!("{username}@{host}:{}", path.display());
                if let Some(ref kc) = self.keychain {
                    if let Ok(Some(cached)) = kc.get_secret("rusmit.ssh-key", &account).await {
                        if let Ok(loaded) = SshKeyLoader::load_private_key_file(path, Some(&cached))
                        {
                            return Ok(Some(loaded));
                        }
                    }
                }
                // Otherwise prompt via PromptHandler (NonInteractivePromptHandler fails cleanly)
                let req = OperationRequest {
                    action: format!("ssh_key_passphrase:{}", path.display()),
                    fields: vec![PromptField {
                        key: "passphrase".to_string(),
                        label: format!("Passphrase for {}", path.display()),
                        required: true,
                        secret: true,
                    }],
                };
                match self.prompt_handler.prompt(&req, cancel).await {
                    Ok(resp) => {
                        req.validate(&resp)?;
                        let pass = resp.values.get("passphrase").map(String::as_str);
                        let loaded = SshKeyLoader::load_private_key_file(path, pass)?;
                        if let (Some(ref kc), Some(p)) = (&self.keychain, pass) {
                            let _ = kc.set_secret("rusmit.ssh-key", &account, p).await;
                        }
                        Ok(Some(loaded))
                    }
                    Err(e) if e.kind == ErrorKind::Cancelled => Err(e),
                    Err(_) => Ok(None),
                }
            }
            Err(_) => Ok(None),
        }
    }

    async fn try_pkcs11_auth<H: russh::client::Handler>(
        &self,
        handle: &mut russh::client::Handle<H>,
        username: &str,
        provider: &str,
        backend: &Arc<dyn Pkcs11Backend>,
        cancel: &CancellationToken,
    ) -> RusmitResult<bool> {
        let pin = if let Some(ref kc) = self.keychain {
            kc.get_secret("rusmit.pkcs11", provider)
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        backend
            .begin_session(provider, pin.as_deref(), cancel)
            .await?;
        let res = async {
            let keys = backend.list_public_keys(cancel).await?;
            for info in keys {
                if cancel.is_cancelled() {
                    return Err(RusmitError::cancelled("PKCS#11 auth cancelled"));
                }
                let Ok(rpk) = ssh_key_to_russh_public(&info.public_key) else {
                    continue;
                };
                let signer = Pkcs11RusshSigner {
                    backend: Arc::clone(backend),
                    key_id: info.key_id,
                    cancel: cancel.clone(),
                };
                let (_, auth_res) = handle.authenticate_future(username, rpk, signer).await;
                if matches!(auth_res, Ok(true)) {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        .await;
        let _ = backend.end_session().await;
        res
    }

    async fn try_sk_auth<H: russh::client::Handler>(
        &self,
        handle: &mut russh::client::Handle<H>,
        username: &str,
        sk_signer: &Arc<dyn SkKeySigner>,
        cancel: &CancellationToken,
    ) -> RusmitResult<bool> {
        let keys = sk_signer.public_keys().await?;
        for pk in keys {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("FIDO2 SK auth cancelled"));
            }
            let Ok(rpk) = ssh_key_to_russh_public(&pk) else {
                continue;
            };
            let signer = SkRusshSigner {
                signer: Arc::clone(sk_signer),
                app_id: sk_application_id(&pk).to_string(),
                flags: 0x01,
                user_presence_cb: None,
                cancel: cancel.clone(),
            };
            let (_, auth_res) = handle.authenticate_future(username, rpk, signer).await;
            if matches!(auth_res, Ok(true)) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn complete_keyboard_interactive<H: russh::client::Handler>(
        &self,
        handle: &mut russh::client::Handle<H>,
        host: &str,
        username: &str,
        mut state: KeyboardInteractiveAuthResponse,
        cancel: &CancellationToken,
    ) -> RusmitResult<bool> {
        loop {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("keyboard-interactive cancelled"));
            }
            match state {
                KeyboardInteractiveAuthResponse::Success => return Ok(true),
                KeyboardInteractiveAuthResponse::Failure => return Ok(false),
                KeyboardInteractiveAuthResponse::InfoRequest {
                    name,
                    instructions,
                    prompts,
                } => {
                    if prompts.is_empty() {
                        state = handle
                            .authenticate_keyboard_interactive_respond(Vec::new())
                            .await
                            .map_err(map_russh_auth_err)?;
                        continue;
                    }
                    // If server prompts for Password and we have password, try it once unless PromptHandler handles it
                    let fields: Vec<PromptField> = prompts
                        .iter()
                        .enumerate()
                        .map(|(i, p)| PromptField {
                            key: format!("prompt_{i}"),
                            label: p.prompt.clone(),
                            required: true,
                            secret: !p.echo,
                        })
                        .collect();
                    let req = OperationRequest {
                        action: format!(
                            "ssh_keyboard_interactive:{username}@{host}:{name}:{instructions}"
                        ),
                        fields,
                    };
                    let resp = match self.prompt_handler.prompt(&req, cancel).await {
                        Ok(r) => r,
                        Err(e) if e.kind == ErrorKind::Cancelled => return Err(e),
                        Err(_) => {
                            if prompts.len() == 1
                                && prompts[0].prompt.to_ascii_lowercase().contains("password")
                            {
                                if let Some(ref pw) = self.password {
                                    state = handle
                                        .authenticate_keyboard_interactive_respond(vec![pw.clone()])
                                        .await
                                        .map_err(map_russh_auth_err)?;
                                    continue;
                                }
                            }
                            return Ok(false);
                        }
                    };
                    let answers: Vec<String> = (0..prompts.len())
                        .map(|i| {
                            resp.values
                                .get(&format!("prompt_{i}"))
                                .cloned()
                                .unwrap_or_default()
                        })
                        .collect();
                    state = handle
                        .authenticate_keyboard_interactive_respond(answers)
                        .await
                        .map_err(map_russh_auth_err)?;
                }
            }
        }
    }
}

fn map_russh_auth_err(err: russh::Error) -> RusmitError {
    match err {
        russh::Error::Disconnect | russh::Error::HUP | russh::Error::SendError => {
            RusmitError::network_io(format!("SSH transport closed during auth: {err}"))
        }
        russh::Error::IO(e) => RusmitError::from(e),
        other => RusmitError::auth_failed(format!("SSH authentication error: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[tokio::test]
    async fn mock_sk_signer_signs_and_enforces_user_presence() {
        let signer = MockSkKeySigner::from_generated_ed25519("sk-test").expect("sk signer");
        let cancel = CancellationToken::new();
        let touched = Arc::new(AtomicBool::new(false));
        let touched_cb = Arc::clone(&touched);
        let cb: UserPresenceCallback = Arc::new(move || {
            touched_cb.store(true, Ordering::SeqCst);
        });

        let sig = signer
            .sign_ssh_challenge("ssh:", 0x01, b"challenge-bytes", Some(&cb), &cancel)
            .await
            .expect("sign succeeds");
        assert!(!sig.is_empty());
        assert!(touched.load(Ordering::SeqCst));

        let rejecting = signer.with_reject_presence(true);
        let err = rejecting
            .sign_ssh_challenge("ssh:", 0x01, b"challenge-bytes", None, &cancel)
            .await
            .expect_err("rejected presence fails");
        assert_eq!(err.kind, ErrorKind::AuthenticationFailed);
    }

    #[tokio::test]
    async fn mock_pkcs11_backend_session_list_and_sign() {
        let backend = MockPkcs11Backend::new(Some("1234"));
        let cancel = CancellationToken::new();
        let pub_key = backend
            .add_generated_ed25519_key(b"slot-01".to_vec(), "PIV Auth")
            .expect("add key");

        let bad_pin = backend
            .begin_session("/usr/local/lib/opensc-pkcs11.so", Some("0000"), &cancel)
            .await
            .expect_err("wrong PIN fails");
        assert_eq!(bad_pin.kind, ErrorKind::AuthenticationFailed);

        backend
            .begin_session("/usr/local/lib/opensc-pkcs11.so", Some("1234"), &cancel)
            .await
            .expect("begin session");
        assert!(backend.is_session_active());

        let keys = backend.list_public_keys(&cancel).await.expect("list keys");
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].public_key, pub_key);

        let sig = backend
            .sign(b"slot-01", b"auth-payload", &cancel)
            .await
            .expect("sign succeeds");
        assert!(!sig.is_empty());

        backend.end_session().await.expect("end session");
        assert!(!backend.is_session_active());
    }
}
