use crate::cancel::CancellationToken;
use crate::error::{ErrorKind, RusmitError, RusmitResult};
use async_trait::async_trait;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustDecision {
    Trusted,
    Untrusted { reason: String },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum TlsTrustPolicy {
    #[default]
    SystemRootsStrict,
    AllowFingerprint {
        sha256_fingerprints: BTreeSet<String>,
    },
    InsecureTestbedOnly,
}

fn normalize_fingerprint(fp: &str) -> String {
    fp.trim()
        .chars()
        .filter(|c| *c != ':' && !c.is_ascii_whitespace())
        .collect::<String>()
        .to_ascii_lowercase()
}

impl TlsTrustPolicy {
    pub fn evaluate(&self, sha256_fingerprint: &str, system_trusted: bool) -> TrustDecision {
        match self {
            TlsTrustPolicy::SystemRootsStrict => {
                if system_trusted {
                    TrustDecision::Trusted
                } else {
                    TrustDecision::Untrusted {
                        reason: "certificate is not trusted by system roots".to_string(),
                    }
                }
            }
            TlsTrustPolicy::AllowFingerprint {
                sha256_fingerprints,
            } => {
                let raw_norm = sha256_fingerprint.trim().to_ascii_lowercase();
                let compact_norm = normalize_fingerprint(sha256_fingerprint);
                let matched = sha256_fingerprints.contains(&raw_norm)
                    || sha256_fingerprints
                        .iter()
                        .any(|pinned| normalize_fingerprint(pinned) == compact_norm);
                if system_trusted || matched {
                    TrustDecision::Trusted
                } else {
                    TrustDecision::Untrusted {
                        reason: format!("certificate fingerprint {raw_norm} is not pinned"),
                    }
                }
            }
            TlsTrustPolicy::InsecureTestbedOnly => TrustDecision::Trusted,
        }
    }

    pub fn allow_fingerprint(fingerprint: impl Into<String>) -> Self {
        let raw = fingerprint.into();
        let trimmed = raw.trim();
        let stored = if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("sha256:") {
            // Preserve Base64 case for OpenSSH `SHA256:<base64>` host-key fingerprints.
            format!("SHA256:{}", trimmed[7..].trim_end_matches('='))
        } else {
            trimmed.to_ascii_lowercase()
        };
        let mut set = BTreeSet::new();
        set.insert(stored);
        Self::AllowFingerprint {
            sha256_fingerprints: set,
        }
    }
}

pub fn extract_cert_sha256_fingerprint(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    hex::encode(digest)
}

#[derive(Debug)]
pub struct TrustPolicyCertVerifier {
    policy: TlsTrustPolicy,
    provider: Arc<CryptoProvider>,
    webpki: Option<Arc<WebPkiServerVerifier>>,
}

impl TrustPolicyCertVerifier {
    pub fn new(policy: TlsTrustPolicy) -> RusmitResult<Self> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let webpki = match policy {
            TlsTrustPolicy::InsecureTestbedOnly => None,
            TlsTrustPolicy::SystemRootsStrict | TlsTrustPolicy::AllowFingerprint { .. } => {
                let mut roots = RootCertStore::empty();
                let native = rustls_native_certs::load_native_certs();
                for cert in native.certs {
                    let _ = roots.add(cert);
                }
                if roots.is_empty() {
                    if let Some(first_err) = native.errors.into_iter().next() {
                        if matches!(policy, TlsTrustPolicy::SystemRootsStrict) {
                            return Err(RusmitError::tls_untrusted(format!(
                                "failed to load native root certificates: {first_err}"
                            )));
                        }
                    }
                }
                let verifier = WebPkiServerVerifier::builder_with_provider(
                    Arc::new(roots),
                    Arc::clone(&provider),
                )
                .build()
                .map_err(|e| {
                    RusmitError::tls_untrusted(format!(
                        "failed to build WebPKI server verifier: {e}"
                    ))
                })?;
                Some(verifier)
            }
        };

        Ok(Self {
            policy,
            provider,
            webpki,
        })
    }

    pub fn policy(&self) -> &TlsTrustPolicy {
        &self.policy
    }
}

impl ServerCertVerifier for TrustPolicyCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match &self.policy {
            TlsTrustPolicy::InsecureTestbedOnly => Ok(ServerCertVerified::assertion()),
            TlsTrustPolicy::SystemRootsStrict => {
                let Some(webpki) = &self.webpki else {
                    return Err(rustls::Error::General(
                        "system root verifier unavailable".to_string(),
                    ));
                };
                webpki.verify_server_cert(
                    end_entity,
                    intermediates,
                    server_name,
                    ocsp_response,
                    now,
                )
            }
            TlsTrustPolicy::AllowFingerprint { .. } => {
                let fp = extract_cert_sha256_fingerprint(end_entity.as_ref());
                if matches!(self.policy.evaluate(&fp, false), TrustDecision::Trusted) {
                    return Ok(ServerCertVerified::assertion());
                }
                if let Some(webpki) = &self.webpki {
                    webpki.verify_server_cert(
                        end_entity,
                        intermediates,
                        server_name,
                        ocsp_response,
                        now,
                    )
                } else {
                    Err(rustls::Error::InvalidCertificate(
                        rustls::CertificateError::UnknownIssuer,
                    ))
                }
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn build_rustls_client_config(policy: &TlsTrustPolicy) -> RusmitResult<ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Arc::new(TrustPolicyCertVerifier::new(policy.clone())?);
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| {
            RusmitError::tls_untrusted(format!("failed to configure TLS protocol versions: {e}"))
        })?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(config)
}

pub fn load_pem_certificates(pem_bytes: &[u8]) -> RusmitResult<Vec<CertificateDer<'static>>> {
    let mut reader = std::io::BufReader::new(pem_bytes);
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            RusmitError::malformed_response(format!("failed to parse PEM certificates: {e}"))
        })?;
    Ok(certs)
}

pub fn build_tokio_tls_connector(
    policy: &TlsTrustPolicy,
) -> RusmitResult<tokio_rustls::TlsConnector> {
    let cfg = build_rustls_client_config(policy)?;
    Ok(tokio_rustls::TlsConnector::from(Arc::new(cfg)))
}

#[async_trait]
pub trait KeychainStore: Send + Sync {
    async fn get_secret(&self, service: &str, account: &str) -> RusmitResult<Option<String>>;
    async fn set_secret(&self, service: &str, account: &str, secret: &str) -> RusmitResult<()>;
    async fn delete_secret(&self, service: &str, account: &str) -> RusmitResult<bool>;
}

#[derive(Debug, Default, Clone)]
pub struct InMemoryKeychainStore {
    inner: Arc<Mutex<BTreeMap<(String, String), String>>>,
}

impl InMemoryKeychainStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl KeychainStore for InMemoryKeychainStore {
    async fn get_secret(&self, service: &str, account: &str) -> RusmitResult<Option<String>> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| RusmitError::new(ErrorKind::Internal, "lock poisoned"))?;
        Ok(guard
            .get(&(service.to_string(), account.to_string()))
            .cloned())
    }

    async fn set_secret(&self, service: &str, account: &str, secret: &str) -> RusmitResult<()> {
        if service.trim().is_empty() || account.trim().is_empty() {
            return Err(RusmitError::configuration_invalid(
                "keychain service and account must be non-empty",
            ));
        }
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| RusmitError::new(ErrorKind::Internal, "lock poisoned"))?;
        guard.insert(
            (service.to_string(), account.to_string()),
            secret.to_string(),
        );
        Ok(())
    }

    async fn delete_secret(&self, service: &str, account: &str) -> RusmitResult<bool> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| RusmitError::new(ErrorKind::Internal, "lock poisoned"))?;
        Ok(guard
            .remove(&(service.to_string(), account.to_string()))
            .is_some())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeychainScope {
    DefaultLogin,
    EphemeralTestFile { path: PathBuf, passphrase: String },
    InMemory,
}

#[cfg(target_os = "macos")]
mod macos_keychain {
    use super::*;
    use security_framework::os::macos::keychain::{CreateOptions, SecKeychain};
    use security_framework::passwords::{
        delete_generic_password, get_generic_password, set_generic_password,
    };

    const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

    struct EphemeralKeychainGuard {
        path: PathBuf,
        keychain: Mutex<SecKeychain>,
    }

    impl std::fmt::Debug for EphemeralKeychainGuard {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("EphemeralKeychainGuard")
                .field("path", &self.path)
                .finish()
        }
    }

    impl Drop for EphemeralKeychainGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    #[derive(Debug, Clone)]
    pub struct MacOsKeychainStore {
        scope: KeychainScope,
        memory: InMemoryKeychainStore,
        ephemeral: Option<Arc<EphemeralKeychainGuard>>,
    }

    impl MacOsKeychainStore {
        pub fn new(scope: KeychainScope) -> RusmitResult<Self> {
            match &scope {
                KeychainScope::DefaultLogin | KeychainScope::InMemory => Ok(Self {
                    scope,
                    memory: InMemoryKeychainStore::new(),
                    ephemeral: None,
                }),
                KeychainScope::EphemeralTestFile { path, passphrase } => {
                    if let Some(parent) = path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    let _ = std::fs::remove_file(path);
                    let mut keychain = CreateOptions::new()
                        .password(passphrase)
                        .prompt_user(false)
                        .create(path)
                        .map_err(|e| {
                            RusmitError::new(
                                ErrorKind::Internal,
                                format!("failed to create ephemeral macOS keychain: {e}"),
                            )
                        })?;
                    keychain.unlock(Some(passphrase)).map_err(|e| {
                        RusmitError::new(
                            ErrorKind::Internal,
                            format!("failed to unlock ephemeral macOS keychain: {e}"),
                        )
                    })?;
                    Ok(Self {
                        scope: scope.clone(),
                        memory: InMemoryKeychainStore::new(),
                        ephemeral: Some(Arc::new(EphemeralKeychainGuard {
                            path: path.clone(),
                            keychain: Mutex::new(keychain),
                        })),
                    })
                }
            }
        }

        pub fn default_login() -> Self {
            Self {
                scope: KeychainScope::DefaultLogin,
                memory: InMemoryKeychainStore::new(),
                ephemeral: None,
            }
        }

        pub fn scope(&self) -> &KeychainScope {
            &self.scope
        }
    }

    #[async_trait]
    impl KeychainStore for MacOsKeychainStore {
        async fn get_secret(&self, service: &str, account: &str) -> RusmitResult<Option<String>> {
            if matches!(self.scope, KeychainScope::InMemory) {
                return self.memory.get_secret(service, account).await;
            }
            let service = service.to_string();
            let account = account.to_string();
            if let Some(eph) = &self.ephemeral {
                let eph = Arc::clone(eph);
                return tokio::task::spawn_blocking(move || {
                    let kc = eph
                        .keychain
                        .lock()
                        .map_err(|_| RusmitError::new(ErrorKind::Internal, "lock poisoned"))?;
                    match kc.find_generic_password(&service, &account) {
                        Ok((pw, _item)) => {
                            let s = String::from_utf8(pw.as_ref().to_vec()).map_err(|_| {
                                RusmitError::malformed_response(
                                    "keychain secret is not valid UTF-8",
                                )
                            })?;
                            Ok(Some(s))
                        }
                        Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(None),
                        Err(e) => Err(RusmitError::new(
                            ErrorKind::Internal,
                            format!("keychain lookup failed: {e}"),
                        )),
                    }
                })
                .await
                .map_err(|e| {
                    RusmitError::new(ErrorKind::Internal, format!("keychain task failed: {e}"))
                })?;
            }

            tokio::task::spawn_blocking(move || match get_generic_password(&service, &account) {
                Ok(bytes) => {
                    let s = String::from_utf8(bytes).map_err(|_| {
                        RusmitError::malformed_response("keychain secret is not valid UTF-8")
                    })?;
                    Ok(Some(s))
                }
                Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(None),
                Err(e) => Err(RusmitError::new(
                    ErrorKind::Internal,
                    format!("keychain lookup failed: {e}"),
                )),
            })
            .await
            .map_err(|e| {
                RusmitError::new(ErrorKind::Internal, format!("keychain task failed: {e}"))
            })?
        }

        async fn set_secret(&self, service: &str, account: &str, secret: &str) -> RusmitResult<()> {
            if service.trim().is_empty() || account.trim().is_empty() {
                return Err(RusmitError::configuration_invalid(
                    "keychain service and account must be non-empty",
                ));
            }
            if matches!(self.scope, KeychainScope::InMemory) {
                return self.memory.set_secret(service, account, secret).await;
            }
            let service = service.to_string();
            let account = account.to_string();
            let secret = secret.to_string();
            if let Some(eph) = &self.ephemeral {
                let eph = Arc::clone(eph);
                return tokio::task::spawn_blocking(move || {
                    let kc = eph
                        .keychain
                        .lock()
                        .map_err(|_| RusmitError::new(ErrorKind::Internal, "lock poisoned"))?;
                    kc.set_generic_password(&service, &account, secret.as_bytes())
                        .map_err(|e| {
                            RusmitError::new(
                                ErrorKind::Internal,
                                format!("keychain write failed: {e}"),
                            )
                        })
                })
                .await
                .map_err(|e| {
                    RusmitError::new(ErrorKind::Internal, format!("keychain task failed: {e}"))
                })?;
            }

            tokio::task::spawn_blocking(move || {
                set_generic_password(&service, &account, secret.as_bytes()).map_err(|e| {
                    RusmitError::new(ErrorKind::Internal, format!("keychain write failed: {e}"))
                })
            })
            .await
            .map_err(|e| {
                RusmitError::new(ErrorKind::Internal, format!("keychain task failed: {e}"))
            })?
        }

        async fn delete_secret(&self, service: &str, account: &str) -> RusmitResult<bool> {
            if matches!(self.scope, KeychainScope::InMemory) {
                return self.memory.delete_secret(service, account).await;
            }
            let service = service.to_string();
            let account = account.to_string();
            if let Some(eph) = &self.ephemeral {
                let eph = Arc::clone(eph);
                return tokio::task::spawn_blocking(move || {
                    let kc = eph
                        .keychain
                        .lock()
                        .map_err(|_| RusmitError::new(ErrorKind::Internal, "lock poisoned"))?;
                    match kc.find_generic_password(&service, &account) {
                        Ok((_, item)) => {
                            item.delete();
                            Ok(true)
                        }
                        Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(false),
                        Err(e) => Err(RusmitError::new(
                            ErrorKind::Internal,
                            format!("keychain delete failed: {e}"),
                        )),
                    }
                })
                .await
                .map_err(|e| {
                    RusmitError::new(ErrorKind::Internal, format!("keychain task failed: {e}"))
                })?;
            }

            tokio::task::spawn_blocking(move || match delete_generic_password(&service, &account) {
                Ok(()) => Ok(true),
                Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(false),
                Err(e) => Err(RusmitError::new(
                    ErrorKind::Internal,
                    format!("keychain delete failed: {e}"),
                )),
            })
            .await
            .map_err(|e| {
                RusmitError::new(ErrorKind::Internal, format!("keychain task failed: {e}"))
            })?
        }
    }
}

#[cfg(target_os = "macos")]
pub use macos_keychain::MacOsKeychainStore;

pub fn default_keychain_store() -> Arc<dyn KeychainStore> {
    if cfg!(test) || std::env::var("RUSMIT_KEYCHAIN_MODE").as_deref() == Ok("memory") {
        return Arc::new(InMemoryKeychainStore::new());
    }
    #[cfg(target_os = "macos")]
    {
        Arc::new(MacOsKeychainStore::default_login())
    }
    #[cfg(not(target_os = "macos"))]
    {
        Arc::new(InMemoryKeychainStore::new())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptField {
    pub key: String,
    pub label: String,
    pub required: bool,
    pub secret: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationRequest {
    pub action: String,
    pub fields: Vec<PromptField>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptResponse {
    pub values: BTreeMap<String, String>,
}

impl OperationRequest {
    pub fn validate(&self, response: &PromptResponse) -> RusmitResult<()> {
        for field in &self.fields {
            if field.required {
                let value = response
                    .values
                    .get(&field.key)
                    .map(|s| s.trim())
                    .unwrap_or("");
                if value.is_empty() {
                    return Err(RusmitError::configuration_invalid(format!(
                        "required prompt field '{}' is empty for action '{}'",
                        field.key, self.action
                    )));
                }
            }
        }
        Ok(())
    }
}

#[async_trait]
pub trait PromptHandler: Send + Sync {
    async fn prompt(
        &self,
        request: &OperationRequest,
        cancel: &CancellationToken,
    ) -> RusmitResult<PromptResponse>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NonInteractivePromptHandler;

#[async_trait]
impl PromptHandler for NonInteractivePromptHandler {
    async fn prompt(
        &self,
        request: &OperationRequest,
        cancel: &CancellationToken,
    ) -> RusmitResult<PromptResponse> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("prompt cancelled"));
        }
        Err(RusmitError::auth_failed(format!(
            "interactive prompt required for action '{}' in non-interactive mode",
            request.action
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[tokio::test]
    async fn in_memory_keychain_roundtrip() {
        let store = InMemoryKeychainStore::new();
        store
            .set_secret("rusmit.sftp", "alice@example.com", "s3cr3t")
            .await
            .expect("store set should succeed");
        let got = store
            .get_secret("rusmit.sftp", "alice@example.com")
            .await
            .expect("store get should succeed");
        assert_eq!(got.as_deref(), Some("s3cr3t"));
    }

    #[tokio::test]
    async fn in_memory_keychain_delete() {
        let store = InMemoryKeychainStore::new();
        store
            .set_secret("rusmit.ftp", "bob", "pw")
            .await
            .expect("set succeeds");
        assert!(
            store
                .delete_secret("rusmit.ftp", "bob")
                .await
                .expect("delete succeeds")
        );
        assert_eq!(
            store
                .get_secret("rusmit.ftp", "bob")
                .await
                .expect("get succeeds"),
            None
        );
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_ephemeral_keychain_roundtrip_without_prompts() {
        let kc_path =
            std::env::temp_dir().join(format!("rusmit_test_{}.keychain-db", Uuid::new_v4()));
        let store = MacOsKeychainStore::new(KeychainScope::EphemeralTestFile {
            path: kc_path.clone(),
            passphrase: "ephemeral-test-passphrase".to_string(),
        })
        .expect("create ephemeral keychain");

        assert_eq!(
            store
                .get_secret("rusmit.test", "alice")
                .await
                .expect("get missing"),
            None
        );
        store
            .set_secret("rusmit.test", "alice", "secret-val-42")
            .await
            .expect("set secret");
        assert_eq!(
            store
                .get_secret("rusmit.test", "alice")
                .await
                .expect("get secret")
                .as_deref(),
            Some("secret-val-42")
        );
        // Overwrite existing entry
        store
            .set_secret("rusmit.test", "alice", "updated-val-99")
            .await
            .expect("update secret");
        assert_eq!(
            store
                .get_secret("rusmit.test", "alice")
                .await
                .expect("get updated")
                .as_deref(),
            Some("updated-val-99")
        );
        assert!(
            store
                .delete_secret("rusmit.test", "alice")
                .await
                .expect("delete secret")
        );
        assert!(
            !store
                .delete_secret("rusmit.test", "alice")
                .await
                .expect("delete missing")
        );

        drop(store);
        assert!(!kc_path.exists(), "ephemeral keychain file cleaned on drop");
    }

    #[test]
    fn untrusted_cert_rejected_by_default() {
        let policy = TlsTrustPolicy::default();
        assert!(matches!(
            policy.evaluate("aa:bb:cc", false),
            TrustDecision::Untrusted { .. }
        ));
    }

    #[test]
    fn pinned_fingerprint_allows_matching_cert() {
        let policy = TlsTrustPolicy::allow_fingerprint("AA:BB:CC");
        assert_eq!(policy.evaluate("aa:bb:cc", false), TrustDecision::Trusted);
        assert_eq!(policy.evaluate("aabbcc", false), TrustDecision::Trusted);
        assert!(matches!(
            policy.evaluate("11:22:33", false),
            TrustDecision::Untrusted { .. }
        ));
    }

    #[test]
    fn trust_policy_cert_verifier_and_client_config_work() {
        let sample_der = b"synthetic-der-cert-bytes";
        let fp = extract_cert_sha256_fingerprint(sample_der);
        assert_eq!(fp.len(), 64);

        let pinned_verifier = TrustPolicyCertVerifier::new(TlsTrustPolicy::allow_fingerprint(&fp))
            .expect("pinned verifier");
        let cert = CertificateDer::from(sample_der.as_slice());
        let server_name = ServerName::try_from("localhost").expect("server name");
        let now = UnixTime::now();

        assert!(
            pinned_verifier
                .verify_server_cert(&cert, &[], &server_name, &[], now)
                .is_ok()
        );

        let wrong_cert = CertificateDer::from(&b"different-der"[..]);
        assert!(
            pinned_verifier
                .verify_server_cert(&wrong_cert, &[], &server_name, &[], now)
                .is_err()
        );

        let strict_verifier =
            TrustPolicyCertVerifier::new(TlsTrustPolicy::SystemRootsStrict).expect("strict");
        assert!(
            strict_verifier
                .verify_server_cert(&cert, &[], &server_name, &[], now)
                .is_err()
        );
        assert!(!strict_verifier.supported_verify_schemes().is_empty());

        let testbed_verifier =
            TrustPolicyCertVerifier::new(TlsTrustPolicy::InsecureTestbedOnly).expect("testbed");
        assert!(
            testbed_verifier
                .verify_server_cert(&cert, &[], &server_name, &[], now)
                .is_ok()
        );

        let cfg = build_rustls_client_config(&TlsTrustPolicy::SystemRootsStrict)
            .expect("builds rustls ClientConfig");
        drop(cfg);

        let connector = build_tokio_tls_connector(&TlsTrustPolicy::InsecureTestbedOnly)
            .expect("builds tokio tls connector");
        drop(connector);

        let empty_pem = load_pem_certificates(b"").expect("empty pem parses");
        assert!(empty_pem.is_empty());
    }

    #[test]
    fn operation_request_rejects_empty_required_field() {
        let req = OperationRequest {
            action: "connect".to_string(),
            fields: vec![PromptField {
                key: "password".to_string(),
                label: "Password".to_string(),
                required: true,
                secret: true,
            }],
        };
        let resp = PromptResponse {
            values: BTreeMap::from([("password".to_string(), "   ".to_string())]),
        };
        let err = req
            .validate(&resp)
            .expect_err("empty required field must fail");
        assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);
    }

    #[tokio::test]
    async fn non_interactive_prompt_handler_fails_closed() {
        let handler = NonInteractivePromptHandler;
        let req = OperationRequest {
            action: "passphrase".to_string(),
            fields: vec![],
        };
        let err = handler
            .prompt(&req, &CancellationToken::new())
            .await
            .expect_err("non-interactive handler must reject");
        assert_eq!(err.kind, ErrorKind::AuthenticationFailed);

        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let c_err = handler
            .prompt(&req, &cancelled)
            .await
            .expect_err("cancelled prompt must return Cancelled");
        assert_eq!(c_err.kind, ErrorKind::Cancelled);
    }
}
