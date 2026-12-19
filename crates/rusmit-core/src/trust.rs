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

fn load_native_root_store(strict: bool) -> RusmitResult<RootCertStore> {
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    if let (true, Some(first_err)) = (roots.is_empty() && strict, native.errors.into_iter().next())
    {
        return Err(RusmitError::tls_untrusted(format!(
            "failed to load native root certificates: {first_err}"
        )));
    }
    Ok(roots)
}

pub fn default_crypto_provider() -> Arc<CryptoProvider> {
    if let Some(provider) = CryptoProvider::get_default() {
        return Arc::clone(provider);
    }
    let _ = ClientConfig::builder();
    Arc::clone(
        CryptoProvider::get_default()
            .expect("rustls crate features must provide a default CryptoProvider"),
    )
}

impl TrustPolicyCertVerifier {
    pub fn new(policy: TlsTrustPolicy) -> RusmitResult<Self> {
        let provider = default_crypto_provider();
        let webpki = match policy {
            TlsTrustPolicy::InsecureTestbedOnly => None,
            TlsTrustPolicy::SystemRootsStrict | TlsTrustPolicy::AllowFingerprint { .. } => {
                let strict = matches!(policy, TlsTrustPolicy::SystemRootsStrict);
                let roots = load_native_root_store(strict)?;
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
    let provider = default_crypto_provider();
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

    type KeychainSessionCache = Arc<tokio::sync::Mutex<BTreeMap<(String, String), Option<String>>>>;

    #[derive(Debug, Clone)]
    pub struct MacOsKeychainStore {
        scope: KeychainScope,
        memory: InMemoryKeychainStore,
        ephemeral: Option<Arc<EphemeralKeychainGuard>>,
        session_cache: KeychainSessionCache,
    }

    impl MacOsKeychainStore {
        pub fn new(scope: KeychainScope) -> RusmitResult<Self> {
            match &scope {
                KeychainScope::DefaultLogin | KeychainScope::InMemory => Ok(Self {
                    scope,
                    memory: InMemoryKeychainStore::new(),
                    ephemeral: None,
                    session_cache: Arc::new(tokio::sync::Mutex::new(BTreeMap::new())),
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
                        session_cache: Arc::new(tokio::sync::Mutex::new(BTreeMap::new())),
                    })
                }
            }
        }

        pub fn default_login() -> Self {
            Self {
                scope: KeychainScope::DefaultLogin,
                memory: InMemoryKeychainStore::new(),
                ephemeral: None,
                session_cache: Arc::new(tokio::sync::Mutex::new(BTreeMap::new())),
            }
        }

        pub fn scope(&self) -> &KeychainScope {
            &self.scope
        }
    }

    fn decode_secret_utf8(bytes: Vec<u8>) -> RusmitResult<Option<String>> {
        String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| RusmitError::malformed_response("keychain secret is not valid UTF-8"))
    }

    fn find_ephemeral_secret(
        eph: &EphemeralKeychainGuard,
        service: &str,
        account: &str,
    ) -> RusmitResult<Option<String>> {
        let kc = eph
            .keychain
            .lock()
            .map_err(|_| RusmitError::new(ErrorKind::Internal, "lock poisoned"))?;
        match kc.find_generic_password(service, account) {
            Ok((pw, _item)) => decode_secret_utf8(pw.as_ref().to_vec()),
            Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(None),
            Err(e) => Err(RusmitError::new(
                ErrorKind::Internal,
                format!("keychain lookup failed: {e}"),
            )),
        }
    }

    fn find_login_secret(service: &str, account: &str) -> RusmitResult<Option<String>> {
        match get_generic_password(service, account) {
            Ok(bytes) => decode_secret_utf8(bytes),
            Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(None),
            Err(e) => Err(RusmitError::new(
                ErrorKind::Internal,
                format!("keychain lookup failed: {e}"),
            )),
        }
    }

    fn delete_ephemeral_secret(
        eph: &EphemeralKeychainGuard,
        service: &str,
        account: &str,
    ) -> RusmitResult<bool> {
        let kc = eph
            .keychain
            .lock()
            .map_err(|_| RusmitError::new(ErrorKind::Internal, "lock poisoned"))?;
        match kc.find_generic_password(service, account) {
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
    }

    #[async_trait]
    impl KeychainStore for MacOsKeychainStore {
        async fn get_secret(&self, service: &str, account: &str) -> RusmitResult<Option<String>> {
            if matches!(self.scope, KeychainScope::InMemory) {
                return self.memory.get_secret(service, account).await;
            }
            let cache_key = (service.to_string(), account.to_string());
            let mut cache = self.session_cache.lock().await;
            if matches!(self.scope, KeychainScope::DefaultLogin)
                && let Some(cached) = cache.get(&cache_key)
            {
                return Ok(cached.clone());
            }
            let service = service.to_string();
            let account = account.to_string();
            let eph = self.ephemeral.clone();
            let value = tokio::task::spawn_blocking(move || match eph {
                Some(guard) => find_ephemeral_secret(&guard, &service, &account),
                None => find_login_secret(&service, &account),
            })
            .await
            .map_err(|e| {
                RusmitError::new(ErrorKind::Internal, format!("keychain task failed: {e}"))
            })??;
            if matches!(self.scope, KeychainScope::DefaultLogin) {
                cache.insert(cache_key, value.clone());
            }
            Ok(value)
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
            let cache_key = (service.to_string(), account.to_string());
            let mut cache = self.session_cache.lock().await;
            let service = service.to_string();
            let account = account.to_string();
            let secret_owned = secret.to_string();
            let eph = self.ephemeral.clone();
            tokio::task::spawn_blocking(move || match eph {
                Some(guard) => {
                    let kc = guard
                        .keychain
                        .lock()
                        .map_err(|_| RusmitError::new(ErrorKind::Internal, "lock poisoned"))?;
                    kc.set_generic_password(&service, &account, secret_owned.as_bytes())
                        .map_err(|e| {
                            RusmitError::new(
                                ErrorKind::Internal,
                                format!("keychain write failed: {e}"),
                            )
                        })
                }
                None => set_generic_password(&service, &account, secret_owned.as_bytes()).map_err(
                    |e| RusmitError::new(ErrorKind::Internal, format!("keychain write failed: {e}")),
                ),
            })
            .await
            .map_err(|e| {
                RusmitError::new(ErrorKind::Internal, format!("keychain task failed: {e}"))
            })??;
            if matches!(self.scope, KeychainScope::DefaultLogin) {
                cache.insert(cache_key, Some(secret.to_string()));
            }
            Ok(())
        }

        async fn delete_secret(&self, service: &str, account: &str) -> RusmitResult<bool> {
            if matches!(self.scope, KeychainScope::InMemory) {
                return self.memory.delete_secret(service, account).await;
            }
            let cache_key = (service.to_string(), account.to_string());
            let mut cache = self.session_cache.lock().await;
            let service = service.to_string();
            let account = account.to_string();
            let eph = self.ephemeral.clone();
            let deleted = tokio::task::spawn_blocking(move || match eph {
                Some(guard) => delete_ephemeral_secret(&guard, &service, &account),
                None => match delete_generic_password(&service, &account) {
                    Ok(()) => Ok(true),
                    Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(false),
                    Err(e) => Err(RusmitError::new(
                        ErrorKind::Internal,
                        format!("keychain delete failed: {e}"),
                    )),
                },
            })
            .await
            .map_err(|e| {
                RusmitError::new(ErrorKind::Internal, format!("keychain task failed: {e}"))
            })??;
            if matches!(self.scope, KeychainScope::DefaultLogin) {
                cache.insert(cache_key, None);
            }
            Ok(deleted)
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

    async fn assert_keychain_crud(store: &dyn KeychainStore, svc: &str) {
        assert_eq!(
            store.get_secret(svc, "test-user").await.expect("get0"),
            None
        );
        assert_eq!(
            store
                .set_secret("   ", "test-user", "dummy-pass")
                .await
                .expect_err("empty service rejected")
                .kind,
            ErrorKind::ConfigurationInvalid
        );
        assert_eq!(
            store
                .set_secret(svc, " ", "dummy-pass")
                .await
                .expect_err("empty account rejected")
                .kind,
            ErrorKind::ConfigurationInvalid
        );
        store
            .set_secret(svc, "test-user", "dummy-pass-1")
            .await
            .expect("set1");
        assert_eq!(
            store
                .get_secret(svc, "test-user")
                .await
                .expect("get1")
                .as_deref(),
            Some("dummy-pass-1")
        );
        store
            .set_secret(svc, "test-user", "dummy-pass-2")
            .await
            .expect("overwrite");
        assert_eq!(
            store
                .get_secret(svc, "test-user")
                .await
                .expect("get2")
                .as_deref(),
            Some("dummy-pass-2")
        );
        assert!(store.delete_secret(svc, "test-user").await.expect("del1"));
        assert!(!store.delete_secret(svc, "test-user").await.expect("del2"));
        assert_eq!(
            store.get_secret(svc, "test-user").await.expect("get3"),
            None
        );
    }

    #[tokio::test]
    async fn keychain_vault_crud_default_login_and_isolation_matrix() {
        let mem = InMemoryKeychainStore::new();
        assert_keychain_crud(&mem, "rusmit.sftp").await;

        let default_store = default_keychain_store();
        assert_keychain_crud(default_store.as_ref(), "rusmit.default").await;
        assert_eq!(
            default_store
                .get_secret("rusmit.default", "test-user")
                .await
                .expect("clean after crud"),
            None
        );

        #[cfg(target_os = "macos")]
        {
            // Verify default_login constructor & validation without touching OS login keychain
            let login_store = MacOsKeychainStore::default_login();
            assert_eq!(login_store.scope(), &KeychainScope::DefaultLogin);
            let bad_login = login_store
                .set_secret("", "test-user", "dummy-pass")
                .await
                .expect_err("empty service rejected before OS call");
            assert_eq!(bad_login.kind, ErrorKind::ConfigurationInvalid);

            let mac_mem = MacOsKeychainStore::new(KeychainScope::InMemory).expect("mac in-memory");
            assert_eq!(mac_mem.scope(), &KeychainScope::InMemory);
            assert_keychain_crud(&mac_mem, "rusmit.macmem").await;

            let kc_path =
                std::env::temp_dir().join(format!("rusmit_test_{}.keychain-db", Uuid::new_v4()));
            let eph = MacOsKeychainStore::new(KeychainScope::EphemeralTestFile {
                path: kc_path.clone(),
                passphrase: "dummy-ephemeral-pass".to_string(),
            })
            .expect("ephemeral keychain");
            assert!(kc_path.exists());
            assert_keychain_crud(&eph, "rusmit.ephemeral").await;
            drop(eph);
            assert!(!kc_path.exists());
        }
    }

    #[test]
    fn tls_trust_policy_verifier_pem_and_signature_matrix() {
        assert_eq!(normalize_fingerprint(" AA:BB : cc\n"), "aabbcc");
        let ssh_pin = TlsTrustPolicy::allow_fingerprint("sha256:AbCdEfGh==");
        assert_eq!(
            ssh_pin.evaluate("SHA256:AbCdEfGh", false),
            TrustDecision::Trusted
        );

        let strict_pol = TlsTrustPolicy::default();
        let pinned_pol = TlsTrustPolicy::allow_fingerprint("AA:BB:CC");
        let testbed_pol = TlsTrustPolicy::InsecureTestbedOnly;
        let eval_cases = [
            (&strict_pol, "aa:bb:cc", false, false),
            (&strict_pol, "aa:bb:cc", true, true),
            (&pinned_pol, "aa:bb:cc", false, true),
            (&pinned_pol, "aabbcc", false, true),
            (&pinned_pol, "11:22:33", false, false),
            (&pinned_pol, "11:22:33", true, true),
            (&testbed_pol, "11:22:33", false, true),
        ];
        let mut checked = 0usize;
        for (pol, fp, sys_ok, exp_trusted) in &eval_cases {
            let is_trusted = matches!(pol.evaluate(fp, *sys_ok), TrustDecision::Trusted);
            assert_eq!(is_trusted, *exp_trusted);
            checked += 1;
        }
        assert_eq!(checked, eval_cases.len());

        let sample_der = b"synthetic-der-cert-bytes";
        let fp = extract_cert_sha256_fingerprint(sample_der);
        assert_eq!(fp.len(), 64);

        let pinned_v = TrustPolicyCertVerifier::new(TlsTrustPolicy::allow_fingerprint(&fp))
            .expect("pinned verifier");
        assert!(matches!(
            pinned_v.policy(),
            TlsTrustPolicy::AllowFingerprint { .. }
        ));
        let cert = CertificateDer::from(sample_der.as_slice());
        let wrong_cert = CertificateDer::from(&b"different-der"[..]);
        let server_name = ServerName::try_from("localhost").expect("server name");
        let now = UnixTime::now();

        assert!(
            pinned_v
                .verify_server_cert(&cert, &[], &server_name, &[], now)
                .is_ok()
        );
        assert!(
            pinned_v
                .verify_server_cert(&wrong_cert, &[], &server_name, &[], now)
                .is_err()
        );

        let strict_v = TrustPolicyCertVerifier::new(TlsTrustPolicy::SystemRootsStrict).expect("s");
        assert!(
            strict_v
                .verify_server_cert(&cert, &[], &server_name, &[], now)
                .is_err()
        );
        assert!(!strict_v.supported_verify_schemes().is_empty());

        let testbed_v =
            TrustPolicyCertVerifier::new(TlsTrustPolicy::InsecureTestbedOnly).expect("t");
        assert!(
            testbed_v
                .verify_server_cert(&cert, &[], &server_name, &[], now)
                .is_ok()
        );
        assert!(build_rustls_client_config(&TlsTrustPolicy::SystemRootsStrict).is_ok());
        assert!(build_tokio_tls_connector(&TlsTrustPolicy::InsecureTestbedOnly).is_ok());

        assert!(load_pem_certificates(b"").expect("empty pem").is_empty());
        let d = "-".repeat(5);
        let valid_pem = format!("{d}BEGIN CERTIFICATE{d}\nAQIDBA==\n{d}END CERTIFICATE{d}\n");
        let certs = load_pem_certificates(valid_pem.as_bytes()).expect("single synthetic cert");
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].as_ref(), &[1, 2, 3, 4]);
        let bad_pem = format!("{d}BEGIN CERTIFICATE{d}\n@@@invalid@@@\n{d}END CERTIFICATE{d}\n");
        assert_eq!(
            load_pem_certificates(bad_pem.as_bytes())
                .expect_err("bad pem")
                .kind,
            ErrorKind::MalformedResponse
        );
    }

    #[tokio::test]
    async fn prompt_validation_and_non_interactive_handler_matrix() {
        let req = OperationRequest {
            action: "connect".to_string(),
            fields: vec![
                PromptField {
                    key: "password".to_string(),
                    label: "Password".to_string(),
                    required: true,
                    secret: true,
                },
                PromptField {
                    key: "note".to_string(),
                    label: "Note".to_string(),
                    required: false,
                    secret: false,
                },
            ],
        };

        let ok_resp = PromptResponse {
            values: BTreeMap::from([("password".to_string(), "dummy-pass".to_string())]),
        };
        assert!(req.validate(&ok_resp).is_ok());

        for bad_map in [
            BTreeMap::new(),
            BTreeMap::from([("password".to_string(), "   ".to_string())]),
        ] {
            let err = req
                .validate(&PromptResponse { values: bad_map })
                .expect_err("missing/blank required field fails");
            assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);
        }

        let handler = NonInteractivePromptHandler;
        let auth_err = handler
            .prompt(&req, &CancellationToken::new())
            .await
            .expect_err("non-interactive rejects");
        assert_eq!(auth_err.kind, ErrorKind::AuthenticationFailed);

        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let cancel_err = handler
            .prompt(&req, &cancelled)
            .await
            .expect_err("cancelled prompt fails");
        assert_eq!(cancel_err.kind, ErrorKind::Cancelled);
    }
}
