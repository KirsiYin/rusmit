pub mod archive;
pub mod cancel;
pub mod encoding;
pub mod error;
pub mod mime;
pub mod predicate;
pub mod progress;
pub mod transcript;
pub mod trust;

pub use archive::{
    AesStrength, AesZipDecryptStream, LocalZipArchiveService, ZipArchiveService, ZipEntryMeta,
};
pub use cancel::{run_with_cancel_and_timeout, CancellationToken, DeadlinePolicy};
pub use encoding::{
    decode_remote_name, encode_for_remote, EncodingDetectionResult, EncodingDetector,
};
pub use error::{ErrorKind, RusmitError, RusmitResult};
pub use mime::MimeTypeRegistry;
pub use predicate::{SkipDecision, SkipPredicate, SkipRule, SkipRuleKind};
pub use progress::ProgressSnapshot;
pub use transcript::{redact_sensitive, TranscriptDirection, TranscriptEntry, TranscriptSink};
#[cfg(target_os = "macos")]
pub use trust::MacOsKeychainStore;
pub use trust::{
    build_rustls_client_config, build_tokio_tls_connector, default_keychain_store,
    extract_cert_sha256_fingerprint, load_pem_certificates, InMemoryKeychainStore, KeychainScope,
    KeychainStore, NonInteractivePromptHandler, OperationRequest, PromptField, PromptHandler,
    PromptResponse, TlsTrustPolicy, TrustDecision, TrustPolicyCertVerifier,
};
