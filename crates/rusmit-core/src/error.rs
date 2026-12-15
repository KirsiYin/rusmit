use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use thiserror::Error;

pub type RusmitResult<T> = Result<T, RusmitError>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ErrorKind {
    AuthenticationFailed,
    PermissionDenied,
    NotFound,
    AlreadyExists,
    InvalidPath,
    MalformedResponse,
    TlsUntrusted,
    HostKeyMismatch,
    RateLimited { retry_after_ms: Option<u64> },
    Timeout,
    Cancelled,
    NetworkIo,
    QuotaExceeded,
    UnsupportedOperation,
    ConfigurationInvalid,
    Internal,
}

impl ErrorKind {
    pub fn default_retryable(&self) -> bool {
        match self {
            ErrorKind::RateLimited { .. } | ErrorKind::Timeout | ErrorKind::NetworkIo => true,
            ErrorKind::AuthenticationFailed
            | ErrorKind::PermissionDenied
            | ErrorKind::NotFound
            | ErrorKind::AlreadyExists
            | ErrorKind::InvalidPath
            | ErrorKind::MalformedResponse
            | ErrorKind::TlsUntrusted
            | ErrorKind::HostKeyMismatch
            | ErrorKind::Cancelled
            | ErrorKind::QuotaExceeded
            | ErrorKind::UnsupportedOperation
            | ErrorKind::ConfigurationInvalid
            | ErrorKind::Internal => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
pub struct RusmitError {
    pub kind: ErrorKind,
    pub message: String,
    pub protocol_code: Option<String>,
    pub retryable: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub redacted_context: BTreeMap<String, String>,
}

impl fmt::Display for RusmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.protocol_code {
            Some(code) => write!(f, "{:?} ({}): {}", self.kind, code, self.message),
            None => write!(f, "{:?}: {}", self.kind, self.message),
        }
    }
}

impl RusmitError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        let retryable = kind.default_retryable();
        Self {
            kind,
            message: message.into(),
            protocol_code: None,
            retryable,
            redacted_context: BTreeMap::new(),
        }
    }

    pub fn with_protocol_code(mut self, code: impl Into<String>) -> Self {
        self.protocol_code = Some(code.into());
        self
    }

    pub fn with_retryable(mut self, retryable: bool) -> Self {
        if matches!(self.kind, ErrorKind::Cancelled) {
            self.retryable = false;
        } else {
            self.retryable = retryable;
        }
        self
    }

    pub fn with_context(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.redacted_context.insert(key.into(), value.into());
        self
    }

    pub fn cancelled(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Cancelled, message).with_retryable(false)
    }

    pub fn timeout(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Timeout, message).with_retryable(true)
    }

    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::UnsupportedOperation, message)
    }

    pub fn configuration_invalid(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::ConfigurationInvalid, message)
    }

    pub fn malformed_response(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::MalformedResponse, message)
    }

    pub fn invalid_path(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidPath, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::NotFound, message)
    }

    pub fn already_exists(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::AlreadyExists, message)
    }

    pub fn permission_denied(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::PermissionDenied, message)
    }

    pub fn auth_failed(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::AuthenticationFailed, message)
    }

    pub fn tls_untrusted(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::TlsUntrusted, message)
    }

    pub fn host_key_mismatch(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::HostKeyMismatch, message)
    }

    pub fn rate_limited(retry_after_ms: Option<u64>, message: impl Into<String>) -> Self {
        Self::new(ErrorKind::RateLimited { retry_after_ms }, message)
    }

    pub fn network_io(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::NetworkIo, message)
    }
}

impl From<std::io::Error> for RusmitError {
    fn from(err: std::io::Error) -> Self {
        let kind = match err.kind() {
            std::io::ErrorKind::NotFound => ErrorKind::NotFound,
            std::io::ErrorKind::PermissionDenied => ErrorKind::PermissionDenied,
            std::io::ErrorKind::AlreadyExists => ErrorKind::AlreadyExists,
            std::io::ErrorKind::TimedOut => ErrorKind::Timeout,
            std::io::ErrorKind::InvalidInput | std::io::ErrorKind::InvalidData => {
                ErrorKind::InvalidPath
            }
            _ => ErrorKind::NetworkIo,
        };
        Self::new(kind, err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ErrorKind::*;

    fn error_constructor_cases() -> Vec<(RusmitError, ErrorKind, bool)> {
        vec![
            (
                RusmitError::auth_failed("bad creds"),
                AuthenticationFailed,
                false,
            ),
            (
                RusmitError::permission_denied("denied"),
                PermissionDenied,
                false,
            ),
            (RusmitError::not_found("gone"), NotFound, false),
            (RusmitError::already_exists("dup"), AlreadyExists, false),
            (RusmitError::invalid_path("bad path"), InvalidPath, false),
            (
                RusmitError::malformed_response("garbled"),
                MalformedResponse,
                false,
            ),
            (
                RusmitError::tls_untrusted("self-signed"),
                TlsUntrusted,
                false,
            ),
            (
                RusmitError::host_key_mismatch("changed"),
                HostKeyMismatch,
                false,
            ),
            (
                RusmitError::rate_limited(Some(1200), "slow down"),
                RateLimited {
                    retry_after_ms: Some(1200),
                },
                true,
            ),
            (
                RusmitError::rate_limited(None, "throttled"),
                RateLimited {
                    retry_after_ms: None,
                },
                true,
            ),
            (RusmitError::timeout("deadline"), Timeout, true),
            (RusmitError::cancelled("aborted"), Cancelled, false),
            (RusmitError::network_io("reset"), NetworkIo, true),
            (
                RusmitError::new(QuotaExceeded, "disk full"),
                QuotaExceeded,
                false,
            ),
            (
                RusmitError::unsupported("no op"),
                UnsupportedOperation,
                false,
            ),
            (
                RusmitError::configuration_invalid("bad cfg"),
                ConfigurationInvalid,
                false,
            ),
            (RusmitError::new(Internal, "bug"), Internal, false),
        ]
    }

    #[test]
    fn error_constructors_retryability_and_display_matrix() {
        let cases = error_constructor_cases();
        let mut checked = 0usize;
        for (err, expected_kind, expected_retryable) in &cases {
            assert_eq!(err.kind, *expected_kind);
            assert_eq!(expected_kind.default_retryable(), *expected_retryable);
            assert_eq!(err.retryable, *expected_retryable);
            assert!(err.to_string().contains(&err.message));
            checked += 1;
        }
        assert_eq!(checked, 17);

        let cancelled_forced = RusmitError::cancelled("user stop").with_retryable(true);
        assert!(!cancelled_forced.retryable);
        assert_eq!(cancelled_forced.to_string(), "Cancelled: user stop");

        let overridden = RusmitError::not_found("transient")
            .with_retryable(true)
            .with_protocol_code("550")
            .with_context("bucket", "assets")
            .with_context("op", "HEAD");
        assert!(overridden.retryable);
        assert_eq!(overridden.protocol_code.as_deref(), Some("550"));
        assert_eq!(
            overridden
                .redacted_context
                .get("bucket")
                .map(String::as_str),
            Some("assets")
        );
        assert_eq!(overridden.to_string(), "NotFound (550): transient");

        let downgraded = RusmitError::network_io("permanent").with_retryable(false);
        assert!(!downgraded.retryable);
    }

    #[test]
    fn io_error_mapping_and_serde_context_matrix() {
        let io_cases = [
            (std::io::ErrorKind::NotFound, ErrorKind::NotFound, false),
            (
                std::io::ErrorKind::PermissionDenied,
                ErrorKind::PermissionDenied,
                false,
            ),
            (
                std::io::ErrorKind::AlreadyExists,
                ErrorKind::AlreadyExists,
                false,
            ),
            (std::io::ErrorKind::TimedOut, ErrorKind::Timeout, true),
            (
                std::io::ErrorKind::InvalidInput,
                ErrorKind::InvalidPath,
                false,
            ),
            (
                std::io::ErrorKind::InvalidData,
                ErrorKind::InvalidPath,
                false,
            ),
            (
                std::io::ErrorKind::ConnectionReset,
                ErrorKind::NetworkIo,
                true,
            ),
        ];

        let mut mapped = 0usize;
        for (io_kind, expected_kind, expected_retry) in &io_cases {
            let err = RusmitError::from(std::io::Error::new(*io_kind, "io failure"));
            assert_eq!(err.kind, *expected_kind);
            assert_eq!(err.retryable, *expected_retry);
            mapped += 1;
        }
        assert_eq!(mapped, io_cases.len());

        let bare = RusmitError::configuration_invalid("missing port");
        assert!(bare.redacted_context.is_empty());
        assert_eq!(bare.protocol_code, None);
        assert!(std::error::Error::source(&bare).is_none());

        let rich = RusmitError::tls_untrusted("unpinned")
            .with_protocol_code("TLS_CERT")
            .with_context("host", "example.test");
        assert_eq!(rich.clone(), rich);
        assert_ne!(rich, bare);
    }
}
