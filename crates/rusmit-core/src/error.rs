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

    #[test]
    fn cancelled_is_not_retryable() {
        let err = RusmitError::cancelled("operation aborted").with_retryable(true);
        assert_eq!(err.kind, ErrorKind::Cancelled);
        assert!(!err.retryable);

        let err2 = RusmitError::new(ErrorKind::Cancelled, "user cancelled");
        assert!(!err2.retryable);
    }
}
