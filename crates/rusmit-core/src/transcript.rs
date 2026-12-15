use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, OnceLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptDirection {
    Outgoing,
    Incoming,
    System,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscriptEntry {
    pub timestamp_utc: DateTime<Utc>,
    pub connection_id: String,
    pub direction: TranscriptDirection,
    pub text: String,
}

static PASS_RE: OnceLock<Regex> = OnceLock::new();
static AUTH_HEADER_RE: OnceLock<Regex> = OnceLock::new();
static AMZ_TOKEN_RE: OnceLock<Regex> = OnceLock::new();
static SECRET_KV_RE: OnceLock<Regex> = OnceLock::new();
static PEM_BLOCK_RE: OnceLock<Regex> = OnceLock::new();

pub fn redact_sensitive(line: &str) -> String {
    let pass_re = PASS_RE.get_or_init(|| {
        Regex::new(r"(?im)^(\s*PASS\s+)\S+.*$").expect("valid PASS redaction regex")
    });
    let auth_re = AUTH_HEADER_RE.get_or_init(|| {
        Regex::new(r"(?im)^(\s*Authorization\s*:\s*)(.+)$")
            .expect("valid Authorization redaction regex")
    });
    let amz_re = AMZ_TOKEN_RE.get_or_init(|| {
        Regex::new(r"(?im)((?:X-Amz-Security-Token|X-Auth-Token|X-Auth-Key|X-Subject-Token)\s*[:=]\s*)([^\s\r\n&]+)")
            .expect("valid token header redaction regex")
    });
    let kv_re = SECRET_KV_RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(client_secret|access_token|refresh_token|password|passwd|secret_access_key|code_verifier)(\s*=\s*)([^\s&;\r\n]+)",
        )
        .expect("valid key-value secret regex")
    });
    let pem_re = PEM_BLOCK_RE.get_or_init(|| {
        Regex::new(
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        )
        .expect("valid PEM private key regex")
    });

    let step1 = pem_re.replace_all(line, "[REDACTED_PRIVATE_KEY]");
    let step2 = pass_re.replace_all(&step1, "${1}[REDACTED]");
    let step3 = auth_re.replace_all(&step2, "${1}[REDACTED]");
    let step4 = amz_re.replace_all(&step3, "${1}[REDACTED]");
    let step5 = kv_re.replace_all(&step4, "${1}${2}[REDACTED]");
    step5.into_owned()
}

#[derive(Debug, Clone)]
pub struct TranscriptSink {
    connection_id: String,
    max_entries: usize,
    entries: Arc<Mutex<VecDeque<TranscriptEntry>>>,
}

impl TranscriptSink {
    pub fn new(connection_id: impl Into<String>, max_entries: usize) -> Self {
        Self {
            connection_id: connection_id.into(),
            max_entries: max_entries.max(1),
            entries: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    pub fn append(&self, direction: TranscriptDirection, text: &str) {
        let redacted = redact_sensitive(text);
        tracing::trace!(connection_id = %self.connection_id, ?direction, line = %redacted, "transcript");
        let entry = TranscriptEntry {
            timestamp_utc: Utc::now(),
            connection_id: self.connection_id.clone(),
            direction,
            text: redacted,
        };
        if let Ok(mut guard) = self.entries.lock() {
            if guard.len() >= self.max_entries {
                guard.pop_front();
            }
            guard.push_back(entry);
        }
    }

    pub fn snapshot(&self) -> Vec<TranscriptEntry> {
        self.entries
            .lock()
            .map(|guard| guard.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn snapshot_and_clear(&self) -> Vec<TranscriptEntry> {
        self.entries
            .lock()
            .map(|mut guard| guard.drain(..).collect())
            .unwrap_or_default()
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.clear();
        }
    }

    pub fn len(&self) -> usize {
        self.entries.lock().map(|g| g.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_passwords_tokens_and_pem_blocks() {
        let sink = TranscriptSink::new("conn-1", 16);
        sink.append(TranscriptDirection::Outgoing, "USER alice");
        sink.append(TranscriptDirection::Outgoing, "PASS supersecret123");
        sink.append(
            TranscriptDirection::Outgoing,
            "Authorization: Bearer tok_live_abc123",
        );
        sink.append(
            TranscriptDirection::Outgoing,
            "X-Amz-Security-Token: FwoGZXIvYXdzEBY",
        );
        sink.append(
            TranscriptDirection::Outgoing,
            "client_secret=shh&access_token=xyz987&scope=read",
        );
        sink.append(
            TranscriptDirection::System,
            "-----BEGIN OPENSSH PRIVATE KEY-----\nabcdef\n-----END OPENSSH PRIVATE KEY-----",
        );

        let entries = sink.snapshot();
        assert_eq!(entries.len(), 6);
        assert_eq!(entries[0].text, "USER alice");
        assert_eq!(entries[1].text, "PASS [REDACTED]");
        assert_eq!(entries[2].text, "Authorization: [REDACTED]");
        assert_eq!(entries[3].text, "X-Amz-Security-Token: [REDACTED]");
        assert_eq!(
            entries[4].text,
            "client_secret=[REDACTED]&access_token=[REDACTED]&scope=read"
        );
        assert_eq!(entries[5].text, "[REDACTED_PRIVATE_KEY]");
        assert!(
            !entries
                .iter()
                .any(|e| e.text.contains("supersecret123") || e.text.contains("tok_live_abc123"))
        );
    }

    #[test]
    fn flush_clears_and_bounds_entries() {
        let sink = TranscriptSink::new("conn-2", 2);
        sink.append(TranscriptDirection::System, "first");
        sink.append(TranscriptDirection::System, "second");
        sink.append(TranscriptDirection::System, "third");

        assert_eq!(sink.len(), 2);
        let flushed = sink.snapshot_and_clear();
        assert_eq!(flushed.len(), 2);
        assert_eq!(flushed[0].text, "second");
        assert_eq!(flushed[1].text, "third");
        assert!(sink.is_empty());
    }
}
