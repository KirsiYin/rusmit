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
        Regex::new(r"(?s)-{5}BEGIN [A-Z0-9 ]*PRIVATE KEY-{5}.*?-{5}END [A-Z0-9 ]*PRIVATE KEY-{5}")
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
    fn redacts_sensitive_protocol_lines_and_preserves_safe_fields() {
        let dashes = "-".repeat(5);
        let key_tag = ["PRIVATE", "KEY"].join(" ");
        let synthetic_pem = format!(
            "{dashes}BEGIN OPENSSH {key_tag}{dashes}\nabcdef12345\n{dashes}END OPENSSH {key_tag}{dashes}"
        );

        let cases: Vec<(TranscriptDirection, String, &str)> = vec![
            (
                TranscriptDirection::Outgoing,
                "USER test-user".to_string(),
                "USER test-user",
            ),
            (
                TranscriptDirection::Outgoing,
                "  PASS   dummy-pass with spaces".to_string(),
                "  PASS   [REDACTED]",
            ),
            (
                TranscriptDirection::Outgoing,
                "Authorization: Bearer tok_test_987654".to_string(),
                "Authorization: [REDACTED]",
            ),
            (
                TranscriptDirection::Outgoing,
                "Authorization: AWS4-HMAC-SHA256 Credential=test-id/20260101/us-east-1/s3/aws4_request, Signature=deadbeef".to_string(),
                "Authorization: [REDACTED]",
            ),
            (
                TranscriptDirection::Outgoing,
                "X-Amz-Security-Token: SessTok123".to_string(),
                "X-Amz-Security-Token: [REDACTED]",
            ),
            (
                TranscriptDirection::Incoming,
                "X-Auth-Token=tok1&X-Auth-Key=key2&X-Subject-Token=sub3".to_string(),
                "X-Auth-Token=[REDACTED]&X-Auth-Key=[REDACTED]&X-Subject-Token=[REDACTED]",
            ),
            (
                TranscriptDirection::Outgoing,
                "client_secret=s1&access_token=s2&refresh_token=s3&password=s4&passwd=s5&secret_access_key=s6&code_verifier=s7&scope=read".to_string(),
                "client_secret=[REDACTED]&access_token=[REDACTED]&refresh_token=[REDACTED]&password=[REDACTED]&passwd=[REDACTED]&secret_access_key=[REDACTED]&code_verifier=[REDACTED]&scope=read",
            ),
            (
                TranscriptDirection::System,
                synthetic_pem,
                "[REDACTED_PRIVATE_KEY]",
            ),
        ];

        let sink = TranscriptSink::new("conn-matrix", 32);
        assert!(sink.is_empty());

        let mut checked = 0usize;
        for (dir, raw, expected) in &cases {
            assert_eq!(redact_sensitive(raw), *expected);
            sink.append(*dir, raw);
            checked += 1;
        }
        assert_eq!(checked, cases.len());
        assert_eq!(sink.len(), cases.len());

        let entries = sink.snapshot();
        assert_eq!(entries[0].connection_id, "conn-matrix");
        assert_eq!(entries[1].text, "  PASS   [REDACTED]");
        assert_eq!(entries[3].text, "Authorization: [REDACTED]");
        assert_eq!(entries[7].text, "[REDACTED_PRIVATE_KEY]");
        assert!(
            !entries
                .iter()
                .any(|e| e.text.contains("dummy-pass") || e.text.contains("deadbeef"))
        );

        let sys_only: Vec<_> = entries
            .iter()
            .filter(|e| e.direction == TranscriptDirection::System)
            .collect();
        assert_eq!(sys_only.len(), 1);
    }

    #[test]
    fn transcript_sink_ring_buffer_eviction_zero_clamp_and_clear() {
        // max_entries=0 clamps to 1
        let clamped = TranscriptSink::new("conn-zero", 0);
        clamped.append(TranscriptDirection::Incoming, "220 ready");
        clamped.append(TranscriptDirection::Incoming, "250 ok");
        assert_eq!(clamped.len(), 1);
        assert_eq!(clamped.snapshot()[0].text, "250 ok");
        clamped.clear();
        assert!(clamped.is_empty());

        let sink = TranscriptSink::new("conn-ring", 3);
        for item in ["one", "two", "three", "four", "five"] {
            sink.append(TranscriptDirection::System, item);
        }
        assert_eq!(sink.len(), 3);
        let flushed = sink.snapshot_and_clear();
        let texts: Vec<&str> = flushed.iter().map(|e| e.text.as_str()).collect();
        assert_eq!(texts, vec!["three", "four", "five"]);
        assert!(sink.is_empty());
        assert_eq!(flushed[0].clone(), flushed[0]);
    }
}
