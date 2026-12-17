use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, NaiveDateTime, Utc};
use futures::StreamExt;
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderName, HeaderValue, RETRY_AFTER};
use reqwest::{Client, Method, Response};
use rusmit_core::{
    CancellationToken, DeadlinePolicy, ErrorKind, ProgressSnapshot, RusmitError, RusmitResult,
    TlsTrustPolicy, TranscriptDirection, TranscriptSink, build_rustls_client_config,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex;
use url::Url;

use crate::connection::ProgressCallback;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestRateLimitPolicy {
    pub max_attempts: u32,
    pub base_delay_ms: u64,
    pub max_delay_ms: u64,
}

impl Default for RestRateLimitPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 4,
            base_delay_ms: 250,
            max_delay_ms: 15_000,
        }
    }
}

impl RestRateLimitPolicy {
    pub fn next_delay(&self, attempt: u32, retry_after_ms: Option<u64>) -> Option<Duration> {
        if attempt >= self.max_attempts {
            return None;
        }
        let exp = self
            .base_delay_ms
            .saturating_mul(1u64.checked_shl(attempt.min(16)).unwrap_or(u64::MAX));
        let chosen = retry_after_ms.unwrap_or(exp).min(self.max_delay_ms);
        Some(Duration::from_millis(chosen))
    }

    pub async fn wait_backoff(
        &self,
        attempt: u32,
        retry_after_ms: Option<u64>,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let delay = self.next_delay(attempt, retry_after_ms).ok_or_else(|| {
            RusmitError::rate_limited(
                retry_after_ms,
                format!(
                    "REST rate-limit retries exhausted after {} attempts",
                    self.max_attempts
                ),
            )
        })?;
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(RusmitError::cancelled("rate limit backoff cancelled")),
            _ = tokio::time::sleep(delay) => Ok(()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestEndpointKind {
    Api,
    Upload,
    Auth,
    Token,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestEndpointOverrides {
    pub api_base_url: Option<String>,
    pub upload_base_url: Option<String>,
    pub auth_base_url: Option<String>,
    pub token_base_url: Option<String>,
}

impl RestEndpointOverrides {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_api_base_url(mut self, url: impl Into<String>) -> Self {
        self.api_base_url = Some(url.into());
        self
    }

    pub fn with_upload_base_url(mut self, url: impl Into<String>) -> Self {
        self.upload_base_url = Some(url.into());
        self
    }

    pub fn with_auth_base_url(mut self, url: impl Into<String>) -> Self {
        self.auth_base_url = Some(url.into());
        self
    }

    pub fn with_token_base_url(mut self, url: impl Into<String>) -> Self {
        self.token_base_url = Some(url.into());
        self
    }

    pub fn is_empty(&self) -> bool {
        self.api_base_url.is_none()
            && self.upload_base_url.is_none()
            && self.auth_base_url.is_none()
            && self.token_base_url.is_none()
    }

    pub fn base_for(&self, kind: RestEndpointKind) -> Option<&str> {
        match kind {
            RestEndpointKind::Api => self.api_base_url.as_deref(),
            RestEndpointKind::Upload => self
                .upload_base_url
                .as_deref()
                .or(self.api_base_url.as_deref()),
            RestEndpointKind::Auth => self.auth_base_url.as_deref(),
            RestEndpointKind::Token => self
                .token_base_url
                .as_deref()
                .or(self.auth_base_url.as_deref()),
        }
    }

    pub fn rewrite_url(&self, original_url: &str, kind: RestEndpointKind) -> RusmitResult<String> {
        let Some(override_str) = self.base_for(kind) else {
            return Ok(original_url.to_string());
        };
        let override_url = Url::parse(override_str).map_err(|e| {
            RusmitError::configuration_invalid(format!(
                "invalid endpoint override URL '{override_str}': {e}"
            ))
        })?;

        if original_url.starts_with('/') {
            let joined = override_url.join(original_url).map_err(|e| {
                RusmitError::configuration_invalid(format!(
                    "failed to join relative URL '{original_url}' onto '{override_str}': {e}"
                ))
            })?;
            return Ok(joined.into());
        }

        let mut parsed = Url::parse(original_url).map_err(|e| {
            RusmitError::configuration_invalid(format!(
                "invalid target REST URL '{original_url}': {e}"
            ))
        })?;

        let same_origin = parsed.scheme() == override_url.scheme()
            && parsed.host_str() == override_url.host_str()
            && parsed.port_or_known_default() == override_url.port_or_known_default();

        if same_origin {
            return Ok(parsed.into());
        }

        parsed.set_scheme(override_url.scheme()).map_err(|_| {
            RusmitError::configuration_invalid(format!(
                "cannot apply scheme '{}' to URL '{original_url}'",
                override_url.scheme()
            ))
        })?;
        parsed.set_host(override_url.host_str()).map_err(|e| {
            RusmitError::configuration_invalid(format!("invalid override host: {e}"))
        })?;
        parsed
            .set_port(override_url.port())
            .map_err(|_| RusmitError::configuration_invalid("invalid override port"))?;

        let base_prefix = override_url.path().trim_end_matches('/');
        if !base_prefix.is_empty() && !parsed.path().starts_with(base_prefix) {
            let new_path = format!("{base_prefix}{}", parsed.path());
            parsed.set_path(&new_path);
        }

        Ok(parsed.into())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthTokenSet {
    #[serde(default)]
    pub access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
}

impl fmt::Debug for OAuthTokenSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthTokenSet")
            .field("access_token", &"[REDACTED]")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("expires_at", &self.expires_at)
            .field("token_type", &self.token_type)
            .field("scope", &self.scope)
            .field("client_id", &self.client_id)
            .finish()
    }
}

impl OAuthTokenSet {
    pub fn is_expired(&self, skew_secs: i64) -> bool {
        match self.expires_at {
            Some(exp) => Utc::now() + chrono::Duration::seconds(skew_secs) >= exp,
            None => false,
        }
    }
}

#[async_trait]
pub trait OAuthTokenProvider: Send + Sync {
    async fn current_access_token(&self, cancel: &CancellationToken) -> RusmitResult<String>;
    async fn refresh_token(
        &self,
        failed_token: Option<&str>,
        cancel: &CancellationToken,
    ) -> RusmitResult<String>;
}

pub fn parse_retry_after_ms(raw: &str) -> Option<u64> {
    parse_retry_after_ms_at(raw, Utc::now())
}

pub fn parse_retry_after_ms_at(raw: &str, now: DateTime<Utc>) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(secs) = trimmed.parse::<u64>() {
        return Some(secs.saturating_mul(1000));
    }
    if let Ok(dt) = DateTime::parse_from_rfc2822(trimmed) {
        let delta_ms = (dt.with_timezone(&Utc) - now).num_milliseconds();
        return Some(delta_ms.max(0) as u64);
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, "%a, %d %b %Y %H:%M:%S GMT") {
        let dt = naive.and_utc();
        let delta_ms = (dt - now).num_milliseconds();
        return Some(delta_ms.max(0) as u64);
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, "%A, %d-%b-%y %H:%M:%S GMT") {
        let dt = naive.and_utc();
        let delta_ms = (dt - now).num_milliseconds();
        return Some(delta_ms.max(0) as u64);
    }
    None
}

#[derive(Debug, Clone)]
pub struct RestRequestSpec {
    pub method: Method,
    pub url: String,
    pub endpoint_kind: RestEndpointKind,
    pub headers: Vec<(String, String)>,
    pub body: Option<Bytes>,
    pub skip_auth: bool,
}

impl RestRequestSpec {
    pub fn new(method: Method, url: impl Into<String>, endpoint_kind: RestEndpointKind) -> Self {
        Self {
            method,
            url: url.into(),
            endpoint_kind,
            headers: Vec::new(),
            body: None,
            skip_auth: false,
        }
    }

    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub fn json_body(mut self, value: &serde_json::Value) -> RusmitResult<Self> {
        let bytes = serde_json::to_vec(value).map_err(|e| {
            RusmitError::configuration_invalid(format!("failed to serialize JSON body: {e}"))
        })?;
        self.headers
            .push(("Content-Type".to_string(), "application/json".to_string()));
        self.body = Some(Bytes::from(bytes));
        Ok(self)
    }

    pub fn bytes_body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = Some(body.into());
        self
    }

    pub fn skip_auth(mut self, skip: bool) -> Self {
        self.skip_auth = skip;
        self
    }
}

#[derive(Debug, Clone)]
pub struct RestResponseData {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl RestResponseData {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    pub fn text_lossy(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn json<T: serde::de::DeserializeOwned>(&self) -> RusmitResult<T> {
        serde_json::from_slice(&self.body).map_err(|e| {
            RusmitError::malformed_response(format!("malformed REST JSON response: {e}"))
        })
    }
}

#[derive(Clone)]
pub struct AbstractRestClient {
    client: Client,
    policy: RestRateLimitPolicy,
    deadline: DeadlinePolicy,
    transcript: Option<TranscriptSink>,
    overrides: RestEndpointOverrides,
    token_provider: Option<Arc<dyn OAuthTokenProvider>>,
    static_bearer_token: Option<String>,
    refresh_lock: Arc<Mutex<()>>,
}

impl fmt::Debug for AbstractRestClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AbstractRestClient")
            .field("policy", &self.policy)
            .field("deadline", &self.deadline)
            .field("overrides", &self.overrides)
            .field("has_token_provider", &self.token_provider.is_some())
            .field(
                "static_bearer_token",
                &self.static_bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl AbstractRestClient {
    pub fn new(policy: RestRateLimitPolicy, trust_policy: &TlsTrustPolicy) -> RusmitResult<Self> {
        Self::with_options(policy, DeadlinePolicy::default(), trust_policy, true)
    }

    pub fn with_options(
        policy: RestRateLimitPolicy,
        deadline: DeadlinePolicy,
        trust_policy: &TlsTrustPolicy,
        no_proxy: bool,
    ) -> RusmitResult<Self> {
        let tls_config = build_rustls_client_config(trust_policy)?;
        let mut builder = Client::builder()
            .use_preconfigured_tls(tls_config)
            .connect_timeout(deadline.connect_timeout);
        if no_proxy {
            builder = builder.no_proxy();
        }
        let client = builder.build().map_err(|e| {
            RusmitError::configuration_invalid(format!("failed to build REST HTTP client: {e}"))
        })?;
        Ok(Self {
            client,
            policy,
            deadline,
            transcript: None,
            overrides: RestEndpointOverrides::default(),
            token_provider: None,
            static_bearer_token: None,
            refresh_lock: Arc::new(Mutex::new(())),
        })
    }

    pub fn with_deadline_policy(mut self, deadline: DeadlinePolicy) -> Self {
        self.deadline = deadline;
        self
    }

    pub fn with_transcript(mut self, transcript: Option<TranscriptSink>) -> Self {
        self.transcript = transcript;
        self
    }

    pub fn with_overrides(mut self, overrides: RestEndpointOverrides) -> Self {
        self.overrides = overrides;
        self
    }

    pub fn with_token_provider(mut self, provider: Arc<dyn OAuthTokenProvider>) -> Self {
        self.token_provider = Some(provider);
        self
    }

    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        self.static_bearer_token = Some(token.into());
        self
    }

    pub fn overrides(&self) -> &RestEndpointOverrides {
        &self.overrides
    }

    pub fn policy(&self) -> &RestRateLimitPolicy {
        &self.policy
    }

    pub fn transcript(&self) -> Option<&TranscriptSink> {
        self.transcript.as_ref()
    }

    pub fn rewrite_url(&self, original_url: &str, kind: RestEndpointKind) -> RusmitResult<String> {
        self.overrides.rewrite_url(original_url, kind)
    }

    fn log_transcript(&self, dir: TranscriptDirection, line: &str) {
        if let Some(sink) = &self.transcript {
            sink.append(dir, line);
        }
    }

    async fn build_attempt_request(
        &self,
        spec: &RestRequestSpec,
        target_url: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<(reqwest::RequestBuilder, Option<String>)> {
        let has_explicit_auth = spec
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("authorization"));

        let mut used_token: Option<String> = None;
        let mut req_builder = self.client.request(spec.method.clone(), target_url);

        for (name, val) in &spec.headers {
            let hname = HeaderName::from_bytes(name.as_bytes()).map_err(|e| {
                RusmitError::configuration_invalid(format!("invalid header name '{name}': {e}"))
            })?;
            let hval = HeaderValue::from_str(val).map_err(|e| {
                RusmitError::configuration_invalid(format!(
                    "invalid header value for '{name}': {e}"
                ))
            })?;
            req_builder = req_builder.header(hname, hval);
        }

        if !spec.skip_auth && !has_explicit_auth {
            let tok = if let Some(tp) = &self.token_provider {
                Some(tp.current_access_token(cancel).await?)
            } else {
                self.static_bearer_token.clone()
            };
            if let Some(t) = tok {
                let hval = HeaderValue::from_str(&format!("Bearer {t}")).map_err(|e| {
                    RusmitError::configuration_invalid(format!("invalid bearer token header: {e}"))
                })?;
                req_builder = req_builder.header(AUTHORIZATION, hval);
                used_token = Some(t);
            }
        }

        if let Some(body) = &spec.body {
            req_builder = req_builder.body(body.clone());
        }

        self.log_transcript(
            TranscriptDirection::Outgoing,
            &format!("{} {}", spec.method, target_url),
        );
        if used_token.is_some() {
            self.log_transcript(
                TranscriptDirection::Outgoing,
                "Authorization: Bearer [REDACTED]",
            );
        }
        for (k, v) in &spec.headers {
            self.log_transcript(TranscriptDirection::Outgoing, &format!("{k}: {v}"));
        }
        Ok((req_builder, used_token))
    }

    async fn dispatch_attempt(
        &self,
        method: &Method,
        target_url: &str,
        req_builder: reqwest::RequestBuilder,
        cancel: &CancellationToken,
    ) -> RusmitResult<Response> {
        let io_timeout = self.deadline.io_timeout;
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                Err(RusmitError::cancelled("REST request cancelled during dispatch"))
            }
            _ = tokio::time::sleep(io_timeout) => {
                Err(RusmitError::timeout(format!(
                    "REST request {} {} timed out after {}ms",
                    method,
                    target_url,
                    io_timeout.as_millis()
                )))
            }
            res = req_builder.send() => res.map_err(map_reqwest_error),
        }
    }

    pub async fn send_streaming(
        &self,
        spec: RestRequestSpec,
        cancel: &CancellationToken,
    ) -> RusmitResult<Response> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("REST request cancelled before send"));
        }

        let target_url = self.overrides.rewrite_url(&spec.url, spec.endpoint_kind)?;
        let mut attempt: u32 = 0;
        let mut refreshed_once = false;

        loop {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("REST request cancelled"));
            }

            let (req_builder, used_token) = self
                .build_attempt_request(&spec, &target_url, cancel)
                .await?;
            let response = self
                .dispatch_attempt(&spec.method, &target_url, req_builder, cancel)
                .await?;

            let status = response.status().as_u16();
            self.log_transcript(
                TranscriptDirection::Incoming,
                &format!("HTTP {status} {target_url}"),
            );

            if status == 401 && !refreshed_once && !spec.skip_auth {
                if let Some(tp) = &self.token_provider {
                    let _guard = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => {
                            return Err(RusmitError::cancelled("token refresh lock cancelled"));
                        }
                        g = self.refresh_lock.lock() => g,
                    };
                    tp.refresh_token(used_token.as_deref(), cancel).await?;
                    refreshed_once = true;
                    continue;
                }
            }

            if status == 429 || status == 503 {
                let retry_after_ms = response
                    .headers()
                    .get(RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .and_then(parse_retry_after_ms);
                self.policy
                    .wait_backoff(attempt, retry_after_ms, cancel)
                    .await?;
                attempt += 1;
                continue;
            }

            return Ok(response);
        }
    }

    pub async fn send_bytes(
        &self,
        spec: RestRequestSpec,
        cancel: &CancellationToken,
    ) -> RusmitResult<RestResponseData> {
        let response = self.send_streaming(spec, cancel).await?;
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let io_timeout = self.deadline.io_timeout;

        let body = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return Err(RusmitError::cancelled("REST response body read cancelled"));
            }
            _ = tokio::time::sleep(io_timeout) => {
                return Err(RusmitError::timeout("REST response body read timed out"));
            }
            res = response.bytes() => {
                res.map_err(map_reqwest_error)?
            }
        };

        Ok(RestResponseData {
            status,
            headers,
            body,
        })
    }

    pub async fn download_to_writer(
        &self,
        spec: RestRequestSpec,
        sink: &mut (dyn AsyncWrite + Send + Unpin),
        progress: Option<&ProgressCallback>,
        current_item: &str,
        expected_total: Option<u64>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        let response = self.send_streaming(spec, cancel).await?;
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            let retry_after = response
                .headers()
                .get(RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_retry_after_ms);
            let err_body = response.text().await.unwrap_or_default();
            return Err(Self::map_http_error(status, &err_body, retry_after));
        }

        let content_len = expected_total.or_else(|| response.content_length());
        let mut stream = response.bytes_stream();
        let mut written = 0u64;
        let io_timeout = self.deadline.io_timeout;

        loop {
            let next_chunk = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    return Err(RusmitError::cancelled("REST download stream cancelled"));
                }
                _ = tokio::time::sleep(io_timeout) => {
                    return Err(RusmitError::timeout("REST download stream timed out"));
                }
                item = stream.next() => item,
            };

            let Some(chunk_res) = next_chunk else {
                break;
            };
            let chunk = chunk_res.map_err(map_reqwest_error)?;
            sink.write_all(&chunk).await?;
            written += chunk.len() as u64;
            if let Some(cb) = progress {
                cb(ProgressSnapshot {
                    bytes_transferred: written,
                    total_bytes: content_len,
                    items_completed: 0,
                    total_items: Some(1),
                    bytes_per_second: 0,
                    current_item: Some(current_item.to_string()),
                });
            }
        }
        sink.flush().await?;
        if let Some(cb) = progress {
            cb(ProgressSnapshot {
                bytes_transferred: written,
                total_bytes: content_len.or(Some(written)),
                items_completed: 1,
                total_items: Some(1),
                bytes_per_second: 0,
                current_item: Some(current_item.to_string()),
            });
        }
        Ok(written)
    }

    pub fn map_http_error(status: u16, body: &str, retry_after_ms: Option<u64>) -> RusmitError {
        let snippet: String = body.chars().take(512).collect();
        let code = status.to_string();
        let err = match status {
            401 => RusmitError::auth_failed(format!("HTTP 401 unauthorized: {snippet}")),
            403 => RusmitError::permission_denied(format!("HTTP 403 forbidden: {snippet}")),
            404 | 410 => RusmitError::not_found(format!("HTTP {status} not found: {snippet}")),
            409 | 412 => RusmitError::already_exists(format!("HTTP {status} conflict: {snippet}")),
            429 | 503 => {
                RusmitError::rate_limited(retry_after_ms, format!("HTTP {status}: {snippet}"))
            }
            507 => RusmitError::new(
                ErrorKind::QuotaExceeded,
                format!("HTTP 507 insufficient storage: {snippet}"),
            ),
            500..=599 => RusmitError::network_io(format!("HTTP {status} server error: {snippet}")),
            _ => RusmitError::network_io(format!("HTTP {status}: {snippet}")),
        };
        err.with_protocol_code(code)
    }
}

pub fn map_reqwest_error(err: reqwest::Error) -> RusmitError {
    if err.is_timeout() {
        RusmitError::timeout(format!("HTTP request timed out: {err}"))
    } else if err.is_decode() {
        RusmitError::malformed_response(format!("HTTP response decode error: {err}"))
    } else {
        RusmitError::network_io(format!("HTTP transport error: {err}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingTokenProvider {
        token: Mutex<String>,
        refresh_calls: AtomicUsize,
    }

    #[async_trait]
    impl OAuthTokenProvider for CountingTokenProvider {
        async fn current_access_token(&self, _cancel: &CancellationToken) -> RusmitResult<String> {
            Ok(self.token.lock().await.clone())
        }

        async fn refresh_token(
            &self,
            failed_token: Option<&str>,
            _cancel: &CancellationToken,
        ) -> RusmitResult<String> {
            let mut guard = self.token.lock().await;
            if failed_token.is_some_and(|f| f != guard.as_str()) {
                return Ok(guard.clone());
            }
            self.refresh_calls.fetch_add(1, Ordering::SeqCst);
            *guard = "fresh_tok_2".to_string();
            Ok(guard.clone())
        }
    }

    #[test]
    fn rate_limit_backoff_respects_max_attempts() {
        let policy = RestRateLimitPolicy {
            max_attempts: 3,
            base_delay_ms: 100,
            max_delay_ms: 1000,
        };
        assert_eq!(policy.next_delay(0, None), Some(Duration::from_millis(100)));
        assert_eq!(policy.next_delay(1, None), Some(Duration::from_millis(200)));
        assert_eq!(
            policy.next_delay(2, Some(750)),
            Some(Duration::from_millis(750))
        );
        assert_eq!(
            policy.next_delay(2, Some(5000)),
            Some(Duration::from_millis(1000))
        );
        assert_eq!(policy.next_delay(3, None), None);
    }

    #[test]
    fn overrides_and_oauth_tokens_matrix() {
        let empty = RestEndpointOverrides::new();
        assert!(empty.is_empty());
        assert_eq!(empty.base_for(RestEndpointKind::Api), None);
        assert_eq!(
            empty
                .rewrite_url("https://api.example.com/v1", RestEndpointKind::Api)
                .unwrap(),
            "https://api.example.com/v1"
        );

        let ov = RestEndpointOverrides::new()
            .with_api_base_url("http://127.0.0.1:41234/prefix")
            .with_upload_base_url("http://127.0.0.1:41235")
            .with_auth_base_url("http://127.0.0.1:41236")
            .with_token_base_url("http://127.0.0.1:41237");
        assert!(!ov.is_empty());
        assert_eq!(
            ov.base_for(RestEndpointKind::Token),
            Some("http://127.0.0.1:41237")
        );

        let fallback_ov = RestEndpointOverrides::new()
            .with_api_base_url("http://127.0.0.1:41234/prefix")
            .with_auth_base_url("http://127.0.0.1:41236");
        assert_eq!(
            fallback_ov.base_for(RestEndpointKind::Upload),
            Some("http://127.0.0.1:41234/prefix")
        );
        assert_eq!(
            fallback_ov.base_for(RestEndpointKind::Token),
            Some("http://127.0.0.1:41236")
        );
        assert_eq!(
            fallback_ov
                .rewrite_url("https://upload.box.com/files?x=1", RestEndpointKind::Upload)
                .unwrap(),
            "http://127.0.0.1:41234/prefix/files?x=1"
        );
        assert_eq!(
            fallback_ov
                .rewrite_url("/oauth/token", RestEndpointKind::Token)
                .unwrap(),
            "http://127.0.0.1:41236/oauth/token"
        );
        assert_eq!(
            fallback_ov
                .rewrite_url("http://127.0.0.1:41236/same", RestEndpointKind::Auth)
                .unwrap(),
            "http://127.0.0.1:41236/same"
        );

        let now = Utc::now();
        let tok_a = ["unit", "oauth", "bearer"].join("-");
        let tok_r = ["unit", "oauth", "refresh"].join("-");
        let mut tokens = OAuthTokenSet {
            access_token: tok_a.clone(),
            refresh_token: Some(tok_r.clone()),
            expires_at: None,
            token_type: Some("Bearer".to_string()),
            scope: Some("read".to_string()),
            client_id: None,
        };
        assert!(!tokens.is_expired(30));
        tokens.expires_at = Some(now + chrono::Duration::seconds(120));
        assert!(!tokens.is_expired(30));
        assert!(tokens.is_expired(180));
        tokens.expires_at = Some(now - chrono::Duration::seconds(5));
        assert!(tokens.is_expired(0));
        let dbg = format!("{tokens:?}");
        assert!(!dbg.contains(&tok_a) && !dbg.contains(&tok_r));
    }

    #[test]
    fn request_specs_retry_after_and_http_status_matrix() {
        let spec = RestRequestSpec::new(Method::POST, "/items", RestEndpointKind::Api)
            .header("X-Test", "1")
            .json_body(&serde_json::json!({"k": "v"}))
            .unwrap()
            .skip_auth(true);
        assert!(spec.skip_auth);
        assert!(spec.body.is_some());
        let raw_spec =
            RestRequestSpec::new(Method::PUT, "/raw", RestEndpointKind::Upload).bytes_body("abc");
        assert_eq!(raw_spec.body.unwrap().as_ref(), b"abc");

        let fixed_now = DateTime::parse_from_rfc2822("Sat, 05 Dec 2026 12:00:00 +0000")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(parse_retry_after_ms("4"), Some(4000));
        assert_eq!(parse_retry_after_ms("   "), None);
        assert_eq!(parse_retry_after_ms("not-a-date"), None);
        assert_eq!(
            parse_retry_after_ms_at("Sat, 05 Dec 2026 12:00:06 GMT", fixed_now),
            Some(6000)
        );
        assert_eq!(
            parse_retry_after_ms_at("Saturday, 05-Dec-26 12:00:03 GMT", fixed_now),
            Some(3000)
        );

        let status_matrix = [
            (401, ErrorKind::AuthenticationFailed),
            (403, ErrorKind::PermissionDenied),
            (404, ErrorKind::NotFound),
            (410, ErrorKind::NotFound),
            (409, ErrorKind::AlreadyExists),
            (412, ErrorKind::AlreadyExists),
            (
                429,
                ErrorKind::RateLimited {
                    retry_after_ms: Some(90),
                },
            ),
            (
                503,
                ErrorKind::RateLimited {
                    retry_after_ms: Some(90),
                },
            ),
            (507, ErrorKind::QuotaExceeded),
            (500, ErrorKind::NetworkIo),
            (418, ErrorKind::NetworkIo),
        ];
        for (code, expected) in status_matrix {
            assert_eq!(
                AbstractRestClient::map_http_error(code, "err", Some(90)).kind,
                expected
            );
        }
    }

    async fn spawn_raw_http_mock() -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut hit = 0usize;
            while let Ok((mut sock, _)) = listener.accept().await {
                hit += 1;
                let mut buf = [0u8; 2048];
                let n = tokio::io::AsyncReadExt::read(&mut sock, &mut buf)
                    .await
                    .unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let resp = if req_str.starts_with("GET /slow ") {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_string()
                } else if req_str.starts_with("GET /err404 ") {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 7\r\n\r\nmissing".to_string()
                } else if req_str.starts_with("POST /skip ") {
                    let has_auth = req_str.to_ascii_lowercase().contains("authorization:");
                    let body = if has_auth { "leaked" } else { "clean" };
                    format!(
                        "HTTP/1.1 200 OK\r\nX-Custom: ok\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else if hit == 1 {
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: 4\r\n\r\nauth".to_string()
                } else if hit == 2 {
                    "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 4\r\n\r\nwait".to_string()
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n{\"done\":true}".to_string()
                };
                let _ = tokio::io::AsyncWriteExt::write_all(&mut sock, resp.as_bytes()).await;
            }
        });
        (format!("http://{addr}"), handle)
    }

    #[tokio::test]
    async fn rest_client_mock_refresh_retry_and_redaction() {
        let (base_url, mock_task) = spawn_raw_http_mock().await;
        let tp = Arc::new(CountingTokenProvider {
            token: Mutex::new("stale_tok_1".to_string()),
            refresh_calls: AtomicUsize::new(0),
        });
        let sink = TranscriptSink::new("rest-ut", 64);
        let policy = RestRateLimitPolicy {
            max_attempts: 3,
            base_delay_ms: 2,
            max_delay_ms: 10,
        };
        let client = AbstractRestClient::with_options(
            policy.clone(),
            DeadlinePolicy::default(),
            &TlsTrustPolicy::InsecureTestbedOnly,
            true,
        )
        .unwrap()
        .with_overrides(RestEndpointOverrides::new().with_api_base_url(&base_url))
        .with_transcript(Some(sink.clone()))
        .with_token_provider(tp.clone());

        assert_eq!(client.policy(), &policy);
        assert_eq!(
            client.overrides().api_base_url.as_deref(),
            Some(base_url.as_str())
        );
        assert!(client.transcript().is_some());
        assert_eq!(
            client
                .rewrite_url("https://remote.test/run", RestEndpointKind::Api)
                .unwrap(),
            format!("{base_url}/run")
        );

        let cancel = CancellationToken::new();
        let mut writer = Vec::new();
        let snaps = Arc::new(std::sync::Mutex::new(0usize));
        let snaps_c = Arc::clone(&snaps);
        let cb: ProgressCallback = Arc::new(move |_| *snaps_c.lock().unwrap() += 1);
        let written = client
            .download_to_writer(
                RestRequestSpec::new(
                    Method::GET,
                    "https://remote.test/run",
                    RestEndpointKind::Api,
                ),
                &mut writer,
                Some(&cb),
                "run.json",
                None,
                &cancel,
            )
            .await
            .expect("recovers from 401 + 429 and streams to writer");
        assert_eq!(written, 13);
        assert_eq!(writer, b"{\"done\":true}");
        assert!(*snaps.lock().unwrap() >= 1);
        assert_eq!(tp.refresh_calls.load(Ordering::SeqCst), 1);

        let resp = client
            .send_bytes(
                RestRequestSpec::new(
                    Method::GET,
                    "https://remote.test/run",
                    RestEndpointKind::Api,
                ),
                &cancel,
            )
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        let parsed: serde_json::Value = resp.json().unwrap();
        assert_eq!(parsed["done"], true);

        for entry in sink.snapshot() {
            assert!(!entry.text.contains("stale_tok_1") && !entry.text.contains("fresh_tok_2"));
        }
        mock_task.abort();
    }

    #[tokio::test]
    async fn rest_client_skip_auth_download_and_deadline_timeout() {
        let (base_url, mock_task) = spawn_raw_http_mock().await;
        let cancel = CancellationToken::new();
        let client = AbstractRestClient::new(
            RestRateLimitPolicy::default(),
            &TlsTrustPolicy::InsecureTestbedOnly,
        )
        .unwrap()
        .with_bearer_token("static_secret_777")
        .with_overrides(RestEndpointOverrides::new().with_api_base_url(&base_url));
        assert!(!format!("{client:?}").contains("static_secret_777"));

        let skip_resp = client
            .send_bytes(
                RestRequestSpec::new(Method::POST, "/skip", RestEndpointKind::Api)
                    .bytes_body("payload")
                    .skip_auth(true),
                &cancel,
            )
            .await
            .unwrap();
        assert_eq!(skip_resp.header("X-Custom"), Some("ok"));
        assert_eq!(skip_resp.text_lossy(), "clean");
        assert!(skip_resp.json::<serde_json::Value>().is_err());

        // Trigger initial 401 + 429 hits in mock before /ok download if needed, or hit /err404 directly
        let err_dl = client
            .download_to_writer(
                RestRequestSpec::new(Method::GET, "/err404", RestEndpointKind::Api),
                &mut Vec::new(),
                None,
                "missing",
                None,
                &cancel,
            )
            .await
            .unwrap_err();
        assert_eq!(err_dl.kind, ErrorKind::NotFound);

        let fast_timeout = client.with_deadline_policy(DeadlinePolicy::new(
            Duration::from_millis(500),
            Duration::from_millis(30),
        ));
        let to_err = fast_timeout
            .send_streaming(
                RestRequestSpec::new(Method::GET, "/slow", RestEndpointKind::Api),
                &cancel,
            )
            .await
            .unwrap_err();
        assert_eq!(to_err.kind, ErrorKind::Timeout);
        mock_task.abort();
    }
}
