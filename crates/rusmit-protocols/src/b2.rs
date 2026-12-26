use crate::connection::{
    ConnectionCredentials, ConnectionOptions, ProgressCallback, RemoteConnection,
    StreamingRemoteConnection, TransferRequest, escape_public_url_path,
};
use crate::protocol::ProtocolKind;
use crate::rest::RestRateLimitPolicy;
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use chrono::{DateTime, TimeZone, Utc};
use reqwest::{Client, StatusCode};
use rusmit_core::{
    CancellationToken, DeadlinePolicy, ErrorKind, MimeTypeRegistry, ProgressSnapshot, RusmitError,
    RusmitResult, TlsTrustPolicy, TranscriptDirection, TranscriptSink, build_rustls_client_config,
};
use rusmit_vfs::{FilePermissions, NodeKind, VfsNode, VfsPath};
use serde::{Deserialize, Serialize};
use sha1::{Digest as Sha1Digest, Sha1};
use std::collections::HashMap;
use std::path::Path;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex, RwLock};

pub const DEFAULT_B2_AUTH_URL: &str = "https://api.backblazeb2.com";
pub const DEFAULT_B2_HOST: &str = "api.backblazeb2.com";
pub const DEFAULT_B2_PART_SIZE: u64 = 100 * 1024 * 1024;
pub const MIN_B2_PART_SIZE: u64 = 5 * 1024 * 1024;

const B2_API_PREFIX_V4: &str = "/b2api/v4";
const B2_API_PREFIX_V2: &str = "/b2api/v2";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct B2PartRange {
    pub part_number: u32,
    pub offset: u64,
    pub length: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct B2AllowedBucket {
    id: String,
    name: Option<String>,
}

#[derive(Debug, Clone)]
struct B2NormalizedAuth {
    api_prefix: &'static str,
    account_id: String,
    authorization_token: String,
    api_url: String,
    download_url: String,
    recommended_part_size: u64,
    absolute_min_part_size: u64,
    allowed_buckets: Vec<B2AllowedBucket>,
    allowed_name_prefix: Option<String>,
    capabilities: Vec<String>,
}

#[derive(Debug, Clone)]
struct B2Session {
    client: Client,
    auth_base_url: String,
    api_prefix: &'static str,
    key_id: String,
    app_key: String,
    account_id: String,
    authorization_token: String,
    api_url: String,
    download_url: String,
    recommended_part_size: u64,
    absolute_min_part_size: u64,
    allowed_buckets: Vec<B2AllowedBucket>,
    allowed_name_prefix: Option<String>,
    capabilities: Vec<String>,
    pwd: VfsPath,
}

#[derive(Debug)]
pub struct B2Connection {
    options: ConnectionOptions,
    rate_limit: RestRateLimitPolicy,
    part_size_override: Option<u64>,
    transcript: Option<TranscriptSink>,
    session: RwLock<Option<B2Session>>,
    bucket_id_cache: RwLock<HashMap<String, String>>,
    reauth_lock: Mutex<()>,
}

impl Default for B2Connection {
    fn default() -> Self {
        Self::new()
    }
}

impl B2Connection {
    pub fn new() -> Self {
        Self {
            options: ConnectionOptions::default(),
            rate_limit: RestRateLimitPolicy::default(),
            part_size_override: None,
            transcript: None,
            session: RwLock::new(None),
            bucket_id_cache: RwLock::new(HashMap::new()),
            reauth_lock: Mutex::new(()),
        }
    }

    pub fn with_options(mut self, options: ConnectionOptions) -> Self {
        self.options = options;
        self
    }

    pub fn with_rate_limit(mut self, policy: RestRateLimitPolicy) -> Self {
        self.rate_limit = policy;
        self
    }

    pub fn with_part_size(mut self, part_size: u64) -> RusmitResult<Self> {
        if part_size == 0 {
            return Err(RusmitError::configuration_invalid(
                "B2 part size must be > 0",
            ));
        }
        self.part_size_override = Some(part_size);
        Ok(self)
    }

    pub fn with_transcript(mut self, transcript: TranscriptSink) -> Self {
        self.transcript = Some(transcript);
        self
    }

    pub fn compute_part_ranges(total_bytes: u64, part_size: u64) -> RusmitResult<Vec<B2PartRange>> {
        if part_size == 0 {
            return Err(RusmitError::configuration_invalid(
                "B2 part size must be > 0",
            ));
        }
        if total_bytes == 0 {
            return Ok(Vec::new());
        }
        let mut ranges = Vec::new();
        let mut offset = 0u64;
        let mut part_number = 1u32;
        while offset < total_bytes {
            let remaining = total_bytes - offset;
            let len = remaining.min(part_size);
            ranges.push(B2PartRange {
                part_number,
                offset,
                length: len,
            });
            offset += len;
            part_number += 1;
        }
        Ok(ranges)
    }

    fn log_transcript(&self, dir: TranscriptDirection, line: &str) {
        if let Some(sink) = &self.transcript {
            sink.append(dir, line);
        }
    }

    async fn require_session(&self) -> RusmitResult<B2Session> {
        self.session
            .read()
            .await
            .clone()
            .ok_or_else(|| RusmitError::configuration_invalid("B2 connection is not connected"))
    }

    fn effective_part_size(&self, sess: &B2Session) -> u64 {
        if let Some(override_size) = self.part_size_override {
            return override_size;
        }
        sess.recommended_part_size.max(sess.absolute_min_part_size)
    }

    async fn authorize_at_prefix(
        &self,
        client: &Client,
        auth_base_url: &str,
        api_prefix: &'static str,
        auth_hdr: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<Option<B2NormalizedAuth>> {
        let url = format!(
            "{}{api_prefix}/b2_authorize_account",
            auth_base_url.trim_end_matches('/')
        );
        let mut attempt = 0u32;
        loop {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("B2 authorize cancelled"));
            }
            self.log_transcript(TranscriptDirection::Outgoing, &format!("GET {url}"));
            self.log_transcript(
                TranscriptDirection::Outgoing,
                &format!("Authorization: {auth_hdr}"),
            );
            let req = client.get(&url).header("Authorization", auth_hdr);
            let resp = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(RusmitError::cancelled("B2 authorize cancelled")),
                r = req.send() => r.map_err(|e| map_reqwest_error("b2_authorize_account", e))?,
            };
            let status = resp.status();
            let retry_after = parse_retry_after_ms(resp.headers());
            let body = resp
                .bytes()
                .await
                .map_err(|e| map_reqwest_error("b2_authorize_account body", e))?;
            if status == StatusCode::NOT_FOUND && api_prefix == B2_API_PREFIX_V4 {
                return Ok(None);
            }
            if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::SERVICE_UNAVAILABLE
            {
                self.rate_limit
                    .wait_backoff(attempt, retry_after, cancel)
                    .await?;
                attempt += 1;
                continue;
            }
            if !status.is_success() {
                return Err(map_b2_error(status, &body));
            }
            let parsed: B2AuthorizeResponse = serde_json::from_slice(&body).map_err(|e| {
                RusmitError::malformed_response(format!("invalid B2 authorize JSON: {e}"))
            })?;
            return Ok(Some(parsed.normalize(api_prefix)?));
        }
    }

    async fn authorize_with(
        &self,
        client: &Client,
        auth_base_url: &str,
        key_id: &str,
        app_key: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<B2NormalizedAuth> {
        let basic = BASE64.encode(format!("{key_id}:{app_key}"));
        let auth_hdr = format!("Basic {basic}");
        if let Some(auth) = self
            .authorize_at_prefix(client, auth_base_url, B2_API_PREFIX_V4, &auth_hdr, cancel)
            .await?
        {
            return Ok(auth);
        }
        self.authorize_at_prefix(client, auth_base_url, B2_API_PREFIX_V2, &auth_hdr, cancel)
            .await?
            .ok_or_else(|| RusmitError::not_found("B2 authorize endpoint not found"))
    }

    async fn refresh_session_token(&self, cancel: &CancellationToken) -> RusmitResult<B2Session> {
        let _guard = self.reauth_lock.lock().await;
        let current = self.require_session().await?;
        let auth = self
            .authorize_with(
                &current.client,
                &current.auth_base_url,
                &current.key_id,
                &current.app_key,
                cancel,
            )
            .await?;

        let mut write_guard = self.session.write().await;
        let sess = write_guard.as_mut().ok_or_else(|| {
            RusmitError::configuration_invalid("B2 connection disconnected during reauth")
        })?;
        sess.api_prefix = auth.api_prefix;
        sess.account_id = auth.account_id;
        sess.authorization_token = auth.authorization_token;
        sess.api_url = auth.api_url;
        sess.download_url = auth.download_url;
        sess.recommended_part_size = auth.recommended_part_size;
        sess.absolute_min_part_size = auth.absolute_min_part_size;
        sess.allowed_buckets = auth.allowed_buckets;
        sess.allowed_name_prefix = auth.allowed_name_prefix;
        sess.capabilities = auth.capabilities;
        Ok(sess.clone())
    }

    async fn post_api_json<Req: Serialize, Resp: for<'de> Deserialize<'de>>(
        &self,
        endpoint: &str,
        payload: &Req,
        cancel: &CancellationToken,
    ) -> RusmitResult<Resp> {
        let mut sess = self.require_session().await?;
        let mut attempt = 0u32;
        let mut did_reauth = false;

        loop {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled(format!("B2 {endpoint} cancelled")));
            }
            let url = format!(
                "{}{}/{endpoint}",
                sess.api_url.trim_end_matches('/'),
                sess.api_prefix
            );
            self.log_transcript(TranscriptDirection::Outgoing, &format!("POST {url}"));
            self.log_transcript(
                TranscriptDirection::Outgoing,
                &format!("Authorization: {}", sess.authorization_token),
            );

            let req = sess
                .client
                .post(&url)
                .header("Authorization", &sess.authorization_token)
                .json(payload);
            let resp = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(RusmitError::cancelled(format!("B2 {endpoint} cancelled"))),
                r = req.send() => r.map_err(|e| map_reqwest_error(endpoint, e))?,
            };
            let status = resp.status();
            let retry_after = parse_retry_after_ms(resp.headers());
            let body = resp
                .bytes()
                .await
                .map_err(|e| map_reqwest_error(endpoint, e))?;

            if status == StatusCode::UNAUTHORIZED && !did_reauth {
                did_reauth = true;
                sess = self.refresh_session_token(cancel).await?;
                continue;
            }
            if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::SERVICE_UNAVAILABLE
            {
                self.rate_limit
                    .wait_backoff(attempt, retry_after, cancel)
                    .await?;
                attempt += 1;
                continue;
            }
            if !status.is_success() {
                return Err(map_b2_error(status, &body));
            }

            return serde_json::from_slice::<Resp>(&body).map_err(|e| {
                RusmitError::malformed_response(format!("invalid B2 {endpoint} JSON: {e}"))
            });
        }
    }

    async fn send_upload_once(
        &self,
        upload_url: &str,
        upload_token: &str,
        headers: &[(&str, &str)],
        body: Bytes,
        cancel: &CancellationToken,
    ) -> RusmitResult<(StatusCode, Option<u64>, Bytes)> {
        let sess = self.require_session().await?;
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("B2 upload cancelled"));
        }
        self.log_transcript(TranscriptDirection::Outgoing, &format!("POST {upload_url}"));
        let mut req = sess
            .client
            .post(upload_url)
            .header("Authorization", upload_token);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        req = req.body(body);
        let resp = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(RusmitError::cancelled("B2 upload cancelled")),
            r = req.send() => r.map_err(|e| map_reqwest_error("b2 upload", e))?,
        };
        let status = resp.status();
        let retry_after = parse_retry_after_ms(resp.headers());
        let resp_bytes = resp
            .bytes()
            .await
            .map_err(|e| map_reqwest_error("b2 upload body", e))?;
        Ok((status, retry_after, resp_bytes))
    }

    async fn cache_bucket_id(&self, bucket_name: &str, bucket_id: &str) {
        self.bucket_id_cache
            .write()
            .await
            .insert(bucket_name.to_string(), bucket_id.to_string());
    }

    async fn list_buckets_raw(
        &self,
        sess: &B2Session,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<B2Bucket>> {
        if !sess.allowed_buckets.is_empty() {
            let mut resolved = Vec::with_capacity(sess.allowed_buckets.len());
            let mut missing_ids = Vec::new();
            for ab in &sess.allowed_buckets {
                if let Some(name) = ab.name.as_deref().filter(|n| !n.is_empty()) {
                    self.cache_bucket_id(name, &ab.id).await;
                    resolved.push(B2Bucket {
                        bucket_id: ab.id.clone(),
                        bucket_name: name.to_string(),
                    });
                } else {
                    missing_ids.push(ab.id.clone());
                }
            }
            if missing_ids.is_empty() {
                return Ok(resolved);
            }
            let can_list = sess.capabilities.is_empty()
                || sess.capabilities.iter().any(|c| c == "listBuckets");
            if can_list {
                for bid in missing_ids {
                    let req = B2ListBucketsRequest {
                        account_id: sess.account_id.clone(),
                        bucket_id: Some(bid),
                        bucket_name: None,
                    };
                    if let Ok(resp) = self
                        .post_api_json::<_, B2ListBucketsResponse>("b2_list_buckets", &req, cancel)
                        .await
                    {
                        for b in resp.buckets {
                            self.cache_bucket_id(&b.bucket_name, &b.bucket_id).await;
                            resolved.push(b);
                        }
                    }
                }
            }
            return Ok(resolved);
        }

        let req = B2ListBucketsRequest {
            account_id: sess.account_id.clone(),
            bucket_id: None,
            bucket_name: None,
        };
        let resp: B2ListBucketsResponse =
            self.post_api_json("b2_list_buckets", &req, cancel).await?;
        for b in &resp.buckets {
            self.cache_bucket_id(&b.bucket_name, &b.bucket_id).await;
        }
        Ok(resp.buckets)
    }

    async fn resolve_bucket_id(
        &self,
        sess: &B2Session,
        bucket_name: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<String> {
        if let Some(cached) = self.bucket_id_cache.read().await.get(bucket_name).cloned() {
            return Ok(cached);
        }
        if let Some(ab) = sess
            .allowed_buckets
            .iter()
            .find(|b| b.name.as_deref() == Some(bucket_name))
        {
            self.cache_bucket_id(bucket_name, &ab.id).await;
            return Ok(ab.id.clone());
        }

        let req = B2ListBucketsRequest {
            account_id: sess.account_id.clone(),
            bucket_id: None,
            bucket_name: Some(bucket_name.to_string()),
        };
        match self
            .post_api_json::<_, B2ListBucketsResponse>("b2_list_buckets", &req, cancel)
            .await
        {
            Ok(resp) => {
                for b in &resp.buckets {
                    self.cache_bucket_id(&b.bucket_name, &b.bucket_id).await;
                }
                if let Some(found) = resp
                    .buckets
                    .into_iter()
                    .find(|b| b.bucket_name == bucket_name)
                {
                    return Ok(found.bucket_id);
                }
            }
            Err(err)
                if matches!(
                    err.kind,
                    ErrorKind::AuthenticationFailed | ErrorKind::PermissionDenied
                ) =>
            {
                if sess.allowed_buckets.len() == 1 && sess.allowed_buckets[0].name.is_none() {
                    let id = sess.allowed_buckets[0].id.clone();
                    self.cache_bucket_id(bucket_name, &id).await;
                    return Ok(id);
                }
                return Err(err);
            }
            Err(err) => return Err(err),
        }

        Err(RusmitError::not_found(format!(
            "B2 bucket '{bucket_name}' not found"
        )))
    }

    async fn post_upload_with_fresh_url<Req: Serialize>(
        &self,
        url_endpoint: &str,
        url_req: &Req,
        headers: &[(&str, &str)],
        payload: Bytes,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let mut attempt = 0u32;
        loop {
            let url_resp: B2GetUploadUrlResponse =
                self.post_api_json(url_endpoint, url_req, cancel).await?;
            let (status, retry_after, resp_bytes) = self
                .send_upload_once(
                    &url_resp.upload_url,
                    &url_resp.authorization_token,
                    headers,
                    payload.clone(),
                    cancel,
                )
                .await?;
            if status.is_success() {
                return Ok(());
            }
            if should_refresh_upload_url(status) && attempt < self.rate_limit.max_attempts {
                if status != StatusCode::UNAUTHORIZED {
                    self.rate_limit
                        .wait_backoff(attempt, retry_after, cancel)
                        .await?;
                }
                attempt += 1;
                continue;
            }
            return Err(map_b2_error(status, &resp_bytes));
        }
    }

    async fn upload_small_file(
        &self,
        bucket_id: &str,
        key: &str,
        bytes: Bytes,
        content_type: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        let len = bytes.len() as u64;
        let sha1_hex = hex::encode(Sha1::digest(&bytes));
        let encoded_name = percent_encode_path(key);
        let headers = [
            ("X-Bz-File-Name", encoded_name.as_str()),
            ("Content-Type", content_type),
            ("X-Bz-Content-Sha1", sha1_hex.as_str()),
        ];
        self.post_upload_with_fresh_url(
            "b2_get_upload_url",
            &B2BucketIdRequest {
                bucket_id: bucket_id.to_string(),
            },
            &headers,
            bytes,
            cancel,
        )
        .await?;
        Ok(len)
    }

    async fn finish_large_file_or_cancel(
        &self,
        file_id: &str,
        part_sha1_array: Vec<String>,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if let Err(err) = self
            .post_api_json::<_, serde_json::Value>(
                "b2_finish_large_file",
                &B2FinishLargeFileRequest {
                    file_id: file_id.to_string(),
                    part_sha1_array,
                },
                cancel,
            )
            .await
        {
            self.cancel_large_file_best_effort(file_id).await;
            return Err(err);
        }
        Ok(())
    }

    async fn cancel_large_file_best_effort(&self, file_id: &str) {
        let fresh_cancel = CancellationToken::new();
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            self.post_api_json::<_, serde_json::Value>(
                "b2_cancel_large_file",
                &B2FileIdRequest {
                    file_id: file_id.to_string(),
                },
                &fresh_cancel,
            ),
        )
        .await;
    }

    async fn upload_large_file_from_slice(
        &self,
        bucket_id: &str,
        key: &str,
        bytes: &[u8],
        part_size: u64,
        content_type: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        let ranges = Self::compute_part_ranges(bytes.len() as u64, part_size)?;
        let started: B2StartLargeFileResponse = self
            .post_api_json(
                "b2_start_large_file",
                &B2StartLargeFileRequest {
                    bucket_id: bucket_id.to_string(),
                    file_name: key.to_string(),
                    content_type: content_type.to_string(),
                },
                cancel,
            )
            .await?;

        let mut part_sha1s = Vec::with_capacity(ranges.len());
        for range in ranges {
            if cancel.is_cancelled() {
                self.cancel_large_file_best_effort(&started.file_id).await;
                return Err(RusmitError::cancelled("B2 large file upload cancelled"));
            }
            let start = range.offset as usize;
            let end = (range.offset + range.length) as usize;
            let chunk = Bytes::copy_from_slice(&bytes[start..end]);
            match self
                .upload_single_b2_large_part(&started.file_id, range.part_number, chunk, cancel)
                .await
            {
                Ok(sha1_hex) => part_sha1s.push(sha1_hex),
                Err(err) => {
                    self.cancel_large_file_best_effort(&started.file_id).await;
                    return Err(err);
                }
            }
        }

        self.finish_large_file_or_cancel(&started.file_id, part_sha1s, cancel)
            .await?;

        Ok(bytes.len() as u64)
    }

    async fn find_file_in_bucket(
        &self,
        bucket_id: &str,
        key: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<Option<B2FileInfo>> {
        let resp: B2ListFilesResponse = self
            .post_api_json(
                "b2_list_file_names",
                &B2ListFileNamesRequest {
                    bucket_id: bucket_id.to_string(),
                    start_file_name: Some(key.to_string()),
                    max_file_count: Some(10),
                    prefix: Some(key.to_string()),
                    delimiter: None,
                },
                cancel,
            )
            .await?;
        Ok(resp
            .files
            .into_iter()
            .find(|f| f.file_name == key && f.action.as_deref() != Some("folder")))
    }
    async fn delete_matching_versions(
        &self,
        bucket_id: &str,
        key: &str,
        files: Vec<B2FileInfo>,
        cancel: &CancellationToken,
    ) -> RusmitResult<bool> {
        let _ = bucket_id;
        let prefix_slash = format!("{}/", key.trim_matches('/'));
        let mut deleted_any = false;
        for f in files {
            let matches_key = f.file_name == key || f.file_name.starts_with(&prefix_slash);
            let Some(fid) = f.file_id.filter(|_| matches_key) else {
                continue;
            };
            let _: serde_json::Value = self
                .post_api_json(
                    "b2_delete_file_version",
                    &B2DeleteFileVersionRequest {
                        file_name: f.file_name,
                        file_id: fid,
                    },
                    cancel,
                )
                .await?;
            deleted_any = true;
        }
        Ok(deleted_any)
    }

    async fn open_b2_download_response(
        &self,
        mut sess: B2Session,
        bucket: &str,
        encoded_key: &str,
        byte_offset: u64,
        cancel: &CancellationToken,
    ) -> RusmitResult<reqwest::Response> {
        let mut attempt = 0u32;
        let mut did_reauth = false;
        loop {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("B2 download_stream cancelled"));
            }
            let url = format!(
                "{}/file/{}/{}",
                sess.download_url.trim_end_matches('/'),
                bucket,
                encoded_key
            );
            self.log_transcript(TranscriptDirection::Outgoing, &format!("GET {url}"));
            let mut http_req = sess
                .client
                .get(&url)
                .header("Authorization", &sess.authorization_token);
            if byte_offset > 0 {
                http_req = http_req.header("Range", format!("bytes={byte_offset}-"));
            }
            let r = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(RusmitError::cancelled("B2 download cancelled")),
                res = http_req.send() => res.map_err(|e| map_reqwest_error("b2 download", e))?,
            };
            let status = r.status();
            let retry_after = parse_retry_after_ms(r.headers());
            if status == StatusCode::UNAUTHORIZED && !did_reauth {
                did_reauth = true;
                sess = self.refresh_session_token(cancel).await?;
                continue;
            }
            if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::SERVICE_UNAVAILABLE
            {
                self.rate_limit
                    .wait_backoff(attempt, retry_after, cancel)
                    .await?;
                attempt += 1;
                continue;
            }
            if !status.is_success() {
                let err_body = r
                    .bytes()
                    .await
                    .map_err(|e| map_reqwest_error("b2 download error body", e))?;
                return Err(map_b2_error(status, &err_body));
            }
            return Ok(r);
        }
    }

    async fn upload_single_b2_large_part(
        &self,
        file_id: &str,
        part_number: u32,
        chunk: Bytes,
        cancel: &CancellationToken,
    ) -> RusmitResult<String> {
        let sha1_hex = hex::encode(Sha1::digest(&chunk));
        let part_num_str = part_number.to_string();
        let headers = [
            ("X-Bz-Part-Number", part_num_str.as_str()),
            ("X-Bz-Content-Sha1", sha1_hex.as_str()),
        ];
        self.post_upload_with_fresh_url(
            "b2_get_upload_part_url",
            &B2FileIdRequest {
                file_id: file_id.to_string(),
            },
            &headers,
            chunk,
            cancel,
        )
        .await?;
        Ok(sha1_hex)
    }

    async fn stream_b2_large_parts(
        &self,
        target: (&str, &str, &str, usize),
        initial: (Vec<u8>, Vec<u8>),
        req: &TransferRequest,
        source: &mut (dyn AsyncRead + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        let (bucket_id, key, content_type, part_cap) = target;
        let started: B2StartLargeFileResponse = self
            .post_api_json(
                "b2_start_large_file",
                &B2StartLargeFileRequest {
                    bucket_id: bucket_id.to_string(),
                    file_name: key.to_string(),
                    content_type: content_type.to_string(),
                },
                cancel,
            )
            .await?;

        let mut part_sha1s = Vec::new();
        let mut total_uploaded = 0u64;
        let mut part_number = 1u32;
        let mut current = initial.0;
        let mut next_opt = Some(initial.1);

        loop {
            if cancel.is_cancelled() {
                self.cancel_large_file_best_effort(&started.file_id).await;
                return Err(RusmitError::cancelled("B2 upload_stream cancelled"));
            }
            let chunk = Bytes::from(current);
            let chunk_len = chunk.len() as u64;
            let sha1_hex = match self
                .upload_single_b2_large_part(&started.file_id, part_number, chunk, cancel)
                .await
            {
                Ok(h) => h,
                Err(err) => {
                    self.cancel_large_file_best_effort(&started.file_id).await;
                    return Err(err);
                }
            };

            part_sha1s.push(sha1_hex);
            total_uploaded += chunk_len;
            if let Some(cb) = progress {
                cb(ProgressSnapshot {
                    bytes_transferred: total_uploaded,
                    total_bytes: req.total_size,
                    items_completed: 0,
                    total_items: Some(1),
                    bytes_per_second: 0,
                    current_item: Some(req.remote_path.as_str().to_string()),
                });
            }

            part_number += 1;
            if let Some(n) = next_opt.take() {
                current = n;
            } else {
                match read_chunk_or_eof(source, part_cap, cancel).await {
                    Ok(buf) if buf.is_empty() => break,
                    Ok(buf) => current = buf,
                    Err(err) => {
                        self.cancel_large_file_best_effort(&started.file_id).await;
                        return Err(err);
                    }
                }
            }
        }

        self.finish_large_file_or_cancel(&started.file_id, part_sha1s, cancel)
            .await?;
        Ok(total_uploaded)
    }
}
#[async_trait]
impl RemoteConnection for B2Connection {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::B2
    }

    fn transcript(&self) -> Option<&TranscriptSink> {
        self.transcript.as_ref()
    }

    fn as_streaming(&self) -> Option<&dyn StreamingRemoteConnection> {
        Some(self)
    }

    async fn connect(
        &mut self,
        creds: &ConnectionCredentials,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("B2 connect cancelled"));
        }
        let key_id = creds.username.trim().to_string();
        let app_key = creds.password_or_token.clone().unwrap_or_default();
        if key_id.is_empty() || app_key.is_empty() {
            return Err(RusmitError::auth_failed(
                "B2 requires keyId (username) and applicationKey (password_or_token)",
            ));
        }

        let trust_policy = if self.options.insecure_testbed {
            TlsTrustPolicy::InsecureTestbedOnly
        } else if let Some(ref fp) = self.options.pinned_fingerprint {
            TlsTrustPolicy::allow_fingerprint(fp)
        } else {
            creds.trust_policy.clone()
        };

        let auth_base_url = resolve_b2_auth_url(creds)?;
        let client = build_http_client(&trust_policy, &self.options.deadline_policy)?;
        let auth = self
            .authorize_with(&client, &auth_base_url, &key_id, &app_key, cancel)
            .await?;

        let mut initial_cache = HashMap::new();
        for ab in &auth.allowed_buckets {
            if let Some(name) = ab.name.as_deref().filter(|n| !n.is_empty()) {
                initial_cache.insert(name.to_string(), ab.id.clone());
            }
        }
        *self.bucket_id_cache.write().await = initial_cache;

        let pwd = resolve_initial_b2_pwd(
            creds.initial_path.as_ref(),
            &auth.allowed_buckets,
            auth.allowed_name_prefix.as_deref(),
        );

        let sess = B2Session {
            client,
            auth_base_url,
            api_prefix: auth.api_prefix,
            key_id,
            app_key,
            account_id: auth.account_id,
            authorization_token: auth.authorization_token,
            api_url: auth.api_url,
            download_url: auth.download_url,
            recommended_part_size: auth.recommended_part_size,
            absolute_min_part_size: auth.absolute_min_part_size,
            allowed_buckets: auth.allowed_buckets,
            allowed_name_prefix: auth.allowed_name_prefix,
            capabilities: auth.capabilities,
            pwd,
        };
        *self.session.write().await = Some(sess);
        Ok(())
    }

    async fn disconnect(&mut self) -> RusmitResult<()> {
        *self.session.write().await = None;
        self.bucket_id_cache.write().await.clear();
        Ok(())
    }

    async fn pwd(&self, cancel: &CancellationToken) -> RusmitResult<VfsPath> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("B2 pwd cancelled"));
        }
        Ok(self.require_session().await?.pwd)
    }

    async fn change_dir(&mut self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("B2 change_dir cancelled"));
        }
        if !path.is_root() {
            let _ = self.stat(path, cancel).await?;
        }
        let mut guard = self.session.write().await;
        let sess = guard
            .as_mut()
            .ok_or_else(|| RusmitError::configuration_invalid("B2 connection is not connected"))?;
        sess.pwd = path.clone();
        Ok(())
    }

    async fn list_dir(
        &self,
        path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<VfsNode>> {
        let sess = self.require_session().await?;
        if path.is_root() {
            let buckets = self.list_buckets_raw(&sess, cancel).await?;
            let mut nodes = Vec::with_capacity(buckets.len());
            for b in buckets {
                let p = VfsPath::root().join(&b.bucket_name)?;
                nodes.push(VfsNode::new(b.bucket_name, p, NodeKind::Folder, 0));
            }
            nodes.sort_by(VfsNode::compare_folders_first);
            return Ok(nodes);
        }

        let (bucket, key_opt) = split_b2_path(path)?;
        let bucket_id = self.resolve_bucket_id(&sess, &bucket, cancel).await?;
        let prefix = match key_opt {
            Some(ref k) if !k.is_empty() => format!("{}/", k.trim_matches('/')),
            _ => String::new(),
        };
        let mut query_prefix = prefix.clone();
        if let Some(allowed_prefix) = sess
            .allowed_name_prefix
            .as_deref()
            .map(|p| p.trim_start_matches('/'))
            .filter(|p| !p.is_empty())
            && !prefix.starts_with(allowed_prefix)
            && allowed_prefix.starts_with(&prefix)
        {
            let rest = &allowed_prefix[prefix.len()..];
            if rest.contains('/') {
                if let Some(seg) = rest.split('/').find(|s| !s.is_empty()) {
                    let np = path.join(seg)?;
                    return Ok(vec![VfsNode::new(seg, np, NodeKind::Folder, 0)]);
                }
            } else {
                query_prefix = allowed_prefix.to_string();
            }
        }

        let mut start_file_name: Option<String> = None;
        let mut nodes = Vec::new();
        loop {
            let resp: B2ListFilesResponse = self
                .post_api_json(
                    "b2_list_file_names",
                    &B2ListFileNamesRequest {
                        bucket_id: bucket_id.clone(),
                        start_file_name: start_file_name.clone(),
                        max_file_count: Some(1000),
                        prefix: if query_prefix.is_empty() {
                            None
                        } else {
                            Some(query_prefix.clone())
                        },
                        delimiter: Some("/".to_string()),
                    },
                    cancel,
                )
                .await?;

            for f in resp.files {
                let rel = f.file_name.strip_prefix(&prefix).unwrap_or(&f.file_name);
                if rel.is_empty() || rel == ".bzEmpty" {
                    continue;
                }
                if f.action.as_deref() == Some("folder") || rel.ends_with('/') {
                    let name = rel.trim_end_matches('/');
                    if !name.is_empty() && !nodes.iter().any(|n: &VfsNode| n.name == name) {
                        let np = path.join(name)?;
                        nodes.push(VfsNode::new(name, np, NodeKind::Folder, 0));
                    }
                } else {
                    let np = path.join(rel)?;
                    let mut node = VfsNode::new(rel, np, NodeKind::File, f.content_length);
                    if let Some(ts) = f.upload_timestamp {
                        node.modified_at = Utc.timestamp_millis_opt(ts).single();
                    }
                    if let Some(id) = f.file_id {
                        node.extended_attributes
                            .insert("b2_file_id".to_string(), id);
                    }
                    nodes.push(node);
                }
            }

            match resp.next_file_name {
                Some(next) if !next.is_empty() => start_file_name = Some(next),
                _ => break,
            }
        }

        nodes.sort_by(VfsNode::compare_folders_first);
        Ok(nodes)
    }

    async fn stat(&self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<VfsNode> {
        let sess = self.require_session().await?;
        if path.is_root() {
            return Ok(VfsNode::new("/", VfsPath::root(), NodeKind::Folder, 0));
        }

        let (bucket, key_opt) = split_b2_path(path)?;
        let bucket_id = self.resolve_bucket_id(&sess, &bucket, cancel).await?;
        let Some(key) = key_opt else {
            return Ok(VfsNode::new(&bucket, path.clone(), NodeKind::Folder, 0));
        };

        if let Some(f) = self.find_file_in_bucket(&bucket_id, &key, cancel).await? {
            let mut node = VfsNode::new(
                path.file_name().unwrap_or(&key),
                path.clone(),
                NodeKind::File,
                f.content_length,
            );
            if let Some(ts) = f.upload_timestamp {
                node.modified_at = Utc.timestamp_millis_opt(ts).single();
            }
            if let Some(id) = f.file_id {
                node.extended_attributes
                    .insert("b2_file_id".to_string(), id);
            }
            return Ok(node);
        }

        // Check if virtual folder prefix exists.
        let prefix = format!("{}/", key.trim_matches('/'));
        let resp: B2ListFilesResponse = self
            .post_api_json(
                "b2_list_file_names",
                &B2ListFileNamesRequest {
                    bucket_id,
                    start_file_name: None,
                    max_file_count: Some(1),
                    prefix: Some(prefix),
                    delimiter: Some("/".to_string()),
                },
                cancel,
            )
            .await?;
        if !resp.files.is_empty() {
            return Ok(VfsNode::new(
                path.file_name().unwrap_or(&key),
                path.clone(),
                NodeKind::Folder,
                0,
            ));
        }

        Err(RusmitError::not_found(format!(
            "B2 path '{path}' not found"
        )))
    }

    async fn mkdir(
        &self,
        path: &VfsPath,
        _perms: Option<&FilePermissions>,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let sess = self.require_session().await?;
        let (bucket, key_opt) = split_b2_path(path)?;
        match key_opt {
            None => {
                let created: B2Bucket = self
                    .post_api_json(
                        "b2_create_bucket",
                        &B2CreateBucketRequest {
                            account_id: sess.account_id,
                            bucket_name: bucket,
                            bucket_type: "allPrivate".to_string(),
                        },
                        cancel,
                    )
                    .await?;
                self.cache_bucket_id(&created.bucket_name, &created.bucket_id)
                    .await;
                Ok(())
            }
            Some(key) => {
                let bucket_id = self.resolve_bucket_id(&sess, &bucket, cancel).await?;
                let marker_key = format!("{}/.bzEmpty", key.trim_matches('/'));
                self.upload_small_file(
                    &bucket_id,
                    &marker_key,
                    Bytes::new(),
                    "application/x-directory",
                    cancel,
                )
                .await?;
                Ok(())
            }
        }
    }

    async fn download(
        &self,
        req: &TransferRequest,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<u8>> {
        let mut sink = Vec::new();
        self.download_stream(req, &mut sink, None, cancel).await?;
        Ok(sink)
    }

    async fn upload(
        &self,
        req: &TransferRequest,
        bytes: &[u8],
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        req.validate()?;
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("B2 upload cancelled"));
        }
        let sess = self.require_session().await?;
        let (bucket, key_opt) = split_b2_path(&req.remote_path)?;
        let key = key_opt
            .ok_or_else(|| RusmitError::invalid_path("cannot upload directly to B2 bucket root"))?;
        let bucket_id = self.resolve_bucket_id(&sess, &bucket, cancel).await?;
        let content_type = MimeTypeRegistry::mime_for_path(Path::new(&key));
        let part_size = self.effective_part_size(&sess);

        if (bytes.len() as u64) <= part_size {
            self.upload_small_file(
                &bucket_id,
                &key,
                Bytes::copy_from_slice(bytes),
                content_type,
                cancel,
            )
            .await
        } else {
            self.upload_large_file_from_slice(
                &bucket_id,
                &key,
                bytes,
                part_size,
                content_type,
                cancel,
            )
            .await
        }
    }

    async fn delete(&self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<()> {
        let sess = self.require_session().await?;
        let (bucket, key_opt) = split_b2_path(path)?;
        let bucket_id = self.resolve_bucket_id(&sess, &bucket, cancel).await?;
        let Some(key) = key_opt else {
            let _: serde_json::Value = self
                .post_api_json(
                    "b2_delete_bucket",
                    &B2DeleteBucketRequest {
                        account_id: sess.account_id,
                        bucket_id,
                    },
                    cancel,
                )
                .await?;
            self.bucket_id_cache.write().await.remove(&bucket);
            return Ok(());
        };

        let mut deleted_any = false;
        let mut next_name: Option<String> = Some(key.clone());
        let mut next_id: Option<String> = None;

        loop {
            let resp: B2ListVersionsResponse = self
                .post_api_json(
                    "b2_list_file_versions",
                    &B2ListFileVersionsRequest {
                        bucket_id: bucket_id.clone(),
                        start_file_name: next_name.clone(),
                        start_file_id: next_id.clone(),
                        max_file_count: Some(1000),
                        prefix: Some(key.clone()),
                        delimiter: None,
                    },
                    cancel,
                )
                .await?;

            deleted_any |= self
                .delete_matching_versions(&bucket_id, &key, resp.files, cancel)
                .await?;

            match (resp.next_file_name, resp.next_file_id) {
                (Some(n), id_opt) if !n.is_empty() && n.starts_with(&key) => {
                    next_name = Some(n);
                    next_id = id_opt;
                }
                _ => break,
            }
        }

        if !deleted_any {
            return Err(RusmitError::not_found(format!(
                "B2 file or prefix '{path}' not found"
            )));
        }
        Ok(())
    }

    async fn rename(
        &self,
        from: &VfsPath,
        to: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let to_dir = to.parent().unwrap_or_else(VfsPath::root);
        let new_name = to.file_name().ok_or_else(|| {
            RusmitError::invalid_path("destination path must include object name")
        })?;
        self.move_node(from, &to_dir, new_name, cancel).await
    }

    async fn move_node(
        &self,
        from: &VfsPath,
        to_dir: &VfsPath,
        new_name: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        self.remote_copy(from, to_dir, new_name, cancel).await?;
        self.delete(from, cancel).await
    }

    async fn remote_copy(
        &self,
        from: &VfsPath,
        to_dir: &VfsPath,
        new_name: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let sess = self.require_session().await?;
        let (src_bucket, src_key_opt) = split_b2_path(from)?;
        let src_key =
            src_key_opt.ok_or_else(|| RusmitError::invalid_path("cannot copy B2 bucket root"))?;
        let src_bucket_id = self.resolve_bucket_id(&sess, &src_bucket, cancel).await?;
        let dest_path = to_dir.join(new_name)?;
        let (dst_bucket, dst_key_opt) = split_b2_path(&dest_path)?;
        let dst_key = dst_key_opt.ok_or_else(|| {
            RusmitError::invalid_path("destination B2 path must include filename")
        })?;
        let dst_bucket_id = self.resolve_bucket_id(&sess, &dst_bucket, cancel).await?;

        if let Some(src_file) = self
            .find_file_in_bucket(&src_bucket_id, &src_key, cancel)
            .await?
        {
            let src_file_id = src_file
                .file_id
                .ok_or_else(|| RusmitError::malformed_response("B2 source file missing fileId"))?;
            let _: serde_json::Value = self
                .post_api_json(
                    "b2_copy_file",
                    &B2CopyFileRequest {
                        source_file_id: src_file_id,
                        destination_bucket_id: dst_bucket_id,
                        file_name: dst_key,
                    },
                    cancel,
                )
                .await?;
            return Ok(());
        }

        // Virtual folder copy: copy every file under `{src_key}/` to `{dst_key}/{rel}`.
        let src_prefix = format!("{}/", src_key.trim_matches('/'));
        let dst_prefix = format!("{}/", dst_key.trim_matches('/'));
        if src_bucket_id == dst_bucket_id && dst_prefix.starts_with(&src_prefix) {
            return Err(RusmitError::invalid_path(
                "cannot copy or move a B2 folder into itself",
            ));
        }
        let mut start_file_name: Option<String> = None;
        let mut copied_any = false;
        loop {
            let resp: B2ListFilesResponse = self
                .post_api_json(
                    "b2_list_file_names",
                    &B2ListFileNamesRequest {
                        bucket_id: src_bucket_id.clone(),
                        start_file_name: start_file_name.clone(),
                        max_file_count: Some(1000),
                        prefix: Some(src_prefix.clone()),
                        delimiter: None,
                    },
                    cancel,
                )
                .await?;
            for f in resp.files {
                let Some(rel) = f.file_name.strip_prefix(&src_prefix) else {
                    continue;
                };
                let Some(fid) = f.file_id else {
                    continue;
                };
                let _: serde_json::Value = self
                    .post_api_json(
                        "b2_copy_file",
                        &B2CopyFileRequest {
                            source_file_id: fid,
                            destination_bucket_id: dst_bucket_id.clone(),
                            file_name: format!("{dst_prefix}{rel}"),
                        },
                        cancel,
                    )
                    .await?;
                copied_any = true;
            }
            match resp.next_file_name {
                Some(next) if !next.is_empty() && next.starts_with(&src_prefix) => {
                    start_file_name = Some(next);
                }
                _ => break,
            }
        }
        if !copied_any {
            return Err(RusmitError::not_found(format!(
                "B2 source '{from}' not found"
            )));
        }
        Ok(())
    }

    async fn change_attributes(
        &self,
        _path: &VfsPath,
        _perms: &FilePermissions,
        _cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        Err(RusmitError::unsupported(
            "Backblaze B2 does not support POSIX chmod attributes",
        ))
    }

    async fn resolve_symlink(
        &self,
        _path: &VfsPath,
        _cancel: &CancellationToken,
    ) -> RusmitResult<VfsPath> {
        Err(RusmitError::unsupported(
            "Backblaze B2 does not support POSIX symlinks",
        ))
    }

    async fn create_symlink(
        &self,
        _link_path: &VfsPath,
        _target: &VfsPath,
        _cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        Err(RusmitError::unsupported(
            "Backblaze B2 does not support POSIX symlinks",
        ))
    }

    async fn public_url(&self, base_url: &str, path: &VfsPath) -> RusmitResult<String> {
        escape_public_url_path(base_url, path)
    }

    async fn raw_command(
        &self,
        _command: &str,
        _cancel: &CancellationToken,
    ) -> RusmitResult<String> {
        Err(RusmitError::unsupported(
            "Backblaze B2 does not support raw text commands",
        ))
    }

    async fn keep_alive(&self, cancel: &CancellationToken) -> RusmitResult<()> {
        let sess = self.require_session().await?;
        if let Some(first_bucket) = sess.allowed_buckets.first() {
            let _: B2ListFilesResponse = self
                .post_api_json(
                    "b2_list_file_names",
                    &B2ListFileNamesRequest {
                        bucket_id: first_bucket.id.clone(),
                        start_file_name: None,
                        max_file_count: Some(1),
                        prefix: sess.allowed_name_prefix.clone(),
                        delimiter: Some("/".to_string()),
                    },
                    cancel,
                )
                .await?;
        } else {
            let _ = self.list_buckets_raw(&sess, cancel).await?;
        }
        Ok(())
    }
}

#[async_trait]
impl StreamingRemoteConnection for B2Connection {
    async fn download_stream(
        &self,
        req: &TransferRequest,
        sink: &mut (dyn AsyncWrite + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        req.validate()?;
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("B2 download_stream cancelled"));
        }
        let sess = self.require_session().await?;
        let (bucket, key_opt) = split_b2_path(&req.remote_path)?;
        let key =
            key_opt.ok_or_else(|| RusmitError::invalid_path("cannot download B2 bucket root"))?;
        let encoded_key = percent_encode_path(&key);
        let mut resp = self
            .open_b2_download_response(sess, &bucket, &encoded_key, req.byte_offset, cancel)
            .await?;

        let content_len = resp
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .or(req.total_size);

        let mut written = 0u64;
        loop {
            let chunk = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(RusmitError::cancelled("B2 download_stream cancelled")),
                c = resp.chunk() => c.map_err(|e| map_reqwest_error("b2 download chunk", e))?,
            };
            let Some(bytes) = chunk else {
                break;
            };
            sink.write_all(&bytes).await?;
            written += bytes.len() as u64;
            if let Some(cb) = progress {
                cb(ProgressSnapshot {
                    bytes_transferred: written,
                    total_bytes: content_len,
                    items_completed: 0,
                    total_items: Some(1),
                    bytes_per_second: 0,
                    current_item: Some(req.remote_path.as_str().to_string()),
                });
            }
        }
        sink.flush().await?;
        if let Some(cb) = progress {
            cb(ProgressSnapshot {
                bytes_transferred: written,
                total_bytes: Some(written),
                items_completed: 1,
                total_items: Some(1),
                bytes_per_second: 0,
                current_item: Some(req.remote_path.as_str().to_string()),
            });
        }
        Ok(written)
    }

    async fn upload_stream(
        &self,
        req: &TransferRequest,
        source: &mut (dyn AsyncRead + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        req.validate()?;
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("B2 upload_stream cancelled"));
        }
        let sess = self.require_session().await?;
        let (bucket, key_opt) = split_b2_path(&req.remote_path)?;
        let key = key_opt
            .ok_or_else(|| RusmitError::invalid_path("cannot upload directly to B2 bucket root"))?;
        let bucket_id = self.resolve_bucket_id(&sess, &bucket, cancel).await?;
        let content_type = MimeTypeRegistry::mime_for_path(Path::new(&key));
        let part_cap = self.effective_part_size(&sess) as usize;

        let first = read_chunk_or_eof(source, part_cap, cancel).await?;
        let second = if first.len() < part_cap {
            Vec::new()
        } else {
            read_chunk_or_eof(source, part_cap, cancel).await?
        };

        let total_uploaded = if second.is_empty() {
            self.upload_small_file(&bucket_id, &key, Bytes::from(first), content_type, cancel)
                .await?
        } else {
            self.stream_b2_large_parts(
                (&bucket_id, &key, content_type, part_cap),
                (first, second),
                req,
                source,
                progress,
                cancel,
            )
            .await?
        };

        if let Some(cb) = progress {
            cb(ProgressSnapshot {
                bytes_transferred: total_uploaded,
                total_bytes: Some(total_uploaded),
                items_completed: 1,
                total_items: Some(1),
                bytes_per_second: 0,
                current_item: Some(req.remote_path.as_str().to_string()),
            });
        }
        Ok(total_uploaded)
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct B2AuthorizeResponse {
    account_id: String,
    authorization_token: String,
    #[serde(default)]
    api_url: Option<String>,
    #[serde(default)]
    download_url: Option<String>,
    #[serde(default)]
    recommended_part_size: Option<u64>,
    #[serde(default)]
    absolute_minimum_part_size: Option<u64>,
    #[serde(default)]
    allowed: Option<B2AllowedLegacyOrV4>,
    #[serde(default)]
    api_info: Option<B2ApiInfo>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct B2ApiInfo {
    #[serde(default)]
    storage_api: Option<B2StorageApiInfo>,
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Option::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct B2StorageApiInfo {
    #[serde(default)]
    api_url: Option<String>,
    #[serde(default)]
    download_url: Option<String>,
    #[serde(default)]
    recommended_part_size: Option<u64>,
    #[serde(default)]
    absolute_minimum_part_size: Option<u64>,
    #[serde(default)]
    bucket_id: Option<String>,
    #[serde(default)]
    bucket_name: Option<String>,
    #[serde(default)]
    name_prefix: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    capabilities: Vec<String>,
    #[serde(default)]
    allowed: Option<B2AllowedLegacyOrV4>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct B2AllowedLegacyOrV4 {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    buckets: Vec<B2AllowedBucketEntry>,
    #[serde(default)]
    bucket_id: Option<String>,
    #[serde(default)]
    bucket_name: Option<String>,
    #[serde(default)]
    name_prefix: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    capabilities: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct B2AllowedBucketEntry {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    bucket_id: Option<String>,
    #[serde(default)]
    bucket_name: Option<String>,
}

fn non_empty_trimmed(val: Option<&str>) -> Option<String> {
    val.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn collect_allowed_buckets(
    allowed: Option<&B2AllowedLegacyOrV4>,
    storage: Option<&B2StorageApiInfo>,
) -> Vec<B2AllowedBucket> {
    let mut out = Vec::new();
    if let Some(al) = allowed {
        for entry in &al.buckets {
            if let Some(id) = non_empty_trimmed(entry.id.as_deref().or(entry.bucket_id.as_deref()))
            {
                let name =
                    non_empty_trimmed(entry.name.as_deref().or(entry.bucket_name.as_deref()));
                out.push(B2AllowedBucket { id, name });
            }
        }
        if out.is_empty()
            && let Some(id) = non_empty_trimmed(al.bucket_id.as_deref())
        {
            out.push(B2AllowedBucket {
                id,
                name: non_empty_trimmed(al.bucket_name.as_deref()),
            });
        }
    }
    if out.is_empty()
        && let Some(s) = storage
        && let Some(id) = non_empty_trimmed(s.bucket_id.as_deref())
    {
        out.push(B2AllowedBucket {
            id,
            name: non_empty_trimmed(s.bucket_name.as_deref()),
        });
    }
    out
}

impl B2AuthorizeResponse {
    fn normalize(self, api_prefix: &'static str) -> RusmitResult<B2NormalizedAuth> {
        let storage = self.api_info.and_then(|i| i.storage_api);
        let api_url = non_empty_trimmed(
            storage
                .as_ref()
                .and_then(|s| s.api_url.as_deref())
                .or(self.api_url.as_deref()),
        )
        .ok_or_else(|| RusmitError::malformed_response("B2 authorize response missing apiUrl"))?;
        let download_url = non_empty_trimmed(
            storage
                .as_ref()
                .and_then(|s| s.download_url.as_deref())
                .or(self.download_url.as_deref()),
        )
        .unwrap_or_else(|| api_url.clone());
        let recommended_part_size = storage
            .as_ref()
            .and_then(|s| s.recommended_part_size)
            .or(self.recommended_part_size)
            .unwrap_or(DEFAULT_B2_PART_SIZE);
        let absolute_min_part_size = storage
            .as_ref()
            .and_then(|s| s.absolute_minimum_part_size)
            .or(self.absolute_minimum_part_size)
            .unwrap_or(MIN_B2_PART_SIZE);

        let allowed = storage
            .as_ref()
            .and_then(|s| s.allowed.as_ref())
            .or(self.allowed.as_ref());
        let allowed_buckets = collect_allowed_buckets(allowed, storage.as_ref());
        let allowed_name_prefix = allowed
            .and_then(|al| non_empty_trimmed(al.name_prefix.as_deref()))
            .or_else(|| {
                storage
                    .as_ref()
                    .and_then(|s| non_empty_trimmed(s.name_prefix.as_deref()))
            });
        let capabilities = allowed
            .map(|al| al.capabilities.clone())
            .filter(|c| !c.is_empty())
            .or_else(|| storage.as_ref().map(|s| s.capabilities.clone()))
            .unwrap_or_default();

        Ok(B2NormalizedAuth {
            api_prefix,
            account_id: self.account_id,
            authorization_token: self.authorization_token,
            api_url,
            download_url,
            recommended_part_size,
            absolute_min_part_size,
            allowed_buckets,
            allowed_name_prefix,
            capabilities,
        })
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct B2ListBucketsRequest {
    account_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    bucket_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bucket_name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct B2ListBucketsResponse {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    buckets: Vec<B2Bucket>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct B2Bucket {
    bucket_id: String,
    bucket_name: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct B2CreateBucketRequest {
    account_id: String,
    bucket_name: String,
    bucket_type: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct B2DeleteBucketRequest {
    account_id: String,
    bucket_id: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct B2ListFileNamesRequest {
    bucket_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    start_file_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_file_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    delimiter: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct B2ListFileVersionsRequest {
    bucket_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    start_file_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    start_file_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_file_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    delimiter: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct B2ListFilesResponse {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    files: Vec<B2FileInfo>,
    next_file_name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct B2ListVersionsResponse {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    files: Vec<B2FileInfo>,
    next_file_name: Option<String>,
    next_file_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct B2FileInfo {
    file_id: Option<String>,
    file_name: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    content_length: u64,
    action: Option<String>,
    upload_timestamp: Option<i64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct B2BucketIdRequest {
    bucket_id: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct B2FileIdRequest {
    file_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct B2GetUploadUrlResponse {
    upload_url: String,
    authorization_token: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct B2StartLargeFileRequest {
    bucket_id: String,
    file_name: String,
    content_type: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct B2StartLargeFileResponse {
    file_id: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct B2FinishLargeFileRequest {
    file_id: String,
    part_sha1_array: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct B2DeleteFileVersionRequest {
    file_name: String,
    file_id: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct B2CopyFileRequest {
    source_file_id: String,
    destination_bucket_id: String,
    file_name: String,
}

#[derive(Debug, Deserialize)]
struct B2ErrorBody {
    code: Option<String>,
    message: Option<String>,
}

fn should_refresh_upload_url(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::UNAUTHORIZED
            | StatusCode::REQUEST_TIMEOUT
            | StatusCode::TOO_MANY_REQUESTS
            | StatusCode::INTERNAL_SERVER_ERROR
            | StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT
    )
}

fn resolve_initial_b2_pwd(
    requested: Option<&VfsPath>,
    allowed_buckets: &[B2AllowedBucket],
    allowed_name_prefix: Option<&str>,
) -> VfsPath {
    if let Some(p) = requested
        && !p.is_root()
    {
        return p.clone();
    }
    if allowed_buckets.len() == 1
        && let Some(bname) = allowed_buckets[0].name.as_deref().filter(|n| !n.is_empty())
    {
        let mut raw = format!("/{bname}");
        if let Some(np) = allowed_name_prefix
            .map(|p| p.trim_matches('/'))
            .filter(|p| !p.is_empty())
        {
            raw.push('/');
            raw.push_str(np);
        }
        if let Ok(parsed) = VfsPath::parse(&raw) {
            return parsed;
        }
    }
    VfsPath::root()
}

fn split_b2_path(path: &VfsPath) -> RusmitResult<(String, Option<String>)> {
    let segs = path.segments();
    let bucket = segs
        .first()
        .ok_or_else(|| RusmitError::invalid_path("B2 path must include a bucket name"))?;
    let key = if segs.len() > 1 {
        Some(segs[1..].join("/"))
    } else {
        None
    };
    Ok(((*bucket).to_string(), key))
}

fn resolve_b2_auth_url(creds: &ConnectionCredentials) -> RusmitResult<String> {
    let raw = creds.host.trim();
    if raw.is_empty() {
        return Ok(DEFAULT_B2_AUTH_URL.to_string());
    }
    if raw.starts_with("http://") || raw.starts_with("https://") {
        let mut parsed = url::Url::parse(raw).map_err(|e| {
            RusmitError::configuration_invalid(format!("invalid B2 URL '{raw}': {e}"))
        })?;
        if parsed.port().is_none() && creds.port != 0 && creds.port != 443 && creds.port != 80 {
            let _ = parsed.set_port(Some(creds.port));
        }
        return Ok(parsed.as_str().trim_end_matches('/').to_string());
    }
    let is_loopback = raw == "127.0.0.1" || raw == "localhost" || raw == "::1";
    let use_http = (matches!(creds.trust_policy, TlsTrustPolicy::InsecureTestbedOnly)
        && is_loopback)
        || creds.port == 80;
    let scheme = if use_http { "http" } else { "https" };
    let port = if creds.port == 0 {
        if use_http { 80 } else { 443 }
    } else {
        creds.port
    };
    if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
        Ok(format!("{scheme}://{raw}"))
    } else {
        Ok(format!("{scheme}://{raw}:{port}"))
    }
}

fn percent_encode_path(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/');
        if unreserved {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn build_http_client(
    trust_policy: &TlsTrustPolicy,
    deadline: &DeadlinePolicy,
) -> RusmitResult<Client> {
    let tls_cfg = build_rustls_client_config(trust_policy)?;
    Client::builder()
        .no_proxy()
        .connect_timeout(deadline.connect_timeout)
        .timeout(deadline.total_timeout.unwrap_or(deadline.io_timeout))
        .use_preconfigured_tls(tls_cfg)
        .build()
        .map_err(|e| RusmitError::network_io(format!("failed to build B2 HTTP client: {e}")))
}

fn map_reqwest_error(context: &str, err: reqwest::Error) -> RusmitError {
    if err.is_timeout() {
        RusmitError::timeout(format!("{context} timed out: {err}"))
    } else {
        RusmitError::network_io(format!("{context} failed: {err}"))
    }
}

fn parse_retry_after_ms(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    let raw = headers.get("retry-after")?.to_str().ok()?.trim();
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(secs.saturating_mul(1000));
    }
    if let Ok(dt) = DateTime::parse_from_rfc2822(raw) {
        let delta = dt.with_timezone(&Utc) - Utc::now();
        return Some(delta.num_milliseconds().max(0) as u64);
    }
    None
}

fn map_b2_error(status: StatusCode, body: &[u8]) -> RusmitError {
    let parsed: Option<B2ErrorBody> = serde_json::from_slice(body).ok();
    let code = parsed.as_ref().and_then(|p| p.code.clone());
    let detail = parsed
        .and_then(|p| p.message)
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| format!("B2 HTTP {}", status.as_u16()));

    let mut err = match code.as_deref() {
        Some("unauthorized") | Some("bad_auth_token") | Some("expired_auth_token") => {
            RusmitError::auth_failed(detail)
        }
        Some("cap_exceeded") => RusmitError::new(ErrorKind::QuotaExceeded, detail),
        Some("not_found") | Some("file_not_present") | Some("bad_bucket_id") => {
            RusmitError::not_found(detail)
        }
        Some("duplicate_bucket_name") | Some("conflict") => RusmitError::already_exists(detail),
        Some("too_many_requests") | Some("service_unavailable") => {
            RusmitError::rate_limited(None, detail)
        }
        _ => match status {
            StatusCode::UNAUTHORIZED => RusmitError::auth_failed(detail),
            StatusCode::FORBIDDEN => RusmitError::permission_denied(detail),
            StatusCode::NOT_FOUND => RusmitError::not_found(detail),
            StatusCode::CONFLICT => RusmitError::already_exists(detail),
            StatusCode::TOO_MANY_REQUESTS => RusmitError::rate_limited(None, detail),
            s if s.is_server_error() => RusmitError::network_io(detail),
            _ => RusmitError::malformed_response(detail),
        },
    };
    if let Some(c) = code {
        err = err.with_protocol_code(c);
    }
    err
}

async fn read_chunk_or_eof(
    source: &mut (dyn AsyncRead + Send + Unpin),
    target_len: usize,
    cancel: &CancellationToken,
) -> RusmitResult<Vec<u8>> {
    let mut out = Vec::with_capacity(target_len.min(1024 * 1024));
    let mut scratch = [0u8; 64 * 1024];
    while out.len() < target_len {
        let want = (target_len - out.len()).min(scratch.len());
        let n = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(RusmitError::cancelled("B2 stream read cancelled")),
            r = source.read(&mut scratch[..want]) => r?,
        };
        if n == 0 {
            break;
        }
        out.extend_from_slice(&scratch[..n]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b2_part_ranges_url_helpers_and_error_matrix() {
        let parts = B2Connection::compute_part_ranges(12_000_000, 5_000_000).expect("valid parts");
        assert_eq!(parts.len(), 3);
        assert_eq!(
            (parts[2].part_number, parts[2].offset, parts[2].length),
            (3, 10_000_000, 2_000_000)
        );
        assert!(
            B2Connection::compute_part_ranges(0, 5_000_000)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            B2Connection::compute_part_ranges(100, 0).unwrap_err().kind,
            ErrorKind::ConfigurationInvalid
        );
        assert_eq!(
            B2Connection::new().with_part_size(0).unwrap_err().kind,
            ErrorKind::ConfigurationInvalid
        );
        assert_eq!(percent_encode_path("dir/a b.txt"), "dir/a%20b.txt");

        let mut creds = ConnectionCredentials {
            protocol: ProtocolKind::B2,
            host: String::new(),
            port: 0,
            username: "k".to_string(),
            password_or_token: Some("s".to_string()),
            initial_path: None,
            trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
        };
        assert_eq!(resolve_b2_auth_url(&creds).unwrap(), DEFAULT_B2_AUTH_URL);
        creds.host = "127.0.0.1".to_string();
        creds.port = 9100;
        assert_eq!(
            resolve_b2_auth_url(&creds).unwrap(),
            "http://127.0.0.1:9100"
        );
        creds.host = "http://127.0.0.1".to_string();
        assert_eq!(
            resolve_b2_auth_url(&creds).unwrap(),
            "http://127.0.0.1:9100"
        );

        let mut hdrs = reqwest::header::HeaderMap::new();
        hdrs.insert("retry-after", "2".parse().unwrap());
        assert_eq!(parse_retry_after_ms(&hdrs), Some(2000));

        let err_matrix = [
            (
                StatusCode::UNAUTHORIZED,
                br#"{"code":"unauthorized","message":"bad"}"# as &[u8],
                ErrorKind::AuthenticationFailed,
            ),
            (
                StatusCode::FORBIDDEN,
                br#"{"code":"cap_exceeded","message":"cap"}"#,
                ErrorKind::QuotaExceeded,
            ),
            (
                StatusCode::NOT_FOUND,
                br#"{"code":"not_found","message":"nf"}"#,
                ErrorKind::NotFound,
            ),
            (
                StatusCode::CONFLICT,
                br#"{"code":"duplicate_bucket_name","message":"dup"}"#,
                ErrorKind::AlreadyExists,
            ),
            (
                StatusCode::TOO_MANY_REQUESTS,
                br#"{"code":"too_many_requests","message":"rl"}"#,
                ErrorKind::RateLimited {
                    retry_after_ms: None,
                },
            ),
            (StatusCode::FORBIDDEN, b"{}", ErrorKind::PermissionDenied),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                b"{}",
                ErrorKind::NetworkIo,
            ),
        ];
        for (st, body, expected) in err_matrix {
            assert_eq!(map_b2_error(st, body).kind, expected);
        }
    }

    #[test]
    fn b2_v4_null_buckets_and_folder_content_length_deserialize() {
        let v4_null_buckets = r#"{
            "accountId": "e28f537ec68f",
            "authorizationToken": "4_tok",
            "apiInfo": {
                "storageApi": {
                    "apiUrl": "https://api004.backblazeb2.com",
                    "downloadUrl": "https://f004.backblazeb2.com",
                    "recommendedPartSize": 100000000,
                    "absoluteMinimumPartSize": 5000000,
                    "allowed": {
                        "buckets": null,
                        "capabilities": ["listBuckets", "listFiles", "readFiles"],
                        "namePrefix": null
                    }
                }
            }
        }"#;
        let parsed_auth: B2AuthorizeResponse =
            serde_json::from_str(v4_null_buckets).expect("v4 null buckets");
        let norm = parsed_auth.normalize(B2_API_PREFIX_V4).expect("normalize");
        assert!(norm.allowed_buckets.is_empty());
        assert_eq!(norm.api_url, "https://api004.backblazeb2.com");

        let list_with_null_len =
            r#"{"files":[{"fileId":null,"fileName":"dir/","contentLength":null,"action":"folder"}],"nextFileName":null}"#;
        let parsed_list: B2ListFilesResponse =
            serde_json::from_str(list_with_null_len).expect("null contentLength");
        assert_eq!(parsed_list.files[0].content_length, 0);
    }

    #[tokio::test]
    async fn b2_auth_upload_url_and_large_file_mock_roundtrip() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let base_c = base.clone();
        let mock = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = tokio::io::AsyncReadExt::read(&mut sock, &mut buf)
                    .await
                    .unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let json = if req.contains("b2_authorize_account") {
                    format!(
                        r#"{{"accountId":"acc1","authorizationToken":"tok1","apiUrl":"{base_c}","downloadUrl":"{base_c}","recommendedPartSize":4,"absoluteMinimumPartSize":4}}"#
                    )
                } else if req.contains("b2_list_buckets") {
                    r#"{"buckets":[{"bucketId":"bid1","bucketName":"demo"}]}"#.to_string()
                } else if req.contains("b2_get_upload_url")
                    || req.contains("b2_get_upload_part_url")
                {
                    format!(
                        r#"{{"uploadUrl":"{base_c}/upload_target","authorizationToken":"utok1"}}"#
                    )
                } else if req.contains("b2_start_large_file") {
                    r#"{"fileId":"fid_large_1"}"#.to_string()
                } else {
                    r#"{"ok":true}"#.to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    json.len(),
                    json
                );
                let _ = tokio::io::AsyncWriteExt::write_all(&mut sock, resp.as_bytes()).await;
            }
        });

        let mut conn = B2Connection::default()
            .with_options(ConnectionOptions::default())
            .with_rate_limit(RestRateLimitPolicy::default())
            .with_part_size(4)
            .unwrap()
            .with_transcript(TranscriptSink::new("b2-ut", 32));
        assert_eq!(conn.protocol(), ProtocolKind::B2);
        assert!(conn.transcript().is_some());

        let cancel = CancellationToken::new();
        let creds = ConnectionCredentials {
            protocol: ProtocolKind::B2,
            host: base,
            port: addr.port(),
            username: "test-b2-key-id".to_string(),
            password_or_token: Some("test-b2-app-key".to_string()),
            initial_path: None,
            trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
        };
        conn.connect(&creds, &cancel).await.unwrap();
        let small_up = conn
            .upload(
                &TransferRequest {
                    remote_path: VfsPath::parse("/demo/s.txt").unwrap(),
                    byte_offset: 0,
                    total_size: Some(3),
                    gzipped: false,
                },
                b"abc",
                &cancel,
            )
            .await
            .unwrap();
        assert_eq!(small_up, 3);

        let large_up = conn
            .upload(
                &TransferRequest {
                    remote_path: VfsPath::parse("/demo/large.bin").unwrap(),
                    byte_offset: 0,
                    total_size: Some(9),
                    gzipped: false,
                },
                b"123456789",
                &cancel,
            )
            .await
            .unwrap();
        assert_eq!(large_up, 9);
        conn.disconnect().await.unwrap();
        mock.abort();
    }

    fn handle_v4_mock_request(
        req: &str,
        base_c: &str,
        upload_hits: &std::sync::atomic::AtomicUsize,
        copied_names: &std::sync::Mutex<Vec<String>>,
    ) -> (&'static str, String) {
        if req.contains("/b2api/v4/b2_authorize_account") {
            let body = format!(
                r#"{{"accountId":"acc_v4","authorizationToken":"tok_v4","apiInfo":{{"storageApi":{{"apiUrl":"{base_c}","downloadUrl":"{base_c}","recommendedPartSize":100000000,"absoluteMinimumPartSize":5000000,"allowed":{{"buckets":[{{"id":"bid_only","name":"restricted-bkt"}}],"capabilities":["listFiles","readFiles","writeFiles","deleteFiles"],"namePrefix":null}}}}}}}}"#
            );
            ("HTTP/1.1 200 OK", body)
        } else if req.contains("b2_list_buckets") {
            (
                "HTTP/1.1 401 Unauthorized",
                r#"{"code":"unauthorized","message":"restricted key has no listBuckets"}"#
                    .to_string(),
            )
        } else if req.contains("/b2api/v4/b2_list_file_names") {
            if req.contains("\"prefix\":\"src/\"") {
                (
                    "HTTP/1.1 200 OK",
                    r#"{"files":[{"fileId":"fid_1","fileName":"src/note.txt","contentLength":4,"action":"upload"}],"nextFileName":null}"#
                        .to_string(),
                )
            } else if req.contains("\"prefix\":\"src\"") {
                (
                    "HTTP/1.1 200 OK",
                    r#"{"files":[],"nextFileName":null}"#.to_string(),
                )
            } else {
                (
                    "HTTP/1.1 200 OK",
                    r#"{"files":[{"fileId":"fid_a","fileName":"hello.txt","contentLength":5,"action":"upload"}],"nextFileName":null}"#
                        .to_string(),
                )
            }
        } else if req.contains("/b2api/v4/b2_get_upload_url") {
            (
                "HTTP/1.1 200 OK",
                format!(r#"{{"uploadUrl":"{base_c}/pod_upload","authorizationToken":"utok_v4"}}"#),
            )
        } else if req.contains("POST /pod_upload") {
            if upload_hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                (
                    "HTTP/1.1 401 Unauthorized",
                    r#"{"code":"expired_auth_token","message":"pod token expired"}"#.to_string(),
                )
            } else {
                (
                    "HTTP/1.1 200 OK",
                    r#"{"fileId":"fid_up","fileName":"retry.txt"}"#.to_string(),
                )
            }
        } else if req.contains("/b2api/v4/b2_copy_file") {
            if let Some(body) = req.split("\r\n\r\n").nth(1)
                && let Ok(v) = serde_json::from_str::<serde_json::Value>(body)
                && let Some(name) = v["fileName"].as_str()
            {
                copied_names.lock().unwrap().push(name.to_string());
            }
            (
                "HTTP/1.1 200 OK",
                r#"{"fileId":"fid_copied","fileName":"dst/note.txt"}"#.to_string(),
            )
        } else {
            (
                "HTTP/1.1 404 Not Found",
                r#"{"code":"not_found"}"#.to_string(),
            )
        }
    }

    #[tokio::test]
    async fn b2_v4_restricted_key_upload_retry_and_folder_copy() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let base_c = base.clone();
        let upload_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let upload_hits_c = upload_hits.clone();
        let copied_names = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let copied_names_c = copied_names.clone();
        let mock = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = tokio::io::AsyncReadExt::read(&mut sock, &mut buf)
                    .await
                    .unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let (status_line, json) =
                    handle_v4_mock_request(&req, &base_c, &upload_hits_c, &copied_names_c);
                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    json.len(),
                    json
                );
                let _ = tokio::io::AsyncWriteExt::write_all(&mut sock, resp.as_bytes()).await;
            }
        });

        let mut conn = B2Connection::new();
        let cancel = CancellationToken::new();
        let creds = ConnectionCredentials {
            protocol: ProtocolKind::B2,
            host: base,
            port: addr.port(),
            username: "restricted-key-id".to_string(),
            password_or_token: Some("restricted-app-key".to_string()),
            initial_path: None,
            trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
        };
        conn.connect(&creds, &cancel).await.unwrap();
        assert_eq!(conn.pwd(&cancel).await.unwrap().as_str(), "/restricted-bkt");

        let root_buckets = conn.list_dir(&VfsPath::root(), &cancel).await.unwrap();
        assert_eq!(root_buckets.len(), 1);
        assert_eq!(root_buckets[0].name, "restricted-bkt");

        let files = conn
            .list_dir(&VfsPath::parse("/restricted-bkt").unwrap(), &cancel)
            .await
            .unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].name, "hello.txt");

        conn.keep_alive(&cancel).await.unwrap();

        let uploaded = conn
            .upload(
                &TransferRequest {
                    remote_path: VfsPath::parse("/restricted-bkt/retry.txt").unwrap(),
                    byte_offset: 0,
                    total_size: Some(4),
                    gzipped: false,
                },
                b"data",
                &cancel,
            )
            .await
            .unwrap();
        assert_eq!(uploaded, 4);
        assert_eq!(upload_hits.load(std::sync::atomic::Ordering::SeqCst), 2);

        conn.remote_copy(
            &VfsPath::parse("/restricted-bkt/src").unwrap(),
            &VfsPath::parse("/restricted-bkt").unwrap(),
            "dst",
            &cancel,
        )
        .await
        .unwrap();
        assert_eq!(*copied_names.lock().unwrap(), vec!["dst/note.txt"]);

        conn.disconnect().await.unwrap();
        mock.abort();
    }
}
