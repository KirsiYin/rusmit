use crate::connection::{
    ConnectionCredentials, ConnectionOptions, ProgressCallback, RemoteConnection,
    StreamingRemoteConnection, TransferRequest, escape_public_url_path,
};
use crate::protocol::ProtocolKind;
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use quick_xml::Reader as XmlReader;
use quick_xml::events::Event;
use reqwest::{Client, Method, StatusCode};
use rusmit_core::{
    CancellationToken, DeadlinePolicy, MimeTypeRegistry, ProgressSnapshot, RusmitError,
    RusmitResult, TlsTrustPolicy, TranscriptDirection, TranscriptSink, build_rustls_client_config,
};
use rusmit_vfs::{FilePermissions, NodeKind, VfsNode, VfsPath};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::path::Path;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::RwLock;
use url::Url;

pub const AZURE_API_VERSION: &str = "2021-08-06";
pub const DEFAULT_AZURE_BLOCK_SIZE: usize = 4 * 1024 * 1024;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AzureStorageMode {
    #[default]
    Blob,
    FileShares,
}

#[derive(Clone)]
struct AzReq<'a> {
    method: Method,
    path: &'a str,
    query: &'a [(&'a str, &'a str)],
    extra_x_ms: &'a [(&'a str, &'a str)],
    content_type: Option<&'a str>,
    range: Option<&'a str>,
    body: &'a Bytes,
}

impl<'a> AzReq<'a> {
    fn new(method: Method, path: &'a str, body: &'a Bytes) -> Self {
        Self {
            method,
            path,
            query: &[],
            extra_x_ms: &[],
            content_type: None,
            range: None,
            body,
        }
    }

    fn query(mut self, query: &'a [(&'a str, &'a str)]) -> Self {
        self.query = query;
        self
    }

    fn x_ms(mut self, extra_x_ms: &'a [(&'a str, &'a str)]) -> Self {
        self.extra_x_ms = extra_x_ms;
        self
    }

    fn content_type(mut self, ct: &'a str) -> Self {
        self.content_type = Some(ct);
        self
    }

    fn range_opt(mut self, r: Option<&'a str>) -> Self {
        self.range = r;
        self
    }
}

#[derive(Debug, Clone)]
struct AzureSession {
    client: Client,
    base_url: String,
    account: String,
    account_key_bytes: Vec<u8>,
    path_style: bool,
    pwd: VfsPath,
}

#[derive(Debug)]
pub struct AzureConnection {
    mode: AzureStorageMode,
    options: ConnectionOptions,
    block_size: usize,
    transcript: Option<TranscriptSink>,
    session: RwLock<Option<AzureSession>>,
}

impl Default for AzureConnection {
    fn default() -> Self {
        Self::new()
    }
}

impl AzureConnection {
    pub fn new() -> Self {
        Self::with_mode(AzureStorageMode::Blob)
    }

    pub fn new_file_shares() -> Self {
        Self::with_mode(AzureStorageMode::FileShares)
    }

    pub fn with_mode(mode: AzureStorageMode) -> Self {
        Self {
            mode,
            options: ConnectionOptions::default(),
            block_size: DEFAULT_AZURE_BLOCK_SIZE,
            transcript: None,
            session: RwLock::new(None),
        }
    }

    pub fn with_options(mut self, options: ConnectionOptions) -> Self {
        self.options = options;
        self
    }

    pub fn with_block_size(mut self, block_size: usize) -> RusmitResult<Self> {
        if block_size == 0 || block_size > 100 * 1024 * 1024 {
            return Err(RusmitError::configuration_invalid(
                "Azure block size must be in (0, 100 MiB]",
            ));
        }
        self.block_size = block_size;
        Ok(self)
    }

    pub fn with_transcript(mut self, transcript: TranscriptSink) -> Self {
        self.transcript = Some(transcript);
        self
    }

    pub fn mode(&self) -> AzureStorageMode {
        self.mode
    }

    pub fn canonicalize_x_ms_headers(headers: &[(&str, &str)]) -> String {
        let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (k, v) in headers {
            let lk = k.trim().to_ascii_lowercase();
            if lk.starts_with("x-ms-") {
                map.entry(lk).or_default().push(v.trim().to_string());
            }
        }
        map.into_iter()
            .map(|(k, vals)| format!("{k}:{}", vals.join(",")))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[expect(clippy::too_many_arguments, reason = "preserve public API signature")]
    pub fn build_string_to_sign(
        account: &str,
        method: &str,
        canonical_resource_path: &str,
        query: &[(&str, &str)],
        x_ms_headers: &[(&str, &str)],
        content_length: Option<usize>,
        content_type: Option<&str>,
        range: Option<&str>,
    ) -> String {
        let canonical_headers = Self::canonicalize_x_ms_headers(x_ms_headers);
        let canonical_headers_block = if canonical_headers.is_empty() {
            String::new()
        } else {
            format!("{canonical_headers}\n")
        };

        let mut canonical_resource = format!("/{account}{canonical_resource_path}");
        if !query.is_empty() {
            let mut sorted_q: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for (k, v) in query {
                sorted_q
                    .entry(k.to_ascii_lowercase())
                    .or_default()
                    .push((*v).to_string());
            }
            for (k, mut vals) in sorted_q {
                vals.sort();
                canonical_resource.push_str(&format!("\n{k}:{}", vals.join(",")));
            }
        }

        let content_len_str = match content_length {
            Some(n) if n > 0 => n.to_string(),
            _ => String::new(),
        };
        let ct_str = content_type.unwrap_or("");
        let range_str = range.unwrap_or("");

        // 12 standard SharedKey lines (2021-08-06) + CanonicalizedHeaders (if non-empty) + CanonicalizedResource
        format!(
            "{}\n\n\n{}\n\n{}\n\n\n\n\n\n{}\n{}{}",
            method.to_ascii_uppercase(),
            content_len_str,
            ct_str,
            range_str,
            canonical_headers_block,
            canonical_resource
        )
    }

    #[expect(clippy::too_many_arguments, reason = "preserve public API signature")]
    pub fn build_authorization_header(
        account: &str,
        account_key_bytes: &[u8],
        method: &str,
        canonical_resource_path: &str,
        query: &[(&str, &str)],
        x_ms_headers: &[(&str, &str)],
        content_length: Option<usize>,
        content_type: Option<&str>,
        range: Option<&str>,
    ) -> String {
        let string_to_sign = Self::build_string_to_sign(
            account,
            method,
            canonical_resource_path,
            query,
            x_ms_headers,
            content_length,
            content_type,
            range,
        );

        let mut mac = HmacSha256::new_from_slice(account_key_bytes)
            .expect("HMAC-SHA256 accepts any key size");
        mac.update(string_to_sign.as_bytes());
        let sig = BASE64.encode(mac.finalize().into_bytes());
        format!("SharedKey {account}:{sig}")
    }

    fn log_transcript(&self, dir: TranscriptDirection, line: &str) {
        if let Some(sink) = &self.transcript {
            sink.append(dir, line);
        }
    }

    async fn require_session(&self) -> RusmitResult<AzureSession> {
        self.session
            .read()
            .await
            .clone()
            .ok_or_else(|| RusmitError::configuration_invalid("Azure connection is not connected"))
    }

    fn build_request_url_and_resource(sess: &AzureSession, path: &str) -> (String, String) {
        let clean_path = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        let encoded_path = percent_encode_uri_path(&clean_path);
        if sess.path_style {
            let resource_path = format!("/{}{}", sess.account, encoded_path);
            let url = format!("{}{}", sess.base_url.trim_end_matches('/'), resource_path);
            (url, resource_path)
        } else {
            let url = format!("{}{}", sess.base_url.trim_end_matches('/'), encoded_path);
            (url, encoded_path)
        }
    }

    fn format_azure_url(base_target_url: String, query: &[(&str, &str)]) -> String {
        if query.is_empty() {
            return base_target_url;
        }
        let qs = query
            .iter()
            .map(|(k, v)| {
                format!(
                    "{}={}",
                    percent_encode_query_component(k),
                    percent_encode_query_component(v)
                )
            })
            .collect::<Vec<_>>()
            .join("&");
        format!("{base_target_url}?{qs}")
    }

    async fn send_azure_request_raw(
        &self,
        sess: &AzureSession,
        spec: AzReq<'_>,
        cancel: &CancellationToken,
    ) -> RusmitResult<reqwest::Response> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("Azure request cancelled"));
        }

        let (base_target_url, canonical_resource_path) =
            Self::build_request_url_and_resource(sess, spec.path);
        let ms_date = Utc::now().format("%a, %d %b %Y %H:%M:%S GMT").to_string();
        let mut x_ms_headers: Vec<(&str, &str)> = vec![
            ("x-ms-date", ms_date.as_str()),
            ("x-ms-version", AZURE_API_VERSION),
        ];
        x_ms_headers.extend_from_slice(spec.extra_x_ms);

        let content_len = (!spec.body.is_empty()).then_some(spec.body.len());
        let auth_header = Self::build_authorization_header(
            &sess.account,
            &sess.account_key_bytes,
            spec.method.as_str(),
            &canonical_resource_path,
            spec.query,
            &x_ms_headers,
            content_len,
            spec.content_type,
            spec.range,
        );

        let full_url = Self::format_azure_url(base_target_url, spec.query);
        self.log_transcript(
            TranscriptDirection::Outgoing,
            &format!("{} {}", spec.method.as_str(), full_url),
        );
        self.log_transcript(
            TranscriptDirection::Outgoing,
            &format!("Authorization: {auth_header}"),
        );

        let send_empty_body = matches!(spec.method, Method::PUT | Method::POST);
        let mut req = sess
            .client
            .request(spec.method, &full_url)
            .header("x-ms-date", &ms_date)
            .header("x-ms-version", AZURE_API_VERSION)
            .header("Authorization", &auth_header);
        if let Some(ct) = spec.content_type {
            req = req.header("Content-Type", ct);
        }
        if let Some(r) = spec.range {
            req = req.header("Range", r);
        }
        for (k, v) in spec.extra_x_ms {
            req = req.header(*k, *v);
        }
        if !spec.body.is_empty() {
            req = req.body(spec.body.clone());
        } else if send_empty_body {
            req = req.header("Content-Length", "0");
        }

        let resp = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(RusmitError::cancelled("Azure HTTP request cancelled")),
            r = req.send() => r.map_err(|e| map_reqwest_error("Azure request", e))?,
        };
        self.log_transcript(
            TranscriptDirection::Incoming,
            &format!("HTTP {}", resp.status().as_u16()),
        );
        Ok(resp)
    }

    async fn send_azure_request(
        &self,
        sess: &AzureSession,
        spec: AzReq<'_>,
        cancel: &CancellationToken,
    ) -> RusmitResult<(StatusCode, reqwest::header::HeaderMap, Vec<u8>)> {
        let resp = self.send_azure_request_raw(sess, spec, cancel).await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(RusmitError::cancelled("Azure response read cancelled")),
            r = resp.bytes() => r.map_err(|e| map_reqwest_error("Azure body", e))?,
        };
        Ok((status, headers, bytes.to_vec()))
    }

    async fn list_blob_containers(
        &self,
        sess: &AzureSession,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<VfsNode>> {
        let mut nodes = Vec::new();
        let mut marker: Option<String> = None;
        let empty = Bytes::new();
        loop {
            let mut query = vec![("comp", "list")];
            if let Some(ref m) = marker {
                query.push(("marker", m.as_str()));
            }
            let (status, _, body) = self
                .send_azure_request(
                    sess,
                    AzReq::new(Method::GET, "/", &empty).query(&query),
                    cancel,
                )
                .await?;
            if !status.is_success() {
                return Err(map_azure_error(status, &body));
            }
            let (mut page, next_marker) = parse_blob_containers_xml(&body)?;
            nodes.append(&mut page);
            match next_marker {
                Some(nm) if !nm.is_empty() => marker = Some(nm),
                _ => break,
            }
        }
        nodes.sort_by(VfsNode::compare_folders_first);
        Ok(nodes)
    }

    async fn list_blobs(
        &self,
        sess: &AzureSession,
        container: &str,
        prefix: &str,
        delimiter: Option<&str>,
        base_dir: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<(Vec<VfsNode>, Vec<String>)> {
        let mut nodes = Vec::new();
        let mut raw_names = Vec::new();
        let mut marker: Option<String> = None;
        let container_path = format!("/{container}");
        let empty = Bytes::new();

        loop {
            let mut query = vec![("restype", "container"), ("comp", "list")];
            if let Some(d) = delimiter {
                query.push(("delimiter", d));
            }
            if !prefix.is_empty() {
                query.push(("prefix", prefix));
            }
            if let Some(ref m) = marker {
                query.push(("marker", m.as_str()));
            }
            let (status, _, body) = self
                .send_azure_request(
                    sess,
                    AzReq::new(Method::GET, &container_path, &empty).query(&query),
                    cancel,
                )
                .await?;
            if !status.is_success() {
                return Err(map_azure_error(status, &body));
            }

            let parsed = parse_list_blobs_xml(&body)?;
            for bp in parsed.prefixes {
                let stripped = bp.strip_prefix(prefix).unwrap_or(&bp).trim_end_matches('/');
                if !stripped.is_empty() {
                    nodes.push(VfsNode::new(
                        stripped,
                        base_dir.join(stripped)?,
                        NodeKind::Folder,
                        0,
                    ));
                }
            }
            for blob in parsed.blobs {
                raw_names.push(blob.name.clone());
                let rel = blob.name.strip_prefix(prefix).unwrap_or(&blob.name);
                if rel.is_empty() || rel == ".keep" {
                    continue;
                }
                if rel.ends_with('/') {
                    let name = rel.trim_end_matches('/');
                    if !name.is_empty() && !nodes.iter().any(|n: &VfsNode| n.name == name) {
                        nodes.push(VfsNode::new(
                            name,
                            base_dir.join(name)?,
                            NodeKind::Folder,
                            0,
                        ));
                    }
                    continue;
                }
                let mut node = VfsNode::new(
                    rel,
                    base_dir.join(rel)?,
                    NodeKind::File,
                    blob.content_length,
                );
                node.modified_at = blob.last_modified;
                if let Some(etag) = blob.etag {
                    node.extended_attributes.insert("etag".to_string(), etag);
                }
                nodes.push(node);
            }
            match parsed.next_marker {
                Some(nm) if !nm.is_empty() => marker = Some(nm),
                _ => break,
            }
        }
        nodes.sort_by(VfsNode::compare_folders_first);
        Ok((nodes, raw_names))
    }

    async fn put_block_blob_small(
        &self,
        sess: &AzureSession,
        container: &str,
        blob_name: &str,
        bytes: Bytes,
        content_type: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        let len = bytes.len() as u64;
        let path = format!("/{container}/{blob_name}");
        let (status, _, body) = self
            .send_azure_request(
                sess,
                AzReq::new(Method::PUT, &path, &bytes)
                    .x_ms(&[("x-ms-blob-type", "BlockBlob")])
                    .content_type(content_type),
                cancel,
            )
            .await?;
        if !status.is_success() {
            return Err(map_azure_error(status, &body));
        }
        Ok(len)
    }

    async fn put_block(
        &self,
        sess: &AzureSession,
        path: &str,
        block_idx: usize,
        chunk: Bytes,
        cancel: &CancellationToken,
    ) -> RusmitResult<String> {
        let block_id = BASE64.encode(format!("{block_idx:09}"));
        let (status, _, body) = self
            .send_azure_request(
                sess,
                AzReq::new(Method::PUT, path, &chunk)
                    .query(&[("comp", "block"), ("blockid", &block_id)]),
                cancel,
            )
            .await?;
        if !status.is_success() {
            return Err(map_azure_error(status, &body));
        }
        Ok(block_id)
    }

    async fn put_block_list(
        &self,
        sess: &AzureSession,
        path: &str,
        block_ids: &[String],
        content_type: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let mut xml = String::from(r#"<?xml version="1.0" encoding="utf-8"?><BlockList>"#);
        for id in block_ids {
            xml.push_str(&format!("<Latest>{id}</Latest>"));
        }
        xml.push_str("</BlockList>");
        let xml_bytes = Bytes::from(xml);
        let (status, _, body) = self
            .send_azure_request(
                sess,
                AzReq::new(Method::PUT, path, &xml_bytes)
                    .query(&[("comp", "blocklist")])
                    .x_ms(&[("x-ms-blob-content-type", content_type)])
                    .content_type("application/xml"),
                cancel,
            )
            .await?;
        if !status.is_success() {
            return Err(map_azure_error(status, &body));
        }
        Ok(())
    }

    async fn upload_file_share_from_slice(
        &self,
        sess: &AzureSession,
        share: &str,
        rel_path: &str,
        bytes: &[u8],
        content_type: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        let path = format!("/{share}/{rel_path}");
        let total = bytes.len() as u64;
        let len_str = total.to_string();
        let empty = Bytes::new();
        let (status, _, resp_body) = self
            .send_azure_request(
                sess,
                AzReq::new(Method::PUT, &path, &empty).x_ms(&[
                    ("x-ms-type", "file"),
                    ("x-ms-content-length", &len_str),
                    ("x-ms-content-type", content_type),
                ]),
                cancel,
            )
            .await?;
        if !status.is_success() {
            return Err(map_azure_error(status, &resp_body));
        }

        let mut offset = 0usize;
        while offset < bytes.len() {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("Azure File Share upload cancelled"));
            }
            let end = (offset + self.block_size).min(bytes.len());
            let chunk = Bytes::copy_from_slice(&bytes[offset..end]);
            let range_hdr = format!("bytes={offset}-{}", end - 1);
            let (r_status, _, r_body) = self
                .send_azure_request(
                    sess,
                    AzReq::new(Method::PUT, &path, &chunk)
                        .query(&[("comp", "range")])
                        .x_ms(&[("x-ms-write", "update"), ("x-ms-range", &range_hdr)]),
                    cancel,
                )
                .await?;
            if !r_status.is_success() {
                return Err(map_azure_error(r_status, &r_body));
            }
            offset = end;
        }
        Ok(total)
    }

    async fn stat_blob_mode(
        &self,
        sess: &AzureSession,
        container: &str,
        key_opt: Option<String>,
        path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<VfsNode> {
        let empty = Bytes::new();
        let Some(key) = key_opt else {
            let c_path = format!("/{container}");
            let (status, _, body) = self
                .send_azure_request(
                    sess,
                    AzReq::new(Method::GET, &c_path, &empty).query(&[("restype", "container")]),
                    cancel,
                )
                .await?;
            if !status.is_success() {
                return Err(map_azure_error(status, &body));
            }
            return Ok(VfsNode::new(container, path.clone(), NodeKind::Folder, 0));
        };

        let b_path = format!("/{container}/{key}");
        let (status, headers, _) = self
            .send_azure_request(sess, AzReq::new(Method::HEAD, &b_path, &empty), cancel)
            .await?;
        if status.is_success() {
            let size = headers
                .get("content-length")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let mut node = VfsNode::new(
                path.file_name().unwrap_or(&key),
                path.clone(),
                NodeKind::File,
                size,
            );
            node.modified_at = headers
                .get("last-modified")
                .and_then(|v| v.to_str().ok())
                .and_then(parse_http_datetime);
            if let Some(etag) = headers.get("etag").and_then(|v| v.to_str().ok()) {
                node.extended_attributes
                    .insert("etag".to_string(), etag.trim_matches('"').to_string());
            }
            return Ok(node);
        }

        let prefix = format!("{}/", key.trim_matches('/'));
        let (nodes, _) = self
            .list_blobs(sess, container, &prefix, Some("/"), path, cancel)
            .await?;
        if !nodes.is_empty() {
            return Ok(VfsNode::new(
                path.file_name().unwrap_or(&key),
                path.clone(),
                NodeKind::Folder,
                0,
            ));
        }
        Err(RusmitError::not_found(format!(
            "Azure blob '{path}' not found"
        )))
    }

    async fn stat_file_share_mode(
        &self,
        sess: &AzureSession,
        share: &str,
        key_opt: Option<String>,
        path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<VfsNode> {
        let empty = Bytes::new();
        let Some(key) = key_opt else {
            let s_path = format!("/{share}");
            let (status, _, body) = self
                .send_azure_request(
                    sess,
                    AzReq::new(Method::HEAD, &s_path, &empty).query(&[("restype", "share")]),
                    cancel,
                )
                .await?;
            if !status.is_success() {
                return Err(map_azure_error(status, &body));
            }
            return Ok(VfsNode::new(share, path.clone(), NodeKind::Folder, 0));
        };

        let f_path = format!("/{share}/{key}");
        let (status, headers, _) = self
            .send_azure_request(sess, AzReq::new(Method::HEAD, &f_path, &empty), cancel)
            .await?;
        if status.is_success() {
            let size = headers
                .get("content-length")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            return Ok(VfsNode::new(
                path.file_name().unwrap_or(&key),
                path.clone(),
                NodeKind::File,
                size,
            ));
        }
        let (d_status, _, d_body) = self
            .send_azure_request(
                sess,
                AzReq::new(Method::HEAD, &f_path, &empty).query(&[("restype", "directory")]),
                cancel,
            )
            .await?;
        if d_status.is_success() {
            return Ok(VfsNode::new(
                path.file_name().unwrap_or(&key),
                path.clone(),
                NodeKind::Folder,
                0,
            ));
        }
        Err(map_azure_error(d_status, &d_body))
    }

    async fn delete_blob_mode(
        &self,
        sess: &AzureSession,
        container: &str,
        key_opt: Option<String>,
        path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let empty = Bytes::new();
        let Some(key) = key_opt else {
            let c_path = format!("/{container}");
            let (status, _, body) = self
                .send_azure_request(
                    sess,
                    AzReq::new(Method::DELETE, &c_path, &empty).query(&[("restype", "container")]),
                    cancel,
                )
                .await?;
            if !status.is_success() {
                return Err(map_azure_error(status, &body));
            }
            return Ok(());
        };

        let b_path = format!("/{container}/{key}");
        let (status, _, body) = self
            .send_azure_request(sess, AzReq::new(Method::DELETE, &b_path, &empty), cancel)
            .await?;
        if status.is_success() {
            return Ok(());
        }
        if status != StatusCode::NOT_FOUND {
            return Err(map_azure_error(status, &body));
        }
        let prefix = format!("{}/", key.trim_matches('/'));
        let (_, raw_names) = self
            .list_blobs(sess, container, &prefix, None, path, cancel)
            .await?;
        if raw_names.is_empty() {
            return Err(RusmitError::not_found(format!(
                "Azure blob or prefix '{path}' not found"
            )));
        }
        for name in raw_names {
            let item_path = format!("/{container}/{name}");
            let (ds, _, db) = self
                .send_azure_request(sess, AzReq::new(Method::DELETE, &item_path, &empty), cancel)
                .await?;
            if !ds.is_success() && ds != StatusCode::NOT_FOUND {
                return Err(map_azure_error(ds, &db));
            }
        }
        Ok(())
    }

    async fn delete_file_share_mode(
        &self,
        sess: &AzureSession,
        share: &str,
        key_opt: Option<String>,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let empty = Bytes::new();
        let Some(key) = key_opt else {
            let s_path = format!("/{share}");
            let (status, _, body) = self
                .send_azure_request(
                    sess,
                    AzReq::new(Method::DELETE, &s_path, &empty).query(&[("restype", "share")]),
                    cancel,
                )
                .await?;
            if !status.is_success() {
                return Err(map_azure_error(status, &body));
            }
            return Ok(());
        };

        let f_path = format!("/{share}/{key}");
        let (status, _, body) = self
            .send_azure_request(sess, AzReq::new(Method::DELETE, &f_path, &empty), cancel)
            .await?;
        if status.is_success() {
            return Ok(());
        }
        let (d_status, _, d_body) = self
            .send_azure_request(
                sess,
                AzReq::new(Method::DELETE, &f_path, &empty).query(&[("restype", "directory")]),
                cancel,
            )
            .await?;
        if d_status.is_success() {
            return Ok(());
        }
        Err(map_azure_error(
            status,
            if body.is_empty() { &d_body } else { &body },
        ))
    }

    async fn upload_file_share_known_len(
        &self,
        sess: &AzureSession,
        target: (&str, &str, u64),
        req: &TransferRequest,
        source: &mut (dyn AsyncRead + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        let (f_path, content_type, total_len) = target;
        let len_str = total_len.to_string();
        let empty = Bytes::new();
        let (status, _, resp_body) = self
            .send_azure_request(
                sess,
                AzReq::new(Method::PUT, f_path, &empty).x_ms(&[
                    ("x-ms-type", "file"),
                    ("x-ms-content-length", &len_str),
                    ("x-ms-content-type", content_type),
                ]),
                cancel,
            )
            .await?;
        if !status.is_success() {
            return Err(map_azure_error(status, &resp_body));
        }

        let mut offset = 0u64;
        loop {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled(
                    "Azure File Share upload_stream cancelled",
                ));
            }
            let chunk = read_chunk_or_eof(source, self.block_size, cancel).await?;
            if chunk.is_empty() {
                break;
            }
            let next_offset = offset.saturating_add(chunk.len() as u64);
            if next_offset > total_len {
                return Err(RusmitError::configuration_invalid(format!(
                    "Azure File Share stream exceeded declared total_size {total_len}"
                )));
            }
            let range_hdr = format!("bytes={offset}-{}", next_offset - 1);
            let chunk_bytes = Bytes::from(chunk);
            let (r_status, _, r_body) = self
                .send_azure_request(
                    sess,
                    AzReq::new(Method::PUT, f_path, &chunk_bytes)
                        .query(&[("comp", "range")])
                        .x_ms(&[("x-ms-write", "update"), ("x-ms-range", &range_hdr)]),
                    cancel,
                )
                .await?;
            if !r_status.is_success() {
                return Err(map_azure_error(r_status, &r_body));
            }
            offset = next_offset;
            if let Some(cb) = progress {
                cb(ProgressSnapshot {
                    bytes_transferred: offset,
                    total_bytes: Some(total_len),
                    items_completed: 0,
                    total_items: Some(1),
                    bytes_per_second: 0,
                    current_item: Some(req.remote_path.as_str().to_string()),
                });
            }
        }
        if offset != total_len {
            return Err(RusmitError::network_io(format!(
                "Azure File Share stream ended at {offset} bytes before declared total_size {total_len}"
            )));
        }
        Ok(offset)
    }

    async fn upload_file_share_stream(
        &self,
        sess: &AzureSession,
        target: (&str, &str, &str),
        req: &TransferRequest,
        source: &mut (dyn AsyncRead + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        let (container, key, content_type) = target;
        let uploaded = if let Some(total_len) = req.total_size {
            let f_path = format!("/{container}/{key}");
            self.upload_file_share_known_len(
                sess,
                (&f_path, content_type, total_len),
                req,
                source,
                progress,
                cancel,
            )
            .await?
        } else {
            let mut all = Vec::new();
            let mut scratch = [0u8; 64 * 1024];
            loop {
                let n = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(RusmitError::cancelled("Azure File Share upload_stream cancelled")),
                    r = source.read(&mut scratch) => r?,
                };
                if n == 0 {
                    break;
                }
                all.extend_from_slice(&scratch[..n]);
            }
            self.upload_file_share_from_slice(sess, container, key, &all, content_type, cancel)
                .await?
        };
        if let Some(cb) = progress {
            cb(ProgressSnapshot {
                bytes_transferred: uploaded,
                total_bytes: Some(uploaded),
                items_completed: 1,
                total_items: Some(1),
                bytes_per_second: 0,
                current_item: Some(req.remote_path.as_str().to_string()),
            });
        }
        Ok(uploaded)
    }

    async fn stream_block_blob_parts(
        &self,
        sess_and_target: (&AzureSession, &str, &str),
        initial: (Vec<u8>, Vec<u8>),
        req: &TransferRequest,
        source: &mut (dyn AsyncRead + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        let (sess, b_path, content_type) = sess_and_target;
        let mut block_ids = Vec::new();
        let mut total_uploaded = 0u64;
        let mut block_idx = 0usize;
        let mut current = initial.0;
        let mut next_opt = Some(initial.1);

        loop {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("Azure upload_stream cancelled"));
            }
            let chunk_len = current.len() as u64;
            let block_id = self
                .put_block(sess, b_path, block_idx, Bytes::from(current), cancel)
                .await?;
            block_ids.push(block_id);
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
            block_idx += 1;
            if let Some(n) = next_opt.take() {
                current = n;
            } else {
                let buf = read_chunk_or_eof(source, self.block_size, cancel).await?;
                if buf.is_empty() {
                    break;
                }
                current = buf;
            }
        }

        self.put_block_list(sess, b_path, &block_ids, content_type, cancel)
            .await?;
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

#[async_trait]
impl RemoteConnection for AzureConnection {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Azure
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
            return Err(RusmitError::cancelled("Azure connect cancelled"));
        }
        let account = creds.username.trim().to_string();
        let raw_key = creds.password_or_token.clone().unwrap_or_default();
        if account.is_empty() || raw_key.is_empty() {
            return Err(RusmitError::auth_failed(
                "Azure Storage requires account name (username) and Base64 SharedKey",
            ));
        }
        let account_key_bytes = BASE64.decode(raw_key.trim()).map_err(|e| {
            RusmitError::configuration_invalid(format!("invalid Base64 Azure account key: {e}"))
        })?;

        let trust_policy = if self.options.insecure_testbed {
            TlsTrustPolicy::InsecureTestbedOnly
        } else if let Some(ref fp) = self.options.pinned_fingerprint {
            TlsTrustPolicy::allow_fingerprint(fp)
        } else {
            creds.trust_policy.clone()
        };

        let (base_url, path_style) = resolve_azure_endpoint(creds, &account, self.mode)?;
        let client = build_http_client(&trust_policy, &self.options.deadline_policy)?;
        let sess = AzureSession {
            client,
            base_url,
            account,
            account_key_bytes,
            path_style,
            pwd: creds.initial_path.clone().unwrap_or_else(VfsPath::root),
        };

        let empty = Bytes::new();
        let (status, _, body) = self
            .send_azure_request(
                &sess,
                AzReq::new(Method::GET, "/", &empty)
                    .query(&[("comp", "list"), ("maxresults", "1")]),
                cancel,
            )
            .await?;
        if !status.is_success() {
            return Err(map_azure_error(status, &body));
        }
        match self.mode {
            AzureStorageMode::Blob => {
                let _ = parse_blob_containers_xml(&body)?;
            }
            AzureStorageMode::FileShares => {
                let _ = AzureShareParser::parse_shares_list_xml(&body)?;
            }
        }

        *self.session.write().await = Some(sess);
        Ok(())
    }

    async fn disconnect(&mut self) -> RusmitResult<()> {
        *self.session.write().await = None;
        Ok(())
    }

    async fn pwd(&self, cancel: &CancellationToken) -> RusmitResult<VfsPath> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("Azure pwd cancelled"));
        }
        Ok(self.require_session().await?.pwd)
    }

    async fn change_dir(&mut self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("Azure change_dir cancelled"));
        }
        if !path.is_root() {
            let _ = self.stat(path, cancel).await?;
        }
        let mut guard = self.session.write().await;
        let sess = guard.as_mut().ok_or_else(|| {
            RusmitError::configuration_invalid("Azure connection is not connected")
        })?;
        sess.pwd = path.clone();
        Ok(())
    }

    async fn list_dir(
        &self,
        path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<VfsNode>> {
        let sess = self.require_session().await?;
        match self.mode {
            AzureStorageMode::Blob => {
                if path.is_root() {
                    return self.list_blob_containers(&sess, cancel).await;
                }
                let (container, key_opt) = split_azure_path(path)?;
                let prefix = match key_opt {
                    Some(k) if !k.is_empty() => format!("{}/", k.trim_matches('/')),
                    _ => String::new(),
                };
                let (nodes, _) = self
                    .list_blobs(&sess, &container, &prefix, Some("/"), path, cancel)
                    .await?;
                Ok(nodes)
            }
            AzureStorageMode::FileShares => {
                let empty = Bytes::new();
                if path.is_root() {
                    let (status, _, body) = self
                        .send_azure_request(
                            &sess,
                            AzReq::new(Method::GET, "/", &empty).query(&[("comp", "list")]),
                            cancel,
                        )
                        .await?;
                    if !status.is_success() {
                        return Err(map_azure_error(status, &body));
                    }
                    let mut nodes = AzureShareParser::parse_shares_list_xml(&body)?;
                    nodes.sort_by(VfsNode::compare_folders_first);
                    return Ok(nodes);
                }
                let (share, sub_opt) = split_azure_path(path)?;
                let req_path = match sub_opt {
                    Some(s) if !s.is_empty() => format!("/{share}/{s}"),
                    _ => format!("/{share}"),
                };
                let (status, _, body) = self
                    .send_azure_request(
                        &sess,
                        AzReq::new(Method::GET, &req_path, &empty)
                            .query(&[("restype", "directory"), ("comp", "list")]),
                        cancel,
                    )
                    .await?;
                if !status.is_success() {
                    return Err(map_azure_error(status, &body));
                }
                let mut nodes = AzureShareParser::parse_directory_list_xml(&body, path)?;
                nodes.sort_by(VfsNode::compare_folders_first);
                Ok(nodes)
            }
        }
    }

    async fn stat(&self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<VfsNode> {
        let sess = self.require_session().await?;
        if path.is_root() {
            return Ok(VfsNode::new("/", VfsPath::root(), NodeKind::Folder, 0));
        }

        let (container, key_opt) = split_azure_path(path)?;
        match self.mode {
            AzureStorageMode::Blob => {
                self.stat_blob_mode(&sess, &container, key_opt, path, cancel)
                    .await
            }
            AzureStorageMode::FileShares => {
                self.stat_file_share_mode(&sess, &container, key_opt, path, cancel)
                    .await
            }
        }
    }

    async fn mkdir(
        &self,
        path: &VfsPath,
        _perms: Option<&FilePermissions>,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let sess = self.require_session().await?;
        let (container, key_opt) = split_azure_path(path)?;
        let empty = Bytes::new();
        match (self.mode, key_opt) {
            (AzureStorageMode::Blob, None) => {
                AzureShareParser::validate_container_name(&container)?;
                let c_path = format!("/{container}");
                let (status, _, body) = self
                    .send_azure_request(
                        &sess,
                        AzReq::new(Method::PUT, &c_path, &empty).query(&[("restype", "container")]),
                        cancel,
                    )
                    .await?;
                if !status.is_success() {
                    return Err(map_azure_error(status, &body));
                }
                Ok(())
            }
            (AzureStorageMode::Blob, Some(key)) => {
                let marker = format!("{}/.keep", key.trim_matches('/'));
                self.put_block_blob_small(
                    &sess,
                    &container,
                    &marker,
                    Bytes::new(),
                    "application/octet-stream",
                    cancel,
                )
                .await?;
                Ok(())
            }
            (AzureStorageMode::FileShares, None) => {
                AzureShareParser::validate_container_name(&container)?;
                let s_path = format!("/{container}");
                let (status, _, body) = self
                    .send_azure_request(
                        &sess,
                        AzReq::new(Method::PUT, &s_path, &empty).query(&[("restype", "share")]),
                        cancel,
                    )
                    .await?;
                if !status.is_success() {
                    return Err(map_azure_error(status, &body));
                }
                Ok(())
            }
            (AzureStorageMode::FileShares, Some(key)) => {
                let d_path = format!("/{container}/{key}");
                let (status, _, body) = self
                    .send_azure_request(
                        &sess,
                        AzReq::new(Method::PUT, &d_path, &empty).query(&[("restype", "directory")]),
                        cancel,
                    )
                    .await?;
                if !status.is_success() {
                    return Err(map_azure_error(status, &body));
                }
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
            return Err(RusmitError::cancelled("Azure upload cancelled"));
        }
        let sess = self.require_session().await?;
        let (container, key_opt) = split_azure_path(&req.remote_path)?;
        let key = key_opt.ok_or_else(|| {
            RusmitError::invalid_path("cannot upload file directly to Azure container/share root")
        })?;
        let content_type = MimeTypeRegistry::mime_for_path(Path::new(&key));

        match self.mode {
            AzureStorageMode::Blob => {
                if bytes.len() <= self.block_size {
                    self.put_block_blob_small(
                        &sess,
                        &container,
                        &key,
                        Bytes::copy_from_slice(bytes),
                        content_type,
                        cancel,
                    )
                    .await
                } else {
                    let b_path = format!("/{container}/{key}");
                    let mut block_ids = Vec::new();
                    for (idx, chunk) in bytes.chunks(self.block_size).enumerate() {
                        if cancel.is_cancelled() {
                            return Err(RusmitError::cancelled("Azure PutBlock cancelled"));
                        }
                        let id = self
                            .put_block(&sess, &b_path, idx, Bytes::copy_from_slice(chunk), cancel)
                            .await?;
                        block_ids.push(id);
                    }
                    self.put_block_list(&sess, &b_path, &block_ids, content_type, cancel)
                        .await?;
                    Ok(bytes.len() as u64)
                }
            }
            AzureStorageMode::FileShares => {
                self.upload_file_share_from_slice(
                    &sess,
                    &container,
                    &key,
                    bytes,
                    content_type,
                    cancel,
                )
                .await
            }
        }
    }

    async fn delete(&self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<()> {
        let sess = self.require_session().await?;
        let (container, key_opt) = split_azure_path(path)?;
        match self.mode {
            AzureStorageMode::Blob => {
                self.delete_blob_mode(&sess, &container, key_opt, path, cancel)
                    .await
            }
            AzureStorageMode::FileShares => {
                self.delete_file_share_mode(&sess, &container, key_opt, cancel)
                    .await
            }
        }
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
        let (src_container, src_key_opt) = split_azure_path(from)?;
        let src_key = src_key_opt
            .ok_or_else(|| RusmitError::invalid_path("cannot copy Azure container/share root"))?;
        let dest_path = to_dir.join(new_name)?;
        let (dst_container, dst_key_opt) = split_azure_path(&dest_path)?;
        let dst_key = dst_key_opt.ok_or_else(|| {
            RusmitError::invalid_path("destination Azure path must include object name")
        })?;

        let (src_url, _) =
            Self::build_request_url_and_resource(&sess, &format!("/{src_container}/{src_key}"));
        let dst_rel = format!("/{dst_container}/{dst_key}");

        let empty = Bytes::new();
        let (status, headers, body) = self
            .send_azure_request(
                &sess,
                AzReq::new(Method::PUT, &dst_rel, &empty).x_ms(&[("x-ms-copy-source", &src_url)]),
                cancel,
            )
            .await?;
        if !status.is_success() {
            return Err(map_azure_error(status, &body));
        }

        let mut copy_status = headers
            .get("x-ms-copy-status")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("success")
            .to_string();

        while copy_status.eq_ignore_ascii_case("pending") {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(RusmitError::cancelled("Azure copy poll cancelled")),
                _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
            }
            let (hs, h_hdrs, h_body) = self
                .send_azure_request(&sess, AzReq::new(Method::HEAD, &dst_rel, &empty), cancel)
                .await?;
            if !hs.is_success() {
                return Err(map_azure_error(hs, &h_body));
            }
            copy_status = h_hdrs
                .get("x-ms-copy-status")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("success")
                .to_string();
        }

        if !copy_status.eq_ignore_ascii_case("success") {
            return Err(RusmitError::network_io(format!(
                "Azure server-side copy ended with status '{copy_status}'"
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
            "Azure Storage does not support POSIX chmod attributes",
        ))
    }

    async fn resolve_symlink(
        &self,
        _path: &VfsPath,
        _cancel: &CancellationToken,
    ) -> RusmitResult<VfsPath> {
        Err(RusmitError::unsupported(
            "Azure Storage does not support POSIX symlinks",
        ))
    }

    async fn create_symlink(
        &self,
        _link_path: &VfsPath,
        _target: &VfsPath,
        _cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        Err(RusmitError::unsupported(
            "Azure Storage does not support POSIX symlinks",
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
            "Azure Storage does not support raw text commands",
        ))
    }

    async fn keep_alive(&self, cancel: &CancellationToken) -> RusmitResult<()> {
        let sess = self.require_session().await?;
        let empty = Bytes::new();
        let (status, _, body) = self
            .send_azure_request(
                &sess,
                AzReq::new(Method::GET, "/", &empty)
                    .query(&[("comp", "list"), ("maxresults", "1")]),
                cancel,
            )
            .await?;
        if !status.is_success() {
            return Err(map_azure_error(status, &body));
        }
        Ok(())
    }
}

#[async_trait]
impl StreamingRemoteConnection for AzureConnection {
    async fn download_stream(
        &self,
        req: &TransferRequest,
        sink: &mut (dyn AsyncWrite + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        req.validate()?;
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("Azure download_stream cancelled"));
        }
        let sess = self.require_session().await?;
        let (container, key_opt) = split_azure_path(&req.remote_path)?;
        let key = key_opt.ok_or_else(|| {
            RusmitError::invalid_path("cannot download Azure container/share root")
        })?;
        let path = format!("/{container}/{key}");
        let range_hdr = (req.byte_offset > 0).then(|| format!("bytes={}-", req.byte_offset));
        let empty = Bytes::new();

        let mut resp = self
            .send_azure_request_raw(
                &sess,
                AzReq::new(Method::GET, &path, &empty).range_opt(range_hdr.as_deref()),
                cancel,
            )
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let err_body = resp
                .bytes()
                .await
                .map_err(|e| map_reqwest_error("Azure download error body", e))?;
            return Err(map_azure_error(status, &err_body));
        }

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
                _ = cancel.cancelled() => return Err(RusmitError::cancelled("Azure download_stream cancelled")),
                c = resp.chunk() => c.map_err(|e| map_reqwest_error("Azure download chunk", e))?,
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
            return Err(RusmitError::cancelled("Azure upload_stream cancelled"));
        }
        let sess = self.require_session().await?;
        let (container, key_opt) = split_azure_path(&req.remote_path)?;
        let key = key_opt.ok_or_else(|| {
            RusmitError::invalid_path("cannot upload stream to Azure container/share root")
        })?;
        let content_type = MimeTypeRegistry::mime_for_path(Path::new(&key));

        if self.mode == AzureStorageMode::FileShares {
            return self
                .upload_file_share_stream(
                    &sess,
                    (&container, &key, content_type),
                    req,
                    source,
                    progress,
                    cancel,
                )
                .await;
        }

        let first = read_chunk_or_eof(source, self.block_size, cancel).await?;
        let second = if first.len() < self.block_size {
            Vec::new()
        } else {
            read_chunk_or_eof(source, self.block_size, cancel).await?
        };
        if first.len() < self.block_size || second.is_empty() {
            let uploaded = self
                .put_block_blob_small(
                    &sess,
                    &container,
                    &key,
                    Bytes::from(first),
                    content_type,
                    cancel,
                )
                .await?;
            if let Some(cb) = progress {
                cb(ProgressSnapshot {
                    bytes_transferred: uploaded,
                    total_bytes: Some(uploaded),
                    items_completed: 1,
                    total_items: Some(1),
                    bytes_per_second: 0,
                    current_item: Some(req.remote_path.as_str().to_string()),
                });
            }
            return Ok(uploaded);
        }

        let b_path = format!("/{container}/{key}");
        self.stream_block_blob_parts(
            (&sess, &b_path, content_type),
            (first, second),
            req,
            source,
            progress,
            cancel,
        )
        .await
    }
}

#[derive(Debug, Default)]
pub struct AzureShareParser;

impl AzureShareParser {
    pub fn validate_container_name(name: &str) -> RusmitResult<()> {
        let len = name.len();
        if !(3..=63).contains(&len)
            || name.starts_with('-')
            || name.ends_with('-')
            || name.contains("--")
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(RusmitError::configuration_invalid(format!(
                "invalid Azure container/share name '{name}'"
            )));
        }
        Ok(())
    }

    pub fn parse_shares_list_xml(body: &[u8]) -> RusmitResult<Vec<VfsNode>> {
        let text = std::str::from_utf8(body).map_err(|_| {
            RusmitError::malformed_response("Azure ListShares response is not valid UTF-8")
        })?;
        let mut reader = XmlReader::from_str(text);
        reader.config_mut().trim_text(true);

        let mut saw_root = false;
        let mut in_share = false;
        let mut current_tag = String::new();
        let mut name: Option<String> = None;
        let mut nodes = Vec::new();

        loop {
            match reader.read_event() {
                Ok(Event::Start(e)) => {
                    let local = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                    match local.as_str() {
                        "EnumerationResults" => saw_root = true,
                        "Share" => {
                            in_share = true;
                            name = None;
                        }
                        _ => current_tag = local,
                    }
                }
                Ok(Event::Text(t)) if in_share => {
                    if current_tag == "Name" {
                        name = Some(
                            t.unescape()
                                .map_err(|e| {
                                    RusmitError::malformed_response(format!("XML unescape: {e}"))
                                })?
                                .into_owned(),
                        );
                    }
                }
                Ok(Event::End(e)) => {
                    let local = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                    if local == "Share" && in_share {
                        in_share = false;
                        if let Some(share_name) = name.take() {
                            let p = VfsPath::root().join(&share_name)?;
                            nodes.push(VfsNode::new(share_name, p, NodeKind::Folder, 0));
                        }
                    }
                    current_tag.clear();
                }
                Ok(Event::Eof) => break,
                Err(e) => {
                    return Err(RusmitError::malformed_response(format!(
                        "malformed Azure ListShares XML: {e}"
                    )));
                }
                _ => {}
            }
        }

        if !saw_root {
            return Err(RusmitError::malformed_response(
                "Azure ListShares XML missing EnumerationResults element",
            ));
        }
        Ok(nodes)
    }

    pub fn parse_directory_list_xml(body: &[u8], base_dir: &VfsPath) -> RusmitResult<Vec<VfsNode>> {
        let text = std::str::from_utf8(body).map_err(|_| {
            RusmitError::malformed_response("Azure Share ListDirectories response is not UTF-8")
        })?;
        let mut reader = XmlReader::from_str(text);
        reader.config_mut().trim_text(true);

        let mut saw_root = false;
        let mut in_dir = false;
        let mut in_file = false;
        let mut current_tag = String::new();
        let mut item_name: Option<String> = None;
        let mut item_size: u64 = 0;
        let mut nodes = Vec::new();

        loop {
            match reader.read_event() {
                Ok(Event::Start(e)) => {
                    let local = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                    match local.as_str() {
                        "EnumerationResults" => saw_root = true,
                        "Directory" => {
                            in_dir = true;
                            item_name = None;
                        }
                        "File" => {
                            in_file = true;
                            item_name = None;
                            item_size = 0;
                        }
                        _ => current_tag = local,
                    }
                }
                Ok(Event::Text(t)) if in_dir || in_file => {
                    let val = t.unescape().map_err(|e| {
                        RusmitError::malformed_response(format!("XML unescape: {e}"))
                    })?;
                    if current_tag == "Name" {
                        item_name = Some(val.into_owned());
                    } else if current_tag == "Content-Length" && in_file {
                        item_size = val.parse::<u64>().map_err(|_| {
                            RusmitError::malformed_response(format!(
                                "invalid Azure File Share Content-Length '{val}'"
                            ))
                        })?;
                    }
                }
                Ok(Event::End(e)) => {
                    let local = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                    if local == "Directory" && in_dir {
                        in_dir = false;
                        if let Some(name) = item_name.take() {
                            let p = base_dir.join(&name)?;
                            nodes.push(VfsNode::new(name, p, NodeKind::Folder, 0));
                        }
                    } else if local == "File" && in_file {
                        in_file = false;
                        if let Some(name) = item_name.take() {
                            let p = base_dir.join(&name)?;
                            nodes.push(VfsNode::new(name, p, NodeKind::File, item_size));
                        }
                    }
                    current_tag.clear();
                }
                Ok(Event::Eof) => break,
                Err(e) => {
                    return Err(RusmitError::malformed_response(format!(
                        "malformed Azure Share directory XML: {e}"
                    )));
                }
                _ => {}
            }
        }

        if !saw_root {
            return Err(RusmitError::malformed_response(
                "Azure Share directory XML missing EnumerationResults element",
            ));
        }
        Ok(nodes)
    }
}

fn split_azure_path(path: &VfsPath) -> RusmitResult<(String, Option<String>)> {
    let segs = path.segments();
    let container = segs.first().ok_or_else(|| {
        RusmitError::invalid_path("Azure path must include container or share name")
    })?;
    let key = if segs.len() > 1 {
        Some(segs[1..].join("/"))
    } else {
        None
    };
    Ok(((*container).to_string(), key))
}

fn resolve_azure_endpoint(
    creds: &ConnectionCredentials,
    account: &str,
    mode: AzureStorageMode,
) -> RusmitResult<(String, bool)> {
    let raw = creds.host.trim();
    if raw.is_empty() {
        let svc = match mode {
            AzureStorageMode::Blob => "blob",
            AzureStorageMode::FileShares => "file",
        };
        return Ok((format!("https://{account}.{svc}.core.windows.net"), false));
    }

    if raw.starts_with("http://") || raw.starts_with("https://") {
        let mut parsed = Url::parse(raw).map_err(|e| {
            RusmitError::configuration_invalid(format!("invalid Azure URL '{raw}': {e}"))
        })?;
        if parsed.port().is_none() && creds.port != 0 && creds.port != 443 && creds.port != 80 {
            let _ = parsed.set_port(Some(creds.port));
        }
        let h = parsed.host_str().unwrap_or_default();
        let path_style = !h.ends_with(".core.windows.net");
        return Ok((
            parsed.as_str().trim_end_matches('/').to_string(),
            path_style,
        ));
    }

    let is_loopback = raw == "127.0.0.1" || raw == "localhost" || raw == "::1";
    let is_azure_cloud = raw.ends_with(".core.windows.net");
    let use_http = (matches!(creds.trust_policy, TlsTrustPolicy::InsecureTestbedOnly)
        && (is_loopback || creds.port == 10000 || creds.port == 80))
        || creds.port == 80;
    let scheme = if use_http { "http" } else { "https" };
    let port = if creds.port == 0 {
        if use_http { 80 } else { 443 }
    } else {
        creds.port
    };
    let host_part = if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
        raw.to_string()
    } else {
        format!("{raw}:{port}")
    };
    Ok((format!("{scheme}://{host_part}"), !is_azure_cloud))
}

fn percent_encode_uri_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for &b in path.as_bytes() {
        let keep = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/');
        if keep {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn percent_encode_query_component(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for &b in val.as_bytes() {
        let keep = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if keep {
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
        .map_err(|e| RusmitError::network_io(format!("failed to build Azure HTTP client: {e}")))
}

fn map_reqwest_error(context: &str, err: reqwest::Error) -> RusmitError {
    if err.is_timeout() {
        RusmitError::timeout(format!("{context} timed out: {err}"))
    } else {
        RusmitError::network_io(format!("{context} failed: {err}"))
    }
}

fn map_azure_error(status: StatusCode, body: &[u8]) -> RusmitError {
    let (code, message) = parse_azure_error_xml(body);
    let detail = if message.is_empty() {
        format!("Azure HTTP {}", status.as_u16())
    } else {
        message
    };

    let mut err = match code.as_deref() {
        Some("AuthenticationFailed") | Some("InvalidAuthenticationInfo") => {
            RusmitError::auth_failed(detail)
        }
        Some("AuthorizationFailure") => {
            if detail.to_ascii_lowercase().contains("authenticate") {
                RusmitError::auth_failed(detail)
            } else {
                RusmitError::permission_denied(detail)
            }
        }
        Some("AuthorizationPermissionMismatch") | Some("InsufficientAccountPermissions") => {
            RusmitError::permission_denied(detail)
        }
        Some("ContainerNotFound")
        | Some("BlobNotFound")
        | Some("ShareNotFound")
        | Some("ResourceNotFound")
        | Some("ParentNotFound") => RusmitError::not_found(detail),
        Some("ContainerAlreadyExists")
        | Some("ShareAlreadyExists")
        | Some("BlobAlreadyExists")
        | Some("ResourceAlreadyExists") => RusmitError::already_exists(detail),
        Some("InvalidXmlDocument") | Some("InvalidQueryParameterValue") => {
            RusmitError::malformed_response(detail)
        }
        Some("ServerBusy") | Some("OperationTimedOut") => RusmitError::rate_limited(None, detail),
        _ => match status {
            StatusCode::UNAUTHORIZED => RusmitError::auth_failed(detail),
            StatusCode::FORBIDDEN => RusmitError::permission_denied(detail),
            StatusCode::NOT_FOUND => RusmitError::not_found(detail),
            StatusCode::CONFLICT | StatusCode::PRECONDITION_FAILED => {
                RusmitError::already_exists(detail)
            }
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

fn parse_azure_error_xml(body: &[u8]) -> (Option<String>, String) {
    let text = String::from_utf8_lossy(body);
    let mut reader = XmlReader::from_str(&text);
    reader.config_mut().trim_text(true);
    let mut current_tag = String::new();
    let mut code = None;
    let mut message = String::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                current_tag = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
            }
            Ok(Event::Text(t)) => {
                let val = t.unescape().map(|s| s.into_owned()).unwrap_or_default();
                if current_tag == "Code" && code.is_none() {
                    code = Some(val);
                } else if current_tag == "Message" && message.is_empty() {
                    message = val;
                }
            }
            Ok(Event::End(_)) => current_tag.clear(),
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }
    (code, message)
}

fn parse_blob_containers_xml(body: &[u8]) -> RusmitResult<(Vec<VfsNode>, Option<String>)> {
    let text = std::str::from_utf8(body).map_err(|_| {
        RusmitError::malformed_response("Azure ListContainers response is not valid UTF-8")
    })?;
    let mut reader = XmlReader::from_str(text);
    reader.config_mut().trim_text(true);

    let mut saw_root = false;
    let mut in_container = false;
    let mut current_tag = String::new();
    let mut name: Option<String> = None;
    let mut last_mod: Option<DateTime<Utc>> = None;
    let mut next_marker: Option<String> = None;
    let mut nodes = Vec::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                match local.as_str() {
                    "EnumerationResults" => saw_root = true,
                    "Container" => {
                        in_container = true;
                        name = None;
                        last_mod = None;
                    }
                    _ => current_tag = local,
                }
            }
            Ok(Event::Text(t)) => {
                let val = t.unescape().map_err(|e| {
                    RusmitError::malformed_response(format!("Azure XML unescape: {e}"))
                })?;
                if in_container {
                    match current_tag.as_str() {
                        "Name" => name = Some(val.into_owned()),
                        "Last-Modified" => last_mod = parse_http_datetime(&val),
                        _ => {}
                    }
                } else if current_tag == "NextMarker" {
                    next_marker = Some(val.into_owned());
                }
            }
            Ok(Event::End(e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                if local == "Container" && in_container {
                    in_container = false;
                    if let Some(c_name) = name.take() {
                        let p = VfsPath::root().join(&c_name)?;
                        let mut node = VfsNode::new(c_name, p, NodeKind::Folder, 0);
                        node.modified_at = last_mod.take();
                        nodes.push(node);
                    }
                }
                current_tag.clear();
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(RusmitError::malformed_response(format!(
                    "malformed Azure ListContainers XML: {e}"
                )));
            }
            _ => {}
        }
    }

    if !saw_root {
        return Err(RusmitError::malformed_response(
            "Azure ListContainers XML missing EnumerationResults element",
        ));
    }
    Ok((nodes, next_marker))
}

#[derive(Debug, Default)]
struct ParsedAzureBlob {
    name: String,
    content_length: u64,
    last_modified: Option<DateTime<Utc>>,
    etag: Option<String>,
}

#[derive(Debug, Default)]
struct ParsedListBlobs {
    prefixes: Vec<String>,
    blobs: Vec<ParsedAzureBlob>,
    next_marker: Option<String>,
}

fn apply_blob_xml_text(
    tag: &str,
    val: String,
    in_blob: bool,
    in_prefix: bool,
    current_blob: &mut ParsedAzureBlob,
    out: &mut ParsedListBlobs,
) -> RusmitResult<()> {
    if in_blob {
        match tag {
            "Name" if current_blob.name.is_empty() => current_blob.name = val,
            "Content-Length" => {
                current_blob.content_length = val.parse::<u64>().map_err(|_| {
                    RusmitError::malformed_response(format!(
                        "invalid Azure blob Content-Length '{val}'"
                    ))
                })?;
            }
            "Last-Modified" => current_blob.last_modified = parse_http_datetime(&val),
            "Etag" => current_blob.etag = Some(val.trim_matches('"').to_string()),
            _ => {}
        }
    } else if in_prefix && tag == "Name" {
        out.prefixes.push(val);
    } else if tag == "NextMarker" {
        out.next_marker = Some(val);
    }
    Ok(())
}

fn parse_list_blobs_xml(body: &[u8]) -> RusmitResult<ParsedListBlobs> {
    let text = std::str::from_utf8(body).map_err(|_| {
        RusmitError::malformed_response("Azure ListBlobs response is not valid UTF-8")
    })?;
    let mut reader = XmlReader::from_str(text);
    reader.config_mut().trim_text(true);

    let mut out = ParsedListBlobs::default();
    let mut saw_root = false;
    let mut in_blob = false;
    let mut in_prefix = false;
    let mut current_blob = ParsedAzureBlob::default();
    let mut current_tag = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                match local.as_str() {
                    "EnumerationResults" => saw_root = true,
                    "Blob" => {
                        in_blob = true;
                        current_blob = ParsedAzureBlob::default();
                    }
                    "BlobPrefix" => in_prefix = true,
                    _ => current_tag = local,
                }
            }
            Ok(Event::Text(t)) => {
                let val = t
                    .unescape()
                    .map_err(|e| {
                        RusmitError::malformed_response(format!("Azure XML unescape: {e}"))
                    })?
                    .into_owned();
                apply_blob_xml_text(
                    &current_tag,
                    val,
                    in_blob,
                    in_prefix,
                    &mut current_blob,
                    &mut out,
                )?;
            }
            Ok(Event::End(e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                if local == "Blob" && in_blob {
                    in_blob = false;
                    if !current_blob.name.is_empty() {
                        out.blobs.push(std::mem::take(&mut current_blob));
                    }
                } else if local == "BlobPrefix" {
                    in_prefix = false;
                }
                current_tag.clear();
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(RusmitError::malformed_response(format!(
                    "malformed Azure ListBlobs XML: {e}"
                )));
            }
            _ => {}
        }
    }

    if !saw_root {
        return Err(RusmitError::malformed_response(
            "Azure ListBlobs XML missing EnumerationResults element",
        ));
    }
    Ok(out)
}

fn parse_http_datetime(raw: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc2822(raw)
        .or_else(|_| DateTime::parse_from_rfc3339(raw))
        .ok()
        .map(|d| d.with_timezone(&Utc))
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
            _ = cancel.cancelled() => return Err(RusmitError::cancelled("Azure stream read cancelled")),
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
    use rusmit_core::ErrorKind;

    #[test]
    fn constructors_modes_block_sizes_and_shared_key_signing_matrix() {
        let blob_conn = AzureConnection::default();
        assert_eq!(blob_conn.mode(), AzureStorageMode::Blob);
        assert_eq!(blob_conn.protocol(), ProtocolKind::Azure);
        assert!(blob_conn.as_streaming().is_some());

        let share_conn = AzureConnection::new_file_shares()
            .with_options(ConnectionOptions {
                insecure_testbed: true,
                ..ConnectionOptions::default()
            })
            .with_transcript(TranscriptSink::new("az-ut", 16))
            .with_block_size(64 * 1024)
            .expect("valid block size");
        assert_eq!(share_conn.mode(), AzureStorageMode::FileShares);
        assert!(share_conn.transcript().is_some());

        for bad_size in [0usize, 100 * 1024 * 1024 + 1] {
            assert_eq!(
                AzureConnection::new()
                    .with_block_size(bad_size)
                    .unwrap_err()
                    .kind,
                ErrorKind::ConfigurationInvalid
            );
        }

        let hdrs = [
            ("X-Ms-Version", "2021-08-06"),
            ("Content-Type", "text/plain"),
            ("x-ms-date", "Fri, 05 Dec 2026 00:00:00 GMT"),
        ];
        assert_eq!(
            AzureConnection::canonicalize_x_ms_headers(&hdrs),
            "x-ms-date:Fri, 05 Dec 2026 00:00:00 GMT\nx-ms-version:2021-08-06"
        );

        let sts = AzureConnection::build_string_to_sign(
            "devstoreaccount1",
            "GET",
            "/devstoreaccount1/",
            &[("comp", "list")],
            &[],
            None,
            None,
            None,
        );
        assert_eq!(
            sts,
            "GET\n\n\n\n\n\n\n\n\n\n\n\n/devstoreaccount1/devstoreaccount1/\ncomp:list"
        );

        let sts_put = AzureConnection::build_string_to_sign(
            "acct1",
            "put",
            "/c/file.txt",
            &[("comp", "range"), ("timeout", "30")],
            &hdrs,
            Some(128),
            Some("text/plain"),
            Some("bytes=0-127"),
        );
        assert!(sts_put.starts_with("PUT\n\n\n128\n\ntext/plain\n\n\n\n\n\nbytes=0-127\n"));
        assert!(sts_put.contains("/acct1/c/file.txt\ncomp:range\ntimeout:30"));

        let auth = AzureConnection::build_authorization_header(
            "devstoreaccount1",
            b"0123456789abcdef0123456789abcdef",
            "GET",
            "/devstoreaccount1/",
            &[("comp", "list")],
            &hdrs,
            None,
            None,
            None,
        );
        assert!(auth.starts_with("SharedKey devstoreaccount1:"));
    }

    #[test]
    fn endpoint_resolution_error_mapping_and_xml_parsers_matrix() {
        let mut creds = ConnectionCredentials {
            protocol: ProtocolKind::Azure,
            host: String::new(),
            port: 0,
            username: "acct".to_string(),
            password_or_token: None,
            initial_path: None,
            trust_policy: TlsTrustPolicy::default(),
        };
        assert_eq!(
            resolve_azure_endpoint(&creds, "acct", AzureStorageMode::Blob).unwrap(),
            ("https://acct.blob.core.windows.net".to_string(), false)
        );
        assert_eq!(
            resolve_azure_endpoint(&creds, "acct", AzureStorageMode::FileShares).unwrap(),
            ("https://acct.file.core.windows.net".to_string(), false)
        );

        creds.host = "http://127.0.0.1".to_string();
        creds.port = 10000;
        assert_eq!(
            resolve_azure_endpoint(&creds, "acct", AzureStorageMode::Blob).unwrap(),
            ("http://127.0.0.1:10000".to_string(), true)
        );
        creds.host = "127.0.0.1".to_string();
        creds.trust_policy = TlsTrustPolicy::InsecureTestbedOnly;
        assert_eq!(
            resolve_azure_endpoint(&creds, "acct", AzureStorageMode::FileShares).unwrap(),
            ("http://127.0.0.1:10000".to_string(), true)
        );

        for (status, code, msg, expected) in [
            (
                StatusCode::FORBIDDEN,
                "AuthenticationFailed",
                "bad sig",
                ErrorKind::AuthenticationFailed,
            ),
            (
                StatusCode::FORBIDDEN,
                "AuthorizationFailure",
                "failed to authenticate",
                ErrorKind::AuthenticationFailed,
            ),
            (
                StatusCode::FORBIDDEN,
                "AuthorizationFailure",
                "not permitted",
                ErrorKind::PermissionDenied,
            ),
            (
                StatusCode::NOT_FOUND,
                "BlobNotFound",
                "missing",
                ErrorKind::NotFound,
            ),
            (
                StatusCode::CONFLICT,
                "ContainerAlreadyExists",
                "exists",
                ErrorKind::AlreadyExists,
            ),
            (
                StatusCode::BAD_REQUEST,
                "InvalidXmlDocument",
                "bad xml",
                ErrorKind::MalformedResponse,
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "ServerBusy",
                "busy",
                ErrorKind::RateLimited {
                    retry_after_ms: None,
                },
            ),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Unknown",
                "",
                ErrorKind::NetworkIo,
            ),
        ] {
            let xml = format!("<Error><Code>{code}</Code><Message>{msg}</Message></Error>");
            let err = map_azure_error(status, xml.as_bytes());
            assert_eq!(err.kind, expected);
            assert_eq!(err.protocol_code.as_deref(), Some(code));
        }

        assert!(AzureShareParser::validate_container_name("smoke-container-1").is_ok());
        for bad in ["ab", "-lead", "trail-", "double--dash", "Invalid_Name"] {
            assert_eq!(
                AzureShareParser::validate_container_name(bad)
                    .unwrap_err()
                    .kind,
                ErrorKind::ConfigurationInvalid
            );
        }

        let containers_xml = br#"<EnumerationResults><Containers><Container><Name>alpha</Name><Properties><Last-Modified>Fri, 05 Dec 2026 00:00:00 GMT</Last-Modified></Properties></Container></Containers><NextMarker>m2</NextMarker></EnumerationResults>"#;
        let (containers, marker) = parse_blob_containers_xml(containers_xml).expect("containers");
        assert_eq!(containers.len(), 1);
        assert_eq!(marker.as_deref(), Some("m2"));

        let blobs_xml = br#"<EnumerationResults><Blobs><BlobPrefix><Name>docs/</Name></BlobPrefix><Blob><Name>a.txt</Name><Properties><Content-Length>9</Content-Length><Etag>"e1"</Etag></Properties></Blob></Blobs><NextMarker>n1</NextMarker></EnumerationResults>"#;
        let blobs = parse_list_blobs_xml(blobs_xml).expect("blobs");
        assert_eq!(blobs.prefixes, vec!["docs/"]);
        assert_eq!(blobs.blobs[0].content_length, 9);
        assert_eq!(blobs.next_marker.as_deref(), Some("n1"));

        let shares_xml = br#"<EnumerationResults><Shares><Share><Name>team-share</Name></Share></Shares></EnumerationResults>"#;
        let shares = AzureShareParser::parse_shares_list_xml(shares_xml).expect("shares");
        assert_eq!(shares[0].name, "team-share");

        let dir_xml = br#"<EnumerationResults><Entries><Directory><Name>docs</Name></Directory><File><Name>notes.txt</Name><Properties><Content-Length>42</Content-Length></Properties></File></Entries></EnumerationResults>"#;
        let entries = AzureShareParser::parse_directory_list_xml(
            dir_xml,
            &VfsPath::parse("/team-share").unwrap(),
        )
        .expect("entries");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].size_bytes, 42);
        assert_eq!(
            AzureShareParser::parse_shares_list_xml(b"<EnumerationResults><Broken")
                .unwrap_err()
                .kind,
            ErrorKind::MalformedResponse
        );
    }

    #[tokio::test]
    async fn disconnected_and_unsupported_operation_guards() {
        let conn = AzureConnection::new();
        let cancel = CancellationToken::new();
        let root = VfsPath::root();
        let perms = FilePermissions {
            mode: Some(0o644),
            ..FilePermissions::default()
        };
        assert_eq!(
            conn.pwd(&cancel).await.unwrap_err().kind,
            ErrorKind::ConfigurationInvalid
        );
        assert_eq!(
            conn.change_attributes(&root, &perms, &cancel)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::UnsupportedOperation
        );
        assert_eq!(
            conn.resolve_symlink(&root, &cancel).await.unwrap_err().kind,
            ErrorKind::UnsupportedOperation
        );
        assert_eq!(
            conn.create_symlink(&root, &root, &cancel)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::UnsupportedOperation
        );
        assert_eq!(
            conn.raw_command("NOOP", &cancel).await.unwrap_err().kind,
            ErrorKind::UnsupportedOperation
        );
        let pub_url = conn
            .public_url(
                "https://acct.blob.core.windows.net",
                &VfsPath::parse("/c/my file.txt").unwrap(),
            )
            .await
            .expect("public url");
        assert_eq!(
            pub_url,
            "https://acct.blob.core.windows.net/c/my%20file.txt"
        );
    }
}
