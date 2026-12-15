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
use md5::{Digest, Md5};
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
use std::net::Ipv4Addr;
use std::path::Path;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::RwLock;
use url::Url;

pub const MIN_S3_PART_SIZE: u64 = 5 * 1024 * 1024;
pub const MAX_S3_PART_SIZE: u64 = 5 * 1024 * 1024 * 1024;
pub const DEFAULT_S3_PART_SIZE: u64 = 8 * 1024 * 1024;

type HmacSha256 = Hmac<Sha256>;

pub fn is_valid_bucket_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if !(3..=63).contains(&bytes.len()) {
        return false;
    }
    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    if !(last.is_ascii_lowercase() || last.is_ascii_digit()) {
        return false;
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return false;
    }
    if name.contains("..") || name.contains(".-") || name.contains("-.") {
        return false;
    }
    if name.parse::<Ipv4Addr>().is_ok() {
        return false;
    }
    true
}

pub fn validate_bucket_name(name: &str) -> RusmitResult<()> {
    if !is_valid_bucket_name(name) {
        return Err(RusmitError::configuration_invalid(format!(
            "invalid S3 bucket name '{name}'"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigV4SignedHeaders {
    pub amz_date: String,
    pub payload_hash: String,
    pub security_token: Option<String>,
    pub signed_headers: String,
    pub authorization: String,
}

#[derive(Debug, Default)]
pub struct SigV4Signer;

impl SigV4Signer {
    pub fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
        let mut out = String::with_capacity(input.len());
        for &b in input.as_bytes() {
            let is_unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
            if is_unreserved || (!encode_slash && b == b'/') {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{:02X}", b));
            }
        }
        out
    }

    pub fn canonical_uri_from_path(raw_path: &str) -> String {
        if raw_path.is_empty() || raw_path == "/" {
            "/".to_string()
        } else {
            let encoded = Self::aws_uri_encode(raw_path, false);
            if encoded.starts_with('/') {
                encoded
            } else {
                format!("/{encoded}")
            }
        }
    }

    pub fn canonical_query_map(params: &[(String, String)]) -> BTreeMap<String, String> {
        let mut encoded = BTreeMap::new();
        for (k, v) in params {
            encoded.insert(Self::aws_uri_encode(k, true), Self::aws_uri_encode(v, true));
        }
        encoded
    }

    pub fn canonical_request(
        method: &str,
        canonical_uri: &str,
        query_params: &BTreeMap<String, String>,
        headers: &BTreeMap<String, String>,
        payload_hash: &str,
    ) -> String {
        let query = query_params
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&");

        let mut normalized_headers = BTreeMap::new();
        for (k, v) in headers {
            let lk = k.trim().to_ascii_lowercase();
            let lv = collapse_whitespace(v.trim());
            normalized_headers.insert(lk, lv);
        }

        let mut canonical_headers = String::new();
        let mut signed_headers = Vec::with_capacity(normalized_headers.len());
        for (lk, lv) in normalized_headers {
            canonical_headers.push_str(&format!("{lk}:{lv}\n"));
            signed_headers.push(lk);
        }

        format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            method.to_ascii_uppercase(),
            canonical_uri,
            query,
            canonical_headers,
            signed_headers.join(";"),
            payload_hash
        )
    }

    #[expect(clippy::too_many_arguments, reason = "preserve public API signature")]
    pub fn sign_request(
        method: &str,
        canonical_uri: &str,
        raw_query_params: &[(String, String)],
        extra_headers: &BTreeMap<String, String>,
        host_header: &str,
        payload_hash: &str,
        access_key: &str,
        secret_key: &str,
        session_token: Option<&str>,
        region: &str,
        service: &str,
        now: DateTime<Utc>,
    ) -> SigV4SignedHeaders {
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();

        let mut headers = BTreeMap::new();
        for (k, v) in extra_headers {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
        headers.insert("host".to_string(), host_header.to_string());
        headers.insert("x-amz-date".to_string(), amz_date.clone());
        headers.insert("x-amz-content-sha256".to_string(), payload_hash.to_string());
        if let Some(tok) = session_token {
            headers.insert("x-amz-security-token".to_string(), tok.to_string());
        }

        let query_map = Self::canonical_query_map(raw_query_params);
        let canonical_req =
            Self::canonical_request(method, canonical_uri, &query_map, &headers, payload_hash);
        let signed_headers_list: Vec<String> = headers.keys().cloned().collect();
        let signed_headers = signed_headers_list.join(";");

        let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
        let canonical_req_hash = hex::encode(Sha256::digest(canonical_req.as_bytes()));
        let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_req_hash}");

        let signature =
            derive_sigv4_signature(secret_key, &date_stamp, region, service, &string_to_sign);

        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
        );

        SigV4SignedHeaders {
            amz_date,
            payload_hash: payload_hash.to_string(),
            security_token: session_token.map(ToString::to_string),
            signed_headers,
            authorization,
        }
    }

    #[expect(clippy::too_many_arguments, reason = "preserve public API signature")]
    pub fn presign_url(
        base_url: &str,
        method: &str,
        raw_path: &str,
        extra_query: &[(String, String)],
        access_key: &str,
        secret_key: &str,
        session_token: Option<&str>,
        region: &str,
        service: &str,
        expires_secs: u64,
        now: DateTime<Utc>,
    ) -> RusmitResult<String> {
        if expires_secs == 0 || expires_secs > 604_800 {
            return Err(RusmitError::configuration_invalid(format!(
                "presigned URL expiry {expires_secs}s out of range [1, 604800]"
            )));
        }
        let parsed = Url::parse(base_url).map_err(|e| {
            RusmitError::configuration_invalid(format!("invalid S3 base URL '{base_url}': {e}"))
        })?;
        let host_header = host_header_from_url(&parsed)?;
        let canonical_uri = Self::canonical_uri_from_path(raw_path);

        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();
        let scope = format!("{date_stamp}/{region}/{service}/aws4_request");

        let mut query_params = extra_query.to_vec();
        query_params.push((
            "X-Amz-Algorithm".to_string(),
            "AWS4-HMAC-SHA256".to_string(),
        ));
        query_params.push((
            "X-Amz-Credential".to_string(),
            format!("{access_key}/{scope}"),
        ));
        query_params.push(("X-Amz-Date".to_string(), amz_date.clone()));
        query_params.push(("X-Amz-Expires".to_string(), expires_secs.to_string()));
        query_params.push(("X-Amz-SignedHeaders".to_string(), "host".to_string()));
        if let Some(tok) = session_token {
            query_params.push(("X-Amz-Security-Token".to_string(), tok.to_string()));
        }

        let encoded_query = Self::canonical_query_map(&query_params);
        let mut headers = BTreeMap::new();
        headers.insert("host".to_string(), host_header);

        let canonical_req = Self::canonical_request(
            method,
            &canonical_uri,
            &encoded_query,
            &headers,
            "UNSIGNED-PAYLOAD",
        );
        let canonical_req_hash = hex::encode(Sha256::digest(canonical_req.as_bytes()));
        let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_req_hash}");
        let signature =
            derive_sigv4_signature(secret_key, &date_stamp, region, service, &string_to_sign);

        let mut qs_parts: Vec<String> = encoded_query
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        qs_parts.push(format!("X-Amz-Signature={signature}"));

        let base_trimmed = base_url.trim_end_matches('/');
        Ok(format!(
            "{base_trimmed}{canonical_uri}?{}",
            qs_parts.join("&")
        ))
    }
}

fn collapse_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_space = false;
    for ch in s.chars() {
        if ch == ' ' || ch == '\t' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn derive_sigv4_signature(
    secret_key: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
    string_to_sign: &str,
) -> String {
    let k_date = hmac_sha256(
        format!("AWS4{secret_key}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()))
}

fn host_header_from_url(url: &Url) -> RusmitResult<String> {
    let host = url
        .host_str()
        .ok_or_else(|| RusmitError::configuration_invalid(format!("URL '{url}' has no host")))?;
    match url.port() {
        Some(port) => Ok(format!("{host}:{port}")),
        None => Ok(host.to_string()),
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AwsProfileCredentials {
    pub profile_name: String,
    pub access_key_id: Option<String>,
    pub secret_access_key: Option<String>,
    pub session_token: Option<String>,
    pub region: Option<String>,
    pub role_arn: Option<String>,
    pub source_profile: Option<String>,
    pub endpoint_url: Option<String>,
}

#[derive(Debug, Default)]
pub struct AwsCredentialsLoader;

impl AwsCredentialsLoader {
    pub fn parse_ini_files(
        credentials_ini: Option<&str>,
        config_ini: Option<&str>,
    ) -> RusmitResult<BTreeMap<String, AwsProfileCredentials>> {
        let mut profiles: BTreeMap<String, AwsProfileCredentials> = BTreeMap::new();
        if let Some(cfg) = config_ini {
            Self::merge_ini_into(&mut profiles, cfg, true)?;
        }
        if let Some(creds) = credentials_ini {
            Self::merge_ini_into(&mut profiles, creds, false)?;
        }
        Ok(profiles)
    }

    fn merge_ini_into(
        profiles: &mut BTreeMap<String, AwsProfileCredentials>,
        text: &str,
        strip_profile_prefix: bool,
    ) -> RusmitResult<()> {
        let mut current_profile: Option<String> = None;
        for (line_idx, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') {
                if !line.ends_with(']') {
                    return Err(RusmitError::malformed_response(format!(
                        "malformed AWS INI section header at line {}",
                        line_idx + 1
                    )));
                }
                let inner = line[1..line.len() - 1].trim();
                let name = if strip_profile_prefix {
                    inner.strip_prefix("profile ").unwrap_or(inner).trim()
                } else {
                    inner
                };
                if name.is_empty() {
                    return Err(RusmitError::malformed_response(format!(
                        "empty AWS INI profile name at line {}",
                        line_idx + 1
                    )));
                }
                profiles
                    .entry(name.to_string())
                    .or_insert_with(|| AwsProfileCredentials {
                        profile_name: name.to_string(),
                        ..Default::default()
                    });
                current_profile = Some(name.to_string());
                continue;
            }

            let Some((raw_k, raw_v)) = line.split_once('=') else {
                return Err(RusmitError::malformed_response(format!(
                    "malformed AWS INI assignment at line {}",
                    line_idx + 1
                )));
            };
            let Some(ref prof_name) = current_profile else {
                return Err(RusmitError::malformed_response(format!(
                    "AWS INI key outside section at line {}",
                    line_idx + 1
                )));
            };
            let key = raw_k.trim().to_ascii_lowercase();
            let val = raw_v.trim().to_string();
            let entry =
                profiles
                    .entry(prof_name.clone())
                    .or_insert_with(|| AwsProfileCredentials {
                        profile_name: prof_name.clone(),
                        ..Default::default()
                    });
            match key.as_str() {
                "aws_access_key_id" => entry.access_key_id = Some(val),
                "aws_secret_access_key" => entry.secret_access_key = Some(val),
                "aws_session_token" => entry.session_token = Some(val),
                "region" => entry.region = Some(val),
                "role_arn" => entry.role_arn = Some(val),
                "source_profile" => entry.source_profile = Some(val),
                "endpoint_url" => entry.endpoint_url = Some(val),
                _ => {}
            }
        }
        Ok(())
    }

    pub fn load_from_paths(
        credentials_path: Option<&Path>,
        config_path: Option<&Path>,
        profile: &str,
    ) -> RusmitResult<AwsProfileCredentials> {
        let creds_text = match credentials_path {
            Some(p) if p.exists() => Some(std::fs::read_to_string(p)?),
            _ => None,
        };
        let cfg_text = match config_path {
            Some(p) if p.exists() => Some(std::fs::read_to_string(p)?),
            _ => None,
        };
        let profiles = Self::parse_ini_files(creds_text.as_deref(), cfg_text.as_deref())?;
        profiles.get(profile).cloned().ok_or_else(|| {
            RusmitError::configuration_invalid(format!(
                "AWS profile '{profile}' not found in credentials/config"
            ))
        })
    }

    pub fn load_default_profile(profile: &str) -> RusmitResult<AwsProfileCredentials> {
        let home = std::env::var_os("HOME").ok_or_else(|| {
            RusmitError::configuration_invalid("HOME environment variable is not set")
        })?;
        let aws_dir = Path::new(&home).join(".aws");
        let creds_path = aws_dir.join("credentials");
        let config_path = aws_dir.join("config");
        Self::load_from_paths(Some(&creds_path), Some(&config_path), profile)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StsTemporaryCredentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: String,
    pub expiration: Option<String>,
}

struct S3Req<'a> {
    method: Method,
    bucket: Option<&'a str>,
    key: Option<&'a str>,
    query: &'a [(String, String)],
    extra_headers: &'a BTreeMap<String, String>,
    body: Bytes,
}

impl<'a> S3Req<'a> {
    fn new(method: Method, bucket: Option<&'a str>, key: Option<&'a str>) -> Self {
        static EMPTY_HDRS: BTreeMap<String, String> = BTreeMap::new();
        Self {
            method,
            bucket,
            key,
            query: &[],
            extra_headers: &EMPTY_HDRS,
            body: Bytes::new(),
        }
    }

    fn query(mut self, query: &'a [(String, String)]) -> Self {
        self.query = query;
        self
    }

    fn headers(mut self, headers: &'a BTreeMap<String, String>) -> Self {
        self.extra_headers = headers;
        self
    }

    fn body(mut self, body: Bytes) -> Self {
        self.body = body;
        self
    }
}
#[derive(Debug, Clone)]
struct S3Session {
    client: Client,
    base_url: String,
    host_header: String,
    access_key: String,
    secret_key: String,
    session_token: Option<String>,
    region: String,
    use_path_style: bool,
    pwd: VfsPath,
}

#[derive(Debug)]
pub struct S3Connection {
    protocol: ProtocolKind,
    options: ConnectionOptions,
    part_size: u64,
    region_override: Option<String>,
    use_path_style_override: Option<bool>,
    session_token_override: Option<String>,
    transcript: Option<TranscriptSink>,
    session: RwLock<Option<S3Session>>,
}

impl Default for S3Connection {
    fn default() -> Self {
        Self::new()
    }
}

impl S3Connection {
    pub fn new() -> Self {
        Self::with_protocol(ProtocolKind::S3)
    }

    pub fn with_protocol(protocol: ProtocolKind) -> Self {
        Self {
            protocol,
            options: ConnectionOptions::default(),
            part_size: DEFAULT_S3_PART_SIZE,
            region_override: None,
            use_path_style_override: None,
            session_token_override: None,
            transcript: None,
            session: RwLock::new(None),
        }
    }

    pub fn with_options(mut self, options: ConnectionOptions) -> Self {
        self.options = options;
        self
    }

    pub fn with_transcript(mut self, transcript: TranscriptSink) -> Self {
        self.transcript = Some(transcript);
        self
    }

    pub fn with_part_size(mut self, part_size: u64) -> RusmitResult<Self> {
        Self::validate_part_size(part_size)?;
        self.part_size = part_size;
        Ok(self)
    }

    pub fn with_region(mut self, region: impl Into<String>) -> Self {
        self.region_override = Some(region.into());
        self
    }

    pub fn with_session_token(mut self, token: impl Into<String>) -> Self {
        self.session_token_override = Some(token.into());
        self
    }

    pub fn with_path_style(mut self, use_path_style: bool) -> Self {
        self.use_path_style_override = Some(use_path_style);
        self
    }

    pub fn validate_part_size(part_size: u64) -> RusmitResult<()> {
        if !(MIN_S3_PART_SIZE..=MAX_S3_PART_SIZE).contains(&part_size) {
            return Err(RusmitError::configuration_invalid(format!(
                "S3 multipart part size {part_size} out of bounds [{MIN_S3_PART_SIZE}, {MAX_S3_PART_SIZE}]"
            )));
        }
        Ok(())
    }

    pub async fn generate_signed_url(
        &self,
        path: &VfsPath,
        expires_secs: u64,
    ) -> RusmitResult<String> {
        let sess = self.require_session().await?;
        let (bucket, key) = split_s3_path(path)?;
        let raw_path = match key {
            Some(ref k) => format!("/{bucket}/{k}"),
            None => format!("/{bucket}"),
        };
        let (url_base, canonical_path) = if sess.use_path_style {
            (sess.base_url.clone(), raw_path)
        } else {
            let parsed = Url::parse(&sess.base_url).map_err(|e| {
                RusmitError::configuration_invalid(format!("invalid S3 base URL: {e}"))
            })?;
            let host = parsed.host_str().unwrap_or_default();
            let port_part = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
            let vh_base = format!("{}://{bucket}.{host}{port_part}", parsed.scheme());
            let k_path = key
                .map(|k| format!("/{k}"))
                .unwrap_or_else(|| "/".to_string());
            (vh_base, k_path)
        };
        SigV4Signer::presign_url(
            &url_base,
            "GET",
            &canonical_path,
            &[],
            &sess.access_key,
            &sess.secret_key,
            sess.session_token.as_deref(),
            &sess.region,
            "s3",
            expires_secs,
            Utc::now(),
        )
    }

    async fn require_session(&self) -> RusmitResult<S3Session> {
        self.session
            .read()
            .await
            .clone()
            .ok_or_else(|| RusmitError::configuration_invalid("S3 connection is not connected"))
    }

    fn log_transcript(&self, dir: TranscriptDirection, line: &str) {
        if let Some(sink) = &self.transcript {
            sink.append(dir, line);
        }
    }

    fn build_target(
        sess: &S3Session,
        bucket: Option<&str>,
        key: Option<&str>,
    ) -> RusmitResult<(String, String, String)> {
        match bucket {
            None => {
                let uri = "/".to_string();
                let url = format!("{}/", sess.base_url.trim_end_matches('/'));
                Ok((url, uri, sess.host_header.clone()))
            }
            Some(b) => {
                validate_bucket_name(b)?;
                if sess.use_path_style {
                    let raw_path = match key {
                        Some(k) if !k.is_empty() => format!("/{b}/{k}"),
                        _ => format!("/{b}"),
                    };
                    let canonical_uri = SigV4Signer::canonical_uri_from_path(&raw_path);
                    let url = format!("{}{}", sess.base_url.trim_end_matches('/'), canonical_uri);
                    Ok((url, canonical_uri, sess.host_header.clone()))
                } else {
                    let parsed = Url::parse(&sess.base_url).map_err(|e| {
                        RusmitError::configuration_invalid(format!("invalid S3 base URL: {e}"))
                    })?;
                    let host = parsed.host_str().unwrap_or_default();
                    let port_part = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
                    let vh_host = format!("{b}.{host}{port_part}");
                    let raw_path = match key {
                        Some(k) if !k.is_empty() => format!("/{k}"),
                        _ => "/".to_string(),
                    };
                    let canonical_uri = SigV4Signer::canonical_uri_from_path(&raw_path);
                    let url = format!("{}://{}{}", parsed.scheme(), vh_host, canonical_uri);
                    Ok((url, canonical_uri, vh_host))
                }
            }
        }
    }

    async fn send_s3_request(
        &self,
        sess: &S3Session,
        req_spec: S3Req<'_>,
        cancel: &CancellationToken,
    ) -> RusmitResult<(StatusCode, reqwest::header::HeaderMap, Vec<u8>)> {
        let resp = self.send_s3_request_raw(sess, req_spec, cancel).await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(RusmitError::cancelled("S3 response read cancelled")),
            r = resp.bytes() => r.map_err(|e| map_reqwest_error("S3 response body", e))?,
        };
        Ok((status, headers, bytes.to_vec()))
    }

    async fn send_s3_request_raw(
        &self,
        sess: &S3Session,
        spec: S3Req<'_>,
        cancel: &CancellationToken,
    ) -> RusmitResult<reqwest::Response> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("S3 request cancelled"));
        }
        let (base_target_url, canonical_uri, host_hdr) =
            Self::build_target(sess, spec.bucket, spec.key)?;
        let payload_hash = hex::encode(Sha256::digest(&spec.body));
        let signed = SigV4Signer::sign_request(
            spec.method.as_str(),
            &canonical_uri,
            spec.query,
            spec.extra_headers,
            &host_hdr,
            &payload_hash,
            &sess.access_key,
            &sess.secret_key,
            sess.session_token.as_deref(),
            &sess.region,
            "s3",
            Utc::now(),
        );

        let full_url = if spec.query.is_empty() {
            base_target_url
        } else {
            let qs = SigV4Signer::canonical_query_map(spec.query)
                .into_iter()
                .map(|(k, v)| if v.is_empty() { k } else { format!("{k}={v}") })
                .collect::<Vec<_>>()
                .join("&");
            format!("{base_target_url}?{qs}")
        };

        self.log_transcript(
            TranscriptDirection::Outgoing,
            &format!("{} {}", spec.method.as_str(), full_url),
        );
        self.log_transcript(
            TranscriptDirection::Outgoing,
            &format!("Authorization: {}", signed.authorization),
        );
        if let Some(ref tok) = signed.security_token {
            self.log_transcript(
                TranscriptDirection::Outgoing,
                &format!("X-Amz-Security-Token: {tok}"),
            );
        }

        let mut req = sess
            .client
            .request(spec.method, &full_url)
            .header("Host", &host_hdr)
            .header("x-amz-date", &signed.amz_date)
            .header("x-amz-content-sha256", &signed.payload_hash)
            .header("Authorization", &signed.authorization);
        if let Some(ref tok) = signed.security_token {
            req = req.header("x-amz-security-token", tok);
        }
        for (k, v) in spec.extra_headers {
            req = req.header(k.as_str(), v.as_str());
        }
        if !spec.body.is_empty() {
            req = req.body(spec.body);
        }

        let resp = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(RusmitError::cancelled("S3 HTTP call cancelled")),
            r = req.send() => r.map_err(|e| map_reqwest_error("S3 request", e))?,
        };
        self.log_transcript(
            TranscriptDirection::Incoming,
            &format!("HTTP {}", resp.status().as_u16()),
        );
        Ok(resp)
    }

    fn append_listed_s3_page(
        parsed: ParsedListObjectsV2,
        prefix: &str,
        base_dir: &VfsPath,
        nodes: &mut Vec<VfsNode>,
        raw_keys: &mut Vec<String>,
    ) -> RusmitResult<Option<String>> {
        for cp in parsed.common_prefixes {
            let stripped = cp.strip_prefix(prefix).unwrap_or(&cp).trim_end_matches('/');
            if !stripped.is_empty() {
                nodes.push(VfsNode::new(
                    stripped,
                    base_dir.join(stripped)?,
                    NodeKind::Folder,
                    0,
                ));
            }
        }
        for obj in parsed.contents {
            raw_keys.push(obj.key.clone());
            if obj.key == prefix {
                continue;
            }
            let rel = obj.key.strip_prefix(prefix).unwrap_or(&obj.key);
            if rel.is_empty() {
                continue;
            }
            if rel.ends_with('/') {
                let name = rel.trim_end_matches('/');
                if !name.is_empty() && !nodes.iter().any(|n| n.name == name) {
                    nodes.push(VfsNode::new(
                        name,
                        base_dir.join(name)?,
                        NodeKind::Folder,
                        0,
                    ));
                }
                continue;
            }
            let mut node = VfsNode::new(rel, base_dir.join(rel)?, NodeKind::File, obj.size);
            node.modified_at = obj.last_modified;
            if let Some(etag) = obj.etag {
                node.extended_attributes.insert("etag".to_string(), etag);
            }
            nodes.push(node);
        }
        Ok(if parsed.is_truncated {
            parsed.next_continuation_token
        } else {
            None
        })
    }

    async fn list_objects_prefix(
        &self,
        sess: &S3Session,
        bucket: &str,
        prefix: &str,
        delimiter: Option<&str>,
        base_dir: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<(Vec<VfsNode>, Vec<String>)> {
        let mut nodes = Vec::new();
        let mut raw_keys = Vec::new();
        let mut continuation: Option<String> = None;

        loop {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("S3 list_objects cancelled"));
            }
            let mut query = vec![("list-type".to_string(), "2".to_string())];
            if !prefix.is_empty() {
                query.push(("prefix".to_string(), prefix.to_string()));
            }
            if let Some(d) = delimiter {
                query.push(("delimiter".to_string(), d.to_string()));
            }
            if let Some(ref tok) = continuation {
                query.push(("continuation-token".to_string(), tok.clone()));
            }

            let (status, _, body) = self
                .send_s3_request(
                    sess,
                    S3Req::new(Method::GET, Some(bucket), None).query(&query),
                    cancel,
                )
                .await?;
            if !status.is_success() {
                return Err(map_s3_error_response(status, &body));
            }
            let parsed = parse_list_objects_v2_xml(&body)?;
            match Self::append_listed_s3_page(parsed, prefix, base_dir, &mut nodes, &mut raw_keys)?
            {
                Some(next_tok) => continuation = Some(next_tok),
                None => break,
            }
        }

        nodes.sort_by(VfsNode::compare_folders_first);
        Ok((nodes, raw_keys))
    }

    async fn abort_multipart_upload_best_effort(
        &self,
        sess: &S3Session,
        bucket: &str,
        key: &str,
        upload_id: &str,
    ) {
        let fresh_cancel = CancellationToken::new();
        let query = vec![("uploadId".to_string(), upload_id.to_string())];
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            self.send_s3_request(
                sess,
                S3Req::new(Method::DELETE, Some(bucket), Some(key)).query(&query),
                &fresh_cancel,
            ),
        )
        .await;
    }

    async fn multipart_upload_from_slice(
        &self,
        sess: &S3Session,
        bucket: &str,
        key: &str,
        bytes: &[u8],
        content_type: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        let upload_id = self
            .create_multipart_upload(sess, bucket, key, content_type, cancel)
            .await?;

        let mut completed_parts = Vec::new();
        let mut offset = 0usize;
        let mut part_number = 1u32;

        while offset < bytes.len() {
            if cancel.is_cancelled() {
                self.abort_multipart_upload_best_effort(sess, bucket, key, &upload_id)
                    .await;
                return Err(RusmitError::cancelled("S3 multipart upload cancelled"));
            }
            let end = (offset + self.part_size as usize).min(bytes.len());
            let chunk = Bytes::copy_from_slice(&bytes[offset..end]);
            match self
                .upload_part(sess, (bucket, key, &upload_id), part_number, chunk, cancel)
                .await
            {
                Ok(etag) => completed_parts.push((part_number, etag)),
                Err(err) => {
                    self.abort_multipart_upload_best_effort(sess, bucket, key, &upload_id)
                        .await;
                    return Err(err);
                }
            }
            offset = end;
            part_number += 1;
        }

        if let Err(err) = self
            .complete_multipart_upload(sess, bucket, key, &upload_id, &completed_parts, cancel)
            .await
        {
            self.abort_multipart_upload_best_effort(sess, bucket, key, &upload_id)
                .await;
            return Err(err);
        }

        Ok(bytes.len() as u64)
    }

    async fn create_multipart_upload(
        &self,
        sess: &S3Session,
        bucket: &str,
        key: &str,
        content_type: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<String> {
        let mut hdrs = BTreeMap::new();
        hdrs.insert("content-type".to_string(), content_type.to_string());
        let query = vec![("uploads".to_string(), String::new())];
        let (status, _, body) = self
            .send_s3_request(
                sess,
                S3Req::new(Method::POST, Some(bucket), Some(key))
                    .query(&query)
                    .headers(&hdrs),
                cancel,
            )
            .await?;
        if !status.is_success() {
            return Err(map_s3_error_response(status, &body));
        }
        parse_initiate_multipart_xml(&body)
    }

    async fn upload_part(
        &self,
        sess: &S3Session,
        target: (&str, &str, &str),
        part_number: u32,
        chunk: Bytes,
        cancel: &CancellationToken,
    ) -> RusmitResult<String> {
        let (bucket, key, upload_id) = target;
        let query = vec![
            ("partNumber".to_string(), part_number.to_string()),
            ("uploadId".to_string(), upload_id.to_string()),
        ];
        let (status, headers, body) = self
            .send_s3_request(
                sess,
                S3Req::new(Method::PUT, Some(bucket), Some(key))
                    .query(&query)
                    .body(chunk),
                cancel,
            )
            .await?;
        if !status.is_success() {
            return Err(map_s3_error_response(status, &body));
        }
        headers
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim_matches('"').to_string())
            .ok_or_else(|| {
                RusmitError::malformed_response("S3 UploadPart response missing ETag header")
            })
    }

    async fn complete_multipart_upload(
        &self,
        sess: &S3Session,
        bucket: &str,
        key: &str,
        upload_id: &str,
        parts: &[(u32, String)],
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let mut xml = String::from("<CompleteMultipartUpload>");
        for (part_num, etag) in parts {
            xml.push_str(&format!(
                "<Part><PartNumber>{part_num}</PartNumber><ETag>\"{}\"</ETag></Part>",
                xml_escape(etag)
            ));
        }
        xml.push_str("</CompleteMultipartUpload>");

        let mut hdrs = BTreeMap::new();
        hdrs.insert("content-type".to_string(), "application/xml".to_string());
        let query = vec![("uploadId".to_string(), upload_id.to_string())];
        let (status, _, body) = self
            .send_s3_request(
                sess,
                S3Req::new(Method::POST, Some(bucket), Some(key))
                    .query(&query)
                    .headers(&hdrs)
                    .body(Bytes::from(xml)),
                cancel,
            )
            .await?;
        if !status.is_success() {
            return Err(map_s3_error_response(status, &body));
        }
        if contains_s3_error_element(&body) {
            return Err(map_s3_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &body,
            ));
        }
        Ok(())
    }

    async fn put_single_object(
        &self,
        sess: &S3Session,
        bucket: &str,
        key: &str,
        bytes: Bytes,
        content_type: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        let len = bytes.len() as u64;
        let mut hdrs = BTreeMap::new();
        hdrs.insert("content-type".to_string(), content_type.to_string());
        let (status, _, body) = self
            .send_s3_request(
                sess,
                S3Req::new(Method::PUT, Some(bucket), Some(key))
                    .headers(&hdrs)
                    .body(bytes),
                cancel,
            )
            .await?;
        if !status.is_success() {
            return Err(map_s3_error_response(status, &body));
        }
        Ok(len)
    }

    async fn batch_delete_keys(
        &self,
        sess: &S3Session,
        bucket: &str,
        keys: &[String],
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        for chunk in keys.chunks(1000) {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("S3 batch delete cancelled"));
            }
            let mut xml = String::from(
                r#"<?xml version="1.0" encoding="UTF-8"?><Delete><Quiet>true</Quiet>"#,
            );
            for k in chunk {
                xml.push_str(&format!("<Object><Key>{}</Key></Object>", xml_escape(k)));
            }
            xml.push_str("</Delete>");
            let md5_b64 = BASE64.encode(Md5::digest(xml.as_bytes()));

            let mut hdrs = BTreeMap::new();
            hdrs.insert("content-type".to_string(), "application/xml".to_string());
            hdrs.insert("content-md5".to_string(), md5_b64);
            let query = vec![("delete".to_string(), String::new())];
            let (status, _, body) = self
                .send_s3_request(
                    sess,
                    S3Req::new(Method::POST, Some(bucket), None)
                        .query(&query)
                        .headers(&hdrs)
                        .body(Bytes::from(xml)),
                    cancel,
                )
                .await?;
            if !status.is_success() {
                return Err(map_s3_error_response(status, &body));
            }
            if contains_s3_error_element(&body) {
                return Err(map_s3_error_response(StatusCode::BAD_REQUEST, &body));
            }
        }
        Ok(())
    }

    fn resolve_s3_credentials(
        &self,
        creds: &ConnectionCredentials,
        inferred_region: Option<String>,
    ) -> RusmitResult<(String, String, Option<String>, String)> {
        let mut access_key = creds.username.trim().to_string();
        let mut secret_key = creds.password_or_token.clone().unwrap_or_default();
        let mut session_token = self.session_token_override.clone();
        let mut region = self
            .region_override
            .clone()
            .or(inferred_region)
            .unwrap_or_else(|| "us-east-1".to_string());

        if (access_key.is_empty() || secret_key.is_empty())
            && let Some(profile_name) = &self.options.aws_profile
        {
            let prof = AwsCredentialsLoader::load_default_profile(profile_name)?;
            if access_key.is_empty() {
                access_key = prof.access_key_id.unwrap_or_default();
            }
            if secret_key.is_empty() {
                secret_key = prof.secret_access_key.unwrap_or_default();
            }
            if session_token.is_none() {
                session_token = prof.session_token;
            }
            if self.region_override.is_none()
                && let Some(r) = prof.region
            {
                region = r;
            }
        }

        if access_key.is_empty() || secret_key.is_empty() {
            return Err(RusmitError::auth_failed(
                "S3 requires access key ID and secret access key",
            ));
        }
        Ok((access_key, secret_key, session_token, region))
    }

    async fn stat_s3_key(
        &self,
        sess: &S3Session,
        bucket: &str,
        key: &str,
        path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<VfsNode> {
        let (status, headers, _) = self
            .send_s3_request(
                sess,
                S3Req::new(Method::HEAD, Some(bucket), Some(key)),
                cancel,
            )
            .await?;
        if status.is_success() {
            let size = headers
                .get("content-length")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let mut node = VfsNode::new(
                path.file_name().unwrap_or(key),
                path.clone(),
                NodeKind::File,
                size,
            );
            if let Some(lm) = headers
                .get("last-modified")
                .and_then(|v| v.to_str().ok())
                .and_then(parse_http_datetime)
            {
                node.modified_at = Some(lm);
            }
            if let Some(etag) = headers.get("etag").and_then(|v| v.to_str().ok()) {
                node.extended_attributes
                    .insert("etag".to_string(), etag.trim_matches('"').to_string());
            }
            return Ok(node);
        }

        let prefix = format!("{}/", key.trim_matches('/'));
        let query = vec![
            ("list-type".to_string(), "2".to_string()),
            ("delimiter".to_string(), "/".to_string()),
            ("prefix".to_string(), prefix),
            ("max-keys".to_string(), "1".to_string()),
        ];
        let (l_status, _, l_body) = self
            .send_s3_request(
                sess,
                S3Req::new(Method::GET, Some(bucket), None).query(&query),
                cancel,
            )
            .await?;
        if !l_status.is_success() {
            return Err(map_s3_error_response(l_status, &l_body));
        }
        let parsed = parse_list_objects_v2_xml(&l_body)?;
        if !parsed.contents.is_empty() || !parsed.common_prefixes.is_empty() {
            return Ok(VfsNode::new(
                path.file_name().unwrap_or(key),
                path.clone(),
                NodeKind::Folder,
                0,
            ));
        }
        Err(RusmitError::not_found(format!(
            "S3 object '{path}' not found"
        )))
    }

    async fn stream_multipart_parts(
        &self,
        sess_and_target: (&S3Session, &str, &str, &str),
        initial: (Vec<u8>, Vec<u8>),
        req: &TransferRequest,
        source: &mut (dyn AsyncRead + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        let (sess, bucket, key, content_type) = sess_and_target;
        let part_cap = self.part_size as usize;
        let upload_id = self
            .create_multipart_upload(sess, bucket, key, content_type, cancel)
            .await?;

        let mut parts: Vec<(u32, String)> = Vec::new();
        let mut total_uploaded = 0u64;
        let mut part_number = 1u32;
        let mut current = initial.0;
        let mut next_opt = Some(initial.1);

        loop {
            if cancel.is_cancelled() {
                self.abort_multipart_upload_best_effort(sess, bucket, key, &upload_id)
                    .await;
                return Err(RusmitError::cancelled("S3 upload_stream cancelled"));
            }
            let chunk_len = current.len() as u64;
            let etag = match self
                .upload_part(
                    sess,
                    (bucket, key, &upload_id),
                    part_number,
                    Bytes::from(current),
                    cancel,
                )
                .await
            {
                Ok(etag) => etag,
                Err(err) => {
                    self.abort_multipart_upload_best_effort(sess, bucket, key, &upload_id)
                        .await;
                    return Err(err);
                }
            };
            parts.push((part_number, etag));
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
            if let Some(next_buf) = next_opt.take() {
                current = next_buf;
            } else {
                match read_exact_or_eof(source, part_cap, cancel).await {
                    Ok(buf) if buf.is_empty() => break,
                    Ok(buf) => current = buf,
                    Err(err) => {
                        self.abort_multipart_upload_best_effort(sess, bucket, key, &upload_id)
                            .await;
                        return Err(err);
                    }
                }
            }
        }

        if let Err(err) = self
            .complete_multipart_upload(sess, bucket, key, &upload_id, &parts, cancel)
            .await
        {
            self.abort_multipart_upload_best_effort(sess, bucket, key, &upload_id)
                .await;
            return Err(err);
        }
        Ok(total_uploaded)
    }
}

#[async_trait]
impl RemoteConnection for S3Connection {
    fn protocol(&self) -> ProtocolKind {
        self.protocol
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
            return Err(RusmitError::cancelled("S3 connect cancelled"));
        }

        let (base_url, host_header, inferred_region, is_loopback_or_custom) =
            resolve_s3_endpoint(creds)?;
        let (access_key, secret_key, session_token, region) =
            self.resolve_s3_credentials(creds, inferred_region)?;

        let trust_policy = if self.options.insecure_testbed {
            TlsTrustPolicy::InsecureTestbedOnly
        } else if let Some(ref fp) = self.options.pinned_fingerprint {
            TlsTrustPolicy::allow_fingerprint(fp)
        } else {
            creds.trust_policy.clone()
        };

        let client = build_http_client(&trust_policy, &self.options.deadline_policy)?;
        let use_path_style = self
            .use_path_style_override
            .unwrap_or(is_loopback_or_custom || self.protocol == ProtocolKind::DreamObjects);

        let sess = S3Session {
            client,
            base_url,
            host_header,
            access_key,
            secret_key,
            session_token,
            region,
            use_path_style,
            pwd: creds.initial_path.clone().unwrap_or_else(VfsPath::root),
        };

        let (status, _, body) = self
            .send_s3_request(&sess, S3Req::new(Method::GET, None, None), cancel)
            .await?;
        if !status.is_success() {
            return Err(map_s3_error_response(status, &body));
        }
        let _ = parse_list_buckets_xml(&body)?;

        *self.session.write().await = Some(sess);
        Ok(())
    }

    async fn disconnect(&mut self) -> RusmitResult<()> {
        *self.session.write().await = None;
        Ok(())
    }

    async fn pwd(&self, cancel: &CancellationToken) -> RusmitResult<VfsPath> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("S3 pwd cancelled"));
        }
        Ok(self.require_session().await?.pwd)
    }

    async fn change_dir(&mut self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("S3 change_dir cancelled"));
        }
        if !path.is_root() {
            let _ = self.stat(path, cancel).await?;
        }
        let mut guard = self.session.write().await;
        let sess = guard
            .as_mut()
            .ok_or_else(|| RusmitError::configuration_invalid("S3 connection is not connected"))?;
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
            let (status, _, body) = self
                .send_s3_request(&sess, S3Req::new(Method::GET, None, None), cancel)
                .await?;
            if !status.is_success() {
                return Err(map_s3_error_response(status, &body));
            }
            let mut nodes = parse_list_buckets_xml(&body)?;
            nodes.sort_by(VfsNode::compare_folders_first);
            return Ok(nodes);
        }

        let (bucket, key_opt) = split_s3_path(path)?;
        let prefix = match key_opt {
            Some(k) if !k.is_empty() => format!("{}/", k.trim_matches('/')),
            _ => String::new(),
        };
        let (nodes, _) = self
            .list_objects_prefix(&sess, &bucket, &prefix, Some("/"), path, cancel)
            .await?;
        Ok(nodes)
    }

    async fn stat(&self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<VfsNode> {
        let sess = self.require_session().await?;
        if path.is_root() {
            return Ok(VfsNode::new("/", VfsPath::root(), NodeKind::Folder, 0));
        }

        let (bucket, key_opt) = split_s3_path(path)?;
        match key_opt {
            None => {
                let (status, _, body) = self
                    .send_s3_request(&sess, S3Req::new(Method::HEAD, Some(&bucket), None), cancel)
                    .await?;
                if !status.is_success() {
                    return Err(map_s3_error_response(status, &body));
                }
                Ok(VfsNode::new(&bucket, path.clone(), NodeKind::Folder, 0))
            }
            Some(key) => self.stat_s3_key(&sess, &bucket, &key, path, cancel).await,
        }
    }

    async fn mkdir(
        &self,
        path: &VfsPath,
        _perms: Option<&FilePermissions>,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let sess = self.require_session().await?;
        let (bucket, key_opt) = split_s3_path(path)?;
        match key_opt {
            None => {
                let body = if sess.region == "us-east-1" {
                    Bytes::new()
                } else {
                    Bytes::from(format!(
                        r#"<CreateBucketConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><LocationConstraint>{}</LocationConstraint></CreateBucketConfiguration>"#,
                        xml_escape(&sess.region)
                    ))
                };
                let (status, _, resp_body) = self
                    .send_s3_request(
                        &sess,
                        S3Req::new(Method::PUT, Some(&bucket), None).body(body),
                        cancel,
                    )
                    .await?;
                if !status.is_success() {
                    return Err(map_s3_error_response(status, &resp_body));
                }
                Ok(())
            }
            Some(key) => {
                let marker = format!("{}/", key.trim_matches('/'));
                let (status, _, resp_body) = self
                    .send_s3_request(
                        &sess,
                        S3Req::new(Method::PUT, Some(&bucket), Some(&marker)),
                        cancel,
                    )
                    .await?;
                if !status.is_success() {
                    return Err(map_s3_error_response(status, &resp_body));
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
            return Err(RusmitError::cancelled("S3 upload cancelled"));
        }
        let sess = self.require_session().await?;
        let (bucket, key_opt) = split_s3_path(&req.remote_path)?;
        let key = key_opt.ok_or_else(|| {
            RusmitError::invalid_path("cannot upload file directly to S3 bucket root")
        })?;
        let content_type = MimeTypeRegistry::mime_for_path(Path::new(&key));

        if (bytes.len() as u64) <= self.part_size {
            self.put_single_object(
                &sess,
                &bucket,
                &key,
                Bytes::copy_from_slice(bytes),
                content_type,
                cancel,
            )
            .await
        } else {
            self.multipart_upload_from_slice(&sess, &bucket, &key, bytes, content_type, cancel)
                .await
        }
    }

    async fn delete(&self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<()> {
        let sess = self.require_session().await?;
        let (bucket, key_opt) = split_s3_path(path)?;
        match key_opt {
            None => {
                let (status, _, body) = self
                    .send_s3_request(
                        &sess,
                        S3Req::new(Method::DELETE, Some(&bucket), None),
                        cancel,
                    )
                    .await?;
                if !status.is_success() {
                    return Err(map_s3_error_response(status, &body));
                }
                Ok(())
            }
            Some(key) => {
                let (head_status, _, _) = self
                    .send_s3_request(
                        &sess,
                        S3Req::new(Method::HEAD, Some(&bucket), Some(&key)),
                        cancel,
                    )
                    .await?;
                if head_status.is_success() {
                    let (d_status, _, d_body) = self
                        .send_s3_request(
                            &sess,
                            S3Req::new(Method::DELETE, Some(&bucket), Some(&key)),
                            cancel,
                        )
                        .await?;
                    if !d_status.is_success() {
                        return Err(map_s3_error_response(d_status, &d_body));
                    }
                    return Ok(());
                }

                let prefix = format!("{}/", key.trim_matches('/'));
                let (_, raw_keys) = self
                    .list_objects_prefix(&sess, &bucket, &prefix, None, path, cancel)
                    .await?;
                if raw_keys.is_empty() {
                    return Err(RusmitError::not_found(format!(
                        "S3 object or prefix '{path}' not found"
                    )));
                }
                self.batch_delete_keys(&sess, &bucket, &raw_keys, cancel)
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
        let (src_bucket, src_key_opt) = split_s3_path(from)?;
        let src_key = src_key_opt
            .ok_or_else(|| RusmitError::invalid_path("cannot copy an S3 bucket root directly"))?;
        let dest_path = to_dir.join(new_name)?;
        let (dst_bucket, dst_key_opt) = split_s3_path(&dest_path)?;
        let dst_key = dst_key_opt.ok_or_else(|| {
            RusmitError::invalid_path("destination S3 path must include an object key")
        })?;

        let copy_source = format!(
            "/{}/{}",
            src_bucket,
            SigV4Signer::aws_uri_encode(&src_key, false)
        );
        let mut hdrs = BTreeMap::new();
        hdrs.insert("x-amz-copy-source".to_string(), copy_source);

        let (status, _, body) = self
            .send_s3_request(
                &sess,
                S3Req::new(Method::PUT, Some(&dst_bucket), Some(&dst_key)).headers(&hdrs),
                cancel,
            )
            .await?;
        if !status.is_success() {
            return Err(map_s3_error_response(status, &body));
        }
        if contains_s3_error_element(&body) {
            return Err(map_s3_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &body,
            ));
        }
        Ok(())
    }

    async fn change_attributes(
        &self,
        path: &VfsPath,
        perms: &FilePermissions,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let sess = self.require_session().await?;
        let (bucket, key_opt) = split_s3_path(path)?;
        let key = key_opt
            .ok_or_else(|| RusmitError::invalid_path("ACL target must be an S3 object key"))?;
        let acl = perms
            .s3_acl
            .as_deref()
            .unwrap_or_else(|| {
                if perms.mode.is_some_and(|m| m & 0o004 != 0) {
                    "public-read"
                } else {
                    "private"
                }
            })
            .to_string();

        let mut hdrs = BTreeMap::new();
        hdrs.insert("x-amz-acl".to_string(), acl);
        let query = vec![("acl".to_string(), String::new())];
        let (status, _, body) = self
            .send_s3_request(
                &sess,
                S3Req::new(Method::PUT, Some(&bucket), Some(&key))
                    .query(&query)
                    .headers(&hdrs),
                cancel,
            )
            .await?;
        if !status.is_success() {
            return Err(map_s3_error_response(status, &body));
        }
        Ok(())
    }

    async fn resolve_symlink(
        &self,
        _path: &VfsPath,
        _cancel: &CancellationToken,
    ) -> RusmitResult<VfsPath> {
        Err(RusmitError::unsupported(
            "S3 does not support POSIX symlinks",
        ))
    }

    async fn create_symlink(
        &self,
        _link_path: &VfsPath,
        _target: &VfsPath,
        _cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        Err(RusmitError::unsupported(
            "S3 does not support POSIX symlinks",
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
            "S3 does not support raw text commands",
        ))
    }

    async fn keep_alive(&self, cancel: &CancellationToken) -> RusmitResult<()> {
        let sess = self.require_session().await?;
        let (status, _, body) = self
            .send_s3_request(&sess, S3Req::new(Method::GET, None, None), cancel)
            .await?;
        if !status.is_success() {
            return Err(map_s3_error_response(status, &body));
        }
        Ok(())
    }
}

#[async_trait]
impl StreamingRemoteConnection for S3Connection {
    async fn download_stream(
        &self,
        req: &TransferRequest,
        sink: &mut (dyn AsyncWrite + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        req.validate()?;
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("S3 download_stream cancelled"));
        }
        let sess = self.require_session().await?;
        let (bucket, key_opt) = split_s3_path(&req.remote_path)?;
        let key = key_opt
            .ok_or_else(|| RusmitError::invalid_path("cannot download an S3 bucket root"))?;

        let mut hdrs = BTreeMap::new();
        if req.byte_offset > 0 {
            hdrs.insert("range".to_string(), format!("bytes={}-", req.byte_offset));
        }

        let mut resp = self
            .send_s3_request_raw(
                &sess,
                S3Req::new(Method::GET, Some(&bucket), Some(&key)).headers(&hdrs),
                cancel,
            )
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let err_bytes = resp
                .bytes()
                .await
                .map_err(|e| map_reqwest_error("S3 error body", e))?;
            return Err(map_s3_error_response(status, &err_bytes));
        }

        let content_len = resp
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .or(req.total_size);

        let mut total_written = 0u64;
        loop {
            let chunk = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(RusmitError::cancelled("S3 download_stream cancelled")),
                c = resp.chunk() => c.map_err(|e| map_reqwest_error("S3 download chunk", e))?,
            };
            let Some(bytes) = chunk else {
                break;
            };
            sink.write_all(&bytes).await?;
            total_written += bytes.len() as u64;
            if let Some(cb) = progress {
                cb(ProgressSnapshot {
                    bytes_transferred: total_written,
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
                bytes_transferred: total_written,
                total_bytes: Some(total_written),
                items_completed: 1,
                total_items: Some(1),
                bytes_per_second: 0,
                current_item: Some(req.remote_path.as_str().to_string()),
            });
        }
        Ok(total_written)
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
            return Err(RusmitError::cancelled("S3 upload_stream cancelled"));
        }
        let sess = self.require_session().await?;
        let (bucket, key_opt) = split_s3_path(&req.remote_path)?;
        let key = key_opt
            .ok_or_else(|| RusmitError::invalid_path("cannot upload stream to S3 bucket root"))?;
        let content_type = MimeTypeRegistry::mime_for_path(Path::new(&key));
        let part_cap = self.part_size as usize;

        let first_chunk = read_exact_or_eof(source, part_cap, cancel).await?;
        let second_chunk = if first_chunk.len() < part_cap {
            Vec::new()
        } else {
            read_exact_or_eof(source, part_cap, cancel).await?
        };

        let total_uploaded = if second_chunk.is_empty() {
            self.put_single_object(
                &sess,
                &bucket,
                &key,
                Bytes::from(first_chunk),
                content_type,
                cancel,
            )
            .await?
        } else {
            self.stream_multipart_parts(
                (&sess, &bucket, &key, content_type),
                (first_chunk, second_chunk),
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

#[derive(Debug)]
pub struct S3IamConnection {
    sts_endpoint: Option<String>,
    role_arn: Option<String>,
    session_name: String,
    region: String,
    options: ConnectionOptions,
    inner: S3Connection,
}

impl Default for S3IamConnection {
    fn default() -> Self {
        Self::new()
    }
}

impl S3IamConnection {
    pub fn new() -> Self {
        Self {
            sts_endpoint: None,
            role_arn: None,
            session_name: "rusmit-session".to_string(),
            region: "us-east-1".to_string(),
            options: ConnectionOptions::default(),
            inner: S3Connection::with_protocol(ProtocolKind::S3IamRole),
        }
    }

    pub fn with_sts_config(
        mut self,
        sts_endpoint: impl Into<String>,
        role_arn: impl Into<String>,
        session_name: impl Into<String>,
        region: impl Into<String>,
    ) -> RusmitResult<Self> {
        let arn = role_arn.into();
        Self::validate_role_arn(&arn)?;
        self.sts_endpoint = Some(sts_endpoint.into());
        self.role_arn = Some(arn);
        self.session_name = session_name.into();
        let r = region.into();
        self.region = r.clone();
        self.inner = self.inner.with_region(r);
        Ok(self)
    }

    pub fn with_options(mut self, options: ConnectionOptions) -> Self {
        self.options = options.clone();
        self.inner = self.inner.with_options(options);
        self
    }

    pub fn with_transcript(mut self, transcript: TranscriptSink) -> Self {
        self.inner = self.inner.with_transcript(transcript);
        self
    }

    pub fn validate_role_arn(arn: &str) -> RusmitResult<()> {
        if !arn.starts_with("arn:aws:iam::") || !arn.contains(":role/") {
            return Err(RusmitError::configuration_invalid(format!(
                "invalid AWS IAM role ARN '{arn}'"
            )));
        }
        Ok(())
    }

    #[expect(clippy::too_many_arguments, reason = "preserve public API signature")]
    pub async fn assume_role(
        sts_endpoint: &str,
        role_arn: &str,
        session_name: &str,
        base_access_key: &str,
        base_secret_key: &str,
        region: &str,
        trust_policy: &TlsTrustPolicy,
        cancel: &CancellationToken,
    ) -> RusmitResult<StsTemporaryCredentials> {
        Self::validate_role_arn(role_arn)?;
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("STS AssumeRole cancelled"));
        }
        if base_access_key.is_empty() || base_secret_key.is_empty() {
            return Err(RusmitError::auth_failed(
                "STS AssumeRole requires base AWS access key and secret key",
            ));
        }

        let parsed_url = Url::parse(sts_endpoint).map_err(|e| {
            RusmitError::configuration_invalid(format!(
                "invalid STS endpoint '{sts_endpoint}': {e}"
            ))
        })?;
        let host_header = host_header_from_url(&parsed_url)?;
        let canonical_uri = SigV4Signer::canonical_uri_from_path(parsed_url.path());

        let body_str = format!(
            "Action=AssumeRole&RoleArn={}&RoleSessionName={}&Version=2011-06-15",
            SigV4Signer::aws_uri_encode(role_arn, true),
            SigV4Signer::aws_uri_encode(session_name, true)
        );
        let payload_hash = hex::encode(Sha256::digest(body_str.as_bytes()));

        let mut extra_hdrs = BTreeMap::new();
        extra_hdrs.insert(
            "content-type".to_string(),
            "application/x-www-form-urlencoded; charset=utf-8".to_string(),
        );

        let signed = SigV4Signer::sign_request(
            "POST",
            &canonical_uri,
            &[],
            &extra_hdrs,
            &host_header,
            &payload_hash,
            base_access_key,
            base_secret_key,
            None,
            region,
            "sts",
            Utc::now(),
        );

        let client = build_http_client(trust_policy, &DeadlinePolicy::default())?;
        let req = client
            .post(sts_endpoint)
            .header("Host", &host_header)
            .header(
                "Content-Type",
                "application/x-www-form-urlencoded; charset=utf-8",
            )
            .header("x-amz-date", &signed.amz_date)
            .header("x-amz-content-sha256", &signed.payload_hash)
            .header("Authorization", &signed.authorization)
            .body(body_str);

        let resp = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(RusmitError::cancelled("STS AssumeRole cancelled")),
            r = req.send() => r.map_err(|e| map_reqwest_error("STS AssumeRole", e))?,
        };
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| map_reqwest_error("STS AssumeRole body", e))?;
        if !status.is_success() {
            return Err(map_s3_error_response(status, &bytes));
        }
        parse_sts_assume_role_xml(&bytes)
    }
}

#[async_trait]
impl RemoteConnection for S3IamConnection {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::S3IamRole
    }

    fn transcript(&self) -> Option<&TranscriptSink> {
        self.inner.transcript()
    }

    fn as_streaming(&self) -> Option<&dyn StreamingRemoteConnection> {
        Some(self)
    }

    async fn connect(
        &mut self,
        creds: &ConnectionCredentials,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let mut base_ak = creds.username.trim().to_string();
        let mut base_sk = creds.password_or_token.clone().unwrap_or_default();
        let mut role_arn = self.role_arn.clone();
        let mut region = self.region.clone();

        if let Some(ref profile_name) = self.options.aws_profile {
            let prof = AwsCredentialsLoader::load_default_profile(profile_name)?;
            if role_arn.is_none() {
                role_arn = prof.role_arn.clone();
            }
            if let Some(r) = prof.region {
                region = r;
            }
            if base_ak.is_empty() || base_sk.is_empty() {
                if let Some(src_prof_name) = prof.source_profile {
                    let src_prof = AwsCredentialsLoader::load_default_profile(&src_prof_name)?;
                    if base_ak.is_empty() {
                        base_ak = src_prof.access_key_id.unwrap_or_default();
                    }
                    if base_sk.is_empty() {
                        base_sk = src_prof.secret_access_key.unwrap_or_default();
                    }
                } else {
                    if base_ak.is_empty() {
                        base_ak = prof.access_key_id.unwrap_or_default();
                    }
                    if base_sk.is_empty() {
                        base_sk = prof.secret_access_key.unwrap_or_default();
                    }
                }
            }
        }

        let role_arn = role_arn.ok_or_else(|| {
            RusmitError::configuration_invalid("S3IamConnection requires an IAM role ARN")
        })?;
        let sts_endpoint = self
            .sts_endpoint
            .clone()
            .unwrap_or_else(|| format!("https://sts.{region}.amazonaws.com/"));

        let trust_policy = if self.options.insecure_testbed {
            TlsTrustPolicy::InsecureTestbedOnly
        } else {
            creds.trust_policy.clone()
        };

        let temp = Self::assume_role(
            &sts_endpoint,
            &role_arn,
            &self.session_name,
            &base_ak,
            &base_sk,
            &region,
            &trust_policy,
            cancel,
        )
        .await?;

        self.inner.session_token_override = Some(temp.session_token);
        self.inner.region_override = Some(region);
        let mut s3_creds = creds.clone();
        s3_creds.username = temp.access_key_id;
        s3_creds.password_or_token = Some(temp.secret_access_key);
        self.inner.connect(&s3_creds, cancel).await
    }

    async fn disconnect(&mut self) -> RusmitResult<()> {
        self.inner.disconnect().await
    }

    async fn pwd(&self, cancel: &CancellationToken) -> RusmitResult<VfsPath> {
        self.inner.pwd(cancel).await
    }

    async fn change_dir(&mut self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<()> {
        self.inner.change_dir(path, cancel).await
    }

    async fn list_dir(
        &self,
        path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<VfsNode>> {
        self.inner.list_dir(path, cancel).await
    }

    async fn stat(&self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<VfsNode> {
        self.inner.stat(path, cancel).await
    }

    async fn mkdir(
        &self,
        path: &VfsPath,
        perms: Option<&FilePermissions>,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        self.inner.mkdir(path, perms, cancel).await
    }

    async fn download(
        &self,
        req: &TransferRequest,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<u8>> {
        self.inner.download(req, cancel).await
    }

    async fn upload(
        &self,
        req: &TransferRequest,
        bytes: &[u8],
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        self.inner.upload(req, bytes, cancel).await
    }

    async fn delete(&self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<()> {
        self.inner.delete(path, cancel).await
    }

    async fn rename(
        &self,
        from: &VfsPath,
        to: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        self.inner.rename(from, to, cancel).await
    }

    async fn move_node(
        &self,
        from: &VfsPath,
        to_dir: &VfsPath,
        new_name: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        self.inner.move_node(from, to_dir, new_name, cancel).await
    }

    async fn remote_copy(
        &self,
        from: &VfsPath,
        to_dir: &VfsPath,
        new_name: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        self.inner.remote_copy(from, to_dir, new_name, cancel).await
    }

    async fn change_attributes(
        &self,
        path: &VfsPath,
        perms: &FilePermissions,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        self.inner.change_attributes(path, perms, cancel).await
    }

    async fn resolve_symlink(
        &self,
        path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<VfsPath> {
        self.inner.resolve_symlink(path, cancel).await
    }

    async fn create_symlink(
        &self,
        link_path: &VfsPath,
        target: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        self.inner.create_symlink(link_path, target, cancel).await
    }

    async fn public_url(&self, base_url: &str, path: &VfsPath) -> RusmitResult<String> {
        self.inner.public_url(base_url, path).await
    }

    async fn raw_command(&self, command: &str, cancel: &CancellationToken) -> RusmitResult<String> {
        self.inner.raw_command(command, cancel).await
    }

    async fn keep_alive(&self, cancel: &CancellationToken) -> RusmitResult<()> {
        self.inner.keep_alive(cancel).await
    }
}

#[async_trait]
impl StreamingRemoteConnection for S3IamConnection {
    async fn download_stream(
        &self,
        req: &TransferRequest,
        sink: &mut (dyn AsyncWrite + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        self.inner
            .download_stream(req, sink, progress, cancel)
            .await
    }

    async fn upload_stream(
        &self,
        req: &TransferRequest,
        source: &mut (dyn AsyncRead + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        self.inner
            .upload_stream(req, source, progress, cancel)
            .await
    }
}

fn split_s3_path(path: &VfsPath) -> RusmitResult<(String, Option<String>)> {
    let segs = path.segments();
    let bucket = segs
        .first()
        .ok_or_else(|| RusmitError::invalid_path("S3 path must include a bucket name"))?;
    validate_bucket_name(bucket)?;
    let key = if segs.len() > 1 {
        Some(segs[1..].join("/"))
    } else {
        None
    };
    Ok(((*bucket).to_string(), key))
}

fn resolve_s3_endpoint(
    creds: &ConnectionCredentials,
) -> RusmitResult<(String, String, Option<String>, bool)> {
    let raw_host = creds.host.trim();
    if raw_host.is_empty() {
        return Err(RusmitError::configuration_invalid("S3 host is empty"));
    }

    if raw_host.starts_with("http://") || raw_host.starts_with("https://") {
        let mut parsed = Url::parse(raw_host).map_err(|e| {
            RusmitError::configuration_invalid(format!("invalid S3 URL '{raw_host}': {e}"))
        })?;
        if parsed.port().is_none() && creds.port != 0 && creds.port != 443 && creds.port != 80 {
            let _ = parsed.set_port(Some(creds.port));
        }
        let host_hdr = host_header_from_url(&parsed)?;
        let base_url = format!("{}://{}", parsed.scheme(), host_hdr);
        let h = parsed.host_str().unwrap_or_default();
        let region = infer_aws_region_from_host(h);
        let custom = !h.ends_with(".amazonaws.com");
        return Ok((base_url, host_hdr, region, custom));
    }

    let is_loopback = raw_host == "127.0.0.1" || raw_host == "localhost" || raw_host == "::1";
    let use_http = (matches!(creds.trust_policy, TlsTrustPolicy::InsecureTestbedOnly)
        && (is_loopback || creds.port == 9000 || creds.port == 80))
        || creds.port == 80;
    let scheme = if use_http { "http" } else { "https" };
    let port = if creds.port == 0 {
        if use_http { 80 } else { 443 }
    } else {
        creds.port
    };
    let include_port = !((scheme == "http" && port == 80) || (scheme == "https" && port == 443));
    let host_hdr = if include_port {
        format!("{raw_host}:{port}")
    } else {
        raw_host.to_string()
    };
    let base_url = format!("{scheme}://{host_hdr}");
    let region = infer_aws_region_from_host(raw_host);
    let is_custom = is_loopback
        || raw_host.parse::<std::net::IpAddr>().is_ok()
        || !raw_host.ends_with(".amazonaws.com");
    Ok((base_url, host_hdr, region, is_custom))
}

fn infer_aws_region_from_host(host: &str) -> Option<String> {
    if let Some(rest) = host.strip_prefix("s3.") {
        if let Some(region) = rest.strip_suffix(".amazonaws.com") {
            if !region.is_empty() && region != "dualstack" {
                return Some(region.to_string());
            }
        }
    }
    None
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
        .map_err(|e| RusmitError::network_io(format!("failed to build S3 HTTP client: {e}")))
}

fn map_reqwest_error(context: &str, err: reqwest::Error) -> RusmitError {
    if err.is_timeout() {
        RusmitError::timeout(format!("{context} timed out: {err}"))
    } else {
        RusmitError::network_io(format!("{context} failed: {err}"))
    }
}

fn map_s3_error_response(status: StatusCode, body: &[u8]) -> RusmitError {
    let (code, message) = parse_s3_error_xml(body);
    let detail = if message.is_empty() {
        format!("S3 HTTP {}", status.as_u16())
    } else {
        message
    };

    let mut err = match code.as_deref() {
        Some("InvalidAccessKeyId")
        | Some("SignatureDoesNotMatch")
        | Some("ExpiredToken")
        | Some("InvalidToken")
        | Some("InvalidClientTokenId")
        | Some("InvalidSecurity") => RusmitError::auth_failed(detail),
        Some("AccessDenied") | Some("AccountProblem") => RusmitError::permission_denied(detail),
        Some("NoSuchBucket") | Some("NoSuchKey") | Some("NotFound") => {
            RusmitError::not_found(detail)
        }
        Some("BucketAlreadyExists") | Some("BucketAlreadyOwnedByYou") => {
            RusmitError::already_exists(detail)
        }
        Some("InvalidBucketName") | Some("KeyTooLongError") => RusmitError::invalid_path(detail),
        Some("MalformedXML") | Some("MalformedPOSTRequest") => {
            RusmitError::malformed_response(detail)
        }
        Some("SlowDown") | Some("ServiceUnavailable") | Some("RequestLimitExceeded") => {
            RusmitError::rate_limited(None, detail)
        }
        Some("NotImplemented") => RusmitError::unsupported(detail),
        _ => match status {
            StatusCode::UNAUTHORIZED => RusmitError::auth_failed(detail),
            StatusCode::FORBIDDEN => RusmitError::permission_denied(detail),
            StatusCode::NOT_FOUND => RusmitError::not_found(detail),
            StatusCode::CONFLICT | StatusCode::PRECONDITION_FAILED => {
                RusmitError::already_exists(detail)
            }
            StatusCode::NOT_IMPLEMENTED => RusmitError::unsupported(detail),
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

fn parse_s3_error_xml(body: &[u8]) -> (Option<String>, String) {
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

fn contains_s3_error_element(body: &[u8]) -> bool {
    let text = String::from_utf8_lossy(body);
    let mut reader = XmlReader::from_str(&text);
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                if name == "Error" {
                    return true;
                }
            }
            Ok(Event::Eof) => return false,
            Err(_) => return true,
            _ => {}
        }
    }
}

fn parse_list_buckets_xml(body: &[u8]) -> RusmitResult<Vec<VfsNode>> {
    let text = std::str::from_utf8(body).map_err(|_| {
        RusmitError::malformed_response("S3 ListAllMyBuckets response is not valid UTF-8")
    })?;
    let mut reader = XmlReader::from_str(text);
    reader.config_mut().trim_text(true);

    let mut saw_root = false;
    let mut in_bucket = false;
    let mut current_tag = String::new();
    let mut name: Option<String> = None;
    let mut created: Option<DateTime<Utc>> = None;
    let mut nodes = Vec::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                if local == "ListAllMyBucketsResult" {
                    saw_root = true;
                } else if local == "Bucket" {
                    in_bucket = true;
                    name = None;
                    created = None;
                } else {
                    current_tag = local;
                }
            }
            Ok(Event::Text(t)) if in_bucket => {
                let val = t.unescape().map_err(|e| {
                    RusmitError::malformed_response(format!("S3 XML unescape failed: {e}"))
                })?;
                if current_tag == "Name" {
                    name = Some(val.into_owned());
                } else if current_tag == "CreationDate" {
                    created = DateTime::parse_from_rfc3339(&val)
                        .ok()
                        .map(|d| d.with_timezone(&Utc));
                }
            }
            Ok(Event::End(e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                if local == "Bucket" && in_bucket {
                    in_bucket = false;
                    if let Some(bucket_name) = name.take() {
                        let p = VfsPath::root().join(&bucket_name)?;
                        let mut node = VfsNode::new(bucket_name, p, NodeKind::Folder, 0);
                        node.modified_at = created.take();
                        nodes.push(node);
                    }
                }
                current_tag.clear();
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(RusmitError::malformed_response(format!(
                    "malformed S3 ListAllMyBuckets XML: {e}"
                )));
            }
            _ => {}
        }
    }

    if !saw_root {
        return Err(RusmitError::malformed_response(
            "S3 ListAllMyBuckets XML missing ListAllMyBucketsResult element",
        ));
    }
    Ok(nodes)
}

#[derive(Debug, Default)]
struct ParsedS3Object {
    key: String,
    size: u64,
    last_modified: Option<DateTime<Utc>>,
    etag: Option<String>,
}

#[derive(Debug, Default)]
struct ParsedListObjectsV2 {
    is_truncated: bool,
    next_continuation_token: Option<String>,
    common_prefixes: Vec<String>,
    contents: Vec<ParsedS3Object>,
}

fn apply_list_objects_text(
    tag: &str,
    val: String,
    in_contents: bool,
    in_common_prefixes: bool,
    current_obj: &mut ParsedS3Object,
    result: &mut ParsedListObjectsV2,
) -> RusmitResult<()> {
    if in_contents {
        match tag {
            "Key" => current_obj.key = val,
            "Size" => {
                current_obj.size = val.parse::<u64>().map_err(|_| {
                    RusmitError::malformed_response(format!("invalid S3 object size '{val}'"))
                })?;
            }
            "LastModified" => {
                current_obj.last_modified = DateTime::parse_from_rfc3339(&val)
                    .ok()
                    .map(|d| d.with_timezone(&Utc));
            }
            "ETag" => current_obj.etag = Some(val.trim_matches('"').to_string()),
            _ => {}
        }
    } else if in_common_prefixes {
        if tag == "Prefix" {
            result.common_prefixes.push(val);
        }
    } else if tag == "IsTruncated" {
        result.is_truncated = val.eq_ignore_ascii_case("true");
    } else if tag == "NextContinuationToken" {
        result.next_continuation_token = Some(val);
    }
    Ok(())
}

fn close_list_objects_tag(
    local: &str,
    in_contents: &mut bool,
    in_common_prefixes: &mut bool,
    current_obj: &mut ParsedS3Object,
    result: &mut ParsedListObjectsV2,
) {
    if local == "Contents" && *in_contents {
        *in_contents = false;
        if !current_obj.key.is_empty() {
            result.contents.push(std::mem::take(current_obj));
        }
    } else if local == "CommonPrefixes" {
        *in_common_prefixes = false;
    }
}

fn parse_list_objects_v2_xml(body: &[u8]) -> RusmitResult<ParsedListObjectsV2> {
    let text = std::str::from_utf8(body).map_err(|_| {
        RusmitError::malformed_response("S3 ListObjectsV2 response is not valid UTF-8")
    })?;
    let mut reader = XmlReader::from_str(text);
    reader.config_mut().trim_text(true);

    let mut result = ParsedListObjectsV2::default();
    let mut saw_root = false;
    let mut in_contents = false;
    let mut in_common_prefixes = false;
    let mut current_obj = ParsedS3Object::default();
    let mut current_tag = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                match local.as_str() {
                    "ListBucketResult" => saw_root = true,
                    "Contents" => {
                        in_contents = true;
                        current_obj = ParsedS3Object::default();
                    }
                    "CommonPrefixes" => in_common_prefixes = true,
                    _ => current_tag = local,
                }
            }
            Ok(Event::Text(t)) => {
                let val = t
                    .unescape()
                    .map_err(|e| RusmitError::malformed_response(format!("S3 XML unescape: {e}")))?
                    .into_owned();
                apply_list_objects_text(
                    &current_tag,
                    val,
                    in_contents,
                    in_common_prefixes,
                    &mut current_obj,
                    &mut result,
                )?;
            }
            Ok(Event::End(e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                close_list_objects_tag(
                    &local,
                    &mut in_contents,
                    &mut in_common_prefixes,
                    &mut current_obj,
                    &mut result,
                );
                current_tag.clear();
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(RusmitError::malformed_response(format!(
                    "malformed S3 ListObjectsV2 XML: {e}"
                )));
            }
            _ => {}
        }
    }

    if !saw_root {
        return Err(RusmitError::malformed_response(
            "S3 ListObjectsV2 XML missing ListBucketResult element",
        ));
    }
    Ok(result)
}

fn parse_initiate_multipart_xml(body: &[u8]) -> RusmitResult<String> {
    let text = std::str::from_utf8(body).map_err(|_| {
        RusmitError::malformed_response("S3 CreateMultipartUpload response is not UTF-8")
    })?;
    let mut reader = XmlReader::from_str(text);
    reader.config_mut().trim_text(true);
    let mut current_tag = String::new();
    let mut upload_id = None;
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                current_tag = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
            }
            Ok(Event::Text(t)) if current_tag == "UploadId" => {
                upload_id = Some(
                    t.unescape()
                        .map_err(|e| RusmitError::malformed_response(format!("XML error: {e}")))?
                        .into_owned(),
                );
            }
            Ok(Event::End(_)) => current_tag.clear(),
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(RusmitError::malformed_response(format!(
                    "malformed S3 CreateMultipartUpload XML: {e}"
                )));
            }
            _ => {}
        }
    }
    upload_id.filter(|s| !s.is_empty()).ok_or_else(|| {
        RusmitError::malformed_response("S3 CreateMultipartUpload XML missing UploadId")
    })
}

fn parse_sts_assume_role_xml(body: &[u8]) -> RusmitResult<StsTemporaryCredentials> {
    let text = std::str::from_utf8(body).map_err(|_| {
        RusmitError::malformed_response("STS AssumeRole response is not valid UTF-8")
    })?;
    let mut reader = XmlReader::from_str(text);
    reader.config_mut().trim_text(true);

    let mut in_creds = false;
    let mut current_tag = String::new();
    let mut ak = None;
    let mut sk = None;
    let mut st = None;
    let mut exp = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                if local == "Credentials" {
                    in_creds = true;
                } else {
                    current_tag = local;
                }
            }
            Ok(Event::Text(t)) if in_creds => {
                let val = t
                    .unescape()
                    .map_err(|e| RusmitError::malformed_response(format!("STS XML error: {e}")))?
                    .into_owned();
                match current_tag.as_str() {
                    "AccessKeyId" => ak = Some(val),
                    "SecretAccessKey" => sk = Some(val),
                    "SessionToken" => st = Some(val),
                    "Expiration" => exp = Some(val),
                    _ => {}
                }
            }
            Ok(Event::End(e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                if local == "Credentials" {
                    in_creds = false;
                }
                current_tag.clear();
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(RusmitError::malformed_response(format!(
                    "malformed STS AssumeRole XML: {e}"
                )));
            }
            _ => {}
        }
    }

    match (ak, sk, st) {
        (Some(access_key_id), Some(secret_access_key), Some(session_token))
            if !access_key_id.is_empty()
                && !secret_access_key.is_empty()
                && !session_token.is_empty() =>
        {
            Ok(StsTemporaryCredentials {
                access_key_id,
                secret_access_key,
                session_token,
                expiration: exp,
            })
        }
        _ => Err(RusmitError::malformed_response(
            "STS AssumeRole XML missing required Credentials fields",
        )),
    }
}

fn parse_http_datetime(raw: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc2822(raw)
        .or_else(|_| DateTime::parse_from_rfc3339(raw))
        .ok()
        .map(|d| d.with_timezone(&Utc))
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

async fn read_exact_or_eof(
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
            _ = cancel.cancelled() => return Err(RusmitError::cancelled("S3 stream read cancelled")),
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
    use chrono::TimeZone;
    use rusmit_core::ErrorKind;

    #[test]
    fn bucket_part_size_role_arn_and_sigv4_signing_matrix() {
        for valid_bucket in ["s3-int-12345", "my.valid.bucket", "abc"] {
            assert!(is_valid_bucket_name(valid_bucket));
            assert!(validate_bucket_name(valid_bucket).is_ok());
        }
        for bad_bucket in [
            "ab",
            "UpperCase",
            "192.168.1.1",
            "bad..dots",
            "-leading",
            "a.-b",
        ] {
            assert!(!is_valid_bucket_name(bad_bucket));
            assert_eq!(
                validate_bucket_name(bad_bucket).unwrap_err().kind,
                ErrorKind::ConfigurationInvalid
            );
        }

        assert!(S3Connection::validate_part_size(8 * 1024 * 1024).is_ok());
        assert_eq!(
            S3Connection::validate_part_size(1024).unwrap_err().kind,
            ErrorKind::ConfigurationInvalid
        );
        assert!(
            S3IamConnection::validate_role_arn("arn:aws:iam::123456789012:role/RusmitSync").is_ok()
        );
        assert_eq!(
            S3IamConnection::validate_role_arn("not-an-arn")
                .unwrap_err()
                .kind,
            ErrorKind::ConfigurationInvalid
        );

        assert_eq!(SigV4Signer::aws_uri_encode("a b/c~1", false), "a%20b/c~1");
        assert_eq!(SigV4Signer::aws_uri_encode("a b/c~1", true), "a%20b%2Fc~1");
        assert_eq!(SigV4Signer::canonical_uri_from_path(""), "/");
        assert_eq!(SigV4Signer::canonical_uri_from_path("b/a b"), "/b/a%20b");
        let qmap = SigV4Signer::canonical_query_map(&[
            ("prefix".into(), "docs/".into()),
            ("list-type".into(), "2".into()),
        ]);
        assert_eq!(qmap["prefix"], "docs%2F");

        let now = Utc.with_ymd_and_hms(2026, 12, 5, 12, 0, 0).unwrap();
        let signed = SigV4Signer::sign_request(
            "GET",
            "/bucket",
            &[("list-type".into(), "2".into())],
            &BTreeMap::new(),
            "127.0.0.1:9000",
            "UNSIGNED-PAYLOAD",
            "test-access-key-01",
            "test-secret-key-01",
            Some("test-sess-tok"),
            "us-east-1",
            "s3",
            now,
        );
        assert!(
            signed
                .authorization
                .contains("Credential=test-access-key-01/")
        );
        assert!(signed.signed_headers.contains("x-amz-security-token"));

        let url = SigV4Signer::presign_url(
            "http://127.0.0.1:9000",
            "GET",
            "/my-bucket/hello world.txt",
            &[],
            "test-access-key-01",
            "test-secret-key-01",
            Some("test-sess-tok"),
            "us-east-1",
            "s3",
            300,
            now,
        )
        .expect("presign");
        assert!(url.starts_with("http://127.0.0.1:9000/my-bucket/hello%20world.txt?"));
        assert!(url.contains("X-Amz-Security-Token=test-sess-tok"));
        for bad_exp in [0u64, 604_801] {
            let err = SigV4Signer::presign_url(
                "http://127.0.0.1:9000",
                "GET",
                "/b/k",
                &[],
                "test-access-key-01",
                "test-secret-key-01",
                None,
                "us-east-1",
                "s3",
                bad_exp,
                now,
            )
            .unwrap_err();
            assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);
        }
    }

    #[test]
    fn aws_credentials_loader_ini_paths_and_default_profile() {
        let cfg = "[default]\nregion = us-west-2\n\n[profile prod]\nrole_arn = arn:aws:iam::123456789012:role/DeployRole\nsource_profile = base\nregion = eu-central-1\n";
        let creds = "[base]\naws_access_key_id = test-base-key\naws_secret_access_key = test-base-secret\naws_session_token = test-base-token\n";
        let profiles =
            AwsCredentialsLoader::parse_ini_files(Some(creds), Some(cfg)).expect("parse ini");
        assert_eq!(profiles["default"].region.as_deref(), Some("us-west-2"));
        assert_eq!(profiles["prod"].source_profile.as_deref(), Some("base"));
        assert_eq!(
            profiles["base"].access_key_id.as_deref(),
            Some("test-base-key")
        );

        let dir = std::env::temp_dir().join(format!("rusmit_s3_ut_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let creds_path = dir.join("credentials");
        let cfg_path = dir.join("config");
        std::fs::write(&creds_path, creds).unwrap();
        std::fs::write(&cfg_path, cfg).unwrap();
        let loaded =
            AwsCredentialsLoader::load_from_paths(Some(&creds_path), Some(&cfg_path), "base")
                .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(loaded.access_key_id.as_deref(), Some("test-base-key"));
        assert!(
            AwsCredentialsLoader::load_default_profile("__rusmit_nonexistent_profile_99__")
                .is_err()
        );
    }

    #[test]
    fn s3_xml_parsers_and_error_mapping_matrix() {
        let buckets_xml = br#"<ListAllMyBucketsResult><Buckets><Bucket><Name>alpha</Name><CreationDate>2026-01-01T00:00:00Z</CreationDate></Bucket></Buckets></ListAllMyBucketsResult>"#;
        let buckets = parse_list_buckets_xml(buckets_xml).unwrap();
        assert_eq!(buckets.len(), 1);
        assert_eq!(buckets[0].name, "alpha");

        let v2_xml = br#"<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>tok2</NextContinuationToken><CommonPrefixes><Prefix>dir/</Prefix></CommonPrefixes><Contents><Key>f.txt</Key><Size>12</Size><ETag>"e1"</ETag></Contents></ListBucketResult>"#;
        let v2 = parse_list_objects_v2_xml(v2_xml).unwrap();
        assert!(v2.is_truncated);
        assert_eq!(v2.next_continuation_token.as_deref(), Some("tok2"));
        assert_eq!(v2.common_prefixes, vec!["dir/"]);
        assert_eq!(v2.contents[0].size, 12);

        let mp_xml = br#"<InitiateMultipartUploadResult><UploadId>up-42</UploadId></InitiateMultipartUploadResult>"#;
        assert_eq!(parse_initiate_multipart_xml(mp_xml).unwrap(), "up-42");

        let sts_xml = br#"<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>test-sts-key</AccessKeyId><SecretAccessKey>test-sts-secret</SecretAccessKey><SessionToken>TOK</SessionToken></Credentials></AssumeRoleResult></AssumeRoleResponse>"#;
        assert_eq!(
            parse_sts_assume_role_xml(sts_xml).unwrap().access_key_id,
            "test-sts-key"
        );
        assert_eq!(
            parse_sts_assume_role_xml(b"<Broken").unwrap_err().kind,
            ErrorKind::MalformedResponse
        );

        let err_matrix = [
            (
                "InvalidAccessKeyId",
                StatusCode::FORBIDDEN,
                ErrorKind::AuthenticationFailed,
            ),
            (
                "AccessDenied",
                StatusCode::FORBIDDEN,
                ErrorKind::PermissionDenied,
            ),
            ("NoSuchKey", StatusCode::NOT_FOUND, ErrorKind::NotFound),
            (
                "BucketAlreadyExists",
                StatusCode::CONFLICT,
                ErrorKind::AlreadyExists,
            ),
            (
                "InvalidBucketName",
                StatusCode::BAD_REQUEST,
                ErrorKind::InvalidPath,
            ),
            (
                "MalformedXML",
                StatusCode::BAD_REQUEST,
                ErrorKind::MalformedResponse,
            ),
            (
                "SlowDown",
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorKind::RateLimited {
                    retry_after_ms: None,
                },
            ),
            (
                "NotImplemented",
                StatusCode::NOT_IMPLEMENTED,
                ErrorKind::UnsupportedOperation,
            ),
        ];
        for (code, st, expected) in err_matrix {
            let xml = format!("<Error><Code>{code}</Code><Message>m</Message></Error>");
            assert_eq!(map_s3_error_response(st, xml.as_bytes()).kind, expected);
        }
    }

    #[tokio::test]
    async fn s3_builders_region_session_token_path_style_and_presign_mock() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mock = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
                let xml = "<ListAllMyBucketsResult><Buckets/></ListAllMyBucketsResult>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n{}",
                    xml.len(),
                    xml
                );
                let _ = tokio::io::AsyncWriteExt::write_all(&mut sock, resp.as_bytes()).await;
            }
        });

        let cancel = CancellationToken::new();
        let creds = ConnectionCredentials {
            protocol: ProtocolKind::S3,
            host: format!("http://localhost:{}", addr.port()),
            port: addr.port(),
            username: "test-access-key-01".to_string(),
            password_or_token: Some("test-secret-key-01".to_string()),
            initial_path: None,
            trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
        };

        let mut vh_conn = S3Connection::default()
            .with_part_size(MIN_S3_PART_SIZE)
            .unwrap()
            .with_region("eu-west-1")
            .with_session_token("temp-tok-1")
            .with_path_style(false)
            .with_transcript(TranscriptSink::new("s3-ut", 16));
        vh_conn.connect(&creds, &cancel).await.unwrap();
        let vh_url = vh_conn
            .generate_signed_url(&VfsPath::parse("/demo-bucket/doc.txt").unwrap(), 120)
            .await
            .unwrap();
        assert!(vh_url.contains("demo-bucket.localhost"));
        assert!(vh_url.contains("eu-west-1"));
        assert!(vh_url.contains("X-Amz-Security-Token=temp-tok-1"));
        vh_conn.disconnect().await.unwrap();

        let mut ps_conn = S3Connection::new().with_path_style(true);
        ps_conn.connect(&creds, &cancel).await.unwrap();
        let ps_url = ps_conn
            .generate_signed_url(&VfsPath::parse("/demo-bucket/doc.txt").unwrap(), 120)
            .await
            .unwrap();
        assert!(ps_url.contains("/demo-bucket/doc.txt?"));
        ps_conn.disconnect().await.unwrap();
        mock.abort();
    }
}
