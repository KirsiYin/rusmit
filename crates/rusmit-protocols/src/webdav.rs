use crate::connection::{
    ConnectionCredentials, ConnectionOptions, ProgressCallback, RemoteConnection,
    StreamingRemoteConnection, TransferRequest, escape_public_url_path,
};
use crate::protocol::{ProtocolFamily, ProtocolKind};
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures::stream::StreamExt;
use quick_xml::Reader as XmlReader;
use quick_xml::events::Event;
use reqwest::{Client, Method, Response, StatusCode, header};
use rusmit_core::{
    CancellationToken, DeadlinePolicy, ErrorKind, ProgressSnapshot, RusmitError, RusmitResult,
    TlsTrustPolicy, TranscriptDirection, TranscriptSink, build_rustls_client_config,
    run_with_cancel_and_timeout,
};
use rusmit_vfs::{FilePermissions, NodeKind, VfsNode, VfsPath};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebDavDepth {
    Zero,
    One,
    Infinity,
}

impl WebDavDepth {
    pub fn as_header_value(self) -> &'static str {
        match self {
            Self::Zero => "0",
            Self::One => "1",
            Self::Infinity => "infinity",
        }
    }
}

#[derive(Debug, Clone, Default)]
struct DavCapabilities {
    dav_levels: Vec<String>,
    allowed_methods: Vec<String>,
    supports_mod_exec: bool,
}

#[derive(Debug, Clone)]
struct WebDavSession {
    client: Client,
    origin_url: String,
    auth_header: Option<String>,
    current_dir: VfsPath,
    cookies: Arc<Mutex<BTreeMap<String, String>>>,
    capabilities: DavCapabilities,
    deadline_policy: DeadlinePolicy,
    transcript: Option<TranscriptSink>,
}

impl WebDavSession {
    fn log_transcript(&self, dir: TranscriptDirection, line: &str) {
        if let Some(sink) = &self.transcript {
            sink.append(dir, line);
        }
    }

    fn url_for_path(&self, path: &VfsPath, trailing_slash: bool) -> RusmitResult<String> {
        let mut parsed = url::Url::parse(&self.origin_url).map_err(|e| {
            RusmitError::configuration_invalid(format!("invalid WebDAV origin URL: {e}"))
        })?;
        {
            let mut segs = parsed.path_segments_mut().map_err(|_| {
                RusmitError::configuration_invalid("WebDAV origin URL cannot be a base")
            })?;
            segs.clear();
            for seg in path.segments() {
                segs.push(seg);
            }
            if trailing_slash && !path.is_root() {
                segs.push("");
            }
        }
        Ok(parsed.into())
    }

    fn apply_cookies_and_auth(&self, mut req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(auth) = &self.auth_header {
            req = req.header(header::AUTHORIZATION, auth);
        }
        if let Ok(guard) = self.cookies.lock() {
            if !guard.is_empty() {
                let cookie_str = guard
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join("; ");
                req = req.header(header::COOKIE, cookie_str);
            }
        }
        req
    }

    fn record_response_cookies(&self, resp: &Response) {
        let Ok(mut guard) = self.cookies.lock() else {
            return;
        };
        for val in resp.headers().get_all(header::SET_COOKIE) {
            let Ok(raw) = val.to_str() else {
                continue;
            };
            let kv = raw.split(';').next().unwrap_or(raw);
            if let Some((k, v)) = kv.split_once('=') {
                let key = k.trim();
                if !key.is_empty() {
                    guard.insert(key.to_string(), v.trim().to_string());
                }
            }
        }
    }

    async fn send_request(
        &self,
        method: Method,
        url: &str,
        extra_headers: &[(&str, &str)],
        body: Option<reqwest::Body>,
        cancel: &CancellationToken,
    ) -> RusmitResult<Response> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("WebDAV request cancelled"));
        }

        self.log_transcript(TranscriptDirection::Outgoing, &format!("{method} {url}"));
        let mut builder = self.client.request(method.clone(), url);
        builder = self.apply_cookies_and_auth(builder);
        for &(k, v) in extra_headers {
            if k.eq_ignore_ascii_case("authorization") {
                self.log_transcript(TranscriptDirection::Outgoing, &format!("{k}: {v}"));
            }
            builder = builder.header(k, v);
        }
        if let Some(b) = body {
            builder = builder.body(b);
        }

        let timeout = self.deadline_policy.io_timeout;
        let resp = run_with_cancel_and_timeout(cancel, timeout, async {
            builder.send().await.map_err(map_reqwest_error)
        })
        .await?;

        self.log_transcript(
            TranscriptDirection::Incoming,
            &format!("{} {url} -> {}", method, resp.status()),
        );
        self.record_response_cookies(&resp);
        Ok(resp)
    }

    async fn propfind_raw(
        &self,
        path: &VfsPath,
        depth: WebDavDepth,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<VfsNode>> {
        let url = self.url_for_path(path, false)?;
        let propfind_body = r#"<?xml version="1.0" encoding="utf-8"?>
<D:propfind xmlns:D="DAV:">
  <D:prop>
    <D:displayname/>
    <D:getcontentlength/>
    <D:getlastmodified/>
    <D:resourcetype/>
    <D:getetag/>
  </D:prop>
</D:propfind>"#;

        let method = Method::from_bytes(b"PROPFIND").expect("valid PROPFIND method");
        let (dk, dv) = WebDavConnection::depth_header(depth);
        let resp = self
            .send_request(
                method,
                &url,
                &[(dk, dv), ("Content-Type", "application/xml; charset=utf-8")],
                Some(reqwest::Body::from(propfind_body)),
                cancel,
            )
            .await?;

        let status = resp.status();
        if status != StatusCode::MULTI_STATUS && !status.is_success() {
            return Err(map_http_status(status, &resp, "PROPFIND failed"));
        }

        let xml_body =
            run_with_cancel_and_timeout(cancel, self.deadline_policy.io_timeout, async {
                resp.text().await.map_err(map_reqwest_error)
            })
            .await?;

        parse_propfind_multistatus(&xml_body, path, depth)
    }
}

fn resolve_effective_trust_policy(
    creds: &ConnectionCredentials,
    options: &ConnectionOptions,
) -> TlsTrustPolicy {
    if !matches!(creds.trust_policy, TlsTrustPolicy::SystemRootsStrict) {
        return creds.trust_policy.clone();
    }
    if options.insecure_testbed {
        return TlsTrustPolicy::InsecureTestbedOnly;
    }
    if let Some(fp) = &options.pinned_fingerprint {
        return TlsTrustPolicy::allow_fingerprint(fp);
    }
    creds.trust_policy.clone()
}

fn map_reqwest_error(err: reqwest::Error) -> RusmitError {
    if err.is_timeout() {
        return RusmitError::timeout(format!("WebDAV request timed out: {err}"));
    }
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("certificate") || lower.contains("tls") || lower.contains("ssl") {
        return RusmitError::tls_untrusted(format!("WebDAV TLS error: {err}"));
    }
    RusmitError::network_io(format!("WebDAV HTTP error: {err}"))
}

fn parse_retry_after_ms(resp: &Response) -> Option<u64> {
    let val = resp.headers().get(header::RETRY_AFTER)?.to_str().ok()?;
    val.trim()
        .parse::<u64>()
        .ok()
        .map(|s| s.saturating_mul(1000))
}

fn map_http_status(status: StatusCode, resp: &Response, context: &str) -> RusmitError {
    let code_str = format!("HTTP_{}", status.as_u16());
    let kind = match status {
        StatusCode::UNAUTHORIZED => ErrorKind::AuthenticationFailed,
        StatusCode::FORBIDDEN => ErrorKind::PermissionDenied,
        StatusCode::NOT_FOUND | StatusCode::GONE => ErrorKind::NotFound,
        StatusCode::CONFLICT | StatusCode::PRECONDITION_FAILED => ErrorKind::AlreadyExists,
        StatusCode::METHOD_NOT_ALLOWED => ErrorKind::AlreadyExists,
        StatusCode::TOO_MANY_REQUESTS => {
            return RusmitError::rate_limited(
                parse_retry_after_ms(resp),
                format!("{context}: HTTP 429"),
            )
            .with_protocol_code(code_str);
        }
        StatusCode::INSUFFICIENT_STORAGE => ErrorKind::QuotaExceeded,
        StatusCode::NOT_IMPLEMENTED => ErrorKind::UnsupportedOperation,
        StatusCode::RANGE_NOT_SATISFIABLE => ErrorKind::ConfigurationInvalid,
        s if s.is_server_error() => ErrorKind::NetworkIo,
        _ => ErrorKind::NetworkIo,
    };
    RusmitError::new(kind, format!("{context}: HTTP {status}")).with_protocol_code(code_str)
}

fn percent_decode_str(input: &str) -> RusmitResult<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h1 = bytes[i + 1];
            let h2 = bytes[i + 2];
            if let (Some(d1), Some(d2)) = (hex_val(h1), hex_val(h2)) {
                let byte = (d1 << 4) | d2;
                if byte == 0 {
                    return Err(RusmitError::invalid_path(
                        "WebDAV href contains percent-encoded NUL byte",
                    ));
                }
                out.push(byte);
                i += 3;
                continue;
            }
        }
        if bytes[i] == 0 {
            return Err(RusmitError::malformed_response(
                "WebDAV href contains NUL byte",
            ));
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out)
        .map_err(|_| RusmitError::malformed_response("WebDAV href is not valid UTF-8"))
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_href_to_path(raw_href: &str) -> RusmitResult<String> {
    let trimmed = raw_href.trim();
    let raw_path = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let parsed = url::Url::parse(trimmed).map_err(|e| {
            RusmitError::malformed_response(format!("invalid WebDAV href URL '{trimmed}': {e}"))
        })?;
        parsed.path().to_string()
    } else {
        trimmed
            .split(['?', '#'])
            .next()
            .unwrap_or(trimmed)
            .to_string()
    };
    let decoded = percent_decode_str(&raw_path)?;
    for seg in decoded.split('/') {
        if seg == ".." {
            return Err(RusmitError::invalid_path(format!(
                "WebDAV href '{decoded}' contains path traversal"
            )));
        }
    }
    Ok(decoded)
}

fn parse_dav_datetime(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    if let Ok(dt) = DateTime::parse_from_rfc2822(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    None
}

#[derive(Default)]
struct ParsedPropstat {
    status_ok: bool,
    is_collection: bool,
    content_length: Option<u64>,
    last_modified: Option<DateTime<Utc>>,
    etag: Option<String>,
    executable: Option<bool>,
}

#[derive(Default)]
struct ParsedResponse {
    href: Option<String>,
    propstats: Vec<ParsedPropstat>,
}

fn apply_propfind_tag_value(
    tag: &str,
    val: String,
    current_resp: &mut Option<ParsedResponse>,
    current_propstat: &mut Option<ParsedPropstat>,
) {
    match tag {
        "href" => {
            if let Some(resp) = current_resp {
                resp.href = Some(val);
            }
        }
        "status" => {
            if let Some(ps) = current_propstat {
                ps.status_ok = val.contains(" 200 ");
            }
        }
        "getcontentlength" => {
            if let Some(ps) = current_propstat {
                ps.content_length = val.parse::<u64>().ok();
            }
        }
        "getlastmodified" => {
            if let Some(ps) = current_propstat {
                ps.last_modified = parse_dav_datetime(&val);
            }
        }
        "getetag" => {
            if let Some(ps) = current_propstat
                && !val.is_empty()
            {
                ps.etag = Some(val);
            }
        }
        "executable" => {
            if let Some(ps) = current_propstat {
                ps.executable =
                    Some(val.eq_ignore_ascii_case("T") || val.eq_ignore_ascii_case("true"));
            }
        }
        _ => {}
    }
}

#[derive(Default)]
struct PropfindXmlState {
    saw_multistatus: bool,
    current_resp: Option<ParsedResponse>,
    current_propstat: Option<ParsedPropstat>,
    in_resourcetype: bool,
    active_tag: Option<String>,
    text_buf: String,
    responses: Vec<ParsedResponse>,
}

impl PropfindXmlState {
    fn on_start(&mut self, local: String) {
        match local.as_str() {
            "multistatus" => self.saw_multistatus = true,
            "response" => self.current_resp = Some(ParsedResponse::default()),
            "propstat" => self.current_propstat = Some(ParsedPropstat::default()),
            "resourcetype" => self.in_resourcetype = true,
            "collection" if self.in_resourcetype => {
                if let Some(ps) = &mut self.current_propstat {
                    ps.is_collection = true;
                }
            }
            "href" | "status" | "getcontentlength" | "getlastmodified" | "getetag"
            | "executable" => {
                self.active_tag = Some(local);
                self.text_buf.clear();
            }
            _ => {}
        }
    }

    fn on_end(&mut self, local: &str) {
        match local {
            "resourcetype" => self.in_resourcetype = false,
            "propstat" => {
                if let (Some(resp), Some(ps)) =
                    (&mut self.current_resp, self.current_propstat.take())
                {
                    resp.propstats.push(ps);
                }
            }
            "response" => {
                if let Some(resp) = self.current_resp.take() {
                    self.responses.push(resp);
                }
            }
            tag if self.active_tag.as_deref() == Some(tag) => {
                let val = self.text_buf.trim().to_string();
                apply_propfind_tag_value(
                    tag,
                    val,
                    &mut self.current_resp,
                    &mut self.current_propstat,
                );
                self.active_tag = None;
                self.text_buf.clear();
            }
            _ => {}
        }
    }
}

fn read_propfind_responses(xml_body: &str) -> RusmitResult<Vec<ParsedResponse>> {
    let mut reader = XmlReader::from_str(xml_body);
    reader.config_mut().trim_text(true);
    let mut st = PropfindXmlState::default();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                st.on_start(String::from_utf8_lossy(e.local_name().as_ref()).to_ascii_lowercase());
            }
            Ok(Event::Empty(e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).to_ascii_lowercase();
                if local == "collection"
                    && st.in_resourcetype
                    && let Some(ps) = &mut st.current_propstat
                {
                    ps.is_collection = true;
                }
            }
            Ok(Event::Text(e)) if st.active_tag.is_some() => {
                let txt = e.unescape().map_err(|err| {
                    RusmitError::malformed_response(format!("WebDAV XML text unescape: {err}"))
                })?;
                st.text_buf.push_str(&txt);
            }
            Ok(Event::CData(e)) if st.active_tag.is_some() => {
                st.text_buf.push_str(&String::from_utf8_lossy(e.as_ref()));
            }
            Ok(Event::End(e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).to_ascii_lowercase();
                st.on_end(&local);
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(RusmitError::malformed_response(format!(
                    "WebDAV 207 XML parse error: {e}"
                )));
            }
            _ => {}
        }
    }

    if !st.saw_multistatus {
        return Err(RusmitError::malformed_response(
            "WebDAV PROPFIND response missing <multistatus> root element",
        ));
    }
    Ok(st.responses)
}

fn parsed_response_to_node(
    resp: ParsedResponse,
    queried_norm: &str,
    depth: WebDavDepth,
) -> RusmitResult<Option<VfsNode>> {
    let Some(raw_href) = resp.href else {
        return Ok(None);
    };
    let decoded_href = decode_href_to_path(&raw_href)?;
    let decoded_norm = decoded_href.trim_end_matches('/');
    if depth == WebDavDepth::One && decoded_norm == queried_norm {
        return Ok(None);
    }

    let vfs_path = VfsPath::parse(&decoded_href)?;
    let name = vfs_path
        .file_name()
        .map(str::to_string)
        .unwrap_or_else(|| "/".to_string());

    let mut is_collection = false;
    let mut size_bytes = 0u64;
    let mut modified_at = None;
    let mut etag = None;
    let mut executable = None;

    for ps in resp.propstats.into_iter().filter(|ps| ps.status_ok) {
        is_collection |= ps.is_collection;
        size_bytes = ps.content_length.unwrap_or(size_bytes);
        modified_at = ps.last_modified.or(modified_at);
        etag = ps.etag.or(etag);
        executable = ps.executable.or(executable);
    }

    let kind = if is_collection {
        NodeKind::Folder
    } else {
        NodeKind::File
    };
    let mut node = VfsNode::new(name, vfs_path, kind, size_bytes);
    node.modified_at = modified_at;
    node.permissions.mode = Some(if is_collection || executable == Some(true) {
        0o755
    } else {
        0o644
    });
    if let Some(tag) = etag {
        node.extended_attributes.insert("etag".to_string(), tag);
    }
    Ok(Some(node))
}

pub fn parse_propfind_multistatus(
    xml_body: &str,
    queried_path: &VfsPath,
    depth: WebDavDepth,
) -> RusmitResult<Vec<VfsNode>> {
    let responses = read_propfind_responses(xml_body)?;
    let queried_norm = queried_path.as_str().trim_end_matches('/');
    let mut nodes = Vec::new();
    for resp in responses {
        if let Some(node) = parsed_response_to_node(resp, queried_norm, depth)? {
            nodes.push(node);
        }
    }
    nodes.sort_by(VfsNode::compare_folders_first);
    Ok(nodes)
}

pub struct WebDavConnection {
    protocol: ProtocolKind,
    options: ConnectionOptions,
    transcript: Option<TranscriptSink>,
    session: tokio::sync::Mutex<Option<WebDavSession>>,
}

impl std::fmt::Debug for WebDavConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebDavConnection")
            .field("protocol", &self.protocol)
            .field("options", &self.options)
            .finish()
    }
}

impl Default for WebDavConnection {
    fn default() -> Self {
        Self::new(ProtocolKind::WebDav)
    }
}

impl WebDavConnection {
    pub fn new(protocol: ProtocolKind) -> Self {
        Self {
            protocol,
            options: ConnectionOptions::default(),
            transcript: None,
            session: tokio::sync::Mutex::new(None),
        }
    }

    pub fn with_options(protocol: ProtocolKind, options: ConnectionOptions) -> Self {
        Self {
            protocol,
            options,
            transcript: None,
            session: tokio::sync::Mutex::new(None),
        }
    }

    pub fn with_transcript(mut self, transcript: TranscriptSink) -> Self {
        self.transcript = Some(transcript);
        self
    }

    pub fn set_transcript(&mut self, transcript: Option<TranscriptSink>) {
        self.transcript = transcript;
    }

    pub fn depth_header(depth: WebDavDepth) -> (&'static str, &'static str) {
        ("Depth", depth.as_header_value())
    }

    pub async fn dav_capabilities(&self) -> Option<(Vec<String>, Vec<String>, bool)> {
        let guard = self.session.lock().await;
        guard.as_ref().map(|s| {
            (
                s.capabilities.dav_levels.clone(),
                s.capabilities.allowed_methods.clone(),
                s.capabilities.supports_mod_exec,
            )
        })
    }
}

fn parse_options_capabilities(opt_resp: &Response) -> DavCapabilities {
    let split_csv = |raw: &str| -> Vec<String> {
        raw.split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    };
    let dav_levels = opt_resp
        .headers()
        .get("DAV")
        .and_then(|v| v.to_str().ok())
        .map(split_csv)
        .unwrap_or_default();
    let allowed_methods = opt_resp
        .headers()
        .get(header::ALLOW)
        .and_then(|v| v.to_str().ok())
        .map(split_csv)
        .unwrap_or_default();
    let supports_mod_exec = opt_resp
        .headers()
        .get(header::SERVER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.to_ascii_lowercase().contains("mod_exec"));
    DavCapabilities {
        dav_levels,
        allowed_methods,
        supports_mod_exec,
    }
}

#[async_trait]
impl RemoteConnection for WebDavConnection {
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
        if creds.protocol.family() != ProtocolFamily::WebDav {
            return Err(RusmitError::configuration_invalid(format!(
                "WebDavConnection cannot connect to non-WebDAV protocol {:?}",
                creds.protocol
            )));
        }
        self.protocol = creds.protocol;
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("WebDAV connect cancelled"));
        }

        let scheme = if creds.protocol == ProtocolKind::WebDavHttps {
            "https"
        } else {
            "http"
        };
        let port = if creds.port == 0 {
            creds.protocol.default_port()
        } else {
            creds.port
        };
        let origin_url = format!("{scheme}://{}:{port}", creds.host);

        let mut builder = Client::builder()
            .no_proxy()
            .connect_timeout(self.options.deadline_policy.connect_timeout)
            .timeout(self.options.deadline_policy.io_timeout);

        if creds.protocol == ProtocolKind::WebDavHttps {
            let policy = resolve_effective_trust_policy(creds, &self.options);
            builder = builder.use_preconfigured_tls(build_rustls_client_config(&policy)?);
        }

        let client = builder.build().map_err(|e| {
            RusmitError::configuration_invalid(format!("failed to build WebDAV client: {e}"))
        })?;

        let auth_header = if !creds.username.is_empty() || creds.password_or_token.is_some() {
            let pass = creds.password_or_token.as_deref().unwrap_or("");
            Some(format!(
                "Basic {}",
                BASE64.encode(format!("{}:{pass}", creds.username))
            ))
        } else {
            None
        };

        let initial_dir = creds.initial_path.clone().unwrap_or_else(VfsPath::root);
        let mut sess = WebDavSession {
            client,
            origin_url,
            auth_header,
            current_dir: initial_dir.clone(),
            cookies: Arc::new(Mutex::new(BTreeMap::new())),
            capabilities: DavCapabilities::default(),
            deadline_policy: self.options.deadline_policy.clone(),
            transcript: self.transcript.clone(),
        };

        let probe_url = sess.url_for_path(&initial_dir, !initial_dir.is_root())?;
        let opt_resp = sess
            .send_request(Method::OPTIONS, &probe_url, &[], None, cancel)
            .await?;
        if !opt_resp.status().is_success() {
            return Err(map_http_status(
                opt_resp.status(),
                &opt_resp,
                "WebDAV OPTIONS failed",
            ));
        }

        sess.capabilities = parse_options_capabilities(&opt_resp);
        let _ = sess
            .propfind_raw(&initial_dir, WebDavDepth::Zero, cancel)
            .await?;
        *self.session.lock().await = Some(sess);
        Ok(())
    }

    async fn disconnect(&mut self) -> RusmitResult<()> {
        *self.session.lock().await = None;
        Ok(())
    }

    async fn pwd(&self, cancel: &CancellationToken) -> RusmitResult<VfsPath> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("WebDAV pwd cancelled"));
        }
        let guard = self.session.lock().await;
        let sess = guard.as_ref().ok_or_else(|| {
            RusmitError::configuration_invalid("WebDAV connection is not connected")
        })?;
        Ok(sess.current_dir.clone())
    }

    async fn change_dir(&mut self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("WebDAV change_dir cancelled"));
        }
        let mut guard = self.session.lock().await;
        let sess = guard.as_mut().ok_or_else(|| {
            RusmitError::configuration_invalid("WebDAV connection is not connected")
        })?;
        let nodes = sess.propfind_raw(path, WebDavDepth::Zero, cancel).await?;
        if let Some(node) = nodes.first() {
            if !node.kind.is_folder_like() {
                return Err(RusmitError::invalid_path(format!(
                    "WebDAV path '{path}' is not a directory"
                )));
            }
        }
        sess.current_dir = path.clone();
        Ok(())
    }

    async fn list_dir(
        &self,
        path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<VfsNode>> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("WebDAV list_dir cancelled"));
        }
        let sess = {
            let guard = self.session.lock().await;
            guard.clone().ok_or_else(|| {
                RusmitError::configuration_invalid("WebDAV connection is not connected")
            })?
        };
        sess.propfind_raw(path, WebDavDepth::One, cancel).await
    }

    async fn stat(&self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<VfsNode> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("WebDAV stat cancelled"));
        }
        let sess = {
            let guard = self.session.lock().await;
            guard.clone().ok_or_else(|| {
                RusmitError::configuration_invalid("WebDAV connection is not connected")
            })?
        };
        let mut nodes = sess.propfind_raw(path, WebDavDepth::Zero, cancel).await?;
        nodes
            .pop()
            .ok_or_else(|| RusmitError::not_found(format!("WebDAV path not found: {path}")))
    }

    async fn mkdir(
        &self,
        path: &VfsPath,
        _perms: Option<&FilePermissions>,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("WebDAV mkdir cancelled"));
        }
        let sess = {
            let guard = self.session.lock().await;
            guard.clone().ok_or_else(|| {
                RusmitError::configuration_invalid("WebDAV connection is not connected")
            })?
        };
        let url = sess.url_for_path(path, true)?;
        let mkcol = Method::from_bytes(b"MKCOL").expect("valid MKCOL method");
        let resp = sess.send_request(mkcol, &url, &[], None, cancel).await?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        if status == StatusCode::CONFLICT {
            return Err(RusmitError::not_found(format!(
                "WebDAV MKCOL parent directory missing for '{path}'"
            )));
        }
        Err(map_http_status(status, &resp, "WebDAV MKCOL failed"))
    }

    async fn download(
        &self,
        req: &TransferRequest,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<u8>> {
        req.validate()?;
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
            return Err(RusmitError::cancelled("WebDAV upload cancelled"));
        }
        let sess = {
            let guard = self.session.lock().await;
            guard.clone().ok_or_else(|| {
                RusmitError::configuration_invalid("WebDAV connection is not connected")
            })?
        };
        let url = sess.url_for_path(&req.remote_path, false)?;
        let total = bytes.len() as u64;
        let resp = sess
            .send_request(
                Method::PUT,
                &url,
                &[],
                Some(reqwest::Body::from(bytes.to_vec())),
                cancel,
            )
            .await?;
        if !resp.status().is_success() {
            return Err(map_http_status(resp.status(), &resp, "WebDAV PUT failed"));
        }
        Ok(total)
    }

    async fn delete(&self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("WebDAV delete cancelled"));
        }
        let sess = {
            let guard = self.session.lock().await;
            guard.clone().ok_or_else(|| {
                RusmitError::configuration_invalid("WebDAV connection is not connected")
            })?
        };
        let url = sess.url_for_path(path, false)?;
        let resp = sess
            .send_request(Method::DELETE, &url, &[], None, cancel)
            .await?;
        if !resp.status().is_success() {
            return Err(map_http_status(
                resp.status(),
                &resp,
                "WebDAV DELETE failed",
            ));
        }
        Ok(())
    }

    async fn rename(
        &self,
        from: &VfsPath,
        to: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("WebDAV MOVE cancelled"));
        }
        let sess = {
            let guard = self.session.lock().await;
            guard.clone().ok_or_else(|| {
                RusmitError::configuration_invalid("WebDAV connection is not connected")
            })?
        };
        let src_url = sess.url_for_path(from, false)?;
        let dst_url = sess.url_for_path(to, false)?;
        let method = Method::from_bytes(b"MOVE").expect("valid MOVE method");
        let resp = sess
            .send_request(
                method,
                &src_url,
                &[("Destination", dst_url.as_str()), ("Overwrite", "T")],
                None,
                cancel,
            )
            .await?;
        if !resp.status().is_success() {
            return Err(map_http_status(resp.status(), &resp, "WebDAV MOVE failed"));
        }
        Ok(())
    }

    async fn move_node(
        &self,
        from: &VfsPath,
        to_dir: &VfsPath,
        new_name: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let dest = to_dir.join(new_name)?;
        self.rename(from, &dest, cancel).await
    }

    async fn remote_copy(
        &self,
        from: &VfsPath,
        to_dir: &VfsPath,
        new_name: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("WebDAV COPY cancelled"));
        }
        let dest = to_dir.join(new_name)?;
        let sess = {
            let guard = self.session.lock().await;
            guard.clone().ok_or_else(|| {
                RusmitError::configuration_invalid("WebDAV connection is not connected")
            })?
        };
        let src_url = sess.url_for_path(from, false)?;
        let dst_url = sess.url_for_path(&dest, false)?;
        let method = Method::from_bytes(b"COPY").expect("valid COPY method");
        let resp = sess
            .send_request(
                method,
                &src_url,
                &[("Destination", dst_url.as_str()), ("Overwrite", "T")],
                None,
                cancel,
            )
            .await?;
        if !resp.status().is_success() {
            return Err(map_http_status(resp.status(), &resp, "WebDAV COPY failed"));
        }
        Ok(())
    }

    async fn change_attributes(
        &self,
        path: &VfsPath,
        perms: &FilePermissions,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("WebDAV PROPPATCH cancelled"));
        }
        let sess = {
            let guard = self.session.lock().await;
            guard.clone().ok_or_else(|| {
                RusmitError::configuration_invalid("WebDAV connection is not connected")
            })?
        };
        let exec_flag = perms
            .mode
            .map(|m| if (m & 0o111) != 0 { "T" } else { "F" })
            .unwrap_or("F");
        let body = format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
<D:propertyupdate xmlns:D="DAV:" xmlns:lp2="http://apache.org/dav/props/">
  <D:set>
    <D:prop>
      <lp2:executable>{exec_flag}</lp2:executable>
    </D:prop>
  </D:set>
</D:propertyupdate>"#
        );
        let url = sess.url_for_path(path, false)?;
        let method = Method::from_bytes(b"PROPPATCH").expect("valid PROPPATCH method");
        let resp = sess
            .send_request(
                method,
                &url,
                &[("Content-Type", "application/xml; charset=utf-8")],
                Some(reqwest::Body::from(body)),
                cancel,
            )
            .await?;
        let status = resp.status();
        if status == StatusCode::FORBIDDEN
            || status == StatusCode::METHOD_NOT_ALLOWED
            || status == StatusCode::NOT_IMPLEMENTED
        {
            return Err(RusmitError::unsupported(format!(
                "WebDAV server rejected PROPPATCH executable attribute ({status})"
            )));
        }
        if !status.is_success() && status != StatusCode::MULTI_STATUS {
            return Err(map_http_status(status, &resp, "WebDAV PROPPATCH failed"));
        }
        Ok(())
    }

    async fn resolve_symlink(
        &self,
        _path: &VfsPath,
        _cancel: &CancellationToken,
    ) -> RusmitResult<VfsPath> {
        Err(RusmitError::unsupported(
            "WebDAV does not support symbolic link resolution",
        ))
    }

    async fn create_symlink(
        &self,
        _link_path: &VfsPath,
        _target: &VfsPath,
        _cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        Err(RusmitError::unsupported(
            "WebDAV does not support creating symbolic links",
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
            "WebDAV does not support raw interactive commands",
        ))
    }

    async fn keep_alive(&self, cancel: &CancellationToken) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("WebDAV keep_alive cancelled"));
        }
        let sess = {
            let guard = self.session.lock().await;
            guard.clone().ok_or_else(|| {
                RusmitError::configuration_invalid("WebDAV connection is not connected")
            })?
        };
        let url = sess.url_for_path(&sess.current_dir, !sess.current_dir.is_root())?;
        let resp = sess
            .send_request(Method::OPTIONS, &url, &[], None, cancel)
            .await?;
        if !resp.status().is_success() {
            return Err(map_http_status(
                resp.status(),
                &resp,
                "WebDAV keep_alive OPTIONS failed",
            ));
        }
        Ok(())
    }
}

#[async_trait]
impl StreamingRemoteConnection for WebDavConnection {
    async fn download_stream(
        &self,
        req: &TransferRequest,
        sink: &mut (dyn AsyncWrite + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        req.validate()?;
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("WebDAV download_stream cancelled"));
        }
        let sess = {
            let guard = self.session.lock().await;
            guard.clone().ok_or_else(|| {
                RusmitError::configuration_invalid("WebDAV connection is not connected")
            })?
        };
        let url = sess.url_for_path(&req.remote_path, false)?;
        let range_val;
        let headers_slice: Vec<(&str, &str)> = if req.byte_offset > 0 {
            range_val = format!("bytes={}-", req.byte_offset);
            vec![("Range", range_val.as_str())]
        } else {
            Vec::new()
        };

        let resp = sess
            .send_request(Method::GET, &url, &headers_slice, None, cancel)
            .await?;
        let status = resp.status();
        if status != StatusCode::OK && status != StatusCode::PARTIAL_CONTENT {
            return Err(map_http_status(status, &resp, "WebDAV GET failed"));
        }

        let content_len = resp.content_length().or(req.total_size);
        let mut stream = resp.bytes_stream();
        let mut total_written = 0u64;
        let timeout = sess.deadline_policy.io_timeout;

        while let Some(chunk_res) =
            run_with_cancel_and_timeout(cancel, timeout, async { Ok(stream.next().await) }).await?
        {
            let chunk = chunk_res.map_err(map_reqwest_error)?;
            sink.write_all(&chunk).await?;
            total_written += chunk.len() as u64;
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
                total_bytes: content_len.or(Some(total_written)),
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
            return Err(RusmitError::cancelled("WebDAV upload_stream cancelled"));
        }
        let sess = {
            let guard = self.session.lock().await;
            guard.clone().ok_or_else(|| {
                RusmitError::configuration_invalid("WebDAV connection is not connected")
            })?
        };
        let url = sess.url_for_path(&req.remote_path, false)?;

        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
        let body_stream = futures::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });
        let body = reqwest::Body::wrap_stream(body_stream);

        let item_label = req.remote_path.as_str().to_string();
        let total_hint = req.total_size;
        let timeout = sess.deadline_policy.io_timeout;

        let producer = async {
            let mut total_sent = 0u64;
            let mut buf = [0u8; 64 * 1024];
            loop {
                if cancel.is_cancelled() {
                    return Err(RusmitError::cancelled("WebDAV upload_stream cancelled"));
                }
                let n = run_with_cancel_and_timeout(cancel, timeout, async {
                    source.read(&mut buf).await.map_err(RusmitError::from)
                })
                .await?;
                if n == 0 {
                    break;
                }
                let chunk = Bytes::copy_from_slice(&buf[..n]);
                if tx.send(Ok(chunk)).await.is_err() {
                    break;
                }
                total_sent += n as u64;
                if let Some(cb) = progress {
                    cb(ProgressSnapshot {
                        bytes_transferred: total_sent,
                        total_bytes: total_hint,
                        items_completed: 0,
                        total_items: Some(1),
                        bytes_per_second: 0,
                        current_item: Some(item_label.clone()),
                    });
                }
            }
            drop(tx);
            Ok(total_sent)
        };

        let sender = async {
            let resp = sess
                .send_request(Method::PUT, &url, &[], Some(body), cancel)
                .await?;
            if !resp.status().is_success() {
                return Err(map_http_status(resp.status(), &resp, "WebDAV PUT failed"));
            }
            Ok(())
        };

        let (total_sent, ()) = tokio::try_join!(producer, sender)?;

        if let Some(cb) = progress {
            cb(ProgressSnapshot {
                bytes_transferred: total_sent,
                total_bytes: total_hint.or(Some(total_sent)),
                items_completed: 1,
                total_items: Some(1),
                bytes_per_second: 0,
                current_item: Some(req.remote_path.as_str().to_string()),
            });
        }
        Ok(total_sent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webdav_depth_builders_href_decoding_and_edge_cases() {
        assert_eq!(WebDavDepth::Zero.as_header_value(), "0");
        assert_eq!(WebDavDepth::One.as_header_value(), "1");
        assert_eq!(WebDavDepth::Infinity.as_header_value(), "infinity");
        assert_eq!(
            WebDavConnection::depth_header(WebDavDepth::Zero),
            ("Depth", "0")
        );

        let mut conn = WebDavConnection::default().with_transcript(TranscriptSink::new("dav", 8));
        assert_eq!(conn.protocol(), ProtocolKind::WebDav);
        assert!(conn.transcript().is_some());
        conn.set_transcript(None);
        assert!(conn.transcript().is_none());
        assert!(format!("{conn:?}").contains("WebDavConnection"));

        assert_eq!(
            decode_href_to_path("https://dav.example.test:8443/dir/a%20b.txt?x=1").unwrap(),
            "/dir/a b.txt"
        );
        assert_eq!(
            decode_href_to_path("/rel/path.txt?ver=2#frag").unwrap(),
            "/rel/path.txt"
        );
        assert_eq!(
            decode_href_to_path("/bad/%00null").unwrap_err().kind,
            ErrorKind::InvalidPath
        );
        assert_eq!(
            decode_href_to_path("/bad/\0raw").unwrap_err().kind,
            ErrorKind::MalformedResponse
        );
        assert_eq!(
            decode_href_to_path("/bad/%FF").unwrap_err().kind,
            ErrorKind::MalformedResponse
        );
        assert_eq!(
            decode_href_to_path("http://[::1").unwrap_err().kind,
            ErrorKind::MalformedResponse
        );
    }

    #[test]
    fn parses_multistatus_propfind_cdata_rfc3339_and_rejections() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:" xmlns:lp2="http://apache.org/dav/props/">
  <D:response>
    <D:href>/</D:href>
    <D:propstat>
      <D:prop><D:resourcetype><D:collection></D:collection></D:resourcetype></D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
  <D:response>
    <D:href><![CDATA[/script%20run.sh]]></D:href>
    <D:propstat>
      <D:prop>
        <D:getcontentlength>42</D:getcontentlength>
        <D:getlastmodified>2026-01-02T12:30:00Z</D:getlastmodified>
        <D:getetag>"abc-123"</D:getetag>
        <lp2:executable>true</lp2:executable>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
    <D:propstat>
      <D:prop><D:missing/></D:prop>
      <D:status>HTTP/1.1 404 Not Found</D:status>
    </D:propstat>
  </D:response>
  <D:response>
    <D:href>/plain.txt</D:href>
    <D:propstat>
      <D:prop><lp2:executable>F</lp2:executable></D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>"#;

        let nodes =
            parse_propfind_multistatus(xml, &VfsPath::root(), WebDavDepth::One).expect("207 xml");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].name, "plain.txt");
        assert_eq!(nodes[0].permissions.mode, Some(0o644));
        assert_eq!(nodes[1].name, "script run.sh");
        assert_eq!(nodes[1].size_bytes, 42);
        assert_eq!(nodes[1].permissions.mode, Some(0o755));
        assert!(nodes[1].modified_at.is_some());
        assert_eq!(
            nodes[1].extended_attributes.get("etag").map(String::as_str),
            Some("\"abc-123\"")
        );

        let base = VfsPath::parse("/dav").expect("base");
        for bad_xml in ["<unclosed", "<root><item/></root>"] {
            assert_eq!(
                parse_propfind_multistatus(bad_xml, &base, WebDavDepth::One)
                    .unwrap_err()
                    .kind,
                ErrorKind::MalformedResponse
            );
        }
        let trav = r#"<?xml version="1.0"?><D:multistatus xmlns:D="DAV:"><D:response><D:href>/dav/../etc/passwd</D:href></D:response></D:multistatus>"#;
        assert_eq!(
            parse_propfind_multistatus(trav, &base, WebDavDepth::One)
                .unwrap_err()
                .kind,
            ErrorKind::InvalidPath
        );
    }

    #[tokio::test]
    async fn webdav_mock_capabilities_cookies_and_unsupported_ops() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mock = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let n = tokio::io::AsyncReadExt::read(&mut sock, &mut buf)
                    .await
                    .unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp = if req.starts_with("OPTIONS ") {
                    "HTTP/1.1 200 OK\r\nDAV: 1, 2\r\nAllow: OPTIONS, PROPFIND\r\nServer: Apache mod_exec\r\nSet-Cookie: sid=xyz; Path=/\r\nContent-Length: 0\r\n\r\n".to_string()
                } else if req.starts_with("MKCOL ") {
                    "HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\n\r\n".to_string()
                } else if req.starts_with("PROPPATCH ") {
                    "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n".to_string()
                } else {
                    let xml = r#"<?xml version="1.0"?><D:multistatus xmlns:D="DAV:"><D:response><D:href>/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>"#;
                    format!(
                        "HTTP/1.1 207 Multi-Status\r\nContent-Length: {}\r\n\r\n{}",
                        xml.len(),
                        xml
                    )
                };
                let _ = tokio::io::AsyncWriteExt::write_all(&mut sock, resp.as_bytes()).await;
            }
        });

        let mut conn =
            WebDavConnection::with_options(ProtocolKind::WebDav, ConnectionOptions::default());
        assert!(conn.dav_capabilities().await.is_none());
        let cancel = CancellationToken::new();
        let creds = ConnectionCredentials {
            protocol: ProtocolKind::WebDav,
            host: "127.0.0.1".to_string(),
            port,
            username: "u".to_string(),
            password_or_token: Some("p".to_string()),
            initial_path: None,
            trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
        };
        conn.connect(&creds, &cancel).await.unwrap();
        let (levels, methods, mod_exec) = conn.dav_capabilities().await.unwrap();
        assert_eq!(levels, vec!["1", "2"]);
        assert_eq!(methods.len(), 2);
        assert!(mod_exec);

        conn.keep_alive(&cancel).await.unwrap();
        assert_eq!(
            conn.mkdir(&VfsPath::parse("/a/b").unwrap(), None, &cancel)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::NotFound
        );
        assert_eq!(
            conn.change_attributes(
                &VfsPath::parse("/f").unwrap(),
                &FilePermissions {
                    mode: Some(0o755),
                    ..Default::default()
                },
                &cancel,
            )
            .await
            .unwrap_err()
            .kind,
            ErrorKind::UnsupportedOperation
        );
        assert_eq!(
            conn.resolve_symlink(&VfsPath::root(), &cancel)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::UnsupportedOperation
        );
        assert_eq!(
            conn.create_symlink(&VfsPath::root(), &VfsPath::root(), &cancel)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::UnsupportedOperation
        );
        assert_eq!(
            conn.raw_command("NOOP", &cancel).await.unwrap_err().kind,
            ErrorKind::UnsupportedOperation
        );
        conn.disconnect().await.unwrap();
        mock.abort();
    }
}
