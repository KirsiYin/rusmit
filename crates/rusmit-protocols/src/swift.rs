use crate::connection::{
    ConnectionCredentials, ConnectionOptions, ProgressCallback, RemoteConnection,
    StreamingRemoteConnection, TransferRequest, escape_public_url_path,
};
use crate::protocol::ProtocolKind;
use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures::stream;
use reqwest::{Body, Client, Method, StatusCode};
use rusmit_core::{
    CancellationToken, DeadlinePolicy, ErrorKind, MimeTypeRegistry, ProgressSnapshot, RusmitError,
    RusmitResult, TlsTrustPolicy, TranscriptDirection, TranscriptSink, build_rustls_client_config,
};
use rusmit_vfs::{FilePermissions, NodeKind, VfsNode, VfsPath};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex, RwLock, mpsc};
use url::Url;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwiftPath {
    pub container: String,
    pub object_key: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SwiftAuthMode {
    #[default]
    Auto,
    AuthV1,
    KeystoneV3,
}

#[derive(Clone, Copy)]
struct KeystoneCreds<'a> {
    username: &'a str,
    secret: &'a str,
    domain_name: &'a str,
    project_name: Option<&'a str>,
}

fn extract_keystone_storage_endpoint(body: &[u8]) -> RusmitResult<String> {
    let parsed: KeystoneTokenResponse = serde_json::from_slice(body)
        .map_err(|e| RusmitError::malformed_response(format!("invalid Keystone v3 JSON: {e}")))?;
    let obj_store = parsed
        .token
        .catalog
        .into_iter()
        .find(|c| c.catalog_type == "object-store")
        .ok_or_else(|| {
            RusmitError::malformed_response("Keystone v3 catalog missing object-store service")
        })?;
    obj_store
        .endpoints
        .iter()
        .find(|e| e.interface == "public")
        .or_else(|| obj_store.endpoints.first())
        .map(|e| e.url.trim_end_matches('/').to_string())
        .ok_or_else(|| {
            RusmitError::malformed_response("Keystone v3 object-store service has no endpoints")
        })
}

#[derive(Debug, Clone)]
struct SwiftSession {
    client: Client,
    auth_base_url: String,
    auth_mode: SwiftAuthMode,
    username: String,
    secret: String,
    project_name: Option<String>,
    domain_name: String,
    storage_url: String,
    auth_token: String,
    pwd: VfsPath,
}

#[derive(Debug)]
pub struct SwiftConnection {
    protocol: ProtocolKind,
    auth_mode: SwiftAuthMode,
    project_name: Option<String>,
    domain_name: String,
    options: ConnectionOptions,
    transcript: Option<TranscriptSink>,
    session: RwLock<Option<SwiftSession>>,
    refresh_lock: Mutex<()>,
}

impl Default for SwiftConnection {
    fn default() -> Self {
        Self::new()
    }
}

impl SwiftConnection {
    pub fn new() -> Self {
        Self::with_protocol(ProtocolKind::OpenStackSwift)
    }

    pub fn with_protocol(protocol: ProtocolKind) -> Self {
        Self {
            protocol,
            auth_mode: SwiftAuthMode::Auto,
            project_name: None,
            domain_name: "Default".to_string(),
            options: ConnectionOptions::default(),
            transcript: None,
            session: RwLock::new(None),
            refresh_lock: Mutex::new(()),
        }
    }

    pub fn with_auth_mode(mut self, mode: SwiftAuthMode) -> Self {
        self.auth_mode = mode;
        self
    }

    pub fn with_keystone_scope(
        mut self,
        domain_name: impl Into<String>,
        project_name: Option<String>,
    ) -> Self {
        self.domain_name = domain_name.into();
        self.project_name = project_name;
        self
    }

    pub fn with_options(mut self, options: ConnectionOptions) -> Self {
        self.options = options;
        self
    }

    pub fn with_transcript(mut self, transcript: TranscriptSink) -> Self {
        self.transcript = Some(transcript);
        self
    }

    pub fn parse_container_and_object(path: &VfsPath) -> Option<SwiftPath> {
        let segs = path.segments();
        let container = segs.first()?.to_string();
        let object_key = if segs.len() > 1 {
            Some(segs[1..].join("/"))
        } else {
            None
        };
        Some(SwiftPath {
            container,
            object_key,
        })
    }

    fn log_transcript(&self, dir: TranscriptDirection, line: &str) {
        if let Some(sink) = &self.transcript {
            sink.append(dir, line);
        }
    }

    async fn require_session(&self) -> RusmitResult<SwiftSession> {
        self.session
            .read()
            .await
            .clone()
            .ok_or_else(|| RusmitError::configuration_invalid("Swift connection is not connected"))
    }

    async fn authenticate_v1(
        &self,
        client: &Client,
        auth_base_url: &str,
        username: &str,
        key: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<(String, String)> {
        let url = if auth_base_url.ends_with("/auth/v1.0") {
            auth_base_url.to_string()
        } else {
            format!("{}/auth/v1.0", auth_base_url.trim_end_matches('/'))
        };
        self.log_transcript(TranscriptDirection::Outgoing, &format!("GET {url}"));
        self.log_transcript(TranscriptDirection::Outgoing, &format!("X-Auth-Key: {key}"));

        let req = client
            .get(&url)
            .header("X-Auth-User", username)
            .header("X-Auth-Key", key);
        let resp = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(RusmitError::cancelled("Swift Auth v1 cancelled")),
            r = req.send() => r.map_err(|e| map_reqwest_error("Swift Auth v1", e))?,
        };
        let status = resp.status();
        let headers = resp.headers().clone();
        if !status.is_success() {
            let body = resp.bytes().await.unwrap_or_default();
            return Err(map_swift_error(status, &body));
        }
        let storage_url = headers
            .get("x-storage-url")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim_end_matches('/').to_string())
            .ok_or_else(|| {
                RusmitError::malformed_response("Swift Auth v1 response missing X-Storage-Url")
            })?;
        let auth_token = headers
            .get("x-auth-token")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string)
            .ok_or_else(|| {
                RusmitError::malformed_response("Swift Auth v1 response missing X-Auth-Token")
            })?;
        Ok((storage_url, auth_token))
    }

    async fn authenticate_keystone_v3(
        &self,
        client: &Client,
        auth_base_url: &str,
        creds: KeystoneCreds<'_>,
        cancel: &CancellationToken,
    ) -> RusmitResult<(String, String)> {
        let url = if auth_base_url.ends_with("/v3/auth/tokens") {
            auth_base_url.to_string()
        } else if auth_base_url.ends_with("/v3") {
            format!("{auth_base_url}/auth/tokens")
        } else {
            format!("{}/v3/auth/tokens", auth_base_url.trim_end_matches('/'))
        };

        let scope = creds.project_name.map(|proj| KeystoneScope {
            project: KeystoneProject {
                name: proj.to_string(),
                domain: KeystoneDomain {
                    name: creds.domain_name.to_string(),
                },
            },
        });

        let payload = KeystoneAuthRequest {
            auth: KeystoneAuthBody {
                identity: KeystoneIdentity {
                    methods: vec!["password".to_string()],
                    password: KeystonePasswordAuth {
                        user: KeystoneUser {
                            name: creds.username.to_string(),
                            domain: KeystoneDomain {
                                name: creds.domain_name.to_string(),
                            },
                            password: creds.secret.to_string(),
                        },
                    },
                },
                scope,
            },
        };

        self.log_transcript(TranscriptDirection::Outgoing, &format!("POST {url}"));
        let req = client.post(&url).json(&payload);
        let resp = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(RusmitError::cancelled("Swift Keystone v3 cancelled")),
            r = req.send() => r.map_err(|e| map_reqwest_error("Swift Keystone v3", e))?,
        };
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = resp
            .bytes()
            .await
            .map_err(|e| map_reqwest_error("Swift Keystone v3 body", e))?;
        if !status.is_success() {
            return Err(map_swift_error(status, &body));
        }

        let token = headers
            .get("x-subject-token")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string)
            .ok_or_else(|| {
                RusmitError::malformed_response(
                    "Keystone v3 response missing X-Subject-Token header",
                )
            })?;
        let endpoint_url = extract_keystone_storage_endpoint(&body)?;
        Ok((endpoint_url, token))
    }

    async fn authenticate_with_mode(
        &self,
        client: &Client,
        auth_base_url: &str,
        mode: SwiftAuthMode,
        creds: KeystoneCreds<'_>,
        cancel: &CancellationToken,
    ) -> RusmitResult<(String, String, SwiftAuthMode)> {
        match mode {
            SwiftAuthMode::AuthV1 => {
                let (su, tok) = self
                    .authenticate_v1(client, auth_base_url, creds.username, creds.secret, cancel)
                    .await?;
                Ok((su, tok, SwiftAuthMode::AuthV1))
            }
            SwiftAuthMode::KeystoneV3 => {
                let (su, tok) = self
                    .authenticate_keystone_v3(client, auth_base_url, creds, cancel)
                    .await?;
                Ok((su, tok, SwiftAuthMode::KeystoneV3))
            }
            SwiftAuthMode::Auto => {
                if auth_base_url.contains("/v3") {
                    let (su, tok) = self
                        .authenticate_keystone_v3(client, auth_base_url, creds, cancel)
                        .await?;
                    return Ok((su, tok, SwiftAuthMode::KeystoneV3));
                }
                match self
                    .authenticate_v1(client, auth_base_url, creds.username, creds.secret, cancel)
                    .await
                {
                    Ok((su, tok)) => Ok((su, tok, SwiftAuthMode::AuthV1)),
                    Err(err) if err.kind == ErrorKind::NotFound => {
                        let (su, tok) = self
                            .authenticate_keystone_v3(client, auth_base_url, creds, cancel)
                            .await?;
                        Ok((su, tok, SwiftAuthMode::KeystoneV3))
                    }
                    Err(err) => Err(err),
                }
            }
        }
    }

    async fn refresh_token(&self, cancel: &CancellationToken) -> RusmitResult<SwiftSession> {
        let _guard = self.refresh_lock.lock().await;
        let current = self.require_session().await?;
        let kc = KeystoneCreds {
            username: &current.username,
            secret: &current.secret,
            domain_name: &current.domain_name,
            project_name: current.project_name.as_deref(),
        };
        let (storage_url, auth_token, actual_mode) = self
            .authenticate_with_mode(
                &current.client,
                &current.auth_base_url,
                current.auth_mode,
                kc,
                cancel,
            )
            .await?;

        let mut write_guard = self.session.write().await;
        let sess = write_guard.as_mut().ok_or_else(|| {
            RusmitError::configuration_invalid("Swift session closed during token refresh")
        })?;
        sess.storage_url = storage_url;
        sess.auth_token = auth_token;
        sess.auth_mode = actual_mode;
        Ok(sess.clone())
    }

    async fn send_swift_request_raw(
        &self,
        method: Method,
        rel_path: &str,
        query: &[(&str, &str)],
        extra_headers: &BTreeMap<String, String>,
        body: Bytes,
        cancel: &CancellationToken,
    ) -> RusmitResult<reqwest::Response> {
        let mut sess = self.require_session().await?;
        let mut refreshed = false;

        loop {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("Swift request cancelled"));
            }
            let target_url = build_swift_url(&sess.storage_url, rel_path, query);
            self.log_transcript(
                TranscriptDirection::Outgoing,
                &format!("{} {}", method.as_str(), target_url),
            );
            self.log_transcript(
                TranscriptDirection::Outgoing,
                &format!("X-Auth-Token: {}", sess.auth_token),
            );

            let mut req = sess
                .client
                .request(method.clone(), &target_url)
                .header("X-Auth-Token", &sess.auth_token);
            for (k, v) in extra_headers {
                req = req.header(k.as_str(), v.as_str());
            }
            if !body.is_empty() {
                req = req.body(body.clone());
            }

            let resp = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(RusmitError::cancelled("Swift HTTP request cancelled")),
                r = req.send() => r.map_err(|e| map_reqwest_error("Swift request", e))?,
            };
            self.log_transcript(
                TranscriptDirection::Incoming,
                &format!("HTTP {}", resp.status().as_u16()),
            );

            if resp.status() == StatusCode::UNAUTHORIZED && !refreshed {
                refreshed = true;
                sess = self.refresh_token(cancel).await?;
                continue;
            }
            return Ok(resp);
        }
    }

    async fn send_swift_request(
        &self,
        method: Method,
        rel_path: &str,
        query: &[(&str, &str)],
        extra_headers: &BTreeMap<String, String>,
        body: Bytes,
        cancel: &CancellationToken,
    ) -> RusmitResult<(StatusCode, reqwest::header::HeaderMap, Vec<u8>)> {
        let resp = self
            .send_swift_request_raw(method, rel_path, query, extra_headers, body, cancel)
            .await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(RusmitError::cancelled("Swift response read cancelled")),
            r = resp.bytes() => r.map_err(|e| map_reqwest_error("Swift response body", e))?,
        };
        Ok((status, headers, bytes.to_vec()))
    }

    fn append_swift_entries_page(
        entries: Vec<SwiftObjectEntry>,
        prefix: &str,
        base_dir: &VfsPath,
        nodes: &mut Vec<VfsNode>,
        raw_names: &mut Vec<String>,
    ) -> RusmitResult<Option<String>> {
        let mut last_name: Option<String> = None;
        for entry in entries {
            if let Some(subdir) = entry.subdir {
                last_name = Some(subdir.clone());
                let stripped = subdir
                    .strip_prefix(prefix)
                    .unwrap_or(&subdir)
                    .trim_end_matches('/');
                if !stripped.is_empty() {
                    nodes.push(VfsNode::new(
                        stripped,
                        base_dir.join(stripped)?,
                        NodeKind::Folder,
                        0,
                    ));
                }
                continue;
            }
            let Some(name) = entry.name else {
                continue;
            };
            last_name = Some(name.clone());
            raw_names.push(name.clone());
            if name == prefix {
                continue;
            }
            let rel = name.strip_prefix(prefix).unwrap_or(&name);
            if rel.is_empty() {
                continue;
            }
            if entry.content_type.as_deref() == Some("application/directory") || rel.ends_with('/')
            {
                let dir_name = rel.trim_end_matches('/');
                if !dir_name.is_empty() && !nodes.iter().any(|n: &VfsNode| n.name == dir_name) {
                    nodes.push(VfsNode::new(
                        dir_name,
                        base_dir.join(dir_name)?,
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
                entry.bytes.unwrap_or(0),
            );
            node.modified_at = entry
                .last_modified
                .as_deref()
                .and_then(parse_swift_datetime);
            if let Some(hash) = entry.hash {
                node.extended_attributes.insert("etag".to_string(), hash);
            }
            nodes.push(node);
        }
        Ok(last_name)
    }

    async fn list_objects_raw(
        &self,
        container: &str,
        prefix: &str,
        delimiter: Option<&str>,
        base_dir: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<(Vec<VfsNode>, Vec<String>)> {
        let mut nodes = Vec::new();
        let mut raw_names = Vec::new();
        let mut marker: Option<String> = None;
        let rel_path = format!("/{container}");

        loop {
            let mut query = vec![("format", "json")];
            if !prefix.is_empty() {
                query.push(("prefix", prefix));
            }
            if let Some(d) = delimiter {
                query.push(("delimiter", d));
            }
            if let Some(ref m) = marker {
                query.push(("marker", m.as_str()));
            }

            let (status, _, body) = self
                .send_swift_request(
                    Method::GET,
                    &rel_path,
                    &query,
                    &BTreeMap::new(),
                    Bytes::new(),
                    cancel,
                )
                .await?;
            if !status.is_success() {
                return Err(map_swift_error(status, &body));
            }

            let entries: Vec<SwiftObjectEntry> = serde_json::from_slice(&body).map_err(|e| {
                RusmitError::malformed_response(format!("invalid Swift object list JSON: {e}"))
            })?;
            if entries.is_empty() {
                break;
            }

            let last_name = Self::append_swift_entries_page(
                entries,
                prefix,
                base_dir,
                &mut nodes,
                &mut raw_names,
            )?;
            if last_name == marker || last_name.is_none() {
                break;
            }
            marker = last_name;
        }

        let mut seen = std::collections::HashSet::new();
        nodes.retain(|n| seen.insert(n.path.as_str().to_string()));
        nodes.sort_by(VfsNode::compare_folders_first);
        Ok((nodes, raw_names))
    }

    async fn stat_swift_object(
        &self,
        container: &str,
        key: &str,
        path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<VfsNode> {
        let rel = format!("/{container}/{key}");
        let (status, headers, _) = self
            .send_swift_request(
                Method::HEAD,
                &rel,
                &[],
                &BTreeMap::new(),
                Bytes::new(),
                cancel,
            )
            .await?;
        if status.is_success() {
            let is_dir = headers.get("content-type").and_then(|v| v.to_str().ok())
                == Some("application/directory");
            if is_dir {
                return Ok(VfsNode::new(
                    path.file_name().unwrap_or(key),
                    path.clone(),
                    NodeKind::Folder,
                    0,
                ));
            }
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
            node.modified_at = headers
                .get("last-modified")
                .and_then(|v| v.to_str().ok())
                .and_then(parse_swift_datetime);
            if let Some(etag) = headers.get("etag").and_then(|v| v.to_str().ok()) {
                node.extended_attributes
                    .insert("etag".to_string(), etag.trim_matches('"').to_string());
            }
            return Ok(node);
        }

        let prefix = format!("{}/", key.trim_matches('/'));
        let (nodes, _) = self
            .list_objects_raw(container, &prefix, Some("/"), path, cancel)
            .await?;
        if !nodes.is_empty() {
            return Ok(VfsNode::new(
                path.file_name().unwrap_or(key),
                path.clone(),
                NodeKind::Folder,
                0,
            ));
        }
        Err(RusmitError::not_found(format!(
            "Swift object '{path}' not found"
        )))
    }
}

#[async_trait]
impl RemoteConnection for SwiftConnection {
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
            return Err(RusmitError::cancelled("Swift connect cancelled"));
        }
        let username = creds.username.trim().to_string();
        let secret = creds.password_or_token.clone().unwrap_or_default();
        if username.is_empty() || secret.is_empty() {
            return Err(RusmitError::auth_failed(
                "Swift requires username and API key/password",
            ));
        }

        let trust_policy = if self.options.insecure_testbed {
            TlsTrustPolicy::InsecureTestbedOnly
        } else if let Some(ref fp) = self.options.pinned_fingerprint {
            TlsTrustPolicy::allow_fingerprint(fp)
        } else {
            creds.trust_policy.clone()
        };

        let auth_base_url = resolve_swift_auth_url(creds)?;
        let client = build_http_client(&trust_policy, &self.options.deadline_policy)?;
        let kc = KeystoneCreds {
            username: &username,
            secret: &secret,
            domain_name: &self.domain_name,
            project_name: self.project_name.as_deref(),
        };
        let (storage_url, auth_token, actual_mode) = self
            .authenticate_with_mode(&client, &auth_base_url, self.auth_mode, kc, cancel)
            .await?;

        let sess = SwiftSession {
            client,
            auth_base_url,
            auth_mode: actual_mode,
            username,
            secret,
            project_name: self.project_name.clone(),
            domain_name: self.domain_name.clone(),
            storage_url,
            auth_token,
            pwd: creds.initial_path.clone().unwrap_or_else(VfsPath::root),
        };
        *self.session.write().await = Some(sess);
        Ok(())
    }

    async fn disconnect(&mut self) -> RusmitResult<()> {
        *self.session.write().await = None;
        Ok(())
    }

    async fn pwd(&self, cancel: &CancellationToken) -> RusmitResult<VfsPath> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("Swift pwd cancelled"));
        }
        Ok(self.require_session().await?.pwd)
    }

    async fn change_dir(&mut self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("Swift change_dir cancelled"));
        }
        if !path.is_root() {
            let _ = self.stat(path, cancel).await?;
        }
        let mut guard = self.session.write().await;
        let sess = guard.as_mut().ok_or_else(|| {
            RusmitError::configuration_invalid("Swift connection is not connected")
        })?;
        sess.pwd = path.clone();
        Ok(())
    }

    async fn list_dir(
        &self,
        path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<VfsNode>> {
        if path.is_root() {
            let mut nodes = Vec::new();
            let mut marker: Option<String> = None;
            loop {
                let mut query = vec![("format", "json")];
                if let Some(ref m) = marker {
                    query.push(("marker", m.as_str()));
                }
                let (status, _, body) = self
                    .send_swift_request(
                        Method::GET,
                        "/",
                        &query,
                        &BTreeMap::new(),
                        Bytes::new(),
                        cancel,
                    )
                    .await?;
                if !status.is_success() {
                    return Err(map_swift_error(status, &body));
                }
                let containers: Vec<SwiftContainerEntry> =
                    serde_json::from_slice(&body).map_err(|e| {
                        RusmitError::malformed_response(format!(
                            "invalid Swift container list JSON: {e}"
                        ))
                    })?;
                if containers.is_empty() {
                    break;
                }
                let mut last_name: Option<String> = None;
                for c in containers {
                    last_name = Some(c.name.clone());
                    let p = VfsPath::root().join(&c.name)?;
                    nodes.push(VfsNode::new(c.name, p, NodeKind::Folder, 0));
                }
                if last_name == marker || last_name.is_none() {
                    break;
                }
                marker = last_name;
            }
            let mut seen = std::collections::HashSet::new();
            nodes.retain(|n| seen.insert(n.path.as_str().to_string()));
            nodes.sort_by(VfsNode::compare_folders_first);
            return Ok(nodes);
        }

        let sp = Self::parse_container_and_object(path)
            .ok_or_else(|| RusmitError::invalid_path("invalid Swift path"))?;
        let prefix = match sp.object_key {
            Some(ref k) if !k.is_empty() => format!("{}/", k.trim_matches('/')),
            _ => String::new(),
        };
        let (nodes, _) = self
            .list_objects_raw(&sp.container, &prefix, Some("/"), path, cancel)
            .await?;
        Ok(nodes)
    }

    async fn stat(&self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<VfsNode> {
        if path.is_root() {
            return Ok(VfsNode::new("/", VfsPath::root(), NodeKind::Folder, 0));
        }
        let sp = Self::parse_container_and_object(path)
            .ok_or_else(|| RusmitError::invalid_path("invalid Swift path"))?;
        match sp.object_key {
            None => {
                let rel = format!("/{}", sp.container);
                let (status, _, body) = self
                    .send_swift_request(
                        Method::HEAD,
                        &rel,
                        &[],
                        &BTreeMap::new(),
                        Bytes::new(),
                        cancel,
                    )
                    .await?;
                if !status.is_success() {
                    return Err(map_swift_error(status, &body));
                }
                Ok(VfsNode::new(
                    &sp.container,
                    path.clone(),
                    NodeKind::Folder,
                    0,
                ))
            }
            Some(key) => {
                self.stat_swift_object(&sp.container, &key, path, cancel)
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
        let sp = Self::parse_container_and_object(path)
            .ok_or_else(|| RusmitError::invalid_path("Swift mkdir requires container name"))?;
        match sp.object_key {
            None => {
                let rel = format!("/{}", sp.container);
                let (status, _, body) = self
                    .send_swift_request(
                        Method::PUT,
                        &rel,
                        &[],
                        &BTreeMap::new(),
                        Bytes::new(),
                        cancel,
                    )
                    .await?;
                if !status.is_success() {
                    return Err(map_swift_error(status, &body));
                }
                Ok(())
            }
            Some(key) => {
                let rel = format!("/{}/{}/", sp.container, key.trim_matches('/'));
                let mut hdrs = BTreeMap::new();
                hdrs.insert(
                    "content-type".to_string(),
                    "application/directory".to_string(),
                );
                let (status, _, body) = self
                    .send_swift_request(Method::PUT, &rel, &[], &hdrs, Bytes::new(), cancel)
                    .await?;
                if !status.is_success() {
                    return Err(map_swift_error(status, &body));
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
            return Err(RusmitError::cancelled("Swift upload cancelled"));
        }
        let sp = Self::parse_container_and_object(&req.remote_path)
            .ok_or_else(|| RusmitError::invalid_path("Swift upload requires container/object"))?;
        let key = sp.object_key.ok_or_else(|| {
            RusmitError::invalid_path("cannot upload directly to Swift container root")
        })?;
        let rel = format!("/{}/{}", sp.container, key);
        let content_type = MimeTypeRegistry::mime_for_path(Path::new(&key));
        let mut hdrs = BTreeMap::new();
        hdrs.insert("content-type".to_string(), content_type.to_string());

        let (status, _, body) = self
            .send_swift_request(
                Method::PUT,
                &rel,
                &[],
                &hdrs,
                Bytes::copy_from_slice(bytes),
                cancel,
            )
            .await?;
        if !status.is_success() {
            return Err(map_swift_error(status, &body));
        }
        Ok(bytes.len() as u64)
    }

    async fn delete(&self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<()> {
        let sp = Self::parse_container_and_object(path)
            .ok_or_else(|| RusmitError::invalid_path("Swift delete requires container/object"))?;
        match sp.object_key {
            None => {
                let rel = format!("/{}", sp.container);
                let (status, _, body) = self
                    .send_swift_request(
                        Method::DELETE,
                        &rel,
                        &[],
                        &BTreeMap::new(),
                        Bytes::new(),
                        cancel,
                    )
                    .await?;
                if !status.is_success() {
                    return Err(map_swift_error(status, &body));
                }
                Ok(())
            }
            Some(key) => {
                let rel = format!("/{}/{}", sp.container, key);
                let (status, _, body) = self
                    .send_swift_request(
                        Method::DELETE,
                        &rel,
                        &[],
                        &BTreeMap::new(),
                        Bytes::new(),
                        cancel,
                    )
                    .await?;
                if status.is_success() {
                    return Ok(());
                }
                if status != StatusCode::NOT_FOUND {
                    return Err(map_swift_error(status, &body));
                }
                let prefix = format!("{}/", key.trim_matches('/'));
                let (_, raw_names) = self
                    .list_objects_raw(&sp.container, &prefix, None, path, cancel)
                    .await?;
                if raw_names.is_empty() {
                    return Err(RusmitError::not_found(format!(
                        "Swift object '{path}' not found"
                    )));
                }
                for obj in raw_names {
                    let obj_rel = format!("/{}/{}", sp.container, obj);
                    let (ds, _, db) = self
                        .send_swift_request(
                            Method::DELETE,
                            &obj_rel,
                            &[],
                            &BTreeMap::new(),
                            Bytes::new(),
                            cancel,
                        )
                        .await?;
                    if !ds.is_success() && ds != StatusCode::NOT_FOUND {
                        return Err(map_swift_error(ds, &db));
                    }
                }
                Ok(())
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
        let src = Self::parse_container_and_object(from)
            .ok_or_else(|| RusmitError::invalid_path("invalid Swift source path"))?;
        let src_key = src
            .object_key
            .ok_or_else(|| RusmitError::invalid_path("cannot copy Swift container root"))?;
        let dst_path = to_dir.join(new_name)?;
        let dst = Self::parse_container_and_object(&dst_path)
            .ok_or_else(|| RusmitError::invalid_path("invalid Swift destination path"))?;
        let dst_key = dst.object_key.ok_or_else(|| {
            RusmitError::invalid_path("destination Swift path must include object")
        })?;

        let copy_from = format!("/{}/{}", src.container, percent_encode_uri_path(&src_key));
        let mut hdrs = BTreeMap::new();
        hdrs.insert("x-copy-from".to_string(), copy_from);
        hdrs.insert("content-length".to_string(), "0".to_string());

        let dst_rel = format!("/{}/{}", dst.container, dst_key);
        let (status, _, body) = self
            .send_swift_request(Method::PUT, &dst_rel, &[], &hdrs, Bytes::new(), cancel)
            .await?;
        if !status.is_success() {
            return Err(map_swift_error(status, &body));
        }
        Ok(())
    }

    async fn change_attributes(
        &self,
        path: &VfsPath,
        perms: &FilePermissions,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let sp = Self::parse_container_and_object(path)
            .ok_or_else(|| RusmitError::invalid_path("invalid Swift path"))?;
        let key = sp
            .object_key
            .ok_or_else(|| RusmitError::invalid_path("Swift metadata update requires object"))?;
        let rel = format!("/{}/{}", sp.container, key);
        let mut hdrs = BTreeMap::new();
        if let Some(octal) = perms.octal_mode() {
            hdrs.insert("x-object-meta-mode".to_string(), octal);
        }
        if let Some(ref acl) = perms.s3_acl {
            hdrs.insert("x-object-meta-acl".to_string(), acl.clone());
        }
        if hdrs.is_empty() {
            hdrs.insert("x-object-meta-updated".to_string(), "true".to_string());
        }

        let (status, _, body) = self
            .send_swift_request(Method::POST, &rel, &[], &hdrs, Bytes::new(), cancel)
            .await?;
        if !status.is_success() {
            return Err(map_swift_error(status, &body));
        }
        Ok(())
    }

    async fn resolve_symlink(
        &self,
        _path: &VfsPath,
        _cancel: &CancellationToken,
    ) -> RusmitResult<VfsPath> {
        Err(RusmitError::unsupported(
            "OpenStack Swift does not support POSIX symlinks",
        ))
    }

    async fn create_symlink(
        &self,
        _link_path: &VfsPath,
        _target: &VfsPath,
        _cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        Err(RusmitError::unsupported(
            "OpenStack Swift does not support POSIX symlinks",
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
            "OpenStack Swift does not support raw text commands",
        ))
    }

    async fn keep_alive(&self, cancel: &CancellationToken) -> RusmitResult<()> {
        let (status, _, body) = self
            .send_swift_request(
                Method::HEAD,
                "/",
                &[],
                &BTreeMap::new(),
                Bytes::new(),
                cancel,
            )
            .await?;
        if !status.is_success() {
            return Err(map_swift_error(status, &body));
        }
        Ok(())
    }
}

async fn pump_swift_stream_chunks(
    tx: mpsc::Sender<Result<Bytes, std::io::Error>>,
    req: &TransferRequest,
    source: &mut (dyn AsyncRead + Send + Unpin),
    progress: Option<&ProgressCallback>,
    cancel: &CancellationToken,
) -> RusmitResult<u64> {
    let mut uploaded = 0u64;
    let mut scratch = vec![0u8; 64 * 1024];
    let item_label = req.remote_path.as_str().to_string();
    loop {
        let n = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(RusmitError::cancelled("Swift upload_stream cancelled")),
            r = source.read(&mut scratch) => r?,
        };
        if n == 0 {
            break;
        }
        if tx
            .send(Ok(Bytes::copy_from_slice(&scratch[..n])))
            .await
            .is_err()
        {
            break;
        }
        uploaded += n as u64;
        if let Some(cb) = progress {
            cb(ProgressSnapshot {
                bytes_transferred: uploaded,
                total_bytes: req.total_size,
                items_completed: 0,
                total_items: Some(1),
                bytes_per_second: 0,
                current_item: Some(item_label.clone()),
            });
        }
    }
    Ok(uploaded)
}

#[async_trait]
impl StreamingRemoteConnection for SwiftConnection {
    async fn download_stream(
        &self,
        req: &TransferRequest,
        sink: &mut (dyn AsyncWrite + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        req.validate()?;
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("Swift download_stream cancelled"));
        }
        let sp = Self::parse_container_and_object(&req.remote_path)
            .ok_or_else(|| RusmitError::invalid_path("Swift download requires container/object"))?;
        let key = sp
            .object_key
            .ok_or_else(|| RusmitError::invalid_path("cannot download Swift container root"))?;
        let rel = format!("/{}/{}", sp.container, key);
        let mut hdrs = BTreeMap::new();
        if req.byte_offset > 0 {
            hdrs.insert("range".to_string(), format!("bytes={}-", req.byte_offset));
        }

        let mut resp = self
            .send_swift_request_raw(Method::GET, &rel, &[], &hdrs, Bytes::new(), cancel)
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let err_body = resp
                .bytes()
                .await
                .map_err(|e| map_reqwest_error("Swift download error body", e))?;
            return Err(map_swift_error(status, &err_body));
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
                _ = cancel.cancelled() => return Err(RusmitError::cancelled("Swift download_stream cancelled")),
                c = resp.chunk() => c.map_err(|e| map_reqwest_error("Swift download chunk", e))?,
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
            return Err(RusmitError::cancelled("Swift upload_stream cancelled"));
        }
        let sp = Self::parse_container_and_object(&req.remote_path).ok_or_else(|| {
            RusmitError::invalid_path("Swift upload_stream requires container/object")
        })?;
        let key = sp.object_key.ok_or_else(|| {
            RusmitError::invalid_path("cannot upload stream to Swift container root")
        })?;
        let rel = format!("/{}/{}", sp.container, key);
        let content_type = MimeTypeRegistry::mime_for_path(Path::new(&key));

        // Probe auth token before streaming so a stale token refreshes before reading `source`.
        self.keep_alive(cancel).await?;
        let sess = self.require_session().await?;
        let target_url = build_swift_url(&sess.storage_url, &rel, &[]);

        let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
        let body_stream = stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });
        let http_req = sess
            .client
            .put(&target_url)
            .header("X-Auth-Token", &sess.auth_token)
            .header("Content-Type", content_type)
            .body(Body::wrap_stream(body_stream));

        let send_fut = async {
            let resp = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(RusmitError::cancelled("Swift upload_stream cancelled")),
                r = http_req.send() => r.map_err(|e| map_reqwest_error("Swift upload_stream", e))?,
            };
            let status = resp.status();
            let err_body = resp.bytes().await.unwrap_or_default();
            if !status.is_success() {
                return Err(map_swift_error(status, &err_body));
            }
            Ok(())
        };

        let (pump_res, send_res) = tokio::join!(
            pump_swift_stream_chunks(tx, req, source, progress, cancel),
            send_fut
        );
        let uploaded = pump_res?;
        send_res?;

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
}

#[derive(Debug, Deserialize)]
struct SwiftContainerEntry {
    name: String,
}

#[derive(Debug, Deserialize)]
struct SwiftObjectEntry {
    name: Option<String>,
    subdir: Option<String>,
    bytes: Option<u64>,
    last_modified: Option<String>,
    hash: Option<String>,
    content_type: Option<String>,
}

#[derive(Debug, Serialize)]
struct KeystoneAuthRequest {
    auth: KeystoneAuthBody,
}

#[derive(Debug, Serialize)]
struct KeystoneAuthBody {
    identity: KeystoneIdentity,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<KeystoneScope>,
}

#[derive(Debug, Serialize)]
struct KeystoneIdentity {
    methods: Vec<String>,
    password: KeystonePasswordAuth,
}

#[derive(Debug, Serialize)]
struct KeystonePasswordAuth {
    user: KeystoneUser,
}

#[derive(Debug, Serialize)]
struct KeystoneUser {
    name: String,
    domain: KeystoneDomain,
    password: String,
}

#[derive(Debug, Serialize)]
struct KeystoneDomain {
    name: String,
}

#[derive(Debug, Serialize)]
struct KeystoneScope {
    project: KeystoneProject,
}

#[derive(Debug, Serialize)]
struct KeystoneProject {
    name: String,
    domain: KeystoneDomain,
}

#[derive(Debug, Deserialize)]
struct KeystoneTokenResponse {
    token: KeystoneTokenBody,
}

#[derive(Debug, Deserialize)]
struct KeystoneTokenBody {
    #[serde(default)]
    catalog: Vec<KeystoneCatalogService>,
}

#[derive(Debug, Deserialize)]
struct KeystoneCatalogService {
    #[serde(rename = "type")]
    catalog_type: String,
    #[serde(default)]
    endpoints: Vec<KeystoneEndpoint>,
}

#[derive(Debug, Deserialize)]
struct KeystoneEndpoint {
    interface: String,
    url: String,
}

fn resolve_swift_auth_url(creds: &ConnectionCredentials) -> RusmitResult<String> {
    let raw = creds.host.trim();
    if raw.is_empty() {
        return Err(RusmitError::configuration_invalid("Swift host is empty"));
    }
    if raw.starts_with("http://") || raw.starts_with("https://") {
        let mut parsed = Url::parse(raw).map_err(|e| {
            RusmitError::configuration_invalid(format!("invalid Swift URL '{raw}': {e}"))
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

fn build_swift_url(storage_url: &str, rel_path: &str, query: &[(&str, &str)]) -> String {
    let clean = if rel_path == "/" {
        String::new()
    } else {
        percent_encode_uri_path(rel_path)
    };
    let mut url = format!("{}{}", storage_url.trim_end_matches('/'), clean);
    if !query.is_empty() {
        let qs = query
            .iter()
            .map(|(k, v)| format!("{}={}", percent_encode_query(k), percent_encode_query(v)))
            .collect::<Vec<_>>()
            .join("&");
        url.push('?');
        url.push_str(&qs);
    }
    url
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

fn percent_encode_query(val: &str) -> String {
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

fn parse_swift_datetime(raw: &str) -> Option<DateTime<Utc>> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(dt) = DateTime::parse_from_rfc2822(raw) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M:%S%.f") {
        return Some(DateTime::from_naive_utc_and_offset(naive, Utc));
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
        .map_err(|e| RusmitError::network_io(format!("failed to build Swift HTTP client: {e}")))
}

fn map_reqwest_error(context: &str, err: reqwest::Error) -> RusmitError {
    if err.is_timeout() {
        RusmitError::timeout(format!("{context} timed out: {err}"))
    } else {
        RusmitError::network_io(format!("{context} failed: {err}"))
    }
}

fn map_swift_error(status: StatusCode, body: &[u8]) -> RusmitError {
    let msg = String::from_utf8_lossy(body).trim().to_string();
    let detail = if msg.is_empty() {
        format!("Swift HTTP {}", status.as_u16())
    } else {
        msg
    };
    match status {
        StatusCode::UNAUTHORIZED => RusmitError::auth_failed(detail),
        StatusCode::FORBIDDEN => RusmitError::permission_denied(detail),
        StatusCode::NOT_FOUND => RusmitError::not_found(detail),
        StatusCode::CONFLICT | StatusCode::PRECONDITION_FAILED => {
            RusmitError::already_exists(detail)
        }
        StatusCode::TOO_MANY_REQUESTS => RusmitError::rate_limited(None, detail),
        s if s.is_server_error() => RusmitError::network_io(detail),
        _ => RusmitError::malformed_response(detail),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swift_paths_urls_datetimes_and_error_matrix() {
        assert!(SwiftConnection::parse_container_and_object(&VfsPath::root()).is_none());
        let p1 = VfsPath::parse("/my-container/folder/item.txt").expect("path");
        let parsed = SwiftConnection::parse_container_and_object(&p1).expect("container+object");
        assert_eq!(parsed.container, "my-container");
        assert_eq!(parsed.object_key.as_deref(), Some("folder/item.txt"));

        let p2 = VfsPath::parse("/my-container").expect("path");
        let root_c = SwiftConnection::parse_container_and_object(&p2).expect("container");
        assert_eq!(
            (root_c.container.as_str(), root_c.object_key),
            ("my-container", None)
        );

        let url = build_swift_url(
            "http://127.0.0.1:8085/v1/AUTH_test",
            "/my container/hello world.txt",
            &[("format", "json"), ("delimiter", "/")],
        );
        assert_eq!(
            url,
            "http://127.0.0.1:8085/v1/AUTH_test/my%20container/hello%20world.txt?format=json&delimiter=%2F"
        );

        let mut creds = ConnectionCredentials {
            protocol: ProtocolKind::OpenStackSwift,
            host: String::new(),
            port: 0,
            username: "u".to_string(),
            password_or_token: Some("k".to_string()),
            initial_path: None,
            trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
        };
        assert_eq!(
            resolve_swift_auth_url(&creds).unwrap_err().kind,
            ErrorKind::ConfigurationInvalid
        );
        creds.host = "127.0.0.1".to_string();
        creds.port = 8085;
        assert_eq!(
            resolve_swift_auth_url(&creds).unwrap(),
            "http://127.0.0.1:8085"
        );

        assert!(parse_swift_datetime("2026-01-02T12:00:00Z").is_some());
        assert!(parse_swift_datetime("2026-01-02T12:00:00.123456").is_some());
        assert!(parse_swift_datetime("Fri, 02 Jan 2026 12:00:00 GMT").is_some());
        assert!(parse_swift_datetime("invalid").is_none());

        let err_matrix = [
            (StatusCode::UNAUTHORIZED, ErrorKind::AuthenticationFailed),
            (StatusCode::FORBIDDEN, ErrorKind::PermissionDenied),
            (StatusCode::NOT_FOUND, ErrorKind::NotFound),
            (StatusCode::CONFLICT, ErrorKind::AlreadyExists),
            (
                StatusCode::TOO_MANY_REQUESTS,
                ErrorKind::RateLimited {
                    retry_after_ms: None,
                },
            ),
            (StatusCode::INTERNAL_SERVER_ERROR, ErrorKind::NetworkIo),
            (StatusCode::BAD_REQUEST, ErrorKind::MalformedResponse),
        ];
        for (st, expected) in err_matrix {
            assert_eq!(map_swift_error(st, b"msg").kind, expected);
        }
    }

    #[tokio::test]
    async fn swift_tempauth_v1_and_keystone_v3_builders_mock() {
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
                let resp = if req.starts_with("GET /auth/v1.0 ") {
                    format!(
                        "HTTP/1.1 200 OK\r\nX-Storage-Url: {base_c}/v1/AUTH_demo\r\nX-Auth-Token: tok_v1\r\nContent-Length: 0\r\n\r\n"
                    )
                } else if req.starts_with("POST /v3/auth/tokens ") {
                    let json = format!(
                        r#"{{"token":{{"catalog":[{{"type":"object-store","endpoints":[{{"interface":"public","url":"{base_c}/v1/AUTH_ks"}}]}}]}}}}"#
                    );
                    format!(
                        "HTTP/1.1 201 Created\r\nX-Subject-Token: tok_v3\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        json.len(),
                        json
                    )
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]".to_string()
                };
                let _ = tokio::io::AsyncWriteExt::write_all(&mut sock, resp.as_bytes()).await;
            }
        });

        let cancel = CancellationToken::new();
        let creds = ConnectionCredentials {
            protocol: ProtocolKind::OpenStackSwift,
            host: base,
            port: addr.port(),
            username: "swift-user".to_string(),
            password_or_token: Some("swift-secret".to_string()),
            initial_path: None,
            trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
        };

        let mut v1 = SwiftConnection::default()
            .with_auth_mode(SwiftAuthMode::AuthV1)
            .with_options(ConnectionOptions::default())
            .with_transcript(TranscriptSink::new("swift-v1", 16));
        v1.connect(&creds, &cancel).await.unwrap();
        v1.keep_alive(&cancel).await.unwrap();
        assert!(v1.transcript().is_some());
        v1.disconnect().await.unwrap();

        let mut v3 = SwiftConnection::with_protocol(ProtocolKind::RackspaceCloudFiles)
            .with_auth_mode(SwiftAuthMode::KeystoneV3)
            .with_keystone_scope("Default", Some("demo-proj".to_string()));
        assert_eq!(v3.protocol(), ProtocolKind::RackspaceCloudFiles);
        v3.connect(&creds, &cancel).await.unwrap();
        assert!(
            v3.list_dir(&VfsPath::root(), &cancel)
                .await
                .unwrap()
                .is_empty()
        );
        v3.disconnect().await.unwrap();
        mock.abort();
    }
}
