use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64_STANDARD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use rand::RngCore;
use reqwest::Method;
use rusmit_core::{
    CancellationToken, DeadlinePolicy, ErrorKind, KeychainStore, RusmitError, RusmitResult,
    TlsTrustPolicy, TranscriptSink,
};
use rusmit_vfs::{FilePermissions, NodeKind, VfsNode, VfsPath};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, RwLock};
use url::Url;

use crate::connection::{
    ConnectionCredentials, FilesystemSpace, ProgressCallback, RemoteConnection,
    StreamingRemoteConnection, TransferRequest, escape_public_url_path,
};
use crate::protocol::ProtocolKind;
use crate::rest::{
    AbstractRestClient, OAuthTokenProvider, OAuthTokenSet, RestEndpointKind, RestEndpointOverrides,
    RestRateLimitPolicy, RestRequestSpec, RestResponseData, parse_retry_after_ms,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuth2PkceConfig {
    pub provider: String,
    pub auth_endpoint: String,
    pub token_endpoint: String,
    pub scopes: Vec<String>,
    pub use_pkce: bool,
}

impl OAuth2PkceConfig {
    pub fn validate(&self) -> RusmitResult<()> {
        if !self.use_pkce {
            return Err(RusmitError::configuration_invalid(
                "OAuth2 PKCE must be enabled for cloud providers",
            ));
        }
        if !self.auth_endpoint.starts_with("https://")
            || !self.token_endpoint.starts_with("https://")
            || self.scopes.is_empty()
        {
            return Err(RusmitError::configuration_invalid(format!(
                "invalid OAuth2 PKCE endpoints or empty scopes for {}",
                self.provider
            )));
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct PkceChallenge {
    pub code_verifier: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub state: String,
}

impl fmt::Debug for PkceChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PkceChallenge")
            .field("code_verifier", &"[REDACTED]")
            .field("code_challenge", &self.code_challenge)
            .field("code_challenge_method", &self.code_challenge_method)
            .field("state", &self.state)
            .finish()
    }
}

impl PkceChallenge {
    pub fn generate() -> Self {
        let mut verifier_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut verifier_bytes);
        let code_verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);

        let digest = Sha256::digest(code_verifier.as_bytes());
        let code_challenge = URL_SAFE_NO_PAD.encode(digest);

        let mut state_bytes = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut state_bytes);
        let state = URL_SAFE_NO_PAD.encode(state_bytes);

        Self {
            code_verifier,
            code_challenge,
            code_challenge_method: "S256".to_string(),
            state,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct OAuth2AuthorizationSession {
    pub authorization_url: String,
    pub state: String,
    pub code_verifier: String,
    pub redirect_uri: String,
}

impl fmt::Debug for OAuth2AuthorizationSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth2AuthorizationSession")
            .field("authorization_url", &self.authorization_url)
            .field("state", &self.state)
            .field("code_verifier", &"[REDACTED]")
            .field("redirect_uri", &self.redirect_uri)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
struct OAuthTokenResponseWire {
    access_token: Option<String>,
    refresh_token: Option<String>,
    expires_in: Option<i64>,
    token_type: Option<String>,
    scope: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

#[derive(Clone)]
pub struct OAuth2PkceFlow {
    config: OAuth2PkceConfig,
    client_id: String,
    client_secret: Option<String>,
    overrides: RestEndpointOverrides,
    rest_client: AbstractRestClient,
    keychain: Option<Arc<dyn KeychainStore>>,
    keychain_service: String,
    keychain_account: String,
}

impl fmt::Debug for OAuth2PkceFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth2PkceFlow")
            .field("config", &self.config)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("overrides", &self.overrides)
            .field("keychain_service", &self.keychain_service)
            .field("keychain_account", &self.keychain_account)
            .finish()
    }
}

impl OAuth2PkceFlow {
    pub fn new(config: OAuth2PkceConfig, client_id: impl Into<String>) -> RusmitResult<Self> {
        config.validate()?;
        let client_id = client_id.into();
        if client_id.trim().is_empty() {
            return Err(RusmitError::configuration_invalid(
                "OAuth2 client_id must be non-empty",
            ));
        }
        let keychain_service = format!("rusmit.oauth.{}", config.provider);
        let rest_client =
            AbstractRestClient::new(RestRateLimitPolicy::default(), &TlsTrustPolicy::default())?;
        Ok(Self {
            config,
            client_id,
            client_secret: None,
            overrides: RestEndpointOverrides::default(),
            rest_client,
            keychain: None,
            keychain_service,
            keychain_account: "default".to_string(),
        })
    }

    pub fn with_client_secret(mut self, secret: impl Into<String>) -> Self {
        self.client_secret = Some(secret.into());
        self
    }

    pub fn with_overrides(mut self, overrides: RestEndpointOverrides) -> Self {
        self.overrides = overrides.clone();
        self.rest_client = self.rest_client.with_overrides(overrides);
        self
    }

    pub fn with_rest_client(mut self, rest_client: AbstractRestClient) -> Self {
        self.overrides = rest_client.overrides().clone();
        self.rest_client = rest_client;
        self
    }

    pub fn with_keychain(
        mut self,
        store: Arc<dyn KeychainStore>,
        service: impl Into<String>,
        account: impl Into<String>,
    ) -> Self {
        self.keychain = Some(store);
        self.keychain_service = service.into();
        self.keychain_account = account.into();
        self
    }

    pub fn config(&self) -> &OAuth2PkceConfig {
        &self.config
    }

    pub fn overrides(&self) -> &RestEndpointOverrides {
        &self.overrides
    }

    pub fn start_authorization(
        &self,
        redirect_uri: &str,
    ) -> RusmitResult<OAuth2AuthorizationSession> {
        self.config.validate()?;
        let challenge = PkceChallenge::generate();
        let rewritten_auth = self
            .overrides
            .rewrite_url(&self.config.auth_endpoint, RestEndpointKind::Auth)?;
        let mut auth_url = Url::parse(&rewritten_auth).map_err(|e| {
            RusmitError::configuration_invalid(format!("invalid auth endpoint URL: {e}"))
        })?;
        {
            let mut qp = auth_url.query_pairs_mut();
            qp.append_pair("response_type", "code");
            qp.append_pair("client_id", &self.client_id);
            if !redirect_uri.trim().is_empty() {
                qp.append_pair("redirect_uri", redirect_uri.trim());
            }
            if !self.config.scopes.is_empty() {
                qp.append_pair("scope", &self.config.scopes.join(" "));
            }
            qp.append_pair("state", &challenge.state);
            qp.append_pair("code_challenge", &challenge.code_challenge);
            qp.append_pair("code_challenge_method", &challenge.code_challenge_method);
            if self.config.provider == "google_drive" {
                qp.append_pair("access_type", "offline");
            } else if self.config.provider == "dropbox" {
                qp.append_pair("token_access_type", "offline");
            }
        }
        Ok(OAuth2AuthorizationSession {
            authorization_url: auth_url.into(),
            state: challenge.state,
            code_verifier: challenge.code_verifier,
            redirect_uri: redirect_uri.to_string(),
        })
    }

    pub async fn bind_loopback_callback_listener(
        port: u16,
    ) -> RusmitResult<(SocketAddr, TcpListener)> {
        let addr: SocketAddr = ([127, 0, 0, 1], port).into();
        let listener = TcpListener::bind(addr).await.map_err(|e| {
            RusmitError::network_io(format!(
                "failed to bind OAuth2 loopback callback listener on {addr}: {e}"
            ))
        })?;
        let local_addr = listener.local_addr().map_err(|e| {
            RusmitError::network_io(format!("failed to read callback listener address: {e}"))
        })?;
        Ok((local_addr, listener))
    }

    async fn write_loopback_html_response(
        stream: &mut tokio::net::TcpStream,
        status: &str,
        body: &str,
    ) {
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.shutdown().await;
    }

    pub async fn await_loopback_callback(
        listener: TcpListener,
        expected_state: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<String> {
        loop {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("OAuth2 callback listener cancelled"));
            }
            let (mut stream, _) = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(RusmitError::cancelled("OAuth2 callback listener cancelled")),
                accept_res = listener.accept() => {
                    accept_res.map_err(|e| RusmitError::network_io(format!("OAuth2 callback accept error: {e}")))?
                }
            };

            let mut buf = vec![0u8; 8192];
            let n = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(RusmitError::cancelled("OAuth2 callback read cancelled")),
                read_res = stream.read(&mut buf) => {
                    read_res.map_err(|e| RusmitError::network_io(format!("OAuth2 callback read error: {e}")))?
                }
            };
            if n == 0 {
                continue;
            }

            let request_text = String::from_utf8_lossy(&buf[..n]);
            let first_line = request_text.lines().next().unwrap_or("");
            let target = first_line.split_whitespace().nth(1).unwrap_or("");
            let Ok(parsed) = Url::parse(&format!("http://127.0.0.1{target}")) else {
                Self::write_loopback_html_response(
                    &mut stream,
                    "400 Bad Request",
                    "<html><body><h1>Malformed Request</h1></body></html>",
                )
                .await;
                return Err(RusmitError::malformed_response(
                    "malformed OAuth2 callback URL",
                ));
            };

            // Ignore browser auxiliary probes such as /favicon.ico while waiting for the real OAuth2 redirect.
            if parsed.path() == "/favicon.ico"
                || (parsed.path() != "/callback" && parsed.query().is_none())
            {
                Self::write_loopback_html_response(
                    &mut stream,
                    "404 Not Found",
                    "<html><body>Not Found</body></html>",
                )
                .await;
                continue;
            }

            let mut code = None;
            let mut state = None;
            let mut error = None;
            let mut error_desc = None;
            for (k, v) in parsed.query_pairs() {
                match k.as_ref() {
                    "code" => code = Some(v.into_owned()),
                    "state" => state = Some(v.into_owned()),
                    "error" => error = Some(v.into_owned()),
                    "error_description" => error_desc = Some(v.into_owned()),
                    _ => {}
                }
            }

            if let Some(err_code) = error {
                Self::write_loopback_html_response(
                    &mut stream,
                    "400 Bad Request",
                    "<html><body><h1>Authorization Denied</h1></body></html>",
                )
                .await;
                return Err(RusmitError::auth_failed(format!(
                    "OAuth2 authorization error '{err_code}': {}",
                    error_desc.unwrap_or_default()
                )));
            }
            if state.as_deref() != Some(expected_state) {
                Self::write_loopback_html_response(
                    &mut stream,
                    "400 Bad Request",
                    "<html><body><h1>Invalid OAuth2 State</h1></body></html>",
                )
                .await;
                return Err(RusmitError::auth_failed("OAuth2 callback state mismatch"));
            }
            let Some(auth_code) = code.filter(|c| !c.is_empty()) else {
                Self::write_loopback_html_response(
                    &mut stream,
                    "400 Bad Request",
                    "<html><body><h1>Missing Authorization Code</h1></body></html>",
                )
                .await;
                return Err(RusmitError::malformed_response(
                    "OAuth2 callback missing 'code' parameter",
                ));
            };

            Self::write_loopback_html_response(
                &mut stream,
                "200 OK",
                "<html><body><h1>Authentication Complete</h1><p>You may close this window and return to Rusmit.</p></body></html>",
            )
            .await;
            return Ok(auth_code);
        }
    }

    pub async fn run_loopback_callback_listener(
        port: u16,
        expected_state: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<String> {
        let (_addr, listener) = Self::bind_loopback_callback_listener(port).await?;
        Self::await_loopback_callback(listener, expected_state, cancel).await
    }

    pub async fn exchange_code(
        &self,
        code: &str,
        code_verifier: &str,
        redirect_uri: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<OAuthTokenSet> {
        self.config.validate()?;
        let body_str = {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair("grant_type", "authorization_code");
            form.append_pair("code", code);
            form.append_pair("code_verifier", code_verifier);
            if !redirect_uri.trim().is_empty() {
                form.append_pair("redirect_uri", redirect_uri.trim());
            }
            form.append_pair("client_id", &self.client_id);
            if let Some(secret) = &self.client_secret {
                form.append_pair("client_secret", secret);
            }
            form.finish()
        };

        let spec = RestRequestSpec::new(
            Method::POST,
            &self.config.token_endpoint,
            RestEndpointKind::Token,
        )
        .header("Content-Type", "application/x-www-form-urlencoded")
        .skip_auth(true)
        .bytes_body(Bytes::from(body_str));

        let resp = self.rest_client.send_bytes(spec, cancel).await?;
        let tokens = Self::parse_token_response(&resp, None, Some(&self.client_id))?;
        self.save_tokens(&tokens).await?;
        Ok(tokens)
    }

    pub async fn refresh_access_token(
        &self,
        refresh_token: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<OAuthTokenSet> {
        self.config.validate()?;
        let body_str = {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair("grant_type", "refresh_token");
            form.append_pair("refresh_token", refresh_token);
            form.append_pair("client_id", &self.client_id);
            if let Some(secret) = &self.client_secret {
                form.append_pair("client_secret", secret);
            }
            form.finish()
        };

        let spec = RestRequestSpec::new(
            Method::POST,
            &self.config.token_endpoint,
            RestEndpointKind::Token,
        )
        .header("Content-Type", "application/x-www-form-urlencoded")
        .skip_auth(true)
        .bytes_body(Bytes::from(body_str));

        let resp = self.rest_client.send_bytes(spec, cancel).await?;
        let tokens = Self::parse_token_response(&resp, Some(refresh_token), Some(&self.client_id))?;
        self.save_tokens(&tokens).await?;
        Ok(tokens)
    }

    fn parse_token_response(
        resp: &RestResponseData,
        fallback_refresh_token: Option<&str>,
        client_id: Option<&str>,
    ) -> RusmitResult<OAuthTokenSet> {
        if !(200..300).contains(&resp.status) {
            if let Ok(wire) = serde_json::from_slice::<OAuthTokenResponseWire>(&resp.body) {
                if let Some(err) = wire.error {
                    return Err(RusmitError::auth_failed(format!(
                        "OAuth2 token endpoint error '{err}': {}",
                        wire.error_description.unwrap_or_default()
                    ))
                    .with_protocol_code(resp.status.to_string()));
                }
            }
            let retry_after = resp.header("retry-after").and_then(parse_retry_after_ms);
            return Err(AbstractRestClient::map_http_error(
                resp.status,
                &resp.text_lossy(),
                retry_after,
            ));
        }

        let wire: OAuthTokenResponseWire = resp.json()?;
        if let Some(err) = wire.error {
            return Err(RusmitError::auth_failed(format!(
                "OAuth2 token response error '{err}': {}",
                wire.error_description.unwrap_or_default()
            )));
        }
        let access_token = wire.access_token.filter(|s| !s.is_empty()).ok_or_else(|| {
            RusmitError::malformed_response("OAuth2 token response missing access_token")
        })?;
        let expires_at = wire
            .expires_in
            .map(|secs| Utc::now() + chrono::Duration::seconds(secs));
        let refresh_token = wire
            .refresh_token
            .filter(|s| !s.is_empty())
            .or_else(|| fallback_refresh_token.map(ToString::to_string));

        Ok(OAuthTokenSet {
            access_token,
            refresh_token,
            expires_at,
            token_type: wire.token_type,
            scope: wire.scope,
            client_id: client_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string),
        })
    }

    pub async fn save_tokens(&self, tokens: &OAuthTokenSet) -> RusmitResult<()> {
        if let Some(kc) = &self.keychain {
            let serialized = serde_json::to_string(tokens).map_err(|e| {
                RusmitError::new(
                    ErrorKind::Internal,
                    format!("failed to serialize OAuth2 token set: {e}"),
                )
            })?;
            kc.set_secret(&self.keychain_service, &self.keychain_account, &serialized)
                .await?;
        }
        Ok(())
    }

    pub async fn load_cached_tokens(&self) -> RusmitResult<Option<OAuthTokenSet>> {
        let Some(kc) = &self.keychain else {
            return Ok(None);
        };
        let Some(raw) = kc
            .get_secret(&self.keychain_service, &self.keychain_account)
            .await?
        else {
            return Ok(None);
        };
        let tokens: OAuthTokenSet = serde_json::from_str(&raw).map_err(|e| {
            RusmitError::malformed_response(format!("corrupt cached OAuth2 tokens: {e}"))
        })?;
        Ok(Some(tokens))
    }

    pub async fn clear_cached_tokens(&self) -> RusmitResult<bool> {
        let Some(kc) = &self.keychain else {
            return Ok(false);
        };
        kc.delete_secret(&self.keychain_service, &self.keychain_account)
            .await
    }
}

pub struct PkceOAuthTokenProvider {
    flow: OAuth2PkceFlow,
    state: RwLock<Option<OAuthTokenSet>>,
    refresh_mutex: Mutex<()>,
}

impl fmt::Debug for PkceOAuthTokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PkceOAuthTokenProvider")
            .field("flow", &self.flow)
            .finish()
    }
}

impl PkceOAuthTokenProvider {
    pub fn new(flow: OAuth2PkceFlow, initial_tokens: Option<OAuthTokenSet>) -> Self {
        Self {
            flow,
            state: RwLock::new(initial_tokens),
            refresh_mutex: Mutex::new(()),
        }
    }

    pub async fn set_tokens(&self, tokens: OAuthTokenSet) -> RusmitResult<()> {
        self.flow.save_tokens(&tokens).await?;
        *self.state.write().await = Some(tokens);
        Ok(())
    }
}

#[async_trait]
impl OAuthTokenProvider for PkceOAuthTokenProvider {
    async fn current_access_token(&self, cancel: &CancellationToken) -> RusmitResult<String> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("token lookup cancelled"));
        }
        let state_snapshot = self.state.read().await.clone();
        if let Some(tokens) = state_snapshot {
            if !tokens.access_token.is_empty() && !tokens.is_expired(30) {
                return Ok(tokens.access_token);
            }
            if let Some(refresh) = tokens.refresh_token.clone() {
                return self
                    .refresh_token_with_fallback(None, Some(refresh), cancel)
                    .await;
            }
            if !tokens.access_token.is_empty() {
                return Ok(tokens.access_token);
            }
        }
        if let Some(cached) = self.flow.load_cached_tokens().await? {
            let tok = cached.access_token.clone();
            let expired = cached.is_expired(30);
            let refresh = cached.refresh_token.clone();
            *self.state.write().await = Some(cached);
            if !expired && !tok.is_empty() {
                return Ok(tok);
            }
            if let Some(ref_tok) = refresh {
                return self
                    .refresh_token_with_fallback(None, Some(ref_tok), cancel)
                    .await;
            }
            if !tok.is_empty() {
                return Ok(tok);
            }
        }
        Err(RusmitError::auth_failed("no OAuth2 access token available"))
    }

    async fn refresh_token(
        &self,
        failed_token: Option<&str>,
        cancel: &CancellationToken,
    ) -> RusmitResult<String> {
        self.refresh_token_with_fallback(failed_token, None, cancel)
            .await
    }
}

impl PkceOAuthTokenProvider {
    async fn refresh_token_with_fallback(
        &self,
        failed_token: Option<&str>,
        explicit_refresh: Option<String>,
        cancel: &CancellationToken,
    ) -> RusmitResult<String> {
        let _guard = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return Err(RusmitError::cancelled("OAuth2 refresh lock cancelled"));
            }
            g = self.refresh_mutex.lock() => g,
        };

        let current_snapshot = self.state.read().await.clone();
        if let Some(current) = current_snapshot {
            if let Some(failed) = failed_token {
                if !current.access_token.is_empty() && current.access_token != failed {
                    return Ok(current.access_token);
                }
            }
            let refresh_tok = explicit_refresh
                .or(current.refresh_token)
                .ok_or_else(|| RusmitError::auth_failed("OAuth2 refresh_token missing"))?;
            let updated = self.flow.refresh_access_token(&refresh_tok, cancel).await?;
            let access = updated.access_token.clone();
            *self.state.write().await = Some(updated);
            return Ok(access);
        }

        let refresh_tok = explicit_refresh
            .ok_or_else(|| RusmitError::auth_failed("OAuth2 refresh_token unavailable"))?;
        let updated = self.flow.refresh_access_token(&refresh_tok, cancel).await?;
        let access = updated.access_token.clone();
        *self.state.write().await = Some(updated);
        Ok(access)
    }
}

fn default_pkce_config_for_protocol(protocol: ProtocolKind) -> Option<OAuth2PkceConfig> {
    match protocol {
        ProtocolKind::GoogleDrive => Some(GoogleDriveConnection::default_pkce_config()),
        ProtocolKind::Dropbox => Some(DropboxConnection::default_pkce_config()),
        ProtocolKind::Box => Some(BoxConnection::default_pkce_config()),
        ProtocolKind::OneDrive => Some(OneDriveConnection::personal_pkce_config()),
        ProtocolKind::OneDriveForBusiness => Some(OneDriveConnection::business_pkce_config()),
        _ => None,
    }
}

fn resolve_rest_client(
    creds: &ConnectionCredentials,
    overrides: &RestEndpointOverrides,
    rate_limit: &RestRateLimitPolicy,
    deadline: &DeadlinePolicy,
    transcript: Option<TranscriptSink>,
    token_provider: Option<Arc<dyn OAuthTokenProvider>>,
) -> RusmitResult<AbstractRestClient> {
    let mut effective_overrides = overrides.clone();
    if effective_overrides.is_empty()
        && matches!(creds.host.as_str(), "127.0.0.1" | "localhost" | "::1")
        && creds.port != 0
        && creds.port != 443
    {
        let scheme = match creds.trust_policy {
            TlsTrustPolicy::InsecureTestbedOnly => "http",
            _ => "https",
        };
        let host_fmt = if creds.host == "::1" {
            "[::1]"
        } else {
            creds.host.as_str()
        };
        let base = format!("{scheme}://{host_fmt}:{}", creds.port);
        effective_overrides = effective_overrides
            .with_api_base_url(base.clone())
            .with_upload_base_url(base.clone())
            .with_token_base_url(base);
    }

    let mut client = AbstractRestClient::with_options(
        rate_limit.clone(),
        deadline.clone(),
        &creds.trust_policy,
        true,
    )?
    .with_transcript(transcript)
    .with_overrides(effective_overrides.clone());

    if let Some(tp) = token_provider {
        client = client.with_token_provider(tp);
    } else if let Some(secret) = creds.password_or_token.as_deref() {
        let trimmed = secret.trim();
        if trimmed.is_empty() {
            return Err(RusmitError::auth_failed("empty OAuth2 bearer token"));
        }
        if trimmed.starts_with('{') {
            if let Ok(token_set) = serde_json::from_str::<OAuthTokenSet>(trimmed) {
                let has_refresh = token_set
                    .refresh_token
                    .as_deref()
                    .is_some_and(|r| !r.trim().is_empty());
                if has_refresh
                    && let Some(cid) = token_set
                        .client_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    && let Some(pkce_cfg) = default_pkce_config_for_protocol(creds.protocol)
                {
                    let token_rest = AbstractRestClient::with_options(
                        rate_limit.clone(),
                        deadline.clone(),
                        &creds.trust_policy,
                        true,
                    )?
                    .with_overrides(effective_overrides);
                    let flow = OAuth2PkceFlow::new(pkce_cfg, cid)?.with_rest_client(token_rest);
                    let provider = PkceOAuthTokenProvider::new(flow, Some(token_set));
                    client = client.with_token_provider(Arc::new(provider));
                    return Ok(client);
                }
                if token_set.access_token.trim().is_empty() {
                    return Err(RusmitError::auth_failed(
                        "OAuth2 token JSON missing access_token",
                    ));
                }
                client = client.with_bearer_token(token_set.access_token);
                return Ok(client);
            }
        }
        client = client.with_bearer_token(trimmed);
    } else {
        return Err(RusmitError::auth_failed(
            "OAuth2 credentials missing access token or token provider",
        ));
    }

    Ok(client)
}

fn percent_encode_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for b in seg.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push('%');
                out.push_str(&format!("{b:02X}"));
            }
        }
    }
    out
}

fn percent_encode_path(path: &VfsPath) -> String {
    if path.is_root() {
        return String::new();
    }
    path.segments()
        .into_iter()
        .map(percent_encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn parse_rfc3339(raw: Option<&str>) -> Option<DateTime<Utc>> {
    raw.and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
}

fn generate_boundary(prefix: &str) -> String {
    let mut bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("{prefix}_{}", hex::encode(bytes))
}

fn escape_ascii_json_header(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let code = ch as u32;
        if code < 0x7F {
            out.push(ch);
        } else if code <= 0xFFFF {
            out.push_str(&format!("\\u{code:04x}"));
        } else {
            let adjusted = code - 0x10000;
            let high = 0xD800 + (adjusted >> 10);
            let low = 0xDC00 + (adjusted & 0x3FF);
            out.push_str(&format!("\\u{high:04x}\\u{low:04x}"));
        }
    }
    out
}

async fn read_all_async(
    source: &mut (dyn AsyncRead + Send + Unpin),
    cancel: &CancellationToken,
) -> RusmitResult<Vec<u8>> {
    let mut buf = Vec::new();
    let mut scratch = [0u8; 64 * 1024];
    loop {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("stream read cancelled"));
        }
        let n = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return Err(RusmitError::cancelled("stream read cancelled"));
            }
            res = source.read(&mut scratch) => res?,
        };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&scratch[..n]);
    }
    Ok(buf)
}

async fn read_chunk_exact_or_eof(
    source: &mut (dyn AsyncRead + Send + Unpin),
    max_len: usize,
    cancel: &CancellationToken,
) -> RusmitResult<Vec<u8>> {
    let mut out = Vec::with_capacity(max_len.min(64 * 1024));
    let mut scratch = vec![0u8; max_len.clamp(1, 64 * 1024)];
    while out.len() < max_len {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("upload stream read cancelled"));
        }
        let to_read = (max_len - out.len()).min(scratch.len());
        let n = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return Err(RusmitError::cancelled("upload stream read cancelled"));
            }
            res = source.read(&mut scratch[..to_read]) => res?,
        };
        if n == 0 {
            break;
        }
        out.extend_from_slice(&scratch[..n]);
    }
    Ok(out)
}

fn emit_completed_upload_progress(
    progress: Option<&ProgressCallback>,
    remote_path: &VfsPath,
    uploaded: u64,
) {
    if let Some(cb) = progress {
        cb(rusmit_core::ProgressSnapshot {
            bytes_transferred: uploaded,
            total_bytes: Some(uploaded),
            items_completed: 1,
            total_items: Some(1),
            bytes_per_second: 0,
            current_item: Some(remote_path.as_str().to_string()),
        });
    }
}

// ============================================================================
// 1. Google Drive (Drive API v3)
// ============================================================================

const GDRIVE_FOLDER_MIME: &str = "application/vnd.google-apps.folder";
const GDRIVE_API_BASE: &str = "https://www.googleapis.com/drive/v3";
const GDRIVE_UPLOAD_BASE: &str = "https://www.googleapis.com/upload/drive/v3";
const SHARED_DRIVES_ROOT_NAME: &str = "Shared Drives";

#[derive(Debug, Clone)]
struct DriveCacheEntry {
    id: String,
    is_folder: bool,
    drive_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DriveFileWire {
    id: String,
    name: String,
    mime_type: Option<String>,
    size: Option<String>,
    modified_time: Option<String>,
    web_view_link: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DriveListWire {
    next_page_token: Option<String>,
    #[serde(default)]
    files: Vec<DriveFileWire>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DriveSharedDriveWire {
    id: String,
    name: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DriveSharedDrivesListWire {
    next_page_token: Option<String>,
    #[serde(default)]
    drives: Vec<DriveSharedDriveWire>,
}

#[derive(Debug, Deserialize)]
struct DriveAboutWire {
    #[serde(rename = "storageQuota")]
    storage_quota: Option<DriveStorageQuotaWire>,
}

#[derive(Debug, Deserialize)]
struct DriveStorageQuotaWire {
    limit: Option<String>,
    usage: Option<String>,
}

pub struct GoogleDriveConnection {
    overrides: RestEndpointOverrides,
    rate_limit: RestRateLimitPolicy,
    deadline: DeadlinePolicy,
    transcript: Option<TranscriptSink>,
    token_provider: Option<Arc<dyn OAuthTokenProvider>>,
    resumable_threshold: usize,
    chunk_size: usize,
    client: Option<AbstractRestClient>,
    cwd: RwLock<VfsPath>,
    path_cache: RwLock<HashMap<VfsPath, DriveCacheEntry>>,
}

impl fmt::Debug for GoogleDriveConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoogleDriveConnection")
            .field("overrides", &self.overrides)
            .field("resumable_threshold", &self.resumable_threshold)
            .field("chunk_size", &self.chunk_size)
            .field("connected", &self.client.is_some())
            .finish()
    }
}

impl Default for GoogleDriveConnection {
    fn default() -> Self {
        Self::new()
    }
}

impl GoogleDriveConnection {
    pub fn default_pkce_config() -> OAuth2PkceConfig {
        OAuth2PkceConfig {
            provider: "google_drive".to_string(),
            auth_endpoint: "https://accounts.google.com/o/oauth2/v2/auth".to_string(),
            token_endpoint: "https://oauth2.googleapis.com/token".to_string(),
            scopes: vec!["https://www.googleapis.com/auth/drive".to_string()],
            use_pkce: true,
        }
    }

    pub fn new() -> Self {
        Self {
            overrides: RestEndpointOverrides::default(),
            rate_limit: RestRateLimitPolicy::default(),
            deadline: DeadlinePolicy::default(),
            transcript: None,
            token_provider: None,
            resumable_threshold: 5 * 1024 * 1024,
            chunk_size: 512 * 1024,
            client: None,
            cwd: RwLock::new(VfsPath::root()),
            path_cache: RwLock::new(HashMap::new()),
        }
    }

    pub fn with_overrides(mut self, overrides: RestEndpointOverrides) -> Self {
        self.overrides = overrides;
        self
    }

    pub fn with_rate_limit_policy(mut self, policy: RestRateLimitPolicy) -> Self {
        self.rate_limit = policy;
        self
    }

    pub fn with_deadline_policy(mut self, deadline: DeadlinePolicy) -> Self {
        self.deadline = deadline;
        self
    }

    pub fn with_transcript(mut self, transcript: TranscriptSink) -> Self {
        self.transcript = Some(transcript);
        self
    }

    pub fn with_token_provider(mut self, provider: Arc<dyn OAuthTokenProvider>) -> Self {
        self.token_provider = Some(provider);
        self
    }

    pub fn with_resumable_threshold(mut self, threshold: usize) -> Self {
        self.resumable_threshold = threshold;
        self
    }

    pub fn with_chunk_size(mut self, chunk_size: usize) -> Self {
        self.chunk_size = chunk_size.max(1);
        self
    }

    fn require_client(&self) -> RusmitResult<&AbstractRestClient> {
        self.client
            .as_ref()
            .ok_or_else(|| RusmitError::network_io("Google Drive connection is not connected"))
    }

    fn map_drive_error(resp: &RestResponseData) -> RusmitError {
        let retry_after = resp.header("retry-after").and_then(parse_retry_after_ms);
        let text = resp.text_lossy();
        if resp.status == 403 {
            if text.contains("userRateLimitExceeded") || text.contains("rateLimitExceeded") {
                return RusmitError::rate_limited(
                    retry_after,
                    format!("Google Drive rate limit exceeded: {text}"),
                )
                .with_protocol_code("403");
            }
            if text.contains("storageQuotaExceeded") {
                return RusmitError::new(
                    ErrorKind::QuotaExceeded,
                    format!("Google Drive storage quota exceeded: {text}"),
                )
                .with_protocol_code("403");
            }
        }
        AbstractRestClient::map_http_error(resp.status, &text, retry_after)
    }

    async fn send_drive_json<T: serde::de::DeserializeOwned>(
        &self,
        spec: RestRequestSpec,
        cancel: &CancellationToken,
    ) -> RusmitResult<T> {
        let client = self.require_client()?;
        let mut attempt = 0u32;
        loop {
            let resp = client.send_bytes(spec.clone(), cancel).await?;
            if (200..300).contains(&resp.status) {
                return resp.json();
            }
            let err = Self::map_drive_error(&resp);
            if matches!(err.kind, ErrorKind::RateLimited { .. }) {
                let retry_ms = match err.kind {
                    ErrorKind::RateLimited { retry_after_ms } => retry_after_ms,
                    _ => None,
                };
                self.rate_limit
                    .wait_backoff(attempt, retry_ms, cancel)
                    .await?;
                attempt += 1;
                continue;
            }
            return Err(err);
        }
    }

    async fn list_shared_drives(
        &self,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<DriveSharedDriveWire>> {
        let client = self.require_client()?;
        let mut drives = Vec::new();
        let mut page_token: Option<String> = None;
        loop {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("Drive shared drives list cancelled"));
            }
            let mut url = Url::parse(&format!("{GDRIVE_API_BASE}/drives"))
                .map_err(|e| RusmitError::configuration_invalid(e.to_string()))?;
            {
                let mut qp = url.query_pairs_mut();
                qp.append_pair("pageSize", "100");
                if let Some(tok) = &page_token {
                    qp.append_pair("pageToken", tok);
                }
            }
            let resp = client
                .send_bytes(
                    RestRequestSpec::new(Method::GET, url.as_str(), RestEndpointKind::Api),
                    cancel,
                )
                .await?;
            if resp.status == 404 {
                return Ok(Vec::new());
            }
            if !(200..300).contains(&resp.status) {
                return Err(Self::map_drive_error(&resp));
            }
            let page: DriveSharedDrivesListWire = resp.json()?;
            drives.extend(page.drives);
            match page.next_page_token.filter(|t| !t.is_empty()) {
                Some(tok) => page_token = Some(tok),
                None => break,
            }
        }
        Ok(drives)
    }

    fn escape_drive_query_literal(val: &str) -> String {
        val.replace('\\', "\\\\").replace('\'', "\\'")
    }

    fn wire_to_vfs_node(parent_path: &VfsPath, wire: &DriveFileWire) -> RusmitResult<VfsNode> {
        let child_path = parent_path.join(&wire.name)?;
        let is_folder = wire.mime_type.as_deref() == Some(GDRIVE_FOLDER_MIME);
        let kind = if is_folder {
            NodeKind::Folder
        } else {
            NodeKind::File
        };
        let size = wire
            .size
            .as_deref()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let mut node = VfsNode::new(wire.name.clone(), child_path, kind, size);
        node.modified_at = parse_rfc3339(wire.modified_time.as_deref());
        node.extended_attributes
            .insert("drive_id".to_string(), wire.id.clone());
        if let Some(link) = &wire.web_view_link {
            node.extended_attributes
                .insert("web_view_link".to_string(), link.clone());
        }
        Ok(node)
    }

    async fn query_children(
        &self,
        parent_id: &str,
        drive_id: Option<&str>,
        name_filter: Option<&str>,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<DriveFileWire>> {
        let mut all = Vec::new();
        let mut page_token: Option<String> = None;

        loop {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("Google Drive query cancelled"));
            }
            let escaped_parent = Self::escape_drive_query_literal(parent_id);
            let q = match name_filter {
                Some(name) => {
                    let escaped_name = Self::escape_drive_query_literal(name);
                    format!(
                        "'{escaped_parent}' in parents and name = '{escaped_name}' and trashed = false"
                    )
                }
                None => format!("'{escaped_parent}' in parents and trashed = false"),
            };

            let mut url = Url::parse(&format!("{GDRIVE_API_BASE}/files"))
                .map_err(|e| RusmitError::configuration_invalid(e.to_string()))?;
            {
                let mut qp = url.query_pairs_mut();
                qp.append_pair("q", &q);
                qp.append_pair(
                    "fields",
                    "nextPageToken,files(id,name,mimeType,size,modifiedTime,parents,webViewLink)",
                );
                qp.append_pair("supportsAllDrives", "true");
                qp.append_pair("includeItemsFromAllDrives", "true");
                qp.append_pair("pageSize", "1000");
                if let Some(did) = drive_id {
                    qp.append_pair("corpora", "drive");
                    qp.append_pair("driveId", did);
                }
                if let Some(tok) = &page_token {
                    qp.append_pair("pageToken", tok);
                }
            }

            let page: DriveListWire = self
                .send_drive_json(
                    RestRequestSpec::new(Method::GET, url.as_str(), RestEndpointKind::Api),
                    cancel,
                )
                .await?;
            all.extend(page.files);
            match page.next_page_token.filter(|t| !t.is_empty()) {
                Some(tok) => page_token = Some(tok),
                None => break,
            }
        }
        Ok(all)
    }

    async fn resolve_shared_drive_entry(
        &self,
        path: &VfsPath,
        segments: &[&str],
        cancel: &CancellationToken,
    ) -> RusmitResult<DriveCacheEntry> {
        if segments.len() == 1 {
            return Ok(DriveCacheEntry {
                id: "__shared_drives__".to_string(),
                is_folder: true,
                drive_id: None,
            });
        }
        let drives = self.list_shared_drives(cancel).await?;
        let drive_name = segments[1];
        let matched = drives
            .into_iter()
            .find(|d| d.name == drive_name)
            .ok_or_else(|| {
                RusmitError::not_found(format!("Google Shared Drive '{drive_name}' not found"))
            })?;
        let drive_path = VfsPath::parse(&format!("/{SHARED_DRIVES_ROOT_NAME}/{drive_name}"))?;
        let mut current = DriveCacheEntry {
            id: matched.id.clone(),
            is_folder: true,
            drive_id: Some(matched.id),
        };
        self.path_cache
            .write()
            .await
            .insert(drive_path.clone(), current.clone());
        let mut cur_path = drive_path;
        for seg in &segments[2..] {
            if !current.is_folder {
                return Err(RusmitError::not_found(format!(
                    "parent component in '{path}' is not a folder"
                )));
            }
            let children = self
                .query_children(&current.id, current.drive_id.as_deref(), Some(seg), cancel)
                .await?;
            let first = children.into_iter().next().ok_or_else(|| {
                RusmitError::not_found(format!("Google Drive path '{path}' not found"))
            })?;
            cur_path = cur_path.join(seg)?;
            current = DriveCacheEntry {
                id: first.id,
                is_folder: first.mime_type.as_deref() == Some(GDRIVE_FOLDER_MIME),
                drive_id: current.drive_id.clone(),
            };
            self.path_cache
                .write()
                .await
                .insert(cur_path.clone(), current.clone());
        }
        Ok(current)
    }

    async fn resolve_entry(
        &self,
        path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<DriveCacheEntry> {
        if path.is_root() {
            return Ok(DriveCacheEntry {
                id: "root".to_string(),
                is_folder: true,
                drive_id: None,
            });
        }

        if let Some(cached) = self.path_cache.read().await.get(path).cloned() {
            return Ok(cached);
        }

        let segments = path.segments();
        if segments.first() == Some(&SHARED_DRIVES_ROOT_NAME) {
            return self
                .resolve_shared_drive_entry(path, &segments, cancel)
                .await;
        }

        let mut cur_path = VfsPath::root();
        let mut current = DriveCacheEntry {
            id: "root".to_string(),
            is_folder: true,
            drive_id: None,
        };

        for seg in segments {
            let next_path = cur_path.join(seg)?;
            if let Some(hit) = self.path_cache.read().await.get(&next_path).cloned() {
                cur_path = next_path;
                current = hit;
                continue;
            }
            if !current.is_folder {
                return Err(RusmitError::not_found(format!(
                    "Google Drive parent '{cur_path}' is not a folder"
                )));
            }
            let children = self
                .query_children(&current.id, current.drive_id.as_deref(), Some(seg), cancel)
                .await?;
            let found = children.into_iter().next().ok_or_else(|| {
                RusmitError::not_found(format!("Google Drive path '{path}' not found"))
            })?;
            let entry = DriveCacheEntry {
                id: found.id,
                is_folder: found.mime_type.as_deref() == Some(GDRIVE_FOLDER_MIME),
                drive_id: current.drive_id.clone(),
            };
            self.path_cache
                .write()
                .await
                .insert(next_path.clone(), entry.clone());
            cur_path = next_path;
            current = entry;
        }
        Ok(current)
    }

    async fn invalidate_prefix(&self, path: &VfsPath) {
        let prefix = format!("{}/", path.as_str().trim_end_matches('/'));
        let mut cache = self.path_cache.write().await;
        cache.retain(|k, _| k != path && !k.as_str().starts_with(&prefix));
    }

    async fn start_resumable_upload(
        &self,
        parent_id: &str,
        existing_id: Option<&str>,
        name: &str,
        total_size: Option<u64>,
        cancel: &CancellationToken,
    ) -> RusmitResult<String> {
        let client = self.require_client()?;
        let (method, url, meta_json) = if let Some(fid) = existing_id {
            (
                Method::PATCH,
                format!(
                    "{GDRIVE_UPLOAD_BASE}/files/{fid}?uploadType=resumable&supportsAllDrives=true"
                ),
                serde_json::json!({ "name": name }),
            )
        } else {
            (
                Method::POST,
                format!("{GDRIVE_UPLOAD_BASE}/files?uploadType=resumable&supportsAllDrives=true"),
                serde_json::json!({ "name": name, "parents": [parent_id] }),
            )
        };
        let mut spec =
            RestRequestSpec::new(method, url, RestEndpointKind::Upload).json_body(&meta_json)?;
        if let Some(total) = total_size {
            spec = spec.header("X-Upload-Content-Length", total.to_string());
        }
        let resp = client.send_bytes(spec, cancel).await?;
        if !(200..300).contains(&resp.status) {
            return Err(Self::map_drive_error(&resp));
        }
        resp.header("location")
            .map(ToString::to_string)
            .ok_or_else(|| {
                RusmitError::malformed_response(
                    "Google Drive resumable upload missing Location header",
                )
            })
    }

    async fn abort_resumable_upload(&self, session_url: &str) {
        if let Some(client) = &self.client {
            let cancel = CancellationToken::new();
            let spec = RestRequestSpec::new(Method::DELETE, session_url, RestEndpointKind::Upload);
            let _ = client.send_bytes(spec, &cancel).await;
        }
    }
}

#[async_trait]
impl RemoteConnection for GoogleDriveConnection {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::GoogleDrive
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
            return Err(RusmitError::cancelled("Google Drive connect cancelled"));
        }
        let client = resolve_rest_client(
            creds,
            &self.overrides,
            &self.rate_limit,
            &self.deadline,
            self.transcript.clone(),
            self.token_provider.clone(),
        )?;
        self.client = Some(client);
        let init_path = creds.initial_path.clone().unwrap_or_else(VfsPath::root);
        *self.cwd.write().await = init_path;
        self.path_cache.write().await.clear();

        let probe = format!(
            "{GDRIVE_API_BASE}/files?q='root'+in+parents+and+trashed+%3D+false&pageSize=1&fields=files(id)&supportsAllDrives=true&includeItemsFromAllDrives=true"
        );
        let _: DriveListWire = self
            .send_drive_json(
                RestRequestSpec::new(Method::GET, probe, RestEndpointKind::Api),
                cancel,
            )
            .await?;
        Ok(())
    }

    async fn disconnect(&mut self) -> RusmitResult<()> {
        self.client = None;
        self.path_cache.write().await.clear();
        Ok(())
    }

    async fn pwd(&self, cancel: &CancellationToken) -> RusmitResult<VfsPath> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("pwd cancelled"));
        }
        self.require_client()?;
        Ok(self.cwd.read().await.clone())
    }

    async fn change_dir(&mut self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<()> {
        let entry = self.resolve_entry(path, cancel).await?;
        if !entry.is_folder {
            return Err(RusmitError::invalid_path(format!(
                "'{path}' is not a folder"
            )));
        }
        *self.cwd.write().await = path.clone();
        Ok(())
    }

    async fn list_dir(
        &self,
        path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<VfsNode>> {
        if path.segments() == [SHARED_DRIVES_ROOT_NAME] {
            let drives = self.list_shared_drives(cancel).await?;
            let mut nodes = Vec::with_capacity(drives.len());
            let mut cache = self.path_cache.write().await;
            for d in drives {
                let p = path.join(&d.name)?;
                cache.insert(
                    p.clone(),
                    DriveCacheEntry {
                        id: d.id.clone(),
                        is_folder: true,
                        drive_id: Some(d.id.clone()),
                    },
                );
                let mut node = VfsNode::new(d.name, p, NodeKind::Folder, 0);
                node.extended_attributes
                    .insert("drive_id".to_string(), d.id);
                nodes.push(node);
            }
            nodes.sort_by(VfsNode::compare_folders_first);
            return Ok(nodes);
        }

        let entry = self.resolve_entry(path, cancel).await?;
        if !entry.is_folder {
            return Err(RusmitError::invalid_path(format!(
                "'{path}' is not a folder"
            )));
        }
        let items = self
            .query_children(&entry.id, entry.drive_id.as_deref(), None, cancel)
            .await?;

        let mut nodes = Vec::with_capacity(items.len());
        {
            let mut cache = self.path_cache.write().await;
            for item in &items {
                let node = Self::wire_to_vfs_node(path, item)?;
                cache
                    .entry(node.path.clone())
                    .or_insert_with(|| DriveCacheEntry {
                        id: item.id.clone(),
                        is_folder: node.kind == NodeKind::Folder,
                        drive_id: entry.drive_id.clone(),
                    });
                nodes.push(node);
            }
        }

        if path.is_root() && !nodes.iter().any(|n| n.name == SHARED_DRIVES_ROOT_NAME) {
            if let Ok(drives) = self.list_shared_drives(cancel).await {
                if !drives.is_empty() {
                    let sd_path = VfsPath::parse(&format!("/{SHARED_DRIVES_ROOT_NAME}"))?;
                    nodes.push(VfsNode::new(
                        SHARED_DRIVES_ROOT_NAME,
                        sd_path,
                        NodeKind::Folder,
                        0,
                    ));
                }
            }
        }

        nodes.sort_by(VfsNode::compare_folders_first);
        Ok(nodes)
    }

    async fn stat(&self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<VfsNode> {
        if path.is_root() {
            return Ok(VfsNode::new("/", VfsPath::root(), NodeKind::Folder, 0));
        }
        let entry = self.resolve_entry(path, cancel).await?;
        if entry.id == "__shared_drives__" {
            return Ok(VfsNode::new(
                SHARED_DRIVES_ROOT_NAME,
                path.clone(),
                NodeKind::Folder,
                0,
            ));
        }
        let url = format!(
            "{GDRIVE_API_BASE}/files/{}?fields=id,name,mimeType,size,modifiedTime,parents,webViewLink&supportsAllDrives=true",
            percent_encode_segment(&entry.id)
        );
        let wire: DriveFileWire = self
            .send_drive_json(
                RestRequestSpec::new(Method::GET, url, RestEndpointKind::Api),
                cancel,
            )
            .await?;
        let parent = path.parent().unwrap_or_else(VfsPath::root);
        Self::wire_to_vfs_node(&parent, &wire)
    }

    async fn mkdir(
        &self,
        path: &VfsPath,
        _perms: Option<&FilePermissions>,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if path.is_root() {
            return Err(RusmitError::already_exists("root directory exists"));
        }
        let name = path
            .file_name()
            .ok_or_else(|| RusmitError::invalid_path("missing folder name"))?;
        let parent_path = path.parent().unwrap_or_else(VfsPath::root);
        let parent = self.resolve_entry(&parent_path, cancel).await?;
        if self.resolve_entry(path, cancel).await.is_ok() {
            return Err(RusmitError::already_exists(format!(
                "folder '{path}' already exists"
            )));
        }

        let url = format!("{GDRIVE_API_BASE}/files?supportsAllDrives=true");
        let body = serde_json::json!({
            "name": name,
            "mimeType": GDRIVE_FOLDER_MIME,
            "parents": [parent.id],
        });
        let created: DriveFileWire = self
            .send_drive_json(
                RestRequestSpec::new(Method::POST, url, RestEndpointKind::Api).json_body(&body)?,
                cancel,
            )
            .await?;
        self.path_cache.write().await.insert(
            path.clone(),
            DriveCacheEntry {
                id: created.id,
                is_folder: true,
                drive_id: parent.drive_id,
            },
        );
        Ok(())
    }

    async fn download(
        &self,
        req: &TransferRequest,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<u8>> {
        req.validate()?;
        let entry = self.resolve_entry(&req.remote_path, cancel).await?;
        let client = self.require_client()?;
        let url = format!(
            "{GDRIVE_API_BASE}/files/{}?alt=media&supportsAllDrives=true",
            percent_encode_segment(&entry.id)
        );
        let mut spec = RestRequestSpec::new(Method::GET, url, RestEndpointKind::Api);
        if req.byte_offset > 0 {
            spec = spec.header("Range", format!("bytes={}-", req.byte_offset));
        }
        let resp = client.send_bytes(spec, cancel).await?;
        if !(200..300).contains(&resp.status) {
            return Err(Self::map_drive_error(&resp));
        }
        Ok(resp.body.to_vec())
    }

    async fn upload(
        &self,
        req: &TransferRequest,
        bytes: &[u8],
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        req.validate()?;
        let name = req
            .remote_path
            .file_name()
            .ok_or_else(|| RusmitError::invalid_path("missing upload file name"))?;
        let parent_path = req.remote_path.parent().unwrap_or_else(VfsPath::root);
        let parent = self.resolve_entry(&parent_path, cancel).await?;
        let existing = self.resolve_entry(&req.remote_path, cancel).await.ok();

        if bytes.len() <= self.resumable_threshold {
            let client = self.require_client()?;
            let spec = if let Some(ref ex) = existing {
                let url = format!(
                    "{GDRIVE_UPLOAD_BASE}/files/{}?uploadType=media&supportsAllDrives=true",
                    percent_encode_segment(&ex.id)
                );
                RestRequestSpec::new(Method::PATCH, url, RestEndpointKind::Upload)
                    .header("Content-Type", "application/octet-stream")
                    .bytes_body(Bytes::copy_from_slice(bytes))
            } else {
                let boundary = generate_boundary("rusmit_gdrive");
                let meta = serde_json::json!({
                    "name": name,
                    "parents": [parent.id],
                });
                let meta_str = serde_json::to_string(&meta).map_err(|e| {
                    RusmitError::configuration_invalid(format!("json serialize failed: {e}"))
                })?;
                let mut body = Vec::with_capacity(meta_str.len() + bytes.len() + 256);
                body.extend_from_slice(
                    format!(
                        "--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{meta_str}\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n"
                    )
                    .as_bytes(),
                );
                body.extend_from_slice(bytes);
                body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
                let url = format!(
                    "{GDRIVE_UPLOAD_BASE}/files?uploadType=multipart&supportsAllDrives=true"
                );
                RestRequestSpec::new(Method::POST, url, RestEndpointKind::Upload)
                    .header(
                        "Content-Type",
                        format!("multipart/related; boundary={boundary}"),
                    )
                    .bytes_body(Bytes::from(body))
            };
            let resp = client.send_bytes(spec, cancel).await?;
            if !(200..300).contains(&resp.status) {
                return Err(Self::map_drive_error(&resp));
            }
            if let Ok(created) = resp.json::<DriveFileWire>() {
                self.path_cache.write().await.insert(
                    req.remote_path.clone(),
                    DriveCacheEntry {
                        id: created.id,
                        is_folder: false,
                        drive_id: parent.drive_id,
                    },
                );
            }
            return Ok(bytes.len() as u64);
        }

        let mut cursor = std::io::Cursor::new(bytes);
        self.upload_stream(req, &mut cursor, None, cancel).await
    }

    async fn delete(&self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<()> {
        if path.is_root() {
            return Err(RusmitError::invalid_path("cannot delete root"));
        }
        let entry = self.resolve_entry(path, cancel).await?;
        let client = self.require_client()?;
        let url = format!(
            "{GDRIVE_API_BASE}/files/{}?supportsAllDrives=true",
            percent_encode_segment(&entry.id)
        );
        let resp = client
            .send_bytes(
                RestRequestSpec::new(Method::DELETE, url, RestEndpointKind::Api),
                cancel,
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(Self::map_drive_error(&resp));
        }
        self.invalidate_prefix(path).await;
        Ok(())
    }

    async fn rename(
        &self,
        from: &VfsPath,
        to: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let entry = self.resolve_entry(from, cancel).await?;
        let new_name = to
            .file_name()
            .ok_or_else(|| RusmitError::invalid_path("missing destination name"))?;
        let old_parent_path = from.parent().unwrap_or_else(VfsPath::root);
        let new_parent_path = to.parent().unwrap_or_else(VfsPath::root);

        let parent_swap = if old_parent_path != new_parent_path {
            let old_parent = self.resolve_entry(&old_parent_path, cancel).await?;
            let new_parent = self.resolve_entry(&new_parent_path, cancel).await?;
            Some((old_parent.id, new_parent.id))
        } else {
            None
        };

        let mut url = Url::parse(&format!(
            "{GDRIVE_API_BASE}/files/{}",
            percent_encode_segment(&entry.id)
        ))
        .map_err(|e| RusmitError::configuration_invalid(e.to_string()))?;

        {
            let mut qp = url.query_pairs_mut();
            qp.append_pair("supportsAllDrives", "true");
            if let Some((old_pid, new_pid)) = &parent_swap {
                qp.append_pair("addParents", new_pid);
                qp.append_pair("removeParents", old_pid);
            }
        }

        let body = serde_json::json!({ "name": new_name });
        let updated: DriveFileWire = self
            .send_drive_json(
                RestRequestSpec::new(Method::PATCH, url.as_str(), RestEndpointKind::Api)
                    .json_body(&body)?,
                cancel,
            )
            .await?;

        self.invalidate_prefix(from).await;
        self.path_cache.write().await.insert(
            to.clone(),
            DriveCacheEntry {
                id: updated.id,
                is_folder: entry.is_folder,
                drive_id: entry.drive_id,
            },
        );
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
        let entry = self.resolve_entry(from, cancel).await?;
        let dest_parent = self.resolve_entry(to_dir, cancel).await?;
        let url = format!(
            "{GDRIVE_API_BASE}/files/{}/copy?supportsAllDrives=true",
            percent_encode_segment(&entry.id)
        );
        let body = serde_json::json!({
            "name": new_name,
            "parents": [dest_parent.id],
        });
        let copied: DriveFileWire = self
            .send_drive_json(
                RestRequestSpec::new(Method::POST, url, RestEndpointKind::Api).json_body(&body)?,
                cancel,
            )
            .await?;
        let dest_path = to_dir.join(new_name)?;
        self.path_cache.write().await.insert(
            dest_path,
            DriveCacheEntry {
                id: copied.id,
                is_folder: entry.is_folder,
                drive_id: dest_parent.drive_id,
            },
        );
        Ok(())
    }

    async fn change_attributes(
        &self,
        _path: &VfsPath,
        _perms: &FilePermissions,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("change_attributes cancelled"));
        }
        Err(RusmitError::unsupported(
            "Google Drive does not support POSIX file permissions",
        ))
    }

    async fn resolve_symlink(
        &self,
        _path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<VfsPath> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("resolve_symlink cancelled"));
        }
        Err(RusmitError::unsupported(
            "Google Drive does not support POSIX symlinks",
        ))
    }

    async fn create_symlink(
        &self,
        _link_path: &VfsPath,
        _target: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("create_symlink cancelled"));
        }
        Err(RusmitError::unsupported(
            "Google Drive does not support POSIX symlinks",
        ))
    }

    async fn public_url(&self, base_url: &str, path: &VfsPath) -> RusmitResult<String> {
        let cancel = CancellationToken::new();
        let entry = self.resolve_entry(path, &cancel).await?;
        let perm_url = format!(
            "{GDRIVE_API_BASE}/files/{}/permissions?supportsAllDrives=true",
            percent_encode_segment(&entry.id)
        );
        let perm_body = serde_json::json!({
            "role": "reader",
            "type": "anyone",
        });
        let client = self.require_client()?;
        let perm_resp = client
            .send_bytes(
                RestRequestSpec::new(Method::POST, perm_url, RestEndpointKind::Api)
                    .json_body(&perm_body)?,
                &cancel,
            )
            .await?;
        if !(200..300).contains(&perm_resp.status) {
            return Err(Self::map_drive_error(&perm_resp));
        }

        let meta_url = format!(
            "{GDRIVE_API_BASE}/files/{}?fields=id,name,webViewLink&supportsAllDrives=true",
            percent_encode_segment(&entry.id)
        );
        let meta: DriveFileWire = self
            .send_drive_json(
                RestRequestSpec::new(Method::GET, meta_url, RestEndpointKind::Api),
                &cancel,
            )
            .await?;
        if let Some(link) = meta.web_view_link.filter(|l| !l.is_empty()) {
            return Ok(link);
        }
        escape_public_url_path(base_url, path)
    }

    async fn raw_command(
        &self,
        _command: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<String> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("raw_command cancelled"));
        }
        Err(RusmitError::unsupported(
            "Google Drive does not support raw commands",
        ))
    }

    async fn keep_alive(&self, cancel: &CancellationToken) -> RusmitResult<()> {
        let _ = self.pwd(cancel).await?;
        Ok(())
    }
}

#[async_trait]
impl StreamingRemoteConnection for GoogleDriveConnection {
    async fn download_stream(
        &self,
        req: &TransferRequest,
        sink: &mut (dyn AsyncWrite + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        req.validate()?;
        let entry = self.resolve_entry(&req.remote_path, cancel).await?;
        let client = self.require_client()?;
        let url = format!(
            "{GDRIVE_API_BASE}/files/{}?alt=media&supportsAllDrives=true",
            percent_encode_segment(&entry.id)
        );
        let mut spec = RestRequestSpec::new(Method::GET, url, RestEndpointKind::Api);
        if req.byte_offset > 0 {
            spec = spec.header("Range", format!("bytes={}-", req.byte_offset));
        }
        client
            .download_to_writer(
                spec,
                sink,
                progress,
                req.remote_path.as_str(),
                req.total_size,
                cancel,
            )
            .await
    }

    async fn upload_stream(
        &self,
        req: &TransferRequest,
        source: &mut (dyn AsyncRead + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        req.validate()?;
        let name = req
            .remote_path
            .file_name()
            .ok_or_else(|| RusmitError::invalid_path("missing upload file name"))?;
        let parent_path = req.remote_path.parent().unwrap_or_else(VfsPath::root);
        let parent = self.resolve_entry(&parent_path, cancel).await?;
        let existing = self.resolve_entry(&req.remote_path, cancel).await.ok();

        if req
            .total_size
            .is_some_and(|total| total <= self.resumable_threshold as u64)
        {
            let data = read_all_async(source, cancel).await?;
            let uploaded = self.upload(req, &data, cancel).await?;
            emit_completed_upload_progress(progress, &req.remote_path, uploaded);
            return Ok(uploaded);
        }

        let mut initial = read_chunk_exact_or_eof(source, self.chunk_size, cancel).await?;
        if initial.len() <= self.resumable_threshold && req.total_size.is_none() {
            let next = read_chunk_exact_or_eof(source, 1, cancel).await?;
            if next.is_empty() {
                let uploaded = self.upload(req, &initial, cancel).await?;
                emit_completed_upload_progress(progress, &req.remote_path, uploaded);
                return Ok(uploaded);
            }
            initial.extend_from_slice(&next);
            let rest_of_chunk = read_chunk_exact_or_eof(
                source,
                self.chunk_size.saturating_sub(initial.len()),
                cancel,
            )
            .await?;
            initial.extend_from_slice(&rest_of_chunk);
        }

        let session_url = self
            .start_resumable_upload(
                &parent.id,
                existing.as_ref().map(|e| e.id.as_str()),
                name,
                req.total_size,
                cancel,
            )
            .await?;
        self.drive_resumable_loop(
            (&session_url, parent.drive_id),
            initial,
            source,
            req,
            progress,
            cancel,
        )
        .await
    }

    async fn stat_filesystem(
        &self,
        _path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<Option<FilesystemSpace>> {
        let client = self.require_client()?;
        let url = format!("{GDRIVE_API_BASE}/about?fields=storageQuota");
        let resp = client
            .send_bytes(
                RestRequestSpec::new(Method::GET, url, RestEndpointKind::Api),
                cancel,
            )
            .await?;
        if resp.status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&resp.status) {
            return Err(Self::map_drive_error(&resp));
        }
        let about: DriveAboutWire = resp.json()?;
        let Some(q) = about.storage_quota else {
            return Ok(None);
        };
        let total_bytes = q.limit.and_then(|s| s.parse::<u64>().ok());
        let used_bytes = q.usage.and_then(|s| s.parse::<u64>().ok());
        let available_bytes = match (total_bytes, used_bytes) {
            (Some(t), Some(u)) => Some(t.saturating_sub(u)),
            _ => None,
        };
        Ok(Some(FilesystemSpace {
            total_bytes,
            available_bytes,
            used_bytes,
        }))
    }
}

impl GoogleDriveConnection {
    async fn finish_empty_resumable_upload(
        &self,
        client: &AbstractRestClient,
        session_url: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        let spec = RestRequestSpec::new(Method::PUT, session_url, RestEndpointKind::Upload)
            .header("Content-Range", "bytes */0")
            .skip_auth(true);
        let resp = match client.send_bytes(spec, cancel).await {
            Ok(r) => r,
            Err(e) => {
                self.abort_resumable_upload(session_url).await;
                return Err(e);
            }
        };
        if !(200..300).contains(&resp.status) {
            self.abort_resumable_upload(session_url).await;
            return Err(Self::map_drive_error(&resp));
        }
        Ok(0)
    }

    async fn drive_resumable_loop(
        &self,
        session: (&str, Option<String>),
        initial_chunk: Vec<u8>,
        source: &mut (dyn AsyncRead + Send + Unpin),
        req: &TransferRequest,
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        let (session_url, drive_id) = session;
        let client = self.require_client()?;
        let mut offset = 0u64;
        let mut current = initial_chunk;

        loop {
            let next = match read_chunk_exact_or_eof(source, self.chunk_size, cancel).await {
                Ok(n) => n,
                Err(e) => {
                    self.abort_resumable_upload(session_url).await;
                    return Err(e);
                }
            };
            let is_last = next.is_empty();
            if current.is_empty() && is_last {
                return self
                    .finish_empty_resumable_upload(client, session_url, cancel)
                    .await;
            }

            let start = offset;
            let end = offset + current.len() as u64 - 1;
            let total_str = if is_last {
                (end + 1).to_string()
            } else {
                req.total_size
                    .map_or_else(|| "*".to_string(), |t| t.to_string())
            };
            let spec = RestRequestSpec::new(Method::PUT, session_url, RestEndpointKind::Upload)
                .header("Content-Range", format!("bytes {start}-{end}/{total_str}"))
                .header("Content-Type", "application/octet-stream")
                .skip_auth(true)
                .bytes_body(Bytes::from(current));

            let resp = match client.send_bytes(spec, cancel).await {
                Ok(r) => r,
                Err(e) => {
                    self.abort_resumable_upload(session_url).await;
                    return Err(e);
                }
            };
            offset = end + 1;
            if let Some(cb) = progress {
                cb(rusmit_core::ProgressSnapshot {
                    bytes_transferred: offset,
                    total_bytes: req.total_size.or_else(|| is_last.then_some(offset)),
                    items_completed: u64::from(is_last),
                    total_items: Some(1),
                    bytes_per_second: 0,
                    current_item: Some(req.remote_path.as_str().to_string()),
                });
            }

            if is_last {
                if !(200..300).contains(&resp.status) {
                    self.abort_resumable_upload(session_url).await;
                    return Err(Self::map_drive_error(&resp));
                }
                if let Ok(created) = resp.json::<DriveFileWire>() {
                    self.path_cache.write().await.insert(
                        req.remote_path.clone(),
                        DriveCacheEntry {
                            id: created.id,
                            is_folder: false,
                            drive_id,
                        },
                    );
                }
                return Ok(offset);
            } else if resp.status != 308 && !(200..300).contains(&resp.status) {
                self.abort_resumable_upload(session_url).await;
                return Err(Self::map_drive_error(&resp));
            }
            current = next;
        }
    }
}

// ============================================================================
// 2. Dropbox (Dropbox API v2)
// ============================================================================

const DROPBOX_API_BASE: &str = "https://api.dropboxapi.com";
const DROPBOX_CONTENT_BASE: &str = "https://content.dropboxapi.com";

#[derive(Debug, Deserialize)]
struct DropboxMetadataWire {
    #[serde(rename = ".tag")]
    tag: String,
    name: String,
    path_display: Option<String>,
    size: Option<u64>,
    server_modified: Option<String>,
    client_modified: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DropboxListFolderWire {
    #[serde(default)]
    entries: Vec<DropboxMetadataWire>,
    cursor: String,
    has_more: bool,
}

#[derive(Debug, Deserialize)]
struct DropboxSessionStartWire {
    session_id: String,
}

#[derive(Debug, Deserialize)]
struct DropboxSharedLinkWire {
    url: String,
}

#[derive(Debug, Deserialize)]
struct DropboxListSharedLinksWire {
    #[serde(default)]
    links: Vec<DropboxSharedLinkWire>,
}

#[derive(Debug, Deserialize)]
struct DropboxSpaceUsageWire {
    used: Option<u64>,
    allocation: Option<DropboxSpaceAllocWire>,
}

#[derive(Debug, Deserialize)]
struct DropboxSpaceAllocWire {
    allocated: Option<u64>,
}

pub struct DropboxConnection {
    overrides: RestEndpointOverrides,
    rate_limit: RestRateLimitPolicy,
    deadline: DeadlinePolicy,
    transcript: Option<TranscriptSink>,
    token_provider: Option<Arc<dyn OAuthTokenProvider>>,
    chunk_size: usize,
    client: Option<AbstractRestClient>,
    cwd: RwLock<VfsPath>,
}

impl fmt::Debug for DropboxConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DropboxConnection")
            .field("overrides", &self.overrides)
            .field("chunk_size", &self.chunk_size)
            .field("connected", &self.client.is_some())
            .finish()
    }
}

impl Default for DropboxConnection {
    fn default() -> Self {
        Self::new()
    }
}

impl DropboxConnection {
    pub fn default_pkce_config() -> OAuth2PkceConfig {
        OAuth2PkceConfig {
            provider: "dropbox".to_string(),
            auth_endpoint: "https://www.dropbox.com/oauth2/authorize".to_string(),
            token_endpoint: "https://api.dropboxapi.com/oauth2/token".to_string(),
            scopes: vec![
                "files.metadata.read".to_string(),
                "files.metadata.write".to_string(),
                "files.content.read".to_string(),
                "files.content.write".to_string(),
            ],
            use_pkce: true,
        }
    }

    pub fn new() -> Self {
        Self {
            overrides: RestEndpointOverrides::default(),
            rate_limit: RestRateLimitPolicy::default(),
            deadline: DeadlinePolicy::default(),
            transcript: None,
            token_provider: None,
            chunk_size: 4 * 1024 * 1024,
            client: None,
            cwd: RwLock::new(VfsPath::root()),
        }
    }

    pub fn with_overrides(mut self, overrides: RestEndpointOverrides) -> Self {
        self.overrides = overrides;
        self
    }

    pub fn with_rate_limit_policy(mut self, policy: RestRateLimitPolicy) -> Self {
        self.rate_limit = policy;
        self
    }

    pub fn with_deadline_policy(mut self, deadline: DeadlinePolicy) -> Self {
        self.deadline = deadline;
        self
    }

    pub fn with_transcript(mut self, transcript: TranscriptSink) -> Self {
        self.transcript = Some(transcript);
        self
    }

    pub fn with_token_provider(mut self, provider: Arc<dyn OAuthTokenProvider>) -> Self {
        self.token_provider = Some(provider);
        self
    }

    pub fn with_chunk_size(mut self, chunk_size: usize) -> Self {
        self.chunk_size = chunk_size.max(1);
        self
    }

    async fn send_dropbox_session_chunk(
        &self,
        endpoint: &str,
        api_arg_json: serde_json::Value,
        payload: Vec<u8>,
        cancel: &CancellationToken,
    ) -> RusmitResult<RestResponseData> {
        let client = self.require_client()?;
        let arg_hdr = escape_ascii_json_header(&api_arg_json.to_string());
        let spec = RestRequestSpec::new(
            Method::POST,
            format!("{DROPBOX_CONTENT_BASE}/2/files/upload_session/{endpoint}"),
            RestEndpointKind::Upload,
        )
        .header("Content-Type", "application/octet-stream")
        .header("Dropbox-API-Arg", arg_hdr)
        .bytes_body(Bytes::from(payload));
        let resp = client.send_bytes(spec, cancel).await?;
        if !(200..300).contains(&resp.status) {
            return Err(Self::map_dropbox_error(&resp));
        }
        Ok(resp)
    }

    async fn run_dropbox_upload_session(
        &self,
        initial: (Vec<u8>, Vec<u8>),
        req: &TransferRequest,
        source: &mut (dyn AsyncRead + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        let (first, mut current) = initial;
        let mut offset = first.len() as u64;
        let start_resp = self
            .send_dropbox_session_chunk(
                "start",
                serde_json::json!({ "close": false }),
                first,
                cancel,
            )
            .await?;
        let session: DropboxSessionStartWire = start_resp.json()?;

        if let Some(cb) = progress {
            cb(rusmit_core::ProgressSnapshot {
                bytes_transferred: offset,
                total_bytes: req.total_size,
                items_completed: 0,
                total_items: Some(1),
                bytes_per_second: 0,
                current_item: Some(req.remote_path.as_str().to_string()),
            });
        }

        loop {
            let next = read_chunk_exact_or_eof(source, self.chunk_size, cancel).await?;
            let chunk_len = current.len() as u64;
            let is_last = next.is_empty();
            let (endpoint, arg) = if is_last {
                (
                    "finish",
                    serde_json::json!({
                        "cursor": { "session_id": session.session_id, "offset": offset },
                        "commit": {
                            "path": Self::dbx_path(&req.remote_path),
                            "mode": "overwrite",
                            "autorename": false,
                            "mute": false
                        }
                    }),
                )
            } else {
                (
                    "append_v2",
                    serde_json::json!({
                        "cursor": { "session_id": session.session_id, "offset": offset },
                        "close": false
                    }),
                )
            };
            self.send_dropbox_session_chunk(endpoint, arg, current, cancel)
                .await?;
            offset += chunk_len;
            if let Some(cb) = progress {
                cb(rusmit_core::ProgressSnapshot {
                    bytes_transferred: offset,
                    total_bytes: req.total_size.or_else(|| is_last.then_some(offset)),
                    items_completed: u64::from(is_last),
                    total_items: Some(1),
                    bytes_per_second: 0,
                    current_item: Some(req.remote_path.as_str().to_string()),
                });
            }
            if is_last {
                return Ok(offset);
            }
            current = next;
        }
    }

    fn require_client(&self) -> RusmitResult<&AbstractRestClient> {
        self.client
            .as_ref()
            .ok_or_else(|| RusmitError::network_io("Dropbox connection is not connected"))
    }

    fn dbx_path(path: &VfsPath) -> String {
        if path.is_root() {
            String::new()
        } else {
            path.as_str().to_string()
        }
    }

    fn map_dropbox_error(resp: &RestResponseData) -> RusmitError {
        let retry_after = resp.header("retry-after").and_then(parse_retry_after_ms);
        let text = resp.text_lossy();
        if resp.status == 403 && text.contains("missing_scope") {
            let required = serde_json::from_str::<serde_json::Value>(&text)
                .ok()
                .and_then(|v| {
                    v.get("error")
                        .and_then(|e| e.get("required_scope"))
                        .and_then(|s| s.as_str())
                        .map(ToString::to_string)
                });
            let detail = match required {
                Some(scope) => format!(
                    "Dropbox app is missing required scope '{scope}' (enable it in Dropbox App Console -> Permissions and re-authorize): {text}"
                ),
                None => format!(
                    "Dropbox app is missing required scope (check Dropbox App Console -> Permissions and re-authorize): {text}"
                ),
            };
            return RusmitError::permission_denied(detail).with_protocol_code("403");
        }
        if resp.status == 409 {
            if text.contains("not_found") {
                return RusmitError::not_found(format!("Dropbox path not found: {text}"))
                    .with_protocol_code("409");
            }
            if text.contains("insufficient_space") {
                return RusmitError::new(
                    ErrorKind::QuotaExceeded,
                    format!("Dropbox quota exceeded: {text}"),
                )
                .with_protocol_code("409");
            }
            if text.contains("not_folder")
                || text.contains("not_file")
                || text.contains("disallowed_name")
                || text.contains("malformed_path")
            {
                return RusmitError::invalid_path(format!("Dropbox invalid path: {text}"))
                    .with_protocol_code("409");
            }
            return RusmitError::already_exists(format!("Dropbox conflict: {text}"))
                .with_protocol_code("409");
        }
        AbstractRestClient::map_http_error(resp.status, &text, retry_after)
    }

    fn wire_to_vfs_node(
        parent_hint: Option<&VfsPath>,
        wire: &DropboxMetadataWire,
    ) -> RusmitResult<VfsNode> {
        let path = if let Some(disp) = &wire.path_display {
            VfsPath::parse(disp)?
        } else if let Some(parent) = parent_hint {
            parent.join(&wire.name)?
        } else {
            VfsPath::root().join(&wire.name)?
        };
        let kind = if wire.tag == "folder" {
            NodeKind::Folder
        } else {
            NodeKind::File
        };
        let mut node = VfsNode::new(wire.name.clone(), path, kind, wire.size.unwrap_or(0));
        node.modified_at = parse_rfc3339(
            wire.server_modified
                .as_deref()
                .or(wire.client_modified.as_deref()),
        );
        Ok(node)
    }
}

#[async_trait]
impl RemoteConnection for DropboxConnection {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Dropbox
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
            return Err(RusmitError::cancelled("Dropbox connect cancelled"));
        }
        let client = resolve_rest_client(
            creds,
            &self.overrides,
            &self.rate_limit,
            &self.deadline,
            self.transcript.clone(),
            self.token_provider.clone(),
        )?;
        self.client = Some(client);
        let init_path = creds.initial_path.clone().unwrap_or_else(VfsPath::root);
        *self.cwd.write().await = init_path;

        let probe_spec = RestRequestSpec::new(
            Method::POST,
            format!("{DROPBOX_API_BASE}/2/files/list_folder"),
            RestEndpointKind::Api,
        )
        .json_body(&serde_json::json!({
            "path": "",
            "limit": 1,
            "recursive": false,
            "include_deleted": false
        }))?;
        let resp = self
            .require_client()?
            .send_bytes(probe_spec, cancel)
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(Self::map_dropbox_error(&resp));
        }
        let _: DropboxListFolderWire = resp.json()?;
        Ok(())
    }

    async fn disconnect(&mut self) -> RusmitResult<()> {
        self.client = None;
        Ok(())
    }

    async fn pwd(&self, cancel: &CancellationToken) -> RusmitResult<VfsPath> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("pwd cancelled"));
        }
        self.require_client()?;
        Ok(self.cwd.read().await.clone())
    }

    async fn change_dir(&mut self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<()> {
        let node = self.stat(path, cancel).await?;
        if !node.kind.is_folder_like() {
            return Err(RusmitError::invalid_path(format!(
                "'{path}' is not a folder"
            )));
        }
        *self.cwd.write().await = path.clone();
        Ok(())
    }

    async fn list_dir(
        &self,
        path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<VfsNode>> {
        let client = self.require_client()?;
        let dbx_path = Self::dbx_path(path);
        let first_spec = RestRequestSpec::new(
            Method::POST,
            format!("{DROPBOX_API_BASE}/2/files/list_folder"),
            RestEndpointKind::Api,
        )
        .json_body(&serde_json::json!({
            "path": dbx_path,
            "recursive": false,
            "include_deleted": false
        }))?;
        let resp = client.send_bytes(first_spec, cancel).await?;
        if !(200..300).contains(&resp.status) {
            return Err(Self::map_dropbox_error(&resp));
        }
        let mut page: DropboxListFolderWire = resp.json()?;
        let mut nodes = Vec::new();

        loop {
            for entry in &page.entries {
                if entry.tag == "deleted" {
                    continue;
                }
                nodes.push(Self::wire_to_vfs_node(Some(path), entry)?);
            }
            if !page.has_more {
                break;
            }
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled(
                    "Dropbox cursor pagination cancelled",
                ));
            }
            let cont_spec = RestRequestSpec::new(
                Method::POST,
                format!("{DROPBOX_API_BASE}/2/files/list_folder/continue"),
                RestEndpointKind::Api,
            )
            .json_body(&serde_json::json!({ "cursor": page.cursor }))?;
            let cont_resp = client.send_bytes(cont_spec, cancel).await?;
            if !(200..300).contains(&cont_resp.status) {
                return Err(Self::map_dropbox_error(&cont_resp));
            }
            page = cont_resp.json()?;
        }

        nodes.sort_by(VfsNode::compare_folders_first);
        Ok(nodes)
    }

    async fn stat(&self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<VfsNode> {
        if path.is_root() {
            self.require_client()?;
            return Ok(VfsNode::new("/", VfsPath::root(), NodeKind::Folder, 0));
        }
        let client = self.require_client()?;
        let spec = RestRequestSpec::new(
            Method::POST,
            format!("{DROPBOX_API_BASE}/2/files/get_metadata"),
            RestEndpointKind::Api,
        )
        .json_body(&serde_json::json!({
            "path": Self::dbx_path(path),
            "include_deleted": false
        }))?;
        let resp = client.send_bytes(spec, cancel).await?;
        if !(200..300).contains(&resp.status) {
            return Err(Self::map_dropbox_error(&resp));
        }
        let wire: DropboxMetadataWire = resp.json()?;
        Self::wire_to_vfs_node(path.parent().as_ref(), &wire)
    }

    async fn mkdir(
        &self,
        path: &VfsPath,
        _perms: Option<&FilePermissions>,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if path.is_root() {
            return Err(RusmitError::already_exists("root directory exists"));
        }
        let client = self.require_client()?;
        let spec = RestRequestSpec::new(
            Method::POST,
            format!("{DROPBOX_API_BASE}/2/files/create_folder_v2"),
            RestEndpointKind::Api,
        )
        .json_body(&serde_json::json!({
            "path": Self::dbx_path(path),
            "autorename": false
        }))?;
        let resp = client.send_bytes(spec, cancel).await?;
        if !(200..300).contains(&resp.status) {
            return Err(Self::map_dropbox_error(&resp));
        }
        Ok(())
    }

    async fn download(
        &self,
        req: &TransferRequest,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<u8>> {
        req.validate()?;
        let client = self.require_client()?;
        let arg = escape_ascii_json_header(
            &serde_json::json!({ "path": Self::dbx_path(&req.remote_path) }).to_string(),
        );
        let mut spec = RestRequestSpec::new(
            Method::POST,
            format!("{DROPBOX_CONTENT_BASE}/2/files/download"),
            RestEndpointKind::Upload,
        )
        .header("Dropbox-API-Arg", arg);
        if req.byte_offset > 0 {
            spec = spec.header("Range", format!("bytes={}-", req.byte_offset));
        }
        let resp = client.send_bytes(spec, cancel).await?;
        if !(200..300).contains(&resp.status) {
            return Err(Self::map_dropbox_error(&resp));
        }
        Ok(resp.body.to_vec())
    }

    async fn upload(
        &self,
        req: &TransferRequest,
        bytes: &[u8],
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        req.validate()?;
        if bytes.len() <= self.chunk_size {
            let client = self.require_client()?;
            let arg = escape_ascii_json_header(
                &serde_json::json!({
                    "path": Self::dbx_path(&req.remote_path),
                    "mode": "overwrite",
                    "autorename": false,
                    "mute": false
                })
                .to_string(),
            );
            let spec = RestRequestSpec::new(
                Method::POST,
                format!("{DROPBOX_CONTENT_BASE}/2/files/upload"),
                RestEndpointKind::Upload,
            )
            .header("Content-Type", "application/octet-stream")
            .header("Dropbox-API-Arg", arg)
            .bytes_body(Bytes::copy_from_slice(bytes));
            let resp = client.send_bytes(spec, cancel).await?;
            if !(200..300).contains(&resp.status) {
                return Err(Self::map_dropbox_error(&resp));
            }
            return Ok(bytes.len() as u64);
        }

        let mut cursor = std::io::Cursor::new(bytes);
        self.upload_stream(req, &mut cursor, None, cancel).await
    }

    async fn delete(&self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<()> {
        if path.is_root() {
            return Err(RusmitError::invalid_path("cannot delete root"));
        }
        let client = self.require_client()?;
        let spec = RestRequestSpec::new(
            Method::POST,
            format!("{DROPBOX_API_BASE}/2/files/delete_v2"),
            RestEndpointKind::Api,
        )
        .json_body(&serde_json::json!({ "path": Self::dbx_path(path) }))?;
        let resp = client.send_bytes(spec, cancel).await?;
        if !(200..300).contains(&resp.status) {
            return Err(Self::map_dropbox_error(&resp));
        }
        Ok(())
    }

    async fn rename(
        &self,
        from: &VfsPath,
        to: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let client = self.require_client()?;
        let spec = RestRequestSpec::new(
            Method::POST,
            format!("{DROPBOX_API_BASE}/2/files/move_v2"),
            RestEndpointKind::Api,
        )
        .json_body(&serde_json::json!({
            "from_path": Self::dbx_path(from),
            "to_path": Self::dbx_path(to),
            "autorename": false
        }))?;
        let resp = client.send_bytes(spec, cancel).await?;
        if !(200..300).contains(&resp.status) {
            return Err(Self::map_dropbox_error(&resp));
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
        let client = self.require_client()?;
        let dest = to_dir.join(new_name)?;
        let spec = RestRequestSpec::new(
            Method::POST,
            format!("{DROPBOX_API_BASE}/2/files/copy_v2"),
            RestEndpointKind::Api,
        )
        .json_body(&serde_json::json!({
            "from_path": Self::dbx_path(from),
            "to_path": Self::dbx_path(&dest),
            "autorename": false
        }))?;
        let resp = client.send_bytes(spec, cancel).await?;
        if !(200..300).contains(&resp.status) {
            return Err(Self::map_dropbox_error(&resp));
        }
        Ok(())
    }

    async fn change_attributes(
        &self,
        _path: &VfsPath,
        _perms: &FilePermissions,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("change_attributes cancelled"));
        }
        Err(RusmitError::unsupported(
            "Dropbox does not support POSIX file permissions",
        ))
    }

    async fn resolve_symlink(
        &self,
        _path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<VfsPath> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("resolve_symlink cancelled"));
        }
        Err(RusmitError::unsupported(
            "Dropbox does not support POSIX symlinks",
        ))
    }

    async fn create_symlink(
        &self,
        _link_path: &VfsPath,
        _target: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("create_symlink cancelled"));
        }
        Err(RusmitError::unsupported(
            "Dropbox does not support POSIX symlinks",
        ))
    }

    async fn public_url(&self, base_url: &str, path: &VfsPath) -> RusmitResult<String> {
        let cancel = CancellationToken::new();
        let client = self.require_client()?;
        let dbx_path = Self::dbx_path(path);
        let spec = RestRequestSpec::new(
            Method::POST,
            format!("{DROPBOX_API_BASE}/2/sharing/create_shared_link_with_settings"),
            RestEndpointKind::Api,
        )
        .json_body(&serde_json::json!({ "path": dbx_path }))?;
        let resp = client.send_bytes(spec, &cancel).await?;
        if (200..300).contains(&resp.status) {
            let link: DropboxSharedLinkWire = resp.json()?;
            return Ok(link.url);
        }
        if resp.status == 409 && resp.text_lossy().contains("shared_link_already_exists") {
            let list_spec = RestRequestSpec::new(
                Method::POST,
                format!("{DROPBOX_API_BASE}/2/sharing/list_shared_links"),
                RestEndpointKind::Api,
            )
            .json_body(&serde_json::json!({ "path": dbx_path, "direct_only": true }))?;
            let list_resp = client.send_bytes(list_spec, &cancel).await?;
            if (200..300).contains(&list_resp.status) {
                let links: DropboxListSharedLinksWire = list_resp.json()?;
                if let Some(first) = links.links.into_iter().next() {
                    return Ok(first.url);
                }
            }
            return escape_public_url_path(base_url, path);
        }
        Err(Self::map_dropbox_error(&resp))
    }

    async fn raw_command(
        &self,
        _command: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<String> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("raw_command cancelled"));
        }
        Err(RusmitError::unsupported(
            "Dropbox does not support raw commands",
        ))
    }

    async fn keep_alive(&self, cancel: &CancellationToken) -> RusmitResult<()> {
        let _ = self.pwd(cancel).await?;
        Ok(())
    }
}

#[async_trait]
impl StreamingRemoteConnection for DropboxConnection {
    async fn download_stream(
        &self,
        req: &TransferRequest,
        sink: &mut (dyn AsyncWrite + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        req.validate()?;
        let client = self.require_client()?;
        let arg = escape_ascii_json_header(
            &serde_json::json!({ "path": Self::dbx_path(&req.remote_path) }).to_string(),
        );
        let mut spec = RestRequestSpec::new(
            Method::POST,
            format!("{DROPBOX_CONTENT_BASE}/2/files/download"),
            RestEndpointKind::Upload,
        )
        .header("Dropbox-API-Arg", arg);
        if req.byte_offset > 0 {
            spec = spec.header("Range", format!("bytes={}-", req.byte_offset));
        }
        client
            .download_to_writer(
                spec,
                sink,
                progress,
                req.remote_path.as_str(),
                req.total_size,
                cancel,
            )
            .await
    }

    async fn upload_stream(
        &self,
        req: &TransferRequest,
        source: &mut (dyn AsyncRead + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        req.validate()?;
        let _ = self.require_client()?;
        let first = read_chunk_exact_or_eof(source, self.chunk_size, cancel).await?;
        let second = if first.len() < self.chunk_size {
            Vec::new()
        } else {
            read_chunk_exact_or_eof(source, self.chunk_size, cancel).await?
        };
        if first.len() < self.chunk_size || second.is_empty() {
            let uploaded = self.upload(req, &first, cancel).await?;
            emit_completed_upload_progress(progress, &req.remote_path, uploaded);
            return Ok(uploaded);
        }
        self.run_dropbox_upload_session((first, second), req, source, progress, cancel)
            .await
    }

    async fn stat_filesystem(
        &self,
        _path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<Option<FilesystemSpace>> {
        let client = self.require_client()?;
        let spec = RestRequestSpec::new(
            Method::POST,
            format!("{DROPBOX_API_BASE}/2/users/get_space_usage"),
            RestEndpointKind::Api,
        );
        let resp = client.send_bytes(spec, cancel).await?;
        if resp.status == 404 || (resp.status == 403 && resp.text_lossy().contains("missing_scope"))
        {
            return Ok(None);
        }
        if !(200..300).contains(&resp.status) {
            return Err(Self::map_dropbox_error(&resp));
        }
        let wire: DropboxSpaceUsageWire = resp.json()?;
        let total = wire.allocation.and_then(|a| a.allocated);
        let avail = match (total, wire.used) {
            (Some(t), Some(u)) => Some(t.saturating_sub(u)),
            _ => None,
        };
        Ok(Some(FilesystemSpace {
            total_bytes: total,
            available_bytes: avail,
            used_bytes: wire.used,
        }))
    }
}

// ============================================================================
// 3. Box (Box API 2.0)
// ============================================================================

const BOX_API_BASE: &str = "https://api.box.com/2.0";
const BOX_UPLOAD_BASE: &str = "https://upload.box.com/api/2.0";

#[derive(Debug, Clone)]
struct BoxCacheEntry {
    id: String,
    kind: NodeKind,
}

#[derive(Debug, Deserialize)]
struct BoxSharedLinkWire {
    url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BoxItemWire {
    id: String,
    #[serde(rename = "type")]
    item_type: String,
    name: String,
    size: Option<u64>,
    modified_at: Option<String>,
    shared_link: Option<BoxSharedLinkWire>,
}

#[derive(Debug, Deserialize)]
struct BoxItemsPageWire {
    total_count: Option<u64>,
    #[serde(default)]
    entries: Vec<BoxItemWire>,
}

#[derive(Debug, Deserialize)]
struct BoxUploadSessionWire {
    id: String,
    part_size: u64,
}

#[derive(Debug, Deserialize)]
struct BoxUploadPartRespWire {
    part: serde_json::Value,
}

pub struct BoxConnection {
    overrides: RestEndpointOverrides,
    rate_limit: RestRateLimitPolicy,
    deadline: DeadlinePolicy,
    transcript: Option<TranscriptSink>,
    token_provider: Option<Arc<dyn OAuthTokenProvider>>,
    chunk_threshold: usize,
    client: Option<AbstractRestClient>,
    cwd: RwLock<VfsPath>,
    path_cache: RwLock<HashMap<VfsPath, BoxCacheEntry>>,
}

impl fmt::Debug for BoxConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoxConnection")
            .field("overrides", &self.overrides)
            .field("chunk_threshold", &self.chunk_threshold)
            .field("connected", &self.client.is_some())
            .finish()
    }
}

impl Default for BoxConnection {
    fn default() -> Self {
        Self::new()
    }
}

impl BoxConnection {
    pub fn default_pkce_config() -> OAuth2PkceConfig {
        OAuth2PkceConfig {
            provider: "box".to_string(),
            auth_endpoint: "https://account.box.com/api/oauth2/authorize".to_string(),
            token_endpoint: "https://api.box.com/oauth2/token".to_string(),
            scopes: vec!["root_readwrite".to_string()],
            use_pkce: true,
        }
    }

    pub fn new() -> Self {
        Self {
            overrides: RestEndpointOverrides::default(),
            rate_limit: RestRateLimitPolicy::default(),
            deadline: DeadlinePolicy::default(),
            transcript: None,
            token_provider: None,
            chunk_threshold: 20 * 1024 * 1024,
            client: None,
            cwd: RwLock::new(VfsPath::root()),
            path_cache: RwLock::new(HashMap::new()),
        }
    }

    pub fn with_overrides(mut self, overrides: RestEndpointOverrides) -> Self {
        self.overrides = overrides;
        self
    }

    pub fn with_rate_limit_policy(mut self, policy: RestRateLimitPolicy) -> Self {
        self.rate_limit = policy;
        self
    }

    pub fn with_deadline_policy(mut self, deadline: DeadlinePolicy) -> Self {
        self.deadline = deadline;
        self
    }

    pub fn with_transcript(mut self, transcript: TranscriptSink) -> Self {
        self.transcript = Some(transcript);
        self
    }

    pub fn with_token_provider(mut self, provider: Arc<dyn OAuthTokenProvider>) -> Self {
        self.token_provider = Some(provider);
        self
    }

    pub fn with_chunk_threshold(mut self, threshold: usize) -> Self {
        self.chunk_threshold = threshold.max(1);
        self
    }

    fn require_client(&self) -> RusmitResult<&AbstractRestClient> {
        self.client
            .as_ref()
            .ok_or_else(|| RusmitError::network_io("Box connection is not connected"))
    }

    fn wire_to_vfs_node(parent: &VfsPath, wire: &BoxItemWire) -> RusmitResult<VfsNode> {
        let path = parent.join(&wire.name)?;
        let kind = if wire.item_type == "folder" {
            NodeKind::Folder
        } else {
            NodeKind::File
        };
        let mut node = VfsNode::new(wire.name.clone(), path, kind, wire.size.unwrap_or(0));
        node.modified_at = parse_rfc3339(wire.modified_at.as_deref());
        node.extended_attributes
            .insert("box_id".to_string(), wire.id.clone());
        Ok(node)
    }

    async fn list_folder_items_raw(
        &self,
        folder_id: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<BoxItemWire>> {
        let client = self.require_client()?;
        let mut items = Vec::new();
        let mut offset = 0u64;
        let limit = 100u64;

        loop {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("Box folder listing cancelled"));
            }
            let url = format!(
                "{BOX_API_BASE}/folders/{}/items?offset={offset}&limit={limit}&fields=id,type,name,size,modified_at",
                percent_encode_segment(folder_id)
            );
            let resp = client
                .send_bytes(
                    RestRequestSpec::new(Method::GET, url, RestEndpointKind::Api),
                    cancel,
                )
                .await?;
            if !(200..300).contains(&resp.status) {
                let retry = resp.header("retry-after").and_then(parse_retry_after_ms);
                return Err(AbstractRestClient::map_http_error(
                    resp.status,
                    &resp.text_lossy(),
                    retry,
                ));
            }
            let page: BoxItemsPageWire = resp.json()?;
            let page_len = page.entries.len() as u64;
            items.extend(page.entries);
            offset += page_len;
            if page_len == 0 || page.total_count.is_some_and(|total| offset >= total) {
                break;
            }
        }
        Ok(items)
    }

    async fn resolve_entry(
        &self,
        path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<BoxCacheEntry> {
        if path.is_root() {
            return Ok(BoxCacheEntry {
                id: "0".to_string(),
                kind: NodeKind::Folder,
            });
        }
        let hit = self.path_cache.read().await.get(path).cloned();
        if let Some(hit) = hit {
            return Ok(hit);
        }

        let mut cur_path = VfsPath::root();
        let mut current = BoxCacheEntry {
            id: "0".to_string(),
            kind: NodeKind::Folder,
        };

        for seg in path.segments() {
            let next_path = cur_path.join(seg)?;
            let hit = self.path_cache.read().await.get(&next_path).cloned();
            if let Some(hit) = hit {
                cur_path = next_path;
                current = hit;
                continue;
            }
            if current.kind != NodeKind::Folder {
                return Err(RusmitError::not_found(format!(
                    "Box parent '{}' is not a folder",
                    cur_path
                )));
            }
            let entries = self.list_folder_items_raw(&current.id, cancel).await?;
            let mut matched: Option<BoxCacheEntry> = None;
            {
                let mut cache = self.path_cache.write().await;
                for item in entries {
                    let child_p = cur_path.join(&item.name)?;
                    let kind = if item.item_type == "folder" {
                        NodeKind::Folder
                    } else {
                        NodeKind::File
                    };
                    let entry = BoxCacheEntry { id: item.id, kind };
                    if item.name == seg {
                        matched = Some(entry.clone());
                    }
                    cache.insert(child_p, entry);
                }
            }
            current = matched
                .ok_or_else(|| RusmitError::not_found(format!("Box path '{path}' not found")))?;
            cur_path = next_path;
        }
        Ok(current)
    }

    async fn invalidate_prefix(&self, path: &VfsPath) {
        let prefix = format!("{}/", path.as_str().trim_end_matches('/'));
        let mut cache = self.path_cache.write().await;
        cache.retain(|k, _| k != path && !k.as_str().starts_with(&prefix));
    }

    fn sha1_digest_header(bytes: &[u8]) -> String {
        let digest = Sha1::digest(bytes);
        format!("sha={}", B64_STANDARD.encode(digest))
    }

    async fn abort_upload_session(&self, session_id: &str) {
        if let Some(client) = &self.client {
            let cancel = CancellationToken::new();
            let url = format!("{BOX_UPLOAD_BASE}/files/upload_sessions/{session_id}");
            let _ = client
                .send_bytes(
                    RestRequestSpec::new(Method::DELETE, url, RestEndpointKind::Upload),
                    &cancel,
                )
                .await;
        }
    }
}

#[async_trait]
impl RemoteConnection for BoxConnection {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Box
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
            return Err(RusmitError::cancelled("Box connect cancelled"));
        }
        let client = resolve_rest_client(
            creds,
            &self.overrides,
            &self.rate_limit,
            &self.deadline,
            self.transcript.clone(),
            self.token_provider.clone(),
        )?;
        self.client = Some(client);
        let init_path = creds.initial_path.clone().unwrap_or_else(VfsPath::root);
        *self.cwd.write().await = init_path;
        self.path_cache.write().await.clear();

        let probe_url = format!("{BOX_API_BASE}/folders/0/items?limit=1");
        let resp = self
            .require_client()?
            .send_bytes(
                RestRequestSpec::new(Method::GET, probe_url, RestEndpointKind::Api),
                cancel,
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            let retry = resp.header("retry-after").and_then(parse_retry_after_ms);
            return Err(AbstractRestClient::map_http_error(
                resp.status,
                &resp.text_lossy(),
                retry,
            ));
        }
        let _: BoxItemsPageWire = resp.json()?;
        Ok(())
    }

    async fn disconnect(&mut self) -> RusmitResult<()> {
        self.client = None;
        self.path_cache.write().await.clear();
        Ok(())
    }

    async fn pwd(&self, cancel: &CancellationToken) -> RusmitResult<VfsPath> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("pwd cancelled"));
        }
        self.require_client()?;
        Ok(self.cwd.read().await.clone())
    }

    async fn change_dir(&mut self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<()> {
        let entry = self.resolve_entry(path, cancel).await?;
        if entry.kind != NodeKind::Folder {
            return Err(RusmitError::invalid_path(format!(
                "'{path}' is not a folder"
            )));
        }
        *self.cwd.write().await = path.clone();
        Ok(())
    }

    async fn list_dir(
        &self,
        path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<VfsNode>> {
        let entry = self.resolve_entry(path, cancel).await?;
        if entry.kind != NodeKind::Folder {
            return Err(RusmitError::invalid_path(format!(
                "'{path}' is not a folder"
            )));
        }
        let items = self.list_folder_items_raw(&entry.id, cancel).await?;
        let mut nodes = Vec::with_capacity(items.len());
        {
            let mut cache = self.path_cache.write().await;
            for item in &items {
                let node = Self::wire_to_vfs_node(path, item)?;
                cache.insert(
                    node.path.clone(),
                    BoxCacheEntry {
                        id: item.id.clone(),
                        kind: node.kind,
                    },
                );
                nodes.push(node);
            }
        }
        nodes.sort_by(VfsNode::compare_folders_first);
        Ok(nodes)
    }

    async fn stat(&self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<VfsNode> {
        if path.is_root() {
            self.require_client()?;
            return Ok(VfsNode::new("/", VfsPath::root(), NodeKind::Folder, 0));
        }
        let entry = self.resolve_entry(path, cancel).await?;
        let client = self.require_client()?;
        let url = if entry.kind == NodeKind::Folder {
            format!(
                "{BOX_API_BASE}/folders/{}?fields=id,type,name,size,modified_at",
                percent_encode_segment(&entry.id)
            )
        } else {
            format!(
                "{BOX_API_BASE}/files/{}?fields=id,type,name,size,modified_at",
                percent_encode_segment(&entry.id)
            )
        };
        let resp = client
            .send_bytes(
                RestRequestSpec::new(Method::GET, url, RestEndpointKind::Api),
                cancel,
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            let retry = resp.header("retry-after").and_then(parse_retry_after_ms);
            return Err(AbstractRestClient::map_http_error(
                resp.status,
                &resp.text_lossy(),
                retry,
            ));
        }
        let wire: BoxItemWire = resp.json()?;
        let parent = path.parent().unwrap_or_else(VfsPath::root);
        Self::wire_to_vfs_node(&parent, &wire)
    }

    async fn mkdir(
        &self,
        path: &VfsPath,
        _perms: Option<&FilePermissions>,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if path.is_root() {
            return Err(RusmitError::already_exists("root directory exists"));
        }
        let name = path
            .file_name()
            .ok_or_else(|| RusmitError::invalid_path("missing folder name"))?;
        let parent_path = path.parent().unwrap_or_else(VfsPath::root);
        let parent = self.resolve_entry(&parent_path, cancel).await?;
        let client = self.require_client()?;
        let spec = RestRequestSpec::new(
            Method::POST,
            format!("{BOX_API_BASE}/folders"),
            RestEndpointKind::Api,
        )
        .json_body(&serde_json::json!({
            "name": name,
            "parent": { "id": parent.id }
        }))?;
        let resp = client.send_bytes(spec, cancel).await?;
        if !(200..300).contains(&resp.status) {
            let retry = resp.header("retry-after").and_then(parse_retry_after_ms);
            return Err(AbstractRestClient::map_http_error(
                resp.status,
                &resp.text_lossy(),
                retry,
            ));
        }
        let created: BoxItemWire = resp.json()?;
        self.path_cache.write().await.insert(
            path.clone(),
            BoxCacheEntry {
                id: created.id,
                kind: NodeKind::Folder,
            },
        );
        Ok(())
    }

    async fn download(
        &self,
        req: &TransferRequest,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<u8>> {
        req.validate()?;
        let entry = self.resolve_entry(&req.remote_path, cancel).await?;
        let client = self.require_client()?;
        let url = format!(
            "{BOX_API_BASE}/files/{}/content",
            percent_encode_segment(&entry.id)
        );
        let mut spec = RestRequestSpec::new(Method::GET, url, RestEndpointKind::Api);
        if req.byte_offset > 0 {
            spec = spec.header("Range", format!("bytes={}-", req.byte_offset));
        }
        let resp = client.send_bytes(spec, cancel).await?;
        if !(200..300).contains(&resp.status) {
            let retry = resp.header("retry-after").and_then(parse_retry_after_ms);
            return Err(AbstractRestClient::map_http_error(
                resp.status,
                &resp.text_lossy(),
                retry,
            ));
        }
        Ok(resp.body.to_vec())
    }

    async fn upload(
        &self,
        req: &TransferRequest,
        bytes: &[u8],
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        req.validate()?;
        let name = req
            .remote_path
            .file_name()
            .ok_or_else(|| RusmitError::invalid_path("missing upload file name"))?;
        let parent_path = req.remote_path.parent().unwrap_or_else(VfsPath::root);
        let parent = self.resolve_entry(&parent_path, cancel).await?;
        let existing = self.resolve_entry(&req.remote_path, cancel).await.ok();

        if bytes.len() <= self.chunk_threshold {
            let client = self.require_client()?;
            let boundary = generate_boundary("rusmit_box");
            let attrs = serde_json::json!({
                "name": name,
                "parent": { "id": parent.id }
            });
            let attrs_str = serde_json::to_string(&attrs).map_err(|e| {
                RusmitError::configuration_invalid(format!("json serialize failed: {e}"))
            })?;
            let mut body = Vec::with_capacity(attrs_str.len() + bytes.len() + 256);
            body.extend_from_slice(
                format!(
                    "--{boundary}\r\nContent-Disposition: form-data; name=\"attributes\"\r\n\r\n{attrs_str}\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                )
                .as_bytes(),
            );
            body.extend_from_slice(bytes);
            body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

            let url = if let Some(ref ex) = existing {
                format!(
                    "{BOX_UPLOAD_BASE}/files/{}/content",
                    percent_encode_segment(&ex.id)
                )
            } else {
                format!("{BOX_UPLOAD_BASE}/files/content")
            };

            let spec = RestRequestSpec::new(Method::POST, url, RestEndpointKind::Upload)
                .header(
                    "Content-Type",
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .bytes_body(Bytes::from(body));
            let resp = client.send_bytes(spec, cancel).await?;
            if !(200..300).contains(&resp.status) {
                let retry = resp.header("retry-after").and_then(parse_retry_after_ms);
                return Err(AbstractRestClient::map_http_error(
                    resp.status,
                    &resp.text_lossy(),
                    retry,
                ));
            }
            if let Ok(page) = resp.json::<BoxItemsPageWire>() {
                if let Some(created) = page.entries.into_iter().next() {
                    self.path_cache.write().await.insert(
                        req.remote_path.clone(),
                        BoxCacheEntry {
                            id: created.id,
                            kind: NodeKind::File,
                        },
                    );
                }
            }
            return Ok(bytes.len() as u64);
        }

        let mut cursor = std::io::Cursor::new(bytes);
        let mut req_with_size = req.clone();
        req_with_size.total_size = Some(bytes.len() as u64);
        self.upload_stream(&req_with_size, &mut cursor, None, cancel)
            .await
    }

    async fn delete(&self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<()> {
        if path.is_root() {
            return Err(RusmitError::invalid_path("cannot delete root"));
        }
        let entry = self.resolve_entry(path, cancel).await?;
        let client = self.require_client()?;
        let url = if entry.kind == NodeKind::Folder {
            format!(
                "{BOX_API_BASE}/folders/{}?recursive=true",
                percent_encode_segment(&entry.id)
            )
        } else {
            format!("{BOX_API_BASE}/files/{}", percent_encode_segment(&entry.id))
        };
        let resp = client
            .send_bytes(
                RestRequestSpec::new(Method::DELETE, url, RestEndpointKind::Api),
                cancel,
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            let retry = resp.header("retry-after").and_then(parse_retry_after_ms);
            return Err(AbstractRestClient::map_http_error(
                resp.status,
                &resp.text_lossy(),
                retry,
            ));
        }
        self.invalidate_prefix(path).await;
        Ok(())
    }

    async fn rename(
        &self,
        from: &VfsPath,
        to: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let entry = self.resolve_entry(from, cancel).await?;
        let new_name = to
            .file_name()
            .ok_or_else(|| RusmitError::invalid_path("missing destination name"))?;
        let dest_parent_path = to.parent().unwrap_or_else(VfsPath::root);
        let dest_parent = self.resolve_entry(&dest_parent_path, cancel).await?;
        let client = self.require_client()?;
        let url = if entry.kind == NodeKind::Folder {
            format!(
                "{BOX_API_BASE}/folders/{}",
                percent_encode_segment(&entry.id)
            )
        } else {
            format!("{BOX_API_BASE}/files/{}", percent_encode_segment(&entry.id))
        };
        let spec = RestRequestSpec::new(Method::PUT, url, RestEndpointKind::Api).json_body(
            &serde_json::json!({
                "name": new_name,
                "parent": { "id": dest_parent.id }
            }),
        )?;
        let resp = client.send_bytes(spec, cancel).await?;
        if !(200..300).contains(&resp.status) {
            let retry = resp.header("retry-after").and_then(parse_retry_after_ms);
            return Err(AbstractRestClient::map_http_error(
                resp.status,
                &resp.text_lossy(),
                retry,
            ));
        }
        let updated: BoxItemWire = resp.json()?;
        self.invalidate_prefix(from).await;
        self.path_cache.write().await.insert(
            to.clone(),
            BoxCacheEntry {
                id: updated.id,
                kind: entry.kind,
            },
        );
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
        let entry = self.resolve_entry(from, cancel).await?;
        let dest_parent = self.resolve_entry(to_dir, cancel).await?;
        let client = self.require_client()?;
        let url = if entry.kind == NodeKind::Folder {
            format!(
                "{BOX_API_BASE}/folders/{}/copy",
                percent_encode_segment(&entry.id)
            )
        } else {
            format!(
                "{BOX_API_BASE}/files/{}/copy",
                percent_encode_segment(&entry.id)
            )
        };
        let spec = RestRequestSpec::new(Method::POST, url, RestEndpointKind::Api).json_body(
            &serde_json::json!({
                "name": new_name,
                "parent": { "id": dest_parent.id }
            }),
        )?;
        let resp = client.send_bytes(spec, cancel).await?;
        if !(200..300).contains(&resp.status) {
            let retry = resp.header("retry-after").and_then(parse_retry_after_ms);
            return Err(AbstractRestClient::map_http_error(
                resp.status,
                &resp.text_lossy(),
                retry,
            ));
        }
        let copied: BoxItemWire = resp.json()?;
        self.path_cache.write().await.insert(
            to_dir.join(new_name)?,
            BoxCacheEntry {
                id: copied.id,
                kind: entry.kind,
            },
        );
        Ok(())
    }

    async fn change_attributes(
        &self,
        _path: &VfsPath,
        _perms: &FilePermissions,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("change_attributes cancelled"));
        }
        Err(RusmitError::unsupported(
            "Box does not support POSIX file permissions",
        ))
    }

    async fn resolve_symlink(
        &self,
        _path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<VfsPath> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("resolve_symlink cancelled"));
        }
        Err(RusmitError::unsupported(
            "Box does not support POSIX symlinks",
        ))
    }

    async fn create_symlink(
        &self,
        _link_path: &VfsPath,
        _target: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("create_symlink cancelled"));
        }
        Err(RusmitError::unsupported(
            "Box does not support POSIX symlinks",
        ))
    }

    async fn public_url(&self, base_url: &str, path: &VfsPath) -> RusmitResult<String> {
        let cancel = CancellationToken::new();
        let entry = self.resolve_entry(path, &cancel).await?;
        let client = self.require_client()?;
        let url = if entry.kind == NodeKind::Folder {
            format!(
                "{BOX_API_BASE}/folders/{}",
                percent_encode_segment(&entry.id)
            )
        } else {
            format!("{BOX_API_BASE}/files/{}", percent_encode_segment(&entry.id))
        };
        let spec = RestRequestSpec::new(Method::PUT, url, RestEndpointKind::Api).json_body(
            &serde_json::json!({
                "shared_link": { "access": "open" }
            }),
        )?;
        let resp = client.send_bytes(spec, &cancel).await?;
        if !(200..300).contains(&resp.status) {
            let retry = resp.header("retry-after").and_then(parse_retry_after_ms);
            return Err(AbstractRestClient::map_http_error(
                resp.status,
                &resp.text_lossy(),
                retry,
            ));
        }
        let item: BoxItemWire = resp.json()?;
        if let Some(link) = item
            .shared_link
            .and_then(|s| s.url)
            .filter(|u| !u.is_empty())
        {
            return Ok(link);
        }
        escape_public_url_path(base_url, path)
    }

    async fn raw_command(
        &self,
        _command: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<String> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("raw_command cancelled"));
        }
        Err(RusmitError::unsupported(
            "Box does not support raw commands",
        ))
    }

    async fn keep_alive(&self, cancel: &CancellationToken) -> RusmitResult<()> {
        let _ = self.pwd(cancel).await?;
        Ok(())
    }
}

#[async_trait]
impl StreamingRemoteConnection for BoxConnection {
    async fn download_stream(
        &self,
        req: &TransferRequest,
        sink: &mut (dyn AsyncWrite + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        req.validate()?;
        let entry = self.resolve_entry(&req.remote_path, cancel).await?;
        let client = self.require_client()?;
        let url = format!(
            "{BOX_API_BASE}/files/{}/content",
            percent_encode_segment(&entry.id)
        );
        let mut spec = RestRequestSpec::new(Method::GET, url, RestEndpointKind::Api);
        if req.byte_offset > 0 {
            spec = spec.header("Range", format!("bytes={}-", req.byte_offset));
        }
        client
            .download_to_writer(
                spec,
                sink,
                progress,
                req.remote_path.as_str(),
                req.total_size,
                cancel,
            )
            .await
    }

    async fn upload_stream(
        &self,
        req: &TransferRequest,
        source: &mut (dyn AsyncRead + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        req.validate()?;
        let Some(total_size) = req
            .total_size
            .filter(|&sz| sz > self.chunk_threshold as u64)
        else {
            let data = read_all_async(source, cancel).await?;
            let uploaded = self.upload(req, &data, cancel).await?;
            emit_completed_upload_progress(progress, &req.remote_path, uploaded);
            return Ok(uploaded);
        };

        let name = req
            .remote_path
            .file_name()
            .ok_or_else(|| RusmitError::invalid_path("missing upload file name"))?;
        let parent_path = req.remote_path.parent().unwrap_or_else(VfsPath::root);
        let parent = self.resolve_entry(&parent_path, cancel).await?;
        let existing = self.resolve_entry(&req.remote_path, cancel).await.ok();
        let client = self.require_client()?;

        let start_url = existing.as_ref().map_or_else(
            || format!("{BOX_UPLOAD_BASE}/files/upload_sessions"),
            |ex| {
                format!(
                    "{BOX_UPLOAD_BASE}/files/{}/upload_sessions",
                    percent_encode_segment(&ex.id)
                )
            },
        );
        let start_spec = RestRequestSpec::new(Method::POST, start_url, RestEndpointKind::Upload)
            .json_body(&serde_json::json!({
                "folder_id": parent.id,
                "file_size": total_size,
                "file_name": name
            }))?;
        let start_resp = client.send_bytes(start_spec, cancel).await?;
        if !(200..300).contains(&start_resp.status) {
            let retry = start_resp
                .header("retry-after")
                .and_then(parse_retry_after_ms);
            return Err(AbstractRestClient::map_http_error(
                start_resp.status,
                &start_resp.text_lossy(),
                retry,
            ));
        }
        let session: BoxUploadSessionWire = start_resp.json()?;
        let (parts, full_digest, offset) = self
            .upload_box_session_parts(&session, total_size, req, source, progress, cancel)
            .await?;
        self.commit_box_upload_session(&session.id, parts, full_digest, req, cancel)
            .await?;
        emit_completed_upload_progress(progress, &req.remote_path, offset);
        Ok(offset)
    }
}

impl BoxConnection {
    async fn upload_box_session_parts(
        &self,
        session: &BoxUploadSessionWire,
        total_size: u64,
        req: &TransferRequest,
        source: &mut (dyn AsyncRead + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<(Vec<serde_json::Value>, String, u64)> {
        let client = self.require_client()?;
        let part_size = session.part_size.max(1) as usize;
        let mut full_hasher = Sha1::new();
        let mut parts: Vec<serde_json::Value> = Vec::new();
        let mut offset = 0u64;

        while offset < total_size {
            let chunk = match read_chunk_exact_or_eof(source, part_size, cancel).await {
                Ok(c) => c,
                Err(e) => {
                    self.abort_upload_session(&session.id).await;
                    return Err(e);
                }
            };
            if chunk.is_empty() {
                break;
            }
            full_hasher.update(&chunk);
            let start = offset;
            let end = offset + chunk.len() as u64 - 1;
            let part_url = format!("{BOX_UPLOAD_BASE}/files/upload_sessions/{}", session.id);
            let part_spec = RestRequestSpec::new(Method::PUT, part_url, RestEndpointKind::Upload)
                .header("Content-Type", "application/octet-stream")
                .header("Digest", Self::sha1_digest_header(&chunk))
                .header("Content-Range", format!("bytes {start}-{end}/{total_size}"))
                .bytes_body(Bytes::from(chunk));

            let part_resp = match client.send_bytes(part_spec, cancel).await {
                Ok(r) => r,
                Err(e) => {
                    self.abort_upload_session(&session.id).await;
                    return Err(e);
                }
            };
            if !(200..300).contains(&part_resp.status) {
                self.abort_upload_session(&session.id).await;
                let retry = part_resp
                    .header("retry-after")
                    .and_then(parse_retry_after_ms);
                return Err(AbstractRestClient::map_http_error(
                    part_resp.status,
                    &part_resp.text_lossy(),
                    retry,
                ));
            }
            let part_wire: BoxUploadPartRespWire = match part_resp.json() {
                Ok(p) => p,
                Err(e) => {
                    self.abort_upload_session(&session.id).await;
                    return Err(e);
                }
            };
            parts.push(part_wire.part);
            offset = end + 1;
            if let Some(cb) = progress {
                cb(rusmit_core::ProgressSnapshot {
                    bytes_transferred: offset,
                    total_bytes: Some(total_size),
                    items_completed: 0,
                    total_items: Some(1),
                    bytes_per_second: 0,
                    current_item: Some(req.remote_path.as_str().to_string()),
                });
            }
        }
        let full_digest = format!("sha={}", B64_STANDARD.encode(full_hasher.finalize()));
        Ok((parts, full_digest, offset))
    }

    async fn commit_box_upload_session(
        &self,
        session_id: &str,
        parts: Vec<serde_json::Value>,
        full_digest: String,
        req: &TransferRequest,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let client = self.require_client()?;
        let commit_url = format!("{BOX_UPLOAD_BASE}/files/upload_sessions/{session_id}/commit");
        let commit_spec = RestRequestSpec::new(Method::POST, commit_url, RestEndpointKind::Upload)
            .header("Digest", full_digest)
            .json_body(&serde_json::json!({ "parts": parts }))?;
        let commit_resp = match client.send_bytes(commit_spec, cancel).await {
            Ok(r) => r,
            Err(e) => {
                self.abort_upload_session(session_id).await;
                return Err(e);
            }
        };
        if !(200..300).contains(&commit_resp.status) {
            self.abort_upload_session(session_id).await;
            let retry = commit_resp
                .header("retry-after")
                .and_then(parse_retry_after_ms);
            return Err(AbstractRestClient::map_http_error(
                commit_resp.status,
                &commit_resp.text_lossy(),
                retry,
            ));
        }
        if let Ok(page) = commit_resp.json::<BoxItemsPageWire>() {
            if let Some(created) = page.entries.into_iter().next() {
                self.path_cache.write().await.insert(
                    req.remote_path.clone(),
                    BoxCacheEntry {
                        id: created.id,
                        kind: NodeKind::File,
                    },
                );
            }
        }
        Ok(())
    }
}

// ============================================================================
// 4. OneDrive Personal & OneDrive for Business (Microsoft Graph v1.0)
// ============================================================================

const GRAPH_API_BASE: &str = "https://graph.microsoft.com/v1.0";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphDriveItemWire {
    id: Option<String>,
    name: Option<String>,
    size: Option<u64>,
    last_modified_date_time: Option<String>,
    folder: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct GraphListChildrenWire {
    #[serde(default)]
    value: Vec<GraphDriveItemWire>,
    #[serde(rename = "@odata.nextLink")]
    next_link: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphUploadSessionWire {
    upload_url: String,
}

#[derive(Debug, Deserialize)]
struct GraphCopyMonitorWire {
    status: String,
    error: Option<GraphCopyErrorWire>,
}

#[derive(Debug, Deserialize)]
struct GraphCopyErrorWire {
    message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GraphCreateLinkWire {
    link: Option<GraphLinkDetailWire>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphLinkDetailWire {
    web_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GraphDriveInfoWire {
    quota: Option<GraphQuotaWire>,
}

#[derive(Debug, Deserialize)]
struct GraphQuotaWire {
    total: Option<u64>,
    remaining: Option<u64>,
    used: Option<u64>,
}

pub struct OneDriveConnection {
    protocol: ProtocolKind,
    site_id: Option<String>,
    drive_id: Option<String>,
    overrides: RestEndpointOverrides,
    rate_limit: RestRateLimitPolicy,
    deadline: DeadlinePolicy,
    transcript: Option<TranscriptSink>,
    token_provider: Option<Arc<dyn OAuthTokenProvider>>,
    chunk_threshold: usize,
    chunk_size: usize,
    poll_interval: Duration,
    max_poll_attempts: u32,
    client: Option<AbstractRestClient>,
    cwd: RwLock<VfsPath>,
}

impl fmt::Debug for OneDriveConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OneDriveConnection")
            .field("protocol", &self.protocol)
            .field("site_id", &self.site_id)
            .field("drive_id", &self.drive_id)
            .field("overrides", &self.overrides)
            .field("connected", &self.client.is_some())
            .finish()
    }
}

impl Default for OneDriveConnection {
    fn default() -> Self {
        Self::new(ProtocolKind::OneDrive)
    }
}

impl OneDriveConnection {
    pub fn personal_pkce_config() -> OAuth2PkceConfig {
        OAuth2PkceConfig {
            provider: "onedrive".to_string(),
            auth_endpoint: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
                .to_string(),
            token_endpoint: "https://login.microsoftonline.com/common/oauth2/v2.0/token"
                .to_string(),
            scopes: vec![
                "Files.ReadWrite.All".to_string(),
                "offline_access".to_string(),
            ],
            use_pkce: true,
        }
    }

    pub fn business_pkce_config() -> OAuth2PkceConfig {
        OAuth2PkceConfig {
            provider: "onedrive_for_business".to_string(),
            auth_endpoint: "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize"
                .to_string(),
            token_endpoint: "https://login.microsoftonline.com/organizations/oauth2/v2.0/token"
                .to_string(),
            scopes: vec![
                "AllSites.Write".to_string(),
                "Files.ReadWrite.All".to_string(),
                "offline_access".to_string(),
            ],
            use_pkce: true,
        }
    }

    pub fn new(protocol: ProtocolKind) -> Self {
        Self {
            protocol,
            site_id: None,
            drive_id: None,
            overrides: RestEndpointOverrides::default(),
            rate_limit: RestRateLimitPolicy::default(),
            deadline: DeadlinePolicy::default(),
            transcript: None,
            token_provider: None,
            chunk_threshold: 4 * 1024 * 1024,
            chunk_size: 4 * 1024 * 1024,
            poll_interval: Duration::from_millis(100),
            max_poll_attempts: 300,
            client: None,
            cwd: RwLock::new(VfsPath::root()),
        }
    }

    pub fn personal() -> Self {
        Self::new(ProtocolKind::OneDrive)
    }

    pub fn business(site_id: impl Into<String>) -> Self {
        Self::new(ProtocolKind::OneDriveForBusiness).with_site_id(site_id)
    }

    pub fn with_site_id(mut self, site_id: impl Into<String>) -> Self {
        self.site_id = Some(site_id.into());
        self
    }

    pub fn with_drive_id(mut self, drive_id: impl Into<String>) -> Self {
        self.drive_id = Some(drive_id.into());
        self
    }

    pub fn with_overrides(mut self, overrides: RestEndpointOverrides) -> Self {
        self.overrides = overrides;
        self
    }

    pub fn with_rate_limit_policy(mut self, policy: RestRateLimitPolicy) -> Self {
        self.rate_limit = policy;
        self
    }

    pub fn with_deadline_policy(mut self, deadline: DeadlinePolicy) -> Self {
        self.deadline = deadline;
        self
    }

    pub fn with_transcript(mut self, transcript: TranscriptSink) -> Self {
        self.transcript = Some(transcript);
        self
    }

    pub fn with_token_provider(mut self, provider: Arc<dyn OAuthTokenProvider>) -> Self {
        self.token_provider = Some(provider);
        self
    }

    pub fn with_chunk_threshold(mut self, threshold: usize) -> Self {
        self.chunk_threshold = threshold.max(1);
        self
    }

    pub fn with_chunk_size(mut self, chunk_size: usize) -> Self {
        self.chunk_size = chunk_size.max(1);
        self
    }

    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval;
        self
    }

    pub fn drive_prefix(&self) -> String {
        if let Some(did) = &self.drive_id {
            format!("/drives/{}", percent_encode_segment(did))
        } else if let Some(sid) = &self.site_id {
            format!("/sites/{}/drive", percent_encode_segment(sid))
        } else if self.protocol == ProtocolKind::OneDriveForBusiness {
            "/sites/root/drive".to_string()
        } else {
            "/me/drive".to_string()
        }
    }

    fn require_client(&self) -> RusmitResult<&AbstractRestClient> {
        self.client
            .as_ref()
            .ok_or_else(|| RusmitError::network_io("OneDrive connection is not connected"))
    }

    fn item_url(&self, path: &VfsPath) -> String {
        let prefix = self.drive_prefix();
        if path.is_root() {
            format!("{GRAPH_API_BASE}{prefix}/root")
        } else {
            format!(
                "{GRAPH_API_BASE}{prefix}/root:/{}",
                percent_encode_path(path)
            )
        }
    }

    fn item_action_url(&self, path: &VfsPath, action: &str) -> String {
        let prefix = self.drive_prefix();
        if path.is_root() {
            format!("{GRAPH_API_BASE}{prefix}/root/{action}")
        } else {
            format!(
                "{GRAPH_API_BASE}{prefix}/root:/{}:/{action}",
                percent_encode_path(path)
            )
        }
    }

    fn parent_reference_path(&self, dir: &VfsPath) -> String {
        let prefix = self.drive_prefix();
        if dir.is_root() {
            format!("{prefix}/root:")
        } else {
            format!("{prefix}/root:{}", dir.as_str())
        }
    }

    fn wire_to_vfs_node(parent: &VfsPath, wire: &GraphDriveItemWire) -> RusmitResult<VfsNode> {
        let name = wire
            .name
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| RusmitError::malformed_response("OneDrive item missing name"))?;
        let path = if parent.is_root() && name == "/" {
            VfsPath::root()
        } else {
            parent.join(name)?
        };
        let kind = if wire.folder.is_some() {
            NodeKind::Folder
        } else {
            NodeKind::File
        };
        let mut node = VfsNode::new(name.to_string(), path, kind, wire.size.unwrap_or(0));
        node.modified_at = parse_rfc3339(wire.last_modified_date_time.as_deref());
        if let Some(id) = &wire.id {
            node.extended_attributes
                .insert("onedrive_id".to_string(), id.clone());
        }
        Ok(node)
    }

    async fn wait_until_finished_with_location(
        &self,
        location: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let client = self.require_client()?;
        for _ in 0..self.max_poll_attempts {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled(
                    "OneDrive async monitor polling cancelled",
                ));
            }
            let spec =
                RestRequestSpec::new(Method::GET, location, RestEndpointKind::Api).skip_auth(true);
            let resp = client.send_bytes(spec, cancel).await?;
            if !(200..300).contains(&resp.status) {
                let retry = resp.header("retry-after").and_then(parse_retry_after_ms);
                return Err(AbstractRestClient::map_http_error(
                    resp.status,
                    &resp.text_lossy(),
                    retry,
                ));
            }
            let monitor: GraphCopyMonitorWire = resp.json()?;
            match monitor.status.as_str() {
                "completed" => return Ok(()),
                "failed" => {
                    let msg = monitor
                        .error
                        .and_then(|e| e.message)
                        .unwrap_or_else(|| "OneDrive async operation failed".to_string());
                    return Err(RusmitError::network_io(msg));
                }
                _ => {
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => {
                            return Err(RusmitError::cancelled("OneDrive async monitor polling cancelled"));
                        }
                        _ = tokio::time::sleep(self.poll_interval) => {}
                    }
                }
            }
        }
        Err(RusmitError::timeout(
            "OneDrive async copy operation timed out waiting for completion",
        ))
    }

    async fn abort_upload_session(&self, upload_url: &str) {
        if let Some(client) = &self.client {
            let cancel = CancellationToken::new();
            let _ = client
                .send_bytes(
                    RestRequestSpec::new(Method::DELETE, upload_url, RestEndpointKind::Upload)
                        .skip_auth(true),
                    &cancel,
                )
                .await;
        }
    }
}

#[async_trait]
impl RemoteConnection for OneDriveConnection {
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
            return Err(RusmitError::cancelled("OneDrive connect cancelled"));
        }
        self.protocol = creds.protocol;
        let client = resolve_rest_client(
            creds,
            &self.overrides,
            &self.rate_limit,
            &self.deadline,
            self.transcript.clone(),
            self.token_provider.clone(),
        )?;
        self.client = Some(client);
        let init_path = creds.initial_path.clone().unwrap_or_else(VfsPath::root);
        *self.cwd.write().await = init_path;

        let probe_url = format!(
            "{GRAPH_API_BASE}{}/root/children?$top=1",
            self.drive_prefix()
        );
        let resp = self
            .require_client()?
            .send_bytes(
                RestRequestSpec::new(Method::GET, probe_url, RestEndpointKind::Api),
                cancel,
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            let retry = resp.header("retry-after").and_then(parse_retry_after_ms);
            return Err(AbstractRestClient::map_http_error(
                resp.status,
                &resp.text_lossy(),
                retry,
            ));
        }
        let _: GraphListChildrenWire = resp.json()?;
        Ok(())
    }

    async fn disconnect(&mut self) -> RusmitResult<()> {
        self.client = None;
        Ok(())
    }

    async fn pwd(&self, cancel: &CancellationToken) -> RusmitResult<VfsPath> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("pwd cancelled"));
        }
        self.require_client()?;
        Ok(self.cwd.read().await.clone())
    }

    async fn change_dir(&mut self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<()> {
        let node = self.stat(path, cancel).await?;
        if !node.kind.is_folder_like() {
            return Err(RusmitError::invalid_path(format!(
                "'{path}' is not a folder"
            )));
        }
        *self.cwd.write().await = path.clone();
        Ok(())
    }

    async fn list_dir(
        &self,
        path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<VfsNode>> {
        let client = self.require_client()?;
        let mut next_url = Some(self.item_action_url(path, "children"));
        let mut nodes = Vec::new();

        while let Some(url) = next_url {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("OneDrive list_dir cancelled"));
            }
            let resp = client
                .send_bytes(
                    RestRequestSpec::new(Method::GET, url, RestEndpointKind::Api),
                    cancel,
                )
                .await?;
            if !(200..300).contains(&resp.status) {
                let retry = resp.header("retry-after").and_then(parse_retry_after_ms);
                return Err(AbstractRestClient::map_http_error(
                    resp.status,
                    &resp.text_lossy(),
                    retry,
                ));
            }
            let page: GraphListChildrenWire = resp.json()?;
            for item in &page.value {
                nodes.push(Self::wire_to_vfs_node(path, item)?);
            }
            next_url = page.next_link.filter(|u| !u.is_empty());
        }

        nodes.sort_by(VfsNode::compare_folders_first);
        Ok(nodes)
    }

    async fn stat(&self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<VfsNode> {
        if path.is_root() {
            self.require_client()?;
            return Ok(VfsNode::new("/", VfsPath::root(), NodeKind::Folder, 0));
        }
        let client = self.require_client()?;
        let resp = client
            .send_bytes(
                RestRequestSpec::new(Method::GET, self.item_url(path), RestEndpointKind::Api),
                cancel,
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            let retry = resp.header("retry-after").and_then(parse_retry_after_ms);
            return Err(AbstractRestClient::map_http_error(
                resp.status,
                &resp.text_lossy(),
                retry,
            ));
        }
        let wire: GraphDriveItemWire = resp.json()?;
        let parent = path.parent().unwrap_or_else(VfsPath::root);
        Self::wire_to_vfs_node(&parent, &wire)
    }

    async fn mkdir(
        &self,
        path: &VfsPath,
        _perms: Option<&FilePermissions>,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if path.is_root() {
            return Err(RusmitError::already_exists("root directory exists"));
        }
        let name = path
            .file_name()
            .ok_or_else(|| RusmitError::invalid_path("missing folder name"))?;
        let parent_path = path.parent().unwrap_or_else(VfsPath::root);
        let client = self.require_client()?;
        let spec = RestRequestSpec::new(
            Method::POST,
            self.item_action_url(&parent_path, "children"),
            RestEndpointKind::Api,
        )
        .json_body(&serde_json::json!({
            "name": name,
            "folder": {},
            "@microsoft.graph.conflictBehavior": "fail"
        }))?;
        let resp = client.send_bytes(spec, cancel).await?;
        if !(200..300).contains(&resp.status) {
            let retry = resp.header("retry-after").and_then(parse_retry_after_ms);
            return Err(AbstractRestClient::map_http_error(
                resp.status,
                &resp.text_lossy(),
                retry,
            ));
        }
        Ok(())
    }

    async fn download(
        &self,
        req: &TransferRequest,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<u8>> {
        req.validate()?;
        let client = self.require_client()?;
        let mut spec = RestRequestSpec::new(
            Method::GET,
            self.item_action_url(&req.remote_path, "content"),
            RestEndpointKind::Api,
        );
        if req.byte_offset > 0 {
            spec = spec.header("Range", format!("bytes={}-", req.byte_offset));
        }
        let resp = client.send_bytes(spec, cancel).await?;
        if !(200..300).contains(&resp.status) {
            let retry = resp.header("retry-after").and_then(parse_retry_after_ms);
            return Err(AbstractRestClient::map_http_error(
                resp.status,
                &resp.text_lossy(),
                retry,
            ));
        }
        Ok(resp.body.to_vec())
    }

    async fn upload(
        &self,
        req: &TransferRequest,
        bytes: &[u8],
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        req.validate()?;
        if bytes.len() <= self.chunk_threshold {
            let client = self.require_client()?;
            let spec = RestRequestSpec::new(
                Method::PUT,
                self.item_action_url(&req.remote_path, "content"),
                RestEndpointKind::Upload,
            )
            .header("Content-Type", "application/octet-stream")
            .bytes_body(Bytes::copy_from_slice(bytes));
            let resp = client.send_bytes(spec, cancel).await?;
            if !(200..300).contains(&resp.status) {
                let retry = resp.header("retry-after").and_then(parse_retry_after_ms);
                return Err(AbstractRestClient::map_http_error(
                    resp.status,
                    &resp.text_lossy(),
                    retry,
                ));
            }
            return Ok(bytes.len() as u64);
        }

        let mut cursor = std::io::Cursor::new(bytes);
        let mut req_with_size = req.clone();
        req_with_size.total_size = Some(bytes.len() as u64);
        self.upload_stream(&req_with_size, &mut cursor, None, cancel)
            .await
    }

    async fn delete(&self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<()> {
        if path.is_root() {
            return Err(RusmitError::invalid_path("cannot delete root"));
        }
        let client = self.require_client()?;
        let resp = client
            .send_bytes(
                RestRequestSpec::new(Method::DELETE, self.item_url(path), RestEndpointKind::Api),
                cancel,
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            let retry = resp.header("retry-after").and_then(parse_retry_after_ms);
            return Err(AbstractRestClient::map_http_error(
                resp.status,
                &resp.text_lossy(),
                retry,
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
        let new_name = to
            .file_name()
            .ok_or_else(|| RusmitError::invalid_path("missing destination name"))?;
        let dest_dir = to.parent().unwrap_or_else(VfsPath::root);
        let client = self.require_client()?;
        let spec = RestRequestSpec::new(Method::PATCH, self.item_url(from), RestEndpointKind::Api)
            .json_body(&serde_json::json!({
                "name": new_name,
                "parentReference": {
                    "path": self.parent_reference_path(&dest_dir)
                }
            }))?;
        let resp = client.send_bytes(spec, cancel).await?;
        if !(200..300).contains(&resp.status) {
            let retry = resp.header("retry-after").and_then(parse_retry_after_ms);
            return Err(AbstractRestClient::map_http_error(
                resp.status,
                &resp.text_lossy(),
                retry,
            ));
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
        let client = self.require_client()?;
        let spec = RestRequestSpec::new(
            Method::POST,
            self.item_action_url(from, "copy"),
            RestEndpointKind::Api,
        )
        .json_body(&serde_json::json!({
            "name": new_name,
            "parentReference": {
                "path": self.parent_reference_path(to_dir)
            }
        }))?;
        let resp = client.send_bytes(spec, cancel).await?;
        if resp.status == 202 {
            let loc = resp.header("location").ok_or_else(|| {
                RusmitError::malformed_response(
                    "OneDrive 202 Accepted copy missing Location monitor header",
                )
            })?;
            return self.wait_until_finished_with_location(loc, cancel).await;
        }
        if !(200..300).contains(&resp.status) {
            let retry = resp.header("retry-after").and_then(parse_retry_after_ms);
            return Err(AbstractRestClient::map_http_error(
                resp.status,
                &resp.text_lossy(),
                retry,
            ));
        }
        Ok(())
    }

    async fn change_attributes(
        &self,
        _path: &VfsPath,
        _perms: &FilePermissions,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("change_attributes cancelled"));
        }
        Err(RusmitError::unsupported(
            "OneDrive does not support POSIX file permissions",
        ))
    }

    async fn resolve_symlink(
        &self,
        _path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<VfsPath> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("resolve_symlink cancelled"));
        }
        Err(RusmitError::unsupported(
            "OneDrive does not support POSIX symlinks",
        ))
    }

    async fn create_symlink(
        &self,
        _link_path: &VfsPath,
        _target: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("create_symlink cancelled"));
        }
        Err(RusmitError::unsupported(
            "OneDrive does not support POSIX symlinks",
        ))
    }

    async fn public_url(&self, base_url: &str, path: &VfsPath) -> RusmitResult<String> {
        let cancel = CancellationToken::new();
        let client = self.require_client()?;
        let spec = RestRequestSpec::new(
            Method::POST,
            self.item_action_url(path, "createLink"),
            RestEndpointKind::Api,
        )
        .json_body(&serde_json::json!({
            "type": "view",
            "scope": "anonymous"
        }))?;
        let resp = client.send_bytes(spec, &cancel).await?;
        if !(200..300).contains(&resp.status) {
            let retry = resp.header("retry-after").and_then(parse_retry_after_ms);
            return Err(AbstractRestClient::map_http_error(
                resp.status,
                &resp.text_lossy(),
                retry,
            ));
        }
        let wire: GraphCreateLinkWire = resp.json()?;
        if let Some(url) = wire.link.and_then(|l| l.web_url).filter(|u| !u.is_empty()) {
            return Ok(url);
        }
        escape_public_url_path(base_url, path)
    }

    async fn raw_command(
        &self,
        _command: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<String> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("raw_command cancelled"));
        }
        Err(RusmitError::unsupported(
            "OneDrive does not support raw commands",
        ))
    }

    async fn keep_alive(&self, cancel: &CancellationToken) -> RusmitResult<()> {
        let _ = self.pwd(cancel).await?;
        Ok(())
    }
}

#[async_trait]
impl StreamingRemoteConnection for OneDriveConnection {
    async fn download_stream(
        &self,
        req: &TransferRequest,
        sink: &mut (dyn AsyncWrite + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        req.validate()?;
        let client = self.require_client()?;
        let mut spec = RestRequestSpec::new(
            Method::GET,
            self.item_action_url(&req.remote_path, "content"),
            RestEndpointKind::Api,
        );
        if req.byte_offset > 0 {
            spec = spec.header("Range", format!("bytes={}-", req.byte_offset));
        }
        client
            .download_to_writer(
                spec,
                sink,
                progress,
                req.remote_path.as_str(),
                req.total_size,
                cancel,
            )
            .await
    }

    async fn upload_stream(
        &self,
        req: &TransferRequest,
        source: &mut (dyn AsyncRead + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        req.validate()?;
        let Some(total_size) = req
            .total_size
            .filter(|&sz| sz > self.chunk_threshold as u64)
        else {
            let data = read_all_async(source, cancel).await?;
            let uploaded = self.upload(req, &data, cancel).await?;
            emit_completed_upload_progress(progress, &req.remote_path, uploaded);
            return Ok(uploaded);
        };

        let name = req
            .remote_path
            .file_name()
            .ok_or_else(|| RusmitError::invalid_path("missing upload file name"))?;
        let client = self.require_client()?;
        let session_spec = RestRequestSpec::new(
            Method::POST,
            self.item_action_url(&req.remote_path, "createUploadSession"),
            RestEndpointKind::Api,
        )
        .json_body(&serde_json::json!({
            "item": {
                "@microsoft.graph.conflictBehavior": "replace",
                "name": name
            }
        }))?;
        let session_resp = client.send_bytes(session_spec, cancel).await?;
        if !(200..300).contains(&session_resp.status) {
            let retry = session_resp
                .header("retry-after")
                .and_then(parse_retry_after_ms);
            return Err(AbstractRestClient::map_http_error(
                session_resp.status,
                &session_resp.text_lossy(),
                retry,
            ));
        }
        let session: GraphUploadSessionWire = session_resp.json()?;
        self.upload_onedrive_session_chunks(
            &session.upload_url,
            total_size,
            req,
            source,
            progress,
            cancel,
        )
        .await
    }

    async fn stat_filesystem(
        &self,
        _path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<Option<FilesystemSpace>> {
        let client = self.require_client()?;
        let url = format!("{GRAPH_API_BASE}{}", self.drive_prefix());
        let resp = client
            .send_bytes(
                RestRequestSpec::new(Method::GET, url, RestEndpointKind::Api),
                cancel,
            )
            .await?;
        if resp.status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&resp.status) {
            let retry = resp.header("retry-after").and_then(parse_retry_after_ms);
            return Err(AbstractRestClient::map_http_error(
                resp.status,
                &resp.text_lossy(),
                retry,
            ));
        }
        let info: GraphDriveInfoWire = resp.json()?;
        let Some(q) = info.quota else {
            return Ok(None);
        };
        Ok(Some(FilesystemSpace {
            total_bytes: q.total,
            available_bytes: q.remaining,
            used_bytes: q.used,
        }))
    }
}

impl OneDriveConnection {
    async fn upload_onedrive_session_chunks(
        &self,
        upload_url: &str,
        total_size: u64,
        req: &TransferRequest,
        source: &mut (dyn AsyncRead + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        let client = self.require_client()?;
        let mut offset = 0u64;
        while offset < total_size {
            let chunk = match read_chunk_exact_or_eof(source, self.chunk_size, cancel).await {
                Ok(c) => c,
                Err(e) => {
                    self.abort_upload_session(upload_url).await;
                    return Err(e);
                }
            };
            if chunk.is_empty() {
                break;
            }
            let start = offset;
            let end = offset + chunk.len() as u64 - 1;
            let put_spec = RestRequestSpec::new(Method::PUT, upload_url, RestEndpointKind::Upload)
                .header("Content-Range", format!("bytes {start}-{end}/{total_size}"))
                .header("Content-Type", "application/octet-stream")
                .skip_auth(true)
                .bytes_body(Bytes::from(chunk));

            let put_resp = match client.send_bytes(put_spec, cancel).await {
                Ok(r) => r,
                Err(e) => {
                    self.abort_upload_session(upload_url).await;
                    return Err(e);
                }
            };
            if !(200..300).contains(&put_resp.status) {
                self.abort_upload_session(upload_url).await;
                let retry = put_resp
                    .header("retry-after")
                    .and_then(parse_retry_after_ms);
                return Err(AbstractRestClient::map_http_error(
                    put_resp.status,
                    &put_resp.text_lossy(),
                    retry,
                ));
            }
            offset = end + 1;
            if let Some(cb) = progress {
                cb(rusmit_core::ProgressSnapshot {
                    bytes_transferred: offset,
                    total_bytes: Some(total_size),
                    items_completed: u64::from(offset >= total_size),
                    total_items: Some(1),
                    bytes_per_second: 0,
                    current_item: Some(req.remote_path.as_str().to_string()),
                });
            }
        }
        Ok(offset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusmit_core::InMemoryKeychainStore;

    #[test]
    fn pkce_configs_challenge_redaction_and_driver_builders_matrix() {
        for cfg in [
            GoogleDriveConnection::default_pkce_config(),
            DropboxConnection::default_pkce_config(),
            BoxConnection::default_pkce_config(),
            OneDriveConnection::personal_pkce_config(),
            OneDriveConnection::business_pkce_config(),
        ] {
            assert!(cfg.validate().is_ok());
        }

        let mut no_pkce = GoogleDriveConnection::default_pkce_config();
        no_pkce.use_pkce = false;
        assert_eq!(
            no_pkce.validate().unwrap_err().kind,
            ErrorKind::ConfigurationInvalid
        );
        let mut http_cfg = DropboxConnection::default_pkce_config();
        http_cfg.auth_endpoint = "http://127.0.0.1:9999/auth".to_string();
        assert_eq!(
            OAuth2PkceFlow::new(http_cfg, "cid").unwrap_err().kind,
            ErrorKind::ConfigurationInvalid
        );
        assert_eq!(
            OAuth2PkceFlow::new(BoxConnection::default_pkce_config(), "   ")
                .unwrap_err()
                .kind,
            ErrorKind::ConfigurationInvalid
        );

        let pkce = PkceChallenge::generate();
        assert_eq!(pkce.code_challenge_method, "S256");
        assert!(pkce.code_verifier.len() >= 43);
        assert_eq!(
            pkce.code_challenge,
            URL_SAFE_NO_PAD.encode(Sha256::digest(pkce.code_verifier.as_bytes()))
        );
        assert!(format!("{pkce:?}").contains("[REDACTED]"));
        assert!(!format!("{pkce:?}").contains(&pkce.code_verifier));

        let ov = RestEndpointOverrides::new()
            .with_auth_base_url("http://127.0.0.1:18080")
            .with_token_base_url("http://127.0.0.1:18081")
            .with_api_base_url("http://127.0.0.1:18082");
        let custom_rest = AbstractRestClient::new(
            RestRateLimitPolicy::default(),
            &TlsTrustPolicy::InsecureTestbedOnly,
        )
        .unwrap()
        .with_overrides(ov.clone());
        let flow = OAuth2PkceFlow::new(GoogleDriveConnection::default_pkce_config(), "client-1")
            .unwrap()
            .with_client_secret("top-secret-client")
            .with_rest_client(custom_rest);
        assert_eq!(flow.config().provider, "google_drive");
        assert_eq!(flow.overrides(), &ov);
        assert!(format!("{flow:?}").contains("[REDACTED]"));
        let sess = flow
            .start_authorization("http://127.0.0.1:18089/callback")
            .expect("auth session");
        assert!(
            sess.authorization_url
                .starts_with("http://127.0.0.1:18080/")
        );
        assert!(sess.authorization_url.contains("access_type=offline"));
        assert!(format!("{sess:?}").contains("[REDACTED]"));

        let dl = DeadlinePolicy::new(Duration::from_secs(4), Duration::from_secs(9));
        let gdrive = GoogleDriveConnection::default()
            .with_overrides(ov.clone())
            .with_rate_limit_policy(RestRateLimitPolicy::default())
            .with_deadline_policy(dl.clone())
            .with_transcript(TranscriptSink::new("gd-ut", 8))
            .with_resumable_threshold(1024)
            .with_chunk_size(256 * 1024);
        assert_eq!(gdrive.protocol(), ProtocolKind::GoogleDrive);

        let dbx = DropboxConnection::default()
            .with_overrides(ov.clone())
            .with_rate_limit_policy(RestRateLimitPolicy::default())
            .with_deadline_policy(dl.clone())
            .with_transcript(TranscriptSink::new("dbx-ut", 8))
            .with_chunk_size(512 * 1024);
        assert_eq!(dbx.protocol(), ProtocolKind::Dropbox);

        let bx = BoxConnection::default()
            .with_overrides(ov)
            .with_rate_limit_policy(RestRateLimitPolicy::default())
            .with_deadline_policy(dl)
            .with_transcript(TranscriptSink::new("bx-ut", 8))
            .with_chunk_threshold(1024);
        assert_eq!(bx.protocol(), ProtocolKind::Box);
    }

    #[test]
    fn onedrive_site_drive_prefixes_and_encoding_helpers() {
        let dl = DeadlinePolicy::new(Duration::from_secs(3), Duration::from_secs(7));
        let personal = OneDriveConnection::default()
            .with_deadline_policy(dl.clone())
            .with_chunk_threshold(2048)
            .with_chunk_size(4096)
            .with_poll_interval(Duration::from_millis(25));
        assert_eq!(personal.protocol(), ProtocolKind::OneDrive);
        assert_eq!(personal.drive_prefix(), "/me/drive");

        let biz_root =
            OneDriveConnection::new(ProtocolKind::OneDriveForBusiness).with_deadline_policy(dl);
        assert_eq!(biz_root.drive_prefix(), "/sites/root/drive");

        let biz_site = OneDriveConnection::business("contoso.sharepoint.com,abc,def");
        assert_eq!(
            biz_site.drive_prefix(),
            "/sites/contoso.sharepoint.com%2Cabc%2Cdef/drive"
        );

        let explicit_drive = biz_site.with_drive_id("b!drive-99");
        assert_eq!(explicit_drive.drive_prefix(), "/drives/b%21drive-99");

        let sub = VfsPath::parse("/Team Docs/Q4 Report.xlsx").unwrap();
        assert!(
            explicit_drive
                .item_url(&sub)
                .ends_with("/drives/b%21drive-99/root:/Team%20Docs/Q4%20Report.xlsx")
        );
        assert!(
            explicit_drive
                .item_action_url(&VfsPath::root(), "children")
                .ends_with("/drives/b%21drive-99/root/children")
        );

        let escaped = escape_ascii_json_header("a\u{00e9}\u{1F680}");
        assert_eq!(escaped, "a\\u00e9\\ud83d\\ude80");
        assert_eq!(percent_encode_path(&VfsPath::root()), "");
    }

    #[tokio::test]
    async fn pkce_with_rest_client_set_tokens_and_refresh_access_token_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            for body in [
                r#"{"access_token":"exchanged-tok","refresh_token":"ref-initial","expires_in":3600,"token_type":"Bearer"}"#,
                r#"{"access_token":"refreshed-tok-2","expires_in":3600,"token_type":"Bearer"}"#,
            ] {
                let (mut sock, _) = listener.accept().await.expect("accept");
                let mut req_buf = [0u8; 2048];
                let _ = sock.read(&mut req_buf).await.expect("read");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(resp.as_bytes()).await.expect("write");
            }
        });

        let base = format!("http://{addr}");
        let rest = AbstractRestClient::new(
            RestRateLimitPolicy::default(),
            &TlsTrustPolicy::InsecureTestbedOnly,
        )
        .unwrap()
        .with_overrides(RestEndpointOverrides::new().with_token_base_url(&base));

        let kc = Arc::new(InMemoryKeychainStore::new());
        let flow = OAuth2PkceFlow::new(DropboxConnection::default_pkce_config(), "cid")
            .unwrap()
            .with_client_secret("csec")
            .with_rest_client(rest)
            .with_keychain(kc, "rusmit.test", "acct");
        let cancel = CancellationToken::new();

        let exchanged = flow
            .exchange_code("code-1", "verifier-1", "http://127.0.0.1/cb", &cancel)
            .await
            .expect("exchange");
        assert_eq!(exchanged.access_token, "exchanged-tok");
        assert_eq!(exchanged.refresh_token.as_deref(), Some("ref-initial"));

        let provider = PkceOAuthTokenProvider::new(flow.clone(), None);
        let expired = OAuthTokenSet {
            access_token: "stale-tok".to_string(),
            refresh_token: Some("ref-seed".to_string()),
            expires_at: Some(Utc::now() - chrono::Duration::seconds(120)),
            token_type: Some("Bearer".to_string()),
            scope: None,
            client_id: Some("cid".to_string()),
        };
        provider.set_tokens(expired).await.expect("set_tokens");
        assert_eq!(
            flow.load_cached_tokens()
                .await
                .unwrap()
                .unwrap()
                .access_token,
            "stale-tok"
        );

        let refreshed_tok = provider
            .current_access_token(&cancel)
            .await
            .expect("auto refresh");
        assert_eq!(refreshed_tok, "refreshed-tok-2");
        let cached = flow.load_cached_tokens().await.unwrap().unwrap();
        assert_eq!(cached.access_token, "refreshed-tok-2");
        assert_eq!(cached.refresh_token.as_deref(), Some("ref-seed"));
        assert!(flow.clear_cached_tokens().await.unwrap());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn loopback_callback_and_resolve_rest_client_matrix() {
        let cancel = CancellationToken::new();
        for (query, expected_ok, expected_err) in [
            ("code=ac-77&state=st-ok", Some("ac-77"), None),
            (
                "error=access_denied&error_description=nope",
                None,
                Some(ErrorKind::AuthenticationFailed),
            ),
            (
                "code=ac-77&state=wrong",
                None,
                Some(ErrorKind::AuthenticationFailed),
            ),
            ("state=st-ok", None, Some(ErrorKind::MalformedResponse)),
        ] {
            let (addr, listener) = OAuth2PkceFlow::bind_loopback_callback_listener(0)
                .await
                .expect("bind");
            let client_fut = async move {
                let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
                let req = format!("GET /cb?{query} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
                stream.write_all(req.as_bytes()).await.unwrap();
                let mut out = Vec::new();
                let _ = stream.read_to_end(&mut out).await;
            };
            let (_, res) = tokio::join!(
                client_fut,
                OAuth2PkceFlow::await_loopback_callback(listener, "st-ok", &cancel)
            );
            if let Some(code) = expected_ok {
                assert_eq!(res.expect("callback ok"), code);
            } else {
                assert_eq!(res.unwrap_err().kind, expected_err.unwrap());
            }
        }

        let mut creds = ConnectionCredentials {
            protocol: ProtocolKind::GoogleDrive,
            host: "127.0.0.1".to_string(),
            port: 18999,
            username: "u".to_string(),
            password_or_token: None,
            initial_path: None,
            trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
        };
        assert_eq!(
            resolve_rest_client(
                &creds,
                &RestEndpointOverrides::default(),
                &RestRateLimitPolicy::default(),
                &DeadlinePolicy::default(),
                None,
                None,
            )
            .unwrap_err()
            .kind,
            ErrorKind::AuthenticationFailed
        );

        creds.password_or_token = Some(r#"{"access_token":"json-tok"}"#.to_string());
        let resolved = resolve_rest_client(
            &creds,
            &RestEndpointOverrides::default(),
            &RestRateLimitPolicy::default(),
            &DeadlinePolicy::default(),
            None,
            None,
        )
        .expect("json token resolved");
        assert_eq!(
            resolved.overrides().api_base_url.as_deref(),
            Some("http://127.0.0.1:18999")
        );
    }

    #[tokio::test]
    async fn dropbox_pkce_scopes_error_mapping_and_loopback_ignores_favicon() {
        let cfg = DropboxConnection::default_pkce_config();
        for required in [
            "files.metadata.read",
            "files.metadata.write",
            "files.content.read",
            "files.content.write",
        ] {
            assert!(
                cfg.scopes.iter().any(|s| s == required),
                "missing Dropbox default scope: {required}"
            );
        }

        let flow = OAuth2PkceFlow::new(cfg, "dbx-app-key").expect("dropbox flow");
        let sess = flow
            .start_authorization("http://127.0.0.1:8765/callback")
            .expect("auth session");
        assert!(sess.authorization_url.contains("token_access_type=offline"));
        assert!(sess.authorization_url.contains("files.metadata.read"));
        assert!(sess.authorization_url.contains("code_challenge_method=S256"));

        assert_eq!(escape_ascii_json_header("x\u{007f}Tài"), "x\\u007fT\\u00e0i");

        let scope_err = DropboxConnection::map_dropbox_error(&RestResponseData {
            status: 403,
            headers: reqwest::header::HeaderMap::new(),
            body: Bytes::from_static(
                br#"{"error_summary":"missing_scope/..","error":{".tag":"missing_scope","required_scope":"files.metadata.read"}}"#,
            ),
        });
        assert_eq!(scope_err.kind, ErrorKind::PermissionDenied);
        assert!(scope_err.to_string().contains("files.metadata.read"));

        let not_folder_err = DropboxConnection::map_dropbox_error(&RestResponseData {
            status: 409,
            headers: reqwest::header::HeaderMap::new(),
            body: Bytes::from_static(br#"{"error_summary":"path/not_folder/."}"#),
        });
        assert_eq!(not_folder_err.kind, ErrorKind::InvalidPath);

        // Verify loopback callback ignores /favicon.ico and still accepts /callback with valid state
        let (addr, listener) = OAuth2PkceFlow::bind_loopback_callback_listener(0)
            .await
            .expect("bind");
        let expected_state = sess.state.clone();
        let cancel = CancellationToken::new();
        let waiter = tokio::spawn(async move {
            OAuth2PkceFlow::await_loopback_callback(listener, &expected_state, &cancel).await
        });

        let mut fav_sock = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect favicon");
        fav_sock
            .write_all(b"GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .expect("write favicon");
        let mut fav_resp = [0u8; 256];
        let n = fav_sock.read(&mut fav_resp).await.expect("read favicon");
        assert!(String::from_utf8_lossy(&fav_resp[..n]).starts_with("HTTP/1.1 404"));

        let mut cb_sock = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect callback");
        let cb_req = format!(
            "GET /callback?code=dbx_auth_code_99&state={} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            sess.state
        );
        cb_sock
            .write_all(cb_req.as_bytes())
            .await
            .expect("write cb");
        let mut cb_resp = [0u8; 512];
        let cn = cb_sock.read(&mut cb_resp).await.expect("read cb");
        assert!(String::from_utf8_lossy(&cb_resp[..cn]).starts_with("HTTP/1.1 200"));

        let got_code = waiter.await.expect("join").expect("callback code");
        assert_eq!(got_code, "dbx_auth_code_99");
    }
}
