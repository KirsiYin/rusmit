use crate::azure::{AzureConnection, AzureStorageMode};
use crate::b2::B2Connection;
use crate::connection::{
    ConnectionCredentials, ConnectionFactory, ConnectionOptions, RemoteConnection,
    StreamingRemoteConnection,
};
use crate::ftp::FtpConnection;
use crate::oauth_providers::{
    BoxConnection, DropboxConnection, GoogleDriveConnection, OneDriveConnection,
};
use crate::protocol::ProtocolKind;
use crate::rest::{OAuthTokenProvider, RestEndpointOverrides, RestRateLimitPolicy};
use crate::s3::{S3Connection, S3IamConnection};
use crate::sftp::SftpConnection;
use crate::swift::{SwiftAuthMode, SwiftConnection};
use crate::webdav::WebDavConnection;
use async_trait::async_trait;
use rusmit_core::{CancellationToken, RusmitError, RusmitResult, TlsTrustPolicy, TranscriptSink};
use rusmit_ssh::{HostKeyVerifier, SshAuthPipeline, SshConfig};
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3IamConfig {
    pub sts_endpoint: String,
    pub role_arn: String,
    pub session_name: String,
    pub region: String,
}

impl S3IamConfig {
    pub fn new(
        sts_endpoint: impl Into<String>,
        role_arn: impl Into<String>,
        session_name: impl Into<String>,
        region: impl Into<String>,
    ) -> Self {
        Self {
            sts_endpoint: sts_endpoint.into(),
            role_arn: role_arn.into(),
            session_name: session_name.into(),
            region: region.into(),
        }
    }
}

#[derive(Clone, Default)]
pub struct ProtocolConnectionFactory {
    default_options: ConnectionOptions,
    rate_limit: RestRateLimitPolicy,
    endpoint_overrides: RestEndpointOverrides,
    oauth_token_provider: Option<Arc<dyn OAuthTokenProvider>>,
    azure_mode: Option<AzureStorageMode>,
    swift_auth_mode: SwiftAuthMode,
    s3_iam_config: Option<S3IamConfig>,
    ssh_config_override: Option<SshConfig>,
    host_key_verifier_override: Option<HostKeyVerifier>,
    ssh_auth_override: Option<SshAuthPipeline>,
}

impl std::fmt::Debug for ProtocolConnectionFactory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtocolConnectionFactory")
            .field("default_options", &self.default_options)
            .field("rate_limit", &self.rate_limit)
            .field("endpoint_overrides", &self.endpoint_overrides)
            .field(
                "has_oauth_token_provider",
                &self.oauth_token_provider.is_some(),
            )
            .field("azure_mode", &self.azure_mode)
            .field("swift_auth_mode", &self.swift_auth_mode)
            .field("s3_iam_config", &self.s3_iam_config)
            .finish()
    }
}

impl ProtocolConnectionFactory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_options(mut self, options: ConnectionOptions) -> Self {
        self.default_options = options;
        self
    }

    pub fn with_rate_limit_policy(mut self, policy: RestRateLimitPolicy) -> Self {
        self.rate_limit = policy;
        self
    }

    pub fn with_endpoint_overrides(mut self, overrides: RestEndpointOverrides) -> Self {
        self.endpoint_overrides = overrides;
        self
    }

    pub fn with_oauth_token_provider(mut self, provider: Arc<dyn OAuthTokenProvider>) -> Self {
        self.oauth_token_provider = Some(provider);
        self
    }

    pub fn with_azure_mode(mut self, mode: AzureStorageMode) -> Self {
        self.azure_mode = Some(mode);
        self
    }

    pub fn with_swift_auth_mode(mut self, mode: SwiftAuthMode) -> Self {
        self.swift_auth_mode = mode;
        self
    }

    pub fn with_s3_iam_config(mut self, config: S3IamConfig) -> Self {
        self.s3_iam_config = Some(config);
        self
    }

    pub fn with_ssh_config(mut self, config: SshConfig) -> Self {
        self.ssh_config_override = Some(config);
        self
    }

    pub fn with_host_key_verifier(mut self, verifier: HostKeyVerifier) -> Self {
        self.host_key_verifier_override = Some(verifier);
        self
    }

    pub fn with_ssh_auth_pipeline(mut self, auth: SshAuthPipeline) -> Self {
        self.ssh_auth_override = Some(auth);
        self
    }

    fn has_default_aws_files() -> bool {
        let Some(home) = std::env::var_os("HOME") else {
            return false;
        };
        let aws_dir = Path::new(&home).join(".aws");
        aws_dir.join("credentials").exists() || aws_dir.join("config").exists()
    }

    fn apply_api_url_override(
        eff_creds: &mut ConnectionCredentials,
        eff_opts: &mut ConnectionOptions,
        api_url: &str,
    ) {
        let Ok(parsed) = url::Url::parse(api_url) else {
            return;
        };
        match eff_creds.protocol {
            ProtocolKind::B2
            | ProtocolKind::OpenStackSwift
            | ProtocolKind::RackspaceCloudFiles
            | ProtocolKind::S3
            | ProtocolKind::S3IamRole
            | ProtocolKind::DreamObjects
            | ProtocolKind::Azure => {
                if (eff_creds.host.trim().is_empty() || !eff_creds.host.contains("://"))
                    && let Some(host) = parsed.host_str()
                {
                    eff_creds.host = api_url.to_string();
                    if let Some(port) = parsed.port() {
                        eff_creds.port = port;
                    } else if !host.is_empty() {
                        eff_creds.port = parsed.port_or_known_default().unwrap_or(eff_creds.port);
                    }
                }
                if parsed.scheme() == "http" {
                    eff_creds.trust_policy = TlsTrustPolicy::InsecureTestbedOnly;
                    eff_opts.insecure_testbed = true;
                }
            }
            ProtocolKind::WebDav | ProtocolKind::WebDavHttps => {
                if let Some(host) = parsed.host_str() {
                    eff_creds.host = host.to_string();
                }
                if let Some(port) = parsed.port_or_known_default() {
                    eff_creds.port = port;
                }
                if parsed.scheme() == "http" {
                    eff_creds.protocol = ProtocolKind::WebDav;
                } else if parsed.scheme() == "https" {
                    eff_creds.protocol = ProtocolKind::WebDavHttps;
                }
            }
            _ => {}
        }
    }

    fn normalize_creds_and_options(
        &self,
        creds: &ConnectionCredentials,
        options: &ConnectionOptions,
        overrides: &RestEndpointOverrides,
    ) -> (ConnectionCredentials, ConnectionOptions) {
        let mut eff_creds = creds.clone();
        let mut eff_opts = options.clone();

        if eff_opts.insecure_testbed
            && matches!(eff_creds.trust_policy, TlsTrustPolicy::SystemRootsStrict)
        {
            eff_creds.trust_policy = TlsTrustPolicy::InsecureTestbedOnly;
        } else if let Some(ref fp) = eff_opts.pinned_fingerprint
            && matches!(eff_creds.trust_policy, TlsTrustPolicy::SystemRootsStrict)
        {
            eff_creds.trust_policy = TlsTrustPolicy::allow_fingerprint(fp);
        }

        if matches!(eff_creds.trust_policy, TlsTrustPolicy::InsecureTestbedOnly) {
            eff_opts.insecure_testbed = true;
        }

        if matches!(
            eff_creds.protocol,
            ProtocolKind::S3 | ProtocolKind::DreamObjects | ProtocolKind::S3IamRole
        ) && eff_opts.aws_profile.is_none()
            && eff_creds.username.trim().is_empty()
            && eff_creds
                .password_or_token
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
            && Self::has_default_aws_files()
        {
            eff_opts.aws_profile = Some("default".to_string());
        }

        if let Some(ref api_url) = overrides.api_base_url {
            Self::apply_api_url_override(&mut eff_creds, &mut eff_opts, api_url);
        }

        (eff_creds, eff_opts)
    }

    fn build_sftp(
        &self,
        options: &ConnectionOptions,
        transcript: Option<TranscriptSink>,
    ) -> SftpConnection {
        let mut conn = SftpConnection::new().with_options(options.clone());
        if let Some(ref cfg) = self.ssh_config_override {
            conn = conn.with_ssh_config(cfg.clone());
        }
        if let Some(ref verifier) = self.host_key_verifier_override {
            conn = conn.with_host_key_verifier(verifier.clone());
        }
        if let Some(ref auth) = self.ssh_auth_override {
            conn = conn.with_auth_pipeline(auth.clone());
        }
        if let Some(t) = transcript {
            conn = conn.with_transcript(t);
        }
        conn
    }

    fn build_ftp(
        &self,
        protocol: ProtocolKind,
        options: &ConnectionOptions,
        transcript: Option<TranscriptSink>,
    ) -> FtpConnection {
        let mut conn = FtpConnection::with_options(protocol, options.clone());
        if let Some(t) = transcript {
            conn = conn.with_transcript(t);
        }
        conn
    }

    fn build_webdav(
        &self,
        protocol: ProtocolKind,
        options: &ConnectionOptions,
        transcript: Option<TranscriptSink>,
    ) -> WebDavConnection {
        let mut conn = WebDavConnection::with_options(protocol, options.clone());
        if let Some(t) = transcript {
            conn = conn.with_transcript(t);
        }
        conn
    }

    fn build_s3(
        &self,
        protocol: ProtocolKind,
        options: &ConnectionOptions,
        transcript: Option<TranscriptSink>,
    ) -> S3Connection {
        let mut conn = S3Connection::with_protocol(protocol).with_options(options.clone());
        if let Some(reg) = options
            .s3_region
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            conn = conn.with_region(reg);
        }
        if let Some(t) = transcript {
            conn = conn.with_transcript(t);
        }
        conn
    }

    fn build_s3_iam(
        &self,
        options: &ConnectionOptions,
        overrides: &RestEndpointOverrides,
        transcript: Option<TranscriptSink>,
    ) -> RusmitResult<S3IamConnection> {
        let mut conn = S3IamConnection::new().with_options(options.clone());
        if let Some(ref cfg) = self.s3_iam_config {
            let sts_ep = overrides
                .auth_base_url
                .as_deref()
                .unwrap_or(&cfg.sts_endpoint);
            conn = conn.with_sts_config(sts_ep, &cfg.role_arn, &cfg.session_name, &cfg.region)?;
        }
        if let Some(t) = transcript {
            conn = conn.with_transcript(t);
        }
        Ok(conn)
    }

    fn build_b2(
        &self,
        options: &ConnectionOptions,
        transcript: Option<TranscriptSink>,
    ) -> B2Connection {
        let mut conn = B2Connection::new()
            .with_options(options.clone())
            .with_rate_limit(self.rate_limit.clone());
        if let Some(t) = transcript {
            conn = conn.with_transcript(t);
        }
        conn
    }

    fn build_azure(
        &self,
        creds: &ConnectionCredentials,
        options: &ConnectionOptions,
        transcript: Option<TranscriptSink>,
    ) -> AzureConnection {
        let mode = self.azure_mode.unwrap_or_else(|| {
            let host_lower = creds.host.to_ascii_lowercase();
            if host_lower.contains(".file.core.windows.net") {
                AzureStorageMode::FileShares
            } else {
                AzureStorageMode::Blob
            }
        });
        let mut conn = AzureConnection::with_mode(mode).with_options(options.clone());
        if let Some(t) = transcript {
            conn = conn.with_transcript(t);
        }
        conn
    }

    fn build_swift(
        &self,
        protocol: ProtocolKind,
        options: &ConnectionOptions,
        transcript: Option<TranscriptSink>,
    ) -> SwiftConnection {
        let mut conn = SwiftConnection::with_protocol(protocol)
            .with_auth_mode(self.swift_auth_mode)
            .with_options(options.clone());
        if let Some(t) = transcript {
            conn = conn.with_transcript(t);
        }
        conn
    }

    fn build_gdrive(
        &self,
        options: &ConnectionOptions,
        overrides: &RestEndpointOverrides,
        transcript: Option<TranscriptSink>,
    ) -> GoogleDriveConnection {
        let mut conn = GoogleDriveConnection::new()
            .with_overrides(overrides.clone())
            .with_rate_limit_policy(self.rate_limit.clone())
            .with_deadline_policy(options.deadline_policy.clone());
        if let Some(ref tp) = self.oauth_token_provider {
            conn = conn.with_token_provider(Arc::clone(tp));
        }
        if let Some(t) = transcript {
            conn = conn.with_transcript(t);
        }
        conn
    }

    fn build_dropbox(
        &self,
        options: &ConnectionOptions,
        overrides: &RestEndpointOverrides,
        transcript: Option<TranscriptSink>,
    ) -> DropboxConnection {
        let mut conn = DropboxConnection::new()
            .with_overrides(overrides.clone())
            .with_rate_limit_policy(self.rate_limit.clone())
            .with_deadline_policy(options.deadline_policy.clone());
        if let Some(ref tp) = self.oauth_token_provider {
            conn = conn.with_token_provider(Arc::clone(tp));
        }
        if let Some(t) = transcript {
            conn = conn.with_transcript(t);
        }
        conn
    }

    fn build_box(
        &self,
        options: &ConnectionOptions,
        overrides: &RestEndpointOverrides,
        transcript: Option<TranscriptSink>,
    ) -> BoxConnection {
        let mut conn = BoxConnection::new()
            .with_overrides(overrides.clone())
            .with_rate_limit_policy(self.rate_limit.clone())
            .with_deadline_policy(options.deadline_policy.clone());
        if let Some(ref tp) = self.oauth_token_provider {
            conn = conn.with_token_provider(Arc::clone(tp));
        }
        if let Some(t) = transcript {
            conn = conn.with_transcript(t);
        }
        conn
    }

    fn build_onedrive(
        &self,
        protocol: ProtocolKind,
        options: &ConnectionOptions,
        overrides: &RestEndpointOverrides,
        transcript: Option<TranscriptSink>,
    ) -> OneDriveConnection {
        let mut conn = OneDriveConnection::new(protocol)
            .with_overrides(overrides.clone())
            .with_rate_limit_policy(self.rate_limit.clone())
            .with_deadline_policy(options.deadline_policy.clone());
        if let Some(ref tp) = self.oauth_token_provider {
            conn = conn.with_token_provider(Arc::clone(tp));
        }
        if let Some(t) = transcript {
            conn = conn.with_transcript(t);
        }
        conn
    }

    pub fn build_unconnected(
        &self,
        creds: &ConnectionCredentials,
        options: &ConnectionOptions,
        overrides: &RestEndpointOverrides,
        transcript: Option<TranscriptSink>,
    ) -> RusmitResult<Box<dyn RemoteConnection>> {
        let conn: Box<dyn RemoteConnection> = match creds.protocol {
            ProtocolKind::Sftp => Box::new(self.build_sftp(options, transcript)),
            ProtocolKind::Ftp | ProtocolKind::FtpImplicitTls | ProtocolKind::FtpExplicitTls => {
                Box::new(self.build_ftp(creds.protocol, options, transcript))
            }
            ProtocolKind::WebDav | ProtocolKind::WebDavHttps => {
                Box::new(self.build_webdav(creds.protocol, options, transcript))
            }
            ProtocolKind::S3 | ProtocolKind::DreamObjects => {
                Box::new(self.build_s3(creds.protocol, options, transcript))
            }
            ProtocolKind::S3IamRole => Box::new(self.build_s3_iam(options, overrides, transcript)?),
            ProtocolKind::B2 => Box::new(self.build_b2(options, transcript)),
            ProtocolKind::Azure => Box::new(self.build_azure(creds, options, transcript)),
            ProtocolKind::OpenStackSwift | ProtocolKind::RackspaceCloudFiles => {
                Box::new(self.build_swift(creds.protocol, options, transcript))
            }
            ProtocolKind::GoogleDrive => {
                Box::new(self.build_gdrive(options, overrides, transcript))
            }
            ProtocolKind::Dropbox => Box::new(self.build_dropbox(options, overrides, transcript)),
            ProtocolKind::Box => Box::new(self.build_box(options, overrides, transcript)),
            ProtocolKind::OneDrive | ProtocolKind::OneDriveForBusiness => {
                Box::new(self.build_onedrive(creds.protocol, options, overrides, transcript))
            }
        };
        Ok(conn)
    }

    pub async fn open_with_endpoints(
        &self,
        creds: &ConnectionCredentials,
        options: &ConnectionOptions,
        overrides: &RestEndpointOverrides,
        transcript: Option<TranscriptSink>,
        cancel: &CancellationToken,
    ) -> RusmitResult<Box<dyn RemoteConnection>> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("connection open cancelled"));
        }
        let effective_overrides = if overrides.is_empty() {
            &self.endpoint_overrides
        } else {
            overrides
        };
        let (eff_creds, eff_opts) =
            self.normalize_creds_and_options(creds, options, effective_overrides);
        let mut conn =
            self.build_unconnected(&eff_creds, &eff_opts, effective_overrides, transcript)?;
        conn.connect(&eff_creds, cancel).await?;
        Ok(conn)
    }

    pub async fn open_streaming(
        &self,
        creds: &ConnectionCredentials,
        options: &ConnectionOptions,
        transcript: Option<TranscriptSink>,
        cancel: &CancellationToken,
    ) -> RusmitResult<Box<dyn StreamingRemoteConnection>> {
        self.open_streaming_with_endpoints(
            creds,
            options,
            &self.endpoint_overrides,
            transcript,
            cancel,
        )
        .await
    }

    pub async fn open_streaming_with_endpoints(
        &self,
        creds: &ConnectionCredentials,
        options: &ConnectionOptions,
        overrides: &RestEndpointOverrides,
        transcript: Option<TranscriptSink>,
        cancel: &CancellationToken,
    ) -> RusmitResult<Box<dyn StreamingRemoteConnection>> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled(
                "streaming connection open cancelled",
            ));
        }
        let effective_overrides = if overrides.is_empty() {
            &self.endpoint_overrides
        } else {
            overrides
        };
        let (eff_creds, eff_opts) =
            self.normalize_creds_and_options(creds, options, effective_overrides);

        let mut conn: Box<dyn StreamingRemoteConnection> = match eff_creds.protocol {
            ProtocolKind::Sftp => Box::new(self.build_sftp(&eff_opts, transcript)),
            ProtocolKind::Ftp | ProtocolKind::FtpImplicitTls | ProtocolKind::FtpExplicitTls => {
                Box::new(self.build_ftp(eff_creds.protocol, &eff_opts, transcript))
            }
            ProtocolKind::WebDav | ProtocolKind::WebDavHttps => {
                Box::new(self.build_webdav(eff_creds.protocol, &eff_opts, transcript))
            }
            ProtocolKind::S3 | ProtocolKind::DreamObjects => {
                Box::new(self.build_s3(eff_creds.protocol, &eff_opts, transcript))
            }
            ProtocolKind::S3IamRole => {
                Box::new(self.build_s3_iam(&eff_opts, effective_overrides, transcript)?)
            }
            ProtocolKind::B2 => Box::new(self.build_b2(&eff_opts, transcript)),
            ProtocolKind::Azure => Box::new(self.build_azure(&eff_creds, &eff_opts, transcript)),
            ProtocolKind::OpenStackSwift | ProtocolKind::RackspaceCloudFiles => {
                Box::new(self.build_swift(eff_creds.protocol, &eff_opts, transcript))
            }
            ProtocolKind::GoogleDrive => {
                Box::new(self.build_gdrive(&eff_opts, effective_overrides, transcript))
            }
            ProtocolKind::Dropbox => {
                Box::new(self.build_dropbox(&eff_opts, effective_overrides, transcript))
            }
            ProtocolKind::Box => {
                Box::new(self.build_box(&eff_opts, effective_overrides, transcript))
            }
            ProtocolKind::OneDrive | ProtocolKind::OneDriveForBusiness => {
                Box::new(self.build_onedrive(
                    eff_creds.protocol,
                    &eff_opts,
                    effective_overrides,
                    transcript,
                ))
            }
        };
        conn.connect(&eff_creds, cancel).await?;
        Ok(conn)
    }
}

#[async_trait]
impl ConnectionFactory for ProtocolConnectionFactory {
    async fn open(
        &self,
        creds: &ConnectionCredentials,
        transcript: Option<TranscriptSink>,
        cancel: &CancellationToken,
    ) -> RusmitResult<Box<dyn RemoteConnection>> {
        self.open_with_options(creds, &self.default_options, transcript, cancel)
            .await
    }

    async fn open_with_options(
        &self,
        creds: &ConnectionCredentials,
        options: &ConnectionOptions,
        transcript: Option<TranscriptSink>,
        cancel: &CancellationToken,
    ) -> RusmitResult<Box<dyn RemoteConnection>> {
        self.open_with_endpoints(creds, options, &self.endpoint_overrides, transcript, cancel)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusmit_core::ErrorKind;

    struct StaticTokenProvider;

    #[async_trait]
    impl OAuthTokenProvider for StaticTokenProvider {
        async fn current_access_token(&self, _cancel: &CancellationToken) -> RusmitResult<String> {
            Ok("mock-oauth-token".to_string())
        }
        async fn refresh_token(
            &self,
            _failed_token: Option<&str>,
            _cancel: &CancellationToken,
        ) -> RusmitResult<String> {
            Ok("mock-oauth-refreshed".to_string())
        }
    }

    #[test]
    fn builds_all_eighteen_protocol_variants_and_custom_builders() {
        let iam_cfg = S3IamConfig::new(
            "http://127.0.0.1:19999/sts",
            "arn:aws:iam::123456789012:role/demo-role",
            "rusmit-sess",
            "us-east-1",
        );
        let factory = ProtocolConnectionFactory::new()
            .with_options(ConnectionOptions {
                s3_region: Some("eu-central-1".to_string()),
                ..ConnectionOptions::default()
            })
            .with_rate_limit_policy(RestRateLimitPolicy::default())
            .with_endpoint_overrides(
                RestEndpointOverrides::new().with_auth_base_url("http://127.0.0.1:19998/sts"),
            )
            .with_oauth_token_provider(Arc::new(StaticTokenProvider))
            .with_azure_mode(AzureStorageMode::FileShares)
            .with_swift_auth_mode(SwiftAuthMode::KeystoneV3)
            .with_s3_iam_config(iam_cfg.clone())
            .with_ssh_config(SshConfig::default())
            .with_host_key_verifier(HostKeyVerifier::new(false))
            .with_ssh_auth_pipeline(SshAuthPipeline::default());

        let dbg = format!("{factory:?}");
        assert!(dbg.contains("has_oauth_token_provider: true"));
        assert_eq!(iam_cfg.session_name, "rusmit-sess");
        assert_eq!(ProtocolKind::all_variants().len(), 18);

        let opts = ConnectionOptions::default();
        let overrides = RestEndpointOverrides::default();
        for &variant in ProtocolKind::all_variants() {
            let creds = ConnectionCredentials {
                protocol: variant,
                host: "127.0.0.1".to_string(),
                port: variant.default_port(),
                username: "user".to_string(),
                password_or_token: Some("mock-secret".to_string()),
                initial_path: None,
                trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
            };
            let sink = TranscriptSink::new("f-ut", 8);
            let conn = factory
                .build_unconnected(&creds, &opts, &overrides, Some(sink))
                .expect("builds connection");
            assert_eq!(conn.protocol(), variant);
            assert!(conn.as_streaming().is_some());
        }

        let bad_iam_factory = ProtocolConnectionFactory::new().with_s3_iam_config(
            S3IamConfig::new("http://127.0.0.1:19999", "not-an-arn", "sess", "us-east-1"),
        );
        let iam_creds = ConnectionCredentials {
            protocol: ProtocolKind::S3IamRole,
            host: "127.0.0.1".to_string(),
            port: 9000,
            username: "u".to_string(),
            password_or_token: Some("p".to_string()),
            initial_path: None,
            trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
        };
        let err = match bad_iam_factory.build_unconnected(&iam_creds, &opts, &overrides, None) {
            Ok(_) => panic!("invalid role ARN must fail"),
            Err(e) => e,
        };
        assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);
    }

    async fn spawn_dav_options_propfind_mock() -> (u16, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let n = tokio::io::AsyncReadExt::read(&mut sock, &mut buf)
                    .await
                    .unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp = if req.starts_with("OPTIONS ") {
                    "HTTP/1.1 200 OK\r\nDAV: 1, 2\r\nAllow: OPTIONS, PROPFIND\r\nContent-Length: 0\r\n\r\n".to_string()
                } else {
                    let xml = r#"<?xml version="1.0"?><D:multistatus xmlns:D="DAV:"><D:response><D:href>/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>"#;
                    format!(
                        "HTTP/1.1 207 Multi-Status\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n{}",
                        xml.len(),
                        xml
                    )
                };
                let _ = tokio::io::AsyncWriteExt::write_all(&mut sock, resp.as_bytes()).await;
            }
        });
        (port, handle)
    }

    #[tokio::test]
    async fn factory_open_streaming_and_endpoints_with_cancellation_and_mock_dav() {
        let factory = ProtocolConnectionFactory::new();
        let cancel = CancellationToken::new();
        cancel.cancel();
        assert!(cancel.is_cancelled());

        for &variant in ProtocolKind::all_variants() {
            let creds = ConnectionCredentials {
                protocol: variant,
                host: "127.0.0.1".to_string(),
                port: variant.default_port(),
                username: "user".to_string(),
                password_or_token: Some("mock-secret".to_string()),
                initial_path: None,
                trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
            };
            let err = match factory.open(&creds, None, &cancel).await {
                Ok(_) => panic!("cancelled open must fail"),
                Err(e) => e,
            };
            assert_eq!(err.kind, ErrorKind::Cancelled);
            let s_err = match factory
                .open_streaming(&creds, &ConnectionOptions::default(), None, &cancel)
                .await
            {
                Ok(_) => panic!("cancelled open_streaming must fail"),
                Err(e) => e,
            };
            assert_eq!(s_err.kind, ErrorKind::Cancelled);
        }

        let (port, mock) = spawn_dav_options_propfind_mock().await;
        let live_cancel = CancellationToken::new();
        let dav_ov =
            RestEndpointOverrides::new().with_api_base_url(format!("http://127.0.0.1:{port}"));
        let dav_creds = ConnectionCredentials {
            protocol: ProtocolKind::WebDavHttps,
            host: "ignored.example.test".to_string(),
            port: 443,
            username: "davuser".to_string(),
            password_or_token: Some("davpass".to_string()),
            initial_path: None,
            trust_policy: TlsTrustPolicy::SystemRootsStrict,
        };
        let mut c1 = factory
            .open_with_endpoints(
                &dav_creds,
                &ConnectionOptions::default(),
                &dav_ov,
                None,
                &live_cancel,
            )
            .await
            .expect("open_with_endpoints downgrades WebDavHttps to http override");
        assert_eq!(c1.protocol(), ProtocolKind::WebDav);
        c1.disconnect().await.unwrap();

        let mut c2 = factory
            .open_streaming_with_endpoints(
                &dav_creds,
                &ConnectionOptions::default(),
                &dav_ov,
                None,
                &live_cancel,
            )
            .await
            .expect("open_streaming_with_endpoints");
        assert_eq!(c2.protocol(), ProtocolKind::WebDav);
        c2.disconnect().await.unwrap();
        mock.abort();
    }

    #[test]
    fn options_normalization_and_azure_file_share_inference() {
        let factory = ProtocolConnectionFactory::new();
        let creds = ConnectionCredentials {
            protocol: ProtocolKind::WebDav,
            host: "127.0.0.1".to_string(),
            port: 80,
            username: "u".to_string(),
            password_or_token: Some("p".to_string()),
            initial_path: None,
            trust_policy: TlsTrustPolicy::SystemRootsStrict,
        };
        let https_ov =
            RestEndpointOverrides::new().with_api_base_url("https://dav.example.test:8443");
        let (norm_https, _) =
            factory.normalize_creds_and_options(&creds, &ConnectionOptions::default(), &https_ov);
        assert_eq!(norm_https.protocol, ProtocolKind::WebDavHttps);
        assert_eq!(norm_https.port, 8443);

        let az_file_creds = ConnectionCredentials {
            protocol: ProtocolKind::Azure,
            host: "acct.file.core.windows.net".to_string(),
            port: 443,
            ..creds.clone()
        };
        let az_conn = factory.build_azure(&az_file_creds, &ConnectionOptions::default(), None);
        assert_eq!(az_conn.mode(), AzureStorageMode::FileShares);

        let opts_insecure = ConnectionOptions {
            insecure_testbed: true,
            ..ConnectionOptions::default()
        };
        let (norm, _) = factory.normalize_creds_and_options(
            &creds,
            &opts_insecure,
            &RestEndpointOverrides::default(),
        );
        assert_eq!(norm.trust_policy, TlsTrustPolicy::InsecureTestbedOnly);

        let opts_pinned = ConnectionOptions {
            pinned_fingerprint: Some("ABCD1234".to_string()),
            ..ConnectionOptions::default()
        };
        let (norm_pin, _) = factory.normalize_creds_and_options(
            &creds,
            &opts_pinned,
            &RestEndpointOverrides::default(),
        );
        assert_eq!(
            norm_pin.trust_policy,
            TlsTrustPolicy::allow_fingerprint("abcd1234")
        );
    }

    #[test]
    fn ftp_connection_exposes_fxp_capable_and_non_ftp_does_not() {
        let factory = ProtocolConnectionFactory::new();
        let opts = ConnectionOptions::default();
        let ov = RestEndpointOverrides::default();

        let ftp_creds = ConnectionCredentials {
            protocol: ProtocolKind::FtpExplicitTls,
            host: "127.0.0.1".to_string(),
            port: 2121,
            username: "u".to_string(),
            password_or_token: Some("p".to_string()),
            initial_path: None,
            trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
        };
        let mut ftp_conn = factory
            .build_unconnected(&ftp_creds, &opts, &ov, None)
            .unwrap();
        assert!(ftp_conn.as_fxp_capable_mut().is_some());

        let sftp_creds = ConnectionCredentials {
            protocol: ProtocolKind::Sftp,
            ..ftp_creds
        };
        let mut sftp_conn = factory
            .build_unconnected(&sftp_creds, &opts, &ov, None)
            .unwrap();
        assert!(sftp_conn.as_fxp_capable_mut().is_none());
    }

    #[test]
    fn s3_iam_role_receives_api_base_url_override() {
        let factory = ProtocolConnectionFactory::new();
        let creds = ConnectionCredentials {
            protocol: ProtocolKind::S3IamRole,
            host: "s3.amazonaws.com".to_string(),
            port: 443,
            username: "ak".to_string(),
            password_or_token: Some("sk".to_string()),
            initial_path: None,
            trust_policy: TlsTrustPolicy::SystemRootsStrict,
        };
        let opts = ConnectionOptions::default();
        let ov = RestEndpointOverrides::new().with_api_base_url("http://127.0.0.1:9000");
        let (eff_creds, eff_opts) = factory.normalize_creds_and_options(&creds, &opts, &ov);
        assert_eq!(eff_creds.host, "http://127.0.0.1:9000");
        assert_eq!(eff_creds.port, 9000);
        assert_eq!(eff_creds.trust_policy, TlsTrustPolicy::InsecureTestbedOnly);
        assert!(eff_opts.insecure_testbed);
    }
}
