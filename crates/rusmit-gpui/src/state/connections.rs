use chrono::{DateTime, Utc};
use rusmit_core::{RusmitError, RusmitResult, TlsTrustPolicy};
use rusmit_favorites::{BonjourServiceRecord, FavoriteGroup, FavoriteRecord, HistoryEntry};
use rusmit_protocols::{
    AzureStorageMode, ConnectionCredentials, ConnectionOptions, OAuthTokenSet, ProtocolFamily,
    ProtocolKind, S3IamConfig, SwiftAuthMode,
};
use rusmit_vfs::VfsPath;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use uuid::Uuid;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolFormFields {
    // FTP / FTPS
    pub ftp_passive_mode: bool,
    pub ftp_encoding: String,
    // SFTP
    pub sftp_key_path: Option<String>,
    pub use_ssh_agent: bool,
    pub ssh_config_host: Option<String>,
    // S3 / DreamObjects / S3 IAM Role
    pub s3_region: String,
    pub s3_bucket: String,
    pub s3_endpoint_override: Option<String>,
    pub s3_aws_profile: Option<String>,
    pub s3_iam_role_arn: String,
    pub s3_iam_session_name: String,
    pub s3_sts_endpoint: String,
    pub s3_path_style: bool,
    #[serde(skip)]
    pub s3_secret_access_key: Option<String>,
    #[serde(skip)]
    pub s3_session_token: Option<String>,
    // Backblaze B2
    pub b2_bucket: String,
    pub b2_key_id: String,
    #[serde(skip)]
    pub b2_application_key: Option<String>,
    // Azure
    #[serde(with = "azure_mode_serde")]
    pub azure_mode: AzureStorageMode,
    pub azure_account: String,
    pub azure_container_or_share: String,
    #[serde(skip)]
    pub azure_sas_or_key: Option<String>,
    // OpenStack Swift / Rackspace Cloud Files
    #[serde(with = "swift_auth_serde")]
    pub swift_auth_mode: SwiftAuthMode,
    pub swift_tenant: String,
    pub swift_region: String,
    pub swift_container: String,
    #[serde(skip)]
    pub swift_api_key: Option<String>,
    // OAuth2 (Google Drive, Dropbox, Box, OneDrive, OneDriveForBusiness)
    pub oauth_client_id: String,
    pub oauth_redirect_port: u16,
    pub oauth_scopes: Vec<String>,
    #[serde(skip)]
    pub oauth_access_token: Option<String>,
    #[serde(skip)]
    pub oauth_refresh_token: Option<String>,
    #[serde(skip)]
    pub oauth_token_expires_at: Option<DateTime<Utc>>,
}

impl Default for ProtocolFormFields {
    fn default() -> Self {
        Self {
            ftp_passive_mode: true,
            ftp_encoding: "UTF-8".to_string(),
            sftp_key_path: None,
            use_ssh_agent: true,
            ssh_config_host: None,
            s3_region: "us-east-1".to_string(),
            s3_bucket: String::new(),
            s3_endpoint_override: None,
            s3_aws_profile: None,
            s3_iam_role_arn: String::new(),
            s3_iam_session_name: "rusmit-session".to_string(),
            s3_sts_endpoint: "https://sts.amazonaws.com".to_string(),
            s3_path_style: false,
            s3_secret_access_key: None,
            s3_session_token: None,
            b2_bucket: String::new(),
            b2_key_id: String::new(),
            b2_application_key: None,
            azure_mode: AzureStorageMode::Blob,
            azure_account: String::new(),
            azure_container_or_share: String::new(),
            azure_sas_or_key: None,
            swift_auth_mode: SwiftAuthMode::Auto,
            swift_tenant: String::new(),
            swift_region: String::new(),
            swift_container: String::new(),
            swift_api_key: None,
            oauth_client_id: String::new(),
            oauth_redirect_port: 8765,
            oauth_scopes: Vec::new(),
            oauth_access_token: None,
            oauth_refresh_token: None,
            oauth_token_expires_at: None,
        }
    }
}

impl fmt::Debug for ProtocolFormFields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtocolFormFields")
            .field("ftp_passive_mode", &self.ftp_passive_mode)
            .field("ftp_encoding", &self.ftp_encoding)
            .field("sftp_key_path", &self.sftp_key_path)
            .field("use_ssh_agent", &self.use_ssh_agent)
            .field("ssh_config_host", &self.ssh_config_host)
            .field("s3_region", &self.s3_region)
            .field("s3_bucket", &self.s3_bucket)
            .field("s3_endpoint_override", &self.s3_endpoint_override)
            .field("s3_aws_profile", &self.s3_aws_profile)
            .field("s3_iam_role_arn", &self.s3_iam_role_arn)
            .field("s3_iam_session_name", &self.s3_iam_session_name)
            .field("s3_sts_endpoint", &self.s3_sts_endpoint)
            .field("s3_path_style", &self.s3_path_style)
            .field(
                "s3_secret_access_key",
                &self.s3_secret_access_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "s3_session_token",
                &self.s3_session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("b2_bucket", &self.b2_bucket)
            .field("b2_key_id", &self.b2_key_id)
            .field(
                "b2_application_key",
                &self.b2_application_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("azure_mode", &self.azure_mode)
            .field("azure_account", &self.azure_account)
            .field("azure_container_or_share", &self.azure_container_or_share)
            .field(
                "azure_sas_or_key",
                &self.azure_sas_or_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("swift_auth_mode", &self.swift_auth_mode)
            .field("swift_tenant", &self.swift_tenant)
            .field("swift_region", &self.swift_region)
            .field("swift_container", &self.swift_container)
            .field(
                "swift_api_key",
                &self.swift_api_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("oauth_client_id", &self.oauth_client_id)
            .field("oauth_redirect_port", &self.oauth_redirect_port)
            .field("oauth_scopes", &self.oauth_scopes)
            .field(
                "oauth_access_token",
                &self.oauth_access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "oauth_refresh_token",
                &self.oauth_refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("oauth_token_expires_at", &self.oauth_token_expires_at)
            .finish()
    }
}

mod azure_mode_serde {
    use rusmit_protocols::AzureStorageMode;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &AzureStorageMode, s: S) -> Result<S::Ok, S::Error> {
        let name = match v {
            AzureStorageMode::Blob => "blob",
            AzureStorageMode::FileShares => "file_shares",
        };
        s.serialize_str(name)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<AzureStorageMode, D::Error> {
        let s = String::deserialize(d)?;
        match s.as_str() {
            "file_shares" => Ok(AzureStorageMode::FileShares),
            _ => Ok(AzureStorageMode::Blob),
        }
    }
}

mod swift_auth_serde {
    use rusmit_protocols::SwiftAuthMode;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &SwiftAuthMode, s: S) -> Result<S::Ok, S::Error> {
        let name = match v {
            SwiftAuthMode::Auto => "auto",
            SwiftAuthMode::AuthV1 => "auth_v1",
            SwiftAuthMode::KeystoneV3 => "keystone_v3",
        };
        s.serialize_str(name)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<SwiftAuthMode, D::Error> {
        let s = String::deserialize(d)?;
        match s.as_str() {
            "auth_v1" => Ok(SwiftAuthMode::AuthV1),
            "keystone_v3" => Ok(SwiftAuthMode::KeystoneV3),
            _ => Ok(SwiftAuthMode::Auto),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectSheetModel {
    pub protocol: ProtocolKind,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub initial_path: String,
    pub draft_dirty: bool,
    #[serde(skip)]
    pub password_or_token: Option<String>,
    pub ssh_key_path: Option<String>,
    #[serde(skip)]
    pub ssh_key_passphrase: Option<String>,
    pub trust_policy: TlsTrustPolicy,
    pub insecure_testbed: bool,
    pub save_to_favorites: bool,
    pub favorite_name: String,
    pub form_fields: ProtocolFormFields,
    pub validation_error: Option<String>,
    pub connecting: bool,
}

impl fmt::Debug for ConnectSheetModel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectSheetModel")
            .field("protocol", &self.protocol)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("initial_path", &self.initial_path)
            .field("draft_dirty", &self.draft_dirty)
            .field(
                "password_or_token",
                &self.password_or_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("ssh_key_path", &self.ssh_key_path)
            .field(
                "ssh_key_passphrase",
                &self.ssh_key_passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .field("trust_policy", &self.trust_policy)
            .field("insecure_testbed", &self.insecure_testbed)
            .field("save_to_favorites", &self.save_to_favorites)
            .field("favorite_name", &self.favorite_name)
            .field("form_fields", &self.form_fields)
            .field("validation_error", &self.validation_error)
            .field("connecting", &self.connecting)
            .finish()
    }
}

impl Default for ConnectSheetModel {
    fn default() -> Self {
        let protocol = ProtocolKind::Sftp;
        Self {
            protocol,
            host: String::new(),
            port: protocol.default_port(),
            username: String::new(),
            initial_path: "/".to_string(),
            draft_dirty: false,
            password_or_token: None,
            ssh_key_path: None,
            ssh_key_passphrase: None,
            trust_policy: TlsTrustPolicy::SystemRootsStrict,
            insecure_testbed: false,
            save_to_favorites: false,
            favorite_name: String::new(),
            form_fields: ProtocolFormFields::default(),
            validation_error: None,
            connecting: false,
        }
    }
}

pub const DEFAULT_B2_HOST: &str = rusmit_protocols::b2::DEFAULT_B2_HOST;

pub fn is_oauth_cloud_protocol(protocol: ProtocolKind) -> bool {
    matches!(
        protocol.family(),
        ProtocolFamily::GoogleDrive
            | ProtocolFamily::Dropbox
            | ProtocolFamily::Box
            | ProtocolFamily::OneDrive
    )
}

pub fn is_b2_protocol(protocol: ProtocolKind) -> bool {
    protocol == ProtocolKind::B2
}

pub fn is_explicit_b2_endpoint(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower == DEFAULT_B2_HOST
        || lower.ends_with(".backblazeb2.com")
        || lower == "127.0.0.1"
        || lower == "localhost"
        || lower == "::1"
}

pub fn b2_bucket_from_path(path: Option<&str>) -> Option<String> {
    let raw = path?.trim();
    let seg = raw.trim_start_matches('/').split('/').next()?;
    let trimmed = seg.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub fn normalize_b2_initial_path(bucket: &str, raw_path: &str) -> String {
    let clean_bucket = bucket.trim().trim_matches('/');
    let clean_raw = raw_path.trim();
    if clean_bucket.is_empty() {
        if clean_raw.is_empty() {
            "/".to_string()
        } else if clean_raw.starts_with('/') {
            clean_raw.to_string()
        } else {
            format!("/{clean_raw}")
        }
    } else if clean_raw.is_empty() || clean_raw == "/" {
        format!("/{clean_bucket}")
    } else {
        let prefixed = if clean_raw.starts_with('/') {
            clean_raw.to_string()
        } else {
            format!("/{clean_raw}")
        };
        let exact = format!("/{clean_bucket}");
        let under = format!("/{clean_bucket}/");
        if prefixed == exact || prefixed.starts_with(&under) {
            prefixed
        } else {
            format!("/{clean_bucket}{prefixed}")
        }
    }
}

impl ConnectSheetModel {
    pub fn clear_secrets(&mut self) {
        self.password_or_token = None;
        self.ssh_key_passphrase = None;
        self.form_fields.s3_secret_access_key = None;
        self.form_fields.s3_session_token = None;
        self.form_fields.b2_application_key = None;
        self.form_fields.azure_sas_or_key = None;
        self.form_fields.swift_api_key = None;
        self.form_fields.oauth_access_token = None;
        self.form_fields.oauth_refresh_token = None;
        self.form_fields.oauth_token_expires_at = None;
    }

    pub fn cancel_draft(&mut self) {
        self.clear_secrets();
        *self = Self::default();
    }

    pub fn set_protocol(&mut self, protocol: ProtocolKind) {
        let changed = self.protocol != protocol;
        self.protocol = protocol;
        self.port = protocol.default_port();
        if changed && !self.save_to_favorites {
            self.favorite_name.clear();
        }
        self.draft_dirty = true;
    }

    pub fn from_favorite(fav: &FavoriteRecord, secret: Option<String>) -> Self {
        Self::from_favorite_with_ssh_key(fav, secret, None)
    }

    pub fn from_favorite_with_ssh_key(
        fav: &FavoriteRecord,
        secret: Option<String>,
        ssh_key_path: Option<String>,
    ) -> Self {
        let clean_key = ssh_key_path
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let mut form_fields = ProtocolFormFields {
            sftp_key_path: clean_key.clone(),
            ..Default::default()
        };
        let is_oauth = is_oauth_cloud_protocol(fav.protocol);
        let is_b2 = is_b2_protocol(fav.protocol);
        let password_or_token = if is_oauth {
            if let Some(raw_secret) = secret {
                let trimmed = raw_secret.trim();
                if trimmed.starts_with('{')
                    && let Ok(token_set) = serde_json::from_str::<OAuthTokenSet>(trimmed)
                {
                    if let Some(cid) = token_set.client_id {
                        form_fields.oauth_client_id = cid;
                    }
                    if !token_set.access_token.is_empty() {
                        form_fields.oauth_access_token = Some(token_set.access_token);
                    }
                    form_fields.oauth_refresh_token = token_set.refresh_token;
                    form_fields.oauth_token_expires_at = token_set.expires_at;
                } else if !trimmed.is_empty() {
                    form_fields.oauth_access_token = Some(trimmed.to_string());
                }
            }
            None
        } else if is_b2 {
            form_fields.b2_key_id = fav.username.clone().unwrap_or_default();
            form_fields.b2_application_key = secret.filter(|s| !s.is_empty());
            form_fields.b2_bucket =
                b2_bucket_from_path(fav.initial_path.as_deref()).unwrap_or_default();
            None
        } else {
            secret
        };
        let host = if is_oauth {
            fav.protocol.family().canonical_id().to_string()
        } else if is_b2 {
            if is_explicit_b2_endpoint(&fav.host) {
                fav.host.trim().to_string()
            } else {
                DEFAULT_B2_HOST.to_string()
            }
        } else {
            fav.host.clone()
        };
        let username = if is_oauth {
            String::new()
        } else {
            fav.username.clone().unwrap_or_default()
        };
        Self {
            protocol: fav.protocol,
            host,
            port: fav.port,
            username,
            initial_path: fav.initial_path.clone().unwrap_or_else(|| "/".to_string()),
            draft_dirty: false,
            password_or_token,
            ssh_key_path: clean_key,
            favorite_name: fav.name.clone(),
            form_fields,
            ..Default::default()
        }
    }

    pub fn effective_secret(&self) -> Option<String> {
        if self.protocol.family() == ProtocolFamily::B2 {
            return self
                .form_fields
                .b2_application_key
                .as_ref()
                .filter(|s| !s.is_empty())
                .cloned();
        }
        if let Some(pw) = self.password_or_token.as_ref().filter(|s| !s.is_empty()) {
            return Some(pw.clone());
        }
        match self.protocol.family() {
            ProtocolFamily::S3 => self.form_fields.s3_secret_access_key.clone(),
            ProtocolFamily::B2 => self.form_fields.b2_application_key.clone(),
            ProtocolFamily::Azure => self.form_fields.azure_sas_or_key.clone(),
            ProtocolFamily::OpenStackSwift => self.form_fields.swift_api_key.clone(),
            ProtocolFamily::GoogleDrive
            | ProtocolFamily::Dropbox
            | ProtocolFamily::Box
            | ProtocolFamily::OneDrive => {
                let refresh = self
                    .form_fields
                    .oauth_refresh_token
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
                let client_id = crate::oauth_config::effective_oauth_client_id(
                    self.protocol,
                    &self.form_fields.oauth_client_id,
                );
                let access = self
                    .form_fields
                    .oauth_access_token
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
                if refresh.is_some() && !client_id.is_empty() {
                    let token_set = OAuthTokenSet {
                        access_token: access.clone().unwrap_or_default(),
                        refresh_token: refresh,
                        expires_at: self.form_fields.oauth_token_expires_at,
                        token_type: Some("bearer".to_string()),
                        scope: None,
                        client_id: Some(client_id),
                    };
                    if let Ok(serialized) = serde_json::to_string(&token_set) {
                        return Some(serialized);
                    }
                }
                access
            }
            _ => None,
        }
    }

    pub fn to_credentials(&self) -> RusmitResult<ConnectionCredentials> {
        let is_oauth = is_oauth_cloud_protocol(self.protocol);
        let is_b2 = is_b2_protocol(self.protocol);
        let host = self.host.trim();
        let effective_host = if is_oauth {
            self.protocol.family().canonical_id().to_string()
        } else if is_b2 {
            if is_explicit_b2_endpoint(host) {
                host.to_string()
            } else {
                DEFAULT_B2_HOST.to_string()
            }
        } else if !host.is_empty() {
            host.to_string()
        } else if self.protocol == ProtocolKind::Sftp
            && self
                .form_fields
                .ssh_config_host
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
        {
            self.form_fields
                .ssh_config_host
                .as_deref()
                .unwrap_or_default()
                .trim()
                .to_string()
        } else if let Some(ep) = self
            .form_fields
            .s3_endpoint_override
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            ep.trim().to_string()
        } else if self.protocol == ProtocolKind::Azure
            && !self.form_fields.azure_account.trim().is_empty()
        {
            format!("{}.blob.core.windows.net", self.form_fields.azure_account)
        } else {
            return Err(RusmitError::configuration_invalid(
                "host/endpoint must be non-empty",
            ));
        };

        let initial_path = if is_b2 {
            let normalized =
                normalize_b2_initial_path(&self.form_fields.b2_bucket, &self.initial_path);
            Some(VfsPath::parse(&normalized)?)
        } else if self.initial_path.trim().is_empty() {
            None
        } else {
            Some(VfsPath::parse(&self.initial_path)?)
        };

        let trust_policy = if self.insecure_testbed {
            TlsTrustPolicy::InsecureTestbedOnly
        } else {
            self.trust_policy.clone()
        };

        let username = if is_oauth {
            String::new()
        } else if is_b2 {
            self.form_fields.b2_key_id.trim().to_string()
        } else {
            self.username.trim().to_string()
        };

        Ok(ConnectionCredentials {
            protocol: self.protocol,
            host: effective_host,
            port: self.port,
            username,
            password_or_token: self.effective_secret(),
            initial_path,
            trust_policy,
        })
    }

    pub fn to_connection_options(&self) -> ConnectionOptions {
        let ssh_key_path = self
            .ssh_key_path
            .as_deref()
            .or(self.form_fields.sftp_key_path.as_deref())
            .and_then(normalize_ssh_key_path);
        let ssh_key_passphrase = self
            .ssh_key_passphrase
            .as_ref()
            .filter(|s| !s.is_empty())
            .cloned();
        let use_ssh_agent = if self.protocol == ProtocolKind::Sftp {
            Some(self.form_fields.use_ssh_agent)
        } else {
            None
        };
        let ssh_config_host = self
            .form_fields
            .ssh_config_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let s3_region = if matches!(self.protocol.family(), ProtocolFamily::S3)
            && !self.form_fields.s3_region.trim().is_empty()
        {
            Some(self.form_fields.s3_region.trim().to_string())
        } else {
            None
        };
        let s3_path_style = if matches!(self.protocol.family(), ProtocolFamily::S3) {
            Some(self.form_fields.s3_path_style)
        } else {
            None
        };
        let pinned_fingerprint = match &self.trust_policy {
            TlsTrustPolicy::AllowFingerprint {
                sha256_fingerprints,
            } => sha256_fingerprints.first().cloned(),
            _ => None,
        };

        ConnectionOptions {
            aws_profile: self.form_fields.s3_aws_profile.clone(),
            ssh_key_path,
            ssh_key_passphrase,
            use_ssh_agent,
            ssh_config_host,
            s3_region,
            s3_path_style,
            insecure_testbed: self.insecure_testbed,
            pinned_fingerprint,
            ..ConnectionOptions::default()
        }
    }

    pub fn s3_iam_config(&self) -> Option<S3IamConfig> {
        if self.protocol != ProtocolKind::S3IamRole
            || self.form_fields.s3_iam_role_arn.trim().is_empty()
        {
            return None;
        }
        Some(S3IamConfig::new(
            self.form_fields.s3_sts_endpoint.trim(),
            self.form_fields.s3_iam_role_arn.trim(),
            self.form_fields.s3_iam_session_name.trim(),
            self.form_fields.s3_region.trim(),
        ))
    }
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FavoritesEditorModel {
    pub records: Vec<FavoriteRecord>,
    pub selected_id: Option<Uuid>,
    pub draft_name: Option<String>,
    pub groups: Vec<FavoriteGroup>,
    pub selected_group_id: Option<Uuid>,
    pub draft_protocol: ProtocolKindDraft,
    pub draft_host: String,
    pub draft_port: u16,
    pub draft_username: String,
    pub draft_initial_path: String,
    #[serde(default)]
    pub ssh_key_path: Option<String>,
    #[serde(default)]
    pub ssh_key_paths: BTreeMap<Uuid, String>,
    #[serde(skip)]
    pub draft_secret: Option<String>,
    pub search_query: String,
    pub validation_error: Option<String>,
}

impl fmt::Debug for FavoritesEditorModel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FavoritesEditorModel")
            .field("records", &self.records)
            .field("selected_id", &self.selected_id)
            .field("draft_name", &self.draft_name)
            .field("groups", &self.groups)
            .field("selected_group_id", &self.selected_group_id)
            .field("draft_protocol", &self.draft_protocol)
            .field("draft_host", &self.draft_host)
            .field("draft_port", &self.draft_port)
            .field("draft_username", &self.draft_username)
            .field("draft_initial_path", &self.draft_initial_path)
            .field("ssh_key_path", &self.ssh_key_path)
            .field("ssh_key_paths", &self.ssh_key_paths)
            .field(
                "draft_secret",
                &self.draft_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("search_query", &self.search_query)
            .field("validation_error", &self.validation_error)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProtocolKindDraft(pub ProtocolKind);

impl Default for ProtocolKindDraft {
    fn default() -> Self {
        Self(ProtocolKind::Sftp)
    }
}

impl FavoritesEditorModel {
    pub fn clear_draft_secrets(&mut self) {
        self.draft_secret = None;
    }

    pub fn discard_draft(&mut self) {
        self.draft_name = None;
        self.draft_host.clear();
        self.draft_port = self.draft_protocol.0.default_port();
        self.draft_username.clear();
        self.draft_initial_path.clear();
        self.ssh_key_path = None;
        self.clear_draft_secrets();
        self.validation_error = None;
    }

    pub fn load_selected_into_draft(&mut self, id: Uuid) {
        self.selected_id = Some(id);
        if let Some(rec) = self.records.iter().find(|r| r.id == id) {
            self.draft_name = Some(rec.name.clone());
            self.draft_protocol = ProtocolKindDraft(rec.protocol);
            self.draft_host = rec.host.clone();
            self.draft_port = rec.port;
            self.draft_username = rec.username.clone().unwrap_or_default();
            self.draft_initial_path = rec.initial_path.clone().unwrap_or_default();
            self.ssh_key_path = self.ssh_key_paths.get(&id).cloned();
            self.selected_group_id = rec.group_id;
            self.draft_secret = None;
        }
    }

    pub fn set_favorite_ssh_key(&mut self, id: Uuid, path: Option<String>) {
        match path.map(|p| p.trim().to_string()).filter(|p| !p.is_empty()) {
            Some(clean) => {
                self.ssh_key_paths.insert(id, clean);
            }
            None => {
                self.ssh_key_paths.remove(&id);
            }
        }
    }

    pub fn favorite_ssh_key(&self, id: Uuid) -> Option<&str> {
        self.ssh_key_paths.get(&id).map(String::as_str)
    }

    pub fn apply_ssh_key_paths(&mut self, map: BTreeMap<Uuid, String>) {
        self.ssh_key_paths = map;
    }

    pub fn filtered_records(&self) -> Vec<&FavoriteRecord> {
        let q = self.search_query.trim().to_ascii_lowercase();
        self.records
            .iter()
            .filter(|r| {
                if let Some(gid) = self.selected_group_id {
                    if r.group_id != Some(gid) {
                        return false;
                    }
                }
                if q.is_empty() {
                    return true;
                }
                r.name.to_ascii_lowercase().contains(&q) || r.host.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServersViewModel {
    pub open: bool,
    pub favorites: Vec<FavoriteRecord>,
    pub groups: Vec<FavoriteGroup>,
    pub history: Vec<HistoryEntry>,
    pub bonjour: Vec<BonjourServiceRecord>,
    pub selected_family: Option<ProtocolFamily>,
    pub search_query: String,
    pub selected_favorite_id: Option<Uuid>,
    pub show_quick_connect: bool,
}

impl ServersViewModel {
    pub fn filtered_favorites(&self) -> Vec<&FavoriteRecord> {
        let q = self.search_query.trim().to_ascii_lowercase();
        self.favorites
            .iter()
            .filter(|f| {
                if let Some(fam) = self.selected_family {
                    if f.protocol.family() != fam {
                        return false;
                    }
                }
                if q.is_empty() {
                    true
                } else {
                    f.name.to_ascii_lowercase().contains(&q)
                        || f.host.to_ascii_lowercase().contains(&q)
                }
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewBucketModel {
    pub open: bool,
    pub protocol: ProtocolKind,
    pub bucket_name: String,
    pub region: String,
    pub acl: String,
    pub creating: bool,
    pub error: Option<String>,
}

impl Default for NewBucketModel {
    fn default() -> Self {
        Self {
            open: false,
            protocol: ProtocolKind::S3,
            bucket_name: String::new(),
            region: "us-east-1".to_string(),
            acl: "private".to_string(),
            creating: false,
            error: None,
        }
    }
}

impl NewBucketModel {
    pub fn validate(&self) -> RusmitResult<()> {
        let name = self.bucket_name.trim();
        if name.len() < 3 || name.len() > 63 {
            return Err(RusmitError::configuration_invalid(
                "bucket/container name must be 3..=63 characters",
            ));
        }
        if name.contains('/') || name.contains('\\') || name.contains(' ') {
            return Err(RusmitError::configuration_invalid(
                "bucket/container name cannot contain spaces or slashes",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwsRegionInfo {
    pub code: String,
    pub display_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct S3RegionsModel {
    pub open: bool,
    pub regions: Vec<AwsRegionInfo>,
    pub selected_region: String,
    pub filter: String,
}

impl Default for S3RegionsModel {
    fn default() -> Self {
        let regions = [
            ("us-east-1", "US East (N. Virginia)"),
            ("us-east-2", "US East (Ohio)"),
            ("us-west-1", "US West (N. California)"),
            ("us-west-2", "US West (Oregon)"),
            ("ca-central-1", "Canada (Central)"),
            ("eu-west-1", "Europe (Ireland)"),
            ("eu-west-2", "Europe (London)"),
            ("eu-central-1", "Europe (Frankfurt)"),
            ("eu-north-1", "Europe (Stockholm)"),
            ("ap-northeast-1", "Asia Pacific (Tokyo)"),
            ("ap-northeast-2", "Asia Pacific (Seoul)"),
            ("ap-southeast-1", "Asia Pacific (Singapore)"),
            ("ap-southeast-2", "Asia Pacific (Sydney)"),
            ("ap-south-1", "Asia Pacific (Mumbai)"),
            ("sa-east-1", "South America (Sao Paulo)"),
        ]
        .into_iter()
        .map(|(code, name)| AwsRegionInfo {
            code: code.to_string(),
            display_name: name.to_string(),
        })
        .collect();
        Self {
            open: false,
            regions,
            selected_region: "us-east-1".to_string(),
            filter: String::new(),
        }
    }
}

impl S3RegionsModel {
    pub fn filtered_regions(&self) -> Vec<&AwsRegionInfo> {
        let q = self.filter.trim().to_ascii_lowercase();
        if q.is_empty() {
            self.regions.iter().collect()
        } else {
            self.regions
                .iter()
                .filter(|r| {
                    r.code.to_ascii_lowercase().contains(&q)
                        || r.display_name.to_ascii_lowercase().contains(&q)
                })
                .collect()
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthSheetModel {
    pub open: bool,
    pub provider: ProtocolKind,
    pub auth_url: Option<String>,
    pub redirect_uri: String,
    pub state_token: String,
    #[serde(skip)]
    pub code_verifier: Option<String>,
    #[serde(skip)]
    pub auth_code: String,
    pub in_progress: bool,
    pub completed: bool,
    pub error: Option<String>,
}

impl fmt::Debug for OAuthSheetModel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthSheetModel")
            .field("open", &self.open)
            .field("provider", &self.provider)
            .field("auth_url", &self.auth_url)
            .field("redirect_uri", &self.redirect_uri)
            .field("state_token", &self.state_token)
            .field(
                "code_verifier",
                &self.code_verifier.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "auth_code",
                &if self.auth_code.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field("in_progress", &self.in_progress)
            .field("completed", &self.completed)
            .field("error", &self.error)
            .finish()
    }
}

impl Default for OAuthSheetModel {
    fn default() -> Self {
        Self {
            open: false,
            provider: ProtocolKind::GoogleDrive,
            auth_url: None,
            redirect_uri: "http://127.0.0.1:8765/callback".to_string(),
            state_token: String::new(),
            code_verifier: None,
            auth_code: String::new(),
            in_progress: false,
            completed: false,
            error: None,
        }
    }
}

impl OAuthSheetModel {
    pub fn clear_secrets(&mut self) {
        self.code_verifier = None;
        self.auth_code.clear();
    }

    pub fn reset(&mut self) {
        self.clear_secrets();
        self.auth_url = None;
        self.state_token.clear();
        self.in_progress = false;
        self.completed = false;
        self.error = None;
    }
}

pub fn normalize_ssh_key_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'').trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed == "~" {
        if let Some(home) = std::env::var_os("HOME") {
            return Some(PathBuf::from(home));
        }
    } else if let Some(rest) = trimmed.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return Some(PathBuf::from(home).join(rest));
        }
    }
    Some(PathBuf::from(trimmed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_sheet_protocol_switching_secrets_and_credentials_matrix() {
        let mut sheet = ConnectSheetModel {
            host: "edge.example.test".to_string(),
            username: "deploy".to_string(),
            ..Default::default()
        };
        let mut ports = Vec::new();
        for &pk in ProtocolKind::all_variants() {
            sheet.set_protocol(pk);
            ports.push((pk, sheet.port, sheet.draft_dirty));
        }
        assert_eq!(ports.len(), ProtocolKind::all_variants().len());
        assert!(
            ports
                .iter()
                .all(|(pk, p, dirty)| *p == pk.default_port() && *dirty)
        );
        assert_eq!(sheet.host, "edge.example.test");
        assert_eq!(sheet.username, "deploy");

        sheet.cancel_draft();
        assert_eq!(sheet.protocol, ProtocolKind::Sftp);
        assert!(sheet.host.is_empty());
        assert!(!sheet.draft_dirty);

        sheet.form_fields.s3_secret_access_key = Some("s3-sec-val".to_string());
        sheet.form_fields.b2_application_key = Some("b2-sec-val".to_string());
        sheet.form_fields.azure_sas_or_key = Some("az-sec-val".to_string());
        sheet.form_fields.swift_api_key = Some("sw-sec-val".to_string());
        sheet.form_fields.oauth_access_token = Some("oa-sec-val".to_string());

        let secret_matrix = [
            (ProtocolKind::S3, Some("s3-sec-val")),
            (ProtocolKind::DreamObjects, Some("s3-sec-val")),
            (ProtocolKind::B2, Some("b2-sec-val")),
            (ProtocolKind::Azure, Some("az-sec-val")),
            (ProtocolKind::OpenStackSwift, Some("sw-sec-val")),
            (ProtocolKind::GoogleDrive, Some("oa-sec-val")),
            (ProtocolKind::Dropbox, Some("oa-sec-val")),
            (ProtocolKind::FtpExplicitTls, None),
        ];
        for (pk, expected) in secret_matrix {
            sheet.set_protocol(pk);
            assert_eq!(sheet.effective_secret().as_deref(), expected);
        }
        sheet.password_or_token = Some("override-pw".to_string());
        assert_eq!(sheet.effective_secret().as_deref(), Some("override-pw"));
        sheet.clear_secrets();
        assert_eq!(sheet.effective_secret(), None);
    }

    #[test]
    fn connect_sheet_host_fallbacks_options_iam_and_serde_modes() {
        let mut sftp = ConnectSheetModel::default();
        assert!(sftp.to_credentials().is_err());
        sftp.form_fields.ssh_config_host = Some("  prod-bastion  ".to_string());
        sftp.initial_path = "   ".to_string();
        sftp.insecure_testbed = true;
        let sftp_creds = sftp.to_credentials().expect("sftp alias host");
        assert_eq!(sftp_creds.host, "prod-bastion");
        assert_eq!(sftp_creds.initial_path, None);
        assert_eq!(sftp_creds.trust_policy, TlsTrustPolicy::InsecureTestbedOnly);

        let mut s3 = ConnectSheetModel::default();
        s3.set_protocol(ProtocolKind::S3IamRole);
        s3.form_fields.s3_endpoint_override = Some("https://s3.custom.test".to_string());
        s3.form_fields.s3_region = "eu-west-1".to_string();
        s3.form_fields.s3_path_style = true;
        assert!(s3.s3_iam_config().is_none());
        s3.form_fields.s3_iam_role_arn = "arn:aws:iam::123456789012:role/CleanRole".to_string();
        assert_eq!(
            s3.to_credentials().expect("s3 endpoint").host,
            "https://s3.custom.test"
        );
        assert!(s3.s3_iam_config().is_some());
        let s3_opts = s3.to_connection_options();
        assert_eq!(s3_opts.s3_region.as_deref(), Some("eu-west-1"));
        assert_eq!(s3_opts.s3_path_style, Some(true));
        assert_eq!(s3_opts.use_ssh_agent, None);

        let mut az = ConnectSheetModel::default();
        az.set_protocol(ProtocolKind::Azure);
        assert!(az.to_credentials().is_err());
        az.form_fields.azure_account = "teamvault".to_string();
        az.form_fields.azure_mode = AzureStorageMode::FileShares;
        az.form_fields.swift_auth_mode = SwiftAuthMode::KeystoneV3;
        az.trust_policy = TlsTrustPolicy::allow_fingerprint("SHA256:pin123");
        assert_eq!(
            az.to_credentials().expect("azure host").host,
            "teamvault.blob.core.windows.net"
        );
        assert_eq!(
            az.to_connection_options().pinned_fingerprint.as_deref(),
            Some("SHA256:pin123")
        );

        let json = serde_json::to_string(&az.form_fields).expect("serialize form_fields");
        let decoded: ProtocolFormFields = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded.azure_mode, AzureStorageMode::FileShares);
        assert_eq!(decoded.swift_auth_mode, SwiftAuthMode::KeystoneV3);

        let mut oauth = ConnectSheetModel::default();
        oauth.set_protocol(ProtocolKind::OneDrive);
        assert_eq!(oauth.to_credentials().expect("oauth host").host, "onedrive");
    }

    #[test]
    fn favorites_editor_servers_view_and_ssh_path_normalization() {
        let grp = FavoriteGroup::new("Prod", None).expect("group");
        let mut fav_sftp =
            FavoriteRecord::new("Prod SFTP", ProtocolKind::Sftp, "sftp.example.test");
        fav_sftp.group_id = Some(grp.id);
        fav_sftp.username = Some("ubuntu".to_string());
        let fav_s3 = FavoriteRecord::new("Assets Bucket", ProtocolKind::S3, "s3.example.test");

        let mut ed = FavoritesEditorModel {
            records: vec![fav_sftp.clone(), fav_s3.clone()],
            groups: vec![grp.clone()],
            ..Default::default()
        };
        let mut map = BTreeMap::new();
        map.insert(fav_sftp.id, "/keys/base_key".to_string());
        ed.apply_ssh_key_paths(map);
        assert_eq!(ed.favorite_ssh_key(fav_sftp.id), Some("/keys/base_key"));

        ed.set_favorite_ssh_key(
            fav_sftp.id,
            Some("  /Users/dev/.ssh/id_ed25519  ".to_string()),
        );
        assert_eq!(
            ed.favorite_ssh_key(fav_sftp.id),
            Some("/Users/dev/.ssh/id_ed25519")
        );
        ed.load_selected_into_draft(fav_sftp.id);
        assert_eq!(ed.draft_name.as_deref(), Some("Prod SFTP"));
        assert_eq!(ed.selected_group_id, Some(grp.id));
        assert_eq!(ed.filtered_records().len(), 1);

        ed.selected_group_id = None;
        ed.search_query = "assets".to_string();
        assert_eq!(ed.filtered_records().len(), 1);

        let from_fav = ConnectSheetModel::from_favorite(&fav_sftp, Some("fav-pw".to_string()));
        assert_eq!(from_fav.host, "sftp.example.test");
        assert_eq!(from_fav.effective_secret().as_deref(), Some("fav-pw"));

        ed.set_favorite_ssh_key(fav_sftp.id, Some("   ".to_string()));
        assert_eq!(ed.favorite_ssh_key(fav_sftp.id), None);
        ed.draft_secret = Some("TEMP_SECRET".to_string());
        ed.discard_draft();
        assert!(ed.draft_secret.is_none());
        assert!(ed.draft_host.is_empty());

        let srv = ServersViewModel {
            favorites: vec![fav_sftp, fav_s3],
            selected_family: Some(ProtocolFamily::S3),
            search_query: "s3.example".to_string(),
            ..Default::default()
        };
        assert_eq!(srv.filtered_favorites().len(), 1);

        assert_eq!(normalize_ssh_key_path("  \"\" "), None);
        assert_eq!(
            normalize_ssh_key_path(" '/opt/keys/id_ed25519' "),
            Some(PathBuf::from("/opt/keys/id_ed25519"))
        );
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            assert_eq!(normalize_ssh_key_path("~"), Some(home.clone()));
            assert_eq!(
                normalize_ssh_key_path("~/ssh/key_a"),
                Some(home.join("ssh/key_a"))
            );
        }
    }

    #[test]
    fn bucket_validation_s3_regions_and_oauth_certificate_prompt_models() {
        let valid_bucket = NewBucketModel {
            bucket_name: "clean-artifacts-2026".to_string(),
            ..Default::default()
        };
        assert!(valid_bucket.validate().is_ok());
        for bad in [
            "ab",
            &"x".repeat(64),
            "has space",
            "has/slash",
            "has\\backslash",
        ] {
            let m = NewBucketModel {
                bucket_name: bad.to_string(),
                ..Default::default()
            };
            assert!(m.validate().is_err(), "bucket '{bad}' should fail");
        }

        let mut regions = S3RegionsModel::default();
        assert_eq!(regions.filtered_regions().len(), 15);
        regions.filter = "tokyo".to_string();
        assert_eq!(regions.filtered_regions().len(), 1);
        assert_eq!(regions.filtered_regions()[0].code, "ap-northeast-1");
        regions.filter = "EU-WEST".to_string();
        assert_eq!(regions.filtered_regions().len(), 2);

        let mut oauth = OAuthSheetModel {
            auth_url: Some("https://auth.example.test".to_string()),
            state_token: "st-1".to_string(),
            code_verifier: Some("SECRET_PKCE_VERIFIER".to_string()),
            auth_code: "SECRET_OAUTH_CODE".to_string(),
            in_progress: true,
            completed: true,
            ..Default::default()
        };
        let dbg = format!("{oauth:?}");
        let json = serde_json::to_string(&oauth).expect("oauth json");
        assert!(!dbg.contains("SECRET_PKCE_VERIFIER") && !dbg.contains("SECRET_OAUTH_CODE"));
        assert!(!json.contains("SECRET_PKCE_VERIFIER") && !json.contains("SECRET_OAUTH_CODE"));
        oauth.reset();
        assert!(!oauth.in_progress && !oauth.completed && oauth.auth_code.is_empty());

        let cert = super::super::tools::CertificateSheetModel {
            sha256_fingerprint: "SHA256:certfp".to_string(),
            ..Default::default()
        };
        assert_eq!(
            cert.accept_policy(),
            TlsTrustPolicy::allow_fingerprint("SHA256:certfp")
        );
        assert_eq!(
            super::super::tools::CertificateSheetModel::default().accept_policy(),
            TlsTrustPolicy::SystemRootsStrict
        );
        assert_eq!(
            super::super::tools::parse_unknown_ssh_host_key_error(
                "unknown SSH host key SHA256:AbCdEf123 for [::1]:2222 rejected",
                "fallback.test",
                22,
            ),
            Some(("SHA256:AbCdEf123".to_string(), "::1".to_string(), 2222))
        );
    }

    #[test]
    fn dropbox_oauth_token_bundle_and_stale_host_isolation() {
        // Dropbox OAuth2 refreshable token bundle serialization & favorite round-trip
        let mut dbx_sheet = ConnectSheetModel::default();
        dbx_sheet.set_protocol(ProtocolKind::Dropbox);
        dbx_sheet.form_fields.oauth_client_id = "dbx_key_99".to_string();
        dbx_sheet.form_fields.oauth_access_token = Some("dbx_acc_1".to_string());
        dbx_sheet.form_fields.oauth_refresh_token = Some("dbx_ref_1".to_string());
        let serialized = dbx_sheet.effective_secret().expect("serialized token set");
        assert!(serialized.starts_with('{'));
        let parsed: OAuthTokenSet = serde_json::from_str(&serialized).expect("json token set");
        assert_eq!(parsed.access_token, "dbx_acc_1");
        assert_eq!(parsed.refresh_token.as_deref(), Some("dbx_ref_1"));
        assert_eq!(parsed.client_id.as_deref(), Some("dbx_key_99"));

        let dbx_fav = FavoriteRecord::new("My Dropbox", ProtocolKind::Dropbox, "dropbox");
        let restored = ConnectSheetModel::from_favorite(&dbx_fav, Some(serialized));
        assert_eq!(restored.form_fields.oauth_client_id, "dbx_key_99");
        assert_eq!(
            restored.form_fields.oauth_access_token.as_deref(),
            Some("dbx_acc_1")
        );
        assert_eq!(
            restored.form_fields.oauth_refresh_token.as_deref(),
            Some("dbx_ref_1")
        );
        assert!(restored.password_or_token.is_none());

        // Switching from an SFTP server to Dropbox must never leak stale SFTP host/username into credentials
        let mut stale_sftp = ConnectSheetModel {
            protocol: ProtocolKind::Sftp,
            host: "oci".to_string(),
            username: "ubuntu".to_string(),
            favorite_name: "oci".to_string(),
            ..Default::default()
        };
        stale_sftp.set_protocol(ProtocolKind::Dropbox);
        assert!(stale_sftp.favorite_name.is_empty());
        let dbx_creds = stale_sftp.to_credentials().expect("dropbox creds");
        assert_eq!(dbx_creds.host, "dropbox");
        assert!(dbx_creds.username.is_empty());

        let legacy_bad_fav = FavoriteRecord::new("dropbox", ProtocolKind::Dropbox, "oci");
        let normalized = ConnectSheetModel::from_favorite(&legacy_bad_fav, None);
        assert_eq!(normalized.host, "dropbox");
        assert_eq!(normalized.favorite_name, "dropbox");
    }

    #[test]
    fn b2_credentials_stale_host_and_favorite_roundtrip() {
        // Switching from SFTP to B2 without filling B2 fields must never leak SFTP username/password
        let mut stale_empty_b2 = ConnectSheetModel {
            protocol: ProtocolKind::Sftp,
            host: "oci".to_string(),
            username: "ubuntu".to_string(),
            password_or_token: Some("stale-sftp-pw".to_string()),
            ..Default::default()
        };
        stale_empty_b2.set_protocol(ProtocolKind::B2);
        let empty_b2_creds = stale_empty_b2.to_credentials().expect("empty b2 creds");
        assert_eq!(empty_b2_creds.host, DEFAULT_B2_HOST);
        assert!(empty_b2_creds.username.is_empty());
        assert!(empty_b2_creds.password_or_token.is_none());

        let mut stale_to_b2 = ConnectSheetModel {
            protocol: ProtocolKind::Sftp,
            host: "oci".to_string(),
            username: "ubuntu".to_string(),
            password_or_token: Some("stale-sftp-pw".to_string()),
            ..Default::default()
        };
        stale_to_b2.set_protocol(ProtocolKind::B2);
        stale_to_b2.form_fields.b2_key_id = "005key123".to_string();
        stale_to_b2.form_fields.b2_application_key = Some("K005secret".to_string());
        stale_to_b2.form_fields.b2_bucket = "media-backup".to_string();
        let b2_creds = stale_to_b2.to_credentials().expect("b2 creds");
        assert_eq!(b2_creds.host, DEFAULT_B2_HOST);
        assert_eq!(b2_creds.username, "005key123");
        assert_eq!(b2_creds.password_or_token.as_deref(), Some("K005secret"));
        assert_eq!(
            b2_creds.initial_path.as_ref().map(|p| p.as_str()),
            Some("/media-backup")
        );

        let mut b2_fav = FavoriteRecord::new("B2 Media", ProtocolKind::B2, DEFAULT_B2_HOST);
        b2_fav.username = Some("005key123".to_string());
        b2_fav.initial_path = Some("/media-backup/2026".to_string());
        let restored_b2 = ConnectSheetModel::from_favorite(&b2_fav, Some("K005secret".to_string()));
        assert_eq!(restored_b2.host, DEFAULT_B2_HOST);
        assert_eq!(restored_b2.form_fields.b2_key_id, "005key123");
        assert_eq!(
            restored_b2.form_fields.b2_application_key.as_deref(),
            Some("K005secret")
        );
        assert_eq!(restored_b2.form_fields.b2_bucket, "media-backup");
        assert_eq!(
            restored_b2
                .to_credentials()
                .expect("restored b2 creds")
                .initial_path
                .as_ref()
                .map(|p| p.as_str()),
            Some("/media-backup/2026")
        );

        let mut local_b2 = ConnectSheetModel::default();
        local_b2.set_protocol(ProtocolKind::B2);
        local_b2.host = "http://127.0.0.1:9100".to_string();
        local_b2.form_fields.b2_key_id = "local_key".to_string();
        assert_eq!(
            local_b2.to_credentials().expect("local b2").host,
            "http://127.0.0.1:9100"
        );
    }
}
