use rusmit_core::{RusmitError, RusmitResult, TlsTrustPolicy};
use rusmit_favorites::{BonjourServiceRecord, FavoriteGroup, FavoriteRecord, HistoryEntry};
use rusmit_protocols::{
    AzureStorageMode, ConnectionCredentials, ConnectionOptions, ProtocolFamily, ProtocolKind,
    S3IamConfig, SwiftAuthMode,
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
    }

    pub fn cancel_draft(&mut self) {
        self.clear_secrets();
        *self = Self::default();
    }

    pub fn set_protocol(&mut self, protocol: ProtocolKind) {
        self.protocol = protocol;
        self.port = protocol.default_port();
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
        let form_fields = ProtocolFormFields {
            sftp_key_path: clean_key.clone(),
            ..Default::default()
        };
        Self {
            protocol: fav.protocol,
            host: fav.host.clone(),
            port: fav.port,
            username: fav.username.clone().unwrap_or_default(),
            initial_path: fav.initial_path.clone().unwrap_or_else(|| "/".to_string()),
            draft_dirty: false,
            password_or_token: secret,
            ssh_key_path: clean_key,
            favorite_name: fav.name.clone(),
            form_fields,
            ..Default::default()
        }
    }

    pub fn effective_secret(&self) -> Option<String> {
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
            | ProtocolFamily::OneDrive => self.form_fields.oauth_access_token.clone(),
            _ => None,
        }
    }

    pub fn to_credentials(&self) -> RusmitResult<ConnectionCredentials> {
        let host = self.host.trim();
        let effective_host = if !host.is_empty() {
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
        } else if matches!(
            self.protocol.family(),
            ProtocolFamily::GoogleDrive
                | ProtocolFamily::Dropbox
                | ProtocolFamily::Box
                | ProtocolFamily::OneDrive
        ) {
            self.protocol.family().canonical_id().to_string()
        } else {
            return Err(RusmitError::configuration_invalid(
                "host/endpoint must be non-empty",
            ));
        };

        let initial_path = if self.initial_path.trim().is_empty() {
            None
        } else {
            Some(VfsPath::parse(&self.initial_path)?)
        };

        let trust_policy = if self.insecure_testbed {
            TlsTrustPolicy::InsecureTestbedOnly
        } else {
            self.trust_policy.clone()
        };

        Ok(ConnectionCredentials {
            protocol: self.protocol,
            host: effective_host,
            port: self.port,
            username: self.username.trim().to_string(),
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
    fn favorites_ssh_key_and_connect_sheet_secret_cleanup() {
        let fav = FavoriteRecord::new("Prod SFTP", ProtocolKind::Sftp, "sftp.example.test");
        let fav_id = fav.id;

        let mut ed = FavoritesEditorModel {
            records: vec![fav.clone()],
            ..Default::default()
        };
        ed.set_favorite_ssh_key(fav_id, Some("/Users/dev/.ssh/id_ed25519".to_string()));
        ed.load_selected_into_draft(fav_id);
        assert_eq!(
            ed.ssh_key_path.as_deref(),
            Some("/Users/dev/.ssh/id_ed25519")
        );

        ed.draft_secret = Some("TEMP_SECRET".to_string());
        ed.clear_draft_secrets();
        assert!(ed.draft_secret.is_none());

        let mut connect = ConnectSheetModel::from_favorite_with_ssh_key(
            &fav,
            Some("PW_SECRET".to_string()),
            ed.ssh_key_path.clone(),
        );
        assert_eq!(
            connect.ssh_key_path.as_deref(),
            Some("/Users/dev/.ssh/id_ed25519")
        );
        assert_eq!(
            connect.form_fields.sftp_key_path.as_deref(),
            Some("/Users/dev/.ssh/id_ed25519")
        );
        connect.ssh_key_passphrase = Some("KEY_PW".to_string());
        connect.form_fields.s3_secret_access_key = Some("S3_SEC".to_string());
        connect.clear_secrets();
        assert!(connect.password_or_token.is_none());
        assert!(connect.ssh_key_passphrase.is_none());
        assert!(connect.form_fields.s3_secret_access_key.is_none());
    }
}
