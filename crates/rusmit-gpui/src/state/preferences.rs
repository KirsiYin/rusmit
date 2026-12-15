use rusmit_core::{DeadlinePolicy, RusmitError, RusmitResult, SkipRule, SkipRuleKind};
use rusmit_protocols::ConnectionOptions;
use rusmit_ssh::{EcdsaCurveKind, SshKeyType};
use rusmit_sync::{KdfAlgorithm, SyncVaultBackend};
use rusmit_vfs::ConflictMode;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreferenceTab {
    #[default]
    General,
    Files,
    Keys,
    Transfers,
    Cloud,
    Rules,
    Advanced,
    SyncVault,
}

impl PreferenceTab {
    pub const ALL: [Self; 8] = [
        Self::General,
        Self::Files,
        Self::Keys,
        Self::Transfers,
        Self::Cloud,
        Self::Rules,
        Self::Advanced,
        Self::SyncVault,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Self::General => "General",
            Self::Files => "Files",
            Self::Keys => "Keys",
            Self::Transfers => "Transfers",
            Self::Cloud => "Cloud",
            Self::Rules => "Rules",
            Self::Advanced => "Advanced",
            Self::SyncVault => "Sync Vault",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoubleClickAction {
    #[default]
    Transfer,
    Edit,
    QuickLook,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FontChoice {
    pub family: String,
    pub size_pt: u16,
}

impl Default for FontChoice {
    fn default() -> Self {
        Self {
            family: "SF Mono".to_string(),
            size_pt: 13,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyEntry {
    pub label: String,
    pub path: Option<PathBuf>,
    pub key_type: SshKeyType,
    pub fingerprint_sha256: String,
    pub public_key_openssh: String,
    pub encrypted: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyGenerationDraft {
    pub key_type: SshKeyType,
    pub rsa_bits: usize,
    pub ecdsa_curve_bits: u16,
    pub comment: String,
    #[serde(skip)]
    pub passphrase: String,
    pub output_filename: String,
}

impl Default for KeyGenerationDraft {
    fn default() -> Self {
        Self {
            key_type: SshKeyType::Ed25519,
            rsa_bits: 4096,
            ecdsa_curve_bits: 256,
            comment: "rusmit".to_string(),
            passphrase: String::new(),
            output_filename: "id_ed25519".to_string(),
        }
    }
}

impl KeyGenerationDraft {
    pub fn ecdsa_curve(&self) -> EcdsaCurveKind {
        if self.ecdsa_curve_bits >= 384 {
            EcdsaCurveKind::NistP384
        } else {
            EcdsaCurveKind::NistP256
        }
    }
}

impl fmt::Debug for KeyGenerationDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyGenerationDraft")
            .field("key_type", &self.key_type)
            .field("rsa_bits", &self.rsa_bits)
            .field("ecdsa_curve_bits", &self.ecdsa_curve_bits)
            .field("comment", &self.comment)
            .field("passphrase", &"[REDACTED]")
            .field("output_filename", &self.output_filename)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreferencesModel {
    pub open: bool,
    pub active_tab: PreferenceTab,
    // General
    pub theme: ThemeMode,
    pub default_local_path: String,
    pub open_new_tab_on_connect: bool,
    pub show_places_bar: bool,
    pub confirm_quit_with_active_transfers: bool,
    pub editor_font: FontChoice,
    // Files
    pub custom_editors: BTreeMap<String, String>,
    pub show_hidden_files_default: bool,
    pub preserve_modtime: bool,
    pub double_click_action: DoubleClickAction,
    // Keys
    pub ssh_keys: Vec<SshKeyEntry>,
    pub selected_key_index: Option<usize>,
    pub key_gen_draft: KeyGenerationDraft,
    pub ssh_config_path: Option<String>,
    // Transfers
    pub max_concurrent_transfers: usize,
    pub max_retries: u32,
    pub prefer_fxp: bool,
    pub default_conflict_mode: ConflictMode,
    pub throttle_enabled: bool,
    pub upload_limit_kbps: u64,
    pub download_limit_kbps: u64,
    // Cloud
    pub default_s3_region: String,
    pub s3_custom_headers: Vec<(String, String)>,
    pub s3_storage_class: String,
    // Rules
    pub skip_rules: Vec<SkipRule>,
    pub rules_enabled: bool,
    // Advanced
    pub keep_alive_secs: u64,
    pub connect_timeout_secs: u64,
    pub io_timeout_secs: u64,
    #[serde(default)]
    pub proxy_enabled: bool,
    pub proxy_host: String,
    pub proxy_port: Option<u16>,
    pub proxy_username: String,
    #[serde(skip)]
    pub proxy_password: Option<String>,
    pub transcript_max_entries: usize,
    // Sync Vault (user-owned LocalVault / GitRepository / S3Bucket / UserFolder)
    pub vault_backend: SyncVaultBackend,
    pub kdf: KdfAlgorithm,
    pub vault_key_id: String,
    #[serde(skip)]
    pub vault_passphrase: Option<String>,
    pub vault_s3_access_key: String,
    #[serde(skip)]
    pub vault_s3_secret_key: Option<String>,
    pub vault_s3_region: String,
    pub vault_revision: u64,
    pub sync_reset_confirm_open: bool,
    pub last_vault_error: Option<String>,
}

impl Default for PreferencesModel {
    fn default() -> Self {
        Self {
            open: false,
            active_tab: PreferenceTab::General,
            theme: ThemeMode::System,
            default_local_path: std::env::temp_dir().to_string_lossy().into_owned(),
            open_new_tab_on_connect: true,
            show_places_bar: true,
            confirm_quit_with_active_transfers: true,
            editor_font: FontChoice::default(),
            custom_editors: BTreeMap::new(),
            show_hidden_files_default: false,
            preserve_modtime: true,
            double_click_action: DoubleClickAction::Transfer,
            ssh_keys: Vec::new(),
            selected_key_index: None,
            key_gen_draft: KeyGenerationDraft::default(),
            ssh_config_path: None,
            max_concurrent_transfers: 4,
            max_retries: 2,
            prefer_fxp: true,
            default_conflict_mode: ConflictMode::Ask,
            throttle_enabled: false,
            upload_limit_kbps: 0,
            download_limit_kbps: 0,
            default_s3_region: "us-east-1".to_string(),
            s3_custom_headers: Vec::new(),
            s3_storage_class: "STANDARD".to_string(),
            skip_rules: vec![SkipRule {
                name: "Skip .DS_Store".to_string(),
                enabled: true,
                rule: SkipRuleKind::Glob {
                    pattern: ".DS_Store".to_string(),
                },
            }],
            rules_enabled: true,
            keep_alive_secs: 60,
            connect_timeout_secs: 15,
            io_timeout_secs: 60,
            proxy_enabled: false,
            proxy_host: String::new(),
            proxy_port: None,
            proxy_username: String::new(),
            proxy_password: None,
            transcript_max_entries: 1000,
            vault_backend: SyncVaultBackend::LocalVault {
                path: std::env::temp_dir()
                    .join("rusmit-vault")
                    .to_string_lossy()
                    .into_owned(),
            },
            kdf: KdfAlgorithm::default(),
            vault_key_id: "default-vault-key".to_string(),
            vault_passphrase: None,
            vault_s3_access_key: String::new(),
            vault_s3_secret_key: None,
            vault_s3_region: "us-east-1".to_string(),
            vault_revision: 0,
            sync_reset_confirm_open: false,
            last_vault_error: None,
        }
    }
}

impl fmt::Debug for PreferencesModel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreferencesModel")
            .field("open", &self.open)
            .field("active_tab", &self.active_tab)
            .field("theme", &self.theme)
            .field("default_local_path", &self.default_local_path)
            .field("open_new_tab_on_connect", &self.open_new_tab_on_connect)
            .field("show_places_bar", &self.show_places_bar)
            .field(
                "confirm_quit_with_active_transfers",
                &self.confirm_quit_with_active_transfers,
            )
            .field("editor_font", &self.editor_font)
            .field("custom_editors", &self.custom_editors)
            .field("show_hidden_files_default", &self.show_hidden_files_default)
            .field("preserve_modtime", &self.preserve_modtime)
            .field("double_click_action", &self.double_click_action)
            .field("ssh_keys", &self.ssh_keys)
            .field("selected_key_index", &self.selected_key_index)
            .field("key_gen_draft", &self.key_gen_draft)
            .field("ssh_config_path", &self.ssh_config_path)
            .field("max_concurrent_transfers", &self.max_concurrent_transfers)
            .field("max_retries", &self.max_retries)
            .field("prefer_fxp", &self.prefer_fxp)
            .field("default_conflict_mode", &self.default_conflict_mode)
            .field("throttle_enabled", &self.throttle_enabled)
            .field("upload_limit_kbps", &self.upload_limit_kbps)
            .field("download_limit_kbps", &self.download_limit_kbps)
            .field("default_s3_region", &self.default_s3_region)
            .field("s3_custom_headers", &self.s3_custom_headers)
            .field("s3_storage_class", &self.s3_storage_class)
            .field("skip_rules", &self.skip_rules)
            .field("rules_enabled", &self.rules_enabled)
            .field("keep_alive_secs", &self.keep_alive_secs)
            .field("connect_timeout_secs", &self.connect_timeout_secs)
            .field("io_timeout_secs", &self.io_timeout_secs)
            .field("proxy_enabled", &self.proxy_enabled)
            .field("proxy_host", &self.proxy_host)
            .field("proxy_port", &self.proxy_port)
            .field("proxy_username", &self.proxy_username)
            .field(
                "proxy_password",
                &self.proxy_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("transcript_max_entries", &self.transcript_max_entries)
            .field("vault_backend", &self.vault_backend)
            .field("kdf", &self.kdf)
            .field("vault_key_id", &self.vault_key_id)
            .field(
                "vault_passphrase",
                &self.vault_passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .field("vault_s3_access_key", &self.vault_s3_access_key)
            .field(
                "vault_s3_secret_key",
                &self.vault_s3_secret_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("vault_s3_region", &self.vault_s3_region)
            .field("vault_revision", &self.vault_revision)
            .field("sync_reset_confirm_open", &self.sync_reset_confirm_open)
            .field("last_vault_error", &self.last_vault_error)
            .finish()
    }
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxySettings {
    pub enabled: bool,
    pub host: String,
    pub port: Option<u16>,
    pub username: String,
    #[serde(skip)]
    pub password: Option<String>,
}

impl fmt::Debug for ProxySettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxySettings")
            .field("enabled", &self.enabled)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl ProxySettings {
    pub fn validate(&self) -> RusmitResult<()> {
        if self.enabled && self.host.trim().is_empty() {
            return Err(RusmitError::configuration_invalid(
                "proxy host must be non-empty when proxy is enabled",
            ));
        }
        Ok(())
    }
}

impl PreferencesModel {
    pub fn validate_vault(&self) -> RusmitResult<()> {
        self.vault_backend.validate()?;
        self.kdf.validate()
    }

    pub fn deadline_policy(&self) -> DeadlinePolicy {
        DeadlinePolicy::new(
            Duration::from_secs(self.connect_timeout_secs.max(1)),
            Duration::from_secs(self.io_timeout_secs.max(1)),
        )
    }

    pub fn to_connection_options(&self) -> ConnectionOptions {
        ConnectionOptions {
            deadline_policy: self.deadline_policy(),
            ssh_config_path: self
                .ssh_config_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
            ..ConnectionOptions::default()
        }
    }

    pub fn proxy_settings(&self) -> ProxySettings {
        ProxySettings {
            enabled: self.proxy_enabled,
            host: self.proxy_host.trim().to_string(),
            port: self.proxy_port,
            username: self.proxy_username.clone(),
            password: self.proxy_password.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirstLaunchModel {
    pub open: bool,
    pub step: usize,
    pub total_steps: usize,
    pub show_on_startup: bool,
}

impl Default for FirstLaunchModel {
    fn default() -> Self {
        Self {
            open: false,
            step: 0,
            total_steps: 3,
            show_on_startup: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcknowledgmentEntry {
    pub component: String,
    pub license: String,
    pub notice: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AboutModel {
    pub about_open: bool,
    pub acknowledgments_open: bool,
    pub app_name: String,
    pub version: String,
    pub build: String,
    pub acknowledgments: Vec<AcknowledgmentEntry>,
}

impl Default for AboutModel {
    fn default() -> Self {
        Self {
            about_open: false,
            acknowledgments_open: false,
            app_name: "Rusmit".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            build: "1".to_string(),
            acknowledgments: vec![
                AcknowledgmentEntry {
                    component: "GPUI".to_string(),
                    license: "Apache-2.0".to_string(),
                    notice: "GPU-accelerated UI framework for Rust".to_string(),
                },
                AcknowledgmentEntry {
                    component: "russh / russh-sftp".to_string(),
                    license: "Apache-2.0".to_string(),
                    notice: "Pure-Rust SSH2 and SFTP protocol implementation".to_string(),
                },
                AcknowledgmentEntry {
                    component: "rustls".to_string(),
                    license: "Apache-2.0 / ISC / MIT".to_string(),
                    notice: "Modern TLS library in Rust".to_string(),
                },
                AcknowledgmentEntry {
                    component: "tokio".to_string(),
                    license: "MIT".to_string(),
                    notice: "Asynchronous runtime for Rust".to_string(),
                },
            ],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preferences_defaults_tabs_themes_curves_and_transfer_options() {
        let titles: Vec<&str> = PreferenceTab::ALL.into_iter().map(|t| t.title()).collect();
        assert_eq!(
            titles,
            vec![
                "General",
                "Files",
                "Keys",
                "Transfers",
                "Cloud",
                "Rules",
                "Advanced",
                "Sync Vault",
            ]
        );

        let mut prefs = PreferencesModel::default();
        assert_eq!(prefs.theme, ThemeMode::System);
        assert_eq!(prefs.double_click_action, DoubleClickAction::Transfer);
        assert_eq!(prefs.max_concurrent_transfers, 4);
        assert_eq!(prefs.max_retries, 2);
        assert!(prefs.prefer_fxp && prefs.rules_enabled && !prefs.throttle_enabled);
        assert_eq!(prefs.default_conflict_mode, ConflictMode::Ask);
        assert_eq!(prefs.skip_rules.len(), 1);

        prefs.theme = ThemeMode::Light;
        assert_eq!(prefs.theme, ThemeMode::Light);
        prefs.theme = ThemeMode::Dark;
        assert_eq!(prefs.theme, ThemeMode::Dark);

        let curves: Vec<EcdsaCurveKind> = [256u16, 384, 521]
            .into_iter()
            .map(|bits| {
                KeyGenerationDraft {
                    ecdsa_curve_bits: bits,
                    ..Default::default()
                }
                .ecdsa_curve()
            })
            .collect();
        assert_eq!(
            curves,
            vec![
                EcdsaCurveKind::NistP256,
                EcdsaCurveKind::NistP384,
                EcdsaCurveKind::NistP384,
            ]
        );

        prefs.connect_timeout_secs = 0;
        prefs.io_timeout_secs = 0;
        let clamped_dp = prefs.deadline_policy();
        assert_eq!(clamped_dp.connect_timeout, Duration::from_secs(1));
        assert_eq!(clamped_dp.io_timeout, Duration::from_secs(1));

        prefs.ssh_config_path = Some("  /etc/ssh/custom_config  ".to_string());
        assert_eq!(
            prefs.to_connection_options().ssh_config_path,
            Some(PathBuf::from("/etc/ssh/custom_config"))
        );
        prefs.ssh_config_path = Some("   ".to_string());
        assert_eq!(prefs.to_connection_options().ssh_config_path, None);

        assert_eq!(FirstLaunchModel::default().total_steps, 3);
        assert_eq!(AboutModel::default().app_name, "Rusmit");
        assert_eq!(AboutModel::default().acknowledgments.len(), 4);
    }

    #[test]
    fn preferences_proxy_vault_validation_and_redacted_serde_roundtrip() {
        let mut prefs = PreferencesModel::default();
        assert!(prefs.proxy_settings().validate().is_ok());

        prefs.proxy_enabled = true;
        prefs.proxy_host = "   ".to_string();
        assert!(prefs.proxy_settings().validate().is_err());

        prefs.proxy_host = "  proxy.example.test  ".to_string();
        prefs.proxy_port = Some(8080);
        prefs.proxy_username = "svc".to_string();
        prefs.proxy_password = Some("SYNTHETIC_PROXY_PW".to_string());
        let proxy = prefs.proxy_settings();
        assert!(proxy.validate().is_ok());
        assert_eq!(proxy.host, "proxy.example.test");
        assert!(!format!("{proxy:?}").contains("SYNTHETIC_PROXY_PW"));

        assert!(prefs.validate_vault().is_ok());
        prefs.vault_backend = SyncVaultBackend::GitRepository {
            remote_url: "https://sync.invalid.example/repo.git".to_string(),
        };
        assert!(prefs.validate_vault().is_err());
        prefs.vault_backend = SyncVaultBackend::LocalVault {
            path: "/tmp/rusmit_test_vault".to_string(),
        };

        prefs.theme = ThemeMode::Dark;
        prefs.max_concurrent_transfers = 6;
        prefs.throttle_enabled = true;
        prefs.upload_limit_kbps = 512;
        prefs.download_limit_kbps = 2048;
        prefs.default_conflict_mode = ConflictMode::Resume;
        prefs.vault_passphrase = Some("SYNTHETIC_VAULT_PW".to_string());
        prefs.vault_s3_secret_key = Some("SYNTHETIC_VAULT_S3".to_string());
        prefs.key_gen_draft.passphrase = "SYNTHETIC_KEY_PW".to_string();
        prefs.key_gen_draft.output_filename = "id_test_custom".to_string();

        let dbg = format!("{prefs:?}");
        let json = serde_json::to_string(&prefs).expect("serialize prefs");
        for secret in [
            "SYNTHETIC_PROXY_PW",
            "SYNTHETIC_VAULT_PW",
            "SYNTHETIC_VAULT_S3",
            "SYNTHETIC_KEY_PW",
        ] {
            assert!(!dbg.contains(secret), "debug leaked {secret}");
            assert!(!json.contains(secret), "json leaked {secret}");
        }

        let roundtrip: PreferencesModel = serde_json::from_str(&json).expect("deserialize prefs");
        assert_eq!(roundtrip.theme, ThemeMode::Dark);
        assert_eq!(roundtrip.max_concurrent_transfers, 6);
        assert_eq!(roundtrip.upload_limit_kbps, 512);
        assert_eq!(roundtrip.download_limit_kbps, 2048);
        assert_eq!(roundtrip.default_conflict_mode, ConflictMode::Resume);
        assert_eq!(roundtrip.key_gen_draft.output_filename, "id_test_custom");
        assert!(roundtrip.proxy_password.is_none());
        assert!(roundtrip.vault_passphrase.is_none());
        assert!(roundtrip.key_gen_draft.passphrase.is_empty());
    }
}
