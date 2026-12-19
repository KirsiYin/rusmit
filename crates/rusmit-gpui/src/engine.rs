use crate::state::{
    BatchRenameModel, CloseEditorGuard, ConnectSheetModel, DragDropEndpoint, DragDropPayload,
    KeyGenerationDraft, OAuthSheetModel, PreferencesModel, ProtocolFormFields, ProxySettings,
    QuickLookPreviewModel, RemoteEditorModel, ResolvedConflictTransfer, SelectedPane, SshKeyEntry,
};
use chrono::Utc;
use rand::RngCore;
use rusmit_core::{
    CancellationToken, DeadlinePolicy, EncodingDetector, ErrorKind, InMemoryKeychainStore,
    KeychainStore, MimeTypeRegistry, NonInteractivePromptHandler, PromptHandler, RusmitError,
    RusmitResult, TranscriptDirection, TranscriptSink, encode_for_remote,
};
#[cfg(target_os = "macos")]
use rusmit_core::{KeychainScope, MacOsKeychainStore};
use rusmit_favorites::{
    BonjourDiscovery, BonjourServiceRecord, FavoriteGroup, FavoriteRecord, FavoriteStore,
    FavoriteStoreSnapshot, HistoryEntry, JsonFavoriteStore, MdnsBonjourDiscovery,
    MockBonjourDiscovery, PlaceBookmark, RusmitUrlAction,
};
use rusmit_protocols::oauth_providers::OAuth2AuthorizationSession;
use rusmit_protocols::{
    BoxConnection, ConnectionCredentials, ConnectionFactory, ConnectionOptions, DropboxConnection,
    GoogleDriveConnection, OAuth2PkceConfig, OAuth2PkceFlow, OAuthTokenSet, OneDriveConnection,
    PkceOAuthTokenProvider, ProtocolConnectionFactory, ProtocolKind, RemoteConnection,
    RestEndpointOverrides, S3IamConfig, TransferRequest,
};
use rusmit_queue::{
    ActivityQueue, ActivityQueueController, BandwidthThrottle, ConflictResolver, ConnectionPool,
    EndpointKey, LiveJobProgress, PoolConfig, QueueRunReport, RuleSet, SharedBandwidthThrottle,
    TransferEndpoint, TransferJob,
};
use rusmit_ssh::{
    HostKeyVerifier, KeyGenSpec, RusshConnector, SshKeyLoader, SshKeyType,
    public_key_sha256_fingerprint,
};
use rusmit_sync::{
    AesGcmVaultSync, EncryptedConfigSync, FolderSyncEngine, S3VaultOptions, SyncEndpoint,
    SyncOptions, SyncPlan, SyncReport, SyncVaultBackend, SyncVaultKey, VaultCursor,
};
use rusmit_vfs::{
    ChecksumAlgorithm, ConflictMode, FilePermissions, LocalFileManager, LocalFsClient, VfsNode,
    VfsPath, hash_async_reader,
};
use ssh_key::LineEnding;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock as StdRwLock};
use std::time::Duration;
use tokio::sync::{Mutex as AsyncMutex, RwLock};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsolatedMode {
    Production,
    Isolated,
}

#[derive(Debug, Clone)]
pub struct AppEngineConfig {
    pub mode: IsolatedMode,
    pub storage_root: PathBuf,
    pub staging_root: PathBuf,
    pub max_connections: usize,
    pub idle_ttl: Duration,
    pub transcript_capacity: usize,
}

impl AppEngineConfig {
    pub fn isolated(temp_root: impl Into<PathBuf>) -> Self {
        let root = temp_root.into();
        Self {
            mode: IsolatedMode::Isolated,
            staging_root: root.join("staging"),
            storage_root: root,
            max_connections: 8,
            idle_ttl: Duration::from_secs(60),
            transcript_capacity: 1000,
        }
    }

    pub fn production() -> Self {
        if std::env::var("RUSMIT_ISOLATED").as_deref() == Ok("1") {
            let pid_dir =
                std::env::temp_dir().join(format!("rusmit_isolated_{}", std::process::id()));
            return Self::isolated(pid_dir);
        }
        let app_support = default_production_storage_root();
        Self {
            mode: IsolatedMode::Production,
            staging_root: std::env::temp_dir().join("RusmitStaging"),
            storage_root: app_support,
            max_connections: 12,
            idle_ttl: Duration::from_secs(120),
            transcript_capacity: 2000,
        }
    }

    pub fn is_isolated(&self) -> bool {
        self.mode == IsolatedMode::Isolated
    }
}

fn default_production_storage_root() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .map(|h| {
                PathBuf::from(h)
                    .join("Library")
                    .join("Application Support")
                    .join("Rusmit")
            })
            .unwrap_or_else(|| std::env::temp_dir().join("Rusmit"))
    }
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("APPDATA")
            .map(|a| PathBuf::from(a).join("Rusmit"))
            .or_else(|| {
                std::env::var_os("USERPROFILE").map(|h| {
                    PathBuf::from(h)
                        .join("AppData")
                        .join("Roaming")
                        .join("Rusmit")
                })
            })
            .unwrap_or_else(|| std::env::temp_dir().join("Rusmit"))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        std::env::var_os("XDG_DATA_HOME")
            .filter(|v| !v.is_empty())
            .map(|x| PathBuf::from(x).join("rusmit"))
            .or_else(|| {
                std::env::var_os("HOME").map(|h| {
                    PathBuf::from(h)
                        .join(".local")
                        .join("share")
                        .join("rusmit")
                })
            })
            .unwrap_or_else(|| std::env::temp_dir().join("rusmit"))
    }
}

/// Persistent file-backed KeychainStore used on Linux and Windows in production mode so
/// saved Favorite credentials and OAuth2 refresh tokens survive app restarts.
#[derive(Debug)]
struct FileKeychainStore {
    path: PathBuf,
    entries: Mutex<BTreeMap<String, String>>,
}

impl FileKeychainStore {
    fn new(path: PathBuf) -> Self {
        let loaded = std::fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<BTreeMap<String, String>>(&raw).ok())
            .unwrap_or_default();
        Self {
            path,
            entries: Mutex::new(loaded),
        }
    }

    fn key(service: &str, account: &str) -> String {
        format!("{service}\0{account}")
    }

    fn persist_snapshot(path: &Path, snapshot: &BTreeMap<String, String>) -> RusmitResult<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let serialized = serde_json::to_string_pretty(snapshot).map_err(|e| {
            RusmitError::new(
                ErrorKind::Internal,
                format!("failed to serialize keychain store: {e}"),
            )
        })?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serialized)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
}

#[async_trait::async_trait]
impl KeychainStore for FileKeychainStore {
    async fn set_secret(&self, service: &str, account: &str, secret: &str) -> RusmitResult<()> {
        let snapshot = {
            let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            guard.insert(Self::key(service, account), secret.to_string());
            guard.clone()
        };
        Self::persist_snapshot(&self.path, &snapshot)
    }

    async fn get_secret(&self, service: &str, account: &str) -> RusmitResult<Option<String>> {
        let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard.get(&Self::key(service, account)).cloned())
    }

    async fn delete_secret(&self, service: &str, account: &str) -> RusmitResult<bool> {
        let (removed, snapshot) = {
            let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            let removed = guard.remove(&Self::key(service, account)).is_some();
            (removed, guard.clone())
        };
        if removed {
            Self::persist_snapshot(&self.path, &snapshot)?;
        }
        Ok(removed)
    }
}

enum RuntimeHolder {
    Owned(tokio::runtime::Runtime),
    Current(tokio::runtime::Handle),
}

impl RuntimeHolder {
    fn resolve() -> RusmitResult<Self> {
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => Ok(Self::Current(handle)),
            _ => {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .worker_threads(2)
                    .thread_name("rusmit-engine")
                    .build()
                    .map_err(|e| {
                        RusmitError::new(
                            ErrorKind::Internal,
                            format!("failed to initialize tokio runtime: {e}"),
                        )
                    })?;
                Ok(Self::Owned(rt))
            }
        }
    }

    fn handle(&self) -> &tokio::runtime::Handle {
        match self {
            Self::Owned(rt) => rt.handle(),
            Self::Current(h) => h,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineRuntimePreferences {
    pub deadline_policy: DeadlinePolicy,
    pub keep_alive_secs: u64,
    pub ssh_config_path: Option<PathBuf>,
    pub proxy: ProxySettings,
    pub default_conflict_mode: ConflictMode,
    pub max_concurrent_transfers: usize,
    pub max_retries: u32,
    pub prefer_fxp: bool,
}

impl Default for EngineRuntimePreferences {
    fn default() -> Self {
        Self {
            deadline_policy: DeadlinePolicy::default(),
            keep_alive_secs: 60,
            ssh_config_path: None,
            proxy: ProxySettings::default(),
            default_conflict_mode: ConflictMode::Ask,
            max_concurrent_transfers: 4,
            max_retries: 2,
            prefer_fxp: true,
        }
    }
}

struct EngineConflictResolver(Arc<Mutex<ConflictMode>>);

impl ConflictResolver for EngineConflictResolver {
    fn resolve(&self, _path: &VfsPath) -> ConflictMode {
        self.0.lock().map(|g| *g).unwrap_or(ConflictMode::Ask)
    }
}

pub struct AppEngineBridge {
    config: AppEngineConfig,
    runtime: RuntimeHolder,
    keychain: Arc<dyn KeychainStore>,
    bonjour: Arc<dyn BonjourDiscovery>,
    prompt_handler: Arc<dyn PromptHandler>,
    favorites_store: Arc<JsonFavoriteStore>,
    favorite_ssh_keys: Arc<StdRwLock<BTreeMap<Uuid, String>>>,
    connection_factory: Arc<dyn ConnectionFactory>,
    connection_pool: ConnectionPool,
    activity_queue: Arc<AsyncMutex<ActivityQueue>>,
    queue_controller: ActivityQueueController,
    throttle: SharedBandwidthThrottle,
    default_conflict_mode: Arc<Mutex<ConflictMode>>,
    runtime_prefs: Arc<StdRwLock<EngineRuntimePreferences>>,
    transcript: TranscriptSink,
    active_connections: Arc<RwLock<HashMap<Uuid, Arc<dyn RemoteConnection>>>>,
    tab_endpoints: Arc<RwLock<HashMap<Uuid, (ConnectionCredentials, ConnectionOptions)>>>,
    tab_s3_iam: Arc<RwLock<HashMap<Uuid, S3IamConfig>>>,
    tab_reconnect_locks: Arc<Mutex<HashMap<Uuid, Arc<AsyncMutex<()>>>>>,
    oauth_callbacks: Arc<Mutex<HashMap<String, tokio::sync::oneshot::Sender<RusmitResult<String>>>>>,
    staging_files: Arc<Mutex<HashMap<Uuid, Vec<PathBuf>>>>,
    local_fs: LocalFsClient,
}

impl std::fmt::Debug for AppEngineBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppEngineBridge")
            .field("mode", &self.config.mode)
            .field("storage_root", &self.config.storage_root)
            .field("staging_root", &self.config.staging_root)
            .finish()
    }
}

impl Drop for AppEngineBridge {
    fn drop(&mut self) {
        self.cleanup_all_staging();
    }
}

impl AppEngineBridge {
    pub fn isolated(temp_root: impl Into<PathBuf>) -> RusmitResult<Self> {
        Self::with_config(AppEngineConfig::isolated(temp_root))
    }

    pub fn with_config(config: AppEngineConfig) -> RusmitResult<Self> {
        let runtime = RuntimeHolder::resolve()?;
        let _ = std::fs::create_dir_all(&config.storage_root);
        let _ = std::fs::create_dir_all(&config.staging_root);

        let keychain: Arc<dyn KeychainStore> = if config.is_isolated() {
            Arc::new(InMemoryKeychainStore::new())
        } else {
            #[cfg(target_os = "macos")]
            {
                match MacOsKeychainStore::new(KeychainScope::DefaultLogin) {
                    Ok(kc) => Arc::new(kc),
                    Err(_) => Arc::new(FileKeychainStore::new(
                        config.storage_root.join("keychain.json"),
                    )),
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                Arc::new(FileKeychainStore::new(
                    config.storage_root.join("keychain.json"),
                ))
            }
        };

        let bonjour: Arc<dyn BonjourDiscovery> = if config.is_isolated() {
            Arc::new(MockBonjourDiscovery::with_default_fixtures())
        } else {
            Arc::new(MdnsBonjourDiscovery::new())
        };

        let prompt_handler: Arc<dyn PromptHandler> = Arc::new(NonInteractivePromptHandler);
        let favorites_path = config.storage_root.join("favorites.json");
        let favorites_store = Arc::new(JsonFavoriteStore::new_empty(favorites_path));

        let pool_cfg = PoolConfig::new(config.max_connections.max(1), config.idle_ttl)?;
        let connection_pool = ConnectionPool::new(pool_cfg);

        let default_conflict_mode = Arc::new(Mutex::new(ConflictMode::Ask));
        let throttle = SharedBandwidthThrottle::unlimited();
        let mut queue = ActivityQueue::with_config(4, 2, true);
        queue.set_throttle(throttle.clone());
        queue.set_conflict_resolver(Arc::new(EngineConflictResolver(Arc::clone(
            &default_conflict_mode,
        ))));
        let queue_controller = queue.controller();

        let ssh_keys_path = config.storage_root.join("favorite_ssh_keys.json");
        let loaded_ssh_keys = std::fs::read_to_string(&ssh_keys_path)
            .ok()
            .and_then(|s| serde_json::from_str::<BTreeMap<Uuid, String>>(&s).ok())
            .unwrap_or_default();

        let connection_factory: Arc<dyn ConnectionFactory> =
            Arc::new(ProtocolConnectionFactory::new());
        let transcript = TranscriptSink::new("app-session", config.transcript_capacity);

        Ok(Self {
            config,
            runtime,
            keychain,
            bonjour,
            prompt_handler,
            favorites_store,
            favorite_ssh_keys: Arc::new(StdRwLock::new(loaded_ssh_keys)),
            connection_factory,
            connection_pool,
            activity_queue: Arc::new(AsyncMutex::new(queue)),
            queue_controller,
            throttle,
            default_conflict_mode,
            runtime_prefs: Arc::new(StdRwLock::new(EngineRuntimePreferences::default())),
            transcript,
            active_connections: Arc::new(RwLock::new(HashMap::new())),
            tab_endpoints: Arc::new(RwLock::new(HashMap::new())),
            tab_s3_iam: Arc::new(RwLock::new(HashMap::new())),
            tab_reconnect_locks: Arc::new(Mutex::new(HashMap::new())),
            oauth_callbacks: Arc::new(Mutex::new(HashMap::new())),
            staging_files: Arc::new(Mutex::new(HashMap::new())),
            local_fs: LocalFsClient,
        })
    }

    pub fn with_connection_factory(mut self, factory: Arc<dyn ConnectionFactory>) -> Self {
        self.connection_factory = factory;
        self
    }

    pub fn with_keychain(mut self, keychain: Arc<dyn KeychainStore>) -> Self {
        self.keychain = keychain;
        self
    }

    pub fn with_bonjour(mut self, bonjour: Arc<dyn BonjourDiscovery>) -> Self {
        self.bonjour = bonjour;
        self
    }

    pub fn with_prompt_handler(mut self, handler: Arc<dyn PromptHandler>) -> Self {
        self.prompt_handler = handler;
        self
    }

    pub fn is_isolated(&self) -> bool {
        self.config.is_isolated()
    }

    pub fn config(&self) -> &AppEngineConfig {
        &self.config
    }

    pub fn runtime_handle(&self) -> &tokio::runtime::Handle {
        self.runtime.handle()
    }

    pub fn block_on<F: Future>(&self, fut: F) -> F::Output {
        self.runtime.handle().block_on(fut)
    }

    pub fn spawn_cancellable<F>(
        &self,
        parent_cancel: &CancellationToken,
        fut: F,
    ) -> tokio::task::JoinHandle<()>
    where
        F: FnOnce(CancellationToken) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>>
            + Send
            + 'static,
    {
        let child = parent_cancel.child_token();
        self.runtime.handle().spawn(async move {
            if child.is_cancelled() {
                return;
            }
            fut(child).await;
        })
    }

    pub fn transcript(&self) -> &TranscriptSink {
        &self.transcript
    }

    pub fn queue_controller(&self) -> ActivityQueueController {
        self.queue_controller.clone()
    }

    pub fn keychain(&self) -> &Arc<dyn KeychainStore> {
        &self.keychain
    }

    pub fn prompt_handler(&self) -> &Arc<dyn PromptHandler> {
        &self.prompt_handler
    }

    pub async fn init_favorites_from_disk(&mut self) -> RusmitResult<()> {
        let path = self.config.storage_root.join("favorites.json");
        let opened = JsonFavoriteStore::open_or_create(path).await?;
        self.favorites_store = Arc::new(opened);
        Ok(())
    }

    pub async fn apply_preferences_to_engine(&self, prefs: &PreferencesModel) -> RusmitResult<()> {
        let proxy = prefs.proxy_settings();
        proxy.validate()?;

        let deadline_policy = prefs.deadline_policy();
        let ssh_config_path = prefs
            .ssh_config_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);

        if let Ok(mut guard) = self.runtime_prefs.write() {
            *guard = EngineRuntimePreferences {
                deadline_policy,
                keep_alive_secs: prefs.keep_alive_secs,
                ssh_config_path,
                proxy,
                default_conflict_mode: prefs.default_conflict_mode,
                max_concurrent_transfers: prefs.max_concurrent_transfers.max(1),
                max_retries: prefs.max_retries,
                prefer_fxp: prefs.prefer_fxp,
            };
        }
        self.set_default_conflict_mode(prefs.default_conflict_mode);

        let rules = RuleSet {
            rules: if prefs.rules_enabled {
                prefs.skip_rules.clone()
            } else {
                Vec::new()
            },
        };
        let up = if prefs.throttle_enabled && prefs.upload_limit_kbps > 0 {
            Some(prefs.upload_limit_kbps)
        } else {
            None
        };
        let down = if prefs.throttle_enabled && prefs.download_limit_kbps > 0 {
            Some(prefs.download_limit_kbps)
        } else {
            None
        };
        self.update_transfer_rules_and_throttle(rules, up, down)
            .await;
        Ok(())
    }

    pub fn current_runtime_preferences(&self) -> EngineRuntimePreferences {
        self.runtime_prefs
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn effective_connection_options(&self, mut base: ConnectionOptions) -> ConnectionOptions {
        let prefs = self.current_runtime_preferences();
        if base.deadline_policy == DeadlinePolicy::default() {
            base.deadline_policy = prefs.deadline_policy;
        }
        if base.ssh_config_path.is_none() {
            base.ssh_config_path = prefs.ssh_config_path;
        }
        base
    }

    pub fn effective_proxy_settings(&self) -> Option<ProxySettings> {
        let prefs = self.current_runtime_preferences();
        if prefs.proxy.enabled && !prefs.proxy.host.is_empty() {
            Some(prefs.proxy)
        } else {
            None
        }
    }

    pub fn set_default_conflict_mode(&self, mode: ConflictMode) {
        if let Ok(mut guard) = self.default_conflict_mode.lock() {
            *guard = mode;
        }
        if let Ok(mut guard) = self.runtime_prefs.write() {
            guard.default_conflict_mode = mode;
        }
    }

    // -------------------------------------------------------------------------
    // Temp staging file lifecycle & cancellation cleanup
    // -------------------------------------------------------------------------

    pub fn register_staging_file(&self, owner_tab_id: Uuid, path: PathBuf) {
        if let Ok(mut guard) = self.staging_files.lock() {
            guard.entry(owner_tab_id).or_default().push(path);
        }
    }

    pub fn cleanup_tab_staging(&self, owner_tab_id: Uuid) {
        let paths = {
            match self.staging_files.lock() {
                Ok(mut guard) => guard.remove(&owner_tab_id).unwrap_or_default(),
                _ => Vec::new(),
            }
        };
        for p in paths {
            let _ = std::fs::remove_file(p);
        }
    }

    pub fn cleanup_staging_path(&self, path: &Path) {
        let _ = std::fs::remove_file(path);
        if let Ok(mut guard) = self.staging_files.lock() {
            for list in guard.values_mut() {
                list.retain(|p| p != path);
            }
        }
    }

    pub fn cleanup_all_staging(&self) {
        if let Ok(mut guard) = self.staging_files.lock() {
            for (_, paths) in guard.drain() {
                for p in paths {
                    let _ = std::fs::remove_file(p);
                }
            }
        }
    }

    pub fn tracked_staging_count(&self, owner_tab_id: Uuid) -> usize {
        self.staging_files
            .lock()
            .map(|g| g.get(&owner_tab_id).map(|v| v.len()).unwrap_or(0))
            .unwrap_or(0)
    }

    // -------------------------------------------------------------------------
    // Local filesystem operations
    // -------------------------------------------------------------------------

    pub async fn list_local_dir(
        &self,
        path: &Path,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<Vec<VfsNode>> {
        let cancel = parent_cancel.child_token();
        self.local_fs.list_dir(path, &cancel).await
    }

    pub async fn create_local_folder(
        &self,
        parent: &Path,
        name: &str,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<VfsPath> {
        let cancel = parent_cancel.child_token();
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("create_local_folder cancelled"));
        }
        let clean = crate::state::validate_non_empty_name(name)?;
        let target = parent.join(&clean);
        tokio::fs::create_dir_all(&target).await?;
        VfsPath::parse(&target.to_string_lossy())
    }

    pub async fn create_local_file(
        &self,
        parent: &Path,
        name: &str,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<VfsPath> {
        let cancel = parent_cancel.child_token();
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("create_local_file cancelled"));
        }
        let clean = crate::state::validate_non_empty_name(name)?;
        let target = parent.join(&clean);
        if let Some(p) = target.parent() {
            tokio::fs::create_dir_all(p).await?;
        }
        tokio::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&target)
            .await?;
        VfsPath::parse(&target.to_string_lossy())
    }

    pub async fn create_local_symlink(
        &self,
        link_path: &Path,
        target: &Path,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let cancel = parent_cancel.child_token();
        self.local_fs
            .create_symlink(link_path, target, &cancel)
            .await
    }

    pub async fn rename_local(
        &self,
        from: &Path,
        to: &Path,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let cancel = parent_cancel.child_token();
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("rename_local cancelled"));
        }
        tokio::fs::rename(from, to).await?;
        Ok(())
    }

    pub async fn batch_rename_local(
        &self,
        dir: &Path,
        model: &BatchRenameModel,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<usize> {
        let cancel = parent_cancel.child_token();
        if let Some(ref err) = model.regex_error {
            return Err(RusmitError::configuration_invalid(err.clone()));
        }
        let mut renamed = 0usize;
        for (old_name, new_name) in &model.preview_names {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("batch_rename_local cancelled"));
            }
            if old_name == new_name {
                continue;
            }
            let valid_new = crate::state::validate_non_empty_name(new_name)?;
            let from = dir.join(old_name);
            let to = dir.join(valid_new);
            tokio::fs::rename(&from, &to).await?;
            renamed += 1;
        }
        Ok(renamed)
    }

    pub async fn delete_local(
        &self,
        paths: &[PathBuf],
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let cancel = parent_cancel.child_token();
        let refs: Vec<&Path> = paths.iter().map(|p| p.as_path()).collect();
        self.local_fs.delete_nodes(&refs, &cancel).await
    }

    pub async fn chmod_local(
        &self,
        paths: &[PathBuf],
        perms: &FilePermissions,
        recursive: bool,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let cancel = parent_cancel.child_token();
        let refs: Vec<&Path> = paths.iter().map(|p| p.as_path()).collect();
        self.local_fs
            .change_attributes(&refs, perms, recursive, &cancel)
            .await
    }

    pub async fn hash_local_file(
        &self,
        path: &Path,
        algo: ChecksumAlgorithm,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<String> {
        let cancel = parent_cancel.child_token();
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("hash_local_file cancelled"));
        }
        let mut file = tokio::fs::File::open(path).await?;
        hash_async_reader(&mut file, algo, &cancel).await
    }

    pub async fn archive_local_nodes(
        &self,
        sources: &[PathBuf],
        dest_dir: &Path,
        archive_name: &str,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<VfsNode> {
        let cancel = parent_cancel.child_token();
        let refs: Vec<&Path> = sources.iter().map(|p| p.as_path()).collect();
        self.local_fs
            .archive_nodes(&refs, dest_dir, archive_name, &cancel)
            .await
    }

    pub async fn open_local_paths(
        &self,
        paths: &[PathBuf],
        app_path: Option<&Path>,
    ) -> RusmitResult<()> {
        if paths.is_empty() {
            return Err(RusmitError::invalid_path("no local paths selected to open"));
        }
        for path in paths {
            if !tokio::fs::try_exists(path).await.unwrap_or(false) {
                return Err(RusmitError::not_found(format!(
                    "local path not found: {}",
                    path.display()
                )));
            }
        }
        if let Some(app) = app_path
            && !tokio::fs::try_exists(app).await.unwrap_or(false)
        {
            return Err(RusmitError::not_found(format!(
                "application not found: {}",
                app.display()
            )));
        }
        if self.is_isolated() {
            return Ok(());
        }
        #[cfg(target_os = "macos")]
        {
            let mut cmd = tokio::process::Command::new("/usr/bin/open");
            if let Some(app) = app_path {
                cmd.arg("-a").arg(app);
            }
            cmd.arg("--").args(paths);
            let output = cmd.output().await?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                let detail = if stderr.is_empty() {
                    format!("open exited with {}", output.status)
                } else {
                    stderr
                };
                return Err(RusmitError::new(ErrorKind::Internal, detail));
            }
            Ok(())
        }
        #[cfg(target_os = "windows")]
        {
            if let Some(app) = app_path {
                tokio::process::Command::new(app)
                    .args(paths)
                    .spawn()
                    .map_err(|e| {
                        RusmitError::new(ErrorKind::Internal, format!("failed to launch app: {e}"))
                    })?;
            } else {
                for path in paths {
                    let output = tokio::process::Command::new("cmd")
                        .args(["/C", "start", ""])
                        .arg(path)
                        .output()
                        .await?;
                    if !output.status.success() {
                        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                        return Err(RusmitError::new(
                            ErrorKind::Internal,
                            if stderr.is_empty() {
                                format!("start exited with {}", output.status)
                            } else {
                                stderr
                            },
                        ));
                    }
                }
            }
            Ok(())
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            if let Some(app) = app_path {
                tokio::process::Command::new(app)
                    .args(paths)
                    .spawn()
                    .map_err(|e| {
                        RusmitError::new(ErrorKind::Internal, format!("failed to launch app: {e}"))
                    })?;
            } else {
                for path in paths {
                    let output = tokio::process::Command::new("xdg-open")
                        .arg(path)
                        .output()
                        .await?;
                    if !output.status.success() {
                        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                        return Err(RusmitError::new(
                            ErrorKind::Internal,
                            if stderr.is_empty() {
                                format!("xdg-open exited with {}", output.status)
                            } else {
                                stderr
                            },
                        ));
                    }
                }
            }
            Ok(())
        }
    }

    pub async fn open_external_url(&self, raw_url: &str) -> RusmitResult<()> {
        let trimmed = raw_url.trim();
        let parsed = url::Url::parse(trimmed).map_err(|e| {
            RusmitError::configuration_invalid(format!("invalid external URL '{trimmed}': {e}"))
        })?;
        if !matches!(parsed.scheme(), "https" | "http") {
            return Err(RusmitError::configuration_invalid(format!(
                "unsupported external URL scheme '{}'",
                parsed.scheme()
            )));
        }
        if self.is_isolated() {
            return Ok(());
        }
        #[cfg(target_os = "macos")]
        {
            let output = tokio::process::Command::new("/usr/bin/open")
                .arg(parsed.as_str())
                .output()
                .await?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                let detail = if stderr.is_empty() {
                    format!("open exited with {}", output.status)
                } else {
                    stderr
                };
                return Err(RusmitError::new(ErrorKind::Internal, detail));
            }
            Ok(())
        }
        #[cfg(target_os = "windows")]
        {
            let output = tokio::process::Command::new("cmd")
                .args(["/C", "start", "", parsed.as_str()])
                .output()
                .await?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                let detail = if stderr.is_empty() {
                    format!("start exited with {}", output.status)
                } else {
                    stderr
                };
                return Err(RusmitError::new(ErrorKind::Internal, detail));
            }
            Ok(())
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            let output = tokio::process::Command::new("xdg-open")
                .arg(parsed.as_str())
                .output()
                .await?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                let detail = if stderr.is_empty() {
                    format!("xdg-open exited with {}", output.status)
                } else {
                    stderr
                };
                return Err(RusmitError::new(ErrorKind::Internal, detail));
            }
            Ok(())
        }
    }

    // -------------------------------------------------------------------------
    // Remote connections & operations
    // -------------------------------------------------------------------------

    fn build_keychain_oauth_provider(
        &self,
        creds: &ConnectionCredentials,
    ) -> Option<Arc<PkceOAuthTokenProvider>> {
        if matches!(creds.host.as_str(), "127.0.0.1" | "localhost" | "::1") {
            return None;
        }
        let raw = creds.password_or_token.as_deref()?.trim();
        if !raw.starts_with('{') {
            return None;
        }
        let token_set: OAuthTokenSet = serde_json::from_str(raw).ok()?;
        let has_refresh = token_set
            .refresh_token
            .as_deref()
            .is_some_and(|r| !r.trim().is_empty());
        if !has_refresh {
            return None;
        }
        let client_id = token_set
            .client_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        let cfg = oauth_pkce_config_for_protocol(creds.protocol, &[]).ok()?;
        let service = format!("rusmit.oauth.{}", cfg.provider);
        let mut flow = OAuth2PkceFlow::new(cfg, client_id)
            .ok()?
            .with_keychain(Arc::clone(&self.keychain), service, "default");
        if let Some(secret) =
            crate::oauth_config::effective_oauth_client_secret(creds.protocol, client_id)
        {
            flow = flow.with_client_secret(secret);
        }
        Some(Arc::new(PkceOAuthTokenProvider::new(flow, Some(token_set))))
    }

    async fn open_tab_connection(
        &self,
        creds: &ConnectionCredentials,
        opts: &ConnectionOptions,
        s3_iam: Option<&S3IamConfig>,
        cancel: &CancellationToken,
    ) -> RusmitResult<Arc<dyn RemoteConnection>> {
        let boxed = if let Some(iam_cfg) = s3_iam {
            let factory = ProtocolConnectionFactory::new()
                .with_options(opts.clone())
                .with_s3_iam_config(iam_cfg.clone());
            factory
                .open_with_endpoints(
                    creds,
                    opts,
                    &RestEndpointOverrides::default(),
                    Some(self.transcript.clone()),
                    cancel,
                )
                .await?
        } else if let Some(oauth_provider) = self.build_keychain_oauth_provider(creds) {
            let factory = ProtocolConnectionFactory::new()
                .with_options(opts.clone())
                .with_oauth_token_provider(oauth_provider);
            factory
                .open_with_endpoints(
                    creds,
                    opts,
                    &RestEndpointOverrides::default(),
                    Some(self.transcript.clone()),
                    cancel,
                )
                .await?
        } else {
            self.connection_factory
                .open_with_options(creds, opts, Some(self.transcript.clone()), cancel)
                .await?
        };
        Ok(Arc::from(boxed))
    }

    pub async fn connect_tab_with_sheet(
        &self,
        tab_id: Uuid,
        sheet: &ConnectSheetModel,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<VfsPath> {
        let cancel = parent_cancel.child_token();
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("connect cancelled"));
        }
        let creds = sheet.to_credentials()?;
        let opts = self.effective_connection_options(sheet.to_connection_options());
        let s3_iam = sheet.s3_iam_config();

        self.connection_pool
            .evict_endpoint(&EndpointKey::from_credentials(&creds));
        let conn_arc = self
            .open_tab_connection(&creds, &opts, s3_iam.as_ref(), &cancel)
            .await?;

        let pwd = conn_arc
            .pwd(&cancel)
            .await
            .unwrap_or_else(|_| creds.initial_path.clone().unwrap_or_else(VfsPath::root));

        self.active_connections
            .write()
            .await
            .insert(tab_id, Arc::clone(&conn_arc));
        self.tab_endpoints
            .write()
            .await
            .insert(tab_id, (creds.clone(), opts));
        let mut iam_guard = self.tab_s3_iam.write().await;
        if let Some(iam_cfg) = s3_iam {
            iam_guard.insert(tab_id, iam_cfg);
        } else {
            iam_guard.remove(&tab_id);
        }
        drop(iam_guard);

        let _ = self
            .favorites_store
            .append_history(HistoryEntry {
                favorite_id: None,
                protocol: creds.protocol,
                host: creds.host.clone(),
                connected_at: Utc::now(),
            })
            .await;

        if sheet.save_to_favorites {
            let name = if sheet.favorite_name.trim().is_empty() {
                if crate::state::is_oauth_cloud_protocol(creds.protocol) {
                    creds.protocol.family().display_name().to_string()
                } else {
                    creds.host.clone()
                }
            } else {
                sheet.favorite_name.trim().to_string()
            };
            let mut fav = FavoriteRecord::new(name, creds.protocol, creds.host.clone());
            fav.port = creds.port;
            if !creds.username.is_empty() {
                fav.username = Some(creds.username.clone());
            }
            fav.initial_path = creds.initial_path.as_ref().map(|p| p.as_str().to_string());
            let fav_id = fav.id;
            if let Some(secret) = creds.password_or_token.as_deref() {
                let _ = self
                    .favorites_store
                    .save_with_secret(fav, secret, self.keychain.as_ref())
                    .await;
            } else {
                let _ = self.favorites_store.save_favorite(fav).await;
            }
            if let Some(key_path) = sheet
                .ssh_key_path
                .as_deref()
                .or(sheet.form_fields.sftp_key_path.as_deref())
            {
                let _ = self.save_favorite_ssh_key(fav_id, Some(key_path));
            }
        }

        Ok(pwd)
    }

    pub async fn trust_and_record_ssh_host_key(
        &self,
        host: &str,
        port: u16,
        expected_fingerprint: Option<&str>,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<String> {
        let cancel = parent_cancel.child_token();
        let prefs = self.current_runtime_preferences();
        let connector = RusshConnector::new().with_deadline_policy(prefs.deadline_policy);
        let pk = connector.probe_server_host_key(host, port, &cancel).await?;
        let fp = public_key_sha256_fingerprint(&pk);
        if let Some(expected) = expected_fingerprint
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let norm_actual = fp
                .strip_prefix("SHA256:")
                .unwrap_or(&fp)
                .trim_end_matches('=');
            let norm_expected = expected
                .strip_prefix("SHA256:")
                .unwrap_or(expected)
                .trim_end_matches('=');
            if norm_actual != norm_expected {
                return Err(RusmitError::host_key_mismatch(format!(
                    "probed SSH host key {fp} for {host}:{port} did not match approved {expected}"
                )));
            }
        }
        if !self.is_isolated() {
            if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
                let kh_path = home.join(".ssh").join("known_hosts");
                let mut verifier = HostKeyVerifier::new(true);
                let _ = verifier.load_known_hosts_file(&kh_path);
                if verifier.check_known_hosts_only(host, port, &pk)?.is_none() {
                    verifier.record_host_key(&kh_path, host, port, &pk, false)?;
                }
            }
        }
        Ok(fp)
    }

    pub async fn connect_tab_direct(
        &self,
        tab_id: Uuid,
        creds: ConnectionCredentials,
        options: ConnectionOptions,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<VfsPath> {
        let cancel = parent_cancel.child_token();
        let effective_opts = self.effective_connection_options(options);
        self.connection_pool
            .evict_endpoint(&EndpointKey::from_credentials(&creds));
        let conn_arc = self
            .open_tab_connection(&creds, &effective_opts, None, &cancel)
            .await?;
        let pwd = conn_arc
            .pwd(&cancel)
            .await
            .unwrap_or_else(|_| creds.initial_path.clone().unwrap_or_else(VfsPath::root));
        self.active_connections
            .write()
            .await
            .insert(tab_id, conn_arc);
        self.tab_endpoints
            .write()
            .await
            .insert(tab_id, (creds, effective_opts));
        self.tab_s3_iam.write().await.remove(&tab_id);
        Ok(pwd)
    }

    pub async fn disconnect_tab(&self, tab_id: Uuid) {
        self.active_connections.write().await.remove(&tab_id);
        if let Some((creds, _)) = self.tab_endpoints.write().await.remove(&tab_id) {
            self.connection_pool
                .evict_endpoint(&EndpointKey::from_credentials(&creds));
        }
        self.tab_s3_iam.write().await.remove(&tab_id);
        if let Ok(mut locks) = self.tab_reconnect_locks.lock() {
            locks.remove(&tab_id);
        }
        self.cleanup_tab_staging(tab_id);
    }

    fn tab_reconnect_lock(&self, tab_id: Uuid) -> Arc<AsyncMutex<()>> {
        let mut locks = self
            .tab_reconnect_locks
            .lock()
            .expect("tab_reconnect_locks poisoned");
        Arc::clone(
            locks
                .entry(tab_id)
                .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
        )
    }

    fn is_reconnectable_error(err: &RusmitError) -> bool {
        err.kind != ErrorKind::Cancelled
            && (err.retryable || matches!(err.kind, ErrorKind::NetworkIo | ErrorKind::Timeout))
    }

    pub async fn reconnect_tab(
        &self,
        tab_id: Uuid,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<Arc<dyn RemoteConnection>> {
        let cancel = parent_cancel.child_token();
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("reconnect cancelled"));
        }
        let lock = self.tab_reconnect_lock(tab_id);
        let _guard = lock.lock().await;
        self.reconnect_tab_locked(tab_id, &cancel).await
    }

    async fn reconnect_tab_if_stale(
        &self,
        tab_id: Uuid,
        failed_conn: &Arc<dyn RemoteConnection>,
        cancel: &CancellationToken,
    ) -> RusmitResult<Arc<dyn RemoteConnection>> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("reconnect cancelled"));
        }
        let lock = self.tab_reconnect_lock(tab_id);
        let _guard = lock.lock().await;
        if let Some(current) = self.active_connections.read().await.get(&tab_id).cloned()
            && !Arc::ptr_eq(&current, failed_conn)
        {
            return Ok(current);
        }
        self.reconnect_tab_locked(tab_id, cancel).await
    }

    async fn reconnect_tab_locked(
        &self,
        tab_id: Uuid,
        cancel: &CancellationToken,
    ) -> RusmitResult<Arc<dyn RemoteConnection>> {
        let (creds, base_opts) = self
            .tab_endpoints
            .read()
            .await
            .get(&tab_id)
            .cloned()
            .ok_or_else(|| {
                RusmitError::not_found("tab has no saved remote endpoint to reconnect")
            })?;
        let s3_iam = self.tab_s3_iam.read().await.get(&tab_id).cloned();
        let effective_opts = self.effective_connection_options(base_opts);

        self.transcript.append(
            TranscriptDirection::System,
            &format!(
                "Reconnecting {} to {}:{}…",
                creds.protocol.family().display_name(),
                creds.host,
                creds.port
            ),
        );
        self.connection_pool
            .evict_endpoint(&EndpointKey::from_credentials(&creds));

        let fresh = self
            .open_tab_connection(&creds, &effective_opts, s3_iam.as_ref(), cancel)
            .await?;
        self.active_connections
            .write()
            .await
            .insert(tab_id, Arc::clone(&fresh));
        self.tab_endpoints
            .write()
            .await
            .insert(tab_id, (creds.clone(), effective_opts));
        self.transcript.append(
            TranscriptDirection::System,
            &format!("Reconnected to {}:{}", creds.host, creds.port),
        );
        Ok(fresh)
    }

    async fn with_tab_connection_retry<T, F, Fut>(
        &self,
        tab_id: Uuid,
        cancel: &CancellationToken,
        mut op: F,
    ) -> RusmitResult<T>
    where
        F: FnMut(Arc<dyn RemoteConnection>) -> Fut,
        Fut: Future<Output = RusmitResult<T>>,
    {
        let conn = match self.get_tab_connection(tab_id).await {
            Ok(c) => c,
            Err(_) if self.tab_endpoints.read().await.contains_key(&tab_id) => {
                self.reconnect_tab(tab_id, cancel).await?
            }
            Err(e) => return Err(e),
        };
        match op(Arc::clone(&conn)).await {
            Ok(val) => Ok(val),
            Err(err) if !cancel.is_cancelled() && Self::is_reconnectable_error(&err) => {
                let fresh = self.reconnect_tab_if_stale(tab_id, &conn, cancel).await?;
                op(fresh).await
            }
            Err(err) => Err(err),
        }
    }

    pub async fn get_tab_connection(
        &self,
        tab_id: Uuid,
    ) -> RusmitResult<Arc<dyn RemoteConnection>> {
        self.active_connections
            .read()
            .await
            .get(&tab_id)
            .cloned()
            .ok_or_else(|| RusmitError::not_found("tab is not connected to a remote server"))
    }

    pub async fn list_remote_dir(
        &self,
        tab_id: Uuid,
        path: &VfsPath,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<Vec<VfsNode>> {
        let cancel = parent_cancel.child_token();
        self.with_tab_connection_retry(tab_id, &cancel, |conn| {
            let path = path.clone();
            let cancel = cancel.clone();
            async move { conn.list_dir(&path, &cancel).await }
        })
        .await
    }

    pub async fn remote_mkdir(
        &self,
        tab_id: Uuid,
        path: &VfsPath,
        perms: Option<&FilePermissions>,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let cancel = parent_cancel.child_token();
        let perms_owned = perms.cloned();
        self.with_tab_connection_retry(tab_id, &cancel, |conn| {
            let path = path.clone();
            let perms_owned = perms_owned.clone();
            let cancel = cancel.clone();
            async move { conn.mkdir(&path, perms_owned.as_ref(), &cancel).await }
        })
        .await
    }

    pub async fn create_remote_bucket_or_dir(
        &self,
        tab_id: Uuid,
        side: SelectedPane,
        name: &str,
        region: Option<&str>,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<VfsPath> {
        let cancel = parent_cancel.child_token();
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled(
                "create_remote_bucket_or_dir cancelled",
            ));
        }
        let _ = side;
        let _region = region.map(str::trim).filter(|r| !r.is_empty());
        let clean_name = crate::state::validate_non_empty_name(name)?;
        let bucket_path = VfsPath::parse(&format!("/{clean_name}"))?;
        self.with_tab_connection_retry(tab_id, &cancel, |conn| {
            let bucket_path = bucket_path.clone();
            let cancel = cancel.clone();
            async move { conn.mkdir(&bucket_path, None, &cancel).await }
        })
        .await?;
        Ok(bucket_path)
    }

    pub fn deliver_oauth_callback_url(&self, raw_url: &str) -> bool {
        let Ok(parsed) = url::Url::parse(raw_url.trim()) else {
            return false;
        };
        if parsed.scheme() != "x-rusmit-oauth" {
            return false;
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
        let result = if let Some(err_code) = error {
            Err(RusmitError::auth_failed(format!(
                "OAuth2 authorization error '{err_code}': {}",
                error_desc.unwrap_or_default()
            )))
        } else if let Some(auth_code) = code.filter(|c| !c.is_empty()) {
            Ok(auth_code)
        } else {
            Err(RusmitError::malformed_response(
                "OAuth2 callback missing 'code' parameter",
            ))
        };

        let mut map = self
            .oauth_callbacks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(st) = state
            && let Some(tx) = map.remove(&st)
        {
            let _ = tx.send(result);
            return true;
        }
        if result.is_err()
            && map.len() == 1
            && let Some(only_key) = map.keys().next().cloned()
            && let Some(tx) = map.remove(&only_key)
        {
            let _ = tx.send(result);
            return true;
        }
        false
    }

    pub fn prepare_oauth_authorization_url_with_redirect(
        &self,
        protocol: ProtocolKind,
        form_fields: &ProtocolFormFields,
        redirect_uri: &str,
    ) -> RusmitResult<OAuth2AuthorizationSession> {
        let cfg = oauth_pkce_config_for_protocol(protocol, &form_fields.oauth_scopes)?;
        let client_id =
            crate::oauth_config::effective_oauth_client_id(protocol, &form_fields.oauth_client_id);
        let flow = OAuth2PkceFlow::new(cfg, client_id)?;
        flow.start_authorization(redirect_uri)
    }

    pub fn prepare_oauth_authorization_url(
        &self,
        protocol: ProtocolKind,
        form_fields: &ProtocolFormFields,
    ) -> RusmitResult<OAuth2AuthorizationSession> {
        let redirect_uri = if protocol == ProtocolKind::Dropbox {
            crate::oauth_config::OAUTH_CUSTOM_REDIRECT_URI.to_string()
        } else {
            let port = if form_fields.oauth_redirect_port == 0 {
                8765
            } else {
                form_fields.oauth_redirect_port
            };
            format!("http://127.0.0.1:{port}/callback")
        };
        self.prepare_oauth_authorization_url_with_redirect(protocol, form_fields, &redirect_uri)
    }

    pub fn prepare_oauth_sheet_with_redirect(
        &self,
        protocol: ProtocolKind,
        form_fields: &ProtocolFormFields,
        redirect_uri: &str,
        oauth_sheet: &mut OAuthSheetModel,
    ) -> RusmitResult<OAuth2AuthorizationSession> {
        let session = self.prepare_oauth_authorization_url_with_redirect(
            protocol,
            form_fields,
            redirect_uri,
        )?;
        oauth_sheet.provider = protocol;
        oauth_sheet.auth_url = Some(session.authorization_url.clone());
        oauth_sheet.redirect_uri = session.redirect_uri.clone();
        oauth_sheet.state_token = session.state.clone();
        oauth_sheet.code_verifier = Some(session.code_verifier.clone());
        oauth_sheet.in_progress = true;
        oauth_sheet.completed = false;
        oauth_sheet.error = None;
        Ok(session)
    }

    pub fn prepare_oauth_sheet(
        &self,
        protocol: ProtocolKind,
        form_fields: &ProtocolFormFields,
        oauth_sheet: &mut OAuthSheetModel,
    ) -> RusmitResult<OAuth2AuthorizationSession> {
        let session = self.prepare_oauth_authorization_url(protocol, form_fields)?;
        oauth_sheet.provider = protocol;
        oauth_sheet.auth_url = Some(session.authorization_url.clone());
        oauth_sheet.redirect_uri = session.redirect_uri.clone();
        oauth_sheet.state_token = session.state.clone();
        oauth_sheet.code_verifier = Some(session.code_verifier.clone());
        oauth_sheet.in_progress = true;
        oauth_sheet.completed = false;
        oauth_sheet.error = None;
        Ok(session)
    }

    pub async fn exchange_oauth_code_or_complete(
        &self,
        protocol: ProtocolKind,
        form_fields: &mut ProtocolFormFields,
        code_verifier: &str,
        redirect_uri: &str,
        auth_code: &str,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<OAuthTokenSet> {
        let cancel = parent_cancel.child_token();
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("OAuth2 code exchange cancelled"));
        }
        let extracted_code = extract_oauth_authorization_code(auth_code);
        let code = extracted_code.trim();
        if code.is_empty() {
            return Err(RusmitError::configuration_invalid(
                "OAuth2 authorization code is required",
            ));
        }
        let verifier = code_verifier.trim();
        if verifier.is_empty() {
            return Err(RusmitError::configuration_invalid(
                "OAuth2 PKCE session not initialized (missing code_verifier)",
            ));
        }
        let redirect = redirect_uri.trim();
        if redirect.is_empty() && protocol != ProtocolKind::Dropbox {
            return Err(RusmitError::configuration_invalid(
                "OAuth2 redirect_uri must be non-empty",
            ));
        }
        let cfg = oauth_pkce_config_for_protocol(protocol, &form_fields.oauth_scopes)?;
        let service = format!("rusmit.oauth.{}", cfg.provider);
        let client_id =
            crate::oauth_config::effective_oauth_client_id(protocol, &form_fields.oauth_client_id);
        let mut flow = OAuth2PkceFlow::new(cfg, &client_id)?.with_keychain(
            Arc::clone(&self.keychain),
            service,
            "default",
        );
        if let Some(secret) =
            crate::oauth_config::effective_oauth_client_secret(protocol, &client_id)
        {
            flow = flow.with_client_secret(secret);
        }
        let tokens = flow
            .exchange_code(code, verifier, redirect, &cancel)
            .await?;
        form_fields.oauth_access_token = Some(tokens.access_token.clone());
        form_fields.oauth_refresh_token = tokens.refresh_token.clone();
        form_fields.oauth_token_expires_at = tokens.expires_at;
        Ok(tokens)
    }

    pub async fn complete_oauth_sheet_exchange(
        &self,
        form_fields: &mut ProtocolFormFields,
        oauth_sheet: &mut OAuthSheetModel,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<OAuthTokenSet> {
        let verifier = oauth_sheet.code_verifier.clone().ok_or_else(|| {
            let msg = "OAuth2 PKCE flow has not been started";
            oauth_sheet.error = Some(msg.to_string());
            RusmitError::configuration_invalid(msg)
        })?;
        match self
            .exchange_oauth_code_or_complete(
                oauth_sheet.provider,
                form_fields,
                &verifier,
                &oauth_sheet.redirect_uri,
                &oauth_sheet.auth_code,
                parent_cancel,
            )
            .await
        {
            Ok(tokens) => {
                oauth_sheet.clear_secrets();
                oauth_sheet.in_progress = false;
                oauth_sheet.completed = true;
                oauth_sheet.error = None;
                Ok(tokens)
            }
            Err(err) => {
                oauth_sheet.in_progress = false;
                oauth_sheet.completed = false;
                oauth_sheet.error = Some(err.to_string());
                Err(err)
            }
        }
    }

    pub async fn authorize_oauth_loopback(
        &self,
        protocol: ProtocolKind,
        form_fields: &mut ProtocolFormFields,
        oauth_sheet: &mut OAuthSheetModel,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<OAuthTokenSet> {
        let cancel = parent_cancel.child_token();
        let has_existing_session = oauth_sheet.provider == protocol
            && oauth_sheet
                .auth_url
                .as_deref()
                .is_some_and(|u| !u.trim().is_empty())
            && oauth_sheet
                .code_verifier
                .as_deref()
                .is_some_and(|v| !v.trim().is_empty())
            && !oauth_sheet.state_token.trim().is_empty();

        // Custom URL scheme flow (x-rusmit-oauth://callback) across macOS, Windows, and Linux.
        let use_custom_scheme = if has_existing_session {
            oauth_sheet.redirect_uri.starts_with("x-rusmit-oauth://")
        } else {
            protocol == ProtocolKind::Dropbox
        };

        if use_custom_scheme {
            let (expected_state, auth_url) = if has_existing_session {
                (
                    oauth_sheet.state_token.clone(),
                    oauth_sheet.auth_url.clone().unwrap_or_default(),
                )
            } else {
                let session = self.prepare_oauth_sheet_with_redirect(
                    protocol,
                    form_fields,
                    crate::oauth_config::OAUTH_CUSTOM_REDIRECT_URI,
                    oauth_sheet,
                )?;
                (session.state, session.authorization_url)
            };

            if !self.is_isolated() {
                crate::oauth_scheme::register_custom_url_scheme_if_needed();
            }

            let (tx, rx) = tokio::sync::oneshot::channel();
            {
                let mut map = self
                    .oauth_callbacks
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                map.insert(expected_state.clone(), tx);
            }

            #[cfg(not(target_os = "macos"))]
            let ipc_listener = crate::oauth_scheme::OAuthIpcListener::bind(&self.config.storage_root)
                .await
                .ok();

            let _ = self.open_external_url(&auth_url).await;

            #[cfg(not(target_os = "macos"))]
            let code = if let Some(ipc) = ipc_listener {
                let mut rx = rx;
                loop {
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => {
                            let mut map = self.oauth_callbacks.lock().unwrap_or_else(|e| e.into_inner());
                            map.remove(&expected_state);
                            return Err(RusmitError::cancelled("OAuth2 authorization cancelled"));
                        }
                        recv = &mut rx => {
                            match recv {
                                Ok(res) => break res?,
                                Err(_) => return Err(RusmitError::cancelled("OAuth2 callback channel closed")),
                            }
                        }
                        fwd = ipc.wait_for_callback_url(&cancel) => {
                            if let Ok(raw_url) = fwd {
                                let _ = self.deliver_oauth_callback_url(&raw_url);
                            }
                        }
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        let mut map = self.oauth_callbacks.lock().unwrap_or_else(|e| e.into_inner());
                        map.remove(&expected_state);
                        return Err(RusmitError::cancelled("OAuth2 authorization cancelled"));
                    }
                    recv = rx => {
                        match recv {
                            Ok(res) => res?,
                            Err(_) => return Err(RusmitError::cancelled("OAuth2 callback channel closed")),
                        }
                    }
                }
            };

            #[cfg(target_os = "macos")]
            let code = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    let mut map = self.oauth_callbacks.lock().unwrap_or_else(|e| e.into_inner());
                    map.remove(&expected_state);
                    return Err(RusmitError::cancelled("OAuth2 authorization cancelled"));
                }
                recv = rx => {
                    match recv {
                        Ok(res) => res?,
                        Err(_) => return Err(RusmitError::cancelled("OAuth2 callback channel closed")),
                    }
                }
            };
            oauth_sheet.auth_code = code;
            return self
                .complete_oauth_sheet_exchange(form_fields, oauth_sheet, &cancel)
                .await;
        }

        let (listener, expected_state, auth_url) = if has_existing_session
            && !oauth_sheet.redirect_uri.trim().is_empty()
        {
            let fallback_port = if form_fields.oauth_redirect_port == 0 {
                8765
            } else {
                form_fields.oauth_redirect_port
            };
            let port = url::Url::parse(&oauth_sheet.redirect_uri)
                .ok()
                .and_then(|u| u.port())
                .unwrap_or(fallback_port);
            let (_bound_addr, listener) = OAuth2PkceFlow::bind_loopback_callback_listener(port).await?;
            let state = oauth_sheet.state_token.clone();
            let url = oauth_sheet.auth_url.clone().unwrap_or_default();
            (listener, state, url)
        } else {
            let port = if form_fields.oauth_redirect_port == 0 {
                8765
            } else {
                form_fields.oauth_redirect_port
            };
            let (bound_addr, listener) =
                OAuth2PkceFlow::bind_loopback_callback_listener(port).await?;
            let redirect_uri = format!("http://127.0.0.1:{}/callback", bound_addr.port());
            let session = self.prepare_oauth_sheet_with_redirect(
                protocol,
                form_fields,
                &redirect_uri,
                oauth_sheet,
            )?;
            (listener, session.state, session.authorization_url)
        };

        let _ = self.open_external_url(&auth_url).await;
        let code =
            OAuth2PkceFlow::await_loopback_callback(listener, &expected_state, &cancel).await?;
        oauth_sheet.auth_code = code;
        self.complete_oauth_sheet_exchange(form_fields, oauth_sheet, &cancel)
            .await
    }

    pub async fn remote_create_empty_file(
        &self,
        tab_id: Uuid,
        path: &VfsPath,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let cancel = parent_cancel.child_token();
        let req = TransferRequest {
            remote_path: path.clone(),
            byte_offset: 0,
            total_size: Some(0),
            gzipped: false,
        };
        self.with_tab_connection_retry(tab_id, &cancel, |conn| {
            let req = req.clone();
            let cancel = cancel.clone();
            async move { conn.upload(&req, &[], &cancel).await.map(|_| ()) }
        })
        .await
    }

    pub async fn remote_create_symlink(
        &self,
        tab_id: Uuid,
        link_path: &VfsPath,
        target: &VfsPath,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let cancel = parent_cancel.child_token();
        self.with_tab_connection_retry(tab_id, &cancel, |conn| {
            let link_path = link_path.clone();
            let target = target.clone();
            let cancel = cancel.clone();
            async move { conn.create_symlink(&link_path, &target, &cancel).await }
        })
        .await
    }

    pub async fn remote_rename(
        &self,
        tab_id: Uuid,
        from: &VfsPath,
        to: &VfsPath,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let cancel = parent_cancel.child_token();
        self.with_tab_connection_retry(tab_id, &cancel, |conn| {
            let from = from.clone();
            let to = to.clone();
            let cancel = cancel.clone();
            async move { conn.rename(&from, &to, &cancel).await }
        })
        .await
    }

    pub async fn batch_rename_remote(
        &self,
        tab_id: Uuid,
        dir: &VfsPath,
        model: &BatchRenameModel,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<usize> {
        let cancel = parent_cancel.child_token();
        if let Some(ref err) = model.regex_error {
            return Err(RusmitError::configuration_invalid(err.clone()));
        }
        let mut renamed = 0usize;
        for (old_name, new_name) in &model.preview_names {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("batch_rename_remote cancelled"));
            }
            if old_name == new_name {
                continue;
            }
            let valid_new = crate::state::validate_non_empty_name(new_name)?;
            let from = dir.join(old_name)?;
            let to = dir.join(&valid_new)?;
            self.with_tab_connection_retry(tab_id, &cancel, |conn| {
                let from = from.clone();
                let to = to.clone();
                let cancel = cancel.clone();
                async move { conn.rename(&from, &to, &cancel).await }
            })
            .await?;
            renamed += 1;
        }
        Ok(renamed)
    }

    pub async fn remote_move(
        &self,
        tab_id: Uuid,
        from: &VfsPath,
        to_dir: &VfsPath,
        new_name: &str,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let cancel = parent_cancel.child_token();
        let new_name_owned = new_name.to_string();
        self.with_tab_connection_retry(tab_id, &cancel, |conn| {
            let from = from.clone();
            let to_dir = to_dir.clone();
            let new_name_owned = new_name_owned.clone();
            let cancel = cancel.clone();
            async move {
                conn.move_node(&from, &to_dir, &new_name_owned, &cancel)
                    .await
            }
        })
        .await
    }

    pub async fn remote_delete(
        &self,
        tab_id: Uuid,
        paths: &[VfsPath],
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let cancel = parent_cancel.child_token();
        for path in paths {
            self.with_tab_connection_retry(tab_id, &cancel, |conn| {
                let path = path.clone();
                let cancel = cancel.clone();
                async move { conn.delete(&path, &cancel).await }
            })
            .await?;
        }
        Ok(())
    }

    pub async fn remote_chmod(
        &self,
        tab_id: Uuid,
        path: &VfsPath,
        perms: &FilePermissions,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let cancel = parent_cancel.child_token();
        let perms_owned = perms.clone();
        self.with_tab_connection_retry(tab_id, &cancel, |conn| {
            let path = path.clone();
            let perms_owned = perms_owned.clone();
            let cancel = cancel.clone();
            async move { conn.change_attributes(&path, &perms_owned, &cancel).await }
        })
        .await
    }

    pub async fn remote_raw_command(
        &self,
        tab_id: Uuid,
        command: &str,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<String> {
        let cancel = parent_cancel.child_token();
        let command_owned = command.to_string();
        self.with_tab_connection_retry(tab_id, &cancel, |conn| {
            let command_owned = command_owned.clone();
            let cancel = cancel.clone();
            async move { conn.raw_command(&command_owned, &cancel).await }
        })
        .await
    }

    // -------------------------------------------------------------------------
    // Favorites, Places, Bonjour, URL Actions
    // -------------------------------------------------------------------------

    pub async fn load_favorites_snapshot(&self) -> RusmitResult<FavoriteStoreSnapshot> {
        Ok(self.favorites_store.snapshot().await)
    }

    pub async fn save_favorite(
        &self,
        record: FavoriteRecord,
        secret: Option<&str>,
    ) -> RusmitResult<FavoriteRecord> {
        if let Some(sec) = secret.filter(|s| !s.is_empty()) {
            self.favorites_store
                .save_with_secret(record, sec, self.keychain.as_ref())
                .await
        } else {
            self.favorites_store.save_favorite(record.clone()).await?;
            Ok(record)
        }
    }

    pub async fn load_favorite_secret(
        &self,
        record: &FavoriteRecord,
    ) -> RusmitResult<Option<String>> {
        self.favorites_store
            .load_secret(record, self.keychain.as_ref())
            .await
    }

    pub async fn delete_favorite(&self, id: Uuid) -> RusmitResult<bool> {
        let deleted = self
            .favorites_store
            .delete_favorite_with_secret(id, self.keychain.as_ref())
            .await?;
        if deleted {
            let _ = self.save_favorite_ssh_key(id, None);
        }
        Ok(deleted)
    }

    pub fn save_favorite_ssh_key(
        &self,
        favorite_id: Uuid,
        ssh_key_path: Option<&str>,
    ) -> RusmitResult<()> {
        let clean = ssh_key_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let serialized = {
            let mut guard = self.favorite_ssh_keys.write().map_err(|_| {
                RusmitError::new(ErrorKind::Internal, "favorite_ssh_keys lock poisoned")
            })?;
            match clean {
                Some(path) => {
                    guard.insert(favorite_id, path);
                }
                None => {
                    guard.remove(&favorite_id);
                }
            }
            serde_json::to_string_pretty(&*guard).map_err(|e| {
                RusmitError::new(
                    ErrorKind::Internal,
                    format!("failed to serialize favorite_ssh_keys: {e}"),
                )
            })?
        };
        let path = self.config.storage_root.join("favorite_ssh_keys.json");
        std::fs::write(path, serialized)?;
        Ok(())
    }

    pub fn load_favorite_ssh_key(&self, favorite_id: Uuid) -> Option<String> {
        self.favorite_ssh_keys
            .read()
            .ok()
            .and_then(|g| g.get(&favorite_id).cloned())
    }

    pub fn load_all_favorite_ssh_keys(&self) -> BTreeMap<Uuid, String> {
        self.favorite_ssh_keys
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub async fn save_group(&self, group: FavoriteGroup) -> RusmitResult<()> {
        self.favorites_store.save_group(group).await
    }

    pub async fn delete_group(&self, id: Uuid) -> RusmitResult<bool> {
        self.favorites_store.delete_group(id).await
    }

    pub async fn save_place(&self, place: PlaceBookmark) -> RusmitResult<()> {
        self.favorites_store.save_place(place).await
    }

    pub async fn delete_place(&self, id: Uuid) -> RusmitResult<bool> {
        self.favorites_store.delete_place(id).await
    }

    pub async fn clear_history(&self) -> RusmitResult<()> {
        self.favorites_store.clear_history().await
    }

    pub async fn discover_bonjour(
        &self,
        timeout: Duration,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<Vec<BonjourServiceRecord>> {
        let cancel = parent_cancel.child_token();
        self.bonjour.discover(&[], timeout, &cancel).await
    }

    pub fn parse_url_action(&self, raw_url: &str) -> RusmitResult<RusmitUrlAction> {
        RusmitUrlAction::parse(raw_url)
    }

    // -------------------------------------------------------------------------
    // Activity Queue & Transfers (including Drag-and-Drop)
    // -------------------------------------------------------------------------

    pub async fn enqueue_transfer(
        &self,
        job: TransferJob,
        source: TransferEndpoint,
        destination: TransferEndpoint,
        priority: u8,
    ) -> Uuid {
        let mut q = self.activity_queue.lock().await;
        q.enqueue_with_priority(job, source, destination, priority)
    }

    pub async fn enqueue_drag_drop(
        &self,
        tab_id: Uuid,
        payload: &DragDropPayload,
        dest_endpoint: &DragDropEndpoint,
    ) -> RusmitResult<Vec<Uuid>> {
        let tab_remote = self.tab_endpoints.read().await.get(&tab_id).cloned();
        let dest_vfs_dir = match dest_endpoint {
            DragDropEndpoint::Local { root_dir } => VfsPath::parse(&root_dir.to_string_lossy())?,
            DragDropEndpoint::Remote { directory, .. } => directory.clone(),
        };

        let jobs = payload.resolve_transfer_jobs(&dest_vfs_dir);
        let mut ids = Vec::with_capacity(jobs.len());
        let mut queue = self.activity_queue.lock().await;

        for job in jobs {
            let file_name = job.source_path.file_name().unwrap_or("item").to_string();
            let src_ep = match &payload.source_endpoint {
                DragDropEndpoint::Local { .. } => {
                    TransferEndpoint::Local(PathBuf::from(job.source_path.as_str()))
                }
                DragDropEndpoint::Remote { .. } => {
                    let (creds, opts) = tab_remote.clone().ok_or_else(|| {
                        RusmitError::configuration_invalid(
                            "remote source drag-drop requires active connection credentials",
                        )
                    })?;
                    TransferEndpoint::Remote {
                        key: EndpointKey::from_credentials(&creds),
                        creds,
                        path: job.source_path.clone(),
                        options: opts,
                    }
                }
            };
            let dst_ep = match dest_endpoint {
                DragDropEndpoint::Local { root_dir } => {
                    TransferEndpoint::Local(root_dir.join(&file_name))
                }
                DragDropEndpoint::Remote { directory, .. } => {
                    let (creds, opts) = tab_remote.clone().ok_or_else(|| {
                        RusmitError::configuration_invalid(
                            "remote destination drag-drop requires active connection credentials",
                        )
                    })?;
                    TransferEndpoint::Remote {
                        key: EndpointKey::from_credentials(&creds),
                        creds,
                        path: directory.join(&file_name)?,
                        options: opts,
                    }
                }
            };
            let id = queue.enqueue_with_endpoints(job, src_ep, dst_ep);
            ids.push(id);
        }
        Ok(ids)
    }

    pub async fn run_pending_transfers(
        &self,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<QueueRunReport> {
        let cancel = parent_cancel.child_token();
        let mut q = self.activity_queue.lock().await;
        q.run_pending(&self.connection_pool, &self.connection_factory, &cancel)
            .await
    }

    pub async fn queue_jobs_snapshot(&self) -> Vec<TransferJob> {
        self.activity_queue.lock().await.jobs().to_vec()
    }

    pub fn live_queue_snapshot(&self) -> Vec<LiveJobProgress> {
        self.queue_controller.live_jobs_snapshot()
    }

    pub async fn queue_job_errors_snapshot(&self) -> BTreeMap<Uuid, String> {
        self.activity_queue.lock().await.job_errors_map()
    }

    pub async fn clear_finished_transfers(&self) -> usize {
        self.activity_queue.lock().await.clear_finished()
    }

    pub async fn remove_transfer_job(&self, id: Uuid) -> bool {
        self.activity_queue.lock().await.remove_job(id)
    }

    pub async fn update_transfer_rules_and_throttle(
        &self,
        rules: RuleSet,
        upload_kbps: Option<u64>,
        download_kbps: Option<u64>,
    ) {
        self.throttle.set_limits(BandwidthThrottle {
            upload_kib_per_sec: upload_kbps,
            download_kib_per_sec: download_kbps,
        });
        let mut q = self.activity_queue.lock().await;
        q.set_rule_set(rules);
    }

    pub async fn resume_resolved_conflict_transfer(
        &self,
        tab_id: Uuid,
        resolved: &ResolvedConflictTransfer,
    ) -> RusmitResult<Option<Uuid>> {
        if resolved.apply_to_all {
            self.set_default_conflict_mode(resolved.mode);
        }
        if resolved.mode == ConflictMode::Skip {
            return Ok(None);
        }
        if let Some(job_id) = resolved.pending.job_id {
            let mut q = self.activity_queue.lock().await;
            q.resume_job(job_id)?;
            return Ok(Some(job_id));
        }
        if let (Some(src_ep), Some(dst_ep)) = (
            resolved.pending.source_endpoint.clone(),
            resolved.pending.dest_endpoint.clone(),
        ) {
            let dest_dir = resolved
                .pending
                .dest_path
                .parent()
                .unwrap_or_else(VfsPath::root);
            let payload = DragDropPayload {
                source_pane: SelectedPane::Left,
                source_endpoint: src_ep,
                items: vec![resolved.pending.source_path.clone()],
                bypass_rules: false,
                conflict_mode: resolved.mode,
            };
            let adjusted_dst = match dst_ep {
                DragDropEndpoint::Local { root_dir } => {
                    let parent_dir = Path::new(resolved.pending.dest_path.as_str())
                        .parent()
                        .map(Path::to_path_buf)
                        .unwrap_or(root_dir);
                    DragDropEndpoint::Local {
                        root_dir: parent_dir,
                    }
                }
                DragDropEndpoint::Remote { protocol, host, .. } => DragDropEndpoint::Remote {
                    protocol,
                    host,
                    directory: dest_dir,
                },
            };
            let ids = self
                .enqueue_drag_drop(tab_id, &payload, &adjusted_dst)
                .await?;
            return Ok(ids.into_iter().next());
        }
        Err(RusmitError::configuration_invalid(
            "pending conflict transfer missing job_id and endpoint metadata",
        ))
    }

    // -------------------------------------------------------------------------
    // Folder Sync (`FolderSyncEngine`)
    // -------------------------------------------------------------------------

    pub async fn plan_sync_endpoints(
        &self,
        source: &SyncEndpoint,
        destination: &SyncEndpoint,
        options: &SyncOptions,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<SyncPlan> {
        let cancel = parent_cancel.child_token();
        let mut sim_opts = options.clone();
        sim_opts.dry_run = true;
        let engine = FolderSyncEngine::new();
        let (plan, _) = engine
            .sync_endpoints(source, destination, &sim_opts, &cancel)
            .await?;
        Ok(plan)
    }

    pub async fn execute_sync_endpoints(
        &self,
        source: &SyncEndpoint,
        destination: &SyncEndpoint,
        options: &SyncOptions,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<(SyncPlan, SyncReport)> {
        let cancel = parent_cancel.child_token();
        let engine = FolderSyncEngine::new();
        engine
            .sync_endpoints(source, destination, options, &cancel)
            .await
    }

    // -------------------------------------------------------------------------
    // Remote Editor & QuickLook Preview (with staging cleanup & dirty/save invariants)
    // -------------------------------------------------------------------------

    async fn download_remote_with_meta(
        &self,
        tab_id: Uuid,
        remote_path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<(Option<VfsNode>, Vec<u8>)> {
        self.with_tab_connection_retry(tab_id, cancel, |conn| {
            let remote_path = remote_path.clone();
            let cancel = cancel.clone();
            async move {
                let meta = conn.stat(&remote_path, &cancel).await.ok();
                let req = TransferRequest {
                    remote_path,
                    byte_offset: 0,
                    total_size: meta.as_ref().map(|m| m.size_bytes),
                    gzipped: false,
                };
                let bytes = conn.download(&req, &cancel).await?;
                Ok((meta, bytes))
            }
        })
        .await
    }

    pub async fn open_remote_editor(
        &self,
        tab_id: Uuid,
        remote_path: &VfsPath,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<RemoteEditorModel> {
        let cancel = parent_cancel.child_token();
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("open_remote_editor cancelled"));
        }
        let (meta, bytes) = self
            .download_remote_with_meta(tab_id, remote_path, &cancel)
            .await?;

        tokio::fs::create_dir_all(&self.config.staging_root).await?;
        let safe_name = remote_path
            .file_name()
            .unwrap_or("remote_file.txt")
            .replace(['/', '\\', '\0'], "_");
        let staging_path =
            self.config
                .staging_root
                .join(format!("{}_{}_{}", tab_id, Uuid::new_v4(), safe_name));
        tokio::fs::write(&staging_path, &bytes).await?;

        if cancel.is_cancelled() {
            let _ = tokio::fs::remove_file(&staging_path).await;
            return Err(RusmitError::cancelled("open_remote_editor cancelled"));
        }
        self.register_staging_file(tab_id, staging_path.clone());

        let detected = EncodingDetector::new(false).detect(&bytes)?;
        let syntax = RemoteEditorModel::detect_syntax_from_path(remote_path);

        Ok(RemoteEditorModel {
            remote_path: remote_path.clone(),
            encoding: detected.mime_charset,
            content: detected.decoded,
            dirty: false,
            quicklook: QuickLookPreviewModel::default(),
            open: true,
            local_staging_path: Some(staging_path),
            syntax,
            remote_modified_at: meta.as_ref().and_then(|m| m.modified_at),
            remote_size_bytes: meta.map(|m| m.size_bytes),
            ..RemoteEditorModel::default()
        })
    }

    pub async fn save_remote_editor(
        &self,
        tab_id: Uuid,
        editor: &mut RemoteEditorModel,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        let cancel = parent_cancel.child_token();
        editor.saving = true;
        editor.save_error = None;

        let encoded = match encode_for_remote(&editor.content, &editor.encoding) {
            Ok(bytes) => bytes,
            Err(err) => {
                editor.mark_save_failed(err.to_string());
                return Err(err);
            }
        };

        if cancel.is_cancelled() {
            let err = RusmitError::cancelled("save_remote_editor cancelled");
            editor.mark_save_failed(err.to_string());
            return Err(err);
        }

        let req = TransferRequest {
            remote_path: editor.remote_path.clone(),
            byte_offset: 0,
            total_size: Some(encoded.len() as u64),
            gzipped: false,
        };

        let upload_res = self
            .with_tab_connection_retry(tab_id, &cancel, |conn| {
                let req = req.clone();
                let encoded = encoded.clone();
                let cancel = cancel.clone();
                async move { conn.upload(&req, &encoded, &cancel).await }
            })
            .await;

        match upload_res {
            Ok(written) => {
                if let Some(ref staging) = editor.local_staging_path {
                    let _ = tokio::fs::write(staging, &encoded).await;
                }
                editor.remote_size_bytes = Some(written);
                editor.mark_saved();
                Ok(written)
            }
            Err(err) => {
                editor.mark_save_failed(err.to_string());
                Err(err)
            }
        }
    }

    pub fn close_remote_editor(
        &self,
        editor: &mut RemoteEditorModel,
        force_discard: bool,
    ) -> CloseEditorGuard {
        if !force_discard && editor.request_close() == CloseEditorGuard::ConfirmSaveDiscardCancel {
            return CloseEditorGuard::ConfirmSaveDiscardCancel;
        }
        if let Some(staging) = editor.local_staging_path.take() {
            self.cleanup_staging_path(&staging);
        }
        editor.dirty = false;
        editor.open = false;
        CloseEditorGuard::AllowImmediate
    }

    pub async fn open_remote_quicklook(
        &self,
        tab_id: Uuid,
        remote_path: &VfsPath,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<QuickLookPreviewModel> {
        let cancel = parent_cancel.child_token();
        let (meta, bytes) = self
            .download_remote_with_meta(tab_id, remote_path, &cancel)
            .await?;
        let mut ql = QuickLookPreviewModel::default();
        ql.open_bytes(
            remote_path.clone(),
            &bytes,
            meta.and_then(|m| m.modified_at),
        );
        Ok(ql)
    }

    pub async fn open_local_quicklook(
        &self,
        local_path: &Path,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<QuickLookPreviewModel> {
        let cancel = parent_cancel.child_token();
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("open_local_quicklook cancelled"));
        }
        let bytes = tokio::fs::read(local_path).await?;
        let vfs_path = VfsPath::parse(&local_path.to_string_lossy())?;
        let modified_at = tokio::fs::metadata(local_path)
            .await
            .ok()
            .and_then(|m| m.modified().ok())
            .map(Into::into);
        let mut ql = QuickLookPreviewModel::default();
        ql.open_bytes(vfs_path, &bytes, modified_at);
        Ok(ql)
    }

    // -------------------------------------------------------------------------
    // SSH Key Management (`rusmit-ssh`) & Encrypted Config Sync (`rusmit-sync`)
    // -------------------------------------------------------------------------

    pub fn list_ssh_keys_in_dir(&self, ssh_dir: &Path) -> RusmitResult<Vec<SshKeyEntry>> {
        if !ssh_dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in std::fs::read_dir(ssh_dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".pub") || name == "known_hosts" || name == "config" {
                continue;
            }
            let Ok(content) = std::fs::read_to_string(&path) else {
                continue;
            };
            if !content.contains("PRIVATE KEY") {
                continue;
            }
            let pub_path = path.with_extension(
                path.extension()
                    .map(|e| format!("{}.pub", e.to_string_lossy()))
                    .unwrap_or_else(|| "pub".to_string()),
            );
            let pub_text = std::fs::read_to_string(&pub_path).ok();

            match SshKeyLoader::parse_private_key(&content, None) {
                Ok(loaded) => {
                    let pub_openssh = loaded
                        .public_key
                        .to_openssh()
                        .unwrap_or_else(|_| pub_text.unwrap_or_default());
                    out.push(SshKeyEntry {
                        label: name,
                        path: Some(path),
                        key_type: loaded.key_type,
                        fingerprint_sha256: loaded.fingerprint_sha256,
                        public_key_openssh: pub_openssh,
                        encrypted: false,
                    });
                }
                Err(err) if err.protocol_code.as_deref() == Some("KEY_ENCRYPTED") => {
                    let (key_type, fingerprint, pub_openssh) = if let Some(ref pt) = pub_text {
                        if let Ok(pk) = SshKeyLoader::parse_public_key(pt) {
                            (
                                SshKeyType::from_ssh_key_algorithm(&pk.algorithm()),
                                public_key_sha256_fingerprint(&pk),
                                pt.trim().to_string(),
                            )
                        } else {
                            (SshKeyType::Ed25519, "Encrypted".to_string(), String::new())
                        }
                    } else {
                        (SshKeyType::Ed25519, "Encrypted".to_string(), String::new())
                    };
                    out.push(SshKeyEntry {
                        label: name,
                        path: Some(path),
                        key_type,
                        fingerprint_sha256: fingerprint,
                        public_key_openssh: pub_openssh,
                        encrypted: true,
                    });
                }
                Err(_) => {}
            }
        }
        out.sort_by(|a, b| a.label.cmp(&b.label));
        Ok(out)
    }

    pub fn generate_ssh_key(
        &self,
        draft: &KeyGenerationDraft,
        output_dir: &Path,
    ) -> RusmitResult<SshKeyEntry> {
        let clean_name = crate::state::validate_non_empty_name(&draft.output_filename)?;
        let spec = match draft.key_type {
            SshKeyType::Ed25519 => KeyGenSpec::Ed25519,
            SshKeyType::Ecdsa => KeyGenSpec::Ecdsa(draft.ecdsa_curve()),
            SshKeyType::Rsa => KeyGenSpec::Rsa {
                bits: draft.rsa_bits,
            },
            other => {
                return Err(RusmitError::unsupported(format!(
                    "cannot generate key of type {other:?} in software"
                )));
            }
        };

        std::fs::create_dir_all(output_dir)?;
        let priv_key = SshKeyLoader::generate_key(spec, &draft.comment)?;
        let pub_openssh = priv_key.public_key().to_openssh().map_err(|e| {
            RusmitError::new(ErrorKind::Internal, format!("public key encode: {e}"))
        })?;
        let fingerprint = public_key_sha256_fingerprint(priv_key.public_key());

        let encrypted = !draft.passphrase.is_empty();
        let pem = if encrypted {
            SshKeyLoader::encrypt_openssh_pem(&priv_key, &draft.passphrase)?
        } else {
            priv_key
                .to_openssh(LineEnding::LF)
                .map_err(|e| {
                    RusmitError::new(ErrorKind::Internal, format!("private key encode: {e}"))
                })?
                .to_string()
        };

        let priv_path = output_dir.join(&clean_name);
        let pub_path = output_dir.join(format!("{clean_name}.pub"));
        std::fs::write(&priv_path, pem)?;
        std::fs::write(&pub_path, format!("{pub_openssh}\n"))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&priv_path, std::fs::Permissions::from_mode(0o600));
        }

        Ok(SshKeyEntry {
            label: clean_name,
            path: Some(priv_path),
            key_type: SshKeyType::from_ssh_key_algorithm(&priv_key.algorithm()),
            fingerprint_sha256: fingerprint,
            public_key_openssh: pub_openssh,
            encrypted,
        })
    }

    pub async fn sync_vault(
        &self,
        prefs: &PreferencesModel,
        payload: Vec<u8>,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<Option<VaultCursor>> {
        let cancel = parent_cancel.child_token();
        prefs.validate_vault()?;
        let passphrase = prefs.vault_passphrase.as_deref().ok_or_else(|| {
            RusmitError::configuration_invalid("sync vault requires a non-empty passphrase")
        })?;
        let mut salt = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt);
        let rounds = match prefs.kdf {
            rusmit_sync::KdfAlgorithm::Pbkdf2Sha256 { rounds } => rounds,
            rusmit_sync::KdfAlgorithm::Argon2id { .. } => rusmit_sync::MIN_KDF_ROUNDS,
        };
        let key = SyncVaultKey::new(&prefs.vault_key_id, rounds, hex::encode(salt))?;
        let mut vault = AesGcmVaultSync::from_passphrase(passphrase, key, prefs.kdf)?;
        if matches!(prefs.vault_backend, SyncVaultBackend::S3Bucket { .. }) {
            let secret = prefs.vault_s3_secret_key.clone().ok_or_else(|| {
                RusmitError::configuration_invalid("S3 vault backend requires secret key")
            })?;
            vault = vault.with_s3_options(S3VaultOptions {
                access_key: prefs.vault_s3_access_key.clone(),
                secret_key: secret,
                region: prefs.vault_s3_region.clone(),
                object_prefix: "rusmit-vault".to_string(),
                trust_policy: None,
                create_bucket_if_missing: true,
            });
        }
        vault.set_local_payload(payload).await;
        vault.sync_session(&prefs.vault_backend, &cancel).await?;
        Ok(vault.last_cursor().await)
    }

    pub fn detect_mime_for_path(path: &Path) -> &'static str {
        MimeTypeRegistry::mime_for_path(path)
    }

    pub fn connect_protocol_options() -> &'static [ProtocolKind] {
        ProtocolKind::all_variants()
    }
}

fn extract_oauth_authorization_code(raw: &str) -> String {
    let trimmed = raw.trim();
    if (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        && let Ok(parsed) = url::Url::parse(trimmed)
        && let Some((_, code)) = parsed.query_pairs().find(|(k, _)| k == "code")
    {
        return code.into_owned();
    }
    trimmed.to_string()
}

fn oauth_pkce_config_for_protocol(
    protocol: ProtocolKind,
    custom_scopes: &[String],
) -> RusmitResult<OAuth2PkceConfig> {
    let mut cfg = match protocol {
        ProtocolKind::GoogleDrive => GoogleDriveConnection::default_pkce_config(),
        ProtocolKind::Dropbox => DropboxConnection::default_pkce_config(),
        ProtocolKind::Box => BoxConnection::default_pkce_config(),
        ProtocolKind::OneDrive => OneDriveConnection::personal_pkce_config(),
        ProtocolKind::OneDriveForBusiness => OneDriveConnection::business_pkce_config(),
        other => {
            return Err(RusmitError::unsupported(format!(
                "protocol {:?} does not support OAuth 2.0 PKCE",
                other
            )));
        }
    };
    let clean_scopes: Vec<String> = custom_scopes
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if !clean_scopes.is_empty() {
        cfg.scopes = clean_scopes;
    }
    cfg.validate()?;
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{BatchRenameMode, PendingConflictTransfer, QuickLookPreviewKind};
    use async_trait::async_trait;
    use rusmit_core::TranscriptDirection;
    use rusmit_sync::SyncDirection;
    use rusmit_vfs::NodeKind;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Default)]
    struct EngineMockState {
        files: Mutex<HashMap<String, Vec<u8>>>,
        fail_uploads: AtomicBool,
        network_down: AtomicBool,
        dead_generation: AtomicUsize,
        open_count: AtomicUsize,
    }

    struct EngineMockConn {
        state: Arc<EngineMockState>,
        generation: usize,
    }

    impl EngineMockConn {
        fn check_alive(&self) -> RusmitResult<()> {
            if self.state.network_down.load(Ordering::SeqCst)
                || self.generation <= self.state.dead_generation.load(Ordering::SeqCst)
            {
                return Err(RusmitError::network_io(
                    "simulated broken socket after network drop",
                ));
            }
            Ok(())
        }
    }

    #[async_trait]
    impl RemoteConnection for EngineMockConn {
        fn protocol(&self) -> ProtocolKind {
            ProtocolKind::Sftp
        }
        async fn connect(
            &mut self,
            _creds: &ConnectionCredentials,
            _cancel: &CancellationToken,
        ) -> RusmitResult<()> {
            Ok(())
        }
        async fn disconnect(&mut self) -> RusmitResult<()> {
            Ok(())
        }
        async fn pwd(&self, _cancel: &CancellationToken) -> RusmitResult<VfsPath> {
            VfsPath::parse("/remote")
        }
        async fn change_dir(
            &mut self,
            _path: &VfsPath,
            _cancel: &CancellationToken,
        ) -> RusmitResult<()> {
            Ok(())
        }
        async fn list_dir(
            &self,
            dir: &VfsPath,
            _cancel: &CancellationToken,
        ) -> RusmitResult<Vec<VfsNode>> {
            self.check_alive()?;
            let prefix = if dir.is_root() {
                "/".to_string()
            } else {
                format!("{}/", dir.as_str())
            };
            let guard = self.state.files.lock().expect("lock");
            let mut out = Vec::new();
            let mut seen_dirs = std::collections::HashSet::new();
            for (k, v) in guard.iter() {
                let Some(rest) = k.strip_prefix(&prefix) else {
                    continue;
                };
                if rest.is_empty() {
                    continue;
                }
                if let Some((sub, _)) = rest.split_once('/') {
                    if !sub.is_empty() && seen_dirs.insert(sub.to_string()) {
                        out.push(VfsNode::new(sub, dir.join(sub)?, NodeKind::Folder, 0));
                    }
                } else {
                    out.push(VfsNode::new(
                        rest,
                        VfsPath::parse(k)?,
                        NodeKind::File,
                        v.len() as u64,
                    ));
                }
            }
            Ok(out)
        }
        async fn stat(&self, path: &VfsPath, _cancel: &CancellationToken) -> RusmitResult<VfsNode> {
            let guard = self.state.files.lock().expect("lock");
            if let Some(data) = guard.get(path.as_str()) {
                return Ok(VfsNode::new(
                    path.file_name().unwrap_or("item"),
                    path.clone(),
                    NodeKind::File,
                    data.len() as u64,
                ));
            }
            if path.is_root() {
                return Ok(VfsNode::new("/", VfsPath::root(), NodeKind::Folder, 0));
            }
            let dir_prefix = format!("{}/", path.as_str());
            if guard.keys().any(|k| k.starts_with(&dir_prefix)) {
                return Ok(VfsNode::new(
                    path.file_name().unwrap_or("folder"),
                    path.clone(),
                    NodeKind::Folder,
                    0,
                ));
            }
            Err(RusmitError::not_found("missing"))
        }
        async fn mkdir(
            &self,
            _path: &VfsPath,
            _perms: Option<&FilePermissions>,
            _cancel: &CancellationToken,
        ) -> RusmitResult<()> {
            self.check_alive()?;
            Ok(())
        }
        async fn download(
            &self,
            req: &TransferRequest,
            _cancel: &CancellationToken,
        ) -> RusmitResult<Vec<u8>> {
            self.check_alive()?;
            self.state
                .files
                .lock()
                .expect("lock")
                .get(req.remote_path.as_str())
                .cloned()
                .ok_or_else(|| RusmitError::not_found("missing remote file"))
        }
        async fn upload(
            &self,
            req: &TransferRequest,
            bytes: &[u8],
            _cancel: &CancellationToken,
        ) -> RusmitResult<u64> {
            if self.state.fail_uploads.load(Ordering::SeqCst) {
                return Err(RusmitError::network_io("upload blocked"));
            }
            self.state
                .files
                .lock()
                .expect("lock")
                .insert(req.remote_path.as_str().to_string(), bytes.to_vec());
            Ok(bytes.len() as u64)
        }
        async fn delete(&self, path: &VfsPath, _cancel: &CancellationToken) -> RusmitResult<()> {
            self.state.files.lock().expect("lock").remove(path.as_str());
            Ok(())
        }
        async fn rename(
            &self,
            from: &VfsPath,
            to: &VfsPath,
            _cancel: &CancellationToken,
        ) -> RusmitResult<()> {
            let mut guard = self.state.files.lock().expect("lock");
            let bytes = guard
                .remove(from.as_str())
                .ok_or_else(|| RusmitError::not_found("missing source"))?;
            guard.insert(to.as_str().to_string(), bytes);
            Ok(())
        }
        async fn move_node(
            &self,
            from: &VfsPath,
            to_dir: &VfsPath,
            new_name: &str,
            cancel: &CancellationToken,
        ) -> RusmitResult<()> {
            let dst = to_dir.join(new_name)?;
            self.rename(from, &dst, cancel).await
        }
        async fn remote_copy(
            &self,
            from: &VfsPath,
            to_dir: &VfsPath,
            new_name: &str,
            _cancel: &CancellationToken,
        ) -> RusmitResult<()> {
            let dst = to_dir.join(new_name)?;
            let mut guard = self.state.files.lock().expect("lock");
            let data = guard
                .get(from.as_str())
                .cloned()
                .ok_or_else(|| RusmitError::not_found("missing source"))?;
            guard.insert(dst.as_str().to_string(), data);
            Ok(())
        }
        async fn change_attributes(
            &self,
            _path: &VfsPath,
            _perms: &FilePermissions,
            _cancel: &CancellationToken,
        ) -> RusmitResult<()> {
            Ok(())
        }
        async fn resolve_symlink(
            &self,
            path: &VfsPath,
            _cancel: &CancellationToken,
        ) -> RusmitResult<VfsPath> {
            Ok(path.clone())
        }
        async fn create_symlink(
            &self,
            _link_path: &VfsPath,
            _target: &VfsPath,
            _cancel: &CancellationToken,
        ) -> RusmitResult<()> {
            Ok(())
        }
        async fn public_url(&self, base_url: &str, path: &VfsPath) -> RusmitResult<String> {
            Ok(format!("{base_url}{}", path.as_str()))
        }
        async fn raw_command(
            &self,
            command: &str,
            _cancel: &CancellationToken,
        ) -> RusmitResult<String> {
            self.check_alive()?;
            Ok(format!("200 OK: {command}"))
        }
        async fn keep_alive(&self, _cancel: &CancellationToken) -> RusmitResult<()> {
            Ok(())
        }
    }

    struct EngineMockFactory(Arc<EngineMockState>);

    #[async_trait]
    impl ConnectionFactory for EngineMockFactory {
        async fn open(
            &self,
            _creds: &ConnectionCredentials,
            transcript: Option<TranscriptSink>,
            cancel: &CancellationToken,
        ) -> RusmitResult<Box<dyn RemoteConnection>> {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("open cancelled"));
            }
            if self.0.network_down.load(Ordering::SeqCst) {
                return Err(RusmitError::network_io("network unreachable"));
            }
            if let Some(sink) = transcript {
                sink.append(TranscriptDirection::Outgoing, "OPEN mock-sftp");
            }
            let generation = self.0.open_count.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(Box::new(EngineMockConn {
                state: Arc::clone(&self.0),
                generation,
            }))
        }
    }

    #[tokio::test]
    async fn engine_config_builders_runtime_and_preferences_matrix() {
        let temp = TempDir::new("rusmit_eng_cfg");
        let iso_cfg = AppEngineConfig::isolated(temp.path());
        assert!(iso_cfg.is_isolated());
        assert_eq!(iso_cfg.staging_root, temp.path().join("staging"));
        let prod_cfg = AppEngineConfig::production();
        assert!(prod_cfg.max_connections >= 8 && prod_cfg.transcript_capacity >= 1000);

        let bridge = AppEngineBridge::with_config(iso_cfg)
            .expect("bridge")
            .with_bonjour(Arc::new(MockBonjourDiscovery::with_default_fixtures()))
            .with_keychain(Arc::new(InMemoryKeychainStore::new()))
            .with_prompt_handler(Arc::new(NonInteractivePromptHandler));
        assert!(bridge.is_isolated() && format!("{bridge:?}").contains("AppEngineBridge"));
        let _ = (
            bridge.config(),
            bridge.keychain(),
            bridge.prompt_handler(),
            bridge.queue_controller(),
            bridge.runtime_handle(),
        );
        assert!(!AppEngineBridge::connect_protocol_options().is_empty());
        assert_eq!(
            AppEngineBridge::detect_mime_for_path(Path::new("manifest.json")),
            "application/json"
        );

        let ran = Arc::new(AtomicBool::new(false));
        let ran_c = Arc::clone(&ran);
        bridge
            .spawn_cancellable(&CancellationToken::new(), move |_| {
                Box::pin(async move { ran_c.store(true, Ordering::SeqCst) })
            })
            .await
            .expect("join active");
        assert!(ran.load(Ordering::SeqCst));

        let skipped = Arc::new(AtomicBool::new(false));
        let skipped_c = Arc::clone(&skipped);
        let pre_cancelled = CancellationToken::new();
        pre_cancelled.cancel();
        bridge
            .spawn_cancellable(&pre_cancelled, move |_| {
                Box::pin(async move { skipped_c.store(true, Ordering::SeqCst) })
            })
            .await
            .expect("join cancelled");
        assert!(!skipped.load(Ordering::SeqCst));

        let mut prefs = PreferencesModel {
            connect_timeout_secs: 33,
            io_timeout_secs: 77,
            ssh_config_path: Some("/tmp/custom_ssh_cfg".to_string()),
            proxy_enabled: true,
            throttle_enabled: true,
            upload_limit_kbps: 256,
            download_limit_kbps: 512,
            rules_enabled: false,
            default_conflict_mode: ConflictMode::Overwrite,
            ..Default::default()
        };
        assert!(bridge.apply_preferences_to_engine(&prefs).await.is_err());
        prefs.proxy_host = "127.0.0.1".to_string();
        prefs.proxy_port = Some(8080);
        prefs.proxy_password = Some("SYNTHETIC_PROXY_TOKEN".to_string());
        bridge
            .apply_preferences_to_engine(&prefs)
            .await
            .expect("apply prefs");
        assert_eq!(
            bridge.current_runtime_preferences().default_conflict_mode,
            ConflictMode::Overwrite
        );
        let eff_opts = bridge.effective_connection_options(ConnectionOptions::default());
        assert_eq!(
            eff_opts.deadline_policy.connect_timeout,
            Duration::from_secs(33)
        );
        assert_eq!(
            eff_opts.ssh_config_path,
            Some(PathBuf::from("/tmp/custom_ssh_cfg"))
        );
        let proxy = bridge.effective_proxy_settings().expect("proxy");
        assert_eq!(proxy.port, Some(8080));
        assert!(!format!("{proxy:?}").contains("SYNTHETIC_PROXY_TOKEN"));
    }

    #[tokio::test]
    async fn engine_favorites_groups_places_keychain_bonjour_and_urls() {
        let temp = TempDir::new("rusmit_eng_favs");
        let mut bridge = AppEngineBridge::isolated(temp.path()).expect("bridge");
        bridge.init_favorites_from_disk().await.expect("init favs");

        let grp = FavoriteGroup::new("Staging", None).expect("grp");
        let grp_id = grp.id;
        bridge.save_group(grp).await.expect("save grp");

        let mut fav = FavoriteRecord::new("App SFTP", ProtocolKind::Sftp, "sftp.example.test");
        fav.group_id = Some(grp_id);
        let saved = bridge
            .save_favorite(fav, Some("unit-fav-secret"))
            .await
            .expect("save fav");
        assert_eq!(
            bridge
                .load_favorite_secret(&saved)
                .await
                .expect("sec")
                .as_deref(),
            Some("unit-fav-secret")
        );
        bridge
            .save_favorite_ssh_key(saved.id, Some(" /tmp/id_ed25519 "))
            .expect("ssh key");
        assert_eq!(
            bridge.load_favorite_ssh_key(saved.id).as_deref(),
            Some("/tmp/id_ed25519")
        );
        assert_eq!(bridge.load_all_favorite_ssh_keys().len(), 1);

        let no_sec = FavoriteRecord::new("Public FTP", ProtocolKind::Ftp, "ftp.example.test");
        let saved_public = bridge.save_favorite(no_sec, None).await.expect("public");
        assert_eq!(
            bridge
                .load_favorite_secret(&saved_public)
                .await
                .expect("none"),
            None
        );

        let place = PlaceBookmark::new("Downloads", temp.path().to_string_lossy()).expect("place");
        let place_id = place.id;
        bridge.save_place(place).await.expect("save place");

        let snap = bridge.load_favorites_snapshot().await.expect("snap");
        assert_eq!(
            (snap.favorites.len(), snap.groups.len(), snap.places.len()),
            (2, 1, 1)
        );

        assert!(bridge.delete_favorite(saved.id).await.expect("del fav"));
        assert!(!bridge.delete_favorite(saved.id).await.expect("del twice"));
        assert!(bridge.load_favorite_ssh_key(saved.id).is_none());
        assert!(bridge.delete_group(grp_id).await.expect("del grp"));
        assert!(bridge.delete_place(place_id).await.expect("del place"));
        bridge.clear_history().await.expect("clear history");

        let cancel = CancellationToken::new();
        let services = bridge
            .discover_bonjour(Duration::from_millis(15), &cancel)
            .await
            .expect("bonjour");
        assert!(!services.is_empty());
        assert!(
            bridge
                .parse_url_action("sftp://ops@example.test:22/srv")
                .is_ok()
        );
        assert_eq!(
            bridge
                .parse_url_action("x-rusmit-reg://unlock")
                .expect_err("disallowed")
                .kind,
            ErrorKind::UnsupportedOperation
        );
    }

    #[tokio::test]
    async fn engine_local_filesystem_archive_hash_chmod_and_batch_rename() {
        let temp = TempDir::new("rusmit_eng_local");
        let bridge = AppEngineBridge::isolated(temp.path()).expect("bridge");
        let cancel = CancellationToken::new();
        let work = temp.path().join("work");
        std::fs::create_dir_all(&work).expect("work dir");

        bridge
            .create_local_folder(&work, "sub", &cancel)
            .await
            .expect("mkdir");
        bridge
            .create_local_file(&work, "draft_1.txt", &cancel)
            .await
            .expect("touch 1");
        bridge
            .create_local_file(&work, "keep.txt", &cancel)
            .await
            .expect("touch 2");
        tokio::fs::write(work.join("draft_1.txt"), b"clean-engine-payload")
            .await
            .expect("write");

        let link_path = work.join("draft_link.txt");
        bridge
            .create_local_symlink(&link_path, &work.join("draft_1.txt"), &cancel)
            .await
            .expect("symlink");
        assert_eq!(
            bridge
                .list_local_dir(&work, &cancel)
                .await
                .expect("list")
                .len(),
            4
        );

        let mut br = BatchRenameModel {
            source_names: vec!["draft_1.txt".to_string(), "keep.txt".to_string()],
            find: "draft".to_string(),
            replace: "final".to_string(),
            mode: BatchRenameMode::ReplaceText,
            ..Default::default()
        };
        br.recompute_preview();
        assert_eq!(
            bridge
                .batch_rename_local(&work, &br, &cancel)
                .await
                .expect("br"),
            1
        );
        assert!(work.join("final_1.txt").exists());
        br.regex_error = Some("bad pattern".to_string());
        assert!(
            bridge
                .batch_rename_local(&work, &br, &cancel)
                .await
                .is_err()
        );

        let moved_path = work.join("sub").join("final_moved.txt");
        bridge
            .rename_local(&work.join("final_1.txt"), &moved_path, &cancel)
            .await
            .expect("move");
        assert_eq!(
            bridge.open_local_paths(&[], None).await.unwrap_err().kind,
            ErrorKind::InvalidPath
        );
        assert_eq!(
            bridge
                .open_local_paths(&[work.join("does_not_exist.txt")], None)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::NotFound
        );
        assert_eq!(
            bridge
                .open_local_paths(
                    std::slice::from_ref(&moved_path),
                    Some(&work.join("Missing.app")),
                )
                .await
                .unwrap_err()
                .kind,
            ErrorKind::NotFound
        );
        bridge
            .open_local_paths(std::slice::from_ref(&moved_path), None)
            .await
            .expect("open default");
        bridge
            .open_local_paths(std::slice::from_ref(&moved_path), Some(&work.join("sub")))
            .await
            .expect("open with app");
        let perms = FilePermissions {
            mode: Some(0o755),
            ..Default::default()
        };
        bridge
            .chmod_local(std::slice::from_ref(&moved_path), &perms, false, &cancel)
            .await
            .expect("chmod");
        let digest = bridge
            .hash_local_file(&moved_path, ChecksumAlgorithm::Sha256, &cancel)
            .await
            .expect("sha256");
        assert_eq!(digest.len(), 64);
        assert_eq!(
            bridge
                .open_local_quicklook(&moved_path, &cancel)
                .await
                .expect("ql")
                .kind,
            QuickLookPreviewKind::Text
        );

        let archive = bridge
            .archive_local_nodes(&[moved_path], &work, "bundle.zip", &cancel)
            .await
            .expect("archive");
        assert!(archive.size_bytes > 0);
        bridge
            .delete_local(&[link_path, work.join("bundle.zip")], &cancel)
            .await
            .expect("del");

        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert_eq!(
            bridge
                .create_local_folder(&work, "nope", &cancelled)
                .await
                .expect_err("c")
                .kind,
            ErrorKind::Cancelled
        );
    }

    #[tokio::test]
    async fn engine_remote_vfs_commands_and_transcript_lifecycle() {
        let temp = TempDir::new("rusmit_eng_remote");
        let mock_state = Arc::new(EngineMockState::default());
        let mut bridge = AppEngineBridge::isolated(temp.path())
            .expect("bridge")
            .with_connection_factory(Arc::new(EngineMockFactory(Arc::clone(&mock_state))));
        bridge.init_favorites_from_disk().await.expect("init");

        let tab_id = Uuid::new_v4();
        let cancel = CancellationToken::new();
        assert!(bridge.get_tab_connection(tab_id).await.is_err());

        let sheet = ConnectSheetModel {
            host: "127.0.0.1".to_string(),
            username: "ops".to_string(),
            password_or_token: Some("unit-pw".to_string()),
            ssh_key_path: Some("/tmp/id_unit".to_string()),
            save_to_favorites: true,
            favorite_name: "SavedFromConnect".to_string(),
            ..Default::default()
        };
        assert_eq!(
            bridge
                .connect_tab_with_sheet(tab_id, &sheet, &cancel)
                .await
                .expect("conn")
                .as_str(),
            "/remote"
        );
        assert_eq!(
            bridge
                .load_favorites_snapshot()
                .await
                .expect("s")
                .favorites
                .len(),
            1
        );
        assert!(!bridge.transcript().is_empty());
        bridge.transcript().clear();
        assert!(bridge.transcript().is_empty());

        let rdir = VfsPath::parse("/remote").expect("rdir");
        bridge
            .remote_mkdir(
                tab_id,
                &VfsPath::parse("/remote/sub").expect("p"),
                None,
                &cancel,
            )
            .await
            .expect("mkdir");
        let bucket = bridge
            .create_remote_bucket_or_dir(
                tab_id,
                SelectedPane::Right,
                "new-bucket",
                Some("us-east-1"),
                &cancel,
            )
            .await
            .expect("bucket");
        assert_eq!(bucket.as_str(), "/new-bucket");

        let empty_f = VfsPath::parse("/remote/draft.txt").expect("draft");
        bridge
            .remote_create_empty_file(tab_id, &empty_f, &cancel)
            .await
            .expect("empty");
        bridge
            .remote_create_symlink(
                tab_id,
                &VfsPath::parse("/remote/ln").expect("ln"),
                &empty_f,
                &cancel,
            )
            .await
            .expect("ln");

        let mut r_br = BatchRenameModel {
            source_names: vec!["draft.txt".to_string()],
            find: "draft".to_string(),
            replace: "ready".to_string(),
            ..Default::default()
        };
        r_br.recompute_preview();
        assert_eq!(
            bridge
                .batch_rename_remote(tab_id, &rdir, &r_br, &cancel)
                .await
                .expect("rbr"),
            1
        );
        bridge
            .remote_move(
                tab_id,
                &VfsPath::parse("/remote/ready.txt").expect("r"),
                &rdir,
                "moved.txt",
                &cancel,
            )
            .await
            .expect("mv");
        bridge
            .remote_chmod(
                tab_id,
                &VfsPath::parse("/remote/moved.txt").expect("m"),
                &FilePermissions::default(),
                &cancel,
            )
            .await
            .expect("chmod");
        assert_eq!(
            bridge
                .remote_raw_command(tab_id, "NOOP", &cancel)
                .await
                .expect("raw"),
            "200 OK: NOOP"
        );
        assert_eq!(
            bridge
                .list_remote_dir(tab_id, &rdir, &cancel)
                .await
                .expect("list")
                .len(),
            1
        );
        bridge
            .remote_delete(
                tab_id,
                &[VfsPath::parse("/remote/moved.txt").expect("m")],
                &cancel,
            )
            .await
            .expect("del");
        bridge.disconnect_tab(tab_id).await;
        assert!(bridge.get_tab_connection(tab_id).await.is_err());
    }

    #[tokio::test]
    async fn engine_remote_editor_quicklook_and_staging_invariants() {
        let temp = TempDir::new("rusmit_eng_editor");
        let mock_state = Arc::new(EngineMockState::default());
        mock_state
            .files
            .lock()
            .expect("lock")
            .insert("/remote/app.toml".to_string(), b"port = 3000\n".to_vec());
        let bridge = AppEngineBridge::isolated(temp.path())
            .expect("bridge")
            .with_connection_factory(Arc::new(EngineMockFactory(Arc::clone(&mock_state))));

        let tab_id = Uuid::new_v4();
        let cancel = CancellationToken::new();
        let creds = ConnectionCredentials {
            protocol: ProtocolKind::Sftp,
            host: "127.0.0.1".to_string(),
            port: 22,
            username: "tester".to_string(),
            password_or_token: Some("pw".to_string()),
            initial_path: None,
            trust_policy: rusmit_core::TlsTrustPolicy::InsecureTestbedOnly,
        };
        bridge
            .connect_tab_direct(tab_id, creds, ConnectionOptions::default(), &cancel)
            .await
            .expect("connect direct");

        let toml_p = VfsPath::parse("/remote/app.toml").expect("toml");
        assert!(
            bridge
                .open_remote_quicklook(tab_id, &toml_p, &cancel)
                .await
                .expect("ql")
                .active
        );

        let mut editor = bridge
            .open_remote_editor(tab_id, &toml_p, &cancel)
            .await
            .expect("ed");
        assert_eq!(bridge.tracked_staging_count(tab_id), 1);
        editor.edit_content("port = 4000\n");

        mock_state.fail_uploads.store(true, Ordering::SeqCst);
        assert!(
            bridge
                .save_remote_editor(tab_id, &mut editor, &cancel)
                .await
                .is_err()
        );
        assert!(editor.dirty && editor.save_error.is_some());
        assert_eq!(
            bridge.close_remote_editor(&mut editor, false),
            CloseEditorGuard::ConfirmSaveDiscardCancel
        );

        mock_state.fail_uploads.store(false, Ordering::SeqCst);
        bridge
            .save_remote_editor(tab_id, &mut editor, &cancel)
            .await
            .expect("save ok");
        assert!(!editor.dirty);
        assert_eq!(
            bridge.close_remote_editor(&mut editor, false),
            CloseEditorGuard::AllowImmediate
        );
        assert_eq!(bridge.tracked_staging_count(tab_id), 0);
    }

    #[tokio::test]
    async fn engine_transfers_drag_drop_conflict_resume_and_folder_sync() {
        let temp = TempDir::new("rusmit_eng_queue");
        let src_dir = temp.path().join("src");
        let dst_dir = temp.path().join("dst");
        let sync_dst = temp.path().join("sync_dst");
        for d in [&src_dir, &dst_dir, &sync_dst] {
            std::fs::create_dir_all(d).expect("mkdir");
        }
        std::fs::write(src_dir.join("alpha.txt"), b"alpha-bytes").expect("write alpha");

        let mock_state = Arc::new(EngineMockState::default());
        let bridge = AppEngineBridge::isolated(temp.path())
            .expect("bridge")
            .with_connection_factory(Arc::new(EngineMockFactory(Arc::clone(&mock_state))));

        let tab_id = Uuid::new_v4();
        let cancel = CancellationToken::new();
        let sheet = ConnectSheetModel {
            host: "127.0.0.1".to_string(),
            ..Default::default()
        };
        bridge
            .connect_tab_with_sheet(tab_id, &sheet, &cancel)
            .await
            .expect("conn");

        let local_src_vfs =
            VfsPath::parse(&src_dir.join("alpha.txt").to_string_lossy()).expect("v");
        let upload_payload = DragDropPayload {
            source_pane: SelectedPane::Left,
            source_endpoint: DragDropEndpoint::Local {
                root_dir: src_dir.clone(),
            },
            items: vec![local_src_vfs.clone()],
            bypass_rules: false,
            conflict_mode: ConflictMode::Overwrite,
        };
        let remote_ep = DragDropEndpoint::Remote {
            protocol: ProtocolKind::Sftp,
            host: "127.0.0.1".to_string(),
            directory: VfsPath::parse("/remote").expect("r"),
        };
        assert_eq!(
            bridge
                .enqueue_drag_drop(tab_id, &upload_payload, &remote_ep)
                .await
                .expect("dnd")
                .len(),
            1
        );
        assert_eq!(bridge.queue_jobs_snapshot().await.len(), 1);
        assert_eq!(bridge.live_queue_snapshot().len(), 1);
        assert_eq!(
            bridge
                .run_pending_transfers(&cancel)
                .await
                .expect("run")
                .completed,
            1
        );
        assert!(bridge.queue_job_errors_snapshot().await.is_empty());
        assert_eq!(bridge.clear_finished_transfers().await, 1);

        // Folder drag-drop upload (local folder -> remote) and download (remote folder -> local)
        let folder_root = temp.path().join("folder_root");
        let folder_src = folder_root.join("bundle_dir");
        std::fs::create_dir_all(folder_src.join("nested")).expect("mkdir folder_src");
        std::fs::write(folder_src.join("readme.txt"), b"folder-readme").expect("write readme");
        std::fs::write(folder_src.join("nested/data.bin"), b"nested-payload").expect("write data");
        let folder_upload = DragDropPayload {
            source_pane: SelectedPane::Left,
            source_endpoint: DragDropEndpoint::Local {
                root_dir: folder_root,
            },
            items: vec![VfsPath::parse(&folder_src.to_string_lossy()).expect("folder vfs")],
            bypass_rules: false,
            conflict_mode: ConflictMode::Overwrite,
        };
        bridge
            .enqueue_drag_drop(tab_id, &folder_upload, &remote_ep)
            .await
            .expect("enqueue folder upload");
        let folder_up_rep = bridge
            .run_pending_transfers(&cancel)
            .await
            .expect("run folder upload");
        assert_eq!((folder_up_rep.completed, folder_up_rep.failed), (1, 0));
        assert_eq!(folder_up_rep.bytes_transferred, 13 + 14);
        assert_eq!(bridge.clear_finished_transfers().await, 1);

        let folder_download = DragDropPayload {
            source_pane: SelectedPane::Right,
            source_endpoint: remote_ep.clone(),
            items: vec![VfsPath::parse("/remote/bundle_dir").expect("remote folder")],
            bypass_rules: false,
            conflict_mode: ConflictMode::Overwrite,
        };
        let local_dst_ep = DragDropEndpoint::Local {
            root_dir: dst_dir.clone(),
        };
        bridge
            .enqueue_drag_drop(tab_id, &folder_download, &local_dst_ep)
            .await
            .expect("enqueue folder download");
        let folder_dl_rep = bridge
            .run_pending_transfers(&cancel)
            .await
            .expect("run folder download");
        assert_eq!((folder_dl_rep.completed, folder_dl_rep.failed), (1, 0));
        assert_eq!(folder_dl_rep.bytes_transferred, 13 + 14);
        assert_eq!(
            std::fs::read(dst_dir.join("bundle_dir/nested/data.bin")).expect("downloaded nested"),
            b"nested-payload"
        );
        assert_eq!(bridge.clear_finished_transfers().await, 1);

        let direct_job = TransferJob::new(
            local_src_vfs.clone(),
            VfsPath::parse(&dst_dir.join("copy.txt").to_string_lossy()).expect("dst"),
        );
        let jid = bridge
            .enqueue_transfer(
                direct_job,
                TransferEndpoint::Local(src_dir.join("alpha.txt")),
                TransferEndpoint::Local(dst_dir.join("copy.txt")),
                5,
            )
            .await;
        assert!(bridge.remove_transfer_job(jid).await);

        let skip_res = ResolvedConflictTransfer {
            pending: PendingConflictTransfer::new(
                local_src_vfs.clone(),
                VfsPath::parse("/remote/a").expect("p"),
                None,
            ),
            mode: ConflictMode::Skip,
            apply_to_all: true,
        };
        assert_eq!(
            bridge
                .resume_resolved_conflict_transfer(tab_id, &skip_res)
                .await
                .expect("skip"),
            None
        );

        let mut requeue = PendingConflictTransfer::new(
            local_src_vfs,
            VfsPath::parse(&dst_dir.join("alpha.txt").to_string_lossy()).expect("dp"),
            Some(11),
        );
        requeue.source_endpoint = Some(DragDropEndpoint::Local {
            root_dir: src_dir.clone(),
        });
        requeue.dest_endpoint = Some(DragDropEndpoint::Local {
            root_dir: dst_dir.clone(),
        });
        let ov = ResolvedConflictTransfer {
            pending: requeue,
            mode: ConflictMode::Overwrite,
            apply_to_all: false,
        };
        assert!(
            bridge
                .resume_resolved_conflict_transfer(tab_id, &ov)
                .await
                .expect("req")
                .is_some()
        );

        let sync_opts = SyncOptions {
            direction: SyncDirection::LocalToRemote,
            ..Default::default()
        };
        let (ep_a, ep_b) = (
            SyncEndpoint::local(&src_dir),
            SyncEndpoint::local(&sync_dst),
        );
        assert_eq!(
            bridge
                .plan_sync_endpoints(&ep_a, &ep_b, &sync_opts, &cancel)
                .await
                .expect("plan")
                .actions
                .len(),
            1
        );
        assert!(!sync_dst.join("alpha.txt").exists());
        assert_eq!(
            bridge
                .execute_sync_endpoints(&ep_a, &ep_b, &sync_opts, &cancel)
                .await
                .expect("sync")
                .1
                .transferred_count,
            1
        );
    }

    #[tokio::test]
    async fn engine_ssh_keygen_key_listing_oauth_and_vault_sync() {
        let temp = TempDir::new("rusmit_eng_ssh_vault");
        let bridge = AppEngineBridge::isolated(temp.path()).expect("bridge");
        let ssh_dir = temp.path().join("ssh_keys");
        assert!(
            bridge
                .list_ssh_keys_in_dir(&ssh_dir)
                .expect("missing dir")
                .is_empty()
        );

        let ed_key = bridge
            .generate_ssh_key(
                &KeyGenerationDraft {
                    key_type: SshKeyType::Ed25519,
                    output_filename: "01_id_ed25519".to_string(),
                    ..Default::default()
                },
                &ssh_dir,
            )
            .expect("gen ed25519");
        assert!(!ed_key.encrypted && ed_key.fingerprint_sha256.starts_with("SHA256:"));

        let ecdsa_enc = bridge
            .generate_ssh_key(
                &KeyGenerationDraft {
                    key_type: SshKeyType::Ecdsa,
                    ecdsa_curve_bits: 256,
                    passphrase: "unit-test-passphrase".to_string(),
                    output_filename: "02_id_ecdsa_enc".to_string(),
                    ..Default::default()
                },
                &ssh_dir,
            )
            .expect("gen encrypted ecdsa");
        assert!(ecdsa_enc.encrypted);

        std::fs::write(ssh_dir.join("known_hosts"), b"localhost ssh-ed25519 AAAA\n").expect("kh");
        let keys = bridge.list_ssh_keys_in_dir(&ssh_dir).expect("list keys");
        assert_eq!(keys.len(), 2);

        let mut form = ProtocolFormFields {
            oauth_client_id: "unit-oauth-client".to_string(),
            oauth_scopes: vec!["  files.read  ".to_string()],
            ..Default::default()
        };
        for pk in [
            ProtocolKind::GoogleDrive,
            ProtocolKind::Dropbox,
            ProtocolKind::Box,
            ProtocolKind::OneDrive,
            ProtocolKind::OneDriveForBusiness,
        ] {
            assert!(
                bridge
                    .prepare_oauth_authorization_url(pk, &form)
                    .expect("oauth url")
                    .authorization_url
                    .contains("code_challenge=")
            );
        }
        assert!(
            bridge
                .prepare_oauth_authorization_url(ProtocolKind::Sftp, &form)
                .is_err()
        );

        let mut oauth_sheet = OAuthSheetModel::default();
        bridge
            .prepare_oauth_sheet(ProtocolKind::GoogleDrive, &form, &mut oauth_sheet)
            .expect("sheet");
        let cancel = CancellationToken::new();
        assert!(
            bridge
                .complete_oauth_sheet_exchange(&mut form, &mut oauth_sheet, &cancel)
                .await
                .is_err()
        );

        let mut prefs = PreferencesModel {
            vault_backend: SyncVaultBackend::LocalVault {
                path: temp.path().join("vault").to_string_lossy().into_owned(),
            },
            ..Default::default()
        };
        assert!(
            bridge
                .sync_vault(&prefs, b"{}".to_vec(), &cancel)
                .await
                .is_err()
        );
        prefs.vault_passphrase = Some("unit-vault-passphrase".to_string());
        let cursor = bridge
            .sync_vault(&prefs, br#"{"favorites":[]}"#.to_vec(), &cancel)
            .await
            .expect("vault sync")
            .expect("cursor");
        assert_eq!(cursor.revision, 1);
    }

    #[tokio::test]
    async fn engine_auto_reconnects_after_network_drop_and_recovers_on_retry() {
        let temp = TempDir::new("rusmit_eng_reconnect");
        let mock_state = Arc::new(EngineMockState::default());
        mock_state
            .files
            .lock()
            .expect("lock")
            .insert("/remote/hello.txt".to_string(), b"hello-reconnect".to_vec());
        let bridge = AppEngineBridge::isolated(temp.path())
            .expect("bridge")
            .with_connection_factory(Arc::new(EngineMockFactory(Arc::clone(&mock_state))));

        let tab_id = Uuid::new_v4();
        let cancel = CancellationToken::new();
        let sheet = ConnectSheetModel {
            host: "127.0.0.1".to_string(),
            ..Default::default()
        };
        let pwd = bridge
            .connect_tab_with_sheet(tab_id, &sheet, &cancel)
            .await
            .expect("initial connect");
        assert_eq!(pwd.as_str(), "/remote");
        assert_eq!(mock_state.open_count.load(Ordering::SeqCst), 1);

        let nodes = bridge
            .list_remote_dir(tab_id, &pwd, &cancel)
            .await
            .expect("initial list");
        assert_eq!(nodes.len(), 1);

        // Simulate full network outage: existing connection #1 dies AND new connects fail
        mock_state.dead_generation.store(1, Ordering::SeqCst);
        mock_state.network_down.store(true, Ordering::SeqCst);
        assert_eq!(
            bridge
                .list_remote_dir(tab_id, &pwd, &cancel)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::NetworkIo
        );
        assert_eq!(
            bridge
                .reconnect_tab(tab_id, &cancel)
                .await
                .err()
                .expect("offline reconnect err")
                .kind,
            ErrorKind::NetworkIo
        );

        // Network recovers: old connection #1 is still broken, so list_remote_dir must auto-reconnect to #2
        mock_state.network_down.store(false, Ordering::SeqCst);
        let recovered = bridge
            .list_remote_dir(tab_id, &pwd, &cancel)
            .await
            .expect("auto-reconnect list");
        assert_eq!(recovered.len(), 1);
        assert_eq!(mock_state.open_count.load(Ordering::SeqCst), 2);

        // Explicit reconnect_tab opens fresh connection #3
        bridge
            .reconnect_tab(tab_id, &cancel)
            .await
            .expect("explicit reconnect");
        assert_eq!(mock_state.open_count.load(Ordering::SeqCst), 3);

        // Drop #3 and verify other remote operations (raw_command / mkdir) also auto-reconnect cleanly
        mock_state.dead_generation.store(3, Ordering::SeqCst);
        assert_eq!(
            bridge
                .remote_raw_command(tab_id, "NOOP", &cancel)
                .await
                .expect("raw after drop"),
            "200 OK: NOOP"
        );
        assert_eq!(mock_state.open_count.load(Ordering::SeqCst), 4);
        bridge
            .remote_mkdir(
                tab_id,
                &VfsPath::parse("/remote/newdir").expect("p"),
                None,
                &cancel,
            )
            .await
            .expect("mkdir after reconnect");

        bridge.disconnect_tab(tab_id).await;
        assert_eq!(
            bridge
                .reconnect_tab(tab_id, &cancel)
                .await
                .err()
                .expect("disconnected reconnect err")
                .kind,
            ErrorKind::NotFound
        );
    }

    #[tokio::test]
    async fn oauth_code_extraction_and_external_url_validation() {
        assert_eq!(
            extract_oauth_authorization_code("  raw_code_123  "),
            "raw_code_123"
        );
        assert_eq!(
            extract_oauth_authorization_code(
                "http://127.0.0.1:8765/callback?code=cb_code_456&state=xyz"
            ),
            "cb_code_456"
        );

        let temp = TempDir::new("rusmit-engine-url");
        let bridge = AppEngineBridge::isolated(temp.path()).expect("bridge");

        bridge
            .open_external_url("https://www.dropbox.com/oauth2/authorize?client_id=abc")
            .await
            .expect("https allowed in isolated mode");
        assert_eq!(
            bridge
                .open_external_url("file:///etc/passwd")
                .await
                .unwrap_err()
                .kind,
            ErrorKind::ConfigurationInvalid
        );

        // Dropbox defaults to x-rusmit-oauth://callback on all platforms and supports copy-code mode
        let form = ProtocolFormFields {
            oauth_client_id: "dbx-test-key".to_string(),
            ..Default::default()
        };
        let mut sheet = OAuthSheetModel::default();
        let sess = bridge
            .prepare_oauth_sheet(ProtocolKind::Dropbox, &form, &mut sheet)
            .expect("dropbox default session");
        assert_eq!(sheet.redirect_uri, "x-rusmit-oauth://callback");
        assert!(
            sess.authorization_url
                .contains("x-rusmit-oauth%3A%2F%2Fcallback")
        );
        assert!(!sess.authorization_url.contains("127.0.0.1"));

        // Verify FileKeychainStore persistence across instances
        let kc_path = temp.path().join("keychain_test.json");
        let kc1 = FileKeychainStore::new(kc_path.clone());
        kc1.set_secret("rusmit.test", "acct", "secret-val")
            .await
            .expect("set");
        let kc2 = FileKeychainStore::new(kc_path);
        assert_eq!(
            kc2.get_secret("rusmit.test", "acct").await.expect("get"),
            Some("secret-val".to_string())
        );
        assert!(
            kc2.delete_secret("rusmit.test", "acct")
                .await
                .expect("del")
        );
        assert_eq!(
            kc2.get_secret("rusmit.test", "acct").await.expect("get2"),
            None
        );

        let mut copy_sheet = OAuthSheetModel::default();
        let copy_sess = bridge
            .prepare_oauth_sheet_with_redirect(ProtocolKind::Dropbox, &form, "", &mut copy_sheet)
            .expect("dropbox copy-code session");
        assert!(copy_sheet.redirect_uri.is_empty());
        assert!(!copy_sess.authorization_url.contains("redirect_uri="));

        // Verify custom scheme callback delivery wakes up waiting oneshot
        let (tx, rx) = tokio::sync::oneshot::channel();
        {
            bridge
                .oauth_callbacks
                .lock()
                .expect("lock")
                .insert("st_custom_1".to_string(), tx);
        }
        assert!(!bridge.deliver_oauth_callback_url("https://example.com/callback?code=x"));
        assert!(!bridge.deliver_oauth_callback_url("x-rusmit-oauth://callback?code=x&state=wrong"));
        assert!(bridge.deliver_oauth_callback_url(
            "x-rusmit-oauth://callback?code=dbx_code_ok&state=st_custom_1"
        ));
        assert_eq!(rx.await.expect("recv").expect("code"), "dbx_code_ok");
    }
}
