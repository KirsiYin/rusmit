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
    RusmitResult, TranscriptSink, encode_for_remote,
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
    ProtocolConnectionFactory, ProtocolKind, RemoteConnection, RestEndpointOverrides,
    TransferRequest,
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
        let app_support = std::env::var_os("HOME")
            .map(|h| {
                PathBuf::from(h)
                    .join("Library")
                    .join("Application Support")
                    .join("Rusmit")
            })
            .unwrap_or_else(|| std::env::temp_dir().join("Rusmit"));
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
                    Err(_) => Arc::new(InMemoryKeychainStore::new()),
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                Arc::new(InMemoryKeychainStore::new())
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

    // -------------------------------------------------------------------------
    // Remote connections & operations
    // -------------------------------------------------------------------------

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

        let conn_arc: Arc<dyn RemoteConnection> = if let Some(iam_cfg) = s3_iam {
            let factory = ProtocolConnectionFactory::new()
                .with_options(opts.clone())
                .with_s3_iam_config(iam_cfg);
            let boxed = factory
                .open_with_endpoints(
                    &creds,
                    &opts,
                    &RestEndpointOverrides::default(),
                    Some(self.transcript.clone()),
                    &cancel,
                )
                .await?;
            Arc::from(boxed)
        } else {
            let boxed = self
                .connection_factory
                .open_with_options(&creds, &opts, Some(self.transcript.clone()), &cancel)
                .await?;
            Arc::from(boxed)
        };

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
                creds.host.clone()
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
        let boxed = self
            .connection_factory
            .open_with_options(
                &creds,
                &effective_opts,
                Some(self.transcript.clone()),
                &cancel,
            )
            .await?;
        let conn_arc: Arc<dyn RemoteConnection> = Arc::from(boxed);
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
        Ok(pwd)
    }

    pub async fn disconnect_tab(&self, tab_id: Uuid) {
        self.active_connections.write().await.remove(&tab_id);
        self.tab_endpoints.write().await.remove(&tab_id);
        self.cleanup_tab_staging(tab_id);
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
        let conn = self.get_tab_connection(tab_id).await?;
        conn.list_dir(path, &cancel).await
    }

    pub async fn remote_mkdir(
        &self,
        tab_id: Uuid,
        path: &VfsPath,
        perms: Option<&FilePermissions>,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let cancel = parent_cancel.child_token();
        let conn = self.get_tab_connection(tab_id).await?;
        conn.mkdir(path, perms, &cancel).await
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
        let conn = self.get_tab_connection(tab_id).await?;
        conn.mkdir(&bucket_path, None, &cancel).await?;
        Ok(bucket_path)
    }

    pub fn prepare_oauth_authorization_url(
        &self,
        protocol: ProtocolKind,
        form_fields: &ProtocolFormFields,
    ) -> RusmitResult<OAuth2AuthorizationSession> {
        let cfg = oauth_pkce_config_for_protocol(protocol, &form_fields.oauth_scopes)?;
        let flow = OAuth2PkceFlow::new(cfg, form_fields.oauth_client_id.trim())?;
        let port = if form_fields.oauth_redirect_port == 0 {
            8765
        } else {
            form_fields.oauth_redirect_port
        };
        let redirect_uri = format!("http://127.0.0.1:{port}/callback");
        flow.start_authorization(&redirect_uri)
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
        let code = auth_code.trim();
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
        if redirect.is_empty() {
            return Err(RusmitError::configuration_invalid(
                "OAuth2 redirect_uri must be non-empty",
            ));
        }
        let cfg = oauth_pkce_config_for_protocol(protocol, &form_fields.oauth_scopes)?;
        let service = format!("rusmit.oauth.{}", cfg.provider);
        let flow = OAuth2PkceFlow::new(cfg, form_fields.oauth_client_id.trim())?.with_keychain(
            Arc::clone(&self.keychain),
            service,
            "default",
        );
        let tokens = flow
            .exchange_code(code, verifier, redirect, &cancel)
            .await?;
        form_fields.oauth_access_token = Some(tokens.access_token.clone());
        form_fields.oauth_refresh_token = tokens.refresh_token.clone();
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
        let port = if form_fields.oauth_redirect_port == 0 {
            8765
        } else {
            form_fields.oauth_redirect_port
        };
        let (bound_addr, listener) = OAuth2PkceFlow::bind_loopback_callback_listener(port).await?;
        let mut adjusted_fields = form_fields.clone();
        adjusted_fields.oauth_redirect_port = bound_addr.port();
        let session = self.prepare_oauth_sheet(protocol, &adjusted_fields, oauth_sheet)?;
        let code =
            OAuth2PkceFlow::await_loopback_callback(listener, &session.state, &cancel).await?;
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
        let conn = self.get_tab_connection(tab_id).await?;
        let req = TransferRequest {
            remote_path: path.clone(),
            byte_offset: 0,
            total_size: Some(0),
            gzipped: false,
        };
        conn.upload(&req, &[], &cancel).await.map(|_| ())
    }

    pub async fn remote_create_symlink(
        &self,
        tab_id: Uuid,
        link_path: &VfsPath,
        target: &VfsPath,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let cancel = parent_cancel.child_token();
        let conn = self.get_tab_connection(tab_id).await?;
        conn.create_symlink(link_path, target, &cancel).await
    }

    pub async fn remote_rename(
        &self,
        tab_id: Uuid,
        from: &VfsPath,
        to: &VfsPath,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let cancel = parent_cancel.child_token();
        let conn = self.get_tab_connection(tab_id).await?;
        conn.rename(from, to, &cancel).await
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
        let conn = self.get_tab_connection(tab_id).await?;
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
            conn.rename(&from, &to, &cancel).await?;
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
        let conn = self.get_tab_connection(tab_id).await?;
        conn.move_node(from, to_dir, new_name, &cancel).await
    }

    pub async fn remote_delete(
        &self,
        tab_id: Uuid,
        paths: &[VfsPath],
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let cancel = parent_cancel.child_token();
        let conn = self.get_tab_connection(tab_id).await?;
        for path in paths {
            conn.delete(path, &cancel).await?;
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
        let conn = self.get_tab_connection(tab_id).await?;
        conn.change_attributes(path, perms, &cancel).await
    }

    pub async fn remote_raw_command(
        &self,
        tab_id: Uuid,
        command: &str,
        parent_cancel: &CancellationToken,
    ) -> RusmitResult<String> {
        let cancel = parent_cancel.child_token();
        let conn = self.get_tab_connection(tab_id).await?;
        conn.raw_command(command, &cancel).await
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
        let conn = self.get_tab_connection(tab_id).await?;
        let meta = conn.stat(remote_path, &cancel).await.ok();
        let req = TransferRequest {
            remote_path: remote_path.clone(),
            byte_offset: 0,
            total_size: meta.as_ref().map(|m| m.size_bytes),
            gzipped: false,
        };
        let bytes = conn.download(&req, &cancel).await?;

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

        let conn = match self.get_tab_connection(tab_id).await {
            Ok(c) => c,
            Err(err) => {
                editor.mark_save_failed(err.to_string());
                return Err(err);
            }
        };

        let req = TransferRequest {
            remote_path: editor.remote_path.clone(),
            byte_offset: 0,
            total_size: Some(encoded.len() as u64),
            gzipped: false,
        };

        match conn.upload(&req, &encoded, &cancel).await {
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
        let conn = self.get_tab_connection(tab_id).await?;
        let meta = conn.stat(remote_path, &cancel).await.ok();
        let req = TransferRequest {
            remote_path: remote_path.clone(),
            byte_offset: 0,
            total_size: meta.as_ref().map(|m| m.size_bytes),
            gzipped: false,
        };
        let bytes = conn.download(&req, &cancel).await?;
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

    #[tokio::test]
    async fn engine_preferences_oauth_validation_and_ssh_key_sidecar() {
        let temp = std::env::temp_dir().join(format!("rusmit_engine_m_{}", Uuid::new_v4()));
        let _ = std::fs::create_dir_all(&temp);
        let bridge = AppEngineBridge::isolated(&temp).expect("bridge");

        // 1. Preferences -> Engine -> ConnectionOptions & ProxySettings
        let mut prefs = PreferencesModel {
            connect_timeout_secs: 42,
            io_timeout_secs: 99,
            keep_alive_secs: 30,
            proxy_enabled: true,
            proxy_host: String::new(),
            ..Default::default()
        };
        assert!(bridge.apply_preferences_to_engine(&prefs).await.is_err());

        prefs.proxy_host = "127.0.0.1".to_string();
        prefs.proxy_port = Some(8080);
        prefs.proxy_password = Some("PROXY_PW_SECRET".to_string());
        bridge
            .apply_preferences_to_engine(&prefs)
            .await
            .expect("apply prefs");

        let eff_opts = bridge.effective_connection_options(ConnectionOptions::default());
        assert_eq!(
            eff_opts.deadline_policy.connect_timeout,
            Duration::from_secs(42)
        );
        assert_eq!(eff_opts.deadline_policy.io_timeout, Duration::from_secs(99));

        let proxy = bridge.effective_proxy_settings().expect("proxy enabled");
        assert_eq!(proxy.host, "127.0.0.1");
        assert_eq!(proxy.port, Some(8080));
        assert!(!format!("{proxy:?}").contains("PROXY_PW_SECRET"));

        // 2. OAuth2 PKCE preparation & code validation
        let mut form = ProtocolFormFields::default();
        assert!(
            bridge
                .prepare_oauth_authorization_url(ProtocolKind::GoogleDrive, &form)
                .is_err()
        );
        form.oauth_client_id = "test-client-id".to_string();
        let mut oauth_sheet = OAuthSheetModel::default();
        let session = bridge
            .prepare_oauth_sheet(ProtocolKind::GoogleDrive, &form, &mut oauth_sheet)
            .expect("prepare oauth");
        assert!(session.authorization_url.contains("code_challenge="));
        assert!(session.authorization_url.contains("state="));
        assert!(oauth_sheet.code_verifier.is_some());

        // Must reject empty auth code (never unconditionally succeed!)
        let cancel = CancellationToken::new();
        assert!(
            bridge
                .complete_oauth_sheet_exchange(&mut form, &mut oauth_sheet, &cancel)
                .await
                .is_err()
        );

        // 3. Favorite SSH key sidecar persistence
        let fav_id = Uuid::new_v4();
        bridge
            .save_favorite_ssh_key(fav_id, Some("/Users/test/.ssh/id_ed25519"))
            .expect("save key");
        assert_eq!(
            bridge.load_favorite_ssh_key(fav_id).as_deref(),
            Some("/Users/test/.ssh/id_ed25519")
        );

        let _ = std::fs::remove_dir_all(&temp);
    }
}
