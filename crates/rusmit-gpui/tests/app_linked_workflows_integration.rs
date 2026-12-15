use rusmit_core::archive::LocalZipArchiveService;
use rusmit_core::{
    CancellationToken, ErrorKind, RusmitResult, TlsTrustPolicy, TranscriptDirection,
    extract_cert_sha256_fingerprint,
};
use rusmit_favorites::{FavoriteGroup, FavoriteRecord, PlaceBookmark};
use rusmit_gpui::{
    ActivityQueueHudModel, AppEngineBridge, AppState, BatchRenameMode, BatchRenameModel,
    CertificateSheetModel, CloseEditorGuard, ConnectSheetModel, DragDropEndpoint, DragDropPayload,
    EditorSyntax, FavoritesEditorModel, FileViewMode, GetInfoModel, GoToFolderModel,
    JobByteProgress, KeyGenerationDraft, MoveFilesModel, PaneEndpointKind, PendingConflictTransfer,
    PreferencesModel, QuickFilterState, QuickLookPreviewKind, RawCommandModel, RemoteEditorModel,
    SelectedPane, ServersViewModel, SortColumn, SortDirection, TranscriptDrawerModel,
};
use rusmit_protocols::{
    B2Connection, ConnectionCredentials, ProtocolConnectionFactory, ProtocolKind, RemoteConnection,
    RestEndpointOverrides, SwiftAuthMode, SwiftConnection, TransferRequest,
};
use rusmit_queue::{
    EndpointKey, JobState, LiveJobProgress, RuleSet, TransferEndpoint, TransferJob,
};
use rusmit_ssh::SshKeyType;
use rusmit_sync::{
    AesGcmVaultSync, BidirectionalSyncOptions, ComparisonCriterion, EncryptedConfigSync,
    FolderSyncEngine, KdfAlgorithm, MIN_ARGON2_M_COST_KIB, MIN_ARGON2_P_COST, MIN_ARGON2_T_COST,
    MIN_KDF_ROUNDS, SyncConflictPolicy, SyncDirection, SyncEndpoint, SyncOptions, SyncVaultBackend,
    SyncVaultKey,
};
use rusmit_testkit::docker::DockerTestbed;
use rusmit_testkit::mock_servers::{spawn_b2_mock, spawn_oauth_drives_mock, spawn_swift_mock};
use rusmit_vfs::{
    ChecksumAlgorithm, ConfiguredLocalFsClient, ConflictMode, LocalFileManager, LocalFsOptions,
    NodeKind, VfsNode, VfsPath,
};
use std::fs::{self, File};
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

struct TempWorkspace(PathBuf);

impl TempWorkspace {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create isolated temp workspace");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn load_pinned_ftps_policy(cert_path: &Path) -> TlsTrustPolicy {
    if let Ok(file) = File::open(cert_path) {
        let mut reader = BufReader::new(file);
        if let Ok(certs) = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>() {
            if let Some(first) = certs.first() {
                let fp = extract_cert_sha256_fingerprint(first.as_ref());
                let cert_sheet = CertificateSheetModel {
                    open: true,
                    sha256_fingerprint: fp,
                    always_trust: true,
                    ..Default::default()
                };
                return cert_sheet.accept_policy();
            }
        }
    }
    TlsTrustPolicy::InsecureTestbedOnly
}

async fn build_isolated_app_fixture(tmp: &Path) -> (AppState, AppEngineBridge, DockerTestbed) {
    let state = AppState::isolated(tmp);
    let mut bridge = AppEngineBridge::isolated(tmp).expect("isolated bridge");
    bridge
        .init_favorites_from_disk()
        .await
        .expect("init favorites store");
    let testbed = DockerTestbed::from_env_or_default();
    (state, bridge, testbed)
}

fn make_sftp_sheet(cfg: &DockerTestbed) -> ConnectSheetModel {
    let mut sheet = ConnectSheetModel::default();
    sheet.set_protocol(ProtocolKind::Sftp);
    sheet.host = cfg.host.clone();
    sheet.port = cfg.sftp_port;
    sheet.username = cfg.sftp_user.clone();
    sheet.password_or_token = Some(cfg.sftp_pass.clone());
    sheet.initial_path = "/upload".to_string();
    sheet.trust_policy = TlsTrustPolicy::InsecureTestbedOnly;
    sheet.form_fields.use_ssh_agent = false;
    sheet
}

fn make_ftps_sheet(cfg: &DockerTestbed) -> ConnectSheetModel {
    let mut sheet = ConnectSheetModel::default();
    sheet.set_protocol(ProtocolKind::FtpExplicitTls);
    sheet.host = cfg.host.clone();
    sheet.port = cfg.ftps_port;
    sheet.username = cfg.ftps_user.clone();
    sheet.password_or_token = Some(cfg.ftps_pass.clone());
    sheet.trust_policy = load_pinned_ftps_policy(&cfg.ftps_cert_path);
    sheet
}

fn make_s3_sheet(cfg: &DockerTestbed) -> ConnectSheetModel {
    let mut sheet = ConnectSheetModel::default();
    sheet.set_protocol(ProtocolKind::S3);
    sheet.host = cfg.host.clone();
    sheet.port = cfg.minio_port;
    sheet.username = cfg.minio_access_key.clone();
    sheet.password_or_token = Some(cfg.minio_secret_key.clone());
    sheet.form_fields.s3_secret_access_key = Some(cfg.minio_secret_key.clone());
    sheet.form_fields.s3_path_style = true;
    sheet.trust_policy = TlsTrustPolicy::InsecureTestbedOnly;
    sheet
}

fn make_webdav_sheet(cfg: &DockerTestbed) -> ConnectSheetModel {
    let mut sheet = ConnectSheetModel::default();
    sheet.set_protocol(ProtocolKind::WebDav);
    sheet.host = cfg.host.clone();
    sheet.port = cfg.webdav_port;
    sheet.username = cfg.webdav_user.clone();
    sheet.password_or_token = Some(cfg.webdav_pass.clone());
    sheet.initial_path = "/dav".to_string();
    sheet
}

fn make_azure_sheet(cfg: &DockerTestbed) -> ConnectSheetModel {
    let mut sheet = ConnectSheetModel::default();
    sheet.set_protocol(ProtocolKind::Azure);
    sheet.host = cfg.host.clone();
    sheet.port = cfg.azurite_port;
    sheet.username = cfg.azurite_account.clone();
    sheet.password_or_token = Some(cfg.azurite_key.clone());
    sheet.form_fields.azure_account = cfg.azurite_account.clone();
    sheet.form_fields.azure_sas_or_key = Some(cfg.azurite_key.clone());
    sheet.trust_policy = TlsTrustPolicy::InsecureTestbedOnly;
    sheet
}

// ============================================================================
// Workflow 1 Helpers
// ============================================================================

async fn wf1_onboard_keygen_prefs_and_favorites(
    state: &mut AppState,
    bridge: &AppEngineBridge,
    cfg: &DockerTestbed,
    tmp: &Path,
    cancel: &CancellationToken,
) -> RusmitResult<PathBuf> {
    state.first_launch.show_on_startup = false;
    let ssh_dir = tmp.join("ssh_keys");
    state.preferences.key_gen_draft = KeyGenerationDraft {
        key_type: SshKeyType::Ed25519,
        output_filename: "id_linked_wf1".to_string(),
        comment: "wf1@rusmit".to_string(),
        ..Default::default()
    };
    let generated = bridge.generate_ssh_key(&state.preferences.key_gen_draft, &ssh_dir)?;
    assert!(generated.fingerprint_sha256.starts_with("SHA256:"));
    state.preferences.ssh_keys = bridge.list_ssh_keys_in_dir(&ssh_dir)?;
    assert_eq!(state.preferences.ssh_keys.len(), 1);

    state.preferences.max_concurrent_transfers = 3;
    state.preferences.default_conflict_mode = ConflictMode::Ask;
    state.preferences.throttle_enabled = true;
    state.preferences.upload_limit_kbps = 4096;
    state.preferences.download_limit_kbps = 8192;
    bridge
        .apply_preferences_to_engine(&state.preferences)
        .await?;
    bridge
        .update_transfer_rules_and_throttle(RuleSet::default(), Some(4096), Some(8192))
        .await;
    let rt_prefs = bridge.current_runtime_preferences();
    assert_eq!(rt_prefs.max_concurrent_transfers, 3);
    assert_eq!(rt_prefs.default_conflict_mode, ConflictMode::Ask);

    let grp = FavoriteGroup::new("Linked Fleet", None)?;
    bridge.save_group(grp.clone()).await?;
    let mut fav = FavoriteRecord::new("Docker SFTP", ProtocolKind::Sftp, &cfg.host);
    fav.port = cfg.sftp_port;
    fav.username = Some(cfg.sftp_user.clone());
    fav.initial_path = Some("/upload".to_string());
    fav.group_id = Some(grp.id);
    let generated_key_path = generated.path.expect("generated SSH key path");
    let saved_fav = bridge.save_favorite(fav, Some(&cfg.sftp_pass)).await?;
    bridge.save_favorite_ssh_key(saved_fav.id, Some(&generated_key_path.to_string_lossy()))?;
    assert_eq!(
        bridge.load_favorite_secret(&saved_fav).await?.as_deref(),
        Some(cfg.sftp_pass.as_str())
    );
    let fav_json_path = bridge.config().storage_root.join("favorites.json");
    if fav_json_path.is_file() {
        assert!(!fs::read_to_string(&fav_json_path)?.contains(&cfg.sftp_pass));
    }

    bridge
        .save_place(PlaceBookmark::new("WorkspaceTmp", tmp.to_string_lossy())?)
        .await?;
    let snap = bridge.load_favorites_snapshot().await?;
    state.servers_view = ServersViewModel {
        open: true,
        favorites: snap.favorites.clone(),
        search_query: "docker".to_string(),
        ..Default::default()
    };
    state.favorites_editor = FavoritesEditorModel {
        records: snap.favorites,
        ..Default::default()
    };
    assert_eq!(state.servers_view.filtered_favorites().len(), 1);

    let url_act = bridge.parse_url_action(&format!(
        "x-rusmit-action://connect?protocol=sftp&host={}&port={}",
        cfg.host, cfg.sftp_port
    ))?;
    assert_eq!(url_act.protocol, ProtocolKind::Sftp);
    assert_eq!(url_act.port, cfg.sftp_port);
    let bonjour = bridge
        .discover_bonjour(Duration::from_millis(30), cancel)
        .await?;
    assert!(!bonjour.is_empty());
    assert!(bonjour[0].to_protocol_kind().is_ok());
    Ok(generated_key_path)
}

async fn wf1_connect_multiprotocol_endpoints(
    bridge: &AppEngineBridge,
    cfg: &DockerTestbed,
    tmp: &Path,
    cancel: &CancellationToken,
) -> RusmitResult<(Uuid, Vec<VfsNode>)> {
    // 1. SFTP
    let sftp_tab = Uuid::new_v4();
    let sftp_pwd = bridge
        .connect_tab_with_sheet(sftp_tab, &make_sftp_sheet(cfg), cancel)
        .await?;
    assert!(sftp_pwd.as_str().starts_with('/'));
    let sftp_dir = VfsPath::parse(&format!("/upload/wf1_{}", Uuid::new_v4().simple()))?;
    bridge
        .remote_mkdir(sftp_tab, &sftp_dir, None, cancel)
        .await?;
    let sftp_file = sftp_dir.join("alpha.txt")?;
    bridge
        .remote_create_empty_file(sftp_tab, &sftp_file, cancel)
        .await?;
    let sftp_nodes = bridge.list_remote_dir(sftp_tab, &sftp_dir, cancel).await?;
    assert_eq!(sftp_nodes.len(), 1);
    bridge
        .remote_delete(sftp_tab, &[sftp_file, sftp_dir], cancel)
        .await?;

    // 2. FTPS with pinned TLS certificate trust
    let ftps_tab = Uuid::new_v4();
    bridge
        .connect_tab_with_sheet(ftps_tab, &make_ftps_sheet(cfg), cancel)
        .await?;
    let _ = bridge
        .list_remote_dir(ftps_tab, &VfsPath::root(), cancel)
        .await?;
    bridge.disconnect_tab(ftps_tab).await;

    // 3. MinIO S3 bucket create + upload + list + cleanup
    let s3_tab = Uuid::new_v4();
    bridge
        .connect_tab_with_sheet(s3_tab, &make_s3_sheet(cfg), cancel)
        .await?;
    let bucket_name = format!("wf1-s3-{}", Uuid::new_v4().simple());
    let bucket_vfs = bridge
        .create_remote_bucket_or_dir(
            s3_tab,
            SelectedPane::Right,
            &bucket_name,
            Some("us-east-1"),
            cancel,
        )
        .await?;
    let s3_obj = bucket_vfs.join("manifest.json")?;
    bridge
        .remote_create_empty_file(s3_tab, &s3_obj, cancel)
        .await?;
    let s3_nodes = bridge.list_remote_dir(s3_tab, &bucket_vfs, cancel).await?;
    assert!(s3_nodes.iter().any(|n| n.name == "manifest.json"));
    bridge
        .remote_delete(s3_tab, &[s3_obj, bucket_vfs], cancel)
        .await?;
    bridge.disconnect_tab(s3_tab).await;

    // 4. WebDAV + 5. Azurite + 6. Mock Cloud Drives / B2 / Swift
    wf1_verify_webdav_azure_and_cloud_mocks(bridge, cfg, tmp, cancel).await?;
    Ok((sftp_tab, sftp_nodes))
}

async fn wf1_verify_oauth_b2_and_swift_mocks(
    tmp: &Path,
    cancel: &CancellationToken,
) -> RusmitResult<()> {
    let (_oauth_state, oauth_srv) = spawn_oauth_drives_mock().await;
    let overrides = RestEndpointOverrides::new()
        .with_api_base_url(&oauth_srv.base_url)
        .with_upload_base_url(&oauth_srv.base_url)
        .with_auth_base_url(&oauth_srv.base_url)
        .with_token_base_url(&oauth_srv.base_url);
    let oauth_bridge = AppEngineBridge::isolated(tmp.join("oauth_isolated"))?
        .with_connection_factory(Arc::new(
            ProtocolConnectionFactory::new().with_endpoint_overrides(overrides),
        ));

    let mut gd_sheet = ConnectSheetModel::default();
    gd_sheet.set_protocol(ProtocolKind::GoogleDrive);
    gd_sheet.host = "127.0.0.1".to_string();
    gd_sheet.port = oauth_srv.port;
    gd_sheet.username = "cloud@rusmit".to_string();
    gd_sheet.password_or_token = Some("tok_initial_1".to_string());
    gd_sheet.form_fields.oauth_access_token = Some("tok_initial_1".to_string());
    gd_sheet.trust_policy = TlsTrustPolicy::InsecureTestbedOnly;
    let gd_tab = Uuid::new_v4();
    oauth_bridge
        .connect_tab_with_sheet(gd_tab, &gd_sheet, cancel)
        .await?;
    let gd_nodes = oauth_bridge
        .list_remote_dir(gd_tab, &VfsPath::root(), cancel)
        .await?;
    assert!(gd_nodes.iter().any(|n| n.name == "gdrive-hello.txt"));
    oauth_bridge.disconnect_tab(gd_tab).await;
    oauth_srv.abort();

    let (_b2_st, b2_srv) = spawn_b2_mock("wf1_b2", "wf1_b2_sec").await;
    let mut b2 = B2Connection::new();
    b2.connect(
        &ConnectionCredentials {
            protocol: ProtocolKind::B2,
            host: b2_srv.base_url.clone(),
            port: 0,
            username: "wf1_b2".to_string(),
            password_or_token: Some("wf1_b2_sec".to_string()),
            initial_path: None,
            trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
        },
        cancel,
    )
    .await?;
    b2.disconnect().await?;

    let (_sw_st, sw_srv) = spawn_swift_mock().await;
    let mut sw = SwiftConnection::new().with_auth_mode(SwiftAuthMode::KeystoneV3);
    sw.connect(
        &ConnectionCredentials {
            protocol: ProtocolKind::OpenStackSwift,
            host: sw_srv.base_url.clone(),
            port: 0,
            username: "swiftuser".to_string(),
            password_or_token: Some("swiftpass".to_string()),
            initial_path: None,
            trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
        },
        cancel,
    )
    .await?;
    sw.disconnect().await
}

async fn wf1_verify_webdav_azure_and_cloud_mocks(
    bridge: &AppEngineBridge,
    cfg: &DockerTestbed,
    tmp: &Path,
    cancel: &CancellationToken,
) -> RusmitResult<()> {
    let dav_tab = Uuid::new_v4();
    bridge
        .connect_tab_with_sheet(dav_tab, &make_webdav_sheet(cfg), cancel)
        .await?;
    let dav_dir = VfsPath::parse(&format!("/dav/wf1_{}", Uuid::new_v4().simple()))?;
    bridge.remote_mkdir(dav_tab, &dav_dir, None, cancel).await?;
    let dav_file = dav_dir.join("readme.md")?;
    bridge
        .remote_create_empty_file(dav_tab, &dav_file, cancel)
        .await?;
    assert_eq!(
        bridge
            .list_remote_dir(dav_tab, &dav_dir, cancel)
            .await?
            .len(),
        1
    );
    bridge
        .remote_delete(dav_tab, &[dav_file, dav_dir], cancel)
        .await?;
    bridge.disconnect_tab(dav_tab).await;

    let az_tab = Uuid::new_v4();
    bridge
        .connect_tab_with_sheet(az_tab, &make_azure_sheet(cfg), cancel)
        .await?;
    let az_ctr_name = format!("wf1az{}", Uuid::new_v4().simple());
    let az_ctr = bridge
        .create_remote_bucket_or_dir(az_tab, SelectedPane::Right, &az_ctr_name, None, cancel)
        .await?;
    let az_blob = az_ctr.join("note.txt")?;
    bridge
        .remote_create_empty_file(az_tab, &az_blob, cancel)
        .await?;
    assert!(
        bridge
            .list_remote_dir(az_tab, &az_ctr, cancel)
            .await?
            .iter()
            .any(|n| n.name == "note.txt")
    );
    bridge
        .remote_delete(az_tab, &[az_blob, az_ctr], cancel)
        .await?;
    bridge.disconnect_tab(az_tab).await;

    wf1_verify_oauth_b2_and_swift_mocks(tmp, cancel).await
}

fn wf1_exercise_dual_pane_resize_views_and_quit_guards(
    state: &mut AppState,
    seeded_remote_nodes: Vec<VfsNode>,
) {
    let sample_nodes = vec![
        VfsNode::new(
            "docs",
            VfsPath::parse("/upload/docs").unwrap(),
            NodeKind::Folder,
            0,
        ),
        VfsNode::new(
            "zeta.log",
            VfsPath::parse("/upload/zeta.log").unwrap(),
            NodeKind::File,
            512,
        ),
        VfsNode::new(
            "alpha.rs",
            VfsPath::parse("/upload/alpha.rs").unwrap(),
            NodeKind::File,
            128,
        ),
    ];
    let dp = &mut state.active_window_mut().dual_pane;
    let tab = dp.active_tab_mut();

    // Split ratio clamping (0.18..=0.82) & reset (0.5)
    tab.set_split_ratio(0.05);
    assert!((tab.split_ratio - 0.18).abs() < 1e-5);
    tab.set_split_ratio(0.95);
    assert!((tab.split_ratio - 0.82).abs() < 1e-5);
    tab.set_split_ratio(0.64);
    assert!((tab.split_ratio - 0.64).abs() < 1e-5);
    tab.reset_split_ratio();
    assert!((tab.split_ratio - 0.5).abs() < 1e-5);

    tab.right_pane.endpoint = PaneEndpointKind::Remote {
        connection_id: Default::default(),
        protocol: ProtocolKind::Sftp,
        host: "127.0.0.1".to_string(),
        port: 2222,
        username: "testuser".to_string(),
    };
    tab.right_pane
        .navigate_to(VfsPath::parse("/upload/project").unwrap());
    assert!(tab.right_pane.breadcrumbs().len() >= 2);
    tab.right_pane.set_nodes(sample_nodes);
    assert!(!seeded_remote_nodes.is_empty());

    for mode in [
        FileViewMode::Outline,
        FileViewMode::Icon,
        FileViewMode::Column,
        FileViewMode::Gallery,
    ] {
        tab.right_pane.view_mode = mode;
        assert_eq!(tab.right_pane.visible_nodes().len(), 3);
    }
    tab.right_pane.column_browser.reset_to_root(
        VfsPath::parse("/upload").unwrap(),
        tab.right_pane.nodes.clone(),
    );
    tab.right_pane.column_browser.push_column(
        0,
        VfsPath::parse("/upload/docs").unwrap(),
        seeded_remote_nodes,
    );
    assert_eq!(tab.right_pane.column_browser.columns.len(), 2);

    for col in [SortColumn::Name, SortColumn::Size, SortColumn::Kind] {
        tab.right_pane.set_sort(col);
        assert_eq!(tab.right_pane.view_options.sort_column, col);
    }
    tab.right_pane.set_sort(SortColumn::Kind);
    assert_eq!(
        tab.right_pane.view_options.sort_direction,
        SortDirection::Descending
    );

    tab.right_pane.quick_filter = QuickFilterState {
        active: true,
        query: "ALPHA".to_string(),
        case_sensitive: false,
    };
    assert_eq!(tab.right_pane.visible_nodes().len(), 1);
    tab.right_pane.quick_filter.active = false;

    // Multi-tab & multi-window + quit confirmation guards
    let t2 = dp.add_tab("WebDAV Mirror");
    assert_eq!(t2, 1);
    dp.prev_tab();
    dp.next_tab();
    assert!(dp.close_tab(1));

    let w2 = state.add_window();
    assert_eq!(state.windows.len(), 2);
    assert!(state.close_window(w2));
    assert_eq!(state.windows.len(), 1);

    state.activity_hud.jobs.push(TransferJob::new(
        VfsPath::parse("/local/in_flight.bin").unwrap(),
        VfsPath::parse("/upload/in_flight.bin").unwrap(),
    ));
    assert!(state.has_active_transfers() && state.should_confirm_quit());
    assert!(!state.request_quit() && state.confirm_quit_prompt_open);
    state.cancel_quit();
    assert!(!state.confirm_quit_prompt_open);
    assert!(!state.request_quit() && state.confirm_quit());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn workflow_1_onboarding_keygen_favorites_and_multiprotocol_dual_pane_browse() {
    let tmp = TempWorkspace::new("rusmit_linked_wf1");
    let (mut state, bridge, testbed) = build_isolated_app_fixture(tmp.path()).await;
    let cancel = CancellationToken::new();

    let key_path =
        wf1_onboard_keygen_prefs_and_favorites(&mut state, &bridge, &testbed, tmp.path(), &cancel)
            .await
            .expect("onboarding, SSH keygen, preferences, favorites, URL & Bonjour");
    assert!(key_path.is_file());

    let (sftp_tab, sftp_nodes) =
        wf1_connect_multiprotocol_endpoints(&bridge, &testbed, tmp.path(), &cancel)
            .await
            .expect("multi-protocol live Docker + mock cloud connections");
    assert_eq!(sftp_nodes.len(), 1);

    wf1_exercise_dual_pane_resize_views_and_quit_guards(&mut state, sftp_nodes);
    assert_eq!(state.windows.len(), 1);
    assert_eq!(state.preferences.ssh_keys.len(), 1);

    bridge.disconnect_tab(sftp_tab).await;
}

// ============================================================================
// Workflow 2 Helpers
// ============================================================================

async fn wf2_author_and_batch_rename_files(
    bridge: &AppEngineBridge,
    sftp_tab: Uuid,
    local_dir: &Path,
    remote_dir: &VfsPath,
    cancel: &CancellationToken,
) -> RusmitResult<PathBuf> {
    bridge
        .create_local_folder(local_dir, "assets", cancel)
        .await?;
    bridge
        .create_local_file(local_dir, "draft_1.txt", cancel)
        .await?;
    bridge
        .create_local_file(local_dir, "draft_2.txt", cancel)
        .await?;
    fs::write(
        local_dir.join("draft_1.txt"),
        b"linked-workflow-payload-one",
    )?;
    fs::write(
        local_dir.join("draft_2.txt"),
        b"linked-workflow-payload-two",
    )?;
    let sym_path = local_dir.join("latest_link.txt");
    bridge
        .create_local_symlink(&sym_path, &local_dir.join("draft_1.txt"), cancel)
        .await?;
    assert!(sym_path.is_symlink());

    let mut local_rename = BatchRenameModel {
        open: true,
        mode: BatchRenameMode::FormatNameAndCounter,
        source_names: vec!["draft_1.txt".to_string(), "draft_2.txt".to_string()],
        format_base: "rel_".to_string(),
        start_index: 1,
        zero_pad: 2,
        ..Default::default()
    };
    local_rename.recompute_preview();
    assert_eq!(
        bridge
            .batch_rename_local(local_dir, &local_rename, cancel)
            .await?,
        2
    );

    bridge
        .remote_mkdir(sftp_tab, remote_dir, None, cancel)
        .await?;
    bridge
        .remote_create_empty_file(sftp_tab, &remote_dir.join("raw_a.log")?, cancel)
        .await?;
    let mut rem_rename = BatchRenameModel {
        mode: BatchRenameMode::ReplaceText,
        source_names: vec!["raw_a.log".to_string()],
        find: "raw_".to_string(),
        replace: "clean_".to_string(),
        ..Default::default()
    };
    rem_rename.recompute_preview();
    assert_eq!(
        bridge
            .batch_rename_remote(sftp_tab, remote_dir, &rem_rename, cancel)
            .await?,
        1
    );
    Ok(local_dir.join("rel_01.txt"))
}

async fn wf2_author_rename_chmod_and_archive(
    bridge: &AppEngineBridge,
    sftp_tab: Uuid,
    local_dir: &Path,
    remote_dir: &VfsPath,
    cancel: &CancellationToken,
) -> RusmitResult<(PathBuf, String)> {
    let primary_file =
        wf2_author_and_batch_rename_files(bridge, sftp_tab, local_dir, remote_dir, cancel).await?;
    assert!(primary_file.is_file());

    let vfs_primary = VfsPath::parse(&primary_file.to_string_lossy())?;
    let mut info = GetInfoModel::from_node(
        VfsNode::new("rel_01.txt", vfs_primary, NodeKind::File, 27),
        AppEngineBridge::detect_mime_for_path(&primary_file),
    );
    info.toggle_perm_bit(0o100);
    info.set_octal("0750")?;
    assert_eq!(info.rwx_string(), "rwxr-x---");
    bridge
        .chmod_local(
            std::slice::from_ref(&primary_file),
            &info.permissions,
            false,
            cancel,
        )
        .await?;
    bridge
        .remote_chmod(
            sftp_tab,
            &remote_dir.join("clean_a.log")?,
            &info.permissions,
            cancel,
        )
        .await?;
    let sha256 = bridge
        .hash_local_file(&primary_file, ChecksumAlgorithm::Sha256, cancel)
        .await?;
    info.checksum_sha256 = Some(sha256.clone());
    assert_eq!(sha256.len(), 64);

    let archive_out_dir = local_dir.join("assets");
    let zip_node = bridge
        .archive_local_nodes(
            &[primary_file.clone(), local_dir.join("rel_02.txt")],
            &archive_out_dir,
            "release_bundle.zip",
            cancel,
        )
        .await?;
    assert_eq!(zip_node.name, "release_bundle.zip");
    let extracted_dir = archive_out_dir.join("unzipped");
    let extracted = LocalZipArchiveService::new()
        .extract_all(
            &archive_out_dir.join("release_bundle.zip"),
            &extracted_dir,
            None,
            cancel,
        )
        .await?;
    assert_eq!(extracted.len(), 2);
    let extracted_sha = bridge
        .hash_local_file(
            &extracted_dir.join("rel_01.txt"),
            ChecksumAlgorithm::Sha256,
            cancel,
        )
        .await?;
    assert_eq!(extracted_sha, sha256);
    Ok((primary_file, sha256))
}

struct CrossProtocolTargets<'a> {
    sftp_tab: Uuid,
    sftp_dir: &'a VfsPath,
    s3_bucket: &'a VfsPath,
    dav_dir: &'a VfsPath,
}

fn build_remote_transfer_endpoint(
    sheet: &ConnectSheetModel,
    path: VfsPath,
    insecure_testbed: bool,
) -> RusmitResult<TransferEndpoint> {
    let creds = sheet.to_credentials()?;
    let mut options = sheet.to_connection_options();
    if insecure_testbed {
        options.insecure_testbed = true;
    }
    Ok(TransferEndpoint::Remote {
        key: EndpointKey::from_credentials(&creds),
        creds,
        path,
        options,
    })
}

async fn wf2_enqueue_and_run_cross_protocol_transfers(
    bridge: &AppEngineBridge,
    cfg: &DockerTestbed,
    primary_file: &Path,
    dl_dir: &Path,
    targets: &CrossProtocolTargets<'_>,
    cancel: &CancellationToken,
) -> RusmitResult<()> {
    let up_payload = DragDropPayload {
        source_pane: SelectedPane::Left,
        source_endpoint: DragDropEndpoint::Local {
            root_dir: primary_file.parent().unwrap().to_path_buf(),
        },
        items: vec![VfsPath::parse(&primary_file.to_string_lossy())?],
        bypass_rules: false,
        conflict_mode: ConflictMode::Overwrite,
    };
    let sftp_dest = DragDropEndpoint::Remote {
        protocol: ProtocolKind::Sftp,
        host: cfg.host.clone(),
        directory: targets.sftp_dir.clone(),
    };
    let up_ids = bridge
        .enqueue_drag_drop(targets.sftp_tab, &up_payload, &sftp_dest)
        .await?;
    assert_eq!(up_ids.len(), 1);
    assert_eq!(bridge.run_pending_transfers(cancel).await?.completed, 1);

    let cancelled_tok = CancellationToken::new();
    cancelled_tok.cancel();
    let cancel_job_id = bridge
        .enqueue_transfer(
            TransferJob::new(
                VfsPath::parse("/sacrificial.bin")?,
                VfsPath::parse("/never.bin")?,
            ),
            TransferEndpoint::Local(primary_file.to_path_buf()),
            TransferEndpoint::Local(dl_dir.join("never.bin")),
            0,
        )
        .await;
    bridge.queue_controller().pause_job(cancel_job_id)?;
    bridge.queue_controller().resume_job(cancel_job_id)?;
    bridge.queue_controller().cancel_job(cancel_job_id)?;
    assert_eq!(
        bridge
            .run_pending_transfers(&cancelled_tok)
            .await?
            .cancelled,
        1
    );
    assert!(!dl_dir.join("never.bin").exists());

    let sftp_remote = targets.sftp_dir.join("rel_01.txt")?;
    let s3_remote = targets.s3_bucket.join("rel_01.txt")?;
    let dav_remote = targets.dav_dir.join("rel_01.txt")?;
    let sftp_ep = build_remote_transfer_endpoint(&make_sftp_sheet(cfg), sftp_remote.clone(), true)?;
    let s3_ep = build_remote_transfer_endpoint(&make_s3_sheet(cfg), s3_remote.clone(), true)?;
    let dav_ep =
        build_remote_transfer_endpoint(&make_webdav_sheet(cfg), dav_remote.clone(), false)?;

    bridge
        .enqueue_transfer(
            TransferJob::new(
                sftp_remote.clone(),
                VfsPath::parse(&dl_dir.join("from_sftp.txt").to_string_lossy())?,
            ),
            sftp_ep.clone(),
            TransferEndpoint::Local(dl_dir.join("from_sftp.txt")),
            10,
        )
        .await;
    bridge
        .enqueue_transfer(
            TransferJob::new(VfsPath::parse(&primary_file.to_string_lossy())?, s3_remote),
            TransferEndpoint::Local(primary_file.to_path_buf()),
            s3_ep,
            10,
        )
        .await;
    bridge
        .enqueue_transfer(
            TransferJob::new(sftp_remote, dav_remote),
            sftp_ep,
            dav_ep,
            10,
        )
        .await;

    assert_eq!(bridge.run_pending_transfers(cancel).await?.completed, 3);
    Ok(())
}

fn wf2_assert_monotonic_hud_progress(hud: &mut ActivityQueueHudModel) -> RusmitResult<()> {
    let mut synthetic_job = TransferJob::new(
        VfsPath::parse("/local/rel_01.txt")?,
        VfsPath::parse("/upload/rel_01.txt")?,
    );
    synthetic_job.transition_to(JobState::Running)?;
    synthetic_job.transition_to(JobState::Paused)?;
    hud.apply_live_snapshot(&[LiveJobProgress {
        job: synthetic_job.clone(),
        bytes_transferred: 3,
        total_bytes: Some(27),
        bytes_per_second: 0,
    }]);
    assert!(hud.is_paused(synthetic_job.id));

    synthetic_job.transition_to(JobState::Running)?;
    let mut prev_frac = 0.0f32;
    for done in [9u64, 18, 27] {
        let tick = LiveJobProgress {
            job: synthetic_job.clone(),
            bytes_transferred: done,
            total_bytes: Some(27),
            bytes_per_second: 1024,
        };
        hud.apply_live_snapshot(&[tick]);
        assert!(!hud.is_paused(synthetic_job.id));
        assert_eq!(hud.active_count(), 1);
        let jp: &JobByteProgress = hud.job_progress.get(&synthetic_job.id).expect("progress");
        let frac = jp.fraction().expect("known total");
        assert!(frac >= prev_frac && frac <= 1.0);
        prev_frac = frac;
    }
    assert!((prev_frac - 1.0).abs() < 1e-5);
    Ok(())
}

async fn wf2_verify_live_hud_conflicts_and_transcript(
    state: &mut AppState,
    bridge: &AppEngineBridge,
    sftp_tab: Uuid,
    primary_file: &Path,
    dl_dir: &Path,
    expected_sha: &str,
    cancel: &CancellationToken,
) -> RusmitResult<()> {
    wf2_assert_monotonic_hud_progress(&mut state.activity_hud)?;
    state
        .activity_hud
        .apply_live_snapshot(&bridge.live_queue_snapshot());
    assert!(state.activity_hud.completed_count() >= 4);

    let mut default_mode = ConflictMode::Ask;
    let conflict_dst = dl_dir.join("conflict_target.txt");
    fs::write(&conflict_dst, b"older-bytes")?;

    let mut pending = PendingConflictTransfer::new(
        VfsPath::parse(&primary_file.to_string_lossy())?,
        VfsPath::parse(&conflict_dst.to_string_lossy())?,
        Some(27),
    );
    pending.source_endpoint = Some(DragDropEndpoint::Local {
        root_dir: primary_file.parent().unwrap().to_path_buf(),
    });
    pending.dest_endpoint = Some(DragDropEndpoint::Local {
        root_dir: dl_dir.to_path_buf(),
    });

    state
        .conflict_prompt
        .open_with_pending(pending.clone(), Some(11));
    let skipped = state
        .conflict_prompt
        .resolve(ConflictMode::Skip, false, &mut default_mode)
        .expect("skip");
    assert!(
        bridge
            .resume_resolved_conflict_transfer(sftp_tab, &skipped)
            .await?
            .is_none()
    );

    state.conflict_prompt.open_with_pending(pending, Some(11));
    let overwrite = state
        .conflict_prompt
        .resolve(ConflictMode::Overwrite, true, &mut default_mode)
        .expect("overwrite");
    assert!(
        bridge
            .resume_resolved_conflict_transfer(sftp_tab, &overwrite)
            .await?
            .is_some()
    );
    bridge.run_pending_transfers(cancel).await?;

    let local_fs = ConfiguredLocalFsClient::new(LocalFsOptions::default());
    fs::write(dl_dir.join("rel_01.txt"), b"existing-rel")?;
    let kept = local_fs
        .copy_with_conflict(&[primary_file], dl_dir, ConflictMode::KeepBoth, cancel)
        .await?;
    assert_eq!(kept[0].name, "rel_01 2.txt");

    let dl_sha = bridge
        .hash_local_file(
            &dl_dir.join("from_sftp.txt"),
            ChecksumAlgorithm::Sha256,
            cancel,
        )
        .await?;
    let kept_sha = bridge
        .hash_local_file(
            &dl_dir.join("rel_01 2.txt"),
            ChecksumAlgorithm::Sha256,
            cancel,
        )
        .await?;
    assert!(dl_sha == expected_sha && kept_sha == expected_sha);

    bridge.transcript().append(
        TranscriptDirection::Outgoing,
        "PASS SuperSecretTransferPass!",
    );
    state.transcript_drawer = TranscriptDrawerModel {
        entries: bridge.transcript().snapshot(),
        open: true,
        ..Default::default()
    };
    let transcript_txt = state.transcript_drawer.export_text();
    assert!(!transcript_txt.is_empty() && !transcript_txt.contains("SuperSecretTransferPass!"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn workflow_2_authoring_batch_rename_get_info_archive_live_queue_and_conflicts() {
    let tmp = TempWorkspace::new("rusmit_linked_wf2");
    let (mut state, bridge, cfg) = build_isolated_app_fixture(tmp.path()).await;
    let cancel = CancellationToken::new();

    let local_dir = tmp.path().join("authoring");
    let dl_dir = tmp.path().join("downloads");
    fs::create_dir_all(&local_dir).expect("local_dir");
    fs::create_dir_all(&dl_dir).expect("dl_dir");

    let (sftp_tab, s3_tab, dav_tab) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    bridge
        .connect_tab_with_sheet(sftp_tab, &make_sftp_sheet(&cfg), &cancel)
        .await
        .expect("sftp");
    bridge
        .connect_tab_with_sheet(s3_tab, &make_s3_sheet(&cfg), &cancel)
        .await
        .expect("s3");
    bridge
        .connect_tab_with_sheet(dav_tab, &make_webdav_sheet(&cfg), &cancel)
        .await
        .expect("dav");

    let sftp_dir = VfsPath::parse(&format!("/upload/wf2_{}", Uuid::new_v4().simple())).unwrap();
    let s3_bucket = bridge
        .create_remote_bucket_or_dir(
            s3_tab,
            SelectedPane::Right,
            &format!("wf2-s3-{}", Uuid::new_v4().simple()),
            None,
            &cancel,
        )
        .await
        .expect("s3 bucket");
    let dav_dir = VfsPath::parse(&format!("/dav/wf2_{}", Uuid::new_v4().simple())).unwrap();
    bridge
        .remote_mkdir(dav_tab, &dav_dir, None, &cancel)
        .await
        .expect("dav mkdir");

    let (primary_file, expected_sha) =
        wf2_author_rename_chmod_and_archive(&bridge, sftp_tab, &local_dir, &sftp_dir, &cancel)
            .await
            .expect("authoring, batch rename, get info, archive");
    assert_eq!(expected_sha.len(), 64);

    let targets = CrossProtocolTargets {
        sftp_tab,
        sftp_dir: &sftp_dir,
        s3_bucket: &s3_bucket,
        dav_dir: &dav_dir,
    };
    wf2_enqueue_and_run_cross_protocol_transfers(
        &bridge,
        &cfg,
        &primary_file,
        &dl_dir,
        &targets,
        &cancel,
    )
    .await
    .expect("cross-protocol live transfers");

    assert!(
        bridge
            .list_remote_dir(s3_tab, &s3_bucket, &cancel)
            .await
            .unwrap()
            .iter()
            .any(|n| n.name == "rel_01.txt")
    );
    assert!(
        bridge
            .list_remote_dir(dav_tab, &dav_dir, &cancel)
            .await
            .unwrap()
            .iter()
            .any(|n| n.name == "rel_01.txt")
    );

    wf2_verify_live_hud_conflicts_and_transcript(
        &mut state,
        &bridge,
        sftp_tab,
        &primary_file,
        &dl_dir,
        &expected_sha,
        &cancel,
    )
    .await
    .expect("live HUD, conflict resolution, SHA-256, and transcript redaction");
    assert!(state.activity_hud.completed_count() >= 4);

    let _ = bridge
        .remote_delete(
            sftp_tab,
            &[
                sftp_dir.join("clean_a.log").unwrap(),
                sftp_dir.join("rel_01.txt").unwrap(),
                sftp_dir,
            ],
            &cancel,
        )
        .await;
    let _ = bridge
        .remote_delete(
            s3_tab,
            &[s3_bucket.join("rel_01.txt").unwrap(), s3_bucket],
            &cancel,
        )
        .await;
    let _ = bridge
        .remote_delete(
            dav_tab,
            &[dav_dir.join("rel_01.txt").unwrap(), dav_dir],
            &cancel,
        )
        .await;
    bridge.disconnect_tab(sftp_tab).await;
    bridge.disconnect_tab(s3_tab).await;
    bridge.disconnect_tab(dav_tab).await;
}

// ============================================================================
// Workflow 3 Helpers
// ============================================================================

async fn wf3_edit_and_preview_remote_toml(
    bridge: &AppEngineBridge,
    dav_tab: Uuid,
    remote_toml: &VfsPath,
    cancel: &CancellationToken,
) -> RusmitResult<()> {
    let conn = bridge.get_tab_connection(dav_tab).await?;
    conn.upload(
        &TransferRequest {
            remote_path: remote_toml.clone(),
            byte_offset: 0,
            total_size: Some(18),
            gzipped: false,
        },
        b"listen = \"0.0.0.0\"",
        cancel,
    )
    .await?;

    let mut editor = bridge
        .open_remote_editor(dav_tab, remote_toml, cancel)
        .await?;
    assert_eq!(
        RemoteEditorModel::detect_syntax_from_path(remote_toml),
        EditorSyntax::Toml
    );
    assert!(!editor.dirty && bridge.tracked_staging_count(dav_tab) == 1);

    editor.edit_content("listen = \"127.0.0.1\"\nworkers = 4\n");
    assert_eq!(
        bridge.close_remote_editor(&mut editor, false),
        CloseEditorGuard::ConfirmSaveDiscardCancel
    );

    let written = bridge
        .save_remote_editor(dav_tab, &mut editor, cancel)
        .await?;
    assert!(written > 20 && !editor.dirty);
    let updated_bytes = conn
        .download(
            &TransferRequest {
                remote_path: remote_toml.clone(),
                byte_offset: 0,
                total_size: None,
                gzipped: false,
            },
            cancel,
        )
        .await?;
    assert_eq!(updated_bytes, b"listen = \"127.0.0.1\"\nworkers = 4\n");
    assert_eq!(
        bridge.close_remote_editor(&mut editor, false),
        CloseEditorGuard::AllowImmediate
    );
    assert_eq!(bridge.tracked_staging_count(dav_tab), 0);

    let ql = bridge
        .open_remote_quicklook(dav_tab, remote_toml, cancel)
        .await?;
    assert!(ql.active && ql.kind == QuickLookPreviewKind::Text);
    assert!(
        ql.text_preview
            .as_deref()
            .unwrap_or("")
            .contains("workers = 4")
    );
    Ok(())
}

async fn wf3_remote_editor_quicklook_and_tools(
    state: &mut AppState,
    bridge: &AppEngineBridge,
    cfg: &DockerTestbed,
    dav_tab: Uuid,
    dav_dir: &VfsPath,
    cancel: &CancellationToken,
) -> RusmitResult<()> {
    let remote_toml = dav_dir.join("service.toml")?;
    wf3_edit_and_preview_remote_toml(bridge, dav_tab, &remote_toml, cancel).await?;

    let ftps_tab = Uuid::new_v4();
    bridge
        .connect_tab_with_sheet(ftps_tab, &make_ftps_sheet(cfg), cancel)
        .await?;
    let raw_reply = bridge.remote_raw_command(ftps_tab, "PWD", cancel).await?;
    state.raw_command = RawCommandModel {
        open: true,
        command: "PWD".to_string(),
        history: vec!["PWD".to_string()],
        response_open: true,
        response_text: raw_reply.clone(),
        running: false,
        error: None,
    };
    assert!(raw_reply.contains("257"));
    bridge.disconnect_tab(ftps_tab).await;

    let sub_dir = dav_dir.join("archived")?;
    bridge.remote_mkdir(dav_tab, &sub_dir, None, cancel).await?;
    state.go_to_folder = GoToFolderModel {
        open: true,
        target_pane: SelectedPane::Right,
        path_input: sub_dir.as_str().to_string(),
        recent_paths: vec![dav_dir.as_str().to_string()],
        error: None,
    };
    let pane = &mut state
        .active_window_mut()
        .dual_pane
        .active_tab_mut()
        .right_pane;
    pane.navigate_to(dav_dir.clone());
    pane.navigate_to(sub_dir.clone());
    assert_eq!(pane.go_back().as_ref(), Some(dav_dir));
    assert_eq!(pane.go_forward().as_ref(), Some(&sub_dir));

    state.move_files = MoveFilesModel {
        open: true,
        source_paths: vec![remote_toml.clone()],
        destination_dir: sub_dir.as_str().to_string(),
        error: None,
    };
    bridge
        .remote_move(dav_tab, &remote_toml, &sub_dir, "service.toml", cancel)
        .await?;
    assert!(
        bridge
            .list_remote_dir(dav_tab, &sub_dir, cancel)
            .await?
            .iter()
            .any(|n| n.name == "service.toml")
    );
    Ok(())
}

async fn wf3_initialize_unlock_sync_and_lock_vault(
    bridge: &AppEngineBridge,
    tmp: &Path,
    cancel: &CancellationToken,
) -> RusmitResult<u64> {
    let vault_dir = tmp.join("encrypted_vault");
    let mut prefs = PreferencesModel {
        vault_backend: SyncVaultBackend::LocalVault {
            path: vault_dir.to_string_lossy().into_owned(),
        },
        vault_key_id: "wf3-vault-key".to_string(),
        vault_passphrase: Some("wf3-strong-vault-passphrase!".to_string()),
        ..Default::default()
    };
    let cursor = bridge
        .sync_vault(&prefs, br#"{"favorites":["Docker SFTP"]}"#.to_vec(), cancel)
        .await?
        .expect("vault initialized & synced");
    assert_eq!(cursor.revision, 1);

    let vkey = SyncVaultKey::new(
        "wf3-vault-key",
        MIN_KDF_ROUNDS,
        "00112233445566778899aabbccddeeff",
    )?;
    let unlocked = AesGcmVaultSync::from_passphrase(
        "wf3-strong-vault-passphrase!",
        vkey.clone(),
        KdfAlgorithm::Argon2id {
            m_cost_kib: MIN_ARGON2_M_COST_KIB,
            t_cost: MIN_ARGON2_T_COST,
            p_cost: MIN_ARGON2_P_COST,
        },
    )?;
    let ciphertext = unlocked
        .seal_open(&vkey, b"secret-bookmark-bundle", true)
        .await?;
    assert_eq!(
        unlocked.seal_open(&vkey, &ciphertext, false).await?,
        b"secret-bookmark-bundle"
    );

    prefs.vault_passphrase = None;
    let locked_err = bridge
        .sync_vault(&prefs, b"{}".to_vec(), cancel)
        .await
        .expect_err("locked vault without passphrase must reject sync");
    assert_eq!(locked_err.kind, ErrorKind::ConfigurationInvalid);
    Ok(cursor.revision)
}

async fn wf3_folder_sync_mirror_bidirectional_and_vault(
    bridge: &AppEngineBridge,
    sftp_tab: Uuid,
    sftp_sync_dir: &VfsPath,
    tmp: &Path,
    cancel: &CancellationToken,
) -> RusmitResult<u64> {
    let local_mirror = tmp.join("mirror_local");
    fs::create_dir_all(&local_mirror)?;
    fs::write(local_mirror.join("keep.txt"), b"synced-from-local")?;
    bridge
        .remote_mkdir(sftp_tab, sftp_sync_dir, None, cancel)
        .await?;
    bridge
        .remote_create_empty_file(sftp_tab, &sftp_sync_dir.join("orphan.txt")?, cancel)
        .await?;

    let ep_local = SyncEndpoint::local(&local_mirror);
    let ep_remote = SyncEndpoint::Remote {
        connection: bridge.get_tab_connection(sftp_tab).await?,
        root: sftp_sync_dir.clone(),
    };
    let mirror_opts = SyncOptions {
        direction: SyncDirection::LocalToRemote,
        criterion: ComparisonCriterion::Checksum,
        delete_orphaned: true,
        ..Default::default()
    };
    assert!(
        bridge
            .plan_sync_endpoints(&ep_local, &ep_remote, &mirror_opts, cancel)
            .await?
            .actions
            .len()
            >= 2
    );
    let (_, mirror_rep) = bridge
        .execute_sync_endpoints(&ep_local, &ep_remote, &mirror_opts, cancel)
        .await?;
    assert!(mirror_rep.transferred_count == 1 && mirror_rep.deleted_count == 1);
    let post_sftp = bridge
        .list_remote_dir(sftp_tab, sftp_sync_dir, cancel)
        .await?;
    assert!(
        post_sftp.iter().any(|n| n.name == "keep.txt")
            && !post_sftp.iter().any(|n| n.name == "orphan.txt")
    );

    let (bi_left, bi_right) = (tmp.join("bi_left"), tmp.join("bi_right"));
    fs::create_dir_all(&bi_left)?;
    fs::create_dir_all(&bi_right)?;
    fs::write(bi_left.join("from_left.md"), b"left-doc")?;
    fs::write(bi_right.join("from_right.md"), b"right-doc")?;
    let bi_left_ep = SyncEndpoint::local(&bi_left);
    let bi_right_ep = SyncEndpoint::local(&bi_right);
    let bi_engine = FolderSyncEngine::new().with_endpoints(
        SyncEndpoint::local(&bi_left),
        SyncEndpoint::local(&bi_right),
    );
    let bi_opts = BidirectionalSyncOptions {
        conflict_policy: SyncConflictPolicy::NewerWins,
        ..Default::default()
    };
    let bi_plan = bi_engine
        .plan_bidirectional(
            &[VfsNode::new(
                "from_left.md",
                VfsPath::parse("/from_left.md")?,
                NodeKind::File,
                8,
            )],
            &[VfsNode::new(
                "from_right.md",
                VfsPath::parse("/from_right.md")?,
                NodeKind::File,
                9,
            )],
            &bi_opts,
            cancel,
        )
        .await?;
    let bi_rep = bi_engine
        .execute_bidirectional(&bi_plan, &bi_opts, &bi_left_ep, &bi_right_ep, cancel)
        .await?;
    assert_eq!(bi_rep.left_to_right_count + bi_rep.right_to_left_count, 2);
    assert!(bi_left.join("from_right.md").is_file() && bi_right.join("from_left.md").is_file());

    wf3_initialize_unlock_sync_and_lock_vault(bridge, tmp, cancel).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn workflow_3_remote_editor_quicklook_raw_command_sync_and_encrypted_vault() {
    let tmp = TempWorkspace::new("rusmit_linked_wf3");
    let (mut state, bridge, cfg) = build_isolated_app_fixture(tmp.path()).await;
    let cancel = CancellationToken::new();

    let (dav_tab, sftp_tab) = (Uuid::new_v4(), Uuid::new_v4());
    bridge
        .connect_tab_with_sheet(dav_tab, &make_webdav_sheet(&cfg), &cancel)
        .await
        .expect("dav");
    bridge
        .connect_tab_with_sheet(sftp_tab, &make_sftp_sheet(&cfg), &cancel)
        .await
        .expect("sftp");

    let dav_dir = VfsPath::parse(&format!("/dav/wf3_{}", Uuid::new_v4().simple())).unwrap();
    bridge
        .remote_mkdir(dav_tab, &dav_dir, None, &cancel)
        .await
        .expect("dav mkdir");
    let sftp_sync_dir =
        VfsPath::parse(&format!("/upload/wf3_{}", Uuid::new_v4().simple())).unwrap();

    wf3_remote_editor_quicklook_and_tools(&mut state, &bridge, &cfg, dav_tab, &dav_dir, &cancel)
        .await
        .expect("remote editor, quicklook, raw command, go-to-folder, and move files");
    assert!(state.raw_command.response_open);

    let vault_rev = wf3_folder_sync_mirror_bidirectional_and_vault(
        &bridge,
        sftp_tab,
        &sftp_sync_dir,
        tmp.path(),
        &cancel,
    )
    .await
    .expect("mirror sync, bidirectional sync, and encrypted vault lifecycle");
    assert_eq!(vault_rev, 1);

    let archived = dav_dir.join("archived").unwrap();
    let _ = bridge
        .remote_delete(
            dav_tab,
            &[archived.join("service.toml").unwrap(), archived, dav_dir],
            &cancel,
        )
        .await;
    let _ = bridge
        .remote_delete(
            sftp_tab,
            &[sftp_sync_dir.join("keep.txt").unwrap(), sftp_sync_dir],
            &cancel,
        )
        .await;
    bridge.disconnect_tab(dav_tab).await;
    bridge.disconnect_tab(sftp_tab).await;
}
