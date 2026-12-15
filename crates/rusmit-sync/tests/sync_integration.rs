use chrono::{Duration, Utc};
use rusmit_core::{
    CancellationToken, DeadlinePolicy, ErrorKind, SkipRule, SkipRuleKind, TlsTrustPolicy,
};
use rusmit_protocols::connection::{
    ConnectionCredentials, ConnectionOptions, RemoteConnection, TransferRequest,
};
use rusmit_protocols::protocol::ProtocolKind;
use rusmit_protocols::s3::S3Connection;
use rusmit_protocols::sftp::SftpConnection;
use rusmit_queue::ConflictResolver;
use rusmit_sync::{
    AesGcmVaultSync, BidirectionalAction, BidirectionalSyncOptions, ComparisonCriterion,
    EncryptedConfigSync, FolderSyncEngine, KdfAlgorithm, MIN_ARGON2_M_COST_KIB, MIN_ARGON2_P_COST,
    MIN_ARGON2_T_COST, MIN_KDF_ROUNDS, S3VaultOptions, SyncAction, SyncConflictPolicy,
    SyncDirection, SyncEndpoint, SyncEngine, SyncOptions, SyncPlan, SyncSnapshot, SyncVaultBackend,
    SyncVaultKey, collect_endpoint_tree, derive_master_key, detect_server_time_offset,
    normalize_relative_path,
};
use rusmit_vfs::{ConflictMode, NodeKind, VfsNode, VfsPath};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use uuid::Uuid;

struct TempDirCleanup(PathBuf);

impl TempDirCleanup {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct AskForceOverwriteResolver;

impl ConflictResolver for AskForceOverwriteResolver {
    fn resolve(&self, _path: &VfsPath) -> ConflictMode {
        ConflictMode::Overwrite
    }
}

fn docker_sftp_creds() -> ConnectionCredentials {
    let host = std::env::var("RUSMIT_TESTBED_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let port = std::env::var("RUSMIT_TESTBED_SFTP_PORT")
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(2222);
    let username =
        std::env::var("RUSMIT_TESTBED_SFTP_USER").unwrap_or_else(|_| "testuser".to_string());
    let password =
        std::env::var("RUSMIT_TESTBED_SFTP_PASS").unwrap_or_else(|_| "testpass".to_string());
    ConnectionCredentials {
        protocol: ProtocolKind::Sftp,
        host,
        port,
        username,
        password_or_token: Some(password),
        initial_path: Some(VfsPath::parse("/upload").expect("upload path")),
        trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
    }
}

fn docker_minio_creds() -> (String, String, String, ConnectionCredentials) {
    let host = std::env::var("RUSMIT_TESTBED_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let port = std::env::var("RUSMIT_TESTBED_MINIO_PORT")
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(9000);
    let user =
        std::env::var("RUSMIT_TESTBED_MINIO_USER").unwrap_or_else(|_| "minioadmin".to_string());
    let pass =
        std::env::var("RUSMIT_TESTBED_MINIO_PASS").unwrap_or_else(|_| "minioadmin".to_string());
    let endpoint = format!("http://{host}:{port}");
    let creds = ConnectionCredentials {
        protocol: ProtocolKind::S3,
        host,
        port,
        username: user.clone(),
        password_or_token: Some(pass.clone()),
        initial_path: None,
        trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
    };
    (endpoint, user, pass, creds)
}

async fn cleanup_s3_bucket(
    conn: &dyn RemoteConnection,
    bucket: &str,
    cancel: &CancellationToken,
) -> rusmit_core::RusmitResult<()> {
    let root = VfsPath::parse(&format!("/{bucket}"))?;
    for _ in 0..8 {
        let entries = match conn.list_dir(&root, cancel).await {
            Ok(list) => list,
            Err(err) if err.kind == ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err),
        };
        if entries.is_empty() {
            break;
        }
        for entry in entries {
            let _ = conn.delete(&entry.path, cancel).await;
        }
    }
    match conn.delete(&root, cancel).await {
        Ok(()) => Ok(()),
        Err(err) if err.kind == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn seed_local_sync_fixture(src: &Path, dst: &Path) -> SyncOptions {
    std::fs::create_dir_all(src.join("sub")).expect("mkdir sub");
    std::fs::write(src.join("hello.txt"), b"hello world v1").expect("write hello");
    std::fs::write(src.join("sub/nested.txt"), b"nested bytes").expect("write nested");
    std::fs::write(src.join(".hidden"), b"secret").expect("write dotfile");
    std::fs::write(src.join("temp.tmp"), b"scratch").expect("write tmp");
    #[cfg(unix)]
    std::os::unix::fs::symlink(src.join("hello.txt"), src.join("hello_link.txt"))
        .expect("create symlink");
    std::fs::write(dst.join("orphan.txt"), b"remove me").expect("write orphan");

    SyncOptions {
        direction: SyncDirection::LocalToRemote,
        criterion: ComparisonCriterion::Checksum,
        delete_orphaned: true,
        follow_symlinks: false,
        time_offset_secs: 0,
        auto_detect_offset: false,
        modified_since: None,
        dry_run: true,
        skip_rules: vec![
            SkipRule {
                name: "skip dotfiles".to_string(),
                enabled: true,
                rule: SkipRuleKind::Dotfiles,
            },
            SkipRule {
                name: "skip tmp".to_string(),
                enabled: true,
                rule: SkipRuleKind::Extension {
                    ext: "tmp".to_string(),
                },
            },
        ],
    }
}

async fn verify_local_conflict_modes(
    src_dir: &Path,
    dst_dir: &Path,
    src_ep: &SyncEndpoint,
    dst_ep: &SyncEndpoint,
    live_opts: &SyncOptions,
    cancel: &CancellationToken,
) {
    std::fs::write(src_dir.join("hello.txt"), b"hello world v2").expect("update hello");

    let kb = FolderSyncEngine::new()
        .with_endpoints(src_ep.clone(), dst_ep.clone())
        .with_conflict_mode(ConflictMode::KeepBoth);
    let (_, kb_rep) = kb
        .sync_endpoints(src_ep, dst_ep, live_opts, cancel)
        .await
        .expect("keep both");
    assert_eq!(kb_rep.transferred_count, 1);
    assert_eq!(
        std::fs::read(dst_dir.join("hello 2.txt")).expect("keep both copy"),
        b"hello world v2"
    );
    let _ = std::fs::remove_file(dst_dir.join("hello 2.txt"));

    let skip = FolderSyncEngine::new().with_conflict_mode(ConflictMode::Skip);
    let (_, skip_rep) = skip
        .sync_endpoints(src_ep, dst_ep, live_opts, cancel)
        .await
        .expect("skip conflict");
    assert_eq!(skip_rep.transferred_count, 0);

    let ask = FolderSyncEngine::new().with_conflict_mode(ConflictMode::Ask);
    let (_, ask_rep) = ask
        .sync_endpoints(src_ep, dst_ep, live_opts, cancel)
        .await
        .expect("ask collects non-fatal error");
    assert_eq!(ask_rep.errors.len(), 1);

    let resolved = ask.with_conflict_resolver(Arc::new(AskForceOverwriteResolver));
    let (_, res_rep) = resolved
        .sync_endpoints(src_ep, dst_ep, live_opts, cancel)
        .await
        .expect("ask with resolver");
    assert_eq!(res_rep.transferred_count, 1);
    assert_eq!(
        std::fs::read(dst_dir.join("hello.txt")).expect("overwritten"),
        b"hello world v2"
    );

    std::fs::write(src_dir.join("resume.bin"), b"0123456789ABCDEF").expect("full");
    std::fs::write(dst_dir.join("resume.bin"), b"012345").expect("partial");
    let resume = FolderSyncEngine::new().with_conflict_mode(ConflictMode::Resume);
    let size_opts = SyncOptions {
        criterion: ComparisonCriterion::Size,
        ..live_opts.clone()
    };
    let (_, r_rep) = resume
        .sync_endpoints(src_ep, dst_ep, &size_opts, cancel)
        .await
        .expect("resume");
    assert!(r_rep.errors.is_empty());
    assert_eq!(
        std::fs::read(dst_dir.join("resume.bin")).expect("resumed"),
        b"0123456789ABCDEF"
    );
}

async fn verify_relative_paths_and_negative_cases(
    engine: &FolderSyncEngine,
    src_dir: &Path,
    dst_dir: &Path,
    src_ep: &SyncEndpoint,
    dst_ep: &SyncEndpoint,
    live_opts: &SyncOptions,
    cancel: &CancellationToken,
) {
    let rel_base = PathBuf::from(format!("./target/tmp_rel_sync_{}", Uuid::new_v4()));
    let rel_src = rel_base.join("src");
    let rel_dst = rel_base.join("dst");
    std::fs::create_dir_all(&rel_src).expect("mkdir rel src");
    std::fs::write(rel_src.join("rel.txt"), b"relative-path-ok").expect("write rel");
    let (_, rel_rep) = FolderSyncEngine::new()
        .with_modtime_tolerance_secs(3)
        .sync_endpoints(
            &SyncEndpoint::local(&rel_src),
            &SyncEndpoint::local(&rel_dst),
            &SyncOptions::default(),
            cancel,
        )
        .await
        .expect("relative sync");
    assert_eq!(rel_rep.transferred_count, 1);
    let _ = std::fs::remove_dir_all(&rel_base);

    let bad_plan = SyncPlan {
        actions: vec![SyncAction::Transfer {
            source: VfsPath::parse(&format!("{}/missing.txt", src_dir.display())).expect("p"),
            destination: VfsPath::parse(&format!("{}/missing.txt", dst_dir.display())).expect("p"),
            size_bytes: 10,
        }],
    };
    let err_report = engine
        .execute(&bad_plan, live_opts, cancel)
        .await
        .expect("non-fatal error report");
    assert_eq!(err_report.errors.len(), 1);
    assert_eq!(
        FolderSyncEngine::new()
            .execute(&bad_plan, live_opts, cancel)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::ConfigurationInvalid
    );

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert_eq!(
        engine
            .sync_endpoints(src_ep, dst_ep, live_opts, &cancelled)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::Cancelled
    );
}

#[tokio::test]
async fn local_mirror_update_exclusions_modtime_tolerance_and_conflicts() {
    let cancel = CancellationToken::new();
    let src_dir = TempDirCleanup::new("rusmit_sync_src");
    let dst_dir = TempDirCleanup::new("rusmit_sync_dst");
    let opts = seed_local_sync_fixture(src_dir.path(), dst_dir.path());

    let src_ep = SyncEndpoint::local(src_dir.path());
    let dst_ep = SyncEndpoint::local(dst_dir.path());
    let src_root = src_ep.root_vfs_path().expect("src root");
    assert_eq!(
        normalize_relative_path(&src_root.join("sub/nested.txt").unwrap(), Some(&src_root))
            .unwrap(),
        "sub/nested.txt"
    );

    let engine = FolderSyncEngine::new().with_endpoints(src_ep.clone(), dst_ep.clone());
    let (dry_plan, dry_report) = engine
        .sync_endpoints(&src_ep, &dst_ep, &opts, &cancel)
        .await
        .expect("dry run");
    assert_eq!(
        (dry_report.transferred_count, dry_report.deleted_count),
        (2, 1)
    );
    assert_eq!(dry_plan.to_transfer_jobs().len(), 2);
    assert!(!dst_dir.path().join("hello.txt").exists());

    let mut live_opts = opts;
    live_opts.dry_run = false;
    let (_, live_report) = engine
        .sync_endpoints(&src_ep, &dst_ep, &live_opts, &cancel)
        .await
        .expect("live mirror");
    assert_eq!(
        (live_report.transferred_count, live_report.deleted_count),
        (2, 1)
    );
    assert!(!dst_dir.path().join("orphan.txt").exists());
    assert!(!dst_dir.path().join(".hidden").exists());

    let (_, noop_report) = engine
        .sync_endpoints(&src_ep, &dst_ep, &live_opts, &cancel)
        .await
        .expect("idempotent");
    assert_eq!(noop_report.transferred_count, 0);

    verify_local_conflict_modes(
        src_dir.path(),
        dst_dir.path(),
        &src_ep,
        &dst_ep,
        &live_opts,
        &cancel,
    )
    .await;

    #[cfg(unix)]
    {
        let follow_opts = SyncOptions {
            follow_symlinks: true,
            ..live_opts.clone()
        };
        let (_, follow_rep) = engine
            .sync_endpoints(&src_ep, &dst_ep, &follow_opts, &cancel)
            .await
            .expect("follow symlink");
        assert!(follow_rep.errors.is_empty());
        assert!(dst_dir.path().join("hello_link.txt").exists());
    }

    verify_relative_paths_and_negative_cases(
        &engine,
        src_dir.path(),
        dst_dir.path(),
        &src_ep,
        &dst_ep,
        &live_opts,
        &cancel,
    )
    .await;
}

async fn verify_bidirectional_endpoints_and_newer_wins(cancel: &CancellationToken) {
    let left_dir = TempDirCleanup::new("rusmit_ep_bi_left");
    let right_dir = TempDirCleanup::new("rusmit_ep_bi_right");
    std::fs::write(left_dir.path().join("from_left.txt"), b"left-only").expect("w");
    std::fs::write(right_dir.path().join("from_right.txt"), b"right-only").expect("w");
    std::fs::write(left_dir.path().join("conflict.txt"), b"left-ver").expect("w");
    std::fs::write(right_dir.path().join("conflict.txt"), b"right-version").expect("w");

    let left_ep = SyncEndpoint::local(left_dir.path());
    let right_ep = SyncEndpoint::local(right_dir.path());
    let engine = FolderSyncEngine::new()
        .with_modtime_tolerance_secs(2)
        .with_bidirectional_conflict_policy(SyncConflictPolicy::KeepBoth);

    let dry_opts = SyncOptions {
        direction: SyncDirection::Bidirectional,
        criterion: ComparisonCriterion::Size,
        dry_run: true,
        ..SyncOptions::default()
    };
    let (dry_plan, dry_report) = engine
        .sync_endpoints(&left_ep, &right_ep, &dry_opts, cancel)
        .await
        .expect("bi dry run");
    assert_eq!(dry_report.transferred_count, 4);
    assert_eq!(dry_plan.to_transfer_jobs().len(), 4);

    let live_opts = SyncOptions {
        dry_run: false,
        ..dry_opts
    };
    let (_, report) = engine
        .sync_endpoints(&left_ep, &right_ep, &live_opts, cancel)
        .await
        .expect("bi live");
    assert_eq!(report.transferred_count, 4);
    assert_eq!(
        std::fs::read(left_dir.path().join("conflict 2.txt")).expect("L"),
        b"right-version"
    );
    assert_eq!(
        std::fs::read(right_dir.path().join("conflict 2.txt")).expect("R"),
        b"left-ver"
    );

    let mut l_node = VfsNode::new(
        "doc.txt",
        VfsPath::parse("/doc.txt").unwrap(),
        NodeKind::File,
        10,
    );
    l_node.modified_at = Some(Utc::now() - Duration::minutes(5));
    let mut r_node = VfsNode::new(
        "doc.txt",
        VfsPath::parse("/doc.txt").unwrap(),
        NodeKind::File,
        12,
    );
    r_node.modified_at = Some(Utc::now());
    let newer_plan = engine
        .plan_bidirectional(
            &[l_node],
            &[r_node],
            &BidirectionalSyncOptions::default(),
            cancel,
        )
        .await
        .expect("newer wins");
    assert!(
        newer_plan
            .actions
            .iter()
            .any(|a| matches!(a, BidirectionalAction::RightToLeft { .. }))
    );
}

#[tokio::test]
async fn bidirectional_sync_policies_tolerance_and_endpoints() {
    let cancel = CancellationToken::new();
    let left_dir = TempDirCleanup::new("rusmit_bi_left");
    let right_dir = TempDirCleanup::new("rusmit_bi_right");
    for dir in [left_dir.path(), right_dir.path()] {
        std::fs::write(dir.join("shared.txt"), b"v0").expect("w");
        std::fs::write(dir.join("to_delete.txt"), b"bye").expect("w");
    }

    let left_ep = SyncEndpoint::local(left_dir.path());
    let right_ep = SyncEndpoint::local(right_dir.path());
    let left_root = left_ep.root_vfs_path().expect("root");
    let right_root = right_ep.root_vfs_path().expect("root");
    let initial_left = collect_endpoint_tree(&left_ep, false, &cancel)
        .await
        .unwrap();
    let baseline = SyncSnapshot::from_nodes(&initial_left, Some(&left_root), false).unwrap();

    std::fs::write(left_dir.path().join("left_only.txt"), b"from left").expect("w");
    std::fs::write(right_dir.path().join("right_only.txt"), b"from right").expect("w");
    std::fs::remove_file(right_dir.path().join("to_delete.txt")).expect("rm");
    std::fs::write(left_dir.path().join("shared.txt"), b"left-edit").expect("w");
    std::fs::write(right_dir.path().join("shared.txt"), b"right-edit-longer").expect("w");

    let engine = FolderSyncEngine::new().with_modtime_tolerance_secs(2);
    let left_nodes = collect_endpoint_tree(&left_ep, false, &cancel)
        .await
        .unwrap();
    let right_nodes = collect_endpoint_tree(&right_ep, false, &cancel)
        .await
        .unwrap();

    let fail_opts = BidirectionalSyncOptions {
        base: SyncOptions {
            direction: SyncDirection::Bidirectional,
            criterion: ComparisonCriterion::Size,
            ..SyncOptions::default()
        },
        conflict_policy: SyncConflictPolicy::FailOnConflict,
        baseline: Some(baseline),
        delete_propagates: true,
        modtime_tolerance_secs: 2,
    };
    let fail_plan = engine
        .plan_bidirectional_with_roots(
            &left_nodes,
            &right_nodes,
            Some(&left_root),
            Some(&right_root),
            &fail_opts,
            &cancel,
        )
        .await
        .expect("plan");
    assert_eq!(
        engine
            .execute_bidirectional(&fail_plan, &fail_opts, &left_ep, &right_ep, &cancel)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::AlreadyExists
    );

    let kb_opts = BidirectionalSyncOptions {
        conflict_policy: SyncConflictPolicy::KeepBoth,
        ..fail_opts
    };
    let kb_plan = engine
        .plan_bidirectional_with_roots(
            &left_nodes,
            &right_nodes,
            Some(&left_root),
            Some(&right_root),
            &kb_opts,
            &cancel,
        )
        .await
        .expect("kb plan");
    let kb_rep = engine
        .execute_bidirectional(&kb_plan, &kb_opts, &left_ep, &right_ep, &cancel)
        .await
        .expect("kb exec");
    assert_eq!(kb_rep.deleted_left_count, 1);
    assert!(kb_rep.updated_snapshot.is_some());

    verify_bidirectional_endpoints_and_newer_wins(&cancel).await;
}

async fn run_live_sftp_minio_scenarios(
    local_src: &Path,
    local_dst: &Path,
    sftp_arc: &Arc<dyn RemoteConnection>,
    sftp_dir: &VfsPath,
    s3_arc: &Arc<dyn RemoteConnection>,
    s3_root: &VfsPath,
    cancel: &CancellationToken,
) -> rusmit_core::RusmitResult<()> {
    let offset = detect_server_time_offset(sftp_arc.as_ref(), sftp_dir, cancel).await?;
    assert!(offset.abs() < 60);
    assert!(
        !sftp_arc
            .list_dir(sftp_dir, cancel)
            .await?
            .iter()
            .any(|n| n.name.starts_with(".rusmit_time_probe_"))
    );

    let local_src_ep = SyncEndpoint::local(local_src);
    let sftp_ep = SyncEndpoint::remote(Arc::clone(sftp_arc), sftp_dir.clone());
    let engine = FolderSyncEngine::new().with_modtime_tolerance_secs(2);
    let l2r_opts = SyncOptions {
        direction: SyncDirection::LocalToRemote,
        criterion: ComparisonCriterion::ModTime,
        auto_detect_offset: true,
        ..SyncOptions::default()
    };
    let (_, l2r_rep) = engine
        .sync_endpoints(&local_src_ep, &sftp_ep, &l2r_opts, cancel)
        .await?;
    assert_eq!(l2r_rep.transferred_count, 2);

    let local_dst_ep = SyncEndpoint::local(local_dst);
    let r2l_opts = SyncOptions {
        direction: SyncDirection::RemoteToLocal,
        criterion: ComparisonCriterion::Checksum,
        ..SyncOptions::default()
    };
    let (_, r2l_rep) = engine
        .sync_endpoints(&sftp_ep, &local_dst_ep, &r2l_opts, cancel)
        .await?;
    assert_eq!(r2l_rep.transferred_count, 2);
    assert_eq!(
        std::fs::read(local_dst.join("nested/beta.bin"))?,
        b"beta-payload-12345"
    );

    let s3_ep = SyncEndpoint::remote(Arc::clone(s3_arc), s3_root.clone());
    let r2r_opts = SyncOptions {
        direction: SyncDirection::RemoteToRemote,
        criterion: ComparisonCriterion::Size,
        ..SyncOptions::default()
    };
    let (_, r2r_rep) = engine
        .sync_endpoints(&sftp_ep, &s3_ep, &r2r_opts, cancel)
        .await?;
    assert_eq!(r2r_rep.transferred_count, 2);
    let dl = s3_arc
        .download(
            &TransferRequest {
                remote_path: s3_root.join("nested/beta.bin")?,
                byte_offset: 0,
                total_size: None,
                gzipped: false,
            },
            cancel,
        )
        .await?;
    assert_eq!(dl, b"beta-payload-12345");
    Ok(())
}

#[tokio::test]
async fn live_docker_sftp_and_minio_remote_sync_and_time_offset_probe() {
    let cancel = CancellationToken::new();
    let local_src = TempDirCleanup::new("rusmit_sftp_sync_src");
    let local_dst = TempDirCleanup::new("rusmit_sftp_sync_dst");
    std::fs::write(local_src.path().join("alpha.txt"), b"alpha-from-local").expect("write alpha");
    std::fs::create_dir_all(local_src.path().join("nested")).expect("mkdir nested");
    std::fs::write(
        local_src.path().join("nested/beta.bin"),
        b"beta-payload-12345",
    )
    .expect("beta");

    let mut sftp = SftpConnection::new().with_options(ConnectionOptions {
        deadline_policy: DeadlinePolicy::default(),
        insecure_testbed: true,
        ..ConnectionOptions::default()
    });
    sftp.connect(&docker_sftp_creds(), &cancel)
        .await
        .expect("SFTP Docker connect");
    let sftp_arc: Arc<dyn RemoteConnection> = Arc::new(sftp);
    let sftp_dir = VfsPath::parse(&format!("/upload/sync_int_{}", Uuid::new_v4())).expect("dir");
    sftp_arc
        .mkdir(&sftp_dir, None, &cancel)
        .await
        .expect("mkdir");

    let (_ep, _u, _p, minio_creds) = docker_minio_creds();
    let mut s3 = S3Connection::new().with_options(ConnectionOptions {
        deadline_policy: DeadlinePolicy::default(),
        insecure_testbed: true,
        ..ConnectionOptions::default()
    });
    s3.connect(&minio_creds, &cancel)
        .await
        .expect("MinIO Docker connect");
    let s3_arc: Arc<dyn RemoteConnection> = Arc::new(s3);
    let bucket_name = format!("sync-int-{}", Uuid::new_v4());
    let s3_root = VfsPath::parse(&format!("/{bucket_name}")).expect("bucket");
    s3_arc.mkdir(&s3_root, None, &cancel).await.expect("bucket");

    let run_res = run_live_sftp_minio_scenarios(
        local_src.path(),
        local_dst.path(),
        &sftp_arc,
        &sftp_dir,
        &s3_arc,
        &s3_root,
        &cancel,
    )
    .await;

    let cleanup_cancel = CancellationToken::new();
    let _ = sftp_arc.delete(&sftp_dir, &cleanup_cancel).await;
    let bucket_cleanup = cleanup_s3_bucket(s3_arc.as_ref(), &bucket_name, &cleanup_cancel).await;
    run_res.expect("Docker SFTP/MinIO sync integration passed");
    bucket_cleanup.expect("MinIO bucket cleaned up");
    let remaining = s3_arc
        .list_dir(&VfsPath::root(), &cleanup_cancel)
        .await
        .expect("list buckets");
    assert!(!remaining.iter().any(|b| b.name == bucket_name));
}

async fn verify_local_and_git_workdir_vaults(key: &SyncVaultKey, cancel: &CancellationToken) {
    let local_dir = TempDirCleanup::new("rusmit_local_vault");
    let vault_a = AesGcmVaultSync::from_passphrase(
        b"vault-passphrase-123",
        key.clone(),
        KdfAlgorithm::default(),
    )
    .expect("vault A");
    vault_a
        .set_local_payload(b"{\"favorites\":[\"sftp://host\"]}".to_vec())
        .await;
    let local_backend = SyncVaultBackend::LocalVault {
        path: local_dir.path().to_string_lossy().into_owned(),
    };
    vault_a
        .sync_session(&local_backend, cancel)
        .await
        .expect("push");
    assert_eq!(vault_a.last_cursor().await.expect("cursor").revision, 1);

    let disk_snap =
        std::fs::read_to_string(local_dir.path().join("vault_snapshot.json")).expect("read");
    assert!(!disk_snap.contains("sftp://host"));

    let vault_b = AesGcmVaultSync::from_passphrase(
        b"vault-passphrase-123",
        key.clone(),
        KdfAlgorithm::default(),
    )
    .expect("vault B");
    vault_b
        .sync_session(
            &SyncVaultBackend::UserFolder {
                path: local_dir.path().to_string_lossy().into_owned(),
            },
            cancel,
        )
        .await
        .expect("pull");
    assert_eq!(
        vault_b.local_payload().await,
        b"{\"favorites\":[\"sftp://host\"]}"
    );
    assert_eq!(vault_b.last_cursor().await.expect("cursor B").revision, 1);

    let bare_repo = TempDirCleanup::new("rusmit_bare_git_vault");
    let git_wd_a = TempDirCleanup::new("rusmit_git_wd_a");
    let git_wd_b = TempDirCleanup::new("rusmit_git_wd_b");
    assert!(
        Command::new("git")
            .args(["init", "--bare"])
            .arg(bare_repo.path())
            .status()
            .expect("git init")
            .success()
    );
    let git_backend = SyncVaultBackend::GitRepository {
        remote_url: bare_repo.path().to_string_lossy().into_owned(),
    };
    let git_writer = vault_a.clone().with_git_workdir(git_wd_a.path());
    git_writer
        .set_local_payload(b"{\"git_vault\":true}".to_vec())
        .await;
    git_writer
        .sync_session(&git_backend, cancel)
        .await
        .expect("git push");

    let git_reader = AesGcmVaultSync::from_passphrase(
        b"vault-passphrase-123",
        key.clone(),
        KdfAlgorithm::default(),
    )
    .expect("git reader")
    .with_git_workdir(git_wd_b.path());
    git_reader
        .sync_session(&git_backend, cancel)
        .await
        .expect("git pull");
    assert_eq!(git_reader.local_payload().await, b"{\"git_vault\":true}");
    assert_eq!(
        git_reader.last_cursor().await.expect("git cursor").revision,
        2
    );
}

async fn verify_minio_s3_vault_roundtrip(key: &SyncVaultKey, cancel: &CancellationToken) {
    let (minio_endpoint, minio_user, minio_pass, minio_creds) = docker_minio_creds();
    let vault_bucket = format!("vault-sync-{}", Uuid::new_v4());
    let argon = KdfAlgorithm::Argon2id {
        m_cost_kib: MIN_ARGON2_M_COST_KIB,
        t_cost: MIN_ARGON2_T_COST,
        p_cost: MIN_ARGON2_P_COST,
    };
    let s3_opts = S3VaultOptions {
        access_key: minio_user,
        secret_key: minio_pass,
        region: "us-east-1".to_string(),
        object_prefix: "cfg".to_string(),
        trust_policy: Some(TlsTrustPolicy::InsecureTestbedOnly),
        create_bucket_if_missing: true,
    };
    let s3_backend = SyncVaultBackend::S3Bucket {
        endpoint: minio_endpoint,
        bucket: vault_bucket.clone(),
    };

    let s3_res: rusmit_core::RusmitResult<()> = async {
        let writer = AesGcmVaultSync::from_passphrase(b"vault-passphrase-123", key.clone(), argon)?
            .with_s3_options(s3_opts.clone());
        writer
            .set_local_payload(b"{\"minio_vault\":42}".to_vec())
            .await;
        writer.sync_session(&s3_backend, cancel).await?;
        assert_eq!(writer.last_cursor().await.expect("s3 cursor").revision, 1);

        let reader = AesGcmVaultSync::from_passphrase(b"vault-passphrase-123", key.clone(), argon)?
            .with_s3_options(s3_opts.clone());
        reader.sync_session(&s3_backend, cancel).await?;
        assert_eq!(reader.local_payload().await, b"{\"minio_vault\":42}");

        let wrong = AesGcmVaultSync::from_passphrase(b"wrong-passphrase", key.clone(), argon)?
            .with_s3_options(S3VaultOptions {
                create_bucket_if_missing: false,
                ..s3_opts
            });
        assert_eq!(
            wrong
                .sync_session(&s3_backend, cancel)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::AuthenticationFailed
        );
        Ok(())
    }
    .await;

    let mut s3_cleanup = S3Connection::new().with_options(ConnectionOptions {
        insecure_testbed: true,
        ..ConnectionOptions::default()
    });
    if s3_cleanup.connect(&minio_creds, cancel).await.is_ok() {
        let _ = cleanup_s3_bucket(&s3_cleanup, &vault_bucket, cancel).await;
        let _ = s3_cleanup.disconnect().await;
    }
    s3_res.expect("MinIO S3 vault backend integration passed");
}

#[tokio::test]
async fn encrypted_vault_roundtrip_local_git_workdir_cursor_and_minio() {
    let cancel = CancellationToken::new();
    let salt_hex = "00112233445566778899aabbccddeeff";
    let salt_bytes = hex::decode(salt_hex).expect("hex");
    let key = SyncVaultKey::new("vault-k1", MIN_KDF_ROUNDS, salt_hex).expect("valid key");

    assert_eq!(
        derive_master_key(b"", &salt_bytes, KdfAlgorithm::default())
            .unwrap_err()
            .kind,
        ErrorKind::ConfigurationInvalid
    );
    let argon_key = derive_master_key(
        b"strong-vault-passphrase",
        &salt_bytes,
        KdfAlgorithm::Argon2id {
            m_cost_kib: MIN_ARGON2_M_COST_KIB,
            t_cost: MIN_ARGON2_T_COST,
            p_cost: MIN_ARGON2_P_COST,
        },
    )
    .expect("argon2id key");
    assert_ne!(argon_key, [0u8; 32]);

    let raw_sync = AesGcmVaultSync::with_master_key([0x42u8; 32], key.clone()).expect("raw init");
    let wrapped = raw_sync.wrap_key(&key, &[0x99u8; 32]).expect("wrap");
    assert_eq!(
        raw_sync.unwrap_key(&key, &wrapped).expect("unwrap"),
        [0x99u8; 32]
    );

    verify_local_and_git_workdir_vaults(&key, &cancel).await;
    verify_minio_s3_vault_roundtrip(&key, &cancel).await;
}
