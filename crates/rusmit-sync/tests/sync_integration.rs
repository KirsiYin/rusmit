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
    SyncDirection, SyncEndpoint, SyncEngine, SyncOptions, SyncSnapshot, SyncVaultBackend,
    SyncVaultKey, collect_endpoint_tree, derive_master_key, detect_server_time_offset,
};
use rusmit_vfs::{ConflictMode, NodeKind, VfsNode, VfsPath};
use std::collections::BTreeMap;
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
        host: host.clone(),
        port,
        username: user.clone(),
        password_or_token: Some(pass.clone()),
        initial_path: None,
        trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
    };
    (endpoint, user, pass, creds)
}

struct AskForceOverwriteResolver;

impl ConflictResolver for AskForceOverwriteResolver {
    fn resolve(&self, _path: &VfsPath) -> ConflictMode {
        ConflictMode::Overwrite
    }
}

#[tokio::test]
async fn folder_sync_local_rules_criteria_conflicts_dryrun_and_cancel() {
    let cancel = CancellationToken::new();
    let src_dir = TempDirCleanup::new("rusmit_sync_src");
    let dst_dir = TempDirCleanup::new("rusmit_sync_dst");

    // Create source tree with nested file, dotfiles, tmp file, and symlink.
    std::fs::create_dir_all(src_dir.path().join("sub")).expect("mkdir sub");
    std::fs::write(src_dir.path().join("hello.txt"), b"hello world v1").expect("write hello");
    std::fs::write(src_dir.path().join("sub/nested.txt"), b"nested bytes").expect("write nested");
    std::fs::write(src_dir.path().join(".hidden"), b"secret").expect("write dotfile");
    std::fs::write(src_dir.path().join("temp.tmp"), b"scratch").expect("write tmp");

    #[cfg(unix)]
    std::os::unix::fs::symlink(
        src_dir.path().join("hello.txt"),
        src_dir.path().join("hello_link.txt"),
    )
    .expect("create symlink");

    // Pre-populate destination with an orphan and an existing file.
    std::fs::write(dst_dir.path().join("orphan.txt"), b"remove me").expect("write orphan");

    let src_ep = SyncEndpoint::local(src_dir.path());
    let dst_ep = SyncEndpoint::local(dst_dir.path());

    let opts = SyncOptions {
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
    };

    // 1. Dry-run performs 0 mutations.
    let engine = FolderSyncEngine::new().with_endpoints(src_ep.clone(), dst_ep.clone());
    let (dry_plan, dry_report) = engine
        .sync_endpoints(&src_ep, &dst_ep, &opts, &cancel)
        .await
        .expect("dry run succeeds");
    assert_eq!(dry_report.transferred_count, 2);
    assert_eq!(dry_report.deleted_count, 1);
    #[cfg(unix)]
    assert_eq!(dry_report.skipped_count, 3); // .hidden, temp.tmp, hello_link.txt
    assert!(!dst_dir.path().join("hello.txt").exists());
    assert!(dst_dir.path().join("orphan.txt").exists());
    assert_eq!(dry_plan.to_transfer_jobs().len(), 2);

    // 2. Live execution transfers files and removes orphan, skipping dotfiles/tmp/symlinks.
    let mut live_opts = opts.clone();
    live_opts.dry_run = false;
    let (_, live_report) = engine
        .sync_endpoints(&src_ep, &dst_ep, &live_opts, &cancel)
        .await
        .expect("live sync succeeds");
    assert_eq!(live_report.transferred_count, 2);
    assert_eq!(live_report.deleted_count, 1);
    assert!(live_report.errors.is_empty());
    assert_eq!(
        std::fs::read(dst_dir.path().join("hello.txt")).expect("read dst hello"),
        b"hello world v1"
    );
    assert_eq!(
        std::fs::read(dst_dir.path().join("sub/nested.txt")).expect("read dst nested"),
        b"nested bytes"
    );
    assert!(!dst_dir.path().join("orphan.txt").exists());
    assert!(!dst_dir.path().join(".hidden").exists());
    assert!(!dst_dir.path().join("temp.tmp").exists());
    assert!(!dst_dir.path().join("hello_link.txt").exists());

    // 3. Re-running with Checksum criterion produces 0 transfers when identical.
    let (_, noop_report) = engine
        .sync_endpoints(&src_ep, &dst_ep, &live_opts, &cancel)
        .await
        .expect("idempotent checksum sync");
    assert_eq!(noop_report.transferred_count, 0);
    assert_eq!(noop_report.deleted_count, 0);

    // 4. Modify content with same byte length -> Checksum detects change!
    std::fs::write(src_dir.path().join("hello.txt"), b"hello world v2").expect("update hello");
    assert_eq!(
        b"hello world v1".len(),
        b"hello world v2".len(),
        "same byte length forces checksum diff"
    );

    // 4a. ConflictMode::KeepBoth creates "hello 2.txt"
    let keep_both_engine = FolderSyncEngine::new()
        .with_endpoints(src_ep.clone(), dst_ep.clone())
        .with_conflict_mode(ConflictMode::KeepBoth);
    let (_, kb_report) = keep_both_engine
        .sync_endpoints(&src_ep, &dst_ep, &live_opts, &cancel)
        .await
        .expect("keep both sync");
    assert_eq!(kb_report.transferred_count, 1);
    assert!(dst_dir.path().join("hello 2.txt").exists());
    assert_eq!(
        std::fs::read(dst_dir.path().join("hello 2.txt")).expect("read keep both"),
        b"hello world v2"
    );
    assert_eq!(
        std::fs::read(dst_dir.path().join("hello.txt")).expect("original kept"),
        b"hello world v1"
    );
    let _ = std::fs::remove_file(dst_dir.path().join("hello 2.txt"));

    // 4b. ConflictMode::Skip leaves destination intact
    let skip_engine = FolderSyncEngine::new()
        .with_endpoints(src_ep.clone(), dst_ep.clone())
        .with_conflict_mode(ConflictMode::Skip);
    let (_, skip_report) = skip_engine
        .sync_endpoints(&src_ep, &dst_ep, &live_opts, &cancel)
        .await
        .expect("skip conflict");
    assert_eq!(skip_report.transferred_count, 0);
    assert_eq!(skip_report.skipped_count, 4); // 3 rules + 1 skipped conflict

    // 4c. ConflictMode::Ask without resolver records non-fatal error in SyncReport::errors
    let ask_engine = FolderSyncEngine::new()
        .with_endpoints(src_ep.clone(), dst_ep.clone())
        .with_conflict_mode(ConflictMode::Ask);
    let (_, ask_report) = ask_engine
        .sync_endpoints(&src_ep, &dst_ep, &live_opts, &cancel)
        .await
        .expect("ask collects non-fatal error");
    assert_eq!(ask_report.errors.len(), 1);

    // 4d. ConflictMode::Ask with resolver overwrites cleanly
    let ask_resolved = FolderSyncEngine::new()
        .with_endpoints(src_ep.clone(), dst_ep.clone())
        .with_conflict_mode(ConflictMode::Ask)
        .with_conflict_resolver(Arc::new(AskForceOverwriteResolver));
    let (_, resolved_report) = ask_resolved
        .sync_endpoints(&src_ep, &dst_ep, &live_opts, &cancel)
        .await
        .expect("ask with resolver succeeds");
    assert!(resolved_report.errors.is_empty());
    assert_eq!(resolved_report.transferred_count, 1);
    assert_eq!(
        std::fs::read(dst_dir.path().join("hello.txt")).expect("overwritten"),
        b"hello world v2"
    );

    // 5. ConflictMode::Resume completes partial destination file
    std::fs::write(src_dir.path().join("resume.bin"), b"0123456789ABCDEF").expect("write full");
    std::fs::write(dst_dir.path().join("resume.bin"), b"012345").expect("write partial");
    let resume_engine = FolderSyncEngine::new()
        .with_endpoints(src_ep.clone(), dst_ep.clone())
        .with_conflict_mode(ConflictMode::Resume);
    let resume_opts = SyncOptions {
        criterion: ComparisonCriterion::Size,
        ..live_opts.clone()
    };
    let (_, res_report) = resume_engine
        .sync_endpoints(&src_ep, &dst_ep, &resume_opts, &cancel)
        .await
        .expect("resume sync");
    assert!(res_report.errors.is_empty());
    assert_eq!(
        std::fs::read(dst_dir.path().join("resume.bin")).expect("resumed bytes"),
        b"0123456789ABCDEF"
    );

    // 6. follow_symlinks=true follows symlink target into destination
    #[cfg(unix)]
    {
        let follow_opts = SyncOptions {
            follow_symlinks: true,
            ..live_opts.clone()
        };
        let (_, follow_report) = engine
            .sync_endpoints(&src_ep, &dst_ep, &follow_opts, &cancel)
            .await
            .expect("follow symlink sync");
        assert!(follow_report.errors.is_empty());
        assert!(dst_dir.path().join("hello_link.txt").exists());
    }

    // 7. Non-fatal per-item error collection when one source is missing
    let bad_plan = rusmit_sync::SyncPlan {
        actions: vec![SyncAction::Transfer {
            source: VfsPath::parse(&format!("{}/missing.txt", src_dir.path().display()))
                .expect("p"),
            destination: VfsPath::parse(&format!("{}/missing.txt", dst_dir.path().display()))
                .expect("p"),
            size_bytes: 10,
        }],
    };
    let err_report = engine
        .execute(&bad_plan, &live_opts, &cancel)
        .await
        .expect("missing file collects non-fatal error");
    assert_eq!(err_report.errors.len(), 1);

    // 8. Negative: live execute without bound endpoints fails closed
    let unbound = FolderSyncEngine::new();
    let unbound_err = unbound
        .execute(&bad_plan, &live_opts, &cancel)
        .await
        .expect_err("unbound live execute fails");
    assert_eq!(unbound_err.kind, ErrorKind::ConfigurationInvalid);

    // 9. Cancellation aborts immediately
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let c_err = engine
        .sync_endpoints(&src_ep, &dst_ep, &live_opts, &cancelled)
        .await
        .expect_err("cancelled sync fails");
    assert_eq!(c_err.kind, ErrorKind::Cancelled);
}

#[tokio::test]
async fn bidirectional_sync_resolves_conflicts_across_policies() {
    let cancel = CancellationToken::new();
    let left_dir = TempDirCleanup::new("rusmit_bi_left");
    let right_dir = TempDirCleanup::new("rusmit_bi_right");

    // Initial baseline with shared.txt & to_delete.txt
    std::fs::write(left_dir.path().join("shared.txt"), b"v0").expect("w");
    std::fs::write(right_dir.path().join("shared.txt"), b"v0").expect("w");
    std::fs::write(left_dir.path().join("to_delete.txt"), b"bye").expect("w");
    std::fs::write(right_dir.path().join("to_delete.txt"), b"bye").expect("w");

    let left_ep = SyncEndpoint::local(left_dir.path());
    let right_ep = SyncEndpoint::local(right_dir.path());
    let left_root = left_ep.root_vfs_path().expect("root");
    let right_root = right_ep.root_vfs_path().expect("root");

    let initial_left = collect_endpoint_tree(&left_ep, false, &cancel)
        .await
        .expect("scan");
    let baseline = SyncSnapshot::from_nodes(&initial_left, Some(&left_root), false)
        .expect("baseline snapshot");

    // Simulate two-way divergence:
    // - left adds left_only.txt
    // - right adds right_only.txt
    // - right deletes to_delete.txt
    // - both modify shared.txt differently (conflict!)
    std::fs::write(left_dir.path().join("left_only.txt"), b"from left").expect("w");
    std::fs::write(right_dir.path().join("right_only.txt"), b"from right").expect("w");
    std::fs::remove_file(right_dir.path().join("to_delete.txt")).expect("rm");
    std::fs::write(left_dir.path().join("shared.txt"), b"left-edit").expect("w");
    std::fs::write(right_dir.path().join("shared.txt"), b"right-edit-longer").expect("w");

    let engine = FolderSyncEngine::new();
    let left_nodes = collect_endpoint_tree(&left_ep, false, &cancel)
        .await
        .expect("scan L");
    let right_nodes = collect_endpoint_tree(&right_ep, false, &cancel)
        .await
        .expect("scan R");

    // 1. FailOnConflict fails before mutating anything
    let fail_opts = BidirectionalSyncOptions {
        base: SyncOptions {
            direction: SyncDirection::Bidirectional,
            criterion: ComparisonCriterion::Size,
            ..SyncOptions::default()
        },
        conflict_policy: SyncConflictPolicy::FailOnConflict,
        baseline: Some(baseline.clone()),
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
    assert!(
        fail_plan
            .actions
            .iter()
            .any(|a| matches!(a, BidirectionalAction::Conflict { .. }))
    );
    let fail_err = engine
        .execute_bidirectional(&fail_plan, &fail_opts, &left_ep, &right_ep, &cancel)
        .await
        .expect_err("FailOnConflict aborts");
    assert_eq!(fail_err.kind, ErrorKind::AlreadyExists);

    // 2. KeepBoth preserves both edits and propagates adds & delete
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
    let kb_report = engine
        .execute_bidirectional(&kb_plan, &kb_opts, &left_ep, &right_ep, &cancel)
        .await
        .expect("kb execute");
    assert!(kb_report.errors.is_empty());
    assert_eq!(kb_report.deleted_left_count, 1);
    assert!(!left_dir.path().join("to_delete.txt").exists());
    assert!(right_dir.path().join("left_only.txt").exists());
    assert!(left_dir.path().join("right_only.txt").exists());
    assert_eq!(
        std::fs::read(left_dir.path().join("shared 2.txt")).expect("left got right copy"),
        b"right-edit-longer"
    );
    assert_eq!(
        std::fs::read(right_dir.path().join("shared 2.txt")).expect("right got left copy"),
        b"left-edit"
    );
    assert!(kb_report.updated_snapshot.is_some());

    // 3. Test NewerWins timestamp resolution with synthetic nodes
    let t_old = Utc::now() - Duration::minutes(5);
    let t_new = Utc::now();
    let mut l_node = VfsNode::new(
        "doc.txt",
        VfsPath::parse("/doc.txt").expect("p"),
        NodeKind::File,
        10,
    );
    l_node.modified_at = Some(t_old);
    let mut r_node = VfsNode::new(
        "doc.txt",
        VfsPath::parse("/doc.txt").expect("p"),
        NodeKind::File,
        12,
    );
    r_node.modified_at = Some(t_new);

    let newer_opts = BidirectionalSyncOptions {
        base: SyncOptions {
            direction: SyncDirection::Bidirectional,
            criterion: ComparisonCriterion::ModTime,
            ..SyncOptions::default()
        },
        conflict_policy: SyncConflictPolicy::NewerWins,
        baseline: None,
        delete_propagates: false,
        modtime_tolerance_secs: 2,
    };
    let newer_plan = engine
        .plan_bidirectional(&[l_node], &[r_node], &newer_opts, &cancel)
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
async fn folder_sync_live_docker_sftp_and_minio_with_probe_teardown() {
    let cancel = CancellationToken::new();
    let local_src = TempDirCleanup::new("rusmit_sftp_sync_src");
    let local_dst = TempDirCleanup::new("rusmit_sftp_sync_dst");
    std::fs::write(local_src.path().join("alpha.txt"), b"alpha-from-local").expect("write alpha");
    std::fs::create_dir_all(local_src.path().join("nested")).expect("mkdir nested");
    std::fs::write(
        local_src.path().join("nested/beta.bin"),
        b"beta-payload-12345",
    )
    .expect("write beta");

    // Connect SFTP to Docker :2222
    let sftp_creds = docker_sftp_creds();
    let mut sftp = SftpConnection::new().with_options(ConnectionOptions {
        deadline_policy: DeadlinePolicy::default(),
        insecure_testbed: true,
        ..ConnectionOptions::default()
    });
    sftp.connect(&sftp_creds, &cancel)
        .await
        .expect("SFTP Docker connect");
    let sftp_arc: Arc<dyn RemoteConnection> = Arc::new(sftp);
    let sftp_dir =
        VfsPath::parse(&format!("/upload/sync_int_{}", Uuid::new_v4())).expect("sftp dir");
    sftp_arc
        .mkdir(&sftp_dir, None, &cancel)
        .await
        .expect("mkdir sftp run dir");

    // Connect S3 to Docker MinIO :9000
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
    let s3_root = VfsPath::parse(&format!("/{bucket_name}")).expect("bucket path");
    s3_arc
        .mkdir(&s3_root, None, &cancel)
        .await
        .expect("create MinIO bucket");

    let run_res = async {
        // 1. Direct probe-file time offset detection & guaranteed probe cleanup
        let offset = detect_server_time_offset(sftp_arc.as_ref(), &sftp_dir, &cancel).await?;
        assert!(offset.abs() < 60, "Docker container clock near host clock");
        let after_probe = sftp_arc.list_dir(&sftp_dir, &cancel).await?;
        assert!(
            !after_probe
                .iter()
                .any(|n| n.name.starts_with(".rusmit_time_probe_")),
            "probe file must be cleaned up unconditionally"
        );

        // 2. Local -> Remote (SFTP) with auto_detect_offset (triggers probe fallback on empty remote)
        let local_src_ep = SyncEndpoint::local(local_src.path());
        let sftp_ep = SyncEndpoint::remote(Arc::clone(&sftp_arc), sftp_dir.clone());
        let engine = FolderSyncEngine::new();
        let l2r_opts = SyncOptions {
            direction: SyncDirection::LocalToRemote,
            criterion: ComparisonCriterion::ModTime,
            auto_detect_offset: true,
            ..SyncOptions::default()
        };
        let (_, l2r_report) = engine
            .sync_endpoints(&local_src_ep, &sftp_ep, &l2r_opts, &cancel)
            .await?;
        assert!(l2r_report.errors.is_empty(), "{:?}", l2r_report.errors);
        assert_eq!(l2r_report.transferred_count, 2);

        // Verify no leftover probe files after auto_detect_offset
        let sftp_listing = sftp_arc.list_dir(&sftp_dir, &cancel).await?;
        assert!(
            !sftp_listing
                .iter()
                .any(|n| n.name.starts_with(".rusmit_time_probe_"))
        );

        // 3. Remote (SFTP) -> Local with Checksum criterion
        let local_dst_ep = SyncEndpoint::local(local_dst.path());
        let r2l_opts = SyncOptions {
            direction: SyncDirection::RemoteToLocal,
            criterion: ComparisonCriterion::Checksum,
            ..SyncOptions::default()
        };
        let (_, r2l_report) = engine
            .sync_endpoints(&sftp_ep, &local_dst_ep, &r2l_opts, &cancel)
            .await?;
        assert!(r2l_report.errors.is_empty(), "{:?}", r2l_report.errors);
        assert_eq!(r2l_report.transferred_count, 2);
        assert_eq!(
            std::fs::read(local_dst.path().join("alpha.txt"))?,
            b"alpha-from-local"
        );
        assert_eq!(
            std::fs::read(local_dst.path().join("nested/beta.bin"))?,
            b"beta-payload-12345"
        );

        // 4. Remote (SFTP) -> Remote (MinIO S3) streaming relay
        let s3_ep = SyncEndpoint::remote(Arc::clone(&s3_arc), s3_root.clone());
        let r2r_opts = SyncOptions {
            direction: SyncDirection::RemoteToRemote,
            criterion: ComparisonCriterion::Size,
            ..SyncOptions::default()
        };
        let (_, r2r_report) = engine
            .sync_endpoints(&sftp_ep, &s3_ep, &r2r_opts, &cancel)
            .await?;
        assert!(r2r_report.errors.is_empty(), "{:?}", r2r_report.errors);
        assert_eq!(r2r_report.transferred_count, 2);

        let dl = s3_arc
            .download(
                &TransferRequest {
                    remote_path: s3_root.join("nested/beta.bin")?,
                    byte_offset: 0,
                    total_size: None,
                    gzipped: false,
                },
                &cancel,
            )
            .await?;
        assert_eq!(dl, b"beta-payload-12345");
        Ok::<(), rusmit_core::RusmitError>(())
    }
    .await;

    // Teardown: clean up remote SFTP directory and MinIO bucket (all objects & prefixes) regardless of test outcome.
    let cleanup_cancel = CancellationToken::new();
    let _ = sftp_arc.delete(&sftp_dir, &cleanup_cancel).await;
    let bucket_cleanup_res =
        cleanup_s3_bucket(s3_arc.as_ref(), &bucket_name, &cleanup_cancel).await;

    run_res.expect("Docker SFTP/MinIO sync integration passed");
    bucket_cleanup_res.expect("MinIO test bucket and folder markers cleaned up cleanly");
    let remaining_buckets = s3_arc
        .list_dir(&VfsPath::root(), &cleanup_cancel)
        .await
        .expect("list MinIO buckets after teardown");
    assert!(
        !remaining_buckets.iter().any(|b| b.name == bucket_name),
        "test bucket {bucket_name} must not remain in MinIO"
    );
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

#[tokio::test]
async fn vault_kdf_aead_and_local_git_minio_backends() {
    let cancel = CancellationToken::new();
    let salt_hex = "00112233445566778899aabbccddeeff";
    let salt_bytes = hex::decode(salt_hex).expect("hex");
    let key = SyncVaultKey::new("vault-k1", MIN_KDF_ROUNDS, salt_hex).expect("valid key");

    // 1. KDF negative checks + positive PBKDF2 & Argon2id
    assert_eq!(
        derive_master_key(b"", &salt_bytes, KdfAlgorithm::default())
            .expect_err("empty passphrase rejected")
            .kind,
        ErrorKind::ConfigurationInvalid
    );
    assert_eq!(
        derive_master_key(b"pass", b"short", KdfAlgorithm::default())
            .expect_err("short salt rejected")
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

    // 2. Disallowed host rejection
    let forbidden_host = "https://vault.invalid.example/user.git";
    assert_eq!(
        SyncVaultBackend::GitRepository {
            remote_url: forbidden_host.to_string()
        }
        .validate()
        .expect_err("disallowed host rejected")
        .kind,
        ErrorKind::ConfigurationInvalid
    );

    // 3. LocalVault & UserFolder atomic pull/merge/push + malformed snapshot rejection
    let local_vault_dir = TempDirCleanup::new("rusmit_local_vault");
    let vault_a = AesGcmVaultSync::from_passphrase(
        b"vault-passphrase-123",
        key.clone(),
        KdfAlgorithm::Pbkdf2Sha256 {
            rounds: MIN_KDF_ROUNDS,
        },
    )
    .expect("vault A");
    vault_a
        .set_local_payload(b"{\"favorites\":[\"sftp://host\"]}".to_vec())
        .await;

    let local_backend = SyncVaultBackend::LocalVault {
        path: local_vault_dir.path().to_string_lossy().into_owned(),
    };
    vault_a
        .sync_session(&local_backend, &cancel)
        .await
        .expect("vault A push");
    assert_eq!(vault_a.current_revision().await, 1);

    // Ensure snapshot on disk is encrypted (no raw plaintext leaked) and no .tmp_* remains
    let disk_snap = std::fs::read_to_string(local_vault_dir.path().join("vault_snapshot.json"))
        .expect("read snapshot");
    assert!(!disk_snap.contains("sftp://host"));
    for entry in std::fs::read_dir(local_vault_dir.path()).expect("read dir") {
        let name = entry.expect("e").file_name().to_string_lossy().into_owned();
        assert!(!name.contains(".tmp_"), "leftover temp file {name}");
    }

    // Vault B pulls from UserFolder pointing to same directory
    let vault_b = AesGcmVaultSync::from_passphrase(
        b"vault-passphrase-123",
        key.clone(),
        KdfAlgorithm::Pbkdf2Sha256 {
            rounds: MIN_KDF_ROUNDS,
        },
    )
    .expect("vault B");
    let user_folder_backend = SyncVaultBackend::UserFolder {
        path: local_vault_dir.path().to_string_lossy().into_owned(),
    };
    vault_b
        .sync_session(&user_folder_backend, &cancel)
        .await
        .expect("vault B pull");
    assert_eq!(vault_b.current_revision().await, 1);
    assert_eq!(
        vault_b.local_payload().await,
        b"{\"favorites\":[\"sftp://host\"]}"
    );

    // Malformed snapshot JSON fails closed
    let bad_vault_dir = TempDirCleanup::new("rusmit_bad_vault");
    std::fs::write(
        bad_vault_dir.path().join("vault_snapshot.json"),
        b"{not json",
    )
    .expect("w");
    let bad_err = vault_b
        .sync_session(
            &SyncVaultBackend::LocalVault {
                path: bad_vault_dir.path().to_string_lossy().into_owned(),
            },
            &cancel,
        )
        .await
        .expect_err("malformed snapshot fails");
    assert_eq!(bad_err.kind, ErrorKind::MalformedResponse);

    // 4. GitRepository backend against local bare git repo (`git init --bare`)
    let bare_repo = TempDirCleanup::new("rusmit_bare_git_vault");
    let init_status = Command::new("git")
        .args(["init", "--bare"])
        .arg(bare_repo.path())
        .status()
        .expect("spawn git init --bare");
    assert!(init_status.success());

    let git_backend = SyncVaultBackend::GitRepository {
        remote_url: bare_repo.path().to_string_lossy().into_owned(),
    };
    vault_a
        .set_local_payload(b"{\"git_vault\":true}".to_vec())
        .await;
    vault_a
        .sync_session(&git_backend, &cancel)
        .await
        .expect("git vault push");

    let vault_git_reader = AesGcmVaultSync::from_passphrase(
        b"vault-passphrase-123",
        key.clone(),
        KdfAlgorithm::default(),
    )
    .expect("reader");
    vault_git_reader
        .sync_session(&git_backend, &cancel)
        .await
        .expect("git vault pull");
    assert_eq!(
        vault_git_reader.local_payload().await,
        b"{\"git_vault\":true}"
    );

    // Cancellation on git sync
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let git_cancel_err = vault_git_reader
        .sync_session(&git_backend, &cancelled)
        .await
        .expect_err("cancelled git sync");
    assert_eq!(git_cancel_err.kind, ErrorKind::Cancelled);

    // 5. S3Bucket backend against live Docker MinIO :9000
    let (minio_endpoint, minio_user, minio_pass, minio_creds) = docker_minio_creds();
    let vault_bucket = format!("vault-sync-{}", Uuid::new_v4());
    let s3_opts = S3VaultOptions {
        access_key: minio_user,
        secret_key: minio_pass,
        region: "us-east-1".to_string(),
        object_prefix: "cfg".to_string(),
        trust_policy: Some(TlsTrustPolicy::InsecureTestbedOnly),
        create_bucket_if_missing: true,
    };

    let vault_s3_writer = AesGcmVaultSync::from_passphrase(
        b"vault-passphrase-123",
        key.clone(),
        KdfAlgorithm::Argon2id {
            m_cost_kib: MIN_ARGON2_M_COST_KIB,
            t_cost: MIN_ARGON2_T_COST,
            p_cost: MIN_ARGON2_P_COST,
        },
    )
    .expect("s3 writer")
    .with_s3_options(s3_opts.clone());
    vault_s3_writer
        .set_local_payload(b"{\"minio_vault\":42}".to_vec())
        .await;

    let s3_backend = SyncVaultBackend::S3Bucket {
        endpoint: minio_endpoint,
        bucket: vault_bucket.clone(),
    };
    let s3_res = async {
        vault_s3_writer.sync_session(&s3_backend, &cancel).await?;

        let vault_s3_reader = AesGcmVaultSync::from_passphrase(
            b"vault-passphrase-123",
            key.clone(),
            KdfAlgorithm::Argon2id {
                m_cost_kib: MIN_ARGON2_M_COST_KIB,
                t_cost: MIN_ARGON2_T_COST,
                p_cost: MIN_ARGON2_P_COST,
            },
        )?
        .with_s3_options(s3_opts);
        vault_s3_reader.sync_session(&s3_backend, &cancel).await?;
        assert_eq!(
            vault_s3_reader.local_payload().await,
            b"{\"minio_vault\":42}"
        );

        // Wrong key fails closed on decrypt
        let wrong_vault = AesGcmVaultSync::from_passphrase(
            b"wrong-passphrase",
            key,
            KdfAlgorithm::Argon2id {
                m_cost_kib: MIN_ARGON2_M_COST_KIB,
                t_cost: MIN_ARGON2_T_COST,
                p_cost: MIN_ARGON2_P_COST,
            },
        )?
        .with_s3_options(S3VaultOptions {
            access_key: minio_creds.username.clone(),
            secret_key: minio_creds.password_or_token.clone().unwrap_or_default(),
            region: "us-east-1".to_string(),
            object_prefix: "cfg".to_string(),
            trust_policy: Some(TlsTrustPolicy::InsecureTestbedOnly),
            create_bucket_if_missing: false,
        });
        let wrong_err = wrong_vault
            .sync_session(&s3_backend, &cancel)
            .await
            .expect_err("wrong passphrase fails closed");
        assert_eq!(wrong_err.kind, ErrorKind::AuthenticationFailed);
        Ok::<(), rusmit_core::RusmitError>(())
    }
    .await;

    // Teardown MinIO vault bucket & objects
    let mut s3_cleanup = S3Connection::new().with_options(ConnectionOptions {
        insecure_testbed: true,
        ..ConnectionOptions::default()
    });
    if s3_cleanup.connect(&minio_creds, &cancel).await.is_ok() {
        let _ = cleanup_s3_bucket(&s3_cleanup, &vault_bucket, &cancel).await;
        let _ = s3_cleanup.disconnect().await;
    }

    s3_res.expect("MinIO S3 vault backend integration passed");
}

#[tokio::test]
async fn vault_master_key_map_and_snapshot_verify() {
    let key = SyncVaultKey::new("k-raw", MIN_KDF_ROUNDS, "00112233445566778899aabbccddeeff")
        .expect("key");
    let master = [0x42u8; 32];
    let sync = AesGcmVaultSync::with_master_key(master, key.clone()).expect("init");
    let wrapped = sync.wrap_key(&key, &[0x99u8; 32]).expect("wrap");
    assert_eq!(
        sync.unwrap_key(&key, &wrapped).expect("unwrap"),
        [0x99u8; 32]
    );

    let snap = SyncSnapshot {
        captured_at: Utc::now(),
        entries: BTreeMap::new(),
    };
    assert!(snap.entries.is_empty());
}

#[tokio::test]
async fn sync_endpoints_bidirectional_handles_left_right_and_keep_both() {
    let cancel = CancellationToken::new();
    let left_dir = TempDirCleanup::new("rusmit_ep_bi_left");
    let right_dir = TempDirCleanup::new("rusmit_ep_bi_right");

    std::fs::write(left_dir.path().join("from_left.txt"), b"left-only").expect("w");
    std::fs::write(right_dir.path().join("from_right.txt"), b"right-only").expect("w");
    std::fs::write(left_dir.path().join("conflict.txt"), b"left-ver").expect("w");
    std::fs::write(right_dir.path().join("conflict.txt"), b"right-version").expect("w");

    let left_ep = SyncEndpoint::local(left_dir.path());
    let right_ep = SyncEndpoint::local(right_dir.path());
    let engine = FolderSyncEngine::new().with_conflict_mode(ConflictMode::KeepBoth);

    // Dry-run first: 0 mutations
    let dry_opts = SyncOptions {
        direction: SyncDirection::Bidirectional,
        criterion: ComparisonCriterion::Size,
        dry_run: true,
        ..SyncOptions::default()
    };
    let (dry_plan, dry_report) = engine
        .sync_endpoints(&left_ep, &right_ep, &dry_opts, &cancel)
        .await
        .expect("bi dry run");
    assert_eq!(dry_report.transferred_count, 4);
    assert_eq!(dry_plan.to_transfer_jobs().len(), 4);
    assert!(!right_dir.path().join("from_left.txt").exists());
    assert!(!left_dir.path().join("from_right.txt").exists());

    // Live execution via sync_endpoints
    let live_opts = SyncOptions {
        dry_run: false,
        ..dry_opts
    };
    let (_, report) = engine
        .sync_endpoints(&left_ep, &right_ep, &live_opts, &cancel)
        .await
        .expect("bi sync_endpoints succeeds");
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(report.transferred_count, 4);

    assert_eq!(
        std::fs::read(right_dir.path().join("from_left.txt")).expect("L->R"),
        b"left-only"
    );
    assert_eq!(
        std::fs::read(left_dir.path().join("from_right.txt")).expect("R->L"),
        b"right-only"
    );
    assert_eq!(
        std::fs::read(left_dir.path().join("conflict 2.txt")).expect("KeepBoth L"),
        b"right-version"
    );
    assert_eq!(
        std::fs::read(right_dir.path().join("conflict 2.txt")).expect("KeepBoth R"),
        b"left-ver"
    );
}

#[tokio::test]
async fn sync_endpoints_handles_relative_local_paths() {
    let cancel = CancellationToken::new();
    let rel_base = PathBuf::from(format!("./target/tmp_rel_sync_{}", Uuid::new_v4()));
    let rel_src = rel_base.join("src");
    let rel_dst = rel_base.join("dst");
    std::fs::create_dir_all(&rel_src).expect("mkdir rel src");
    std::fs::write(rel_src.join("rel.txt"), b"relative-path-ok").expect("write rel");

    struct RelCleanup(PathBuf);
    impl Drop for RelCleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _guard = RelCleanup(rel_base);

    let src_ep = SyncEndpoint::local(&rel_src);
    let dst_ep = SyncEndpoint::local(&rel_dst);
    let engine = FolderSyncEngine::new();
    let opts = SyncOptions::default();

    let (_, report) = engine
        .sync_endpoints(&src_ep, &dst_ep, &opts, &cancel)
        .await
        .expect("relative local sync succeeds");
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(report.transferred_count, 1);
    assert_eq!(
        std::fs::read(rel_dst.join("rel.txt")).expect("read dst"),
        b"relative-path-ok"
    );
}
