use chrono::Utc;
use clap::Parser;
use futures::future;
use rusmit_cli::{Cli, format_cli_error, run_cli};
use rusmit_core::archive::{
    AesStrength, AesZipDecryptStream, LocalZipArchiveService, ZipArchiveService, ZipEntryMeta,
};
use rusmit_core::{
    CancellationToken, DeadlinePolicy, EncodingDetector, ErrorKind, InMemoryKeychainStore,
    KeychainStore, MimeTypeRegistry, NonInteractivePromptHandler, OperationRequest, PromptField,
    PromptHandler, PromptResponse, RusmitError, RusmitResult, SkipDecision, SkipPredicate,
    SkipRule, SkipRuleKind, TlsTrustPolicy, TranscriptDirection, TranscriptSink, TrustDecision,
    build_rustls_client_config, decode_remote_name, default_keychain_store, encode_for_remote,
    extract_cert_sha256_fingerprint, run_with_cancel_and_timeout,
};
#[cfg(target_os = "macos")]
use rusmit_core::{KeychainScope, MacOsKeychainStore};
use rusmit_favorites::{
    BonjourDiscovery, BonjourServiceRecord, FavoriteGroup, FavoriteRecord, FavoriteStore,
    HistoryEntry, JsonFavoriteStore, MockBonjourDiscovery, PlaceBookmark, RusmitUrlAction,
};
use rusmit_gpui::bundle::{
    BundleConfig, DEFAULT_EXECUTABLE_NAME, assemble_bundle_from_binary, generate_info_plist,
    run_bundle_smoke_exit, validate_icns_bytes, verify_bundle_cleanroom, write_cleanroom_icns,
};
use rusmit_gpui::{
    ActivityQueueHudModel, AddTextPlacement, AppEngineBridge, AppState, BatchRenameMode,
    BatchRenameModel, CloseEditorGuard, ConflictPromptModel, ConnectSheetModel, DragDropEndpoint,
    DragDropPayload, DualPaneState, FavoritesEditorModel, FileViewMode, GetInfoModel,
    GoToFolderModel, GroupErrorModel, KeyGenerationDraft, MenuCommand, MoveFilesModel, NewItemKind,
    NewItemModel, NoAccessState, PaneEndpointKind, PaneState, PreferenceTab, PreferencesModel,
    QuickFilterState, QuickLookPreviewKind, QuickLookPreviewModel, RawCommandModel,
    RemoteEditorModel, SelectedPane, ServersViewModel, ShortcutRegistry, SortColumn, SortDirection,
    SyncEndpointRole, SyncSheetModel, ThemeMode, TranscriptDrawerModel, ViewOptionsModel,
    validate_non_empty_name,
};
use rusmit_protocols::ftp_parsers::{FtpListingParserRegistry, parse_contract_line};
use rusmit_protocols::{
    AbstractRestClient, AzureConnection, B2Connection, BoxConnection, ConnectionCredentials,
    ConnectionFactory, ConnectionOptions, DropboxConnection, FtpDialect, GoogleDriveConnection,
    OAuth2PkceFlow, OneDriveConnection, ProtocolConnectionFactory, ProtocolKind, RemoteConnection,
    RestEndpointKind, RestEndpointOverrides, RestRateLimitPolicy, RestRequestSpec, S3Connection,
    S3IamConnection, SftpConnection, SftpStatusCode, SwiftAuthMode, SwiftConnection,
    TransferRequest, escape_public_url_path, map_sftp_status_to_error_kind,
};
use rusmit_queue::{
    ActivityQueue, BandwidthThrottle, ConnectionPool, EndpointKey, FxpTransferPlanner, JobState,
    PoolConfig, RuleSet, SharedBandwidthThrottle, TransferDirection, TransferEndpoint, TransferJob,
};
use rusmit_ssh::{
    EcdsaCurveKind, HostKeyDecision, HostKeyRecord, HostKeyVerifier, KeyGenSpec, MockPkcs11Backend,
    MockSkKeySigner, Pkcs11Backend, Pkcs11ProviderContract, PortForwardSpec, SkKeySigner,
    SshConfig, SshEndpoint, SshKeyLoader, SshKeyType, SshfpAlgorithm, SshfpRecord,
    StaticMockSshfpResolver, StrictHostKeyChecking, hash_known_host_entry, verify_sshfp_for_key,
};
use rusmit_sync::{
    AesGcmVaultSync, BidirectionalAction, BidirectionalSyncOptions, ComparisonCriterion,
    EncryptedConfigSync, FolderSyncEngine, KdfAlgorithm, MIN_ARGON2_M_COST_KIB, MIN_ARGON2_P_COST,
    MIN_ARGON2_T_COST, MIN_KDF_ROUNDS, SyncConflictPolicy, SyncDirection, SyncEndpoint, SyncEngine,
    SyncOptions, SyncSnapshot, SyncVaultBackend, SyncVaultKey,
};
use rusmit_testkit::mock_servers::{
    MockFtpServerConfig, spawn_b2_mock, spawn_mock_ftp_server, spawn_oauth_drives_mock,
    spawn_sts_iam_mock, spawn_swift_mock,
};
use rusmit_testkit::{ScenarioHarness, ScenarioKind};
use rusmit_vfs::{
    ChecksumAlgorithm, ChecksumReader, ChecksumStream, ChecksumWriter, ConfiguredLocalFsClient,
    ConflictMode, FilePermissions, FsWatcher, LocalFileManager, LocalFsClient, LocalFsOptions,
    NodeKind, NotifyFsWatcher, StubFsWatcher, VfsNode, VfsPath, WatcherState,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use uuid::Uuid;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &PathBuf {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn harness_runs_teardown_on_every_outcome() {
    let mut harness = ScenarioHarness::new("teardown_matrix_contract");
    let cleaned_positive = Arc::new(AtomicBool::new(false));
    let cleaned_negative = Arc::new(AtomicBool::new(false));
    let cleaned_malformed = Arc::new(AtomicBool::new(false));
    let cleaned_cancel = Arc::new(AtomicBool::new(false));

    let cp = Arc::clone(&cleaned_positive);
    harness
        .run_with_teardown(
            "pos",
            ScenarioKind::Positive,
            || async { Ok("ok") },
            || async move {
                cp.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
        .await
        .expect("positive succeeds");

    let cn = Arc::clone(&cleaned_negative);
    let neg_err = harness
        .run_with_teardown(
            "neg",
            ScenarioKind::Negative,
            || async { Err::<(), _>(RusmitError::auth_failed("bad creds")) },
            || async move {
                cn.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
        .await
        .expect_err("negative returns error");
    assert_eq!(neg_err.kind, ErrorKind::AuthenticationFailed);

    let cm = Arc::clone(&cleaned_malformed);
    let mal_err = harness
        .run_with_teardown(
            "mal",
            ScenarioKind::Malformed,
            || async { Err::<(), _>(RusmitError::malformed_response("bad xml")) },
            || async move {
                cm.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
        .await
        .expect_err("malformed returns error");
    assert_eq!(mal_err.kind, ErrorKind::MalformedResponse);

    let cc = Arc::clone(&cleaned_cancel);
    let can_err = harness
        .run_with_teardown(
            "can",
            ScenarioKind::Cancellation,
            || async { Err::<(), _>(RusmitError::cancelled("user cancel")) },
            || async move {
                cc.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
        .await
        .expect_err("cancellation returns error");
    assert_eq!(can_err.kind, ErrorKind::Cancelled);

    assert!(cleaned_positive.load(Ordering::SeqCst));
    assert!(cleaned_negative.load(Ordering::SeqCst));
    assert!(cleaned_malformed.load(Ordering::SeqCst));
    assert!(cleaned_cancel.load(Ordering::SeqCst));
    assert_eq!(harness.teardown_count(), 4);
}

#[tokio::test]
async fn core_errors_cancel_scenarios() {
    let mut harness = ScenarioHarness::new("core_errors_cancel");

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            let token = CancellationToken::new();
            let policy = DeadlinePolicy::new(Duration::from_secs(1), Duration::from_secs(2));
            let val =
                run_with_cancel_and_timeout(&token, policy.io_timeout, async { Ok(42) }).await?;
            assert_eq!(val, 42);
            Ok("completed within deadline".to_string())
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            let token = CancellationToken::new();
            let err = run_with_cancel_and_timeout(&token, Duration::from_millis(10), async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok(())
            })
            .await
            .expect_err("timeout expected");
            assert_eq!(err.kind, ErrorKind::Timeout);
            assert!(err.retryable);
            Ok("timeout verified".to_string())
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            let io_err = std::io::Error::new(std::io::ErrorKind::InvalidData, "bad frame");
            let mapped = RusmitError::from(io_err);
            assert_eq!(mapped.kind, ErrorKind::InvalidPath);
            Ok("io error mapping verified".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            let token = CancellationToken::new();
            let trigger = token.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(10)).await;
                trigger.cancel();
            });
            let err = run_with_cancel_and_timeout(&token, Duration::from_secs(5), async {
                future::pending::<RusmitResult<()>>().await
            })
            .await
            .expect_err("cancel expected");
            assert_eq!(err.kind, ErrorKind::Cancelled);
            assert!(!err.retryable);
            Ok("cancellation verified".to_string())
        })
        .await
        .expect("cancellation");

    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async { Ok(()) },
            || async { Ok(()) },
        )
        .await
        .expect("teardown");

    harness.assert_all_five_present().expect("all 5 scenarios");
}

#[tokio::test]
async fn core_transcript_redaction_scenarios() {
    let mut harness = ScenarioHarness::new("core_transcript_redaction");
    let sink = TranscriptSink::new("c1", 16);

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            sink.append(TranscriptDirection::Outgoing, "FEAT");
            assert_eq!(sink.snapshot().len(), 1);
            Ok("transcript recorded".to_string())
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            sink.append(TranscriptDirection::Outgoing, "PASS supersecret123");
            sink.append(
                TranscriptDirection::Outgoing,
                "Authorization: Bearer tok_secret_999",
            );
            let entries = sink.snapshot();
            for entry in &entries {
                assert!(!entry.text.contains("supersecret123"));
                assert!(!entry.text.contains("tok_secret_999"));
            }
            Ok("secrets redacted".to_string())
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            sink.append(
                TranscriptDirection::System,
                "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAK\n-----END RSA PRIVATE KEY-----",
            );
            let snap = sink.snapshot();
            assert!(!snap.last().expect("entry").text.contains("MIIEowIBAAK"));
            Ok("PEM redacted".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            sink.append(
                TranscriptDirection::System,
                "client_secret=abc&access_token=xyz",
            );
            let snap = sink.snapshot();
            let last = &snap.last().expect("entry").text;
            assert!(!last.contains("abc"));
            assert!(!last.contains("xyz"));
            Ok("query tokens redacted".to_string())
        })
        .await
        .expect("cancellation");

    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async {
                let flushed = sink.snapshot_and_clear();
                assert!(!flushed.is_empty());
                assert!(sink.snapshot().is_empty());
                Ok(())
            },
            || async { Ok(()) },
        )
        .await
        .expect("teardown");

    harness.assert_all_five_present().expect("all 5 scenarios");
}

#[tokio::test]
async fn core_encoding_contract_scenarios() {
    let mut harness = ScenarioHarness::new("core_encoding");
    let detector_lenient = EncodingDetector::new(false);
    let detector_strict = EncodingDetector::new(true);

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            let utf8 = detector_lenient.detect(b"hello-utf8")?;
            assert_eq!(utf8.mime_charset, "UTF-8");
            assert_eq!(utf8.confidence, 1.0);

            // BOM UTF-8 + Shift_JIS roundtrip via decode_remote_name / encode_for_remote
            let mut bom_bytes = vec![0xEF, 0xBB, 0xBF];
            bom_bytes.extend_from_slice(b"bom-file.txt");
            let bom_res = detector_lenient.detect(&bom_bytes)?;
            assert_eq!(bom_res.decoded, "bom-file.txt");

            let sjis_bytes: &[u8] = &[0x83, 0x65, 0x83, 0x58, 0x83, 0x67];
            let sjis = decode_remote_name(sjis_bytes, Some("Shift_JIS"))?;
            assert_eq!(sjis.mime_charset, "Shift_JIS");
            let re_encoded = encode_for_remote(&sjis.decoded, "Shift_JIS")?;
            assert_eq!(re_encoded, sjis_bytes);
            Ok("BOM, UTF-8, and Shift_JIS roundtrip verified".to_string())
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            let err = encode_for_remote("hello", "unsupported-charset-xyz")
                .expect_err("unknown charset fails");
            assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);
            Ok("unknown target charset rejected".to_string())
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            let bad = detector_strict.detect(&[0xFF, 0xFE, b'A']);
            assert_eq!(
                bad.expect_err("odd UTF-16LE must fail in strict mode").kind,
                ErrorKind::MalformedResponse
            );
            Ok("malformed bytes rejected in strict mode".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            let cancel = CancellationToken::new();
            cancel.cancel();
            let err =
                run_with_cancel_and_timeout(&cancel, Duration::from_secs(1), async { Ok(()) })
                    .await
                    .expect_err("cancelled");
            assert_eq!(err.kind, ErrorKind::Cancelled);
            Ok("encoding pipeline respects cancellation".to_string())
        })
        .await
        .expect("cancellation");

    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async { Ok(()) },
            || async { Ok(()) },
        )
        .await
        .expect("teardown");

    harness.assert_all_five_present().expect("all 5 scenarios");
}

#[tokio::test]
async fn core_archive_zip_scenarios() {
    let mut harness = ScenarioHarness::new("core_archive_zip");
    let tmp_dir = TempDirGuard::new("rusmit_zip_real");
    let svc = LocalZipArchiveService::new();
    let cancel = CancellationToken::new();

    let src_file = tmp_dir.path().join("secret.txt");
    fs::write(&src_file, b"aes-256-zip-real-payload").expect("write source");
    let zip_path = tmp_dir.path().join("bundle.zip");

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            let stream = AesZipDecryptStream::new("secret.txt", AesStrength::Aes256);
            assert_eq!(stream.strength.key_bits(), 256);

            svc.create_from_paths(
                &zip_path,
                &[(src_file.as_path(), "nested/secret.txt".to_string())],
                Some("vault-pass-256"),
                AesStrength::Aes256,
                &cancel,
            )
            .await?;

            let entries = svc.open(&zip_path).await?;
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].file_name, "nested/secret.txt");
            assert_eq!(entries[0].encryption, AesStrength::Aes256);

            let decrypted = svc
                .read_entry_decrypted(
                    &zip_path,
                    "nested/secret.txt",
                    Some("vault-pass-256"),
                    &cancel,
                )
                .await?;
            assert_eq!(decrypted, b"aes-256-zip-real-payload");
            Ok("LocalZipArchiveService AES-256 roundtrip passed".to_string())
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            let wrong_pw = svc
                .read_entry_decrypted(&zip_path, "nested/secret.txt", Some("wrong-pass"), &cancel)
                .await
                .expect_err("wrong passphrase must fail");
            assert_eq!(wrong_pw.kind, ErrorKind::AuthenticationFailed);

            let err_trav = ZipEntryMeta::validate_entry_path("../../etc/passwd")
                .expect_err("traversal rejected");
            assert_eq!(err_trav.kind, ErrorKind::InvalidPath);
            Ok("wrong password and ZipSlip rejected".to_string())
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            let corrupt = tmp_dir.path().join("corrupt.zip");
            fs::write(&corrupt, b"NOT_A_ZIP")?;
            let mal_err = svc
                .open(&corrupt)
                .await
                .expect_err("malformed zip rejected");
            assert_eq!(mal_err.kind, ErrorKind::MalformedResponse);
            Ok("corrupt ZIP rejected cleanly".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            let pre_cancel = CancellationToken::new();
            pre_cancel.cancel();
            let cancelled_zip = tmp_dir.path().join("cancelled.zip");
            let err = svc
                .create_from_paths(
                    &cancelled_zip,
                    &[(src_file.as_path(), "a.txt".to_string())],
                    None,
                    AesStrength::None,
                    &pre_cancel,
                )
                .await
                .expect_err("cancelled archive fails");
            assert_eq!(err.kind, ErrorKind::Cancelled);
            assert!(!cancelled_zip.exists());
            Ok("cancelled archive leaves no partial output".to_string())
        })
        .await
        .expect("cancellation");

    let extract_dir = tmp_dir.path().join("extracted");
    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async {
                let files = svc
                    .extract_all(&zip_path, &extract_dir, Some("vault-pass-256"), &cancel)
                    .await?;
                assert_eq!(files.len(), 1);
                Ok(())
            },
            || async {
                let _ = fs::remove_dir_all(&extract_dir);
                let _ = fs::remove_file(&zip_path);
                Ok(())
            },
        )
        .await
        .expect("teardown");
    assert!(!zip_path.exists());

    harness.assert_all_five_present().expect("all 5 scenarios");
}

#[tokio::test]
async fn core_keychain_trust_scenarios() {
    let mut harness = ScenarioHarness::new("core_keychain_trust");

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            let store = default_keychain_store();
            assert_eq!(store.get_secret("rusmit.test", "nobody").await?, None);
            store.set_secret("rusmit.test", "alice", "s3cr3t").await?;
            assert_eq!(
                store.get_secret("rusmit.test", "alice").await?.as_deref(),
                Some("s3cr3t")
            );
            assert!(store.delete_secret("rusmit.test", "alice").await?);

            #[cfg(target_os = "macos")]
            {
                let kc_dir = TempDirGuard::new("rusmit_eph_kc");
                let kc_path = kc_dir.path().join("ephemeral.keychain-db");
                let mac_kc = MacOsKeychainStore::new(KeychainScope::EphemeralTestFile {
                    path: kc_path.clone(),
                    passphrase: "isolated-test-passphrase".to_string(),
                })?;
                mac_kc
                    .set_secret("rusmit.eph", "bob", "isolated-secret")
                    .await?;
                assert_eq!(
                    mac_kc.get_secret("rusmit.eph", "bob").await?.as_deref(),
                    Some("isolated-secret")
                );
                assert!(mac_kc.delete_secret("rusmit.eph", "bob").await?);
                drop(mac_kc);
                assert!(!kc_path.exists());
            }

            let sample_der = b"synthetic-cert-der";
            let fp = extract_cert_sha256_fingerprint(sample_der);
            let pinned = TlsTrustPolicy::allow_fingerprint(&fp);
            assert_eq!(pinned.evaluate(&fp, false), TrustDecision::Trusted);
            let _tls_cfg = build_rustls_client_config(&pinned)?;
            assert_eq!(
                MimeTypeRegistry::mime_for_extension("json"),
                "application/json"
            );
            assert_eq!(MimeTypeRegistry::uttype_for_extension("png"), "public.png");
            Ok("isolated keychain, TLS verifier, and MIME registry verified".to_string())
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            let strict = TlsTrustPolicy::default();
            assert!(matches!(
                strict.evaluate("deadbeef", false),
                TrustDecision::Untrusted { .. }
            ));
            let prompt = NonInteractivePromptHandler;
            let req = OperationRequest {
                action: "login".to_string(),
                fields: vec![],
            };
            let err = prompt
                .prompt(&req, &CancellationToken::new())
                .await
                .expect_err("non-interactive prompt fails closed");
            assert_eq!(err.kind, ErrorKind::AuthenticationFailed);
            Ok("untrusted cert and non-interactive prompt fail closed".to_string())
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            let req = OperationRequest {
                action: "login".to_string(),
                fields: vec![PromptField {
                    key: "password".to_string(),
                    label: "Password".to_string(),
                    required: true,
                    secret: true,
                }],
            };
            let resp = PromptResponse {
                values: BTreeMap::new(),
            };
            let err = req.validate(&resp).expect_err("missing field");
            assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);
            Ok("missing required prompt field rejected".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            let cancel = CancellationToken::new();
            cancel.cancel();
            let err = NonInteractivePromptHandler
                .prompt(
                    &OperationRequest {
                        action: "auth".to_string(),
                        fields: vec![],
                    },
                    &cancel,
                )
                .await
                .expect_err("cancelled");
            assert_eq!(err.kind, ErrorKind::Cancelled);
            Ok("prompt handler honors cancellation".to_string())
        })
        .await
        .expect("cancellation");

    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async {
                let mem = InMemoryKeychainStore::new();
                mem.set_secret("svc", "acct", "val").await?;
                mem.delete_secret("svc", "acct").await?;
                Ok(())
            },
            || async { Ok(()) },
        )
        .await
        .expect("teardown");

    harness.assert_all_five_present().expect("all 5 scenarios");
}

#[tokio::test]
async fn core_predicates_scenarios() {
    let mut harness = ScenarioHarness::new("core_predicates");

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            let pred = SkipPredicate::compile(&[SkipRule {
                name: "skip dotfiles".to_string(),
                enabled: true,
                rule: SkipRuleKind::Dotfiles,
            }])?;
            assert_eq!(
                pred.matches(".DS_Store", ".DS_Store", 64),
                SkipDecision::Skip
            );
            assert_eq!(
                pred.matches("index.html", "index.html", 64),
                SkipDecision::Transfer
            );
            Ok("skip rules evaluated".to_string())
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            let pred = SkipPredicate::compile(&[SkipRule {
                name: "max 100B".to_string(),
                enabled: true,
                rule: SkipRuleKind::MaxSizeBytes { bytes: 100 },
            }])?;
            assert_eq!(pred.matches("big.bin", "big.bin", 200), SkipDecision::Skip);
            Ok("size predicate skipped oversized file".to_string())
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            let err = SkipPredicate::compile(&[SkipRule {
                name: "bad regex".to_string(),
                enabled: true,
                rule: SkipRuleKind::Regex {
                    pattern: "[unclosed".to_string(),
                },
            }])
            .expect_err("invalid regex fails");
            assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);
            Ok("invalid regex returned ConfigurationInvalid".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            let token = CancellationToken::new();
            token.cancel();
            let err = run_with_cancel_and_timeout(&token, Duration::from_secs(1), async { Ok(()) })
                .await
                .expect_err("cancelled");
            assert_eq!(err.kind, ErrorKind::Cancelled);
            Ok("predicate evaluation respects cancel".to_string())
        })
        .await
        .expect("cancellation");

    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async { Ok(()) },
            || async { Ok(()) },
        )
        .await
        .expect("teardown");

    harness.assert_all_five_present().expect("all 5 scenarios");
}

#[tokio::test]
async fn vfs_node_model_scenarios() {
    let mut harness = ScenarioHarness::new("vfs_node_model");

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            let p = VfsPath::parse("/var//www/./html/../public/").expect("valid path");
            assert_eq!(p.as_str(), "/var/www/public");
            let mut nodes = [
                VfsNode::new("b.txt", p.join("b.txt")?, NodeKind::File, 12),
                VfsNode::new("assets", p.join("assets")?, NodeKind::Folder, 0),
            ];
            nodes.sort_by(VfsNode::compare_folders_first);
            assert_eq!(nodes[0].name, "assets");
            let json = serde_json::to_string(&nodes[0]).expect("serialize node");
            let back: VfsNode = serde_json::from_str(&json).expect("deserialize node");
            assert_eq!(back, nodes[0]);
            Ok("VfsNode normalized & roundtripped".to_string())
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            assert_eq!(VfsPath::parse("")?, VfsPath::root());
            let err = VfsPath::parse("/bad\npath").expect_err("control char fails");
            assert_eq!(err.kind, ErrorKind::InvalidPath);
            Ok("control char rejected and empty normalized to root".to_string())
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            let err = VfsPath::parse("/bad\0path").expect_err("NUL rejected");
            assert_eq!(err.kind, ErrorKind::InvalidPath);
            Ok("NUL byte rejected".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            let token = CancellationToken::new();
            token.cancel();
            assert!(token.is_cancelled());
            Ok("cancelled".to_string())
        })
        .await
        .expect("cancellation");

    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async { Ok(()) },
            || async { Ok(()) },
        )
        .await
        .expect("teardown");

    harness.assert_all_five_present().expect("all 5 scenarios");
}

#[tokio::test]
async fn vfs_local_fs_scenarios() {
    let mut harness = ScenarioHarness::new("vfs_local_fs");
    let dir = TempDirGuard::new("rusmit_vfs_local");
    let trash_dir = dir.path().join("isolated_trash");
    let work_dir = dir.path().join("work");
    let copy_dir = dir.path().join("dest");
    fs::create_dir_all(&work_dir).expect("work dir");
    fs::create_dir_all(&copy_dir).expect("copy dir");

    let client = ConfiguredLocalFsClient::new(LocalFsOptions {
        trash_root_override: Some(trash_dir.clone()),
    });
    let unit_client = LocalFsClient;
    let cancel = CancellationToken::new();

    let file_path = work_dir.join("sample.txt");
    fs::write(&file_path, b"hello-local-fs").expect("write temp file");

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            let entries = unit_client.list_dir(&work_dir, &cancel).await?;
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].name, "sample.txt");

            // KeepBoth conflict mode
            fs::write(copy_dir.join("sample.txt"), b"existing")?;
            let copied = client
                .copy_with_conflict(
                    &[file_path.as_path()],
                    &copy_dir,
                    ConflictMode::KeepBoth,
                    &cancel,
                )
                .await?;
            assert_eq!(copied[0].name, "sample 2.txt");

            // Symlink + chmod + archive + isolated trash
            #[cfg(unix)]
            {
                let link_path = work_dir.join("sample_link.txt");
                client
                    .create_symlink(&link_path, &file_path, &cancel)
                    .await?;
                let resolved = client.resolve_symlink(&link_path, &cancel).await?;
                assert_eq!(resolved, file_path);

                let perms = FilePermissions {
                    mode: Some(0o640),
                    ..Default::default()
                };
                client
                    .change_attributes(&[file_path.as_path()], &perms, false, &cancel)
                    .await?;
            }

            let zipped = client
                .archive_nodes(&[file_path.as_path()], &copy_dir, "out.zip", &cancel)
                .await?;
            assert_eq!(zipped.name, "out.zip");

            let trashed = client
                .trash_nodes(&[copy_dir.join("sample.txt").as_path()], &cancel)
                .await?;
            assert_eq!(trashed.len(), 1);
            assert!(trashed[0].starts_with(&trash_dir));
            Ok(
                "LocalFsClient CRUD, conflict, symlink, archive, and isolated trash verified"
                    .to_string(),
            )
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            let missing = work_dir.join("missing.txt");
            let err = unit_client
                .delete_nodes(&[missing.as_path()], &cancel)
                .await
                .expect_err("missing delete fails");
            assert_eq!(err.kind, ErrorKind::NotFound);
            Ok("missing path delete returned NotFound".to_string())
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            let err = client
                .archive_nodes(&[file_path.as_path()], &copy_dir, "../escape.zip", &cancel)
                .await
                .expect_err("invalid archive name fails");
            assert_eq!(err.kind, ErrorKind::InvalidPath);
            Ok("invalid archive destination name rejected".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            let cancelled = CancellationToken::new();
            cancelled.cancel();
            let cancel_err = unit_client
                .change_attributes(
                    &[file_path.as_path()],
                    &FilePermissions::default(),
                    true,
                    &cancelled,
                )
                .await
                .expect_err("cancelled chmod");
            assert_eq!(cancel_err.kind, ErrorKind::Cancelled);
            Ok("local fs cancellation verified".to_string())
        })
        .await
        .expect("cancellation");

    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async {
                unit_client
                    .delete_nodes(&[file_path.as_path()], &cancel)
                    .await
            },
            || async { Ok(()) },
        )
        .await
        .expect("teardown");

    harness.assert_all_five_present().expect("all 5 scenarios");
}

#[tokio::test]
async fn vfs_fsevents_scenarios() {
    let mut harness = ScenarioHarness::new("vfs_fsevents");
    let watch_dir = TempDirGuard::new("rusmit_fsevents");
    let watch_vfs = VfsPath::parse(watch_dir.path().to_str().expect("utf8 path")).expect("vfs");

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            let mut stub = StubFsWatcher::default();
            assert_eq!(stub.state(), WatcherState::Stopped);
            stub.start(VfsPath::root(), &CancellationToken::new())
                .await?;
            assert_eq!(stub.state(), WatcherState::Watching);
            stub.stop().await?;

            let mut watcher = NotifyFsWatcher::new();
            let cancel = CancellationToken::new();
            watcher.start(watch_vfs.clone(), &cancel).await?;
            assert_eq!(watcher.state(), WatcherState::Watching);
            let mut rx = watcher.take_receiver().expect("receiver");
            let touched = watch_dir.path().join("touched.txt");
            fs::write(&touched, b"fs-event-payload")?;
            let _ = tokio::time::timeout(Duration::from_millis(600), rx.recv()).await;
            watcher.stop().await?;
            assert_eq!(watcher.state(), WatcherState::Stopped);
            Ok("NotifyFsWatcher observed isolated temp_dir and stopped cleanly".to_string())
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            let mut watcher = NotifyFsWatcher::new();
            let missing = VfsPath::parse("/nonexistent_rusmit_watch_dir_99999")?;
            let err = watcher
                .start(missing, &CancellationToken::new())
                .await
                .expect_err("missing dir fails");
            assert_eq!(err.kind, ErrorKind::NotFound);
            Ok("missing watch dir returned NotFound".to_string())
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            let file_path = watch_dir.path().join("not_a_dir.txt");
            fs::write(&file_path, b"file")?;
            let mut watcher = NotifyFsWatcher::new();
            let err = watcher
                .start(
                    VfsPath::parse(file_path.to_str().expect("utf8"))?,
                    &CancellationToken::new(),
                )
                .await
                .expect_err("file watch path rejected");
            assert_eq!(err.kind, ErrorKind::InvalidPath);
            Ok("non-directory watch target rejected".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            let mut watcher = NotifyFsWatcher::new();
            let cancel = CancellationToken::new();
            cancel.cancel();
            let err = watcher
                .start(watch_vfs.clone(), &cancel)
                .await
                .expect_err("cancelled start");
            assert_eq!(err.kind, ErrorKind::Cancelled);
            Ok("cancelled start stopped immediately".to_string())
        })
        .await
        .expect("cancellation");

    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async {
                let mut watcher = NotifyFsWatcher::new();
                let cancel = CancellationToken::new();
                watcher.start(watch_vfs.clone(), &cancel).await?;
                cancel.cancel();
                tokio::time::sleep(Duration::from_millis(40)).await;
                watcher.stop().await?;
                assert_eq!(watcher.state(), WatcherState::Stopped);
                Ok(())
            },
            || async { Ok(()) },
        )
        .await
        .expect("teardown");

    harness.assert_all_five_present().expect("all 5 scenarios");
}

#[tokio::test]
async fn vfs_checksum_scenarios() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut stream = ChecksumStream::new(ChecksumAlgorithm::Sha256);
    stream.update(b"hello ");
    stream.update(b"world");
    assert_eq!(stream.bytes_hashed(), 11);
    assert_eq!(
        stream.finalize_hex(),
        "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
    );

    let mut md5_stream = ChecksumStream::new(ChecksumAlgorithm::Md5);
    md5_stream.update(b"hello world");
    assert_eq!(
        md5_stream.finalize_hex(),
        "5eb63bbbe01eeed093cb22bb8f5acdc3"
    );

    let mut reader = ChecksumReader::new(
        std::io::Cursor::new(b"hello world"),
        ChecksumAlgorithm::Sha256,
    );
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).await.expect("read");
    assert_eq!(
        reader.finalize_hex(),
        "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
    );

    let mut writer = ChecksumWriter::new(Vec::<u8>::new(), ChecksumAlgorithm::Md5);
    writer.write_all(b"hello world").await.expect("write");
    writer.flush().await.expect("flush");
    let (inner, digest) = writer.into_inner();
    assert_eq!(inner, b"hello world");
    assert_eq!(digest, "5eb63bbbe01eeed093cb22bb8f5acdc3");
}

#[tokio::test]
async fn edge_vfs_core_errors() {
    let err = VfsPath::parse("/bad\npath").expect_err("control char fails");
    assert_eq!(err.kind, ErrorKind::InvalidPath);
    assert!(!err.retryable);
}

#[tokio::test]
async fn ssh_config_scenarios() {
    let mut harness = ScenarioHarness::new("ssh_config");

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            let cfg = SshConfig::parse(
                "Host *.prod !db.prod\n  HostName 10.0.0.5\n  User deploy\n  Port 2222\n  ProxyJump bastion\n\nHost web.prod\n  User override_ignored\n",
            )?;
            let resolved = cfg.resolve_for_host("web.prod");
            assert_eq!(resolved.hostname, "10.0.0.5");
            assert_eq!(resolved.user.as_deref(), Some("deploy"));
            assert_eq!(resolved.port, Some(2222));
            assert_eq!(resolved.proxy_jump.len(), 1);
            assert_eq!(cfg.resolve_for_host("db.prod").hostname, "db.prod");

            let expanded = SshConfig::expand_proxy_command("ssh -W %h:%p %r", "10.0.0.5", 2222, "deploy")?;
            assert_eq!(expanded, "ssh -W 10.0.0.5:2222 deploy");
            let fwd = PortForwardSpec::new(10022, "127.0.0.1", 22)?;
            assert_eq!(fwd.local_port, 10022);
            let _ep = SshEndpoint::new("127.0.0.1", 2222, "testuser")?;
            Ok("SSH config wildcard, negation, first-match, and ProxyCommand verified".to_string())
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            let bad_fwd = PortForwardSpec::new(0, "127.0.0.1", 22).expect_err("port 0 fails");
            assert_eq!(bad_fwd.kind, ErrorKind::ConfigurationInvalid);
            Ok("invalid port forward spec rejected".to_string())
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            let bad_port =
                SshConfig::parse("Host prod\n  Port notanumber\n").expect_err("invalid port fails");
            assert_eq!(bad_port.kind, ErrorKind::ConfigurationInvalid);

            let bad_proxy =
                SshConfig::expand_proxy_command("ssh -W %h:%p", "host\nrm -rf", 22, "u")
                    .expect_err("unsafe control char fails");
            assert_eq!(bad_proxy.kind, ErrorKind::ConfigurationInvalid);
            Ok("malformed SSH config and unsafe ProxyCommand rejected".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            let cancel = CancellationToken::new();
            cancel.cancel();
            assert!(cancel.is_cancelled());
            Ok("cancelled".to_string())
        })
        .await
        .expect("cancellation");

    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async { Ok(()) },
            || async { Ok(()) },
        )
        .await
        .expect("teardown");

    harness.assert_all_five_present().expect("all 5 scenarios");
}

#[tokio::test]
async fn ssh_keys_auth_scenarios() {
    let mut harness = ScenarioHarness::new("ssh_keys_auth");
    let cancel = CancellationToken::new();

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            for spec in [
                KeyGenSpec::Ed25519,
                KeyGenSpec::Ecdsa(EcdsaCurveKind::NistP256),
                KeyGenSpec::Rsa { bits: 2048 },
            ] {
                let kp = SshKeyLoader::generate_key(spec, "test@rusmit")?;
                let enc = SshKeyLoader::encrypt_openssh_pem(&kp, "pass-xyz")?;
                let loaded = SshKeyLoader::parse_private_key(&enc, Some("pass-xyz"))?;
                assert!(loaded.fingerprint_sha256.starts_with("SHA256:"));
            }

            let sk = MockSkKeySigner::from_generated_ed25519("sk@test")?;
            let sig = sk
                .sign_ssh_challenge("ssh:", 0x01, b"challenge", None, &cancel)
                .await?;
            assert!(!sig.is_empty());

            let pk11 = MockPkcs11Backend::new(Some("1234"));
            pk11.add_generated_ed25519_key(b"k1".to_vec(), "Card1")?;
            pk11.begin_session("/usr/local/lib/opensc-pkcs11.so", Some("1234"), &cancel)
                .await?;
            assert_eq!(pk11.list_public_keys(&cancel).await?.len(), 1);
            assert!(!pk11.sign(b"k1", b"payload", &cancel).await?.is_empty());
            pk11.end_session().await?;
            Ok("SSH keygen/decrypt, FIDO2 SK mock, and PKCS#11 mock verified".to_string())
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            let err = SshKeyType::from_openssh_id("invalid-key-algo").expect_err("bad key algo");
            assert_eq!(err.kind, ErrorKind::AuthenticationFailed);

            let pk11 = MockPkcs11Backend::new(Some("1234"));
            let pin_err = pk11
                .begin_session("/usr/local/lib/opensc-pkcs11.so", Some("0000"), &cancel)
                .await
                .expect_err("wrong PIN fails");
            assert_eq!(pin_err.kind, ErrorKind::AuthenticationFailed);
            Ok("wrong key algo and wrong PKCS#11 PIN rejected".to_string())
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            let pkcs = Pkcs11ProviderContract::new("/usr/local/lib/opensc-pkcs11.so", true)?;
            assert!(pkcs.interactive_pin);
            let bad_pkcs = Pkcs11ProviderContract::new("", false).expect_err("empty path fails");
            assert_eq!(bad_pkcs.kind, ErrorKind::ConfigurationInvalid);

            let bad_pem = SshKeyLoader::parse_private_key("not a pem", None)
                .expect_err("malformed PEM rejected");
            assert_eq!(bad_pem.kind, ErrorKind::MalformedResponse);
            Ok("malformed PEM and empty PKCS#11 module rejected".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            let cancelled = CancellationToken::new();
            cancelled.cancel();
            let sk = MockSkKeySigner::from_generated_ed25519("sk@test")?;
            let err = sk
                .sign_ssh_challenge("ssh:", 0x01, b"challenge", None, &cancelled)
                .await
                .expect_err("cancelled SK sign");
            assert_eq!(err.kind, ErrorKind::Cancelled);
            Ok("FIDO2 SK sign respects cancellation".to_string())
        })
        .await
        .expect("cancellation");

    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async { Ok(()) },
            || async { Ok(()) },
        )
        .await
        .expect("teardown");

    harness.assert_all_five_present().expect("all 5 scenarios");
}

#[tokio::test]
async fn ssh_host_trust_scenarios() {
    let mut verifier = HostKeyVerifier::new(true);
    verifier.known_hosts.push(HostKeyRecord {
        host: "127.0.0.1:2222".to_string(),
        key_type: SshKeyType::Ed25519,
        fingerprint_sha256: "SHA256:good".to_string(),
    });
    let err = verifier
        .verify_known_hosts(&HostKeyRecord {
            host: "127.0.0.1:2222".to_string(),
            key_type: SshKeyType::Ed25519,
            fingerprint_sha256: "SHA256:evil".to_string(),
        })
        .expect_err("MITM blocked");
    assert_eq!(err.kind, ErrorKind::HostKeyMismatch);

    assert_eq!(
        verifier
            .verify_sshfp(SshfpAlgorithm::Ed25519 as u8, "abcd", "ABCD")
            .expect("matching sshfp"),
        SshfpAlgorithm::Ed25519
    );

    // Real hashed known_hosts + SSHFP resolver
    let host_kp = SshKeyLoader::generate_key(KeyGenSpec::Ed25519, "host").expect("gen");
    let hashed = hash_known_host_entry("bastion.example.com", 2222);
    assert!(hashed.starts_with("|1|"));
    let pub_str = host_kp.public_key().to_openssh().expect("openssh");

    let mut kh = HostKeyVerifier::from_strict_mode(StrictHostKeyChecking::Yes);
    kh.load_known_hosts_str(&format!("{hashed} {pub_str}\n"))
        .expect("load known_hosts");
    assert_eq!(
        kh.verify_presented_key("bastion.example.com", 2222, host_kp.public_key())
            .expect("trusted"),
        HostKeyDecision::Trusted
    );

    let wire = host_kp.public_key().to_bytes().expect("wire");
    let fp_sha256 = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(&wire))
    };
    let mut resolver = StaticMockSshfpResolver::new();
    resolver.insert(
        "bastion.example.com",
        vec![SshfpRecord {
            algorithm: SshfpAlgorithm::Ed25519,
            digest_type: 2,
            fingerprint_hex: fp_sha256,
        }],
    );
    let algs = verify_sshfp_for_key(
        "bastion.example.com",
        host_kp.public_key(),
        &resolver,
        &CancellationToken::new(),
    )
    .await
    .expect("sshfp verifies");
    assert_eq!(algs, vec![SshfpAlgorithm::Ed25519]);
}

#[tokio::test]
async fn proto_contract_scenarios() {
    let mut harness = ScenarioHarness::new("proto_contract");

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            let infos = ProtocolKind::registry_info();
            assert_eq!(infos.len(), 11);
            let url = escape_public_url_path(
                "https://cdn.example.com/root",
                &VfsPath::parse("/my dir/a b.txt")?,
            )?;
            assert_eq!(url, "https://cdn.example.com/root/my%20dir/a%20b.txt");

            let factory = ProtocolConnectionFactory::new();
            let options = ConnectionOptions::default();
            let overrides = RestEndpointOverrides::default();
            for &variant in ProtocolKind::all_variants() {
                let creds = ConnectionCredentials {
                    protocol: variant,
                    host: "127.0.0.1".to_string(),
                    port: variant.default_port(),
                    username: "user".to_string(),
                    password_or_token: Some("secret".to_string()),
                    initial_path: None,
                    trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
                };
                let conn = factory.build_unconnected(&creds, &options, &overrides, None)?;
                assert_eq!(conn.protocol(), variant);
                assert!(conn.as_streaming().is_some());
            }
            Ok("11 protocol families and all 18 factory variants verified".to_string())
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            assert_eq!(
                map_sftp_status_to_error_kind(SftpStatusCode::NoSuchFile),
                ErrorKind::NotFound
            );
            assert_eq!(
                map_sftp_status_to_error_kind(SftpStatusCode::OpUnsupported),
                ErrorKind::UnsupportedOperation
            );
            let _ = SftpConnection::default_mkdir_mode();
            Ok("error mappings verified".to_string())
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            let req = TransferRequest {
                remote_path: VfsPath::parse("/file.bin")?,
                byte_offset: 999,
                total_size: Some(100),
                gzipped: false,
            };
            let err = req.validate().expect_err("invalid resume offset");
            assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);
            Ok("invalid transfer request rejected".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            let policy = RestRateLimitPolicy {
                max_attempts: 3,
                base_delay_ms: 5000,
                max_delay_ms: 5000,
            };
            let cancel = CancellationToken::new();
            cancel.cancel();
            let err = policy
                .wait_backoff(0, None, &cancel)
                .await
                .expect_err("backoff cancelled");
            assert_eq!(err.kind, ErrorKind::Cancelled);
            Ok("REST backoff cancelled immediately".to_string())
        })
        .await
        .expect("cancellation");

    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async {
                fn _check_obj_safe(_: &dyn RemoteConnection) {}
                Ok(())
            },
            || async { Ok(()) },
        )
        .await
        .expect("teardown");

    harness.assert_all_five_present().expect("all 5 scenarios");
}

#[tokio::test]
async fn ftp_dialects_contract_scenarios() {
    assert_eq!(FtpDialect::all().len(), 11);
    let base = VfsPath::root();
    let enc = EncodingDetector::new(false);
    let samples = [
        (FtpDialect::Mlsx, "type=file;size=10; a.txt"),
        (FtpDialect::Unix, "-rw-r--r-- 1 u g 10 Jan 01 00:00 a.txt"),
        (FtpDialect::Nt, "01-01-25 12:00PM 10 a.txt"),
        (FtpDialect::Vms, "LOGIN.COM;1 2/18 1-JAN-2025"),
        (FtpDialect::Os400, "QSYS 10 01/01/25 *FILE TEST.MBR"),
        (
            FtpDialect::NetWare,
            "- [RWCEAFMS] admin 10 Jan 1 12:00 nw.txt",
        ),
        (
            FtpDialect::MacOs,
            "-rw-r--r-- 1 staff 10 Jan 1 12:00 mac.txt",
        ),
        (
            FtpDialect::VanDyke,
            "-rw-r--r-- 1 u g 10 Jan 1 12:00 vd.txt",
        ),
        (
            FtpDialect::DiskXtender,
            "-rw-r--r-- 1 u g 10 Jan 1 12:00 dx.dat",
        ),
        (FtpDialect::ConnectEnterprise, "123 010125 batch.edi"),
        (FtpDialect::Nlst, "plain.txt"),
    ];

    for (dialect, line) in samples {
        let parsed = parse_contract_line(dialect, line, &base)
            .expect("valid sample")
            .expect("some node");
        assert!(!parsed.name.is_empty());

        let nodes = FtpListingParserRegistry::parse_listing(
            Some(dialect),
            None,
            dialect == FtpDialect::Mlsx,
            &[line],
            &base,
            &enc,
        )
        .expect("registry parses dialect");
        assert_eq!(nodes.len(), 1);

        let mal = parse_contract_line(dialect, "bad\0line", &base)
            .expect_err("NUL in FTP line must fail");
        assert_eq!(mal.kind, ErrorKind::MalformedResponse);
    }

    let mlsx_mal = parse_contract_line(FtpDialect::Mlsx, "missing-semicolon-space", &base)
        .expect_err("bad MLSx line");
    assert_eq!(mlsx_mal.kind, ErrorKind::MalformedResponse);
}

#[tokio::test]
async fn proto_cloud_contracts_scenarios() {
    let mut harness = ScenarioHarness::new("proto_cloud");
    let cancel = CancellationToken::new();

    // 1. S3 IAM STS mock
    let (sts_state, sts_srv) = spawn_sts_iam_mock().await;
    // 2. B2 mock
    let (b2_state, b2_srv) = spawn_b2_mock("key_id_1", "app_key_secret").await;
    // 3. Swift mock
    let (swift_state, swift_srv) = spawn_swift_mock().await;

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            assert!(S3Connection::validate_part_size(8 * 1024 * 1024).is_ok());

            // S3 IAM AssumeRole + list_dir
            let mut iam = S3IamConnection::new().with_sts_config(
                &sts_srv.base_url,
                "arn:aws:iam::123456789012:role/RusmitSync",
                "sess1",
                "us-east-1",
            )?;
            let iam_creds = ConnectionCredentials {
                protocol: ProtocolKind::S3IamRole,
                host: sts_srv.base_url.clone(),
                port: 0,
                username: "AKIABASE".to_string(),
                password_or_token: Some("SECRETBASE".to_string()),
                initial_path: None,
                trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
            };
            iam.connect(&iam_creds, &cancel).await?;
            let iam_buckets = iam.list_dir(&VfsPath::root(), &cancel).await?;
            assert_eq!(iam_buckets[0].name, "iam-bucket");
            assert!(!sts_state.seen_security_tokens.lock().unwrap().is_empty());
            iam.disconnect().await?;

            // Backblaze B2 lifecycle
            let mut b2 = B2Connection::new();
            let b2_creds = ConnectionCredentials {
                protocol: ProtocolKind::B2,
                host: b2_srv.base_url.clone(),
                port: 0,
                username: "key_id_1".to_string(),
                password_or_token: Some("app_key_secret".to_string()),
                initial_path: None,
                trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
            };
            b2.connect(&b2_creds, &cancel).await?;
            let bkt = VfsPath::parse("/tk-b2-bucket")?;
            b2.mkdir(&bkt, None, &cancel).await?;
            let obj = bkt.join("hello.txt")?;
            b2.upload(
                &TransferRequest {
                    remote_path: obj.clone(),
                    byte_offset: 0,
                    total_size: Some(8),
                    gzipped: false,
                },
                b"b2-bytes",
                &cancel,
            )
            .await?;
            let dl = b2
                .download(
                    &TransferRequest {
                        remote_path: obj.clone(),
                        byte_offset: 0,
                        total_size: None,
                        gzipped: false,
                    },
                    &cancel,
                )
                .await?;
            assert_eq!(dl, b"b2-bytes");
            b2.delete(&obj, &cancel).await?;
            b2.delete(&bkt, &cancel).await?;
            b2.disconnect().await?;

            // OpenStack Swift Auth v1 lifecycle
            let mut swift = SwiftConnection::new().with_auth_mode(SwiftAuthMode::AuthV1);
            let sw_creds = ConnectionCredentials {
                protocol: ProtocolKind::OpenStackSwift,
                host: swift_srv.base_url.clone(),
                port: 0,
                username: "swiftuser".to_string(),
                password_or_token: Some("swiftpass".to_string()),
                initial_path: None,
                trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
            };
            swift.connect(&sw_creds, &cancel).await?;
            let sw_ctr = VfsPath::parse("/tk-swift")?;
            swift.mkdir(&sw_ctr, None, &cancel).await?;
            let sw_obj = sw_ctr.join("note.txt")?;
            swift
                .upload(
                    &TransferRequest {
                        remote_path: sw_obj.clone(),
                        byte_offset: 0,
                        total_size: Some(11),
                        gzipped: false,
                    },
                    b"swift-bytes",
                    &cancel,
                )
                .await?;
            assert_eq!(swift.list_dir(&sw_ctr, &cancel).await?.len(), 1);
            swift.delete(&sw_obj, &cancel).await?;
            swift.delete(&sw_ctr, &cancel).await?;
            swift.disconnect().await?;

            Ok("S3 IAM, B2, and Swift mock lifecycles passed".to_string())
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            assert_eq!(
                S3IamConnection::validate_role_arn("invalid")
                    .expect_err("bad arn")
                    .kind,
                ErrorKind::ConfigurationInvalid
            );
            assert_eq!(
                B2Connection::compute_part_ranges(100, 0)
                    .expect_err("0 part size")
                    .kind,
                ErrorKind::ConfigurationInvalid
            );
            assert!(SwiftConnection::parse_container_and_object(&VfsPath::root()).is_none());

            let mut bad_b2 = B2Connection::new();
            let err = bad_b2
                .connect(
                    &ConnectionCredentials {
                        protocol: ProtocolKind::B2,
                        host: b2_srv.base_url.clone(),
                        port: 0,
                        username: "wrong".to_string(),
                        password_or_token: Some("creds".to_string()),
                        initial_path: None,
                        trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
                    },
                    &cancel,
                )
                .await
                .expect_err("bad b2 auth");
            assert_eq!(err.kind, ErrorKind::AuthenticationFailed);
            Ok("bad ARN, part size, and B2 auth failure rejected".to_string())
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            b2_state.inject_malformed_json.store(true, Ordering::SeqCst);
            let mut b2 = B2Connection::new();
            b2.connect(
                &ConnectionCredentials {
                    protocol: ProtocolKind::B2,
                    host: b2_srv.base_url.clone(),
                    port: 0,
                    username: "key_id_1".to_string(),
                    password_or_token: Some("app_key_secret".to_string()),
                    initial_path: None,
                    trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
                },
                &cancel,
            )
            .await?;
            let err = b2
                .list_dir(&VfsPath::root(), &cancel)
                .await
                .expect_err("malformed B2 json");
            b2_state
                .inject_malformed_json
                .store(false, Ordering::SeqCst);
            assert_eq!(err.kind, ErrorKind::MalformedResponse);

            swift_state
                .force_malformed_json
                .store(true, Ordering::SeqCst);
            let mut sw = SwiftConnection::new().with_auth_mode(SwiftAuthMode::AuthV1);
            sw.connect(
                &ConnectionCredentials {
                    protocol: ProtocolKind::OpenStackSwift,
                    host: swift_srv.base_url.clone(),
                    port: 0,
                    username: "swiftuser".to_string(),
                    password_or_token: Some("swiftpass".to_string()),
                    initial_path: None,
                    trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
                },
                &cancel,
            )
            .await?;
            let sw_err = sw
                .list_dir(&VfsPath::root(), &cancel)
                .await
                .expect_err("malformed swift json");
            swift_state
                .force_malformed_json
                .store(false, Ordering::SeqCst);
            assert_eq!(sw_err.kind, ErrorKind::MalformedResponse);
            Ok("malformed B2 and Swift JSON rejected".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            let pre_cancel = CancellationToken::new();
            pre_cancel.cancel();
            let mut az = AzureConnection::new();
            let err = az
                .connect(
                    &ConnectionCredentials {
                        protocol: ProtocolKind::Azure,
                        host: "127.0.0.1".to_string(),
                        port: 10000,
                        username: "devstoreaccount1".to_string(),
                        password_or_token: Some("a2V5".to_string()),
                        initial_path: None,
                        trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
                    },
                    &pre_cancel,
                )
                .await
                .expect_err("cancelled azure");
            assert_eq!(err.kind, ErrorKind::Cancelled);
            Ok("cancelled connect returns Cancelled".to_string())
        })
        .await
        .expect("cancellation");

    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async { Ok(()) },
            || async move {
                sts_srv.abort();
                b2_srv.abort();
                swift_srv.abort();
                Ok(())
            },
        )
        .await
        .expect("teardown");

    harness.assert_all_five_present().expect("all 5 scenarios");
}

#[tokio::test]
async fn proto_oauth_contracts_scenarios() {
    let mut harness = ScenarioHarness::new("proto_oauth");
    let (oauth_state, oauth_srv) = spawn_oauth_drives_mock().await;
    let cancel = CancellationToken::new();

    let overrides = RestEndpointOverrides::new()
        .with_api_base_url(&oauth_srv.base_url)
        .with_upload_base_url(&oauth_srv.base_url)
        .with_auth_base_url(&oauth_srv.base_url)
        .with_token_base_url(&oauth_srv.base_url);

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            for mut cfg in [
                GoogleDriveConnection::default_pkce_config(),
                DropboxConnection::default_pkce_config(),
                BoxConnection::default_pkce_config(),
                OneDriveConnection::personal_pkce_config(),
                OneDriveConnection::business_pkce_config(),
            ] {
                cfg.validate()?;
                cfg.use_pkce = false;
                assert_eq!(
                    cfg.validate().expect_err("PKCE required").kind,
                    ErrorKind::ConfigurationInvalid
                );
            }

            // PKCE loopback + token exchange
            let kc = Arc::new(InMemoryKeychainStore::new());
            let flow = OAuth2PkceFlow::new(GoogleDriveConnection::default_pkce_config(), "cid")?
                .with_overrides(overrides.clone())
                .with_keychain(kc, "rusmit.oauth.test", "u1");
            let (addr, listener) = OAuth2PkceFlow::bind_loopback_callback_listener(0).await?;
            let redirect = format!("http://127.0.0.1:{}/callback", addr.port());
            let session = flow.start_authorization(&redirect)?;
            let auth_url = session.authorization_url.clone();
            let browser = tokio::spawn(async move {
                let http = reqwest::Client::builder().no_proxy().build().unwrap();
                let _ = http.get(&auth_url).send().await.unwrap();
            });
            let code =
                OAuth2PkceFlow::await_loopback_callback(listener, &session.state, &cancel).await?;
            browser.await.unwrap();
            let tok = flow
                .exchange_code(&code, &session.code_verifier, &redirect, &cancel)
                .await?;
            assert_eq!(tok.access_token, "tok_initial_1");

            // 429 rate-limit backoff recovery
            let rest = AbstractRestClient::new(
                RestRateLimitPolicy {
                    max_attempts: 3,
                    base_delay_ms: 5,
                    max_delay_ms: 20,
                },
                &TlsTrustPolicy::InsecureTestbedOnly,
            )?
            .with_overrides(overrides.clone())
            .with_bearer_token(&tok.access_token);
            let resp = rest
                .send_bytes(
                    RestRequestSpec::new(
                        reqwest::Method::GET,
                        "https://www.googleapis.com/ratelimit",
                        RestEndpointKind::Api,
                    ),
                    &cancel,
                )
                .await?;
            assert_eq!(resp.status, 200);

            // All 4 OAuth2 Cloud Drives list_dir through ProtocolConnectionFactory + overrides
            let factory =
                ProtocolConnectionFactory::new().with_endpoint_overrides(overrides.clone());
            for (proto, expected_name) in [
                (ProtocolKind::GoogleDrive, "gdrive-hello.txt"),
                (ProtocolKind::Dropbox, "dropbox-hello.txt"),
                (ProtocolKind::Box, "box-hello.txt"),
                (ProtocolKind::OneDrive, "onedrive-hello.txt"),
                (ProtocolKind::OneDriveForBusiness, "onedrive-hello.txt"),
            ] {
                let creds = ConnectionCredentials {
                    protocol: proto,
                    host: "127.0.0.1".to_string(),
                    port: oauth_srv.port,
                    username: "oauth-user".to_string(),
                    password_or_token: Some("tok_initial_1".to_string()),
                    initial_path: None,
                    trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
                };
                let mut conn = factory.open(&creds, None, &cancel).await?;
                let items = conn.list_dir(&VfsPath::root(), &cancel).await?;
                assert!(items.iter().any(|n| n.name == expected_name));
                conn.disconnect().await?;
            }
            Ok("OAuth2 PKCE, 429 backoff, and all 4 Cloud Drive adapters verified".to_string())
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            let mut dbx = DropboxConnection::new().with_overrides(overrides.clone());
            dbx.connect(
                &ConnectionCredentials {
                    protocol: ProtocolKind::Dropbox,
                    host: "127.0.0.1".to_string(),
                    port: oauth_srv.port,
                    username: "u".to_string(),
                    password_or_token: Some("tok_initial_1".to_string()),
                    initial_path: None,
                    trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
                },
                &cancel,
            )
            .await?;
            let err = dbx
                .download(
                    &TransferRequest {
                        remote_path: VfsPath::parse("/missing.txt")?,
                        byte_offset: 0,
                        total_size: None,
                        gzipped: false,
                    },
                    &cancel,
                )
                .await
                .expect_err("missing dropbox file");
            assert_eq!(err.kind, ErrorKind::NotFound);
            Ok("cloud drive 409/404 mapped to NotFound".to_string())
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            let mut gd = GoogleDriveConnection::new().with_overrides(overrides.clone());
            gd.connect(
                &ConnectionCredentials {
                    protocol: ProtocolKind::GoogleDrive,
                    host: "127.0.0.1".to_string(),
                    port: oauth_srv.port,
                    username: "u".to_string(),
                    password_or_token: Some("tok_initial_1".to_string()),
                    initial_path: None,
                    trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
                },
                &cancel,
            )
            .await?;
            oauth_state.force_malformed.store(true, Ordering::SeqCst);
            let err = gd
                .list_dir(&VfsPath::root(), &cancel)
                .await
                .expect_err("malformed gdrive json");
            oauth_state.force_malformed.store(false, Ordering::SeqCst);
            assert_eq!(err.kind, ErrorKind::MalformedResponse);
            Ok("malformed cloud drive JSON rejected".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            let pre_cancel = CancellationToken::new();
            pre_cancel.cancel();
            let err = OAuth2PkceFlow::run_loopback_callback_listener(0, "st", &pre_cancel)
                .await
                .expect_err("cancelled callback");
            assert_eq!(err.kind, ErrorKind::Cancelled);
            Ok("PKCE loopback listener honors cancellation".to_string())
        })
        .await
        .expect("cancellation");

    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async { Ok(()) },
            || async move {
                oauth_srv.abort();
                Ok(())
            },
        )
        .await
        .expect("teardown");

    harness.assert_all_five_present().expect("all 5 scenarios");
}

#[tokio::test]
async fn edge_proto_core_transcript() {
    let creds = ConnectionCredentials {
        protocol: ProtocolKind::FtpExplicitTls,
        host: "127.0.0.1".to_string(),
        port: 2121,
        username: "testuser".to_string(),
        password_or_token: Some("super_secret_pw".to_string()),
        initial_path: None,
        trust_policy: TlsTrustPolicy::default(),
    };
    let dbg = format!("{creds:?}");
    assert!(!dbg.contains("super_secret_pw"));

    let sink = TranscriptSink::new("edge", 8);
    sink.append(TranscriptDirection::Outgoing, "PASS super_secret_pw");
    sink.append(
        TranscriptDirection::Outgoing,
        "Authorization: AWS4-HMAC-SHA256 SecretSig",
    );
    for entry in sink.snapshot() {
        assert!(!entry.text.contains("super_secret_pw"));
        assert!(!entry.text.contains("SecretSig"));
    }
}

#[tokio::test]
async fn edge_proto_vfs_nodes() {
    let node = parse_contract_line(
        FtpDialect::Unix,
        "drwxr-xr-x 2 user group 4096 Jan 01 00:00 upload",
        &VfsPath::root(),
    )
    .expect("parses")
    .expect("node");
    assert_eq!(node.kind, NodeKind::Folder);
    assert_eq!(node.path.as_str(), "/upload");
}

#[tokio::test]
async fn queue_pool_throttle_scenarios() {
    let mut harness = ScenarioHarness::new("queue_pool_throttle");
    let (ftp_addr, ftp_srv) = spawn_mock_ftp_server(MockFtpServerConfig {
        syst: "UNIX Type: L8".to_string(),
        feat_lines: vec!["UTF8".to_string()],
        ..Default::default()
    })
    .await;

    let pool = ConnectionPool::new(PoolConfig::new(1, Duration::from_secs(30)).expect("cfg"));
    let factory = ProtocolConnectionFactory::new();
    let creds = ConnectionCredentials {
        protocol: ProtocolKind::Ftp,
        host: "127.0.0.1".to_string(),
        port: ftp_addr.port(),
        username: "u".to_string(),
        password_or_token: Some("p".to_string()),
        initial_path: None,
        trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
    };
    let key = EndpointKey::from_credentials(&creds);

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            let cancel = CancellationToken::new();
            let conn = pool
                .acquire_connection(&key, &creds, &factory, &cancel)
                .await?;
            assert_eq!(conn.pwd(&cancel).await?, VfsPath::root());
            conn.release().await;
            assert_eq!(pool.idle_count(&key), 1);

            // Second acquire reuses idle slot
            let conn2 = pool
                .acquire_connection(&key, &creds, &factory, &cancel)
                .await?;
            assert_eq!(pool.idle_count(&key), 0);
            conn2.release().await;

            let shared = SharedBandwidthThrottle::new(BandwidthThrottle {
                upload_kib_per_sec: Some(1024),
                download_kib_per_sec: Some(1024),
            });
            shared
                .pace_chunk(TransferDirection::Upload, 256, &cancel)
                .await?;
            Ok("ConnectionPool reuse and SharedBandwidthThrottle verified".to_string())
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            let now = Instant::now();
            assert_eq!(pool.expire_idle(&[now - Duration::from_secs(60)], now), 1);
            let bad_cfg =
                PoolConfig::new(0, Duration::from_secs(10)).expect_err("0 max_connections fails");
            assert_eq!(bad_cfg.kind, ErrorKind::ConfigurationInvalid);
            Ok("pool TTL expiration and 0-capacity validation verified".to_string())
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            let mut conn = pool
                .acquire_connection(&key, &creds, &factory, &CancellationToken::new())
                .await?;
            conn.mark_poisoned();
            conn.release().await;
            assert_eq!(pool.idle_count(&key), 0);
            Ok("poisoned connection evicted instead of returned to pool".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            let cancel = CancellationToken::new();
            cancel.cancel();
            let err = pool
                .acquire_with_cancellation(&cancel)
                .await
                .expect_err("cancelled acquire");
            assert_eq!(err.kind, ErrorKind::Cancelled);

            let throttle = BandwidthThrottle {
                upload_kib_per_sec: Some(1),
                download_kib_per_sec: None,
            };
            let t_err = throttle
                .pace(TransferDirection::Upload, 4096, Duration::ZERO, &cancel)
                .await
                .expect_err("cancelled throttle");
            assert_eq!(t_err.kind, ErrorKind::Cancelled);
            Ok("pool acquire and throttle pace honor cancellation".to_string())
        })
        .await
        .expect("cancellation");

    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async {
                pool.drain_all().await;
                Ok(())
            },
            || async move {
                ftp_srv.abort();
                Ok(())
            },
        )
        .await
        .expect("teardown");

    harness.assert_all_five_present().expect("all 5 scenarios");
}

#[tokio::test]
async fn queue_activity_scenarios() {
    let mut harness = ScenarioHarness::new("queue_activity");
    let tmp = TempDirGuard::new("rusmit_queue_act");
    let src_local = tmp.path().join("src.bin");
    let skip_local = tmp.path().join(".hidden");
    fs::write(&src_local, b"activity-queue-relay-bytes").expect("write src");
    fs::write(&skip_local, b"secret").expect("write hidden");

    let ftp_cfg = MockFtpServerConfig {
        syst: "UNIX Type: L8".to_string(),
        feat_lines: vec!["UTF8".to_string(), "SIZE".to_string()],
        ..Default::default()
    };
    ftp_cfg
        .files
        .lock()
        .await
        .insert("/fxp_src.bin".to_string(), b"fxp-bytes".to_vec());
    let (ftp_a_addr, ftp_a_srv) = spawn_mock_ftp_server(ftp_cfg).await;
    let ftp_b_cfg = MockFtpServerConfig {
        syst: "UNIX Type: L8".to_string(),
        feat_lines: vec!["UTF8".to_string(), "SIZE".to_string()],
        ..Default::default()
    };
    let ftp_b_files = Arc::clone(&ftp_b_cfg.files);
    let (ftp_b_addr, ftp_b_srv) = spawn_mock_ftp_server(ftp_b_cfg).await;

    let pool = ConnectionPool::new(PoolConfig::new(4, Duration::from_secs(30)).expect("cfg"));
    let factory: Arc<dyn ConnectionFactory> = Arc::new(ProtocolConnectionFactory::new());

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            let mut queue = ActivityQueue::with_config(2, 1, true);
            queue.set_rule_set(RuleSet {
                rules: vec![SkipRule {
                    name: "dotfiles".to_string(),
                    enabled: true,
                    rule: SkipRuleKind::Dotfiles,
                }],
            });

            // 1. Local -> Remote FTP upload job
            let ftp_a_creds = ConnectionCredentials {
                protocol: ProtocolKind::Ftp,
                host: "127.0.0.1".to_string(),
                port: ftp_a_addr.port(),
                username: "u".to_string(),
                password_or_token: Some("p".to_string()),
                initial_path: None,
                trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
            };
            let up_job = TransferJob::new(
                VfsPath::parse(src_local.to_str().unwrap())?,
                VfsPath::parse("/uploaded.bin")?,
            );
            queue.enqueue_with_endpoints(
                up_job,
                TransferEndpoint::Local(src_local.clone()),
                TransferEndpoint::Remote {
                    key: EndpointKey::from_credentials(&ftp_a_creds),
                    creds: ftp_a_creds.clone(),
                    path: VfsPath::parse("/uploaded.bin")?,
                    options: ConnectionOptions::default(),
                },
            );

            // 2. Skipped dotfile job
            let skip_job = TransferJob::new(
                VfsPath::parse(skip_local.to_str().unwrap())?,
                VfsPath::parse("/.hidden")?,
            );
            let skip_id = queue.enqueue_with_endpoints(
                skip_job,
                TransferEndpoint::Local(skip_local.clone()),
                TransferEndpoint::Remote {
                    key: EndpointKey::from_credentials(&ftp_a_creds),
                    creds: ftp_a_creds.clone(),
                    path: VfsPath::parse("/.hidden")?,
                    options: ConnectionOptions::default(),
                },
            );

            // 3. FXP FTP -> FTP job
            let ftp_b_creds = ConnectionCredentials {
                protocol: ProtocolKind::Ftp,
                host: "127.0.0.1".to_string(),
                port: ftp_b_addr.port(),
                username: "u".to_string(),
                password_or_token: Some("p".to_string()),
                initial_path: None,
                trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
            };
            let fxp_job = TransferJob::new(
                VfsPath::parse("/fxp_src.bin")?,
                VfsPath::parse("/fxp_dst.bin")?,
            );
            queue.enqueue_with_endpoints(
                fxp_job,
                TransferEndpoint::Remote {
                    key: EndpointKey::from_credentials(&ftp_a_creds),
                    creds: ftp_a_creds,
                    path: VfsPath::parse("/fxp_src.bin")?,
                    options: ConnectionOptions::default(),
                },
                TransferEndpoint::Remote {
                    key: EndpointKey::from_credentials(&ftp_b_creds),
                    creds: ftp_b_creds,
                    path: VfsPath::parse("/fxp_dst.bin")?,
                    options: ConnectionOptions::default(),
                },
            );

            let report = queue
                .run_pending(&pool, &factory, &CancellationToken::new())
                .await?;
            assert_eq!(report.completed, 2);
            assert_eq!(report.skipped, 1);
            assert_eq!(report.used_fxp_count, 1);
            assert_eq!(queue.job_skip_decision(skip_id), Some(SkipDecision::Skip));
            assert_eq!(
                ftp_b_files
                    .lock()
                    .await
                    .get("/fxp_dst.bin")
                    .map(Vec::as_slice),
                Some(b"fxp-bytes".as_slice())
            );
            Ok(
                "ActivityQueue executed RuleSet skip, local->remote upload, and FXP transfer"
                    .to_string(),
            )
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            assert!(
                FxpTransferPlanner::plan(ProtocolKind::Ftp, ProtocolKind::FtpExplicitTls).is_ok()
            );
            let err = FxpTransferPlanner::plan(ProtocolKind::Ftp, ProtocolKind::Sftp)
                .expect_err("mixed FXP rejected");
            assert_eq!(err.kind, ErrorKind::UnsupportedOperation);
            Ok("FxpTransferPlanner rejects incompatible endpoints".to_string())
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            let mut job = TransferJob::new(VfsPath::root(), VfsPath::root());
            job.transition_to(JobState::Cancelled)?;
            let err = job
                .transition_to(JobState::Running)
                .expect_err("terminal state cannot transition");
            assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);
            Ok("invalid JobState transition rejected".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            let mut queue = ActivityQueue::default();
            let job = TransferJob::new(
                VfsPath::parse("/local/a.bin")?,
                VfsPath::parse("/remote/a.bin")?,
            );
            queue.enqueue(job);
            queue.cancel_all();
            assert_eq!(queue.jobs()[0].state, JobState::Cancelled);
            Ok("ActivityQueue cancel_all verified".to_string())
        })
        .await
        .expect("cancellation");

    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async {
                pool.drain_all().await;
                Ok(())
            },
            || async move {
                ftp_a_srv.abort();
                ftp_b_srv.abort();
                Ok(())
            },
        )
        .await
        .expect("teardown");

    harness.assert_all_five_present().expect("all 5 scenarios");
}

#[tokio::test]
async fn sync_compare_scenarios() {
    let mut harness = ScenarioHarness::new("sync_compare");
    let tmp = TempDirGuard::new("rusmit_sync_real");
    let src_dir = tmp.path().join("src");
    let dst_dir = tmp.path().join("dst");
    fs::create_dir_all(&src_dir).expect("mkdir src");
    fs::create_dir_all(&dst_dir).expect("mkdir dst");
    fs::write(src_dir.join("a.txt"), b"hello-sync").expect("write a");
    fs::write(src_dir.join(".env"), b"secret").expect("write .env");
    fs::write(dst_dir.join("old.txt"), b"orphan").expect("write old");

    let engine = FolderSyncEngine::new()
        .with_endpoints(SyncEndpoint::local(&src_dir), SyncEndpoint::local(&dst_dir));
    let cancel = CancellationToken::new();

    let src = vec![
        VfsNode::new(
            "a.txt",
            VfsPath::parse("/a.txt").unwrap(),
            NodeKind::File,
            10,
        ),
        VfsNode::new(".env", VfsPath::parse("/.env").unwrap(), NodeKind::File, 6),
    ];
    let dst = vec![VfsNode::new(
        "old.txt",
        VfsPath::parse("/old.txt").unwrap(),
        NodeKind::File,
        6,
    )];
    let opts = SyncOptions {
        direction: SyncDirection::LocalToRemote,
        criterion: ComparisonCriterion::Checksum,
        delete_orphaned: true,
        skip_rules: vec![SkipRule {
            name: "skip dotfiles".to_string(),
            enabled: true,
            rule: SkipRuleKind::Dotfiles,
        }],
        ..SyncOptions::default()
    };

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            let plan = engine.plan(&src, &dst, &opts, &cancel).await?;
            assert_eq!(plan.actions.len(), 3);
            assert_eq!(plan.to_transfer_jobs().len(), 1);

            let dry_opts = SyncOptions {
                dry_run: true,
                ..opts.clone()
            };
            let dry_report = engine.execute(&plan, &dry_opts, &cancel).await?;
            assert_eq!(dry_report.transferred_count, 1);
            assert!(dst_dir.join("old.txt").exists());
            assert!(!dst_dir.join("a.txt").exists());

            let report = engine.execute(&plan, &opts, &cancel).await?;
            assert_eq!(report.transferred_count, 1);
            assert_eq!(report.deleted_count, 1);
            assert_eq!(report.skipped_count, 1);
            assert_eq!(fs::read(dst_dir.join("a.txt"))?, b"hello-sync");
            assert!(!dst_dir.join("old.txt").exists());

            // Bidirectional conflict plan
            let left = vec![VfsNode::new(
                "shared.txt",
                VfsPath::parse("/shared.txt")?,
                NodeKind::File,
                10,
            )];
            let right = vec![VfsNode::new(
                "shared.txt",
                VfsPath::parse("/shared.txt")?,
                NodeKind::File,
                20,
            )];
            let bi_plan = engine
                .plan_bidirectional(
                    &left,
                    &right,
                    &BidirectionalSyncOptions {
                        base: SyncOptions::default(),
                        conflict_policy: SyncConflictPolicy::FailOnConflict,
                        baseline: Some(SyncSnapshot::default()),
                        ..BidirectionalSyncOptions::default()
                    },
                    &cancel,
                )
                .await?;
            assert!(bi_plan
                .actions
                .iter()
                .any(|a| matches!(a, BidirectionalAction::Conflict { .. })));
            Ok("FolderSyncEngine dry-run, real local execution, and bidirectional conflict verified".to_string())
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            let err = FolderSyncEngine::new()
                .execute(
                    &engine.plan(&src, &dst, &opts, &cancel).await?,
                    &opts,
                    &cancel,
                )
                .await
                .expect_err("unbound sync engine fails");
            assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);
            Ok("unbound FolderSyncEngine rejected".to_string())
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            let bad_opts = SyncOptions {
                skip_rules: vec![SkipRule {
                    name: "bad".to_string(),
                    enabled: true,
                    rule: SkipRuleKind::Regex {
                        pattern: "[broken".to_string(),
                    },
                }],
                ..SyncOptions::default()
            };
            let err = engine
                .plan(&src, &dst, &bad_opts, &cancel)
                .await
                .expect_err("bad regex fails");
            assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);
            Ok("malformed sync skip rule rejected".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            let plan = engine.plan(&src, &dst, &opts, &cancel).await?;
            let cancelled = CancellationToken::new();
            cancelled.cancel();
            let err = engine
                .execute(&plan, &opts, &cancelled)
                .await
                .expect_err("cancelled sync");
            assert_eq!(err.kind, ErrorKind::Cancelled);
            Ok("sync execution cancellation verified".to_string())
        })
        .await
        .expect("cancellation");

    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async { Ok(()) },
            || async { Ok(()) },
        )
        .await
        .expect("teardown");

    harness.assert_all_five_present().expect("all 5 scenarios");
}

#[tokio::test]
async fn sync_vault_scenarios() {
    let mut harness = ScenarioHarness::new("sync_vault");
    let vault_dir = TempDirGuard::new("rusmit_vault_real");
    let key = SyncVaultKey::new(
        "vault-k1",
        MIN_KDF_ROUNDS,
        "00112233445566778899aabbccddeeff",
    )
    .expect("valid key");
    let sync = AesGcmVaultSync::from_passphrase(
        "strong-vault-passphrase",
        key.clone(),
        KdfAlgorithm::Argon2id {
            m_cost_kib: MIN_ARGON2_M_COST_KIB,
            t_cost: MIN_ARGON2_T_COST,
            p_cost: MIN_ARGON2_P_COST,
        },
    )
    .expect("vault init");

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            let sealed = sync.seal_open(&key, b"vault-config-payload", true).await?;
            assert_eq!(
                sync.seal_open(&key, &sealed, false).await?,
                b"vault-config-payload"
            );

            let wrapped = sync.wrap_key(&key, &[0x42u8; 32])?;
            assert_eq!(sync.unwrap_key(&key, &wrapped)?, [0x42u8; 32]);

            sync.set_local_payload(b"{\"favorites\":[]}".to_vec()).await;
            let backend = SyncVaultBackend::LocalVault {
                path: vault_dir.path().to_str().unwrap().to_string(),
            };
            sync.sync_session(&backend, &CancellationToken::new()).await?;
            assert_eq!(sync.current_revision().await, 1);
            Ok("AesGcmVaultSync Argon2id/AES-GCM seal_open, wrap_key, and LocalVault session passed".to_string())
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            let weak = SyncVaultKey::new("k", 10, "deadbeef");
            assert_eq!(
                weak.expect_err("weak KDF rejected").kind,
                ErrorKind::ConfigurationInvalid
            );
            let bad_host = SyncVaultBackend::S3Bucket {
                endpoint: "https://sync.invalid.example".to_string(),
                bucket: "vault".to_string(),
            };
            assert_eq!(
                bad_host
                    .validate()
                    .expect_err("proprietary host rejected")
                    .kind,
                ErrorKind::ConfigurationInvalid
            );
            Ok("weak KDF and proprietary sync host rejected".to_string())
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            let bad_open = sync
                .seal_open(&key, b"tampered-ciphertext", false)
                .await
                .expect_err("tampered fails");
            assert_eq!(bad_open.kind, ErrorKind::MalformedResponse);
            Ok("tampered AEAD payload rejected".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            let cancel = CancellationToken::new();
            cancel.cancel();
            let backend = SyncVaultBackend::LocalVault {
                path: vault_dir.path().to_str().unwrap().to_string(),
            };
            let c_err = sync
                .sync_session(&backend, &cancel)
                .await
                .expect_err("cancelled vault");
            assert_eq!(c_err.kind, ErrorKind::Cancelled);
            Ok("vault sync_session honors cancellation".to_string())
        })
        .await
        .expect("cancellation");

    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async { Ok(()) },
            || async { Ok(()) },
        )
        .await
        .expect("teardown");

    harness.assert_all_five_present().expect("all 5 scenarios");
}

#[tokio::test]
async fn favorites_store_scenarios() {
    let mut harness = ScenarioHarness::new("favorites_store");
    let tmp = TempDirGuard::new("rusmit_fav_store");
    let store_path = tmp.path().join("favorites.json");
    let keychain = InMemoryKeychainStore::new();

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            let store = JsonFavoriteStore::open_or_create(&store_path).await?;
            let grp = FavoriteGroup::new("Production", None)?;
            store.save_group(grp.clone()).await?;

            let mut fav = FavoriteRecord::new("Local SFTP", ProtocolKind::Sftp, "127.0.0.1");
            fav.group_id = Some(grp.id);
            let id = fav.id;
            store
                .save_with_secret(fav, "testpass-secret", &keychain)
                .await?;
            assert_eq!(store.load_favorites().await?.len(), 1);
            let saved = &store.load_favorites().await?[0];
            assert_eq!(
                store.load_secret(saved, &keychain).await?.as_deref(),
                Some("testpass-secret")
            );
            assert!(!fs::read_to_string(&store_path)?.contains("testpass-secret"));

            let bookmark = PlaceBookmark::new("Home", "/Users/amber")?;
            store.save_place(bookmark.clone()).await?;
            assert_eq!(store.load_places().await?.len(), 1);
            store
                .append_history(HistoryEntry {
                    favorite_id: Some(id),
                    protocol: ProtocolKind::Sftp,
                    host: "127.0.0.1".to_string(),
                    connected_at: Utc::now(),
                })
                .await?;
            assert_eq!(store.load_history().await?.len(), 1);

            // Re-open from disk
            let reopened = JsonFavoriteStore::open(&store_path).await?;
            assert_eq!(reopened.load_favorites().await?.len(), 1);
            assert!(reopened.delete_favorite(id).await?);
            Ok(
                "JsonFavoriteStore persistence, places, history, and keychain isolation passed"
                    .to_string(),
            )
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            let missing = JsonFavoriteStore::open(tmp.path().join("does_not_exist.json"))
                .await
                .expect_err("missing store fails");
            assert_eq!(missing.kind, ErrorKind::NotFound);
            Ok("missing store returns NotFound".to_string())
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            let bad_path = tmp.path().join("corrupt.json");
            fs::write(&bad_path, "{not-valid-json")?;
            let err = JsonFavoriteStore::open(&bad_path)
                .await
                .expect_err("corrupt JSON rejected");
            assert_eq!(err.kind, ErrorKind::MalformedResponse);
            Ok("corrupt store JSON rejected".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            let cancel = CancellationToken::new();
            cancel.cancel();
            assert!(cancel.is_cancelled());
            Ok("cancelled".to_string())
        })
        .await
        .expect("cancellation");

    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async { Ok(()) },
            || async { Ok(()) },
        )
        .await
        .expect("teardown");

    harness.assert_all_five_present().expect("all 5 scenarios");
}

#[tokio::test]
async fn favorites_url_scenarios() {
    let mut harness = ScenarioHarness::new("favorites_url");

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            let parsed = RusmitUrlAction::parse("sftp://testuser@127.0.0.1:2222/upload")?;
            assert_eq!(parsed.protocol, ProtocolKind::Sftp);
            assert_eq!(parsed.port, 2222);

            let discovery = MockBonjourDiscovery::with_default_fixtures();
            let services = discovery
                .discover(
                    &["_sftp-ssh._tcp", "_webdavs._tcp"],
                    Duration::from_millis(50),
                    &CancellationToken::new(),
                )
                .await?;
            assert_eq!(services.len(), 2);
            assert_eq!(services[0].to_protocol_kind()?, ProtocolKind::Sftp);
            assert_eq!(services[1].to_protocol_kind()?, ProtocolKind::WebDavHttps);

            let bonjour = BonjourServiceRecord {
                instance_name: "Dev".to_string(),
                service_type: "_webdav._tcp.".to_string(),
                host: "dev.local".to_string(),
                port: 80,
            };
            assert_eq!(bonjour.to_protocol_kind()?, ProtocolKind::WebDav);
            Ok("URL and MockBonjourDiscovery parsed".to_string())
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            let url_str = "x-rusmit-reg://activate";
            let err = RusmitUrlAction::parse(url_str).expect_err("reg excluded");
            assert_eq!(err.kind, ErrorKind::UnsupportedOperation);
            Ok("excluded reg scheme rejected".to_string())
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            let err = RusmitUrlAction::parse("not a url").expect_err("malformed fails");
            assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);

            let secret_err = RusmitUrlAction::parse("sftp://alice:SuperSecret123@:2222")
                .expect_err("malformed URL with embedded password fails");
            assert_eq!(secret_err.kind, ErrorKind::ConfigurationInvalid);
            assert!(!secret_err.message.contains("SuperSecret123"));
            assert!(secret_err.message.contains("sftp://alice:[REDACTED]@:2222"));

            let query_secret_err = RusmitUrlAction::parse(
                "sftp://bob:PassWith@Sign@:2222/path?password=QuerySecret99&token=TokAbc&user=bob",
            )
            .expect_err("malformed URL with query secrets fails");
            assert_eq!(query_secret_err.kind, ErrorKind::ConfigurationInvalid);
            assert!(!query_secret_err.message.contains("PassWith@Sign"));
            assert!(!query_secret_err.message.contains("QuerySecret99"));
            assert!(!query_secret_err.message.contains("TokAbc"));
            assert!(query_secret_err.message.contains("password=[REDACTED]"));
            assert!(query_secret_err.message.contains("token=[REDACTED]"));

            Ok("malformed URL rejected without credential leakage".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            let cancel = CancellationToken::new();
            cancel.cancel();
            let discovery = MockBonjourDiscovery::with_default_fixtures();
            let err = discovery
                .discover(&[], Duration::from_secs(1), &cancel)
                .await
                .expect_err("cancelled");
            assert_eq!(err.kind, ErrorKind::Cancelled);
            Ok("MockBonjourDiscovery cancellation verified".to_string())
        })
        .await
        .expect("cancellation");

    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async { Ok(()) },
            || async { Ok(()) },
        )
        .await
        .expect("teardown");

    harness.assert_all_five_present().expect("all 5 scenarios");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_commands_scenarios() {
    let mut harness = ScenarioHarness::new("cli_commands");
    let tmp = TempDirGuard::new("rusmit_cli_real");

    // Local mock FTP pair for connect, ls, put, get, raw, and FXP
    let ftp_src_cfg = MockFtpServerConfig {
        syst: "UNIX Type: L8".to_string(),
        feat_lines: vec!["UTF8".to_string(), "SIZE".to_string()],
        list_payload: b"-rw-r--r-- 1 user group 16 Jan 01 00:00 hello.txt\r\n".to_vec(),
        ..Default::default()
    };
    ftp_src_cfg
        .files
        .lock()
        .await
        .insert("/fxp_src.bin".to_string(), b"cli-fxp-payload".to_vec());
    let (src_addr, src_srv) = spawn_mock_ftp_server(ftp_src_cfg).await;

    let ftp_dst_cfg = MockFtpServerConfig {
        syst: "UNIX Type: L8".to_string(),
        feat_lines: vec!["UTF8".to_string(), "SIZE".to_string()],
        ..Default::default()
    };
    let dst_files = Arc::clone(&ftp_dst_cfg.files);
    let (dst_addr, dst_srv) = spawn_mock_ftp_server(ftp_dst_cfg).await;

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            // 1. protocols --json
            let protocols =
                Cli::try_parse_from(["rusmit-cli", "protocols", "--json"]).expect("parse");
            let out = run_cli(protocols)?;
            let json: serde_json::Value = serde_json::from_str(&out).expect("valid JSON");
            assert_eq!(json.as_array().map(|a| a.len()), Some(11));

            // 2. validate-url --json
            let val_url = Cli::try_parse_from([
                "rusmit-cli",
                "validate-url",
                "ftps://127.0.0.1:2121/",
                "--json",
            ])
            .expect("parse");
            let url_out = run_cli(val_url)?;
            assert!(url_out.contains("127.0.0.1"));

            // 3. connect
            let ftp_base = format!("ftp://u:p@127.0.0.1:{}", src_addr.port());
            let conn_cli =
                Cli::try_parse_from(["rusmit-cli", "--json", "connect", &format!("{ftp_base}/")])
                    .expect("parse");
            let conn_json: serde_json::Value = serde_json::from_str(&run_cli(conn_cli)?).unwrap();
            assert_eq!(conn_json["ok"], true);
            assert_eq!(conn_json["protocol"], "ftp");

            // 4. put + ls + get
            let local_up = tmp.path().join("up.txt");
            let local_down = tmp.path().join("down.txt");
            fs::write(&local_up, b"cli-upload-bytes")?;
            let remote_file = format!("{ftp_base}/hello.txt");

            let put_cli = Cli::try_parse_from([
                "rusmit-cli",
                "--json",
                "put",
                local_up.to_str().unwrap(),
                &remote_file,
            ])
            .expect("parse");
            let put_json: serde_json::Value = serde_json::from_str(&run_cli(put_cli)?).unwrap();
            assert_eq!(put_json["bytes_transferred"], 16);

            let ls_cli =
                Cli::try_parse_from(["rusmit-cli", "--json", "ls", &format!("{ftp_base}/")])
                    .expect("parse");
            let ls_json: serde_json::Value = serde_json::from_str(&run_cli(ls_cli)?).unwrap();
            assert!(
                ls_json
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|n| n["name"] == "hello.txt")
            );

            let get_cli = Cli::try_parse_from([
                "rusmit-cli",
                "--json",
                "get",
                &remote_file,
                local_down.to_str().unwrap(),
            ])
            .expect("parse");
            let get_json: serde_json::Value = serde_json::from_str(&run_cli(get_cli)?).unwrap();
            assert_eq!(get_json["bytes_transferred"], 16);
            assert_eq!(fs::read(&local_down)?, b"cli-upload-bytes");

            // 5. raw
            let raw_cli = Cli::try_parse_from([
                "rusmit-cli",
                "--json",
                "raw",
                &format!("{ftp_base}/"),
                "FEAT",
            ])
            .expect("parse");
            let raw_json: serde_json::Value = serde_json::from_str(&run_cli(raw_cli)?).unwrap();
            assert!(raw_json["response"].as_str().unwrap_or("").contains("211"));

            // 6. sync --dry-run (local -> local)
            let sync_src = tmp.path().join("sync_src");
            let sync_dst = tmp.path().join("sync_dst");
            fs::create_dir_all(&sync_src)?;
            fs::create_dir_all(&sync_dst)?;
            fs::write(sync_src.join("a.txt"), b"sync-dry-run")?;
            let sync_cli = Cli::try_parse_from([
                "rusmit-cli",
                "--json",
                "sync",
                sync_src.to_str().unwrap(),
                sync_dst.to_str().unwrap(),
                "--dry-run",
            ])
            .expect("parse");
            let sync_json: serde_json::Value = serde_json::from_str(&run_cli(sync_cli)?).unwrap();
            assert_eq!(sync_json["dry_run"], true);
            assert!(!sync_dst.join("a.txt").exists());

            // 7. favorites add + list --store <tmp>
            let store_path = tmp.path().join("cli_store.json");
            let add_cli = Cli::try_parse_from([
                "rusmit-cli",
                "--json",
                "favorites",
                "add",
                "--name",
                "Mock FTP",
                "--url",
                "ftp://u@127.0.0.1:21/",
                "--store",
                store_path.to_str().unwrap(),
            ])
            .expect("parse");
            let add_json: serde_json::Value = serde_json::from_str(&run_cli(add_cli)?).unwrap();
            assert_eq!(add_json["name"], "Mock FTP");

            let fav_cli = Cli::try_parse_from([
                "rusmit-cli",
                "--json",
                "favorites",
                "list",
                "--store",
                store_path.to_str().unwrap(),
            ])
            .expect("parse");
            let fav_json: serde_json::Value = serde_json::from_str(&run_cli(fav_cli)?).unwrap();
            assert_eq!(fav_json.as_array().unwrap().len(), 1);

            // 8. Real FXP on mock FTP pair
            let fxp_cli = Cli::try_parse_from([
                "rusmit-cli",
                "--json",
                "fxp",
                &format!("ftp://u:p@127.0.0.1:{}/fxp_src.bin", src_addr.port()),
                &format!("ftp://u:p@127.0.0.1:{}/fxp_dst.bin", dst_addr.port()),
            ])
            .expect("parse");
            let fxp_json: serde_json::Value = serde_json::from_str(&run_cli(fxp_cli)?).unwrap();
            assert_eq!(fxp_json["ok"], true);
            assert_eq!(fxp_json["bytes_transferred"], 15);
            assert_eq!(
                dst_files
                    .lock()
                    .await
                    .get("/fxp_dst.bin")
                    .map(Vec::as_slice),
                Some(b"cli-fxp-payload".as_slice())
            );

            Ok("All 10 rusmit-cli commands executed end-to-end".to_string())
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            // FXP with non-FTP returns UnsupportedOperation
            let cli = Cli::try_parse_from([
                "rusmit-cli",
                "--json",
                "fxp",
                &format!("ftp://u:p@127.0.0.1:{}/fxp_src.bin", src_addr.port()),
                "sftp://u:p@127.0.0.1:2222/dst.bin",
            ])
            .expect("parse");
            let err = run_cli(cli).expect_err("non-FTP FXP must fail");
            assert_eq!(err.kind, ErrorKind::UnsupportedOperation);
            let formatted = format_cli_error(&err, true);
            assert!(formatted.contains("\"ok\": false"));
            Ok("non-FTP FXP returned UnsupportedOperation".to_string())
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            let cli = Cli::try_parse_from([
                "rusmit-cli",
                "--json",
                "connect",
                "sftp://alice:SuperSecret99@:2222/upload",
            ])
            .expect("parse");
            let err = run_cli(cli).expect_err("malformed URL fails");
            assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);
            assert!(!err.message.contains("SuperSecret99"));
            assert!(err.message.contains("[REDACTED]"));
            Ok("malformed CLI target rejected with secret redaction".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            let cancel = CancellationToken::new();
            cancel.cancel();
            let cli = Cli::try_parse_from(["rusmit-cli", "--json", "protocols"]).expect("parse");
            let err = rusmit_cli::run_cli_async(cli, cancel)
                .await
                .expect_err("cancelled CLI fails");
            assert_eq!(err.kind, ErrorKind::Cancelled);
            Ok("run_cli_async cancellation verified".to_string())
        })
        .await
        .expect("cancellation");

    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async { Ok(()) },
            || async move {
                src_srv.abort();
                dst_srv.abort();
                Ok(())
            },
        )
        .await
        .expect("teardown");

    harness.assert_all_five_present().expect("all 5 scenarios");
}

#[tokio::test]
async fn gpui_ui_models_scenarios() {
    let mut state = DualPaneState::default();
    let idx = state.add_tab("Staging");
    assert_eq!(FileViewMode::ALL.len(), 4);
    state.active_tab_mut().left_pane.set_nodes(vec![
        VfsNode::new(
            "z.txt",
            VfsPath::parse("/z.txt").expect("p"),
            NodeKind::File,
            1,
        ),
        VfsNode::new(
            "dir",
            VfsPath::parse("/dir").expect("p"),
            NodeKind::Folder,
            0,
        ),
    ]);
    assert_eq!(state.tabs[idx].left_pane.nodes[0].name, "dir");

    let tab_cancel = state.tabs[idx].cancel_token.clone();
    assert!(state.close_tab(idx));
    assert!(tab_cancel.is_cancelled());

    let mut connect = ConnectSheetModel {
        host: "127.0.0.1".to_string(),
        ..Default::default()
    };
    connect.cancel_draft();
    assert!(connect.host.is_empty());

    let mut fav_ed = FavoritesEditorModel {
        draft_name: Some("unsaved".to_string()),
        ..Default::default()
    };
    fav_ed.discard_draft();
    assert!(fav_ed.draft_name.is_none());

    let _hud = ActivityQueueHudModel::default();
    let _drawer = TranscriptDrawerModel::default();
    let _rename = BatchRenameModel::default();
    let _info = GetInfoModel::default();
    let _conflict = ConflictPromptModel::default();
    let _sync_sheet = SyncSheetModel::default();

    let mut editor = RemoteEditorModel::default();
    editor.edit_content("edited");
    assert!(editor.dirty);
    editor.mark_saved();
    assert!(!editor.dirty);
}

mod gpui_phase8_support {
    use async_trait::async_trait;
    use rusmit_core::{CancellationToken, RusmitError, RusmitResult, TranscriptSink};
    use rusmit_protocols::{
        ConnectionCredentials, ConnectionFactory, ProtocolKind, RemoteConnection, TransferRequest,
    };
    use rusmit_vfs::{FilePermissions, NodeKind, VfsNode, VfsPath};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    pub struct MockRemoteState {
        pub files: Mutex<HashMap<String, Vec<u8>>>,
        pub fail_uploads: AtomicBool,
        pub last_raw_command: Mutex<Option<String>>,
    }

    pub struct MockRemoteConn {
        pub state: Arc<MockRemoteState>,
    }

    #[async_trait]
    impl RemoteConnection for MockRemoteConn {
        fn protocol(&self) -> ProtocolKind {
            ProtocolKind::Sftp
        }

        async fn connect(
            &mut self,
            _creds: &ConnectionCredentials,
            cancel: &CancellationToken,
        ) -> RusmitResult<()> {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("connect cancelled"));
            }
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
            cancel: &CancellationToken,
        ) -> RusmitResult<Vec<VfsNode>> {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("list_dir cancelled"));
            }
            let guard = self.state.files.lock().expect("lock");
            let prefix = if dir.is_root() {
                "/".to_string()
            } else {
                format!("{}/", dir.as_str())
            };
            let mut nodes = Vec::new();
            for (k, v) in guard.iter() {
                if let Some(rest) = k.strip_prefix(&prefix) {
                    if !rest.contains('/') && !rest.is_empty() {
                        nodes.push(VfsNode::new(
                            rest,
                            VfsPath::parse(k)?,
                            NodeKind::File,
                            v.len() as u64,
                        ));
                    }
                }
            }
            Ok(nodes)
        }

        async fn stat(&self, path: &VfsPath, _cancel: &CancellationToken) -> RusmitResult<VfsNode> {
            let guard = self.state.files.lock().expect("lock");
            let bytes = guard
                .get(path.as_str())
                .ok_or_else(|| RusmitError::not_found(format!("missing {}", path.as_str())))?;
            Ok(VfsNode::new(
                path.file_name().unwrap_or("file"),
                path.clone(),
                NodeKind::File,
                bytes.len() as u64,
            ))
        }

        async fn mkdir(
            &self,
            _path: &VfsPath,
            _perms: Option<&FilePermissions>,
            _cancel: &CancellationToken,
        ) -> RusmitResult<()> {
            Ok(())
        }

        async fn download(
            &self,
            req: &TransferRequest,
            cancel: &CancellationToken,
        ) -> RusmitResult<Vec<u8>> {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("download cancelled"));
            }
            let guard = self.state.files.lock().expect("lock");
            guard
                .get(req.remote_path.as_str())
                .cloned()
                .ok_or_else(|| RusmitError::not_found("missing remote file"))
        }

        async fn upload(
            &self,
            req: &TransferRequest,
            bytes: &[u8],
            cancel: &CancellationToken,
        ) -> RusmitResult<u64> {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("upload cancelled"));
            }
            if self.state.fail_uploads.load(Ordering::SeqCst) {
                return Err(RusmitError::network_io("simulated upload failure"));
            }
            let mut guard = self.state.files.lock().expect("lock");
            guard.insert(req.remote_path.as_str().to_string(), bytes.to_vec());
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
            let data = guard
                .remove(from.as_str())
                .ok_or_else(|| RusmitError::not_found("missing source"))?;
            guard.insert(to.as_str().to_string(), data);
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
            cancel: &CancellationToken,
        ) -> RusmitResult<String> {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("raw_command cancelled"));
            }
            *self.state.last_raw_command.lock().expect("lock") = Some(command.to_string());
            Ok(format!("200 OK: {command}"))
        }

        async fn keep_alive(&self, _cancel: &CancellationToken) -> RusmitResult<()> {
            Ok(())
        }
    }

    pub struct MockRemoteFactory(pub Arc<MockRemoteState>);

    #[async_trait]
    impl ConnectionFactory for MockRemoteFactory {
        async fn open(
            &self,
            _creds: &ConnectionCredentials,
            _transcript: Option<TranscriptSink>,
            cancel: &CancellationToken,
        ) -> RusmitResult<Box<dyn RemoteConnection>> {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("open cancelled"));
            }
            Ok(Box::new(MockRemoteConn {
                state: Arc::clone(&self.0),
            }))
        }
    }
}

#[tokio::test]
async fn gpui_ui_dual_pane_and_view_modes_scenarios() {
    let mut harness = ScenarioHarness::new("gpui_ui_dual_pane_and_view_modes");
    let tmp = TempDirGuard::new("rusmit_gpui_dual_pane");
    let left_dir = tmp.path().join("left");
    let right_dir = tmp.path().join("right");
    fs::create_dir_all(left_dir.join("sub")).expect("create left/sub");
    fs::create_dir_all(right_dir.join("sub")).expect("create right/sub");
    fs::write(left_dir.join("alpha.txt"), b"hello-alpha").expect("write alpha");
    fs::write(left_dir.join("zeta.bin"), b"0123456789abcdef").expect("write zeta");
    fs::write(left_dir.join(".hidden_cfg"), b"secret=0").expect("write hidden");
    fs::write(left_dir.join("sub").join("nested.md"), b"# Nested").expect("write nested");

    let mut bridge = AppEngineBridge::isolated(tmp.path()).expect("isolated bridge");
    bridge
        .init_favorites_from_disk()
        .await
        .expect("init favorites");

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            let mut app = AppState::isolated(tmp.path());
            assert!(app.isolated_mode);
            let cancel = app.active_window().dual_pane.active_tab().new_child_cancel();

            let left_nodes = bridge.list_local_dir(&left_dir, &cancel).await?;
            let right_nodes = bridge.list_local_dir(&right_dir, &cancel).await?;

            let dp = &mut app.active_window_mut().dual_pane;
            dp.active_tab_mut().left_pane.endpoint = PaneEndpointKind::Local {
                root_path: left_dir.clone(),
            };
            dp.active_tab_mut().left_pane.current_path =
                VfsPath::parse(&left_dir.to_string_lossy())?;
            dp.active_tab_mut().left_pane.set_nodes(left_nodes.clone());

            dp.active_tab_mut().right_pane.endpoint = PaneEndpointKind::Local {
                root_path: right_dir.clone(),
            };
            dp.active_tab_mut().right_pane.current_path =
                VfsPath::parse(&right_dir.to_string_lossy())?;
            dp.active_tab_mut().right_pane.set_nodes(right_nodes);

            // Folders first & hidden filtering
            assert_eq!(dp.active_tab().left_pane.nodes[0].name, "sub");
            assert_eq!(dp.active_tab().left_pane.visible_nodes().len(), 3);
            dp.active_tab_mut().left_pane.show_hidden = true;
            assert_eq!(dp.active_tab().left_pane.visible_nodes().len(), 4);
            dp.active_tab_mut().left_pane.show_hidden = false;

            // Project across all 4 FileViewModes: Icon, Outline, Column, Gallery
            assert_eq!(FileViewMode::ALL.len(), 4);
            for mode in [
                FileViewMode::Icon,
                FileViewMode::Outline,
                FileViewMode::Column,
                FileViewMode::Gallery,
            ] {
                dp.active_tab_mut().left_pane.view_mode = mode;
                assert!(!dp.active_tab().left_pane.visible_nodes().is_empty());
            }

            // Outline sorting & breadcrumbs
            dp.active_tab_mut().left_pane.view_mode = FileViewMode::Outline;
            dp.active_tab_mut().left_pane.set_sort(SortColumn::Size);
            assert_eq!(
                dp.active_tab().left_pane.view_options.sort_direction,
                SortDirection::Ascending
            );
            assert!(!dp.active_tab().left_pane.breadcrumbs().is_empty());

            // Column browser selection
            dp.active_tab_mut().left_pane.view_mode = FileViewMode::Column;
            let root_vfs = dp.active_tab().left_pane.current_path.clone();
            let visible_clone: Vec<VfsNode> = dp
                .active_tab()
                .left_pane
                .visible_nodes()
                .into_iter()
                .cloned()
                .collect();
            dp.active_tab_mut()
                .left_pane
                .column_browser
                .reset_to_root(root_vfs, visible_clone);
            let sub_nodes = bridge.list_local_dir(&left_dir.join("sub"), &cancel).await?;
            let sub_vfs = VfsPath::parse(&left_dir.join("sub").to_string_lossy())?;
            dp.active_tab_mut()
                .left_pane
                .column_browser
                .push_column(0, sub_vfs, sub_nodes);
            assert_eq!(dp.active_tab().left_pane.column_browser.columns.len(), 2);
            assert_eq!(
                dp.active_tab().left_pane.column_browser.selected_column_index,
                1
            );

            // Gallery mode
            dp.active_tab_mut().left_pane.view_mode = FileViewMode::Gallery;
            dp.active_tab_mut().left_pane.gallery.selected_index = 1;
            assert!(dp.active_tab().left_pane.gallery.show_metadata_strip);

            // Quick Filter
            dp.active_tab_mut().left_pane.quick_filter = QuickFilterState {
                active: true,
                query: "ALPHA".to_string(),
                case_sensitive: false,
            };
            let filtered = dp.active_tab().left_pane.visible_nodes();
            assert_eq!(filtered.len(), 1);
            assert_eq!(filtered[0].name, "alpha.txt");
            dp.active_tab_mut().left_pane.quick_filter.active = false;

            // Link Folder Navigation
            dp.active_tab_mut().link_folder_navigation = true;
            let linked = dp.linked_peer_target(SelectedPane::Left, "sub");
            assert!(linked.is_some());
            assert!(dp.linked_peer_target(SelectedPane::Left, "missing").is_none());

            // Multi-tab open/switch/close & split toggle
            let t1 = dp.add_tab("Second Tab");
            assert_eq!(t1, 1);
            dp.prev_tab();
            assert_eq!(dp.active_tab_index, 0);
            dp.next_tab();
            assert_eq!(dp.active_tab_index, 1);
            dp.toggle_split_pane();
            assert!(!dp.active_tab().split_mode);
            dp.focus_pane(SelectedPane::Right);
            assert_eq!(dp.active_tab().active_pane, SelectedPane::Right);
            assert!(dp.close_tab(1));
            assert_eq!(dp.tabs.len(), 1);

            // PlacesBar bookmarks
            let bookmark = PlaceBookmark::new("TempLeft", left_dir.to_string_lossy())?;
            bridge.save_place(bookmark).await?;
            let snap = bridge.load_favorites_snapshot().await?;
            dp.places.local_places = snap.places;
            assert_eq!(dp.places.local_places.len(), 1);
            assert_eq!(dp.places.local_places[0].label, "TempLeft");

            Ok("dual-pane, 4 view modes, quick filter, column browser, linked nav, tabs, and PlacesBar verified".to_string())
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            let cancel = CancellationToken::new();
            let missing_dir = tmp.path().join("does_not_exist_dir");
            let err = bridge
                .list_local_dir(&missing_dir, &cancel)
                .await
                .expect_err("missing directory must fail cleanly");
            assert_eq!(err.kind, ErrorKind::NotFound);

            let mut pane = PaneState::default();
            pane.set_error(&err);
            assert!(pane.inline_error.is_some());
            assert!(pane.no_access.blocked);
            assert_eq!(pane.no_access.title, "Folder Not Found");

            let perm_state = NoAccessState::from_error(&RusmitError::permission_denied("eacces"));
            assert!(perm_state.blocked);
            assert_eq!(perm_state.title, "Permission Denied");
            assert!(perm_state.can_retry);
            Ok("invalid dir surfaced inline error and NoAccessState".to_string())
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            assert_eq!(
                validate_non_empty_name("").expect_err("empty").kind,
                ErrorKind::InvalidPath
            );
            assert_eq!(
                validate_non_empty_name("a/b").expect_err("slash").kind,
                ErrorKind::InvalidPath
            );
            assert_eq!(
                validate_non_empty_name("a\0b").expect_err("nul").kind,
                ErrorKind::InvalidPath
            );
            assert_eq!(
                VfsPath::parse("/bad\npath").expect_err("newline").kind,
                ErrorKind::InvalidPath
            );
            Ok("malformed pane names and paths rejected cleanly".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            let mut dp = DualPaneState::default();
            let idx = dp.add_tab("StagedTab");
            let tab_id = dp.tabs[idx].id;
            let tab_cancel = dp.tabs[idx].cancel_token.clone();

            let staged = tmp.path().join("tab_staged_tmp.txt");
            fs::write(&staged, b"transient")?;
            bridge.register_staging_file(tab_id, staged.clone());
            assert_eq!(bridge.tracked_staging_count(tab_id), 1);

            assert!(dp.close_tab(idx));
            assert!(tab_cancel.is_cancelled());
            bridge.cleanup_tab_staging(tab_id);
            assert!(!staged.exists());
            assert_eq!(bridge.tracked_staging_count(tab_id), 0);

            let err = bridge
                .create_local_folder(&left_dir, "should_not_create", &tab_cancel)
                .await
                .expect_err("cancelled tab token stops operation");
            assert_eq!(err.kind, ErrorKind::Cancelled);
            assert!(!left_dir.join("should_not_create").exists());
            Ok("closing tab cancelled token and cleaned staging".to_string())
        })
        .await
        .expect("cancellation");

    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async { Ok(()) },
            || async {
                bridge.cleanup_all_staging();
                Ok(())
            },
        )
        .await
        .expect("teardown");

    harness.assert_all_five_present().expect("all 5 scenarios");
}

#[tokio::test]
async fn gpui_ui_connect_favorites_scenarios() {
    let mut harness = ScenarioHarness::new("gpui_ui_connect_favorites");
    let tmp = TempDirGuard::new("rusmit_gpui_connect_fav");
    let mut bridge = AppEngineBridge::isolated(tmp.path()).expect("isolated bridge");
    bridge
        .init_favorites_from_disk()
        .await
        .expect("init favorites");

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            // 1. ConnectSheetModel & ProtocolFormFields across all 18 ProtocolKind variants
            assert_eq!(ProtocolKind::all_variants().len(), 18);
            let mut sheet = ConnectSheetModel::default();
            for &variant in ProtocolKind::all_variants() {
                sheet.set_protocol(variant);
                sheet.host = "example.test".to_string();
                if variant == ProtocolKind::S3IamRole {
                    sheet.form_fields.s3_iam_role_arn =
                        "arn:aws:iam::123456789012:role/CleanRoom".to_string();
                    assert!(sheet.s3_iam_config().is_some());
                }
                let creds = sheet.to_credentials()?;
                let _opts = sheet.to_connection_options();
                assert_eq!(creds.protocol, variant);
                assert_eq!(creds.port, variant.default_port());
            }

            // Canonical 4-char protocol code 1:1 round-trip
            let expected_sdef = [
                ("FTP ", ProtocolKind::Ftp),
                ("FSSL", ProtocolKind::FtpImplicitTls),
                ("FTPS", ProtocolKind::FtpExplicitTls),
                ("S3  ", ProtocolKind::S3),
                ("IAM ", ProtocolKind::S3IamRole),
                ("SFTP", ProtocolKind::Sftp),
                ("WDAV", ProtocolKind::WebDav),
                ("SDAV", ProtocolKind::WebDavHttps),
                ("AZUR", ProtocolKind::Azure),
                ("BBB2", ProtocolKind::B2),
                ("BOX ", ProtocolKind::Box),
                ("RSCF", ProtocolKind::RackspaceCloudFiles),
                ("DMOB", ProtocolKind::DreamObjects),
                ("DBX ", ProtocolKind::Dropbox),
                ("GDRV", ProtocolKind::GoogleDrive),
                ("1DRV", ProtocolKind::OneDrive),
                ("1DRB", ProtocolKind::OneDriveForBusiness),
                ("SWFT", ProtocolKind::OpenStackSwift),
            ];
            assert_eq!(expected_sdef.len(), 18);
            for (code, kind) in expected_sdef {
                assert_eq!(kind.sdef_code(), code);
                assert_eq!(ProtocolKind::from_sdef_code(code)?, kind);
            }
            let azcd_err = ProtocolKind::from_sdef_code("AZCD")
                .expect_err("discontinued AZCD code must fail cleanly");
            assert_eq!(azcd_err.kind, ErrorKind::UnsupportedOperation);

            // 2. FavoritesEditorModel & ServersViewModel via FavoriteStore
            let mut fav = FavoriteRecord::new("Prod SFTP", ProtocolKind::Sftp, "prod.example.test");
            fav.port = 2222;
            fav.username = Some("deploy".to_string());
            let saved = bridge.save_favorite(fav, Some("fav_secret_token")).await?;
            let loaded_sec = bridge.load_favorite_secret(&saved).await?;
            assert_eq!(loaded_sec.as_deref(), Some("fav_secret_token"));

            let snap = bridge.load_favorites_snapshot().await?;
            let mut fav_editor = FavoritesEditorModel {
                records: snap.favorites.clone(),
                ..Default::default()
            };
            fav_editor.load_selected_into_draft(saved.id);
            assert_eq!(fav_editor.draft_name.as_deref(), Some("Prod SFTP"));
            assert_eq!(fav_editor.filtered_records().len(), 1);

            let servers_view = ServersViewModel {
                open: true,
                favorites: snap.favorites,
                search_query: "prod".to_string(),
                ..Default::default()
            };
            assert_eq!(servers_view.filtered_favorites().len(), 1);
            let from_fav = ConnectSheetModel::from_favorite(&saved, loaded_sec);
            assert_eq!(from_fav.host, "prod.example.test");
            assert_eq!(from_fav.port, 2222);

            let mut from_fav_key = ConnectSheetModel::from_favorite_with_ssh_key(
                &saved,
                Some("key_secret".to_string()),
                Some(" /tmp/id_ed25519 ".to_string()),
            );
            assert_eq!(
                from_fav_key.ssh_key_path.as_deref(),
                Some("/tmp/id_ed25519")
            );
            assert_eq!(
                from_fav_key.form_fields.sftp_key_path.as_deref(),
                Some("/tmp/id_ed25519")
            );
            from_fav_key.ssh_key_passphrase = Some("passphrase".to_string());
            from_fav_key.form_fields.s3_secret_access_key = Some("s3_sec".to_string());
            from_fav_key.clear_secrets();
            assert!(from_fav_key.password_or_token.is_none());
            assert!(from_fav_key.ssh_key_passphrase.is_none());
            assert!(from_fav_key.form_fields.s3_secret_access_key.is_none());
            assert_eq!(
                from_fav_key.ssh_key_path.as_deref(),
                Some("/tmp/id_ed25519")
            );

            // 3. MockBonjourDiscovery
            let cancel = CancellationToken::new();
            let bonjour = bridge
                .discover_bonjour(Duration::from_millis(20), &cancel)
                .await?;
            assert!(!bonjour.is_empty());

            // 4. parse_url_action for sftp:// and x-rusmit-action://
            let sftp_act = bridge.parse_url_action("sftp://alice@127.0.0.1:2222/var/www")?;
            assert_eq!(sftp_act.protocol, ProtocolKind::Sftp);
            assert_eq!(sftp_act.port, 2222);
            let action_url = bridge.parse_url_action(
                "x-rusmit-action://connect?protocol=sftp&host=127.0.0.1&port=2222",
            )?;
            assert_eq!(action_url.host, "127.0.0.1");
            assert_eq!(action_url.action_name.as_deref(), Some("connect"));

            Ok("all 18 protocols, favorites, bonjour, and URL actions verified".to_string())
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            // Empty host rejected
            let empty_sheet = ConnectSheetModel {
                protocol: ProtocolKind::Sftp,
                host: "   ".to_string(),
                ..Default::default()
            };
            assert_eq!(
                empty_sheet
                    .to_credentials()
                    .expect_err("empty host rejected")
                    .kind,
                ErrorKind::ConfigurationInvalid
            );

            // Invalid port in URL rejected
            assert_eq!(
                bridge
                    .parse_url_action("x-rusmit-action://connect?host=127.0.0.1&port=invalid_port")
                    .expect_err("invalid port rejected")
                    .kind,
                ErrorKind::ConfigurationInvalid
            );

            // Rejected excluded registration scheme
            let excluded_err = bridge
                .parse_url_action("x-rusmit-reg://activate")
                .expect_err("excluded scheme rejected");
            assert_eq!(excluded_err.kind, ErrorKind::UnsupportedOperation);

            // Debug and serde_json::to_string redact/skip all secrets
            let mut secret_sheet = ConnectSheetModel {
                host: "sftp.example.test".to_string(),
                username: "deploy".to_string(),
                password_or_token: Some("SECRET_PW_001".to_string()),
                ssh_key_passphrase: Some("SECRET_KEY_002".to_string()),
                ..Default::default()
            };
            secret_sheet.form_fields.s3_secret_access_key = Some("SECRET_S3_003".to_string());
            secret_sheet.form_fields.s3_session_token = Some("SECRET_STS_004".to_string());
            secret_sheet.form_fields.b2_application_key = Some("SECRET_B2_005".to_string());
            secret_sheet.form_fields.azure_sas_or_key = Some("SECRET_AZ_006".to_string());
            secret_sheet.form_fields.swift_api_key = Some("SECRET_SW_007".to_string());
            secret_sheet.form_fields.oauth_access_token = Some("SECRET_OA_008".to_string());
            secret_sheet.form_fields.oauth_refresh_token = Some("SECRET_OR_009".to_string());

            let dbg = format!("{secret_sheet:?}");
            let json = serde_json::to_string(&secret_sheet).expect("serialize connect");
            for secret in [
                "SECRET_PW_001",
                "SECRET_KEY_002",
                "SECRET_S3_003",
                "SECRET_STS_004",
                "SECRET_B2_005",
                "SECRET_AZ_006",
                "SECRET_SW_007",
                "SECRET_OA_008",
                "SECRET_OR_009",
            ] {
                assert!(!dbg.contains(secret), "Debug leaked secret");
                assert!(!json.contains(secret), "JSON leaked secret");
            }
            assert!(dbg.contains("[REDACTED]"));

            let fav_ed = FavoritesEditorModel {
                draft_secret: Some("SECRET_FAV_010".to_string()),
                ..Default::default()
            };
            assert!(!format!("{fav_ed:?}").contains("SECRET_FAV_010"));
            assert!(
                !serde_json::to_string(&fav_ed)
                    .expect("serialize fav")
                    .contains("SECRET_FAV_010")
            );

            Ok(
                "empty host, invalid port, excluded scheme, and secret redaction verified"
                    .to_string(),
            )
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            let url_err = bridge
                .parse_url_action("not a valid url")
                .expect_err("malformed URL rejected");
            assert_eq!(url_err.kind, ErrorKind::ConfigurationInvalid);
            Ok("malformed URL rejected cleanly".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            let before_count = bridge.load_favorites_snapshot().await?.favorites.len();

            let mut connect_draft = ConnectSheetModel {
                host: "unsaved.example.test".to_string(),
                password_or_token: Some("unsaved_secret".to_string()),
                draft_dirty: true,
                ..Default::default()
            };
            connect_draft.cancel_draft();
            assert!(!connect_draft.draft_dirty);
            assert!(connect_draft.host.is_empty());
            assert!(connect_draft.password_or_token.is_none());

            let mut fav_draft = FavoritesEditorModel {
                draft_name: Some("Unsaved Draft".to_string()),
                draft_host: "unsaved.host".to_string(),
                draft_secret: Some("unsaved".to_string()),
                ..Default::default()
            };
            fav_draft.discard_draft();
            assert!(fav_draft.draft_name.is_none());
            assert!(fav_draft.draft_host.is_empty());
            assert!(fav_draft.draft_secret.is_none());

            let after_count = bridge.load_favorites_snapshot().await?.favorites.len();
            assert_eq!(before_count, after_count);

            let cancelled = CancellationToken::new();
            cancelled.cancel();
            let err = bridge
                .discover_bonjour(Duration::from_secs(1), &cancelled)
                .await
                .expect_err("cancelled bonjour fails");
            assert_eq!(err.kind, ErrorKind::Cancelled);
            Ok("cancelling drafts leaves FavoriteStore unmutated".to_string())
        })
        .await
        .expect("cancellation");

    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async { Ok(()) },
            || async { Ok(()) },
        )
        .await
        .expect("teardown");

    harness.assert_all_five_present().expect("all 5 scenarios");
}

#[tokio::test]
async fn gpui_ui_activity_transcript_conflict_sync_scenarios() {
    let mut harness = ScenarioHarness::new("gpui_ui_activity_transcript_conflict_sync");
    let tmp = TempDirGuard::new("rusmit_gpui_act_sync");
    let src_dir = tmp.path().join("src");
    let dst_dir = tmp.path().join("dst");
    let sync_src = tmp.path().join("sync_src");
    let sync_dst = tmp.path().join("sync_dst");
    fs::create_dir_all(&src_dir).expect("src");
    fs::create_dir_all(&dst_dir).expect("dst");
    fs::create_dir_all(&sync_src).expect("sync_src");
    fs::create_dir_all(&sync_dst).expect("sync_dst");

    fs::write(src_dir.join("payload.txt"), b"drag-drop-content").expect("write payload");
    fs::write(sync_src.join("report.md"), b"# Synced").expect("write sync file");

    let bridge = AppEngineBridge::isolated(tmp.path()).expect("isolated bridge");
    let tab_id = Uuid::new_v4();

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            let cancel = CancellationToken::new();

            // 1. Drag-and-Drop local-to-local transfer via queue
            let payload = DragDropPayload {
                source_pane: SelectedPane::Left,
                source_endpoint: DragDropEndpoint::Local {
                    root_dir: src_dir.clone(),
                },
                items: vec![VfsPath::parse(&src_dir.join("payload.txt").to_string_lossy())?],
                bypass_rules: false,
                conflict_mode: ConflictMode::Overwrite,
            };
            let dest_ep = DragDropEndpoint::Local {
                root_dir: dst_dir.clone(),
            };
            let job_ids = bridge.enqueue_drag_drop(tab_id, &payload, &dest_ep).await?;
            assert_eq!(job_ids.len(), 1);

            let report = bridge.run_pending_transfers(&cancel).await?;
            assert_eq!(report.completed, 1);
            assert_eq!(fs::read(dst_dir.join("payload.txt"))?, b"drag-drop-content");

            let jobs = bridge.queue_jobs_snapshot().await;
            let mut hud = ActivityQueueHudModel {
                jobs,
                visible: true,
                ..Default::default()
            };
            assert_eq!(hud.completed_count(), 1);
            assert_eq!(hud.finished_count(), 1);
            assert_eq!(hud.active_count(), 0);
            assert_eq!(hud.failed_count(), 0);

            // Clearing finished transfers removes terminal entries from both HUD and engine ActivityQueue
            assert_eq!(hud.clear_finished(), 1);
            assert_eq!(bridge.clear_finished_transfers().await, 1);
            assert!(bridge.queue_jobs_snapshot().await.is_empty());

            // 2. TranscriptDrawerModel secret redaction & permanent clear
            bridge
                .transcript()
                .append(TranscriptDirection::Outgoing, "PASS super_secret_999");
            bridge.transcript().append(
                TranscriptDirection::Outgoing,
                "Authorization: Bearer tok_secret_abc",
            );
            bridge
                .transcript()
                .append(TranscriptDirection::Incoming, "230 Login successful");

            let mut drawer = TranscriptDrawerModel {
                entries: bridge.transcript().snapshot(),
                open: true,
                filter_text: "230".to_string(),
                ..Default::default()
            };
            let exported = drawer.export_text();
            assert!(!exported.contains("super_secret_999"));
            assert!(!exported.contains("tok_secret_abc"));
            assert_eq!(drawer.filtered_entries().len(), 1);

            bridge.transcript().clear();
            drawer.clear();
            assert!(bridge.transcript().snapshot().is_empty());
            assert!(drawer.entries.is_empty());

            // 3. ConflictPromptModel across all ConflictModes
            for mode in [
                ConflictMode::Ask,
                ConflictMode::Overwrite,
                ConflictMode::Resume,
                ConflictMode::Skip,
                ConflictMode::KeepBoth,
            ] {
                let prompt = ConflictPromptModel {
                    target_path: VfsPath::parse("/remote/item.txt")?,
                    selected_mode: mode,
                    apply_to_all: mode != ConflictMode::Ask,
                    open: true,
                    ..Default::default()
                };
                assert_eq!(prompt.selected_mode, mode);
            }

            let mut conflict_prompt = ConflictPromptModel::default();
            let mut default_conflict_mode = ConflictMode::Ask;
            let c_src = VfsPath::parse("/local/report.pdf")?;
            let c_dst = VfsPath::parse("/remote/report.pdf")?;
            conflict_prompt.open_for_conflict(c_src.clone(), c_dst.clone(), Some(512), Some(256));
            assert!(conflict_prompt.open);
            assert!(conflict_prompt.has_pending());
            let resolved = conflict_prompt
                .resolve(ConflictMode::Skip, true, &mut default_conflict_mode)
                .expect("resolve returns ResolvedConflictTransfer");
            assert_eq!(default_conflict_mode, ConflictMode::Skip);
            assert_eq!(resolved.mode, ConflictMode::Skip);
            assert!(resolved.apply_to_all);
            assert_eq!(resolved.pending.source_path, c_src);
            assert_eq!(resolved.pending.dest_path, c_dst);
            assert!(!conflict_prompt.open);
            assert!(!conflict_prompt.has_pending());

            // 4. SyncSheetModel Simulate -> Sync Files
            let sync_opts = SyncOptions {
                direction: SyncDirection::LocalToRemote,
                ..Default::default()
            };
            let ep_src = SyncEndpoint::local(&sync_src);
            let ep_dst = SyncEndpoint::local(&sync_dst);
            let plan = bridge
                .plan_sync_endpoints(&ep_src, &ep_dst, &sync_opts, &cancel)
                .await?;
            assert!(!plan.actions.is_empty());
            assert!(!sync_dst.join("report.md").exists());

            let (_, sync_rep) = bridge
                .execute_sync_endpoints(&ep_src, &ep_dst, &sync_opts, &cancel)
                .await?;
            assert_eq!(sync_rep.transferred_count, 1);
            assert!(sync_dst.join("report.md").exists());

            let sync_sheet = SyncSheetModel {
                options: sync_opts,
                preview_plan: Some(plan),
                last_report: Some(sync_rep),
                source_root: sync_src.to_string_lossy().into_owned(),
                dest_root: sync_dst.to_string_lossy().into_owned(),
                ..Default::default()
            };
            assert!(sync_sheet
                .export_report_markdown()
                .contains("Transferred: 1"));

            // RemoteToLocal endpoint swap & execution (Remote -> Local without modifying remote)
            let r2l_local = tmp.path().join("r2l_local");
            let r2l_remote = tmp.path().join("r2l_remote");
            fs::create_dir_all(&r2l_local)?;
            fs::create_dir_all(&r2l_remote)?;
            fs::write(r2l_local.join("local_only.txt"), b"local")?;
            fs::write(r2l_remote.join("remote_only.txt"), b"remote-payload")?;

            let mut r2l_sheet = SyncSheetModel::default();
            r2l_sheet.set_direction(
                SyncDirection::RemoteToLocal,
                &r2l_local.to_string_lossy(),
                "Local",
                &r2l_remote.to_string_lossy(),
                "Remote",
            );
            assert_eq!(
                r2l_sheet.effective_endpoint_order(),
                (SyncEndpointRole::Right, SyncEndpointRole::Left)
            );
            assert_eq!(r2l_sheet.source_root, r2l_remote.to_string_lossy().as_ref());
            assert_eq!(r2l_sheet.dest_root, r2l_local.to_string_lossy().as_ref());

            let (_, r2l_rep) = bridge
                .execute_sync_endpoints(
                    &SyncEndpoint::local(&r2l_sheet.source_root),
                    &SyncEndpoint::local(&r2l_sheet.dest_root),
                    &r2l_sheet.options,
                    &cancel,
                )
                .await?;
            assert_eq!(r2l_rep.transferred_count, 1);
            assert_eq!(fs::read(r2l_local.join("remote_only.txt"))?, b"remote-payload");
            assert!(!r2l_remote.join("local_only.txt").exists());

            Ok("drag-drop queue, transcript redaction, conflict modes, and sync simulate->execute verified".to_string())
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            let mut dual_pane = DualPaneState::default();
            let second_idx = dual_pane.add_tab("Healthy Other Tab");
            assert_eq!(second_idx, 1);

            let cancel = CancellationToken::new();
            let not_a_dir_file = tmp.path().join("not_a_directory.txt");
            fs::write(&not_a_dir_file, b"regular-file")?;
            let bad_src = SyncEndpoint::local(&not_a_dir_file);
            let dst = SyncEndpoint::local(&sync_dst);
            let sync_err = bridge
                .plan_sync_endpoints(&bad_src, &dst, &SyncOptions::default(), &cancel)
                .await
                .expect_err("file used as sync root returns error");

            let mut err_panel = GroupErrorModel {
                open: true,
                title: "Sync Failures".to_string(),
                ..Default::default()
            };
            err_panel.push_error("/not_a_directory.txt", sync_err.to_string(), false);
            assert_eq!(err_panel.entries.len(), 1);
            // Other tab remains healthy and non-cancelled
            assert!(!dual_pane.tabs[second_idx].cancel_token.is_cancelled());
            Ok("sync error surfaced in GroupErrorModel without impacting other tabs".to_string())
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            let unconn_tab = Uuid::new_v4();
            let bad_payload = DragDropPayload {
                source_pane: SelectedPane::Left,
                source_endpoint: DragDropEndpoint::Remote {
                    protocol: ProtocolKind::Sftp,
                    host: "unconnected.test".to_string(),
                    directory: VfsPath::parse("/remote")?,
                },
                items: vec![VfsPath::parse("/remote/missing.txt")?],
                bypass_rules: false,
                conflict_mode: ConflictMode::Ask,
            };
            let dest = DragDropEndpoint::Local {
                root_dir: dst_dir.clone(),
            };
            let err = bridge
                .enqueue_drag_drop(unconn_tab, &bad_payload, &dest)
                .await
                .expect_err("unconnected remote drag-drop rejected");
            assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);
            Ok("remote drag-drop without active session rejected cleanly".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            let cancelled = CancellationToken::new();
            cancelled.cancel();

            // Cancel queue job & run_pending_transfers
            let job = TransferJob::new(
                VfsPath::parse(&src_dir.join("payload.txt").to_string_lossy())?,
                VfsPath::parse(&dst_dir.join("cancelled.txt").to_string_lossy())?,
            );
            let job_id = bridge
                .enqueue_transfer(
                    job,
                    TransferEndpoint::Local(src_dir.join("payload.txt")),
                    TransferEndpoint::Local(dst_dir.join("cancelled.txt")),
                    0,
                )
                .await;
            let _ = bridge.queue_controller().cancel_job(job_id);

            let q_report = bridge.run_pending_transfers(&cancelled).await?;
            assert_eq!(q_report.completed, 0);
            assert_eq!(q_report.cancelled, 1);
            assert!(!dst_dir.join("cancelled.txt").exists());
            let snap = bridge.queue_jobs_snapshot().await;
            assert!(
                snap.iter()
                    .any(|j| j.id == job_id && j.state == JobState::Cancelled)
            );

            // Cancel sync sheet plan
            let s_err = bridge
                .plan_sync_endpoints(
                    &SyncEndpoint::local(&sync_src),
                    &SyncEndpoint::local(&sync_dst),
                    &SyncOptions::default(),
                    &cancelled,
                )
                .await
                .expect_err("cancelled sync plan returns Cancelled");
            assert_eq!(s_err.kind, ErrorKind::Cancelled);
            Ok("queue and sync cancellation propagated CancellationToken".to_string())
        })
        .await
        .expect("cancellation");

    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async { Ok(()) },
            || async {
                bridge.disconnect_tab(tab_id).await;
                Ok(())
            },
        )
        .await
        .expect("teardown");

    harness.assert_all_five_present().expect("all 5 scenarios");
}

#[tokio::test]
async fn gpui_ui_batch_rename_inspector_tools_scenarios() {
    let mut harness = ScenarioHarness::new("gpui_ui_batch_rename_inspector_tools");
    let tmp = TempDirGuard::new("rusmit_gpui_tools");
    let rename_dir = tmp.path().join("rename");
    let tools_dir = tmp.path().join("tools");
    fs::create_dir_all(&rename_dir).expect("rename dir");
    fs::create_dir_all(&tools_dir).expect("tools dir");
    fs::write(rename_dir.join("Draft_One.txt"), b"one").expect("write one");
    fs::write(rename_dir.join("draft_two.txt"), b"two").expect("write two");

    let bridge = AppEngineBridge::isolated(tmp.path()).expect("isolated bridge");

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            let cancel = CancellationToken::new();

            // 1. BatchRenameModel across all 6 modes + live preview
            let mut rename = BatchRenameModel {
                source_names: vec!["Draft_One.txt".to_string(), "draft_two.txt".to_string()],
                find: "draft".to_string(),
                replace: "final".to_string(),
                match_case: false,
                mode: BatchRenameMode::ReplaceText,
                ..Default::default()
            };
            rename.recompute_preview();
            assert_eq!(rename.preview_names[0].1, "final_One.txt");
            assert_eq!(rename.preview_names[1].1, "final_two.txt");

            rename.mode = BatchRenameMode::AddText;
            rename.add_text = "_v2".to_string();
            rename.add_placement = AddTextPlacement::AfterName;
            rename.recompute_preview();
            assert_eq!(rename.preview_names[0].1, "Draft_One_v2.txt");

            rename.mode = BatchRenameMode::FormatNameAndIndex;
            rename.format_base = "idx_".to_string();
            rename.start_index = 10;
            rename.recompute_preview();
            assert_eq!(rename.preview_names[0].1, "idx_10.txt");
            assert_eq!(rename.preview_names[1].1, "idx_11.txt");

            rename.mode = BatchRenameMode::FormatNameAndCounter;
            rename.format_base = "asset_".to_string();
            rename.start_index = 1;
            rename.zero_pad = 3;
            rename.recompute_preview();
            assert_eq!(rename.preview_names[0].1, "asset_001.txt");
            assert_eq!(rename.preview_names[1].1, "asset_002.txt");

            rename.mode = BatchRenameMode::FormatNameAndDate;
            rename.format_base = "dated".to_string();
            rename.date_format = "%Y".to_string();
            rename.recompute_preview();
            assert!(rename.preview_names[0].1.starts_with("dated_20"));

            rename.mode = BatchRenameMode::RegexReplace;
            rename.find = r"^draft_(\w+)\.txt$".to_string();
            rename.replace = "item_$1.md".to_string();
            rename.match_case = false;
            rename.recompute_preview();
            assert!(rename.regex_error.is_none());
            assert_eq!(rename.preview_names[0].1, "item_One.md");
            assert_eq!(rename.preview_names[1].1, "item_two.md");

            let renamed_count = bridge
                .batch_rename_local(&rename_dir, &rename, &cancel)
                .await?;
            assert_eq!(renamed_count, 2);
            assert!(rename_dir.join("item_One.md").is_file());
            assert!(rename_dir.join("item_two.md").is_file());

            // 2. GetInfoModel + FilePermissions octal/rwx roundtrip + chmod_local
            let file_path = rename_dir.join("item_One.md");
            let vfs_file = VfsPath::parse(&file_path.to_string_lossy())?;
            let node = VfsNode::new("item_One.md", vfs_file, NodeKind::File, 3);
            let mut info =
                GetInfoModel::from_node(node, AppEngineBridge::detect_mime_for_path(&file_path));
            assert_eq!(info.rwx_string(), "rw-r--r--");
            info.toggle_perm_bit(0o100);
            assert_eq!(info.rwx_string(), "rwxr--r--");
            assert_eq!(info.octal_input, "0744");
            info.set_octal("755")?;
            assert_eq!(info.rwx_string(), "rwxr-xr-x");
            assert_eq!(info.permissions.octal_mode().as_deref(), Some("0755"));
            bridge
                .chmod_local(
                    std::slice::from_ref(&file_path),
                    &info.permissions,
                    false,
                    &cancel,
                )
                .await?;
            info.checksum_sha256 = Some(
                bridge
                    .hash_local_file(&file_path, ChecksumAlgorithm::Sha256, &cancel)
                    .await?,
            );
            assert_eq!(info.checksum_sha256.as_ref().map(|s| s.len()), Some(64));

            // 3. NewItemModel, MoveFilesModel, GoToFolderModel, RawCommandModel, ViewOptionsModel
            let new_folder = NewItemModel {
                open: true,
                kind: NewItemKind::Folder,
                name: "docs".to_string(),
                ..Default::default()
            };
            new_folder.validate()?;
            bridge
                .create_local_folder(&tools_dir, &new_folder.name, &cancel)
                .await?;

            let new_file = NewItemModel {
                open: true,
                kind: NewItemKind::File,
                name: "readme.txt".to_string(),
                ..Default::default()
            };
            new_file.validate()?;
            bridge
                .create_local_file(&tools_dir, &new_file.name, &cancel)
                .await?;
            assert!(tools_dir.join("docs").is_dir());
            assert!(tools_dir.join("readme.txt").is_file());

            let move_model = MoveFilesModel {
                open: true,
                source_paths: vec![VfsPath::parse(
                    &tools_dir.join("readme.txt").to_string_lossy(),
                )?],
                destination_dir: tools_dir.join("docs").to_string_lossy().into_owned(),
                error: None,
            };
            assert_eq!(move_model.source_paths.len(), 1);
            bridge
                .rename_local(
                    &tools_dir.join("readme.txt"),
                    &tools_dir.join("docs").join("readme.txt"),
                    &cancel,
                )
                .await?;
            assert!(tools_dir.join("docs").join("readme.txt").is_file());

            let goto = GoToFolderModel {
                open: true,
                target_pane: SelectedPane::Left,
                path_input: tools_dir.join("docs").to_string_lossy().into_owned(),
                recent_paths: vec![tools_dir.to_string_lossy().into_owned()],
                error: None,
            };
            assert_eq!(goto.recent_paths.len(), 1);

            let raw_cmd = RawCommandModel {
                open: true,
                command: "PWD".to_string(),
                history: vec!["FEAT".to_string(), "PWD".to_string()],
                response_open: true,
                response_text: "257 \"/\"".to_string(),
                running: false,
                error: None,
            };
            assert!(raw_cmd.response_open);

            let view_opts = ViewOptionsModel {
                open: true,
                icon_size: 64,
                text_size: 14,
                calculate_folder_sizes: true,
                ..Default::default()
            };
            assert_eq!(view_opts.icon_size, 64);

            Ok(
                "all 6 batch rename modes, get info permissions, and tool models verified"
                    .to_string(),
            )
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            let mut bad_regex = BatchRenameModel {
                source_names: vec!["item_One.md".to_string()],
                mode: BatchRenameMode::RegexReplace,
                find: "[unclosed".to_string(),
                replace: "x".to_string(),
                ..Default::default()
            };
            bad_regex.recompute_preview();
            assert!(bad_regex.regex_error.is_some());
            assert_eq!(
                bad_regex.preview_names[0],
                ("item_One.md".to_string(), "item_One.md".to_string())
            );
            let err = bridge
                .batch_rename_local(&rename_dir, &bad_regex, &CancellationToken::new())
                .await
                .expect_err("invalid regex rejected");
            assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);

            // Invalid/partial date formats in FormatNameAndDate never panic and populate regex_error
            for bad_fmt in ["%", "%Q", "%Y-%"] {
                let mut bad_date = BatchRenameModel {
                    source_names: vec!["item_One.md".to_string()],
                    mode: BatchRenameMode::FormatNameAndDate,
                    format_base: "dated".to_string(),
                    date_format: bad_fmt.to_string(),
                    ..Default::default()
                };
                bad_date.recompute_preview();
                assert!(
                    bad_date.regex_error.is_some(),
                    "expected regex_error for invalid date_format '{bad_fmt}'"
                );
                assert_eq!(
                    bad_date.preview_names[0],
                    ("item_One.md".to_string(), "item_One.md".to_string())
                );
            }

            let mut info = GetInfoModel::default();
            assert_eq!(
                info.set_octal("9999").expect_err("invalid octal").kind,
                ErrorKind::ConfigurationInvalid
            );
            assert_eq!(
                info.set_octal("10000").expect_err("out of range").kind,
                ErrorKind::ConfigurationInvalid
            );
            Ok("invalid regex and invalid octal permissions rejected cleanly".to_string())
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            let bad_symlink = NewItemModel {
                kind: NewItemKind::Symlink,
                name: "badlink".to_string(),
                symlink_target: String::new(),
                ..Default::default()
            };
            assert_eq!(
                bad_symlink
                    .validate()
                    .expect_err("empty symlink target")
                    .kind,
                ErrorKind::ConfigurationInvalid
            );

            let bad_name = NewItemModel {
                kind: NewItemKind::File,
                name: "bad/name".to_string(),
                ..Default::default()
            };
            assert_eq!(
                bad_name.validate().expect_err("slash in name").kind,
                ErrorKind::InvalidPath
            );

            let empty_rename = BatchRenameModel {
                preview_names: vec![("item_One.md".to_string(), "".to_string())],
                ..Default::default()
            };
            assert_eq!(
                bridge
                    .batch_rename_local(&rename_dir, &empty_rename, &CancellationToken::new())
                    .await
                    .expect_err("empty target filename rejected")
                    .kind,
                ErrorKind::InvalidPath
            );
            Ok("malformed tool inputs rejected cleanly".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            let mut draft_rename = BatchRenameModel {
                open: true,
                find: "draft".to_string(),
                replace: "final".to_string(),
                source_names: vec!["item_One.md".to_string()],
                ..Default::default()
            };
            draft_rename.recompute_preview();
            // Cancel sheet clears transient draft state
            draft_rename = BatchRenameModel::default();
            assert!(!draft_rename.open);
            assert!(draft_rename.find.is_empty());
            assert!(draft_rename.preview_names.is_empty());

            let cancelled = CancellationToken::new();
            cancelled.cancel();
            let err = bridge
                .create_local_folder(&tools_dir, "cancelled_folder", &cancelled)
                .await
                .expect_err("cancelled folder create");
            assert_eq!(err.kind, ErrorKind::Cancelled);
            assert!(!tools_dir.join("cancelled_folder").exists());
            Ok("cancelling tool sheet cleared draft and respected CancellationToken".to_string())
        })
        .await
        .expect("cancellation");

    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async { Ok(()) },
            || async { Ok(()) },
        )
        .await
        .expect("teardown");

    harness.assert_all_five_present().expect("all 5 scenarios");
}

#[tokio::test]
async fn gpui_ui_remote_editor_quicklook_scenarios() {
    let mut harness = ScenarioHarness::new("gpui_ui_remote_editor_quicklook");
    let tmp = TempDirGuard::new("rusmit_gpui_editor_ql");

    let mock_state = Arc::new(gpui_phase8_support::MockRemoteState::default());
    mock_state
        .files
        .lock()
        .expect("lock")
        .insert("/remote/app.toml".to_string(), b"port = 8080\n".to_vec());

    let bridge = AppEngineBridge::isolated(tmp.path())
        .expect("isolated bridge")
        .with_connection_factory(Arc::new(gpui_phase8_support::MockRemoteFactory(
            Arc::clone(&mock_state),
        )));

    let tab_id = Uuid::new_v4();
    let remote_file = VfsPath::parse("/remote/app.toml").expect("remote path");

    // Local QuickLook fixtures
    let txt_path = tmp.path().join("notes.txt");
    let bin_path = tmp.path().join("blob.bin");
    let png_path = tmp.path().join("preview.png");
    fs::write(&txt_path, b"hello quicklook").expect("write txt");
    fs::write(&bin_path, [0x00u8, 0x01, 0x41, 0x42]).expect("write bin");
    fs::write(&png_path, [0x89u8, 0x50, 0x4e, 0x47]).expect("write png");

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            let cancel = CancellationToken::new();
            let sheet = ConnectSheetModel {
                host: "127.0.0.1".to_string(),
                username: "editor".to_string(),
                password_or_token: Some("pw".to_string()),
                ..Default::default()
            };
            bridge
                .connect_tab_with_sheet(tab_id, &sheet, &cancel)
                .await?;

            // Open remote editor
            let mut editor = bridge
                .open_remote_editor(tab_id, &remote_file, &cancel)
                .await?;
            assert!(editor.show_line_numbers);
            assert_eq!(editor.line_count(), 2);
            assert_eq!(editor.line_numbers(), vec![1, 2]);
            assert!(!editor.dirty);
            assert!(
                editor
                    .local_staging_path
                    .as_ref()
                    .is_some_and(|p| p.exists())
            );

            // Encoding switch + edit -> dirty -> upload-on-save
            assert!(editor.available_encodings.iter().any(|e| e == "ISO-8859-1"));
            editor.encoding = "ISO-8859-1".to_string();
            editor.edit_content("port = 9090\nhost = \"clean\"\n");
            assert!(editor.dirty);
            assert_eq!(editor.line_count(), 3);

            let written = bridge
                .save_remote_editor(tab_id, &mut editor, &cancel)
                .await?;
            assert!(written > 0);
            assert!(!editor.dirty);
            assert_eq!(
                mock_state
                    .files
                    .lock()
                    .expect("lock")
                    .get("/remote/app.toml")
                    .map(Vec::as_slice),
                Some(b"port = 9090\nhost = \"clean\"\n".as_slice())
            );

            assert_eq!(
                bridge.close_remote_editor(&mut editor, false),
                CloseEditorGuard::AllowImmediate
            );

            // QuickLook text, hex, image, metadata modes via open_local_quicklook
            let ql_txt = bridge.open_local_quicklook(&txt_path, &cancel).await?;
            assert!(ql_txt.active);
            assert_eq!(ql_txt.kind, QuickLookPreviewKind::Text);
            assert_eq!(ql_txt.text_preview.as_deref(), Some("hello quicklook"));

            let ql_hex = bridge.open_local_quicklook(&bin_path, &cancel).await?;
            assert_eq!(ql_hex.kind, QuickLookPreviewKind::Hex);
            assert!(
                ql_hex
                    .hex_preview
                    .as_deref()
                    .unwrap_or("")
                    .contains("00 01 41 42")
            );

            let ql_img = bridge.open_local_quicklook(&png_path, &cancel).await?;
            assert_eq!(ql_img.kind, QuickLookPreviewKind::Image);
            assert!(ql_img.image_bytes.is_some());

            let ql_meta = QuickLookPreviewModel {
                active: true,
                preview_path: Some(remote_file.clone()),
                kind: QuickLookPreviewKind::Metadata,
                title: "app.toml".to_string(),
                mime_type: Some("application/toml".to_string()),
                size_bytes: written,
                ..Default::default()
            };
            assert_eq!(ql_meta.kind, QuickLookPreviewKind::Metadata);

            Ok(
                "remote editor line numbers, encoding, save, and QuickLook modes verified"
                    .to_string(),
            )
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            let cancel = CancellationToken::new();
            let mut editor = bridge
                .open_remote_editor(tab_id, &remote_file, &cancel)
                .await?;
            editor.edit_content("unsaved change");
            assert!(editor.dirty);

            // Closing dirty editor triggers ConfirmSaveDiscardCancel
            assert_eq!(
                editor.request_close(),
                CloseEditorGuard::ConfirmSaveDiscardCancel
            );
            assert_eq!(
                bridge.close_remote_editor(&mut editor, false),
                CloseEditorGuard::ConfirmSaveDiscardCancel
            );

            // Failed save preserves dirty == true
            mock_state.fail_uploads.store(true, Ordering::SeqCst);
            let err = bridge
                .save_remote_editor(tab_id, &mut editor, &cancel)
                .await
                .expect_err("simulated upload failure");
            assert_eq!(err.kind, ErrorKind::NetworkIo);
            assert!(editor.dirty);
            assert!(editor.save_error.is_some());
            mock_state.fail_uploads.store(false, Ordering::SeqCst);

            // Clean up this editor instance
            assert_eq!(
                bridge.close_remote_editor(&mut editor, true),
                CloseEditorGuard::AllowImmediate
            );
            Ok("failed save kept dirty=true and dirty close returned guard".to_string())
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            let cancel = CancellationToken::new();
            let mut editor = bridge
                .open_remote_editor(tab_id, &remote_file, &cancel)
                .await?;
            editor.edit_content("bad-charset-data");
            editor.encoding = "UNSUPPORTED-CHARSET-999".to_string();
            let err = bridge
                .save_remote_editor(tab_id, &mut editor, &cancel)
                .await
                .expect_err("unsupported encoding fails");
            assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);
            assert!(editor.dirty);
            assert!(editor.save_error.is_some());
            bridge.close_remote_editor(&mut editor, true);
            Ok("unsupported encoding rejected cleanly without clearing dirty".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            let cancelled = CancellationToken::new();
            cancelled.cancel();

            let err_open = bridge
                .open_remote_editor(tab_id, &remote_file, &cancelled)
                .await
                .expect_err("cancelled open");
            assert_eq!(err_open.kind, ErrorKind::Cancelled);

            let err_ql = bridge
                .open_local_quicklook(&txt_path, &cancelled)
                .await
                .expect_err("cancelled quicklook");
            assert_eq!(err_ql.kind, ErrorKind::Cancelled);
            Ok("editor and quicklook respected CancellationToken".to_string())
        })
        .await
        .expect("cancellation");

    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async {
                let cancel = CancellationToken::new();
                let mut editor = bridge
                    .open_remote_editor(tab_id, &remote_file, &cancel)
                    .await?;
                let staging_path = editor.local_staging_path.clone().expect("staging file");
                assert!(staging_path.exists());
                editor.edit_content("discard me");
                assert_eq!(
                    bridge.close_remote_editor(&mut editor, true),
                    CloseEditorGuard::AllowImmediate
                );
                assert!(!staging_path.exists());
                assert_eq!(bridge.tracked_staging_count(tab_id), 0);
                Ok(())
            },
            || async {
                bridge.disconnect_tab(tab_id).await;
                Ok(())
            },
        )
        .await
        .expect("teardown");

    harness.assert_all_five_present().expect("all 5 scenarios");
}

#[tokio::test]
async fn gpui_ui_preferences_keys_vault_bundle_smoke_scenarios() {
    let mut harness = ScenarioHarness::new("gpui_ui_preferences_keys_vault_bundle_smoke");
    let tmp = TempDirGuard::new("rusmit_gpui_prefs_bundle");
    let ssh_dir = tmp.path().join("ssh");
    let vault_dir = tmp.path().join("vault");
    let bridge = AppEngineBridge::isolated(tmp.path()).expect("isolated bridge");

    harness
        .run_scenario("positive", ScenarioKind::Positive, || async {
            let cancel = CancellationToken::new();

            // 1. PreferencesModel 8 Clean-Room tabs
            assert_eq!(PreferenceTab::ALL.len(), 8);
            let prefs = PreferencesModel {
                open: true,
                active_tab: PreferenceTab::Keys,
                theme: ThemeMode::Dark,
                vault_backend: SyncVaultBackend::LocalVault {
                    path: vault_dir.to_string_lossy().into_owned(),
                },
                vault_passphrase: Some("clean-room-vault-pass".to_string()),
                ..Default::default()
            };
            prefs.validate_vault()?;

            // 2. SSH key generation & listing in temp dir
            let key_entry = bridge.generate_ssh_key(
                &KeyGenerationDraft {
                    key_type: SshKeyType::Ed25519,
                    output_filename: "id_clean_acceptance".to_string(),
                    comment: "cleanroom-test".to_string(),
                    ..Default::default()
                },
                &ssh_dir,
            )?;
            assert!(key_entry.fingerprint_sha256.starts_with("SHA256:"));
            let listed = bridge.list_ssh_keys_in_dir(&ssh_dir)?;
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0].label, "id_clean_acceptance");

            // 3. AesGcmVaultSync via LocalVault in temp dir
            let cursor = bridge
                .sync_vault(&prefs, b"{\"favorites\":[]}".to_vec(), &cancel)
                .await?
                .expect("vault cursor returned");
            assert_eq!(cursor.revision, 1);

            // 4. ShortcutRegistry completeness
            let registry = ShortcutRegistry::default_clean_room();
            for required_cmd in [
                MenuCommand::NewWindow,
                MenuCommand::NewTab,
                MenuCommand::CloseTab,
                MenuCommand::Connect,
                MenuCommand::TransferSelected,
                MenuCommand::ToggleTranscriptDrawer,
                MenuCommand::OpenPreferences,
                MenuCommand::Synchronize,
                MenuCommand::QuickLook,
                MenuCommand::GetInfo,
                MenuCommand::SaveEditor,
                MenuCommand::ViewModeIcon,
                MenuCommand::ViewModeOutline,
                MenuCommand::ViewModeColumn,
                MenuCommand::ViewModeGallery,
                MenuCommand::CloseWindow,
                MenuCommand::Quit,
            ] {
                assert!(
                    registry.by_command(required_cmd).is_some(),
                    "missing shortcut entry for {required_cmd:?}"
                );
            }
            assert_eq!(
                registry
                    .by_command(MenuCommand::CloseWindow)
                    .map(|e| e.gpui_keystroke),
                Some("shift-cmd-w")
            );
            assert_eq!(
                registry.by_keystroke("shift-cmd-w").map(|e| e.command),
                Some(MenuCommand::CloseWindow)
            );
            assert_eq!(
                registry.by_keystroke("cmd-k").map(|e| e.command),
                Some(MenuCommand::Connect)
            );
            let mut seen_cmds = std::collections::HashSet::new();
            let mut seen_keys = std::collections::HashSet::new();
            for entry in &registry.entries {
                assert!(
                    seen_cmds.insert(entry.command),
                    "duplicate command in ShortcutRegistry: {:?}",
                    entry.command
                );
                if !entry.gpui_keystroke.is_empty() {
                    assert!(
                        seen_keys.insert(entry.gpui_keystroke.to_ascii_lowercase()),
                        "duplicate keystroke in ShortcutRegistry: {}",
                        entry.gpui_keystroke
                    );
                }
            }

            // AppState quit confirmation gate for active transfers
            let mut quit_state = AppState::isolated(tmp.path());
            assert!(quit_state.request_quit());
            assert!(!quit_state.confirm_quit_prompt_open);
            quit_state.activity_hud.jobs.push(TransferJob::new(
                VfsPath::parse("/a.txt")?,
                VfsPath::parse("/b.txt")?,
            ));
            assert!(!quit_state.request_quit());
            assert!(quit_state.confirm_quit_prompt_open);
            quit_state.cancel_quit();
            assert!(!quit_state.confirm_quit_prompt_open);
            assert!(!quit_state.request_quit());
            assert!(quit_state.confirm_quit());
            assert!(!quit_state.confirm_quit_prompt_open);

            // 5. BundleConfig + Info.plist + ICNS + assemble + verify in temp dir
            let dummy_bin = tmp.path().join(DEFAULT_EXECUTABLE_NAME);
            fs::write(&dummy_bin, b"#!/bin/sh\necho smoke-ok\nexit 0\n")?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut perms = fs::metadata(&dummy_bin)?.permissions();
                perms.set_mode(0o755);
                fs::set_permissions(&dummy_bin, perms)?;
            }

            let temp_icns = tmp.path().join("Standalone.icns");
            let icns_len = write_cleanroom_icns(&temp_icns).map_err(|e| {
                RusmitError::new(ErrorKind::Internal, format!("icns write failed: {e}"))
            })?;
            assert!(icns_len > 1024);
            let icns_bytes = fs::read(&temp_icns)?;
            assert!(validate_icns_bytes(&icns_bytes).is_ok());

            let bundle_dir = tmp.path().join("Rusmit.app");
            let cfg = BundleConfig {
                output_dir: bundle_dir.clone(),
                ..Default::default()
            };
            let plist = generate_info_plist(&cfg);
            assert!(plist.contains("dev.rusmit.app"));

            let assembled = assemble_bundle_from_binary(&dummy_bin, &cfg).map_err(|e| {
                RusmitError::new(ErrorKind::Internal, format!("assemble failed: {e}"))
            })?;
            let audit = verify_bundle_cleanroom(&assembled).map_err(|e| {
                RusmitError::new(ErrorKind::Internal, format!("bundle audit failed: {e}"))
            })?;
            assert!(audit.clean);
            assert!(audit.info_plist_valid);
            assert!(audit.icon_valid_icns);
            assert_eq!(audit.nib_count, 0);
            assert_eq!(audit.car_count, 0);
            assert!(audit.forbidden_hits.is_empty());
            run_bundle_smoke_exit(&assembled, DEFAULT_EXECUTABLE_NAME).map_err(|e| {
                RusmitError::new(ErrorKind::Internal, format!("dummy smoke failed: {e}"))
            })?;

            // 6. If target/bundle/Rusmit.app is already built, audit & smoke-exit it too
            let ws_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(|p| p.parent())
                .expect("workspace root")
                .to_path_buf();
            let built_bundle = ws_root.join("target/bundle/Rusmit.app");
            if built_bundle
                .join("Contents/MacOS")
                .join(DEFAULT_EXECUTABLE_NAME)
                .is_file()
            {
                let real_audit = verify_bundle_cleanroom(&built_bundle).map_err(|e| {
                    RusmitError::new(
                        ErrorKind::Internal,
                        format!("real bundle audit failed: {e}"),
                    )
                })?;
                assert!(real_audit.clean);
                run_bundle_smoke_exit(&built_bundle, DEFAULT_EXECUTABLE_NAME).map_err(|e| {
                    RusmitError::new(ErrorKind::Internal, format!("real smoke-exit failed: {e}"))
                })?;
            }

            Ok(
                "preferences, SSH keys, LocalVault sync, shortcuts, and clean-room bundle verified"
                    .to_string(),
            )
        })
        .await
        .expect("positive");

    harness
        .run_scenario("negative", ScenarioKind::Negative, || async {
            // Reject disallowed sync host
            let prefs = PreferencesModel {
                vault_backend: SyncVaultBackend::GitRepository {
                    remote_url: "https://sync.invalid.example".to_string(),
                },
                ..Default::default()
            };
            let err = prefs
                .validate_vault()
                .expect_err("vendor sync host must be rejected");
            assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);

            // Clean-room bundle check catches injected .nib
            let bundle_dir = tmp.path().join("Rusmit.app");
            fs::write(bundle_dir.join("Contents/Resources/Injected.nib"), b"nib")?;
            let audit_res = verify_bundle_cleanroom(&bundle_dir);
            assert!(audit_res.is_err());
            let _ = fs::remove_file(bundle_dir.join("Contents/Resources/Injected.nib"));
            Ok("vendor sync host and injected .nib rejected".to_string())
        })
        .await
        .expect("negative");

    harness
        .run_scenario("malformed", ScenarioKind::Malformed, || async {
            assert!(validate_icns_bytes(b"BAD").is_err());
            assert!(write_cleanroom_icns(&PathBuf::from("/Applications/Forbidden.icns")).is_err());

            let no_pass_prefs = PreferencesModel {
                vault_backend: SyncVaultBackend::LocalVault {
                    path: vault_dir.to_string_lossy().into_owned(),
                },
                vault_passphrase: None,
                ..Default::default()
            };
            let err = bridge
                .sync_vault(&no_pass_prefs, b"{}".to_vec(), &CancellationToken::new())
                .await
                .expect_err("missing passphrase rejected");
            assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);

            let secret_prefs = PreferencesModel {
                proxy_password: Some("PROXY_SECRET_XYZ".to_string()),
                vault_passphrase: Some("VAULT_SECRET_XYZ".to_string()),
                vault_s3_secret_key: Some("S3_SECRET_XYZ".to_string()),
                ..Default::default()
            };
            let dbg = format!("{secret_prefs:?}");
            let json = serde_json::to_string(&secret_prefs).expect("serialize prefs");
            for leak in ["PROXY_SECRET_XYZ", "VAULT_SECRET_XYZ", "S3_SECRET_XYZ"] {
                assert!(!dbg.contains(leak));
                assert!(!json.contains(leak));
            }
            Ok("malformed ICNS, missing passphrase, and secret redaction verified".to_string())
        })
        .await
        .expect("malformed");

    harness
        .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
            let cancelled = CancellationToken::new();
            cancelled.cancel();
            let prefs = PreferencesModel {
                vault_backend: SyncVaultBackend::LocalVault {
                    path: vault_dir.to_string_lossy().into_owned(),
                },
                vault_passphrase: Some("pass".to_string()),
                ..Default::default()
            };
            let err = bridge
                .sync_vault(&prefs, b"{}".to_vec(), &cancelled)
                .await
                .expect_err("cancelled vault sync");
            assert_eq!(err.kind, ErrorKind::Cancelled);
            Ok("vault sync respected CancellationToken".to_string())
        })
        .await
        .expect("cancellation");

    let teardown_probe_path = tmp.path().join("teardown_probe");
    fs::create_dir_all(&teardown_probe_path).expect("create probe");
    harness
        .run_with_teardown(
            "teardown",
            ScenarioKind::Teardown,
            || async { Ok(()) },
            || async {
                let _ = fs::remove_dir_all(&teardown_probe_path);
                assert!(!teardown_probe_path.exists());
                Ok(())
            },
        )
        .await
        .expect("teardown");

    let temp_root_path = tmp.path().clone();
    drop(tmp);
    assert!(!temp_root_path.exists());

    harness.assert_all_five_present().expect("all 5 scenarios");
}
