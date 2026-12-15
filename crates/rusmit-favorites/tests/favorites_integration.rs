use chrono::Utc;
use rusmit_core::{
    CancellationToken, ErrorKind, InMemoryKeychainStore, KeychainScope, RusmitError,
};
use rusmit_favorites::{
    BonjourDiscovery, BonjourServiceRecord, FavoriteGroup, FavoriteRecord, FavoriteStore,
    HistoryEntry, JsonFavoriteStore, MockBonjourDiscovery, PlaceBookmark, RusmitUrlAction,
    UrlActionKind, format_secret_ref, parse_secret_ref, redact_url_credentials, strip_local_domain,
};
use rusmit_protocols::ProtocolKind;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;
use uuid::Uuid;

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn child(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[tokio::test]
async fn end_to_end_bonjour_url_action_store_and_keychain_pipeline() {
    let tmp = TempTestDir::new("rusmit_fav_e2e");
    let store_path = tmp.child("favorites_store.json");
    let store = JsonFavoriteStore::open_or_create(&store_path)
        .await
        .expect("open_or_create")
        .with_max_history(2);
    let mem_kc = InMemoryKeychainStore::new();

    // 1. Discover via Bonjour + parse URL action -> enroll into hierarchical FavoriteStore + Keychain
    let discovery = MockBonjourDiscovery::new(vec![
        BonjourServiceRecord {
            instance_name: "Build SFTP".into(),
            service_type: "_sftp-ssh._tcp.local.".into(),
            host: "build.local".into(),
            port: 2222,
        },
        BonjourServiceRecord {
            instance_name: "Docs WebDAV".into(),
            service_type: "_webdavs._tcp.local.".into(),
            host: "docs.local".into(),
            port: 443,
        },
    ]);
    let cancel = CancellationToken::new();
    let found = discovery
        .discover(&["_sftp-ssh._tcp"], Duration::from_millis(30), &cancel)
        .await
        .expect("discover");
    assert_eq!(found.len(), 1);
    assert_eq!(strip_local_domain(&found[0].service_type), "_sftp-ssh._tcp");

    let url_act = RusmitUrlAction::parse(
        "x-rusmit-action://connect?protocol=s3&host=127.0.0.1&port=9000&user=test-user&path=/bucket",
    )
    .expect("url action");
    assert_eq!(url_act.action, UrlActionKind::Action);

    let parent_g = FavoriteGroup::new("Cloud", None).unwrap();
    let child_g = FavoriteGroup::new("Object Storage", Some(parent_g.id)).unwrap();
    store.save_group(parent_g.clone()).await.unwrap();
    store.save_group(child_g.clone()).await.unwrap();

    let mut fav = FavoriteRecord::new("Object Store", url_act.protocol, &url_act.host);
    fav.port = url_act.port;
    fav.username = url_act.username;
    fav.initial_path = Some(url_act.path);
    fav.group_id = Some(child_g.id);
    fav.secret_ref = Some(format_secret_ref("rusmit.s3", "test-user").unwrap());
    let saved = store
        .save_with_secret(fav, "dummy-pass-s3", &mem_kc)
        .await
        .unwrap();
    assert_eq!(
        parse_secret_ref(saved.secret_ref.as_deref().unwrap()).unwrap(),
        ("rusmit.s3", "test-user")
    );

    let place = PlaceBookmark::new("Downloads", "/tmp/downloads").unwrap();
    store.save_place(place).await.unwrap();
    for h in ["127.0.0.1", "build.local", "docs.local"] {
        store
            .append_history(HistoryEntry {
                favorite_id: Some(saved.id),
                protocol: found[0].to_protocol_kind().unwrap(),
                host: h.into(),
                connected_at: Utc::now(),
            })
            .await
            .unwrap();
    }

    // Verify zero temp leftovers and zero secret leakage in JSON
    let raw_json = fs::read_to_string(&store_path).expect("read json");
    assert!(!raw_json.contains("dummy-pass-s3"));
    let temps: Vec<_> = fs::read_dir(&tmp.path)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
        .collect();
    assert!(temps.is_empty());

    let reopened = JsonFavoriteStore::open(&store_path).await.expect("reopen");
    assert_eq!(reopened.load_favorites().await.unwrap().len(), 1);
    assert_eq!(reopened.load_groups().await.unwrap().len(), 2);
    assert_eq!(reopened.load_places().await.unwrap().len(), 1);
    assert_eq!(reopened.load_history().await.unwrap().len(), 2);
    assert_eq!(
        reopened
            .load_secret(&saved, &mem_kc)
            .await
            .unwrap()
            .as_deref(),
        Some("dummy-pass-s3")
    );
}

#[tokio::test]
async fn ephemeral_macos_keychain_cancelled_bonjour_and_url_redaction_flow() {
    let tmp = TempTestDir::new("rusmit_fav_sec");
    let store = JsonFavoriteStore::open_or_create(tmp.child("favs.json"))
        .await
        .expect("store");

    #[cfg(target_os = "macos")]
    {
        let kc_path = tmp.child("ephemeral_fav.keychain-db");
        let mac_kc = rusmit_core::MacOsKeychainStore::new(KeychainScope::EphemeralTestFile {
            path: kc_path.clone(),
            passphrase: "dummy-ephemeral-pass".into(),
        })
        .expect("create ephemeral keychain");
        let mac_fav = FavoriteRecord::new("Mac KC", ProtocolKind::Sftp, "host.example.test");
        let mac_saved = store
            .save_with_secret(mac_fav, "dummy-mac-secret", &mac_kc)
            .await
            .expect("save with mac keychain");
        assert_eq!(
            store
                .load_secret(&mac_saved, &mac_kc)
                .await
                .unwrap()
                .as_deref(),
            Some("dummy-mac-secret")
        );
        assert!(
            store
                .delete_favorite_with_secret(mac_saved.id, &mac_kc)
                .await
                .unwrap()
        );
        assert_eq!(store.load_secret(&mac_saved, &mac_kc).await.unwrap(), None);
        drop(mac_kc);
        assert!(!kc_path.exists());
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (&store, KeychainScope::InMemory);
    }

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let err: RusmitError = MockBonjourDiscovery::with_default_fixtures()
        .discover(&[], Duration::from_millis(20), &cancelled)
        .await
        .expect_err("cancelled discovery");
    assert_eq!(err.kind, ErrorKind::Cancelled);

    let redacted = redact_url_credentials("sftp://test-user:dummy-pass@host:22/dir?token=tok99");
    assert_eq!(
        redacted,
        "sftp://test-user:[REDACTED]@host:22/dir?token=[REDACTED]"
    );
}
