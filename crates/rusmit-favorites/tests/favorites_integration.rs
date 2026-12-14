use chrono::Utc;
use rusmit_core::{
    CancellationToken, ErrorKind, InMemoryKeychainStore, KeychainScope, RusmitError,
};
use rusmit_favorites::{
    BonjourDiscovery, BonjourServiceRecord, FavoriteGroup, FavoriteRecord, FavoriteStore,
    HistoryEntry, JsonFavoriteStore, MockBonjourDiscovery, PlaceBookmark, RusmitUrlAction,
    UrlActionKind,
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
async fn persistent_store_places_groups_history_and_isolated_keychain_roundtrip() {
    let tmp = TempTestDir::new("rusmit_fav_store_it");
    let store_path = tmp.child("favorites_store.json");
    let store = JsonFavoriteStore::open_or_create(&store_path)
        .await
        .expect("open_or_create")
        .with_max_history(3);

    let mem_keychain = InMemoryKeychainStore::new();

    let parent_group = FavoriteGroup::new("Cloud", None).expect("parent group");
    let child_group =
        FavoriteGroup::new("Object Storage", Some(parent_group.id)).expect("child group");
    store
        .save_group(parent_group.clone())
        .await
        .expect("save parent");
    store
        .save_group(child_group.clone())
        .await
        .expect("save child");

    let mut fav = FavoriteRecord::new("MinIO", ProtocolKind::S3, "127.0.0.1");
    fav.port = 9000;
    fav.username = Some("minioadmin".to_string());
    fav.group_id = Some(child_group.id);
    let saved = store
        .save_with_secret(fav, "minio_secret_pw", &mem_keychain)
        .await
        .expect("save_with_secret");

    let place = PlaceBookmark::new("Downloads", "/tmp/downloads").expect("place");
    store.save_place(place.clone()).await.expect("save place");

    store
        .append_history(HistoryEntry {
            favorite_id: Some(saved.id),
            protocol: ProtocolKind::S3,
            host: "127.0.0.1".to_string(),
            connected_at: Utc::now(),
        })
        .await
        .expect("append history");

    // Verify no temp files leaked alongside store_path.
    let sibling_temps: Vec<_> = fs::read_dir(&tmp.path)
        .expect("read dir")
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
        .collect();
    assert!(sibling_temps.is_empty(), "temp file leaked on disk");

    // Verify secret never appears in JSON file on disk.
    let raw_json = fs::read_to_string(&store_path).expect("read store json");
    assert!(!raw_json.contains("minio_secret_pw"));

    // Reopen and verify all sections.
    let reopened = JsonFavoriteStore::open(&store_path)
        .await
        .expect("reopen store");
    assert_eq!(reopened.load_favorites().await.expect("favs").len(), 1);
    assert_eq!(reopened.load_groups().await.expect("groups").len(), 2);
    assert_eq!(reopened.load_places().await.expect("places").len(), 1);
    assert_eq!(reopened.load_history().await.expect("history").len(), 1);
    assert_eq!(
        reopened
            .load_secret(&saved, &mem_keychain)
            .await
            .expect("load secret")
            .as_deref(),
        Some("minio_secret_pw")
    );

    // Ephemeral macOS Keychain isolation check (never touches login.keychain-db).
    #[cfg(target_os = "macos")]
    {
        let kc_path = tmp.child("ephemeral_fav.keychain-db");
        let mac_kc = rusmit_core::MacOsKeychainStore::new(KeychainScope::EphemeralTestFile {
            path: kc_path.clone(),
            passphrase: "ephemeral-fav-test-pass".to_string(),
        })
        .expect("create ephemeral keychain");
        let mac_fav = FavoriteRecord::new("Mac KC", ProtocolKind::Sftp, "host.example.test");
        let mac_saved = reopened
            .save_with_secret(mac_fav, "mac_kc_secret_42", &mac_kc)
            .await
            .expect("save with mac keychain");
        assert_eq!(
            reopened
                .load_secret(&mac_saved, &mac_kc)
                .await
                .expect("load mac secret")
                .as_deref(),
            Some("mac_kc_secret_42")
        );
        drop(mac_kc);
        assert!(!kc_path.exists());
    }
    #[cfg(not(target_os = "macos"))]
    let _ = KeychainScope::InMemory;
}

#[tokio::test]
async fn isolated_mock_bonjour_and_url_handler_scenarios() {
    let discovery = MockBonjourDiscovery::new(vec![
        BonjourServiceRecord {
            instance_name: "Build SFTP".to_string(),
            service_type: "_sftp-ssh._tcp.".to_string(),
            host: "build.local".to_string(),
            port: 22,
        },
        BonjourServiceRecord {
            instance_name: "Drop FTP".to_string(),
            service_type: "_ftp._tcp".to_string(),
            host: "drop.local".to_string(),
            port: 21,
        },
    ]);

    let cancel = CancellationToken::new();
    let found = discovery
        .discover(
            &["_sftp-ssh._tcp.local."],
            Duration::from_millis(50),
            &cancel,
        )
        .await
        .expect("discover sftp");
    assert_eq!(found.len(), 1);
    assert_eq!(
        found[0].to_protocol_kind().expect("protocol"),
        ProtocolKind::Sftp
    );

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let err: RusmitError = discovery
        .discover(&[], Duration::from_millis(50), &cancelled)
        .await
        .expect_err("cancelled discovery fails");
    assert_eq!(err.kind, ErrorKind::Cancelled);

    let parsed = RusmitUrlAction::parse(
        "x-rusmit-action://connect?protocol=sftp&host=build.local&port=22&path=/var/www",
    )
    .expect("action url");
    assert_eq!(parsed.action, UrlActionKind::Action);
    assert_eq!(parsed.protocol, ProtocolKind::Sftp);
}
