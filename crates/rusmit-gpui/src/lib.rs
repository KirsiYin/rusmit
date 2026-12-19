pub mod bundle;
pub mod engine;
pub mod oauth_config;
pub mod oauth_scheme;
pub mod state;
#[cfg(feature = "gpui-native")]
pub mod ui;
pub mod vault_keychain;

pub use engine::{AppEngineBridge, AppEngineConfig, IsolatedMode};
pub use oauth_config::{
    DEFAULT_DROPBOX_CLIENT_ID, DEFAULT_DROPBOX_CLIENT_SECRET, OAUTH_CUSTOM_REDIRECT_URI,
};
pub use state::*;

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use rusmit_core::{CancellationToken, ErrorKind, RusmitError, RusmitResult};
    use rusmit_favorites::{FavoriteRecord, PlaceBookmark, UrlActionKind};
    use rusmit_protocols::{
        ConnectionCredentials, ConnectionFactory, ProtocolKind, RemoteConnection, TransferRequest,
    };
    use rusmit_ssh::SshKeyType;
    use rusmit_sync::{SyncDirection, SyncEndpoint, SyncOptions, SyncVaultBackend};
    use rusmit_vfs::{
        ChecksumAlgorithm, ConflictMode, FilePermissions, NodeKind, VfsNode, VfsPath,
    };
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use uuid::Uuid;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Default)]
    struct MockRemoteState {
        files: Mutex<HashMap<String, Vec<u8>>>,
        fail_uploads: AtomicBool,
    }

    struct MockRemoteConn {
        state: Arc<MockRemoteState>,
    }

    #[async_trait]
    impl RemoteConnection for MockRemoteConn {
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
            _cancel: &CancellationToken,
        ) -> RusmitResult<String> {
            Ok(format!("200 OK: {command}"))
        }
        async fn keep_alive(&self, _cancel: &CancellationToken) -> RusmitResult<()> {
            Ok(())
        }
    }

    struct MockFactory(Arc<MockRemoteState>);

    #[async_trait]
    impl ConnectionFactory for MockFactory {
        async fn open(
            &self,
            _creds: &ConnectionCredentials,
            _transcript: Option<rusmit_core::TranscriptSink>,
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

    #[test]
    fn state_models_shortcuts_protocols_and_secret_redaction_matrix() {
        assert_eq!(FileViewMode::ALL.len(), 4);
        assert_eq!(PreferenceTab::ALL.len(), 8);
        let mut dp = DualPaneState::default();
        let idx = dp.add_tab("Production");
        assert!(dp.select_tab(idx));
        dp.active_tab_mut().right_pane.view_mode = FileViewMode::Gallery;
        let closed_tok = dp.tabs[idx].cancel_token.clone();
        assert!(dp.close_tab(idx) && closed_tok.is_cancelled());

        let mut pane = PaneState::default();
        pane.navigate_to(VfsPath::parse("/var/www").expect("path"));
        assert_eq!(pane.breadcrumbs().len(), 3);
        assert_eq!(
            pane.go_back().map(|p| p.as_str().to_string()),
            Some("/".to_string())
        );
        assert_eq!(
            pane.go_forward().map(|p| p.as_str().to_string()),
            Some("/var/www".to_string())
        );

        let reg = ShortcutRegistry::default_clean_room();
        for (key, cmd) in [
            ("cmd-k", MenuCommand::Connect),
            ("cmd-shift-r", MenuCommand::TransferSelected),
            ("ctrl-cmd-t", MenuCommand::ToggleTranscriptDrawer),
        ] {
            assert_eq!(reg.by_keystroke(key).map(|e| e.command), Some(cmd));
        }

        let mut sheet = ConnectSheetModel::default();
        for &variant in ProtocolKind::all_variants() {
            sheet.set_protocol(variant);
            sheet.host = "example.test".to_string();
            let creds = sheet.to_credentials().expect("creds");
            assert_eq!(
                (creds.protocol, creds.port),
                (variant, variant.default_port())
            );
        }
        sheet.password_or_token = Some("CONN_SECRET_VAL".to_string());
        sheet.ssh_key_passphrase = Some("KEY_PASS_VAL".to_string());
        sheet.form_fields.s3_secret_access_key = Some("S3_SEC_VAL".to_string());
        sheet.form_fields.oauth_access_token = Some("OA_TOK_VAL".to_string());
        let s_dbg = format!("{sheet:?}");
        let s_json = serde_json::to_string(&sheet).expect("json");
        for tok in [
            "CONN_SECRET_VAL",
            "KEY_PASS_VAL",
            "S3_SEC_VAL",
            "OA_TOK_VAL",
        ] {
            assert!(!s_dbg.contains(tok) && !s_json.contains(tok));
        }
        sheet.cancel_draft();
        assert!(!sheet.draft_dirty && sheet.host.is_empty());

        let mut rename = BatchRenameModel {
            source_names: vec!["Draft_One.txt".to_string()],
            find: "draft".to_string(),
            replace: "final".to_string(),
            ..Default::default()
        };
        rename.recompute_preview();
        assert_eq!(rename.preview_names[0].1, "final_One.txt");
        let mut info = GetInfoModel::default();
        info.toggle_perm_bit(0o100);
        assert_eq!(info.rwx_string(), "rwxr--r--");
        assert!(info.set_octal("9999").is_err());

        let mut ql = QuickLookPreviewModel::default();
        ql.open_bytes(VfsPath::parse("/b.bin").expect("p"), &[0, 1, 65, 66], None);
        assert_eq!(ql.kind, QuickLookPreviewKind::Hex);
        ql.open_bytes(
            VfsPath::parse("/i.png").expect("p"),
            &[0x89, 0x50, 0x4e, 0x47],
            None,
        );
        assert_eq!(ql.kind, QuickLookPreviewKind::Image);

        let mut prefs = PreferencesModel {
            proxy_password: Some("PREF_PROXY_SEC".to_string()),
            vault_passphrase: Some("PREF_VAULT_SEC".to_string()),
            ..Default::default()
        };
        assert!(prefs.validate_vault().is_ok());
        assert!(!format!("{prefs:?}").contains("PREF_PROXY_SEC"));
        prefs.vault_backend = SyncVaultBackend::GitRepository {
            remote_url: "https://sync.invalid.example".to_string(),
        };
        assert!(prefs.validate_vault().is_err());
    }

    #[tokio::test]
    async fn isolated_engine_vfs_favorites_url_bonjour_and_ssh_matrix() {
        let temp = TempDirGuard::new("rusmit_gpui_iso_vfs");
        let local_dir = temp.path().join("local");
        let ssh_dir = temp.path().join("ssh");
        std::fs::create_dir_all(&local_dir).expect("local dir");

        let mut bridge = AppEngineBridge::isolated(temp.path()).expect("bridge");
        bridge
            .init_favorites_from_disk()
            .await
            .expect("init favorites");
        assert!(bridge.is_isolated());

        let cancel = CancellationToken::new();
        bridge
            .create_local_folder(&local_dir, "docs", &cancel)
            .await
            .expect("mkdir");
        bridge
            .create_local_file(&local_dir, "draft_a.txt", &cancel)
            .await
            .expect("touch");
        tokio::fs::write(local_dir.join("draft_a.txt"), b"hello clean-room")
            .await
            .expect("write");
        assert_eq!(
            bridge
                .list_local_dir(&local_dir, &cancel)
                .await
                .expect("list")
                .len(),
            2
        );
        let hash = bridge
            .hash_local_file(
                &local_dir.join("draft_a.txt"),
                ChecksumAlgorithm::Sha256,
                &cancel,
            )
            .await
            .expect("hash");
        assert_eq!(hash.len(), 64);

        let ql = bridge
            .open_local_quicklook(&local_dir.join("draft_a.txt"), &cancel)
            .await
            .expect("quicklook");
        assert_eq!(ql.text_preview.as_deref(), Some("hello clean-room"));

        let fav = FavoriteRecord::new("Mock SFTP", ProtocolKind::Sftp, "127.0.0.1");
        let saved = bridge
            .save_favorite(fav, Some("secret-token"))
            .await
            .expect("save fav");
        assert_eq!(
            bridge
                .load_favorite_secret(&saved)
                .await
                .expect("load")
                .as_deref(),
            Some("secret-token")
        );
        bridge
            .save_place(PlaceBookmark::new("TempLocal", local_dir.to_string_lossy()).expect("pl"))
            .await
            .expect("save place");
        let snap = bridge.load_favorites_snapshot().await.expect("snap");
        assert_eq!((snap.favorites.len(), snap.places.len()), (1, 1));

        assert!(
            !bridge
                .discover_bonjour(Duration::from_millis(20), &cancel)
                .await
                .expect("bj")
                .is_empty()
        );
        assert_eq!(
            bridge
                .parse_url_action("sftp://alice@127.0.0.1:2222/var/www")
                .expect("url")
                .action,
            UrlActionKind::Connect
        );
        assert_eq!(
            bridge
                .parse_url_action("x-rusmit-reg://activate")
                .expect_err("reg")
                .kind,
            ErrorKind::UnsupportedOperation
        );

        let key_entry = bridge
            .generate_ssh_key(
                &KeyGenerationDraft {
                    key_type: SshKeyType::Ed25519,
                    output_filename: "id_clean_test".to_string(),
                    ..Default::default()
                },
                &ssh_dir,
            )
            .expect("gen ssh key");
        assert!(key_entry.fingerprint_sha256.starts_with("SHA256:"));
        assert_eq!(
            bridge.list_ssh_keys_in_dir(&ssh_dir).expect("keys").len(),
            1
        );

        let prefs = PreferencesModel {
            vault_backend: SyncVaultBackend::LocalVault {
                path: temp.path().join("vault").to_string_lossy().into_owned(),
            },
            vault_passphrase: Some("vault-secret-passphrase".to_string()),
            ..Default::default()
        };
        assert_eq!(
            bridge
                .sync_vault(&prefs, b"{}".to_vec(), &cancel)
                .await
                .expect("v")
                .expect("c")
                .revision,
            1
        );
    }

    #[tokio::test]
    async fn isolated_engine_remote_editor_staging_queue_and_sync_matrix() {
        let temp = TempDirGuard::new("rusmit_gpui_iso_remote");
        let local_dir = temp.path().join("local");
        let sync_dst = temp.path().join("sync_dst");
        std::fs::create_dir_all(&local_dir).expect("local");
        std::fs::create_dir_all(&sync_dst).expect("sync_dst");
        std::fs::write(local_dir.join("draft_a.txt"), b"payload").expect("seed");

        let mock_state = Arc::new(MockRemoteState::default());
        mock_state
            .files
            .lock()
            .expect("lock")
            .insert("/remote/config.toml".to_string(), b"port = 8080\n".to_vec());
        let bridge = AppEngineBridge::isolated(temp.path())
            .expect("bridge")
            .with_connection_factory(Arc::new(MockFactory(Arc::clone(&mock_state))));

        let mut app = AppState::isolated(temp.path());
        let tab_id = app.active_window().dual_pane.active_tab().id;
        let cancel = app
            .active_window()
            .dual_pane
            .active_tab()
            .cancel_token
            .clone();

        let sheet = ConnectSheetModel {
            host: "127.0.0.1".to_string(),
            username: "tester".to_string(),
            password_or_token: Some("pw".to_string()),
            ..Default::default()
        };
        assert_eq!(
            bridge
                .connect_tab_with_sheet(tab_id, &sheet, &cancel)
                .await
                .expect("c")
                .as_str(),
            "/remote"
        );

        let remote_file = VfsPath::parse("/remote/config.toml").expect("path");
        let mut editor = bridge
            .open_remote_editor(tab_id, &remote_file, &cancel)
            .await
            .expect("ed");
        let staging_path = editor.local_staging_path.clone().expect("staging");
        assert!(staging_path.exists() && bridge.tracked_staging_count(tab_id) == 1);

        editor.edit_content("port = 9090\n");
        mock_state.fail_uploads.store(true, Ordering::SeqCst);
        assert_eq!(
            bridge
                .save_remote_editor(tab_id, &mut editor, &cancel)
                .await
                .expect_err("fail")
                .kind,
            ErrorKind::NetworkIo
        );
        assert!(editor.dirty && editor.save_error.is_some());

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
        assert!(!staging_path.exists());

        let payload = DragDropPayload {
            source_pane: SelectedPane::Left,
            source_endpoint: DragDropEndpoint::Local {
                root_dir: local_dir.clone(),
            },
            items: vec![
                VfsPath::parse(&local_dir.join("draft_a.txt").to_string_lossy()).expect("p"),
            ],
            bypass_rules: false,
            conflict_mode: ConflictMode::Overwrite,
        };
        let dest_ep = DragDropEndpoint::Remote {
            protocol: ProtocolKind::Sftp,
            host: "127.0.0.1".to_string(),
            directory: VfsPath::parse("/remote").expect("p"),
        };
        assert_eq!(
            bridge
                .enqueue_drag_drop(tab_id, &payload, &dest_ep)
                .await
                .expect("dnd")
                .len(),
            1
        );
        assert_eq!(
            bridge
                .run_pending_transfers(&cancel)
                .await
                .expect("run")
                .completed,
            1
        );

        let sync_opts = SyncOptions {
            direction: SyncDirection::LocalToRemote,
            ..Default::default()
        };
        let (src_s, dst_s) = (
            SyncEndpoint::local(&local_dir),
            SyncEndpoint::local(&sync_dst),
        );
        assert!(
            !bridge
                .plan_sync_endpoints(&src_s, &dst_s, &sync_opts, &cancel)
                .await
                .expect("p")
                .actions
                .is_empty()
        );
        assert_eq!(
            bridge
                .execute_sync_endpoints(&src_s, &dst_s, &sync_opts, &cancel)
                .await
                .expect("e")
                .1
                .transferred_count,
            1
        );

        let editor2 = bridge
            .open_remote_editor(tab_id, &remote_file, &cancel)
            .await
            .expect("ed2");
        let staged2 = editor2.local_staging_path.expect("s2");
        app.active_window_mut().dual_pane.close_tab(0);
        bridge.cleanup_tab_staging(tab_id);
        assert!(cancel.is_cancelled() && !staged2.exists());
        bridge.disconnect_tab(tab_id).await;
    }
}
