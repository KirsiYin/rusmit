pub mod bundle;
pub mod engine;
pub mod state;
#[cfg(feature = "gpui-native")]
pub mod ui;

pub use engine::{AppEngineBridge, AppEngineConfig, IsolatedMode};
pub use state::*;

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use rusmit_core::{CancellationToken, ErrorKind, RusmitError, RusmitResult};
    use rusmit_favorites::{FavoriteRecord, PlaceBookmark, UrlActionKind};
    use rusmit_protocols::{
        ConnectionCredentials, ConnectionFactory, ConnectionOptions, ProtocolKind,
        RemoteConnection, TransferRequest,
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

    // =========================================================================
    // Preserved 5 original matrix-bound tests
    // =========================================================================

    #[test]
    fn dual_pane_tab_and_view_modes_state() {
        assert_eq!(FileViewMode::ALL.len(), 4);
        let mut state = DualPaneState::default();
        assert_eq!(state.tabs.len(), 1);
        let idx = state.add_tab("Production");
        assert_eq!(idx, 1);
        assert!(state.select_tab(1));
        state.active_tab_mut().right_pane.view_mode = FileViewMode::Gallery;
        assert_eq!(state.tabs[1].right_pane.view_mode, FileViewMode::Gallery);

        let token = state.tabs[1].cancel_token.clone();
        assert!(state.close_tab(1));
        assert!(token.is_cancelled());
    }

    #[test]
    fn dialog_and_hud_models_initialize() {
        let mut connect = ConnectSheetModel::default();
        assert_eq!(connect.protocol, ProtocolKind::Sftp);
        assert_eq!(connect.port, 22);
        connect.host = "127.0.0.1".to_string();
        connect.draft_dirty = true;
        connect.cancel_draft();
        assert!(!connect.draft_dirty);
        assert!(connect.host.is_empty());

        let hud = ActivityQueueHudModel::default();
        assert!(!hud.visible);
        assert!(hud.jobs.is_empty());

        let transcript = TranscriptDrawerModel::default();
        assert!(!transcript.open);
    }

    #[test]
    fn batch_rename_and_get_info_models() {
        let rename = BatchRenameModel {
            find: "draft".to_string(),
            replace: "final".to_string(),
            use_regex: false,
            preview_names: vec![("draft.txt".to_string(), "final.txt".to_string())],
            ..Default::default()
        };
        assert_eq!(rename.preview_names.len(), 1);

        let info = GetInfoModel::default();
        assert!(!info.apply_recursively);
        assert_eq!(info.permissions.octal_mode().as_deref(), Some("0644"));
    }

    #[test]
    fn conflict_and_sync_sheet_models() {
        let conflict = ConflictPromptModel::default();
        assert_eq!(conflict.selected_mode, ConflictMode::Ask);
        assert!(!conflict.apply_to_all);

        let sync = SyncSheetModel::default();
        assert!(!sync.options.delete_orphaned);
        assert!(!sync.running);
    }

    #[test]
    fn remote_editor_dirty_and_preview_state() {
        let mut editor = RemoteEditorModel::default();
        assert_eq!(editor.encoding, "UTF-8");
        assert!(!editor.dirty);
        editor.edit_content("updated config");
        assert!(editor.dirty);
        editor.mark_saved();
        assert!(!editor.dirty);
        assert!(!editor.quicklook.active);
    }

    // =========================================================================
    // Phase 8 M1 comprehensive unit tests
    // =========================================================================

    #[test]
    fn secret_fields_are_redacted_in_debug_and_skipped_in_serde() {
        let mut connect = ConnectSheetModel {
            host: "sftp.example.test".to_string(),
            username: "deploy".to_string(),
            password_or_token: Some("SUPER_SECRET_PASSWORD_123".to_string()),
            ssh_key_passphrase: Some("KEY_PASSPHRASE_456".to_string()),
            ..Default::default()
        };
        connect.form_fields.s3_secret_access_key = Some("S3_SECRET_789".to_string());
        connect.form_fields.s3_session_token = Some("S3_SESSION_TOK".to_string());
        connect.form_fields.b2_application_key = Some("B2_APP_KEY_SECRET".to_string());
        connect.form_fields.azure_sas_or_key = Some("AZURE_KEY_SECRET".to_string());
        connect.form_fields.swift_api_key = Some("SWIFT_SECRET_KEY".to_string());
        connect.form_fields.oauth_access_token = Some("OAUTH_ACCESS_SECRET".to_string());
        connect.form_fields.oauth_refresh_token = Some("OAUTH_REFRESH_SECRET".to_string());

        let dbg = format!("{connect:?}");
        let json = serde_json::to_string(&connect).expect("serialize connect");
        for leak in [
            "SUPER_SECRET_PASSWORD_123",
            "KEY_PASSPHRASE_456",
            "S3_SECRET_789",
            "S3_SESSION_TOK",
            "B2_APP_KEY_SECRET",
            "AZURE_KEY_SECRET",
            "SWIFT_SECRET_KEY",
            "OAUTH_ACCESS_SECRET",
            "OAUTH_REFRESH_SECRET",
        ] {
            assert!(!dbg.contains(leak), "Debug leaked {leak}");
            assert!(!json.contains(leak), "JSON leaked {leak}");
        }
        assert!(dbg.contains("[REDACTED]"));

        let prompt = PasswordPromptModel {
            username: "alice".to_string(),
            password: "PROMPT_SECRET_VALUE".to_string(),
            ..Default::default()
        };
        assert!(!format!("{prompt:?}").contains("PROMPT_SECRET_VALUE"));
        assert!(
            !serde_json::to_string(&prompt)
                .expect("json")
                .contains("PROMPT_SECRET_VALUE")
        );

        let prefs = PreferencesModel {
            proxy_password: Some("PROXY_SECRET_PW".to_string()),
            vault_passphrase: Some("VAULT_MASTER_PASS".to_string()),
            vault_s3_secret_key: Some("VAULT_S3_SEC".to_string()),
            key_gen_draft: KeyGenerationDraft {
                passphrase: "SSH_GEN_PASS".to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        let p_dbg = format!("{prefs:?}");
        let p_json = serde_json::to_string(&prefs).expect("serialize prefs");
        for leak in [
            "PROXY_SECRET_PW",
            "VAULT_MASTER_PASS",
            "VAULT_S3_SEC",
            "SSH_GEN_PASS",
        ] {
            assert!(!p_dbg.contains(leak), "Prefs Debug leaked {leak}");
            assert!(!p_json.contains(leak), "Prefs JSON leaked {leak}");
        }

        let fav_ed = FavoritesEditorModel {
            draft_secret: Some("FAV_DRAFT_SECRET".to_string()),
            ..Default::default()
        };
        assert!(!format!("{fav_ed:?}").contains("FAV_DRAFT_SECRET"));
        assert!(
            !serde_json::to_string(&fav_ed)
                .expect("json")
                .contains("FAV_DRAFT_SECRET")
        );
    }

    #[test]
    fn batch_rename_modes_and_get_info_permissions() {
        let mut rename = BatchRenameModel {
            source_names: vec!["Draft_One.txt".to_string(), "draft_two.md".to_string()],
            find: "draft".to_string(),
            replace: "final".to_string(),
            match_case: false,
            mode: BatchRenameMode::ReplaceText,
            ..Default::default()
        };
        rename.recompute_preview();
        assert_eq!(rename.preview_names[0].1, "final_One.txt");
        assert_eq!(rename.preview_names[1].1, "final_two.md");

        rename.mode = BatchRenameMode::AddText;
        rename.add_text = "_v2".to_string();
        rename.add_placement = AddTextPlacement::AfterName;
        rename.recompute_preview();
        assert_eq!(rename.preview_names[0].1, "Draft_One_v2.txt");

        rename.mode = BatchRenameMode::FormatNameAndCounter;
        rename.format_base = "asset_".to_string();
        rename.start_index = 5;
        rename.zero_pad = 3;
        rename.recompute_preview();
        assert_eq!(rename.preview_names[0].1, "asset_005.txt");
        assert_eq!(rename.preview_names[1].1, "asset_006.md");

        rename.mode = BatchRenameMode::RegexReplace;
        rename.find = "[invalid".to_string();
        rename.recompute_preview();
        assert!(rename.regex_error.is_some());

        let mut info = GetInfoModel::default();
        assert_eq!(info.rwx_string(), "rw-r--r--");
        info.toggle_perm_bit(0o100);
        assert_eq!(info.rwx_string(), "rwxr--r--");
        assert_eq!(info.octal_input, "0744");
        info.set_octal("755").expect("valid octal");
        assert_eq!(info.rwx_string(), "rwxr-xr-x");
        assert!(info.set_octal("9999").is_err());
    }

    #[test]
    fn shortcuts_connect_protocols_and_preferences_vault_validation() {
        let registry = ShortcutRegistry::default_clean_room();
        assert_eq!(
            registry.by_keystroke("cmd-k").map(|e| e.command),
            Some(MenuCommand::Connect)
        );
        assert_eq!(
            registry.by_keystroke("cmd-shift-r").map(|e| e.command),
            Some(MenuCommand::TransferSelected)
        );
        assert_eq!(
            registry.by_keystroke("ctrl-cmd-t").map(|e| e.command),
            Some(MenuCommand::ToggleTranscriptDrawer)
        );

        assert_eq!(PreferenceTab::ALL.len(), 8);
        let mut prefs = PreferencesModel::default();
        assert!(prefs.validate_vault().is_ok());
        let disallowed_host = "https://sync.invalid.example".to_string();
        prefs.vault_backend = SyncVaultBackend::GitRepository {
            remote_url: disallowed_host,
        };
        assert!(prefs.validate_vault().is_err());

        let mut sheet = ConnectSheetModel::default();
        for &variant in ProtocolKind::all_variants() {
            sheet.set_protocol(variant);
            sheet.host = "example.test".to_string();
            let creds = sheet.to_credentials().expect("build credentials");
            assert_eq!(creds.protocol, variant);
            assert_eq!(creds.port, variant.default_port());
        }
    }

    #[tokio::test]
    async fn engine_bridge_isolated_vfs_favorites_queue_sync_editor_and_ssh() {
        let temp = TempDirGuard::new("rusmit_gpui_m1");
        let local_dir = temp.path().join("local");
        let sync_dst_dir = temp.path().join("sync_dst");
        let ssh_dir = temp.path().join("ssh");
        std::fs::create_dir_all(&local_dir).expect("local dir");
        std::fs::create_dir_all(&sync_dst_dir).expect("sync dst dir");

        let mock_state = Arc::new(MockRemoteState::default());
        mock_state
            .files
            .lock()
            .expect("lock")
            .insert("/remote/config.toml".to_string(), b"port = 8080\n".to_vec());

        let mut bridge = AppEngineBridge::isolated(temp.path())
            .expect("bridge")
            .with_connection_factory(Arc::new(MockFactory(Arc::clone(&mock_state))));
        bridge
            .init_favorites_from_disk()
            .await
            .expect("init favorites");
        assert!(bridge.is_isolated());

        let cancel = CancellationToken::new();

        // 1. Local FS + QuickLook + Batch Rename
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
        let listed = bridge
            .list_local_dir(&local_dir, &cancel)
            .await
            .expect("list local");
        assert_eq!(listed.len(), 2);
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
        assert!(ql.active);
        assert_eq!(ql.kind, QuickLookPreviewKind::Text);
        assert_eq!(ql.text_preview.as_deref(), Some("hello clean-room"));

        // 2. Favorites + Keychain + Bonjour + URL action
        let fav = FavoriteRecord::new("Mock SFTP", ProtocolKind::Sftp, "127.0.0.1");
        let saved = bridge
            .save_favorite(fav, Some("secret-token"))
            .await
            .expect("save fav");
        assert_eq!(
            bridge
                .load_favorite_secret(&saved)
                .await
                .expect("load secret")
                .as_deref(),
            Some("secret-token")
        );
        bridge
            .save_place(
                PlaceBookmark::new("TempLocal", local_dir.to_string_lossy()).expect("place"),
            )
            .await
            .expect("save place");
        let snap = bridge.load_favorites_snapshot().await.expect("snap");
        assert_eq!(snap.favorites.len(), 1);
        assert_eq!(snap.places.len(), 1);

        let bonjour = bridge
            .discover_bonjour(Duration::from_millis(20), &cancel)
            .await
            .expect("bonjour");
        assert!(!bonjour.is_empty());

        let url_ok = bridge
            .parse_url_action("sftp://alice@127.0.0.1:2222/var/www")
            .expect("parse sftp url");
        assert_eq!(url_ok.action, UrlActionKind::Connect);
        let excluded_reg = "x-rusmit-reg://activate";
        assert_eq!(
            bridge
                .parse_url_action(excluded_reg)
                .expect_err("excluded reg")
                .kind,
            ErrorKind::UnsupportedOperation
        );

        // 3. Connect tab + Remote editor save failure/success invariants + staging cleanup
        let tab_id = Uuid::new_v4();
        let sheet = ConnectSheetModel {
            host: "127.0.0.1".to_string(),
            username: "tester".to_string(),
            password_or_token: Some("pw".to_string()),
            ..Default::default()
        };
        let pwd = bridge
            .connect_tab_with_sheet(tab_id, &sheet, &cancel)
            .await
            .expect("connect");
        assert_eq!(pwd.as_str(), "/remote");

        let remote_file = VfsPath::parse("/remote/config.toml").expect("path");
        let mut editor = bridge
            .open_remote_editor(tab_id, &remote_file, &cancel)
            .await
            .expect("open editor");
        assert!(!editor.dirty);
        assert_eq!(editor.line_count(), 2);
        let staging_path = editor.local_staging_path.clone().expect("staging file");
        assert!(staging_path.exists());
        assert_eq!(bridge.tracked_staging_count(tab_id), 1);

        editor.edit_content("port = 9090\n");
        assert!(editor.dirty);
        assert_eq!(
            editor.request_close(),
            CloseEditorGuard::ConfirmSaveDiscardCancel
        );

        // Upload failure MUST keep dirty == true
        mock_state.fail_uploads.store(true, Ordering::SeqCst);
        let save_err = bridge
            .save_remote_editor(tab_id, &mut editor, &cancel)
            .await
            .expect_err("upload failure propagates");
        assert_eq!(save_err.kind, ErrorKind::NetworkIo);
        assert!(editor.dirty);
        assert!(editor.save_error.is_some());

        // Upload success clears dirty
        mock_state.fail_uploads.store(false, Ordering::SeqCst);
        bridge
            .save_remote_editor(tab_id, &mut editor, &cancel)
            .await
            .expect("upload succeeds");
        assert!(!editor.dirty);
        assert_eq!(
            bridge.close_remote_editor(&mut editor, false),
            CloseEditorGuard::AllowImmediate
        );
        assert!(!staging_path.exists());
        assert_eq!(bridge.tracked_staging_count(tab_id), 0);

        // 4. Drag-and-drop transfer Local -> Remote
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
        let job_ids = bridge
            .enqueue_drag_drop(tab_id, &payload, &dest_ep)
            .await
            .expect("enqueue dnd");
        assert_eq!(job_ids.len(), 1);
        let q_report = bridge
            .run_pending_transfers(&cancel)
            .await
            .expect("run queue");
        assert_eq!(q_report.completed, 1);

        // 5. Folder Sync simulate + execute
        let sync_opts = SyncOptions {
            direction: SyncDirection::LocalToRemote,
            ..Default::default()
        };
        let src_sync = SyncEndpoint::local(&local_dir);
        let dst_sync = SyncEndpoint::local(&sync_dst_dir);
        let sim_plan = bridge
            .plan_sync_endpoints(&src_sync, &dst_sync, &sync_opts, &cancel)
            .await
            .expect("simulate sync");
        assert!(!sim_plan.actions.is_empty());
        assert!(!sync_dst_dir.join("draft_a.txt").exists());
        let (_, sync_rep) = bridge
            .execute_sync_endpoints(&src_sync, &dst_sync, &sync_opts, &cancel)
            .await
            .expect("exec sync");
        assert_eq!(sync_rep.transferred_count, 1);
        assert!(sync_dst_dir.join("draft_a.txt").exists());

        // 6. SSH key generation + listing + Vault sync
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
        let listed_keys = bridge.list_ssh_keys_in_dir(&ssh_dir).expect("list keys");
        assert_eq!(listed_keys.len(), 1);

        let prefs = PreferencesModel {
            vault_backend: SyncVaultBackend::LocalVault {
                path: temp.path().join("vault").to_string_lossy().into_owned(),
            },
            vault_passphrase: Some("vault-secret-passphrase".to_string()),
            ..Default::default()
        };
        let cursor = bridge
            .sync_vault(&prefs, b"{}".to_vec(), &cancel)
            .await
            .expect("sync vault")
            .expect("cursor");
        assert_eq!(cursor.revision, 1);

        bridge.disconnect_tab(tab_id).await;
    }

    #[tokio::test]
    async fn engine_staging_cleanup_on_tab_cancel_and_ui_edge_cases() {
        let temp = TempDirGuard::new("rusmit_gpui_edge");
        let mock_state = Arc::new(MockRemoteState::default());
        mock_state
            .files
            .lock()
            .expect("lock")
            .insert("/notes.txt".to_string(), b"line1\nline2".to_vec());

        let bridge = AppEngineBridge::isolated(temp.path())
            .expect("bridge")
            .with_connection_factory(Arc::new(MockFactory(Arc::clone(&mock_state))));

        let mut app = AppState::isolated(temp.path());
        assert!(app.isolated_mode);
        let tab_id = app.active_window().dual_pane.active_tab().id;
        let tab_cancel = app
            .active_window()
            .dual_pane
            .active_tab()
            .cancel_token
            .clone();

        let creds = ConnectionCredentials {
            protocol: ProtocolKind::Sftp,
            host: "127.0.0.1".to_string(),
            port: 22,
            username: "u".to_string(),
            password_or_token: Some("p".to_string()),
            initial_path: None,
            trust_policy: rusmit_core::TlsTrustPolicy::InsecureTestbedOnly,
        };
        bridge
            .connect_tab_direct(tab_id, creds, ConnectionOptions::default(), &tab_cancel)
            .await
            .expect("connect direct");

        let remote_path = VfsPath::parse("/notes.txt").expect("path");
        let editor = bridge
            .open_remote_editor(tab_id, &remote_path, &tab_cancel)
            .await
            .expect("open editor");
        let staged = editor.local_staging_path.clone().expect("staged path");
        assert!(staged.exists());

        // Closing the tab cancels tab_cancel; cleanup_tab_staging deletes staging files.
        app.active_window_mut().dual_pane.close_tab(0);
        assert!(tab_cancel.is_cancelled());
        bridge.cleanup_tab_staging(tab_id);
        assert!(!staged.exists());

        // QuickLook hex & image previews
        let mut ql = QuickLookPreviewModel::default();
        ql.open_bytes(
            VfsPath::parse("/blob.bin").expect("p"),
            &[0x00, 0x01, 0x41, 0x42],
            None,
        );
        assert_eq!(ql.kind, QuickLookPreviewKind::Hex);
        assert!(
            ql.hex_preview
                .as_deref()
                .unwrap_or("")
                .contains("00 01 41 42")
        );

        ql.open_bytes(
            VfsPath::parse("/logo.png").expect("p"),
            &[0x89, 0x50, 0x4e, 0x47],
            None,
        );
        assert_eq!(ql.kind, QuickLookPreviewKind::Image);
        assert!(ql.image_bytes.is_some());

        // DualPane navigation, breadcrumbs, and linked navigation
        let mut pane = PaneState::default();
        pane.navigate_to(VfsPath::parse("/var/www").expect("p"));
        assert_eq!(pane.breadcrumbs().len(), 3);
        assert_eq!(
            pane.go_back().map(|p| p.as_str().to_string()),
            Some("/".to_string())
        );
        assert_eq!(
            pane.go_forward().map(|p| p.as_str().to_string()),
            Some("/var/www".to_string())
        );

        // NewBucketModel & NewItemModel validation
        let bad_bucket = NewBucketModel {
            bucket_name: "ab".to_string(),
            ..Default::default()
        };
        assert!(bad_bucket.validate().is_err());

        let bad_symlink = NewItemModel {
            kind: NewItemKind::Symlink,
            name: "link".to_string(),
            symlink_target: String::new(),
            ..Default::default()
        };
        assert!(bad_symlink.validate().is_err());
    }
}
