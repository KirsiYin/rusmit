#![cfg(feature = "gpui-native")]

use rusmit_core::{CancellationToken, TranscriptDirection};
use rusmit_gpui::ui::gpui::{App, AsyncApp, WindowHandle, point, px};
use rusmit_gpui::ui::theme::ThemePalette;
use rusmit_gpui::ui::widgets::{build_hover_tooltip, render_progress_bar};
use rusmit_gpui::ui::{
    ContextMenuState, RootWindowView, install_app_menus_and_quit,
    open_rusmit_window_with_visibility, register_keybindings,
};
use rusmit_gpui::{
    ActiveSheet, AddTextPlacement, AppEngineBridge, AppEngineConfig, AppState, BatchRenameMode,
    CloseEditorGuard, ConnectSheetModel, FileViewMode, JobByteProgress, KeyGenerationDraft,
    NewItemKind, PaneEndpointKind, PreferenceTab, ProtocolKindDraft, QuickLookPreviewKind,
    SelectedPane, ThemeMode,
};
use rusmit_protocols::ProtocolKind;
use rusmit_queue::{JobState, TransferJob};
use rusmit_ssh::SshKeyType;
use rusmit_testkit::mock_servers::{InMemoryRemoteFactory, InMemoryRemoteState};
use rusmit_vfs::{NodeKind, VfsNode, VfsPath};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

async fn render_configured_hidden_window(
    base_state: &AppState,
    engine: &Arc<AppEngineBridge>,
    cx: &mut AsyncApp,
    configure: impl FnOnce(&mut AppState),
) {
    let mut st = base_state.clone();
    configure(&mut st);
    let open_task = cx
        .update(|cx| open_rusmit_window_with_visibility(st, Arc::clone(engine), None, false, cx));
    let win = open_task.await.expect("open hidden GPUI window");
    let _ = win.update(cx, |_, window, _| {
        window.remove_window();
    });
}

async fn audit_browser_views_splitter_progress_and_palettes(
    base_state: &AppState,
    engine: &Arc<AppEngineBridge>,
    cx: &mut AsyncApp,
) {
    let sample_nodes = vec![
        VfsNode::new(
            "sub",
            VfsPath::parse("/local/sub").unwrap(),
            NodeKind::Folder,
            0,
        ),
        VfsNode::new(
            "long_report_archive_2026_final_verified.tar.zst",
            VfsPath::parse("/local/long_report_archive_2026_final_verified.tar.zst").unwrap(),
            NodeKind::File,
            2048,
        ),
    ];

    for mode in [
        FileViewMode::Outline,
        FileViewMode::Icon,
        FileViewMode::Column,
        FileViewMode::Gallery,
    ] {
        let nodes = sample_nodes.clone();
        render_configured_hidden_window(base_state, engine, cx, |st| {
            let tab = st.active_window_mut().dual_pane.active_tab_mut();
            tab.left_pane.view_mode = mode;
            tab.left_pane.set_nodes(nodes.clone());
            tab.left_pane
                .column_browser
                .reset_to_root(VfsPath::parse("/local").unwrap(), nodes.clone());
            tab.left_pane.column_browser.push_column(
                0,
                VfsPath::parse("/local/sub").unwrap(),
                nodes,
            );
            tab.set_split_ratio(0.36);
            tab.inspector_open = true;
            st.transcript_drawer.open = true;

            let mut running = TransferJob::new(
                VfsPath::parse("/local/data.bin").unwrap(),
                VfsPath::parse("/remote/data.bin").unwrap(),
            );
            let _ = running.transition_to(JobState::Running);
            let job_id = running.id;
            st.activity_hud.jobs.push(running);
            st.activity_hud.job_progress.insert(
                job_id,
                JobByteProgress {
                    bytes_transferred: 512 * 1024,
                    total_bytes: Some(1024 * 1024),
                    bytes_per_second: 256 * 1024,
                },
            );
        })
        .await;
    }

    // Dual-pane splitter active drag, popovers, context menu, and all 4 theme palettes
    let open_task = cx.update(|cx| {
        open_rusmit_window_with_visibility(
            base_state.clone(),
            Arc::clone(engine),
            None,
            false,
            cx,
        )
    });
    let win = open_task.await.expect("open palette & popover window");
    win.update(cx, |view, window, cx| {
        view.resizing_dual_pane = true;
        view.activity_popover_open = true;
        view.view_options_popover_open = true;
        view.context_menu = Some(ContextMenuState {
            pane: SelectedPane::Left,
            position: point(px(240.0), px(180.0)),
        });
        view.state.confirm_quit_prompt_open = true;

        for theme in [ThemeMode::Light, ThemeMode::Dark, ThemeMode::System] {
            view.state.preferences.theme = theme;
            let pal = ThemePalette::for_mode(theme, Some(window));
            view.inputs.sync_palette(pal, cx);
            let _ = build_hover_tooltip(
                "full_name.txt",
                Some("/local/full_name.txt".into()),
                pal,
                cx,
            );
            let _ = render_progress_bar(Some(0.65), pal.accent, pal.border_subtle, 6.0);
        }
        let hc = ThemePalette::high_contrast();
        assert!(hc.is_dark);
        view.inputs.sync_palette(hc, cx);
        assert_eq!(view.inputs.remote_editor.read(cx).palette, hc);
        window.refresh();
        window.remove_window();
    })
    .expect("update palette & popover window");
}

async fn audit_all_modal_sheets_and_preferences_tabs(
    base_state: &AppState,
    engine: &Arc<AppEngineBridge>,
    cx: &mut AsyncApp,
) {
    for proto in [
        ProtocolKind::Sftp,
        ProtocolKind::Ftp,
        ProtocolKind::S3,
        ProtocolKind::S3IamRole,
        ProtocolKind::Azure,
        ProtocolKind::B2,
        ProtocolKind::OpenStackSwift,
        ProtocolKind::GoogleDrive,
    ] {
        render_configured_hidden_window(base_state, engine, cx, |st| {
            st.connect_sheet.set_protocol(proto);
            st.connect_sheet.save_to_favorites = true;
            st.active_window_mut().active_sheet = ActiveSheet::Connect;
        })
        .await;
    }

    for tab in PreferenceTab::ALL {
        render_configured_hidden_window(base_state, engine, cx, |st| {
            st.preferences.active_tab = tab;
            st.active_window_mut().active_sheet = ActiveSheet::Preferences;
        })
        .await;
    }

    for sheet in [
        ActiveSheet::Servers,
        ActiveSheet::FavoritesEditor,
        ActiveSheet::NewBucket,
        ActiveSheet::S3Regions,
        ActiveSheet::OAuth,
        ActiveSheet::Sync,
        ActiveSheet::BatchRename,
        ActiveSheet::GetInfo,
        ActiveSheet::RawCommand,
        ActiveSheet::GoToFolder,
        ActiveSheet::MoveFiles,
        ActiveSheet::NewItem,
        ActiveSheet::Conflict,
        ActiveSheet::GroupError,
        ActiveSheet::PasswordPrompt,
        ActiveSheet::Certificate,
        ActiveSheet::ViewOptions,
        ActiveSheet::RemoteEditor,
        ActiveSheet::QuickLook,
        ActiveSheet::FirstLaunch,
        ActiveSheet::About,
        ActiveSheet::Acknowledgments,
        ActiveSheet::ActivityWindow,
    ] {
        render_configured_hidden_window(base_state, engine, cx, |st| {
            st.conflict_prompt.open_for_conflict(
                VfsPath::parse("/local/a.txt").unwrap(),
                VfsPath::parse("/remote/a.txt").unwrap(),
                Some(128),
                Some(64),
            );
            st.group_error
                .push_error("/remote/a.txt", "permission denied", true);
            st.active_window_mut().active_sheet = sheet;
        })
        .await;
    }
}

async fn wait_engine_ms(engine: &Arc<AppEngineBridge>, millis: u64) {
    let (tx, rx) = tokio::sync::oneshot::channel();
    engine.runtime_handle().spawn(async move {
        tokio::time::sleep(Duration::from_millis(millis)).await;
        let _ = tx.send(());
    });
    let _ = rx.await;
}

struct InteractiveDirs {
    work_dir: PathBuf,
    sub_dir: PathBuf,
    sync_left: PathBuf,
    sync_right: PathBuf,
}

fn seed_interactive_dirs(temp_root: &Path) -> InteractiveDirs {
    let work_dir = temp_root.join("work");
    let sub_dir = work_dir.join("sub");
    let sync_left = temp_root.join("sync_left");
    let sync_right = temp_root.join("sync_right");
    for d in [&work_dir, &sub_dir, &sync_left, &sync_right] {
        fs::create_dir_all(d).expect("mkdir interactive dir");
    }
    fs::write(work_dir.join("a.txt"), b"alpha-body").expect("write a.txt");
    fs::write(work_dir.join("b.txt"), b"beta-body").expect("write b.txt");
    fs::write(work_dir.join("move_me.txt"), b"move-body").expect("write move_me.txt");
    fs::write(sync_left.join("synced_doc.md"), b"# Synced via GPUI").expect("write sync doc");
    InteractiveDirs {
        work_dir,
        sub_dir,
        sync_left,
        sync_right,
    }
}

async fn drive_places_get_info_and_batch_rename(
    win: WindowHandle<RootWindowView>,
    engine: &Arc<AppEngineBridge>,
    dirs: &InteractiveDirs,
    cx: &mut AsyncApp,
) {
    let a_vfs = VfsPath::parse(&dirs.work_dir.join("a.txt").to_string_lossy()).unwrap();
    let b_vfs = VfsPath::parse(&dirs.work_dir.join("b.txt").to_string_lossy()).unwrap();
    let work_vfs = VfsPath::parse(&dirs.work_dir.to_string_lossy()).unwrap();

    // 1. Places bar bookmark + Get Info SHA-256 & chmod
    win.update(cx, |view, window, cx| {
        let tab = view.state.active_window_mut().dual_pane.active_tab_mut();
        tab.active_pane = SelectedPane::Left;
        tab.left_pane.endpoint = PaneEndpointKind::Local {
            root_path: dirs.work_dir.clone(),
        };
        tab.left_pane.current_path = work_vfs.clone();
        tab.left_pane.set_nodes(vec![
            VfsNode::new("a.txt", a_vfs.clone(), NodeKind::File, 10),
            VfsNode::new("b.txt", b_vfs.clone(), NodeKind::File, 9),
        ]);
        tab.left_pane.select_single(a_vfs.clone());

        view.bookmark_active_local_folder(window, cx);
        view.prepare_get_info_from_selection(cx);
        view.toggle_get_info_bit(0o100, cx);
        view.compute_get_info_sha256(window, cx);
        view.apply_get_info_permissions(window, cx);
    })
    .expect("places & get_info dispatch");
    wait_engine_ms(engine, 45).await;

    let place_id = win
        .read_with(cx, |view, _| {
            assert_eq!(
                view.state.get_info.checksum_sha256.as_deref().map(str::len),
                Some(64)
            );
            assert_eq!(
                view.state
                    .active_window()
                    .dual_pane
                    .places
                    .local_places
                    .len(),
                1
            );
            view.state.active_window().dual_pane.places.local_places[0].id
        })
        .expect("read get_info & place_id");

    // 2. Delete place bookmark + Batch Rename
    win.update(cx, |view, window, cx| {
        view.delete_place_bookmark(place_id, window, cx);
        let pane = &mut view
            .state
            .active_window_mut()
            .dual_pane
            .active_tab_mut()
            .left_pane;
        pane.selected_paths = vec![a_vfs, b_vfs];
        view.prepare_batch_rename_from_selection();
        view.state.batch_rename.mode = BatchRenameMode::AddText;
        view.state.batch_rename.add_text = "_renamed".to_string();
        view.state.batch_rename.add_placement = AddTextPlacement::AfterName;
        view.state.batch_rename.recompute_preview();
        view.apply_batch_rename(window, cx);
    })
    .expect("delete place & batch rename");
    wait_engine_ms(engine, 45).await;

    assert!(dirs.work_dir.join("a_renamed.txt").is_file());
    assert!(dirs.work_dir.join("b_renamed.txt").is_file());
}

async fn drive_remote_editor_and_quicklook(
    win: WindowHandle<RootWindowView>,
    engine: &Arc<AppEngineBridge>,
    remote_state: &Arc<InMemoryRemoteState>,
    dirs: &InteractiveDirs,
    cx: &mut AsyncApp,
) {
    let tab_id = win
        .read_with(cx, |view, _| {
            view.state.active_window().dual_pane.active_tab().id
        })
        .expect("read tab_id");
    let sheet = ConnectSheetModel {
        host: "127.0.0.1".to_string(),
        username: "flow".to_string(),
        password_or_token: Some("pw".to_string()),
        ..Default::default()
    };
    engine
        .connect_tab_with_sheet(tab_id, &sheet, &CancellationToken::new())
        .await
        .expect("connect mock remote tab");

    let rem_file = VfsPath::parse("/remote/app.toml").unwrap();
    win.update(cx, |view, window, cx| {
        let tab = view.state.active_window_mut().dual_pane.active_tab_mut();
        tab.active_pane = SelectedPane::Right;
        tab.right_pane.endpoint = PaneEndpointKind::Remote {
            connection_id: Default::default(),
            protocol: ProtocolKind::Sftp,
            host: "127.0.0.1".to_string(),
            port: 2222,
            username: "flow".to_string(),
        };
        tab.right_pane.current_path = VfsPath::parse("/remote").unwrap();
        tab.right_pane.set_nodes(vec![VfsNode::new(
            "app.toml",
            rem_file.clone(),
            NodeKind::File,
            12,
        )]);
        tab.right_pane.select_single(rem_file);
        view.open_editor_for_selection(window, cx);
    })
    .expect("open remote editor");
    wait_engine_ms(engine, 40).await;

    win.update(cx, |view, window, cx| {
        assert_eq!(
            view.state.active_window().active_sheet,
            ActiveSheet::RemoteEditor
        );
        view.state.remote_editor.edit_content("port = 9999\n");
        assert_eq!(
            view.state.remote_editor.request_close(),
            CloseEditorGuard::ConfirmSaveDiscardCancel
        );
        view.try_close_remote_editor(window, cx);
        assert!(view.dirty_editor_guard_open);
        view.save_active_remote_editor(false, window, cx);
    })
    .expect("dirty guard & save remote editor");
    wait_engine_ms(engine, 40).await;

    assert_eq!(
        remote_state
            .files
            .lock()
            .unwrap()
            .get("/remote/app.toml")
            .map(Vec::as_slice),
        Some(b"port = 9999\n".as_slice())
    );

    let local_node = VfsNode::new(
        "a_renamed.txt",
        VfsPath::parse(&dirs.work_dir.join("a_renamed.txt").to_string_lossy()).unwrap(),
        NodeKind::File,
        10,
    );
    win.update(cx, |view, window, cx| {
        assert!(!view.state.remote_editor.dirty);
        view.state.remote_editor.edit_content("discarded = true\n");
        view.force_close_remote_editor(window, cx);
        assert!(
            !view.dirty_editor_guard_open
                && view.state.active_window().active_sheet == ActiveSheet::None
        );
        view.open_quicklook_for_node(SelectedPane::Left, &local_node, window, cx);
    })
    .expect("force close & quicklook");
    wait_engine_ms(engine, 40).await;
}

async fn drive_remote_editor_quicklook_and_favorites(
    win: WindowHandle<RootWindowView>,
    engine: &Arc<AppEngineBridge>,
    remote_state: &Arc<InMemoryRemoteState>,
    dirs: &InteractiveDirs,
    cx: &mut AsyncApp,
) {
    drive_remote_editor_and_quicklook(win, engine, remote_state, dirs, cx).await;

    win.update(cx, |view, window, cx| {
        assert_eq!(
            view.state.remote_editor.quicklook.kind,
            QuickLookPreviewKind::Text
        );
        view.state.favorites_editor.draft_name = Some("Flow Server".to_string());
        view.state.favorites_editor.draft_protocol = ProtocolKindDraft(ProtocolKind::Sftp);
        view.state.favorites_editor.draft_host = "flow.example.test".to_string();
        view.state.favorites_editor.draft_port = 2222;
        view.state.favorites_editor.draft_secret = Some("sec".to_string());
        view.save_favorite_from_editor(window, cx);
    })
    .expect("save favorite");
    wait_engine_ms(engine, 40).await;

    let fav_id = win
        .read_with(cx, |view, _| {
            assert_eq!(view.state.servers_view.favorites.len(), 1);
            view.state.servers_view.favorites[0].id
        })
        .expect("read saved favorite");

    win.update(cx, |view, window, cx| {
        view.delete_favorite_record(fav_id, window, cx);
    })
    .expect("delete favorite");
    wait_engine_ms(engine, 35).await;

    let fav_len = win
        .read_with(cx, |view, _| view.state.servers_view.favorites.len())
        .expect("verify favorite deleted");
    assert_eq!(fav_len, 0);
}

async fn drive_sync_tools_and_preferences(
    win: WindowHandle<RootWindowView>,
    engine: &Arc<AppEngineBridge>,
    remote_state: &Arc<InMemoryRemoteState>,
    dirs: &InteractiveDirs,
    cx: &mut AsyncApp,
) {
    // 1. Sync Sheet prepare + dry-run + execute, plus Raw Command
    win.update(cx, |view, window, cx| {
        let tab = view.state.active_window_mut().dual_pane.active_tab_mut();
        tab.left_pane.endpoint = PaneEndpointKind::Local {
            root_path: dirs.sync_left.clone(),
        };
        tab.left_pane.current_path = VfsPath::parse(&dirs.sync_left.to_string_lossy()).unwrap();
        tab.right_pane.endpoint = PaneEndpointKind::Local {
            root_path: dirs.sync_right.clone(),
        };
        tab.right_pane.current_path = VfsPath::parse(&dirs.sync_right.to_string_lossy()).unwrap();

        view.prepare_sync_sheet_from_tab();
        view.run_sync_sheet(true, window, cx);

        view.state.raw_command.command = "STAT /remote".to_string();
        view.execute_raw_command(window, cx);
    })
    .expect("sync dry-run & raw command");
    wait_engine_ms(engine, 45).await;

    win.update(cx, |view, window, cx| {
        assert!(view.state.sync_sheet.preview_plan.is_some());
        assert!(view.state.raw_command.response_text.contains("200 OK"));
        view.run_sync_sheet(false, window, cx);
    })
    .expect("sync execute");
    wait_engine_ms(engine, 45).await;
    assert!(dirs.sync_right.join("synced_doc.md").is_file());
    assert!(!remote_state.raw_commands.lock().unwrap().is_empty());

    // 2. Go-To-Folder, Move Files, New Item, Transcript, and Preferences controllers
    let move_src = VfsPath::parse(&dirs.work_dir.join("move_me.txt").to_string_lossy()).unwrap();
    win.update(cx, |view, window, cx| {
        let tab = view.state.active_window_mut().dual_pane.active_tab_mut();
        tab.active_pane = SelectedPane::Left;
        tab.left_pane.endpoint = PaneEndpointKind::Local {
            root_path: dirs.work_dir.clone(),
        };
        tab.left_pane.current_path = VfsPath::parse(&dirs.work_dir.to_string_lossy()).unwrap();

        view.state.move_files.source_paths = vec![move_src];
        view.state.move_files.destination_dir = dirs.sub_dir.to_string_lossy().into_owned();
        view.submit_move_files(window, cx);

        view.state.go_to_folder.target_pane = SelectedPane::Left;
        view.state.go_to_folder.path_input = dirs.sub_dir.to_string_lossy().into_owned();
        view.submit_go_to_folder(window, cx);

        view.state.new_item.kind = NewItemKind::Folder;
        view.state.new_item.name = "created_via_sheet".to_string();
        view.submit_new_item(window, cx);

        view.engine
            .transcript()
            .append(TranscriptDirection::Incoming, "220 Ready");
        view.refresh_transcript_entries(cx);
        assert!(!view.state.transcript_drawer.entries.is_empty());
        view.clear_transcript_log(cx);
        assert!(view.state.transcript_drawer.entries.is_empty());

        view.state.preferences.key_gen_draft = KeyGenerationDraft {
            key_type: SshKeyType::Ed25519,
            output_filename: "id_gpui_flow".to_string(),
            comment: "gpui@rusmit".to_string(),
            ..Default::default()
        };
        view.generate_ssh_key_from_prefs(cx);
        view.reload_ssh_keys_from_safe_dir();
        assert_eq!(view.state.preferences.ssh_keys.len(), 1);

        view.state.preferences.max_concurrent_transfers = 6;
        view.apply_transfer_preferences(window, cx);
    })
    .expect("tools & preferences controllers");
    wait_engine_ms(engine, 45).await;

    assert!(dirs.sub_dir.join("move_me.txt").is_file());
    assert!(dirs.sub_dir.join("created_via_sheet").is_dir());
    assert_eq!(
        engine
            .current_runtime_preferences()
            .max_concurrent_transfers,
        6
    );
}

fn main() {
    let temp_root = std::env::temp_dir().join(format!("rusmit_gpui_flows_{}", Uuid::new_v4()));
    fs::create_dir_all(&temp_root).expect("create isolated temp_root");

    let state = AppState::isolated(&temp_root);
    assert!(state.isolated_mode);

    let remote_state = Arc::new(InMemoryRemoteState::default());
    remote_state
        .files
        .lock()
        .expect("lock")
        .insert("/remote/app.toml".to_string(), b"port = 8080\n".to_vec());

    let mut bridge = AppEngineBridge::with_config(AppEngineConfig::isolated(&temp_root))
        .expect("init isolated AppEngineBridge")
        .with_connection_factory(Arc::new(InMemoryRemoteFactory(Arc::clone(&remote_state))));
    let rt = bridge.runtime_handle().clone();
    rt.block_on(bridge.init_favorites_from_disk())
        .expect("init favorites");
    assert!(bridge.is_isolated());

    let engine = Arc::new(bridge);
    let rt_handle = engine.runtime_handle().clone();
    let _tokio_enter = rt_handle.enter();
    let dirs = seed_interactive_dirs(&temp_root);
    let temp_cleanup = temp_root.clone();

    gpui_platform::application().run(move |cx: &mut App| {
        install_app_menus_and_quit(cx);
        register_keybindings(cx);

        let state_async = state.clone();
        let engine_async = Arc::clone(&engine);
        let remote_async = Arc::clone(&remote_state);
        cx.spawn(async move |cx: &mut AsyncApp| {
            audit_browser_views_splitter_progress_and_palettes(&state_async, &engine_async, cx)
                .await;
            audit_all_modal_sheets_and_preferences_tabs(&state_async, &engine_async, cx).await;

            let open_task = cx.update(|cx| {
                open_rusmit_window_with_visibility(
                    state_async.clone(),
                    Arc::clone(&engine_async),
                    Some("sftp://flow@127.0.0.1:2222/remote".to_string()),
                    false,
                    cx,
                )
            });
            let win = open_task.await.expect("open interactive hidden window");

            drive_places_get_info_and_batch_rename(win, &engine_async, &dirs, cx).await;
            drive_remote_editor_quicklook_and_favorites(
                win,
                &engine_async,
                &remote_async,
                &dirs,
                cx,
            )
            .await;
            drive_sync_tools_and_preferences(win, &engine_async, &remote_async, &dirs, cx).await;

            let _ = win.update(cx, |_, window, _| {
                window.remove_window();
            });
            let _ = fs::remove_dir_all(&temp_cleanup);
            println!(
                "running 1 test\ntest gpui_window_flows_all_views_sheets_and_controllers ... ok\n"
            );
            cx.update(|cx| cx.quit());
        })
        .detach();
    });
}
