use rusmit_gpui::ui::gpui::{App, Application};
use rusmit_gpui::ui::theme::ThemePalette;
use rusmit_gpui::ui::{
    install_app_menus_and_quit, open_rusmit_window_with_visibility, register_keybindings,
};
use rusmit_gpui::{
    ActiveSheet, AppEngineBridge, AppEngineConfig, AppState, PreferenceTab, ThemeMode,
};
use rusmit_protocols::ProtocolKind;
use std::path::PathBuf;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
struct CliOptions {
    smoke_exit: bool,
    smoke_ui_audit: bool,
    isolated: bool,
    launch_url: Option<String>,
}

fn parse_cli_options() -> CliOptions {
    let args: Vec<String> = std::env::args().skip(1).collect();
    parse_cli_options_from(
        &args,
        std::env::var("RUSMIT_SMOKE_EXIT").as_deref() == Ok("1"),
        std::env::var("RUSMIT_SMOKE_UI_AUDIT").as_deref() == Ok("1"),
        std::env::var("RUSMIT_ISOLATED").as_deref() == Ok("1"),
    )
}

fn parse_cli_options_from<S: AsRef<str>>(
    args: &[S],
    mut smoke_exit: bool,
    mut smoke_ui_audit: bool,
    mut isolated: bool,
) -> CliOptions {
    let mut launch_url = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_ref() {
            "--smoke-exit" => {
                smoke_exit = true;
                isolated = true;
            }
            "--smoke-ui-audit" => {
                smoke_ui_audit = true;
                isolated = true;
            }
            "--isolated" => {
                isolated = true;
            }
            "--url" => {
                if let Some(u) = args.get(i + 1) {
                    launch_url = Some(u.as_ref().to_string());
                    i += 1;
                }
            }
            other if other.contains("://") && launch_url.is_none() => {
                launch_url = Some(other.to_string());
            }
            _ => {}
        }
        i += 1;
    }

    CliOptions {
        smoke_exit,
        smoke_ui_audit,
        isolated,
        launch_url,
    }
}

struct TempSmokeDir(Option<PathBuf>);

impl Drop for TempSmokeDir {
    fn drop(&mut self) {
        if let Some(ref p) = self.0 {
            let _ = std::fs::remove_dir_all(p);
        }
    }
}

fn main() {
    let opts = parse_cli_options();
    if opts.isolated || opts.smoke_exit || opts.smoke_ui_audit {
        // Safety: invoked on single main thread before spawning worker threads.
        unsafe {
            std::env::set_var("RUSMIT_ISOLATED", "1");
        }
    }

    let (state, engine_config, _temp_guard) =
        if opts.isolated || opts.smoke_exit || opts.smoke_ui_audit {
            let temp_root = std::env::temp_dir().join(format!("rusmit_runtime_{}", Uuid::new_v4()));
            let _ = std::fs::create_dir_all(&temp_root);
            let state = AppState::isolated(&temp_root);
            let cfg = AppEngineConfig::isolated(&temp_root);
            (state, cfg, TempSmokeDir(Some(temp_root)))
        } else {
            (
                AppState::default(),
                AppEngineConfig::production(),
                TempSmokeDir(None),
            )
        };

    // On Windows/Linux, opening `x-rusmit-oauth://callback?...` spawns a helper process with the
    // callback URL as argv[1]. Forward it directly to the already-running instance and exit
    // before initializing GPUI so no duplicate window is ever opened.
    if let Some(ref raw_url) = opts.launch_url
        && raw_url.trim().starts_with("x-rusmit-oauth://")
        && rusmit_gpui::oauth_scheme::try_forward_oauth_callback(&engine_config.storage_root, raw_url)
    {
        return;
    }

    if !opts.isolated && !opts.smoke_exit && !opts.smoke_ui_audit {
        rusmit_gpui::oauth_scheme::register_custom_url_scheme_if_needed();
    }

    let mut bridge =
        AppEngineBridge::with_config(engine_config).expect("initialize Rusmit engine bridge");
    let rt = bridge.runtime_handle().clone();
    let _ = rt.block_on(bridge.init_favorites_from_disk());
    let engine = Arc::new(bridge);

    let smoke_exit = opts.smoke_exit;
    let smoke_ui_audit = opts.smoke_ui_audit;
    let isolated = opts.isolated;
    let launch_url = opts.launch_url;

    let app = Application::new();
    let engine_for_urls = Arc::clone(&engine);
    app.on_open_urls(move |urls| {
        for raw in urls {
            let _ = engine_for_urls.deliver_oauth_callback_url(&raw);
        }
    });
    app.run(move |cx: &mut App| {
        install_app_menus_and_quit(cx);
        register_keybindings(cx);

        cx.on_window_closed(|cx| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();

        if smoke_ui_audit {
            run_smoke_ui_audit(&state, &engine, cx);
            cx.defer(|cx| {
                cx.spawn(async move |cx| {
                    let _ = cx.update(|cx| cx.quit());
                })
                .detach();
            });
            return;
        }

        let visible = !smoke_exit;
        let _window = open_rusmit_window_with_visibility(state, engine, launch_url, visible, cx)
            .expect("open Rusmit root window");

        if !isolated && !smoke_exit {
            cx.activate(true);
        }

        if smoke_exit {
            cx.defer(|cx| {
                cx.spawn(async move |cx| {
                    let _ = cx.update(|cx| {
                        cx.quit();
                    });
                })
                .detach();
            });
        }
    });
}

fn run_smoke_ui_audit(base_state: &AppState, engine: &Arc<AppEngineBridge>, cx: &mut App) {
    let mut failures: Vec<String> = Vec::new();
    let mut checked_inputs = 0usize;

    let mut audit_scenario = |screen: &str,
                              configure: &dyn Fn(&mut AppState),
                              expected_dark: bool,
                              expectations: &[(&str, f32)]| {
        let mut st = base_state.clone();
        configure(&mut st);
        let win = open_rusmit_window_with_visibility(st, Arc::clone(engine), None, false, cx)
            .expect("open hidden audit window");

        let _ = win.read_with(cx, |view, cx| {
            let expected_palette = if expected_dark {
                ThemePalette::dark()
            } else {
                ThemePalette::light()
            };
            if view.inputs.remote_editor.read(cx).palette != expected_palette {
                failures.push(format!(
                    "[{screen}] remote_editor palette mismatch (expected is_dark={expected_dark})"
                ));
            }
            for (name, inp) in view.inputs.all_text_inputs() {
                if inp.read(cx).palette.is_dark != expected_dark {
                    failures.push(format!(
                        "[{screen}] {name} palette.is_dark={} != {expected_dark}",
                        inp.read(cx).palette.is_dark
                    ));
                }
            }

            let map: std::collections::HashMap<&str, _> =
                view.inputs.all_text_inputs().into_iter().collect();
            for &(name, min_w) in expectations {
                checked_inputs += 1;
                match map.get(name) {
                    Some(ent) => match ent.read(cx).last_bounds {
                        Some(b) => {
                            let w = f32::from(b.size.width);
                            let h = f32::from(b.size.height);
                            if w < min_w || h < 14.0 {
                                failures.push(format!(
                                    "[{screen}] {name} bounds too small: {w:.1}x{h:.1}px (expected width >= {min_w:.1}px)"
                                ));
                            }
                        }
                        None => failures.push(format!(
                            "[{screen}] {name} was not painted (last_bounds is None)"
                        )),
                    },
                    None => failures.push(format!("[{screen}] unknown input '{name}'")),
                }
            }
        });

        let _ = win.update(cx, |_, window, _| {
            window.remove_window();
        });
    };

    // 1. Dark Mode + Main Window + Toolbar + Inspector + Transcript Drawer
    audit_scenario(
        "main-window-dark",
        &|st| {
            st.preferences.theme = ThemeMode::Dark;
            st.active_window_mut()
                .dual_pane
                .active_tab_mut()
                .inspector_open = true;
            st.transcript_drawer.open = true;
        },
        true,
        &[
            ("quick_filter", 130.0),
            ("transcript_filter", 120.0),
            ("gi_octal", 110.0),
            ("gi_s3_acl", 110.0),
        ],
    );

    // 2. Dark Mode + Connect to Server Sheet across all protocol families
    audit_scenario(
        "connect-sheet-sftp-dark",
        &|st| {
            st.preferences.theme = ThemeMode::Dark;
            st.connect_sheet.set_protocol(ProtocolKind::Sftp);
            st.connect_sheet.save_to_favorites = true;
            st.active_window_mut().active_sheet = ActiveSheet::Connect;
        },
        true,
        &[
            ("conn_host", 380.0),
            ("conn_port", 380.0),
            ("conn_username", 380.0),
            ("conn_password", 380.0),
            ("conn_initial_path", 380.0),
            ("conn_sftp_key_path", 360.0),
            ("conn_sftp_passphrase", 360.0),
            ("conn_sftp_config_host", 360.0),
            ("conn_fav_name", 360.0),
        ],
    );
    audit_scenario(
        "connect-sheet-ftp",
        &|st| {
            st.preferences.theme = ThemeMode::Dark;
            st.connect_sheet.set_protocol(ProtocolKind::Ftp);
            st.active_window_mut().active_sheet = ActiveSheet::Connect;
        },
        true,
        &[("conn_ftp_encoding", 360.0)],
    );
    audit_scenario(
        "connect-sheet-s3-iam",
        &|st| {
            st.preferences.theme = ThemeMode::Dark;
            st.connect_sheet.set_protocol(ProtocolKind::S3IamRole);
            st.active_window_mut().active_sheet = ActiveSheet::Connect;
        },
        true,
        &[
            ("conn_s3_region", 360.0),
            ("conn_s3_bucket", 360.0),
            ("conn_s3_endpoint", 360.0),
            ("conn_s3_secret", 360.0),
            ("conn_s3_profile", 360.0),
            ("conn_s3_iam_arn", 360.0),
            ("conn_s3_iam_session", 360.0),
            ("conn_s3_sts_endpoint", 360.0),
        ],
    );
    audit_scenario(
        "connect-sheet-b2",
        &|st| {
            st.preferences.theme = ThemeMode::Dark;
            st.connect_sheet.set_protocol(ProtocolKind::B2);
            st.active_window_mut().active_sheet = ActiveSheet::Connect;
        },
        true,
        &[
            ("conn_b2_bucket", 360.0),
            ("conn_b2_key_id", 360.0),
            ("conn_b2_app_key", 360.0),
        ],
    );
    audit_scenario(
        "connect-sheet-azure",
        &|st| {
            st.preferences.theme = ThemeMode::Dark;
            st.connect_sheet.set_protocol(ProtocolKind::Azure);
            st.active_window_mut().active_sheet = ActiveSheet::Connect;
        },
        true,
        &[
            ("conn_azure_account", 360.0),
            ("conn_azure_container", 360.0),
            ("conn_azure_key", 360.0),
        ],
    );
    audit_scenario(
        "connect-sheet-swift",
        &|st| {
            st.preferences.theme = ThemeMode::Dark;
            st.connect_sheet.set_protocol(ProtocolKind::OpenStackSwift);
            st.active_window_mut().active_sheet = ActiveSheet::Connect;
        },
        true,
        &[
            ("conn_swift_tenant", 360.0),
            ("conn_swift_region", 360.0),
            ("conn_swift_container", 360.0),
            ("conn_swift_api_key", 360.0),
        ],
    );
    audit_scenario(
        "connect-sheet-oauth",
        &|st| {
            st.preferences.theme = ThemeMode::Dark;
            st.connect_sheet.set_protocol(ProtocolKind::GoogleDrive);
            st.active_window_mut().active_sheet = ActiveSheet::Connect;
        },
        true,
        &[
            ("conn_oauth_client_id", 360.0),
            ("conn_oauth_access_token", 360.0),
        ],
    );

    // 3. Light Mode + Favorites Editor Sheet
    audit_scenario(
        "favorites-editor-light",
        &|st| {
            st.preferences.theme = ThemeMode::Light;
            st.active_window_mut().active_sheet = ActiveSheet::FavoritesEditor;
        },
        false,
        &[
            ("fav_name", 360.0),
            ("fav_host", 360.0),
            ("fav_port", 360.0),
            ("fav_username", 360.0),
            ("fav_secret", 360.0),
            ("fav_initial_path", 360.0),
        ],
    );

    // 4. Synchronize Sheet (including compact Offset (s) input)
    audit_scenario(
        "synchronize-sheet",
        &|st| {
            st.preferences.theme = ThemeMode::Dark;
            st.active_window_mut().active_sheet = ActiveSheet::Sync;
        },
        true,
        &[
            ("sync_source_root", 380.0),
            ("sync_dest_root", 380.0),
            ("sync_time_offset", 45.0),
        ],
    );

    // 5. Batch Rename Sheet
    audit_scenario(
        "batch-rename-sheet",
        &|st| {
            st.preferences.theme = ThemeMode::Dark;
            st.active_window_mut().active_sheet = ActiveSheet::BatchRename;
        },
        true,
        &[("br_find", 320.0), ("br_replace", 320.0)],
    );

    // 6. Preferences (All Tabs with Inputs)
    audit_scenario(
        "preferences-general",
        &|st| {
            st.preferences.theme = ThemeMode::Dark;
            st.preferences.active_tab = PreferenceTab::General;
            st.active_window_mut().active_sheet = ActiveSheet::Preferences;
        },
        true,
        &[("pref_default_local", 400.0)],
    );
    audit_scenario(
        "preferences-keys",
        &|st| {
            st.preferences.theme = ThemeMode::Dark;
            st.preferences.active_tab = PreferenceTab::Keys;
            st.active_window_mut().active_sheet = ActiveSheet::Preferences;
        },
        true,
        &[
            ("keygen_filename", 380.0),
            ("keygen_comment", 380.0),
            ("keygen_passphrase", 380.0),
        ],
    );
    audit_scenario(
        "preferences-transfers",
        &|st| {
            st.preferences.theme = ThemeMode::Dark;
            st.preferences.active_tab = PreferenceTab::Transfers;
            st.active_window_mut().active_sheet = ActiveSheet::Preferences;
        },
        true,
        &[("pref_upload_kbps", 400.0), ("pref_download_kbps", 400.0)],
    );
    audit_scenario(
        "preferences-cloud",
        &|st| {
            st.preferences.theme = ThemeMode::Dark;
            st.preferences.active_tab = PreferenceTab::Cloud;
            st.active_window_mut().active_sheet = ActiveSheet::Preferences;
        },
        true,
        &[("pref_s3_region", 400.0)],
    );
    audit_scenario(
        "preferences-rules",
        &|st| {
            st.preferences.theme = ThemeMode::Light;
            st.preferences.active_tab = PreferenceTab::Rules;
            st.active_window_mut().active_sheet = ActiveSheet::Preferences;
        },
        false,
        &[("pref_rule_pattern", 400.0)],
    );
    audit_scenario(
        "preferences-advanced",
        &|st| {
            st.preferences.theme = ThemeMode::Dark;
            st.preferences.active_tab = PreferenceTab::Advanced;
            st.active_window_mut().active_sheet = ActiveSheet::Preferences;
        },
        true,
        &[
            ("pref_keep_alive_secs", 380.0),
            ("pref_connect_timeout_secs", 380.0),
            ("pref_io_timeout_secs", 380.0),
            ("pref_transcript_max_entries", 380.0),
            ("pref_proxy_host", 380.0),
            ("pref_proxy_port", 380.0),
            ("pref_proxy_username", 380.0),
            ("pref_proxy_password", 380.0),
        ],
    );
    audit_scenario(
        "preferences-sync-vault",
        &|st| {
            st.preferences.theme = ThemeMode::Dark;
            st.preferences.active_tab = PreferenceTab::SyncVault;
            st.active_window_mut().active_sheet = ActiveSheet::Preferences;
        },
        true,
        &[("pref_vault_passphrase", 380.0)],
    );

    // 7. Servers, S3 Regions, NewBucket, OAuth, PasswordPrompt, GoToFolder, NewItem, RawCommand, MoveFiles
    audit_scenario(
        "new-bucket-sheet",
        &|st| {
            st.preferences.theme = ThemeMode::Dark;
            st.active_window_mut().active_sheet = ActiveSheet::NewBucket;
        },
        true,
        &[("new_bucket_name", 250.0), ("new_bucket_region", 250.0)],
    );
    audit_scenario(
        "oauth-sheet",
        &|st| {
            st.preferences.theme = ThemeMode::Dark;
            st.active_window_mut().active_sheet = ActiveSheet::OAuth;
        },
        true,
        &[("oauth_auth_code", 260.0)],
    );
    audit_scenario(
        "password-prompt-sheet",
        &|st| {
            st.preferences.theme = ThemeMode::Dark;
            st.active_window_mut().active_sheet = ActiveSheet::PasswordPrompt;
        },
        true,
        &[("prompt_password", 210.0)],
    );
    audit_scenario(
        "servers-view",
        &|st| {
            st.preferences.theme = ThemeMode::Dark;
            st.active_window_mut().active_sheet = ActiveSheet::Servers;
        },
        true,
        &[("servers_search", 240.0)],
    );
    audit_scenario(
        "s3-regions-sheet",
        &|st| {
            st.preferences.theme = ThemeMode::Dark;
            st.active_window_mut().active_sheet = ActiveSheet::S3Regions;
        },
        true,
        &[("s3_region_filter", 320.0)],
    );
    audit_scenario(
        "go-to-folder-sheet",
        &|st| {
            st.preferences.theme = ThemeMode::Dark;
            st.active_window_mut().active_sheet = ActiveSheet::GoToFolder;
        },
        true,
        &[("go_to_path", 240.0)],
    );
    audit_scenario(
        "new-item-sheet",
        &|st| {
            st.preferences.theme = ThemeMode::Dark;
            st.active_window_mut().active_sheet = ActiveSheet::NewItem;
        },
        true,
        &[("new_item_name", 240.0)],
    );
    audit_scenario(
        "raw-command-sheet",
        &|st| {
            st.preferences.theme = ThemeMode::Dark;
            st.active_window_mut().active_sheet = ActiveSheet::RawCommand;
        },
        true,
        &[("raw_command", 280.0)],
    );
    audit_scenario(
        "move-files-sheet",
        &|st| {
            st.preferences.theme = ThemeMode::Dark;
            st.active_window_mut().active_sheet = ActiveSheet::MoveFiles;
        },
        true,
        &[("move_dest_dir", 240.0)],
    );

    if !failures.is_empty() {
        for f in &failures {
            eprintln!("UI_AUDIT_FAIL: {f}");
        }
        std::process::exit(2);
    }

    println!("UI_AUDIT_OK checked_inputs={checked_inputs} total_registered_inputs=86 failures=0");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_options_parser_flags_env_and_url_matrix() {
        let empty: [&str; 0] = [];
        assert_eq!(
            parse_cli_options_from(&empty, false, false, false),
            CliOptions {
                smoke_exit: false,
                smoke_ui_audit: false,
                isolated: false,
                launch_url: None,
            }
        );
        assert_eq!(
            parse_cli_options_from(&empty, true, false, true),
            CliOptions {
                smoke_exit: true,
                smoke_ui_audit: false,
                isolated: true,
                launch_url: None,
            }
        );
        assert_eq!(
            parse_cli_options_from(&["--isolated"], false, false, false),
            CliOptions {
                smoke_exit: false,
                smoke_ui_audit: false,
                isolated: true,
                launch_url: None,
            }
        );
        assert_eq!(
            parse_cli_options_from(&["--smoke-exit"], false, false, false),
            CliOptions {
                smoke_exit: true,
                smoke_ui_audit: false,
                isolated: true,
                launch_url: None,
            }
        );
        assert_eq!(
            parse_cli_options_from(&["--smoke-ui-audit"], false, false, false),
            CliOptions {
                smoke_exit: false,
                smoke_ui_audit: true,
                isolated: true,
                launch_url: None,
            }
        );

        let with_url_flag = parse_cli_options_from(
            &[
                "--url",
                "sftp://ops@example.test:22/srv",
                "rusmit://ignored",
            ],
            false,
            false,
            false,
        );
        assert_eq!(
            with_url_flag.launch_url.as_deref(),
            Some("sftp://ops@example.test:22/srv")
        );

        let positional = parse_cli_options_from(
            &[
                "--unknown-flag",
                "rusmit://connect?host=edge.test",
                "sftp://second.test",
            ],
            false,
            false,
            false,
        );
        assert_eq!(
            positional.launch_url.as_deref(),
            Some("rusmit://connect?host=edge.test")
        );

        let missing_url_val = parse_cli_options_from(&["--url"], false, false, false);
        assert_eq!(missing_url_val.launch_url, None);
    }
}
