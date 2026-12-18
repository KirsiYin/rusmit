use rusmit_gpui::ui::gpui::{App, AsyncApp};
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

    let app = gpui_platform::application();
    let engine_for_urls = Arc::clone(&engine);
    app.on_open_urls(move |urls| {
        for raw in urls {
            let _ = engine_for_urls.deliver_oauth_callback_url(&raw);
        }
    });
    app.run(move |cx: &mut App| {
        install_app_menus_and_quit(cx);
        register_keybindings(cx);

        if smoke_ui_audit {
            let state_audit = state.clone();
            let engine_audit = Arc::clone(&engine);
            cx.spawn(async move |cx: &mut AsyncApp| {
                run_smoke_ui_audit(&state_audit, &engine_audit, cx).await;
                cx.update(|cx| cx.quit());
            })
            .detach();
            return;
        }

        cx.on_window_closed(|cx, _window_id| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();

        let visible = !smoke_exit;
        let open_task = open_rusmit_window_with_visibility(state, engine, launch_url, visible, cx);
        cx.spawn(async move |cx: &mut AsyncApp| {
            let _window = open_task.await.expect("open Rusmit root window");
            cx.update(|cx| {
                if !isolated && !smoke_exit {
                    cx.activate(true);
                }
                if smoke_exit {
                    cx.quit();
                }
            });
        })
        .detach();
    });
}

struct AuditScenario {
    screen: &'static str,
    configure: fn(&mut AppState),
    expected_dark: bool,
    expectations: &'static [(&'static str, f32)],
}

async fn audit_scenario(
    base_state: &AppState,
    engine: &Arc<AppEngineBridge>,
    cx: &mut AsyncApp,
    failures: &mut Vec<String>,
    checked_inputs: &mut usize,
    scenario: &AuditScenario,
) {
    let screen = scenario.screen;
    let expected_dark = scenario.expected_dark;
    let mut st = base_state.clone();
    (scenario.configure)(&mut st);
    let open_task = cx
        .update(|cx| open_rusmit_window_with_visibility(st, Arc::clone(engine), None, false, cx));
    let win = open_task.await.expect("open hidden audit window");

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
        for &(name, min_w) in scenario.expectations {
            *checked_inputs += 1;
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
}

async fn run_smoke_ui_audit(
    base_state: &AppState,
    engine: &Arc<AppEngineBridge>,
    cx: &mut AsyncApp,
) {
    let mut failures: Vec<String> = Vec::new();
    let mut checked_inputs = 0usize;

    let scenarios: &[AuditScenario] = &[
        AuditScenario {
            screen: "main-window-dark",
            configure: |st| {
                st.preferences.theme = ThemeMode::Dark;
                st.active_window_mut()
                    .dual_pane
                    .active_tab_mut()
                    .inspector_open = true;
                st.transcript_drawer.open = true;
            },
            expected_dark: true,
            expectations: &[
                ("quick_filter", 130.0),
                ("transcript_filter", 120.0),
                ("gi_octal", 110.0),
                ("gi_s3_acl", 110.0),
            ],
        },
        AuditScenario {
            screen: "connect-sheet-sftp-dark",
            configure: |st| {
                st.preferences.theme = ThemeMode::Dark;
                st.connect_sheet.set_protocol(ProtocolKind::Sftp);
                st.connect_sheet.save_to_favorites = true;
                st.active_window_mut().active_sheet = ActiveSheet::Connect;
            },
            expected_dark: true,
            expectations: &[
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
        },
        AuditScenario {
            screen: "connect-sheet-ftp",
            configure: |st| {
                st.preferences.theme = ThemeMode::Dark;
                st.connect_sheet.set_protocol(ProtocolKind::Ftp);
                st.active_window_mut().active_sheet = ActiveSheet::Connect;
            },
            expected_dark: true,
            expectations: &[("conn_ftp_encoding", 360.0)],
        },
        AuditScenario {
            screen: "connect-sheet-s3-iam",
            configure: |st| {
                st.preferences.theme = ThemeMode::Dark;
                st.connect_sheet.set_protocol(ProtocolKind::S3IamRole);
                st.active_window_mut().active_sheet = ActiveSheet::Connect;
            },
            expected_dark: true,
            expectations: &[
                ("conn_s3_region", 360.0),
                ("conn_s3_bucket", 360.0),
                ("conn_s3_endpoint", 360.0),
                ("conn_s3_secret", 360.0),
                ("conn_s3_profile", 360.0),
                ("conn_s3_iam_arn", 360.0),
                ("conn_s3_iam_session", 360.0),
                ("conn_s3_sts_endpoint", 360.0),
            ],
        },
        AuditScenario {
            screen: "connect-sheet-b2",
            configure: |st| {
                st.preferences.theme = ThemeMode::Dark;
                st.connect_sheet.set_protocol(ProtocolKind::B2);
                st.active_window_mut().active_sheet = ActiveSheet::Connect;
            },
            expected_dark: true,
            expectations: &[
                ("conn_b2_bucket", 360.0),
                ("conn_b2_key_id", 360.0),
                ("conn_b2_app_key", 360.0),
            ],
        },
        AuditScenario {
            screen: "connect-sheet-azure",
            configure: |st| {
                st.preferences.theme = ThemeMode::Dark;
                st.connect_sheet.set_protocol(ProtocolKind::Azure);
                st.active_window_mut().active_sheet = ActiveSheet::Connect;
            },
            expected_dark: true,
            expectations: &[
                ("conn_azure_account", 360.0),
                ("conn_azure_container", 360.0),
                ("conn_azure_key", 360.0),
            ],
        },
        AuditScenario {
            screen: "connect-sheet-swift",
            configure: |st| {
                st.preferences.theme = ThemeMode::Dark;
                st.connect_sheet.set_protocol(ProtocolKind::OpenStackSwift);
                st.active_window_mut().active_sheet = ActiveSheet::Connect;
            },
            expected_dark: true,
            expectations: &[
                ("conn_swift_tenant", 360.0),
                ("conn_swift_region", 360.0),
                ("conn_swift_container", 360.0),
                ("conn_swift_api_key", 360.0),
            ],
        },
        AuditScenario {
            screen: "connect-sheet-oauth",
            configure: |st| {
                st.preferences.theme = ThemeMode::Dark;
                st.connect_sheet.set_protocol(ProtocolKind::GoogleDrive);
                st.active_window_mut().active_sheet = ActiveSheet::Connect;
            },
            expected_dark: true,
            expectations: &[
                ("conn_oauth_client_id", 360.0),
                ("conn_oauth_access_token", 360.0),
            ],
        },
        AuditScenario {
            screen: "favorites-editor-light",
            configure: |st| {
                st.preferences.theme = ThemeMode::Light;
                st.active_window_mut().active_sheet = ActiveSheet::FavoritesEditor;
            },
            expected_dark: false,
            expectations: &[
                ("fav_name", 360.0),
                ("fav_host", 360.0),
                ("fav_port", 360.0),
                ("fav_username", 360.0),
                ("fav_secret", 360.0),
                ("fav_initial_path", 360.0),
            ],
        },
        AuditScenario {
            screen: "synchronize-sheet",
            configure: |st| {
                st.preferences.theme = ThemeMode::Dark;
                st.active_window_mut().active_sheet = ActiveSheet::Sync;
            },
            expected_dark: true,
            expectations: &[
                ("sync_source_root", 380.0),
                ("sync_dest_root", 380.0),
                ("sync_time_offset", 45.0),
            ],
        },
        AuditScenario {
            screen: "batch-rename-sheet",
            configure: |st| {
                st.preferences.theme = ThemeMode::Dark;
                st.active_window_mut().active_sheet = ActiveSheet::BatchRename;
            },
            expected_dark: true,
            expectations: &[("br_find", 320.0), ("br_replace", 320.0)],
        },
        AuditScenario {
            screen: "preferences-general",
            configure: |st| {
                st.preferences.theme = ThemeMode::Dark;
                st.preferences.active_tab = PreferenceTab::General;
                st.active_window_mut().active_sheet = ActiveSheet::Preferences;
            },
            expected_dark: true,
            expectations: &[("pref_default_local", 400.0)],
        },
        AuditScenario {
            screen: "preferences-keys",
            configure: |st| {
                st.preferences.theme = ThemeMode::Dark;
                st.preferences.active_tab = PreferenceTab::Keys;
                st.active_window_mut().active_sheet = ActiveSheet::Preferences;
            },
            expected_dark: true,
            expectations: &[
                ("keygen_filename", 380.0),
                ("keygen_comment", 380.0),
                ("keygen_passphrase", 380.0),
            ],
        },
        AuditScenario {
            screen: "preferences-transfers",
            configure: |st| {
                st.preferences.theme = ThemeMode::Dark;
                st.preferences.active_tab = PreferenceTab::Transfers;
                st.active_window_mut().active_sheet = ActiveSheet::Preferences;
            },
            expected_dark: true,
            expectations: &[("pref_upload_kbps", 400.0), ("pref_download_kbps", 400.0)],
        },
        AuditScenario {
            screen: "preferences-cloud",
            configure: |st| {
                st.preferences.theme = ThemeMode::Dark;
                st.preferences.active_tab = PreferenceTab::Cloud;
                st.active_window_mut().active_sheet = ActiveSheet::Preferences;
            },
            expected_dark: true,
            expectations: &[("pref_s3_region", 400.0)],
        },
        AuditScenario {
            screen: "preferences-rules",
            configure: |st| {
                st.preferences.theme = ThemeMode::Light;
                st.preferences.active_tab = PreferenceTab::Rules;
                st.active_window_mut().active_sheet = ActiveSheet::Preferences;
            },
            expected_dark: false,
            expectations: &[("pref_rule_pattern", 400.0)],
        },
        AuditScenario {
            screen: "preferences-advanced",
            configure: |st| {
                st.preferences.theme = ThemeMode::Dark;
                st.preferences.active_tab = PreferenceTab::Advanced;
                st.active_window_mut().active_sheet = ActiveSheet::Preferences;
            },
            expected_dark: true,
            expectations: &[
                ("pref_keep_alive_secs", 380.0),
                ("pref_connect_timeout_secs", 380.0),
                ("pref_io_timeout_secs", 380.0),
                ("pref_transcript_max_entries", 380.0),
                ("pref_proxy_host", 380.0),
                ("pref_proxy_port", 380.0),
                ("pref_proxy_username", 380.0),
                ("pref_proxy_password", 380.0),
            ],
        },
        AuditScenario {
            screen: "preferences-sync-vault",
            configure: |st| {
                st.preferences.theme = ThemeMode::Dark;
                st.preferences.active_tab = PreferenceTab::SyncVault;
                st.active_window_mut().active_sheet = ActiveSheet::Preferences;
            },
            expected_dark: true,
            expectations: &[("pref_vault_passphrase", 380.0)],
        },
        AuditScenario {
            screen: "new-bucket-sheet",
            configure: |st| {
                st.preferences.theme = ThemeMode::Dark;
                st.active_window_mut().active_sheet = ActiveSheet::NewBucket;
            },
            expected_dark: true,
            expectations: &[("new_bucket_name", 250.0), ("new_bucket_region", 250.0)],
        },
        AuditScenario {
            screen: "oauth-sheet",
            configure: |st| {
                st.preferences.theme = ThemeMode::Dark;
                st.active_window_mut().active_sheet = ActiveSheet::OAuth;
            },
            expected_dark: true,
            expectations: &[("oauth_auth_code", 260.0)],
        },
        AuditScenario {
            screen: "password-prompt-sheet",
            configure: |st| {
                st.preferences.theme = ThemeMode::Dark;
                st.active_window_mut().active_sheet = ActiveSheet::PasswordPrompt;
            },
            expected_dark: true,
            expectations: &[("prompt_password", 210.0)],
        },
        AuditScenario {
            screen: "servers-view",
            configure: |st| {
                st.preferences.theme = ThemeMode::Dark;
                st.active_window_mut().active_sheet = ActiveSheet::Servers;
            },
            expected_dark: true,
            expectations: &[("servers_search", 240.0)],
        },
        AuditScenario {
            screen: "s3-regions-sheet",
            configure: |st| {
                st.preferences.theme = ThemeMode::Dark;
                st.active_window_mut().active_sheet = ActiveSheet::S3Regions;
            },
            expected_dark: true,
            expectations: &[("s3_region_filter", 320.0)],
        },
        AuditScenario {
            screen: "go-to-folder-sheet",
            configure: |st| {
                st.preferences.theme = ThemeMode::Dark;
                st.active_window_mut().active_sheet = ActiveSheet::GoToFolder;
            },
            expected_dark: true,
            expectations: &[("go_to_path", 240.0)],
        },
        AuditScenario {
            screen: "new-item-sheet",
            configure: |st| {
                st.preferences.theme = ThemeMode::Dark;
                st.active_window_mut().active_sheet = ActiveSheet::NewItem;
            },
            expected_dark: true,
            expectations: &[("new_item_name", 240.0)],
        },
        AuditScenario {
            screen: "raw-command-sheet",
            configure: |st| {
                st.preferences.theme = ThemeMode::Dark;
                st.active_window_mut().active_sheet = ActiveSheet::RawCommand;
            },
            expected_dark: true,
            expectations: &[("raw_command", 280.0)],
        },
        AuditScenario {
            screen: "move-files-sheet",
            configure: |st| {
                st.preferences.theme = ThemeMode::Dark;
                st.active_window_mut().active_sheet = ActiveSheet::MoveFiles;
            },
            expected_dark: true,
            expectations: &[("move_dest_dir", 240.0)],
        },
    ];

    for scenario in scenarios {
        audit_scenario(
            base_state,
            engine,
            cx,
            &mut failures,
            &mut checked_inputs,
            scenario,
        )
        .await;
    }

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
