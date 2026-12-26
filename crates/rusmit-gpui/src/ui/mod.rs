pub mod activity_hud;
pub mod batch_rename_sheet;
pub mod browser_pane;
pub mod connect_sheet;
pub mod inspector_sheet;
pub mod places_bar;
pub mod preferences_window;
pub mod remote_editor_view;
pub mod servers_view;
pub mod sync_view;
pub mod theme;
pub mod toolbar;
pub mod tools_sheets;
pub mod transcript_drawer;
pub mod widgets;

pub use gpui;

use crate::engine::AppEngineBridge;
use crate::state::{
    ActiveSheet, AppState, DragDropEndpoint, DragDropPayload, FileViewMode, MenuCommand,
    NewItemKind, PaneEndpointKind, SelectedPane, ShortcutRegistry,
    parse_unknown_ssh_host_key_error,
};
use crate::ui::browser_pane::render_dual_pane_workspace;
use crate::ui::places_bar::render_places_bar;
use crate::ui::theme::{IconKind, ThemePalette, render_icon};
use crate::ui::toolbar::render_toolbar;
use crate::ui::transcript_drawer::render_transcript_drawer;
use crate::ui::widgets::{
    ButtonVariant, CodeEditorCallback, CodeEditorInput, ContextMenuItemSpec, TextInput,
    TextInputCallback, render_button, render_context_menu_overlay,
};
use gpui::{
    AnyElement, App, Bounds, ClipboardItem, Context, Entity, FocusHandle, Focusable, KeyBinding,
    Menu, MenuItem, MouseButton, Pixels, Point, Result, SystemMenuType, WeakEntity, Window,
    WindowBounds, WindowOptions, actions, div, prelude::*, px, size,
};
use rusmit_core::CancellationToken;
use rusmit_favorites::{
    BonjourServiceRecord, FavoriteRecord, FavoriteStoreSnapshot, RusmitUrlAction, UrlActionKind,
};
use rusmit_protocols::ProtocolKind;
use rusmit_sync::SyncVaultBackend;
use rusmit_vfs::{ConflictMode, VfsNode, VfsPath};
use std::future::Future;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

actions!(
    rusmit_app,
    [
        CmdNewWindow,
        CmdNewTab,
        CmdCloseTab,
        CmdCloseWindow,
        CmdNewFolder,
        CmdNewFile,
        CmdNewSymlink,
        CmdQuickLook,
        CmdGetInfo,
        CmdToggleInspector,
        CmdDuplicate,
        CmdCopyUrl,
        CmdDelete,
        CmdBatchRename,
        CmdSaveEditor,
        CmdQuickFilter,
        CmdViewModeIcon,
        CmdViewModeOutline,
        CmdViewModeColumn,
        CmdViewModeGallery,
        CmdFocusLeftPane,
        CmdFocusRightPane,
        CmdRefresh,
        CmdToggleHiddenFiles,
        CmdShowViewOptions,
        CmdTogglePlacesBar,
        CmdToggleActivityBar,
        CmdToggleActivityPopover,
        CmdOpenActivityWindow,
        CmdBack,
        CmdForward,
        CmdEnclosingFolder,
        CmdGoToFolder,
        CmdToggleLinkNavigation,
        CmdConnect,
        CmdQuickConnect,
        CmdTransferSelected,
        CmdTransferWithoutRules,
        CmdCancelActiveTransfer,
        CmdAddServer,
        CmdEditServer,
        CmdNextTab,
        CmdPrevTab,
        CmdToggleTranscriptDrawer,
        CmdSynchronize,
        CmdRawCommand,
        CmdMoveFiles,
        CmdOpenPreferences,
        CmdOpenAbout,
        CmdOpenAcknowledgments,
        CmdOpenWelcome,
        CmdQuit,
        CmdEscapeModal,
    ]
);

pub fn register_keybindings(cx: &mut App) {
    widgets::register_widget_keybindings(cx);

    let mut bindings = Vec::new();
    let registry = ShortcutRegistry::default_clean_room();
    for entry in &registry.entries {
        if entry.gpui_keystroke.is_empty() {
            continue;
        }
        if let Some(kb) = keybinding_for_command(entry.gpui_keystroke, entry.command) {
            bindings.push(kb);
        }
    }
    // Additional tab-switching aliases (⌃⇥ / ⇧⌃⇥) and Escape modal close
    bindings.push(KeyBinding::new("ctrl-tab", CmdNextTab, None));
    bindings.push(KeyBinding::new("ctrl-shift-tab", CmdPrevTab, None));
    bindings.push(KeyBinding::new("escape", CmdEscapeModal, None));
    cx.bind_keys(bindings);
}

fn keybinding_for_command(keystroke: &'static str, cmd: MenuCommand) -> Option<KeyBinding> {
    if gpui::Keystroke::parse(keystroke).is_err() {
        return None;
    }
    let kb = match cmd {
        MenuCommand::NewWindow => KeyBinding::new(keystroke, CmdNewWindow, None),
        MenuCommand::NewTab => KeyBinding::new(keystroke, CmdNewTab, None),
        MenuCommand::CloseTab => KeyBinding::new(keystroke, CmdCloseTab, None),
        MenuCommand::CloseWindow => KeyBinding::new(keystroke, CmdCloseWindow, None),
        MenuCommand::NewFolder => KeyBinding::new(keystroke, CmdNewFolder, None),
        MenuCommand::NewFile => KeyBinding::new(keystroke, CmdNewFile, None),
        MenuCommand::NewSymlink => KeyBinding::new(keystroke, CmdNewSymlink, None),
        MenuCommand::QuickLook => KeyBinding::new(keystroke, CmdQuickLook, None),
        MenuCommand::GetInfo => KeyBinding::new(keystroke, CmdGetInfo, None),
        MenuCommand::ToggleInspector => KeyBinding::new(keystroke, CmdToggleInspector, None),
        MenuCommand::Duplicate => KeyBinding::new(keystroke, CmdDuplicate, None),
        MenuCommand::CopyUrl => KeyBinding::new(keystroke, CmdCopyUrl, None),
        MenuCommand::Delete => KeyBinding::new(keystroke, CmdDelete, None),
        MenuCommand::BatchRename => KeyBinding::new(keystroke, CmdBatchRename, None),
        MenuCommand::SaveEditor => KeyBinding::new(keystroke, CmdSaveEditor, None),
        MenuCommand::QuickFilter => KeyBinding::new(keystroke, CmdQuickFilter, None),
        MenuCommand::ViewModeIcon => KeyBinding::new(keystroke, CmdViewModeIcon, None),
        MenuCommand::ViewModeOutline => KeyBinding::new(keystroke, CmdViewModeOutline, None),
        MenuCommand::ViewModeColumn => KeyBinding::new(keystroke, CmdViewModeColumn, None),
        MenuCommand::ViewModeGallery => KeyBinding::new(keystroke, CmdViewModeGallery, None),
        MenuCommand::FocusLeftPane => KeyBinding::new(keystroke, CmdFocusLeftPane, None),
        MenuCommand::FocusRightPane => KeyBinding::new(keystroke, CmdFocusRightPane, None),
        MenuCommand::Refresh => KeyBinding::new(keystroke, CmdRefresh, None),
        MenuCommand::ToggleHiddenFiles => KeyBinding::new(keystroke, CmdToggleHiddenFiles, None),
        MenuCommand::ShowViewOptions => KeyBinding::new(keystroke, CmdShowViewOptions, None),
        MenuCommand::TogglePlacesBar => KeyBinding::new(keystroke, CmdTogglePlacesBar, None),
        MenuCommand::ToggleActivityBar => KeyBinding::new(keystroke, CmdToggleActivityBar, None),
        MenuCommand::ToggleActivityPopover => {
            KeyBinding::new(keystroke, CmdToggleActivityPopover, None)
        }
        MenuCommand::OpenActivityWindow => KeyBinding::new(keystroke, CmdOpenActivityWindow, None),
        MenuCommand::Back => KeyBinding::new(keystroke, CmdBack, None),
        MenuCommand::Forward => KeyBinding::new(keystroke, CmdForward, None),
        MenuCommand::EnclosingFolder => KeyBinding::new(keystroke, CmdEnclosingFolder, None),
        MenuCommand::GoToFolder => KeyBinding::new(keystroke, CmdGoToFolder, None),
        MenuCommand::ToggleLinkNavigation => {
            KeyBinding::new(keystroke, CmdToggleLinkNavigation, None)
        }
        MenuCommand::Connect => KeyBinding::new(keystroke, CmdConnect, None),
        MenuCommand::QuickConnect => KeyBinding::new(keystroke, CmdQuickConnect, None),
        MenuCommand::TransferSelected => KeyBinding::new(keystroke, CmdTransferSelected, None),
        MenuCommand::TransferWithoutRules => {
            KeyBinding::new(keystroke, CmdTransferWithoutRules, None)
        }
        MenuCommand::CancelActiveTransfer => {
            KeyBinding::new(keystroke, CmdCancelActiveTransfer, None)
        }
        MenuCommand::AddServer => KeyBinding::new(keystroke, CmdAddServer, None),
        MenuCommand::EditServer => KeyBinding::new(keystroke, CmdEditServer, None),
        MenuCommand::NextTab => KeyBinding::new(keystroke, CmdNextTab, None),
        MenuCommand::PrevTab => KeyBinding::new(keystroke, CmdPrevTab, None),
        MenuCommand::ToggleTranscriptDrawer => {
            KeyBinding::new(keystroke, CmdToggleTranscriptDrawer, None)
        }
        MenuCommand::Synchronize => KeyBinding::new(keystroke, CmdSynchronize, None),
        MenuCommand::RawCommand => KeyBinding::new(keystroke, CmdRawCommand, None),
        MenuCommand::MoveFiles => KeyBinding::new(keystroke, CmdMoveFiles, None),
        MenuCommand::OpenPreferences => KeyBinding::new(keystroke, CmdOpenPreferences, None),
        MenuCommand::OpenAbout => KeyBinding::new(keystroke, CmdOpenAbout, None),
        MenuCommand::OpenAcknowledgments => {
            KeyBinding::new(keystroke, CmdOpenAcknowledgments, None)
        }
        MenuCommand::OpenWelcome => KeyBinding::new(keystroke, CmdOpenWelcome, None),
        MenuCommand::Quit => KeyBinding::new(keystroke, CmdQuit, None),
    };
    Some(kb)
}

/// Native macOS application menu bar for Rusmit.
pub fn build_app_menus() -> Vec<Menu> {
    vec![
        Menu {
            name: "Rusmit".into(),
            items: vec![
                MenuItem::action("About Rusmit", CmdOpenAbout),
                MenuItem::separator(),
                MenuItem::action("Settings…", CmdOpenPreferences),
                MenuItem::separator(),
                MenuItem::os_submenu("Services", SystemMenuType::Services),
                MenuItem::separator(),
                MenuItem::action("Quit Rusmit", CmdQuit),
            ],
            disabled: false,
        },
        Menu {
            name: "File".into(),
            items: vec![
                MenuItem::action("New Window", CmdNewWindow),
                MenuItem::action("New Tab", CmdNewTab),
                MenuItem::separator(),
                MenuItem::action("New Folder…", CmdNewFolder),
                MenuItem::action("New File…", CmdNewFile),
                MenuItem::action("New Symbolic Link…", CmdNewSymlink),
                MenuItem::separator(),
                MenuItem::action("Quick Look", CmdQuickLook),
                MenuItem::action("Get Info", CmdGetInfo),
                MenuItem::action("Show Inspector", CmdToggleInspector),
                MenuItem::separator(),
                MenuItem::action("Save", CmdSaveEditor),
                MenuItem::action("Duplicate", CmdDuplicate),
                MenuItem::action("Copy URL", CmdCopyUrl),
                MenuItem::separator(),
                MenuItem::action("Delete", CmdDelete),
                MenuItem::separator(),
                MenuItem::action("Close Tab", CmdCloseTab),
                MenuItem::action("Close Window", CmdCloseWindow),
            ],
            disabled: false,
        },
        Menu {
            name: "Edit".into(),
            items: vec![
                MenuItem::action("Find / Quick Filter", CmdQuickFilter),
                MenuItem::action("Batch Rename…", CmdBatchRename),
            ],
            disabled: false,
        },
        Menu {
            name: "View".into(),
            items: vec![
                MenuItem::action("as Icons", CmdViewModeIcon),
                MenuItem::action("as List", CmdViewModeOutline),
                MenuItem::action("as Columns", CmdViewModeColumn),
                MenuItem::action("as Gallery", CmdViewModeGallery),
                MenuItem::separator(),
                MenuItem::action("Focus Local Browser", CmdFocusLeftPane),
                MenuItem::action("Focus Remote Browser", CmdFocusRightPane),
                MenuItem::separator(),
                MenuItem::action("Refresh", CmdRefresh),
                MenuItem::action("Show Invisible Files", CmdToggleHiddenFiles),
                MenuItem::action("Show View Options", CmdShowViewOptions),
                MenuItem::separator(),
                MenuItem::action("Show/Hide Places Bar", CmdTogglePlacesBar),
                MenuItem::action("Show/Hide Activity Bar", CmdToggleActivityBar),
                MenuItem::action("Show Activity Popover", CmdToggleActivityPopover),
            ],
            disabled: false,
        },
        Menu {
            name: "Go".into(),
            items: vec![
                MenuItem::action("Back", CmdBack),
                MenuItem::action("Forward", CmdForward),
                MenuItem::action("Enclosing Folder", CmdEnclosingFolder),
                MenuItem::action("Go to Folder…", CmdGoToFolder),
                MenuItem::separator(),
                MenuItem::action("Link Folder Navigation", CmdToggleLinkNavigation),
                MenuItem::separator(),
                MenuItem::action("Connect to Server…", CmdConnect),
            ],
            disabled: false,
        },
        Menu {
            name: "Transfer".into(),
            items: vec![
                MenuItem::action("Transfer Selected", CmdTransferSelected),
                MenuItem::action("Transfer Without Rules", CmdTransferWithoutRules),
                MenuItem::action("Cancel Transfer", CmdCancelActiveTransfer),
                MenuItem::separator(),
                MenuItem::action("Synchronize…", CmdSynchronize),
            ],
            disabled: false,
        },
        Menu {
            name: "Servers".into(),
            items: vec![
                MenuItem::action("New Favorite…", CmdAddServer),
                MenuItem::action("Quick Connect", CmdQuickConnect),
                MenuItem::action("Edit Favorite…", CmdEditServer),
            ],
            disabled: false,
        },
        Menu {
            name: "Action".into(),
            items: vec![
                MenuItem::action("Move…", CmdMoveFiles),
                MenuItem::action("Batch Rename…", CmdBatchRename),
                MenuItem::action("Send Raw Command…", CmdRawCommand),
            ],
            disabled: false,
        },
        Menu {
            name: "Window".into(),
            items: vec![
                MenuItem::action("Select Next Tab", CmdNextTab),
                MenuItem::action("Select Previous Tab", CmdPrevTab),
                MenuItem::separator(),
                MenuItem::action("Activity Window", CmdOpenActivityWindow),
                MenuItem::action("Transcript", CmdToggleTranscriptDrawer),
            ],
            disabled: false,
        },
        Menu {
            name: "Help".into(),
            items: vec![
                MenuItem::action("Welcome Tour", CmdOpenWelcome),
                MenuItem::action("Acknowledgments", CmdOpenAcknowledgments),
            ],
            disabled: false,
        },
    ]
}

pub fn install_app_menus_and_quit(cx: &mut App) {
    cx.on_action(|_: &CmdQuit, cx| {
        cx.quit();
    });
    cx.set_menus(build_app_menus());
}

#[derive(Clone)]
pub struct ContextMenuState {
    pub pane: SelectedPane,
    pub position: Point<Pixels>,
}

pub struct UiInputs {
    pub quick_filter: Entity<TextInput>,
    pub transcript_filter: Entity<TextInput>,
    pub servers_search: Entity<TextInput>,
    pub fav_name: Entity<TextInput>,
    pub fav_host: Entity<TextInput>,
    pub fav_port: Entity<TextInput>,
    pub fav_username: Entity<TextInput>,
    pub fav_secret: Entity<TextInput>,
    pub fav_initial_path: Entity<TextInput>,
    pub conn_host: Entity<TextInput>,
    pub conn_port: Entity<TextInput>,
    pub conn_username: Entity<TextInput>,
    pub conn_password: Entity<TextInput>,
    pub conn_initial_path: Entity<TextInput>,
    pub conn_fav_name: Entity<TextInput>,
    pub conn_sftp_key_path: Entity<TextInput>,
    pub conn_sftp_passphrase: Entity<TextInput>,
    pub conn_sftp_config_host: Entity<TextInput>,
    pub conn_ftp_encoding: Entity<TextInput>,
    pub conn_s3_region: Entity<TextInput>,
    pub conn_s3_bucket: Entity<TextInput>,
    pub conn_s3_endpoint: Entity<TextInput>,
    pub conn_s3_secret: Entity<TextInput>,
    pub conn_s3_profile: Entity<TextInput>,
    pub conn_s3_iam_arn: Entity<TextInput>,
    pub conn_s3_iam_session: Entity<TextInput>,
    pub conn_s3_sts_endpoint: Entity<TextInput>,
    pub conn_b2_bucket: Entity<TextInput>,
    pub conn_b2_key_id: Entity<TextInput>,
    pub conn_b2_app_key: Entity<TextInput>,
    pub conn_azure_account: Entity<TextInput>,
    pub conn_azure_container: Entity<TextInput>,
    pub conn_azure_key: Entity<TextInput>,
    pub conn_swift_tenant: Entity<TextInput>,
    pub conn_swift_region: Entity<TextInput>,
    pub conn_swift_container: Entity<TextInput>,
    pub conn_swift_api_key: Entity<TextInput>,
    pub conn_oauth_client_id: Entity<TextInput>,
    pub conn_oauth_access_token: Entity<TextInput>,
    pub oauth_auth_code: Entity<TextInput>,
    pub new_bucket_name: Entity<TextInput>,
    pub new_bucket_region: Entity<TextInput>,
    pub s3_region_filter: Entity<TextInput>,
    pub prompt_password: Entity<TextInput>,
    pub sync_source_root: Entity<TextInput>,
    pub sync_dest_root: Entity<TextInput>,
    pub sync_time_offset: Entity<TextInput>,
    pub br_find: Entity<TextInput>,
    pub br_replace: Entity<TextInput>,
    pub br_add_text: Entity<TextInput>,
    pub br_format_base: Entity<TextInput>,
    pub br_start_index: Entity<TextInput>,
    pub br_zero_pad: Entity<TextInput>,
    pub br_date_format: Entity<TextInput>,
    pub gi_octal: Entity<TextInput>,
    pub gi_s3_acl: Entity<TextInput>,
    pub raw_command: Entity<TextInput>,
    pub go_to_path: Entity<TextInput>,
    pub move_dest_dir: Entity<TextInput>,
    pub new_item_name: Entity<TextInput>,
    pub new_item_target: Entity<TextInput>,
    pub new_item_perms: Entity<TextInput>,
    pub remote_editor: Entity<CodeEditorInput>,
    pub pref_default_local: Entity<TextInput>,
    pub pref_upload_kbps: Entity<TextInput>,
    pub pref_download_kbps: Entity<TextInput>,
    pub pref_s3_region: Entity<TextInput>,
    pub pref_rule_pattern: Entity<TextInput>,
    pub pref_keep_alive_secs: Entity<TextInput>,
    pub pref_connect_timeout_secs: Entity<TextInput>,
    pub pref_io_timeout_secs: Entity<TextInput>,
    pub pref_transcript_max_entries: Entity<TextInput>,
    pub pref_proxy_host: Entity<TextInput>,
    pub pref_proxy_port: Entity<TextInput>,
    pub pref_proxy_username: Entity<TextInput>,
    pub pref_proxy_password: Entity<TextInput>,
    pub pref_vault_target: Entity<TextInput>,
    pub pref_vault_passphrase: Entity<TextInput>,
    pub pref_vault_s3_endpoint: Entity<TextInput>,
    pub pref_vault_s3_bucket: Entity<TextInput>,
    pub pref_vault_s3_region: Entity<TextInput>,
    pub pref_vault_s3_access_key: Entity<TextInput>,
    pub pref_vault_s3_secret_key: Entity<TextInput>,
    pub keygen_filename: Entity<TextInput>,
    pub keygen_comment: Entity<TextInput>,
    pub keygen_passphrase: Entity<TextInput>,
    last_synced_palette: std::cell::Cell<Option<ThemePalette>>,
}

fn make_input(
    cx: &mut Context<RootWindowView>,
    weak: WeakEntity<RootWindowView>,
    placeholder: &str,
    initial: &str,
    masked: bool,
    on_change: impl Fn(&mut RootWindowView, &str) + 'static,
) -> Entity<TextInput> {
    let cb: TextInputCallback = Rc::new(move |val, _window, cx| {
        let _ = weak.update(cx, |root, cx| {
            on_change(root, val);
            cx.notify();
        });
    });
    cx.new(|cx| {
        let mut ti = TextInput::new(cx, placeholder)
            .with_value(initial)
            .with_password_masked(masked);
        ti.on_change = Some(cb);
        ti
    })
}

impl UiInputs {
    pub fn new(cx: &mut Context<RootWindowView>, state: &AppState) -> Self {
        let w = cx.weak_entity();
        let remote_editor = {
            let weak = w.clone();
            let cb: CodeEditorCallback = Rc::new(move |text, ln, col, _window, cx| {
                let _ = weak.update(cx, |root, cx| {
                    root.state.remote_editor.edit_content(text);
                    root.state.remote_editor.cursor_line = ln;
                    root.state.remote_editor.cursor_col = col;
                    cx.notify();
                });
            });
            cx.new(|cx| {
                let mut ce = CodeEditorInput::new(cx);
                ce.on_dirty_change = Some(cb);
                ce
            })
        };

        Self {
            quick_filter: make_input(cx, w.clone(), "Quick Filter (⌘F)", "", false, |r, v| {
                let p = r
                    .state
                    .active_window_mut()
                    .dual_pane
                    .active_tab_mut()
                    .focused_pane_mut();
                p.quick_filter.query = v.to_string();
                p.quick_filter.active = !v.trim().is_empty();
            }),
            transcript_filter: make_input(cx, w.clone(), "Filter logs…", "", false, |r, v| {
                r.state.transcript_drawer.filter_text = v.to_string();
            }),
            servers_search: make_input(cx, w.clone(), "Search favorites…", "", false, |r, v| {
                r.state.servers_view.search_query = v.to_string();
            }),
            fav_name: make_input(cx, w.clone(), "My Server", "", false, |r, v| {
                r.state.favorites_editor.draft_name = Some(v.to_string());
            }),
            fav_host: make_input(cx, w.clone(), "example.com", "", false, |r, v| {
                r.state.favorites_editor.draft_host = v.to_string();
            }),
            fav_port: make_input(cx, w.clone(), "22", "22", false, |r, v| {
                if let Ok(p) = v.trim().parse::<u16>() {
                    r.state.favorites_editor.draft_port = p;
                }
            }),
            fav_username: make_input(cx, w.clone(), "username", "", false, |r, v| {
                r.state.favorites_editor.draft_username = v.to_string();
            }),
            fav_secret: make_input(cx, w.clone(), "password / token", "", true, |r, v| {
                r.state.favorites_editor.draft_secret = if v.is_empty() {
                    None
                } else {
                    Some(v.to_string())
                };
            }),
            fav_initial_path: make_input(cx, w.clone(), "/", "/", false, |r, v| {
                r.state.favorites_editor.draft_initial_path = v.to_string();
            }),
            conn_host: make_input(cx, w.clone(), "sftp.example.com", "", false, |r, v| {
                if r.state.connect_sheet.host != v {
                    r.state.connect_sheet.trust_policy =
                        rusmit_core::TlsTrustPolicy::SystemRootsStrict;
                }
                r.state.connect_sheet.host = v.to_string();
                r.state.connect_sheet.draft_dirty = true;
            }),
            conn_port: make_input(cx, w.clone(), "22", "22", false, |r, v| {
                if let Ok(p) = v.trim().parse::<u16>() {
                    if r.state.connect_sheet.port != p {
                        r.state.connect_sheet.trust_policy =
                            rusmit_core::TlsTrustPolicy::SystemRootsStrict;
                    }
                    r.state.connect_sheet.port = p;
                }
            }),
            conn_username: make_input(cx, w.clone(), "username", "", false, |r, v| {
                r.state.connect_sheet.username = v.to_string();
                r.state.connect_sheet.draft_dirty = true;
            }),
            conn_password: make_input(cx, w.clone(), "password / token", "", true, |r, v| {
                r.state.connect_sheet.password_or_token = if v.is_empty() {
                    None
                } else {
                    Some(v.to_string())
                };
            }),
            conn_initial_path: make_input(cx, w.clone(), "/", "/", false, |r, v| {
                r.state.connect_sheet.initial_path = v.to_string();
            }),
            conn_fav_name: make_input(cx, w.clone(), "Favorite label", "", false, |r, v| {
                r.state.connect_sheet.favorite_name = v.to_string();
            }),
            conn_sftp_key_path: make_input(
                cx,
                w.clone(),
                "/path/to/id_ed25519",
                "",
                false,
                |r, v| {
                    let opt = if v.trim().is_empty() {
                        None
                    } else {
                        Some(v.to_string())
                    };
                    r.state.connect_sheet.ssh_key_path = opt.clone();
                    r.state.connect_sheet.form_fields.sftp_key_path = opt;
                },
            ),
            conn_sftp_passphrase: make_input(cx, w.clone(), "key passphrase", "", true, |r, v| {
                r.state.connect_sheet.ssh_key_passphrase = if v.is_empty() {
                    None
                } else {
                    Some(v.to_string())
                };
            }),
            conn_sftp_config_host: make_input(
                cx,
                w.clone(),
                "ssh config alias",
                "",
                false,
                |r, v| {
                    r.state.connect_sheet.form_fields.ssh_config_host = if v.trim().is_empty() {
                        None
                    } else {
                        Some(v.to_string())
                    };
                },
            ),
            conn_ftp_encoding: make_input(cx, w.clone(), "UTF-8", "UTF-8", false, |r, v| {
                r.state.connect_sheet.form_fields.ftp_encoding = v.to_string();
            }),
            conn_s3_region: make_input(cx, w.clone(), "us-east-1", "us-east-1", false, |r, v| {
                r.state.connect_sheet.form_fields.s3_region = v.to_string();
            }),
            conn_s3_bucket: make_input(cx, w.clone(), "bucket-name", "", false, |r, v| {
                r.state.connect_sheet.form_fields.s3_bucket = v.to_string();
            }),
            conn_s3_endpoint: make_input(
                cx,
                w.clone(),
                "http://127.0.0.1:9000",
                "",
                false,
                |r, v| {
                    r.state.connect_sheet.form_fields.s3_endpoint_override = if v.trim().is_empty()
                    {
                        None
                    } else {
                        Some(v.to_string())
                    };
                },
            ),
            conn_s3_secret: make_input(cx, w.clone(), "secret access key", "", true, |r, v| {
                r.state.connect_sheet.form_fields.s3_secret_access_key = if v.is_empty() {
                    None
                } else {
                    Some(v.to_string())
                };
            }),
            conn_s3_profile: make_input(cx, w.clone(), "default", "", false, |r, v| {
                r.state.connect_sheet.form_fields.s3_aws_profile = if v.trim().is_empty() {
                    None
                } else {
                    Some(v.to_string())
                };
            }),
            conn_s3_iam_arn: make_input(cx, w.clone(), "arn:aws:iam::...", "", false, |r, v| {
                r.state.connect_sheet.form_fields.s3_iam_role_arn = v.to_string();
            }),
            conn_s3_iam_session: make_input(
                cx,
                w.clone(),
                "rusmit-session",
                "rusmit-session",
                false,
                |r, v| {
                    r.state.connect_sheet.form_fields.s3_iam_session_name = v.to_string();
                },
            ),
            conn_s3_sts_endpoint: make_input(
                cx,
                w.clone(),
                "https://sts.amazonaws.com",
                "https://sts.amazonaws.com",
                false,
                |r, v| {
                    r.state.connect_sheet.form_fields.s3_sts_endpoint = v.to_string();
                },
            ),
            conn_b2_bucket: make_input(cx, w.clone(), "b2-bucket", "", false, |r, v| {
                r.state.connect_sheet.form_fields.b2_bucket = v.to_string();
            }),
            conn_b2_key_id: make_input(cx, w.clone(), "keyID", "", false, |r, v| {
                r.state.connect_sheet.form_fields.b2_key_id = v.to_string();
            }),
            conn_b2_app_key: make_input(cx, w.clone(), "applicationKey", "", true, |r, v| {
                r.state.connect_sheet.form_fields.b2_application_key = if v.is_empty() {
                    None
                } else {
                    Some(v.to_string())
                };
            }),
            conn_azure_account: make_input(cx, w.clone(), "storageaccount", "", false, |r, v| {
                r.state.connect_sheet.form_fields.azure_account = v.to_string();
            }),
            conn_azure_container: make_input(
                cx,
                w.clone(),
                "container-or-share",
                "",
                false,
                |r, v| {
                    r.state.connect_sheet.form_fields.azure_container_or_share = v.to_string();
                },
            ),
            conn_azure_key: make_input(cx, w.clone(), "SAS or account key", "", true, |r, v| {
                r.state.connect_sheet.form_fields.azure_sas_or_key = if v.is_empty() {
                    None
                } else {
                    Some(v.to_string())
                };
            }),
            conn_swift_tenant: make_input(cx, w.clone(), "tenant", "", false, |r, v| {
                r.state.connect_sheet.form_fields.swift_tenant = v.to_string();
            }),
            conn_swift_region: make_input(cx, w.clone(), "RegionOne", "", false, |r, v| {
                r.state.connect_sheet.form_fields.swift_region = v.to_string();
            }),
            conn_swift_container: make_input(cx, w.clone(), "container", "", false, |r, v| {
                r.state.connect_sheet.form_fields.swift_container = v.to_string();
            }),
            conn_swift_api_key: make_input(cx, w.clone(), "API key", "", true, |r, v| {
                r.state.connect_sheet.form_fields.swift_api_key = if v.is_empty() {
                    None
                } else {
                    Some(v.to_string())
                };
            }),
            conn_oauth_client_id: make_input(
                cx,
                w.clone(),
                "OAuth Client ID",
                "",
                false,
                |r, v| {
                    r.state.connect_sheet.form_fields.oauth_client_id = v.to_string();
                },
            ),
            conn_oauth_access_token: make_input(
                cx,
                w.clone(),
                "OAuth Access Token",
                "",
                true,
                |r, v| {
                    r.state.connect_sheet.form_fields.oauth_access_token = if v.is_empty() {
                        None
                    } else {
                        Some(v.to_string())
                    };
                },
            ),
            oauth_auth_code: make_input(
                cx,
                w.clone(),
                "Paste authorization code",
                &state.oauth_sheet.auth_code,
                false,
                |r, v| {
                    r.state.oauth_sheet.auth_code = v.to_string();
                },
            ),
            new_bucket_name: make_input(cx, w.clone(), "my-clean-bucket", "", false, |r, v| {
                r.state.new_bucket.bucket_name = v.to_string();
            }),
            new_bucket_region: make_input(
                cx,
                w.clone(),
                "us-east-1",
                "us-east-1",
                false,
                |r, v| {
                    r.state.new_bucket.region = v.to_string();
                },
            ),
            s3_region_filter: make_input(cx, w.clone(), "Filter regions…", "", false, |r, v| {
                r.state.s3_regions.filter = v.to_string();
            }),
            prompt_password: make_input(cx, w.clone(), "Password", "", true, |r, v| {
                r.state.password_prompt.password = v.to_string();
            }),
            sync_source_root: make_input(cx, w.clone(), "/source", "", false, |r, v| {
                r.state.sync_sheet.source_root = v.to_string();
            }),
            sync_dest_root: make_input(cx, w.clone(), "/destination", "", false, |r, v| {
                r.state.sync_sheet.dest_root = v.to_string();
            }),
            sync_time_offset: make_input(cx, w.clone(), "0", "0", false, |r, v| {
                if let Ok(secs) = v.trim().parse::<i64>() {
                    r.state.sync_sheet.options.time_offset_secs = secs;
                }
            }),
            br_find: make_input(cx, w.clone(), "Find text or pattern", "", false, |r, v| {
                r.state.batch_rename.find = v.to_string();
                r.state.batch_rename.recompute_preview();
            }),
            br_replace: make_input(cx, w.clone(), "Replacement", "", false, |r, v| {
                r.state.batch_rename.replace = v.to_string();
                r.state.batch_rename.recompute_preview();
            }),
            br_add_text: make_input(cx, w.clone(), "Text to insert", "", false, |r, v| {
                r.state.batch_rename.add_text = v.to_string();
                r.state.batch_rename.recompute_preview();
            }),
            br_format_base: make_input(cx, w.clone(), "file", "file", false, |r, v| {
                r.state.batch_rename.format_base = v.to_string();
                r.state.batch_rename.recompute_preview();
            }),
            br_start_index: make_input(cx, w.clone(), "1", "1", false, |r, v| {
                if let Ok(idx) = v.trim().parse::<u64>() {
                    r.state.batch_rename.start_index = idx;
                    r.state.batch_rename.recompute_preview();
                }
            }),
            br_zero_pad: make_input(cx, w.clone(), "3", "3", false, |r, v| {
                if let Ok(pad) = v.trim().parse::<usize>() {
                    r.state.batch_rename.zero_pad = pad;
                    r.state.batch_rename.recompute_preview();
                }
            }),
            br_date_format: make_input(cx, w.clone(), "%Y-%m-%d", "%Y-%m-%d", false, |r, v| {
                r.state.batch_rename.date_format = v.to_string();
                r.state.batch_rename.recompute_preview();
            }),
            gi_octal: make_input(cx, w.clone(), "0644", "0644", false, |r, v| {
                if let Err(err) = r.state.get_info.set_octal(v) {
                    r.state.get_info.error = Some(err.to_string());
                }
            }),
            gi_s3_acl: make_input(cx, w.clone(), "private", "private", false, |r, v| {
                r.state.get_info.s3_acl = v.to_string();
            }),
            raw_command: make_input(cx, w.clone(), "PWD / STAT / SITE …", "", false, |r, v| {
                r.state.raw_command.command = v.to_string();
            }),
            go_to_path: make_input(cx, w.clone(), "/path/to/folder", "/", false, |r, v| {
                r.state.go_to_folder.path_input = v.to_string();
            }),
            move_dest_dir: make_input(cx, w.clone(), "/destination/folder", "", false, |r, v| {
                r.state.move_files.destination_dir = v.to_string();
            }),
            new_item_name: make_input(cx, w.clone(), "untitled", "", false, |r, v| {
                r.state.new_item.name = v.to_string();
            }),
            new_item_target: make_input(cx, w.clone(), "/target/path", "", false, |r, v| {
                r.state.new_item.symlink_target = v.to_string();
            }),
            new_item_perms: make_input(cx, w.clone(), "0755", "0755", false, |r, v| {
                r.state.new_item.permissions_octal = v.to_string();
            }),
            remote_editor,
            pref_default_local: make_input(
                cx,
                w.clone(),
                "Default local path",
                &state.preferences.default_local_path,
                false,
                |r, v| {
                    r.state.preferences.default_local_path = v.to_string();
                },
            ),
            pref_upload_kbps: make_input(cx, w.clone(), "0", "0", false, |r, v| {
                if let Ok(n) = v.trim().parse::<u64>() {
                    r.state.preferences.upload_limit_kbps = n;
                }
            }),
            pref_download_kbps: make_input(cx, w.clone(), "0", "0", false, |r, v| {
                if let Ok(n) = v.trim().parse::<u64>() {
                    r.state.preferences.download_limit_kbps = n;
                }
            }),
            pref_s3_region: make_input(
                cx,
                w.clone(),
                "us-east-1",
                &state.preferences.default_s3_region,
                false,
                |r, v| {
                    r.state.preferences.default_s3_region = v.to_string();
                },
            ),
            pref_rule_pattern: make_input(cx, w.clone(), "*.tmp or .git", "", false, |_, _| {}),
            pref_keep_alive_secs: make_input(
                cx,
                w.clone(),
                "60",
                &state.preferences.keep_alive_secs.to_string(),
                false,
                |r, v| {
                    if let Ok(n) = v.trim().parse::<u64>() {
                        r.state.preferences.keep_alive_secs = n;
                        r.sync_preferences_to_engine();
                    }
                },
            ),
            pref_connect_timeout_secs: make_input(
                cx,
                w.clone(),
                "15",
                &state.preferences.connect_timeout_secs.to_string(),
                false,
                |r, v| {
                    if let Ok(n) = v.trim().parse::<u64>() {
                        r.state.preferences.connect_timeout_secs = n.max(1);
                        r.sync_preferences_to_engine();
                    }
                },
            ),
            pref_io_timeout_secs: make_input(
                cx,
                w.clone(),
                "60",
                &state.preferences.io_timeout_secs.to_string(),
                false,
                |r, v| {
                    if let Ok(n) = v.trim().parse::<u64>() {
                        r.state.preferences.io_timeout_secs = n.max(1);
                        r.sync_preferences_to_engine();
                    }
                },
            ),
            pref_transcript_max_entries: make_input(
                cx,
                w.clone(),
                "1000",
                &state.preferences.transcript_max_entries.to_string(),
                false,
                |r, v| {
                    if let Ok(n) = v.trim().parse::<usize>() {
                        r.state.preferences.transcript_max_entries = n.max(1);
                        r.sync_preferences_to_engine();
                    }
                },
            ),
            pref_proxy_host: make_input(
                cx,
                w.clone(),
                "127.0.0.1",
                &state.preferences.proxy_host,
                false,
                |r, v| {
                    r.state.preferences.proxy_host = v.to_string();
                    r.sync_preferences_to_engine();
                },
            ),
            pref_proxy_port: make_input(
                cx,
                w.clone(),
                "8080",
                &state
                    .preferences
                    .proxy_port
                    .map(|p| p.to_string())
                    .unwrap_or_default(),
                false,
                |r, v| {
                    let trimmed = v.trim();
                    r.state.preferences.proxy_port = if trimmed.is_empty() {
                        None
                    } else {
                        trimmed.parse::<u16>().ok()
                    };
                    r.sync_preferences_to_engine();
                },
            ),
            pref_proxy_username: make_input(
                cx,
                w.clone(),
                "proxy user",
                &state.preferences.proxy_username,
                false,
                |r, v| {
                    r.state.preferences.proxy_username = v.to_string();
                    r.sync_preferences_to_engine();
                },
            ),
            pref_proxy_password: make_input(
                cx,
                w.clone(),
                "proxy password",
                state.preferences.proxy_password.as_deref().unwrap_or(""),
                true,
                |r, v| {
                    r.state.preferences.proxy_password = if v.is_empty() {
                        None
                    } else {
                        Some(v.to_string())
                    };
                    r.sync_preferences_to_engine();
                },
            ),
            pref_vault_target: make_input(
                cx,
                w.clone(),
                "/tmp/rusmit-vault",
                match &state.preferences.vault_backend {
                    SyncVaultBackend::LocalVault { path } => path.as_str(),
                    SyncVaultBackend::UserFolder { path } => path.as_str(),
                    SyncVaultBackend::GitRepository { remote_url } => remote_url.as_str(),
                    SyncVaultBackend::S3Bucket { bucket, .. } => bucket.as_str(),
                },
                false,
                |r, v| match &mut r.state.preferences.vault_backend {
                    SyncVaultBackend::LocalVault { path } => *path = v.to_string(),
                    SyncVaultBackend::UserFolder { path } => *path = v.to_string(),
                    SyncVaultBackend::GitRepository { remote_url } => *remote_url = v.to_string(),
                    SyncVaultBackend::S3Bucket { bucket, .. } => *bucket = v.to_string(),
                },
            ),
            pref_vault_passphrase: make_input(
                cx,
                w.clone(),
                "Vault passphrase",
                "",
                true,
                |r, v| {
                    r.state.preferences.vault_passphrase = if v.is_empty() {
                        None
                    } else {
                        Some(v.to_string())
                    };
                },
            ),
            pref_vault_s3_endpoint: make_input(
                cx,
                w.clone(),
                "https://s3.amazonaws.com",
                match &state.preferences.vault_backend {
                    SyncVaultBackend::S3Bucket { endpoint, .. } => endpoint.as_str(),
                    _ => "",
                },
                false,
                |r, v| {
                    if let SyncVaultBackend::S3Bucket { endpoint, .. } =
                        &mut r.state.preferences.vault_backend
                    {
                        *endpoint = v.to_string();
                    }
                },
            ),
            pref_vault_s3_bucket: make_input(
                cx,
                w.clone(),
                "my-vault-bucket",
                match &state.preferences.vault_backend {
                    SyncVaultBackend::S3Bucket { bucket, .. } => bucket.as_str(),
                    _ => "",
                },
                false,
                |r, v| {
                    if let SyncVaultBackend::S3Bucket { bucket, .. } =
                        &mut r.state.preferences.vault_backend
                    {
                        *bucket = v.to_string();
                    }
                },
            ),
            pref_vault_s3_region: make_input(
                cx,
                w.clone(),
                "us-east-1",
                &state.preferences.vault_s3_region,
                false,
                |r, v| {
                    r.state.preferences.vault_s3_region = v.to_string();
                },
            ),
            pref_vault_s3_access_key: make_input(
                cx,
                w.clone(),
                "AKIA...",
                &state.preferences.vault_s3_access_key,
                false,
                |r, v| {
                    r.state.preferences.vault_s3_access_key = v.to_string();
                },
            ),
            pref_vault_s3_secret_key: make_input(
                cx,
                w,
                "S3 secret access key",
                state
                    .preferences
                    .vault_s3_secret_key
                    .as_deref()
                    .unwrap_or(""),
                true,
                |r, v| {
                    r.state.preferences.vault_s3_secret_key = if v.is_empty() {
                        None
                    } else {
                        Some(v.to_string())
                    };
                },
            ),
            keygen_filename: make_input(
                cx,
                cx.weak_entity(),
                "id_ed25519",
                "id_ed25519",
                false,
                |r, v| {
                    r.state.preferences.key_gen_draft.output_filename = v.to_string();
                },
            ),
            keygen_comment: make_input(cx, cx.weak_entity(), "rusmit", "rusmit", false, |r, v| {
                r.state.preferences.key_gen_draft.comment = v.to_string();
            }),
            keygen_passphrase: make_input(cx, cx.weak_entity(), "passphrase", "", true, |r, v| {
                r.state.preferences.key_gen_draft.passphrase = v.to_string();
            }),
            last_synced_palette: std::cell::Cell::new(None),
        }
    }

    pub fn all_text_inputs(&self) -> Vec<(&'static str, &Entity<TextInput>)> {
        let Self {
            quick_filter,
            transcript_filter,
            servers_search,
            fav_name,
            fav_host,
            fav_port,
            fav_username,
            fav_secret,
            fav_initial_path,
            conn_host,
            conn_port,
            conn_username,
            conn_password,
            conn_initial_path,
            conn_fav_name,
            conn_sftp_key_path,
            conn_sftp_passphrase,
            conn_sftp_config_host,
            conn_ftp_encoding,
            conn_s3_region,
            conn_s3_bucket,
            conn_s3_endpoint,
            conn_s3_secret,
            conn_s3_profile,
            conn_s3_iam_arn,
            conn_s3_iam_session,
            conn_s3_sts_endpoint,
            conn_b2_bucket,
            conn_b2_key_id,
            conn_b2_app_key,
            conn_azure_account,
            conn_azure_container,
            conn_azure_key,
            conn_swift_tenant,
            conn_swift_region,
            conn_swift_container,
            conn_swift_api_key,
            conn_oauth_client_id,
            conn_oauth_access_token,
            oauth_auth_code,
            new_bucket_name,
            new_bucket_region,
            s3_region_filter,
            prompt_password,
            sync_source_root,
            sync_dest_root,
            sync_time_offset,
            br_find,
            br_replace,
            br_add_text,
            br_format_base,
            br_start_index,
            br_zero_pad,
            br_date_format,
            gi_octal,
            gi_s3_acl,
            raw_command,
            go_to_path,
            move_dest_dir,
            new_item_name,
            new_item_target,
            new_item_perms,
            remote_editor: _,
            pref_default_local,
            pref_upload_kbps,
            pref_download_kbps,
            pref_s3_region,
            pref_rule_pattern,
            pref_keep_alive_secs,
            pref_connect_timeout_secs,
            pref_io_timeout_secs,
            pref_transcript_max_entries,
            pref_proxy_host,
            pref_proxy_port,
            pref_proxy_username,
            pref_proxy_password,
            pref_vault_target,
            pref_vault_passphrase,
            pref_vault_s3_endpoint,
            pref_vault_s3_bucket,
            pref_vault_s3_region,
            pref_vault_s3_access_key,
            pref_vault_s3_secret_key,
            keygen_filename,
            keygen_comment,
            keygen_passphrase,
            last_synced_palette: _,
        } = self;

        vec![
            ("quick_filter", quick_filter),
            ("transcript_filter", transcript_filter),
            ("servers_search", servers_search),
            ("fav_name", fav_name),
            ("fav_host", fav_host),
            ("fav_port", fav_port),
            ("fav_username", fav_username),
            ("fav_secret", fav_secret),
            ("fav_initial_path", fav_initial_path),
            ("conn_host", conn_host),
            ("conn_port", conn_port),
            ("conn_username", conn_username),
            ("conn_password", conn_password),
            ("conn_initial_path", conn_initial_path),
            ("conn_fav_name", conn_fav_name),
            ("conn_sftp_key_path", conn_sftp_key_path),
            ("conn_sftp_passphrase", conn_sftp_passphrase),
            ("conn_sftp_config_host", conn_sftp_config_host),
            ("conn_ftp_encoding", conn_ftp_encoding),
            ("conn_s3_region", conn_s3_region),
            ("conn_s3_bucket", conn_s3_bucket),
            ("conn_s3_endpoint", conn_s3_endpoint),
            ("conn_s3_secret", conn_s3_secret),
            ("conn_s3_profile", conn_s3_profile),
            ("conn_s3_iam_arn", conn_s3_iam_arn),
            ("conn_s3_iam_session", conn_s3_iam_session),
            ("conn_s3_sts_endpoint", conn_s3_sts_endpoint),
            ("conn_b2_bucket", conn_b2_bucket),
            ("conn_b2_key_id", conn_b2_key_id),
            ("conn_b2_app_key", conn_b2_app_key),
            ("conn_azure_account", conn_azure_account),
            ("conn_azure_container", conn_azure_container),
            ("conn_azure_key", conn_azure_key),
            ("conn_swift_tenant", conn_swift_tenant),
            ("conn_swift_region", conn_swift_region),
            ("conn_swift_container", conn_swift_container),
            ("conn_swift_api_key", conn_swift_api_key),
            ("conn_oauth_client_id", conn_oauth_client_id),
            ("conn_oauth_access_token", conn_oauth_access_token),
            ("oauth_auth_code", oauth_auth_code),
            ("new_bucket_name", new_bucket_name),
            ("new_bucket_region", new_bucket_region),
            ("s3_region_filter", s3_region_filter),
            ("prompt_password", prompt_password),
            ("sync_source_root", sync_source_root),
            ("sync_dest_root", sync_dest_root),
            ("sync_time_offset", sync_time_offset),
            ("br_find", br_find),
            ("br_replace", br_replace),
            ("br_add_text", br_add_text),
            ("br_format_base", br_format_base),
            ("br_start_index", br_start_index),
            ("br_zero_pad", br_zero_pad),
            ("br_date_format", br_date_format),
            ("gi_octal", gi_octal),
            ("gi_s3_acl", gi_s3_acl),
            ("raw_command", raw_command),
            ("go_to_path", go_to_path),
            ("move_dest_dir", move_dest_dir),
            ("new_item_name", new_item_name),
            ("new_item_target", new_item_target),
            ("new_item_perms", new_item_perms),
            ("pref_default_local", pref_default_local),
            ("pref_upload_kbps", pref_upload_kbps),
            ("pref_download_kbps", pref_download_kbps),
            ("pref_s3_region", pref_s3_region),
            ("pref_rule_pattern", pref_rule_pattern),
            ("pref_keep_alive_secs", pref_keep_alive_secs),
            ("pref_connect_timeout_secs", pref_connect_timeout_secs),
            ("pref_io_timeout_secs", pref_io_timeout_secs),
            ("pref_transcript_max_entries", pref_transcript_max_entries),
            ("pref_proxy_host", pref_proxy_host),
            ("pref_proxy_port", pref_proxy_port),
            ("pref_proxy_username", pref_proxy_username),
            ("pref_proxy_password", pref_proxy_password),
            ("pref_vault_target", pref_vault_target),
            ("pref_vault_passphrase", pref_vault_passphrase),
            ("pref_vault_s3_endpoint", pref_vault_s3_endpoint),
            ("pref_vault_s3_bucket", pref_vault_s3_bucket),
            ("pref_vault_s3_region", pref_vault_s3_region),
            ("pref_vault_s3_access_key", pref_vault_s3_access_key),
            ("pref_vault_s3_secret_key", pref_vault_s3_secret_key),
            ("keygen_filename", keygen_filename),
            ("keygen_comment", keygen_comment),
            ("keygen_passphrase", keygen_passphrase),
        ]
    }

    pub fn sync_palette(&self, palette: ThemePalette, cx: &mut App) {
        if self.last_synced_palette.get() == Some(palette) {
            return;
        }
        self.last_synced_palette.set(Some(palette));
        if self.remote_editor.read(cx).palette != palette {
            self.remote_editor.update(cx, |ce, cx| {
                ce.palette = palette;
                cx.notify();
            });
        }
        for (_, input) in self.all_text_inputs() {
            if input.read(cx).palette != palette {
                input.update(cx, |ti, cx| {
                    ti.palette = palette;
                    cx.notify();
                });
            }
        }
    }
}

pub struct RootWindowView {
    pub state: AppState,
    pub engine: Arc<AppEngineBridge>,
    pub focus_handle: FocusHandle,
    pub inputs: UiInputs,
    pub status_banner: Option<(String, bool)>,
    pub dirty_editor_guard_open: bool,
    pub activity_popover_open: bool,
    pub view_options_popover_open: bool,
    pub active_dropdown: Option<String>,
    pub context_menu: Option<ContextMenuState>,
    pub oauth_cancel_token: Option<CancellationToken>,
    pub oauth_return_sheet: ActiveSheet,
    pub dual_pane_bounds: std::rc::Rc<std::cell::Cell<Option<gpui::Bounds<Pixels>>>>,
    pub resizing_dual_pane: bool,
    pub connecting_favorite_id: Option<uuid::Uuid>,
}

impl Focusable for RootWindowView {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl RootWindowView {
    pub fn new(
        state: AppState,
        engine: Arc<AppEngineBridge>,
        initial_url: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let inputs = UiInputs::new(cx, &state);
        let mut view = Self {
            state,
            engine,
            focus_handle: cx.focus_handle(),
            inputs,
            status_banner: None,
            dirty_editor_guard_open: false,
            activity_popover_open: false,
            view_options_popover_open: false,
            active_dropdown: None,
            context_menu: None,
            oauth_cancel_token: None,
            oauth_return_sheet: ActiveSheet::Connect,
            dual_pane_bounds: std::rc::Rc::new(std::cell::Cell::new(None)),
            resizing_dual_pane: false,
            connecting_favorite_id: None,
        };
        let initial_palette = ThemePalette::for_mode(view.state.preferences.theme, Some(window));
        view.inputs.sync_palette(initial_palette, cx);
        view.focus_handle.focus(window, cx);
        view.refresh_pane(SelectedPane::Left, window, cx);
        view.load_initial_favorites_and_bonjour(window, cx);
        view.reload_ssh_keys_from_safe_dir();
        let ssh_key_map = view.engine.load_all_favorite_ssh_keys();
        view.state.favorites_editor.apply_ssh_key_paths(ssh_key_map);

        if let Some(raw_url) = initial_url {
            match view.engine.parse_url_action(&raw_url) {
                Ok(action) => view.apply_url_action(action, window, cx),
                Err(e) => view.set_status(format!("Rejected URL launch: {e}"), true),
            }
        }
        view
    }

    pub fn spawn_engine<T, Fut, Done>(
        &self,
        window: &mut Window,
        cx: &mut Context<Self>,
        fut: Fut,
        on_done: Done,
    ) where
        T: Send + 'static,
        Fut: Future<Output = T> + Send + 'static,
        Done: FnOnce(&mut Self, T, &mut Window, &mut Context<Self>) + 'static,
    {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.engine.runtime_handle().spawn(async move {
            let val = fut.await;
            let _ = tx.send(val);
        });
        cx.spawn_in(window, async move |weak, cx| {
            if let Ok(val) = rx.await {
                let _ = weak.update_in(cx, |this, window, cx| {
                    on_done(this, val, window, cx);
                    cx.notify();
                });
            }
        })
        .detach();
    }

    pub fn spawn_transfer_with_live_progress<T, Fut, Done>(
        &self,
        window: &mut Window,
        cx: &mut Context<Self>,
        fut: Fut,
        on_done: Done,
    ) where
        T: Send + 'static,
        Fut: Future<Output = T> + Send + 'static,
        Done: FnOnce(&mut Self, T, &mut Window, &mut Context<Self>) + 'static,
    {
        let (tick_tx, mut tick_rx) =
            tokio::sync::mpsc::unbounded_channel::<Vec<rusmit_queue::LiveJobProgress>>();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<T>();
        let bridge_for_ticks = Arc::clone(&self.engine);

        self.engine.runtime_handle().spawn(async move {
            let stop_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stop_ticker = Arc::clone(&stop_flag);
            let tick_tx_loop = tick_tx.clone();
            let bridge_loop = Arc::clone(&bridge_for_ticks);

            let ticker = tokio::spawn(async move {
                // Emit initial snapshot quickly right after enqueue
                tokio::time::sleep(std::time::Duration::from_millis(15)).await;
                let mut interval = tokio::time::interval(std::time::Duration::from_millis(80));
                while !stop_ticker.load(std::sync::atomic::Ordering::Relaxed) {
                    interval.tick().await;
                    if stop_ticker.load(std::sync::atomic::Ordering::Relaxed) {
                        break;
                    }
                    let snap = bridge_loop.live_queue_snapshot();
                    if tick_tx_loop.send(snap).is_err() {
                        break;
                    }
                }
            });

            let val = fut.await;
            stop_flag.store(true, std::sync::atomic::Ordering::Relaxed);
            ticker.abort();
            let _ = tick_tx.send(bridge_for_ticks.live_queue_snapshot());
            let _ = done_tx.send(val);
        });

        cx.spawn_in(window, async move |weak, cx| {
            while let Some(snap) = tick_rx.recv().await {
                let alive = weak
                    .update_in(cx, |this, _, cx| {
                        this.state.activity_hud.apply_live_snapshot(&snap);
                        cx.notify();
                    })
                    .is_ok();
                if !alive {
                    return;
                }
            }
            if let Ok(val) = done_rx.await {
                let _ = weak.update_in(cx, |this, window, cx| {
                    on_done(this, val, window, cx);
                    cx.notify();
                });
            }
        })
        .detach();
    }

    pub fn set_status(&mut self, msg: impl Into<String>, is_error: bool) {
        self.status_banner = Some((msg.into(), is_error));
    }

    pub fn start_oauth_flow_from(
        &mut self,
        protocol: ProtocolKind,
        return_sheet: ActiveSheet,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(prev) = self.oauth_cancel_token.take() {
            prev.cancel();
        }
        self.oauth_return_sheet = return_sheet;
        self.state.oauth_sheet.reset();
        if return_sheet == ActiveSheet::FavoritesEditor
            && self.state.connect_sheet.protocol != protocol
        {
            self.state.connect_sheet.set_protocol(protocol);
            self.state.connect_sheet.form_fields.oauth_client_id.clear();
        }
        let form_fields = self.state.connect_sheet.form_fields.clone();
        match self
            .engine
            .prepare_oauth_sheet(protocol, &form_fields, &mut self.state.oauth_sheet)
        {
            Ok(_) => {
                let cancel = self
                    .state
                    .active_window()
                    .dual_pane
                    .active_tab()
                    .new_child_cancel();
                self.oauth_cancel_token = Some(cancel);
            }
            Err(err) => {
                self.state.oauth_sheet.provider = protocol;
                self.state.oauth_sheet.in_progress = false;
                self.state.oauth_sheet.completed = false;
                self.state.oauth_sheet.error = Some(err.to_string());
            }
        }
        self.open_sheet(ActiveSheet::OAuth, window, cx);
    }

    pub fn finish_oauth_flow(
        &mut self,
        fields: crate::state::ProtocolFormFields,
        sheet: crate::state::OAuthSheetModel,
        res: rusmit_core::RusmitResult<rusmit_protocols::OAuthTokenSet>,
        ok_status: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.oauth_cancel_token = None;
        self.state.connect_sheet.form_fields = fields;
        self.state.oauth_sheet = sheet;
        let return_sheet = self.oauth_return_sheet;
        match res {
            Ok(tokens) => {
                if return_sheet == ActiveSheet::FavoritesEditor {
                    let serialized = serde_json::to_string(&tokens)
                        .unwrap_or_else(|_| tokens.access_token.clone());
                    self.state.favorites_editor.draft_secret = Some(serialized);
                    self.state.favorites_editor.draft_host = self
                        .state
                        .favorites_editor
                        .draft_protocol
                        .0
                        .family()
                        .canonical_id()
                        .to_string();
                    if self
                        .state
                        .favorites_editor
                        .draft_name
                        .as_deref()
                        .map(str::trim)
                        .is_none_or(str::is_empty)
                    {
                        self.state.favorites_editor.draft_name = Some(
                            servers_view::protocol_short_label(
                                self.state.favorites_editor.draft_protocol.0,
                            )
                            .to_string(),
                        );
                    }
                }
                self.focus_handle.focus(window, cx);
                self.sync_inputs_from_state(window, cx);
                self.set_status(ok_status, false);
                self.open_sheet(return_sheet, window, cx);
            }
            Err(e) => {
                self.state.oauth_sheet.in_progress = false;
                self.state.oauth_sheet.error = Some(e.to_string());
                self.focus_handle.focus(window, cx);
                self.sync_inputs_from_state(window, cx);
                self.set_status(format!("OAuth2 failed: {e}"), true);
            }
        }
    }

    pub fn open_sheet(&mut self, sheet: ActiveSheet, window: &mut Window, cx: &mut Context<Self>) {
        self.context_menu = None;
        self.view_options_popover_open = false;
        self.activity_popover_open = false;
        self.active_dropdown = None;

        match sheet {
            ActiveSheet::BatchRename => self.prepare_batch_rename_from_selection(),
            ActiveSheet::GetInfo => self.prepare_get_info_from_selection(cx),
            ActiveSheet::Sync => self.prepare_sync_sheet_from_tab(),
            ActiveSheet::MoveFiles => {
                let (selected, current_dir) = {
                    let tab = self.state.active_window().dual_pane.active_tab();
                    let pane = tab.focused_pane();
                    (
                        pane.selected_paths.clone(),
                        pane.current_path.as_str().to_string(),
                    )
                };
                self.state.move_files.source_paths = selected;
                self.state.move_files.destination_dir = current_dir;
                self.state.move_files.error = None;
            }
            ActiveSheet::GoToFolder => {
                let (target_pane, current_dir) = {
                    let tab = self.state.active_window().dual_pane.active_tab();
                    (
                        tab.active_pane,
                        tab.focused_pane().current_path.as_str().to_string(),
                    )
                };
                self.state.go_to_folder.target_pane = target_pane;
                self.state.go_to_folder.path_input = current_dir;
                self.state.go_to_folder.error = None;
            }
            ActiveSheet::NewItem => {
                self.state.new_item.error = None;
            }
            ActiveSheet::Preferences => {
                self.reload_ssh_keys_from_safe_dir();
            }
            _ => {}
        }

        self.state.active_window_mut().active_sheet = sheet;
        self.focus_handle.focus(window, cx);
        self.sync_inputs_from_state(window, cx);
        cx.notify();
    }

    pub fn close_active_sheet(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let closing = self.state.active_window().active_sheet;
        self.focus_handle.focus(window, cx);
        if closing == ActiveSheet::Connect {
            self.state.connect_sheet.clear_secrets();
        } else if closing == ActiveSheet::FavoritesEditor {
            self.state.favorites_editor.clear_draft_secrets();
        } else if closing == ActiveSheet::OAuth {
            if let Some(tok) = self.oauth_cancel_token.take() {
                tok.cancel();
            }
            self.state.oauth_sheet.clear_secrets();
            self.state.oauth_sheet.in_progress = false;
        }
        self.state.active_window_mut().active_sheet = ActiveSheet::None;
        self.active_dropdown = None;
        self.sync_inputs_from_state(window, cx);
        cx.notify();
    }

    pub fn sync_preferences_to_engine(&self) {
        let prefs = self.state.preferences.clone();
        let bridge = self.engine.clone();
        self.engine.runtime_handle().spawn(async move {
            let _ = bridge.apply_preferences_to_engine(&prefs).await;
        });
    }

    pub fn sync_inputs_from_state(&self, window: &Window, cx: &mut Context<Self>) {
        let s = &self.state;
        // Connect sheet common + secret + protocol-specific fields
        self.inputs.conn_host.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.connect_sheet.host, window)
        });
        self.inputs.conn_port.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.connect_sheet.port.to_string(), window)
        });
        self.inputs.conn_username.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.connect_sheet.username, window)
        });
        self.inputs.conn_password.update(cx, |i, _| {
            i.set_text_if_unfocused(
                s.connect_sheet.password_or_token.as_deref().unwrap_or(""),
                window,
            )
        });
        self.inputs.conn_initial_path.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.connect_sheet.initial_path, window)
        });
        self.inputs.conn_fav_name.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.connect_sheet.favorite_name, window)
        });
        self.inputs.conn_sftp_key_path.update(cx, |i, _| {
            let key_val = s
                .connect_sheet
                .form_fields
                .sftp_key_path
                .as_deref()
                .or(s.connect_sheet.ssh_key_path.as_deref())
                .unwrap_or("");
            i.set_text_if_unfocused(key_val, window)
        });
        self.inputs.conn_sftp_passphrase.update(cx, |i, _| {
            i.set_text_if_unfocused(
                s.connect_sheet.ssh_key_passphrase.as_deref().unwrap_or(""),
                window,
            )
        });
        self.inputs.conn_sftp_config_host.update(cx, |i, _| {
            i.set_text_if_unfocused(
                s.connect_sheet
                    .form_fields
                    .ssh_config_host
                    .as_deref()
                    .unwrap_or(""),
                window,
            )
        });
        self.inputs.conn_ftp_encoding.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.connect_sheet.form_fields.ftp_encoding, window)
        });
        self.inputs.conn_s3_region.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.connect_sheet.form_fields.s3_region, window)
        });
        self.inputs.conn_s3_bucket.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.connect_sheet.form_fields.s3_bucket, window)
        });
        self.inputs.conn_s3_endpoint.update(cx, |i, _| {
            i.set_text_if_unfocused(
                s.connect_sheet
                    .form_fields
                    .s3_endpoint_override
                    .as_deref()
                    .unwrap_or(""),
                window,
            )
        });
        self.inputs.conn_s3_secret.update(cx, |i, _| {
            i.set_text_if_unfocused(
                s.connect_sheet
                    .form_fields
                    .s3_secret_access_key
                    .as_deref()
                    .unwrap_or(""),
                window,
            )
        });
        self.inputs.conn_s3_profile.update(cx, |i, _| {
            i.set_text_if_unfocused(
                s.connect_sheet
                    .form_fields
                    .s3_aws_profile
                    .as_deref()
                    .unwrap_or(""),
                window,
            )
        });
        self.inputs.conn_s3_iam_arn.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.connect_sheet.form_fields.s3_iam_role_arn, window)
        });
        self.inputs.conn_s3_iam_session.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.connect_sheet.form_fields.s3_iam_session_name, window)
        });
        self.inputs.conn_s3_sts_endpoint.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.connect_sheet.form_fields.s3_sts_endpoint, window)
        });
        self.inputs.conn_b2_bucket.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.connect_sheet.form_fields.b2_bucket, window)
        });
        self.inputs.conn_b2_key_id.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.connect_sheet.form_fields.b2_key_id, window)
        });
        self.inputs.conn_b2_app_key.update(cx, |i, _| {
            i.set_text_if_unfocused(
                s.connect_sheet
                    .form_fields
                    .b2_application_key
                    .as_deref()
                    .unwrap_or(""),
                window,
            )
        });
        self.inputs.conn_azure_account.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.connect_sheet.form_fields.azure_account, window)
        });
        self.inputs.conn_azure_container.update(cx, |i, _| {
            i.set_text_if_unfocused(
                &s.connect_sheet.form_fields.azure_container_or_share,
                window,
            )
        });
        self.inputs.conn_azure_key.update(cx, |i, _| {
            i.set_text_if_unfocused(
                s.connect_sheet
                    .form_fields
                    .azure_sas_or_key
                    .as_deref()
                    .unwrap_or(""),
                window,
            )
        });
        self.inputs.conn_swift_tenant.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.connect_sheet.form_fields.swift_tenant, window)
        });
        self.inputs.conn_swift_region.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.connect_sheet.form_fields.swift_region, window)
        });
        self.inputs.conn_swift_container.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.connect_sheet.form_fields.swift_container, window)
        });
        self.inputs.conn_swift_api_key.update(cx, |i, _| {
            i.set_text_if_unfocused(
                s.connect_sheet
                    .form_fields
                    .swift_api_key
                    .as_deref()
                    .unwrap_or(""),
                window,
            )
        });
        self.inputs.conn_oauth_client_id.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.connect_sheet.form_fields.oauth_client_id, window)
        });
        self.inputs.conn_oauth_access_token.update(cx, |i, _| {
            i.set_text_if_unfocused(
                s.connect_sheet
                    .form_fields
                    .oauth_access_token
                    .as_deref()
                    .unwrap_or(""),
                window,
            )
        });
        self.inputs.oauth_auth_code.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.oauth_sheet.auth_code, window)
        });

        // Favorites editor fields (including secret)
        self.inputs.fav_name.update(cx, |i, _| {
            i.set_text_if_unfocused(
                s.favorites_editor.draft_name.as_deref().unwrap_or(""),
                window,
            )
        });
        self.inputs.fav_host.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.favorites_editor.draft_host, window)
        });
        self.inputs.fav_port.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.favorites_editor.draft_port.to_string(), window)
        });
        self.inputs.fav_username.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.favorites_editor.draft_username, window)
        });
        self.inputs.fav_secret.update(cx, |i, _| {
            i.set_text_if_unfocused(
                s.favorites_editor.draft_secret.as_deref().unwrap_or(""),
                window,
            )
        });
        self.inputs.fav_initial_path.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.favorites_editor.draft_initial_path, window)
        });

        // Sync / Tools / Bucket / Region fields
        self.inputs.sync_source_root.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.sync_sheet.source_root, window)
        });
        self.inputs.sync_dest_root.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.sync_sheet.dest_root, window)
        });
        self.inputs.sync_time_offset.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.sync_sheet.options.time_offset_secs.to_string(), window)
        });
        self.inputs.go_to_path.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.go_to_folder.path_input, window)
        });
        self.inputs.move_dest_dir.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.move_files.destination_dir, window)
        });
        self.inputs
            .new_item_name
            .update(cx, |i, _| i.set_text_if_unfocused(&s.new_item.name, window));
        self.inputs.new_bucket_name.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.new_bucket.bucket_name, window)
        });
        self.inputs.new_bucket_region.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.new_bucket.region, window)
        });
        self.inputs.s3_region_filter.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.s3_regions.filter, window)
        });

        // Preferences editable fields
        self.inputs.pref_default_local.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.preferences.default_local_path, window)
        });
        self.inputs.pref_upload_kbps.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.preferences.upload_limit_kbps.to_string(), window)
        });
        self.inputs.pref_download_kbps.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.preferences.download_limit_kbps.to_string(), window)
        });
        self.inputs.pref_s3_region.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.preferences.default_s3_region, window)
        });
        self.inputs.pref_keep_alive_secs.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.preferences.keep_alive_secs.to_string(), window)
        });
        self.inputs.pref_connect_timeout_secs.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.preferences.connect_timeout_secs.to_string(), window)
        });
        self.inputs.pref_io_timeout_secs.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.preferences.io_timeout_secs.to_string(), window)
        });
        self.inputs.pref_transcript_max_entries.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.preferences.transcript_max_entries.to_string(), window)
        });
        self.inputs.pref_proxy_host.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.preferences.proxy_host, window)
        });
        self.inputs.pref_proxy_port.update(cx, |i, _| {
            let port_str = s
                .preferences
                .proxy_port
                .map(|p| p.to_string())
                .unwrap_or_default();
            i.set_text_if_unfocused(&port_str, window)
        });
        self.inputs.pref_proxy_username.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.preferences.proxy_username, window)
        });
        self.inputs.pref_proxy_password.update(cx, |i, _| {
            i.set_text_if_unfocused(
                s.preferences.proxy_password.as_deref().unwrap_or(""),
                window,
            )
        });
        let vault_target = match &s.preferences.vault_backend {
            SyncVaultBackend::LocalVault { path } => path.as_str(),
            SyncVaultBackend::UserFolder { path } => path.as_str(),
            SyncVaultBackend::GitRepository { remote_url } => remote_url.as_str(),
            SyncVaultBackend::S3Bucket { bucket, .. } => bucket.as_str(),
        };
        self.inputs
            .pref_vault_target
            .update(cx, |i, _| i.set_text_if_unfocused(vault_target, window));
        self.inputs.pref_vault_passphrase.update(cx, |i, _| {
            i.set_text_if_unfocused(
                s.preferences.vault_passphrase.as_deref().unwrap_or(""),
                window,
            )
        });
        let (s3_ep, s3_bkt) = match &s.preferences.vault_backend {
            SyncVaultBackend::S3Bucket { bucket, endpoint } => (endpoint.as_str(), bucket.as_str()),
            _ => ("", ""),
        };
        self.inputs
            .pref_vault_s3_endpoint
            .update(cx, |i, _| i.set_text_if_unfocused(s3_ep, window));
        self.inputs
            .pref_vault_s3_bucket
            .update(cx, |i, _| i.set_text_if_unfocused(s3_bkt, window));
        self.inputs.pref_vault_s3_region.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.preferences.vault_s3_region, window)
        });
        self.inputs.pref_vault_s3_access_key.update(cx, |i, _| {
            i.set_text_if_unfocused(&s.preferences.vault_s3_access_key, window)
        });
        self.inputs.pref_vault_s3_secret_key.update(cx, |i, _| {
            i.set_text_if_unfocused(
                s.preferences.vault_s3_secret_key.as_deref().unwrap_or(""),
                window,
            )
        });
    }

    pub fn apply_url_action(
        &mut self,
        action: RusmitUrlAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if action.action == UrlActionKind::Connect {
            self.state.connect_sheet.set_protocol(action.protocol);
            if !action.host.is_empty() {
                self.state.connect_sheet.host = action.host;
            }
            self.state.connect_sheet.port = action.port;
            if let Some(user) = action.username {
                self.state.connect_sheet.username = user;
            }
            if !action.path.is_empty() {
                self.state.connect_sheet.initial_path = action.path;
            }
            self.open_sheet(ActiveSheet::Connect, window, cx);
        }
    }

    pub fn load_initial_favorites_and_bonjour(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let bridge = self.engine.clone();
        let cancel = self
            .state
            .active_window()
            .dual_pane
            .active_tab()
            .new_child_cancel();
        self.spawn_engine(
            window,
            cx,
            async move {
                let snap = bridge.load_favorites_snapshot().await.ok();
                let bonjour = bridge
                    .discover_bonjour(Duration::from_millis(50), &cancel)
                    .await
                    .unwrap_or_default();
                (snap, bonjour)
            },
            |this, (snap, bonjour), _, _| {
                if let Some(s) = snap {
                    this.apply_favorites_snapshot(s);
                }
                this.state
                    .active_window_mut()
                    .dual_pane
                    .places
                    .bonjour_servers = bonjour.clone();
                this.state.servers_view.bonjour = bonjour;
            },
        );
    }

    pub fn refresh_bonjour_servers(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let bridge = self.engine.clone();
        let cancel = self
            .state
            .active_window()
            .dual_pane
            .active_tab()
            .new_child_cancel();
        self.spawn_engine(
            window,
            cx,
            async move {
                bridge
                    .discover_bonjour(Duration::from_millis(80), &cancel)
                    .await
            },
            |this, res, _, _| match res {
                Ok(list) => {
                    this.state
                        .active_window_mut()
                        .dual_pane
                        .places
                        .bonjour_servers = list.clone();
                    this.state.servers_view.bonjour = list;
                    this.set_status("Refreshed Bonjour servers", false);
                }
                Err(e) => this.set_status(format!("Bonjour scan failed: {e}"), true),
            },
        );
    }

    pub fn apply_favorites_snapshot(&mut self, mut snap: FavoriteStoreSnapshot) {
        for fav in &mut snap.favorites {
            if crate::state::is_oauth_cloud_protocol(fav.protocol) {
                fav.host = fav.protocol.family().canonical_id().to_string();
            } else if crate::state::is_b2_protocol(fav.protocol)
                && !crate::state::is_explicit_b2_endpoint(&fav.host)
            {
                fav.host = crate::state::DEFAULT_B2_HOST.to_string();
            }
        }
        self.state
            .active_window_mut()
            .dual_pane
            .places
            .remote_favorites = snap.favorites.clone();
        self.state.active_window_mut().dual_pane.places.local_places = snap.places.clone();
        self.state
            .active_window_mut()
            .dual_pane
            .places
            .recent_history = snap.history.clone();
        self.state.servers_view.favorites = snap.favorites.clone();
        self.state.servers_view.groups = snap.groups.clone();
        self.state.servers_view.history = snap.history;
        self.state.favorites_editor.records = snap.favorites;
        self.state.favorites_editor.groups = snap.groups;
    }

    pub fn refresh_transcript_entries(&mut self, cx: &mut Context<Self>) {
        self.state.transcript_drawer.entries = self.engine.transcript().snapshot();
        cx.notify();
    }

    pub fn clear_transcript_log(&mut self, cx: &mut Context<Self>) {
        self.engine.transcript().clear();
        self.state.transcript_drawer.clear();
        self.set_status("Cleared protocol transcript", false);
        cx.notify();
    }

    pub fn clear_finished_activity(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let removed_local = self.state.activity_hud.clear_finished();
        self.state.group_error.clear();
        self.refresh_queue_snapshot(cx);
        let bridge = self.engine.clone();
        self.spawn_engine(
            window,
            cx,
            async move {
                let removed_engine = bridge.clear_finished_transfers().await;
                let jobs = bridge.queue_jobs_snapshot().await;
                let errs = bridge.queue_job_errors_snapshot().await;
                (removed_engine, jobs, errs)
            },
            move |this, (removed_engine, jobs, errs), _, cx| {
                this.state.activity_hud.jobs = jobs;
                this.state.activity_hud.job_errors = errs;
                if this.state.activity_hud.failed_count() == 0 {
                    this.state.activity_hud.last_error = None;
                }
                this.refresh_queue_snapshot(cx);
                let cleared = removed_engine.max(removed_local);
                this.set_status(
                    format!("Cleared {cleared} finished activity item(s)"),
                    false,
                );
            },
        );
    }

    pub fn remove_activity_job(
        &mut self,
        job_id: uuid::Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let _ = self.engine.queue_controller().cancel_job(job_id);
        self.state.activity_hud.remove_job(job_id);
        self.refresh_queue_snapshot(cx);
        let bridge = self.engine.clone();
        self.spawn_engine(
            window,
            cx,
            async move {
                let _ = bridge.remove_transfer_job(job_id).await;
                let jobs = bridge.queue_jobs_snapshot().await;
                let errs = bridge.queue_job_errors_snapshot().await;
                (jobs, errs)
            },
            |this, (jobs, errs), _, cx| {
                this.state.activity_hud.jobs = jobs;
                this.state.activity_hud.job_errors = errs;
                if this.state.activity_hud.failed_count() == 0 {
                    this.state.activity_hud.last_error = None;
                }
                this.refresh_queue_snapshot(cx);
            },
        );
    }

    pub fn refresh_queue_snapshot(&mut self, cx: &mut Context<Self>) {
        let jobs = &self.state.activity_hud.jobs;
        let total = jobs.len() as u64;
        let done = jobs
            .iter()
            .filter(|j| j.state == rusmit_queue::JobState::Completed)
            .count() as u64;
        self.state.activity_hud.progress.total_items = Some(total);
        self.state.activity_hud.progress.items_completed = done;
        cx.notify();
    }

    pub fn refresh_active_tab_panes(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.refresh_pane(SelectedPane::Left, window, cx);
        let right_connected = matches!(
            &self
                .state
                .active_window()
                .dual_pane
                .active_tab()
                .right_pane
                .endpoint,
            PaneEndpointKind::Remote { host, .. } if !host.is_empty()
        ) || matches!(
            &self
                .state
                .active_window()
                .dual_pane
                .active_tab()
                .right_pane
                .endpoint,
            PaneEndpointKind::Local { .. }
        );
        if right_connected {
            self.refresh_pane(SelectedPane::Right, window, cx);
        }
    }

    pub fn refresh_pane(
        &mut self,
        which: SelectedPane,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let tab = self.state.active_window().dual_pane.active_tab().clone();
        let tab_id = tab.id;
        let pane = tab.pane(which).clone();
        let cancel = tab.new_child_cancel();
        let target_path = pane.current_path.clone();
        let endpoint = pane.endpoint.clone();

        if matches!(
            &endpoint,
            PaneEndpointKind::Remote { host, .. } if host.is_empty()
        ) {
            return;
        }

        self.state
            .active_window_mut()
            .dual_pane
            .active_tab_mut()
            .pane_mut(which)
            .loading = true;
        let bridge = self.engine.clone();

        self.spawn_engine(
            window,
            cx,
            async move {
                match endpoint {
                    PaneEndpointKind::Local { .. } => {
                        let fs_path = PathBuf::from(target_path.as_str());
                        bridge.list_local_dir(&fs_path, &cancel).await
                    }
                    PaneEndpointKind::Remote { .. } => {
                        bridge.list_remote_dir(tab_id, &target_path, &cancel).await
                    }
                }
            },
            move |this, res, _, _| {
                let p = this
                    .state
                    .active_window_mut()
                    .dual_pane
                    .active_tab_mut()
                    .pane_mut(which);
                match res {
                    Ok(nodes) => p.set_nodes(nodes),
                    Err(e) => p.set_error(&e),
                }
            },
        );
    }

    pub fn reconnect_remote_pane(
        &mut self,
        which: SelectedPane,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let tab = self.state.active_window().dual_pane.active_tab().clone();
        let tab_id = tab.id;
        let pane = tab.pane(which).clone();
        let cancel = tab.new_child_cancel();
        let target_path = pane.current_path.clone();
        let host = match &pane.endpoint {
            PaneEndpointKind::Remote { host, .. } if !host.is_empty() => host.clone(),
            _ => {
                self.refresh_pane(which, window, cx);
                return;
            }
        };

        self.state
            .active_window_mut()
            .dual_pane
            .active_tab_mut()
            .pane_mut(which)
            .loading = true;
        self.set_status(format!("Reconnecting to {host}…"), false);
        let bridge = self.engine.clone();

        self.spawn_engine(
            window,
            cx,
            async move {
                bridge.reconnect_tab(tab_id, &cancel).await?;
                bridge.list_remote_dir(tab_id, &target_path, &cancel).await
            },
            move |this, res, _, cx| {
                let p = this
                    .state
                    .active_window_mut()
                    .dual_pane
                    .active_tab_mut()
                    .pane_mut(which);
                match res {
                    Ok(nodes) => {
                        p.set_nodes(nodes);
                        this.set_status(format!("Reconnected to {host}"), false);
                    }
                    Err(e) => {
                        p.set_error(&e);
                        this.set_status(format!("Reconnect failed: {e}"), true);
                    }
                }
                this.refresh_transcript_entries(cx);
            },
        );
    }

    pub fn navigate_pane_local_path(
        &mut self,
        which: SelectedPane,
        fs_path: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Ok(vfs) = VfsPath::parse(&fs_path.to_string_lossy()) {
            self.state
                .active_window_mut()
                .dual_pane
                .active_tab_mut()
                .pane_mut(which)
                .endpoint = PaneEndpointKind::Local { root_path: fs_path };
            self.navigate_pane_to(which, vfs, window, cx);
        }
    }

    pub fn navigate_pane_to(
        &mut self,
        which: SelectedPane,
        next_path: VfsPath,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let linked_peer = next_path.file_name().and_then(|child_name| {
            self.state
                .active_window()
                .dual_pane
                .linked_peer_target(which, child_name)
        });

        let pane = self
            .state
            .active_window_mut()
            .dual_pane
            .active_tab_mut()
            .pane_mut(which);
        pane.navigate_to(next_path);
        pane.column_browser.columns.clear();
        self.refresh_pane(which, window, cx);

        if let Some(peer_path) = linked_peer {
            let opposite = which.opposite();
            let peer_pane = self
                .state
                .active_window_mut()
                .dual_pane
                .active_tab_mut()
                .pane_mut(opposite);
            peer_pane.navigate_to(peer_path);
            peer_pane.column_browser.columns.clear();
            self.refresh_pane(opposite, window, cx);
        }
    }

    pub fn handle_node_click(
        &mut self,
        which: SelectedPane,
        node: &VfsNode,
        multi_select: bool,
        double_click: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let dbl_action = self.state.preferences.double_click_action;
        {
            let tab = self.state.active_window_mut().dual_pane.active_tab_mut();
            tab.active_pane = which;
            let pane = tab.pane_mut(which);
            if multi_select {
                pane.toggle_selection(node.path.clone());
            } else {
                pane.select_single(node.path.clone());
            }
        }
        if double_click {
            if node.kind.is_folder_like() {
                self.navigate_pane_to(which, node.path.clone(), window, cx);
                return;
            } else {
                match dbl_action {
                    crate::state::DoubleClickAction::Edit => {
                        self.open_editor_for_selection(window, cx);
                        return;
                    }
                    crate::state::DoubleClickAction::QuickLook => {
                        self.open_quicklook_for_node(which, node, window, cx);
                        return;
                    }
                    crate::state::DoubleClickAction::Transfer => {
                        self.transfer_selection_to_opposite(false, window, cx);
                        return;
                    }
                }
            }
        }
        cx.notify();
    }

    pub fn handle_miller_column_click(
        &mut self,
        which: SelectedPane,
        col_ix: usize,
        node: &VfsNode,
        double_click: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let tab = self.state.active_window_mut().dual_pane.active_tab_mut();
        tab.active_pane = which;
        let tab_id = tab.id;
        let cancel = tab.new_child_cancel();
        let ep = tab.pane(which).endpoint.clone();
        tab.pane_mut(which).select_single(node.path.clone());

        if node.kind.is_folder_like() {
            if double_click {
                self.navigate_pane_to(which, node.path.clone(), window, cx);
                return;
            }
            let folder_path = node.path.clone();
            let folder_path_for_async = folder_path.clone();
            let bridge = self.engine.clone();
            self.spawn_engine(
                window,
                cx,
                async move {
                    match ep {
                        PaneEndpointKind::Local { .. } => {
                            bridge
                                .list_local_dir(
                                    &PathBuf::from(folder_path_for_async.as_str()),
                                    &cancel,
                                )
                                .await
                        }
                        PaneEndpointKind::Remote { .. } => {
                            bridge
                                .list_remote_dir(tab_id, &folder_path_for_async, &cancel)
                                .await
                        }
                    }
                },
                move |this, res, _, _| {
                    if let Ok(mut entries) = res {
                        let p = this
                            .state
                            .active_window_mut()
                            .dual_pane
                            .active_tab_mut()
                            .pane_mut(which);
                        p.sort_nodes(&mut entries);
                        p.column_browser.push_column(
                            col_ix,
                            node_path_clone(&folder_path),
                            entries,
                        );
                    }
                },
            );
        } else {
            let p = self
                .state
                .active_window_mut()
                .dual_pane
                .active_tab_mut()
                .pane_mut(which);
            p.column_browser.columns.truncate(col_ix + 1);
            if let Some(col) = p.column_browser.columns.get_mut(col_ix) {
                col.selected_path = Some(node.path.clone());
            }
            p.column_browser.preview_node = Some(node.clone());
            cx.notify();
        }
    }

    pub fn select_node_for_context(
        &mut self,
        which: SelectedPane,
        path: &VfsPath,
        cx: &mut Context<Self>,
    ) {
        let tab = self.state.active_window_mut().dual_pane.active_tab_mut();
        tab.active_pane = which;
        let pane = tab.pane_mut(which);
        if !pane.selected_paths.contains(path) {
            pane.select_single(path.clone());
        }
        cx.notify();
    }

    pub fn open_pane_context_menu(
        &mut self,
        which: SelectedPane,
        position: Point<Pixels>,
        cx: &mut Context<Self>,
    ) {
        self.context_menu = Some(ContextMenuState {
            pane: which,
            position,
        });
        cx.notify();
    }

    pub fn handle_pane_drop(
        &mut self,
        mut payload: DragDropPayload,
        dest_endpoint: DragDropEndpoint,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (tab_id, cancel, src_nodes, dst_nodes) = {
            let tab = self.state.active_window().dual_pane.active_tab();
            (
                tab.id,
                tab.new_child_cancel(),
                tab.pane(payload.source_pane).nodes.clone(),
                tab.pane(payload.source_pane.opposite()).nodes.clone(),
            )
        };

        if payload.conflict_mode == ConflictMode::Ask {
            let dest_vfs_dir = match &dest_endpoint {
                DragDropEndpoint::Local { root_dir } => {
                    VfsPath::parse(&root_dir.to_string_lossy()).unwrap_or_else(|_| VfsPath::root())
                }
                DragDropEndpoint::Remote { directory, .. } => directory.clone(),
            };
            let mut non_conflicting = Vec::new();
            let mut first_conflict: Option<(crate::state::PendingConflictTransfer, Option<u64>)> =
                None;

            for src_path in &payload.items {
                let Some(file_name) = src_path.file_name() else {
                    continue;
                };
                let dst_path = dest_vfs_dir
                    .join(file_name)
                    .unwrap_or_else(|_| dest_vfs_dir.clone());
                let dest_size = match &dest_endpoint {
                    DragDropEndpoint::Local { root_dir } => {
                        let target = root_dir.join(file_name);
                        if target.exists() {
                            Some(std::fs::metadata(&target).ok().map(|m| m.len()))
                        } else {
                            None
                        }
                    }
                    DragDropEndpoint::Remote { .. } => dst_nodes
                        .iter()
                        .find(|n| n.name == file_name)
                        .map(|n| Some(n.size_bytes)),
                };
                if let Some(d_sz) = dest_size {
                    if first_conflict.is_none() {
                        let src_sz = src_nodes
                            .iter()
                            .find(|n| &n.path == src_path)
                            .map(|n| n.size_bytes);
                        let pending = crate::state::PendingConflictTransfer {
                            source_path: src_path.clone(),
                            dest_path: dst_path,
                            size_bytes: src_sz,
                            job_id: None,
                            source_endpoint: Some(payload.source_endpoint.clone()),
                            dest_endpoint: Some(dest_endpoint.clone()),
                        };
                        first_conflict = Some((pending, d_sz));
                    }
                } else {
                    non_conflicting.push(src_path.clone());
                }
            }

            if let Some((pending, d_sz)) = first_conflict {
                self.state.conflict_prompt.open_with_pending(pending, d_sz);
                self.open_sheet(ActiveSheet::Conflict, window, cx);
                if non_conflicting.is_empty() {
                    return;
                }
                payload.items = non_conflicting;
            }
        }

        let item_count = payload.items.len();
        self.set_status(format!("Transferring {item_count} item(s)…"), false);
        cx.notify();

        let bridge = self.engine.clone();

        self.spawn_transfer_with_live_progress(
            window,
            cx,
            async move {
                let ids = bridge
                    .enqueue_drag_drop(tab_id, &payload, &dest_endpoint)
                    .await?;
                let report = bridge.run_pending_transfers(&cancel).await?;
                let live = bridge.live_queue_snapshot();
                let jobs = bridge.queue_jobs_snapshot().await;
                let errs = bridge.queue_job_errors_snapshot().await;
                Ok::<_, rusmit_core::RusmitError>((ids.len(), report, live, jobs, errs))
            },
            |this, res, window, cx| match res {
                Ok((queued, report, live, jobs, errs)) => {
                    this.state.activity_hud.apply_live_snapshot(&live);
                    if report.failed > 0 {
                        for j in &jobs {
                            if j.state == rusmit_queue::JobState::Failed
                                && let Some(msg) = errs.get(&j.id)
                            {
                                this.state.activity_hud.last_error = Some(msg.clone());
                                this.state.group_error.push_error(
                                    j.destination_path.as_str(),
                                    msg.clone(),
                                    true,
                                );
                            }
                        }
                    }
                    this.state.activity_hud.jobs = jobs;
                    this.state.activity_hud.job_errors = errs;
                    this.refresh_queue_snapshot(cx);
                    this.refresh_transcript_entries(cx);
                    this.refresh_active_tab_panes(window, cx);
                    this.set_status(
                        format!(
                            "Transferred {}/{} item(s) ({}, {} failed)",
                            report.completed,
                            queued,
                            widgets::format_transfer_bytes(report.bytes_transferred),
                            report.failed
                        ),
                        report.failed > 0,
                    );
                }
                Err(e) => {
                    this.state.activity_hud.last_error = Some(e.to_string());
                    this.state
                        .group_error
                        .push_error("Drop Transfer", e.to_string(), true);
                    this.set_status(format!("Transfer failed: {e}"), true);
                }
            },
        );
    }

    pub fn transfer_selection_to_opposite(
        &mut self,
        bypass_rules: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let tab = self.state.active_window().dual_pane.active_tab();
        let src_which = tab.active_pane;
        let dst_which = src_which.opposite();
        let src_pane = tab.pane(src_which);
        let dst_pane = tab.pane(dst_which);

        if src_pane.selected_paths.is_empty() {
            self.set_status("Select one or more items to transfer", true);
            return;
        }
        let source_endpoint = match &src_pane.endpoint {
            PaneEndpointKind::Local { .. } => DragDropEndpoint::Local {
                root_dir: PathBuf::from(src_pane.current_path.as_str()),
            },
            PaneEndpointKind::Remote { protocol, host, .. } => DragDropEndpoint::Remote {
                protocol: *protocol,
                host: host.clone(),
                directory: src_pane.current_path.clone(),
            },
        };
        let dest_endpoint = match &dst_pane.endpoint {
            PaneEndpointKind::Local { .. } => DragDropEndpoint::Local {
                root_dir: PathBuf::from(dst_pane.current_path.as_str()),
            },
            PaneEndpointKind::Remote { protocol, host, .. } => {
                if host.is_empty() {
                    self.set_status("Connect the remote pane before transferring", true);
                    return;
                }
                DragDropEndpoint::Remote {
                    protocol: *protocol,
                    host: host.clone(),
                    directory: dst_pane.current_path.clone(),
                }
            }
        };
        let payload = DragDropPayload {
            source_pane: src_which,
            source_endpoint,
            items: src_pane.selected_paths.clone(),
            bypass_rules,
            conflict_mode: self.state.preferences.default_conflict_mode,
        };
        self.handle_pane_drop(payload, dest_endpoint, window, cx);
    }

    pub fn run_queue_transfers(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let cancel = self
            .state
            .active_window()
            .dual_pane
            .active_tab()
            .new_child_cancel();
        let bridge = self.engine.clone();
        self.spawn_transfer_with_live_progress(
            window,
            cx,
            async move {
                let report = bridge.run_pending_transfers(&cancel).await?;
                let live = bridge.live_queue_snapshot();
                let jobs = bridge.queue_jobs_snapshot().await;
                let errs = bridge.queue_job_errors_snapshot().await;
                Ok::<_, rusmit_core::RusmitError>((report, live, jobs, errs))
            },
            |this, res, window, cx| match res {
                Ok((rep, live, jobs, errs)) => {
                    this.state.activity_hud.apply_live_snapshot(&live);
                    this.state.activity_hud.jobs = jobs;
                    this.state.activity_hud.job_errors = errs;
                    this.refresh_queue_snapshot(cx);
                    this.refresh_active_tab_panes(window, cx);
                    this.set_status(
                        format!(
                            "Queue finished: {} completed ({}), {} failed",
                            rep.completed,
                            widgets::format_transfer_bytes(rep.bytes_transferred),
                            rep.failed
                        ),
                        rep.failed > 0,
                    );
                }
                Err(e) => this.set_status(format!("Queue run failed: {e}"), true),
            },
        );
    }

    pub fn submit_connect_sheet(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let sheet = self.state.connect_sheet.clone();
        let creds = match sheet.to_credentials() {
            Ok(c) => c,
            Err(err) => {
                self.connecting_favorite_id = None;
                self.state.connect_sheet.validation_error = Some(err.to_string());
                cx.notify();
                return;
            }
        };
        let tab = self.state.active_window().dual_pane.active_tab();
        let tab_id = tab.id;
        let cancel = tab.new_child_cancel();
        let proto = creds.protocol;
        let host = creds.host.clone();
        let tab_label = if !sheet.favorite_name.trim().is_empty() {
            sheet.favorite_name.trim().to_string()
        } else if crate::state::is_oauth_cloud_protocol(proto) || host.is_empty() {
            proto.family().display_name().to_string()
        } else if crate::state::is_b2_protocol(proto) {
            crate::state::b2_bucket_from_path(creds.initial_path.as_ref().map(|p| p.as_str()))
                .unwrap_or_else(|| "Backblaze B2".to_string())
        } else {
            host.clone()
        };
        let port = if creds.port == 0 {
            proto.default_port()
        } else {
            creds.port
        };
        let username = creds.username.clone();
        self.state.connect_sheet.connecting = true;
        self.state.connect_sheet.validation_error = None;
        let bridge = self.engine.clone();

        self.spawn_engine(
            window,
            cx,
            async move {
                let pwd = bridge
                    .connect_tab_with_sheet(tab_id, &sheet, &cancel)
                    .await?;
                let snap = bridge.load_favorites_snapshot().await.ok();
                Ok::<_, rusmit_core::RusmitError>((pwd, snap))
            },
            move |this, res, window, cx| {
                this.state.connect_sheet.connecting = false;
                this.connecting_favorite_id = None;
                match res {
                    Ok((pwd, snap)) => {
                        if let Some(s) = snap {
                            this.apply_favorites_snapshot(s);
                        }
                        let tab_mut = this.state.active_window_mut().dual_pane.active_tab_mut();
                        tab_mut.title = tab_label.clone();
                        tab_mut.right_pane.endpoint = PaneEndpointKind::Remote {
                            protocol: proto,
                            host: host.clone(),
                            port,
                            username: username.clone(),
                            connection_id: Some(tab_id),
                        };
                        tab_mut.right_pane.current_path = pwd;
                        tab_mut.active_pane = SelectedPane::Right;
                        this.state.connect_sheet.clear_secrets();
                        this.state.connect_sheet.favorite_name.clear();
                        this.state.connect_sheet.save_to_favorites = false;
                        this.state.connect_sheet.trust_policy =
                            rusmit_core::TlsTrustPolicy::SystemRootsStrict;
                        this.close_active_sheet(window, cx);
                        this.refresh_pane(SelectedPane::Right, window, cx);
                        this.refresh_transcript_entries(cx);
                        this.set_status(format!("Connected to {tab_label}"), false);
                    }
                    Err(e) => {
                        if e.kind == rusmit_core::ErrorKind::HostKeyMismatch {
                            if let Some((fp, resolved_host, resolved_port)) =
                                parse_unknown_ssh_host_key_error(&e.message, &host, port)
                            {
                                this.state.certificate_sheet.host = resolved_host.clone();
                                this.state.certificate_sheet.port = resolved_port;
                                this.state.certificate_sheet.subject =
                                    format!("{resolved_host}:{resolved_port}");
                                this.state.certificate_sheet.issuer =
                                    "SSH Server Host Key (Unknown)".to_string();
                                this.state.certificate_sheet.sha256_fingerprint = fp;
                                this.state.certificate_sheet.valid_from =
                                    "First connection".to_string();
                                this.state.certificate_sheet.valid_until =
                                    "Pinned SHA-256".to_string();
                                this.state.certificate_sheet.reason = e.message.clone();
                                this.state.certificate_sheet.always_trust = true;
                                this.state.certificate_sheet.decision = None;
                                this.open_sheet(ActiveSheet::Certificate, window, cx);
                                return;
                            }
                        }
                        if e.protocol_code.as_deref() == Some("KEY_ENCRYPTED") {
                            this.state.connect_sheet.validation_error = Some(
                                "Private key is encrypted — please enter Key Passphrase and click Connect."
                                    .to_string(),
                            );
                        } else {
                            this.state.connect_sheet.validation_error = Some(e.to_string());
                        }
                    }
                }
            },
        );
    }

    pub fn connect_with_favorite(
        &mut self,
        fav: &FavoriteRecord,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.connecting_favorite_id.is_some() || self.state.connect_sheet.connecting {
            return;
        }
        self.connecting_favorite_id = Some(fav.id);
        self.state.connect_sheet.clear_secrets();
        self.state.favorites_editor.clear_draft_secrets();
        let fav_owned = fav.clone();
        let fav_for_async = fav.clone();
        let bridge = self.engine.clone();
        if self.state.preferences.open_new_tab_on_connect {
            self.state.active_window_mut().dual_pane.add_tab(&fav.name);
        }
        self.spawn_engine(
            window,
            cx,
            async move { bridge.load_favorite_secret(&fav_for_async).await },
            move |this, res, window, cx| {
                let secret = match res {
                    Ok(s) => s,
                    Err(e) => {
                        this.connecting_favorite_id = None;
                        this.set_status(format!("Failed to load saved credentials: {e}"), true);
                        cx.notify();
                        return;
                    }
                };
                let ssh_key_path = this
                    .state
                    .favorites_editor
                    .favorite_ssh_key(fav_owned.id)
                    .map(ToString::to_string)
                    .or_else(|| this.engine.load_favorite_ssh_key(fav_owned.id));
                this.state.connect_sheet =
                    crate::state::ConnectSheetModel::from_favorite_with_ssh_key(
                        &fav_owned,
                        secret,
                        ssh_key_path,
                    );
                this.focus_handle.focus(window, cx);
                this.sync_inputs_from_state(window, cx);
                this.submit_connect_sheet(window, cx);
            },
        );
    }

    pub fn connect_with_bonjour(
        &mut self,
        svc: &BonjourServiceRecord,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let proto = places_bar::infer_bonjour_protocol(svc);
        self.state.connect_sheet.cancel_draft();
        self.state.favorites_editor.clear_draft_secrets();
        self.state.connect_sheet.set_protocol(proto);
        self.state.connect_sheet.host = svc.host.clone();
        self.state.connect_sheet.port = svc.port;
        self.open_sheet(ActiveSheet::Connect, window, cx);
    }

    pub fn delete_selected_items(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let tab = self.state.active_window().dual_pane.active_tab();
        let tab_id = tab.id;
        let which = tab.active_pane;
        let pane = tab.pane(which).clone();
        let cancel = tab.new_child_cancel();
        if pane.selected_paths.is_empty() {
            return;
        }
        let targets = pane.selected_paths.clone();
        let bridge = self.engine.clone();

        self.spawn_engine(
            window,
            cx,
            async move {
                match pane.endpoint {
                    PaneEndpointKind::Local { .. } => {
                        let fs_paths: Vec<PathBuf> =
                            targets.iter().map(|p| PathBuf::from(p.as_str())).collect();
                        bridge.delete_local(&fs_paths, &cancel).await
                    }
                    PaneEndpointKind::Remote { .. } => {
                        bridge.remote_delete(tab_id, &targets, &cancel).await
                    }
                }
            },
            move |this, res, window, cx| match res {
                Ok(()) => {
                    this.refresh_pane(which, window, cx);
                    this.set_status("Deleted selected item(s)", false);
                }
                Err(e) => this.set_status(format!("Delete failed: {e}"), true),
            },
        );
    }

    pub fn duplicate_selected_items(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let tab = self.state.active_window().dual_pane.active_tab();
        let tab_id = tab.id;
        let which = tab.active_pane;
        let pane = tab.pane(which).clone();
        let cancel = tab.new_child_cancel();
        let Some(src) = pane.selected_paths.first().cloned() else {
            return;
        };
        let orig_name = src.file_name().unwrap_or("item").to_string();
        let copy_name = format!("{orig_name}.copy");
        let copy_name_for_async = copy_name.clone();
        let bridge = self.engine.clone();

        self.spawn_engine(
            window,
            cx,
            async move {
                match pane.endpoint {
                    PaneEndpointKind::Local { .. } => {
                        let from = PathBuf::from(src.as_str());
                        let to =
                            PathBuf::from(pane.current_path.as_str()).join(&copy_name_for_async);
                        if from.is_file() {
                            tokio::fs::copy(&from, &to).await?;
                        }
                        Ok(())
                    }
                    PaneEndpointKind::Remote { .. } => {
                        let conn = bridge.get_tab_connection(tab_id).await?;
                        conn.remote_copy(&src, &pane.current_path, &copy_name_for_async, &cancel)
                            .await
                    }
                }
            },
            move |this, res, window, cx| match res {
                Ok(()) => {
                    this.refresh_pane(which, window, cx);
                    this.set_status(format!("Duplicated as {copy_name}"), false);
                }
                Err(e) => this.set_status(format!("Duplicate failed: {e}"), true),
            },
        );
    }

    pub fn execute_menu_command(
        &mut self,
        cmd: MenuCommand,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let closed_tab_id = if cmd == MenuCommand::CloseTab {
            Some(self.state.active_window().dual_pane.active_tab().id)
        } else {
            None
        };
        let quit_requested = dispatch_menu_command(&mut self.state, cmd);
        match cmd {
            MenuCommand::NewWindow => {
                open_rusmit_window(self.state.clone(), self.engine.clone(), None, cx).detach();
            }
            MenuCommand::CloseTab => {
                if let Some(tab_id) = closed_tab_id {
                    self.engine.cleanup_tab_staging(tab_id);
                    let bridge = self.engine.clone();
                    self.spawn_engine(
                        window,
                        cx,
                        async move {
                            bridge.disconnect_tab(tab_id).await;
                        },
                        |_, _, _, _| {},
                    );
                }
            }
            MenuCommand::CloseWindow => {
                window.remove_window();
            }
            MenuCommand::NewFolder => {
                self.state.new_item.kind = NewItemKind::Folder;
                self.open_sheet(ActiveSheet::NewItem, window, cx);
            }
            MenuCommand::NewFile => {
                self.state.new_item.kind = NewItemKind::File;
                self.open_sheet(ActiveSheet::NewItem, window, cx);
            }
            MenuCommand::NewSymlink => {
                self.state.new_item.kind = NewItemKind::Symlink;
                self.open_sheet(ActiveSheet::NewItem, window, cx);
            }
            MenuCommand::QuickLook => {
                let tab = self.state.active_window().dual_pane.active_tab();
                let which = tab.active_pane;
                let pane = tab.pane(which);
                if let Some(node) = pane
                    .selected_paths
                    .first()
                    .and_then(|p| pane.nodes.iter().find(|n| &n.path == p))
                    .cloned()
                {
                    self.open_quicklook_for_node(which, &node, window, cx);
                }
            }
            MenuCommand::GetInfo => self.open_sheet(ActiveSheet::GetInfo, window, cx),
            MenuCommand::ToggleInspector => {
                if self
                    .state
                    .active_window()
                    .dual_pane
                    .active_tab()
                    .inspector_open
                {
                    self.prepare_get_info_from_selection(cx);
                }
            }
            MenuCommand::Duplicate => self.duplicate_selected_items(window, cx),
            MenuCommand::CopyUrl => {
                let urls = self.state.active_window().clipboard_urls.clone();
                if !urls.is_empty() {
                    cx.write_to_clipboard(ClipboardItem::new_string(urls.join("\n")));
                    self.set_status("Copied URL(s) to clipboard", false);
                }
            }
            MenuCommand::Delete => self.delete_selected_items(window, cx),
            MenuCommand::BatchRename => self.open_sheet(ActiveSheet::BatchRename, window, cx),
            MenuCommand::SaveEditor => {
                if self.state.active_window().active_sheet == ActiveSheet::RemoteEditor {
                    self.save_active_remote_editor(false, window, cx);
                }
            }
            MenuCommand::QuickFilter => {
                window.focus(&self.inputs.quick_filter.focus_handle(cx), cx);
            }
            MenuCommand::Refresh => {
                let which = self
                    .state
                    .active_window()
                    .dual_pane
                    .active_tab()
                    .active_pane;
                self.refresh_pane(which, window, cx);
            }
            MenuCommand::ShowViewOptions => {
                self.view_options_popover_open = !self.view_options_popover_open;
            }
            MenuCommand::ToggleActivityPopover => {
                self.activity_popover_open = !self.activity_popover_open;
            }
            MenuCommand::OpenActivityWindow => {
                self.open_sheet(ActiveSheet::ActivityWindow, window, cx);
            }
            MenuCommand::Back => {
                let which = self
                    .state
                    .active_window()
                    .dual_pane
                    .active_tab()
                    .active_pane;
                if self
                    .state
                    .active_window_mut()
                    .dual_pane
                    .active_tab_mut()
                    .pane_mut(which)
                    .go_back()
                    .is_some()
                {
                    self.refresh_pane(which, window, cx);
                }
            }
            MenuCommand::Forward => {
                let which = self
                    .state
                    .active_window()
                    .dual_pane
                    .active_tab()
                    .active_pane;
                if self
                    .state
                    .active_window_mut()
                    .dual_pane
                    .active_tab_mut()
                    .pane_mut(which)
                    .go_forward()
                    .is_some()
                {
                    self.refresh_pane(which, window, cx);
                }
            }
            MenuCommand::EnclosingFolder => {
                let which = self
                    .state
                    .active_window()
                    .dual_pane
                    .active_tab()
                    .active_pane;
                if let Some(parent) = self
                    .state
                    .active_window_mut()
                    .dual_pane
                    .active_tab_mut()
                    .pane_mut(which)
                    .go_up()
                {
                    let _ = parent;
                    self.refresh_pane(which, window, cx);
                }
            }
            MenuCommand::GoToFolder => self.open_sheet(ActiveSheet::GoToFolder, window, cx),
            MenuCommand::Connect | MenuCommand::QuickConnect => {
                self.open_sheet(ActiveSheet::Connect, window, cx);
            }
            MenuCommand::TransferSelected => {
                self.transfer_selection_to_opposite(false, window, cx);
            }
            MenuCommand::TransferWithoutRules => {
                self.transfer_selection_to_opposite(true, window, cx);
            }
            MenuCommand::CancelActiveTransfer => {
                self.engine.queue_controller().cancel_all();
                self.refresh_queue_snapshot(cx);
                self.set_status("Cancelled active transfers", false);
            }
            MenuCommand::AddServer => {
                self.state.favorites_editor.discard_draft();
                self.state.favorites_editor.selected_id = None;
                self.open_sheet(ActiveSheet::FavoritesEditor, window, cx);
            }
            MenuCommand::EditServer => {
                if let Some(fav_id) = self.state.servers_view.selected_favorite_id {
                    self.state.favorites_editor.load_selected_into_draft(fav_id);
                }
                self.open_sheet(ActiveSheet::FavoritesEditor, window, cx);
            }
            MenuCommand::ToggleTranscriptDrawer => self.refresh_transcript_entries(cx),
            MenuCommand::Synchronize => self.open_sheet(ActiveSheet::Sync, window, cx),
            MenuCommand::RawCommand => self.open_sheet(ActiveSheet::RawCommand, window, cx),
            MenuCommand::MoveFiles => self.open_sheet(ActiveSheet::MoveFiles, window, cx),
            MenuCommand::OpenPreferences => self.open_sheet(ActiveSheet::Preferences, window, cx),
            MenuCommand::OpenAbout => self.open_sheet(ActiveSheet::About, window, cx),
            MenuCommand::OpenAcknowledgments => {
                self.open_sheet(ActiveSheet::Acknowledgments, window, cx);
            }
            MenuCommand::OpenWelcome => self.open_sheet(ActiveSheet::FirstLaunch, window, cx),
            MenuCommand::Quit if quit_requested && self.state.request_quit() => {
                cx.quit();
            }
            _ => {}
        }
        cx.notify();
    }

    fn selected_local_paths(&self, which: SelectedPane) -> Vec<PathBuf> {
        let pane = self
            .state
            .active_window()
            .dual_pane
            .active_tab()
            .pane(which);
        if pane.endpoint.is_remote() {
            return Vec::new();
        }
        pane.selected_paths
            .iter()
            .map(|p| PathBuf::from(p.as_str()))
            .collect()
    }

    fn format_open_selection_label(paths: &[PathBuf]) -> String {
        if paths.len() == 1 {
            paths[0]
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| paths[0].display().to_string())
        } else {
            format!("{} item(s)", paths.len())
        }
    }

    pub fn open_selected_local_items(
        &mut self,
        which: SelectedPane,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let paths = self.selected_local_paths(which);
        if paths.is_empty() {
            self.set_status("Select one or more local items to open", true);
            cx.notify();
            return;
        }
        let label = Self::format_open_selection_label(&paths);
        let bridge = self.engine.clone();
        self.spawn_engine(
            window,
            cx,
            async move { bridge.open_local_paths(&paths, None).await },
            move |this, res, _, _| match res {
                Ok(()) => this.set_status(format!("Opened {label}"), false),
                Err(e) => this.set_status(format!("Open failed: {e}"), true),
            },
        );
    }

    pub fn open_selected_local_items_with(
        &mut self,
        which: SelectedPane,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let paths = self.selected_local_paths(which);
        if paths.is_empty() {
            self.set_status("Select one or more local items to open", true);
            cx.notify();
            return;
        }
        let label = Self::format_open_selection_label(&paths);
        let bridge = self.engine.clone();
        let prompt_rx = cx.prompt_for_paths(gpui::PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Choose Application".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(selected_apps))) = prompt_rx.await else {
                return;
            };
            let Some(app_path) = selected_apps.into_iter().next() else {
                return;
            };
            let app_name = app_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| app_path.display().to_string());
            let app_for_task = app_path.clone();
            let handle = bridge.runtime_handle().clone();
            let result = handle
                .spawn(async move { bridge.open_local_paths(&paths, Some(&app_for_task)).await })
                .await;
            let _ = this.update(cx, |view, cx| {
                match result {
                    Ok(Ok(())) => view.set_status(format!("Opened {label} with {app_name}"), false),
                    Ok(Err(e)) => view.set_status(format!("Open With failed: {e}"), true),
                    Err(e) => view.set_status(format!("Open With failed: {e}"), true),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn handle_context_menu_action(
        &mut self,
        action_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        const MENU_ACTIONS: &[(&str, MenuCommand)] = &[
            ("transfer", MenuCommand::TransferSelected),
            ("transfer_no_rules", MenuCommand::TransferWithoutRules),
            ("get_info", MenuCommand::GetInfo),
            ("quick_look", MenuCommand::QuickLook),
            ("batch_rename", MenuCommand::BatchRename),
            ("duplicate", MenuCommand::Duplicate),
            ("move_files", MenuCommand::MoveFiles),
            ("new_folder", MenuCommand::NewFolder),
            ("new_file", MenuCommand::NewFile),
            ("new_symlink", MenuCommand::NewSymlink),
            ("copy_url", MenuCommand::CopyUrl),
            ("raw_command", MenuCommand::RawCommand),
            ("delete", MenuCommand::Delete),
        ];
        let target_pane = self
            .context_menu
            .as_ref()
            .map(|c| c.pane)
            .unwrap_or_else(|| {
                self.state
                    .active_window()
                    .dual_pane
                    .active_tab()
                    .active_pane
            });
        self.context_menu = None;
        match action_id {
            "open_local" => self.open_selected_local_items(target_pane, window, cx),
            "open_local_with" => self.open_selected_local_items_with(target_pane, window, cx),
            "edit_remote" => self.open_editor_for_selection(window, cx),
            other => {
                if let Some(&(_, cmd)) = MENU_ACTIONS.iter().find(|(id, _)| *id == other) {
                    self.execute_menu_command(cmd, window, cx);
                }
            }
        }
    }

    fn render_active_sheet_overlay(
        &mut self,
        palette: ThemePalette,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let sheet = self.state.active_window().active_sheet;
        match sheet {
            ActiveSheet::None => None,
            ActiveSheet::Connect => Some(connect_sheet::render_connect_sheet(
                self, palette, window, cx,
            )),
            ActiveSheet::Servers => Some(servers_view::render_servers_view_sheet(
                self, palette, window, cx,
            )),
            ActiveSheet::FavoritesEditor => Some(servers_view::render_favorites_editor_sheet(
                self, palette, window, cx,
            )),
            ActiveSheet::NewBucket => Some(connect_sheet::render_new_bucket_sheet(
                self, palette, window, cx,
            )),
            ActiveSheet::S3Regions => Some(connect_sheet::render_s3_regions_sheet(
                self, palette, window, cx,
            )),
            ActiveSheet::OAuth => Some(connect_sheet::render_oauth_status_sheet(
                self, palette, window, cx,
            )),
            ActiveSheet::PasswordPrompt => Some(connect_sheet::render_password_prompt_sheet(
                self, palette, window, cx,
            )),
            ActiveSheet::Certificate => Some(connect_sheet::render_certificate_trust_sheet(
                self, palette, window, cx,
            )),
            ActiveSheet::ActivityWindow => Some(activity_hud::render_activity_window_sheet(
                self, palette, window, cx,
            )),
            ActiveSheet::GroupError => Some(activity_hud::render_group_error_sheet(
                self, palette, window, cx,
            )),
            ActiveSheet::Conflict => Some(activity_hud::render_conflict_sheet(
                self, palette, window, cx,
            )),
            ActiveSheet::Sync => Some(sync_view::render_sync_sheet(self, palette, window, cx)),
            ActiveSheet::BatchRename => Some(batch_rename_sheet::render_batch_rename_sheet(
                self, palette, window, cx,
            )),
            ActiveSheet::GetInfo => Some(inspector_sheet::render_get_info_sheet(
                self, palette, window, cx,
            )),
            ActiveSheet::RawCommand => Some(tools_sheets::render_raw_command_sheet(
                self, palette, window, cx,
            )),
            ActiveSheet::GoToFolder => Some(tools_sheets::render_go_to_folder_sheet(
                self, palette, window, cx,
            )),
            ActiveSheet::MoveFiles => Some(tools_sheets::render_move_files_sheet(
                self, palette, window, cx,
            )),
            ActiveSheet::NewItem => Some(tools_sheets::render_new_item_sheet(
                self, palette, window, cx,
            )),
            ActiveSheet::RemoteEditor => Some(remote_editor_view::render_remote_editor_sheet(
                self, palette, window, cx,
            )),
            ActiveSheet::QuickLook => Some(remote_editor_view::render_quicklook_overlay(
                self, palette, window, cx,
            )),
            ActiveSheet::Preferences => Some(preferences_window::render_preferences_window(
                self, palette, window, cx,
            )),
            ActiveSheet::FirstLaunch => Some(preferences_window::render_welcome_sheet(
                self, palette, window, cx,
            )),
            ActiveSheet::About => Some(preferences_window::render_about_sheet(
                self, palette, window, cx,
            )),
            ActiveSheet::Acknowledgments => Some(preferences_window::render_acknowledgments_sheet(
                self, palette, window, cx,
            )),
            ActiveSheet::ViewOptions => None,
        }
    }
}

impl Render for RootWindowView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let palette = ThemePalette::for_mode(self.state.preferences.theme, Some(window));
        let show_activity_bar = self.state.active_window().show_activity_bar;
        let active_jobs = self.state.activity_hud.active_count();
        let failed_jobs = self.state.activity_hud.failed_count();

        // Sync palette into all TextInputs and CodeEditorInput
        self.inputs.sync_palette(palette, cx);

        let toolbar_el = render_toolbar(self, palette, window, cx);
        let places_el = render_places_bar(self, palette, window, cx);
        let panes_el = render_dual_pane_workspace(self, palette, window, cx);
        let inspector_el = inspector_sheet::render_inspector_drawer(self, palette, window, cx);
        let transcript_el = render_transcript_drawer(self, palette, window, cx);
        let sheet_overlay = self.render_active_sheet_overlay(palette, window, cx);
        let ctx_menu_state = self.context_menu.clone();

        macro_rules! bind_cmd {
            ($el:expr_2021, $act:ty, $cmd:expr_2021) => {
                $el.on_action(cx.listener(|v, _: &$act, window, cx| {
                    v.execute_menu_command($cmd, window, cx);
                }))
            };
        }

        let root = div()
            .id("rusmit-root-window")
            .track_focus(&self.focus_handle)
            .size_full()
            .flex()
            .flex_col()
            .bg(palette.window_bg)
            .text_color(palette.text_primary)
            .on_mouse_move(cx.listener(|v, ev: &gpui::MouseMoveEvent, _, cx| {
                if v.resizing_dual_pane {
                    if !ev.dragging() {
                        v.resizing_dual_pane = false;
                        cx.notify();
                        return;
                    }
                    if let Some(bounds) = v.dual_pane_bounds.get() {
                        let w = f32::from(bounds.size.width);
                        if w > 80.0 {
                            let rel_x = f32::from(ev.position.x - bounds.origin.x);
                            v.state
                                .active_window_mut()
                                .dual_pane
                                .active_tab_mut()
                                .set_split_ratio(rel_x / w);
                            cx.notify();
                        }
                    }
                }
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|v, _: &gpui::MouseUpEvent, _, cx| {
                    if v.resizing_dual_pane {
                        v.resizing_dual_pane = false;
                        cx.notify();
                    }
                }),
            )
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(|v, _: &gpui::MouseUpEvent, _, cx| {
                    if v.resizing_dual_pane {
                        v.resizing_dual_pane = false;
                        cx.notify();
                    }
                }),
            )
            .on_action(cx.listener(|v, _: &CmdEscapeModal, window, cx| {
                if v.state.confirm_quit_prompt_open {
                    v.state.cancel_quit();
                    cx.notify();
                } else if v.context_menu.is_some() {
                    v.context_menu = None;
                    cx.notify();
                } else if v.view_options_popover_open || v.activity_popover_open {
                    v.view_options_popover_open = false;
                    v.activity_popover_open = false;
                    cx.notify();
                } else if v.state.active_window().active_sheet == ActiveSheet::RemoteEditor {
                    v.try_close_remote_editor(window, cx);
                } else if v.state.active_window().active_sheet != ActiveSheet::None {
                    v.close_active_sheet(window, cx);
                }
            }));

        let root = bind_cmd!(root, CmdNewWindow, MenuCommand::NewWindow);
        let root = bind_cmd!(root, CmdNewTab, MenuCommand::NewTab);
        let root = bind_cmd!(root, CmdCloseTab, MenuCommand::CloseTab);
        let root = bind_cmd!(root, CmdCloseWindow, MenuCommand::CloseWindow);
        let root = bind_cmd!(root, CmdNewFolder, MenuCommand::NewFolder);
        let root = bind_cmd!(root, CmdNewFile, MenuCommand::NewFile);
        let root = bind_cmd!(root, CmdNewSymlink, MenuCommand::NewSymlink);
        let root = bind_cmd!(root, CmdQuickLook, MenuCommand::QuickLook);
        let root = bind_cmd!(root, CmdGetInfo, MenuCommand::GetInfo);
        let root = bind_cmd!(root, CmdToggleInspector, MenuCommand::ToggleInspector);
        let root = bind_cmd!(root, CmdDuplicate, MenuCommand::Duplicate);
        let root = bind_cmd!(root, CmdCopyUrl, MenuCommand::CopyUrl);
        let root = bind_cmd!(root, CmdDelete, MenuCommand::Delete);
        let root = bind_cmd!(root, CmdBatchRename, MenuCommand::BatchRename);
        let root = bind_cmd!(root, CmdSaveEditor, MenuCommand::SaveEditor);
        let root = bind_cmd!(root, CmdQuickFilter, MenuCommand::QuickFilter);
        let root = bind_cmd!(root, CmdViewModeIcon, MenuCommand::ViewModeIcon);
        let root = bind_cmd!(root, CmdViewModeOutline, MenuCommand::ViewModeOutline);
        let root = bind_cmd!(root, CmdViewModeColumn, MenuCommand::ViewModeColumn);
        let root = bind_cmd!(root, CmdViewModeGallery, MenuCommand::ViewModeGallery);
        let root = bind_cmd!(root, CmdFocusLeftPane, MenuCommand::FocusLeftPane);
        let root = bind_cmd!(root, CmdFocusRightPane, MenuCommand::FocusRightPane);
        let root = bind_cmd!(root, CmdRefresh, MenuCommand::Refresh);
        let root = bind_cmd!(root, CmdToggleHiddenFiles, MenuCommand::ToggleHiddenFiles);
        let root = bind_cmd!(root, CmdShowViewOptions, MenuCommand::ShowViewOptions);
        let root = bind_cmd!(root, CmdTogglePlacesBar, MenuCommand::TogglePlacesBar);
        let root = bind_cmd!(root, CmdToggleActivityBar, MenuCommand::ToggleActivityBar);
        let root = bind_cmd!(
            root,
            CmdToggleActivityPopover,
            MenuCommand::ToggleActivityPopover
        );
        let root = bind_cmd!(root, CmdOpenActivityWindow, MenuCommand::OpenActivityWindow);
        let root = bind_cmd!(root, CmdBack, MenuCommand::Back);
        let root = bind_cmd!(root, CmdForward, MenuCommand::Forward);
        let root = bind_cmd!(root, CmdEnclosingFolder, MenuCommand::EnclosingFolder);
        let root = bind_cmd!(root, CmdGoToFolder, MenuCommand::GoToFolder);
        let root = bind_cmd!(
            root,
            CmdToggleLinkNavigation,
            MenuCommand::ToggleLinkNavigation
        );
        let root = bind_cmd!(root, CmdConnect, MenuCommand::Connect);
        let root = bind_cmd!(root, CmdQuickConnect, MenuCommand::QuickConnect);
        let root = bind_cmd!(root, CmdTransferSelected, MenuCommand::TransferSelected);
        let root = bind_cmd!(
            root,
            CmdTransferWithoutRules,
            MenuCommand::TransferWithoutRules
        );
        let root = bind_cmd!(
            root,
            CmdCancelActiveTransfer,
            MenuCommand::CancelActiveTransfer
        );
        let root = bind_cmd!(root, CmdAddServer, MenuCommand::AddServer);
        let root = bind_cmd!(root, CmdEditServer, MenuCommand::EditServer);
        let root = bind_cmd!(root, CmdNextTab, MenuCommand::NextTab);
        let root = bind_cmd!(root, CmdPrevTab, MenuCommand::PrevTab);
        let root = bind_cmd!(
            root,
            CmdToggleTranscriptDrawer,
            MenuCommand::ToggleTranscriptDrawer
        );
        let root = bind_cmd!(root, CmdSynchronize, MenuCommand::Synchronize);
        let root = bind_cmd!(root, CmdRawCommand, MenuCommand::RawCommand);
        let root = bind_cmd!(root, CmdMoveFiles, MenuCommand::MoveFiles);
        let root = bind_cmd!(root, CmdOpenPreferences, MenuCommand::OpenPreferences);
        let root = bind_cmd!(root, CmdOpenAbout, MenuCommand::OpenAbout);
        let root = bind_cmd!(
            root,
            CmdOpenAcknowledgments,
            MenuCommand::OpenAcknowledgments
        );
        let root = bind_cmd!(root, CmdOpenWelcome, MenuCommand::OpenWelcome);
        let root = bind_cmd!(root, CmdQuit, MenuCommand::Quit);

        let confirm_quit_modal = if self.state.confirm_quit_prompt_open {
            let active_count = self.state.activity_hud.active_count();
            let view_ent_wait = cx.entity();
            let view_ent_quit = cx.entity();
            let view_ent_close = cx.entity();
            let body = div()
                .w_full()
                .flex()
                .items_center()
                .gap(px(10.))
                .child(render_icon(IconKind::Warning, 24.0, palette.warning))
                .child(
                    div()
                        .text_xs()
                        .text_color(palette.text_primary)
                        .child(format!(
                            "{active_count} transfer(s) are currently in progress. Quitting now will cancel active transfers."
                        )),
                );
            let footer = div()
                .flex()
                .gap(px(8.))
                .child(render_button(
                    "quit-wait-btn",
                    "Wait",
                    ButtonVariant::Secondary,
                    false,
                    palette,
                    move |_, cx| {
                        view_ent_wait.update(cx, |v, cx| {
                            v.state.cancel_quit();
                            cx.notify();
                        });
                    },
                ))
                .child(render_button(
                    "quit-cancel-transfers-btn",
                    "Cancel Transfers & Quit",
                    ButtonVariant::Danger,
                    false,
                    palette,
                    move |_, cx| {
                        view_ent_quit.update(cx, |v, cx| {
                            v.engine.queue_controller().cancel_all();
                            if v.state.confirm_quit() {
                                cx.quit();
                            }
                        });
                    },
                ));
            Some(widgets::render_modal_overlay(
                "confirm-quit-modal",
                "Transfers in Progress",
                450.0,
                260.0,
                palette,
                move |_, cx| {
                    view_ent_close.update(cx, |v, cx| {
                        v.state.cancel_quit();
                        cx.notify();
                    });
                },
                body,
                footer,
            ))
        } else {
            None
        };

        root.relative()
            .child(toolbar_el)
            .child(
                div()
                    .flex_1()
                    .w_full()
                    .overflow_hidden()
                    .flex()
                    .flex_row()
                    .child(places_el)
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .overflow_hidden()
                            .child(panes_el),
                    )
                    .child(inspector_el),
            )
            .child(transcript_el)
            // Prominent Live Transfer Progress Strip (auto-shown while transfers are active)
            .when(active_jobs > 0, |col| {
                let prog = self.state.activity_hud.progress.clone();
                let all_paused = self
                    .state
                    .activity_hud
                    .jobs
                    .iter()
                    .filter(|j| !j.state.is_terminal())
                    .all(|j| j.state == rusmit_queue::JobState::Paused);
                let any_running = self
                    .state
                    .activity_hud
                    .jobs
                    .iter()
                    .any(|j| j.state == rusmit_queue::JobState::Running);
                let current_name = prog
                    .current_item
                    .clone()
                    .unwrap_or_else(|| "item".to_string());
                let action_prefix = if all_paused {
                    "Paused"
                } else if any_running {
                    "Transferring"
                } else {
                    "Connecting"
                };
                let bar_fraction = prog.total_bytes.map(|tb| {
                    if tb == 0 {
                        1.0
                    } else {
                        (prog.bytes_transferred as f64 / tb as f64).clamp(0.0, 1.0) as f32
                    }
                });
                let metrics_summary = {
                    let mut parts = Vec::new();
                    let done_str = widgets::format_transfer_bytes(prog.bytes_transferred);
                    if let Some(tb) = prog.total_bytes {
                        let pct = if tb == 0 {
                            100
                        } else {
                            ((prog.bytes_transferred as f64 * 100.0 / tb as f64).clamp(0.0, 100.0))
                                as u8
                        };
                        parts.push(format!(
                            "{done_str} / {} ({pct}%)",
                            widgets::format_transfer_bytes(tb)
                        ));
                        if prog.bytes_per_second > 0 {
                            parts.push(format!(
                                "{}/s",
                                widgets::format_transfer_bytes(prog.bytes_per_second)
                            ));
                            let rem = tb.saturating_sub(prog.bytes_transferred);
                            if let Some(eta) =
                                widgets::format_eta_seconds(rem, prog.bytes_per_second)
                            {
                                parts.push(eta);
                            }
                        }
                    } else if any_running {
                        parts.push(done_str);
                        if prog.bytes_per_second > 0 {
                            parts.push(format!(
                                "{}/s",
                                widgets::format_transfer_bytes(prog.bytes_per_second)
                            ));
                        }
                    } else {
                        parts.push("Preparing transfer…".to_string());
                    }
                    parts.push(format!("{active_jobs} remaining"));
                    parts.join(" • ")
                };

                let view_ent_pop = cx.entity();
                let view_ent_cancel = cx.entity();
                let bar_color = if all_paused {
                    palette.warning
                } else {
                    palette.accent
                };

                col.child(
                    div()
                        .id("live-transfer-progress-strip")
                        .w_full()
                        .px(px(12.))
                        .py(px(7.))
                        .bg(palette.surface_alt_bg)
                        .border_t_1()
                        .border_color(palette.accent.opacity(0.45))
                        .flex()
                        .flex_col()
                        .gap(px(5.))
                        .child(
                            div()
                                .w_full()
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap(px(10.))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .items_center()
                                        .gap(px(8.))
                                        .child(render_icon(IconKind::Activity, 14.0, bar_color))
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .text_xs()
                                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                                .text_color(palette.text_primary)
                                                .truncate()
                                                .child(format!("{action_prefix}: {current_name}")),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex_none()
                                        .flex()
                                        .items_center()
                                        .gap(px(8.))
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(palette.text_secondary)
                                                .child(metrics_summary),
                                        )
                                        .child(render_button(
                                            "live-strip-details-btn",
                                            "Details",
                                            ButtonVariant::Secondary,
                                            false,
                                            palette,
                                            move |_, cx| {
                                                view_ent_pop.update(cx, |v, cx| {
                                                    v.activity_popover_open = true;
                                                    cx.notify();
                                                });
                                            },
                                        ))
                                        .child(render_button(
                                            "live-strip-cancel-btn",
                                            "Cancel",
                                            ButtonVariant::Danger,
                                            false,
                                            palette,
                                            move |_, cx| {
                                                view_ent_cancel.update(cx, |v, cx| {
                                                    v.engine.queue_controller().cancel_all();
                                                    v.state.activity_hud.apply_live_snapshot(
                                                        &v.engine.live_queue_snapshot(),
                                                    );
                                                    cx.notify();
                                                });
                                            },
                                        )),
                                ),
                        )
                        .child(widgets::render_progress_bar(
                            bar_fraction,
                            bar_color,
                            palette.badge_bg,
                            6.0,
                        )),
                )
            })
            // Bottom Activity & Status Bar
            .when(show_activity_bar, |col| {
                let view_ent_hud = cx.entity();
                col.child(
                    div()
                        .h(px(26.))
                        .px(px(10.))
                        .bg(palette.toolbar_bg)
                        .border_t_1()
                        .border_color(palette.border)
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .flex()
                                .items_center()
                                .gap(px(8.))
                                .child(render_icon(
                                    IconKind::Activity,
                                    13.0,
                                    if active_jobs > 0 {
                                        palette.accent
                                    } else {
                                        palette.text_muted
                                    },
                                ))
                                .child(
                                    div()
                                        .flex_none()
                                        .text_xs()
                                        .text_color(palette.text_secondary)
                                        .child(format!(
                                            "Transfers: {active_jobs} active, {failed_jobs} failed"
                                        )),
                                )
                                .when_some(self.status_banner.clone(), |d, (msg, is_err)| {
                                    d.child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .text_xs()
                                            .text_color(if is_err {
                                                palette.danger
                                            } else {
                                                palette.accent
                                            })
                                            .truncate()
                                            .child(format!("• {msg}")),
                                    )
                                }),
                        )
                        .child(render_button(
                            "bar-activity-btn",
                            "Activity Queue",
                            ButtonVariant::Ghost,
                            false,
                            palette,
                            move |window, cx| {
                                view_ent_hud.update(cx, |v, cx| {
                                    v.execute_menu_command(
                                        MenuCommand::OpenActivityWindow,
                                        window,
                                        cx,
                                    );
                                });
                            },
                        )),
                )
            })
            // Popovers (with click-outside dismiss backdrop)
            .when(
                self.view_options_popover_open || self.activity_popover_open,
                |wrap| {
                    wrap.child(
                        div()
                            .id("popover-dismiss-backdrop")
                            .absolute()
                            .inset_0()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|v, _, _, cx| {
                                    v.view_options_popover_open = false;
                                    v.activity_popover_open = false;
                                    cx.notify();
                                }),
                            ),
                    )
                },
            )
            .when(self.view_options_popover_open, |wrap| {
                wrap.child(tools_sheets::render_view_options_popover(
                    self, palette, window, cx,
                ))
            })
            .when(self.activity_popover_open, |wrap| {
                wrap.child(activity_hud::render_activity_popover(
                    self, palette, window, cx,
                ))
            })
            // Context Menu
            .when_some(ctx_menu_state, |wrap, cm| {
                let view_ent_dismiss = cx.entity();
                let view_ent_sel = cx.entity();
                let target_pane = self
                    .state
                    .active_window()
                    .dual_pane
                    .active_tab()
                    .pane(cm.pane);
                let items = build_pane_context_menu_items(
                    target_pane.endpoint.is_remote(),
                    !target_pane.selected_paths.is_empty(),
                );
                let viewport = window.viewport_size();
                wrap.child(render_context_menu_overlay(
                    cm.position,
                    viewport,
                    items,
                    palette,
                    move |_, cx| {
                        view_ent_dismiss.update(cx, |v, cx| {
                            v.context_menu = None;
                            cx.notify();
                        });
                    },
                    move |action_id, window, cx| {
                        view_ent_sel.update(cx, |v, cx| {
                            v.handle_context_menu_action(&action_id, window, cx);
                        });
                    },
                ))
            })
            // Active Modal Sheet
            .when_some(sheet_overlay, |wrap, modal| wrap.child(modal))
            // Quit Confirmation Modal
            .when_some(confirm_quit_modal, |wrap, modal| wrap.child(modal))
    }
}

fn node_path_clone(p: &VfsPath) -> VfsPath {
    p.clone()
}

pub fn open_rusmit_window(
    state: AppState,
    engine: Arc<AppEngineBridge>,
    initial_url: Option<String>,
    cx: &mut App,
) -> gpui::Task<Result<gpui::WindowHandle<RootWindowView>>> {
    open_rusmit_window_with_visibility(state, engine, initial_url, true, cx)
}

pub fn open_rusmit_window_with_visibility(
    state: AppState,
    engine: Arc<AppEngineBridge>,
    initial_url: Option<String>,
    visible: bool,
    cx: &mut App,
) -> gpui::Task<Result<gpui::WindowHandle<RootWindowView>>> {
    let bounds = Bounds::centered(None, size(px(1240.0), px(780.0)), cx);
    cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            focus: visible,
            show: visible,
            titlebar: Some(gpui::TitlebarOptions {
                title: Some("Rusmit".into()),
                appears_transparent: false,
                traffic_light_position: None,
            }),
            ..Default::default()
        },
        move |window, cx| cx.new(|cx| RootWindowView::new(state, engine, initial_url, window, cx)),
    )
}

/// Pure headless state-transition dispatcher for `MenuCommand` (also tested directly in unit tests
/// without requiring a live `gpui::Application` window loop). Returns `true` when `Quit` is requested.
pub fn dispatch_menu_command(state: &mut AppState, cmd: MenuCommand) -> bool {
    match cmd {
        MenuCommand::NewWindow => {
            state.add_window();
            false
        }
        MenuCommand::NewTab => {
            let count = state.active_window().dual_pane.tabs.len() + 1;
            state
                .active_window_mut()
                .dual_pane
                .add_tab(format!("Tab {count}"));
            false
        }
        MenuCommand::CloseTab => {
            let idx = state.active_window().dual_pane.active_tab_index;
            state.active_window_mut().dual_pane.close_tab(idx);
            false
        }
        MenuCommand::CloseWindow => {
            let idx = state.active_window_index;
            state.close_window(idx);
            false
        }
        MenuCommand::NewFolder => {
            state.new_item.kind = NewItemKind::Folder;
            state.active_window_mut().active_sheet = ActiveSheet::NewItem;
            false
        }
        MenuCommand::NewFile => {
            state.new_item.kind = NewItemKind::File;
            state.active_window_mut().active_sheet = ActiveSheet::NewItem;
            false
        }
        MenuCommand::NewSymlink => {
            state.new_item.kind = NewItemKind::Symlink;
            state.active_window_mut().active_sheet = ActiveSheet::NewItem;
            false
        }
        MenuCommand::QuickLook => {
            state.remote_editor.quicklook.active = true;
            state.active_window_mut().active_sheet = ActiveSheet::QuickLook;
            false
        }
        MenuCommand::GetInfo => {
            state.get_info.open = true;
            state.active_window_mut().active_sheet = ActiveSheet::GetInfo;
            false
        }
        MenuCommand::ToggleInspector => {
            let tab = state.active_window_mut().dual_pane.active_tab_mut();
            tab.inspector_open = !tab.inspector_open;
            false
        }
        MenuCommand::CopyUrl => {
            let tab = state.active_window().dual_pane.active_tab();
            let pane = tab.focused_pane();
            let urls: Vec<String> = pane
                .selected_paths
                .iter()
                .map(|p| match &pane.endpoint {
                    PaneEndpointKind::Local { .. } => format!("file://{}", p.as_str()),
                    PaneEndpointKind::Remote {
                        protocol,
                        host,
                        port,
                        ..
                    } => {
                        let scheme = match protocol {
                            ProtocolKind::Sftp => "sftp",
                            ProtocolKind::Ftp => "ftp",
                            ProtocolKind::FtpExplicitTls | ProtocolKind::FtpImplicitTls => "ftps",
                            ProtocolKind::WebDav => "http",
                            ProtocolKind::WebDavHttps => "https",
                            _ => "s3",
                        };
                        format!("{scheme}://{host}:{port}{}", p.as_str())
                    }
                })
                .collect();
            state.active_window_mut().clipboard_urls = urls;
            false
        }
        MenuCommand::BatchRename => {
            state.batch_rename.open = true;
            state.active_window_mut().active_sheet = ActiveSheet::BatchRename;
            false
        }
        MenuCommand::QuickFilter => {
            let pane = state
                .active_window_mut()
                .dual_pane
                .active_tab_mut()
                .focused_pane_mut();
            pane.quick_filter.active = true;
            false
        }
        MenuCommand::ViewModeIcon => {
            state
                .active_window_mut()
                .dual_pane
                .active_tab_mut()
                .focused_pane_mut()
                .view_mode = FileViewMode::Icon;
            false
        }
        MenuCommand::ViewModeOutline => {
            state
                .active_window_mut()
                .dual_pane
                .active_tab_mut()
                .focused_pane_mut()
                .view_mode = FileViewMode::Outline;
            false
        }
        MenuCommand::ViewModeColumn => {
            state
                .active_window_mut()
                .dual_pane
                .active_tab_mut()
                .focused_pane_mut()
                .view_mode = FileViewMode::Column;
            false
        }
        MenuCommand::ViewModeGallery => {
            state
                .active_window_mut()
                .dual_pane
                .active_tab_mut()
                .focused_pane_mut()
                .view_mode = FileViewMode::Gallery;
            false
        }
        MenuCommand::FocusLeftPane => {
            state
                .active_window_mut()
                .dual_pane
                .focus_pane(SelectedPane::Left);
            false
        }
        MenuCommand::FocusRightPane => {
            state
                .active_window_mut()
                .dual_pane
                .focus_pane(SelectedPane::Right);
            false
        }
        MenuCommand::ToggleHiddenFiles => {
            let pane = state
                .active_window_mut()
                .dual_pane
                .active_tab_mut()
                .focused_pane_mut();
            pane.show_hidden = !pane.show_hidden;
            false
        }
        MenuCommand::ShowViewOptions => {
            let pane = state
                .active_window_mut()
                .dual_pane
                .active_tab_mut()
                .focused_pane_mut();
            pane.view_options.open = !pane.view_options.open;
            false
        }
        MenuCommand::TogglePlacesBar => {
            let p = &mut state.active_window_mut().dual_pane.places;
            p.collapsed = !p.collapsed;
            false
        }
        MenuCommand::ToggleActivityBar => {
            let win = state.active_window_mut();
            win.show_activity_bar = !win.show_activity_bar;
            false
        }
        MenuCommand::ToggleActivityPopover => {
            state.activity_hud.visible = !state.activity_hud.visible;
            false
        }
        MenuCommand::OpenActivityWindow => {
            state.activity_window.open = true;
            state.active_window_mut().active_sheet = ActiveSheet::ActivityWindow;
            false
        }
        MenuCommand::GoToFolder => {
            state.go_to_folder.open = true;
            state.active_window_mut().active_sheet = ActiveSheet::GoToFolder;
            false
        }
        MenuCommand::ToggleLinkNavigation => {
            let tab = state.active_window_mut().dual_pane.active_tab_mut();
            tab.link_folder_navigation = !tab.link_folder_navigation;
            false
        }
        MenuCommand::Connect | MenuCommand::QuickConnect => {
            state.active_window_mut().active_sheet = ActiveSheet::Connect;
            false
        }
        MenuCommand::AddServer | MenuCommand::EditServer => {
            state.active_window_mut().active_sheet = ActiveSheet::FavoritesEditor;
            false
        }
        MenuCommand::NextTab => {
            state.active_window_mut().dual_pane.next_tab();
            false
        }
        MenuCommand::PrevTab => {
            state.active_window_mut().dual_pane.prev_tab();
            false
        }
        MenuCommand::ToggleTranscriptDrawer => {
            state.transcript_drawer.open = !state.transcript_drawer.open;
            false
        }
        MenuCommand::Synchronize => {
            state.sync_sheet.open = true;
            state.active_window_mut().active_sheet = ActiveSheet::Sync;
            false
        }
        MenuCommand::RawCommand => {
            state.raw_command.open = true;
            state.active_window_mut().active_sheet = ActiveSheet::RawCommand;
            false
        }
        MenuCommand::MoveFiles => {
            state.move_files.open = true;
            state.active_window_mut().active_sheet = ActiveSheet::MoveFiles;
            false
        }
        MenuCommand::OpenPreferences => {
            state.preferences.open = true;
            state.active_window_mut().active_sheet = ActiveSheet::Preferences;
            false
        }
        MenuCommand::OpenAbout => {
            state.about.about_open = true;
            state.active_window_mut().active_sheet = ActiveSheet::About;
            false
        }
        MenuCommand::OpenAcknowledgments => {
            state.about.acknowledgments_open = true;
            state.active_window_mut().active_sheet = ActiveSheet::Acknowledgments;
            false
        }
        MenuCommand::OpenWelcome => {
            state.first_launch.open = true;
            state.active_window_mut().active_sheet = ActiveSheet::FirstLaunch;
            false
        }
        MenuCommand::Quit => true,
        MenuCommand::Duplicate
        | MenuCommand::Delete
        | MenuCommand::SaveEditor
        | MenuCommand::Refresh
        | MenuCommand::Back
        | MenuCommand::Forward
        | MenuCommand::EnclosingFolder
        | MenuCommand::TransferSelected
        | MenuCommand::TransferWithoutRules
        | MenuCommand::CancelActiveTransfer => false,
    }
}

fn context_menu_item(
    label: &str,
    shortcut: Option<&str>,
    separator_before: bool,
    action_id: &str,
) -> ContextMenuItemSpec {
    ContextMenuItemSpec {
        label: label.to_string(),
        shortcut: shortcut.map(str::to_string),
        destructive: false,
        separator_before,
        action_id: action_id.to_string(),
    }
}

fn build_pane_context_menu_items(is_remote: bool, has_selection: bool) -> Vec<ContextMenuItemSpec> {
    let mut items = Vec::with_capacity(16);
    let show_local_open = !is_remote && has_selection;
    if show_local_open {
        items.push(context_menu_item("Open", None, false, "open_local"));
        items.push(context_menu_item(
            "Open With…",
            None,
            false,
            "open_local_with",
        ));
    }
    items.extend([
        context_menu_item(
            "Transfer Selected",
            Some("⇧⌘R"),
            show_local_open,
            "transfer",
        ),
        context_menu_item(
            "Transfer Without Rules",
            Some("⌥⇧⌘R"),
            false,
            "transfer_no_rules",
        ),
        context_menu_item("Quick Look", Some("⌘Y"), true, "quick_look"),
        context_menu_item("Get Info", Some("⌘I"), false, "get_info"),
        context_menu_item("Edit in Remote Editor", None, false, "edit_remote"),
        context_menu_item("Batch Rename…", None, true, "batch_rename"),
        context_menu_item("Duplicate", Some("⌘D"), false, "duplicate"),
        context_menu_item("Move…", None, false, "move_files"),
        context_menu_item("New Folder…", Some("⇧⌘N"), true, "new_folder"),
        context_menu_item("New File…", Some("⌥⌘N"), false, "new_file"),
        context_menu_item("New Symbolic Link…", None, false, "new_symlink"),
        context_menu_item("Copy URL", Some("⇧⌘C"), true, "copy_url"),
    ]);
    if is_remote {
        items.push(context_menu_item(
            "Send Raw Command…",
            None,
            false,
            "raw_command",
        ));
    }
    let mut delete_item = context_menu_item("Delete", Some("⌘⌫"), true, "delete");
    delete_item.destructive = true;
    items.push(delete_item);
    items
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::CloseEditorGuard;
    use rusmit_vfs::VfsPath;
    use uuid::Uuid;

    #[test]
    fn clean_room_menus_and_all_shortcuts_bind_valid_keystrokes() {
        let menus = build_app_menus();
        assert_eq!(menus.len(), 10);
        assert_eq!(menus[0].name.as_ref(), "Rusmit");
        let all_labels: Vec<String> = menus
            .iter()
            .flat_map(|m| m.items.iter())
            .filter_map(|item| match item {
                MenuItem::Action { name, .. } => Some(name.to_string()),
                _ => None,
            })
            .collect();
        for forbidden in ["Purchase", "Register", "License", "Update", "Newsletter"] {
            assert!(
                !all_labels.iter().any(|l| l.contains(forbidden)),
                "Clean-Room menu must not include '{forbidden}'"
            );
        }
        assert!(all_labels.iter().any(|l| l == "About Rusmit"));
        assert!(all_labels.iter().any(|l| l == "Quit Rusmit"));
        assert!(all_labels.iter().any(|l| l == "Close Tab"));
        assert!(all_labels.iter().any(|l| l == "Close Window"));
        assert_eq!(crate::state::AboutModel::default().app_name, "Rusmit");

        let registry = ShortcutRegistry::default_clean_room();
        for entry in &registry.entries {
            if entry.gpui_keystroke.is_empty() {
                continue;
            }
            assert!(
                gpui::Keystroke::parse(entry.gpui_keystroke).is_ok(),
                "GPUI Keystroke::parse failed for {:?} ({})",
                entry.command,
                entry.gpui_keystroke
            );
            assert!(
                keybinding_for_command(entry.gpui_keystroke, entry.command).is_some(),
                "Missing KeyBinding for {:?}",
                entry.command
            );
        }
    }

    #[test]
    fn headless_menu_command_dispatch_covers_views_and_sheets() {
        let temp = std::env::temp_dir().join(format!("rusmit_ui_m2_{}", Uuid::new_v4()));
        let _ = std::fs::create_dir_all(&temp);
        let mut state = AppState::isolated(&temp);

        assert!(!dispatch_menu_command(&mut state, MenuCommand::NewTab));
        assert_eq!(state.active_window().dual_pane.tabs.len(), 2);

        dispatch_menu_command(&mut state, MenuCommand::PrevTab);
        assert_eq!(state.active_window().dual_pane.active_tab_index, 0);
        dispatch_menu_command(&mut state, MenuCommand::NextTab);
        assert_eq!(state.active_window().dual_pane.active_tab_index, 1);

        dispatch_menu_command(&mut state, MenuCommand::ViewModeGallery);
        assert_eq!(
            state
                .active_window()
                .dual_pane
                .active_tab()
                .focused_pane()
                .view_mode,
            FileViewMode::Gallery
        );
        dispatch_menu_command(&mut state, MenuCommand::ViewModeColumn);
        assert_eq!(
            state
                .active_window()
                .dual_pane
                .active_tab()
                .focused_pane()
                .view_mode,
            FileViewMode::Column
        );
        dispatch_menu_command(&mut state, MenuCommand::ViewModeIcon);
        assert_eq!(
            state
                .active_window()
                .dual_pane
                .active_tab()
                .focused_pane()
                .view_mode,
            FileViewMode::Icon
        );
        dispatch_menu_command(&mut state, MenuCommand::ViewModeOutline);
        assert_eq!(
            state
                .active_window()
                .dual_pane
                .active_tab()
                .focused_pane()
                .view_mode,
            FileViewMode::Outline
        );

        dispatch_menu_command(&mut state, MenuCommand::FocusRightPane);
        assert_eq!(
            state.active_window().dual_pane.active_tab().active_pane,
            SelectedPane::Right
        );
        dispatch_menu_command(&mut state, MenuCommand::FocusLeftPane);
        assert_eq!(
            state.active_window().dual_pane.active_tab().active_pane,
            SelectedPane::Left
        );

        dispatch_menu_command(&mut state, MenuCommand::TogglePlacesBar);
        assert!(state.active_window().dual_pane.places.collapsed);
        dispatch_menu_command(&mut state, MenuCommand::ToggleTranscriptDrawer);
        assert!(state.transcript_drawer.open);
        dispatch_menu_command(&mut state, MenuCommand::ToggleInspector);
        assert!(state.active_window().dual_pane.active_tab().inspector_open);

        // Sheet transitions
        for (cmd, expected) in [
            (MenuCommand::Connect, ActiveSheet::Connect),
            (MenuCommand::AddServer, ActiveSheet::FavoritesEditor),
            (MenuCommand::Synchronize, ActiveSheet::Sync),
            (MenuCommand::BatchRename, ActiveSheet::BatchRename),
            (MenuCommand::GetInfo, ActiveSheet::GetInfo),
            (MenuCommand::RawCommand, ActiveSheet::RawCommand),
            (MenuCommand::GoToFolder, ActiveSheet::GoToFolder),
            (MenuCommand::MoveFiles, ActiveSheet::MoveFiles),
            (MenuCommand::NewFolder, ActiveSheet::NewItem),
            (MenuCommand::QuickLook, ActiveSheet::QuickLook),
            (MenuCommand::OpenPreferences, ActiveSheet::Preferences),
            (MenuCommand::OpenAbout, ActiveSheet::About),
            (
                MenuCommand::OpenAcknowledgments,
                ActiveSheet::Acknowledgments,
            ),
            (MenuCommand::OpenWelcome, ActiveSheet::FirstLaunch),
            (MenuCommand::OpenActivityWindow, ActiveSheet::ActivityWindow),
        ] {
            assert!(!dispatch_menu_command(&mut state, cmd));
            assert_eq!(state.active_window().active_sheet, expected);
        }

        // CopyUrl populates clipboard_urls for selected path
        let sel = VfsPath::parse("/tmp/sample.txt").expect("path");
        state
            .active_window_mut()
            .dual_pane
            .active_tab_mut()
            .focused_pane_mut()
            .select_single(sel);
        dispatch_menu_command(&mut state, MenuCommand::CopyUrl);
        assert_eq!(
            state.active_window().clipboard_urls,
            vec!["file:///tmp/sample.txt".to_string()]
        );

        assert!(dispatch_menu_command(&mut state, MenuCommand::Quit));
        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn dirty_editor_guard_and_theme_palette_resolution() {
        let temp = std::env::temp_dir().join(format!("rusmit_ed_guard_{}", Uuid::new_v4()));
        let _ = std::fs::create_dir_all(&temp);
        let bridge = AppEngineBridge::isolated(&temp).expect("bridge");

        let mut editor = crate::state::RemoteEditorModel {
            open: true,
            ..Default::default()
        };
        editor.edit_content("unsaved change");
        assert_eq!(
            editor.request_close(),
            CloseEditorGuard::ConfirmSaveDiscardCancel
        );
        // Without force_discard, close_remote_editor refuses to clear dirty/open
        assert_eq!(
            bridge.close_remote_editor(&mut editor, false),
            CloseEditorGuard::ConfirmSaveDiscardCancel
        );
        assert!(editor.open);
        assert!(editor.dirty);

        // With force_discard, closes cleanly
        assert_eq!(
            bridge.close_remote_editor(&mut editor, true),
            CloseEditorGuard::AllowImmediate
        );
        assert!(!editor.open);
        assert!(!editor.dirty);

        let light = ThemePalette::for_mode(crate::state::ThemeMode::Light, None);
        let dark = ThemePalette::for_mode(crate::state::ThemeMode::Dark, None);
        assert!(!light.is_dark);
        assert!(dark.is_dark);
        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn local_pane_context_menu_includes_open_and_open_with() {
        let local_sel = build_pane_context_menu_items(false, true);
        let local_ids: Vec<&str> = local_sel.iter().map(|i| i.action_id.as_ref()).collect();
        assert_eq!(&local_ids[..2], &["open_local", "open_local_with"]);
        assert!(!local_ids.contains(&"raw_command"));
        assert!(
            local_sel
                .iter()
                .find(|i| i.action_id == "transfer")
                .expect("transfer")
                .separator_before
        );

        let local_empty = build_pane_context_menu_items(false, false);
        let empty_ids: Vec<&str> = local_empty.iter().map(|i| i.action_id.as_ref()).collect();
        assert!(!empty_ids.contains(&"open_local"));
        assert!(!empty_ids.contains(&"open_local_with"));

        let remote_sel = build_pane_context_menu_items(true, true);
        let remote_ids: Vec<&str> = remote_sel.iter().map(|i| i.action_id.as_ref()).collect();
        assert!(!remote_ids.contains(&"open_local"));
        assert!(!remote_ids.contains(&"open_local_with"));
        assert!(remote_ids.contains(&"raw_command"));
    }
}
