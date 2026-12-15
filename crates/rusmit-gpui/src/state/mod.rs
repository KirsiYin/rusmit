pub mod browser;
pub mod connections;
pub mod editor;
pub mod preferences;
pub mod tools;
pub mod transfers;

pub use browser::*;
pub use connections::*;
pub use editor::*;
pub use preferences::*;
pub use tools::*;
pub use transfers::*;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MenuCommand {
    NewWindow,
    NewTab,
    CloseTab,
    CloseWindow,
    NewFolder,
    NewFile,
    NewSymlink,
    QuickLook,
    GetInfo,
    ToggleInspector,
    Duplicate,
    CopyUrl,
    Delete,
    BatchRename,
    SaveEditor,
    QuickFilter,
    ViewModeIcon,
    ViewModeOutline,
    ViewModeColumn,
    ViewModeGallery,
    FocusLeftPane,
    FocusRightPane,
    Refresh,
    ToggleHiddenFiles,
    ShowViewOptions,
    TogglePlacesBar,
    ToggleActivityBar,
    ToggleActivityPopover,
    OpenActivityWindow,
    Back,
    Forward,
    EnclosingFolder,
    GoToFolder,
    ToggleLinkNavigation,
    Connect,
    QuickConnect,
    TransferSelected,
    TransferWithoutRules,
    CancelActiveTransfer,
    AddServer,
    EditServer,
    NextTab,
    PrevTab,
    ToggleTranscriptDrawer,
    Synchronize,
    RawCommand,
    MoveFiles,
    OpenPreferences,
    OpenAbout,
    OpenAcknowledgments,
    OpenWelcome,
    Quit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortcutEntry {
    pub command: MenuCommand,
    pub gpui_keystroke: &'static str,
    pub display_shortcut: &'static str,
    pub menu_group: &'static str,
    pub label: &'static str,
}

#[derive(Debug, Clone)]
pub struct ShortcutRegistry {
    pub entries: Vec<ShortcutEntry>,
}

impl Default for ShortcutRegistry {
    fn default() -> Self {
        Self::default_clean_room()
    }
}

impl ShortcutRegistry {
    pub fn default_clean_room() -> Self {
        Self {
            entries: vec![
                ShortcutEntry {
                    command: MenuCommand::OpenAbout,
                    gpui_keystroke: "",
                    display_shortcut: "",
                    menu_group: "Rusmit",
                    label: "About Rusmit",
                },
                ShortcutEntry {
                    command: MenuCommand::OpenPreferences,
                    gpui_keystroke: "cmd-,",
                    display_shortcut: "⌘,",
                    menu_group: "Rusmit",
                    label: "Settings…",
                },
                ShortcutEntry {
                    command: MenuCommand::Quit,
                    gpui_keystroke: "cmd-q",
                    display_shortcut: "⌘Q",
                    menu_group: "Rusmit",
                    label: "Quit Rusmit",
                },
                ShortcutEntry {
                    command: MenuCommand::NewWindow,
                    gpui_keystroke: "cmd-n",
                    display_shortcut: "⌘N",
                    menu_group: "File",
                    label: "New Window",
                },
                ShortcutEntry {
                    command: MenuCommand::NewTab,
                    gpui_keystroke: "cmd-t",
                    display_shortcut: "⌘T",
                    menu_group: "File",
                    label: "New Tab",
                },
                ShortcutEntry {
                    command: MenuCommand::CloseTab,
                    gpui_keystroke: "cmd-w",
                    display_shortcut: "⌘W",
                    menu_group: "File",
                    label: "Close Tab",
                },
                ShortcutEntry {
                    command: MenuCommand::CloseWindow,
                    gpui_keystroke: "shift-cmd-w",
                    display_shortcut: "⇧⌘W",
                    menu_group: "File",
                    label: "Close Window",
                },
                ShortcutEntry {
                    command: MenuCommand::NewFolder,
                    gpui_keystroke: "cmd-shift-n",
                    display_shortcut: "⇧⌘N",
                    menu_group: "File",
                    label: "New Folder",
                },
                ShortcutEntry {
                    command: MenuCommand::NewFile,
                    gpui_keystroke: "cmd-alt-n",
                    display_shortcut: "⌥⌘N",
                    menu_group: "File",
                    label: "New File",
                },
                ShortcutEntry {
                    command: MenuCommand::QuickLook,
                    gpui_keystroke: "cmd-y",
                    display_shortcut: "⌘Y",
                    menu_group: "File",
                    label: "Quick Look",
                },
                ShortcutEntry {
                    command: MenuCommand::GetInfo,
                    gpui_keystroke: "cmd-i",
                    display_shortcut: "⌘I",
                    menu_group: "File",
                    label: "Get Info",
                },
                ShortcutEntry {
                    command: MenuCommand::ToggleInspector,
                    gpui_keystroke: "cmd-alt-i",
                    display_shortcut: "⌥⌘I",
                    menu_group: "File",
                    label: "Show Inspector",
                },
                ShortcutEntry {
                    command: MenuCommand::Duplicate,
                    gpui_keystroke: "cmd-d",
                    display_shortcut: "⌘D",
                    menu_group: "File",
                    label: "Duplicate",
                },
                ShortcutEntry {
                    command: MenuCommand::CopyUrl,
                    gpui_keystroke: "cmd-shift-c",
                    display_shortcut: "⇧⌘C",
                    menu_group: "File",
                    label: "Copy URL",
                },
                ShortcutEntry {
                    command: MenuCommand::Delete,
                    gpui_keystroke: "cmd-backspace",
                    display_shortcut: "⌘⌫",
                    menu_group: "File",
                    label: "Delete",
                },
                ShortcutEntry {
                    command: MenuCommand::SaveEditor,
                    gpui_keystroke: "cmd-s",
                    display_shortcut: "⌘S",
                    menu_group: "File",
                    label: "Save",
                },
                ShortcutEntry {
                    command: MenuCommand::QuickFilter,
                    gpui_keystroke: "cmd-f",
                    display_shortcut: "⌘F",
                    menu_group: "Edit",
                    label: "Find / Quick Filter",
                },
                ShortcutEntry {
                    command: MenuCommand::ViewModeIcon,
                    gpui_keystroke: "cmd-1",
                    display_shortcut: "⌘1",
                    menu_group: "View",
                    label: "as Icons",
                },
                ShortcutEntry {
                    command: MenuCommand::ViewModeOutline,
                    gpui_keystroke: "cmd-2",
                    display_shortcut: "⌘2",
                    menu_group: "View",
                    label: "as List",
                },
                ShortcutEntry {
                    command: MenuCommand::ViewModeColumn,
                    gpui_keystroke: "cmd-3",
                    display_shortcut: "⌘3",
                    menu_group: "View",
                    label: "as Columns",
                },
                ShortcutEntry {
                    command: MenuCommand::ViewModeGallery,
                    gpui_keystroke: "cmd-4",
                    display_shortcut: "⌘4",
                    menu_group: "View",
                    label: "as Gallery",
                },
                ShortcutEntry {
                    command: MenuCommand::FocusLeftPane,
                    gpui_keystroke: "cmd-alt-left",
                    display_shortcut: "⌥⌘←",
                    menu_group: "View",
                    label: "Focus Local Browser",
                },
                ShortcutEntry {
                    command: MenuCommand::FocusRightPane,
                    gpui_keystroke: "cmd-alt-right",
                    display_shortcut: "⌥⌘→",
                    menu_group: "View",
                    label: "Focus Remote Browser",
                },
                ShortcutEntry {
                    command: MenuCommand::Refresh,
                    gpui_keystroke: "cmd-r",
                    display_shortcut: "⌘R",
                    menu_group: "View",
                    label: "Refresh",
                },
                ShortcutEntry {
                    command: MenuCommand::ToggleHiddenFiles,
                    gpui_keystroke: "cmd-shift-b",
                    display_shortcut: "⇧⌘B",
                    menu_group: "View",
                    label: "Show Invisible Files",
                },
                ShortcutEntry {
                    command: MenuCommand::ShowViewOptions,
                    gpui_keystroke: "cmd-j",
                    display_shortcut: "⌘J",
                    menu_group: "View",
                    label: "Show View Options",
                },
                ShortcutEntry {
                    command: MenuCommand::TogglePlacesBar,
                    gpui_keystroke: "cmd-shift-s",
                    display_shortcut: "⇧⌘S",
                    menu_group: "View",
                    label: "Show/Hide Places Bar",
                },
                ShortcutEntry {
                    command: MenuCommand::ToggleActivityBar,
                    gpui_keystroke: "cmd-/",
                    display_shortcut: "⌘/",
                    menu_group: "View",
                    label: "Show/Hide Activity Bar",
                },
                ShortcutEntry {
                    command: MenuCommand::ToggleActivityPopover,
                    gpui_keystroke: "cmd-l",
                    display_shortcut: "⌘L",
                    menu_group: "View",
                    label: "Show Activity Popover",
                },
                ShortcutEntry {
                    command: MenuCommand::OpenActivityWindow,
                    gpui_keystroke: "cmd-alt-l",
                    display_shortcut: "⌥⌘L",
                    menu_group: "Window",
                    label: "Activity Window",
                },
                ShortcutEntry {
                    command: MenuCommand::Back,
                    gpui_keystroke: "cmd-[",
                    display_shortcut: "⌘[",
                    menu_group: "Go",
                    label: "Back",
                },
                ShortcutEntry {
                    command: MenuCommand::Forward,
                    gpui_keystroke: "cmd-]",
                    display_shortcut: "⌘]",
                    menu_group: "Go",
                    label: "Forward",
                },
                ShortcutEntry {
                    command: MenuCommand::EnclosingFolder,
                    gpui_keystroke: "cmd-up",
                    display_shortcut: "⌘↑",
                    menu_group: "Go",
                    label: "Enclosing Folder",
                },
                ShortcutEntry {
                    command: MenuCommand::GoToFolder,
                    gpui_keystroke: "cmd-alt-g",
                    display_shortcut: "⌥⌘G",
                    menu_group: "Go",
                    label: "Go to Folder…",
                },
                ShortcutEntry {
                    command: MenuCommand::ToggleLinkNavigation,
                    gpui_keystroke: "cmd-shift-l",
                    display_shortcut: "⇧⌘L",
                    menu_group: "Go",
                    label: "Link Folder Navigation",
                },
                ShortcutEntry {
                    command: MenuCommand::Connect,
                    gpui_keystroke: "cmd-k",
                    display_shortcut: "⌘K",
                    menu_group: "Go",
                    label: "Connect to Server…",
                },
                ShortcutEntry {
                    command: MenuCommand::TransferSelected,
                    gpui_keystroke: "cmd-shift-r",
                    display_shortcut: "⇧⌘R",
                    menu_group: "Transfer",
                    label: "Transfer Selected",
                },
                ShortcutEntry {
                    command: MenuCommand::TransferWithoutRules,
                    gpui_keystroke: "cmd-alt-shift-r",
                    display_shortcut: "⌥⇧⌘R",
                    menu_group: "Transfer",
                    label: "Transfer Without Rules",
                },
                ShortcutEntry {
                    command: MenuCommand::CancelActiveTransfer,
                    gpui_keystroke: "cmd-.",
                    display_shortcut: "⌘.",
                    menu_group: "Transfer",
                    label: "Cancel Transfer",
                },
                ShortcutEntry {
                    command: MenuCommand::Synchronize,
                    gpui_keystroke: "",
                    display_shortcut: "",
                    menu_group: "Transfer",
                    label: "Synchronize…",
                },
                ShortcutEntry {
                    command: MenuCommand::AddServer,
                    gpui_keystroke: "cmd-shift-a",
                    display_shortcut: "⇧⌘A",
                    menu_group: "Servers",
                    label: "New Favorite…",
                },
                ShortcutEntry {
                    command: MenuCommand::QuickConnect,
                    gpui_keystroke: "cmd-shift-f",
                    display_shortcut: "⇧⌘F",
                    menu_group: "Servers",
                    label: "Quick Connect",
                },
                ShortcutEntry {
                    command: MenuCommand::EditServer,
                    gpui_keystroke: "cmd-shift-i",
                    display_shortcut: "⇧⌘I",
                    menu_group: "Servers",
                    label: "Edit Favorite…",
                },
                ShortcutEntry {
                    command: MenuCommand::NextTab,
                    gpui_keystroke: "cmd-}",
                    display_shortcut: "⌘}",
                    menu_group: "Window",
                    label: "Select Next Tab",
                },
                ShortcutEntry {
                    command: MenuCommand::PrevTab,
                    gpui_keystroke: "cmd-{",
                    display_shortcut: "⌘{",
                    menu_group: "Window",
                    label: "Select Previous Tab",
                },
                ShortcutEntry {
                    command: MenuCommand::ToggleTranscriptDrawer,
                    gpui_keystroke: "ctrl-cmd-t",
                    display_shortcut: "⌃⌘T",
                    menu_group: "Window",
                    label: "Transcript",
                },
                ShortcutEntry {
                    command: MenuCommand::BatchRename,
                    gpui_keystroke: "",
                    display_shortcut: "",
                    menu_group: "Action",
                    label: "Batch Rename…",
                },
                ShortcutEntry {
                    command: MenuCommand::RawCommand,
                    gpui_keystroke: "",
                    display_shortcut: "",
                    menu_group: "Action",
                    label: "Send Raw Command…",
                },
                ShortcutEntry {
                    command: MenuCommand::MoveFiles,
                    gpui_keystroke: "",
                    display_shortcut: "",
                    menu_group: "Action",
                    label: "Move…",
                },
                ShortcutEntry {
                    command: MenuCommand::OpenAcknowledgments,
                    gpui_keystroke: "",
                    display_shortcut: "",
                    menu_group: "Help",
                    label: "Acknowledgments",
                },
                ShortcutEntry {
                    command: MenuCommand::OpenWelcome,
                    gpui_keystroke: "",
                    display_shortcut: "",
                    menu_group: "Help",
                    label: "Welcome Tour",
                },
            ],
        }
    }

    pub fn by_command(&self, cmd: MenuCommand) -> Option<&ShortcutEntry> {
        self.entries.iter().find(|e| e.command == cmd)
    }

    pub fn by_keystroke(&self, gpui_keystroke: &str) -> Option<&ShortcutEntry> {
        if gpui_keystroke.is_empty() {
            return None;
        }
        self.entries
            .iter()
            .find(|e| e.gpui_keystroke.eq_ignore_ascii_case(gpui_keystroke))
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActiveSheet {
    #[default]
    None,
    Connect,
    Servers,
    FavoritesEditor,
    NewBucket,
    S3Regions,
    OAuth,
    Sync,
    BatchRename,
    GetInfo,
    RawCommand,
    GoToFolder,
    MoveFiles,
    NewItem,
    Conflict,
    GroupError,
    PasswordPrompt,
    Certificate,
    ViewOptions,
    RemoteEditor,
    QuickLook,
    Preferences,
    FirstLaunch,
    About,
    Acknowledgments,
    ActivityWindow,
}

#[derive(Debug, Clone)]
pub struct WindowState {
    pub id: Uuid,
    pub dual_pane: DualPaneState,
    pub active_sheet: ActiveSheet,
    pub show_activity_bar: bool,
    pub clipboard_urls: Vec<String>,
}

impl Default for WindowState {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4(),
            dual_pane: DualPaneState::default(),
            active_sheet: ActiveSheet::None,
            show_activity_bar: true,
            clipboard_urls: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AppState {
    pub windows: Vec<WindowState>,
    pub active_window_index: usize,
    pub connect_sheet: ConnectSheetModel,
    pub favorites_editor: FavoritesEditorModel,
    pub servers_view: ServersViewModel,
    pub new_bucket: NewBucketModel,
    pub s3_regions: S3RegionsModel,
    pub oauth_sheet: OAuthSheetModel,
    pub activity_hud: ActivityQueueHudModel,
    pub activity_window: ActivityWindowModel,
    pub transcript_drawer: TranscriptDrawerModel,
    pub conflict_prompt: ConflictPromptModel,
    pub group_error: GroupErrorModel,
    pub sync_sheet: SyncSheetModel,
    pub batch_rename: BatchRenameModel,
    pub get_info: GetInfoModel,
    pub raw_command: RawCommandModel,
    pub go_to_folder: GoToFolderModel,
    pub move_files: MoveFilesModel,
    pub new_item: NewItemModel,
    pub password_prompt: PasswordPromptModel,
    pub certificate_sheet: CertificateSheetModel,
    pub remote_editor: RemoteEditorModel,
    pub preferences: PreferencesModel,
    pub first_launch: FirstLaunchModel,
    pub about: AboutModel,
    pub shortcuts: ShortcutRegistry,
    pub isolated_mode: bool,
    pub confirm_quit_prompt_open: bool,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            windows: vec![WindowState::default()],
            active_window_index: 0,
            connect_sheet: ConnectSheetModel::default(),
            favorites_editor: FavoritesEditorModel::default(),
            servers_view: ServersViewModel::default(),
            new_bucket: NewBucketModel::default(),
            s3_regions: S3RegionsModel::default(),
            oauth_sheet: OAuthSheetModel::default(),
            activity_hud: ActivityQueueHudModel::default(),
            activity_window: ActivityWindowModel::default(),
            transcript_drawer: TranscriptDrawerModel::default(),
            conflict_prompt: ConflictPromptModel::default(),
            group_error: GroupErrorModel::default(),
            sync_sheet: SyncSheetModel::default(),
            batch_rename: BatchRenameModel::default(),
            get_info: GetInfoModel::default(),
            raw_command: RawCommandModel::default(),
            go_to_folder: GoToFolderModel::default(),
            move_files: MoveFilesModel::default(),
            new_item: NewItemModel::default(),
            password_prompt: PasswordPromptModel::default(),
            certificate_sheet: CertificateSheetModel::default(),
            remote_editor: RemoteEditorModel::default(),
            preferences: PreferencesModel::default(),
            first_launch: FirstLaunchModel::default(),
            about: AboutModel::default(),
            shortcuts: ShortcutRegistry::default_clean_room(),
            isolated_mode: false,
            confirm_quit_prompt_open: false,
        }
    }
}

impl AppState {
    pub fn isolated(temp_root: &std::path::Path) -> Self {
        let mut state = Self {
            isolated_mode: true,
            ..Self::default()
        };
        let vfs_root = rusmit_vfs::VfsPath::parse(&temp_root.to_string_lossy())
            .unwrap_or_else(|_| rusmit_vfs::VfsPath::root());
        let win = state.active_window_mut();
        let tab = win.dual_pane.active_tab_mut();
        tab.left_pane.endpoint = PaneEndpointKind::Local {
            root_path: temp_root.to_path_buf(),
        };
        tab.left_pane.current_path = vfs_root;
        state.preferences.default_local_path = temp_root.to_string_lossy().into_owned();
        state.preferences.vault_backend = rusmit_sync::SyncVaultBackend::LocalVault {
            path: temp_root.join("vault").to_string_lossy().into_owned(),
        };
        state
    }

    pub fn active_window(&self) -> &WindowState {
        &self.windows[self.active_window_index]
    }

    pub fn active_window_mut(&mut self) -> &mut WindowState {
        &mut self.windows[self.active_window_index]
    }

    pub fn add_window(&mut self) -> usize {
        self.windows.push(WindowState::default());
        self.active_window_index = self.windows.len() - 1;
        self.active_window_index
    }

    pub fn close_window(&mut self, index: usize) -> bool {
        if index >= self.windows.len() {
            return false;
        }
        let mut win = self.windows.remove(index);
        for tab in win.dual_pane.tabs.drain(..) {
            tab.cancel_token.cancel();
        }
        if self.windows.is_empty() {
            self.windows.push(WindowState::default());
            self.active_window_index = 0;
        } else if self.active_window_index >= self.windows.len() {
            self.active_window_index = self.windows.len() - 1;
        }
        true
    }

    pub fn has_active_transfers(&self) -> bool {
        self.activity_hud.active_count() > 0
    }

    pub fn should_confirm_quit(&self) -> bool {
        self.preferences.confirm_quit_with_active_transfers && self.has_active_transfers()
    }

    /// Returns `true` when quitting can proceed immediately, or `false` after opening
    /// `confirm_quit_prompt_open` if active transfers require user confirmation.
    pub fn request_quit(&mut self) -> bool {
        if self.should_confirm_quit() {
            self.confirm_quit_prompt_open = true;
            false
        } else {
            self.confirm_quit_prompt_open = false;
            true
        }
    }

    pub fn confirm_quit(&mut self) -> bool {
        self.confirm_quit_prompt_open = false;
        true
    }

    pub fn cancel_quit(&mut self) {
        self.confirm_quit_prompt_open = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusmit_queue::{JobState, TransferJob};
    use rusmit_vfs::VfsPath;
    use std::collections::HashSet;
    use std::path::Path;

    #[test]
    fn shortcut_registry_lookups_and_uniqueness_invariants() {
        let reg = ShortcutRegistry::default();
        let close_win = reg
            .by_command(MenuCommand::CloseWindow)
            .expect("CloseWindow registered");
        assert_eq!(close_win.gpui_keystroke, "shift-cmd-w");
        assert_eq!(close_win.label, "Close Window");
        assert_eq!(
            reg.by_keystroke("SHIFT-CMD-W").map(|e| e.command),
            Some(MenuCommand::CloseWindow)
        );
        assert!(reg.by_keystroke("").is_none());
        assert!(reg.by_keystroke("cmd-nonexistent").is_none());

        let mut cmds = HashSet::new();
        let mut keys = HashSet::new();
        for entry in &reg.entries {
            assert!(
                cmds.insert(entry.command),
                "duplicate command in ShortcutRegistry: {:?}",
                entry.command
            );
            if !entry.gpui_keystroke.is_empty() {
                assert!(
                    keys.insert(entry.gpui_keystroke.to_ascii_lowercase()),
                    "duplicate keystroke in ShortcutRegistry: {}",
                    entry.gpui_keystroke
                );
            }
        }
        assert_eq!(cmds.len(), reg.entries.len());
    }

    #[test]
    fn app_state_isolated_windows_lifecycle_and_quit_guards() {
        let iso_root = Path::new("/tmp/rusmit_isolated_state_test");
        let mut state = AppState::isolated(iso_root);
        assert!(state.isolated_mode);
        assert_eq!(
            state.preferences.default_local_path,
            "/tmp/rusmit_isolated_state_test"
        );
        assert_eq!(
            state
                .active_window()
                .dual_pane
                .active_tab()
                .left_pane
                .current_path
                .as_str(),
            "/tmp/rusmit_isolated_state_test"
        );

        let first_win_id = state.active_window().id;
        let second_idx = state.add_window();
        assert_eq!(second_idx, 1);
        assert_ne!(state.active_window().id, first_win_id);

        let win1_tab_token = state
            .active_window()
            .dual_pane
            .active_tab()
            .cancel_token
            .clone();
        assert!(!state.close_window(99));
        assert!(state.close_window(1));
        assert!(win1_tab_token.is_cancelled());
        assert_eq!(state.windows.len(), 1);
        assert_eq!(state.active_window_index, 0);

        assert!(state.close_window(0));
        assert_eq!(state.windows.len(), 1);
        assert_ne!(state.active_window().id, first_win_id);

        assert!(!state.should_confirm_quit());
        assert!(state.request_quit());

        let mut job = TransferJob::new(
            VfsPath::parse("/a.txt").expect("p"),
            VfsPath::parse("/b.txt").expect("p"),
        );
        state.activity_hud.jobs.push(job.clone());
        assert!(state.has_active_transfers());
        assert!(state.should_confirm_quit());
        assert!(!state.request_quit());
        assert!(state.confirm_quit_prompt_open);

        state.cancel_quit();
        assert!(!state.confirm_quit_prompt_open);
        assert!(state.confirm_quit());
        assert!(!state.confirm_quit_prompt_open);

        state.preferences.confirm_quit_with_active_transfers = false;
        assert!(!state.should_confirm_quit());
        state.preferences.confirm_quit_with_active_transfers = true;

        job.transition_to(JobState::Running).expect("run");
        job.transition_to(JobState::Completed).expect("done");
        state.activity_hud.jobs = vec![job];
        assert!(!state.has_active_transfers());
        assert!(state.request_quit());

        state.remote_editor.open = true;
        state.remote_editor.edit_content("unsaved buffer");
        assert_eq!(
            state.remote_editor.request_close(),
            CloseEditorGuard::ConfirmSaveDiscardCancel
        );
        state.remote_editor.mark_saved();
        assert_eq!(
            state.remote_editor.request_close(),
            CloseEditorGuard::AllowImmediate
        );
    }
}
