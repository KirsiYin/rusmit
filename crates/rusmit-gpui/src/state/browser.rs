use rusmit_core::{ErrorKind, RusmitError, RusmitResult};
use rusmit_favorites::{BonjourServiceRecord, FavoriteRecord, HistoryEntry, PlaceBookmark};
use rusmit_protocols::ProtocolKind;
use rusmit_vfs::{VfsNode, VfsPath};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileViewMode {
    Column,
    #[default]
    Outline,
    Icon,
    Gallery,
}

impl FileViewMode {
    pub const ALL: [Self; 4] = [Self::Column, Self::Outline, Self::Icon, Self::Gallery];

    pub fn label(self) -> &'static str {
        match self {
            Self::Column => "Columns",
            Self::Outline => "List",
            Self::Icon => "Icons",
            Self::Gallery => "Gallery",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectedPane {
    #[default]
    Left,
    Right,
}

impl SelectedPane {
    pub fn opposite(self) -> Self {
        match self {
            Self::Left => Self::Right,
            Self::Right => Self::Left,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortColumn {
    #[default]
    Name,
    Size,
    DateModified,
    Kind,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortDirection {
    #[default]
    Ascending,
    Descending,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewOptionsModel {
    pub open: bool,
    pub icon_size: u16,
    pub text_size: u16,
    pub show_folders_first: bool,
    pub show_relative_dates: bool,
    pub calculate_folder_sizes: bool,
    pub sort_column: SortColumn,
    pub sort_direction: SortDirection,
    pub visible_columns: Vec<SortColumn>,
}

impl Default for ViewOptionsModel {
    fn default() -> Self {
        Self {
            open: false,
            icon_size: 48,
            text_size: 13,
            show_folders_first: true,
            show_relative_dates: true,
            calculate_folder_sizes: false,
            sort_column: SortColumn::Name,
            sort_direction: SortDirection::Ascending,
            visible_columns: vec![
                SortColumn::Name,
                SortColumn::Size,
                SortColumn::DateModified,
                SortColumn::Kind,
            ],
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickFilterState {
    pub active: bool,
    pub query: String,
    pub case_sensitive: bool,
}

impl QuickFilterState {
    pub fn matches_node(&self, node: &VfsNode) -> bool {
        if !self.active || self.query.trim().is_empty() {
            return true;
        }
        if self.case_sensitive {
            node.name.contains(self.query.trim())
        } else {
            node.name
                .to_ascii_lowercase()
                .contains(&self.query.trim().to_ascii_lowercase())
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreadcrumbEntry {
    pub label: String,
    pub path: VfsPath,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnLevel {
    pub path: VfsPath,
    pub entries: Vec<VfsNode>,
    pub selected_path: Option<VfsPath>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnBrowserState {
    pub columns: Vec<ColumnLevel>,
    pub selected_column_index: usize,
    pub preview_node: Option<VfsNode>,
}

impl ColumnBrowserState {
    pub fn reset_to_root(&mut self, root_path: VfsPath, entries: Vec<VfsNode>) {
        self.columns = vec![ColumnLevel {
            path: root_path,
            entries,
            selected_path: None,
        }];
        self.selected_column_index = 0;
        self.preview_node = None;
    }

    pub fn push_column(&mut self, parent_col: usize, folder_path: VfsPath, entries: Vec<VfsNode>) {
        self.columns.truncate(parent_col + 1);
        if let Some(col) = self.columns.get_mut(parent_col) {
            col.selected_path = Some(folder_path.clone());
        }
        self.columns.push(ColumnLevel {
            path: folder_path,
            entries,
            selected_path: None,
        });
        self.selected_column_index = self.columns.len() - 1;
        self.preview_node = None;
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GalleryState {
    pub selected_index: usize,
    pub preview_height: u16,
    pub show_metadata_strip: bool,
}

impl Default for GalleryState {
    fn default() -> Self {
        Self {
            selected_index: 0,
            preview_height: 220,
            show_metadata_strip: true,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoAccessState {
    pub blocked: bool,
    pub title: String,
    pub detail: String,
    pub can_retry: bool,
}

impl NoAccessState {
    pub fn from_error(err: &RusmitError) -> Self {
        Self {
            blocked: true,
            title: match err.kind {
                ErrorKind::PermissionDenied => "Permission Denied".to_string(),
                ErrorKind::NotFound => "Folder Not Found".to_string(),
                ErrorKind::AuthenticationFailed => "Authentication Required".to_string(),
                _ => "Unable to Access Location".to_string(),
            },
            detail: err.message.clone(),
            can_retry: err.kind != ErrorKind::Cancelled,
        }
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PaneEndpointKind {
    Local {
        root_path: PathBuf,
    },
    Remote {
        protocol: ProtocolKind,
        host: String,
        port: u16,
        username: String,
        connection_id: Option<Uuid>,
    },
}

impl Default for PaneEndpointKind {
    fn default() -> Self {
        Self::Local {
            root_path: std::env::temp_dir(),
        }
    }
}

impl PaneEndpointKind {
    pub fn is_remote(&self) -> bool {
        matches!(self, Self::Remote { .. })
    }

    pub fn label(&self) -> String {
        match self {
            Self::Local { .. } => "Local".to_string(),
            Self::Remote { protocol, host, .. } => {
                format!("{} ({host})", protocol.family().display_name())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaneState {
    pub current_path: VfsPath,
    pub view_mode: FileViewMode,
    pub nodes: Vec<VfsNode>,
    pub selected_paths: Vec<VfsPath>,
    pub show_hidden: bool,
    pub inline_error: Option<String>,
    pub endpoint: PaneEndpointKind,
    pub history_back: Vec<VfsPath>,
    pub history_forward: Vec<VfsPath>,
    pub view_options: ViewOptionsModel,
    pub quick_filter: QuickFilterState,
    pub column_browser: ColumnBrowserState,
    pub gallery: GalleryState,
    pub no_access: NoAccessState,
    pub loading: bool,
    pub status_summary: String,
}

impl Default for PaneState {
    fn default() -> Self {
        Self {
            current_path: VfsPath::root(),
            view_mode: FileViewMode::default(),
            nodes: Vec::new(),
            selected_paths: Vec::new(),
            show_hidden: false,
            inline_error: None,
            endpoint: PaneEndpointKind::default(),
            history_back: Vec::new(),
            history_forward: Vec::new(),
            view_options: ViewOptionsModel::default(),
            quick_filter: QuickFilterState::default(),
            column_browser: ColumnBrowserState::default(),
            gallery: GalleryState::default(),
            no_access: NoAccessState::default(),
            loading: false,
            status_summary: "0 items".to_string(),
        }
    }
}

impl PaneState {
    pub fn set_nodes(&mut self, mut nodes: Vec<VfsNode>) {
        self.sort_nodes(&mut nodes);
        self.nodes = nodes;
        self.inline_error = None;
        self.no_access.clear();
        self.loading = false;
        let visible_count = self.visible_nodes().len();
        let selected_count = self.selected_paths.len();
        self.status_summary = if selected_count > 0 {
            format!("{visible_count} items, {selected_count} selected")
        } else {
            format!("{visible_count} items")
        };
        if self.view_mode == FileViewMode::Column && self.column_browser.columns.is_empty() {
            let root_entries = self.visible_nodes().into_iter().cloned().collect();
            self.column_browser
                .reset_to_root(self.current_path.clone(), root_entries);
        }
    }

    pub fn sort_nodes(&self, nodes: &mut [VfsNode]) {
        let col = self.view_options.sort_column;
        let dir = self.view_options.sort_direction;
        let folders_first = self.view_options.show_folders_first;
        nodes.sort_by(|a, b| {
            if folders_first {
                match (a.kind.is_folder_like(), b.kind.is_folder_like()) {
                    (true, false) => return std::cmp::Ordering::Less,
                    (false, true) => return std::cmp::Ordering::Greater,
                    _ => {}
                }
            }
            let ord = match col {
                SortColumn::Name => a
                    .name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
                    .then_with(|| a.name.cmp(&b.name)),
                SortColumn::Size => a
                    .size_bytes
                    .cmp(&b.size_bytes)
                    .then_with(|| VfsNode::compare_folders_first(a, b)),
                SortColumn::DateModified => a
                    .modified_at
                    .cmp(&b.modified_at)
                    .then_with(|| VfsNode::compare_folders_first(a, b)),
                SortColumn::Kind => a
                    .kind
                    .cmp(&b.kind)
                    .then_with(|| VfsNode::compare_folders_first(a, b)),
            };
            match dir {
                SortDirection::Ascending => ord,
                SortDirection::Descending => ord.reverse(),
            }
        });
    }

    pub fn visible_nodes(&self) -> Vec<&VfsNode> {
        self.nodes
            .iter()
            .filter(|n| self.show_hidden || !n.name.starts_with('.'))
            .filter(|n| self.quick_filter.matches_node(n))
            .collect()
    }

    pub fn navigate_to(&mut self, next_path: VfsPath) {
        if next_path != self.current_path {
            self.history_back.push(self.current_path.clone());
            self.history_forward.clear();
            self.current_path = next_path;
            self.selected_paths.clear();
        }
    }

    pub fn go_back(&mut self) -> Option<VfsPath> {
        let prev = self.history_back.pop()?;
        self.history_forward.push(self.current_path.clone());
        self.current_path = prev.clone();
        self.selected_paths.clear();
        Some(prev)
    }

    pub fn go_forward(&mut self) -> Option<VfsPath> {
        let next = self.history_forward.pop()?;
        self.history_back.push(self.current_path.clone());
        self.current_path = next.clone();
        self.selected_paths.clear();
        Some(next)
    }

    pub fn go_up(&mut self) -> Option<VfsPath> {
        let parent = self.current_path.parent()?;
        self.navigate_to(parent.clone());
        Some(parent)
    }

    pub fn breadcrumbs(&self) -> Vec<BreadcrumbEntry> {
        let mut out = vec![BreadcrumbEntry {
            label: "/".to_string(),
            path: VfsPath::root(),
        }];
        let mut acc = VfsPath::root();
        for seg in self.current_path.segments() {
            if let Ok(joined) = acc.join(seg) {
                acc = joined.clone();
                out.push(BreadcrumbEntry {
                    label: seg.to_string(),
                    path: joined,
                });
            }
        }
        out
    }

    pub fn select_single(&mut self, path: VfsPath) {
        self.selected_paths.clear();
        self.selected_paths.push(path);
    }

    pub fn toggle_selection(&mut self, path: VfsPath) {
        if let Some(pos) = self.selected_paths.iter().position(|p| p == &path) {
            self.selected_paths.remove(pos);
        } else {
            self.selected_paths.push(path);
        }
    }

    pub fn clear_selection(&mut self) {
        self.selected_paths.clear();
    }

    pub fn set_sort(&mut self, col: SortColumn) {
        if self.view_options.sort_column == col {
            self.view_options.sort_direction = match self.view_options.sort_direction {
                SortDirection::Ascending => SortDirection::Descending,
                SortDirection::Descending => SortDirection::Ascending,
            };
        } else {
            self.view_options.sort_column = col;
            self.view_options.sort_direction = SortDirection::Ascending;
        }
        let mut nodes = std::mem::take(&mut self.nodes);
        self.sort_nodes(&mut nodes);
        self.nodes = nodes;
    }

    pub fn set_error(&mut self, err: &RusmitError) {
        self.loading = false;
        self.inline_error = Some(err.message.clone());
        if matches!(
            err.kind,
            ErrorKind::PermissionDenied | ErrorKind::NotFound | ErrorKind::AuthenticationFailed
        ) {
            self.no_access = NoAccessState::from_error(err);
        }
    }

    pub fn resolve_fs_path(&self) -> Option<PathBuf> {
        match &self.endpoint {
            PaneEndpointKind::Local { .. } => Some(PathBuf::from(self.current_path.as_str())),
            PaneEndpointKind::Remote { .. } => None,
        }
    }
}

pub const MIN_SPLIT_RATIO: f32 = 0.18;
pub const MAX_SPLIT_RATIO: f32 = 0.82;
pub const DEFAULT_SPLIT_RATIO: f32 = 0.5;

#[derive(Debug, Clone)]
pub struct TabState {
    pub id: Uuid,
    pub title: String,
    pub left_pane: PaneState,
    pub right_pane: PaneState,
    pub cancel_token: rusmit_core::CancellationToken,
    pub active_error: Option<RusmitError>,
    pub active_pane: SelectedPane,
    pub split_mode: bool,
    pub split_ratio: f32,
    pub link_folder_navigation: bool,
    pub inspector_open: bool,
}

impl Default for TabState {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4(),
            title: "Untitled Tab".to_string(),
            left_pane: PaneState::default(),
            right_pane: PaneState {
                endpoint: PaneEndpointKind::Remote {
                    protocol: ProtocolKind::Sftp,
                    host: String::new(),
                    port: 22,
                    username: String::new(),
                    connection_id: None,
                },
                ..PaneState::default()
            },
            cancel_token: rusmit_core::CancellationToken::new(),
            active_error: None,
            active_pane: SelectedPane::Left,
            split_mode: true,
            split_ratio: DEFAULT_SPLIT_RATIO,
            link_folder_navigation: false,
            inspector_open: false,
        }
    }
}

impl TabState {
    pub fn focused_pane(&self) -> &PaneState {
        match self.active_pane {
            SelectedPane::Left => &self.left_pane,
            SelectedPane::Right => &self.right_pane,
        }
    }

    pub fn focused_pane_mut(&mut self) -> &mut PaneState {
        match self.active_pane {
            SelectedPane::Left => &mut self.left_pane,
            SelectedPane::Right => &mut self.right_pane,
        }
    }

    pub fn pane(&self, which: SelectedPane) -> &PaneState {
        match which {
            SelectedPane::Left => &self.left_pane,
            SelectedPane::Right => &self.right_pane,
        }
    }

    pub fn pane_mut(&mut self, which: SelectedPane) -> &mut PaneState {
        match which {
            SelectedPane::Left => &mut self.left_pane,
            SelectedPane::Right => &mut self.right_pane,
        }
    }

    pub fn new_child_cancel(&self) -> rusmit_core::CancellationToken {
        self.cancel_token.child_token()
    }

    pub fn set_split_ratio(&mut self, ratio: f32) {
        if ratio.is_finite() {
            self.split_ratio = ratio.clamp(MIN_SPLIT_RATIO, MAX_SPLIT_RATIO);
        }
    }

    pub fn reset_split_ratio(&mut self) {
        self.split_ratio = DEFAULT_SPLIT_RATIO;
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlacesBarModel {
    pub local_places: Vec<PlaceBookmark>,
    pub collapsed: bool,
    pub remote_favorites: Vec<FavoriteRecord>,
    pub bonjour_servers: Vec<BonjourServiceRecord>,
    pub recent_history: Vec<HistoryEntry>,
    pub section_favorites_expanded: bool,
    pub section_bonjour_expanded: bool,
    pub section_places_expanded: bool,
}

#[derive(Debug, Clone)]
pub struct DualPaneState {
    pub tabs: Vec<TabState>,
    pub active_tab_index: usize,
    pub places: PlacesBarModel,
}

impl Default for DualPaneState {
    fn default() -> Self {
        let places = PlacesBarModel {
            section_favorites_expanded: true,
            section_bonjour_expanded: true,
            section_places_expanded: true,
            ..PlacesBarModel::default()
        };
        Self {
            tabs: vec![TabState::default()],
            active_tab_index: 0,
            places,
        }
    }
}

impl DualPaneState {
    pub fn add_tab(&mut self, title: impl Into<String>) -> usize {
        let tab = TabState {
            title: title.into(),
            ..Default::default()
        };
        self.tabs.push(tab);
        self.active_tab_index = self.tabs.len() - 1;
        self.active_tab_index
    }

    pub fn select_tab(&mut self, index: usize) -> bool {
        if index < self.tabs.len() {
            self.active_tab_index = index;
            true
        } else {
            false
        }
    }

    pub fn close_tab(&mut self, index: usize) -> bool {
        if index >= self.tabs.len() {
            return false;
        }
        let tab = self.tabs.remove(index);
        tab.cancel_token.cancel();
        if self.tabs.is_empty() {
            self.tabs.push(TabState::default());
            self.active_tab_index = 0;
        } else if self.active_tab_index >= self.tabs.len() {
            self.active_tab_index = self.tabs.len() - 1;
        }
        true
    }

    pub fn active_tab(&self) -> &TabState {
        &self.tabs[self.active_tab_index]
    }

    pub fn active_tab_mut(&mut self) -> &mut TabState {
        &mut self.tabs[self.active_tab_index]
    }

    pub fn next_tab(&mut self) {
        if !self.tabs.is_empty() {
            self.active_tab_index = (self.active_tab_index + 1) % self.tabs.len();
        }
    }

    pub fn prev_tab(&mut self) {
        if !self.tabs.is_empty() {
            self.active_tab_index = if self.active_tab_index == 0 {
                self.tabs.len() - 1
            } else {
                self.active_tab_index - 1
            };
        }
    }

    pub fn toggle_split_pane(&mut self) {
        let tab = self.active_tab_mut();
        tab.split_mode = !tab.split_mode;
    }

    pub fn focus_pane(&mut self, pane: SelectedPane) {
        self.active_tab_mut().active_pane = pane;
    }

    pub fn linked_peer_target(&self, from: SelectedPane, child_name: &str) -> Option<VfsPath> {
        let tab = self.active_tab();
        if !tab.link_folder_navigation {
            return None;
        }
        let peer = tab.pane(from.opposite());
        let has_matching_child = peer
            .nodes
            .iter()
            .any(|n| n.kind.is_folder_like() && n.name == child_name);
        if has_matching_child {
            peer.current_path.join(child_name).ok()
        } else {
            None
        }
    }
}

pub fn validate_non_empty_name(name: &str) -> RusmitResult<String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(RusmitError::invalid_path(
            "name must be non-empty and cannot contain path separators or NUL",
        ));
    }
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use rusmit_vfs::NodeKind;

    fn make_node(name: &str, kind: NodeKind, size: u64, ts_secs: i64) -> VfsNode {
        let path = VfsPath::parse(&format!("/{name}")).expect("valid vfs path");
        let mut node = VfsNode::new(name, path, kind, size);
        node.modified_at = chrono::Utc.timestamp_opt(ts_secs, 0).single();
        node
    }

    #[test]
    fn view_modes_endpoints_quick_filter_and_name_validation() {
        assert_eq!(SelectedPane::Left.opposite(), SelectedPane::Right);
        assert_eq!(SelectedPane::Right.opposite(), SelectedPane::Left);
        assert_eq!(FileViewMode::default(), FileViewMode::Outline);
        let mode_labels: Vec<&str> = FileViewMode::ALL.into_iter().map(|m| m.label()).collect();
        assert_eq!(mode_labels, vec!["Columns", "List", "Icons", "Gallery"]);

        let mut pane = PaneState::default();
        assert!(!pane.endpoint.is_remote());
        assert_eq!(pane.endpoint.label(), "Local");
        pane.current_path = VfsPath::parse("/tmp/work").expect("path");
        assert_eq!(pane.resolve_fs_path(), Some(PathBuf::from("/tmp/work")));

        pane.endpoint = PaneEndpointKind::Remote {
            protocol: ProtocolKind::Sftp,
            host: "sftp.example.test".to_string(),
            port: 22,
            username: "ops".to_string(),
            connection_id: None,
        };
        assert!(pane.endpoint.is_remote());
        assert_eq!(pane.endpoint.label(), "SFTP (sftp.example.test)");
        assert_eq!(pane.resolve_fs_path(), None);

        let sample = make_node("Report_2026.csv", NodeKind::File, 128, 1_700_000_000);
        let filter_cases = [
            (false, "zzz", false, true),
            (true, "   ", true, true),
            (true, "report", false, true),
            (true, "report", true, false),
            (true, "Report_2026", true, true),
        ];
        let matched: Vec<bool> = filter_cases
            .into_iter()
            .map(|(active, q, cs, _)| {
                QuickFilterState {
                    active,
                    query: q.to_string(),
                    case_sensitive: cs,
                }
                .matches_node(&sample)
            })
            .collect();
        let expected: Vec<bool> = filter_cases.into_iter().map(|c| c.3).collect();
        assert_eq!(matched, expected);

        assert_eq!(
            validate_non_empty_name("  release_v1  ").expect("valid"),
            "release_v1"
        );
        for bad in ["", "   ", "sub/dir", "win\\dir", "bad\0name"] {
            assert!(validate_non_empty_name(bad).is_err(), "accepted '{bad}'");
        }
    }

    #[test]
    fn pane_sort_matrix_visibility_and_column_browser() {
        let raw_nodes = vec![
            make_node("zeta.txt", NodeKind::File, 300, 100),
            make_node("docs", NodeKind::Folder, 0, 400),
            make_node(".env", NodeKind::File, 50, 500),
            make_node("alpha.rs", NodeKind::File, 900, 200),
            make_node("assets", NodeKind::Folder, 0, 50),
        ];

        let mut pane = PaneState {
            view_mode: FileViewMode::Column,
            ..Default::default()
        };
        let target_sel = VfsPath::parse("/alpha.rs").expect("sel");
        pane.select_single(target_sel);
        pane.set_nodes(raw_nodes);
        assert_eq!(pane.status_summary, "4 items, 1 selected");
        assert_eq!(pane.column_browser.columns.len(), 1);
        assert_eq!(pane.column_browser.columns[0].entries.len(), 4);

        let names = |p: &PaneState| -> Vec<String> {
            p.visible_nodes()
                .into_iter()
                .map(|n| n.name.clone())
                .collect()
        };
        assert_eq!(names(&pane), vec!["assets", "docs", "alpha.rs", "zeta.txt"]);

        pane.set_sort(SortColumn::Name);
        assert_eq!(pane.view_options.sort_direction, SortDirection::Descending);
        assert_eq!(names(&pane), vec!["docs", "assets", "zeta.txt", "alpha.rs"]);

        pane.view_options.show_folders_first = false;
        pane.set_sort(SortColumn::Size);
        assert_eq!(pane.view_options.sort_direction, SortDirection::Ascending);
        assert_eq!(names(&pane), vec!["assets", "docs", "zeta.txt", "alpha.rs"]);

        pane.set_sort(SortColumn::Size);
        assert_eq!(names(&pane)[0], "alpha.rs");

        pane.set_sort(SortColumn::DateModified);
        assert_eq!(names(&pane), vec!["assets", "zeta.txt", "alpha.rs", "docs"]);

        pane.set_sort(SortColumn::Kind);
        assert_eq!(pane.view_options.sort_column, SortColumn::Kind);

        pane.show_hidden = true;
        assert_eq!(pane.visible_nodes().len(), 5);
        pane.quick_filter = QuickFilterState {
            active: true,
            query: "ENV".to_string(),
            case_sensitive: false,
        };
        assert_eq!(names(&pane), vec![".env"]);

        let sub1 = VfsPath::parse("/docs").expect("docs");
        let sub2 = VfsPath::parse("/docs/api").expect("api");
        pane.column_browser.push_column(0, sub1.clone(), Vec::new());
        pane.column_browser.push_column(1, sub2, Vec::new());
        assert_eq!(pane.column_browser.columns.len(), 3);
        let alt = VfsPath::parse("/assets").expect("assets");
        pane.column_browser.push_column(0, alt.clone(), Vec::new());
        assert_eq!(pane.column_browser.columns.len(), 2);
        assert_eq!(pane.column_browser.columns[0].selected_path, Some(alt));
    }

    #[test]
    fn pane_navigation_history_breadcrumbs_selection_and_errors() {
        let mut pane = PaneState::default();
        assert_eq!(pane.breadcrumbs().len(), 1);
        assert_eq!(pane.go_up(), None);
        assert_eq!(pane.go_back(), None);
        assert_eq!(pane.go_forward(), None);

        let p_a = VfsPath::parse("/a.txt").expect("a");
        let p_b = VfsPath::parse("/b.txt").expect("b");
        pane.toggle_selection(p_a.clone());
        pane.toggle_selection(p_b.clone());
        assert_eq!(pane.selected_paths.len(), 2);
        pane.toggle_selection(p_a);
        assert_eq!(pane.selected_paths, vec![p_b]);
        pane.clear_selection();
        assert!(pane.selected_paths.is_empty());

        let var_dir = VfsPath::parse("/var").expect("var");
        let app_dir = VfsPath::parse("/var/www/app").expect("app");
        pane.select_single(var_dir.clone());
        pane.navigate_to(var_dir.clone());
        assert!(pane.selected_paths.is_empty());
        pane.navigate_to(var_dir.clone());
        assert_eq!(pane.history_back.len(), 1);

        pane.navigate_to(app_dir);
        let crumbs: Vec<String> = pane.breadcrumbs().into_iter().map(|b| b.label).collect();
        assert_eq!(crumbs, vec!["/", "var", "www", "app"]);
        assert_eq!(
            pane.go_up().map(|p| p.as_str().to_string()),
            Some("/var/www".to_string())
        );
        assert_eq!(
            pane.go_back().map(|p| p.as_str().to_string()),
            Some("/var/www/app".to_string())
        );
        assert_eq!(
            pane.go_forward().map(|p| p.as_str().to_string()),
            Some("/var/www".to_string())
        );

        let denied = RusmitError::new(ErrorKind::PermissionDenied, "denied");
        pane.set_error(&denied);
        assert!(pane.no_access.blocked);
        assert_eq!(pane.no_access.title, "Permission Denied");
        assert!(pane.no_access.can_retry);

        let cancelled = RusmitError::cancelled("stopped");
        let na_cancel = NoAccessState::from_error(&cancelled);
        assert!(!na_cancel.can_retry);
        assert_eq!(
            NoAccessState::from_error(&RusmitError::not_found("gone")).title,
            "Folder Not Found"
        );
    }

    #[test]
    fn tab_split_ratio_and_dual_pane_tab_lifecycle() {
        let mut tab = TabState::default();
        assert!((tab.split_ratio - DEFAULT_SPLIT_RATIO).abs() < 1e-6);
        tab.set_split_ratio(0.05);
        assert!((tab.split_ratio - MIN_SPLIT_RATIO).abs() < 1e-6);
        tab.set_split_ratio(0.95);
        assert!((tab.split_ratio - MAX_SPLIT_RATIO).abs() < 1e-6);
        tab.set_split_ratio(0.62);
        tab.set_split_ratio(f32::NAN);
        tab.set_split_ratio(f32::INFINITY);
        assert!((tab.split_ratio - 0.62).abs() < 1e-6);
        tab.reset_split_ratio();
        assert!((tab.split_ratio - DEFAULT_SPLIT_RATIO).abs() < 1e-6);

        let child_cancel = tab.new_child_cancel();
        tab.cancel_token.cancel();
        assert!(child_cancel.is_cancelled());

        let mut dp = DualPaneState::default();
        assert_eq!(dp.tabs.len(), 1);
        assert!(!dp.select_tab(9));
        let idx1 = dp.add_tab("Staging");
        let idx2 = dp.add_tab("Production");
        assert_eq!((idx1, idx2, dp.active_tab_index), (1, 2, 2));
        dp.next_tab();
        assert_eq!(dp.active_tab_index, 0);
        dp.prev_tab();
        assert_eq!(dp.active_tab_index, 2);

        dp.focus_pane(SelectedPane::Right);
        assert_eq!(dp.active_tab().active_pane, SelectedPane::Right);
        dp.toggle_split_pane();
        assert!(!dp.active_tab().split_mode);

        dp.active_tab_mut().right_pane.current_path = VfsPath::parse("/srv").expect("srv");
        dp.active_tab_mut().right_pane.nodes = vec![
            make_node("shared", NodeKind::Folder, 0, 1),
            make_node("readme.md", NodeKind::File, 10, 1),
        ];
        assert_eq!(dp.linked_peer_target(SelectedPane::Left, "shared"), None);
        dp.active_tab_mut().link_folder_navigation = true;
        assert_eq!(
            dp.linked_peer_target(SelectedPane::Left, "shared")
                .map(|p| p.as_str().to_string()),
            Some("/srv/shared".to_string())
        );
        assert_eq!(dp.linked_peer_target(SelectedPane::Left, "readme.md"), None);

        assert!(!dp.close_tab(99));
        let tok2 = dp.tabs[2].cancel_token.clone();
        assert!(dp.close_tab(2));
        assert!(tok2.is_cancelled());
        assert_eq!(dp.active_tab_index, 1);
        assert!(dp.close_tab(1));
        assert!(dp.close_tab(0));
        assert_eq!(dp.tabs.len(), 1);
        assert_eq!(dp.active_tab_index, 0);
    }
}
