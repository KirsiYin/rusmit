use super::browser::SelectedPane;
use chrono::Utc;
use chrono::format::{Item as StrftimeItem, StrftimeItems};
use regex::Regex;
use rusmit_core::{RusmitError, RusmitResult, TlsTrustPolicy, TrustDecision};
use rusmit_sync::{
    BidirectionalSyncOptions, BidirectionalSyncPlan, BidirectionalSyncReport, SyncDirection,
    SyncOptions, SyncPlan, SyncReport,
};
use rusmit_vfs::{FilePermissions, VfsNode, VfsPath};
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncEndpointRole {
    Left,
    Right,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncSheetModel {
    pub options: SyncOptions,
    pub preview_plan: Option<SyncPlan>,
    pub errors: Vec<String>,
    pub running: bool,
    pub open: bool,
    pub source_label: String,
    pub dest_label: String,
    pub source_root: String,
    pub dest_root: String,
    pub last_report: Option<SyncReport>,
    pub bidirectional_options: BidirectionalSyncOptions,
    pub bidirectional_plan: Option<BidirectionalSyncPlan>,
    pub bidirectional_report: Option<BidirectionalSyncReport>,
    pub is_simulated: bool,
}

impl SyncSheetModel {
    pub fn effective_endpoint_order(&self) -> (SyncEndpointRole, SyncEndpointRole) {
        match self.options.direction {
            SyncDirection::RemoteToLocal => (SyncEndpointRole::Right, SyncEndpointRole::Left),
            SyncDirection::LocalToRemote
            | SyncDirection::RemoteToRemote
            | SyncDirection::Bidirectional => (SyncEndpointRole::Left, SyncEndpointRole::Right),
        }
    }

    pub fn set_direction(
        &mut self,
        dir: SyncDirection,
        left_root: &str,
        left_label: &str,
        right_root: &str,
        right_label: &str,
    ) {
        self.options.direction = dir;
        let (src_role, _) = self.effective_endpoint_order();
        match src_role {
            SyncEndpointRole::Left => {
                self.source_root = left_root.to_string();
                self.source_label = left_label.to_string();
                self.dest_root = right_root.to_string();
                self.dest_label = right_label.to_string();
            }
            SyncEndpointRole::Right => {
                self.source_root = right_root.to_string();
                self.source_label = right_label.to_string();
                self.dest_root = left_root.to_string();
                self.dest_label = left_label.to_string();
            }
        }
        self.preview_plan = None;
        self.last_report = None;
        self.errors.clear();
    }

    pub fn switch_direction(&mut self, dir: SyncDirection) {
        let was_reversed = self.options.direction == SyncDirection::RemoteToLocal;
        let will_reverse = dir == SyncDirection::RemoteToLocal;
        self.options.direction = dir;
        if was_reversed != will_reverse {
            std::mem::swap(&mut self.source_root, &mut self.dest_root);
            std::mem::swap(&mut self.source_label, &mut self.dest_label);
            self.preview_plan = None;
            self.last_report = None;
            self.errors.clear();
        }
    }

    pub fn export_report_markdown(&self) -> String {
        let mut out = format!(
            "# Folder Sync Report\n\n- Direction: `{:?}`\n- Source: `{}`\n- Destination: `{}`\n",
            self.options.direction, self.source_root, self.dest_root
        );
        if let Some(plan) = &self.preview_plan {
            out.push_str(&format!("- Planned Actions: {}\n", plan.actions.len()));
        }
        if let Some(rep) = &self.last_report {
            out.push_str(&format!(
                "- Transferred: {}\n- Deleted: {}\n- Skipped: {}\n- Bytes: {}\n",
                rep.transferred_count, rep.deleted_count, rep.skipped_count, rep.bytes_transferred
            ));
        }
        if !self.errors.is_empty() {
            out.push_str("\n## Errors\n");
            for err in &self.errors {
                out.push_str(&format!("- {err}\n"));
            }
        }
        out
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchRenameMode {
    #[default]
    ReplaceText,
    AddText,
    FormatNameAndIndex,
    FormatNameAndCounter,
    FormatNameAndDate,
    RegexReplace,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddTextPlacement {
    BeforeName,
    #[default]
    AfterName,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchRenameModel {
    pub find: String,
    pub replace: String,
    pub use_regex: bool,
    pub preview_names: Vec<(String, String)>,
    pub open: bool,
    pub mode: BatchRenameMode,
    pub match_case: bool,
    pub add_text: String,
    pub add_placement: AddTextPlacement,
    pub format_base: String,
    pub start_index: u64,
    pub zero_pad: usize,
    pub date_format: String,
    pub source_names: Vec<String>,
    pub regex_error: Option<String>,
}

impl Default for BatchRenameModel {
    fn default() -> Self {
        Self {
            find: String::new(),
            replace: String::new(),
            use_regex: false,
            preview_names: Vec::new(),
            open: false,
            mode: BatchRenameMode::ReplaceText,
            match_case: false,
            add_text: String::new(),
            add_placement: AddTextPlacement::AfterName,
            format_base: "file".to_string(),
            start_index: 1,
            zero_pad: 3,
            date_format: "%Y-%m-%d".to_string(),
            source_names: Vec::new(),
            regex_error: None,
        }
    }
}

impl BatchRenameModel {
    pub fn recompute_preview(&mut self) {
        self.regex_error = None;
        let effective_mode = if self.use_regex {
            BatchRenameMode::RegexReplace
        } else {
            self.mode
        };

        let compiled_regex = if effective_mode == BatchRenameMode::RegexReplace {
            if self.find.is_empty() {
                None
            } else {
                let pat = if self.match_case {
                    self.find.clone()
                } else {
                    format!("(?i){}", self.find)
                };
                match Regex::new(&pat) {
                    Ok(re) => Some(re),
                    Err(e) => {
                        self.regex_error = Some(format!("Invalid regex: {e}"));
                        self.preview_names = self
                            .source_names
                            .iter()
                            .map(|n| (n.clone(), n.clone()))
                            .collect();
                        return;
                    }
                }
            }
        } else {
            None
        };

        let date_stamp = if effective_mode == BatchRenameMode::FormatNameAndDate {
            let items: Vec<StrftimeItem<'_>> = StrftimeItems::new(&self.date_format).collect();
            if items.iter().any(|item| matches!(item, StrftimeItem::Error)) {
                self.regex_error = Some(format!("Invalid date format: '{}'", self.date_format));
                self.preview_names = self
                    .source_names
                    .iter()
                    .map(|n| (n.clone(), n.clone()))
                    .collect();
                return;
            }
            let mut formatted = String::new();
            let delayed = Utc::now().format_with_items(items.into_iter());
            if fmt::write(&mut formatted, format_args!("{delayed}")).is_err() {
                self.regex_error = Some(format!("Invalid date format: '{}'", self.date_format));
                self.preview_names = self
                    .source_names
                    .iter()
                    .map(|n| (n.clone(), n.clone()))
                    .collect();
                return;
            }
            formatted
        } else {
            String::new()
        };
        self.preview_names = self
            .source_names
            .iter()
            .enumerate()
            .map(|(idx, original)| {
                let renamed = match effective_mode {
                    BatchRenameMode::ReplaceText => {
                        if self.find.is_empty() {
                            original.clone()
                        } else if self.match_case {
                            original.replace(&self.find, &self.replace)
                        } else {
                            replace_case_insensitive(original, &self.find, &self.replace)
                        }
                    }
                    BatchRenameMode::RegexReplace => match &compiled_regex {
                        Some(re) => re.replace_all(original, self.replace.as_str()).into_owned(),
                        None => original.clone(),
                    },
                    BatchRenameMode::AddText => {
                        let (stem, ext) = split_stem_ext(original);
                        let new_stem = match self.add_placement {
                            AddTextPlacement::BeforeName => format!("{}{stem}", self.add_text),
                            AddTextPlacement::AfterName => format!("{stem}{}", self.add_text),
                        };
                        join_stem_ext(&new_stem, ext)
                    }
                    BatchRenameMode::FormatNameAndIndex => {
                        let (_, ext) = split_stem_ext(original);
                        let num = self.start_index + idx as u64;
                        let new_stem = format!("{}{num}", self.format_base);
                        join_stem_ext(&new_stem, ext)
                    }
                    BatchRenameMode::FormatNameAndCounter => {
                        let (_, ext) = split_stem_ext(original);
                        let num = self.start_index + idx as u64;
                        let width = self.zero_pad.max(1);
                        let new_stem = format!("{}{num:0width$}", self.format_base);
                        join_stem_ext(&new_stem, ext)
                    }
                    BatchRenameMode::FormatNameAndDate => {
                        let (_, ext) = split_stem_ext(original);
                        let new_stem = format!("{}_{date_stamp}", self.format_base);
                        join_stem_ext(&new_stem, ext)
                    }
                };
                (original.clone(), renamed)
            })
            .collect();
    }
}

fn split_stem_ext(name: &str) -> (&str, Option<&str>) {
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => (stem, Some(ext)),
        _ => (name, None),
    }
}

fn join_stem_ext(stem: &str, ext: Option<&str>) -> String {
    match ext {
        Some(e) => format!("{stem}.{e}"),
        None => stem.to_string(),
    }
}

fn replace_case_insensitive(input: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return input.to_string();
    }
    let lower_input = input.to_ascii_lowercase();
    let lower_needle = needle.to_ascii_lowercase();
    if lower_input.len() != input.len() {
        // Safe fallback for non-ASCII case folding: regex case-insensitive literal
        if let Ok(re) = Regex::new(&format!("(?i){}", regex::escape(needle))) {
            return re.replace_all(input, replacement).into_owned();
        }
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some(pos) = lower_input[cursor..].find(&lower_needle) {
        let abs = cursor + pos;
        out.push_str(&input[cursor..abs]);
        out.push_str(replacement);
        cursor = abs + lower_needle.len();
    }
    out.push_str(&input[cursor..]);
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetInfoModel {
    pub node: VfsNode,
    pub permissions: FilePermissions,
    pub apply_recursively: bool,
    pub open: bool,
    pub s3_acl: String,
    pub custom_headers: Vec<(String, String)>,
    pub checksum_sha256: Option<String>,
    pub mime_type: String,
    pub octal_input: String,
    pub error: Option<String>,
}

impl Default for GetInfoModel {
    fn default() -> Self {
        let node = VfsNode::new("item", VfsPath::root(), rusmit_vfs::NodeKind::File, 0);
        let permissions = node.permissions.clone();
        let octal_input = permissions
            .octal_mode()
            .unwrap_or_else(|| "0644".to_string());
        let s3_acl = permissions
            .s3_acl
            .clone()
            .unwrap_or_else(|| "private".to_string());
        Self {
            node,
            permissions,
            apply_recursively: false,
            open: false,
            s3_acl,
            custom_headers: Vec::new(),
            checksum_sha256: None,
            mime_type: "application/octet-stream".to_string(),
            octal_input,
            error: None,
        }
    }
}

impl GetInfoModel {
    pub fn from_node(node: VfsNode, mime_type: impl Into<String>) -> Self {
        let permissions = node.permissions.clone();
        let octal_input = permissions
            .octal_mode()
            .unwrap_or_else(|| "0644".to_string());
        let s3_acl = permissions
            .s3_acl
            .clone()
            .unwrap_or_else(|| "private".to_string());
        Self {
            node,
            permissions,
            apply_recursively: false,
            open: true,
            s3_acl,
            custom_headers: Vec::new(),
            checksum_sha256: None,
            mime_type: mime_type.into(),
            octal_input,
            error: None,
        }
    }

    pub fn has_bit(&self, bit: u32) -> bool {
        (self.permissions.mode.unwrap_or(0o644) & bit) != 0
    }

    pub fn toggle_perm_bit(&mut self, bit: u32) {
        let cur = self.permissions.mode.unwrap_or(0o644);
        let next = cur ^ bit;
        self.permissions.mode = Some(next);
        self.octal_input = format!("{:04o}", next & 0o7777);
        self.error = None;
    }

    pub fn set_octal(&mut self, raw: &str) -> RusmitResult<()> {
        let trimmed = raw.trim();
        let parsed = u32::from_str_radix(trimmed, 8).map_err(|_| {
            RusmitError::configuration_invalid(format!("invalid octal mode '{trimmed}'"))
        })?;
        if parsed > 0o7777 {
            return Err(RusmitError::configuration_invalid(
                "octal mode must be <= 7777",
            ));
        }
        self.permissions.mode = Some(parsed);
        self.octal_input = format!("{:04o}", parsed);
        self.error = None;
        Ok(())
    }

    pub fn rwx_string(&self) -> String {
        let m = self.permissions.mode.unwrap_or(0o644);
        let mut s = String::with_capacity(9);
        for (r, w, x, special, special_ch_lower, special_ch_upper) in [
            (0o400, 0o200, 0o100, 0o4000, 's', 'S'),
            (0o040, 0o020, 0o010, 0o2000, 's', 'S'),
            (0o004, 0o002, 0o001, 0o1000, 't', 'T'),
        ] {
            s.push(if m & r != 0 { 'r' } else { '-' });
            s.push(if m & w != 0 { 'w' } else { '-' });
            let exec = m & x != 0;
            let spec = m & special != 0;
            s.push(match (exec, spec) {
                (true, true) => special_ch_lower,
                (false, true) => special_ch_upper,
                (true, false) => 'x',
                (false, false) => '-',
            });
        }
        s
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawCommandModel {
    pub open: bool,
    pub command: String,
    pub history: Vec<String>,
    pub response_open: bool,
    pub response_text: String,
    pub running: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoToFolderModel {
    pub open: bool,
    pub target_pane: SelectedPane,
    pub path_input: String,
    pub recent_paths: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveFilesModel {
    pub open: bool,
    pub source_paths: Vec<VfsPath>,
    pub destination_dir: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NewItemKind {
    File,
    #[default]
    Folder,
    Symlink,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewItemModel {
    pub open: bool,
    pub kind: NewItemKind,
    pub name: String,
    pub symlink_target: String,
    pub permissions_octal: String,
    pub error: Option<String>,
}

impl Default for NewItemModel {
    fn default() -> Self {
        Self {
            open: false,
            kind: NewItemKind::Folder,
            name: String::new(),
            symlink_target: String::new(),
            permissions_octal: "0755".to_string(),
            error: None,
        }
    }
}

impl NewItemModel {
    pub fn validate(&self) -> RusmitResult<()> {
        let name = self.name.trim();
        if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains('\0') {
            return Err(RusmitError::invalid_path(
                "item name must be non-empty without path separators",
            ));
        }
        if self.kind == NewItemKind::Symlink && self.symlink_target.trim().is_empty() {
            return Err(RusmitError::configuration_invalid(
                "symlink requires a non-empty target path",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordPromptModel {
    pub open: bool,
    pub title: String,
    pub prompt_label: String,
    pub username: String,
    #[serde(skip)]
    pub password: String,
    pub save_in_keychain: bool,
    pub submitted: bool,
    pub cancelled: bool,
}

impl fmt::Debug for PasswordPromptModel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordPromptModel")
            .field("open", &self.open)
            .field("title", &self.title)
            .field("prompt_label", &self.prompt_label)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("save_in_keychain", &self.save_in_keychain)
            .field("submitted", &self.submitted)
            .field("cancelled", &self.cancelled)
            .finish()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateSheetModel {
    pub open: bool,
    pub host: String,
    pub port: u16,
    pub subject: String,
    pub issuer: String,
    pub sha256_fingerprint: String,
    pub valid_from: String,
    pub valid_until: String,
    pub reason: String,
    pub always_trust: bool,
    pub decision: Option<TrustDecision>,
}

impl CertificateSheetModel {
    pub fn accept_policy(&self) -> TlsTrustPolicy {
        if !self.sha256_fingerprint.trim().is_empty() {
            TlsTrustPolicy::allow_fingerprint(&self.sha256_fingerprint)
        } else {
            TlsTrustPolicy::SystemRootsStrict
        }
    }
}

/// Extracts `(sha256_fingerprint, resolved_host, resolved_port)` when `msg` comes from an
/// unknown first-time SSH host key check (`"unknown SSH host key SHA256:... for host:port ..."`),
/// returning `None` for genuine MITM host-key mismatches (`REMOTE HOST IDENTIFICATION HAS CHANGED`
/// or `@revoked`).
pub fn parse_unknown_ssh_host_key_error(
    msg: &str,
    fallback_host: &str,
    fallback_port: u16,
) -> Option<(String, String, u16)> {
    let idx = msg.find("unknown SSH host key ")?;
    let tail = &msg[idx + "unknown SSH host key ".len()..];
    let mut parts = tail.split_whitespace();
    let fp = parts.next()?.trim();
    if !fp.starts_with("SHA256:") || fp.len() <= "SHA256:".len() {
        return None;
    }
    let mut resolved_host = fallback_host.to_string();
    let mut resolved_port = fallback_port;
    if parts.next() == Some("for") {
        if let Some(addr_tok) = parts.next() {
            if let Some((raw_h, raw_p)) = addr_tok.rsplit_once(':') {
                if let Ok(p) = raw_p.parse::<u16>() {
                    let clean_h = raw_h
                        .strip_prefix('[')
                        .and_then(|s| s.strip_suffix(']'))
                        .unwrap_or(raw_h);
                    if !clean_h.is_empty() {
                        resolved_host = clean_h.to_string();
                        resolved_port = p;
                    }
                }
            }
        }
    }
    Some((fp.to_string(), resolved_host, resolved_port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn get_info_octal_permissions_and_bit_toggling_matrix() {
        let node = VfsNode::new(
            "deploy.sh",
            VfsPath::parse("/bin/deploy.sh").expect("path"),
            rusmit_vfs::NodeKind::File,
            256,
        );
        let mut info = GetInfoModel::from_node(node, "text/x-shellscript");
        assert!(info.open);
        assert_eq!(info.mime_type, "text/x-shellscript");

        let bits = [
            0o400, 0o200, 0o100, 0o040, 0o020, 0o010, 0o004, 0o002, 0o001,
        ];
        let mut checked_modes = 0u32;
        for mode in 0o000..=0o777 {
            let oct = format!("{mode:04o}");
            info.set_octal(&oct).expect("valid mode");
            let mask_ok = bits.iter().all(|&b| info.has_bit(b) == ((mode & b) != 0));
            if mask_ok && info.rwx_string().len() == 9 {
                checked_modes += 1;
            }
        }
        assert_eq!(checked_modes, 512);

        let special_cases = [
            ("0000", "---------"),
            ("0644", "rw-r--r--"),
            ("0755", "rwxr-xr-x"),
            ("4755", "rwsr-xr-x"),
            ("4644", "rwSr--r--"),
            ("2750", "rwxr-s---"),
            ("1777", "rwxrwxrwt"),
            ("1666", "rw-rw-rwT"),
        ];
        for (oct, expected_rwx) in special_cases {
            info.set_octal(oct).expect("special octal");
            assert_eq!(info.rwx_string(), expected_rwx);
        }

        info.set_octal("0640").expect("0640");
        info.toggle_perm_bit(0o100);
        assert_eq!(info.octal_input, "0740");
        info.toggle_perm_bit(0o100);
        assert_eq!(info.octal_input, "0640");

        for invalid in ["", "888", "10000", "-1", "abcd"] {
            assert!(info.set_octal(invalid).is_err());
        }
    }

    #[test]
    fn batch_rename_modes_date_validation_and_collision_detection() {
        let mut model = BatchRenameModel {
            source_names: vec![
                "Draft_01.txt".to_string(),
                "draft_02.txt".to_string(),
                "README".to_string(),
            ],
            find: "draft".to_string(),
            replace: "final".to_string(),
            match_case: true,
            mode: BatchRenameMode::ReplaceText,
            ..Default::default()
        };
        model.recompute_preview();
        assert_eq!(model.preview_names[0].1, "Draft_01.txt");
        assert_eq!(model.preview_names[1].1, "final_02.txt");

        model.match_case = false;
        model.recompute_preview();
        assert_eq!(model.preview_names[0].1, "final_01.txt");

        model.mode = BatchRenameMode::AddText;
        model.add_text = "pre_".to_string();
        model.add_placement = AddTextPlacement::BeforeName;
        model.recompute_preview();
        assert_eq!(model.preview_names[0].1, "pre_Draft_01.txt");
        assert_eq!(model.preview_names[2].1, "pre_README");

        model.mode = BatchRenameMode::FormatNameAndIndex;
        model.format_base = "item_".to_string();
        model.start_index = 10;
        model.recompute_preview();
        assert_eq!(model.preview_names[0].1, "item_10.txt");
        assert_eq!(model.preview_names[2].1, "item_12");

        model.mode = BatchRenameMode::FormatNameAndCounter;
        model.zero_pad = 4;
        model.recompute_preview();
        assert_eq!(model.preview_names[1].1, "item_0011.txt");

        for bad_fmt in ["%", "%Q", "%Y-%", "%#"] {
            model.mode = BatchRenameMode::FormatNameAndDate;
            model.date_format = bad_fmt.to_string();
            model.recompute_preview();
            assert!(model.regex_error.is_some());
        }
        model.date_format = "%Y-%m-%d".to_string();
        model.recompute_preview();
        assert!(model.regex_error.is_none());
        assert!(model.preview_names[0].1.starts_with("item_"));

        model.mode = BatchRenameMode::RegexReplace;
        model.find = r"_[0-9]+".to_string();
        model.replace = String::new();
        model.recompute_preview();
        let unique_targets: HashSet<&str> = model
            .preview_names
            .iter()
            .map(|(_, n)| n.as_str())
            .collect();
        assert_eq!(unique_targets.len(), 3);

        model.match_case = false;
        model.find = r"draft_[0-9]+".to_string();
        model.replace = "same".to_string();
        model.recompute_preview();
        let collided_targets: HashSet<&str> = model
            .preview_names
            .iter()
            .map(|(_, n)| n.as_str())
            .collect();
        assert_eq!(collided_targets.len(), 2);
    }

    #[test]
    fn sync_sheet_new_item_host_key_parser_and_tool_dialogs() {
        let mut sync = SyncSheetModel::default();
        assert_eq!(
            sync.effective_endpoint_order(),
            (SyncEndpointRole::Left, SyncEndpointRole::Right)
        );
        sync.set_direction(
            SyncDirection::RemoteToLocal,
            "/local",
            "Local",
            "/remote",
            "SFTP",
        );
        assert_eq!(sync.source_root, "/remote");
        assert_eq!(sync.dest_root, "/local");
        sync.switch_direction(SyncDirection::LocalToRemote);
        assert_eq!(sync.source_root, "/local");
        sync.preview_plan = Some(SyncPlan {
            actions: Vec::new(),
        });
        sync.last_report = Some(SyncReport {
            transferred_count: 1,
            deleted_count: 0,
            skipped_count: 2,
            bytes_transferred: 12,
            errors: Vec::new(),
        });
        sync.errors.push("sample warning".to_string());
        let md = sync.export_report_markdown();
        assert!(md.contains("Planned Actions: 0") && md.contains("Transferred: 1"));
        assert!(md.contains("sample warning"));

        let ok_link = NewItemModel {
            kind: NewItemKind::Symlink,
            name: "current".to_string(),
            symlink_target: "/releases/v1".to_string(),
            ..Default::default()
        };
        assert!(ok_link.validate().is_ok());
        let bad_link = NewItemModel {
            symlink_target: "   ".to_string(),
            ..ok_link
        };
        assert!(bad_link.validate().is_err());
        assert!(NewItemModel::default().validate().is_err());

        assert!(!RawCommandModel::default().running);
        assert_eq!(GoToFolderModel::default().target_pane, SelectedPane::Left);
        assert!(MoveFilesModel::default().source_paths.is_empty());

        let pw = PasswordPromptModel {
            password: "HIDDEN_PROMPT_PW".to_string(),
            ..Default::default()
        };
        assert!(!format!("{pw:?}").contains("HIDDEN_PROMPT_PW"));

        assert_eq!(
            parse_unknown_ssh_host_key_error(
                "Error: unknown SSH host key SHA256:xyz987 for sftp.example.test:2202 in check",
                "fallback",
                22,
            ),
            Some((
                "SHA256:xyz987".to_string(),
                "sftp.example.test".to_string(),
                2202,
            ))
        );
        assert_eq!(
            parse_unknown_ssh_host_key_error(
                "REMOTE HOST IDENTIFICATION HAS CHANGED for sftp.example.test",
                "fallback",
                22,
            ),
            None
        );
        assert_eq!(
            parse_unknown_ssh_host_key_error("unknown SSH host key SHA256: bad", "h", 22),
            None
        );
    }
}
