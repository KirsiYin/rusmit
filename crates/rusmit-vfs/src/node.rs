use crate::path::VfsPath;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Folder,
    Alias,
    SmartFolder,
    File,
}

impl NodeKind {
    pub fn is_folder_like(self) -> bool {
        matches!(self, NodeKind::Folder | NodeKind::SmartFolder)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictMode {
    Ask,
    Overwrite,
    Resume,
    Skip,
    KeepBoth,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilePermissions {
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub owner: Option<String>,
    pub group: Option<String>,
    pub s3_acl: Option<String>,
}

impl Default for FilePermissions {
    fn default() -> Self {
        Self {
            mode: Some(0o644),
            uid: None,
            gid: None,
            owner: None,
            group: None,
            s3_acl: None,
        }
    }
}

impl FilePermissions {
    pub fn octal_mode(&self) -> Option<String> {
        self.mode.map(|m| format!("{:04o}", m & 0o7777))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsNode {
    pub name: String,
    pub path: VfsPath,
    pub kind: NodeKind,
    pub size_bytes: u64,
    pub modified_at: Option<DateTime<Utc>>,
    pub permissions: FilePermissions,
    pub symlink_target: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extended_attributes: BTreeMap<String, String>,
}

impl VfsNode {
    pub fn new(name: impl Into<String>, path: VfsPath, kind: NodeKind, size_bytes: u64) -> Self {
        Self {
            name: name.into(),
            path,
            kind,
            size_bytes,
            modified_at: None,
            permissions: FilePermissions::default(),
            symlink_target: None,
            extended_attributes: BTreeMap::new(),
        }
    }

    pub fn compare_folders_first(a: &Self, b: &Self) -> Ordering {
        match (a.kind.is_folder_like(), b.kind.is_folder_like()) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            _ => a
                .name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
                .then_with(|| a.name.cmp(&b.name)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn node_kind_permissions_and_sort_comparators_matrix() {
        let kind_cases = [
            (NodeKind::Folder, true),
            (NodeKind::SmartFolder, true),
            (NodeKind::Alias, false),
            (NodeKind::File, false),
        ];
        let mut checked = 0usize;
        for (kind, expected_folder_like) in &kind_cases {
            assert_eq!(kind.is_folder_like(), *expected_folder_like);
            checked += 1;
        }
        assert_eq!(checked, kind_cases.len());
        assert!(NodeKind::Folder < NodeKind::File);

        assert_eq!(
            FilePermissions::default().octal_mode().as_deref(),
            Some("0644")
        );
        let setuid = FilePermissions {
            mode: Some(0o104755),
            ..FilePermissions::default()
        };
        assert_eq!(setuid.octal_mode().as_deref(), Some("4755"));
        let no_mode = FilePermissions {
            mode: None,
            ..FilePermissions::default()
        };
        assert_eq!(no_mode.octal_mode(), None);

        let t1 = Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).unwrap();
        let t2 = Utc.with_ymd_and_hms(2025, 6, 1, 0, 0, 0).unwrap();
        let mk = |name: &str, kind: NodeKind, size: u64, ts: Option<DateTime<Utc>>| {
            let mut n = VfsNode::new(
                name,
                VfsPath::parse(&format!("/{name}")).expect("valid path"),
                kind,
                size,
            );
            n.modified_at = ts;
            n
        };

        let mut nodes = [
            mk("zeta.txt", NodeKind::File, 400, Some(t2)),
            mk("alpha.txt", NodeKind::File, 50, Some(t1)),
            mk("Alpha.txt", NodeKind::Alias, 12, None),
            mk("src", NodeKind::Folder, 0, Some(t2)),
            mk("BucketShare", NodeKind::SmartFolder, 0, Some(t1)),
        ];

        // Folders/SmartFolders first, then case-insensitive name with exact-case tiebreaker
        nodes.sort_by(VfsNode::compare_folders_first);
        let asc_names: Vec<&str> = nodes.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(
            asc_names,
            vec!["BucketShare", "src", "Alpha.txt", "alpha.txt", "zeta.txt"]
        );

        // Descending comparator & secondary sort dimensions (Size, Modified, Kind)
        nodes.sort_by(|a, b| VfsNode::compare_folders_first(a, b).reverse());
        assert_eq!(nodes[0].name, "zeta.txt");
        assert_eq!(nodes[4].name, "BucketShare");

        nodes.sort_by_key(|n| n.size_bytes);
        assert_eq!(nodes.last().map(|n| n.size_bytes), Some(400));
        nodes.sort_by_key(|n| std::cmp::Reverse(n.modified_at));
        assert_eq!(nodes[0].modified_at, Some(t2));
        nodes.sort_by_key(|n| n.kind);
        assert_eq!(nodes[0].kind, NodeKind::Folder);
        assert_eq!(nodes.last().map(|n| n.kind), Some(NodeKind::File));
    }
}
