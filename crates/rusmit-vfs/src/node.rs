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

    #[test]
    fn folders_sort_above_files_ascending() {
        let mut nodes = [
            VfsNode::new(
                "zeta.txt",
                VfsPath::parse("/zeta.txt").expect("valid path"),
                NodeKind::File,
                10,
            ),
            VfsNode::new(
                "alpha.txt",
                VfsPath::parse("/alpha.txt").expect("valid path"),
                NodeKind::File,
                5,
            ),
            VfsNode::new(
                "src",
                VfsPath::parse("/src").expect("valid path"),
                NodeKind::Folder,
                0,
            ),
            VfsNode::new(
                "Assets",
                VfsPath::parse("/Assets").expect("valid path"),
                NodeKind::Folder,
                0,
            ),
        ];

        nodes.sort_by(VfsNode::compare_folders_first);
        let names: Vec<&str> = nodes.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, vec!["Assets", "src", "alpha.txt", "zeta.txt"]);
    }
}
