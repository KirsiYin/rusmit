use crate::node::{ConflictMode, FilePermissions, NodeKind, VfsNode};
use crate::path::VfsPath;
use async_trait::async_trait;
use rusmit_core::archive::{AesStrength, LocalZipArchiveService};
use rusmit_core::{CancellationToken, RusmitError, RusmitResult};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use uuid::Uuid;

pub fn unique_keep_both_name(desired: &str, existing: &HashSet<String>) -> String {
    if !existing.contains(desired) {
        return desired.to_string();
    }
    let (stem, ext) = match desired.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s, Some(e)),
        _ => (desired, None),
    };
    for idx in 2..=10_000 {
        let candidate = match ext {
            Some(e) => format!("{stem} {idx}.{e}"),
            None => format!("{stem} {idx}"),
        };
        if !existing.contains(&candidate) {
            return candidate;
        }
    }
    format!("{desired}.copy")
}

pub fn validate_archive_destination_name(name: &str) -> RusmitResult<()> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(RusmitError::invalid_path(
            "archive destination name must be a non-empty filename without separators",
        ));
    }
    Ok(())
}

#[async_trait]
pub trait LocalFileManager: Send + Sync {
    async fn list_dir(&self, path: &Path, cancel: &CancellationToken)
    -> RusmitResult<Vec<VfsNode>>;
    async fn copy_with_conflict(
        &self,
        sources: &[&Path],
        dest_dir: &Path,
        conflict: ConflictMode,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<VfsNode>>;
    async fn delete_nodes(&self, paths: &[&Path], cancel: &CancellationToken) -> RusmitResult<()>;
    async fn change_attributes(
        &self,
        paths: &[&Path],
        perms: &FilePermissions,
        recursive: bool,
        cancel: &CancellationToken,
    ) -> RusmitResult<()>;
    async fn archive_nodes(
        &self,
        sources: &[&Path],
        dest_dir: &Path,
        archive_name: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<VfsNode>;
}

#[derive(Debug, Clone, Default)]
pub struct LocalFsOptions {
    pub trash_root_override: Option<PathBuf>,
}

pub type LocalConflictCallback = Arc<dyn Fn(&Path) -> ConflictMode + Send + Sync>;

#[derive(Clone, Default)]
pub struct ConfiguredLocalFsClient {
    options: LocalFsOptions,
    conflict_resolver: Option<LocalConflictCallback>,
}

impl std::fmt::Debug for ConfiguredLocalFsClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfiguredLocalFsClient")
            .field("options", &self.options)
            .field("has_conflict_resolver", &self.conflict_resolver.is_some())
            .finish()
    }
}

impl ConfiguredLocalFsClient {
    pub fn new(options: LocalFsOptions) -> Self {
        Self {
            options,
            conflict_resolver: None,
        }
    }

    pub fn with_conflict_resolver(mut self, resolver: LocalConflictCallback) -> Self {
        self.conflict_resolver = Some(resolver);
        self
    }

    pub fn options(&self) -> &LocalFsOptions {
        &self.options
    }

    pub async fn trash_nodes(
        &self,
        paths: &[&Path],
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<PathBuf>> {
        let trash_dir = match &self.options.trash_root_override {
            Some(dir) => dir.clone(),
            None => default_user_trash_dir()?,
        };
        trash_nodes_to_impl(paths, &trash_dir, cancel).await
    }

    pub async fn trash_nodes_to(
        &self,
        paths: &[&Path],
        trash_dir: &Path,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<PathBuf>> {
        trash_nodes_to_impl(paths, trash_dir, cancel).await
    }

    pub async fn create_symlink(
        &self,
        link_path: &Path,
        target: &Path,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        create_symlink_impl(link_path, target, cancel).await
    }

    pub async fn resolve_symlink(
        &self,
        link_path: &Path,
        cancel: &CancellationToken,
    ) -> RusmitResult<PathBuf> {
        resolve_symlink_impl(link_path, cancel).await
    }

    pub async fn stat_path(
        &self,
        path: &Path,
        cancel: &CancellationToken,
    ) -> RusmitResult<VfsNode> {
        stat_path_impl(path, cancel).await
    }

    pub async fn copy_file_or_dir_to(
        &self,
        src: &Path,
        dest: &Path,
        conflict: ConflictMode,
        cancel: &CancellationToken,
    ) -> RusmitResult<Option<VfsNode>> {
        copy_entry_recursive(src, dest, conflict, self.conflict_resolver.as_ref(), cancel).await
    }
}

#[derive(Debug, Default, Clone)]
pub struct LocalFsClient;

impl LocalFsClient {
    fn as_configured() -> ConfiguredLocalFsClient {
        ConfiguredLocalFsClient::default()
    }

    pub async fn trash_nodes_to(
        &self,
        paths: &[&Path],
        trash_dir: &Path,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<PathBuf>> {
        Self::as_configured()
            .trash_nodes_to(paths, trash_dir, cancel)
            .await
    }

    pub async fn trash_nodes(
        &self,
        paths: &[&Path],
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<PathBuf>> {
        Self::as_configured().trash_nodes(paths, cancel).await
    }

    pub async fn create_symlink(
        &self,
        link_path: &Path,
        target: &Path,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        Self::as_configured()
            .create_symlink(link_path, target, cancel)
            .await
    }

    pub async fn resolve_symlink(
        &self,
        link_path: &Path,
        cancel: &CancellationToken,
    ) -> RusmitResult<PathBuf> {
        Self::as_configured()
            .resolve_symlink(link_path, cancel)
            .await
    }

    pub async fn stat_path(
        &self,
        path: &Path,
        cancel: &CancellationToken,
    ) -> RusmitResult<VfsNode> {
        Self::as_configured().stat_path(path, cancel).await
    }

    pub async fn copy_file_or_dir_to(
        &self,
        src: &Path,
        dest: &Path,
        conflict: ConflictMode,
        cancel: &CancellationToken,
    ) -> RusmitResult<Option<VfsNode>> {
        Self::as_configured()
            .copy_file_or_dir_to(src, dest, conflict, cancel)
            .await
    }
}

#[async_trait]
impl LocalFileManager for LocalFsClient {
    async fn list_dir(
        &self,
        path: &Path,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<VfsNode>> {
        Self::as_configured().list_dir(path, cancel).await
    }

    async fn copy_with_conflict(
        &self,
        sources: &[&Path],
        dest_dir: &Path,
        conflict: ConflictMode,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<VfsNode>> {
        Self::as_configured()
            .copy_with_conflict(sources, dest_dir, conflict, cancel)
            .await
    }

    async fn delete_nodes(&self, paths: &[&Path], cancel: &CancellationToken) -> RusmitResult<()> {
        Self::as_configured().delete_nodes(paths, cancel).await
    }

    async fn change_attributes(
        &self,
        paths: &[&Path],
        perms: &FilePermissions,
        recursive: bool,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        Self::as_configured()
            .change_attributes(paths, perms, recursive, cancel)
            .await
    }

    async fn archive_nodes(
        &self,
        sources: &[&Path],
        dest_dir: &Path,
        archive_name: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<VfsNode> {
        Self::as_configured()
            .archive_nodes(sources, dest_dir, archive_name, cancel)
            .await
    }
}

#[async_trait]
impl LocalFileManager for ConfiguredLocalFsClient {
    async fn list_dir(
        &self,
        path: &Path,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<VfsNode>> {
        list_dir_impl(path, cancel).await
    }

    async fn copy_with_conflict(
        &self,
        sources: &[&Path],
        dest_dir: &Path,
        conflict: ConflictMode,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<VfsNode>> {
        copy_with_conflict_impl(
            sources,
            dest_dir,
            conflict,
            self.conflict_resolver.as_ref(),
            cancel,
        )
        .await
    }

    async fn delete_nodes(&self, paths: &[&Path], cancel: &CancellationToken) -> RusmitResult<()> {
        delete_nodes_impl(paths, cancel).await
    }

    async fn change_attributes(
        &self,
        paths: &[&Path],
        perms: &FilePermissions,
        recursive: bool,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        change_attributes_impl(paths, perms, recursive, cancel).await
    }

    async fn archive_nodes(
        &self,
        sources: &[&Path],
        dest_dir: &Path,
        archive_name: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<VfsNode> {
        archive_nodes_impl(sources, dest_dir, archive_name, cancel).await
    }
}

fn default_user_trash_dir() -> RusmitResult<PathBuf> {
    let home = std::env::var_os("HOME").ok_or_else(|| {
        RusmitError::configuration_invalid("HOME environment variable is not set for Trash")
    })?;
    Ok(PathBuf::from(home).join(".Trash"))
}

async fn metadata_to_vfs_node(path: &Path, meta: &std::fs::Metadata) -> RusmitResult<VfsNode> {
    let is_symlink = meta.file_type().is_symlink();
    let kind = if is_symlink {
        NodeKind::Alias
    } else if meta.is_dir() {
        NodeKind::Folder
    } else {
        NodeKind::File
    };
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "/".to_string());
    let vfs_path = VfsPath::parse(&path.to_string_lossy())?;
    let mut node = VfsNode::new(name, vfs_path, kind, meta.len());
    node.modified_at = meta.modified().ok().map(Into::into);

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        node.permissions.mode = Some(meta.mode() & 0o7777);
        node.permissions.uid = Some(meta.uid());
        node.permissions.gid = Some(meta.gid());
    }

    if is_symlink {
        node.symlink_target = tokio::fs::read_link(path)
            .await
            .ok()
            .map(|t| t.to_string_lossy().into_owned());
    }

    Ok(node)
}

async fn stat_path_impl(path: &Path, cancel: &CancellationToken) -> RusmitResult<VfsNode> {
    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("local stat_path cancelled"));
    }
    let meta = tokio::fs::symlink_metadata(path).await?;
    metadata_to_vfs_node(path, &meta).await
}

async fn list_dir_impl(path: &Path, cancel: &CancellationToken) -> RusmitResult<Vec<VfsNode>> {
    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("local list_dir cancelled"));
    }
    let mut read_dir = tokio::fs::read_dir(path).await?;
    let mut nodes = Vec::new();
    while let Some(entry) = read_dir.next_entry().await? {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("local list_dir cancelled"));
        }
        let entry_path = entry.path();
        let meta = tokio::fs::symlink_metadata(&entry_path).await?;
        nodes.push(metadata_to_vfs_node(&entry_path, &meta).await?);
    }
    nodes.sort_by(VfsNode::compare_folders_first);
    Ok(nodes)
}

async fn delete_nodes_impl(paths: &[&Path], cancel: &CancellationToken) -> RusmitResult<()> {
    for p in paths {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("local delete cancelled"));
        }
        let meta = tokio::fs::symlink_metadata(p).await?;
        if meta.is_dir() {
            tokio::fs::remove_dir_all(p).await?;
        } else {
            tokio::fs::remove_file(p).await?;
        }
    }
    Ok(())
}

async fn existing_names_in_dir(dir: &Path) -> RusmitResult<HashSet<String>> {
    let mut set = HashSet::new();
    if !dir.exists() {
        return Ok(set);
    }
    let mut rd = tokio::fs::read_dir(dir).await?;
    while let Some(entry) = rd.next_entry().await? {
        set.insert(entry.file_name().to_string_lossy().into_owned());
    }
    Ok(set)
}

struct PartFileCleanup {
    path: PathBuf,
    armed: bool,
}

impl PartFileCleanup {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PartFileCleanup {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

async fn copy_file_staged(
    src: &Path,
    dest: &Path,
    resume_from: Option<u64>,
    cancel: &CancellationToken,
) -> RusmitResult<()> {
    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("local copy cancelled"));
    }

    if let Some(offset) = resume_from {
        let src_meta = tokio::fs::metadata(src).await?;
        let src_len = src_meta.len();
        if offset >= src_len {
            return Ok(());
        }
        let mut src_file = tokio::fs::File::open(src).await?;
        src_file.seek(std::io::SeekFrom::Start(offset)).await?;
        let mut dest_file = tokio::fs::OpenOptions::new()
            .write(true)
            .append(true)
            .open(dest)
            .await?;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("local resume copy cancelled"));
            }
            let n = src_file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            dest_file.write_all(&buf[..n]).await?;
        }
        dest_file.flush().await?;
        dest_file.sync_all().await?;
        return Ok(());
    }

    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    tokio::fs::create_dir_all(parent).await?;
    let part_path = parent.join(format!(".rusmit_part_{}", Uuid::new_v4()));
    let mut part_guard = PartFileCleanup::new(part_path.clone());

    {
        let mut src_file = tokio::fs::File::open(src).await?;
        let mut part_file = tokio::fs::File::create(&part_path).await?;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("local copy cancelled"));
            }
            let n = src_file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            part_file.write_all(&buf[..n]).await?;
        }
        part_file.flush().await?;
        part_file.sync_all().await?;
    }

    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("local copy cancelled"));
    }
    tokio::fs::rename(&part_path, dest).await?;
    part_guard.disarm();
    Ok(())
}

async fn resolve_existing_destination(
    dest: &Path,
    conflict: ConflictMode,
    resolver: Option<&LocalConflictCallback>,
) -> RusmitResult<Option<(ConflictMode, PathBuf)>> {
    let mut effective_mode = conflict;
    if matches!(effective_mode, ConflictMode::Ask) {
        if let Some(cb) = resolver {
            effective_mode = cb(dest);
        } else {
            return Err(RusmitError::already_exists(format!(
                "destination already exists: {}",
                dest.display()
            )));
        }
    }
    match effective_mode {
        ConflictMode::Ask => Err(RusmitError::already_exists(format!(
            "destination already exists: {}",
            dest.display()
        ))),
        ConflictMode::Skip => Ok(None),
        ConflictMode::KeepBoth => {
            let parent = dest
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let existing = existing_names_in_dir(parent).await?;
            let desired = dest
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "copy".to_string());
            let unique = unique_keep_both_name(&desired, &existing);
            Ok(Some((effective_mode, parent.join(unique))))
        }
        ConflictMode::Overwrite | ConflictMode::Resume => {
            Ok(Some((effective_mode, dest.to_path_buf())))
        }
    }
}

async fn copy_entry_recursive(
    src: &Path,
    dest: &Path,
    conflict: ConflictMode,
    resolver: Option<&LocalConflictCallback>,
    cancel: &CancellationToken,
) -> RusmitResult<Option<VfsNode>> {
    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("local copy cancelled"));
    }

    let src_meta = tokio::fs::symlink_metadata(src).await?;
    let dest_exists = tokio::fs::symlink_metadata(dest).await.is_ok();
    let (effective_mode, target_dest) = if dest_exists {
        let Some(resolved) = resolve_existing_destination(dest, conflict, resolver).await? else {
            return Ok(None);
        };
        resolved
    } else {
        (conflict, dest.to_path_buf())
    };

    if src_meta.file_type().is_symlink() {
        let link_target = tokio::fs::read_link(src).await?;
        if tokio::fs::symlink_metadata(&target_dest).await.is_ok() {
            let _ = tokio::fs::remove_file(&target_dest).await;
        }
        create_symlink_impl(&target_dest, &link_target, cancel).await?;
        return Ok(Some(stat_path_impl(&target_dest, cancel).await?));
    }

    if src_meta.is_dir() {
        tokio::fs::create_dir_all(&target_dest).await?;
        let mut rd = tokio::fs::read_dir(src).await?;
        let mut stack = Vec::new();
        while let Some(entry) = rd.next_entry().await? {
            stack.push(entry.path());
        }
        for child_src in stack {
            let child_name = child_src
                .file_name()
                .ok_or_else(|| RusmitError::invalid_path("invalid child path"))?;
            let child_dest = target_dest.join(child_name);
            Box::pin(copy_entry_recursive(
                &child_src,
                &child_dest,
                conflict,
                resolver,
                cancel,
            ))
            .await?;
        }
        return Ok(Some(stat_path_impl(&target_dest, cancel).await?));
    }

    let resume_offset = if dest_exists && matches!(effective_mode, ConflictMode::Resume) {
        Some(tokio::fs::metadata(&target_dest).await?.len())
    } else {
        None
    };

    copy_file_staged(src, &target_dest, resume_offset, cancel).await?;
    Ok(Some(stat_path_impl(&target_dest, cancel).await?))
}

async fn copy_with_conflict_impl(
    sources: &[&Path],
    dest_dir: &Path,
    conflict: ConflictMode,
    resolver: Option<&LocalConflictCallback>,
    cancel: &CancellationToken,
) -> RusmitResult<Vec<VfsNode>> {
    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("local copy cancelled"));
    }
    tokio::fs::create_dir_all(dest_dir).await?;
    let mut copied = Vec::new();
    for src in sources {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("local copy cancelled"));
        }
        let name = src
            .file_name()
            .ok_or_else(|| RusmitError::invalid_path("source path has no filename"))?;
        let dest = dest_dir.join(name);
        if let Some(node) = copy_entry_recursive(src, &dest, conflict, resolver, cancel).await? {
            copied.push(node);
        }
    }
    Ok(copied)
}

async fn change_attributes_single(
    path: &Path,
    perms: &FilePermissions,
    recursive: bool,
    cancel: &CancellationToken,
) -> RusmitResult<()> {
    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("local change_attributes cancelled"));
    }
    let meta = tokio::fs::symlink_metadata(path).await?;
    if !meta.file_type().is_symlink() {
        #[cfg(unix)]
        if let Some(mode) = perms.mode {
            use std::os::unix::fs::PermissionsExt;
            let p = std::fs::Permissions::from_mode(mode & 0o7777);
            tokio::fs::set_permissions(path, p).await?;
        }
        if recursive && meta.is_dir() {
            let mut rd = tokio::fs::read_dir(path).await?;
            while let Some(entry) = rd.next_entry().await? {
                Box::pin(change_attributes_single(&entry.path(), perms, true, cancel)).await?;
            }
        }
    }
    Ok(())
}

async fn change_attributes_impl(
    paths: &[&Path],
    perms: &FilePermissions,
    recursive: bool,
    cancel: &CancellationToken,
) -> RusmitResult<()> {
    for p in paths {
        change_attributes_single(p, perms, recursive, cancel).await?;
    }
    Ok(())
}

async fn archive_nodes_impl(
    sources: &[&Path],
    dest_dir: &Path,
    archive_name: &str,
    cancel: &CancellationToken,
) -> RusmitResult<VfsNode> {
    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("local archive cancelled"));
    }
    validate_archive_destination_name(archive_name)?;
    tokio::fs::create_dir_all(dest_dir).await?;
    let mut pairs = Vec::with_capacity(sources.len());
    for src in sources {
        let name = src
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| RusmitError::invalid_path("source path has no filename"))?;
        pairs.push((*src, name));
    }
    let archive_path = dest_dir.join(archive_name);
    let zip_svc = LocalZipArchiveService::new();
    zip_svc
        .create_from_paths(&archive_path, &pairs, None, AesStrength::None, cancel)
        .await?;
    stat_path_impl(&archive_path, cancel).await
}

async fn trash_nodes_to_impl(
    paths: &[&Path],
    trash_dir: &Path,
    cancel: &CancellationToken,
) -> RusmitResult<Vec<PathBuf>> {
    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("local trash cancelled"));
    }
    tokio::fs::create_dir_all(trash_dir).await?;
    let mut moved = Vec::with_capacity(paths.len());
    for p in paths {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("local trash cancelled"));
        }
        let _ = tokio::fs::symlink_metadata(p).await?;
        let desired = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| RusmitError::invalid_path("path has no filename"))?;
        let existing = existing_names_in_dir(trash_dir).await?;
        let target_name = unique_keep_both_name(&desired, &existing);
        let dest = trash_dir.join(target_name);
        match tokio::fs::rename(p, &dest).await {
            Ok(()) => {}
            Err(_) => {
                // Fallback across filesystems: staged copy + delete
                copy_entry_recursive(p, &dest, ConflictMode::Overwrite, None, cancel).await?;
                delete_nodes_impl(&[*p], cancel).await?;
            }
        }
        moved.push(dest);
    }
    Ok(moved)
}

async fn create_symlink_impl(
    link_path: &Path,
    target: &Path,
    cancel: &CancellationToken,
) -> RusmitResult<()> {
    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("create_symlink cancelled"));
    }
    #[cfg(unix)]
    {
        tokio::fs::symlink(target, link_path).await?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (link_path, target);
        Err(RusmitError::unsupported(
            "symlinks are only supported on unix platforms",
        ))
    }
}

async fn resolve_symlink_impl(
    link_path: &Path,
    cancel: &CancellationToken,
) -> RusmitResult<PathBuf> {
    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("resolve_symlink cancelled"));
    }
    let meta = tokio::fs::symlink_metadata(link_path).await?;
    if !meta.file_type().is_symlink() {
        return Err(RusmitError::invalid_path(format!(
            "path is not a symlink: {}",
            link_path.display()
        )));
    }
    let target = tokio::fs::read_link(link_path).await?;
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusmit_core::ErrorKind;

    #[test]
    fn keep_both_naming_and_archive_destination_validation_matrix() {
        let existing = HashSet::from([
            "report.pdf".to_string(),
            "report 2.pdf".to_string(),
            "README".to_string(),
            ".env".to_string(),
        ]);
        let name_cases = [
            ("fresh.txt", "fresh.txt"),
            ("report.pdf", "report 3.pdf"),
            ("README", "README 2"),
            (".env", ".env 2"),
        ];
        let mut checked = 0usize;
        for (desired, expected) in &name_cases {
            let actual = unique_keep_both_name(desired, &existing);
            assert_eq!(actual, *expected);
            assert!(!existing.contains(&actual));
            checked += 1;
        }
        assert_eq!(checked, name_cases.len());

        assert!(validate_archive_destination_name("backup.zip").is_ok());
        for bad in [
            "",
            "   ",
            "../evil.zip",
            "sub/pack.zip",
            "win\\pack.zip",
            "a\0b.zip",
        ] {
            let err = validate_archive_destination_name(bad).expect_err("bad archive name");
            assert_eq!(err.kind, ErrorKind::InvalidPath);
        }
    }

    #[tokio::test]
    async fn copy_file_or_dir_to_conflict_modes_resolver_and_resume_matrix() {
        let root = std::env::temp_dir().join(format!("rusmit_vfs_copy_{}", Uuid::new_v4()));
        let src_dir = root.join("src_tree");
        let dst_dir = root.join("dst");
        std::fs::create_dir_all(src_dir.join("nested")).expect("src_tree");
        std::fs::create_dir_all(&dst_dir).expect("dst");

        let src_file = src_dir.join("data.txt");
        std::fs::write(&src_file, b"hello world!").expect("write src");
        std::fs::write(src_dir.join("nested/leaf.txt"), b"leaf-bytes").expect("write leaf");

        let client = LocalFsClient;
        let cancel = CancellationToken::new();

        let tree_dest = dst_dir.join("copied_tree");
        let tree_node = client
            .copy_file_or_dir_to(&src_dir, &tree_dest, ConflictMode::Overwrite, &cancel)
            .await
            .expect("copy dir tree")
            .expect("dir node");
        assert_eq!(tree_node.kind, NodeKind::Folder);
        let leaf = client
            .stat_path(&tree_dest.join("nested/leaf.txt"), &cancel)
            .await
            .unwrap();
        assert_eq!(leaf.size_bytes, 10);

        let target_file = dst_dir.join("data.txt");
        let initial = client
            .copy_file_or_dir_to(&src_file, &target_file, ConflictMode::Overwrite, &cancel)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(initial.name, "data.txt");
        assert_eq!(
            client
                .copy_file_or_dir_to(&src_file, &target_file, ConflictMode::Ask, &cancel)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::AlreadyExists
        );

        std::fs::write(&target_file, b"untouched").expect("seed skip");
        assert!(
            client
                .copy_file_or_dir_to(&src_file, &target_file, ConflictMode::Skip, &cancel)
                .await
                .expect("skip")
                .is_none()
        );
        assert_eq!(std::fs::read(&target_file).expect("read"), b"untouched");

        let kept = client
            .copy_file_or_dir_to(&src_file, &target_file, ConflictMode::KeepBoth, &cancel)
            .await
            .expect("keep both")
            .expect("kept node");
        assert_eq!(kept.name, "data 2.txt");

        std::fs::write(&target_file, b"hello ").expect("partial");
        client
            .copy_with_conflict(
                &[src_file.as_path()],
                &dst_dir,
                ConflictMode::Resume,
                &cancel,
            )
            .await
            .expect("resume partial");
        assert_eq!(
            std::fs::read(&target_file).expect("resumed"),
            b"hello world!"
        );

        // Resume when destination is already >= source length is a safe no-op
        client
            .copy_file_or_dir_to(&src_file, &target_file, ConflictMode::Resume, &cancel)
            .await
            .expect("resume full");
        assert_eq!(
            std::fs::read(&target_file).expect("still intact"),
            b"hello world!"
        );

        // ConfiguredLocalFsClient custom LocalConflictCallback resolves ConflictMode::Ask -> KeepBoth
        let resolver: LocalConflictCallback = Arc::new(|_| ConflictMode::KeepBoth);
        let configured = ConfiguredLocalFsClient::new(LocalFsOptions::default())
            .with_conflict_resolver(resolver);
        assert!(format!("{configured:?}").contains("has_conflict_resolver: true"));
        let cb_node = configured
            .copy_file_or_dir_to(&src_file, &target_file, ConflictMode::Ask, &cancel)
            .await
            .expect("callback resolves Ask")
            .expect("kept 3");
        assert_eq!(cb_node.name, "data 3.txt");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn symlinks_chmod_archive_unarchive_trash_nodes_to_and_errors_matrix() {
        let root = std::env::temp_dir().join(format!("rusmit_vfs_ops_{}", Uuid::new_v4()));
        let sub = root.join("sub");
        let trash_a = root.join("trash_a");
        let trash_b = root.join("trash_b");
        std::fs::create_dir_all(&sub).expect("sub");

        let f1 = root.join("a.txt");
        let f2 = sub.join("b.txt");
        std::fs::write(&f1, b"alpha").expect("f1");
        std::fs::write(&f2, b"beta").expect("f2");

        let client = ConfiguredLocalFsClient::new(LocalFsOptions {
            trash_root_override: Some(trash_a.clone()),
        });
        assert_eq!(
            client.options().trash_root_override.as_ref(),
            Some(&trash_a)
        );
        let plain = LocalFsClient;
        let cancel = CancellationToken::new();

        let link = root.join("a.link");
        plain
            .create_symlink(&link, &f1, &cancel)
            .await
            .expect("symlink");
        assert_eq!(
            client
                .resolve_symlink(&link, &cancel)
                .await
                .expect("resolve"),
            f1
        );
        assert_eq!(
            plain.resolve_symlink(&f1, &cancel).await.unwrap_err().kind,
            ErrorKind::InvalidPath
        );
        let link_copy = root.join("a_copy.link");
        let link_node = plain
            .copy_file_or_dir_to(&link, &link_copy, ConflictMode::Overwrite, &cancel)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(link_node.kind, NodeKind::Alias);
        assert_eq!(
            client.stat_path(&link, &cancel).await.unwrap().kind,
            NodeKind::Alias
        );

        let listed = plain.list_dir(&root, &cancel).await.expect("list");
        assert!(
            listed
                .iter()
                .any(|n| n.name == "sub" && n.kind == NodeKind::Folder)
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = FilePermissions {
                mode: Some(0o750),
                ..FilePermissions::default()
            };
            plain
                .change_attributes(&[sub.as_path()], &perms, true, &cancel)
                .await
                .expect("chmod");
            assert_eq!(
                std::fs::metadata(&f2).expect("m").permissions().mode() & 0o777,
                0o750
            );
        }

        // Archive + unarchive roundtrip
        let archived = plain
            .archive_nodes(&[f1.as_path(), sub.as_path()], &root, "pack.zip", &cancel)
            .await
            .expect("archive");
        assert_eq!(archived.name, "pack.zip");
        let unarchived_dir = root.join("unpacked");
        let extracted = LocalZipArchiveService::new()
            .extract_all(&root.join("pack.zip"), &unarchived_dir, None, &cancel)
            .await
            .expect("unarchive");
        assert!(!extracted.is_empty());
        assert_eq!(
            std::fs::read(unarchived_dir.join("sub/b.txt")).expect("b"),
            b"beta"
        );

        // trash_nodes (configured override) + trash_nodes_to (collision KeepBoth on both clients)
        let t1 = client
            .trash_nodes(&[f1.as_path()], &cancel)
            .await
            .expect("trash override");
        assert_eq!(t1.len(), 1);
        assert!(t1[0].starts_with(&trash_a));

        let dup1 = root.join("dup.txt");
        std::fs::write(&dup1, b"1").expect("dup1");
        let m1 = plain
            .trash_nodes_to(&[dup1.as_path()], &trash_b, &cancel)
            .await
            .expect("t_to 1");
        std::fs::write(&dup1, b"2").expect("dup2");
        let m2 = client
            .trash_nodes_to(&[dup1.as_path()], &trash_b, &cancel)
            .await
            .expect("t_to 2");
        assert_eq!(m1[0].file_name().unwrap(), "dup.txt");
        assert_eq!(m2[0].file_name().unwrap(), "dup 2.txt");

        // Delete nodes (file + directory) and missing-path / pre-cancelled error handling
        plain
            .delete_nodes(&[link_copy.as_path(), unarchived_dir.as_path()], &cancel)
            .await
            .expect("del");
        assert!(!unarchived_dir.exists());
        assert_eq!(
            plain
                .delete_nodes(&[root.join("missing.nope").as_path()], &cancel)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::NotFound
        );
        assert_eq!(
            plain
                .stat_path(&root.join("missing.nope"), &cancel)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::NotFound
        );

        let pre = CancellationToken::new();
        pre.cancel();
        assert_eq!(
            plain.list_dir(&root, &pre).await.unwrap_err().kind,
            ErrorKind::Cancelled
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
