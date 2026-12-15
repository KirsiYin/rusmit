use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use rusmit_core::{
    CancellationToken, ErrorKind, RusmitError, RusmitResult, SkipDecision, SkipPredicate, SkipRule,
};
use rusmit_protocols::connection::{DefaultStreamingAdapter, RemoteConnection, TransferRequest};
use rusmit_queue::ConflictResolver;
use rusmit_vfs::{
    ChecksumAlgorithm, ChecksumWriter, ConflictMode, LocalFileManager, LocalFsClient, NodeKind,
    VfsNode, VfsPath, hash_async_reader, unique_keep_both_name,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

pub const DEFAULT_MODTIME_TOLERANCE_SECS: i64 = 2;
const STREAM_RELAY_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncDirection {
    LocalToRemote,
    RemoteToLocal,
    RemoteToRemote,
    Bidirectional,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComparisonCriterion {
    ModTime,
    Size,
    Checksum,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncOptions {
    pub direction: SyncDirection,
    pub criterion: ComparisonCriterion,
    pub delete_orphaned: bool,
    pub follow_symlinks: bool,
    pub time_offset_secs: i64,
    pub auto_detect_offset: bool,
    pub modified_since: Option<DateTime<Utc>>,
    pub dry_run: bool,
    pub skip_rules: Vec<SkipRule>,
}

impl Default for SyncOptions {
    fn default() -> Self {
        Self {
            direction: SyncDirection::LocalToRemote,
            criterion: ComparisonCriterion::ModTime,
            delete_orphaned: false,
            follow_symlinks: false,
            time_offset_secs: 0,
            auto_detect_offset: false,
            modified_since: None,
            dry_run: false,
            skip_rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum SyncAction {
    Transfer {
        source: VfsPath,
        destination: VfsPath,
        size_bytes: u64,
    },
    DeleteOrphan {
        target: VfsPath,
    },
    Skip {
        path: VfsPath,
        reason: String,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPlan {
    pub actions: Vec<SyncAction>,
}

impl SyncPlan {
    pub fn to_transfer_jobs(&self) -> Vec<rusmit_queue::TransferJob> {
        self.actions
            .iter()
            .filter_map(|action| match action {
                SyncAction::Transfer {
                    source,
                    destination,
                    ..
                } => Some(rusmit_queue::TransferJob::new(
                    source.clone(),
                    destination.clone(),
                )),
                _ => None,
            })
            .collect()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncReport {
    pub transferred_count: u64,
    pub deleted_count: u64,
    pub skipped_count: u64,
    pub bytes_transferred: u64,
    pub errors: Vec<String>,
}

#[async_trait]
pub trait SyncEngine: Send + Sync {
    async fn plan(
        &self,
        source_nodes: &[VfsNode],
        dest_nodes: &[VfsNode],
        options: &SyncOptions,
        cancel: &CancellationToken,
    ) -> RusmitResult<SyncPlan>;

    async fn execute(
        &self,
        plan: &SyncPlan,
        options: &SyncOptions,
        cancel: &CancellationToken,
    ) -> RusmitResult<SyncReport>;
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncConflictPolicy {
    #[default]
    NewerWins,
    PreferLeft,
    PreferRight,
    KeepBoth,
    Skip,
    FailOnConflict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncSnapshotEntry {
    pub relative_path: String,
    pub kind: NodeKind,
    pub size_bytes: u64,
    pub modified_at: Option<DateTime<Utc>>,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncSnapshot {
    pub captured_at: DateTime<Utc>,
    pub entries: BTreeMap<String, SyncSnapshotEntry>,
}

impl SyncSnapshot {
    pub fn from_nodes(
        nodes: &[VfsNode],
        root: Option<&VfsPath>,
        follow_symlinks: bool,
    ) -> RusmitResult<Self> {
        let mut entries = BTreeMap::new();
        for node in nodes {
            if node.kind.is_folder_like() {
                continue;
            }
            if node.kind == NodeKind::Alias && !follow_symlinks {
                continue;
            }
            let rel = normalize_relative_path(&node.path, root)?;
            if rel.is_empty() {
                continue;
            }
            entries.insert(
                rel.clone(),
                SyncSnapshotEntry {
                    relative_path: rel,
                    kind: node.kind,
                    size_bytes: node.size_bytes,
                    modified_at: node.modified_at,
                    sha256: extract_sha256(node),
                },
            );
        }
        Ok(Self {
            captured_at: Utc::now(),
            entries,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BidirectionalSyncOptions {
    pub base: SyncOptions,
    pub conflict_policy: SyncConflictPolicy,
    pub baseline: Option<SyncSnapshot>,
    pub delete_propagates: bool,
    pub modtime_tolerance_secs: i64,
}

impl Default for BidirectionalSyncOptions {
    fn default() -> Self {
        Self {
            base: SyncOptions {
                direction: SyncDirection::Bidirectional,
                ..SyncOptions::default()
            },
            conflict_policy: SyncConflictPolicy::NewerWins,
            baseline: None,
            delete_propagates: true,
            modtime_tolerance_secs: DEFAULT_MODTIME_TOLERANCE_SECS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum BidirectionalAction {
    LeftToRight {
        source: VfsPath,
        destination: VfsPath,
        size_bytes: u64,
    },
    RightToLeft {
        source: VfsPath,
        destination: VfsPath,
        size_bytes: u64,
    },
    DeleteLeft {
        target: VfsPath,
    },
    DeleteRight {
        target: VfsPath,
    },
    KeepBoth {
        left_path: VfsPath,
        right_path: VfsPath,
        left_copy_on_right: VfsPath,
        right_copy_on_left: VfsPath,
        left_size: u64,
        right_size: u64,
    },
    Conflict {
        relative_path: String,
        reason: String,
    },
    Skip {
        path: VfsPath,
        reason: String,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BidirectionalSyncPlan {
    pub actions: Vec<BidirectionalAction>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BidirectionalSyncReport {
    pub left_to_right_count: u64,
    pub right_to_left_count: u64,
    pub deleted_left_count: u64,
    pub deleted_right_count: u64,
    pub conflict_count: u64,
    pub skipped_count: u64,
    pub bytes_transferred: u64,
    pub errors: Vec<String>,
    pub updated_snapshot: Option<SyncSnapshot>,
}

#[derive(Clone)]
pub enum SyncEndpoint {
    Local {
        root: PathBuf,
    },
    Remote {
        connection: Arc<dyn RemoteConnection>,
        root: VfsPath,
    },
}

impl std::fmt::Debug for SyncEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Local { root } => f.debug_struct("Local").field("root", root).finish(),
            Self::Remote { connection, root } => f
                .debug_struct("Remote")
                .field("protocol", &connection.protocol())
                .field("root", root)
                .finish(),
        }
    }
}

impl SyncEndpoint {
    pub fn local(root: impl Into<PathBuf>) -> Self {
        Self::Local {
            root: resolve_local_path(&root.into()),
        }
    }

    pub fn remote(connection: Arc<dyn RemoteConnection>, root: VfsPath) -> Self {
        Self::Remote { connection, root }
    }

    pub fn root_vfs_path(&self) -> RusmitResult<VfsPath> {
        match self {
            Self::Local { root } => {
                let resolved = resolve_local_path(root);
                VfsPath::parse(&resolved.to_string_lossy())
            }
            Self::Remote { root, .. } => Ok(root.clone()),
        }
    }
}

#[derive(Clone)]
pub struct FolderSyncEngine {
    modtime_tolerance_secs: i64,
    conflict_mode: ConflictMode,
    bidirectional_conflict_policy: Option<SyncConflictPolicy>,
    conflict_resolver: Option<Arc<dyn ConflictResolver>>,
    source_endpoint: Option<SyncEndpoint>,
    dest_endpoint: Option<SyncEndpoint>,
}

impl std::fmt::Debug for FolderSyncEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FolderSyncEngine")
            .field("modtime_tolerance_secs", &self.modtime_tolerance_secs)
            .field("conflict_mode", &self.conflict_mode)
            .field(
                "bidirectional_conflict_policy",
                &self.bidirectional_conflict_policy,
            )
            .field("has_conflict_resolver", &self.conflict_resolver.is_some())
            .field("source_endpoint", &self.source_endpoint)
            .field("dest_endpoint", &self.dest_endpoint)
            .finish()
    }
}

impl Default for FolderSyncEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl FolderSyncEngine {
    pub fn new() -> Self {
        Self {
            modtime_tolerance_secs: DEFAULT_MODTIME_TOLERANCE_SECS,
            conflict_mode: ConflictMode::Overwrite,
            bidirectional_conflict_policy: None,
            conflict_resolver: None,
            source_endpoint: None,
            dest_endpoint: None,
        }
    }

    pub fn with_modtime_tolerance_secs(mut self, secs: i64) -> Self {
        self.modtime_tolerance_secs = secs.max(0);
        self
    }

    pub fn with_conflict_mode(mut self, mode: ConflictMode) -> Self {
        self.conflict_mode = mode;
        self
    }

    pub fn with_bidirectional_conflict_policy(mut self, policy: SyncConflictPolicy) -> Self {
        self.bidirectional_conflict_policy = Some(policy);
        self
    }

    fn effective_bidirectional_conflict_policy(&self) -> SyncConflictPolicy {
        if let Some(policy) = self.bidirectional_conflict_policy {
            return policy;
        }
        match self.conflict_mode {
            ConflictMode::KeepBoth => SyncConflictPolicy::KeepBoth,
            ConflictMode::Skip => SyncConflictPolicy::Skip,
            ConflictMode::Overwrite | ConflictMode::Resume | ConflictMode::Ask => {
                SyncConflictPolicy::NewerWins
            }
        }
    }

    pub fn with_conflict_resolver(mut self, resolver: Arc<dyn ConflictResolver>) -> Self {
        self.conflict_resolver = Some(resolver);
        self
    }

    pub fn with_endpoints(mut self, source: SyncEndpoint, destination: SyncEndpoint) -> Self {
        self.source_endpoint = Some(source);
        self.dest_endpoint = Some(destination);
        self
    }

    pub async fn sync_endpoints(
        &self,
        source: &SyncEndpoint,
        destination: &SyncEndpoint,
        options: &SyncOptions,
        cancel: &CancellationToken,
    ) -> RusmitResult<(SyncPlan, SyncReport)> {
        Box::pin(self.sync_endpoints_inner(source, destination, options, cancel)).await
    }

    async fn sync_endpoints_inner(
        &self,
        source: &SyncEndpoint,
        destination: &SyncEndpoint,
        options: &SyncOptions,
        cancel: &CancellationToken,
    ) -> RusmitResult<(SyncPlan, SyncReport)> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("folder sync cancelled"));
        }

        let mut src_nodes = collect_endpoint_tree(source, options.follow_symlinks, cancel).await?;
        let mut dst_nodes =
            collect_endpoint_tree(destination, options.follow_symlinks, cancel).await?;
        let src_root = source.root_vfs_path()?;
        let dst_root = destination.root_vfs_path()?;

        if options.criterion == ComparisonCriterion::Checksum {
            populate_missing_checksums(source, &mut src_nodes, cancel).await?;
            populate_missing_checksums(destination, &mut dst_nodes, cancel).await?;
        }

        let effective_options = resolve_effective_sync_options(
            options,
            &src_nodes,
            &dst_nodes,
            (&src_root, &dst_root),
            (source, destination),
            cancel,
        )
        .await?;

        if effective_options.direction == SyncDirection::Bidirectional {
            return self
                .sync_bidirectional_endpoints(
                    (&src_nodes, &dst_nodes),
                    (&src_root, &dst_root),
                    (source, destination),
                    &effective_options,
                    cancel,
                )
                .await;
        }

        let plan = self
            .plan_with_roots(
                &src_nodes,
                &dst_nodes,
                Some(&src_root),
                Some(&dst_root),
                &effective_options,
                cancel,
            )
            .await?;
        let report = self
            .execute_with_endpoints(&plan, &effective_options, source, destination, cancel)
            .await?;
        Ok((plan, report))
    }

    async fn sync_bidirectional_endpoints(
        &self,
        trees: (&[VfsNode], &[VfsNode]),
        roots: (&VfsPath, &VfsPath),
        endpoints: (&SyncEndpoint, &SyncEndpoint),
        effective_options: &SyncOptions,
        cancel: &CancellationToken,
    ) -> RusmitResult<(SyncPlan, SyncReport)> {
        let bi_opts = BidirectionalSyncOptions {
            base: effective_options.clone(),
            conflict_policy: self.effective_bidirectional_conflict_policy(),
            baseline: None,
            delete_propagates: effective_options.delete_orphaned,
            modtime_tolerance_secs: self.modtime_tolerance_secs,
        };
        let bi_plan = self
            .plan_bidirectional_with_roots(
                trees.0,
                trees.1,
                Some(roots.0),
                Some(roots.1),
                &bi_opts,
                cancel,
            )
            .await?;
        let bi_report = self
            .execute_bidirectional(&bi_plan, &bi_opts, endpoints.0, endpoints.1, cancel)
            .await?;
        let plan = bidirectional_plan_to_sync_plan(&bi_plan, Some(roots.0));
        let report = bidirectional_report_to_sync_report(bi_report);
        Ok((plan, report))
    }

    pub async fn plan_with_roots(
        &self,
        source_nodes: &[VfsNode],
        dest_nodes: &[VfsNode],
        source_root: Option<&VfsPath>,
        dest_root: Option<&VfsPath>,
        options: &SyncOptions,
        cancel: &CancellationToken,
    ) -> RusmitResult<SyncPlan> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("sync plan cancelled"));
        }
        if options.direction == SyncDirection::Bidirectional {
            let bi_opts = BidirectionalSyncOptions {
                base: options.clone(),
                conflict_policy: self.effective_bidirectional_conflict_policy(),
                baseline: None,
                delete_propagates: options.delete_orphaned,
                modtime_tolerance_secs: self.modtime_tolerance_secs,
            };
            let bi_plan = self
                .plan_bidirectional_with_roots(
                    source_nodes,
                    dest_nodes,
                    source_root,
                    dest_root,
                    &bi_opts,
                    cancel,
                )
                .await?;
            return Ok(bidirectional_plan_to_sync_plan(&bi_plan, source_root));
        }

        let predicate = SkipPredicate::compile(&options.skip_rules)?;
        let effective_dst_root = dest_root.cloned().unwrap_or_else(VfsPath::root);
        let src_index = build_relative_index(source_nodes, source_root)?;
        let dst_index = build_relative_index(dest_nodes, dest_root)?;
        let effective_offset = if options.auto_detect_offset {
            detect_common_file_time_offset(source_nodes, dest_nodes, source_root, dest_root)
                .unwrap_or(options.time_offset_secs)
        } else {
            options.time_offset_secs
        };

        let mut actions = Vec::new();
        let mut skipped_prefixes: Vec<String> = Vec::new();
        for (rel, src_node) in &src_index {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("sync plan cancelled"));
            }
            if let Some(act) = self.plan_unidirectional_source_item(
                rel,
                src_node,
                dst_index.get(rel).copied(),
                (&effective_dst_root, options, &predicate, effective_offset),
                &mut skipped_prefixes,
            )? {
                actions.push(act);
            }
        }

        if options.delete_orphaned {
            collect_sorted_orphan_actions(
                &src_index,
                &dst_index,
                &predicate,
                &skipped_prefixes,
                &mut actions,
                cancel,
            )?;
        }
        Ok(SyncPlan { actions })
    }

    fn plan_unidirectional_source_item(
        &self,
        rel: &str,
        src_node: &VfsNode,
        dst_opt: Option<&VfsNode>,
        ctx: (&VfsPath, &SyncOptions, &SkipPredicate, i64),
        skipped_prefixes: &mut Vec<String>,
    ) -> RusmitResult<Option<SyncAction>> {
        let (effective_dst_root, options, predicate, effective_offset) = ctx;
        if is_under_any_prefix(rel, skipped_prefixes) {
            return Ok(Some(SyncAction::Skip {
                path: src_node.path.clone(),
                reason: "parent directory matched skip rule".to_string(),
            }));
        }
        if predicate.matches(&src_node.name, rel, src_node.size_bytes) == SkipDecision::Skip {
            if src_node.kind.is_folder_like() {
                skipped_prefixes.push(format!("{rel}/"));
            }
            return Ok(Some(SyncAction::Skip {
                path: src_node.path.clone(),
                reason: "matched skip rule".to_string(),
            }));
        }
        if src_node.kind.is_folder_like() {
            return Ok(None);
        }
        if src_node.kind == NodeKind::Alias && !options.follow_symlinks {
            return Ok(Some(SyncAction::Skip {
                path: src_node.path.clone(),
                reason: "symlink skipped (follow_symlinks=false)".to_string(),
            }));
        }
        if options
            .modified_since
            .is_some_and(|cutoff| src_node.modified_at.is_some_and(|m| m < cutoff))
        {
            return Ok(Some(SyncAction::Skip {
                path: src_node.path.clone(),
                reason: "older than modified_since cutoff".to_string(),
            }));
        }
        let should_transfer = dst_opt.is_none_or(|dst_node| {
            nodes_require_transfer(
                src_node,
                dst_node,
                options.criterion,
                effective_offset,
                self.modtime_tolerance_secs,
            )
        });
        if !should_transfer {
            return Ok(None);
        }
        Ok(Some(SyncAction::Transfer {
            source: src_node.path.clone(),
            destination: effective_dst_root.join(rel)?,
            size_bytes: src_node.size_bytes,
        }))
    }

    pub async fn execute_with_endpoints(
        &self,
        plan: &SyncPlan,
        options: &SyncOptions,
        source: &SyncEndpoint,
        destination: &SyncEndpoint,
        cancel: &CancellationToken,
    ) -> RusmitResult<SyncReport> {
        Box::pin(self.execute_with_endpoints_inner(plan, options, source, destination, cancel))
            .await
    }

    async fn execute_with_endpoints_inner(
        &self,
        plan: &SyncPlan,
        options: &SyncOptions,
        source: &SyncEndpoint,
        destination: &SyncEndpoint,
        cancel: &CancellationToken,
    ) -> RusmitResult<SyncReport> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("sync execute cancelled"));
        }
        if options.dry_run {
            return Ok(dry_run_report(plan));
        }

        let src_root = source.root_vfs_path()?;
        let dst_root = destination.root_vfs_path()?;
        let mut report = SyncReport::default();

        for action in &plan.actions {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("sync execute cancelled"));
            }
            match action {
                SyncAction::Skip { .. } => report.skipped_count += 1,
                SyncAction::Transfer {
                    source: src_path,
                    destination: dst_path,
                    ..
                } => {
                    self.execute_sync_transfer_action(
                        (src_path, dst_path),
                        options.direction,
                        (source, &src_root),
                        (destination, &dst_root),
                        &mut report,
                        cancel,
                    )
                    .await?;
                }
                SyncAction::DeleteOrphan { target } => {
                    execute_sync_delete_action(
                        target,
                        options.direction,
                        (source, &src_root),
                        (destination, &dst_root),
                        &mut report,
                        cancel,
                    )
                    .await?;
                }
            }
        }
        Ok(report)
    }

    async fn execute_sync_transfer_action(
        &self,
        paths: (&VfsPath, &VfsPath),
        direction: SyncDirection,
        src_ep: (&SyncEndpoint, &VfsPath),
        dst_ep: (&SyncEndpoint, &VfsPath),
        report: &mut SyncReport,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let is_reversed = direction == SyncDirection::Bidirectional
            && path_has_root_prefix(paths.0, dst_ep.1)
            && path_has_root_prefix(paths.1, src_ep.1);
        let (eff_src, eff_dst) = if is_reversed {
            (dst_ep, src_ep)
        } else {
            (src_ep, dst_ep)
        };
        let resolved_src = resolve_endpoint_path(paths.0, eff_src.1)?;
        let resolved_dst = resolve_endpoint_path(paths.1, eff_dst.1)?;
        match self
            .transfer_one(eff_src.0, &resolved_src, eff_dst.0, &resolved_dst, cancel)
            .await
        {
            Ok(TransferOutcome::Transferred(bytes)) => {
                report.transferred_count += 1;
                report.bytes_transferred += bytes;
            }
            Ok(TransferOutcome::Skipped) => report.skipped_count += 1,
            Err(err) if err.kind == ErrorKind::Cancelled => return Err(err),
            Err(err) => report
                .errors
                .push(format!("transfer {resolved_src} -> {resolved_dst}: {err}")),
        }
        Ok(())
    }

    pub async fn plan_bidirectional(
        &self,
        left_nodes: &[VfsNode],
        right_nodes: &[VfsNode],
        options: &BidirectionalSyncOptions,
        cancel: &CancellationToken,
    ) -> RusmitResult<BidirectionalSyncPlan> {
        self.plan_bidirectional_with_roots(left_nodes, right_nodes, None, None, options, cancel)
            .await
    }

    pub async fn plan_bidirectional_with_roots(
        &self,
        left_nodes: &[VfsNode],
        right_nodes: &[VfsNode],
        left_root: Option<&VfsPath>,
        right_root: Option<&VfsPath>,
        options: &BidirectionalSyncOptions,
        cancel: &CancellationToken,
    ) -> RusmitResult<BidirectionalSyncPlan> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("bidirectional plan cancelled"));
        }
        let predicate = SkipPredicate::compile(&options.base.skip_rules)?;
        let eff_left_root = left_root.cloned().unwrap_or_else(VfsPath::root);
        let eff_right_root = right_root.cloned().unwrap_or_else(VfsPath::root);
        let left_index = build_relative_index(left_nodes, left_root)?;
        let right_index = build_relative_index(right_nodes, right_root)?;
        let effective_offset = if options.base.auto_detect_offset {
            detect_common_file_time_offset(left_nodes, right_nodes, left_root, right_root)
                .unwrap_or(options.base.time_offset_secs)
        } else {
            options.base.time_offset_secs
        };

        let mut all_rels: BTreeSet<String> = left_index.keys().cloned().collect();
        all_rels.extend(right_index.keys().cloned());

        let mut state = BiPlanMutableState {
            left_names_by_dir: build_names_by_dir(&left_index),
            right_names_by_dir: build_names_by_dir(&right_index),
            skipped_prefixes: Vec::new(),
        };
        let ctx = BiPlanCtx {
            left_root: &eff_left_root,
            right_root: &eff_right_root,
            options,
            predicate: &predicate,
            effective_offset,
        };

        let mut actions = Vec::new();
        for rel in all_rels {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("bidirectional plan cancelled"));
            }
            let left_opt = left_index.get(&rel).copied();
            let right_opt = right_index.get(&rel).copied();
            if let Some(act) =
                plan_single_bidirectional_rel(&rel, left_opt, right_opt, &ctx, &mut state)?
            {
                actions.push(act);
            }
        }
        Ok(BidirectionalSyncPlan { actions })
    }

    pub async fn execute_bidirectional(
        &self,
        plan: &BidirectionalSyncPlan,
        options: &BidirectionalSyncOptions,
        left: &SyncEndpoint,
        right: &SyncEndpoint,
        cancel: &CancellationToken,
    ) -> RusmitResult<BidirectionalSyncReport> {
        Box::pin(self.execute_bidirectional_inner(plan, options, left, right, cancel)).await
    }

    async fn execute_bidirectional_inner(
        &self,
        plan: &BidirectionalSyncPlan,
        options: &BidirectionalSyncOptions,
        left: &SyncEndpoint,
        right: &SyncEndpoint,
        cancel: &CancellationToken,
    ) -> RusmitResult<BidirectionalSyncReport> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("bidirectional execute cancelled"));
        }
        if options.base.dry_run {
            return Ok(bidirectional_dry_run_report(plan));
        }
        check_fail_on_conflict(plan, options.conflict_policy)?;

        let left_root = left.root_vfs_path()?;
        let right_root = right.root_vfs_path()?;
        let mut report = BidirectionalSyncReport::default();

        for action in &plan.actions {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("bidirectional execute cancelled"));
            }
            self.execute_single_bi_action(
                action,
                (left, &left_root),
                (right, &right_root),
                &mut report,
                cancel,
            )
            .await?;
        }

        report.updated_snapshot =
            capture_updated_left_snapshot(left, &left_root, &options.base, cancel).await;
        Ok(report)
    }

    async fn execute_single_bi_action(
        &self,
        action: &BidirectionalAction,
        left: (&SyncEndpoint, &VfsPath),
        right: (&SyncEndpoint, &VfsPath),
        report: &mut BidirectionalSyncReport,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        match action {
            BidirectionalAction::Skip { .. } => report.skipped_count += 1,
            BidirectionalAction::Conflict {
                relative_path,
                reason,
            } => {
                report.conflict_count += 1;
                report
                    .errors
                    .push(format!("conflict on '{relative_path}': {reason}"));
            }
            BidirectionalAction::LeftToRight {
                source,
                destination,
                ..
            } => {
                self.apply_bi_transfer(
                    left,
                    right,
                    (source, destination),
                    (true, "L->R"),
                    report,
                    cancel,
                )
                .await?;
            }
            BidirectionalAction::RightToLeft {
                source,
                destination,
                ..
            } => {
                self.apply_bi_transfer(
                    right,
                    left,
                    (source, destination),
                    (false, "R->L"),
                    report,
                    cancel,
                )
                .await?;
            }
            BidirectionalAction::DeleteLeft { target } => {
                apply_bi_delete(left, target, true, report, cancel).await?;
            }
            BidirectionalAction::DeleteRight { target } => {
                apply_bi_delete(right, target, false, report, cancel).await?;
            }
            BidirectionalAction::KeepBoth {
                left_path,
                right_path,
                left_copy_on_right,
                right_copy_on_left,
                ..
            } => {
                self.apply_bi_transfer(
                    left,
                    right,
                    (left_path, left_copy_on_right),
                    (true, "keep_both L->R"),
                    report,
                    cancel,
                )
                .await?;
                self.apply_bi_transfer(
                    right,
                    left,
                    (right_path, right_copy_on_left),
                    (false, "keep_both R->L"),
                    report,
                    cancel,
                )
                .await?;
            }
        }
        Ok(())
    }

    async fn apply_bi_transfer(
        &self,
        src_ep: (&SyncEndpoint, &VfsPath),
        dst_ep: (&SyncEndpoint, &VfsPath),
        paths: (&VfsPath, &VfsPath),
        dir_meta: (bool, &str),
        report: &mut BidirectionalSyncReport,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let (is_left_to_right, tag) = dir_meta;
        let resolved_src = resolve_endpoint_path(paths.0, src_ep.1)?;
        let resolved_dst = resolve_endpoint_path(paths.1, dst_ep.1)?;
        match self
            .transfer_one(src_ep.0, &resolved_src, dst_ep.0, &resolved_dst, cancel)
            .await
        {
            Ok(TransferOutcome::Transferred(bytes)) => {
                if is_left_to_right {
                    report.left_to_right_count += 1;
                } else {
                    report.right_to_left_count += 1;
                }
                report.bytes_transferred += bytes;
            }
            Ok(TransferOutcome::Skipped) => report.skipped_count += 1,
            Err(err) if err.kind == ErrorKind::Cancelled => return Err(err),
            Err(err) => report
                .errors
                .push(format!("{tag} {resolved_src} -> {resolved_dst}: {err}")),
        }
        Ok(())
    }

    async fn transfer_one(
        &self,
        source: &SyncEndpoint,
        src_path: &VfsPath,
        destination: &SyncEndpoint,
        dst_path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<TransferOutcome> {
        Box::pin(self.transfer_one_inner(source, src_path, destination, dst_path, cancel)).await
    }

    async fn resolve_transfer_target(
        &self,
        source: &SyncEndpoint,
        src_path: &VfsPath,
        destination: &SyncEndpoint,
        dst_path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<Option<(VfsPath, u64)>> {
        let Some(existing) = stat_endpoint_optional(destination, dst_path, cancel).await? else {
            return Ok(Some((dst_path.clone(), 0)));
        };
        let mut effective_mode = self.conflict_mode;
        if effective_mode == ConflictMode::Ask {
            let Some(ref resolver) = self.conflict_resolver else {
                return Err(RusmitError::already_exists(format!(
                    "destination '{dst_path}' exists and conflict mode is Ask"
                )));
            };
            effective_mode = resolver.resolve(dst_path);
        }
        match effective_mode {
            ConflictMode::Skip => Ok(None),
            ConflictMode::Overwrite => Ok(Some((dst_path.clone(), 0))),
            ConflictMode::KeepBoth => {
                let parent = dst_path.parent().unwrap_or_else(VfsPath::root);
                let existing_names = list_names_at(destination, &parent, cancel).await?;
                let desired = dst_path.file_name().unwrap_or("file");
                let chosen = unique_keep_both_name(desired, &existing_names);
                Ok(Some((parent.join(&chosen)?, 0)))
            }
            ConflictMode::Resume => {
                let src_meta = stat_endpoint_required(source, src_path, cancel).await?;
                let offset = if existing.size_bytes > 0 && existing.size_bytes < src_meta.size_bytes
                {
                    existing.size_bytes
                } else {
                    0
                };
                Ok(Some((dst_path.clone(), offset)))
            }
            ConflictMode::Ask => Err(RusmitError::already_exists(format!(
                "destination '{dst_path}' exists and conflict mode resolved to Ask"
            ))),
        }
    }

    async fn transfer_one_inner(
        &self,
        source: &SyncEndpoint,
        src_path: &VfsPath,
        destination: &SyncEndpoint,
        dst_path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<TransferOutcome> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("transfer cancelled"));
        }
        let Some((target_dst, resume_offset)) = self
            .resolve_transfer_target(source, src_path, destination, dst_path, cancel)
            .await?
        else {
            return Ok(TransferOutcome::Skipped);
        };
        ensure_parent_dirs(destination, &target_dst, cancel).await?;

        let bytes = match (source, destination) {
            (SyncEndpoint::Local { .. }, SyncEndpoint::Local { .. }) => {
                transfer_local_to_local(
                    Path::new(src_path.as_str()),
                    Path::new(target_dst.as_str()),
                    resume_offset,
                    cancel,
                )
                .await?
            }
            (SyncEndpoint::Local { .. }, SyncEndpoint::Remote { connection, .. }) => {
                transfer_local_to_remote(
                    Path::new(src_path.as_str()),
                    connection.as_ref(),
                    &target_dst,
                    resume_offset,
                    cancel,
                )
                .await?
            }
            (SyncEndpoint::Remote { connection, .. }, SyncEndpoint::Local { .. }) => {
                transfer_remote_to_local(
                    connection.as_ref(),
                    src_path,
                    Path::new(target_dst.as_str()),
                    resume_offset,
                    cancel,
                )
                .await?
            }
            (
                SyncEndpoint::Remote {
                    connection: src_conn,
                    ..
                },
                SyncEndpoint::Remote {
                    connection: dst_conn,
                    ..
                },
            ) => {
                transfer_remote_to_remote(
                    src_conn.as_ref(),
                    src_path,
                    dst_conn.as_ref(),
                    &target_dst,
                    resume_offset,
                    cancel,
                )
                .await?
            }
        };
        Ok(TransferOutcome::Transferred(bytes))
    }
}

async fn resolve_effective_sync_options(
    options: &SyncOptions,
    src_nodes: &[VfsNode],
    dst_nodes: &[VfsNode],
    roots: (&VfsPath, &VfsPath),
    endpoints: (&SyncEndpoint, &SyncEndpoint),
    cancel: &CancellationToken,
) -> RusmitResult<SyncOptions> {
    let mut effective_options = options.clone();
    if options.auto_detect_offset
        && options.criterion == ComparisonCriterion::ModTime
        && detect_common_file_time_offset(src_nodes, dst_nodes, Some(roots.0), Some(roots.1))
            .is_none()
        && let Some(probe_offset) =
            detect_offset_from_endpoints(endpoints.0, endpoints.1, cancel).await?
    {
        effective_options.time_offset_secs = probe_offset;
        effective_options.auto_detect_offset = false;
    }
    Ok(effective_options)
}

fn collect_sorted_orphan_actions(
    src_index: &BTreeMap<String, &VfsNode>,
    dst_index: &BTreeMap<String, &VfsNode>,
    predicate: &SkipPredicate,
    skipped_prefixes: &[String],
    actions: &mut Vec<SyncAction>,
    cancel: &CancellationToken,
) -> RusmitResult<()> {
    let mut orphan_targets: Vec<(String, VfsPath)> = Vec::new();
    for (rel, dst_node) in dst_index {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("sync plan cancelled"));
        }
        if src_index.contains_key(rel) {
            continue;
        }
        if predicate.matches(&dst_node.name, rel, dst_node.size_bytes) == SkipDecision::Skip
            || is_under_any_prefix(rel, skipped_prefixes)
        {
            continue;
        }
        orphan_targets.push((rel.clone(), dst_node.path.clone()));
    }
    orphan_targets.sort_by(|a, b| {
        let da = a.0.matches('/').count();
        let db = b.0.matches('/').count();
        db.cmp(&da).then_with(|| b.0.cmp(&a.0))
    });
    for (_, target) in orphan_targets {
        actions.push(SyncAction::DeleteOrphan { target });
    }
    Ok(())
}

async fn execute_sync_delete_action(
    target: &VfsPath,
    direction: SyncDirection,
    src_ep: (&SyncEndpoint, &VfsPath),
    dst_ep: (&SyncEndpoint, &VfsPath),
    report: &mut SyncReport,
    cancel: &CancellationToken,
) -> RusmitResult<()> {
    let delete_on_source = direction == SyncDirection::Bidirectional
        && path_has_root_prefix(target, src_ep.1)
        && !path_has_root_prefix(target, dst_ep.1);
    let (del_ep, del_root) = if delete_on_source { src_ep } else { dst_ep };
    let resolved_target = resolve_endpoint_path(target, del_root)?;
    match delete_endpoint_path(del_ep, &resolved_target, cancel).await {
        Ok(()) => report.deleted_count += 1,
        Err(err) if err.kind == ErrorKind::Cancelled => return Err(err),
        Err(err) => report
            .errors
            .push(format!("delete orphan {resolved_target}: {err}")),
    }
    Ok(())
}

struct BiPlanCtx<'a> {
    left_root: &'a VfsPath,
    right_root: &'a VfsPath,
    options: &'a BidirectionalSyncOptions,
    predicate: &'a SkipPredicate,
    effective_offset: i64,
}

struct BiPlanMutableState {
    left_names_by_dir: BTreeMap<String, HashSet<String>>,
    right_names_by_dir: BTreeMap<String, HashSet<String>>,
    skipped_prefixes: Vec<String>,
}

fn build_names_by_dir(index: &BTreeMap<String, &VfsNode>) -> BTreeMap<String, HashSet<String>> {
    let mut by_dir: BTreeMap<String, HashSet<String>> = BTreeMap::new();
    for (rel, node) in index {
        by_dir
            .entry(parent_rel(rel))
            .or_default()
            .insert(node.name.clone());
    }
    by_dir
}

fn plan_single_bidirectional_rel(
    rel: &str,
    left_opt: Option<&VfsNode>,
    right_opt: Option<&VfsNode>,
    ctx: &BiPlanCtx<'_>,
    state: &mut BiPlanMutableState,
) -> RusmitResult<Option<BidirectionalAction>> {
    let sample = left_opt
        .or(right_opt)
        .expect("present in at least one side");
    if is_under_any_prefix(rel, &state.skipped_prefixes) {
        return Ok(Some(BidirectionalAction::Skip {
            path: sample.path.clone(),
            reason: "parent directory matched skip rule".to_string(),
        }));
    }
    if ctx.predicate.matches(&sample.name, rel, sample.size_bytes) == SkipDecision::Skip {
        if sample.kind.is_folder_like() {
            state.skipped_prefixes.push(format!("{rel}/"));
        }
        return Ok(Some(BidirectionalAction::Skip {
            path: sample.path.clone(),
            reason: "matched skip rule".to_string(),
        }));
    }
    if sample.kind.is_folder_like() {
        return Ok(None);
    }
    if sample.kind == NodeKind::Alias && !ctx.options.base.follow_symlinks {
        return Ok(Some(BidirectionalAction::Skip {
            path: sample.path.clone(),
            reason: "symlink skipped (follow_symlinks=false)".to_string(),
        }));
    }
    if is_single_side_older_than_cutoff(left_opt, right_opt, ctx.options.base.modified_since) {
        return Ok(Some(BidirectionalAction::Skip {
            path: sample.path.clone(),
            reason: "older than modified_since cutoff".to_string(),
        }));
    }

    let base_entry = ctx
        .options
        .baseline
        .as_ref()
        .and_then(|snap| snap.entries.get(rel));

    match (left_opt, right_opt) {
        (Some(l), None) => plan_bi_left_only(rel, l, base_entry, ctx),
        (None, Some(r)) => plan_bi_right_only(rel, r, base_entry, ctx),
        (Some(l), Some(r)) => plan_bi_both_present(rel, l, r, base_entry, ctx, state),
        (None, None) => Ok(None),
    }
}

fn is_single_side_older_than_cutoff(
    left_opt: Option<&VfsNode>,
    right_opt: Option<&VfsNode>,
    cutoff_opt: Option<DateTime<Utc>>,
) -> bool {
    let Some(cutoff) = cutoff_opt else {
        return false;
    };
    let left_old = left_opt.is_some_and(|n| n.modified_at.is_some_and(|m| m < cutoff));
    let right_old = right_opt.is_some_and(|n| n.modified_at.is_some_and(|m| m < cutoff));
    (left_opt.is_some() && right_opt.is_none() && left_old)
        || (right_opt.is_some() && left_opt.is_none() && right_old)
}

fn plan_bi_left_only(
    rel: &str,
    l: &VfsNode,
    base_entry: Option<&SyncSnapshotEntry>,
    ctx: &BiPlanCtx<'_>,
) -> RusmitResult<Option<BidirectionalAction>> {
    let Some(base) = base_entry else {
        return Ok(Some(BidirectionalAction::LeftToRight {
            source: l.path.clone(),
            destination: ctx.right_root.join(rel)?,
            size_bytes: l.size_bytes,
        }));
    };
    let l_changed = node_changed_from_snapshot(
        l,
        base,
        ctx.options.base.criterion,
        0,
        ctx.options.modtime_tolerance_secs,
    );
    if !l_changed {
        return Ok(ctx
            .options
            .delete_propagates
            .then(|| BidirectionalAction::DeleteLeft {
                target: l.path.clone(),
            }));
    }
    let act = match ctx.options.conflict_policy {
        SyncConflictPolicy::PreferLeft
        | SyncConflictPolicy::NewerWins
        | SyncConflictPolicy::KeepBoth => BidirectionalAction::LeftToRight {
            source: l.path.clone(),
            destination: ctx.right_root.join(rel)?,
            size_bytes: l.size_bytes,
        },
        SyncConflictPolicy::PreferRight => BidirectionalAction::DeleteLeft {
            target: l.path.clone(),
        },
        SyncConflictPolicy::Skip => BidirectionalAction::Skip {
            path: l.path.clone(),
            reason: "modify/delete conflict skipped".to_string(),
        },
        SyncConflictPolicy::FailOnConflict => BidirectionalAction::Conflict {
            relative_path: rel.to_string(),
            reason: "modified on left but deleted on right".to_string(),
        },
    };
    Ok(Some(act))
}

fn plan_bi_right_only(
    rel: &str,
    r: &VfsNode,
    base_entry: Option<&SyncSnapshotEntry>,
    ctx: &BiPlanCtx<'_>,
) -> RusmitResult<Option<BidirectionalAction>> {
    let Some(base) = base_entry else {
        return Ok(Some(BidirectionalAction::RightToLeft {
            source: r.path.clone(),
            destination: ctx.left_root.join(rel)?,
            size_bytes: r.size_bytes,
        }));
    };
    let r_changed = node_changed_from_snapshot(
        r,
        base,
        ctx.options.base.criterion,
        -ctx.effective_offset,
        ctx.options.modtime_tolerance_secs,
    );
    if !r_changed {
        return Ok(ctx
            .options
            .delete_propagates
            .then(|| BidirectionalAction::DeleteRight {
                target: r.path.clone(),
            }));
    }
    let act = match ctx.options.conflict_policy {
        SyncConflictPolicy::PreferRight
        | SyncConflictPolicy::NewerWins
        | SyncConflictPolicy::KeepBoth => BidirectionalAction::RightToLeft {
            source: r.path.clone(),
            destination: ctx.left_root.join(rel)?,
            size_bytes: r.size_bytes,
        },
        SyncConflictPolicy::PreferLeft => BidirectionalAction::DeleteRight {
            target: r.path.clone(),
        },
        SyncConflictPolicy::Skip => BidirectionalAction::Skip {
            path: r.path.clone(),
            reason: "delete/modify conflict skipped".to_string(),
        },
        SyncConflictPolicy::FailOnConflict => BidirectionalAction::Conflict {
            relative_path: rel.to_string(),
            reason: "deleted on left but modified on right".to_string(),
        },
    };
    Ok(Some(act))
}

fn plan_bi_both_present(
    rel: &str,
    l: &VfsNode,
    r: &VfsNode,
    base_entry: Option<&SyncSnapshotEntry>,
    ctx: &BiPlanCtx<'_>,
    state: &mut BiPlanMutableState,
) -> RusmitResult<Option<BidirectionalAction>> {
    if nodes_equivalent(
        l,
        r,
        ctx.options.base.criterion,
        ctx.effective_offset,
        ctx.options.modtime_tolerance_secs,
    ) {
        return Ok(None);
    }
    if let Some(base) = base_entry {
        let l_changed = node_changed_from_snapshot(
            l,
            base,
            ctx.options.base.criterion,
            0,
            ctx.options.modtime_tolerance_secs,
        );
        let r_changed = node_changed_from_snapshot(
            r,
            base,
            ctx.options.base.criterion,
            -ctx.effective_offset,
            ctx.options.modtime_tolerance_secs,
        );
        if l_changed && !r_changed {
            return Ok(Some(BidirectionalAction::LeftToRight {
                source: l.path.clone(),
                destination: ctx.right_root.join(rel)?,
                size_bytes: l.size_bytes,
            }));
        }
        if r_changed && !l_changed {
            return Ok(Some(BidirectionalAction::RightToLeft {
                source: r.path.clone(),
                destination: ctx.left_root.join(rel)?,
                size_bytes: r.size_bytes,
            }));
        }
    }

    let act = match ctx.options.conflict_policy {
        SyncConflictPolicy::PreferLeft => BidirectionalAction::LeftToRight {
            source: l.path.clone(),
            destination: ctx.right_root.join(rel)?,
            size_bytes: l.size_bytes,
        },
        SyncConflictPolicy::PreferRight => BidirectionalAction::RightToLeft {
            source: r.path.clone(),
            destination: ctx.left_root.join(rel)?,
            size_bytes: r.size_bytes,
        },
        SyncConflictPolicy::NewerWins => resolve_bi_newer_wins(rel, l, r, ctx)?,
        SyncConflictPolicy::KeepBoth => resolve_bi_keep_both(rel, l, r, ctx, state)?,
        SyncConflictPolicy::Skip => BidirectionalAction::Skip {
            path: l.path.clone(),
            reason: "bidirectional conflict skipped".to_string(),
        },
        SyncConflictPolicy::FailOnConflict => BidirectionalAction::Conflict {
            relative_path: rel.to_string(),
            reason: "both sides modified since baseline".to_string(),
        },
    };
    Ok(Some(act))
}

fn resolve_bi_newer_wins(
    rel: &str,
    l: &VfsNode,
    r: &VfsNode,
    ctx: &BiPlanCtx<'_>,
) -> RusmitResult<BidirectionalAction> {
    match compare_timestamps_with_offset(
        l.modified_at,
        r.modified_at,
        ctx.effective_offset,
        ctx.options.modtime_tolerance_secs,
    ) {
        Some(std::cmp::Ordering::Greater) => Ok(BidirectionalAction::LeftToRight {
            source: l.path.clone(),
            destination: ctx.right_root.join(rel)?,
            size_bytes: l.size_bytes,
        }),
        Some(std::cmp::Ordering::Less) => Ok(BidirectionalAction::RightToLeft {
            source: r.path.clone(),
            destination: ctx.left_root.join(rel)?,
            size_bytes: r.size_bytes,
        }),
        _ => Ok(BidirectionalAction::Conflict {
            relative_path: rel.to_string(),
            reason: "both sides modified with indistinguishable timestamps".to_string(),
        }),
    }
}

fn resolve_bi_keep_both(
    rel: &str,
    l: &VfsNode,
    r: &VfsNode,
    ctx: &BiPlanCtx<'_>,
    state: &mut BiPlanMutableState,
) -> RusmitResult<BidirectionalAction> {
    let parent = parent_rel(rel);
    let left_existing = state.left_names_by_dir.entry(parent.clone()).or_default();
    let right_copy_name = unique_keep_both_name(&r.name, left_existing);
    left_existing.insert(right_copy_name.clone());

    let right_existing = state.right_names_by_dir.entry(parent.clone()).or_default();
    let left_copy_name = unique_keep_both_name(&l.name, right_existing);
    right_existing.insert(left_copy_name.clone());

    Ok(BidirectionalAction::KeepBoth {
        left_path: l.path.clone(),
        right_path: r.path.clone(),
        left_copy_on_right: join_rel_sibling(ctx.right_root, &parent, &left_copy_name)?,
        right_copy_on_left: join_rel_sibling(ctx.left_root, &parent, &right_copy_name)?,
        left_size: l.size_bytes,
        right_size: r.size_bytes,
    })
}

fn bidirectional_dry_run_report(plan: &BidirectionalSyncPlan) -> BidirectionalSyncReport {
    let mut report = BidirectionalSyncReport::default();
    for action in &plan.actions {
        match action {
            BidirectionalAction::LeftToRight { size_bytes, .. } => {
                report.left_to_right_count += 1;
                report.bytes_transferred += *size_bytes;
            }
            BidirectionalAction::RightToLeft { size_bytes, .. } => {
                report.right_to_left_count += 1;
                report.bytes_transferred += *size_bytes;
            }
            BidirectionalAction::DeleteLeft { .. } => report.deleted_left_count += 1,
            BidirectionalAction::DeleteRight { .. } => report.deleted_right_count += 1,
            BidirectionalAction::KeepBoth {
                left_size,
                right_size,
                ..
            } => {
                report.left_to_right_count += 1;
                report.right_to_left_count += 1;
                report.bytes_transferred += *left_size + *right_size;
            }
            BidirectionalAction::Conflict { .. } => report.conflict_count += 1,
            BidirectionalAction::Skip { .. } => report.skipped_count += 1,
        }
    }
    report
}

fn check_fail_on_conflict(
    plan: &BidirectionalSyncPlan,
    policy: SyncConflictPolicy,
) -> RusmitResult<()> {
    if policy != SyncConflictPolicy::FailOnConflict {
        return Ok(());
    }
    if let Some(BidirectionalAction::Conflict {
        relative_path,
        reason,
    }) = plan
        .actions
        .iter()
        .find(|a| matches!(a, BidirectionalAction::Conflict { .. }))
    {
        return Err(RusmitError::already_exists(format!(
            "bidirectional sync conflict on '{relative_path}': {reason}"
        )));
    }
    Ok(())
}

async fn apply_bi_delete(
    ep: (&SyncEndpoint, &VfsPath),
    target: &VfsPath,
    is_left: bool,
    report: &mut BidirectionalSyncReport,
    cancel: &CancellationToken,
) -> RusmitResult<()> {
    let resolved = resolve_endpoint_path(target, ep.1)?;
    match delete_endpoint_path(ep.0, &resolved, cancel).await {
        Ok(()) => {
            if is_left {
                report.deleted_left_count += 1;
            } else {
                report.deleted_right_count += 1;
            }
        }
        Err(err) if err.kind == ErrorKind::Cancelled => return Err(err),
        Err(err) => {
            let side = if is_left { "left" } else { "right" };
            report
                .errors
                .push(format!("delete {side} {resolved}: {err}"));
        }
    }
    Ok(())
}

async fn capture_updated_left_snapshot(
    left: &SyncEndpoint,
    left_root: &VfsPath,
    base_opts: &SyncOptions,
    cancel: &CancellationToken,
) -> Option<SyncSnapshot> {
    let mut left_nodes = collect_endpoint_tree(left, base_opts.follow_symlinks, cancel)
        .await
        .ok()?;
    if base_opts.criterion == ComparisonCriterion::Checksum {
        let _ = populate_missing_checksums(left, &mut left_nodes, cancel).await;
    }
    SyncSnapshot::from_nodes(&left_nodes, Some(left_root), base_opts.follow_symlinks).ok()
}

#[async_trait]
impl SyncEngine for FolderSyncEngine {
    async fn plan(
        &self,
        source_nodes: &[VfsNode],
        dest_nodes: &[VfsNode],
        options: &SyncOptions,
        cancel: &CancellationToken,
    ) -> RusmitResult<SyncPlan> {
        let src_root = self
            .source_endpoint
            .as_ref()
            .and_then(|e| e.root_vfs_path().ok());
        let dst_root = self
            .dest_endpoint
            .as_ref()
            .and_then(|e| e.root_vfs_path().ok());
        self.plan_with_roots(
            source_nodes,
            dest_nodes,
            src_root.as_ref(),
            dst_root.as_ref(),
            options,
            cancel,
        )
        .await
    }

    async fn execute(
        &self,
        plan: &SyncPlan,
        options: &SyncOptions,
        cancel: &CancellationToken,
    ) -> RusmitResult<SyncReport> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("sync execute cancelled"));
        }
        if options.dry_run {
            return Ok(dry_run_report(plan));
        }
        let (Some(src), Some(dst)) = (&self.source_endpoint, &self.dest_endpoint) else {
            return Err(RusmitError::configuration_invalid(
                "FolderSyncEngine::execute requires bound source and destination endpoints when dry_run is false",
            ));
        };
        self.execute_with_endpoints(plan, options, src, dst, cancel)
            .await
    }
}

enum TransferOutcome {
    Transferred(u64),
    Skipped,
}

fn dry_run_report(plan: &SyncPlan) -> SyncReport {
    let mut report = SyncReport::default();
    for action in &plan.actions {
        match action {
            SyncAction::Transfer { size_bytes, .. } => {
                report.transferred_count += 1;
                report.bytes_transferred += *size_bytes;
            }
            SyncAction::DeleteOrphan { .. } => {
                report.deleted_count += 1;
            }
            SyncAction::Skip { .. } => {
                report.skipped_count += 1;
            }
        }
    }
    report
}

fn bidirectional_plan_to_sync_plan(
    bi_plan: &BidirectionalSyncPlan,
    left_root: Option<&VfsPath>,
) -> SyncPlan {
    let mut actions = Vec::new();
    for a in &bi_plan.actions {
        match a {
            BidirectionalAction::LeftToRight {
                source,
                destination,
                size_bytes,
            }
            | BidirectionalAction::RightToLeft {
                source,
                destination,
                size_bytes,
            } => actions.push(SyncAction::Transfer {
                source: source.clone(),
                destination: destination.clone(),
                size_bytes: *size_bytes,
            }),
            BidirectionalAction::DeleteLeft { target }
            | BidirectionalAction::DeleteRight { target } => {
                actions.push(SyncAction::DeleteOrphan {
                    target: target.clone(),
                });
            }
            BidirectionalAction::Skip { path, reason } => {
                actions.push(SyncAction::Skip {
                    path: path.clone(),
                    reason: reason.clone(),
                });
            }
            BidirectionalAction::Conflict {
                relative_path,
                reason,
            } => {
                let p = left_root
                    .cloned()
                    .unwrap_or_else(VfsPath::root)
                    .join(relative_path)
                    .unwrap_or_else(|_| VfsPath::root());
                actions.push(SyncAction::Skip {
                    path: p,
                    reason: reason.clone(),
                });
            }
            BidirectionalAction::KeepBoth {
                left_path,
                right_path,
                left_copy_on_right,
                right_copy_on_left,
                left_size,
                right_size,
            } => {
                actions.push(SyncAction::Transfer {
                    source: left_path.clone(),
                    destination: left_copy_on_right.clone(),
                    size_bytes: *left_size,
                });
                actions.push(SyncAction::Transfer {
                    source: right_path.clone(),
                    destination: right_copy_on_left.clone(),
                    size_bytes: *right_size,
                });
            }
        }
    }
    SyncPlan { actions }
}

fn bidirectional_report_to_sync_report(bi_report: BidirectionalSyncReport) -> SyncReport {
    SyncReport {
        transferred_count: bi_report.left_to_right_count + bi_report.right_to_left_count,
        deleted_count: bi_report.deleted_left_count + bi_report.deleted_right_count,
        skipped_count: bi_report.skipped_count,
        bytes_transferred: bi_report.bytes_transferred,
        errors: bi_report.errors,
    }
}

fn resolve_local_path(path: &Path) -> PathBuf {
    let joined = if path.is_relative() {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(path),
            Err(_) => path.to_path_buf(),
        }
    } else {
        path.to_path_buf()
    };
    let mut normalized = PathBuf::new();
    for comp in joined.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !normalized.pop() {
                    normalized.push(comp);
                }
            }
            other => normalized.push(other),
        }
    }
    normalized
}

fn path_has_root_prefix(path: &VfsPath, root: &VfsPath) -> bool {
    if root.is_root() {
        return true;
    }
    let p_str = path.as_str();
    let r_str = root.as_str();
    p_str == r_str || p_str.starts_with(&format!("{r_str}/"))
}

pub fn normalize_relative_path(
    node_path: &VfsPath,
    root: Option<&VfsPath>,
) -> RusmitResult<String> {
    let path_str = node_path.as_str();
    if let Some(r) = root.filter(|r| !r.is_root()) {
        let r_str = r.as_str();
        if path_str == r_str {
            return Ok(String::new());
        }
        if let Some(stripped) = path_str
            .strip_prefix(r_str)
            .and_then(|rest| rest.strip_prefix('/'))
        {
            return Ok(stripped.to_string());
        }
    }
    Ok(path_str.trim_start_matches('/').to_string())
}

fn resolve_endpoint_path(path: &VfsPath, root: &VfsPath) -> RusmitResult<VfsPath> {
    if root.is_root() {
        return Ok(path.clone());
    }
    let p_str = path.as_str();
    let r_str = root.as_str();
    if p_str == r_str || p_str.starts_with(&format!("{r_str}/")) {
        Ok(path.clone())
    } else {
        let rel = p_str.trim_start_matches('/');
        if rel.is_empty() {
            Ok(root.clone())
        } else {
            root.join(rel)
        }
    }
}

fn build_relative_index<'a>(
    nodes: &'a [VfsNode],
    root: Option<&VfsPath>,
) -> RusmitResult<BTreeMap<String, &'a VfsNode>> {
    let mut map = BTreeMap::new();
    for node in nodes {
        let rel = normalize_relative_path(&node.path, root)?;
        if rel.is_empty() {
            continue;
        }
        map.insert(rel, node);
    }
    Ok(map)
}

fn parent_rel(rel: &str) -> String {
    match rel.rsplit_once('/') {
        Some((p, _)) => p.to_string(),
        None => String::new(),
    }
}

fn join_rel_sibling(root: &VfsPath, parent_rel: &str, name: &str) -> RusmitResult<VfsPath> {
    if parent_rel.is_empty() {
        root.join(name)
    } else {
        root.join(parent_rel)?.join(name)
    }
}

fn is_under_any_prefix(rel: &str, prefixes: &[String]) -> bool {
    prefixes.iter().any(|p| rel.starts_with(p))
}

fn extract_sha256(node: &VfsNode) -> Option<String> {
    node.extended_attributes
        .get("sha256")
        .or_else(|| node.extended_attributes.get("SHA256"))
        .or_else(|| node.extended_attributes.get("checksum"))
        .cloned()
}

fn detect_common_file_time_offset(
    source_nodes: &[VfsNode],
    dest_nodes: &[VfsNode],
    source_root: Option<&VfsPath>,
    dest_root: Option<&VfsPath>,
) -> Option<i64> {
    let src_map = build_relative_index(source_nodes, source_root).ok()?;
    let dst_map = build_relative_index(dest_nodes, dest_root).ok()?;

    let mut exact_size_diffs = Vec::new();
    let mut any_diffs = Vec::new();
    for (rel, src) in &src_map {
        let Some(dst) = dst_map.get(rel) else {
            continue;
        };
        if src.kind != NodeKind::File || dst.kind != NodeKind::File {
            continue;
        }
        if let (Some(st), Some(dt)) = (src.modified_at, dst.modified_at) {
            let diff = (dt - st).num_seconds();
            if src.size_bytes == dst.size_bytes {
                exact_size_diffs.push(diff);
            }
            any_diffs.push(diff);
        }
    }

    let mut chosen = if !exact_size_diffs.is_empty() {
        exact_size_diffs
    } else {
        any_diffs
    };
    if chosen.is_empty() {
        return None;
    }
    chosen.sort_unstable();
    Some(chosen[chosen.len() / 2])
}

pub async fn detect_server_time_offset(
    conn: &dyn RemoteConnection,
    remote_dir: &VfsPath,
    cancel: &CancellationToken,
) -> RusmitResult<i64> {
    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("time offset probe cancelled"));
    }
    let probe_name = format!(".rusmit_time_probe_{}", random_hex_16());
    let probe_path = remote_dir.join(&probe_name)?;
    let probe_bytes = b"rusmit-time-probe";

    let local_before = Utc::now();
    let upload_res = conn
        .upload(
            &TransferRequest {
                remote_path: probe_path.clone(),
                byte_offset: 0,
                total_size: Some(probe_bytes.len() as u64),
                gzipped: false,
            },
            probe_bytes,
            cancel,
        )
        .await;

    let offset_res = match upload_res {
        Ok(_) => {
            let stat_res = conn.stat(&probe_path, cancel).await;
            let local_after = Utc::now();
            match stat_res {
                Ok(node) => {
                    if let Some(remote_mtime) = node.modified_at {
                        let span = local_after.signed_duration_since(local_before);
                        let midpoint = local_before + (span / 2);
                        Ok((remote_mtime - midpoint).num_seconds())
                    } else {
                        Ok(0)
                    }
                }
                Err(e) => Err(e),
            }
        }
        Err(e) => Err(e),
    };

    // Guaranteed teardown cleanup of ephemeral probe file.
    let cleanup_cancel = CancellationToken::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        conn.delete(&probe_path, &cleanup_cancel),
    )
    .await;

    offset_res
}

async fn detect_offset_from_endpoints(
    source: &SyncEndpoint,
    destination: &SyncEndpoint,
    cancel: &CancellationToken,
) -> RusmitResult<Option<i64>> {
    match (source, destination) {
        (SyncEndpoint::Local { .. }, SyncEndpoint::Remote { connection, root }) => {
            let off = detect_server_time_offset(connection.as_ref(), root, cancel).await?;
            Ok(Some(off))
        }
        (SyncEndpoint::Remote { connection, root }, SyncEndpoint::Local { .. }) => {
            let remote_minus_local =
                detect_server_time_offset(connection.as_ref(), root, cancel).await?;
            // source = remote, dest = local => dest - source = -(remote - local)
            Ok(Some(-remote_minus_local))
        }
        (
            SyncEndpoint::Remote {
                connection: src_conn,
                root: src_root,
            },
            SyncEndpoint::Remote {
                connection: dst_conn,
                root: dst_root,
            },
        ) => {
            let src_off = detect_server_time_offset(src_conn.as_ref(), src_root, cancel).await?;
            let dst_off = detect_server_time_offset(dst_conn.as_ref(), dst_root, cancel).await?;
            Ok(Some(dst_off - src_off))
        }
        (SyncEndpoint::Local { .. }, SyncEndpoint::Local { .. }) => Ok(Some(0)),
    }
}

fn nodes_require_transfer(
    src: &VfsNode,
    dst: &VfsNode,
    criterion: ComparisonCriterion,
    time_offset_secs: i64,
    tolerance_secs: i64,
) -> bool {
    match criterion {
        ComparisonCriterion::Size => src.size_bytes != dst.size_bytes,
        ComparisonCriterion::Checksum => match (extract_sha256(src), extract_sha256(dst)) {
            (Some(a), Some(b)) => !a.eq_ignore_ascii_case(&b),
            _ => true,
        },
        ComparisonCriterion::ModTime => {
            match compare_timestamps_with_offset(
                src.modified_at,
                dst.modified_at,
                time_offset_secs,
                tolerance_secs,
            ) {
                Some(std::cmp::Ordering::Greater) => true,
                Some(std::cmp::Ordering::Less) | Some(std::cmp::Ordering::Equal) => false,
                None => src.size_bytes != dst.size_bytes || src.size_bytes == 0,
            }
        }
    }
}

fn nodes_equivalent(
    left: &VfsNode,
    right: &VfsNode,
    criterion: ComparisonCriterion,
    time_offset_secs: i64,
    tolerance_secs: i64,
) -> bool {
    match criterion {
        ComparisonCriterion::Size => left.size_bytes == right.size_bytes,
        ComparisonCriterion::Checksum => match (extract_sha256(left), extract_sha256(right)) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(&b),
            _ => false,
        },
        ComparisonCriterion::ModTime => {
            if left.size_bytes != right.size_bytes {
                return false;
            }
            matches!(
                compare_timestamps_with_offset(
                    left.modified_at,
                    right.modified_at,
                    time_offset_secs,
                    tolerance_secs,
                ),
                Some(std::cmp::Ordering::Equal)
            )
        }
    }
}

fn node_changed_from_snapshot(
    node: &VfsNode,
    snap: &SyncSnapshotEntry,
    criterion: ComparisonCriterion,
    offset_secs: i64,
    tolerance_secs: i64,
) -> bool {
    match criterion {
        ComparisonCriterion::Size => node.size_bytes != snap.size_bytes,
        ComparisonCriterion::Checksum => match (extract_sha256(node), &snap.sha256) {
            (Some(a), Some(b)) => !a.eq_ignore_ascii_case(b),
            _ => node.size_bytes != snap.size_bytes,
        },
        ComparisonCriterion::ModTime => {
            if node.size_bytes != snap.size_bytes {
                return true;
            }
            !matches!(
                compare_timestamps_with_offset(
                    node.modified_at,
                    snap.modified_at,
                    offset_secs,
                    tolerance_secs,
                ),
                Some(std::cmp::Ordering::Equal)
            )
        }
    }
}

fn compare_timestamps_with_offset(
    left: Option<DateTime<Utc>>,
    right: Option<DateTime<Utc>>,
    offset_secs: i64,
    tolerance_secs: i64,
) -> Option<std::cmp::Ordering> {
    let (l, r) = (left?, right?);
    let adjusted_l = l + Duration::seconds(offset_secs);
    let delta = adjusted_l.signed_duration_since(r);
    let tol = Duration::seconds(tolerance_secs.max(0));
    if delta > tol {
        Some(std::cmp::Ordering::Greater)
    } else if delta < -tol {
        Some(std::cmp::Ordering::Less)
    } else {
        Some(std::cmp::Ordering::Equal)
    }
}

pub async fn collect_endpoint_tree(
    endpoint: &SyncEndpoint,
    follow_symlinks: bool,
    cancel: &CancellationToken,
) -> RusmitResult<Vec<VfsNode>> {
    match endpoint {
        SyncEndpoint::Local { root } => {
            let resolved = resolve_local_path(root);
            collect_local_tree(&resolved, follow_symlinks, cancel).await
        }
        SyncEndpoint::Remote { connection, root } => {
            collect_remote_tree(connection.as_ref(), root, follow_symlinks, cancel).await
        }
    }
}

async fn dereference_local_alias(node: &mut VfsNode) {
    let entry_os = PathBuf::from(node.path.as_str());
    let Ok(meta) = tokio::fs::metadata(&entry_os).await else {
        return;
    };
    if meta.is_dir() {
        node.kind = NodeKind::Folder;
    } else {
        node.kind = NodeKind::File;
        node.size_bytes = meta.len();
        node.modified_at = meta.modified().ok().map(Into::into);
    }
}

async fn dereference_remote_alias(
    conn: &dyn RemoteConnection,
    dir: &VfsPath,
    node: &mut VfsNode,
    cancel: &CancellationToken,
) -> RusmitResult<()> {
    let Ok(target) = conn.resolve_symlink(&node.path, cancel).await else {
        return Ok(());
    };
    let resolved_path = if target.as_str().starts_with('/') {
        target
    } else {
        dir.join(target.as_str())?
    };
    if let Ok(stat_node) = conn.stat(&resolved_path, cancel).await {
        node.kind = stat_node.kind;
        node.size_bytes = stat_node.size_bytes;
        node.modified_at = stat_node.modified_at;
    }
    Ok(())
}

async fn download_stream_any(
    conn: &dyn RemoteConnection,
    req: &TransferRequest,
    writer: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
    cancel: &CancellationToken,
) -> RusmitResult<u64> {
    if let Some(streaming) = conn.as_streaming() {
        streaming.download_stream(req, writer, None, cancel).await
    } else {
        DefaultStreamingAdapter(conn)
            .download_stream(req, writer, None, cancel)
            .await
    }
}

async fn upload_stream_any(
    conn: &dyn RemoteConnection,
    req: &TransferRequest,
    reader: &mut (dyn tokio::io::AsyncRead + Send + Unpin),
    cancel: &CancellationToken,
) -> RusmitResult<u64> {
    if let Some(streaming) = conn.as_streaming() {
        streaming.upload_stream(req, reader, None, cancel).await
    } else {
        DefaultStreamingAdapter(conn)
            .upload_stream(req, reader, None, cancel)
            .await
    }
}

fn collect_local_tree<'a>(
    root: &'a Path,
    follow_symlinks: bool,
    cancel: &'a CancellationToken,
) -> Pin<Box<dyn Future<Output = RusmitResult<Vec<VfsNode>>> + Send + 'a>> {
    Box::pin(async move {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("local tree scan cancelled"));
        }
        if !tokio::fs::try_exists(root).await.unwrap_or(false) {
            return Ok(Vec::new());
        }
        let entries = LocalFsClient.list_dir(root, cancel).await?;
        let mut out = Vec::new();
        for mut node in entries {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("local tree scan cancelled"));
            }
            if node.kind == NodeKind::Alias && follow_symlinks {
                dereference_local_alias(&mut node).await;
            }
            let is_folder = node.kind.is_folder_like();
            let child_path = PathBuf::from(node.path.as_str());
            out.push(node);
            if is_folder {
                out.append(&mut collect_local_tree(&child_path, follow_symlinks, cancel).await?);
            }
        }
        Ok(out)
    })
}

fn collect_remote_tree<'a>(
    conn: &'a dyn RemoteConnection,
    dir: &'a VfsPath,
    follow_symlinks: bool,
    cancel: &'a CancellationToken,
) -> Pin<Box<dyn Future<Output = RusmitResult<Vec<VfsNode>>> + Send + 'a>> {
    Box::pin(async move {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("remote tree scan cancelled"));
        }
        let entries = match conn.list_dir(dir, cancel).await {
            Ok(list) => list,
            Err(err) if err.kind == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };
        let mut out = Vec::new();
        for mut node in entries {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("remote tree scan cancelled"));
            }
            if node.name == "." || node.name == ".." {
                continue;
            }
            if node.kind == NodeKind::Alias && follow_symlinks {
                dereference_remote_alias(conn, dir, &mut node, cancel).await?;
            }
            let is_folder = node.kind.is_folder_like();
            let sub_path = node.path.clone();
            out.push(node);
            if is_folder {
                out.append(
                    &mut collect_remote_tree(conn, &sub_path, follow_symlinks, cancel).await?,
                );
            }
        }
        Ok(out)
    })
}

async fn populate_missing_checksums(
    endpoint: &SyncEndpoint,
    nodes: &mut [VfsNode],
    cancel: &CancellationToken,
) -> RusmitResult<()> {
    for node in nodes.iter_mut() {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("checksum computation cancelled"));
        }
        if node.kind != NodeKind::File || extract_sha256(node).is_some() {
            continue;
        }
        let sha = match endpoint {
            SyncEndpoint::Local { .. } => {
                let mut file = tokio::fs::File::open(node.path.as_str()).await?;
                hash_async_reader(&mut file, ChecksumAlgorithm::Sha256, cancel).await?
            }
            SyncEndpoint::Remote { connection, .. } => {
                let req = TransferRequest {
                    remote_path: node.path.clone(),
                    byte_offset: 0,
                    total_size: Some(node.size_bytes),
                    gzipped: false,
                };
                let mut hasher =
                    rusmit_vfs::ChecksumWriter::new(tokio::io::sink(), ChecksumAlgorithm::Sha256);
                download_stream_any(connection.as_ref(), &req, &mut hasher, cancel).await?;
                hasher.finalize_hex()
            }
        };
        node.extended_attributes.insert("sha256".to_string(), sha);
    }
    Ok(())
}

async fn stat_endpoint_optional(
    endpoint: &SyncEndpoint,
    path: &VfsPath,
    cancel: &CancellationToken,
) -> RusmitResult<Option<VfsNode>> {
    match endpoint {
        SyncEndpoint::Local { .. } => {
            let os_path = Path::new(path.as_str());
            if !tokio::fs::try_exists(os_path).await.unwrap_or(false) {
                return Ok(None);
            }
            let client = LocalFsClient;
            match client.stat_path(os_path, cancel).await {
                Ok(node) => Ok(Some(node)),
                Err(err) if err.kind == ErrorKind::NotFound => Ok(None),
                Err(err) => Err(err),
            }
        }
        SyncEndpoint::Remote { connection, .. } => match connection.stat(path, cancel).await {
            Ok(node) => Ok(Some(node)),
            Err(err) if err.kind == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        },
    }
}

async fn stat_endpoint_required(
    endpoint: &SyncEndpoint,
    path: &VfsPath,
    cancel: &CancellationToken,
) -> RusmitResult<VfsNode> {
    match endpoint {
        SyncEndpoint::Local { .. } => {
            LocalFsClient
                .stat_path(Path::new(path.as_str()), cancel)
                .await
        }
        SyncEndpoint::Remote { connection, .. } => connection.stat(path, cancel).await,
    }
}

async fn list_names_at(
    endpoint: &SyncEndpoint,
    dir: &VfsPath,
    cancel: &CancellationToken,
) -> RusmitResult<HashSet<String>> {
    let nodes = match endpoint {
        SyncEndpoint::Local { .. } => {
            let os_dir = Path::new(dir.as_str());
            if !tokio::fs::try_exists(os_dir).await.unwrap_or(false) {
                return Ok(HashSet::new());
            }
            LocalFsClient.list_dir(os_dir, cancel).await?
        }
        SyncEndpoint::Remote { connection, .. } => match connection.list_dir(dir, cancel).await {
            Ok(list) => list,
            Err(err) if err.kind == ErrorKind::NotFound => return Ok(HashSet::new()),
            Err(err) => return Err(err),
        },
    };
    Ok(nodes.into_iter().map(|n| n.name).collect())
}

async fn ensure_remote_dir_exists(
    conn: &dyn RemoteConnection,
    dir: &VfsPath,
    cancel: &CancellationToken,
) -> RusmitResult<()> {
    match conn.stat(dir, cancel).await {
        Ok(_) => Ok(()),
        Err(err) if err.kind == ErrorKind::NotFound => match conn.mkdir(dir, None, cancel).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind == ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(e),
        },
        Err(err) => Err(err),
    }
}

async fn ensure_parent_dirs(
    endpoint: &SyncEndpoint,
    target_path: &VfsPath,
    cancel: &CancellationToken,
) -> RusmitResult<()> {
    let Some(parent) = target_path.parent().filter(|p| !p.is_root()) else {
        return Ok(());
    };
    match endpoint {
        SyncEndpoint::Local { .. } => {
            tokio::fs::create_dir_all(Path::new(parent.as_str())).await?;
            Ok(())
        }
        SyncEndpoint::Remote { connection, root } => {
            let mut cur = VfsPath::root();
            for seg in parent.segments() {
                if cancel.is_cancelled() {
                    return Err(RusmitError::cancelled("mkdir cancelled"));
                }
                cur = cur.join(seg)?;
                if !root.is_root()
                    && root.as_str().starts_with(cur.as_str())
                    && cur.as_str() != root.as_str()
                {
                    continue;
                }
                ensure_remote_dir_exists(connection.as_ref(), &cur, cancel).await?;
            }
            Ok(())
        }
    }
}

async fn delete_endpoint_path(
    endpoint: &SyncEndpoint,
    path: &VfsPath,
    cancel: &CancellationToken,
) -> RusmitResult<()> {
    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("delete cancelled"));
    }
    match endpoint {
        SyncEndpoint::Local { .. } => {
            let p = Path::new(path.as_str());
            if !tokio::fs::try_exists(p).await.unwrap_or(false) {
                return Ok(());
            }
            LocalFsClient.delete_nodes(&[p], cancel).await
        }
        SyncEndpoint::Remote { connection, .. } => match connection.delete(path, cancel).await {
            Ok(()) => Ok(()),
            Err(err) if err.kind == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        },
    }
}

async fn transfer_local_to_local(
    src: &Path,
    dst: &Path,
    resume_offset: u64,
    cancel: &CancellationToken,
) -> RusmitResult<u64> {
    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("local copy cancelled"));
    }
    let meta = tokio::fs::metadata(src).await?;
    let total_size = meta.len();
    let mut reader = tokio::fs::File::open(src).await?;

    if resume_offset > 0 {
        reader.seek(std::io::SeekFrom::Start(resume_offset)).await?;
        let mut writer = tokio::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dst)
            .await?;
        writer.seek(std::io::SeekFrom::Start(resume_offset)).await?;
        let written = copy_stream_chunked(&mut reader, &mut writer, cancel).await?;
        writer.flush().await?;
        return Ok(written);
    }

    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let temp_name = format!(
        ".rusmit_sync_part_{}_{}",
        dst.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "file".to_string()),
        random_hex_16()
    );
    let temp_path = parent.join(temp_name);
    let res = async {
        let mut writer = tokio::fs::File::create(&temp_path).await?;
        let written = copy_stream_chunked(&mut reader, &mut writer, cancel).await?;
        writer.flush().await?;
        drop(writer);
        tokio::fs::rename(&temp_path, dst).await?;
        let _ = total_size;
        Ok(written)
    }
    .await;

    if res.is_err() {
        let _ = tokio::fs::remove_file(&temp_path).await;
    }
    res
}

async fn transfer_local_to_remote(
    src: &Path,
    conn: &dyn RemoteConnection,
    dst: &VfsPath,
    resume_offset: u64,
    cancel: &CancellationToken,
) -> RusmitResult<u64> {
    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("upload cancelled"));
    }
    let meta = tokio::fs::metadata(src).await?;
    let total_size = meta.len();
    let mut file = tokio::fs::File::open(src).await?;
    if resume_offset > 0 {
        file.seek(std::io::SeekFrom::Start(resume_offset)).await?;
    }
    let req = TransferRequest {
        remote_path: dst.clone(),
        byte_offset: resume_offset,
        total_size: Some(total_size),
        gzipped: false,
    };
    upload_stream_any(conn, &req, &mut file, cancel).await
}

async fn transfer_remote_to_local(
    conn: &dyn RemoteConnection,
    src: &VfsPath,
    dst: &Path,
    resume_offset: u64,
    cancel: &CancellationToken,
) -> RusmitResult<u64> {
    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("download cancelled"));
    }
    let req = TransferRequest {
        remote_path: src.clone(),
        byte_offset: resume_offset,
        total_size: None,
        gzipped: false,
    };

    if resume_offset > 0 {
        let mut writer = tokio::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dst)
            .await?;
        writer.seek(std::io::SeekFrom::Start(resume_offset)).await?;
        let written = download_stream_any(conn, &req, &mut writer, cancel).await?;
        writer.flush().await?;
        return Ok(written);
    }

    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let temp_name = format!(
        ".rusmit_sync_part_{}_{}",
        dst.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "file".to_string()),
        random_hex_16()
    );
    let temp_path = parent.join(temp_name);
    let res = async {
        let mut writer = tokio::fs::File::create(&temp_path).await?;
        let written = download_stream_any(conn, &req, &mut writer, cancel).await?;
        writer.flush().await?;
        drop(writer);
        tokio::fs::rename(&temp_path, dst).await?;
        Ok(written)
    }
    .await;

    if res.is_err() {
        let _ = tokio::fs::remove_file(&temp_path).await;
    }
    res
}

async fn transfer_remote_to_remote(
    src_conn: &dyn RemoteConnection,
    src_path: &VfsPath,
    dst_conn: &dyn RemoteConnection,
    dst_path: &VfsPath,
    resume_offset: u64,
    cancel: &CancellationToken,
) -> RusmitResult<u64> {
    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("remote-to-remote relay cancelled"));
    }
    let src_stat = src_conn.stat(src_path, cancel).await.ok();
    let total_size = src_stat.map(|n| n.size_bytes);

    let (duplex_tx, mut duplex_rx) = tokio::io::duplex(STREAM_RELAY_CHUNK_BYTES * 2);
    let dl_req = TransferRequest {
        remote_path: src_path.clone(),
        byte_offset: resume_offset,
        total_size,
        gzipped: false,
    };
    let ul_req = TransferRequest {
        remote_path: dst_path.clone(),
        byte_offset: resume_offset,
        total_size,
        gzipped: false,
    };

    let dl_fut = Box::pin(async {
        let mut writer = ChecksumWriter::new(duplex_tx, ChecksumAlgorithm::Sha256);
        let n = download_stream_any(src_conn, &dl_req, &mut writer, cancel).await?;
        writer.shutdown().await?;
        let (_inner, _sha256_hex) = writer.into_inner();
        Ok::<u64, RusmitError>(n)
    });

    let ul_fut = Box::pin(upload_stream_any(dst_conn, &ul_req, &mut duplex_rx, cancel));

    let (_, uploaded) = tokio::try_join!(dl_fut, ul_fut)?;
    Ok(uploaded)
}

async fn copy_stream_chunked<R: tokio::io::AsyncRead + Unpin, W: tokio::io::AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    cancel: &CancellationToken,
) -> RusmitResult<u64> {
    let mut buf = vec![0u8; STREAM_RELAY_CHUNK_BYTES];
    let mut total = 0u64;
    loop {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("stream copy cancelled"));
        }
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n]).await?;
        total += n as u64;
    }
    Ok(total)
}

use crate::random_hex_16;

#[cfg(test)]
mod tests {
    use super::*;
    use rusmit_core::{SkipRule, SkipRuleKind};

    fn file_node(path: &str, size: u64, modified_at: Option<DateTime<Utc>>) -> VfsNode {
        let vpath = VfsPath::parse(path).expect("valid vfs path");
        let name = vpath.file_name().unwrap_or("root").to_string();
        let mut node = VfsNode::new(name, vpath, NodeKind::File, size);
        node.modified_at = modified_at;
        node
    }

    #[test]
    fn sync_options_defaults_and_normalize_relative_path_matrix() {
        let opts = SyncOptions::default();
        assert!(!opts.delete_orphaned);
        assert!(!opts.dry_run);
        assert_eq!(opts.direction, SyncDirection::LocalToRemote);
        assert_eq!(opts.criterion, ComparisonCriterion::ModTime);

        let root = VfsPath::parse("/srv/project").expect("root");
        let vfs_root = VfsPath::root();
        let nested = VfsPath::parse("/srv/project/sub/file.rs").expect("nested");
        let outside = VfsPath::parse("/srv/project_extra/file.rs").expect("outside");

        assert_eq!(
            normalize_relative_path(&root, Some(&root)).expect("self"),
            ""
        );
        assert_eq!(
            normalize_relative_path(&nested, Some(&root)).expect("child"),
            "sub/file.rs"
        );
        assert_eq!(
            normalize_relative_path(&nested, Some(&vfs_root)).expect("vfs root"),
            "srv/project/sub/file.rs"
        );
        assert_eq!(
            normalize_relative_path(&outside, Some(&root)).expect("non-prefix"),
            "srv/project_extra/file.rs"
        );
        assert_eq!(
            normalize_relative_path(&nested, None).expect("no root"),
            "srv/project/sub/file.rs"
        );
    }

    #[tokio::test]
    async fn modtime_tolerance_bidirectional_policy_and_execute_with_endpoints() {
        let cancel = CancellationToken::new();
        let now = Utc::now();
        let src_root = VfsPath::parse("/left").expect("l");
        let dst_root = VfsPath::parse("/right").expect("r");

        // 1. with_modtime_tolerance_secs clamps negative -> 0 and controls ModTime sensitivity
        let src = vec![file_node(
            "/left/a.txt",
            10,
            Some(now + Duration::seconds(4)),
        )];
        let dst = vec![file_node("/right/a.txt", 10, Some(now))];

        let strict_engine = FolderSyncEngine::default().with_modtime_tolerance_secs(-5);
        assert!(format!("{strict_engine:?}").contains("FolderSyncEngine"));
        let strict_plan = strict_engine
            .plan_with_roots(
                &src,
                &dst,
                Some(&src_root),
                Some(&dst_root),
                &SyncOptions::default(),
                &cancel,
            )
            .await
            .expect("strict plan");
        assert_eq!(strict_plan.actions.len(), 1);

        let tolerant_engine = FolderSyncEngine::new().with_modtime_tolerance_secs(5);
        let tol_plan = tolerant_engine
            .plan_with_roots(
                &src,
                &dst,
                Some(&src_root),
                Some(&dst_root),
                &SyncOptions::default(),
                &cancel,
            )
            .await
            .expect("tolerant plan");
        assert!(tol_plan.actions.is_empty());

        // 2. with_bidirectional_conflict_policy + execute_with_endpoints on real temp dirs
        let tmp_l = std::env::temp_dir().join(format!("rusmit_cmp_l_{}", uuid::Uuid::new_v4()));
        let tmp_r = std::env::temp_dir().join(format!("rusmit_cmp_r_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_l).expect("mkdir l");
        std::fs::create_dir_all(&tmp_r).expect("mkdir r");
        std::fs::write(tmp_l.join("doc.txt"), b"left-wins").expect("write l");
        std::fs::write(tmp_r.join("doc.txt"), b"right-loses-longer").expect("write r");

        let ep_l = SyncEndpoint::local(&tmp_l);
        let ep_r = SyncEndpoint::local(&tmp_r);
        assert!(format!("{ep_l:?}").contains("Local"));
        let bi_engine = FolderSyncEngine::new()
            .with_bidirectional_conflict_policy(SyncConflictPolicy::PreferRight);
        let bi_opts = SyncOptions {
            direction: SyncDirection::Bidirectional,
            criterion: ComparisonCriterion::Size,
            ..SyncOptions::default()
        };
        let l_nodes = collect_endpoint_tree(&ep_l, false, &cancel).await.unwrap();
        let r_nodes = collect_endpoint_tree(&ep_r, false, &cancel).await.unwrap();
        let l_vfs = ep_l.root_vfs_path().unwrap();
        let r_vfs = ep_r.root_vfs_path().unwrap();
        let bi_plan = bi_engine
            .plan_with_roots(
                &l_nodes,
                &r_nodes,
                Some(&l_vfs),
                Some(&r_vfs),
                &bi_opts,
                &cancel,
            )
            .await
            .expect("plan_with_roots bi");
        let rep = bi_engine
            .execute_with_endpoints(&bi_plan, &bi_opts, &ep_l, &ep_r, &cancel)
            .await
            .expect("execute_with_endpoints bi");
        assert_eq!(rep.transferred_count, 1);
        assert_eq!(
            std::fs::read(tmp_l.join("doc.txt")).unwrap(),
            b"right-loses-longer"
        );

        let _ = std::fs::remove_dir_all(&tmp_l);
        let _ = std::fs::remove_dir_all(&tmp_r);
    }

    #[tokio::test]
    async fn plan_applies_rules_cutoff_symlinks_offset_and_orphan_flag() {
        let engine = FolderSyncEngine::new();
        let cancel = CancellationToken::new();
        let now = Utc::now();

        let mut sym = VfsNode::new(
            "link.txt",
            VfsPath::parse("/link.txt").expect("p"),
            NodeKind::Alias,
            0,
        );
        sym.symlink_target = Some("new.txt".to_string());

        let mut src = vec![
            file_node("/.DS_Store", 64, Some(now)),
            file_node("/old_cutoff.txt", 32, Some(now - Duration::hours(5))),
            file_node("/same_with_offset.txt", 100, Some(now)),
            file_node("/newer.txt", 120, Some(now)),
            sym,
        ];
        src[2]
            .extended_attributes
            .insert("sha256".to_string(), "aaa".to_string());

        let dst = vec![
            // Destination is +3600s ahead of source clock (within 1s after offset).
            file_node(
                "/same_with_offset.txt",
                100,
                Some(now + Duration::seconds(3600)),
            ),
            file_node("/newer.txt", 120, Some(now + Duration::seconds(3500))),
            file_node("/orphan.txt", 50, Some(now)),
        ];

        let opts = SyncOptions {
            direction: SyncDirection::LocalToRemote,
            criterion: ComparisonCriterion::ModTime,
            delete_orphaned: true,
            follow_symlinks: false,
            time_offset_secs: 3600,
            auto_detect_offset: false,
            modified_since: Some(now - Duration::hours(1)),
            dry_run: true,
            skip_rules: vec![SkipRule {
                name: "dotfiles".to_string(),
                enabled: true,
                rule: SkipRuleKind::Dotfiles,
            }],
        };

        let plan = engine
            .plan(&src, &dst, &opts, &cancel)
            .await
            .expect("plan succeeds");
        assert!(plan.actions.iter().any(|a| matches!(
            a,
            SyncAction::Transfer { source, .. } if source.as_str() == "/newer.txt"
        )));
        assert!(!plan.actions.iter().any(|a| matches!(
            a,
            SyncAction::Transfer { source, .. } if source.as_str() == "/same_with_offset.txt"
        )));
        assert!(plan.actions.iter().any(|a| matches!(
            a,
            SyncAction::DeleteOrphan { target } if target.as_str() == "/orphan.txt"
        )));
        assert_eq!(
            plan.actions
                .iter()
                .filter(|a| matches!(a, SyncAction::Skip { .. }))
                .count(),
            3
        );

        let report = engine
            .execute(&plan, &opts, &cancel)
            .await
            .expect("dry run succeeds");
        assert_eq!(report.transferred_count, 1);
        assert_eq!(report.deleted_count, 1);
        assert_eq!(report.skipped_count, 3);
    }

    #[tokio::test]
    async fn bidirectional_baseline_detects_conflicts_and_propagates_deletes() {
        let engine = FolderSyncEngine::new();
        let cancel = CancellationToken::new();
        let t0 = Utc::now() - Duration::minutes(10);
        let t1 = Utc::now() - Duration::minutes(2);
        let t2 = Utc::now();

        let baseline = SyncSnapshot {
            captured_at: t0,
            entries: BTreeMap::from([
                (
                    "both_mod.txt".to_string(),
                    SyncSnapshotEntry {
                        relative_path: "both_mod.txt".to_string(),
                        kind: NodeKind::File,
                        size_bytes: 10,
                        modified_at: Some(t0),
                        sha256: None,
                    },
                ),
                (
                    "del_on_right.txt".to_string(),
                    SyncSnapshotEntry {
                        relative_path: "del_on_right.txt".to_string(),
                        kind: NodeKind::File,
                        size_bytes: 10,
                        modified_at: Some(t0),
                        sha256: None,
                    },
                ),
            ]),
        };

        let left = vec![
            file_node("/both_mod.txt", 15, Some(t1)),
            file_node("/del_on_right.txt", 10, Some(t0)),
            file_node("/new_left.txt", 20, Some(t1)),
        ];
        let right = vec![
            file_node("/both_mod.txt", 25, Some(t2)),
            file_node("/new_right.txt", 30, Some(t2)),
        ];

        let opts = BidirectionalSyncOptions {
            conflict_policy: SyncConflictPolicy::FailOnConflict,
            baseline: Some(baseline),
            ..BidirectionalSyncOptions::default()
        };

        let plan = engine
            .plan_bidirectional(&left, &right, &opts, &cancel)
            .await
            .expect("bi plan");

        assert!(plan.actions.iter().any(|a| matches!(
            a,
            BidirectionalAction::Conflict { relative_path, .. } if relative_path == "both_mod.txt"
        )));
        assert!(plan.actions.iter().any(|a| matches!(
            a,
            BidirectionalAction::DeleteLeft { target } if target.as_str() == "/del_on_right.txt"
        )));
        assert!(plan.actions.iter().any(|a| matches!(
            a,
            BidirectionalAction::LeftToRight { source, .. } if source.as_str() == "/new_left.txt"
        )));
        assert!(plan.actions.iter().any(|a| matches!(
            a,
            BidirectionalAction::RightToLeft { source, .. } if source.as_str() == "/new_right.txt"
        )));
    }

    #[tokio::test]
    async fn bidirectional_baseline_respects_time_offset_for_right_nodes() {
        let engine = FolderSyncEngine::new();
        let cancel = CancellationToken::new();
        let t0 = Utc::now() - Duration::minutes(10);

        let baseline = SyncSnapshot {
            captured_at: t0,
            entries: BTreeMap::from([
                (
                    "unchanged.txt".to_string(),
                    SyncSnapshotEntry {
                        relative_path: "unchanged.txt".to_string(),
                        kind: NodeKind::File,
                        size_bytes: 10,
                        modified_at: Some(t0),
                        sha256: None,
                    },
                ),
                (
                    "mod_left.txt".to_string(),
                    SyncSnapshotEntry {
                        relative_path: "mod_left.txt".to_string(),
                        kind: NodeKind::File,
                        size_bytes: 10,
                        modified_at: Some(t0),
                        sha256: None,
                    },
                ),
                (
                    "mod_right.txt".to_string(),
                    SyncSnapshotEntry {
                        relative_path: "mod_right.txt".to_string(),
                        kind: NodeKind::File,
                        size_bytes: 10,
                        modified_at: Some(t0),
                        sha256: None,
                    },
                ),
            ]),
        };

        // Right clock is +3600s ahead of left clock.
        let left = vec![
            file_node("/unchanged.txt", 10, Some(t0)),
            file_node("/mod_left.txt", 10, Some(t0 + Duration::seconds(60))),
            file_node("/mod_right.txt", 10, Some(t0)),
        ];
        let right = vec![
            file_node("/unchanged.txt", 10, Some(t0 + Duration::seconds(3600))),
            file_node("/mod_left.txt", 10, Some(t0 + Duration::seconds(3600))),
            file_node("/mod_right.txt", 10, Some(t0 + Duration::seconds(3660))),
        ];

        let opts = BidirectionalSyncOptions {
            base: SyncOptions {
                direction: SyncDirection::Bidirectional,
                criterion: ComparisonCriterion::ModTime,
                time_offset_secs: 3600,
                ..SyncOptions::default()
            },
            conflict_policy: SyncConflictPolicy::FailOnConflict,
            baseline: Some(baseline),
            delete_propagates: true,
            modtime_tolerance_secs: 2,
        };

        let plan = engine
            .plan_bidirectional(&left, &right, &opts, &cancel)
            .await
            .expect("bi plan with offset");

        assert!(
            !plan
                .actions
                .iter()
                .any(|a| matches!(a, BidirectionalAction::Conflict { .. })),
            "must not emit false conflicts when right clock is offset: {:?}",
            plan.actions
        );
        assert!(plan.actions.iter().any(|a| matches!(
            a,
            BidirectionalAction::LeftToRight { source, .. } if source.as_str() == "/mod_left.txt"
        )));
        assert!(plan.actions.iter().any(|a| matches!(
            a,
            BidirectionalAction::RightToLeft { source, .. } if source.as_str() == "/mod_right.txt"
        )));
        assert_eq!(plan.actions.len(), 2);
    }
}
