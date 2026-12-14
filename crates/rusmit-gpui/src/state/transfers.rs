use crate::state::browser::SelectedPane;
use chrono::{DateTime, Utc};
use rusmit_core::{ProgressSnapshot, TranscriptDirection, TranscriptEntry};
use rusmit_protocols::ProtocolKind;
use rusmit_queue::{JobState, TransferJob};
use rusmit_vfs::{ConflictMode, VfsPath};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use uuid::Uuid;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityQueueHudModel {
    pub jobs: Vec<TransferJob>,
    #[serde(default)]
    pub job_errors: std::collections::BTreeMap<Uuid, String>,
    pub progress: ProgressSnapshot,
    pub last_error: Option<String>,
    pub visible: bool,
    pub paused_job_ids: Vec<Uuid>,
    pub speed_limit_kbps: Option<u64>,
    pub throttle_enabled: bool,
    pub active_tab_only: bool,
}

impl ActivityQueueHudModel {
    pub fn active_count(&self) -> usize {
        self.jobs.iter().filter(|j| !j.state.is_terminal()).count()
    }

    pub fn finished_count(&self) -> usize {
        self.jobs.iter().filter(|j| j.state.is_terminal()).count()
    }

    pub fn failed_count(&self) -> usize {
        self.jobs
            .iter()
            .filter(|j| j.state == JobState::Failed)
            .count()
    }

    pub fn completed_count(&self) -> usize {
        self.jobs
            .iter()
            .filter(|j| j.state == JobState::Completed)
            .count()
    }

    pub fn is_paused(&self, id: Uuid) -> bool {
        self.paused_job_ids.contains(&id)
            || self
                .jobs
                .iter()
                .any(|j| j.id == id && j.state == JobState::Paused)
    }

    pub fn clear_finished(&mut self) -> usize {
        let before = self.jobs.len();
        self.jobs.retain(|j| {
            if j.state.is_terminal() {
                self.job_errors.remove(&j.id);
                self.paused_job_ids.retain(|&pid| pid != j.id);
                false
            } else {
                true
            }
        });
        self.last_error = None;
        before.saturating_sub(self.jobs.len())
    }

    pub fn remove_job(&mut self, id: Uuid) -> bool {
        let before = self.jobs.len();
        self.jobs.retain(|j| j.id != id);
        self.paused_job_ids.retain(|&pid| pid != id);
        self.job_errors.remove(&id);
        if self.failed_count() == 0 {
            self.last_error = None;
        }
        self.jobs.len() != before
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityWindowModel {
    pub open: bool,
    pub filter_state: Option<JobState>,
    pub selected_job_id: Option<Uuid>,
    pub show_completed: bool,
}

impl Default for ActivityWindowModel {
    fn default() -> Self {
        Self {
            open: false,
            filter_state: None,
            selected_job_id: None,
            show_completed: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscriptDrawerModel {
    pub entries: Vec<TranscriptEntry>,
    pub open: bool,
    pub filter_text: String,
    pub filter_direction: Option<TranscriptDirection>,
    pub auto_scroll: bool,
}

impl Default for TranscriptDrawerModel {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            open: false,
            filter_text: String::new(),
            filter_direction: None,
            auto_scroll: true,
        }
    }
}

impl TranscriptDrawerModel {
    pub fn filtered_entries(&self) -> Vec<&TranscriptEntry> {
        let q = self.filter_text.trim().to_ascii_lowercase();
        self.entries
            .iter()
            .filter(|e| {
                if let Some(dir) = self.filter_direction {
                    if e.direction != dir {
                        return false;
                    }
                }
                if q.is_empty() {
                    true
                } else {
                    e.text.to_ascii_lowercase().contains(&q)
                        || e.connection_id.to_ascii_lowercase().contains(&q)
                }
            })
            .collect()
    }

    pub fn export_text(&self) -> String {
        self.entries
            .iter()
            .map(|e| format!("[{}] {:?}: {}", e.timestamp_utc, e.direction, e.text))
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingConflictTransfer {
    pub source_path: VfsPath,
    pub dest_path: VfsPath,
    pub size_bytes: Option<u64>,
    #[serde(default)]
    pub job_id: Option<Uuid>,
    #[serde(default)]
    pub source_endpoint: Option<DragDropEndpoint>,
    #[serde(default)]
    pub dest_endpoint: Option<DragDropEndpoint>,
}

impl PendingConflictTransfer {
    pub fn new(source_path: VfsPath, dest_path: VfsPath, size_bytes: Option<u64>) -> Self {
        Self {
            source_path,
            dest_path,
            size_bytes,
            job_id: None,
            source_endpoint: None,
            dest_endpoint: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedConflictTransfer {
    pub pending: PendingConflictTransfer,
    pub mode: ConflictMode,
    pub apply_to_all: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictPromptModel {
    pub target_path: VfsPath,
    pub selected_mode: ConflictMode,
    pub apply_to_all: bool,
    pub open: bool,
    pub source_size: Option<u64>,
    pub dest_size: Option<u64>,
    pub source_modified: Option<DateTime<Utc>>,
    pub dest_modified: Option<DateTime<Utc>>,
    pub stop_remaining: bool,
    #[serde(default)]
    pub pending_transfer: Option<PendingConflictTransfer>,
}

impl Default for ConflictPromptModel {
    fn default() -> Self {
        Self {
            target_path: VfsPath::root(),
            selected_mode: ConflictMode::Ask,
            apply_to_all: false,
            open: false,
            source_size: None,
            dest_size: None,
            source_modified: None,
            dest_modified: None,
            stop_remaining: false,
            pending_transfer: None,
        }
    }
}

impl ConflictPromptModel {
    pub fn open_for_conflict(
        &mut self,
        source_path: VfsPath,
        dest_path: VfsPath,
        size_bytes: Option<u64>,
        dest_size: Option<u64>,
    ) {
        self.open_with_pending(
            PendingConflictTransfer::new(source_path, dest_path, size_bytes),
            dest_size,
        );
    }

    pub fn open_with_pending(&mut self, pending: PendingConflictTransfer, dest_size: Option<u64>) {
        self.target_path = pending.dest_path.clone();
        self.source_size = pending.size_bytes;
        self.dest_size = dest_size;
        self.pending_transfer = Some(pending);
        self.stop_remaining = false;
        self.open = true;
    }

    pub fn has_pending(&self) -> bool {
        self.pending_transfer.is_some()
    }

    /// Applies the user's conflict choice, clears `pending_transfer`, and updates
    /// `default_conflict_mode` when `apply_to_all` is enabled.
    pub fn resolve(
        &mut self,
        mode: ConflictMode,
        apply_to_all: bool,
        default_conflict_mode: &mut ConflictMode,
    ) -> Option<ResolvedConflictTransfer> {
        self.selected_mode = mode;
        self.apply_to_all = apply_to_all;
        self.stop_remaining = false;
        self.open = false;
        if apply_to_all {
            *default_conflict_mode = mode;
        }
        self.pending_transfer
            .take()
            .map(|pending| ResolvedConflictTransfer {
                pending,
                mode,
                apply_to_all,
            })
    }

    pub fn stop_all(&mut self) -> Option<PendingConflictTransfer> {
        self.stop_remaining = true;
        self.open = false;
        self.pending_transfer.take()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorPanelEntry {
    pub id: Uuid,
    pub item_path: String,
    pub error_message: String,
    pub timestamp_utc: DateTime<Utc>,
    pub retryable: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupErrorModel {
    pub open: bool,
    pub title: String,
    pub entries: Vec<ErrorPanelEntry>,
    pub selected_index: Option<usize>,
}

impl GroupErrorModel {
    pub fn push_error(
        &mut self,
        item_path: impl Into<String>,
        message: impl Into<String>,
        retryable: bool,
    ) {
        self.entries.push(ErrorPanelEntry {
            id: Uuid::new_v4(),
            item_path: item_path.into(),
            error_message: message.into(),
            timestamp_utc: Utc::now(),
            retryable,
        });
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.selected_index = None;
        self.open = false;
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DragDropEndpoint {
    Local {
        root_dir: PathBuf,
    },
    Remote {
        protocol: ProtocolKind,
        host: String,
        directory: VfsPath,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DragDropPayload {
    pub source_pane: SelectedPane,
    pub source_endpoint: DragDropEndpoint,
    pub items: Vec<VfsPath>,
    pub bypass_rules: bool,
    pub conflict_mode: ConflictMode,
}

impl DragDropPayload {
    pub fn resolve_transfer_jobs(&self, dest_dir: &VfsPath) -> Vec<TransferJob> {
        self.items
            .iter()
            .filter_map(|src| {
                let name = src.file_name()?;
                let dst = dest_dir.join(name).ok()?;
                let mut job = TransferJob::new(src.clone(), dst);
                job.conflict_mode = self.conflict_mode;
                Some(job)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflict_prompt_pending_transfer_resolve_and_apply_to_all() {
        let mut prompt = ConflictPromptModel::default();
        let mut default_mode = ConflictMode::Ask;
        let src = VfsPath::parse("/local/report.pdf").expect("src");
        let dst = VfsPath::parse("/remote/report.pdf").expect("dst");

        prompt.open_for_conflict(src.clone(), dst.clone(), Some(1024), Some(512));
        assert!(prompt.open);
        assert!(prompt.has_pending());
        assert_eq!(prompt.target_path, dst);

        let resolved = prompt
            .resolve(ConflictMode::Overwrite, true, &mut default_mode)
            .expect("resolved transfer");
        assert!(!prompt.open);
        assert!(!prompt.has_pending());
        assert_eq!(resolved.mode, ConflictMode::Overwrite);
        assert!(resolved.apply_to_all);
        assert_eq!(resolved.pending.source_path, src);
        assert_eq!(resolved.pending.dest_path, dst);
        assert_eq!(resolved.pending.size_bytes, Some(1024));
        assert_eq!(default_mode, ConflictMode::Overwrite);
    }

    #[test]
    fn activity_hud_clear_finished_and_remove_job_preserve_active_transfers() {
        let mut job_done = TransferJob::new(
            VfsPath::parse("/a.txt").expect("a"),
            VfsPath::parse("/dst/a.txt").expect("da"),
        );
        job_done.transition_to(JobState::Running).expect("run");
        job_done.transition_to(JobState::Completed).expect("done");

        let mut job_failed = TransferJob::new(
            VfsPath::parse("/b.xlsx").expect("b"),
            VfsPath::parse("/b.xlsx").expect("db"),
        );
        job_failed
            .transition_to(JobState::AcquiringConnection)
            .expect("acq");
        job_failed.transition_to(JobState::Failed).expect("fail");
        let failed_id = job_failed.id;

        let job_queued = TransferJob::new(
            VfsPath::parse("/c.md").expect("c"),
            VfsPath::parse("/dst/c.md").expect("dc"),
        );
        let queued_id = job_queued.id;

        let mut hud = ActivityQueueHudModel {
            jobs: vec![job_done, job_failed, job_queued],
            last_error: Some("PermissionDenied: /b.xlsx".to_string()),
            visible: true,
            ..Default::default()
        };
        hud.job_errors
            .insert(failed_id, "PermissionDenied: /b.xlsx".to_string());

        assert_eq!(hud.finished_count(), 2);
        assert_eq!(hud.active_count(), 1);
        assert!(ActivityWindowModel::default().show_completed);

        // Removing the single failed row clears last_error & job_errors while keeping the rest
        assert!(hud.remove_job(failed_id));
        assert_eq!(hud.failed_count(), 0);
        assert!(hud.last_error.is_none());
        assert!(!hud.job_errors.contains_key(&failed_id));
        assert_eq!(hud.jobs.len(), 2);

        // Clearing finished removes Completed job while preserving Queued active job
        let cleared = hud.clear_finished();
        assert_eq!(cleared, 1);
        assert_eq!(hud.jobs.len(), 1);
        assert_eq!(hud.jobs[0].id, queued_id);
        assert_eq!(hud.finished_count(), 0);
        assert_eq!(hud.active_count(), 1);
    }
}
