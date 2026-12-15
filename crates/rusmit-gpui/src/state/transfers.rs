use super::browser::SelectedPane;
use chrono::{DateTime, Utc};
use rusmit_core::{ProgressSnapshot, TranscriptDirection, TranscriptEntry};
use rusmit_protocols::ProtocolKind;
use rusmit_queue::{JobState, LiveJobProgress, TransferJob};
use rusmit_vfs::{ConflictMode, VfsPath};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobByteProgress {
    pub bytes_transferred: u64,
    pub total_bytes: Option<u64>,
    pub bytes_per_second: u64,
}

impl JobByteProgress {
    pub fn fraction(&self) -> Option<f32> {
        let total = self.total_bytes?;
        if total == 0 {
            Some(1.0)
        } else {
            Some((self.bytes_transferred as f64 / total as f64).clamp(0.0, 1.0) as f32)
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityQueueHudModel {
    pub jobs: Vec<TransferJob>,
    #[serde(default)]
    pub job_errors: std::collections::BTreeMap<Uuid, String>,
    #[serde(default)]
    pub job_progress: std::collections::BTreeMap<Uuid, JobByteProgress>,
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
                self.job_progress.remove(&j.id);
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
        self.job_progress.remove(&id);
        if self.failed_count() == 0 {
            self.last_error = None;
        }
        self.jobs.len() != before
    }

    pub fn apply_live_snapshot(&mut self, live: &[LiveJobProgress]) {
        let mut jobs = Vec::with_capacity(live.len());
        let mut sum_done = 0u64;
        let mut sum_total = 0u64;
        let mut all_active_totals_known = true;
        let mut any_active = false;
        let mut sum_bps = 0u64;
        let mut current_item: Option<String> = None;

        self.job_progress.clear();
        for entry in live {
            self.job_progress.insert(
                entry.job.id,
                JobByteProgress {
                    bytes_transferred: entry.bytes_transferred,
                    total_bytes: entry.total_bytes,
                    bytes_per_second: entry.bytes_per_second,
                },
            );
            if !entry.job.state.is_terminal() {
                any_active = true;
                sum_done = sum_done.saturating_add(entry.bytes_transferred);
                if let Some(tb) = entry.total_bytes {
                    sum_total = sum_total.saturating_add(tb);
                } else {
                    all_active_totals_known = false;
                }
                sum_bps = sum_bps.saturating_add(entry.bytes_per_second);
                if current_item.is_none()
                    || matches!(
                        entry.job.state,
                        JobState::Running | JobState::AcquiringConnection
                    )
                {
                    let fname = entry
                        .job
                        .source_path
                        .file_name()
                        .unwrap_or(entry.job.source_path.as_str())
                        .to_string();
                    if current_item.is_none() || entry.job.state == JobState::Running {
                        current_item = Some(fname);
                    }
                }
            }
            jobs.push(entry.job.clone());
        }

        let total_items = jobs.len() as u64;
        let completed_items = jobs
            .iter()
            .filter(|j| j.state == JobState::Completed)
            .count() as u64;

        self.jobs = jobs;
        self.progress = ProgressSnapshot {
            bytes_transferred: sum_done,
            total_bytes: if any_active && all_active_totals_known {
                Some(sum_total)
            } else {
                None
            },
            items_completed: completed_items,
            total_items: Some(total_items),
            bytes_per_second: sum_bps,
            current_item,
        };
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
    fn job_byte_progress_and_activity_hud_lifecycle() {
        let frac = |done, total| {
            JobByteProgress {
                bytes_transferred: done,
                total_bytes: total,
                bytes_per_second: 100,
            }
            .fraction()
        };
        assert_eq!(
            (frac(0, None), frac(0, Some(0)), frac(900, Some(450))),
            (None, Some(1.0), Some(1.0))
        );

        let mk_job = |src: &str, dst: &str, states: &[JobState]| {
            let mut j = TransferJob::new(
                VfsPath::parse(src).expect("src"),
                VfsPath::parse(dst).expect("dst"),
            );
            for &st in states {
                j.transition_to(st).expect("state transition");
            }
            j
        };
        let job_done = mk_job(
            "/a.txt",
            "/dst/a.txt",
            &[JobState::Running, JobState::Completed],
        );
        let job_failed = mk_job(
            "/b.xlsx",
            "/dst/b.xlsx",
            &[JobState::AcquiringConnection, JobState::Failed],
        );
        let failed_id = job_failed.id;
        let job_paused = mk_job("/c.md", "/dst/c.md", &[JobState::Running, JobState::Paused]);
        let paused_id = job_paused.id;
        let running_job = mk_job(
            "/src/bundle.tar.gz",
            "/dst/bundle.tar.gz",
            &[JobState::Running],
        );
        let run_id = running_job.id;

        let mut hud = ActivityQueueHudModel::default();
        hud.apply_live_snapshot(&[
            LiveJobProgress {
                job: job_done,
                bytes_transferred: 1024,
                total_bytes: Some(1024),
                bytes_per_second: 0,
            },
            LiveJobProgress {
                job: job_failed,
                bytes_transferred: 0,
                total_bytes: Some(512),
                bytes_per_second: 0,
            },
            LiveJobProgress {
                job: job_paused,
                bytes_transferred: 100,
                total_bytes: Some(200),
                bytes_per_second: 0,
            },
            LiveJobProgress {
                job: running_job,
                bytes_transferred: 400,
                total_bytes: Some(800),
                bytes_per_second: 250,
            },
        ]);
        hud.job_errors.insert(failed_id, "denied".to_string());
        hud.last_error = Some("denied".to_string());

        assert_eq!((hud.active_count(), hud.finished_count()), (2, 2));
        assert_eq!((hud.failed_count(), hud.completed_count()), (1, 1));
        assert!(hud.is_paused(paused_id) && !hud.is_paused(run_id));
        assert_eq!(
            (hud.progress.total_bytes, hud.progress.bytes_transferred),
            (Some(1000), 500)
        );
        assert_eq!(hud.progress.current_item.as_deref(), Some("bundle.tar.gz"));
        assert!((hud.job_progress[&run_id].fraction().expect("f") - 0.5).abs() < 1e-4);

        assert!(hud.remove_job(failed_id) && !hud.remove_job(failed_id));
        assert!(hud.last_error.is_none());
        assert_eq!(hud.clear_finished(), 1);
        assert_eq!(hud.jobs.len(), 2);
        assert!(ActivityWindowModel::default().show_completed);
    }

    #[test]
    fn conflict_prompt_drag_drop_transcript_and_group_errors() {
        let mut prompt = ConflictPromptModel::default();
        let mut default_mode = ConflictMode::Ask;
        let src = VfsPath::parse("/local/report.pdf").expect("src");
        let dst = VfsPath::parse("/remote/report.pdf").expect("dst");

        prompt.open_for_conflict(src.clone(), dst.clone(), Some(1024), Some(512));
        assert!(prompt.open && prompt.has_pending());
        let resolved_single = prompt
            .resolve(ConflictMode::Resume, false, &mut default_mode)
            .expect("single resolve");
        assert_eq!(resolved_single.mode, ConflictMode::Resume);
        assert_eq!(default_mode, ConflictMode::Ask);

        prompt.open_with_pending(
            PendingConflictTransfer::new(src.clone(), dst.clone(), None),
            None,
        );
        let stopped = prompt.stop_all().expect("stopped pending");
        assert!(prompt.stop_remaining && !prompt.open && !prompt.has_pending());
        assert_eq!(stopped.dest_path, dst);

        prompt.open_for_conflict(src, dst, Some(10), Some(10));
        let _ = prompt.resolve(ConflictMode::Overwrite, true, &mut default_mode);
        assert_eq!(default_mode, ConflictMode::Overwrite);

        let dnd = DragDropPayload {
            source_pane: SelectedPane::Left,
            source_endpoint: DragDropEndpoint::Local {
                root_dir: PathBuf::from("/tmp"),
            },
            items: vec![
                VfsPath::root(),
                VfsPath::parse("/tmp/photo.png").expect("photo"),
            ],
            bypass_rules: false,
            conflict_mode: ConflictMode::Skip,
        };
        let jobs = dnd.resolve_transfer_jobs(&VfsPath::parse("/srv/img").expect("dir"));
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].destination_path.as_str(), "/srv/img/photo.png");
        assert_eq!(jobs[0].conflict_mode, ConflictMode::Skip);

        let mut drawer = TranscriptDrawerModel {
            entries: vec![
                TranscriptEntry {
                    timestamp_utc: Utc::now(),
                    connection_id: "conn-alpha".to_string(),
                    direction: TranscriptDirection::Outgoing,
                    text: "USER deploy".to_string(),
                },
                TranscriptEntry {
                    timestamp_utc: Utc::now(),
                    connection_id: "conn-beta".to_string(),
                    direction: TranscriptDirection::Incoming,
                    text: "230 Logged in".to_string(),
                },
            ],
            filter_direction: Some(TranscriptDirection::Incoming),
            filter_text: "logged".to_string(),
            ..Default::default()
        };
        assert_eq!(drawer.filtered_entries().len(), 1);
        assert!(drawer.export_text().contains("230 Logged in"));
        drawer.clear();
        assert!(drawer.entries.is_empty());

        let mut grp_err = GroupErrorModel {
            open: true,
            selected_index: Some(0),
            ..Default::default()
        };
        grp_err.push_error("/remote/a.bin", "timeout", true);
        assert_eq!(grp_err.entries.len(), 1);
        grp_err.clear();
        assert!(grp_err.entries.is_empty() && !grp_err.open && grp_err.selected_index.is_none());
    }
}
