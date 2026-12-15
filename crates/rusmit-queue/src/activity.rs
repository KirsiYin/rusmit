use crate::pool::{ConnectionPool, EndpointKey};
use crate::throttle::{SharedBandwidthThrottle, TransferDirection};
use rusmit_core::{
    CancellationToken, ErrorKind, ProgressSnapshot, RusmitError, RusmitResult, SkipDecision,
    SkipPredicate, SkipRule,
};
use rusmit_protocols::FtpConnection;
use rusmit_protocols::connection::{
    ConnectionCredentials, ConnectionFactory, ConnectionOptions, DefaultStreamingAdapter,
    TransferRequest,
};
use rusmit_protocols::protocol::{ProtocolFamily, ProtocolKind};
use rusmit_vfs::{
    ChecksumAlgorithm, ChecksumStream, ConflictMode, LocalFsClient, VfsPath, unique_keep_both_name,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::{Semaphore, broadcast, watch};
use tokio::task::JoinSet;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Queued,
    AcquiringConnection,
    Running,
    Paused,
    Completed,
    Failed,
    Cancelled,
}

impl JobState {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }

    pub fn can_transition_to(self, next: Self) -> bool {
        if self.is_terminal() {
            return false;
        }
        matches!(
            (self, next),
            (
                Self::Queued,
                Self::AcquiringConnection | Self::Running | Self::Cancelled
            ) | (
                Self::AcquiringConnection,
                Self::Running | Self::Failed | Self::Cancelled
            ) | (
                Self::Running,
                Self::Paused | Self::Completed | Self::Failed | Self::Cancelled
            ) | (Self::Paused, Self::Running | Self::Cancelled)
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferJob {
    pub id: Uuid,
    pub source_path: VfsPath,
    pub destination_path: VfsPath,
    pub state: JobState,
    pub conflict_mode: ConflictMode,
}

impl TransferJob {
    pub fn new(source_path: VfsPath, destination_path: VfsPath) -> Self {
        Self {
            id: Uuid::new_v4(),
            source_path,
            destination_path,
            state: JobState::Queued,
            conflict_mode: ConflictMode::Ask,
        }
    }

    pub fn transition_to(&mut self, next: JobState) -> RusmitResult<()> {
        if !self.state.can_transition_to(next) {
            return Err(RusmitError::configuration_invalid(format!(
                "invalid job state transition from {:?} to {:?}",
                self.state, next
            )));
        }
        self.state = next;
        Ok(())
    }
}

pub trait ConflictResolver: Send + Sync {
    fn resolve(&self, path: &VfsPath) -> ConflictMode;
}

#[derive(Debug, Default, Clone)]
pub struct RuleSet {
    pub rules: Vec<SkipRule>,
}

impl RuleSet {
    pub fn compile(&self) -> RusmitResult<SkipPredicate> {
        SkipPredicate::compile(&self.rules)
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferEndpoint {
    Local(PathBuf),
    Remote {
        key: EndpointKey,
        creds: ConnectionCredentials,
        path: VfsPath,
        options: ConnectionOptions,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueRunReport {
    pub completed: usize,
    pub skipped: usize,
    pub failed: usize,
    pub cancelled: usize,
    pub bytes_transferred: u64,
    pub used_fxp_count: usize,
}

const UNKNOWN_TOTAL_BYTES: u64 = u64::MAX;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveJobProgress {
    pub job: TransferJob,
    pub bytes_transferred: u64,
    pub total_bytes: Option<u64>,
    pub bytes_per_second: u64,
}

fn compute_bps(delta_bytes: u64, elapsed: Duration) -> u64 {
    let secs = elapsed.as_secs_f64();
    if secs < 0.03 || delta_bytes == 0 {
        0
    } else {
        (delta_bytes as f64 / secs) as u64
    }
}

#[derive(Debug, Clone)]
struct JobRuntimeControl {
    order: usize,
    job_meta: TransferJob,
    cancel: CancellationToken,
    pause_tx: watch::Sender<bool>,
    state: Arc<Mutex<JobState>>,
    bytes_done: Arc<AtomicU64>,
    total_bytes: Arc<AtomicU64>,
    bytes_per_sec: Arc<AtomicU64>,
}

#[derive(Debug)]
struct JobRuntimeRecord {
    order: usize,
    priority: u8,
    source: Option<TransferEndpoint>,
    destination: Option<TransferEndpoint>,
    control: JobRuntimeControl,
    retries: u32,
    bytes_transferred: u64,
    checksum_sha256: Option<String>,
    used_fxp: bool,
    skip_decision: Option<SkipDecision>,
    last_error: Option<RusmitError>,
}

#[derive(Clone)]
pub struct ActivityQueueController {
    controls: Arc<Mutex<HashMap<Uuid, JobRuntimeControl>>>,
    progress_tx: broadcast::Sender<ProgressSnapshot>,
}

impl std::fmt::Debug for ActivityQueueController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActivityQueueController").finish()
    }
}

impl ActivityQueueController {
    pub fn pause_job(&self, id: Uuid) -> RusmitResult<()> {
        let guard = self
            .controls
            .lock()
            .map_err(|_| RusmitError::new(ErrorKind::Internal, "controls lock poisoned"))?;
        let ctrl = guard
            .get(&id)
            .ok_or_else(|| RusmitError::not_found(format!("unknown job {id}")))?;
        let _ = ctrl.pause_tx.send(true);
        if let Ok(mut st) = ctrl.state.lock() {
            if st.can_transition_to(JobState::Paused) {
                *st = JobState::Paused;
            }
        }
        Ok(())
    }

    pub fn resume_job(&self, id: Uuid) -> RusmitResult<()> {
        let guard = self
            .controls
            .lock()
            .map_err(|_| RusmitError::new(ErrorKind::Internal, "controls lock poisoned"))?;
        let ctrl = guard
            .get(&id)
            .ok_or_else(|| RusmitError::not_found(format!("unknown job {id}")))?;
        let _ = ctrl.pause_tx.send(false);
        if let Ok(mut st) = ctrl.state.lock() {
            if *st == JobState::Paused && st.can_transition_to(JobState::Running) {
                *st = JobState::Running;
            }
        }
        Ok(())
    }

    pub fn cancel_job(&self, id: Uuid) -> RusmitResult<()> {
        let guard = self
            .controls
            .lock()
            .map_err(|_| RusmitError::new(ErrorKind::Internal, "controls lock poisoned"))?;
        let ctrl = guard
            .get(&id)
            .ok_or_else(|| RusmitError::not_found(format!("unknown job {id}")))?;
        ctrl.cancel.cancel();
        let _ = ctrl.pause_tx.send(false);
        if let Ok(mut st) = ctrl.state.lock() {
            if !st.is_terminal() {
                *st = JobState::Cancelled;
            }
        }
        Ok(())
    }

    pub fn cancel_all(&self) {
        if let Ok(guard) = self.controls.lock() {
            for ctrl in guard.values() {
                ctrl.cancel.cancel();
                let _ = ctrl.pause_tx.send(false);
                if let Ok(mut st) = ctrl.state.lock() {
                    if !st.is_terminal() {
                        *st = JobState::Cancelled;
                    }
                }
            }
        }
    }

    pub fn job_state(&self, id: Uuid) -> Option<JobState> {
        let guard = self.controls.lock().ok()?;
        let ctrl = guard.get(&id)?;
        ctrl.state.lock().ok().map(|s| *s)
    }

    pub fn subscribe_progress(&self) -> broadcast::Receiver<ProgressSnapshot> {
        self.progress_tx.subscribe()
    }

    /// Lock-free (with respect to `ActivityQueue`'s async execution lock) snapshot
    /// of all tracked jobs and their live atomic byte counts and transfer speeds.
    pub fn live_jobs_snapshot(&self) -> Vec<LiveJobProgress> {
        let Ok(guard) = self.controls.lock() else {
            return Vec::new();
        };
        let mut items: Vec<(usize, LiveJobProgress)> = guard
            .values()
            .map(|ctrl| {
                let mut job = ctrl.job_meta.clone();
                if let Ok(st) = ctrl.state.lock() {
                    job.state = *st;
                }
                let raw_total = ctrl.total_bytes.load(Ordering::Relaxed);
                let total_bytes = if raw_total == UNKNOWN_TOTAL_BYTES {
                    None
                } else {
                    Some(raw_total)
                };
                let bytes_transferred = ctrl.bytes_done.load(Ordering::Relaxed);
                let bytes_per_second = if job.state == JobState::Running {
                    ctrl.bytes_per_sec.load(Ordering::Relaxed)
                } else {
                    0
                };
                (
                    ctrl.order,
                    LiveJobProgress {
                        job,
                        bytes_transferred,
                        total_bytes,
                        bytes_per_second,
                    },
                )
            })
            .collect();
        items.sort_by_key(|(ord, _)| *ord);
        items.into_iter().map(|(_, p)| p).collect()
    }
}

pub struct ActivityQueue {
    jobs: Vec<TransferJob>,
    runtime: HashMap<Uuid, JobRuntimeRecord>,
    controls: Arc<Mutex<HashMap<Uuid, JobRuntimeControl>>>,
    next_order: usize,
    max_concurrency: usize,
    max_retries: u32,
    prefer_fxp: bool,
    rules: RuleSet,
    throttle: SharedBandwidthThrottle,
    conflict_resolver: Option<Arc<dyn ConflictResolver>>,
    progress_tx: broadcast::Sender<ProgressSnapshot>,
}

impl std::fmt::Debug for ActivityQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActivityQueue")
            .field("jobs_len", &self.jobs.len())
            .field("max_concurrency", &self.max_concurrency)
            .field("max_retries", &self.max_retries)
            .field("prefer_fxp", &self.prefer_fxp)
            .finish()
    }
}

impl Default for ActivityQueue {
    fn default() -> Self {
        let (progress_tx, _) = broadcast::channel(128);
        Self {
            jobs: Vec::new(),
            runtime: HashMap::new(),
            controls: Arc::new(Mutex::new(HashMap::new())),
            next_order: 0,
            max_concurrency: 4,
            max_retries: 2,
            prefer_fxp: true,
            rules: RuleSet::default(),
            throttle: SharedBandwidthThrottle::unlimited(),
            conflict_resolver: None,
            progress_tx,
        }
    }
}

impl ActivityQueue {
    pub fn with_config(max_concurrency: usize, max_retries: u32, prefer_fxp: bool) -> Self {
        Self {
            max_concurrency: max_concurrency.max(1),
            max_retries,
            prefer_fxp,
            ..Self::default()
        }
    }

    pub fn set_rule_set(&mut self, rules: RuleSet) {
        self.rules = rules;
    }

    pub fn set_throttle(&mut self, throttle: SharedBandwidthThrottle) {
        self.throttle = throttle;
    }

    pub fn set_conflict_resolver(&mut self, resolver: Arc<dyn ConflictResolver>) {
        self.conflict_resolver = Some(resolver);
    }

    pub fn controller(&self) -> ActivityQueueController {
        ActivityQueueController {
            controls: Arc::clone(&self.controls),
            progress_tx: self.progress_tx.clone(),
        }
    }

    pub fn subscribe_progress(&self) -> broadcast::Receiver<ProgressSnapshot> {
        self.progress_tx.subscribe()
    }

    pub fn enqueue(&mut self, job: TransferJob) -> Uuid {
        self.enqueue_internal(job, None, None, 128)
    }

    pub fn enqueue_with_endpoints(
        &mut self,
        job: TransferJob,
        source: TransferEndpoint,
        destination: TransferEndpoint,
    ) -> Uuid {
        self.enqueue_internal(job, Some(source), Some(destination), 128)
    }

    pub fn enqueue_with_priority(
        &mut self,
        job: TransferJob,
        source: TransferEndpoint,
        destination: TransferEndpoint,
        priority: u8,
    ) -> Uuid {
        self.enqueue_internal(job, Some(source), Some(destination), priority)
    }

    fn enqueue_internal(
        &mut self,
        job: TransferJob,
        source: Option<TransferEndpoint>,
        destination: Option<TransferEndpoint>,
        priority: u8,
    ) -> Uuid {
        let id = job.id;
        let order = self.next_order;
        self.next_order += 1;

        let (pause_tx, _) = watch::channel(false);
        let control = JobRuntimeControl {
            order,
            job_meta: job.clone(),
            cancel: CancellationToken::new(),
            pause_tx,
            state: Arc::new(Mutex::new(job.state)),
            bytes_done: Arc::new(AtomicU64::new(0)),
            total_bytes: Arc::new(AtomicU64::new(UNKNOWN_TOTAL_BYTES)),
            bytes_per_sec: Arc::new(AtomicU64::new(0)),
        };

        if let Ok(mut guard) = self.controls.lock() {
            guard.insert(id, control.clone());
        }

        self.runtime.insert(
            id,
            JobRuntimeRecord {
                order,
                priority,
                source,
                destination,
                control,
                retries: 0,
                bytes_transferred: 0,
                checksum_sha256: None,
                used_fxp: false,
                skip_decision: None,
                last_error: None,
            },
        );
        self.jobs.push(job);
        id
    }

    pub fn pause_job(&mut self, id: Uuid) -> RusmitResult<()> {
        self.controller().pause_job(id)?;
        if let Some(job) = self.jobs.iter_mut().find(|j| j.id == id) {
            if job.state.can_transition_to(JobState::Paused) {
                let _ = job.transition_to(JobState::Paused);
            }
        }
        Ok(())
    }

    pub fn resume_job(&mut self, id: Uuid) -> RusmitResult<()> {
        self.controller().resume_job(id)?;
        if let Some(job) = self.jobs.iter_mut().find(|j| j.id == id) {
            if job.state == JobState::Paused {
                let _ = job.transition_to(JobState::Running);
            }
        }
        Ok(())
    }

    pub fn cancel_job(&mut self, id: Uuid) -> RusmitResult<()> {
        self.controller().cancel_job(id)?;
        if let Some(job) = self.jobs.iter_mut().find(|j| j.id == id) {
            if !job.state.is_terminal() {
                let _ = job.transition_to(JobState::Cancelled);
            }
        }
        Ok(())
    }

    pub fn cancel_all(&mut self) {
        self.controller().cancel_all();
        for job in &mut self.jobs {
            if !job.state.is_terminal() {
                let _ = job.transition_to(JobState::Cancelled);
            }
        }
    }

    pub fn jobs(&self) -> &[TransferJob] {
        &self.jobs
    }

    pub fn job_error(&self, id: Uuid) -> Option<&RusmitError> {
        self.runtime.get(&id).and_then(|r| r.last_error.as_ref())
    }

    pub fn job_errors_map(&self) -> std::collections::BTreeMap<Uuid, String> {
        self.runtime
            .iter()
            .filter_map(|(&id, rec)| rec.last_error.as_ref().map(|e| (id, e.to_string())))
            .collect()
    }

    /// Removes all terminal (`Completed`, `Failed`, `Cancelled`) jobs from the queue history,
    /// leaving active/queued/paused transfers untouched. Returns the number of removed jobs.
    pub fn clear_finished(&mut self) -> usize {
        let mut removed_ids = Vec::new();
        self.jobs.retain(|job| {
            if job.state.is_terminal() {
                removed_ids.push(job.id);
                false
            } else {
                true
            }
        });
        if !removed_ids.is_empty() {
            let mut ctrl_guard = self.controls.lock().ok();
            for id in &removed_ids {
                self.runtime.remove(id);
                if let Some(ref mut map) = ctrl_guard {
                    map.remove(id);
                }
            }
        }
        removed_ids.len()
    }

    /// Removes a single job by `id` (cancelling it first if still non-terminal).
    pub fn remove_job(&mut self, id: Uuid) -> bool {
        let Some(pos) = self.jobs.iter().position(|j| j.id == id) else {
            return false;
        };
        if !self.jobs[pos].state.is_terminal() {
            let _ = self.cancel_job(id);
        }
        self.jobs.remove(pos);
        self.runtime.remove(&id);
        if let Ok(mut guard) = self.controls.lock() {
            guard.remove(&id);
        }
        true
    }

    pub fn job_skip_decision(&self, id: Uuid) -> Option<SkipDecision> {
        self.runtime.get(&id).and_then(|r| r.skip_decision)
    }

    pub fn job_checksum_sha256(&self, id: Uuid) -> Option<&str> {
        self.runtime
            .get(&id)
            .and_then(|r| r.checksum_sha256.as_deref())
    }

    pub async fn run_pending(
        &mut self,
        pool: &ConnectionPool,
        factory: &Arc<dyn ConnectionFactory>,
        cancel: &CancellationToken,
    ) -> RusmitResult<QueueRunReport> {
        let predicate = self.rules.compile()?;
        let mut report = QueueRunReport::default();

        // Collect queued jobs ordered by priority desc, then FIFO order asc.
        let mut pending_indices: Vec<usize> = self
            .jobs
            .iter()
            .enumerate()
            .filter(|(_, j)| j.state == JobState::Queued)
            .map(|(idx, _)| idx)
            .collect();

        pending_indices.sort_by(|&a, &b| {
            let ra = &self.runtime[&self.jobs[a].id];
            let rb = &self.runtime[&self.jobs[b].id];
            rb.priority
                .cmp(&ra.priority)
                .then_with(|| ra.order.cmp(&rb.order))
        });

        let sem = Arc::new(Semaphore::new(self.max_concurrency));
        let mut join_set: JoinSet<JobExecOutcome> = JoinSet::new();

        for idx in pending_indices {
            let job = &mut self.jobs[idx];
            let rec = self.runtime.get_mut(&job.id).expect("runtime record");

            if cancel.is_cancelled() || rec.control.cancel.is_cancelled() {
                let _ = job.transition_to(JobState::Cancelled);
                set_ctrl_state(&rec.control, JobState::Cancelled);
                report.cancelled += 1;
                continue;
            }

            let file_name = job.source_path.file_name().unwrap_or("");
            let rel_path = job.source_path.as_str().trim_start_matches('/');
            if predicate.matches(file_name, rel_path, 0) == SkipDecision::Skip {
                rec.skip_decision = Some(SkipDecision::Skip);
                let _ = job.transition_to(JobState::Running);
                let _ = job.transition_to(JobState::Completed);
                set_ctrl_state(&rec.control, JobState::Completed);
                report.skipped += 1;
                continue;
            }
            rec.skip_decision = Some(SkipDecision::Transfer);

            let (Some(src), Some(dst)) = (rec.source.clone(), rec.destination.clone()) else {
                let err = RusmitError::configuration_invalid(
                    "job has no TransferEndpoint bindings for execution",
                );
                rec.last_error = Some(err);
                let _ = job.transition_to(JobState::AcquiringConnection);
                let _ = job.transition_to(JobState::Failed);
                set_ctrl_state(&rec.control, JobState::Failed);
                report.failed += 1;
                continue;
            };

            let _ = &job.source_path;
            let job_id = job.id;
            let conflict_mode = job.conflict_mode;
            let dest_path = job.destination_path.clone();
            let job_cancel = rec.control.cancel.clone();
            let queue_cancel = cancel.clone();
            let pause_rx = rec.control.pause_tx.subscribe();
            let ctrl_state = Arc::clone(&rec.control.state);
            let bytes_done = Arc::clone(&rec.control.bytes_done);
            let total_bytes = Arc::clone(&rec.control.total_bytes);
            let bytes_per_sec = Arc::clone(&rec.control.bytes_per_sec);
            let sem_clone = Arc::clone(&sem);
            let pool_clone = pool.clone();
            let factory_clone = Arc::clone(factory);
            let throttle_clone = self.throttle.clone();
            let resolver_clone = self.conflict_resolver.clone();
            let progress_tx = self.progress_tx.clone();
            let max_retries = self.max_retries;
            let prefer_fxp = self.prefer_fxp;

            join_set.spawn(async move {
                let Ok(_permit) = sem_clone.acquire_owned().await else {
                    return JobExecOutcome {
                        id: job_id,
                        final_state: JobState::Cancelled,
                        retries: 0,
                        bytes_transferred: 0,
                        checksum_sha256: None,
                        used_fxp: false,
                        error: Some(RusmitError::cancelled("queue semaphore closed")),
                    };
                };

                let combined_cancel = CancellationToken::new();
                let c_q = queue_cancel.clone();
                let c_j = job_cancel.clone();
                let c_comb = combined_cancel.clone();
                let cancel_bridge = tokio::spawn(async move {
                    tokio::select! {
                        _ = c_q.cancelled() => c_comb.cancel(),
                        _ = c_j.cancelled() => c_comb.cancel(),
                        _ = c_comb.cancelled() => {}
                    }
                });

                let outcome = execute_job_with_retries(
                    JobExecParams {
                        id: job_id,
                        dest_path,
                        conflict_mode,
                        source: src,
                        destination: dst,
                        pool: pool_clone,
                        factory: factory_clone,
                        throttle: throttle_clone,
                        resolver: resolver_clone,
                        progress_tx,
                        max_retries,
                        prefer_fxp,
                        bytes_done,
                        total_bytes,
                        bytes_per_sec,
                    },
                    ctrl_state,
                    pause_rx,
                    combined_cancel.clone(),
                )
                .await;

                combined_cancel.cancel();
                let _ = cancel_bridge.await;
                outcome
            });
        }

        while let Some(res) = join_set.join_next().await {
            match res {
                Ok(outcome) => {
                    if let Some(job) = self.jobs.iter_mut().find(|j| j.id == outcome.id) {
                        apply_final_state(job, outcome.final_state);
                    }
                    if let Some(rec) = self.runtime.get_mut(&outcome.id) {
                        rec.retries = outcome.retries;
                        rec.bytes_transferred = outcome.bytes_transferred;
                        rec.checksum_sha256 = outcome.checksum_sha256;
                        rec.used_fxp = outcome.used_fxp;
                        rec.last_error = outcome.error;
                        rec.control.bytes_per_sec.store(0, Ordering::Relaxed);
                        if outcome.final_state == JobState::Completed {
                            let known_total = rec.control.total_bytes.load(Ordering::Relaxed);
                            let final_done = if known_total != UNKNOWN_TOTAL_BYTES {
                                known_total.max(outcome.bytes_transferred)
                            } else {
                                rec.control
                                    .total_bytes
                                    .store(outcome.bytes_transferred, Ordering::Relaxed);
                                outcome.bytes_transferred
                            };
                            rec.control.bytes_done.store(final_done, Ordering::Relaxed);
                        }
                        set_ctrl_state(&rec.control, outcome.final_state);
                    }
                    match outcome.final_state {
                        JobState::Completed => {
                            report.completed += 1;
                            report.bytes_transferred += outcome.bytes_transferred;
                            if outcome.used_fxp {
                                report.used_fxp_count += 1;
                            }
                        }
                        JobState::Cancelled => report.cancelled += 1,
                        JobState::Failed => report.failed += 1,
                        _ => {}
                    }
                }
                Err(join_err) => {
                    report.failed += 1;
                    tracing::error!(%join_err, "queue worker task failed");
                }
            }
        }

        Ok(report)
    }
}

fn set_ctrl_state(ctrl: &JobRuntimeControl, state: JobState) {
    if let Ok(mut guard) = ctrl.state.lock() {
        *guard = state;
    }
}

fn apply_final_state(job: &mut TransferJob, target: JobState) {
    if job.state == target || job.state.is_terminal() {
        return;
    }
    match target {
        JobState::Completed => {
            if job.state == JobState::Queued {
                let _ = job.transition_to(JobState::Running);
            }
            if job.state == JobState::AcquiringConnection {
                let _ = job.transition_to(JobState::Running);
            }
            if job.state == JobState::Paused {
                let _ = job.transition_to(JobState::Running);
            }
            let _ = job.transition_to(JobState::Completed);
        }
        JobState::Failed => {
            if job.state == JobState::Queued {
                let _ = job.transition_to(JobState::AcquiringConnection);
            }
            if job.state == JobState::Paused {
                let _ = job.transition_to(JobState::Running);
            }
            let _ = job.transition_to(JobState::Failed);
        }
        JobState::Cancelled => {
            let _ = job.transition_to(JobState::Cancelled);
        }
        _ => {}
    }
}

struct JobExecParams {
    id: Uuid,
    dest_path: VfsPath,
    conflict_mode: ConflictMode,
    source: TransferEndpoint,
    destination: TransferEndpoint,
    pool: ConnectionPool,
    factory: Arc<dyn ConnectionFactory>,
    throttle: SharedBandwidthThrottle,
    resolver: Option<Arc<dyn ConflictResolver>>,
    progress_tx: broadcast::Sender<ProgressSnapshot>,
    max_retries: u32,
    prefer_fxp: bool,
    bytes_done: Arc<AtomicU64>,
    total_bytes: Arc<AtomicU64>,
    bytes_per_sec: Arc<AtomicU64>,
}

struct JobExecOutcome {
    id: Uuid,
    final_state: JobState,
    retries: u32,
    bytes_transferred: u64,
    checksum_sha256: Option<String>,
    used_fxp: bool,
    error: Option<RusmitError>,
}

async fn wait_if_paused(
    pause_rx: &mut watch::Receiver<bool>,
    state_lock: &Arc<Mutex<JobState>>,
    cancel: &CancellationToken,
) -> RusmitResult<()> {
    while *pause_rx.borrow() {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("job cancelled while paused"));
        }
        if let Ok(mut st) = state_lock.lock() {
            if st.can_transition_to(JobState::Paused) {
                *st = JobState::Paused;
            }
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return Err(RusmitError::cancelled("job cancelled while paused"));
            }
            res = pause_rx.changed() => {
                if res.is_err() {
                    break;
                }
            }
        }
    }
    if let Ok(mut st) = state_lock.lock() {
        if *st == JobState::Paused && st.can_transition_to(JobState::Running) {
            *st = JobState::Running;
        }
    }
    Ok(())
}

async fn execute_job_with_retries(
    params: JobExecParams,
    state_lock: Arc<Mutex<JobState>>,
    mut pause_rx: watch::Receiver<bool>,
    cancel: CancellationToken,
) -> JobExecOutcome {
    let mut attempts = 0u32;
    loop {
        if cancel.is_cancelled() {
            return JobExecOutcome {
                id: params.id,
                final_state: JobState::Cancelled,
                retries: attempts,
                bytes_transferred: 0,
                checksum_sha256: None,
                used_fxp: false,
                error: Some(RusmitError::cancelled("job cancelled before start")),
            };
        }

        if let Err(err) = wait_if_paused(&mut pause_rx, &state_lock, &cancel).await {
            return JobExecOutcome {
                id: params.id,
                final_state: JobState::Cancelled,
                retries: attempts,
                bytes_transferred: 0,
                checksum_sha256: None,
                used_fxp: false,
                error: Some(err),
            };
        }

        if let Ok(mut st) = state_lock.lock() {
            *st = JobState::AcquiringConnection;
        }
        params.bytes_done.store(0, Ordering::Relaxed);
        params.bytes_per_sec.store(0, Ordering::Relaxed);

        match execute_single_attempt(&params, &state_lock, &mut pause_rx, &cancel).await {
            Ok((bytes, checksum, used_fxp)) => {
                params.bytes_per_sec.store(0, Ordering::Relaxed);
                let known_total = params.total_bytes.load(Ordering::Relaxed);
                if known_total == UNKNOWN_TOTAL_BYTES {
                    params.total_bytes.store(bytes, Ordering::Relaxed);
                    params.bytes_done.store(bytes, Ordering::Relaxed);
                } else {
                    params
                        .bytes_done
                        .store(known_total.max(bytes), Ordering::Relaxed);
                }
                if let Ok(mut st) = state_lock.lock() {
                    *st = JobState::Completed;
                }
                return JobExecOutcome {
                    id: params.id,
                    final_state: JobState::Completed,
                    retries: attempts,
                    bytes_transferred: bytes,
                    checksum_sha256: checksum,
                    used_fxp,
                    error: None,
                };
            }
            Err(err) => {
                if err.kind == ErrorKind::Cancelled || cancel.is_cancelled() {
                    if let Ok(mut st) = state_lock.lock() {
                        *st = JobState::Cancelled;
                    }
                    return JobExecOutcome {
                        id: params.id,
                        final_state: JobState::Cancelled,
                        retries: attempts,
                        bytes_transferred: 0,
                        checksum_sha256: None,
                        used_fxp: false,
                        error: Some(err),
                    };
                }
                if err.retryable && attempts < params.max_retries {
                    attempts += 1;
                    let backoff_ms = 25u64 * (1u64 << attempts.min(6));
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => {
                            return JobExecOutcome {
                                id: params.id,
                                final_state: JobState::Cancelled,
                                retries: attempts,
                                bytes_transferred: 0,
                                checksum_sha256: None,
                                used_fxp: false,
                                error: Some(RusmitError::cancelled("job cancelled during retry backoff")),
                            };
                        }
                        _ = tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)) => {}
                    }
                    continue;
                }
                if let Ok(mut st) = state_lock.lock() {
                    *st = JobState::Failed;
                }
                return JobExecOutcome {
                    id: params.id,
                    final_state: JobState::Failed,
                    retries: attempts,
                    bytes_transferred: 0,
                    checksum_sha256: None,
                    used_fxp: false,
                    error: Some(err),
                };
            }
        }
    }
}

fn resolve_conflict(
    mode: ConflictMode,
    path: &VfsPath,
    resolver: Option<&Arc<dyn ConflictResolver>>,
) -> ConflictMode {
    if matches!(mode, ConflictMode::Ask) {
        if let Some(r) = resolver {
            return r.resolve(path);
        }
    }
    mode
}

async fn execute_single_attempt(
    params: &JobExecParams,
    state_lock: &Arc<Mutex<JobState>>,
    pause_rx: &mut watch::Receiver<bool>,
    cancel: &CancellationToken,
) -> RusmitResult<(u64, Option<String>, bool)> {
    match (&params.source, &params.destination) {
        (TransferEndpoint::Local(src_local), TransferEndpoint::Local(dst_local)) => {
            if let Ok(meta) = tokio::fs::metadata(src_local).await
                && meta.is_file()
            {
                params.total_bytes.store(meta.len(), Ordering::Relaxed);
            }
            if let Ok(mut st) = state_lock.lock() {
                *st = JobState::Running;
            }
            let effective_mode = resolve_conflict(
                params.conflict_mode,
                &params.dest_path,
                params.resolver.as_ref(),
            );
            let client = LocalFsClient;
            let copied = client
                .copy_file_or_dir_to(src_local, dst_local, effective_mode, cancel)
                .await?;
            let bytes = copied.map(|n| n.size_bytes).unwrap_or(0);
            params.bytes_done.store(bytes, Ordering::Relaxed);
            Ok((bytes, None, false))
        }
        (
            TransferEndpoint::Local(src_local),
            TransferEndpoint::Remote {
                key,
                creds,
                path: remote_dst,
                options,
            },
        ) => {
            let meta = tokio::fs::metadata(src_local).await?;
            let total_size = meta.len();
            params.total_bytes.store(total_size, Ordering::Relaxed);
            let mut conn = params
                .pool
                .acquire_connection_with_options(
                    key,
                    creds,
                    options,
                    None,
                    params.factory.as_ref(),
                    cancel,
                )
                .await?;

            if let Ok(mut st) = state_lock.lock() {
                *st = JobState::Running;
            }

            let effective_mode =
                resolve_conflict(params.conflict_mode, remote_dst, params.resolver.as_ref());
            let mut target_remote = remote_dst.clone();
            let mut byte_offset = 0u64;

            if let Ok(existing) = conn.stat(remote_dst, cancel).await {
                match effective_mode {
                    ConflictMode::Ask => {
                        return Err(RusmitError::already_exists(format!(
                            "remote target exists: {remote_dst}"
                        )));
                    }
                    ConflictMode::Skip => return Ok((0, None, false)),
                    ConflictMode::KeepBoth => {
                        let parent = remote_dst.parent().unwrap_or_else(VfsPath::root);
                        let siblings = conn.list_dir(&parent, cancel).await.unwrap_or_default();
                        let names = siblings.into_iter().map(|n| n.name).collect();
                        let desired = remote_dst.file_name().unwrap_or("upload");
                        let unique = unique_keep_both_name(desired, &names);
                        target_remote = parent.join(&unique)?;
                    }
                    ConflictMode::Resume => {
                        byte_offset = existing.size_bytes.min(total_size);
                        if byte_offset == total_size {
                            return Ok((0, None, false));
                        }
                    }
                    ConflictMode::Overwrite => {}
                }
            }

            let req = TransferRequest {
                remote_path: target_remote.clone(),
                byte_offset,
                total_size: Some(total_size),
                gzipped: false,
            };
            req.validate()?;

            let (duplex_writer, duplex_reader) = tokio::io::duplex(256 * 1024);
            let src_path = src_local.clone();
            let throttle = params.throttle.clone();
            let progress_tx = params.progress_tx.clone();
            let item_label = target_remote.as_str().to_string();
            let mut pause_pump = pause_rx.clone();
            let state_pump = Arc::clone(state_lock);
            let cancel_pump = cancel.clone();
            let bytes_done_pump = Arc::clone(&params.bytes_done);
            let bps_pump = Arc::clone(&params.bytes_per_sec);

            let pump_fut = async move {
                let mut duplex_writer = duplex_writer;
                let mut file = tokio::fs::File::open(&src_path).await?;
                if byte_offset > 0 {
                    file.seek(std::io::SeekFrom::Start(byte_offset)).await?;
                }
                bytes_done_pump.store(byte_offset, Ordering::Relaxed);
                let started_at = Instant::now();
                let mut hasher = ChecksumStream::new(ChecksumAlgorithm::Sha256);
                let mut buf = vec![0u8; 256 * 1024];
                let mut transferred = byte_offset;
                loop {
                    wait_if_paused(&mut pause_pump, &state_pump, &cancel_pump).await?;
                    if cancel_pump.is_cancelled() {
                        return Err(RusmitError::cancelled("local->remote upload cancelled"));
                    }
                    let n = file.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    throttle
                        .pace_chunk(TransferDirection::Upload, n, &cancel_pump)
                        .await?;
                    hasher.update(&buf[..n]);
                    duplex_writer.write_all(&buf[..n]).await?;
                    transferred += n as u64;
                    let bps = compute_bps(
                        transferred.saturating_sub(byte_offset),
                        started_at.elapsed(),
                    );
                    bytes_done_pump.store(transferred, Ordering::Relaxed);
                    bps_pump.store(bps, Ordering::Relaxed);
                    let _ = progress_tx.send(ProgressSnapshot {
                        bytes_transferred: transferred,
                        total_bytes: Some(total_size),
                        items_completed: 0,
                        total_items: Some(1),
                        bytes_per_second: bps,
                        current_item: Some(item_label.clone()),
                    });
                }
                duplex_writer.shutdown().await?;
                Ok::<(u64, String), RusmitError>((transferred - byte_offset, hasher.finalize_hex()))
            };

            let upload_fut = async {
                let mut duplex_reader = duplex_reader;
                if let Some(streaming) = conn.as_streaming() {
                    streaming
                        .upload_stream(&req, &mut duplex_reader, None, cancel)
                        .await
                } else {
                    DefaultStreamingAdapter(&*conn)
                        .upload_stream(&req, &mut duplex_reader, None, cancel)
                        .await
                }
            };

            let (pump_res, upload_res) = tokio::join!(pump_fut, upload_fut);
            let uploaded = match upload_res {
                Ok(n) => n,
                Err(e) => {
                    if e.retryable || e.kind == ErrorKind::NetworkIo {
                        conn.mark_poisoned();
                    }
                    return Err(e);
                }
            };
            let (_, digest) = pump_res?;
            Ok((uploaded, Some(digest), false))
        }
        (
            TransferEndpoint::Remote {
                key,
                creds,
                path: remote_src,
                options,
            },
            TransferEndpoint::Local(dst_local),
        ) => {
            let mut conn = params
                .pool
                .acquire_connection_with_options(
                    key,
                    creds,
                    options,
                    None,
                    params.factory.as_ref(),
                    cancel,
                )
                .await?;

            if let Ok(mut st) = state_lock.lock() {
                *st = JobState::Running;
            }

            let remote_meta = conn.stat(remote_src, cancel).await?;
            let total_size = remote_meta.size_bytes;
            params.total_bytes.store(total_size, Ordering::Relaxed);

            let effective_mode = resolve_conflict(
                params.conflict_mode,
                &params.dest_path,
                params.resolver.as_ref(),
            );
            let mut target_local = dst_local.clone();
            let mut byte_offset = 0u64;

            if tokio::fs::symlink_metadata(&target_local).await.is_ok() {
                match effective_mode {
                    ConflictMode::Ask => {
                        return Err(RusmitError::already_exists(format!(
                            "local target exists: {}",
                            target_local.display()
                        )));
                    }
                    ConflictMode::Skip => return Ok((0, None, false)),
                    ConflictMode::KeepBoth => {
                        let parent = target_local
                            .parent()
                            .filter(|p| !p.as_os_str().is_empty())
                            .unwrap_or_else(|| Path::new("."));
                        let mut existing_names = std::collections::HashSet::new();
                        if let Ok(mut rd) = tokio::fs::read_dir(parent).await {
                            while let Ok(Some(entry)) = rd.next_entry().await {
                                existing_names
                                    .insert(entry.file_name().to_string_lossy().into_owned());
                            }
                        }
                        let desired = target_local
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "download".to_string());
                        target_local =
                            parent.join(unique_keep_both_name(&desired, &existing_names));
                    }
                    ConflictMode::Resume => {
                        let local_meta = tokio::fs::metadata(&target_local).await?;
                        byte_offset = local_meta.len().min(total_size);
                        if byte_offset == total_size {
                            return Ok((0, None, false));
                        }
                    }
                    ConflictMode::Overwrite => {}
                }
            }

            if let Some(parent) = target_local.parent().filter(|p| !p.as_os_str().is_empty()) {
                tokio::fs::create_dir_all(parent).await?;
            }

            let req = TransferRequest {
                remote_path: remote_src.clone(),
                byte_offset,
                total_size: Some(total_size),
                gzipped: false,
            };
            req.validate()?;

            let is_resume = byte_offset > 0;
            let part_path = if is_resume {
                target_local.clone()
            } else {
                let parent = target_local
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                parent.join(format!(".rusmit_part_{}", Uuid::new_v4()))
            };

            let (duplex_writer, duplex_reader) = tokio::io::duplex(256 * 1024);
            let part_path_writer = part_path.clone();
            let throttle = params.throttle.clone();
            let progress_tx = params.progress_tx.clone();
            let item_label = remote_src.as_str().to_string();
            let mut pause_pump = pause_rx.clone();
            let state_pump = Arc::clone(state_lock);
            let cancel_pump = cancel.clone();
            let bytes_done_sink = Arc::clone(&params.bytes_done);
            let bps_sink = Arc::clone(&params.bytes_per_sec);

            let download_fut = async {
                let mut duplex_writer = duplex_writer;
                let res = if let Some(streaming) = conn.as_streaming() {
                    streaming
                        .download_stream(&req, &mut duplex_writer, None, cancel)
                        .await
                } else {
                    DefaultStreamingAdapter(&*conn)
                        .download_stream(&req, &mut duplex_writer, None, cancel)
                        .await
                };
                let _ = duplex_writer.shutdown().await;
                res
            };

            let sink_fut = async move {
                let mut duplex_reader = duplex_reader;
                let mut out_file = if is_resume {
                    tokio::fs::OpenOptions::new()
                        .write(true)
                        .append(true)
                        .open(&part_path_writer)
                        .await?
                } else {
                    tokio::fs::File::create(&part_path_writer).await?
                };
                bytes_done_sink.store(byte_offset, Ordering::Relaxed);
                let started_at = Instant::now();
                let mut hasher = ChecksumStream::new(ChecksumAlgorithm::Sha256);
                let mut buf = vec![0u8; 256 * 1024];
                let mut received = 0u64;
                loop {
                    wait_if_paused(&mut pause_pump, &state_pump, &cancel_pump).await?;
                    if cancel_pump.is_cancelled() {
                        return Err(RusmitError::cancelled("remote->local download cancelled"));
                    }
                    let n = duplex_reader.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    throttle
                        .pace_chunk(TransferDirection::Download, n, &cancel_pump)
                        .await?;
                    hasher.update(&buf[..n]);
                    out_file.write_all(&buf[..n]).await?;
                    received += n as u64;
                    let total_done = byte_offset + received;
                    let bps = compute_bps(received, started_at.elapsed());
                    bytes_done_sink.store(total_done, Ordering::Relaxed);
                    bps_sink.store(bps, Ordering::Relaxed);
                    let _ = progress_tx.send(ProgressSnapshot {
                        bytes_transferred: total_done,
                        total_bytes: Some(total_size),
                        items_completed: 0,
                        total_items: Some(1),
                        bytes_per_second: bps,
                        current_item: Some(item_label.clone()),
                    });
                }
                out_file.flush().await?;
                out_file.sync_all().await?;
                Ok::<(u64, String), RusmitError>((received, hasher.finalize_hex()))
            };

            let (dl_res, sink_res) = tokio::join!(download_fut, sink_fut);
            let dl_bytes = match dl_res {
                Ok(n) => n,
                Err(e) => {
                    if !is_resume {
                        let _ = tokio::fs::remove_file(&part_path).await;
                    }
                    if e.retryable || e.kind == ErrorKind::NetworkIo {
                        conn.mark_poisoned();
                    }
                    return Err(e);
                }
            };
            let (written, digest) = match sink_res {
                Ok(res) => res,
                Err(e) => {
                    if !is_resume {
                        let _ = tokio::fs::remove_file(&part_path).await;
                    }
                    return Err(e);
                }
            };

            if !is_resume {
                tokio::fs::rename(&part_path, &target_local).await?;
            }
            Ok((dl_bytes.max(written), Some(digest), false))
        }
        (
            TransferEndpoint::Remote {
                key: src_key,
                creds: src_creds,
                path: src_path,
                options: src_opts,
            },
            TransferEndpoint::Remote {
                key: dst_key,
                creds: dst_creds,
                path: dst_path,
                options: dst_opts,
            },
        ) => {
            execute_server_to_server(
                params, state_lock, pause_rx, src_key, src_creds, src_path, src_opts, dst_key,
                dst_creds, dst_path, dst_opts, cancel,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_server_to_server(
    params: &JobExecParams,
    state_lock: &Arc<Mutex<JobState>>,
    pause_rx: &mut watch::Receiver<bool>,
    src_key: &EndpointKey,
    src_creds: &ConnectionCredentials,
    src_path: &VfsPath,
    src_opts: &ConnectionOptions,
    dst_key: &EndpointKey,
    dst_creds: &ConnectionCredentials,
    dst_path: &VfsPath,
    dst_opts: &ConnectionOptions,
    cancel: &CancellationToken,
) -> RusmitResult<(u64, Option<String>, bool)> {
    let mut src_conn = params
        .pool
        .acquire_connection_with_options(
            src_key,
            src_creds,
            src_opts,
            None,
            params.factory.as_ref(),
            cancel,
        )
        .await?;
    let mut dst_conn = params
        .pool
        .acquire_connection_with_options(
            dst_key,
            dst_creds,
            dst_opts,
            None,
            params.factory.as_ref(),
            cancel,
        )
        .await?;

    if let Ok(mut st) = state_lock.lock() {
        *st = JobState::Running;
    }

    if params.prefer_fxp
        && src_key.protocol.family() == ProtocolFamily::Ftp
        && dst_key.protocol.family() == ProtocolFamily::Ftp
    {
        if let (Some(src_fxp), Some(dst_fxp)) =
            (src_conn.as_fxp_capable_mut(), dst_conn.as_fxp_capable_mut())
        {
            match src_fxp
                .fxp_transfer_to(src_path, dst_fxp, dst_path, cancel)
                .await
            {
                Ok(bytes) => return Ok((bytes, None, true)),
                Err(err) if err.kind == ErrorKind::Cancelled => return Err(err),
                Err(err) if err.kind != ErrorKind::UnsupportedOperation => return Err(err),
                Err(_) => {
                    // Fall through to stream relay if FXP unsupported by server/endpoint
                }
            }
        }
    }

    let src_stat = src_conn.stat(src_path, cancel).await?;
    let total_size = src_stat.size_bytes;
    params.total_bytes.store(total_size, Ordering::Relaxed);

    let dl_req = TransferRequest {
        remote_path: src_path.clone(),
        byte_offset: 0,
        total_size: Some(total_size),
        gzipped: false,
    };
    let ul_req = TransferRequest {
        remote_path: dst_path.clone(),
        byte_offset: 0,
        total_size: Some(total_size),
        gzipped: false,
    };

    let (dl_tx, dl_rx) = tokio::io::duplex(128 * 1024);
    let (ul_tx, ul_rx) = tokio::io::duplex(128 * 1024);

    let throttle = params.throttle.clone();
    let progress_tx = params.progress_tx.clone();
    let item_label = format!("{} -> {}", src_path, dst_path);
    let mut pause_pump = pause_rx.clone();
    let state_pump = Arc::clone(state_lock);
    let cancel_pump = cancel.clone();
    let bytes_done_relay = Arc::clone(&params.bytes_done);
    let bps_relay = Arc::clone(&params.bytes_per_sec);

    let download_fut = async {
        let mut dl_tx = dl_tx;
        let res = if let Some(streaming) = src_conn.as_streaming() {
            streaming
                .download_stream(&dl_req, &mut dl_tx, None, cancel)
                .await
        } else {
            DefaultStreamingAdapter(&*src_conn)
                .download_stream(&dl_req, &mut dl_tx, None, cancel)
                .await
        };
        let _ = dl_tx.shutdown().await;
        res
    };

    let relay_fut = async move {
        let mut dl_rx = dl_rx;
        let mut ul_tx = ul_tx;
        let started_at = Instant::now();
        let mut hasher = ChecksumStream::new(ChecksumAlgorithm::Sha256);
        let mut buf = vec![0u8; 256 * 1024];
        let mut relayed = 0u64;
        loop {
            wait_if_paused(&mut pause_pump, &state_pump, &cancel_pump).await?;
            if cancel_pump.is_cancelled() {
                return Err(RusmitError::cancelled("server-to-server relay cancelled"));
            }
            let n = dl_rx.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            throttle
                .pace_chunk(TransferDirection::Download, n, &cancel_pump)
                .await?;
            throttle
                .pace_chunk(TransferDirection::Upload, n, &cancel_pump)
                .await?;
            hasher.update(&buf[..n]);
            ul_tx.write_all(&buf[..n]).await?;
            relayed += n as u64;
            let bps = compute_bps(relayed, started_at.elapsed());
            bytes_done_relay.store(relayed, Ordering::Relaxed);
            bps_relay.store(bps, Ordering::Relaxed);
            let _ = progress_tx.send(ProgressSnapshot {
                bytes_transferred: relayed,
                total_bytes: Some(total_size),
                items_completed: 0,
                total_items: Some(1),
                bytes_per_second: bps,
                current_item: Some(item_label.clone()),
            });
        }
        ul_tx.shutdown().await?;
        Ok::<(u64, String), RusmitError>((relayed, hasher.finalize_hex()))
    };

    let upload_fut = async {
        let mut ul_rx = ul_rx;
        if let Some(streaming) = dst_conn.as_streaming() {
            streaming
                .upload_stream(&ul_req, &mut ul_rx, None, cancel)
                .await
        } else {
            DefaultStreamingAdapter(&*dst_conn)
                .upload_stream(&ul_req, &mut ul_rx, None, cancel)
                .await
        }
    };

    let (dl_res, relay_res, ul_res) = tokio::join!(download_fut, relay_fut, upload_fut);
    if let Err(e) = dl_res {
        if e.retryable || e.kind == ErrorKind::NetworkIo {
            src_conn.mark_poisoned();
        }
        return Err(e);
    }
    if let Err(e) = ul_res {
        if e.retryable || e.kind == ErrorKind::NetworkIo {
            dst_conn.mark_poisoned();
        }
        return Err(e);
    }
    let (relayed, digest) = relay_res?;
    Ok((relayed, Some(digest), false))
}

#[derive(Debug, Default)]
pub struct FxpTransferPlanner;

impl FxpTransferPlanner {
    pub fn plan(src: ProtocolKind, dst: ProtocolKind) -> RusmitResult<()> {
        FtpConnection::fxp_transfer(src, dst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool::PoolConfig;
    use crate::throttle::BandwidthThrottle;
    use async_trait::async_trait;
    use rusmit_core::{SkipRuleKind, TlsTrustPolicy, TranscriptSink};
    use rusmit_protocols::connection::{FxpCapable, RemoteConnection, escape_public_url_path};
    use rusmit_vfs::{FilePermissions, NodeKind, VfsNode};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    type EndpointFileStore = Arc<Mutex<HashMap<String, Vec<u8>>>>;
    type HostStoresMap = Mutex<HashMap<String, EndpointFileStore>>;

    struct MemRemote {
        proto: ProtocolKind,
        files: EndpointFileStore,
        fail_first_upload: Arc<AtomicUsize>,
        fxp_calls: Arc<AtomicUsize>,
        supports_fxp: bool,
    }

    #[async_trait]
    impl RemoteConnection for MemRemote {
        fn protocol(&self) -> ProtocolKind {
            self.proto
        }
        fn as_fxp_capable_mut(&mut self) -> Option<&mut dyn FxpCapable> {
            if self.supports_fxp { Some(self) } else { None }
        }
        async fn connect(
            &mut self,
            _creds: &ConnectionCredentials,
            _cancel: &CancellationToken,
        ) -> RusmitResult<()> {
            Ok(())
        }
        async fn disconnect(&mut self) -> RusmitResult<()> {
            Ok(())
        }
        async fn pwd(&self, _cancel: &CancellationToken) -> RusmitResult<VfsPath> {
            Ok(VfsPath::root())
        }
        async fn change_dir(
            &mut self,
            _path: &VfsPath,
            _cancel: &CancellationToken,
        ) -> RusmitResult<()> {
            Ok(())
        }
        async fn list_dir(
            &self,
            _path: &VfsPath,
            _cancel: &CancellationToken,
        ) -> RusmitResult<Vec<VfsNode>> {
            Ok(Vec::new())
        }
        async fn stat(&self, path: &VfsPath, _cancel: &CancellationToken) -> RusmitResult<VfsNode> {
            let guard = self.files.lock().expect("files lock");
            let data = guard
                .get(path.as_str())
                .ok_or_else(|| RusmitError::not_found(format!("missing {path}")))?;
            Ok(VfsNode::new(
                path.file_name().unwrap_or("file"),
                path.clone(),
                NodeKind::File,
                data.len() as u64,
            ))
        }
        async fn mkdir(
            &self,
            _path: &VfsPath,
            _perms: Option<&FilePermissions>,
            _cancel: &CancellationToken,
        ) -> RusmitResult<()> {
            Ok(())
        }
        async fn download(
            &self,
            req: &TransferRequest,
            _cancel: &CancellationToken,
        ) -> RusmitResult<Vec<u8>> {
            let guard = self.files.lock().expect("files lock");
            let data = guard
                .get(req.remote_path.as_str())
                .ok_or_else(|| RusmitError::not_found("missing remote file"))?;
            Ok(data[req.byte_offset as usize..].to_vec())
        }
        async fn upload(
            &self,
            req: &TransferRequest,
            bytes: &[u8],
            _cancel: &CancellationToken,
        ) -> RusmitResult<u64> {
            if self.fail_first_upload.load(Ordering::SeqCst) > 0 {
                let prev = self.fail_first_upload.fetch_sub(1, Ordering::SeqCst);
                if prev > 0 {
                    return Err(RusmitError::network_io("transient network glitch"));
                }
            }
            let mut guard = self.files.lock().expect("files lock");
            guard.insert(req.remote_path.as_str().to_string(), bytes.to_vec());
            Ok(bytes.len() as u64)
        }
        async fn delete(&self, path: &VfsPath, _cancel: &CancellationToken) -> RusmitResult<()> {
            self.files.lock().expect("lock").remove(path.as_str());
            Ok(())
        }
        async fn rename(
            &self,
            _from: &VfsPath,
            _to: &VfsPath,
            _cancel: &CancellationToken,
        ) -> RusmitResult<()> {
            Ok(())
        }
        async fn move_node(
            &self,
            _from: &VfsPath,
            _to_dir: &VfsPath,
            _new_name: &str,
            _cancel: &CancellationToken,
        ) -> RusmitResult<()> {
            Ok(())
        }
        async fn remote_copy(
            &self,
            _from: &VfsPath,
            _to_dir: &VfsPath,
            _new_name: &str,
            _cancel: &CancellationToken,
        ) -> RusmitResult<()> {
            Ok(())
        }
        async fn change_attributes(
            &self,
            _path: &VfsPath,
            _perms: &FilePermissions,
            _cancel: &CancellationToken,
        ) -> RusmitResult<()> {
            Ok(())
        }
        async fn resolve_symlink(
            &self,
            path: &VfsPath,
            _cancel: &CancellationToken,
        ) -> RusmitResult<VfsPath> {
            Ok(path.clone())
        }
        async fn create_symlink(
            &self,
            _link_path: &VfsPath,
            _target: &VfsPath,
            _cancel: &CancellationToken,
        ) -> RusmitResult<()> {
            Ok(())
        }
        async fn public_url(&self, base_url: &str, path: &VfsPath) -> RusmitResult<String> {
            escape_public_url_path(base_url, path)
        }
        async fn raw_command(
            &self,
            _command: &str,
            _cancel: &CancellationToken,
        ) -> RusmitResult<String> {
            Ok(String::new())
        }
        async fn keep_alive(&self, _cancel: &CancellationToken) -> RusmitResult<()> {
            Ok(())
        }
    }

    #[async_trait]
    impl FxpCapable for MemRemote {
        async fn fxp_transfer_to(
            &mut self,
            src_path: &VfsPath,
            dest: &mut dyn FxpCapable,
            dest_path: &VfsPath,
            cancel: &CancellationToken,
        ) -> RusmitResult<u64> {
            self.fxp_calls.fetch_add(1, Ordering::SeqCst);
            let bytes = self
                .download(
                    &TransferRequest {
                        remote_path: src_path.clone(),
                        byte_offset: 0,
                        total_size: None,
                        gzipped: false,
                    },
                    cancel,
                )
                .await?;
            dest.upload(
                &TransferRequest {
                    remote_path: dest_path.clone(),
                    byte_offset: 0,
                    total_size: Some(bytes.len() as u64),
                    gzipped: false,
                },
                &bytes,
                cancel,
            )
            .await
        }
    }

    struct MemFactory {
        stores: HostStoresMap,
        fail_first_upload: Arc<AtomicUsize>,
        fxp_calls: Arc<AtomicUsize>,
        supports_fxp: bool,
    }

    #[async_trait]
    impl ConnectionFactory for MemFactory {
        async fn open(
            &self,
            creds: &ConnectionCredentials,
            _transcript: Option<TranscriptSink>,
            _cancel: &CancellationToken,
        ) -> RusmitResult<Box<dyn RemoteConnection>> {
            let mut guard = self.stores.lock().expect("stores lock");
            let store = guard
                .entry(format!("{}:{}", creds.host, creds.port))
                .or_insert_with(|| Arc::new(Mutex::new(HashMap::new())))
                .clone();
            Ok(Box::new(MemRemote {
                proto: creds.protocol,
                files: store,
                fail_first_upload: Arc::clone(&self.fail_first_upload),
                fxp_calls: Arc::clone(&self.fxp_calls),
                supports_fxp: self.supports_fxp,
            }))
        }
    }

    #[test]
    fn job_state_machine_transitions() {
        let mut job = TransferJob::new(
            VfsPath::parse("/local/a.txt").expect("path"),
            VfsPath::parse("/remote/a.txt").expect("path"),
        );
        assert!(job.transition_to(JobState::AcquiringConnection).is_ok());
        assert!(job.transition_to(JobState::Running).is_ok());
        assert!(job.transition_to(JobState::Completed).is_ok());
        assert!(job.state.is_terminal());

        let err = job
            .transition_to(JobState::Running)
            .expect_err("post-terminal transition must fail");
        assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);
    }

    #[test]
    fn fxp_planner_routes_compatible_protocols() {
        assert!(FxpTransferPlanner::plan(ProtocolKind::Ftp, ProtocolKind::FtpExplicitTls).is_ok());
        let err = FxpTransferPlanner::plan(ProtocolKind::Sftp, ProtocolKind::S3)
            .expect_err("non-FTP FXP must reject");
        assert_eq!(err.kind, ErrorKind::UnsupportedOperation);
    }

    #[tokio::test]
    async fn activity_queue_executes_rules_retries_pause_resume_and_heterogeneous_relay() {
        let tmp = std::env::temp_dir().join(format!("rusmit_queue_test_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).expect("create temp");
        let local_src = tmp.join("payload.bin");
        let local_dst = tmp.join("downloaded.bin");
        let payload = vec![b'X'; 96 * 1024];
        std::fs::write(&local_src, &payload).expect("write payload");

        let sftp_creds = ConnectionCredentials {
            protocol: ProtocolKind::Sftp,
            host: "sftp.local".to_string(),
            port: 22,
            username: "u".to_string(),
            password_or_token: None,
            initial_path: None,
            trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
        };
        let s3_creds = ConnectionCredentials {
            protocol: ProtocolKind::S3,
            host: "s3.local".to_string(),
            port: 9000,
            username: "u".to_string(),
            password_or_token: None,
            initial_path: None,
            trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
        };

        let factory: Arc<dyn ConnectionFactory> = Arc::new(MemFactory {
            stores: Mutex::new(HashMap::new()),
            fail_first_upload: Arc::new(AtomicUsize::new(1)),
            fxp_calls: Arc::new(AtomicUsize::new(0)),
            supports_fxp: false,
        });
        let pool = ConnectionPool::new(PoolConfig::new(2, Duration::from_secs(30)).expect("cfg"));

        let mut queue = ActivityQueue::with_config(1, 2, true);
        queue.set_rule_set(RuleSet {
            rules: vec![SkipRule {
                name: "skip dotfiles".to_string(),
                enabled: true,
                rule: SkipRuleKind::Dotfiles,
            }],
        });
        queue.set_throttle(SharedBandwidthThrottle::new(BandwidthThrottle::unlimited()));

        // Skipped dotfile job
        let skipped_id = queue.enqueue(TransferJob::new(
            VfsPath::parse("/local/.DS_Store").expect("p"),
            VfsPath::parse("/remote/.DS_Store").expect("p"),
        ));

        // Upload Local -> SFTP (triggers 1 transient retry and succeeds)
        let mut up_job = TransferJob::new(
            VfsPath::parse(&local_src.to_string_lossy()).expect("p"),
            VfsPath::parse("/upload/payload.bin").expect("p"),
        );
        up_job.conflict_mode = ConflictMode::Overwrite;
        let up_id = queue.enqueue_with_endpoints(
            up_job,
            TransferEndpoint::Local(local_src.clone()),
            TransferEndpoint::Remote {
                key: EndpointKey::from_credentials(&sftp_creds),
                creds: sftp_creds.clone(),
                path: VfsPath::parse("/upload/payload.bin").expect("p"),
                options: ConnectionOptions::default(),
            },
        );

        let report = queue
            .run_pending(&pool, &factory, &CancellationToken::new())
            .await
            .expect("run upload + skip");
        assert_eq!(report.skipped, 1);
        assert_eq!(report.completed, 1);
        assert_eq!(
            queue.job_skip_decision(skipped_id),
            Some(SkipDecision::Skip)
        );
        assert!(queue.job_checksum_sha256(up_id).is_some());

        // Heterogeneous Server-to-Server Relay: SFTP -> S3
        let mut relay_job = TransferJob::new(
            VfsPath::parse("/upload/payload.bin").expect("p"),
            VfsPath::parse("/bucket/payload.bin").expect("p"),
        );
        relay_job.conflict_mode = ConflictMode::Overwrite;
        queue.enqueue_with_endpoints(
            relay_job,
            TransferEndpoint::Remote {
                key: EndpointKey::from_credentials(&sftp_creds),
                creds: sftp_creds.clone(),
                path: VfsPath::parse("/upload/payload.bin").expect("p"),
                options: ConnectionOptions::default(),
            },
            TransferEndpoint::Remote {
                key: EndpointKey::from_credentials(&s3_creds),
                creds: s3_creds.clone(),
                path: VfsPath::parse("/bucket/payload.bin").expect("p"),
                options: ConnectionOptions::default(),
            },
        );

        // Download S3 -> Local with pause/resume check via controller
        let mut dl_job = TransferJob::new(
            VfsPath::parse("/bucket/payload.bin").expect("p"),
            VfsPath::parse(&local_dst.to_string_lossy()).expect("p"),
        );
        dl_job.conflict_mode = ConflictMode::Overwrite;
        let dl_id = queue.enqueue_with_endpoints(
            dl_job,
            TransferEndpoint::Remote {
                key: EndpointKey::from_credentials(&s3_creds),
                creds: s3_creds.clone(),
                path: VfsPath::parse("/bucket/payload.bin").expect("p"),
                options: ConnectionOptions::default(),
            },
            TransferEndpoint::Local(local_dst.clone()),
        );

        let ctrl = queue.controller();
        ctrl.pause_job(dl_id).expect("pause dl");
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let _ = ctrl.resume_job(dl_id);
        });

        let report2 = queue
            .run_pending(&pool, &factory, &CancellationToken::new())
            .await
            .expect("relay + download");
        assert_eq!(report2.completed, 2);
        assert_eq!(report2.used_fxp_count, 0);
        assert_eq!(std::fs::read(&local_dst).expect("read dst"), payload);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn activity_queue_dispatches_fxp_for_two_ftp_endpoints_and_cancels_cleanly() {
        let ftp_a = ConnectionCredentials {
            protocol: ProtocolKind::Ftp,
            host: "ftp-a.local".to_string(),
            port: 21,
            username: "u".to_string(),
            password_or_token: None,
            initial_path: None,
            trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
        };
        let ftp_b = ConnectionCredentials {
            protocol: ProtocolKind::FtpExplicitTls,
            host: "ftp-b.local".to_string(),
            port: 21,
            username: "u".to_string(),
            password_or_token: None,
            initial_path: None,
            trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
        };

        let fxp_calls = Arc::new(AtomicUsize::new(0));
        let stores = Arc::new(Mutex::new(HashMap::new()));
        {
            let mut m = HashMap::new();
            m.insert("/src.bin".to_string(), b"fxp-data".to_vec());
            stores
                .lock()
                .expect("lock")
                .insert("ftp-a.local:21".to_string(), Arc::new(Mutex::new(m)));
        }

        struct SharedStoreFactory {
            stores: Arc<HostStoresMap>,
            fxp_calls: Arc<AtomicUsize>,
        }

        #[async_trait]
        impl ConnectionFactory for SharedStoreFactory {
            async fn open(
                &self,
                creds: &ConnectionCredentials,
                _transcript: Option<TranscriptSink>,
                _cancel: &CancellationToken,
            ) -> RusmitResult<Box<dyn RemoteConnection>> {
                let mut guard = self.stores.lock().expect("lock");
                let store = guard
                    .entry(format!("{}:{}", creds.host, creds.port))
                    .or_insert_with(|| Arc::new(Mutex::new(HashMap::new())))
                    .clone();
                Ok(Box::new(MemRemote {
                    proto: creds.protocol,
                    files: store,
                    fail_first_upload: Arc::new(AtomicUsize::new(0)),
                    fxp_calls: Arc::clone(&self.fxp_calls),
                    supports_fxp: true,
                }))
            }
        }

        let factory: Arc<dyn ConnectionFactory> = Arc::new(SharedStoreFactory {
            stores: Arc::clone(&stores),
            fxp_calls: Arc::clone(&fxp_calls),
        });
        let pool = ConnectionPool::new(PoolConfig::new(2, Duration::from_secs(30)).expect("cfg"));
        let mut queue = ActivityQueue::with_config(2, 1, true);

        let fxp_job = TransferJob::new(
            VfsPath::parse("/src.bin").expect("p"),
            VfsPath::parse("/dst.bin").expect("p"),
        );
        queue.enqueue_with_endpoints(
            fxp_job,
            TransferEndpoint::Remote {
                key: EndpointKey::from_credentials(&ftp_a),
                creds: ftp_a.clone(),
                path: VfsPath::parse("/src.bin").expect("p"),
                options: ConnectionOptions::default(),
            },
            TransferEndpoint::Remote {
                key: EndpointKey::from_credentials(&ftp_b),
                creds: ftp_b.clone(),
                path: VfsPath::parse("/dst.bin").expect("p"),
                options: ConnectionOptions::default(),
            },
        );

        let report = queue
            .run_pending(&pool, &factory, &CancellationToken::new())
            .await
            .expect("fxp run");
        assert_eq!(report.completed, 1);
        assert_eq!(report.used_fxp_count, 1);
        assert_eq!(fxp_calls.load(Ordering::SeqCst), 1);

        // Cancelled job transitions to Cancelled
        let cancelled_job = TransferJob::new(
            VfsPath::parse("/src.bin").expect("p"),
            VfsPath::parse("/dst2.bin").expect("p"),
        );
        let cancel_id = queue.enqueue_with_endpoints(
            cancelled_job,
            TransferEndpoint::Remote {
                key: EndpointKey::from_credentials(&ftp_a),
                creds: ftp_a,
                path: VfsPath::parse("/src.bin").expect("p"),
                options: ConnectionOptions::default(),
            },
            TransferEndpoint::Remote {
                key: EndpointKey::from_credentials(&ftp_b),
                creds: ftp_b,
                path: VfsPath::parse("/dst2.bin").expect("p"),
                options: ConnectionOptions::default(),
            },
        );
        queue.cancel_job(cancel_id).expect("cancel job");
        let report_c = queue
            .run_pending(&pool, &factory, &CancellationToken::new())
            .await
            .expect("run");
        assert_eq!(report_c.completed, 0);
        assert_eq!(
            queue
                .jobs()
                .iter()
                .find(|j| j.id == cancel_id)
                .expect("job")
                .state,
            JobState::Cancelled
        );
    }

    #[tokio::test]
    async fn activity_queue_local_to_local_respects_renamed_destination_path() {
        let tmp = std::env::temp_dir().join(format!("rusmit_l2l_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).expect("create temp");
        let src_a = tmp.join("src_a.txt");
        let renamed_b = tmp.join("nested").join("renamed_b.txt");
        std::fs::write(&src_a, b"exact-local-copy-payload").expect("write src");

        let factory: Arc<dyn ConnectionFactory> = Arc::new(MemFactory {
            stores: Mutex::new(HashMap::new()),
            fail_first_upload: Arc::new(AtomicUsize::new(0)),
            fxp_calls: Arc::new(AtomicUsize::new(0)),
            supports_fxp: false,
        });
        let pool = ConnectionPool::new(PoolConfig::new(1, Duration::from_secs(30)).expect("cfg"));
        let mut queue = ActivityQueue::with_config(1, 0, false);

        let mut job = TransferJob::new(
            VfsPath::parse(&src_a.to_string_lossy()).expect("src vfs"),
            VfsPath::parse(&renamed_b.to_string_lossy()).expect("dst vfs"),
        );
        job.conflict_mode = ConflictMode::Overwrite;
        queue.enqueue_with_endpoints(
            job,
            TransferEndpoint::Local(src_a.clone()),
            TransferEndpoint::Local(renamed_b.clone()),
        );

        let report = queue
            .run_pending(&pool, &factory, &CancellationToken::new())
            .await
            .expect("local-to-local run succeeds");
        assert_eq!(report.completed, 1);
        assert_eq!(report.bytes_transferred, 24);
        assert!(renamed_b.exists(), "renamed destination file must exist");
        assert!(
            !tmp.join("nested").join("src_a.txt").exists(),
            "must not copy to original filename in dest_dir"
        );
        assert_eq!(
            std::fs::read(&renamed_b).expect("read renamed"),
            b"exact-local-copy-payload"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
