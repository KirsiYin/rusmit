use crate::pool::{ConnectionPool, EndpointKey, PooledConnection};
use crate::throttle::{SharedBandwidthThrottle, TransferDirection};
use rusmit_core::{
    CancellationToken, ErrorKind, ProgressSnapshot, RusmitError, RusmitResult, SkipDecision,
    SkipPredicate, SkipRule,
};
use rusmit_protocols::FtpConnection;
use rusmit_protocols::connection::{
    ConnectionCredentials, ConnectionFactory, ConnectionOptions, DefaultStreamingAdapter,
    RemoteConnection, TransferRequest,
};
use rusmit_protocols::protocol::{ProtocolFamily, ProtocolKind};
use rusmit_vfs::{
    ChecksumAlgorithm, ChecksumStream, ConflictMode, LocalFsClient, NodeKind, VfsPath,
    unique_keep_both_name,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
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

#[expect(clippy::large_enum_variant, reason = "preserve public API enum")]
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
        let mut items: Vec<(usize, LiveJobProgress)> =
            guard.values().map(snapshot_from_control).collect();
        items.sort_by_key(|(ord, _)| *ord);
        items.into_iter().map(|(_, p)| p).collect()
    }
}

fn snapshot_from_control(ctrl: &JobRuntimeControl) -> (usize, LiveJobProgress) {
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
        let predicate = Arc::new(self.rules.compile()?);
        let mut report = QueueRunReport::default();
        let pending_indices = self.sorted_pending_indices();
        let spawn_ctx = PendingSpawnCtx {
            sem: Arc::new(Semaphore::new(self.max_concurrency)),
            pool: pool.clone(),
            factory: Arc::clone(factory),
            queue_cancel: cancel.clone(),
        };
        let mut join_set: JoinSet<JobExecOutcome> = JoinSet::new();

        for idx in pending_indices {
            self.triage_or_spawn_job(idx, &predicate, &spawn_ctx, &mut report, &mut join_set);
        }

        while let Some(res) = join_set.join_next().await {
            match res {
                Ok(outcome) => self.record_job_outcome(outcome, &mut report),
                Err(join_err) => {
                    report.failed += 1;
                    tracing::error!(%join_err, "queue worker task failed");
                }
            }
        }
        Ok(report)
    }

    fn sorted_pending_indices(&self) -> Vec<usize> {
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
        pending_indices
    }

    fn triage_or_spawn_job(
        &mut self,
        idx: usize,
        predicate: &Arc<SkipPredicate>,
        ctx: &PendingSpawnCtx,
        report: &mut QueueRunReport,
        join_set: &mut JoinSet<JobExecOutcome>,
    ) {
        let job = &mut self.jobs[idx];
        let rec = self.runtime.get_mut(&job.id).expect("runtime record");

        if ctx.queue_cancel.is_cancelled() || rec.control.cancel.is_cancelled() {
            let _ = job.transition_to(JobState::Cancelled);
            set_ctrl_state(&rec.control, JobState::Cancelled);
            report.cancelled += 1;
            return;
        }

        let file_name = job.source_path.file_name().unwrap_or("");
        let rel_path = job.source_path.as_str().trim_start_matches('/');
        if predicate.matches(file_name, rel_path, 0) == SkipDecision::Skip {
            rec.skip_decision = Some(SkipDecision::Skip);
            let _ = job.transition_to(JobState::Running);
            let _ = job.transition_to(JobState::Completed);
            set_ctrl_state(&rec.control, JobState::Completed);
            report.skipped += 1;
            return;
        }
        rec.skip_decision = Some(SkipDecision::Transfer);

        let (Some(src), Some(dst)) = (rec.source.clone(), rec.destination.clone()) else {
            rec.last_error = Some(RusmitError::configuration_invalid(
                "job has no TransferEndpoint bindings for execution",
            ));
            let _ = job.transition_to(JobState::AcquiringConnection);
            let _ = job.transition_to(JobState::Failed);
            set_ctrl_state(&rec.control, JobState::Failed);
            report.failed += 1;
            return;
        };

        let params = JobExecParams {
            id: job.id,
            dest_path: job.destination_path.clone(),
            conflict_mode: job.conflict_mode,
            source: src,
            destination: dst,
            pool: ctx.pool.clone(),
            factory: Arc::clone(&ctx.factory),
            throttle: self.throttle.clone(),
            resolver: self.conflict_resolver.clone(),
            predicate: Arc::clone(predicate),
            progress_tx: self.progress_tx.clone(),
            max_retries: self.max_retries,
            prefer_fxp: self.prefer_fxp,
            bytes_done: Arc::clone(&rec.control.bytes_done),
            total_bytes: Arc::clone(&rec.control.total_bytes),
            bytes_per_sec: Arc::clone(&rec.control.bytes_per_sec),
        };
        spawn_job_worker(
            join_set,
            Arc::clone(&ctx.sem),
            ctx.queue_cancel.clone(),
            rec.control.cancel.clone(),
            params,
            Arc::clone(&rec.control.state),
            rec.control.pause_tx.subscribe(),
        );
    }

    fn record_job_outcome(&mut self, outcome: JobExecOutcome, report: &mut QueueRunReport) {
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
                finalize_completed_counters(&rec.control, outcome.bytes_transferred);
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
}

struct PendingSpawnCtx {
    sem: Arc<Semaphore>,
    pool: ConnectionPool,
    factory: Arc<dyn ConnectionFactory>,
    queue_cancel: CancellationToken,
}

fn finalize_completed_counters(ctrl: &JobRuntimeControl, bytes_transferred: u64) {
    let known_total = ctrl.total_bytes.load(Ordering::Relaxed);
    let final_done = if known_total != UNKNOWN_TOTAL_BYTES {
        known_total.max(bytes_transferred)
    } else {
        ctrl.total_bytes.store(bytes_transferred, Ordering::Relaxed);
        bytes_transferred
    };
    ctrl.bytes_done.store(final_done, Ordering::Relaxed);
}

fn spawn_job_worker(
    join_set: &mut JoinSet<JobExecOutcome>,
    sem: Arc<Semaphore>,
    queue_cancel: CancellationToken,
    job_cancel: CancellationToken,
    params: JobExecParams,
    ctrl_state: Arc<Mutex<JobState>>,
    pause_rx: watch::Receiver<bool>,
) {
    join_set.spawn(async move {
        let job_id = params.id;
        let Ok(_permit) = sem.acquire_owned().await else {
            return cancelled_outcome(job_id, 0, RusmitError::cancelled("queue semaphore closed"));
        };
        let combined_cancel = CancellationToken::new();
        let c_comb = combined_cancel.clone();
        let cancel_bridge = tokio::spawn(async move {
            tokio::select! {
                _ = queue_cancel.cancelled() => c_comb.cancel(),
                _ = job_cancel.cancelled() => c_comb.cancel(),
                _ = c_comb.cancelled() => {}
            }
        });
        let outcome =
            execute_job_with_retries(params, ctrl_state, pause_rx, combined_cancel.clone()).await;
        combined_cancel.cancel();
        let _ = cancel_bridge.await;
        outcome
    });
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
    predicate: Arc<SkipPredicate>,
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

fn cancelled_outcome(id: Uuid, retries: u32, err: RusmitError) -> JobExecOutcome {
    JobExecOutcome {
        id,
        final_state: JobState::Cancelled,
        retries,
        bytes_transferred: 0,
        checksum_sha256: None,
        used_fxp: false,
        error: Some(err),
    }
}

fn completed_outcome(
    params: &JobExecParams,
    state_lock: &Arc<Mutex<JobState>>,
    retries: u32,
    bytes: u64,
    checksum: Option<String>,
    used_fxp: bool,
) -> JobExecOutcome {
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
    JobExecOutcome {
        id: params.id,
        final_state: JobState::Completed,
        retries,
        bytes_transferred: bytes,
        checksum_sha256: checksum,
        used_fxp,
        error: None,
    }
}

async fn handle_attempt_failure(
    params: &JobExecParams,
    state_lock: &Arc<Mutex<JobState>>,
    attempts: &mut u32,
    err: RusmitError,
    cancel: &CancellationToken,
) -> Option<JobExecOutcome> {
    if err.kind == ErrorKind::Cancelled || cancel.is_cancelled() {
        if let Ok(mut st) = state_lock.lock() {
            *st = JobState::Cancelled;
        }
        return Some(cancelled_outcome(params.id, *attempts, err));
    }
    if err.retryable && *attempts < params.max_retries {
        *attempts += 1;
        let backoff_ms = 25u64 * (1u64 << (*attempts).min(6));
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return Some(cancelled_outcome(
                    params.id,
                    *attempts,
                    RusmitError::cancelled("job cancelled during retry backoff"),
                ));
            }
            _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
        }
        return None;
    }
    if let Ok(mut st) = state_lock.lock() {
        *st = JobState::Failed;
    }
    Some(JobExecOutcome {
        id: params.id,
        final_state: JobState::Failed,
        retries: *attempts,
        bytes_transferred: 0,
        checksum_sha256: None,
        used_fxp: false,
        error: Some(err),
    })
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
            return cancelled_outcome(
                params.id,
                attempts,
                RusmitError::cancelled("job cancelled before start"),
            );
        }
        if let Err(err) = wait_if_paused(&mut pause_rx, &state_lock, &cancel).await {
            return cancelled_outcome(params.id, attempts, err);
        }
        if let Ok(mut st) = state_lock.lock() {
            *st = JobState::AcquiringConnection;
        }
        params.bytes_done.store(0, Ordering::Relaxed);
        params.bytes_per_sec.store(0, Ordering::Relaxed);

        match execute_single_attempt(&params, &state_lock, &mut pause_rx, &cancel).await {
            Ok((bytes, checksum, used_fxp)) => {
                return completed_outcome(
                    &params,
                    &state_lock,
                    attempts,
                    bytes,
                    checksum,
                    used_fxp,
                );
            }
            Err(err) => {
                if let Some(done) =
                    handle_attempt_failure(&params, &state_lock, &mut attempts, err, &cancel).await
                {
                    return done;
                }
            }
        }
    }
}

fn resolve_conflict(
    mode: ConflictMode,
    path: &VfsPath,
    resolver: Option<&Arc<dyn ConflictResolver>>,
) -> ConflictMode {
    if matches!(mode, ConflictMode::Ask)
        && let Some(r) = resolver
    {
        return r.resolve(path);
    }
    mode
}

const STREAM_CHUNK_BYTES: usize = 256 * 1024;
const RELAY_DUPLEX_BYTES: usize = 128 * 1024;

#[derive(Clone, Copy)]
struct RemoteTarget<'a> {
    key: &'a EndpointKey,
    creds: &'a ConnectionCredentials,
    path: &'a VfsPath,
    options: &'a ConnectionOptions,
}

#[derive(Clone, Copy)]
struct ProgressOffset {
    base_bytes: u64,
    overall_total: u64,
    items_completed: u64,
    total_items: u64,
}

impl ProgressOffset {
    fn single_file(total_size: u64) -> Self {
        Self {
            base_bytes: 0,
            overall_total: total_size,
            items_completed: 0,
            total_items: 1,
        }
    }
}

struct WorkerCtx<'a> {
    params: &'a JobExecParams,
    state_lock: &'a Arc<Mutex<JobState>>,
    pause_rx: &'a mut watch::Receiver<bool>,
    cancel: &'a CancellationToken,
}

struct StreamPumpCtx {
    throttle: SharedBandwidthThrottle,
    progress_tx: broadcast::Sender<ProgressSnapshot>,
    pause_rx: watch::Receiver<bool>,
    state_lock: Arc<Mutex<JobState>>,
    cancel: CancellationToken,
    bytes_done: Arc<AtomicU64>,
    bytes_per_sec: Arc<AtomicU64>,
    offset: ProgressOffset,
}

impl StreamPumpCtx {
    fn from_job(ctx: &WorkerCtx<'_>, offset: ProgressOffset) -> Self {
        Self {
            throttle: ctx.params.throttle.clone(),
            progress_tx: ctx.params.progress_tx.clone(),
            pause_rx: ctx.pause_rx.clone(),
            state_lock: Arc::clone(ctx.state_lock),
            cancel: ctx.cancel.clone(),
            bytes_done: Arc::clone(&ctx.params.bytes_done),
            bytes_per_sec: Arc::clone(&ctx.params.bytes_per_sec),
            offset,
        }
    }

    fn emit_progress(&self, file_transferred: u64, bps: u64, label: &str) {
        let overall_done = self.offset.base_bytes.saturating_add(file_transferred);
        self.bytes_done.store(overall_done, Ordering::Relaxed);
        self.bytes_per_sec.store(bps, Ordering::Relaxed);
        let _ = self.progress_tx.send(ProgressSnapshot {
            bytes_transferred: overall_done,
            total_bytes: Some(self.offset.overall_total),
            items_completed: self.offset.items_completed,
            total_items: Some(self.offset.total_items),
            bytes_per_second: bps,
            current_item: Some(label.to_string()),
        });
    }
}

struct LocalFileEntry {
    local_path: PathBuf,
    rel_segments: Vec<String>,
    size_bytes: u64,
}

struct LocalDirPlan {
    rel_dirs: Vec<Vec<String>>,
    files: Vec<LocalFileEntry>,
    total_bytes: u64,
}

struct RemoteFileEntry {
    remote_path: VfsPath,
    rel_segments: Vec<String>,
    size_bytes: u64,
}

struct RemoteDirPlan {
    rel_dirs: Vec<Vec<String>>,
    files: Vec<RemoteFileEntry>,
    total_bytes: u64,
}

struct UploadFileSpec<'a> {
    src_local: &'a Path,
    target_remote: &'a VfsPath,
    byte_offset: u64,
    total_size: u64,
    progress: ProgressOffset,
}

struct DownloadFileSpec<'a> {
    remote_path: &'a VfsPath,
    target_local: &'a Path,
    byte_offset: u64,
    total_size: u64,
    progress: ProgressOffset,
}

struct RelayFileSpec<'a> {
    src: RemoteTarget<'a>,
    dst: RemoteTarget<'a>,
    total_size: u64,
    progress: ProgressOffset,
}

fn is_safe_entry_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

fn join_vfs_segments(base: &VfsPath, segments: &[String]) -> RusmitResult<VfsPath> {
    let mut cur = base.clone();
    for seg in segments {
        cur = cur.join(seg)?;
    }
    Ok(cur)
}

fn join_local_segments(base: &Path, segments: &[String]) -> PathBuf {
    let mut cur = base.to_path_buf();
    for seg in segments {
        cur.push(seg);
    }
    cur
}

fn canonicalize_best_effort(path: &Path) -> Option<PathBuf> {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return Some(canon);
    }
    let mut tail = Vec::new();
    let mut cur = path;
    while let Some(name) = cur.file_name() {
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent;
        if let Ok(mut canon) = std::fs::canonicalize(cur) {
            for part in tail.into_iter().rev() {
                canon.push(part);
            }
            return Some(canon);
        }
    }
    None
}

fn is_descendant_dir(src: &Path, dst: &Path) -> bool {
    let (Some(c_src), Some(c_dst)) = (canonicalize_best_effort(src), canonicalize_best_effort(dst))
    else {
        return false;
    };
    c_dst != c_src && c_dst.starts_with(&c_src)
}

async fn collect_local_dir_plan(
    root: &Path,
    predicate: &SkipPredicate,
    cancel: &CancellationToken,
) -> RusmitResult<LocalDirPlan> {
    let mut plan = LocalDirPlan {
        rel_dirs: Vec::new(),
        files: Vec::new(),
        total_bytes: 0,
    };
    let mut visited = HashSet::new();
    if let Ok(canon) = tokio::fs::canonicalize(root).await {
        visited.insert(canon);
    }
    let mut queue = VecDeque::new();
    queue.push_back((root.to_path_buf(), Vec::<String>::new()));

    while let Some((cur_dir, rel_segs)) = queue.pop_front() {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("local folder scan cancelled"));
        }
        let mut entries = Vec::new();
        let mut rd = tokio::fs::read_dir(&cur_dir).await?;
        while let Some(entry) = rd.next_entry().await? {
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_safe_entry_name(&name) {
                entries.push((name, entry.path()));
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, entry_path) in entries {
            let sym_meta = tokio::fs::symlink_metadata(&entry_path).await?;
            let is_symlink = sym_meta.file_type().is_symlink();
            let meta = if is_symlink {
                match tokio::fs::metadata(&entry_path).await {
                    Ok(m) if !m.is_dir() => m,
                    _ => continue,
                }
            } else {
                sym_meta
            };

            let mut child_rel = rel_segs.clone();
            child_rel.push(name.clone());
            let rel_str = child_rel.join("/");
            let size_hint = if meta.is_file() { meta.len() } else { 0 };
            if predicate.matches(&name, &rel_str, size_hint) == SkipDecision::Skip {
                continue;
            }

            if meta.is_dir() {
                if let Ok(canon) = tokio::fs::canonicalize(&entry_path).await
                    && !visited.insert(canon)
                {
                    continue;
                }
                plan.rel_dirs.push(child_rel.clone());
                queue.push_back((entry_path, child_rel));
            } else if meta.is_file() {
                plan.total_bytes = plan.total_bytes.saturating_add(size_hint);
                plan.files.push(LocalFileEntry {
                    local_path: entry_path,
                    rel_segments: child_rel,
                    size_bytes: size_hint,
                });
            }
        }
    }
    Ok(plan)
}

async fn collect_remote_dir_plan(
    conn: &dyn RemoteConnection,
    root: &VfsPath,
    predicate: &SkipPredicate,
    cancel: &CancellationToken,
) -> RusmitResult<RemoteDirPlan> {
    let mut plan = RemoteDirPlan {
        rel_dirs: Vec::new(),
        files: Vec::new(),
        total_bytes: 0,
    };
    let mut visited = HashSet::new();
    visited.insert(root.as_str().to_string());
    let mut queue = VecDeque::new();
    queue.push_back((root.clone(), Vec::<String>::new()));

    while let Some((cur_dir, rel_segs)) = queue.pop_front() {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("remote folder scan cancelled"));
        }
        let mut entries = conn.list_dir(&cur_dir, cancel).await?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));

        for node in entries {
            if !is_safe_entry_name(&node.name) {
                continue;
            }
            let mut child_rel = rel_segs.clone();
            child_rel.push(node.name.clone());
            let rel_str = child_rel.join("/");
            let size_hint = if node.kind == NodeKind::File {
                node.size_bytes
            } else {
                0
            };
            if predicate.matches(&node.name, &rel_str, size_hint) == SkipDecision::Skip {
                continue;
            }

            if node.kind.is_folder_like() {
                if visited.insert(node.path.as_str().to_string()) {
                    plan.rel_dirs.push(child_rel.clone());
                    queue.push_back((node.path, child_rel));
                }
            } else if node.kind == NodeKind::File {
                plan.total_bytes = plan.total_bytes.saturating_add(node.size_bytes);
                plan.files.push(RemoteFileEntry {
                    remote_path: node.path,
                    rel_segments: child_rel,
                    size_bytes: node.size_bytes,
                });
            }
        }
    }
    Ok(plan)
}

async fn ensure_remote_dir(
    conn: &dyn RemoteConnection,
    dir: &VfsPath,
    overwrite_file: bool,
    cancel: &CancellationToken,
) -> RusmitResult<()> {
    if dir.is_root() {
        return Ok(());
    }
    match conn.stat(dir, cancel).await {
        Ok(node) if node.kind.is_folder_like() => Ok(()),
        Ok(_) if overwrite_file => {
            conn.delete(dir, cancel).await?;
            conn.mkdir(dir, None, cancel).await
        }
        Ok(_) => Err(RusmitError::already_exists(format!(
            "remote path exists and is not a folder: {dir}"
        ))),
        Err(err) if err.kind == ErrorKind::NotFound => match conn.mkdir(dir, None, cancel).await {
            Ok(()) => Ok(()),
            Err(me) if me.kind == ErrorKind::AlreadyExists => Ok(()),
            Err(me) => match conn.stat(dir, cancel).await {
                Ok(node) if node.kind.is_folder_like() => Ok(()),
                _ => Err(me),
            },
        },
        Err(err) => Err(err),
    }
}

async fn resolve_remote_dir_target(
    conn: &dyn RemoteConnection,
    remote_dst: &VfsPath,
    effective_mode: ConflictMode,
    cancel: &CancellationToken,
) -> RusmitResult<Option<(VfsPath, ConflictMode)>> {
    let existing = match conn.stat(remote_dst, cancel).await {
        Ok(node) => node,
        Err(err) if err.kind == ErrorKind::NotFound => {
            return Ok(Some((remote_dst.clone(), effective_mode)));
        }
        Err(err) => return Err(err),
    };
    match effective_mode {
        ConflictMode::Ask => Err(RusmitError::already_exists(format!(
            "remote folder target exists: {remote_dst}"
        ))),
        ConflictMode::Skip => Ok(None),
        ConflictMode::KeepBoth => {
            let parent = remote_dst.parent().unwrap_or_else(VfsPath::root);
            let siblings = conn.list_dir(&parent, cancel).await.unwrap_or_default();
            let names = siblings.into_iter().map(|n| n.name).collect();
            let desired = remote_dst.file_name().unwrap_or("folder");
            let unique = unique_keep_both_name(desired, &names);
            Ok(Some((parent.join(&unique)?, ConflictMode::Overwrite)))
        }
        ConflictMode::Overwrite => {
            if !existing.kind.is_folder_like() {
                conn.delete(remote_dst, cancel).await?;
            }
            Ok(Some((remote_dst.clone(), ConflictMode::Overwrite)))
        }
        ConflictMode::Resume => {
            if !existing.kind.is_folder_like() {
                return Err(RusmitError::already_exists(format!(
                    "cannot resume folder over remote file: {remote_dst}"
                )));
            }
            Ok(Some((remote_dst.clone(), ConflictMode::Resume)))
        }
    }
}

async fn resolve_local_dir_target(
    dst_local: &Path,
    effective_mode: ConflictMode,
) -> RusmitResult<Option<(PathBuf, ConflictMode)>> {
    let Ok(existing_meta) = tokio::fs::symlink_metadata(dst_local).await else {
        return Ok(Some((dst_local.to_path_buf(), effective_mode)));
    };
    match effective_mode {
        ConflictMode::Ask => Err(RusmitError::already_exists(format!(
            "local folder target exists: {}",
            dst_local.display()
        ))),
        ConflictMode::Skip => Ok(None),
        ConflictMode::KeepBoth => {
            let parent = dst_local
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let existing_names = collect_local_sibling_names(parent).await;
            let desired = dst_local
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "folder".to_string());
            Ok(Some((
                parent.join(unique_keep_both_name(&desired, &existing_names)),
                ConflictMode::Overwrite,
            )))
        }
        ConflictMode::Overwrite => {
            if !existing_meta.is_dir() {
                tokio::fs::remove_file(dst_local).await?;
            }
            Ok(Some((dst_local.to_path_buf(), ConflictMode::Overwrite)))
        }
        ConflictMode::Resume => {
            if !existing_meta.is_dir() {
                return Err(RusmitError::already_exists(format!(
                    "cannot resume folder over local file: {}",
                    dst_local.display()
                )));
            }
            Ok(Some((dst_local.to_path_buf(), ConflictMode::Resume)))
        }
    }
}

async fn stream_upload_to_conn(
    conn: &dyn RemoteConnection,
    req: &TransferRequest,
    reader: &mut tokio::io::DuplexStream,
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

async fn stream_download_from_conn(
    conn: &dyn RemoteConnection,
    req: &TransferRequest,
    writer: &mut tokio::io::DuplexStream,
    cancel: &CancellationToken,
) -> RusmitResult<u64> {
    let res = if let Some(streaming) = conn.as_streaming() {
        streaming.download_stream(req, writer, None, cancel).await
    } else {
        DefaultStreamingAdapter(conn)
            .download_stream(req, writer, None, cancel)
            .await
    };
    let _ = writer.shutdown().await;
    res
}

async fn execute_single_attempt(
    params: &JobExecParams,
    state_lock: &Arc<Mutex<JobState>>,
    pause_rx: &mut watch::Receiver<bool>,
    cancel: &CancellationToken,
) -> RusmitResult<(u64, Option<String>, bool)> {
    let mut ctx = WorkerCtx {
        params,
        state_lock,
        pause_rx,
        cancel,
    };
    match (&params.source, &params.destination) {
        (TransferEndpoint::Local(src_local), TransferEndpoint::Local(dst_local)) => {
            execute_local_to_local(&mut ctx, src_local, dst_local).await
        }
        (
            TransferEndpoint::Local(src_local),
            TransferEndpoint::Remote {
                key,
                creds,
                path,
                options,
            },
        ) => {
            let dst = RemoteTarget {
                key,
                creds,
                path,
                options,
            };
            execute_local_to_remote(&mut ctx, src_local, dst).await
        }
        (
            TransferEndpoint::Remote {
                key,
                creds,
                path,
                options,
            },
            TransferEndpoint::Local(dst_local),
        ) => {
            let src = RemoteTarget {
                key,
                creds,
                path,
                options,
            };
            execute_remote_to_local(&mut ctx, src, dst_local).await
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
            let src = RemoteTarget {
                key: src_key,
                creds: src_creds,
                path: src_path,
                options: src_opts,
            };
            let dst = RemoteTarget {
                key: dst_key,
                creds: dst_creds,
                path: dst_path,
                options: dst_opts,
            };
            execute_server_to_server(&mut ctx, src, dst).await
        }
    }
}

async fn execute_local_to_local(
    ctx: &mut WorkerCtx<'_>,
    src_local: &Path,
    dst_local: &Path,
) -> RusmitResult<(u64, Option<String>, bool)> {
    let meta = tokio::fs::metadata(src_local).await?;
    let is_dir = meta.is_dir();
    if is_dir && is_descendant_dir(src_local, dst_local) {
        return Err(RusmitError::invalid_path(format!(
            "cannot copy folder '{}' into itself ('{}')",
            src_local.display(),
            dst_local.display()
        )));
    }
    let expected_bytes = if is_dir {
        collect_local_dir_plan(src_local, &SkipPredicate::default(), ctx.cancel)
            .await?
            .total_bytes
    } else {
        meta.len()
    };
    ctx.params
        .total_bytes
        .store(expected_bytes, Ordering::Relaxed);
    if let Ok(mut st) = ctx.state_lock.lock() {
        *st = JobState::Running;
    }
    let effective_mode = resolve_conflict(
        ctx.params.conflict_mode,
        &ctx.params.dest_path,
        ctx.params.resolver.as_ref(),
    );
    let copied = LocalFsClient
        .copy_file_or_dir_to(src_local, dst_local, effective_mode, ctx.cancel)
        .await?;
    let bytes = match copied {
        Some(node) if is_dir => {
            let dest_path = PathBuf::from(node.path.as_str());
            collect_local_dir_plan(&dest_path, &SkipPredicate::default(), ctx.cancel)
                .await
                .map(|p| p.total_bytes)
                .unwrap_or(expected_bytes)
        }
        Some(node) => node.size_bytes,
        None => 0,
    };
    ctx.params.bytes_done.store(bytes, Ordering::Relaxed);
    Ok((bytes, None, false))
}

async fn resolve_remote_upload_target(
    conn: &dyn RemoteConnection,
    remote_dst: &VfsPath,
    total_size: u64,
    effective_mode: ConflictMode,
    cancel: &CancellationToken,
) -> RusmitResult<Option<(VfsPath, u64)>> {
    let Ok(existing) = conn.stat(remote_dst, cancel).await else {
        return Ok(Some((remote_dst.clone(), 0)));
    };
    match effective_mode {
        ConflictMode::Ask => Err(RusmitError::already_exists(format!(
            "remote target exists: {remote_dst}"
        ))),
        ConflictMode::Skip => Ok(None),
        ConflictMode::KeepBoth => {
            let parent = remote_dst.parent().unwrap_or_else(VfsPath::root);
            let siblings = conn.list_dir(&parent, cancel).await.unwrap_or_default();
            let names = siblings.into_iter().map(|n| n.name).collect();
            let desired = remote_dst.file_name().unwrap_or("upload");
            let unique = unique_keep_both_name(desired, &names);
            Ok(Some((parent.join(&unique)?, 0)))
        }
        ConflictMode::Resume => {
            let byte_offset = existing.size_bytes.min(total_size);
            if byte_offset == total_size {
                Ok(None)
            } else {
                Ok(Some((remote_dst.clone(), byte_offset)))
            }
        }
        ConflictMode::Overwrite => Ok(Some((remote_dst.clone(), 0))),
    }
}

async fn pump_local_file_to_writer(
    src_path: PathBuf,
    byte_offset: u64,
    item_label: String,
    mut duplex_writer: tokio::io::DuplexStream,
    mut io_ctx: StreamPumpCtx,
) -> RusmitResult<(u64, String)> {
    let mut file = tokio::fs::File::open(&src_path).await?;
    if byte_offset > 0 {
        file.seek(std::io::SeekFrom::Start(byte_offset)).await?;
    }
    io_ctx.bytes_done.store(
        io_ctx.offset.base_bytes.saturating_add(byte_offset),
        Ordering::Relaxed,
    );
    let started_at = Instant::now();
    let mut hasher = ChecksumStream::new(ChecksumAlgorithm::Sha256);
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut transferred = byte_offset;
    loop {
        wait_if_paused(&mut io_ctx.pause_rx, &io_ctx.state_lock, &io_ctx.cancel).await?;
        if io_ctx.cancel.is_cancelled() {
            return Err(RusmitError::cancelled("local->remote upload cancelled"));
        }
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        io_ctx
            .throttle
            .pace_chunk(TransferDirection::Upload, n, &io_ctx.cancel)
            .await?;
        hasher.update(&buf[..n]);
        duplex_writer.write_all(&buf[..n]).await?;
        transferred += n as u64;
        let bps = compute_bps(
            transferred.saturating_sub(byte_offset),
            started_at.elapsed(),
        );
        io_ctx.emit_progress(transferred, bps, &item_label);
    }
    duplex_writer.shutdown().await?;
    Ok((transferred - byte_offset, hasher.finalize_hex()))
}

async fn upload_single_local_file(
    conn: &mut PooledConnection,
    ctx: &mut WorkerCtx<'_>,
    spec: &UploadFileSpec<'_>,
) -> RusmitResult<(u64, String)> {
    let req = TransferRequest {
        remote_path: spec.target_remote.clone(),
        byte_offset: spec.byte_offset,
        total_size: Some(spec.total_size),
        gzipped: false,
    };
    req.validate()?;

    let (duplex_writer, mut duplex_reader) = tokio::io::duplex(STREAM_CHUNK_BYTES);
    let io_ctx = StreamPumpCtx::from_job(ctx, spec.progress);
    let pump_fut = pump_local_file_to_writer(
        spec.src_local.to_path_buf(),
        spec.byte_offset,
        spec.target_remote.as_str().to_string(),
        duplex_writer,
        io_ctx,
    );
    let upload_fut = stream_upload_to_conn(&**conn, &req, &mut duplex_reader, ctx.cancel);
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
    Ok((uploaded, digest))
}

async fn execute_local_dir_to_remote(
    conn: &mut PooledConnection,
    ctx: &mut WorkerCtx<'_>,
    src_local: &Path,
    dst_path: &VfsPath,
    effective_mode: ConflictMode,
) -> RusmitResult<(u64, Option<String>, bool)> {
    let Some((target_root, child_mode)) =
        resolve_remote_dir_target(&**conn, dst_path, effective_mode, ctx.cancel).await?
    else {
        return Ok((0, None, false));
    };

    let plan = collect_local_dir_plan(src_local, &ctx.params.predicate, ctx.cancel).await?;
    ctx.params
        .total_bytes
        .store(plan.total_bytes, Ordering::Relaxed);
    let overwrite_dirs = child_mode == ConflictMode::Overwrite;
    ensure_remote_dir(&**conn, &target_root, overwrite_dirs, ctx.cancel).await?;

    for rel_dir in &plan.rel_dirs {
        wait_if_paused(ctx.pause_rx, ctx.state_lock, ctx.cancel).await?;
        let remote_sub = join_vfs_segments(&target_root, rel_dir)?;
        ensure_remote_dir(&**conn, &remote_sub, overwrite_dirs, ctx.cancel).await?;
    }

    let total_items = plan.files.len().max(1) as u64;
    let mut cumulative_bytes = 0u64;
    let mut uploaded_bytes = 0u64;

    for (idx, entry) in plan.files.iter().enumerate() {
        wait_if_paused(ctx.pause_rx, ctx.state_lock, ctx.cancel).await?;
        if ctx.cancel.is_cancelled() {
            return Err(RusmitError::cancelled("folder upload cancelled"));
        }
        let remote_file = join_vfs_segments(&target_root, &entry.rel_segments)?;
        let Some((target_file, byte_offset)) = resolve_remote_upload_target(
            &**conn,
            &remote_file,
            entry.size_bytes,
            child_mode,
            ctx.cancel,
        )
        .await?
        else {
            cumulative_bytes = cumulative_bytes.saturating_add(entry.size_bytes);
            ctx.params
                .bytes_done
                .store(cumulative_bytes, Ordering::Relaxed);
            continue;
        };
        let spec = UploadFileSpec {
            src_local: &entry.local_path,
            target_remote: &target_file,
            byte_offset,
            total_size: entry.size_bytes,
            progress: ProgressOffset {
                base_bytes: cumulative_bytes,
                overall_total: plan.total_bytes,
                items_completed: idx as u64,
                total_items,
            },
        };
        let (uploaded, _) = upload_single_local_file(conn, ctx, &spec).await?;
        uploaded_bytes = uploaded_bytes.saturating_add(uploaded);
        cumulative_bytes = cumulative_bytes.saturating_add(entry.size_bytes);
        ctx.params
            .bytes_done
            .store(cumulative_bytes, Ordering::Relaxed);
    }

    Ok((uploaded_bytes, None, false))
}

fn poison_if_transport_error(conn: &mut PooledConnection, err: &RusmitError) {
    if err.retryable || matches!(err.kind, ErrorKind::NetworkIo | ErrorKind::Timeout) {
        conn.mark_poisoned();
    }
}

async fn execute_local_to_remote(
    ctx: &mut WorkerCtx<'_>,
    src_local: &Path,
    dst: RemoteTarget<'_>,
) -> RusmitResult<(u64, Option<String>, bool)> {
    let src_meta = tokio::fs::metadata(src_local).await?;
    let mut conn = ctx
        .params
        .pool
        .acquire_connection_with_options(
            dst.key,
            dst.creds,
            dst.options,
            None,
            ctx.params.factory.as_ref(),
            ctx.cancel,
        )
        .await?;

    if let Ok(mut st) = ctx.state_lock.lock() {
        *st = JobState::Running;
    }

    let effective_mode = resolve_conflict(
        ctx.params.conflict_mode,
        dst.path,
        ctx.params.resolver.as_ref(),
    );
    let res = if src_meta.is_dir() {
        execute_local_dir_to_remote(&mut conn, ctx, src_local, dst.path, effective_mode).await
    } else {
        let total_size = src_meta.len();
        ctx.params.total_bytes.store(total_size, Ordering::Relaxed);
        match resolve_remote_upload_target(&*conn, dst.path, total_size, effective_mode, ctx.cancel)
            .await
        {
            Ok(Some((target_remote, byte_offset))) => {
                let spec = UploadFileSpec {
                    src_local,
                    target_remote: &target_remote,
                    byte_offset,
                    total_size,
                    progress: ProgressOffset::single_file(total_size),
                };
                upload_single_local_file(&mut conn, ctx, &spec)
                    .await
                    .map(|(uploaded, digest)| (uploaded, Some(digest), false))
            }
            Ok(None) => Ok((0, None, false)),
            Err(err) => Err(err),
        }
    };
    if let Err(ref err) = res {
        poison_if_transport_error(&mut conn, err);
    }
    res
}

async fn collect_local_sibling_names(parent: &Path) -> HashSet<String> {
    let mut existing_names = HashSet::new();
    let Ok(mut rd) = tokio::fs::read_dir(parent).await else {
        return existing_names;
    };
    while let Ok(Some(entry)) = rd.next_entry().await {
        existing_names.insert(entry.file_name().to_string_lossy().into_owned());
    }
    existing_names
}

async fn resolve_local_download_target(
    dst_local: &Path,
    total_size: u64,
    effective_mode: ConflictMode,
) -> RusmitResult<Option<(PathBuf, u64)>> {
    if tokio::fs::symlink_metadata(dst_local).await.is_err() {
        return Ok(Some((dst_local.to_path_buf(), 0)));
    }
    match effective_mode {
        ConflictMode::Ask => Err(RusmitError::already_exists(format!(
            "local target exists: {}",
            dst_local.display()
        ))),
        ConflictMode::Skip => Ok(None),
        ConflictMode::KeepBoth => {
            let parent = dst_local
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let existing_names = collect_local_sibling_names(parent).await;
            let desired = dst_local
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "download".to_string());
            Ok(Some((
                parent.join(unique_keep_both_name(&desired, &existing_names)),
                0,
            )))
        }
        ConflictMode::Resume => {
            let local_meta = tokio::fs::metadata(dst_local).await?;
            let byte_offset = local_meta.len().min(total_size);
            if byte_offset == total_size {
                Ok(None)
            } else {
                Ok(Some((dst_local.to_path_buf(), byte_offset)))
            }
        }
        ConflictMode::Overwrite => Ok(Some((dst_local.to_path_buf(), 0))),
    }
}

async fn sink_reader_to_local_file(
    part_path: PathBuf,
    is_resume: bool,
    byte_offset: u64,
    item_label: String,
    mut duplex_reader: tokio::io::DuplexStream,
    mut io_ctx: StreamPumpCtx,
) -> RusmitResult<(u64, String)> {
    let mut out_file = if is_resume {
        tokio::fs::OpenOptions::new()
            .write(true)
            .append(true)
            .open(&part_path)
            .await?
    } else {
        tokio::fs::File::create(&part_path).await?
    };
    io_ctx.bytes_done.store(
        io_ctx.offset.base_bytes.saturating_add(byte_offset),
        Ordering::Relaxed,
    );
    let started_at = Instant::now();
    let mut hasher = ChecksumStream::new(ChecksumAlgorithm::Sha256);
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut received = 0u64;
    loop {
        wait_if_paused(&mut io_ctx.pause_rx, &io_ctx.state_lock, &io_ctx.cancel).await?;
        if io_ctx.cancel.is_cancelled() {
            return Err(RusmitError::cancelled("remote->local download cancelled"));
        }
        let n = duplex_reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        io_ctx
            .throttle
            .pace_chunk(TransferDirection::Download, n, &io_ctx.cancel)
            .await?;
        hasher.update(&buf[..n]);
        out_file.write_all(&buf[..n]).await?;
        received += n as u64;
        let bps = compute_bps(received, started_at.elapsed());
        io_ctx.emit_progress(byte_offset + received, bps, &item_label);
    }
    out_file.flush().await?;
    out_file.sync_all().await?;
    Ok((received, hasher.finalize_hex()))
}

async fn download_single_remote_file(
    conn: &mut PooledConnection,
    ctx: &mut WorkerCtx<'_>,
    spec: &DownloadFileSpec<'_>,
) -> RusmitResult<(u64, Option<String>, bool)> {
    if let Some(parent) = spec
        .target_local
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        tokio::fs::create_dir_all(parent).await?;
    }

    let req = TransferRequest {
        remote_path: spec.remote_path.clone(),
        byte_offset: spec.byte_offset,
        total_size: Some(spec.total_size),
        gzipped: false,
    };
    req.validate()?;

    let is_resume = spec.byte_offset > 0;
    let part_path = local_part_path(spec.target_local, is_resume);
    let (mut duplex_writer, duplex_reader) = tokio::io::duplex(STREAM_CHUNK_BYTES);
    let io_ctx = StreamPumpCtx::from_job(ctx, spec.progress);
    let download_fut = stream_download_from_conn(&**conn, &req, &mut duplex_writer, ctx.cancel);
    let sink_fut = sink_reader_to_local_file(
        part_path.clone(),
        is_resume,
        spec.byte_offset,
        spec.remote_path.as_str().to_string(),
        duplex_reader,
        io_ctx,
    );

    let (dl_res, sink_res) = tokio::join!(download_fut, sink_fut);
    finalize_remote_to_local(
        dl_res,
        sink_res,
        conn,
        &part_path,
        spec.target_local,
        is_resume,
    )
    .await
}

async fn execute_remote_dir_to_local(
    conn: &mut PooledConnection,
    ctx: &mut WorkerCtx<'_>,
    src_path: &VfsPath,
    dst_local: &Path,
    effective_mode: ConflictMode,
) -> RusmitResult<(u64, Option<String>, bool)> {
    let Some((target_root, child_mode)) =
        resolve_local_dir_target(dst_local, effective_mode).await?
    else {
        return Ok((0, None, false));
    };

    let plan =
        collect_remote_dir_plan(&**conn, src_path, &ctx.params.predicate, ctx.cancel).await?;
    ctx.params
        .total_bytes
        .store(plan.total_bytes, Ordering::Relaxed);
    tokio::fs::create_dir_all(&target_root).await?;

    for rel_dir in &plan.rel_dirs {
        let local_sub = join_local_segments(&target_root, rel_dir);
        tokio::fs::create_dir_all(&local_sub).await?;
    }

    let total_items = plan.files.len().max(1) as u64;
    let mut cumulative_bytes = 0u64;
    let mut downloaded_bytes = 0u64;

    for (idx, entry) in plan.files.iter().enumerate() {
        wait_if_paused(ctx.pause_rx, ctx.state_lock, ctx.cancel).await?;
        if ctx.cancel.is_cancelled() {
            return Err(RusmitError::cancelled("folder download cancelled"));
        }
        let local_file = join_local_segments(&target_root, &entry.rel_segments);
        let Some((target_file, byte_offset)) =
            resolve_local_download_target(&local_file, entry.size_bytes, child_mode).await?
        else {
            cumulative_bytes = cumulative_bytes.saturating_add(entry.size_bytes);
            ctx.params
                .bytes_done
                .store(cumulative_bytes, Ordering::Relaxed);
            continue;
        };
        let spec = DownloadFileSpec {
            remote_path: &entry.remote_path,
            target_local: &target_file,
            byte_offset,
            total_size: entry.size_bytes,
            progress: ProgressOffset {
                base_bytes: cumulative_bytes,
                overall_total: plan.total_bytes,
                items_completed: idx as u64,
                total_items,
            },
        };
        let (bytes, _, _) = download_single_remote_file(conn, ctx, &spec).await?;
        downloaded_bytes = downloaded_bytes.saturating_add(bytes);
        cumulative_bytes = cumulative_bytes.saturating_add(entry.size_bytes);
        ctx.params
            .bytes_done
            .store(cumulative_bytes, Ordering::Relaxed);
    }

    Ok((downloaded_bytes, None, false))
}

async fn execute_remote_to_local(
    ctx: &mut WorkerCtx<'_>,
    src: RemoteTarget<'_>,
    dst_local: &Path,
) -> RusmitResult<(u64, Option<String>, bool)> {
    let mut conn = ctx
        .params
        .pool
        .acquire_connection_with_options(
            src.key,
            src.creds,
            src.options,
            None,
            ctx.params.factory.as_ref(),
            ctx.cancel,
        )
        .await?;

    if let Ok(mut st) = ctx.state_lock.lock() {
        *st = JobState::Running;
    }

    let res = async {
        let src_node = conn.stat(src.path, ctx.cancel).await?;
        let effective_mode = resolve_conflict(
            ctx.params.conflict_mode,
            &ctx.params.dest_path,
            ctx.params.resolver.as_ref(),
        );
        if src_node.kind.is_folder_like() {
            return execute_remote_dir_to_local(
                &mut conn,
                ctx,
                src.path,
                dst_local,
                effective_mode,
            )
            .await;
        }

        let total_size = src_node.size_bytes;
        ctx.params.total_bytes.store(total_size, Ordering::Relaxed);
        let Some((target_local, byte_offset)) =
            resolve_local_download_target(dst_local, total_size, effective_mode).await?
        else {
            return Ok((0, None, false));
        };

        let spec = DownloadFileSpec {
            remote_path: src.path,
            target_local: &target_local,
            byte_offset,
            total_size,
            progress: ProgressOffset::single_file(total_size),
        };
        download_single_remote_file(&mut conn, ctx, &spec).await
    }
    .await;
    if let Err(ref err) = res {
        poison_if_transport_error(&mut conn, err);
    }
    res
}

fn local_part_path(target_local: &Path, is_resume: bool) -> PathBuf {
    if is_resume {
        return target_local.to_path_buf();
    }
    let parent = target_local
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    parent.join(format!(".rusmit_part_{}", Uuid::new_v4()))
}

async fn finalize_remote_to_local(
    dl_res: RusmitResult<u64>,
    sink_res: RusmitResult<(u64, String)>,
    conn: &mut PooledConnection,
    part_path: &Path,
    target_local: &Path,
    is_resume: bool,
) -> RusmitResult<(u64, Option<String>, bool)> {
    let dl_bytes = match dl_res {
        Ok(n) => n,
        Err(e) => {
            if !is_resume {
                let _ = tokio::fs::remove_file(part_path).await;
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
                let _ = tokio::fs::remove_file(part_path).await;
            }
            return Err(e);
        }
    };
    if !is_resume {
        tokio::fs::rename(part_path, target_local).await?;
    }
    Ok((dl_bytes.max(written), Some(digest), false))
}

async fn try_fxp_server_to_server(
    prefer_fxp: bool,
    src_conn: &mut PooledConnection,
    dst_conn: &mut PooledConnection,
    src: RemoteTarget<'_>,
    dst: RemoteTarget<'_>,
    cancel: &CancellationToken,
) -> Option<RusmitResult<u64>> {
    if !prefer_fxp
        || src.key.protocol.family() != ProtocolFamily::Ftp
        || dst.key.protocol.family() != ProtocolFamily::Ftp
    {
        return None;
    }
    let (Some(src_fxp), Some(dst_fxp)) =
        (src_conn.as_fxp_capable_mut(), dst_conn.as_fxp_capable_mut())
    else {
        return None;
    };
    match src_fxp
        .fxp_transfer_to(src.path, dst_fxp, dst.path, cancel)
        .await
    {
        Ok(bytes) => Some(Ok(bytes)),
        Err(err) if err.kind == ErrorKind::UnsupportedOperation => None,
        Err(err) => Some(Err(err)),
    }
}

async fn relay_duplex_streams(
    item_label: String,
    mut dl_rx: tokio::io::DuplexStream,
    mut ul_tx: tokio::io::DuplexStream,
    mut io_ctx: StreamPumpCtx,
) -> RusmitResult<(u64, String)> {
    let started_at = Instant::now();
    let mut hasher = ChecksumStream::new(ChecksumAlgorithm::Sha256);
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut relayed = 0u64;
    loop {
        wait_if_paused(&mut io_ctx.pause_rx, &io_ctx.state_lock, &io_ctx.cancel).await?;
        if io_ctx.cancel.is_cancelled() {
            return Err(RusmitError::cancelled("server-to-server relay cancelled"));
        }
        let n = dl_rx.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        io_ctx
            .throttle
            .pace_chunk(TransferDirection::Download, n, &io_ctx.cancel)
            .await?;
        io_ctx
            .throttle
            .pace_chunk(TransferDirection::Upload, n, &io_ctx.cancel)
            .await?;
        hasher.update(&buf[..n]);
        ul_tx.write_all(&buf[..n]).await?;
        relayed += n as u64;
        let bps = compute_bps(relayed, started_at.elapsed());
        io_ctx.emit_progress(relayed, bps, &item_label);
    }
    ul_tx.shutdown().await?;
    Ok((relayed, hasher.finalize_hex()))
}

async fn relay_single_remote_file(
    src_conn: &mut PooledConnection,
    dst_conn: &mut PooledConnection,
    ctx: &mut WorkerCtx<'_>,
    spec: &RelayFileSpec<'_>,
) -> RusmitResult<(u64, Option<String>, bool)> {
    if let Some(fxp_res) = try_fxp_server_to_server(
        ctx.params.prefer_fxp,
        src_conn,
        dst_conn,
        spec.src,
        spec.dst,
        ctx.cancel,
    )
    .await
    {
        return Ok((fxp_res?, None, true));
    }

    let dl_req = TransferRequest {
        remote_path: spec.src.path.clone(),
        byte_offset: 0,
        total_size: Some(spec.total_size),
        gzipped: false,
    };
    let ul_req = TransferRequest {
        remote_path: spec.dst.path.clone(),
        byte_offset: 0,
        total_size: Some(spec.total_size),
        gzipped: false,
    };

    let (mut dl_tx, dl_rx) = tokio::io::duplex(RELAY_DUPLEX_BYTES);
    let (ul_tx, mut ul_rx) = tokio::io::duplex(RELAY_DUPLEX_BYTES);
    let io_ctx = StreamPumpCtx::from_job(ctx, spec.progress);
    let item_label = format!("{} -> {}", spec.src.path, spec.dst.path);

    let download_fut = stream_download_from_conn(&**src_conn, &dl_req, &mut dl_tx, ctx.cancel);
    let relay_fut = relay_duplex_streams(item_label, dl_rx, ul_tx, io_ctx);
    let upload_fut = stream_upload_to_conn(&**dst_conn, &ul_req, &mut ul_rx, ctx.cancel);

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

async fn execute_remote_dir_to_remote(
    src_conn: &mut PooledConnection,
    dst_conn: &mut PooledConnection,
    ctx: &mut WorkerCtx<'_>,
    src: RemoteTarget<'_>,
    dst: RemoteTarget<'_>,
) -> RusmitResult<(u64, Option<String>, bool)> {
    let effective_mode = resolve_conflict(
        ctx.params.conflict_mode,
        dst.path,
        ctx.params.resolver.as_ref(),
    );
    let Some((target_root, child_mode)) =
        resolve_remote_dir_target(&**dst_conn, dst.path, effective_mode, ctx.cancel).await?
    else {
        return Ok((0, None, false));
    };

    let plan =
        collect_remote_dir_plan(&**src_conn, src.path, &ctx.params.predicate, ctx.cancel).await?;
    ctx.params
        .total_bytes
        .store(plan.total_bytes, Ordering::Relaxed);
    let overwrite_dirs = child_mode == ConflictMode::Overwrite;
    ensure_remote_dir(&**dst_conn, &target_root, overwrite_dirs, ctx.cancel).await?;

    for rel_dir in &plan.rel_dirs {
        wait_if_paused(ctx.pause_rx, ctx.state_lock, ctx.cancel).await?;
        let remote_sub = join_vfs_segments(&target_root, rel_dir)?;
        ensure_remote_dir(&**dst_conn, &remote_sub, overwrite_dirs, ctx.cancel).await?;
    }

    let total_items = plan.files.len().max(1) as u64;
    let mut cumulative_bytes = 0u64;
    let mut transferred_bytes = 0u64;
    let mut any_fxp = false;

    for (idx, entry) in plan.files.iter().enumerate() {
        wait_if_paused(ctx.pause_rx, ctx.state_lock, ctx.cancel).await?;
        if ctx.cancel.is_cancelled() {
            return Err(RusmitError::cancelled("folder server relay cancelled"));
        }
        let remote_dst_file = join_vfs_segments(&target_root, &entry.rel_segments)?;
        let Some((target_file, _)) = resolve_remote_upload_target(
            &**dst_conn,
            &remote_dst_file,
            entry.size_bytes,
            child_mode,
            ctx.cancel,
        )
        .await?
        else {
            cumulative_bytes = cumulative_bytes.saturating_add(entry.size_bytes);
            ctx.params
                .bytes_done
                .store(cumulative_bytes, Ordering::Relaxed);
            continue;
        };
        let file_src = RemoteTarget {
            path: &entry.remote_path,
            ..src
        };
        let file_dst = RemoteTarget {
            path: &target_file,
            ..dst
        };
        let spec = RelayFileSpec {
            src: file_src,
            dst: file_dst,
            total_size: entry.size_bytes,
            progress: ProgressOffset {
                base_bytes: cumulative_bytes,
                overall_total: plan.total_bytes,
                items_completed: idx as u64,
                total_items,
            },
        };
        let (bytes, _, used_fxp) = relay_single_remote_file(src_conn, dst_conn, ctx, &spec).await?;
        transferred_bytes = transferred_bytes.saturating_add(bytes);
        any_fxp |= used_fxp;
        cumulative_bytes = cumulative_bytes.saturating_add(entry.size_bytes);
        ctx.params
            .bytes_done
            .store(cumulative_bytes, Ordering::Relaxed);
    }

    Ok((transferred_bytes, None, any_fxp))
}

async fn execute_server_to_server(
    ctx: &mut WorkerCtx<'_>,
    src: RemoteTarget<'_>,
    dst: RemoteTarget<'_>,
) -> RusmitResult<(u64, Option<String>, bool)> {
    let mut src_conn = ctx
        .params
        .pool
        .acquire_connection_with_options(
            src.key,
            src.creds,
            src.options,
            None,
            ctx.params.factory.as_ref(),
            ctx.cancel,
        )
        .await?;
    let mut dst_conn = ctx
        .params
        .pool
        .acquire_connection_with_options(
            dst.key,
            dst.creds,
            dst.options,
            None,
            ctx.params.factory.as_ref(),
            ctx.cancel,
        )
        .await?;

    if let Ok(mut st) = ctx.state_lock.lock() {
        *st = JobState::Running;
    }

    let res = async {
        let src_node = src_conn.stat(src.path, ctx.cancel).await?;
        if src_node.kind.is_folder_like() {
            return execute_remote_dir_to_remote(&mut src_conn, &mut dst_conn, ctx, src, dst).await;
        }

        let total_size = src_node.size_bytes;
        ctx.params.total_bytes.store(total_size, Ordering::Relaxed);
        let spec = RelayFileSpec {
            src,
            dst,
            total_size,
            progress: ProgressOffset::single_file(total_size),
        };
        relay_single_remote_file(&mut src_conn, &mut dst_conn, ctx, &spec).await
    }
    .await;
    if let Err(ref err) = res {
        poison_if_transport_error(&mut src_conn, err);
        poison_if_transport_error(&mut dst_conn, err);
    }
    res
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
    use rusmit_protocols::connection::{
        FxpCapable, ProgressCallback, RemoteConnection, StreamingRemoteConnection,
        escape_public_url_path,
    };
    use rusmit_vfs::{FilePermissions, NodeKind, VfsNode};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::io::{AsyncRead, AsyncWrite};
    use tokio::sync::Notify;

    type EndpointFileStore = Arc<Mutex<HashMap<String, Vec<u8>>>>;
    type HostStoresMap = Mutex<HashMap<String, EndpointFileStore>>;

    struct StreamGate {
        entered: Notify,
        release: Notify,
        chunk_sleep: Duration,
    }

    struct StaticConflictResolver(ConflictMode);

    impl ConflictResolver for StaticConflictResolver {
        fn resolve(&self, _path: &VfsPath) -> ConflictMode {
            self.0
        }
    }

    struct MemRemote {
        proto: ProtocolKind,
        files: EndpointFileStore,
        fail_first_upload: Arc<AtomicUsize>,
        fxp_calls: Arc<AtomicUsize>,
        supports_fxp: bool,
        fxp_unsupported_err: bool,
        stream_gate: Option<Arc<StreamGate>>,
        exec_log: Option<Arc<Mutex<Vec<String>>>>,
    }

    #[async_trait]
    impl RemoteConnection for MemRemote {
        fn protocol(&self) -> ProtocolKind {
            self.proto
        }
        fn as_streaming(&self) -> Option<&dyn StreamingRemoteConnection> {
            if self.stream_gate.is_some() {
                Some(self)
            } else {
                None
            }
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
            path: &VfsPath,
            _cancel: &CancellationToken,
        ) -> RusmitResult<Vec<VfsNode>> {
            let guard = self.files.lock().expect("files lock");
            let prefix = if path.is_root() {
                "/".to_string()
            } else {
                format!("{}/", path.as_str())
            };
            let mut nodes = Vec::new();
            let mut seen_dirs = HashSet::new();
            for (k, v) in guard.iter() {
                let Some(rest) = k.strip_prefix(&prefix) else {
                    continue;
                };
                if rest.is_empty() {
                    continue;
                }
                if let Some((dir_name, _)) = rest.split_once('/') {
                    if !dir_name.is_empty() && seen_dirs.insert(dir_name.to_string()) {
                        let vp = path.join(dir_name)?;
                        nodes.push(VfsNode::new(dir_name, vp, NodeKind::Folder, 0));
                    }
                } else {
                    let vp = VfsPath::parse(k)?;
                    nodes.push(VfsNode::new(rest, vp, NodeKind::File, v.len() as u64));
                }
            }
            Ok(nodes)
        }
        async fn stat(&self, path: &VfsPath, _cancel: &CancellationToken) -> RusmitResult<VfsNode> {
            let guard = self.files.lock().expect("files lock");
            if let Some(data) = guard.get(path.as_str()) {
                return Ok(VfsNode::new(
                    path.file_name().unwrap_or("file"),
                    path.clone(),
                    NodeKind::File,
                    data.len() as u64,
                ));
            }
            if path.is_root() {
                return Ok(VfsNode::new("/", VfsPath::root(), NodeKind::Folder, 0));
            }
            let dir_prefix = format!("{}/", path.as_str());
            if guard.keys().any(|k| k.starts_with(&dir_prefix)) {
                return Ok(VfsNode::new(
                    path.file_name().unwrap_or("folder"),
                    path.clone(),
                    NodeKind::Folder,
                    0,
                ));
            }
            Err(RusmitError::not_found(format!("missing {path}")))
        }
        async fn mkdir(
            &self,
            path: &VfsPath,
            _perms: Option<&FilePermissions>,
            _cancel: &CancellationToken,
        ) -> RusmitResult<()> {
            if !path.is_root() {
                let mut guard = self.files.lock().expect("files lock");
                guard.entry(format!("{}/", path.as_str())).or_default();
            }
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
            if let Some(log) = &self.exec_log {
                log.lock()
                    .expect("log")
                    .push(req.remote_path.as_str().to_string());
            }
            if self.fail_first_upload.load(Ordering::SeqCst) > 0 {
                let prev = self.fail_first_upload.fetch_sub(1, Ordering::SeqCst);
                if prev > 0 {
                    return Err(RusmitError::network_io("transient network glitch"));
                }
            }
            let mut guard = self.files.lock().expect("files lock");
            if req.byte_offset > 0
                && let Some(existing) = guard.get_mut(req.remote_path.as_str())
            {
                existing.truncate(req.byte_offset as usize);
                existing.extend_from_slice(bytes);
            } else {
                guard.insert(req.remote_path.as_str().to_string(), bytes.to_vec());
            }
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
    impl StreamingRemoteConnection for MemRemote {
        async fn download_stream(
            &self,
            req: &TransferRequest,
            sink: &mut (dyn AsyncWrite + Send + Unpin),
            _progress: Option<&ProgressCallback>,
            cancel: &CancellationToken,
        ) -> RusmitResult<u64> {
            let data = self.download(req, cancel).await?;
            let Some(gate) = &self.stream_gate else {
                sink.write_all(&data).await?;
                sink.flush().await?;
                return Ok(data.len() as u64);
            };
            let split = (data.len() / 2).max(1);
            tokio::time::sleep(gate.chunk_sleep).await;
            sink.write_all(&data[..split]).await?;
            sink.flush().await?;
            gate.entered.notify_waiters();
            tokio::select! {
                _ = cancel.cancelled() => return Err(RusmitError::cancelled("gated stream cancelled")),
                _ = gate.release.notified() => {}
            }
            if split < data.len() {
                sink.write_all(&data[split..]).await?;
            }
            sink.flush().await?;
            Ok(data.len() as u64)
        }

        async fn upload_stream(
            &self,
            req: &TransferRequest,
            source: &mut (dyn AsyncRead + Send + Unpin),
            _progress: Option<&ProgressCallback>,
            cancel: &CancellationToken,
        ) -> RusmitResult<u64> {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 32 * 1024];
            loop {
                if cancel.is_cancelled() {
                    return Err(RusmitError::cancelled("gated upload cancelled"));
                }
                let n = source.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                if let Some(gate) = &self.stream_gate
                    && buf.is_empty()
                {
                    tokio::time::sleep(gate.chunk_sleep).await;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            self.upload(req, &buf, cancel).await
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
            if self.fxp_unsupported_err {
                return Err(RusmitError::new(
                    ErrorKind::UnsupportedOperation,
                    "server disabled FXP",
                ));
            }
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
        stores: Arc<HostStoresMap>,
        fail_first_upload: Arc<AtomicUsize>,
        fxp_calls: Arc<AtomicUsize>,
        supports_fxp: bool,
        fxp_unsupported_err: bool,
        stream_gate: Option<Arc<StreamGate>>,
        exec_log: Option<Arc<Mutex<Vec<String>>>>,
    }

    impl MemFactory {
        fn basic(fail_uploads: usize, supports_fxp: bool) -> (Arc<Self>, Arc<HostStoresMap>) {
            let stores = Arc::new(Mutex::new(HashMap::new()));
            let fac = Arc::new(Self {
                stores: Arc::clone(&stores),
                fail_first_upload: Arc::new(AtomicUsize::new(fail_uploads)),
                fxp_calls: Arc::new(AtomicUsize::new(0)),
                supports_fxp,
                fxp_unsupported_err: false,
                stream_gate: None,
                exec_log: None,
            });
            (fac, stores)
        }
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
                fxp_unsupported_err: self.fxp_unsupported_err,
                stream_gate: self.stream_gate.clone(),
                exec_log: self.exec_log.clone(),
            }))
        }
    }

    fn make_creds(protocol: ProtocolKind, host: &str, port: u16) -> ConnectionCredentials {
        ConnectionCredentials {
            protocol,
            host: host.to_string(),
            port,
            username: "u".to_string(),
            password_or_token: None,
            initial_path: None,
            trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
        }
    }

    fn remote_ep(creds: &ConnectionCredentials, path: &str) -> TransferEndpoint {
        TransferEndpoint::Remote {
            key: EndpointKey::from_credentials(creds),
            creds: creds.clone(),
            path: VfsPath::parse(path).expect("valid vfs path"),
            options: ConnectionOptions::default(),
        }
    }

    fn seed_remote_file(stores: &Arc<HostStoresMap>, host_port: &str, path: &str, data: &[u8]) {
        let mut guard = stores.lock().expect("stores lock");
        let host_map = guard
            .entry(host_port.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(HashMap::new())));
        host_map
            .lock()
            .expect("host lock")
            .insert(path.to_string(), data.to_vec());
    }

    fn read_remote_file(
        stores: &Arc<HostStoresMap>,
        host_port: &str,
        path: &str,
    ) -> Option<Vec<u8>> {
        let guard = stores.lock().expect("stores lock");
        let host_map = guard.get(host_port)?;
        let files = host_map.lock().expect("host lock");
        files.get(path).cloned()
    }

    #[test]
    fn job_state_machine_full_matrix_and_bps_helpers() {
        use JobState::{
            AcquiringConnection, Cancelled, Completed, Failed, Paused, Queued, Running,
        };
        let all = [
            Queued,
            AcquiringConnection,
            Running,
            Paused,
            Completed,
            Failed,
            Cancelled,
        ];
        for src in all {
            let expected_terminal = matches!(src, Completed | Failed | Cancelled);
            assert_eq!(src.is_terminal(), expected_terminal);
            for dst in all {
                let expected = matches!(
                    (src, dst),
                    (Queued, AcquiringConnection | Running | Cancelled)
                        | (AcquiringConnection, Running | Failed | Cancelled)
                        | (Running, Paused | Completed | Failed | Cancelled)
                        | (Paused, Running | Cancelled)
                );
                assert_eq!(
                    src.can_transition_to(dst),
                    expected,
                    "transition {src:?} -> {dst:?}"
                );
            }
        }

        let mut job = TransferJob::new(
            VfsPath::parse("/local/a.txt").expect("path"),
            VfsPath::parse("/remote/a.txt").expect("path"),
        );
        assert!(job.transition_to(Completed).is_err());
        assert!(job.transition_to(AcquiringConnection).is_ok());
        assert!(job.transition_to(Running).is_ok());
        assert!(job.transition_to(Paused).is_ok());
        assert!(job.transition_to(Running).is_ok());
        assert!(job.transition_to(Completed).is_ok());
        assert_eq!(
            job.transition_to(Running).unwrap_err().kind,
            ErrorKind::ConfigurationInvalid
        );

        assert_eq!(compute_bps(0, Duration::from_secs(1)), 0);
        assert_eq!(compute_bps(4096, Duration::from_millis(10)), 0);
        assert_eq!(compute_bps(1000, Duration::from_millis(100)), 10_000);
        assert!(FxpTransferPlanner::plan(ProtocolKind::Ftp, ProtocolKind::FtpExplicitTls).is_ok());
        assert_eq!(
            FxpTransferPlanner::plan(ProtocolKind::Sftp, ProtocolKind::S3)
                .unwrap_err()
                .kind,
            ErrorKind::UnsupportedOperation
        );
    }

    #[tokio::test]
    async fn activity_queue_lifecycle_priority_errors_and_cleanup() {
        let (fac, stores) = MemFactory::basic(0, false);
        let log = Arc::new(Mutex::new(Vec::new()));
        let factory: Arc<dyn ConnectionFactory> = Arc::new(MemFactory {
            stores: Arc::clone(&stores),
            fail_first_upload: Arc::new(AtomicUsize::new(0)),
            fxp_calls: Arc::new(AtomicUsize::new(0)),
            supports_fxp: false,
            fxp_unsupported_err: false,
            stream_gate: None,
            exec_log: Some(Arc::clone(&log)),
        });
        let _ = fac;
        let pool = ConnectionPool::new(PoolConfig::new(2, Duration::from_secs(30)).expect("cfg"));
        let mut queue = ActivityQueue::with_config(0, 0, false);
        assert!(format!("{queue:?}").contains("ActivityQueue"));
        assert!(format!("{:?}", queue.controller()).contains("ActivityQueueController"));

        let tmp = std::env::temp_dir().join(format!("rusmit_q_prio_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let src_file = tmp.join("item.txt");
        std::fs::write(&src_file, b"prio-payload").expect("write");
        let sftp = make_creds(ProtocolKind::Sftp, "prio.local", 22);

        let unbound_id = queue.enqueue(TransferJob::new(
            VfsPath::parse("/unbound/a.bin").expect("p"),
            VfsPath::parse("/unbound/b.bin").expect("p"),
        ));
        let low_id = queue.enqueue_with_priority(
            TransferJob::new(
                VfsPath::parse("/src/low").expect("p"),
                VfsPath::parse("/low.bin").expect("p"),
            ),
            TransferEndpoint::Local(src_file.clone()),
            remote_ep(&sftp, "/low.bin"),
            10,
        );
        let high_id = queue.enqueue_with_priority(
            TransferJob::new(
                VfsPath::parse("/src/high").expect("p"),
                VfsPath::parse("/high.bin").expect("p"),
            ),
            TransferEndpoint::Local(src_file.clone()),
            remote_ep(&sftp, "/high.bin"),
            240,
        );

        let report = queue
            .run_pending(&pool, &factory, &CancellationToken::new())
            .await
            .expect("run priority + unbound");
        assert_eq!(report.completed, 2);
        assert_eq!(report.failed, 1);
        assert_eq!(
            *log.lock().expect("log"),
            vec!["/high.bin".to_string(), "/low.bin".to_string()]
        );
        assert_eq!(
            queue.job_error(unbound_id).expect("err").kind,
            ErrorKind::ConfigurationInvalid
        );
        assert!(queue.job_errors_map().contains_key(&unbound_id));
        assert!(queue.job_error(low_id).is_none());
        assert!(queue.job_checksum_sha256(high_id).is_some());

        let pending_keep = queue.enqueue(TransferJob::new(
            VfsPath::parse("/keep/a").expect("p"),
            VfsPath::parse("/keep/b").expect("p"),
        ));
        assert_eq!(queue.clear_finished(), 3);
        assert_eq!(queue.jobs().len(), 1);
        assert!(!queue.remove_job(Uuid::new_v4()));
        assert!(queue.remove_job(pending_keep));
        assert!(queue.jobs().is_empty());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn activity_queue_executes_rules_retries_and_heterogeneous_relay() {
        let tmp = std::env::temp_dir().join(format!("rusmit_queue_test_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).expect("create temp");
        let local_src = tmp.join("payload.bin");
        let local_dst = tmp.join("downloaded.bin");
        let payload = vec![b'X'; 96 * 1024];
        std::fs::write(&local_src, &payload).expect("write payload");

        let sftp_creds = make_creds(ProtocolKind::Sftp, "sftp.local", 22);
        let s3_creds = make_creds(ProtocolKind::S3, "s3.local", 9000);
        let (fac, _) = MemFactory::basic(1, false);
        let factory: Arc<dyn ConnectionFactory> = fac;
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
        let mut q_progress = queue.subscribe_progress();

        let skipped_id = queue.enqueue(TransferJob::new(
            VfsPath::parse("/local/.DS_Store").expect("p"),
            VfsPath::parse("/remote/.DS_Store").expect("p"),
        ));
        let mut up_job = TransferJob::new(
            VfsPath::parse(&local_src.to_string_lossy()).expect("p"),
            VfsPath::parse("/upload/payload.bin").expect("p"),
        );
        up_job.conflict_mode = ConflictMode::Overwrite;
        let up_id = queue.enqueue_with_endpoints(
            up_job,
            TransferEndpoint::Local(local_src.clone()),
            remote_ep(&sftp_creds, "/upload/payload.bin"),
        );

        let report = queue
            .run_pending(&pool, &factory, &CancellationToken::new())
            .await
            .expect("run upload + skip");
        assert_eq!((report.skipped, report.completed), (1, 1));
        assert_eq!(
            queue.job_skip_decision(skipped_id),
            Some(SkipDecision::Skip)
        );
        assert!(queue.job_checksum_sha256(up_id).is_some());
        assert!(q_progress.try_recv().is_ok());

        let mut relay_job = TransferJob::new(
            VfsPath::parse("/upload/payload.bin").expect("p"),
            VfsPath::parse("/bucket/payload.bin").expect("p"),
        );
        relay_job.conflict_mode = ConflictMode::Overwrite;
        queue.enqueue_with_endpoints(
            relay_job,
            remote_ep(&sftp_creds, "/upload/payload.bin"),
            remote_ep(&s3_creds, "/bucket/payload.bin"),
        );

        let mut dl_job = TransferJob::new(
            VfsPath::parse("/bucket/payload.bin").expect("p"),
            VfsPath::parse(&local_dst.to_string_lossy()).expect("p"),
        );
        dl_job.conflict_mode = ConflictMode::Overwrite;
        queue.enqueue_with_endpoints(
            dl_job,
            remote_ep(&s3_creds, "/bucket/payload.bin"),
            TransferEndpoint::Local(local_dst.clone()),
        );

        let report2 = queue
            .run_pending(&pool, &factory, &CancellationToken::new())
            .await
            .expect("relay + download");
        assert_eq!((report2.completed, report2.used_fxp_count), (2, 0));
        assert_eq!(std::fs::read(&local_dst).expect("read dst"), payload);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn activity_queue_fxp_fallback_and_cancellation_controls() {
        let ftp_a = make_creds(ProtocolKind::Ftp, "ftp-a.local", 21);
        let ftp_b = make_creds(ProtocolKind::FtpExplicitTls, "ftp-b.local", 21);
        let (fac, stores) = MemFactory::basic(0, true);
        seed_remote_file(&stores, "ftp-a.local:21", "/src.bin", b"fxp-data");
        let fxp_calls = Arc::clone(&fac.fxp_calls);
        let factory: Arc<dyn ConnectionFactory> = fac;
        let pool = ConnectionPool::new(PoolConfig::new(2, Duration::from_secs(30)).expect("cfg"));
        let mut queue = ActivityQueue::with_config(2, 1, true);

        queue.enqueue_with_endpoints(
            TransferJob::new(
                VfsPath::parse("/src.bin").expect("p"),
                VfsPath::parse("/dst.bin").expect("p"),
            ),
            remote_ep(&ftp_a, "/src.bin"),
            remote_ep(&ftp_b, "/dst.bin"),
        );
        let report = queue
            .run_pending(&pool, &factory, &CancellationToken::new())
            .await
            .expect("fxp run");
        assert_eq!((report.completed, report.used_fxp_count), (1, 1));
        assert_eq!(fxp_calls.load(Ordering::SeqCst), 1);

        let fallback_fac: Arc<dyn ConnectionFactory> = Arc::new(MemFactory {
            stores: Arc::clone(&stores),
            fail_first_upload: Arc::new(AtomicUsize::new(0)),
            fxp_calls: Arc::clone(&fxp_calls),
            supports_fxp: true,
            fxp_unsupported_err: true,
            stream_gate: None,
            exec_log: None,
        });
        let pool_fb =
            ConnectionPool::new(PoolConfig::new(2, Duration::from_secs(30)).expect("cfg"));
        queue.enqueue_with_endpoints(
            TransferJob::new(
                VfsPath::parse("/src.bin").expect("p"),
                VfsPath::parse("/dst_fb.bin").expect("p"),
            ),
            remote_ep(&ftp_a, "/src.bin"),
            remote_ep(&ftp_b, "/dst_fb.bin"),
        );
        let fb_rep = queue
            .run_pending(&pool_fb, &fallback_fac, &CancellationToken::new())
            .await
            .expect("fallback relay");
        assert_eq!((fb_rep.completed, fb_rep.used_fxp_count), (1, 0));

        let c1 = queue.enqueue_with_endpoints(
            TransferJob::new(
                VfsPath::parse("/src.bin").expect("p"),
                VfsPath::parse("/c1.bin").expect("p"),
            ),
            remote_ep(&ftp_a, "/src.bin"),
            remote_ep(&ftp_b, "/c1.bin"),
        );
        let c2 = queue.enqueue_with_endpoints(
            TransferJob::new(
                VfsPath::parse("/src.bin").expect("p"),
                VfsPath::parse("/c2.bin").expect("p"),
            ),
            remote_ep(&ftp_a, "/src.bin"),
            remote_ep(&ftp_b, "/c2.bin"),
        );
        assert_eq!(
            queue
                .controller()
                .pause_job(Uuid::new_v4())
                .unwrap_err()
                .kind,
            ErrorKind::NotFound
        );
        assert_eq!(
            queue
                .controller()
                .resume_job(Uuid::new_v4())
                .unwrap_err()
                .kind,
            ErrorKind::NotFound
        );
        assert_eq!(
            queue
                .controller()
                .cancel_job(Uuid::new_v4())
                .unwrap_err()
                .kind,
            ErrorKind::NotFound
        );
        queue.pause_job(c1).expect("pause queued");
        queue.resume_job(c1).expect("resume queued");
        queue.cancel_job(c1).expect("cancel c1");
        queue.cancel_all();
        assert_eq!(queue.controller().job_state(c1), Some(JobState::Cancelled));
        assert_eq!(queue.controller().job_state(c2), Some(JobState::Cancelled));
        assert_eq!(queue.controller().job_state(Uuid::new_v4()), None);
    }

    #[tokio::test]
    async fn activity_queue_conflict_resolver_upload_and_local_matrix() {
        let tmp = std::env::temp_dir().join(format!("rusmit_conf_up_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let src_full = tmp.join("src.bin");
        std::fs::write(&src_full, b"0123456789").expect("write");
        let l2l_dst = tmp.join("nested").join("renamed.bin");

        let sftp = make_creds(ProtocolKind::Sftp, "conf-up.local", 22);
        let (fac, stores) = MemFactory::basic(0, false);
        seed_remote_file(&stores, "conf-up.local:22", "/dir/file.bin", b"0123");
        let factory: Arc<dyn ConnectionFactory> = fac;
        let pool = ConnectionPool::new(PoolConfig::new(2, Duration::from_secs(30)).expect("cfg"));

        // 1. Ask without resolver -> fails with AlreadyExists; Local->Local copies to renamed path
        let mut q = ActivityQueue::default();
        let ask_fail = q.enqueue_with_endpoints(
            TransferJob::new(
                VfsPath::parse("/src.bin").expect("p"),
                VfsPath::parse("/dir/file.bin").expect("p"),
            ),
            TransferEndpoint::Local(src_full.clone()),
            remote_ep(&sftp, "/dir/file.bin"),
        );
        let mut l2l_job = TransferJob::new(
            VfsPath::parse(&src_full.to_string_lossy()).expect("p"),
            VfsPath::parse(&l2l_dst.to_string_lossy()).expect("p"),
        );
        l2l_job.conflict_mode = ConflictMode::Overwrite;
        q.enqueue_with_endpoints(
            l2l_job,
            TransferEndpoint::Local(src_full.clone()),
            TransferEndpoint::Local(l2l_dst.clone()),
        );
        let rep0 = q
            .run_pending(&pool, &factory, &CancellationToken::new())
            .await
            .expect("run");
        assert_eq!((rep0.completed, rep0.failed), (1, 1));
        assert_eq!(
            q.job_error(ask_fail).expect("err").kind,
            ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read(&l2l_dst).expect("l2l"), b"0123456789");

        // 2. Ask resolved to Skip, Resume, and KeepBoth on Local -> Remote
        for (mode, expected_bytes) in [
            (ConflictMode::Skip, 0u64),
            (ConflictMode::Resume, 6u64),
            (ConflictMode::KeepBoth, 10u64),
        ] {
            q.set_conflict_resolver(Arc::new(StaticConflictResolver(mode)));
            q.enqueue_with_endpoints(
                TransferJob::new(
                    VfsPath::parse("/src.bin").expect("p"),
                    VfsPath::parse("/dir/file.bin").expect("p"),
                ),
                TransferEndpoint::Local(src_full.clone()),
                remote_ep(&sftp, "/dir/file.bin"),
            );
            let r = q
                .run_pending(&pool, &factory, &CancellationToken::new())
                .await
                .expect("resolved upload");
            assert_eq!(r.bytes_transferred, expected_bytes);
        }
        assert_eq!(
            read_remote_file(&stores, "conf-up.local:22", "/dir/file.bin").as_deref(),
            Some(&b"0123456789"[..])
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn activity_queue_conflict_resolver_download_matrix() {
        let tmp = std::env::temp_dir().join(format!("rusmit_conf_dl_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let dst_file = tmp.join("dl.bin");
        std::fs::write(&dst_file, b"ABCD").expect("seed partial local");

        let sftp = make_creds(ProtocolKind::Sftp, "conf-dl.local", 22);
        let (fac, stores) = MemFactory::basic(0, false);
        seed_remote_file(&stores, "conf-dl.local:22", "/remote/dl.bin", b"ABCDEFGHIJ");
        let factory: Arc<dyn ConnectionFactory> = fac;
        let pool = ConnectionPool::new(PoolConfig::new(2, Duration::from_secs(30)).expect("cfg"));

        let mut q = ActivityQueue::with_config(1, 0, false);
        let fail_id = q.enqueue_with_endpoints(
            TransferJob::new(
                VfsPath::parse("/remote/dl.bin").expect("p"),
                VfsPath::parse("/local/dl.bin").expect("p"),
            ),
            remote_ep(&sftp, "/remote/dl.bin"),
            TransferEndpoint::Local(dst_file.clone()),
        );
        let rep_fail = q
            .run_pending(&pool, &factory, &CancellationToken::new())
            .await
            .expect("ask fail");
        assert_eq!(rep_fail.failed, 1);
        assert_eq!(
            q.job_error(fail_id).expect("err").kind,
            ErrorKind::AlreadyExists
        );

        for (mode, expected_bytes) in [
            (ConflictMode::Skip, 0u64),
            (ConflictMode::Resume, 6u64),
            (ConflictMode::Resume, 0u64),
            (ConflictMode::KeepBoth, 10u64),
        ] {
            q.set_conflict_resolver(Arc::new(StaticConflictResolver(mode)));
            q.enqueue_with_endpoints(
                TransferJob::new(
                    VfsPath::parse("/remote/dl.bin").expect("p"),
                    VfsPath::parse("/local/dl.bin").expect("p"),
                ),
                remote_ep(&sftp, "/remote/dl.bin"),
                TransferEndpoint::Local(dst_file.clone()),
            );
            let rep = q
                .run_pending(&pool, &factory, &CancellationToken::new())
                .await
                .expect("resolved download");
            assert_eq!(rep.bytes_transferred, expected_bytes);
        }
        assert_eq!(std::fs::read(&dst_file).expect("resumed"), b"ABCDEFGHIJ");
        let dir_count = std::fs::read_dir(&tmp).expect("rd").count();
        assert_eq!(dir_count, 2);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn activity_queue_live_jobs_snapshot_tracks_atomic_streaming_progress() {
        let tmp = std::env::temp_dir().join(format!("rusmit_live_snap_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let dst_file = tmp.join("streamed.bin");
        let payload = vec![b'Z'; 128 * 1024];

        let gate = Arc::new(StreamGate {
            entered: Notify::new(),
            release: Notify::new(),
            chunk_sleep: Duration::from_millis(40),
        });
        let stores: Arc<HostStoresMap> = Arc::new(Mutex::new(HashMap::new()));
        seed_remote_file(&stores, "stream.local:22", "/big.bin", &payload);
        let factory: Arc<dyn ConnectionFactory> = Arc::new(MemFactory {
            stores: Arc::clone(&stores),
            fail_first_upload: Arc::new(AtomicUsize::new(0)),
            fxp_calls: Arc::new(AtomicUsize::new(0)),
            supports_fxp: false,
            fxp_unsupported_err: false,
            stream_gate: Some(Arc::clone(&gate)),
            exec_log: None,
        });
        let pool = ConnectionPool::new(PoolConfig::new(1, Duration::from_secs(30)).expect("cfg"));
        let mut queue = ActivityQueue::with_config(1, 0, false);
        let sftp = make_creds(ProtocolKind::Sftp, "stream.local", 22);

        let mut job = TransferJob::new(
            VfsPath::parse("/big.bin").expect("p"),
            VfsPath::parse("/local/streamed.bin").expect("p"),
        );
        job.conflict_mode = ConflictMode::Overwrite;
        let job_id = queue.enqueue_with_endpoints(
            job,
            remote_ep(&sftp, "/big.bin"),
            TransferEndpoint::Local(dst_file.clone()),
        );
        let ctrl = queue.controller();
        let mut prog_rx = ctrl.subscribe_progress();

        let pre = ctrl.live_jobs_snapshot();
        assert_eq!(pre.len(), 1);
        assert_eq!(
            (pre[0].job.state, pre[0].total_bytes),
            (JobState::Queued, None)
        );

        let entered_fut = gate.entered.notified();
        let run_handle = tokio::spawn(async move {
            let report = queue
                .run_pending(&pool, &factory, &CancellationToken::new())
                .await
                .expect("gated run");
            (queue, report)
        });

        entered_fut.await;
        tokio::time::sleep(Duration::from_millis(15)).await;
        let mid = ctrl.live_jobs_snapshot();
        assert_eq!(mid[0].job.state, JobState::Running);
        assert_eq!(mid[0].total_bytes, Some(payload.len() as u64));
        assert!(mid[0].bytes_transferred > 0 && mid[0].bytes_transferred < payload.len() as u64);
        assert!(mid[0].bytes_per_second > 0);

        ctrl.pause_job(job_id).expect("pause mid-stream");
        assert_eq!(ctrl.job_state(job_id), Some(JobState::Paused));
        assert_eq!(ctrl.live_jobs_snapshot()[0].bytes_per_second, 0);
        ctrl.resume_job(job_id).expect("resume mid-stream");
        assert_eq!(ctrl.job_state(job_id), Some(JobState::Running));

        gate.release.notify_waiters();
        let (_queue, report) = run_handle.await.expect("join queue");
        assert_eq!(report.completed, 1);
        assert!(prog_rx.try_recv().is_ok());

        let post = ctrl.live_jobs_snapshot();
        assert_eq!(post[0].job.state, JobState::Completed);
        assert_eq!(post[0].bytes_transferred, payload.len() as u64);
        assert_eq!(post[0].bytes_per_second, 0);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn activity_queue_folder_upload_download_relay_and_conflicts_matrix() {
        let tmp = std::env::temp_dir().join(format!("rusmit_folder_tx_{}", Uuid::new_v4()));
        let local_tree = tmp.join("project");
        let nested_dir = local_tree.join("sub").join("deep");
        let empty_dir = local_tree.join("empty_sub");
        std::fs::create_dir_all(&nested_dir).expect("mkdir nested");
        std::fs::create_dir_all(&empty_dir).expect("mkdir empty");
        std::fs::write(local_tree.join("root.txt"), b"hello-root").expect("write root");
        std::fs::write(nested_dir.join("leaf.bin"), b"0123456789abcdef").expect("write leaf");
        std::fs::write(local_tree.join("ignore.tmp"), b"skip-me").expect("write tmp");

        let sftp_a = make_creds(ProtocolKind::Sftp, "folder-a.local", 22);
        let sftp_b = make_creds(ProtocolKind::Sftp, "folder-b.local", 22);
        let (fac, stores) = MemFactory::basic(0, false);
        let factory: Arc<dyn ConnectionFactory> = fac;
        let pool = ConnectionPool::new(PoolConfig::new(4, Duration::from_secs(30)).expect("cfg"));
        let mut queue = ActivityQueue::with_config(2, 1, false);
        queue.set_rule_set(RuleSet {
            rules: vec![SkipRule {
                name: "skip-tmp".into(),
                enabled: true,
                rule: SkipRuleKind::Extension { ext: "tmp".into() },
            }],
        });

        // 1. Local folder -> Remote upload (nested + empty subdir + skip rule)
        let mut up_job = TransferJob::new(
            VfsPath::parse(&local_tree.to_string_lossy()).expect("src"),
            VfsPath::parse("/remote/project").expect("dst"),
        );
        up_job.conflict_mode = ConflictMode::Overwrite;
        queue.enqueue_with_endpoints(
            up_job,
            TransferEndpoint::Local(local_tree.clone()),
            remote_ep(&sftp_a, "/remote/project"),
        );
        let up_rep = queue
            .run_pending(&pool, &factory, &CancellationToken::new())
            .await
            .expect("folder upload");
        assert_eq!((up_rep.completed, up_rep.failed), (1, 0));
        assert_eq!(up_rep.bytes_transferred, 10 + 16);
        assert_eq!(
            read_remote_file(&stores, "folder-a.local:22", "/remote/project/root.txt").as_deref(),
            Some(b"hello-root".as_slice())
        );
        assert_eq!(
            read_remote_file(
                &stores,
                "folder-a.local:22",
                "/remote/project/sub/deep/leaf.bin"
            )
            .as_deref(),
            Some(b"0123456789abcdef".as_slice())
        );
        assert!(
            read_remote_file(&stores, "folder-a.local:22", "/remote/project/empty_sub/").is_some()
        );
        assert!(
            read_remote_file(&stores, "folder-a.local:22", "/remote/project/ignore.tmp").is_none()
        );

        // 2. Upload folder conflict modes: Ask fails, Skip skips, KeepBoth creates sibling
        let mut ask_job = TransferJob::new(
            VfsPath::parse(&local_tree.to_string_lossy()).expect("src"),
            VfsPath::parse("/remote/project").expect("dst"),
        );
        ask_job.conflict_mode = ConflictMode::Ask;
        let ask_id = queue.enqueue_with_endpoints(
            ask_job,
            TransferEndpoint::Local(local_tree.clone()),
            remote_ep(&sftp_a, "/remote/project"),
        );
        let mut keep_job = TransferJob::new(
            VfsPath::parse(&local_tree.to_string_lossy()).expect("src"),
            VfsPath::parse("/remote/project").expect("dst"),
        );
        keep_job.conflict_mode = ConflictMode::KeepBoth;
        queue.enqueue_with_endpoints(
            keep_job,
            TransferEndpoint::Local(local_tree.clone()),
            remote_ep(&sftp_a, "/remote/project"),
        );
        let conflict_rep = queue
            .run_pending(&pool, &factory, &CancellationToken::new())
            .await
            .expect("folder conflicts");
        assert_eq!((conflict_rep.completed, conflict_rep.failed), (1, 1));
        assert_eq!(
            queue.job_error(ask_id).map(|e| e.kind.clone()),
            Some(ErrorKind::AlreadyExists)
        );
        assert_eq!(
            read_remote_file(&stores, "folder-a.local:22", "/remote/project 2/root.txt").as_deref(),
            Some(b"hello-root".as_slice())
        );

        // 3. Remote folder -> Local download (with nested + empty subdir + Resume partial child)
        let dl_target = tmp.join("downloaded_project");
        let mut dl_job = TransferJob::new(
            VfsPath::parse("/remote/project").expect("src"),
            VfsPath::parse(&dl_target.to_string_lossy()).expect("dst"),
        );
        dl_job.conflict_mode = ConflictMode::Overwrite;
        queue.enqueue_with_endpoints(
            dl_job,
            remote_ep(&sftp_a, "/remote/project"),
            TransferEndpoint::Local(dl_target.clone()),
        );
        let dl_rep = queue
            .run_pending(&pool, &factory, &CancellationToken::new())
            .await
            .expect("folder download");
        assert_eq!((dl_rep.completed, dl_rep.failed), (1, 0));
        assert_eq!(dl_rep.bytes_transferred, 10 + 16);
        assert_eq!(
            std::fs::read(dl_target.join("root.txt")).expect("read root"),
            b"hello-root"
        );
        assert_eq!(
            std::fs::read(dl_target.join("sub/deep/leaf.bin")).expect("read leaf"),
            b"0123456789abcdef"
        );
        assert!(dl_target.join("empty_sub").is_dir());

        // Resume partial child inside existing downloaded folder
        std::fs::write(dl_target.join("sub/deep/leaf.bin"), b"012345").expect("partial");
        let mut dl_resume = TransferJob::new(
            VfsPath::parse("/remote/project").expect("src"),
            VfsPath::parse(&dl_target.to_string_lossy()).expect("dst"),
        );
        dl_resume.conflict_mode = ConflictMode::Resume;
        queue.enqueue_with_endpoints(
            dl_resume,
            remote_ep(&sftp_a, "/remote/project"),
            TransferEndpoint::Local(dl_target.clone()),
        );
        let res_rep = queue
            .run_pending(&pool, &factory, &CancellationToken::new())
            .await
            .expect("folder resume");
        assert_eq!((res_rep.completed, res_rep.failed), (1, 0));
        assert_eq!(res_rep.bytes_transferred, 10);
        assert_eq!(
            std::fs::read(dl_target.join("sub/deep/leaf.bin")).expect("resumed leaf"),
            b"0123456789abcdef"
        );

        // 4. Remote folder -> Remote folder relay
        let mut relay_job = TransferJob::new(
            VfsPath::parse("/remote/project").expect("src"),
            VfsPath::parse("/mirror/project").expect("dst"),
        );
        relay_job.conflict_mode = ConflictMode::Overwrite;
        queue.enqueue_with_endpoints(
            relay_job,
            remote_ep(&sftp_a, "/remote/project"),
            remote_ep(&sftp_b, "/mirror/project"),
        );
        let relay_rep = queue
            .run_pending(&pool, &factory, &CancellationToken::new())
            .await
            .expect("folder relay");
        assert_eq!((relay_rep.completed, relay_rep.failed), (1, 0));
        assert_eq!(relay_rep.bytes_transferred, 10 + 16);
        assert_eq!(
            read_remote_file(
                &stores,
                "folder-b.local:22",
                "/mirror/project/sub/deep/leaf.bin"
            )
            .as_deref(),
            Some(b"0123456789abcdef".as_slice())
        );
        assert!(
            read_remote_file(&stores, "folder-b.local:22", "/mirror/project/empty_sub/").is_some()
        );

        // 5. Local folder -> Local folder copy + self-descendant guard
        let local_copy = tmp.join("local_copy");
        let mut l2l_job = TransferJob::new(
            VfsPath::parse(&local_tree.to_string_lossy()).expect("src"),
            VfsPath::parse(&local_copy.to_string_lossy()).expect("dst"),
        );
        l2l_job.conflict_mode = ConflictMode::Overwrite;
        queue.enqueue_with_endpoints(
            l2l_job,
            TransferEndpoint::Local(local_tree.clone()),
            TransferEndpoint::Local(local_copy.clone()),
        );
        let self_dst = local_tree.join("sub").join("project_loop");
        let mut bad_job = TransferJob::new(
            VfsPath::parse(&local_tree.to_string_lossy()).expect("src"),
            VfsPath::parse(&self_dst.to_string_lossy()).expect("dst"),
        );
        bad_job.conflict_mode = ConflictMode::Overwrite;
        let bad_id = queue.enqueue_with_endpoints(
            bad_job,
            TransferEndpoint::Local(local_tree.clone()),
            TransferEndpoint::Local(self_dst),
        );
        let l2l_rep = queue
            .run_pending(&pool, &factory, &CancellationToken::new())
            .await
            .expect("l2l folder");
        assert_eq!((l2l_rep.completed, l2l_rep.failed), (1, 1));
        assert_eq!(l2l_rep.bytes_transferred, 10 + 16 + 7);
        assert_eq!(
            queue.job_error(bad_id).map(|e| e.kind.clone()),
            Some(ErrorKind::InvalidPath)
        );
        assert_eq!(
            std::fs::read(local_copy.join("sub/deep/leaf.bin")).expect("local copy leaf"),
            b"0123456789abcdef"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
