use crate::path::VfsPath;
use async_trait::async_trait;
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use rusmit_core::{CancellationToken, RusmitError, RusmitResult};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatcherState {
    #[default]
    Stopped,
    Watching,
}

impl WatcherState {
    fn as_u8(self) -> u8 {
        match self {
            WatcherState::Stopped => 0,
            WatcherState::Watching => 1,
        }
    }

    fn from_u8(v: u8) -> Self {
        match v {
            1 => WatcherState::Watching,
            _ => WatcherState::Stopped,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsEvent {
    pub path: VfsPath,
    pub event_id: u64,
}

#[async_trait]
pub trait FsWatcher: Send + Sync {
    fn state(&self) -> WatcherState;
    async fn start(&mut self, root: VfsPath, cancel: &CancellationToken) -> RusmitResult<()>;
    async fn stop(&mut self) -> RusmitResult<()>;
}

#[derive(Debug, Default)]
pub struct StubFsWatcher {
    state: WatcherState,
    root: Option<VfsPath>,
}

#[async_trait]
impl FsWatcher for StubFsWatcher {
    fn state(&self) -> WatcherState {
        self.state
    }

    async fn start(&mut self, root: VfsPath, cancel: &CancellationToken) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("watcher start cancelled"));
        }
        self.root = Some(root);
        self.state = WatcherState::Watching;
        Ok(())
    }

    async fn stop(&mut self) -> RusmitResult<()> {
        self.state = WatcherState::Stopped;
        self.root = None;
        Ok(())
    }
}

pub struct NotifyFsWatcher {
    state_flag: Arc<AtomicU8>,
    root: Option<VfsPath>,
    watcher: Option<RecommendedWatcher>,
    stop_token: Option<CancellationToken>,
    bridge_task: Option<JoinHandle<()>>,
    rx: Option<mpsc::Receiver<FsEvent>>,
}

impl std::fmt::Debug for NotifyFsWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NotifyFsWatcher")
            .field("state", &self.state())
            .field("root", &self.root)
            .finish()
    }
}

impl Default for NotifyFsWatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl NotifyFsWatcher {
    pub fn new() -> Self {
        Self {
            state_flag: Arc::new(AtomicU8::new(WatcherState::Stopped.as_u8())),
            root: None,
            watcher: None,
            stop_token: None,
            bridge_task: None,
            rx: None,
        }
    }

    pub fn take_receiver(&mut self) -> Option<mpsc::Receiver<FsEvent>> {
        self.rx.take()
    }

    pub fn take_event_stream(&mut self) -> Option<futures::stream::BoxStream<'static, FsEvent>> {
        let rx = self.rx.take()?;
        let stream =
            futures::stream::unfold(
                rx,
                |mut rx| async move { rx.recv().await.map(|evt| (evt, rx)) },
            );
        Some(Box::pin(stream))
    }
}

impl Drop for NotifyFsWatcher {
    fn drop(&mut self) {
        if let Some(tok) = self.stop_token.take() {
            tok.cancel();
        }
        self.watcher.take();
        if let Some(handle) = self.bridge_task.take() {
            handle.abort();
        }
        self.state_flag
            .store(WatcherState::Stopped.as_u8(), Ordering::SeqCst);
    }
}

#[async_trait]
impl FsWatcher for NotifyFsWatcher {
    fn state(&self) -> WatcherState {
        WatcherState::from_u8(self.state_flag.load(Ordering::SeqCst))
    }

    async fn start(&mut self, root: VfsPath, cancel: &CancellationToken) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("notify watcher start cancelled"));
        }

        let os_path = PathBuf::from(root.as_str());
        if !os_path.exists() {
            return Err(RusmitError::not_found(format!(
                "watch directory does not exist: {}",
                os_path.display()
            )));
        }
        if !os_path.is_dir() {
            return Err(RusmitError::invalid_path(format!(
                "watch path is not a directory: {}",
                os_path.display()
            )));
        }

        // Clean up any existing watch before starting a new one.
        let _ = self.stop().await;

        let (raw_tx, raw_rx) = mpsc::unbounded_channel::<notify::Result<Event>>();
        let (event_tx, event_rx) = mpsc::channel::<FsEvent>(256);

        let mut watcher = notify::recommended_watcher(move |res| {
            let _ = raw_tx.send(res);
        })
        .map_err(|e| RusmitError::network_io(format!("failed to create fs watcher: {e}")))?;

        watcher
            .watch(&os_path, RecursiveMode::Recursive)
            .map_err(|e| {
                RusmitError::network_io(format!(
                    "failed to watch directory {}: {e}",
                    os_path.display()
                ))
            })?;

        let stop_token = cancel.child_token();
        let state_flag = Arc::clone(&self.state_flag);
        state_flag.store(WatcherState::Watching.as_u8(), Ordering::SeqCst);

        let bridge_task = spawn_bridge_task(
            raw_rx,
            event_tx,
            stop_token.clone(),
            Arc::clone(&state_flag),
        );

        self.root = Some(root);
        self.watcher = Some(watcher);
        self.stop_token = Some(stop_token);
        self.bridge_task = Some(bridge_task);
        self.rx = Some(event_rx);

        Ok(())
    }

    async fn stop(&mut self) -> RusmitResult<()> {
        if let Some(tok) = self.stop_token.take() {
            tok.cancel();
        }
        self.watcher.take();
        self.rx.take();
        if let Some(handle) = self.bridge_task.take() {
            let _ = handle.await;
        }
        self.root = None;
        self.state_flag
            .store(WatcherState::Stopped.as_u8(), Ordering::SeqCst);
        Ok(())
    }
}

fn spawn_bridge_task(
    mut raw_rx: mpsc::UnboundedReceiver<notify::Result<Event>>,
    event_tx: mpsc::Sender<FsEvent>,
    task_stop: CancellationToken,
    state_flag: Arc<AtomicU8>,
) -> JoinHandle<()> {
    let next_id = Arc::new(AtomicU64::new(1));
    tokio::spawn(async move {
        'outer: loop {
            tokio::select! {
                biased;
                _ = task_stop.cancelled() => {
                    break 'outer;
                }
                maybe_evt = raw_rx.recv() => {
                    match maybe_evt {
                        Some(Ok(event)) => {
                            for p in event.paths {
                                if let Ok(vfs_path) = VfsPath::parse(&p.to_string_lossy()) {
                                    let id = next_id.fetch_add(1, Ordering::Relaxed);
                                    let ev = FsEvent { path: vfs_path, event_id: id };
                                    tokio::select! {
                                        biased;
                                        _ = task_stop.cancelled() => break 'outer,
                                        res = event_tx.send(ev) => {
                                            if res.is_err() {
                                                break 'outer;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        Some(Err(_)) => {}
                        None => break 'outer,
                    }
                }
            }
        }
        state_flag.store(WatcherState::Stopped.as_u8(), Ordering::SeqCst);
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusmit_core::ErrorKind;
    use std::time::Duration;
    use uuid::Uuid;

    #[tokio::test]
    async fn watcher_lifecycle_transitions() {
        let mut watcher = StubFsWatcher::default();
        assert_eq!(watcher.state(), WatcherState::Stopped);

        let cancel = CancellationToken::new();
        watcher
            .start(VfsPath::parse("/tmp").expect("valid path"), &cancel)
            .await
            .expect("start succeeds");
        assert_eq!(watcher.state(), WatcherState::Watching);

        watcher.stop().await.expect("stop succeeds");
        assert_eq!(watcher.state(), WatcherState::Stopped);
    }

    #[tokio::test]
    async fn notify_watcher_observes_temp_dir_and_cleans_up_on_cancel_and_stop() {
        let dir = std::env::temp_dir().join(format!("rusmit_watch_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp watch dir");

        let mut watcher = NotifyFsWatcher::new();
        assert_eq!(watcher.state(), WatcherState::Stopped);

        // Missing directory fails with NotFound
        let missing = dir.join("missing");
        let missing_err = watcher
            .start(
                VfsPath::parse(&missing.to_string_lossy()).expect("vfs"),
                &CancellationToken::new(),
            )
            .await
            .expect_err("missing dir must fail");
        assert_eq!(missing_err.kind, ErrorKind::NotFound);

        let cancel = CancellationToken::new();
        watcher
            .start(
                VfsPath::parse(&dir.to_string_lossy()).expect("vfs"),
                &cancel,
            )
            .await
            .expect("notify watcher starts");
        assert_eq!(watcher.state(), WatcherState::Watching);

        let mut rx = watcher.take_receiver().expect("receiver available");
        tokio::time::sleep(Duration::from_millis(80)).await;
        std::fs::write(dir.join("created.txt"), b"event payload").expect("write watched file");

        let received = tokio::time::timeout(Duration::from_secs(3), rx.recv()).await;
        assert!(
            matches!(received, Ok(Some(_))),
            "expected fs event for temp dir mutation"
        );

        // Cancellation transitions watcher cleanly to Stopped
        cancel.cancel();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(watcher.state(), WatcherState::Stopped);

        watcher.stop().await.expect("stop succeeds");
        assert_eq!(watcher.state(), WatcherState::Stopped);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn notify_watcher_stop_does_not_deadlock_when_bounded_channel_is_full() {
        // 1. Direct bridge_task saturation (>256 events without draining rx)
        let (raw_tx, raw_rx) = mpsc::unbounded_channel::<notify::Result<Event>>();
        let (event_tx, _rx) = mpsc::channel::<FsEvent>(256);
        let stop_token = CancellationToken::new();
        let state_flag = Arc::new(AtomicU8::new(WatcherState::Watching.as_u8()));
        let handle = spawn_bridge_task(
            raw_rx,
            event_tx,
            stop_token.clone(),
            Arc::clone(&state_flag),
        );

        let paths: Vec<PathBuf> = (0..320)
            .map(|i| PathBuf::from(format!("/tmp/evt_{i}.txt")))
            .collect();
        raw_tx
            .send(Ok(Event {
                kind: notify::EventKind::Any,
                paths,
                attrs: Default::default(),
            }))
            .expect("send batch");

        tokio::time::sleep(Duration::from_millis(30)).await;
        stop_token.cancel();
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("bridge_task must terminate promptly on full channel")
            .expect("bridge_task join succeeds");
        assert_eq!(
            WatcherState::from_u8(state_flag.load(Ordering::SeqCst)),
            WatcherState::Stopped
        );

        // 2. Full NotifyFsWatcher stop() without draining internal rx after >300 file writes
        let dir = std::env::temp_dir().join(format!("rusmit_watch_full_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp watch dir");

        let mut watcher = NotifyFsWatcher::new();
        let cancel = CancellationToken::new();
        watcher
            .start(
                VfsPath::parse(&dir.to_string_lossy()).expect("vfs"),
                &cancel,
            )
            .await
            .expect("start");
        for i in 0..320 {
            std::fs::write(dir.join(format!("f_{i}.txt")), b"x").expect("write");
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        tokio::time::timeout(Duration::from_secs(2), watcher.stop())
            .await
            .expect("stop() must not hang when >300 events arrive undrained")
            .expect("stop succeeds");
        assert_eq!(watcher.state(), WatcherState::Stopped);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
