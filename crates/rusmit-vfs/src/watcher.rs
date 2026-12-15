use crate::path::VfsPath;
use async_trait::async_trait;
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use rusmit_core::{CancellationToken, RusmitError, RusmitResult};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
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

async fn send_watcher_event(
    event_tx: &mpsc::Sender<FsEvent>,
    task_stop: &CancellationToken,
    ev: FsEvent,
) -> bool {
    tokio::select! {
        biased;
        _ = task_stop.cancelled() => false,
        res = event_tx.send(ev) => res.is_ok(),
    }
}

async fn forward_notify_paths(
    paths: Vec<PathBuf>,
    event_tx: &mpsc::Sender<FsEvent>,
    task_stop: &CancellationToken,
    next_id: &AtomicU64,
) -> bool {
    for p in paths {
        let Ok(vfs_path) = VfsPath::parse(&p.to_string_lossy()) else {
            continue;
        };
        let ev = FsEvent {
            path: vfs_path,
            event_id: next_id.fetch_add(1, Ordering::Relaxed),
        };
        if !send_watcher_event(event_tx, task_stop, ev).await {
            return false;
        }
    }
    true
}

async fn run_bridge_loop(
    mut raw_rx: mpsc::UnboundedReceiver<notify::Result<Event>>,
    event_tx: mpsc::Sender<FsEvent>,
    task_stop: CancellationToken,
) {
    let next_id = AtomicU64::new(1);
    loop {
        let maybe_evt = tokio::select! {
            biased;
            _ = task_stop.cancelled() => break,
            evt = raw_rx.recv() => evt,
        };
        match maybe_evt {
            Some(Ok(event)) => {
                if !forward_notify_paths(event.paths, &event_tx, &task_stop, &next_id).await {
                    break;
                }
            }
            Some(Err(_)) => {}
            None => break,
        }
    }
}

fn spawn_bridge_task(
    raw_rx: mpsc::UnboundedReceiver<notify::Result<Event>>,
    event_tx: mpsc::Sender<FsEvent>,
    task_stop: CancellationToken,
    state_flag: Arc<AtomicU8>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        run_bridge_loop(raw_rx, event_tx, task_stop).await;
        state_flag.store(WatcherState::Stopped.as_u8(), Ordering::SeqCst);
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::StreamExt;
    use rusmit_core::ErrorKind;
    use std::time::Duration;
    use uuid::Uuid;

    #[tokio::test]
    async fn stub_and_notify_watcher_stream_errors_cancel_and_stop_matrix() {
        assert_eq!(WatcherState::default(), WatcherState::Stopped);
        assert_eq!(WatcherState::from_u8(0), WatcherState::Stopped);
        assert_eq!(WatcherState::from_u8(1), WatcherState::Watching);
        assert_eq!(WatcherState::from_u8(99), WatcherState::Stopped);

        // StubFsWatcher lifecycle + pre-cancelled start
        let mut stub = StubFsWatcher::default();
        assert_eq!(stub.state(), WatcherState::Stopped);
        let pre = CancellationToken::new();
        pre.cancel();
        assert_eq!(
            stub.start(VfsPath::root(), &pre).await.unwrap_err().kind,
            ErrorKind::Cancelled
        );
        stub.start(VfsPath::parse("/tmp").unwrap(), &CancellationToken::new())
            .await
            .expect("stub start");
        assert_eq!(stub.state(), WatcherState::Watching);
        stub.stop().await.expect("stub stop");
        assert_eq!(stub.state(), WatcherState::Stopped);

        // NotifyFsWatcher validation errors (cancelled, missing dir, non-directory file)
        let dir = std::env::temp_dir().join(format!("rusmit_watch_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp watch dir");
        let file_path = dir.join("not_a_dir.txt");
        std::fs::write(&file_path, b"seed").expect("seed file");

        let mut watcher = NotifyFsWatcher::default();
        assert!(format!("{watcher:?}").contains("NotifyFsWatcher"));
        assert!(watcher.take_event_stream().is_none());
        assert!(watcher.take_receiver().is_none());

        assert_eq!(
            watcher.start(VfsPath::root(), &pre).await.unwrap_err().kind,
            ErrorKind::Cancelled
        );
        let missing_vfs = VfsPath::parse(&dir.join("missing").to_string_lossy()).unwrap();
        assert_eq!(
            watcher
                .start(missing_vfs, &CancellationToken::new())
                .await
                .unwrap_err()
                .kind,
            ErrorKind::NotFound
        );
        let file_vfs = VfsPath::parse(&file_path.to_string_lossy()).unwrap();
        assert_eq!(
            watcher
                .start(file_vfs, &CancellationToken::new())
                .await
                .unwrap_err()
                .kind,
            ErrorKind::InvalidPath
        );

        // Start watching and consume live event via take_event_stream()
        let cancel = CancellationToken::new();
        let dir_vfs = VfsPath::parse(&dir.to_string_lossy()).unwrap();
        watcher.start(dir_vfs, &cancel).await.expect("notify start");
        assert_eq!(watcher.state(), WatcherState::Watching);

        let mut stream = watcher.take_event_stream().expect("event stream available");
        assert!(watcher.take_event_stream().is_none());
        tokio::time::sleep(Duration::from_millis(80)).await;
        std::fs::write(dir.join("streamed.txt"), b"event payload").expect("write watched file");

        let first_evt = tokio::time::timeout(Duration::from_secs(3), stream.next())
            .await
            .expect("stream event within timeout")
            .expect("some FsEvent");
        assert!(first_evt.event_id >= 1);

        cancel.cancel();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(watcher.state(), WatcherState::Stopped);
        watcher.stop().await.expect("idempotent stop");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn notify_watcher_backpressure_receiver_and_drop_cleanup() {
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

        // Error notify event is ignored without terminating bridge
        raw_tx
            .send(Err(notify::Error::generic("transient")))
            .expect("send err");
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
            .expect("bridge terminates promptly under backpressure")
            .expect("bridge join");
        assert_eq!(
            WatcherState::from_u8(state_flag.load(Ordering::SeqCst)),
            WatcherState::Stopped
        );

        let dir = std::env::temp_dir().join(format!("rusmit_watch_full_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let mut watcher = NotifyFsWatcher::new();
        let cancel = CancellationToken::new();
        let dir_vfs = VfsPath::parse(&dir.to_string_lossy()).unwrap();
        watcher
            .start(dir_vfs.clone(), &cancel)
            .await
            .expect("start 1");
        assert!(watcher.take_receiver().is_some());

        // Restarting while active cleans up previous watch cleanly
        watcher.start(dir_vfs, &cancel).await.expect("restart");
        for i in 0..300 {
            std::fs::write(dir.join(format!("f_{i}.txt")), b"x").expect("write");
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
        tokio::time::timeout(Duration::from_secs(2), watcher.stop())
            .await
            .expect("stop under full channel")
            .expect("stop ok");
        assert_eq!(watcher.state(), WatcherState::Stopped);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
