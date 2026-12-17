use rusmit_core::{CancellationToken, ErrorKind, RusmitError, RusmitResult, TranscriptSink};
use rusmit_protocols::ProtocolKind;
use rusmit_protocols::connection::{
    ConnectionCredentials, ConnectionFactory, ConnectionOptions, RemoteConnection,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const KEEP_ALIVE_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const DISCONNECT_EVICT_TIMEOUT: Duration = Duration::from_secs(2);

async fn disconnect_bounded(mut conn: Box<dyn RemoteConnection>) {
    let _ = tokio::time::timeout(DISCONNECT_EVICT_TIMEOUT, conn.disconnect()).await;
}

fn spawn_disconnect_bounded(conn: Box<dyn RemoteConnection>) {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(disconnect_bounded(conn));
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EndpointKey {
    pub protocol: ProtocolKind,
    pub host: String,
    pub port: u16,
    pub username: String,
}

impl EndpointKey {
    pub fn from_credentials(creds: &ConnectionCredentials) -> Self {
        Self {
            protocol: creds.protocol,
            host: creds.host.clone(),
            port: creds.port,
            username: creds.username.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolConfig {
    pub max_connections: usize,
    pub idle_ttl: Duration,
}

impl PoolConfig {
    pub fn new(max_connections: usize, idle_ttl: Duration) -> RusmitResult<Self> {
        if max_connections == 0 {
            return Err(RusmitError::configuration_invalid(
                "ConnectionPool max_connections must be >= 1",
            ));
        }
        Ok(Self {
            max_connections,
            idle_ttl,
        })
    }

    pub fn is_idle_expired(&self, idle_since: Instant, now: Instant) -> bool {
        now.saturating_duration_since(idle_since) >= self.idle_ttl
    }
}

struct IdleSlot {
    conn: Box<dyn RemoteConnection>,
    idle_since: Instant,
}

pub struct PooledConnection {
    key: EndpointKey,
    conn: Option<Box<dyn RemoteConnection>>,
    poisoned: bool,
    permit: Option<OwnedSemaphorePermit>,
    slots: Arc<Mutex<HashMap<EndpointKey, VecDeque<IdleSlot>>>>,
    max_connections: usize,
}

impl std::fmt::Debug for PooledConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PooledConnection")
            .field("key", &self.key)
            .field("poisoned", &self.poisoned)
            .field("active", &self.conn.is_some())
            .finish()
    }
}

impl Deref for PooledConnection {
    type Target = dyn RemoteConnection;

    fn deref(&self) -> &Self::Target {
        self.conn
            .as_deref()
            .expect("PooledConnection accessed after release")
    }
}

impl DerefMut for PooledConnection {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.conn
            .as_deref_mut()
            .expect("PooledConnection accessed after release")
    }
}

impl PooledConnection {
    pub fn mark_poisoned(&mut self) {
        self.poisoned = true;
    }

    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    pub async fn release(mut self) {
        let Some(mut conn) = self.conn.take() else {
            drop(self.permit.take());
            return;
        };
        if self.poisoned {
            let _ = conn.disconnect().await;
            drop(self.permit.take());
            return;
        }
        let overflow = {
            let mut guard = self.slots.lock().expect("pool slots lock poisoned");
            let queue = guard.entry(self.key.clone()).or_default();
            if queue.len() < self.max_connections {
                queue.push_back(IdleSlot {
                    conn,
                    idle_since: Instant::now(),
                });
                None
            } else {
                Some(conn)
            }
        };
        if let Some(mut extra) = overflow {
            let _ = extra.disconnect().await;
        }
        drop(self.permit.take());
    }
}

fn spawn_disconnect(mut conn: Box<dyn RemoteConnection>) {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            let _ = conn.disconnect().await;
        });
    }
}

impl Drop for PooledConnection {
    fn drop(&mut self) {
        let Some(conn) = self.conn.take() else {
            drop(self.permit.take());
            return;
        };
        if self.poisoned {
            spawn_disconnect(conn);
            drop(self.permit.take());
            return;
        }
        if let Ok(mut guard) = self.slots.lock() {
            let queue = guard.entry(self.key.clone()).or_default();
            if queue.len() < self.max_connections {
                queue.push_back(IdleSlot {
                    conn,
                    idle_since: Instant::now(),
                });
            } else {
                spawn_disconnect(conn);
            }
        }
        drop(self.permit.take());
    }
}

#[derive(Clone)]
pub struct ConnectionPool {
    config: PoolConfig,
    permits: Arc<Semaphore>,
    endpoint_permits: Arc<Mutex<HashMap<EndpointKey, Arc<Semaphore>>>>,
    slots: Arc<Mutex<HashMap<EndpointKey, VecDeque<IdleSlot>>>>,
}

impl std::fmt::Debug for ConnectionPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let idle_total: usize = self
            .slots
            .lock()
            .map(|g| g.values().map(|q| q.len()).sum())
            .unwrap_or(0);
        f.debug_struct("ConnectionPool")
            .field("config", &self.config)
            .field("available_permits", &self.permits.available_permits())
            .field("idle_connections", &idle_total)
            .finish()
    }
}

impl ConnectionPool {
    pub fn new(config: PoolConfig) -> Self {
        let permits = Arc::new(Semaphore::new(config.max_connections));
        Self {
            config,
            permits,
            endpoint_permits: Arc::new(Mutex::new(HashMap::new())),
            slots: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn config(&self) -> &PoolConfig {
        &self.config
    }

    pub fn available_permits(&self) -> usize {
        self.permits.available_permits()
    }

    pub fn idle_count(&self, key: &EndpointKey) -> usize {
        self.slots
            .lock()
            .map(|g| g.get(key).map(|q| q.len()).unwrap_or(0))
            .unwrap_or(0)
    }

    fn semaphore_for_endpoint(&self, key: &EndpointKey) -> RusmitResult<Arc<Semaphore>> {
        let mut guard = self
            .endpoint_permits
            .lock()
            .map_err(|_| RusmitError::new(ErrorKind::Internal, "endpoint permits lock poisoned"))?;
        let sem = guard
            .entry(key.clone())
            .or_insert_with(|| Arc::new(Semaphore::new(self.config.max_connections)));
        Ok(Arc::clone(sem))
    }

    pub async fn acquire_with_cancellation(
        &self,
        cancel: &CancellationToken,
    ) -> RusmitResult<OwnedSemaphorePermit> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled(
                "connection pool acquisition cancelled",
            ));
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                Err(RusmitError::cancelled("connection pool acquisition cancelled"))
            }
            permit = Arc::clone(&self.permits).acquire_owned() => {
                permit.map_err(|_| RusmitError::new(ErrorKind::Internal, "pool closed"))
            }
        }
    }

    pub async fn acquire_connection(
        &self,
        key: &EndpointKey,
        creds: &ConnectionCredentials,
        factory: &dyn ConnectionFactory,
        cancel: &CancellationToken,
    ) -> RusmitResult<PooledConnection> {
        self.acquire_connection_with_options(
            key,
            creds,
            &ConnectionOptions::default(),
            None,
            factory,
            cancel,
        )
        .await
    }

    pub async fn acquire_connection_with_options(
        &self,
        key: &EndpointKey,
        creds: &ConnectionCredentials,
        options: &ConnectionOptions,
        transcript: Option<TranscriptSink>,
        factory: &dyn ConnectionFactory,
        cancel: &CancellationToken,
    ) -> RusmitResult<PooledConnection> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled(
                "connection pool acquisition cancelled",
            ));
        }

        let sem = self.semaphore_for_endpoint(key)?;
        let permit = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return Err(RusmitError::cancelled("connection pool acquisition cancelled"));
            }
            res = sem.acquire_owned() => {
                res.map_err(|_| RusmitError::new(ErrorKind::Internal, "pool closed"))?
            }
        };

        loop {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled(
                    "connection pool acquisition cancelled",
                ));
            }
            let popped = {
                let mut guard = self.slots.lock().map_err(|_| {
                    RusmitError::new(ErrorKind::Internal, "pool slots lock poisoned")
                })?;
                guard.get_mut(key).and_then(|q| q.pop_back())
            };
            let Some(slot) = popped else {
                break;
            };
            if self.config.is_idle_expired(slot.idle_since, Instant::now()) {
                disconnect_bounded(slot.conn).await;
                continue;
            }
            match tokio::time::timeout(KEEP_ALIVE_PROBE_TIMEOUT, slot.conn.keep_alive(cancel)).await
            {
                Ok(Ok(())) => {
                    tracing::debug!(?key, "reusing pooled connection");
                    return Ok(PooledConnection {
                        key: key.clone(),
                        conn: Some(slot.conn),
                        poisoned: false,
                        permit: Some(permit),
                        slots: Arc::clone(&self.slots),
                        max_connections: self.config.max_connections,
                    });
                }
                Ok(Err(err)) if err.kind == ErrorKind::Cancelled => {
                    disconnect_bounded(slot.conn).await;
                    return Err(err);
                }
                Ok(Err(_)) | Err(_) => {
                    tracing::debug!(?key, "evicting unhealthy pooled connection");
                    disconnect_bounded(slot.conn).await;
                }
            }
        }

        let conn = factory
            .open_with_options(creds, options, transcript, cancel)
            .await?;
        Ok(PooledConnection {
            key: key.clone(),
            conn: Some(conn),
            poisoned: false,
            permit: Some(permit),
            slots: Arc::clone(&self.slots),
            max_connections: self.config.max_connections,
        })
    }

    pub fn expire_idle(&self, idle_timestamps: &[Instant], now: Instant) -> usize {
        idle_timestamps
            .iter()
            .filter(|&&ts| self.config.is_idle_expired(ts, now))
            .count()
    }

    pub async fn expire_idle_connections(&self) -> usize {
        let now = Instant::now();
        let expired: Vec<Box<dyn RemoteConnection>> = {
            let Ok(mut guard) = self.slots.lock() else {
                return 0;
            };
            let mut evicted = Vec::new();
            for queue in guard.values_mut() {
                let mut kept = VecDeque::with_capacity(queue.len());
                while let Some(slot) = queue.pop_front() {
                    if self.config.is_idle_expired(slot.idle_since, now) {
                        evicted.push(slot.conn);
                    } else {
                        kept.push_back(slot);
                    }
                }
                *queue = kept;
            }
            guard.retain(|_, q| !q.is_empty());
            evicted
        };
        let count = expired.len();
        for conn in expired {
            disconnect_bounded(conn).await;
        }
        count
    }

    pub fn evict_endpoint(&self, key: &EndpointKey) -> usize {
        let evicted: Vec<Box<dyn RemoteConnection>> = {
            let Ok(mut guard) = self.slots.lock() else {
                return 0;
            };
            match guard.remove(key) {
                Some(queue) => queue.into_iter().map(|s| s.conn).collect(),
                None => Vec::new(),
            }
        };
        let count = evicted.len();
        for conn in evicted {
            spawn_disconnect_bounded(conn);
        }
        count
    }

    pub async fn drain_all(&self) {
        let all: Vec<Box<dyn RemoteConnection>> = {
            let Ok(mut guard) = self.slots.lock() else {
                return;
            };
            let mut out = Vec::new();
            for (_, mut queue) in guard.drain() {
                while let Some(slot) = queue.pop_front() {
                    out.push(slot.conn);
                }
            }
            out
        };
        for conn in all {
            disconnect_bounded(conn).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use rusmit_core::TlsTrustPolicy;
    use rusmit_protocols::connection::{TransferRequest, escape_public_url_path};
    use rusmit_vfs::{FilePermissions, NodeKind, VfsNode, VfsPath};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct MockPoolConn {
        id: usize,
        healthy: Arc<AtomicBool>,
        disconnects: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl RemoteConnection for MockPoolConn {
        fn protocol(&self) -> ProtocolKind {
            ProtocolKind::Sftp
        }
        async fn connect(
            &mut self,
            _creds: &ConnectionCredentials,
            _cancel: &CancellationToken,
        ) -> RusmitResult<()> {
            Ok(())
        }
        async fn disconnect(&mut self) -> RusmitResult<()> {
            self.disconnects.fetch_add(1, Ordering::SeqCst);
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
            Ok(VfsNode::new("f", path.clone(), NodeKind::File, 0))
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
            _req: &TransferRequest,
            _cancel: &CancellationToken,
        ) -> RusmitResult<Vec<u8>> {
            Ok(Vec::new())
        }
        async fn upload(
            &self,
            _req: &TransferRequest,
            bytes: &[u8],
            _cancel: &CancellationToken,
        ) -> RusmitResult<u64> {
            Ok(bytes.len() as u64)
        }
        async fn delete(&self, _path: &VfsPath, _cancel: &CancellationToken) -> RusmitResult<()> {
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
            Ok(format!("conn-{}", self.id))
        }
        async fn keep_alive(&self, _cancel: &CancellationToken) -> RusmitResult<()> {
            if self.healthy.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err(RusmitError::network_io("stale socket"))
            }
        }
    }

    struct MockFactory {
        opens: Arc<AtomicUsize>,
        healthy: Arc<AtomicBool>,
        disconnects: Arc<AtomicUsize>,
        seen_insecure_opt: Arc<AtomicBool>,
        seen_transcript: Arc<AtomicBool>,
    }

    impl MockFactory {
        fn new() -> Self {
            Self {
                opens: Arc::new(AtomicUsize::new(0)),
                healthy: Arc::new(AtomicBool::new(true)),
                disconnects: Arc::new(AtomicUsize::new(0)),
                seen_insecure_opt: Arc::new(AtomicBool::new(false)),
                seen_transcript: Arc::new(AtomicBool::new(false)),
            }
        }
    }

    #[async_trait]
    impl ConnectionFactory for MockFactory {
        async fn open(
            &self,
            _creds: &ConnectionCredentials,
            transcript: Option<TranscriptSink>,
            cancel: &CancellationToken,
        ) -> RusmitResult<Box<dyn RemoteConnection>> {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("factory open cancelled"));
            }
            if transcript.is_some() {
                self.seen_transcript.store(true, Ordering::SeqCst);
            }
            let id = self.opens.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(Box::new(MockPoolConn {
                id,
                healthy: Arc::clone(&self.healthy),
                disconnects: Arc::clone(&self.disconnects),
            }))
        }

        async fn open_with_options(
            &self,
            creds: &ConnectionCredentials,
            options: &ConnectionOptions,
            transcript: Option<TranscriptSink>,
            cancel: &CancellationToken,
        ) -> RusmitResult<Box<dyn RemoteConnection>> {
            if options.insecure_testbed {
                self.seen_insecure_opt.store(true, Ordering::SeqCst);
            }
            self.open(creds, transcript, cancel).await
        }
    }

    fn sftp_creds(host: &str) -> ConnectionCredentials {
        ConnectionCredentials {
            protocol: ProtocolKind::Sftp,
            host: host.to_string(),
            port: 2222,
            username: "testuser".to_string(),
            password_or_token: Some("pw".to_string()),
            initial_path: None,
            trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
        }
    }

    #[test]
    fn pool_config_accessors_and_idle_ttl_policy() {
        assert_eq!(
            PoolConfig::new(0, Duration::from_secs(30))
                .unwrap_err()
                .kind,
            ErrorKind::ConfigurationInvalid
        );

        let cfg = PoolConfig::new(4, Duration::from_secs(30)).expect("valid config");
        let pool = ConnectionPool::new(cfg.clone());
        assert_eq!(pool.config(), &cfg);
        assert_eq!(pool.available_permits(), 4);
        assert!(format!("{pool:?}").contains("ConnectionPool"));

        let now = Instant::now();
        let fresh = now - Duration::from_secs(5);
        let stale = now - Duration::from_secs(45);
        assert!(!cfg.is_idle_expired(fresh, now));
        assert!(cfg.is_idle_expired(stale, now));
        assert_eq!(pool.expire_idle(&[fresh, stale], now), 1);
    }

    #[tokio::test]
    async fn pool_reuses_healthy_options_poison_recovery_and_idle_eviction() {
        let creds = sftp_creds("127.0.0.1");
        let key = EndpointKey::from_credentials(&creds);
        let factory = MockFactory::new();
        let pool = ConnectionPool::new(PoolConfig::new(1, Duration::from_millis(60)).expect("cfg"));
        let cancel = CancellationToken::new();

        {
            let opts = ConnectionOptions {
                insecure_testbed: true,
                ..ConnectionOptions::default()
            };
            let mut c1 = pool
                .acquire_connection_with_options(
                    &key,
                    &creds,
                    &opts,
                    Some(TranscriptSink::new("pool-ut", 8)),
                    &factory,
                    &cancel,
                )
                .await
                .expect("acquire 1");
            assert!(!c1.is_poisoned());
            assert!(format!("{c1:?}").contains("PooledConnection"));
            c1.change_dir(&VfsPath::root(), &cancel)
                .await
                .expect("deref_mut");
            assert_eq!(c1.raw_command("", &cancel).await.expect("cmd"), "conn-1");
            c1.release().await;
        }
        assert!(factory.seen_insecure_opt.load(Ordering::SeqCst));
        assert!(factory.seen_transcript.load(Ordering::SeqCst));
        assert_eq!(factory.opens.load(Ordering::SeqCst), 1);
        assert_eq!(pool.idle_count(&key), 1);

        {
            let c2 = pool
                .acquire_connection(&key, &creds, &factory, &cancel)
                .await
                .unwrap();
            assert_eq!(c2.raw_command("", &cancel).await.unwrap(), "conn-1");
            assert_eq!(factory.opens.load(Ordering::SeqCst), 1);
        }

        factory.healthy.store(false, Ordering::SeqCst);
        {
            let mut c3 = pool
                .acquire_connection(&key, &creds, &factory, &cancel)
                .await
                .unwrap();
            assert_eq!(factory.opens.load(Ordering::SeqCst), 2);
            assert_eq!(factory.disconnects.load(Ordering::SeqCst), 1);
            c3.mark_poisoned();
            assert!(c3.is_poisoned());
            c3.release().await;
        }
        assert_eq!(factory.disconnects.load(Ordering::SeqCst), 2);
        assert_eq!(pool.idle_count(&key), 0);

        factory.healthy.store(true, Ordering::SeqCst);
        let c4 = pool
            .acquire_connection(&key, &creds, &factory, &cancel)
            .await
            .unwrap();
        assert_eq!(c4.raw_command("", &cancel).await.unwrap(), "conn-3");
        c4.release().await;
        assert_eq!(pool.idle_count(&key), 1);

        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(pool.expire_idle_connections().await, 1);
        assert_eq!(pool.idle_count(&key), 0);

        let c5 = pool
            .acquire_connection(&key, &creds, &factory, &cancel)
            .await
            .unwrap();
        assert_eq!(c5.raw_command("", &cancel).await.unwrap(), "conn-4");
        c5.release().await;
        assert_eq!(pool.idle_count(&key), 1);
        assert_eq!(pool.evict_endpoint(&key), 1);
        assert_eq!(pool.idle_count(&key), 0);
        let c6 = pool
            .acquire_connection(&key, &creds, &factory, &cancel)
            .await
            .unwrap();
        assert_eq!(c6.raw_command("", &cancel).await.unwrap(), "conn-5");
        drop(c6);

        pool.drain_all().await;
    }

    #[tokio::test]
    async fn per_host_concurrency_and_acquire_cancellation_matrix() {
        let creds_a = sftp_creds("host-a.local");
        let creds_b = sftp_creds("host-b.local");
        let key_a = EndpointKey::from_credentials(&creds_a);
        let key_b = EndpointKey::from_credentials(&creds_b);
        let factory = MockFactory::new();
        let cancel = CancellationToken::new();

        let pool = ConnectionPool::new(PoolConfig::new(1, Duration::from_secs(30)).expect("cfg"));
        let permit = pool
            .acquire_with_cancellation(&cancel)
            .await
            .expect("global permit");
        assert_eq!(pool.available_permits(), 0);
        let pre_cancel = CancellationToken::new();
        pre_cancel.cancel();
        assert_eq!(
            pool.acquire_with_cancellation(&pre_cancel)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::Cancelled
        );
        drop(permit);
        assert_eq!(pool.available_permits(), 1);

        let held_a = pool
            .acquire_connection(&key_a, &creds_a, &factory, &cancel)
            .await
            .unwrap();
        // Different host can acquire concurrently even while host-a is saturated at max=1
        let held_b = pool
            .acquire_connection(&key_b, &creds_b, &factory, &cancel)
            .await
            .unwrap();
        assert_eq!(held_b.protocol(), ProtocolKind::Sftp);
        held_b.release().await;

        let sat_cancel = CancellationToken::new();
        let trigger = sat_cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            trigger.cancel();
        });
        assert_eq!(
            pool.acquire_connection(&key_a, &creds_a, &factory, &sat_cancel)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::Cancelled
        );
        drop(held_a);
        pool.drain_all().await;
    }
}
