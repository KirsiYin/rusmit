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
        if let Some(mut conn) = self.conn.take() {
            if self.poisoned {
                let _ = conn.disconnect().await;
            } else {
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
            }
        }
        drop(self.permit.take());
    }
}

impl Drop for PooledConnection {
    fn drop(&mut self) {
        if let Some(mut conn) = self.conn.take() {
            if self.poisoned {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        let _ = conn.disconnect().await;
                    });
                }
            } else {
                if let Ok(mut guard) = self.slots.lock() {
                    let queue = guard.entry(self.key.clone()).or_default();
                    if queue.len() < self.max_connections {
                        queue.push_back(IdleSlot {
                            conn,
                            idle_since: Instant::now(),
                        });
                    } else {
                        if let Ok(handle) = tokio::runtime::Handle::try_current() {
                            handle.spawn(async move {
                                let _ = conn.disconnect().await;
                            });
                        }
                    }
                }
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
            let Some(mut slot) = popped else {
                break;
            };
            if self.config.is_idle_expired(slot.idle_since, Instant::now()) {
                let _ = slot.conn.disconnect().await;
                continue;
            }
            match slot.conn.keep_alive(cancel).await {
                Ok(()) => {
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
                Err(err) if err.kind == ErrorKind::Cancelled => {
                    let _ = slot.conn.disconnect().await;
                    return Err(err);
                }
                Err(_) => {
                    tracing::debug!(?key, "evicting unhealthy pooled connection");
                    let _ = slot.conn.disconnect().await;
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
        for mut conn in expired {
            let _ = conn.disconnect().await;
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
        for mut conn in all {
            let _ = conn.disconnect().await;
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
    }

    #[async_trait]
    impl ConnectionFactory for MockFactory {
        async fn open(
            &self,
            _creds: &ConnectionCredentials,
            _transcript: Option<TranscriptSink>,
            cancel: &CancellationToken,
        ) -> RusmitResult<Box<dyn RemoteConnection>> {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("factory open cancelled"));
            }
            let id = self.opens.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(Box::new(MockPoolConn {
                id,
                healthy: Arc::clone(&self.healthy),
                disconnects: Arc::clone(&self.disconnects),
            }))
        }
    }

    #[test]
    fn pool_config_enforces_max_connections() {
        let err = PoolConfig::new(0, Duration::from_secs(30))
            .expect_err("zero max_connections must fail");
        assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);

        let cfg = PoolConfig::new(4, Duration::from_secs(60)).expect("valid config");
        let pool = ConnectionPool::new(cfg);
        assert_eq!(pool.available_permits(), 4);
    }

    #[test]
    fn idle_ttl_policy_detects_expired() {
        let cfg = PoolConfig::new(2, Duration::from_secs(30)).expect("valid");
        let now = Instant::now();
        let fresh = now - Duration::from_secs(5);
        let stale = now - Duration::from_secs(45);
        assert!(!cfg.is_idle_expired(fresh, now));
        assert!(cfg.is_idle_expired(stale, now));

        let pool = ConnectionPool::new(cfg);
        assert_eq!(pool.expire_idle(&[fresh, stale], now), 1);
    }

    #[tokio::test]
    async fn pool_reuses_healthy_evicts_unhealthy_poisoned_and_expired() {
        let creds = ConnectionCredentials {
            protocol: ProtocolKind::Sftp,
            host: "127.0.0.1".to_string(),
            port: 2222,
            username: "testuser".to_string(),
            password_or_token: Some("pw".to_string()),
            initial_path: None,
            trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
        };
        let key = EndpointKey::from_credentials(&creds);
        let opens = Arc::new(AtomicUsize::new(0));
        let healthy = Arc::new(AtomicBool::new(true));
        let disconnects = Arc::new(AtomicUsize::new(0));
        let factory = MockFactory {
            opens: Arc::clone(&opens),
            healthy: Arc::clone(&healthy),
            disconnects: Arc::clone(&disconnects),
        };

        let pool = ConnectionPool::new(PoolConfig::new(1, Duration::from_millis(80)).expect("cfg"));
        let cancel = CancellationToken::new();

        // 1. Open first connection and release back to pool
        {
            let c1 = pool
                .acquire_connection(&key, &creds, &factory, &cancel)
                .await
                .expect("acquire 1");
            assert_eq!(c1.raw_command("", &cancel).await.expect("cmd"), "conn-1");
            c1.release().await;
        }
        assert_eq!(opens.load(Ordering::SeqCst), 1);
        assert_eq!(pool.idle_count(&key), 1);

        // 2. Reuse existing healthy connection
        {
            let c2 = pool
                .acquire_connection(&key, &creds, &factory, &cancel)
                .await
                .expect("acquire 2");
            assert_eq!(c2.raw_command("", &cancel).await.expect("cmd"), "conn-1");
            assert_eq!(opens.load(Ordering::SeqCst), 1);
        }

        // 3. Unhealthy keep_alive triggers eviction and opens fresh connection
        healthy.store(false, Ordering::SeqCst);
        {
            let mut c3 = pool
                .acquire_connection(&key, &creds, &factory, &cancel)
                .await
                .expect("acquire 3");
            assert_eq!(opens.load(Ordering::SeqCst), 2);
            assert_eq!(disconnects.load(Ordering::SeqCst), 1);
            // Mark poisoned -> disconnected instead of pooled
            c3.mark_poisoned();
            c3.release().await;
        }
        assert_eq!(disconnects.load(Ordering::SeqCst), 2);
        assert_eq!(pool.idle_count(&key), 0);

        // 4. TTL expiration drains stale idle connections
        healthy.store(true, Ordering::SeqCst);
        {
            let c4 = pool
                .acquire_connection(&key, &creds, &factory, &cancel)
                .await
                .expect("acquire 4");
            c4.release().await;
        }
        assert_eq!(pool.idle_count(&key), 1);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let evicted = pool.expire_idle_connections().await;
        assert_eq!(evicted, 1);
        assert_eq!(pool.idle_count(&key), 0);

        pool.drain_all().await;
    }

    #[tokio::test]
    async fn pool_acquire_respects_cancellation_when_saturated() {
        let creds = ConnectionCredentials {
            protocol: ProtocolKind::Sftp,
            host: "127.0.0.1".to_string(),
            port: 2222,
            username: "testuser".to_string(),
            password_or_token: None,
            initial_path: None,
            trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
        };
        let key = EndpointKey::from_credentials(&creds);
        let factory = MockFactory {
            opens: Arc::new(AtomicUsize::new(0)),
            healthy: Arc::new(AtomicBool::new(true)),
            disconnects: Arc::new(AtomicUsize::new(0)),
        };

        let pool = ConnectionPool::new(PoolConfig::new(1, Duration::from_secs(30)).expect("cfg"));
        let _held = pool
            .acquire_connection(&key, &creds, &factory, &CancellationToken::new())
            .await
            .expect("held connection");

        let cancel = CancellationToken::new();
        let trigger = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            trigger.cancel();
        });

        let err = pool
            .acquire_connection(&key, &creds, &factory, &cancel)
            .await
            .expect_err("saturated acquire must cancel");
        assert_eq!(err.kind, ErrorKind::Cancelled);
    }
}
