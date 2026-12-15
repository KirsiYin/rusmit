use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rusmit_core::{ErrorKind, KeychainStore, RusmitError, RusmitResult};
use rusmit_protocols::ProtocolKind;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};
use uuid::Uuid;

pub const CURRENT_STORE_VERSION: u32 = 1;
pub const DEFAULT_MAX_HISTORY: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FavoriteRecord {
    pub id: Uuid,
    pub name: String,
    pub protocol: ProtocolKind,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub initial_path: Option<String>,
    pub secret_ref: Option<String>,
    pub group_id: Option<Uuid>,
}

impl FavoriteRecord {
    pub fn new(name: impl Into<String>, protocol: ProtocolKind, host: impl Into<String>) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            protocol,
            host: host.into(),
            port: protocol.default_port(),
            username: None,
            initial_path: None,
            secret_ref: None,
            group_id: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FavoriteGroup {
    pub id: Uuid,
    pub name: String,
    pub parent_id: Option<Uuid>,
}

impl FavoriteGroup {
    pub fn new(name: impl Into<String>, parent_id: Option<Uuid>) -> RusmitResult<Self> {
        let name = name.into();
        if name.trim().is_empty() {
            return Err(RusmitError::configuration_invalid(
                "FavoriteGroup requires non-empty name",
            ));
        }
        Ok(Self {
            id: Uuid::new_v4(),
            name,
            parent_id,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaceBookmark {
    pub id: Uuid,
    pub label: String,
    pub local_path: String,
}

impl PlaceBookmark {
    pub fn new(label: impl Into<String>, local_path: impl Into<String>) -> RusmitResult<Self> {
        let label = label.into();
        let local_path = local_path.into();
        if label.trim().is_empty() || local_path.trim().is_empty() {
            return Err(RusmitError::configuration_invalid(
                "PlaceBookmark requires non-empty label and local_path",
            ));
        }
        Ok(Self {
            id: Uuid::new_v4(),
            label,
            local_path,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub favorite_id: Option<Uuid>,
    pub protocol: ProtocolKind,
    pub host: String,
    pub connected_at: DateTime<Utc>,
}

#[async_trait]
pub trait FavoriteStore: Send + Sync {
    async fn load_favorites(&self) -> RusmitResult<Vec<FavoriteRecord>>;
    async fn save_favorite(&self, record: FavoriteRecord) -> RusmitResult<()>;
    async fn delete_favorite(&self, id: Uuid) -> RusmitResult<bool>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FavoriteStoreSnapshot {
    pub version: u32,
    #[serde(default)]
    pub favorites: Vec<FavoriteRecord>,
    #[serde(default)]
    pub groups: Vec<FavoriteGroup>,
    #[serde(default)]
    pub places: Vec<PlaceBookmark>,
    #[serde(default)]
    pub history: Vec<HistoryEntry>,
}

impl Default for FavoriteStoreSnapshot {
    fn default() -> Self {
        Self {
            version: CURRENT_STORE_VERSION,
            favorites: Vec::new(),
            groups: Vec::new(),
            places: Vec::new(),
            history: Vec::new(),
        }
    }
}

/// Formats a Keychain secret reference without embedding raw secret material.
pub fn format_secret_ref(service: &str, account: &str) -> RusmitResult<String> {
    let service = service.trim();
    let account = account.trim();
    if service.is_empty() || account.is_empty() || service.contains(':') {
        return Err(RusmitError::configuration_invalid(
            "secret_ref requires non-empty service (without ':') and account",
        ));
    }
    Ok(format!("keychain:{service}:{account}"))
}

/// Parses `"keychain:<service>:<account>"` into `(service, account)`.
pub fn parse_secret_ref(secret_ref: &str) -> RusmitResult<(&str, &str)> {
    let rest = secret_ref.strip_prefix("keychain:").ok_or_else(|| {
        RusmitError::configuration_invalid(
            "secret_ref must use 'keychain:<service>:<account>' format",
        )
    })?;
    let (service, account) = rest.split_once(':').ok_or_else(|| {
        RusmitError::configuration_invalid(
            "secret_ref must use 'keychain:<service>:<account>' format",
        )
    })?;
    if service.trim().is_empty() || account.trim().is_empty() {
        return Err(RusmitError::configuration_invalid(
            "secret_ref service and account must be non-empty",
        ));
    }
    Ok((service, account))
}

fn validate_secret_ref_opt(secret_ref: Option<&str>) -> RusmitResult<()> {
    if let Some(sr) = secret_ref {
        parse_secret_ref(sr)?;
    }
    Ok(())
}

fn validate_group_hierarchy(groups: &[FavoriteGroup]) -> RusmitResult<()> {
    let by_id: HashMap<Uuid, Option<Uuid>> = groups.iter().map(|g| (g.id, g.parent_id)).collect();
    for group in groups {
        if group.name.trim().is_empty() {
            return Err(RusmitError::configuration_invalid(
                "FavoriteGroup name must be non-empty",
            ));
        }
        let mut seen = HashSet::new();
        seen.insert(group.id);
        let mut cursor = group.parent_id;
        while let Some(parent_id) = cursor {
            if !seen.insert(parent_id) {
                return Err(RusmitError::configuration_invalid(
                    "FavoriteGroup hierarchy contains a cycle",
                ));
            }
            cursor = match by_id.get(&parent_id) {
                Some(next) => *next,
                None => {
                    return Err(RusmitError::configuration_invalid(format!(
                        "FavoriteGroup '{}' references missing parent_id {parent_id}",
                        group.name
                    )));
                }
            };
        }
    }
    Ok(())
}

fn sanitize_snapshot(mut snapshot: FavoriteStoreSnapshot) -> RusmitResult<FavoriteStoreSnapshot> {
    if snapshot.version == 0 {
        snapshot.version = CURRENT_STORE_VERSION;
    }

    // Remove dangling group parent references and break any externally-edited cycles.
    let valid_group_ids: HashSet<Uuid> = snapshot.groups.iter().map(|g| g.id).collect();
    for group in &mut snapshot.groups {
        if let Some(pid) = group.parent_id {
            if pid == group.id || !valid_group_ids.contains(&pid) {
                group.parent_id = None;
            }
        }
    }
    let parent_map: HashMap<Uuid, Option<Uuid>> = snapshot
        .groups
        .iter()
        .map(|g| (g.id, g.parent_id))
        .collect();
    for group in &mut snapshot.groups {
        let mut seen = HashSet::new();
        seen.insert(group.id);
        let mut cur = group.parent_id;
        let mut has_cycle = false;
        while let Some(pid) = cur {
            if !seen.insert(pid) {
                has_cycle = true;
                break;
            }
            cur = parent_map.get(&pid).copied().flatten();
        }
        if has_cycle {
            group.parent_id = None;
        }
    }

    // Clear dangling group references on favorites and validate secret_ref hygiene.
    let valid_group_ids: HashSet<Uuid> = snapshot.groups.iter().map(|g| g.id).collect();
    for fav in &mut snapshot.favorites {
        if let Some(gid) = fav.group_id {
            if !valid_group_ids.contains(&gid) {
                fav.group_id = None;
            }
        }
        validate_secret_ref_opt(fav.secret_ref.as_deref())?;
    }

    Ok(snapshot)
}

#[derive(Debug, Clone)]
pub struct JsonFavoriteStore {
    path: PathBuf,
    state: Arc<RwLock<FavoriteStoreSnapshot>>,
    write_lock: Arc<Mutex<()>>,
    max_history: usize,
}

impl JsonFavoriteStore {
    pub fn new_empty(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            state: Arc::new(RwLock::new(FavoriteStoreSnapshot::default())),
            write_lock: Arc::new(Mutex::new(())),
            max_history: DEFAULT_MAX_HISTORY,
        }
    }

    pub fn with_max_history(mut self, max_history: usize) -> Self {
        self.max_history = max_history.max(1);
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Opens an existing JSON favorite store or initializes an empty store if the file does not exist.
    pub async fn open_or_create(path: impl Into<PathBuf>) -> RusmitResult<Self> {
        let path = path.into();
        match tokio::fs::read(&path).await {
            Ok(bytes) => Self::from_bytes(path, &bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::new_empty(path)),
            Err(e) => Err(RusmitError::from(e)),
        }
    }

    /// Opens an existing JSON favorite store, returning `ErrorKind::NotFound` if missing.
    pub async fn open(path: impl Into<PathBuf>) -> RusmitResult<Self> {
        let path = path.into();
        let bytes = tokio::fs::read(&path).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                RusmitError::not_found(format!(
                    "favorites store file not found: {}",
                    path.display()
                ))
            } else {
                RusmitError::from(e)
            }
        })?;
        Self::from_bytes(path, &bytes)
    }

    fn from_bytes(path: PathBuf, bytes: &[u8]) -> RusmitResult<Self> {
        if bytes.iter().all(|b| b.is_ascii_whitespace()) {
            return Err(RusmitError::malformed_response(
                "favorites store JSON file is empty",
            ));
        }
        let raw: FavoriteStoreSnapshot = serde_json::from_slice(bytes).map_err(|e| {
            RusmitError::malformed_response(format!("corrupt favorites store JSON: {e}"))
        })?;
        let sanitized = sanitize_snapshot(raw)?;
        Ok(Self {
            path,
            state: Arc::new(RwLock::new(sanitized)),
            write_lock: Arc::new(Mutex::new(())),
            max_history: DEFAULT_MAX_HISTORY,
        })
    }

    pub async fn snapshot(&self) -> FavoriteStoreSnapshot {
        self.state.read().await.clone()
    }

    async fn persist_snapshot_locked(&self, snapshot: &FavoriteStoreSnapshot) -> RusmitResult<()> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                tokio::fs::create_dir_all(parent).await?;
            }
        }
        let json = serde_json::to_vec_pretty(snapshot).map_err(|e| {
            RusmitError::new(
                ErrorKind::Internal,
                format!("failed to serialize favorites store: {e}"),
            )
        })?;

        let file_name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("favorites.json");
        let tmp_path = self
            .path
            .with_file_name(format!(".{file_name}.tmp.{}", Uuid::new_v4()));

        let write_res = async {
            tokio::fs::write(&tmp_path, &json).await?;
            tokio::fs::rename(&tmp_path, &self.path).await?;
            Ok::<(), std::io::Error>(())
        }
        .await;

        if let Err(err) = write_res {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(RusmitError::from(err));
        }
        Ok(())
    }

    async fn mutate_and_persist<T, F>(&self, mutator: F) -> RusmitResult<T>
    where
        F: FnOnce(&mut FavoriteStoreSnapshot) -> RusmitResult<(bool, T)>,
    {
        let _write_guard = self.write_lock.lock().await;
        let (candidate, changed, output) = {
            let guard = self.state.read().await;
            let mut candidate = guard.clone();
            let (changed, output) = mutator(&mut candidate)?;
            (candidate, changed, output)
        };
        if changed {
            self.persist_snapshot_locked(&candidate).await?;
            let mut guard = self.state.write().await;
            *guard = candidate;
        }
        Ok(output)
    }

    pub async fn load_groups(&self) -> RusmitResult<Vec<FavoriteGroup>> {
        Ok(self.state.read().await.groups.clone())
    }

    pub async fn save_group(&self, group: FavoriteGroup) -> RusmitResult<()> {
        if group.name.trim().is_empty() {
            return Err(RusmitError::configuration_invalid(
                "FavoriteGroup requires non-empty name",
            ));
        }
        self.mutate_and_persist(|candidate| {
            if let Some(existing) = candidate.groups.iter_mut().find(|g| g.id == group.id) {
                *existing = group;
            } else {
                candidate.groups.push(group);
            }
            validate_group_hierarchy(&candidate.groups)?;
            Ok((true, ()))
        })
        .await
    }

    pub async fn delete_group(&self, id: Uuid) -> RusmitResult<bool> {
        self.mutate_and_persist(|candidate| {
            let before = candidate.groups.len();
            candidate.groups.retain(|g| g.id != id);
            if candidate.groups.len() == before {
                return Ok((false, false));
            }
            for child in &mut candidate.groups {
                if child.parent_id == Some(id) {
                    child.parent_id = None;
                }
            }
            for fav in &mut candidate.favorites {
                if fav.group_id == Some(id) {
                    fav.group_id = None;
                }
            }
            Ok((true, true))
        })
        .await
    }

    pub async fn load_places(&self) -> RusmitResult<Vec<PlaceBookmark>> {
        Ok(self.state.read().await.places.clone())
    }

    pub async fn save_place(&self, place: PlaceBookmark) -> RusmitResult<()> {
        if place.label.trim().is_empty() || place.local_path.trim().is_empty() {
            return Err(RusmitError::configuration_invalid(
                "PlaceBookmark requires non-empty label and local_path",
            ));
        }
        self.mutate_and_persist(|candidate| {
            if let Some(existing) = candidate.places.iter_mut().find(|p| p.id == place.id) {
                *existing = place;
            } else {
                candidate.places.push(place);
            }
            Ok((true, ()))
        })
        .await
    }

    pub async fn delete_place(&self, id: Uuid) -> RusmitResult<bool> {
        self.mutate_and_persist(|candidate| {
            let before = candidate.places.len();
            candidate.places.retain(|p| p.id != id);
            if candidate.places.len() == before {
                return Ok((false, false));
            }
            Ok((true, true))
        })
        .await
    }

    pub async fn load_history(&self) -> RusmitResult<Vec<HistoryEntry>> {
        Ok(self.state.read().await.history.clone())
    }

    pub async fn append_history(&self, entry: HistoryEntry) -> RusmitResult<()> {
        if entry.host.trim().is_empty() {
            return Err(RusmitError::configuration_invalid(
                "HistoryEntry host must be non-empty",
            ));
        }
        let max_history = self.max_history;
        self.mutate_and_persist(|candidate| {
            candidate.history.push(entry);
            if candidate.history.len() > max_history {
                let overflow = candidate.history.len() - max_history;
                candidate.history.drain(0..overflow);
            }
            Ok((true, ()))
        })
        .await
    }

    pub async fn clear_history(&self) -> RusmitResult<()> {
        self.mutate_and_persist(|candidate| {
            let changed = !candidate.history.is_empty();
            candidate.history.clear();
            Ok((changed, ()))
        })
        .await
    }

    /// Saves a favorite and stores its raw secret in `keychain` without writing secrets to JSON.
    pub async fn save_with_secret(
        &self,
        mut record: FavoriteRecord,
        secret: &str,
        keychain: &dyn KeychainStore,
    ) -> RusmitResult<FavoriteRecord> {
        let (service, account) = if let Some(existing_ref) = record.secret_ref.as_deref() {
            let (svc, acct) = parse_secret_ref(existing_ref)?;
            (svc.to_string(), acct.to_string())
        } else {
            let svc = format!(
                "rusmit.favorite.{}",
                record.protocol.family().canonical_id()
            );
            let acct = record.id.to_string();
            record.secret_ref = Some(format_secret_ref(&svc, &acct)?);
            (svc, acct)
        };

        keychain.set_secret(&service, &account, secret).await?;
        self.save_favorite(record.clone()).await?;
        Ok(record)
    }

    /// Resolves the secret referenced by `record.secret_ref` from `keychain`.
    pub async fn load_secret(
        &self,
        record: &FavoriteRecord,
        keychain: &dyn KeychainStore,
    ) -> RusmitResult<Option<String>> {
        let Some(secret_ref) = record.secret_ref.as_deref() else {
            return Ok(None);
        };
        let (service, account) = parse_secret_ref(secret_ref)?;
        keychain.get_secret(service, account).await
    }

    /// Deletes a favorite and removes any referenced secret from `keychain`.
    pub async fn delete_favorite_with_secret(
        &self,
        id: Uuid,
        keychain: &dyn KeychainStore,
    ) -> RusmitResult<bool> {
        let existing_ref = {
            let guard = self.state.read().await;
            guard
                .favorites
                .iter()
                .find(|f| f.id == id)
                .and_then(|f| f.secret_ref.clone())
        };
        let deleted = self.delete_favorite(id).await?;
        if deleted {
            if let Some(sr) = existing_ref {
                if let Ok((service, account)) = parse_secret_ref(&sr) {
                    let _ = keychain.delete_secret(service, account).await?;
                }
            }
        }
        Ok(deleted)
    }
}

#[async_trait]
impl FavoriteStore for JsonFavoriteStore {
    async fn load_favorites(&self) -> RusmitResult<Vec<FavoriteRecord>> {
        Ok(self.state.read().await.favorites.clone())
    }

    async fn save_favorite(&self, record: FavoriteRecord) -> RusmitResult<()> {
        if record.host.trim().is_empty() {
            return Err(RusmitError::configuration_invalid(
                "FavoriteRecord host must be non-empty",
            ));
        }
        validate_secret_ref_opt(record.secret_ref.as_deref())?;

        self.mutate_and_persist(|candidate| {
            if let Some(gid) = record.group_id {
                if !candidate.groups.iter().any(|g| g.id == gid) {
                    return Err(RusmitError::configuration_invalid(format!(
                        "FavoriteRecord references unknown group_id {gid}"
                    )));
                }
            }
            if let Some(existing) = candidate.favorites.iter_mut().find(|f| f.id == record.id) {
                *existing = record;
            } else {
                candidate.favorites.push(record);
            }
            Ok((true, ()))
        })
        .await
    }

    async fn delete_favorite(&self, id: Uuid) -> RusmitResult<bool> {
        self.mutate_and_persist(|candidate| {
            let before = candidate.favorites.len();
            candidate.favorites.retain(|f| f.id != id);
            if candidate.favorites.len() == before {
                return Ok((false, false));
            }
            Ok((true, true))
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusmit_core::{ErrorKind, InMemoryKeychainStore};

    #[test]
    fn secret_ref_record_group_place_and_snapshot_sanitization_matrix() {
        let formatted = format_secret_ref(" rusmit.sftp ", " test-user@host:22 ").expect("fmt ref");
        assert_eq!(formatted, "keychain:rusmit.sftp:test-user@host:22");
        assert_eq!(
            parse_secret_ref(&formatted).expect("parse ref"),
            ("rusmit.sftp", "test-user@host:22")
        );

        for (bad_svc, bad_acct) in [("", "u"), ("svc", " "), ("rusmit:bad", "u")] {
            assert_eq!(
                format_secret_ref(bad_svc, bad_acct).unwrap_err().kind,
                ErrorKind::ConfigurationInvalid
            );
        }
        for bad_ref in [
            "raw_secret",
            "keychain:no_colon",
            "keychain::acct",
            "keychain:svc: ",
        ] {
            assert_eq!(
                parse_secret_ref(bad_ref).unwrap_err().kind,
                ErrorKind::ConfigurationInvalid
            );
        }

        assert_eq!(
            FavoriteGroup::new("  ", None).unwrap_err().kind,
            ErrorKind::ConfigurationInvalid
        );
        assert_eq!(
            PlaceBookmark::new("", "/tmp").unwrap_err().kind,
            ErrorKind::ConfigurationInvalid
        );
        assert_eq!(
            PlaceBookmark::new("L", " ").unwrap_err().kind,
            ErrorKind::ConfigurationInvalid
        );

        let mut fav = FavoriteRecord::new("Local SFTP", ProtocolKind::Sftp, "127.0.0.1");
        fav.port = 2222;
        fav.username = Some("test-user".into());
        fav.secret_ref = Some(formatted);
        let json = serde_json::to_string(&fav).expect("serialize");
        assert_eq!(serde_json::from_str::<FavoriteRecord>(&json).unwrap(), fav);

        // sanitize_snapshot upgrades version 0, breaks group cycles, and clears dangling group_id
        let g1_id = Uuid::new_v4();
        let g2_id = Uuid::new_v4();
        let mut orphan_fav = FavoriteRecord::new("Orphan", ProtocolKind::Ftp, "ftp.test");
        orphan_fav.group_id = Some(Uuid::new_v4());
        let dirty = FavoriteStoreSnapshot {
            version: 0,
            favorites: vec![orphan_fav],
            groups: vec![
                FavoriteGroup {
                    id: g1_id,
                    name: "G1".into(),
                    parent_id: Some(g2_id),
                },
                FavoriteGroup {
                    id: g2_id,
                    name: "G2".into(),
                    parent_id: Some(g1_id),
                },
            ],
            places: vec![],
            history: vec![],
        };
        let clean = sanitize_snapshot(dirty).expect("sanitize");
        assert_eq!(clean.version, CURRENT_STORE_VERSION);
        assert_eq!(clean.favorites[0].group_id, None);
        assert!(clean.groups.iter().any(|g| g.parent_id.is_none()));
    }

    #[tokio::test]
    async fn json_store_crud_ordering_duplicate_upsert_secrets_and_errors_matrix() {
        let dir = std::env::temp_dir().join(format!("rusmit_fav_store_{}", Uuid::new_v4()));
        tokio::fs::create_dir_all(&dir).await.expect("mkdir");
        let store_path = dir.join("favorites.json");
        let keychain = InMemoryKeychainStore::new();

        // Missing, empty-whitespace, and corrupt JSON file handling
        assert_eq!(
            JsonFavoriteStore::open(&store_path).await.unwrap_err().kind,
            ErrorKind::NotFound
        );
        let empty_f = dir.join("empty.json");
        tokio::fs::write(&empty_f, b"   \n ").await.unwrap();
        assert_eq!(
            JsonFavoriteStore::open(&empty_f).await.unwrap_err().kind,
            ErrorKind::MalformedResponse
        );
        let corrupt_f = dir.join("corrupt.json");
        tokio::fs::write(&corrupt_f, b"{truncated").await.unwrap();
        assert_eq!(
            JsonFavoriteStore::open(&corrupt_f).await.unwrap_err().kind,
            ErrorKind::MalformedResponse
        );

        let store = JsonFavoriteStore::open_or_create(&store_path)
            .await
            .unwrap()
            .with_max_history(2);
        assert_eq!(store.path(), store_path.as_path());

        // Folder hierarchy, cycle detection, and duplicate-id upsert preserving order
        let root_g = FavoriteGroup::new("Prod", None).unwrap();
        let sub_g = FavoriteGroup::new("EU", Some(root_g.id)).unwrap();
        store.save_group(root_g.clone()).await.unwrap();
        store.save_group(sub_g.clone()).await.unwrap();
        let cycle = FavoriteGroup {
            id: root_g.id,
            name: "Prod".into(),
            parent_id: Some(sub_g.id),
        };
        assert_eq!(
            store.save_group(cycle).await.unwrap_err().kind,
            ErrorKind::ConfigurationInvalid
        );

        let mut fav1 = FavoriteRecord::new("Alpha", ProtocolKind::Sftp, "alpha.example.test");
        fav1.group_id = Some(sub_g.id);
        let saved1 = store
            .save_with_secret(fav1, "dummy-pass-1", &keychain)
            .await
            .unwrap();
        let mut fav2 = FavoriteRecord::new("Beta", ProtocolKind::Ftp, "beta.example.test");
        store.save_favorite(fav2.clone()).await.unwrap();
        assert_eq!(store.load_secret(&fav2, &keychain).await.unwrap(), None);

        // Updating existing ID in-place preserves [Alpha, Beta] ordering without duplicating
        fav2.name = "Beta Updated".into();
        store.save_favorite(fav2.clone()).await.unwrap();
        let disk_json = tokio::fs::read_to_string(&store_path).await.unwrap();
        assert!(!disk_json.contains("dummy-pass-1"));

        let mut place = PlaceBookmark::new("Work", "/tmp/work").unwrap();
        store.save_place(place.clone()).await.unwrap();
        place.label = "Work Renamed".into();
        store.save_place(place.clone()).await.unwrap();

        for idx in 0..3 {
            store
                .append_history(HistoryEntry {
                    favorite_id: Some(saved1.id),
                    protocol: ProtocolKind::Sftp,
                    host: format!("h{idx}.test"),
                    connected_at: Utc::now(),
                })
                .await
                .unwrap();
        }

        let reopened = JsonFavoriteStore::open(&store_path).await.expect("reopen");
        let favs = reopened.load_favorites().await.unwrap();
        assert_eq!(favs.len(), 2);
        assert_eq!(
            (favs[0].name.as_str(), favs[1].name.as_str()),
            ("Alpha", "Beta Updated")
        );
        assert_eq!(
            reopened
                .load_secret(&favs[0], &keychain)
                .await
                .unwrap()
                .as_deref(),
            Some("dummy-pass-1")
        );
        assert_eq!(
            reopened.load_places().await.unwrap()[0].label,
            "Work Renamed"
        );
        assert_eq!(reopened.load_history().await.unwrap().len(), 2);

        // Deleting parent group detaches child group; deleting child group detaches favorite
        assert!(reopened.delete_group(root_g.id).await.unwrap());
        assert_eq!(reopened.load_groups().await.unwrap()[0].parent_id, None);
        assert!(reopened.delete_group(sub_g.id).await.unwrap());
        assert!(!reopened.delete_group(sub_g.id).await.unwrap());
        assert_eq!(reopened.load_favorites().await.unwrap()[0].group_id, None);

        reopened.clear_history().await.unwrap();
        assert!(reopened.load_history().await.unwrap().is_empty());
        assert!(reopened.delete_place(place.id).await.unwrap());
        assert!(!reopened.delete_place(place.id).await.unwrap());
        assert!(
            reopened
                .delete_favorite_with_secret(saved1.id, &keychain)
                .await
                .unwrap()
        );
        assert_eq!(
            reopened.load_secret(&saved1, &keychain).await.unwrap(),
            None
        );

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn json_store_concurrent_mutations_and_disk_failure_rollback() {
        let dir = std::env::temp_dir().join(format!("rusmit_fav_conc_{}", Uuid::new_v4()));
        let store_path = dir.join("favorites.json");
        let store = JsonFavoriteStore::open_or_create(&store_path)
            .await
            .unwrap()
            .with_max_history(64);

        let mut handles = Vec::new();
        for idx in 0..16usize {
            let st = store.clone();
            handles.push(tokio::spawn(async move {
                st.save_favorite(FavoriteRecord::new(
                    format!("S{idx}"),
                    ProtocolKind::Sftp,
                    format!("h{idx}.test"),
                ))
                .await?;
                st.save_place(PlaceBookmark::new(
                    format!("P{idx}"),
                    format!("/tmp/p_{idx}"),
                )?)
                .await?;
                st.save_group(FavoriteGroup::new(format!("G{idx}"), None)?)
                    .await?;
                st.append_history(HistoryEntry {
                    favorite_id: None,
                    protocol: ProtocolKind::Sftp,
                    host: format!("hist{idx}.test"),
                    connected_at: Utc::now(),
                })
                .await?;
                RusmitResult::Ok(())
            }));
        }
        for h in handles {
            h.await.expect("join").expect("mutation");
        }

        let snap = store.snapshot().await;
        assert_eq!(
            (
                snap.favorites.len(),
                snap.places.len(),
                snap.groups.len(),
                snap.history.len()
            ),
            (16, 16, 16, 16)
        );
        assert_eq!(
            JsonFavoriteStore::open(&store_path)
                .await
                .unwrap()
                .snapshot()
                .await,
            snap
        );

        // Replace target file with directory to force atomic rename failure & verify memory rollback
        tokio::fs::remove_file(&store_path).await.unwrap();
        tokio::fs::create_dir(&store_path).await.unwrap();

        assert!(
            store
                .save_favorite(FavoriteRecord::new("X", ProtocolKind::Ftp, "x.test"))
                .await
                .is_err()
        );
        assert!(store.delete_favorite(snap.favorites[0].id).await.is_err());
        assert!(
            store
                .save_group(FavoriteGroup::new("FailG", None).unwrap())
                .await
                .is_err()
        );
        assert!(store.delete_group(snap.groups[0].id).await.is_err());
        assert!(
            store
                .save_place(PlaceBookmark::new("FailP", "/tmp/f").unwrap())
                .await
                .is_err()
        );
        assert!(store.delete_place(snap.places[0].id).await.is_err());
        assert!(store.clear_history().await.is_err());
        assert_eq!(store.snapshot().await, snap);

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }
}
