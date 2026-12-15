pub mod compare;
pub mod vault;

pub use compare::{
    BidirectionalAction, BidirectionalSyncOptions, BidirectionalSyncPlan, BidirectionalSyncReport,
    ComparisonCriterion, DEFAULT_MODTIME_TOLERANCE_SECS, FolderSyncEngine, SyncAction,
    SyncConflictPolicy, SyncDirection, SyncEndpoint, SyncEngine, SyncOptions, SyncPlan, SyncReport,
    SyncSnapshot, SyncSnapshotEntry, collect_endpoint_tree, detect_server_time_offset,
    normalize_relative_path,
};
pub use vault::{
    AesGcmVaultSync, EncryptedConfigSync, KdfAlgorithm, MIN_ARGON2_M_COST_KIB, MIN_ARGON2_P_COST,
    MIN_ARGON2_T_COST, MIN_KDF_ROUNDS, S3VaultOptions, SyncVaultBackend, SyncVaultKey, VaultCursor,
    derive_master_key,
};

pub(crate) fn random_hex_16() -> String {
    use rand::RngCore as _;
    let mut bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}
