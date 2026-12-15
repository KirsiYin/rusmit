pub mod docker;
pub mod harness;
pub mod mock_servers;

pub use docker::{
    DockerTestbedConfig, build_no_proxy_http_client, smoke_azurite_blob_roundtrip,
    smoke_ftps_explicit_tls_and_list, smoke_minio_s3_health_and_sigv4, smoke_sftp_handshake,
    smoke_webdav_propfind_and_roundtrip,
};
pub use harness::{ScenarioHarness, ScenarioKind, ScenarioOutcome};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TestkitError {
    #[error("testbed smoke check failed: {0}")]
    DockerSmoke(String),
}

pub fn workspace_root_from_manifest() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("crates/rusmit-testkit must reside under <workspace>/crates/")
        .to_path_buf()
}

pub fn bootstrap_ready() -> bool {
    true
}
