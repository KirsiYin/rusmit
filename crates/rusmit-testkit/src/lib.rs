pub mod docker;
pub mod harness;
pub mod mock_servers;

pub use docker::{
    DockerTestbed, DockerTestbedConfig, build_no_proxy_http_client, smoke_azurite_blob_roundtrip,
    smoke_ftps_explicit_tls_and_list, smoke_minio_s3_health_and_sigv4, smoke_sftp_handshake,
    smoke_webdav_propfind_and_roundtrip,
};
pub use harness::{ScenarioHarness, ScenarioKind, ScenarioOutcome, TestHarness};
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_and_workspace_manifest_resolution() {
        assert!(bootstrap_ready());

        let root = workspace_root_from_manifest();
        assert!(root.join("Cargo.toml").is_file());
        assert!(root.join("crates/rusmit-testkit/Cargo.toml").is_file());

        let err = TestkitError::DockerSmoke("minio health 503".to_string());
        assert_eq!(
            err.to_string(),
            "testbed smoke check failed: minio health 503"
        );
        assert!(format!("{err:?}").contains("DockerSmoke"));

        let harness = TestHarness::new("lib_reexport_suite");
        assert_eq!(harness.suite_name(), "lib_reexport_suite");
        let testbed = DockerTestbed::from_env_or_default();
        assert!(!testbed.sftp_addr().is_empty());
    }
}
