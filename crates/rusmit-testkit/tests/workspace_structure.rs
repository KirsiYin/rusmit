use rusmit_testkit::{bootstrap_ready, workspace_root_from_manifest};
use std::fs;

#[test]
fn workspace_layout_and_infra_present() {
    assert!(bootstrap_ready());
    let root = workspace_root_from_manifest();

    let cargo_raw = fs::read_to_string(root.join("Cargo.toml")).expect("read root Cargo.toml");
    let cargo_toml: toml::Value = toml::from_str(&cargo_raw).expect("parse root Cargo.toml");
    let members = cargo_toml
        .get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(|m| m.as_array())
        .expect("workspace.members array");

    let expected_crates = [
        "crates/rusmit-core",
        "crates/rusmit-vfs",
        "crates/rusmit-ssh",
        "crates/rusmit-protocols",
        "crates/rusmit-queue",
        "crates/rusmit-sync",
        "crates/rusmit-favorites",
        "crates/rusmit-cli",
        "crates/rusmit-gpui",
        "crates/rusmit-testkit",
    ];
    assert_eq!(members.len(), expected_crates.len());
    for member in expected_crates {
        assert!(
            members.iter().any(|v| v.as_str() == Some(member)),
            "missing workspace member {member}"
        );
        assert!(
            root.join(member).join("Cargo.toml").exists(),
            "missing Cargo.toml for {member}"
        );
    }

    let toolchain_raw =
        fs::read_to_string(root.join("rust-toolchain.toml")).expect("read rust-toolchain.toml");
    let toolchain_toml: toml::Value =
        toml::from_str(&toolchain_raw).expect("parse rust-toolchain.toml");
    assert_eq!(
        toolchain_toml
            .get("toolchain")
            .and_then(|t| t.get("channel"))
            .and_then(|c| c.as_str()),
        Some("stable")
    );

    for required_file in [
        "README.md",
        "infra/docker/docker-compose.yml",
        "infra/docker/certs/gen-certs.sh",
        "infra/docker/webdav/httpd.conf",
    ] {
        assert!(
            root.join(required_file).exists(),
            "missing required workspace file: {required_file}"
        );
    }
}
