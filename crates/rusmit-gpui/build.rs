use std::collections::HashMap;
use std::path::{Path, PathBuf};

const OAUTH_BUILD_KEYS: &[(&str, &str)] = &[
    (
        "DEFAULT_DROPBOX_CLIENT_ID",
        "RUSMIT_BUILD_DEFAULT_DROPBOX_CLIENT_ID",
    ),
    (
        "DEFAULT_DROPBOX_CLIENT_SECRET",
        "RUSMIT_BUILD_DEFAULT_DROPBOX_CLIENT_SECRET",
    ),
];

fn parse_dotenv_file(path: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(contents) = std::fs::read_to_string(path) else {
        return map;
    };
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key.is_empty() {
            continue;
        }
        let mut val = v.trim();
        if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
            || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
        {
            val = &val[1..val.len() - 1];
        }
        map.insert(key.to_string(), val.to_string());
    }
    map
}

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or(manifest_dir);

    let env_path = workspace_root.join(".env");
    let env_local_path = workspace_root.join(".env.local");

    println!("cargo:rerun-if-changed={}", env_path.display());
    println!("cargo:rerun-if-changed={}", env_local_path.display());

    let mut file_values = parse_dotenv_file(&env_path);
    for (k, v) in parse_dotenv_file(&env_local_path) {
        if !v.is_empty() {
            file_values.insert(k, v);
        }
    }

    for &(src_key, rustc_key) in OAUTH_BUILD_KEYS {
        println!("cargo:rerun-if-env-changed={src_key}");
        let value = match std::env::var(src_key) {
            Ok(v) => v,
            Err(_) => file_values.get(src_key).cloned().unwrap_or_default(),
        };
        let clean = value.trim().replace(['\r', '\n'], "");
        println!("cargo:rustc-env={rustc_key}={clean}");
    }
}
