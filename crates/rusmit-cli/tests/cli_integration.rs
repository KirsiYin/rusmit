use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use rusmit_core::{
    CancellationToken, TlsTrustPolicy, extract_cert_sha256_fingerprint, load_pem_certificates,
};
use rusmit_protocols::{
    AzureConnection, ConnectionCredentials, ConnectionFactory, ConnectionOptions,
    ProtocolConnectionFactory, ProtocolKind, RemoteConnection, S3Connection,
};
use rusmit_vfs::{ChecksumAlgorithm, ChecksumStream, VfsPath};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use uuid::Uuid;

const CLI_BIN: &str = env!("CARGO_BIN_EXE_rusmit-cli");
const DEFAULT_AZURITE_ACCOUNT: &str = "devstoreaccount1";
const DEFAULT_AZURITE_KEY: &str =
    "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";

fn testbed_host() -> String {
    std::env::var("RUSMIT_TESTBED_HOST").unwrap_or_else(|_| "127.0.0.1".to_string())
}

fn sftp_port() -> u16 {
    std::env::var("RUSMIT_TESTBED_SFTP_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(2222)
}

fn ftps_port() -> u16 {
    std::env::var("RUSMIT_TESTBED_FTPS_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(2121)
}

fn minio_port() -> u16 {
    std::env::var("RUSMIT_TESTBED_MINIO_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(9000)
}

fn webdav_port() -> u16 {
    std::env::var("RUSMIT_TESTBED_WEBDAV_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8080)
}

fn azurite_port() -> u16 {
    std::env::var("RUSMIT_TESTBED_AZURITE_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(10000)
}

fn ftps_cert_sha256_fp() -> String {
    let cert_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .join("infra/docker/certs/pure-ftpd.pem");
    let bytes = std::fs::read(&cert_path).expect("read pure-ftpd.pem");
    let certs = load_pem_certificates(&bytes).expect("parse pure-ftpd.pem");
    extract_cert_sha256_fingerprint(certs[0].as_ref())
}

fn run_bin(args: &[&str], envs: &[(&str, &str)]) -> (bool, String, String) {
    let mut cmd = Command::new(CLI_BIN);
    cmd.args(args);
    cmd.env("RUSMIT_KEYCHAIN_MODE", "memory");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("spawn rusmit-cli");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

async fn run_bin_async(args: &[&str], envs: &[(&str, &str)]) -> (bool, String, String) {
    let mut cmd = tokio::process::Command::new(CLI_BIN);
    cmd.args(args);
    cmd.env("RUSMIT_KEYCHAIN_MODE", "memory");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().await.expect("spawn rusmit-cli");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn run_bin_json(args: &[&str], envs: &[(&str, &str)]) -> Value {
    let (ok, stdout, stderr) = run_bin(args, envs);
    assert!(
        ok,
        "rusmit-cli {:?} failed:\nstdout:\n{}\nstderr:\n{}",
        args, stdout, stderr
    );
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON stdout for {:?}: {e}\nstdout:\n{}",
            args, stdout
        )
    })
}

async fn run_bin_json_async(args: &[&str], envs: &[(&str, &str)]) -> Value {
    let (ok, stdout, stderr) = run_bin_async(args, envs).await;
    assert!(
        ok,
        "rusmit-cli {:?} failed:\nstdout:\n{}\nstderr:\n{}",
        args, stdout, stderr
    );
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON stdout for {:?}: {e}\nstdout:\n{}",
            args, stdout
        )
    })
}

async fn spawn_axum(router: Router) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral axum port");
    let port = listener.local_addr().expect("local_addr").port();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (port, handle)
}

#[tokio::test]
async fn cli_docker_sftp_connect_put_ls_get_resume_sync_raw() {
    let host = testbed_host();
    let port = sftp_port();
    let run_id = Uuid::new_v4().to_string();
    let remote_file = format!("/upload/cli_sftp_{run_id}.bin");
    let target_root = format!("sftp://testuser@{host}:{port}/upload");
    let target_file = format!("sftp://testuser@{host}:{port}{remote_file}");

    let tmp_dir = std::env::temp_dir().join(format!("cli_sftp_{run_id}"));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let local_src = tmp_dir.join("upload.bin");
    let payload: Vec<u8> = (0..(96 * 1024)).map(|i| ((i * 17) % 251) as u8).collect();
    std::fs::write(&local_src, &payload).unwrap();
    let mut cs = ChecksumStream::new(ChecksumAlgorithm::Sha256);
    cs.update(&payload);
    let expected_sha = cs.finalize_hex();

    let envs = [("CLI_SFTP_PW", "testpass")];

    // 1. connect
    let conn_json = run_bin_json(
        &[
            "--json",
            "--insecure-testbed",
            "--password-env",
            "CLI_SFTP_PW",
            "connect",
            &target_root,
        ],
        &envs,
    );
    assert_eq!(conn_json["ok"], true);
    assert_eq!(conn_json["protocol"], "sftp");
    assert_eq!(conn_json["pwd"], "/upload");

    // 2. put
    let put_json = run_bin_json(
        &[
            "--json",
            "--insecure-testbed",
            "--password-env",
            "CLI_SFTP_PW",
            "put",
            local_src.to_str().unwrap(),
            &target_file,
        ],
        &envs,
    );
    assert_eq!(put_json["ok"], true);
    assert_eq!(put_json["bytes_transferred"], payload.len() as u64);
    assert_eq!(put_json["sha256"], expected_sha);

    // 3. ls
    let ls_json = run_bin_json(
        &[
            "--json",
            "--insecure-testbed",
            "--password-env",
            "CLI_SFTP_PW",
            "ls",
            &target_root,
        ],
        &envs,
    );
    let arr = ls_json.as_array().expect("ls returns array");
    assert!(
        arr.iter()
            .any(|item| item["name"] == format!("cli_sftp_{run_id}.bin"))
    );

    // 4. get with --resume from partial file
    let local_dst = tmp_dir.join("downloaded.bin");
    std::fs::write(&local_dst, &payload[..16 * 1024]).unwrap();
    let get_json = run_bin_json(
        &[
            "--json",
            "--insecure-testbed",
            "--password-env",
            "CLI_SFTP_PW",
            "get",
            &target_file,
            local_dst.to_str().unwrap(),
            "--resume",
        ],
        &envs,
    );
    assert_eq!(get_json["ok"], true);
    assert_eq!(get_json["resumed_from"], 16 * 1024);
    assert_eq!(
        get_json["bytes_transferred"],
        (payload.len() - 16 * 1024) as u64
    );
    assert_eq!(get_json["sha256"], expected_sha);
    assert_eq!(std::fs::read(&local_dst).unwrap(), payload);

    // 5. sync local <-> remote SFTP directory
    let remote_sync_dir = format!("/upload/cli_sync_{run_id}");
    let remote_sync_url = format!("sftp://testuser@{host}:{port}{remote_sync_dir}");
    let sync_src = tmp_dir.join("sync_src");
    let sync_back = tmp_dir.join("sync_back");
    std::fs::create_dir_all(&sync_src).unwrap();
    std::fs::create_dir_all(&sync_back).unwrap();
    std::fs::write(sync_src.join("one.txt"), b"alpha").unwrap();

    // Create remote sync folder via ProtocolConnectionFactory
    let factory = ProtocolConnectionFactory::new();
    let sftp_creds = ConnectionCredentials {
        protocol: ProtocolKind::Sftp,
        host: host.clone(),
        port,
        username: "testuser".to_string(),
        password_or_token: Some("testpass".to_string()),
        initial_path: None,
        trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
    };
    let cancel = CancellationToken::new();
    let mut sftp_conn = factory.open(&sftp_creds, None, &cancel).await.unwrap();
    sftp_conn
        .mkdir(&VfsPath::parse(&remote_sync_dir).unwrap(), None, &cancel)
        .await
        .unwrap();

    let sync_up = run_bin_json(
        &[
            "--json",
            "--insecure-testbed",
            "--password-env",
            "CLI_SFTP_PW",
            "sync",
            sync_src.to_str().unwrap(),
            &remote_sync_url,
        ],
        &envs,
    );
    assert_eq!(sync_up["ok"], true);
    assert_eq!(sync_up["report"]["transferred_count"], 1);

    let sync_down = run_bin_json(
        &[
            "--json",
            "--insecure-testbed",
            "--password-env",
            "CLI_SFTP_PW",
            "sync",
            &remote_sync_url,
            sync_back.to_str().unwrap(),
        ],
        &envs,
    );
    assert_eq!(sync_down["ok"], true);
    assert_eq!(sync_down["report"]["transferred_count"], 1);
    assert_eq!(std::fs::read(sync_back.join("one.txt")).unwrap(), b"alpha");

    // 6. raw command (atmoz/sftp restricts shell exec to internal-sftp)
    let (raw_ok, raw_stdout, raw_stderr) = run_bin_async(
        &[
            "--json",
            "--insecure-testbed",
            "--password-env",
            "CLI_SFTP_PW",
            "raw",
            &target_root,
            "uname -s",
        ],
        &envs,
    )
    .await;
    if raw_ok {
        let raw_json: Value = serde_json::from_str(&raw_stdout).unwrap();
        assert_eq!(raw_json["ok"], true);
    } else {
        let err_json: Value = serde_json::from_str(&raw_stderr).expect("raw stderr JSON");
        assert_eq!(err_json["ok"], false);
        assert_eq!(err_json["error"]["kind"]["kind"], "unsupported_operation");
        assert!(
            err_json["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("sftp")
        );
    }

    // Teardown
    let _ = sftp_conn
        .delete(&VfsPath::parse(&remote_file).unwrap(), &cancel)
        .await;
    let _ = sftp_conn
        .delete(&VfsPath::parse(&remote_sync_dir).unwrap(), &cancel)
        .await;
    let _ = sftp_conn.disconnect().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn cli_docker_ftps_pinned_fp_connect_put_ls_get_raw() {
    let host = testbed_host();
    let port = ftps_port();
    let fp = ftps_cert_sha256_fp();
    let run_id = Uuid::new_v4().to_string();
    let remote_file = format!("/cli_ftps_{run_id}.txt");
    let target_root = format!("ftp+tls://testuser@{host}:{port}/");
    let target_file = format!("ftp+tls://testuser@{host}:{port}{remote_file}");

    let tmp_dir = std::env::temp_dir().join(format!("cli_ftps_{run_id}"));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let local_src = tmp_dir.join("up.txt");
    let local_dst = tmp_dir.join("down.txt");
    let data = b"ftps-cli-payload-12345";
    std::fs::write(&local_src, data).unwrap();

    let envs = [("CLI_FTPS_PW", "testpass")];

    let conn_json = run_bin_json(
        &[
            "--json",
            "--pinned-fp",
            &fp,
            "--password-env",
            "CLI_FTPS_PW",
            "connect",
            &target_root,
        ],
        &envs,
    );
    assert_eq!(conn_json["ok"], true);
    assert_eq!(conn_json["protocol"], "ftp_explicit_tls");

    let raw_json = run_bin_json(
        &[
            "--json",
            "--pinned-fp",
            &fp,
            "--password-env",
            "CLI_FTPS_PW",
            "raw",
            &target_root,
            "FEAT",
        ],
        &envs,
    );
    assert_eq!(raw_json["ok"], true);
    assert!(raw_json["response"].as_str().unwrap_or("").contains("211"));

    let put_json = run_bin_json(
        &[
            "--json",
            "--pinned-fp",
            &fp,
            "--password-env",
            "CLI_FTPS_PW",
            "put",
            local_src.to_str().unwrap(),
            &target_file,
        ],
        &envs,
    );
    assert_eq!(put_json["bytes_transferred"], data.len() as u64);

    let ls_json = run_bin_json(
        &[
            "--json",
            "--pinned-fp",
            &fp,
            "--password-env",
            "CLI_FTPS_PW",
            "ls",
            &target_root,
        ],
        &envs,
    );
    assert!(
        ls_json
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["name"] == format!("cli_ftps_{run_id}.txt"))
    );

    let get_json = run_bin_json(
        &[
            "--json",
            "--pinned-fp",
            &fp,
            "--password-env",
            "CLI_FTPS_PW",
            "get",
            &target_file,
            local_dst.to_str().unwrap(),
        ],
        &envs,
    );
    assert_eq!(get_json["bytes_transferred"], data.len() as u64);
    assert_eq!(std::fs::read(&local_dst).unwrap(), data);

    // Teardown
    let factory = ProtocolConnectionFactory::new();
    let creds = ConnectionCredentials {
        protocol: ProtocolKind::FtpExplicitTls,
        host,
        port,
        username: "testuser".to_string(),
        password_or_token: Some("testpass".to_string()),
        initial_path: None,
        trust_policy: TlsTrustPolicy::allow_fingerprint(fp),
    };
    let cancel = CancellationToken::new();
    if let Ok(mut conn) = factory.open(&creds, None, &cancel).await {
        let _ = conn
            .delete(&VfsPath::parse(&remote_file).unwrap(), &cancel)
            .await;
        let _ = conn.disconnect().await;
    }
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn cli_docker_minio_s3_and_webdav_and_azurite_roundtrip() {
    let host = testbed_host();
    let uid = Uuid::new_v4().simple().to_string();
    let cancel = CancellationToken::new();
    let tmp_dir = std::env::temp_dir().join(format!("cli_obj_{uid}"));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    // --- 1. MinIO S3 ---
    let m_port = minio_port();
    let bucket = format!("cli-s3-{uid}");
    let mut s3_conn = S3Connection::new().with_options(ConnectionOptions {
        insecure_testbed: true,
        ..ConnectionOptions::default()
    });
    let s3_creds = ConnectionCredentials {
        protocol: ProtocolKind::S3,
        host: host.clone(),
        port: m_port,
        username: "minioadmin".to_string(),
        password_or_token: Some("minioadmin".to_string()),
        initial_path: None,
        trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
    };
    s3_conn.connect(&s3_creds, &cancel).await.unwrap();
    let bucket_path = VfsPath::parse(&format!("/{bucket}")).unwrap();
    s3_conn.mkdir(&bucket_path, None, &cancel).await.unwrap();

    let s3_up = tmp_dir.join("s3_up.txt");
    let s3_down = tmp_dir.join("s3_down.txt");
    std::fs::write(&s3_up, b"minio-cli-body").unwrap();
    let s3_url = format!("s3://minioadmin@{host}:{m_port}/{bucket}/hello.txt");
    let s3_bucket_url = format!("s3://minioadmin@{host}:{m_port}/{bucket}");
    let s3_envs = [("CLI_S3_PW", "minioadmin")];

    let put_s3 = run_bin_json(
        &[
            "--json",
            "--insecure-testbed",
            "--password-env",
            "CLI_S3_PW",
            "put",
            s3_up.to_str().unwrap(),
            &s3_url,
        ],
        &s3_envs,
    );
    assert_eq!(put_s3["bytes_transferred"], 14);

    let ls_s3 = run_bin_json(
        &[
            "--json",
            "--insecure-testbed",
            "--password-env",
            "CLI_S3_PW",
            "ls",
            &s3_bucket_url,
        ],
        &s3_envs,
    );
    assert!(
        ls_s3
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["name"] == "hello.txt")
    );

    let get_s3 = run_bin_json(
        &[
            "--json",
            "--insecure-testbed",
            "--password-env",
            "CLI_S3_PW",
            "get",
            &s3_url,
            s3_down.to_str().unwrap(),
        ],
        &s3_envs,
    );
    assert_eq!(get_s3["bytes_transferred"], 14);
    assert_eq!(std::fs::read(&s3_down).unwrap(), b"minio-cli-body");

    let _ = s3_conn
        .delete(
            &VfsPath::parse(&format!("/{bucket}/hello.txt")).unwrap(),
            &cancel,
        )
        .await;
    let _ = s3_conn.delete(&bucket_path, &cancel).await;
    let _ = s3_conn.disconnect().await;

    // --- 2. Apache WebDAV ---
    let d_port = webdav_port();
    let dav_file = format!("/dav/cli_dav_{uid}.txt");
    let dav_url = format!("webdav://testuser@{host}:{d_port}{dav_file}");
    let dav_dir_url = format!("webdav://testuser@{host}:{d_port}/dav");
    let dav_up = tmp_dir.join("dav_up.txt");
    let dav_down = tmp_dir.join("dav_down.txt");
    std::fs::write(&dav_up, b"webdav-cli-body").unwrap();
    let dav_envs = [("CLI_DAV_PW", "testpass")];

    let put_dav = run_bin_json(
        &[
            "--json",
            "--password-env",
            "CLI_DAV_PW",
            "put",
            dav_up.to_str().unwrap(),
            &dav_url,
        ],
        &dav_envs,
    );
    assert_eq!(put_dav["bytes_transferred"], 15);

    let ls_dav = run_bin_json(
        &["--json", "--password-env", "CLI_DAV_PW", "ls", &dav_dir_url],
        &dav_envs,
    );
    assert!(
        ls_dav
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["name"] == format!("cli_dav_{uid}.txt"))
    );

    let get_dav = run_bin_json(
        &[
            "--json",
            "--password-env",
            "CLI_DAV_PW",
            "get",
            &dav_url,
            dav_down.to_str().unwrap(),
        ],
        &dav_envs,
    );
    assert_eq!(get_dav["bytes_transferred"], 15);
    assert_eq!(std::fs::read(&dav_down).unwrap(), b"webdav-cli-body");

    let factory = ProtocolConnectionFactory::new();
    let dav_creds = ConnectionCredentials {
        protocol: ProtocolKind::WebDav,
        host: host.clone(),
        port: d_port,
        username: "testuser".to_string(),
        password_or_token: Some("testpass".to_string()),
        initial_path: Some(VfsPath::parse("/dav").unwrap()),
        trust_policy: TlsTrustPolicy::default(),
    };
    if let Ok(mut dav_conn) = factory.open(&dav_creds, None, &cancel).await {
        let _ = dav_conn
            .delete(&VfsPath::parse(&dav_file).unwrap(), &cancel)
            .await;
        let _ = dav_conn.disconnect().await;
    }

    // --- 3. Azure Azurite ---
    let a_port = azurite_port();
    let container = format!("cliaz{uid}");
    let mut az_conn = AzureConnection::new().with_options(ConnectionOptions {
        insecure_testbed: true,
        ..ConnectionOptions::default()
    });
    let az_creds = ConnectionCredentials {
        protocol: ProtocolKind::Azure,
        host: host.clone(),
        port: a_port,
        username: DEFAULT_AZURITE_ACCOUNT.to_string(),
        password_or_token: Some(DEFAULT_AZURITE_KEY.to_string()),
        initial_path: None,
        trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
    };
    az_conn.connect(&az_creds, &cancel).await.unwrap();
    let container_path = VfsPath::parse(&format!("/{container}")).unwrap();
    az_conn.mkdir(&container_path, None, &cancel).await.unwrap();

    let az_up = tmp_dir.join("az_up.txt");
    let az_down = tmp_dir.join("az_down.txt");
    std::fs::write(&az_up, b"azurite-cli-body").unwrap();
    let az_url = format!("azure://{DEFAULT_AZURITE_ACCOUNT}@{host}:{a_port}/{container}/blob.txt");
    let az_envs = [("CLI_AZ_KEY", DEFAULT_AZURITE_KEY)];

    let put_az = run_bin_json(
        &[
            "--json",
            "--insecure-testbed",
            "--password-env",
            "CLI_AZ_KEY",
            "put",
            az_up.to_str().unwrap(),
            &az_url,
        ],
        &az_envs,
    );
    assert_eq!(put_az["bytes_transferred"], 16);

    let get_az = run_bin_json(
        &[
            "--json",
            "--insecure-testbed",
            "--password-env",
            "CLI_AZ_KEY",
            "get",
            &az_url,
            az_down.to_str().unwrap(),
        ],
        &az_envs,
    );
    assert_eq!(get_az["bytes_transferred"], 16);
    assert_eq!(std::fs::read(&az_down).unwrap(), b"azurite-cli-body");

    let _ = az_conn.delete(&container_path, &cancel).await;
    let _ = az_conn.disconnect().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[derive(Clone, Default)]
struct MockRestDriveState {
    files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

#[tokio::test]
async fn cli_mock_b2_swift_and_cloud_drives_connect_and_ls() {
    let st = MockRestDriveState::default();
    st.files
        .lock()
        .await
        .insert("hello.txt".to_string(), b"mock-drive-data".to_vec());

    // Combined axum mock capable of responding to B2, Swift Auth v1, Google Drive, Dropbox, Box, OneDrive
    let router = Router::new()
        // B2 endpoints
        .route(
            "/b2api/v2/b2_authorize_account",
            get(|State(_): State<MockRestDriveState>, req: axum::http::Request<axum::body::Body>| async move {
                let host = req
                    .headers()
                    .get("host")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("127.0.0.1");
                let base = format!("http://{host}");
                Json(json!({
                    "accountId": "acct-1",
                    "authorizationToken": "b2_tok_1",
                    "apiUrl": base,
                    "downloadUrl": base,
                    "recommendedPartSize": 5242880,
                    "absoluteMinimumPartSize": 5242880
                }))
            }),
        )
        .route(
            "/b2api/v2/b2_list_buckets",
            post(|| async {
                Json(json!({
                    "buckets": [{ "bucketId": "b1", "bucketName": "cli-b2-bucket", "bucketType": "allPublic" }]
                }))
            }),
        )
        // Swift Auth v1 + container list
        .route(
            "/auth/v1.0",
            get(|req: axum::http::Request<axum::body::Body>| async move {
                let host = req
                    .headers()
                    .get("host")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("127.0.0.1");
                let storage = format!("http://{host}/v1/AUTH_test");
                (
                    StatusCode::OK,
                    [("x-storage-url", storage), ("x-auth-token", "sw_tok_1".to_string())],
                    "",
                )
            }),
        )
        .route(
            "/v1/AUTH_test",
            get(|| async { Json(json!([{ "name": "cli-swift-container", "count": 0, "bytes": 0 }])) }),
        )
        // Google Drive v3
        .route(
            "/drive/v3/files",
            get(|| async {
                Json(json!({
                    "files": [{ "id": "f1", "name": "gdrive-doc.txt", "mimeType": "text/plain", "size": "15" }]
                }))
            }),
        )
        .route("/drive/v3/drives", get(|| async { Json(json!({ "drives": [] })) }))
        // Dropbox v2
        .route(
            "/2/files/list_folder",
            post(|| async {
                Json(json!({
                    "entries": [{ ".tag": "file", "name": "dbx-note.txt", "path_display": "/dbx-note.txt", "size": 12 }],
                    "cursor": "c1",
                    "has_more": false
                }))
            }),
        )
        // Box 2.0
        .route(
            "/2.0/folders/{id}/items",
            get(|AxumPath(_id): AxumPath<String>| async {
                Json(json!({
                    "total_count": 1,
                    "entries": [{ "id": "bf1", "type": "file", "name": "box-item.txt", "size": 8 }]
                }))
            }),
        )
        // OneDrive Graph v1.0
        .route(
            "/v1.0/me/drive/root",
            get(|| async { Json(json!({ "id": "root", "name": "root", "folder": {} })) }),
        )
        .route(
            "/v1.0/me/drive/root/children",
            get(|| async {
                Json(json!({
                    "value": [{ "id": "od1", "name": "onedrive-item.txt", "size": 21 }]
                }))
            }),
        )
        .with_state(st);

    let (port, handle) = spawn_axum(router).await;
    let envs = [("CLI_DRIVE_TOK", "tok_test_123")];

    let b2_ls = run_bin_json_async(
        &[
            "--json",
            "--insecure-testbed",
            "ls",
            &format!("b2://key1:app1@127.0.0.1:{port}/"),
        ],
        &envs,
    )
    .await;
    assert_eq!(b2_ls[0]["name"], "cli-b2-bucket");

    let swift_ls = run_bin_json_async(
        &[
            "--json",
            "--insecure-testbed",
            "ls",
            &format!("swift://swuser:swpass@127.0.0.1:{port}/"),
        ],
        &envs,
    )
    .await;
    assert_eq!(swift_ls[0]["name"], "cli-swift-container");

    let gdrive_ls = run_bin_json_async(
        &[
            "--json",
            "--insecure-testbed",
            "--password-env",
            "CLI_DRIVE_TOK",
            "ls",
            &format!("gdrive://user@127.0.0.1:{port}/"),
        ],
        &envs,
    )
    .await;
    assert_eq!(gdrive_ls[0]["name"], "gdrive-doc.txt");

    let dbx_ls = run_bin_json_async(
        &[
            "--json",
            "--insecure-testbed",
            "--password-env",
            "CLI_DRIVE_TOK",
            "ls",
            &format!("dropbox://user@127.0.0.1:{port}/"),
        ],
        &envs,
    )
    .await;
    assert_eq!(dbx_ls[0]["name"], "dbx-note.txt");

    let box_ls = run_bin_json_async(
        &[
            "--json",
            "--insecure-testbed",
            "--password-env",
            "CLI_DRIVE_TOK",
            "ls",
            &format!("box://user@127.0.0.1:{port}/"),
        ],
        &envs,
    )
    .await;
    assert_eq!(box_ls[0]["name"], "box-item.txt");

    let od_ls = run_bin_json_async(
        &[
            "--json",
            "--insecure-testbed",
            "--password-env",
            "CLI_DRIVE_TOK",
            "ls",
            &format!("onedrive://user@127.0.0.1:{port}/"),
        ],
        &envs,
    )
    .await;
    assert_eq!(od_ls[0]["name"], "onedrive-item.txt");

    handle.abort();
}

async fn spawn_fxp_mock_ftp_pair() -> (
    u16,
    u16,
    Arc<Mutex<Vec<u8>>>,
    Vec<tokio::task::JoinHandle<()>>,
) {
    let src_data = b"fxp-mock-stream-bytes-999".to_vec();
    let dst_received = Arc::new(Mutex::new(Vec::new()));

    // Source FTP server (supports USER/PASS/FEAT/SYST/TYPE I/PWD/PORT/RETR/QUIT)
    let src_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let src_port = src_listener.local_addr().unwrap().port();
    let src_handle = tokio::spawn(async move {
        while let Ok((socket, _)) = src_listener.accept().await {
            let payload = src_data.clone();
            tokio::spawn(async move {
                let (r, mut w) = socket.into_split();
                let mut reader = BufReader::new(r);
                let _ = w.write_all(b"220 Src FTP ready\r\n").await;
                let mut port_target: Option<String> = None;
                let mut line = String::new();
                while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let cmd = line.trim();
                    let upper = cmd.to_ascii_uppercase();
                    if upper.starts_with("USER ") {
                        let _ = w.write_all(b"331 Password required\r\n").await;
                    } else if upper.starts_with("PASS ") {
                        let _ = w.write_all(b"230 Logged in\r\n").await;
                    } else if upper == "FEAT" {
                        let _ = w
                            .write_all(b"211-Features:\r\n UTF8\r\n SIZE\r\n211 End\r\n")
                            .await;
                    } else if upper == "SYST" {
                        let _ = w.write_all(b"215 UNIX Type: L8\r\n").await;
                    } else if upper.starts_with("TYPE ") || upper == "OPTS UTF8 ON" {
                        let _ = w.write_all(b"200 OK\r\n").await;
                    } else if upper == "PWD" {
                        let _ = w.write_all(b"257 \"/\" is current\r\n").await;
                    } else if let Some(rest) = cmd.strip_prefix("PORT ") {
                        let nums: Vec<u16> = rest
                            .split(',')
                            .filter_map(|s| s.trim().parse().ok())
                            .collect();
                        if nums.len() == 6 {
                            let p = (nums[4] << 8) | nums[5];
                            port_target = Some(format!(
                                "{}.{}.{}.{}:{p}",
                                nums[0], nums[1], nums[2], nums[3]
                            ));
                            let _ = w.write_all(b"200 PORT ok\r\n").await;
                        } else {
                            let _ = w.write_all(b"501 Bad PORT\r\n").await;
                        }
                    } else if upper.starts_with("RETR ") {
                        if let Some(ref target) = port_target {
                            let _ = w.write_all(b"150 Opening data connection\r\n").await;
                            if let Ok(mut ds) = TcpStream::connect(target).await {
                                let _ = ds.write_all(&payload).await;
                                let _ = ds.shutdown().await;
                            }
                            let _ = w.write_all(b"226 Transfer complete\r\n").await;
                        } else {
                            let _ = w.write_all(b"425 No data target\r\n").await;
                        }
                    } else if upper == "QUIT" {
                        let _ = w.write_all(b"221 Bye\r\n").await;
                        break;
                    } else {
                        let _ = w.write_all(b"200 OK\r\n").await;
                    }
                    line.clear();
                }
            });
        }
    });

    // Destination FTP server (supports PASV/STOR/SIZE)
    let dst_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dst_port = dst_listener.local_addr().unwrap().port();
    let dst_rec_clone = Arc::clone(&dst_received);
    let dst_handle = tokio::spawn(async move {
        while let Ok((socket, _)) = dst_listener.accept().await {
            let sink = Arc::clone(&dst_rec_clone);
            tokio::spawn(async move {
                let (r, mut w) = socket.into_split();
                let mut reader = BufReader::new(r);
                let _ = w.write_all(b"220 Dst FTP ready\r\n").await;
                let mut data_listener: Option<TcpListener> = None;
                let mut line = String::new();
                while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let cmd = line.trim();
                    let upper = cmd.to_ascii_uppercase();
                    if upper.starts_with("USER ") {
                        let _ = w.write_all(b"331 Password required\r\n").await;
                    } else if upper.starts_with("PASS ") {
                        let _ = w.write_all(b"230 Logged in\r\n").await;
                    } else if upper == "FEAT" {
                        let _ = w
                            .write_all(b"211-Features:\r\n UTF8\r\n SIZE\r\n211 End\r\n")
                            .await;
                    } else if upper == "SYST" {
                        let _ = w.write_all(b"215 UNIX Type: L8\r\n").await;
                    } else if upper.starts_with("TYPE ") || upper == "OPTS UTF8 ON" {
                        let _ = w.write_all(b"200 OK\r\n").await;
                    } else if upper == "PWD" {
                        let _ = w.write_all(b"257 \"/\" is current\r\n").await;
                    } else if upper == "PASV" {
                        let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
                        let p = dl.local_addr().unwrap().port();
                        data_listener = Some(dl);
                        let msg = format!(
                            "227 Entering Passive Mode (127,0,0,1,{},{})\r\n",
                            p >> 8,
                            p & 0xff
                        );
                        let _ = w.write_all(msg.as_bytes()).await;
                    } else if upper.starts_with("STOR ") {
                        match data_listener.take() {
                            Some(dl) => {
                                let _ = w.write_all(b"150 Ready for STOR\r\n").await;
                                if let Ok((mut ds, _)) = dl.accept().await {
                                    let mut buf = Vec::new();
                                    let _ = ds.read_to_end(&mut buf).await;
                                    *sink.lock().await = buf;
                                }
                                let _ = w.write_all(b"226 STOR complete\r\n").await;
                            }
                            _ => {
                                let _ = w.write_all(b"425 No PASV\r\n").await;
                            }
                        }
                    } else if upper.starts_with("SIZE ") {
                        let sz = sink.lock().await.len();
                        let _ = w.write_all(format!("213 {sz}\r\n").as_bytes()).await;
                    } else if upper == "QUIT" {
                        let _ = w.write_all(b"221 Bye\r\n").await;
                        break;
                    } else {
                        let _ = w.write_all(b"200 OK\r\n").await;
                    }
                    line.clear();
                }
            });
        }
    });

    (
        src_port,
        dst_port,
        dst_received,
        vec![src_handle, dst_handle],
    )
}

#[tokio::test]
async fn cli_fxp_positive_and_negative_non_ftp() {
    let (src_port, dst_port, received, handles) = spawn_fxp_mock_ftp_pair().await;

    let out = run_bin_json_async(
        &[
            "--json",
            "fxp",
            &format!("ftp://u:p@127.0.0.1:{src_port}/src.bin"),
            &format!("ftp://u:p@127.0.0.1:{dst_port}/dst.bin"),
        ],
        &[],
    )
    .await;
    assert_eq!(out["ok"], true);
    assert_eq!(out["bytes_transferred"], 25);
    assert_eq!(*received.lock().await, b"fxp-mock-stream-bytes-999");

    // Negative: FXP with non-FTP protocol returns UnsupportedOperation & exit 1
    let (ok, _stdout, stderr) = run_bin_async(
        &[
            "--json",
            "fxp",
            &format!("ftp://u:p@127.0.0.1:{src_port}/src.bin"),
            "sftp://u:p@127.0.0.1:2222/dst.bin",
        ],
        &[],
    )
    .await;
    assert!(!ok);
    let err_json: Value = serde_json::from_str(&stderr).expect("JSON error on stderr");
    assert_eq!(err_json["ok"], false);
    assert_eq!(err_json["error"]["kind"]["kind"], "unsupported_operation");

    for h in handles {
        h.abort();
    }
}

#[test]
fn cli_binary_favorites_and_negative_malformed_cases() {
    let tmp = std::env::temp_dir().join(format!("cli_bin_fav_{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp).unwrap();
    let store_path = tmp.join("favs.json");

    let added = run_bin_json(
        &[
            "--json",
            "favorites",
            "add",
            "--name",
            "Docker SFTP",
            "--url",
            "sftp://testuser@127.0.0.1:2222/upload",
            "--store",
            store_path.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(added["name"], "Docker SFTP");

    let list = run_bin_json(
        &[
            "--json",
            "favorites",
            "list",
            "--store",
            store_path.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["name"], "Docker SFTP");

    // Negative: bad auth against live Docker SFTP :2222
    let host = testbed_host();
    let port = sftp_port();
    let (ok_auth, _, stderr_auth) = run_bin(
        &[
            "--json",
            "--insecure-testbed",
            "connect",
            &format!("sftp://testuser:wrong_password_xyz@{host}:{port}/upload"),
        ],
        &[],
    );
    assert!(!ok_auth);
    let auth_err: Value = serde_json::from_str(&stderr_auth).expect("stderr JSON");
    assert_eq!(auth_err["ok"], false);
    assert_eq!(auth_err["error"]["kind"]["kind"], "authentication_failed");

    // Negative: malformed URL redacts embedded secret
    let (ok_url, _, stderr_url) = run_bin(
        &[
            "--json",
            "connect",
            "sftp://alice:SuperSecretLeak99@:2222/upload",
        ],
        &[],
    );
    assert!(!ok_url);
    assert!(!stderr_url.contains("SuperSecretLeak99"));
    assert!(stderr_url.contains("[REDACTED]"));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn cli_malformed_response_and_sigterm_cancellation_teardown() {
    // 1. Malformed FTP banner triggers MalformedResponse
    let bad_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_port = bad_listener.local_addr().unwrap().port();
    let bad_srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = bad_listener.accept().await {
            let _ = s.write_all(b"NOT_AN_FTP_CODE garbage\r\n").await;
        }
    });

    let (ok_mal, _, stderr_mal) = run_bin_async(
        &[
            "--json",
            "--timeout-secs",
            "3",
            "connect",
            &format!("ftp://u:p@127.0.0.1:{bad_port}/"),
        ],
        &[],
    )
    .await;
    assert!(!ok_mal);
    let mal_json: Value = serde_json::from_str(&stderr_mal).expect("malformed JSON");
    assert_eq!(mal_json["error"]["kind"]["kind"], "malformed_response");
    bad_srv.abort();

    // 2. SIGTERM cancellation against silent hanging TCP socket cleans up and exits non-zero
    let hang_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hang_port = hang_listener.local_addr().unwrap().port();
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel::<()>();
    let hang_srv = tokio::spawn(async move {
        if let Ok((_sock, _)) = hang_listener.accept().await {
            let _ = accepted_tx.send(());
            std::future::pending::<()>().await;
        }
    });

    let child = tokio::process::Command::new(CLI_BIN)
        .args([
            "--json",
            "--timeout-secs",
            "30",
            "connect",
            &format!("ftp://u:p@127.0.0.1:{hang_port}/"),
        ])
        .env("RUSMIT_KEYCHAIN_MODE", "memory")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rusmit-cli for SIGTERM test");

    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), accepted_rx).await;

    #[cfg(unix)]
    {
        if let Some(pid) = child.id() {
            let _ = tokio::process::Command::new("kill")
                .args(["-TERM", &pid.to_string()])
                .status()
                .await;
        }
    }

    let output = child.wait_with_output().await.expect("wait child");
    assert!(!output.status.success());
    let stderr_str = String::from_utf8_lossy(&output.stderr);
    if !stderr_str.trim().is_empty() {
        let parsed: Value = serde_json::from_str(&stderr_str).expect("stderr JSON on SIGTERM");
        assert_eq!(parsed["ok"], false);
        assert_eq!(parsed["error"]["kind"]["kind"], "cancelled");
    }

    hang_srv.abort();
}

#[tokio::test]
async fn cli_run_cli_in_process_against_docker_and_cleanroom_check() {
    use clap::Parser;
    use rusmit_cli::{Cli, run_cli};

    let host = testbed_host();
    let port = sftp_port();
    let cli = Cli::try_parse_from([
        "rusmit-cli",
        "--json",
        "--insecure-testbed",
        "connect",
        &format!("sftp://testuser:testpass@{host}:{port}/upload"),
    ])
    .expect("parse Cli");
    let out = run_cli(cli).expect("run_cli inside tokio::test connects to SFTP");
    let parsed: Value = serde_json::from_str(&out).expect("JSON");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["pwd"], "/upload");
}

#[tokio::test]
async fn cli_percent_decoding_preserves_ampersand_equals_plus_utf8_in_creds_and_paths() {
    let host = testbed_host();
    let port = sftp_port();
    let uid = Uuid::new_v4().simple().to_string();

    // 1. Credentials containing `&` and `=` must NOT be truncated to `testpass`
    let (ok_bad_pw, _, stderr_bad_pw) = run_bin_async(
        &[
            "--json",
            "--insecure-testbed",
            "connect",
            &format!("sftp://testuser:testpass&extra=1@{host}:{port}/upload"),
        ],
        &[],
    )
    .await;
    assert!(
        !ok_bad_pw,
        "password with &extra=1 must not truncate to testpass and succeed"
    );
    let err_json: Value = serde_json::from_str(&stderr_bad_pw).expect("JSON error on stderr");
    assert_eq!(err_json["error"]["kind"]["kind"], "authentication_failed");

    // 2. Remote paths with `&`, `=`, `+`, and UTF-8 (literal and percent-encoded) roundtrip cleanly
    let tmp_dir = std::env::temp_dir().join(format!("cli_pct_{uid}"));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let local_up = tmp_dir.join("up.txt");
    let local_dn = tmp_dir.join("dn.txt");
    let payload = b"special-chars-payload-&=+utf8";
    std::fs::write(&local_up, payload).unwrap();

    let remote_name = format!("probe&eq=1+café_{uid}.txt");
    let remote_path_literal = format!("/upload/{remote_name}");
    let remote_url_encoded = format!(
        "sftp://testuser:testpass@{host}:{port}/upload/probe%26eq%3D1%2Bcaf%C3%A9_{uid}.txt"
    );

    let put_json = run_bin_json_async(
        &[
            "--json",
            "--insecure-testbed",
            "put",
            local_up.to_str().unwrap(),
            &remote_url_encoded,
        ],
        &[],
    )
    .await;
    assert_eq!(put_json["remote"], remote_path_literal);
    assert_eq!(put_json["bytes_transferred"], payload.len() as u64);

    let get_url_literal = format!("sftp://testuser:testpass@{host}:{port}{remote_path_literal}");
    let get_json = run_bin_json_async(
        &[
            "--json",
            "--insecure-testbed",
            "get",
            &get_url_literal,
            local_dn.to_str().unwrap(),
        ],
        &[],
    )
    .await;
    assert_eq!(get_json["remote"], remote_path_literal);
    assert_eq!(std::fs::read(&local_dn).unwrap(), payload);

    // Teardown
    let factory = ProtocolConnectionFactory::new();
    let creds = ConnectionCredentials {
        protocol: ProtocolKind::Sftp,
        host,
        port,
        username: "testuser".to_string(),
        password_or_token: Some("testpass".to_string()),
        initial_path: None,
        trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
    };
    let cancel = CancellationToken::new();
    if let Ok(mut conn) = factory.open(&creds, None, &cancel).await {
        let _ = conn
            .delete(&VfsPath::parse(&remote_path_literal).unwrap(), &cancel)
            .await;
        let _ = conn.disconnect().await;
    }
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn cli_sync_bidirectional_with_relative_local_directories() {
    let uid = Uuid::new_v4().simple().to_string();
    let base = std::env::temp_dir().join(format!("cli_bisync_{uid}"));
    let left = base.join("left");
    let right = base.join("right");
    std::fs::create_dir_all(&left).unwrap();
    std::fs::create_dir_all(&right).unwrap();
    std::fs::write(left.join("from_left.txt"), b"left-data").unwrap();
    std::fs::write(right.join("from_right.txt"), b"right-data").unwrap();

    let out = tokio::process::Command::new(CLI_BIN)
        .current_dir(&base)
        .args(["--json", "sync", "./left", "./right", "--bidirectional"])
        .env("RUSMIT_KEYCHAIN_MODE", "memory")
        .output()
        .await
        .expect("spawn rusmit-cli sync --bidirectional");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "sync --bidirectional failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let parsed: Value = serde_json::from_str(&stdout).expect("valid sync JSON");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["direction"], "bidirectional");
    assert_eq!(parsed["report"]["transferred_count"], 2);
    assert_eq!(
        std::fs::read(right.join("from_left.txt")).unwrap(),
        b"left-data"
    );
    assert_eq!(
        std::fs::read(left.join("from_right.txt")).unwrap(),
        b"right-data"
    );

    let _ = std::fs::remove_dir_all(&base);
}
