use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser;
use rusmit_cli::{Cli, run_cli};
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

fn env_port(var: &str, default: u16) -> u16 {
    std::env::var(var)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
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
    cmd.args(args).env("RUSMIT_KEYCHAIN_MODE", "memory");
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
    cmd.args(args).env("RUSMIT_KEYCHAIN_MODE", "memory");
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
        "rusmit-cli {args:?} failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    serde_json::from_str(&stdout).expect("valid JSON stdout")
}

async fn run_bin_json_async(args: &[&str], envs: &[(&str, &str)]) -> Value {
    let (ok, stdout, stderr) = run_bin_async(args, envs).await;
    assert!(
        ok,
        "rusmit-cli {args:?} failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    serde_json::from_str(&stdout).expect("valid JSON stdout")
}

struct RoundtripSpec<'a> {
    global_flags: &'a [&'a str],
    envs: &'a [(&'a str, &'a str)],
    file_url: &'a str,
    list_url: Option<&'a str>,
    expected_name: &'a str,
    payload: &'a [u8],
}

fn verify_cli_put_ls_get_roundtrip(tmp_dir: &Path, tag: &str, spec: RoundtripSpec<'_>) {
    let up_path = tmp_dir.join(format!("{tag}_up.bin"));
    let down_path = tmp_dir.join(format!("{tag}_down.bin"));
    std::fs::write(&up_path, spec.payload).expect("write upload fixture");

    let mut put_args = vec!["--json"];
    put_args.extend_from_slice(spec.global_flags);
    put_args.extend_from_slice(&["put", up_path.to_str().unwrap(), spec.file_url]);
    let put_j = run_bin_json(&put_args, spec.envs);
    assert_eq!(put_j["bytes_transferred"], spec.payload.len() as u64);

    if let Some(ls_target) = spec.list_url {
        let mut ls_args = vec!["--json"];
        ls_args.extend_from_slice(spec.global_flags);
        ls_args.extend_from_slice(&["ls", ls_target]);
        let ls_j = run_bin_json(&ls_args, spec.envs);
        assert!(
            ls_j.as_array()
                .expect("ls array")
                .iter()
                .any(|n| n["name"] == spec.expected_name)
        );
    }

    let mut get_args = vec!["--json"];
    get_args.extend_from_slice(spec.global_flags);
    get_args.extend_from_slice(&["get", spec.file_url, down_path.to_str().unwrap()]);
    let get_j = run_bin_json(&get_args, spec.envs);
    assert_eq!(get_j["bytes_transferred"], spec.payload.len() as u64);
    assert_eq!(
        std::fs::read(&down_path).expect("read download"),
        spec.payload
    );
}

async fn verify_sftp_sync_and_raw(
    host: &str,
    port: u16,
    run_id: &str,
    tmp_dir: &Path,
    sftp_conn: &dyn RemoteConnection,
    cancel: &CancellationToken,
) -> String {
    let envs = [("CLI_SFTP_PW", "testpass")];
    let remote_sync_dir = format!("/upload/cli_sync_{run_id}");
    let remote_sync_url = format!("sftp://testuser@{host}:{port}{remote_sync_dir}");
    let sync_src = tmp_dir.join("sync_src");
    let sync_back = tmp_dir.join("sync_back");
    std::fs::create_dir_all(&sync_src).unwrap();
    std::fs::create_dir_all(&sync_back).unwrap();
    std::fs::write(sync_src.join("one.txt"), b"alpha").unwrap();

    sftp_conn
        .mkdir(&VfsPath::parse(&remote_sync_dir).unwrap(), None, cancel)
        .await
        .unwrap();

    let flags = [
        "--json",
        "--insecure-testbed",
        "--password-env",
        "CLI_SFTP_PW",
    ];
    let sync_up = run_bin_json(
        &[
            flags[0],
            flags[1],
            flags[2],
            flags[3],
            "sync",
            sync_src.to_str().unwrap(),
            &remote_sync_url,
        ],
        &envs,
    );
    assert_eq!(sync_up["report"]["transferred_count"], 1);

    let sync_down = run_bin_json(
        &[
            flags[0],
            flags[1],
            flags[2],
            flags[3],
            "sync",
            &remote_sync_url,
            sync_back.to_str().unwrap(),
        ],
        &envs,
    );
    assert_eq!(sync_down["report"]["transferred_count"], 1);
    assert_eq!(std::fs::read(sync_back.join("one.txt")).unwrap(), b"alpha");

    let target_root = format!("sftp://testuser@{host}:{port}/upload");
    let (raw_ok, raw_stdout, raw_stderr) = run_bin_async(
        &[
            flags[0],
            flags[1],
            flags[2],
            flags[3],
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
        assert_eq!(err_json["error"]["kind"]["kind"], "unsupported_operation");
    }
    remote_sync_dir
}

async fn verify_sftp_percent_encoding_and_in_process_cli(
    host: &str,
    port: u16,
    uid: &str,
    tmp_dir: &Path,
) -> String {
    let in_proc = Cli::try_parse_from([
        "rusmit-cli",
        "--json",
        "--insecure-testbed",
        "connect",
        &format!("sftp://testuser:testpass@{host}:{port}/upload"),
    ])
    .expect("parse Cli");
    let out = run_cli(in_proc).expect("run_cli inside tokio::test connects to SFTP");
    let parsed: Value = serde_json::from_str(&out).expect("JSON");
    assert_eq!(parsed["pwd"], "/upload");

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
    assert!(!ok_bad_pw);
    let err_json: Value = serde_json::from_str(&stderr_bad_pw).expect("JSON error");
    assert_eq!(err_json["error"]["kind"]["kind"], "authentication_failed");

    let local_up = tmp_dir.join("pct_up.txt");
    let local_dn = tmp_dir.join("pct_dn.txt");
    let payload = b"special-chars-payload-&=+utf8";
    std::fs::write(&local_up, payload).unwrap();
    let remote_path_literal = format!("/upload/probe&eq=1+café_{uid}.txt");
    let remote_url_encoded = format!(
        "sftp://testuser:testpass@{host}:{port}/upload/probe%26eq%3D1%2Bcaf%C3%A9_{uid}.txt"
    );

    let put_j = run_bin_json_async(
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
    assert_eq!(put_j["remote"], remote_path_literal);

    let get_url_literal = format!("sftp://testuser:testpass@{host}:{port}{remote_path_literal}");
    let get_j = run_bin_json_async(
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
    assert_eq!(get_j["remote"], remote_path_literal);
    assert_eq!(std::fs::read(&local_dn).unwrap(), payload);
    remote_path_literal
}

#[tokio::test]
async fn cli_docker_sftp_and_percent_encoded_full_workflow() {
    let host = testbed_host();
    let port = env_port("RUSMIT_TESTBED_SFTP_PORT", 2222);
    let run_id = Uuid::new_v4().simple().to_string();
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
    let flags = ["--insecure-testbed", "--password-env", "CLI_SFTP_PW"];

    let conn_j = run_bin_json(
        &[
            "--json",
            flags[0],
            flags[1],
            flags[2],
            "connect",
            &target_root,
        ],
        &envs,
    );
    assert_eq!(
        (conn_j["protocol"].as_str(), conn_j["pwd"].as_str()),
        (Some("sftp"), Some("/upload"))
    );

    verify_cli_put_ls_get_roundtrip(
        &tmp_dir,
        "sftp",
        RoundtripSpec {
            global_flags: &flags,
            envs: &envs,
            file_url: &target_file,
            list_url: Some(&target_root),
            expected_name: &format!("cli_sftp_{run_id}.bin"),
            payload: &payload,
        },
    );

    let local_resumed = tmp_dir.join("resumed.bin");
    std::fs::write(&local_resumed, &payload[..16 * 1024]).unwrap();
    let get_res = run_bin_json(
        &[
            "--json",
            flags[0],
            flags[1],
            flags[2],
            "get",
            &target_file,
            local_resumed.to_str().unwrap(),
            "--resume",
        ],
        &envs,
    );
    assert_eq!(get_res["resumed_from"], 16 * 1024);
    assert_eq!(get_res["sha256"], expected_sha);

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
    let mut sftp_conn = ProtocolConnectionFactory::new()
        .open(&sftp_creds, None, &cancel)
        .await
        .unwrap();
    let remote_sync_dir =
        verify_sftp_sync_and_raw(&host, port, &run_id, &tmp_dir, &*sftp_conn, &cancel).await;
    let pct_remote =
        verify_sftp_percent_encoding_and_in_process_cli(&host, port, &run_id, &tmp_dir).await;

    for p in [&remote_file, &remote_sync_dir, &pct_remote] {
        let _ = sftp_conn.delete(&VfsPath::parse(p).unwrap(), &cancel).await;
    }
    let _ = sftp_conn.disconnect().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

async fn exercise_ftps_and_webdav_cli(
    host: &str,
    uid: &str,
    tmp_dir: &Path,
    cancel: &CancellationToken,
) {
    let f_port = env_port("RUSMIT_TESTBED_FTPS_PORT", 2121);
    let fp = ftps_cert_sha256_fp();
    let ftps_name = format!("cli_ftps_{uid}.txt");
    let ftps_file = format!("/{ftps_name}");
    let ftps_root = format!("ftp+tls://testuser@{host}:{f_port}/");
    let ftps_url = format!("ftp+tls://testuser@{host}:{f_port}{ftps_file}");
    let ftps_envs = [("CLI_FTPS_PW", "testpass")];
    let ftps_flags = ["--pinned-fp", fp.as_str(), "--password-env", "CLI_FTPS_PW"];

    let conn_j = run_bin_json(
        &[
            "--json",
            ftps_flags[0],
            ftps_flags[1],
            ftps_flags[2],
            ftps_flags[3],
            "connect",
            &ftps_root,
        ],
        &ftps_envs,
    );
    assert_eq!(conn_j["protocol"], "ftp_explicit_tls");

    let raw_j = run_bin_json(
        &[
            "--json",
            ftps_flags[0],
            ftps_flags[1],
            ftps_flags[2],
            ftps_flags[3],
            "raw",
            &ftps_root,
            "FEAT",
        ],
        &ftps_envs,
    );
    assert!(raw_j["response"].as_str().unwrap_or("").contains("211"));

    verify_cli_put_ls_get_roundtrip(
        tmp_dir,
        "ftps",
        RoundtripSpec {
            global_flags: &ftps_flags,
            envs: &ftps_envs,
            file_url: &ftps_url,
            list_url: Some(&ftps_root),
            expected_name: &ftps_name,
            payload: b"ftps-cli-payload-12345",
        },
    );

    let d_port = env_port("RUSMIT_TESTBED_WEBDAV_PORT", 8080);
    let dav_name = format!("cli_dav_{uid}.txt");
    let dav_file = format!("/dav/{dav_name}");
    let dav_envs = [("CLI_DAV_PW", "testpass")];
    verify_cli_put_ls_get_roundtrip(
        tmp_dir,
        "dav",
        RoundtripSpec {
            global_flags: &["--password-env", "CLI_DAV_PW"],
            envs: &dav_envs,
            file_url: &format!("webdav://testuser@{host}:{d_port}{dav_file}"),
            list_url: Some(&format!("webdav://testuser@{host}:{d_port}/dav")),
            expected_name: &dav_name,
            payload: b"webdav-cli-body",
        },
    );

    let factory = ProtocolConnectionFactory::new();
    let ftps_creds = ConnectionCredentials {
        protocol: ProtocolKind::FtpExplicitTls,
        host: host.to_string(),
        port: f_port,
        username: "testuser".to_string(),
        password_or_token: Some("testpass".to_string()),
        initial_path: None,
        trust_policy: TlsTrustPolicy::allow_fingerprint(fp),
    };
    if let Ok(mut c) = factory.open(&ftps_creds, None, cancel).await {
        let _ = c.delete(&VfsPath::parse(&ftps_file).unwrap(), cancel).await;
        let _ = c.disconnect().await;
    }
    let dav_creds = ConnectionCredentials {
        protocol: ProtocolKind::WebDav,
        host: host.to_string(),
        port: d_port,
        username: "testuser".to_string(),
        password_or_token: Some("testpass".to_string()),
        initial_path: Some(VfsPath::parse("/dav").unwrap()),
        trust_policy: TlsTrustPolicy::default(),
    };
    if let Ok(mut c) = factory.open(&dav_creds, None, cancel).await {
        let _ = c.delete(&VfsPath::parse(&dav_file).unwrap(), cancel).await;
        let _ = c.disconnect().await;
    }
}

#[tokio::test]
async fn cli_docker_ftps_minio_webdav_and_azurite_workflows() {
    let host = testbed_host();
    let uid = Uuid::new_v4().simple().to_string();
    let cancel = CancellationToken::new();
    let tmp_dir = std::env::temp_dir().join(format!("cli_obj_{uid}"));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    exercise_ftps_and_webdav_cli(&host, &uid, &tmp_dir, &cancel).await;

    let m_port = env_port("RUSMIT_TESTBED_MINIO_PORT", 9000);
    let bucket = format!("cli-s3-{uid}");
    let mut s3_conn = S3Connection::new().with_options(ConnectionOptions {
        insecure_testbed: true,
        ..ConnectionOptions::default()
    });
    s3_conn
        .connect(
            &ConnectionCredentials {
                protocol: ProtocolKind::S3,
                host: host.clone(),
                port: m_port,
                username: "minioadmin".to_string(),
                password_or_token: Some("minioadmin".to_string()),
                initial_path: None,
                trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
            },
            &cancel,
        )
        .await
        .unwrap();
    let bucket_path = VfsPath::parse(&format!("/{bucket}")).unwrap();
    s3_conn.mkdir(&bucket_path, None, &cancel).await.unwrap();

    verify_cli_put_ls_get_roundtrip(
        &tmp_dir,
        "s3",
        RoundtripSpec {
            global_flags: &["--insecure-testbed", "--password-env", "CLI_S3_PW"],
            envs: &[("CLI_S3_PW", "minioadmin")],
            file_url: &format!("s3://minioadmin@{host}:{m_port}/{bucket}/hello.txt"),
            list_url: Some(&format!("s3://minioadmin@{host}:{m_port}/{bucket}")),
            expected_name: "hello.txt",
            payload: b"minio-cli-body",
        },
    );
    let _ = s3_conn
        .delete(
            &VfsPath::parse(&format!("/{bucket}/hello.txt")).unwrap(),
            &cancel,
        )
        .await;
    let _ = s3_conn.delete(&bucket_path, &cancel).await;
    let _ = s3_conn.disconnect().await;

    let a_port = env_port("RUSMIT_TESTBED_AZURITE_PORT", 10000);
    let container = format!("cliaz{uid}");
    let mut az_conn = AzureConnection::new().with_options(ConnectionOptions {
        insecure_testbed: true,
        ..ConnectionOptions::default()
    });
    az_conn
        .connect(
            &ConnectionCredentials {
                protocol: ProtocolKind::Azure,
                host: host.clone(),
                port: a_port,
                username: DEFAULT_AZURITE_ACCOUNT.to_string(),
                password_or_token: Some(DEFAULT_AZURITE_KEY.to_string()),
                initial_path: None,
                trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
            },
            &cancel,
        )
        .await
        .unwrap();
    let container_path = VfsPath::parse(&format!("/{container}")).unwrap();
    az_conn.mkdir(&container_path, None, &cancel).await.unwrap();

    verify_cli_put_ls_get_roundtrip(
        &tmp_dir,
        "az",
        RoundtripSpec {
            global_flags: &["--insecure-testbed", "--password-env", "CLI_AZ_KEY"],
            envs: &[("CLI_AZ_KEY", DEFAULT_AZURITE_KEY)],
            file_url: &format!(
                "azure://{DEFAULT_AZURITE_ACCOUNT}@{host}:{a_port}/{container}/blob.txt"
            ),
            list_url: None,
            expected_name: "blob.txt",
            payload: b"azurite-cli-body",
        },
    );
    let _ = az_conn.delete(&container_path, &cancel).await;
    let _ = az_conn.disconnect().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
    assert!(!tmp_dir.exists());
}

#[derive(Clone, Default)]
struct MockRestDriveState {
    _files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

fn build_mock_cloud_router() -> Router {
    Router::new()
        .route(
            "/b2api/v2/b2_authorize_account",
            get(|State(_): State<MockRestDriveState>, req: axum::http::Request<axum::body::Body>| async move {
                let host = req.headers().get("host").and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1");
                let base = format!("http://{host}");
                Json(json!({
                    "accountId": "acct-1", "authorizationToken": "b2_tok_1",
                    "apiUrl": base, "downloadUrl": base,
                    "recommendedPartSize": 5242880, "absoluteMinimumPartSize": 5242880
                }))
            }),
        )
        .route(
            "/b2api/v2/b2_list_buckets",
            post(|| async {
                Json(json!({ "buckets": [{ "bucketId": "b1", "bucketName": "cli-b2-bucket", "bucketType": "allPublic" }] }))
            }),
        )
        .route(
            "/auth/v1.0",
            get(|req: axum::http::Request<axum::body::Body>| async move {
                let host = req.headers().get("host").and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1");
                (
                    StatusCode::OK,
                    [("x-storage-url", format!("http://{host}/v1/AUTH_test")), ("x-auth-token", "sw_tok_1".into())],
                    "",
                )
            }),
        )
        .route(
            "/v1/AUTH_test",
            get(|| async { Json(json!([{ "name": "cli-swift-container", "count": 0, "bytes": 0 }])) }),
        )
        .route(
            "/drive/v3/files",
            get(|| async {
                Json(json!({ "files": [{ "id": "f1", "name": "gdrive-doc.txt", "mimeType": "text/plain", "size": "15" }] }))
            }),
        )
        .route("/drive/v3/drives", get(|| async { Json(json!({ "drives": [] })) }))
        .route(
            "/2/files/list_folder",
            post(|| async {
                Json(json!({
                    "entries": [{ ".tag": "file", "name": "dbx-note.txt", "path_display": "/dbx-note.txt", "size": 12 }],
                    "cursor": "c1", "has_more": false
                }))
            }),
        )
        .route(
            "/2.0/folders/{id}/items",
            get(|AxumPath(_id): AxumPath<String>| async {
                Json(json!({ "total_count": 1, "entries": [{ "id": "bf1", "type": "file", "name": "box-item.txt", "size": 8 }] }))
            }),
        )
        .route("/v1.0/me/drive/root", get(|| async { Json(json!({ "id": "root", "name": "root", "folder": {} })) }))
        .route(
            "/v1.0/me/drive/root/children",
            get(|| async { Json(json!({ "value": [{ "id": "od1", "name": "onedrive-item.txt", "size": 21 }] })) }),
        )
        .with_state(MockRestDriveState::default())
}

fn common_ftp_reply(upper: &str) -> Option<&'static [u8]> {
    if upper.starts_with("USER ") {
        Some(b"331 Password required\r\n")
    } else if upper.starts_with("PASS ") {
        Some(b"230 Logged in\r\n")
    } else if upper == "FEAT" {
        Some(b"211-Features:\r\n UTF8\r\n SIZE\r\n211 End\r\n")
    } else if upper == "SYST" {
        Some(b"215 UNIX Type: L8\r\n")
    } else if upper.starts_with("TYPE ") || upper == "OPTS UTF8 ON" {
        Some(b"200 OK\r\n")
    } else if upper == "PWD" {
        Some(b"257 \"/\" is current\r\n")
    } else {
        None
    }
}

fn parse_ftp_port_target(rest: &str) -> Option<String> {
    let nums: Vec<u16> = rest
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    if nums.len() != 6 {
        return None;
    }
    let p = (nums[4] << 8) | nums[5];
    Some(format!(
        "{}.{}.{}.{}:{p}",
        nums[0], nums[1], nums[2], nums[3]
    ))
}

async fn serve_fxp_src_session(socket: TcpStream, payload: Vec<u8>) {
    let (r, mut w) = socket.into_split();
    let mut reader = BufReader::new(r);
    let _ = w.write_all(b"220 Src FTP ready\r\n").await;
    let mut port_target: Option<String> = None;
    let mut line = String::new();
    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
        let cmd = line.trim();
        let upper = cmd.to_ascii_uppercase();
        if let Some(reply) = common_ftp_reply(&upper) {
            let _ = w.write_all(reply).await;
        } else if let Some(rest) = cmd.strip_prefix("PORT ") {
            port_target = parse_ftp_port_target(rest);
            let msg: &[u8] = if port_target.is_some() {
                b"200 PORT ok\r\n"
            } else {
                b"501 Bad PORT\r\n"
            };
            let _ = w.write_all(msg).await;
        } else if upper.starts_with("RETR ") {
            send_fxp_retr_payload(&mut w, port_target.as_deref(), &payload).await;
        } else if upper == "QUIT" {
            let _ = w.write_all(b"221 Bye\r\n").await;
            break;
        } else {
            let _ = w.write_all(b"200 OK\r\n").await;
        }
        line.clear();
    }
}

async fn send_fxp_retr_payload(
    w: &mut tokio::net::tcp::OwnedWriteHalf,
    target: Option<&str>,
    payload: &[u8],
) {
    let Some(addr) = target else {
        let _ = w.write_all(b"425 No data target\r\n").await;
        return;
    };
    let _ = w.write_all(b"150 Opening data connection\r\n").await;
    if let Ok(mut ds) = TcpStream::connect(addr).await {
        let _ = ds.write_all(payload).await;
        let _ = ds.shutdown().await;
    }
    let _ = w.write_all(b"226 Transfer complete\r\n").await;
}

async fn serve_fxp_dst_session(socket: TcpStream, sink: Arc<Mutex<Vec<u8>>>) {
    let (r, mut w) = socket.into_split();
    let mut reader = BufReader::new(r);
    let _ = w.write_all(b"220 Dst FTP ready\r\n").await;
    let mut data_listener: Option<TcpListener> = None;
    let mut line = String::new();
    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
        let upper = line.trim().to_ascii_uppercase();
        if let Some(reply) = common_ftp_reply(&upper) {
            let _ = w.write_all(reply).await;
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
            receive_fxp_stor_payload(&mut w, data_listener.take(), &sink).await;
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
}

async fn receive_fxp_stor_payload(
    w: &mut tokio::net::tcp::OwnedWriteHalf,
    listener: Option<TcpListener>,
    sink: &Arc<Mutex<Vec<u8>>>,
) {
    let Some(dl) = listener else {
        let _ = w.write_all(b"425 No PASV\r\n").await;
        return;
    };
    let _ = w.write_all(b"150 Ready for STOR\r\n").await;
    if let Ok((mut ds, _)) = dl.accept().await {
        let mut buf = Vec::new();
        let _ = ds.read_to_end(&mut buf).await;
        *sink.lock().await = buf;
    }
    let _ = w.write_all(b"226 STOR complete\r\n").await;
}

async fn spawn_fxp_mock_ftp_pair() -> (
    u16,
    u16,
    Arc<Mutex<Vec<u8>>>,
    Vec<tokio::task::JoinHandle<()>>,
) {
    let dst_received = Arc::new(Mutex::new(Vec::new()));
    let src_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let src_port = src_listener.local_addr().unwrap().port();
    let src_handle = tokio::spawn(async move {
        while let Ok((socket, _)) = src_listener.accept().await {
            tokio::spawn(serve_fxp_src_session(
                socket,
                b"fxp-mock-stream-bytes-999".to_vec(),
            ));
        }
    });

    let dst_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dst_port = dst_listener.local_addr().unwrap().port();
    let dst_clone = Arc::clone(&dst_received);
    let dst_handle = tokio::spawn(async move {
        while let Ok((socket, _)) = dst_listener.accept().await {
            tokio::spawn(serve_fxp_dst_session(socket, Arc::clone(&dst_clone)));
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
async fn cli_mock_b2_swift_oauth_drives_and_fxp_workflows() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let axum_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, build_mock_cloud_router()).await;
    });
    let envs = [("CLI_DRIVE_TOK", "tok_test_123")];

    for (url, use_env, expected_first) in [
        (
            format!("b2://key1:app1@127.0.0.1:{port}/"),
            false,
            "cli-b2-bucket",
        ),
        (
            format!("swift://swuser:swpass@127.0.0.1:{port}/"),
            false,
            "cli-swift-container",
        ),
        (
            format!("gdrive://user@127.0.0.1:{port}/"),
            true,
            "gdrive-doc.txt",
        ),
        (
            format!("dropbox://user@127.0.0.1:{port}/"),
            true,
            "dbx-note.txt",
        ),
        (
            format!("box://user@127.0.0.1:{port}/"),
            true,
            "box-item.txt",
        ),
        (
            format!("onedrive://user@127.0.0.1:{port}/"),
            true,
            "onedrive-item.txt",
        ),
    ] {
        let ls_j = if use_env {
            run_bin_json_async(
                &[
                    "--json",
                    "--insecure-testbed",
                    "--password-env",
                    "CLI_DRIVE_TOK",
                    "ls",
                    &url,
                ],
                &envs,
            )
            .await
        } else {
            run_bin_json_async(&["--json", "--insecure-testbed", "ls", &url], &envs).await
        };
        assert_eq!(ls_j[0]["name"], expected_first);
    }
    axum_handle.abort();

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
    assert_eq!(out["bytes_transferred"], 25);
    assert_eq!(*received.lock().await, b"fxp-mock-stream-bytes-999");

    let (ok, _, stderr) = run_bin_async(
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
    let err_j: Value = serde_json::from_str(&stderr).expect("JSON error");
    assert_eq!(err_j["error"]["kind"]["kind"], "unsupported_operation");
    for h in handles {
        h.abort();
    }
}

async fn verify_malformed_banner_and_sigterm() {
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
    let mal_j: Value = serde_json::from_str(&stderr_mal).expect("malformed JSON");
    assert_eq!(mal_j["error"]["kind"]["kind"], "malformed_response");
    bad_srv.abort();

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
        .expect("spawn rusmit-cli");
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), accepted_rx).await;
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        let _ = tokio::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .await;
    }
    let output = child.wait_with_output().await.expect("wait child");
    assert!(!output.status.success());
    hang_srv.abort();
}

#[tokio::test]
async fn cli_favorites_bidirectional_sync_and_negative_exit_codes() {
    let uid = Uuid::new_v4().simple().to_string();
    let base = std::env::temp_dir().join(format!("cli_wf_{uid}"));
    let left = base.join("left");
    let right = base.join("right");
    std::fs::create_dir_all(&left).unwrap();
    std::fs::create_dir_all(&right).unwrap();
    std::fs::write(left.join("from_left.txt"), b"left-data").unwrap();
    std::fs::write(right.join("from_right.txt"), b"right-data").unwrap();

    let store_path = base.join("favs.json");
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

    let bi_out = tokio::process::Command::new(CLI_BIN)
        .current_dir(&base)
        .args(["--json", "sync", "./left", "./right", "--bidirectional"])
        .env("RUSMIT_KEYCHAIN_MODE", "memory")
        .output()
        .await
        .expect("bi sync");
    assert!(bi_out.status.success());
    let bi_j: Value = serde_json::from_slice(&bi_out.stdout).unwrap();
    assert_eq!(bi_j["report"]["transferred_count"], 2);

    let host = testbed_host();
    let port = env_port("RUSMIT_TESTBED_SFTP_PORT", 2222);
    let (ok_auth, _, stderr_auth) = run_bin(
        &[
            "--json",
            "--insecure-testbed",
            "connect",
            &format!("sftp://testuser:wrong_pw@{host}:{port}/upload"),
        ],
        &[],
    );
    assert!(!ok_auth);
    let auth_err: Value = serde_json::from_str(&stderr_auth).unwrap();
    assert_eq!(auth_err["error"]["kind"]["kind"], "authentication_failed");

    let (ok_url, _, stderr_url) = run_bin(
        &[
            "--json",
            "connect",
            "sftp://alice:SuperSecretLeak99@:2222/upload",
        ],
        &[],
    );
    assert!(
        !ok_url && !stderr_url.contains("SuperSecretLeak99") && stderr_url.contains("[REDACTED]")
    );

    verify_malformed_banner_and_sigterm().await;
    let _ = std::fs::remove_dir_all(&base);
}
