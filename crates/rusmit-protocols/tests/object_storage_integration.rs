use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post, put};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::Utc;
use futures::FutureExt;
use rusmit_core::{CancellationToken, ErrorKind, ProgressSnapshot, TlsTrustPolicy, TranscriptSink};
use rusmit_protocols::azure::{AzureConnection, AzureStorageMode};
use rusmit_protocols::b2::B2Connection;
use rusmit_protocols::connection::{
    ConnectionCredentials, ConnectionOptions, ProgressCallback, RemoteConnection,
    StreamingRemoteConnection, TransferRequest,
};
use rusmit_protocols::protocol::ProtocolKind;
use rusmit_protocols::rest::RestRateLimitPolicy;
use rusmit_protocols::s3::{
    AwsCredentialsLoader, MIN_S3_PART_SIZE, S3Connection, S3IamConnection, SigV4Signer,
};
use rusmit_protocols::swift::{SwiftAuthMode, SwiftConnection};
use rusmit_vfs::{FilePermissions, NodeKind, VfsPath};
use serde::Deserialize;
use serde_json::json;
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::Sha256;
use std::collections::{BTreeMap, HashMap};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, ReadBuf};
use tokio::net::TcpListener;
use uuid::Uuid;

const DEFAULT_AZURITE_ACCOUNT: &str = "devstoreaccount1";
const DEFAULT_AZURITE_KEY: &str =
    "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";

fn minio_creds(user: &str, pass: &str) -> ConnectionCredentials {
    let host = std::env::var("RUSMIT_TESTBED_HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let port = std::env::var("RUSMIT_TESTBED_MINIO_PORT")
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(9000);
    ConnectionCredentials {
        protocol: ProtocolKind::S3,
        host,
        port,
        username: user.to_string(),
        password_or_token: Some(pass.to_string()),
        initial_path: None,
        trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
    }
}

fn azurite_creds(account: &str, key: &str) -> ConnectionCredentials {
    let host = std::env::var("RUSMIT_TESTBED_HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let port = std::env::var("RUSMIT_TESTBED_AZURITE_PORT")
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(10000);
    ConnectionCredentials {
        protocol: ProtocolKind::Azure,
        host,
        port,
        username: account.to_string(),
        password_or_token: Some(key.to_string()),
        initial_path: None,
        trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
    }
}

async fn spawn_axum_server(app: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral loopback port");
    let addr = listener.local_addr().expect("local addr");
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve axum mock");
    });
    (format!("http://{addr}"), handle)
}

async fn list_minio_multipart_uploads(
    base_url: &str,
    bucket: &str,
    access_key: &str,
    secret_key: &str,
) -> String {
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");
    let parsed = url::Url::parse(base_url).expect("url");
    let host_hdr = format!(
        "{}:{}",
        parsed.host_str().unwrap(),
        parsed.port().unwrap_or(9000)
    );
    let canonical_uri = format!("/{bucket}");
    let query = vec![("uploads".to_string(), String::new())];
    let payload_hash = hex::encode(Sha256::digest(b""));
    let signed = SigV4Signer::sign_request(
        "GET",
        &canonical_uri,
        &query,
        &BTreeMap::new(),
        &host_hdr,
        &payload_hash,
        access_key,
        secret_key,
        None,
        "us-east-1",
        "s3",
        Utc::now(),
    );
    let url = format!("{base_url}/{bucket}?uploads=");
    let resp = client
        .get(&url)
        .header("Host", &host_hdr)
        .header("x-amz-date", &signed.amz_date)
        .header("x-amz-content-sha256", &signed.payload_hash)
        .header("Authorization", &signed.authorization)
        .send()
        .await
        .expect("list multipart uploads");
    assert!(
        resp.status().is_success(),
        "uploads list status {}",
        resp.status()
    );
    resp.text().await.expect("uploads body")
}

struct CancellingChunkReader {
    chunks: Vec<Vec<u8>>,
    idx: usize,
    offset_in_chunk: usize,
    cancel_after_chunks: usize,
    token: CancellationToken,
}

impl AsyncRead for CancellingChunkReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.idx >= self.cancel_after_chunks {
            self.token.cancel();
            return Poll::Pending;
        }
        if self.idx >= self.chunks.len() {
            return Poll::Ready(Ok(()));
        }
        let chunk_len = {
            let chunk = &self.chunks[self.idx];
            let remaining = &chunk[self.offset_in_chunk..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            let len = chunk.len();
            self.offset_in_chunk += to_copy;
            len
        };
        if self.offset_in_chunk >= chunk_len {
            self.idx += 1;
            self.offset_in_chunk = 0;
        }
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn s3_live_minio_positive_negative_cancel_and_teardown() {
    let cancel = CancellationToken::new();
    let bucket = format!("s3-int-{}", Uuid::new_v4().simple());
    let bucket_path = VfsPath::parse(&format!("/{bucket}")).expect("bucket path");

    let transcript = TranscriptSink::new("s3-minio-test", 64);
    let mut conn = S3Connection::new()
        .with_part_size(MIN_S3_PART_SIZE)
        .expect("5 MiB part size")
        .with_transcript(transcript.clone());

    // Negative: bad secret key fails closed with AuthenticationFailed
    let bad_creds = minio_creds("minioadmin", "wrong-secret-key-999");
    let mut bad_conn = S3Connection::new();
    let auth_err = bad_conn
        .connect(&bad_creds, &cancel)
        .await
        .expect_err("wrong MinIO secret must fail");
    assert_eq!(auth_err.kind, ErrorKind::AuthenticationFailed);

    // Connect valid MinIO credentials
    let creds = minio_creds("minioadmin", "minioadmin");
    conn.connect(&creds, &cancel)
        .await
        .expect("MinIO connect succeeds");
    assert_eq!(conn.pwd(&cancel).await.unwrap(), VfsPath::root());

    let test_result = std::panic::AssertUnwindSafe(async {
        // Positive: create bucket & subfolder marker
        conn.mkdir(&bucket_path, None, &cancel)
            .await
            .expect("create MinIO bucket");
        let folder_path = bucket_path.join("docs").unwrap();
        conn.mkdir(&folder_path, None, &cancel)
            .await
            .expect("create folder marker");

        // Small single-PUT upload
        let small_path = folder_path.join("hello world.txt").unwrap();
        let small_payload = b"rusmit S3 single PUT payload";
        let small_req = TransferRequest {
            remote_path: small_path.clone(),
            byte_offset: 0,
            total_size: Some(small_payload.len() as u64),
            gzipped: false,
        };
        let written = conn
            .upload(&small_req, small_payload, &cancel)
            .await
            .expect("small upload");
        assert_eq!(written, small_payload.len() as u64);

        // Multipart >= 5 MiB streaming upload (6 MiB total -> 5 MiB + 1 MiB parts)
        let large_path = bucket_path.join("big-blob.bin").unwrap();
        let large_size = 6 * 1024 * 1024usize;
        let large_payload: Vec<u8> = (0..large_size).map(|i| (i % 251) as u8).collect();
        let progress_bytes = Arc::new(AtomicUsize::new(0));
        let pb_clone = Arc::clone(&progress_bytes);
        let progress_cb: ProgressCallback = Arc::new(move |snap: ProgressSnapshot| {
            pb_clone.store(snap.bytes_transferred as usize, Ordering::SeqCst);
        });
        let large_req = TransferRequest {
            remote_path: large_path.clone(),
            byte_offset: 0,
            total_size: Some(large_size as u64),
            gzipped: false,
        };
        let mut cursor = std::io::Cursor::new(large_payload.clone());
        let mp_written = conn
            .upload_stream(&large_req, &mut cursor, Some(&progress_cb), &cancel)
            .await
            .expect("multipart upload_stream >= 5 MiB");
        assert_eq!(mp_written, large_size as u64);
        assert_eq!(progress_bytes.load(Ordering::SeqCst), large_size);

        // List bucket root and verify folder + file
        let root_entries = conn
            .list_dir(&bucket_path, &cancel)
            .await
            .expect("list bucket");
        assert!(
            root_entries
                .iter()
                .any(|n| n.name == "docs" && n.kind == NodeKind::Folder)
        );
        assert!(
            root_entries
                .iter()
                .any(|n| n.name == "big-blob.bin" && n.size_bytes == large_size as u64)
        );

        // Stat & change_dir
        let st = conn.stat(&large_path, &cancel).await.expect("stat large");
        assert_eq!(st.size_bytes, large_size as u64);
        conn.change_dir(&folder_path, &cancel)
            .await
            .expect("cd docs");
        assert_eq!(conn.pwd(&cancel).await.unwrap(), folder_path);

        // Download full + Range offset
        let dl_full = conn
            .download(&large_req, &cancel)
            .await
            .expect("download large");
        assert_eq!(dl_full, large_payload);

        let range_req = TransferRequest {
            remote_path: small_path.clone(),
            byte_offset: 12,
            total_size: None,
            gzipped: false,
        };
        let mut range_sink = Vec::new();
        conn.download_stream(&range_req, &mut range_sink, None, &cancel)
            .await
            .expect("range download_stream");
        assert_eq!(range_sink, &small_payload[12..]);

        // Presigned URL fetch without auth headers
        let presigned = conn
            .generate_signed_url(&small_path, 300)
            .await
            .expect("presign URL");
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let fetched = http.get(&presigned).send().await.expect("GET presigned");
        assert_eq!(fetched.status(), StatusCode::OK);
        assert_eq!(fetched.bytes().await.unwrap().as_ref(), small_payload);

        // Remote copy + move + ACL
        conn.remote_copy(&small_path, &bucket_path, "copied.txt", &cancel)
            .await
            .expect("remote_copy");
        let copied_path = bucket_path.join("copied.txt").unwrap();
        assert_eq!(
            conn.stat(&copied_path, &cancel).await.unwrap().size_bytes,
            small_payload.len() as u64
        );

        let moved_path = bucket_path.join("moved.txt").unwrap();
        conn.move_node(&copied_path, &bucket_path, "moved.txt", &cancel)
            .await
            .expect("move_node");
        assert_eq!(
            conn.stat(&copied_path, &cancel).await.unwrap_err().kind,
            ErrorKind::NotFound
        );
        match conn
            .change_attributes(
                &moved_path,
                &FilePermissions {
                    s3_acl: Some("public-read".to_string()),
                    ..Default::default()
                },
                &cancel,
            )
            .await
        {
            Ok(()) => {}
            Err(e) if e.kind == ErrorKind::UnsupportedOperation => {
                // MinIO returns 501 NotImplemented for per-object canned ACLs unless configured
            }
            Err(e) => panic!("unexpected ACL error on MinIO: {e:?}"),
        }

        // Negative: missing key returns NotFound
        let missing_err = conn
            .stat(&bucket_path.join("does-not-exist.txt").unwrap(), &cancel)
            .await
            .expect_err("missing object");
        assert_eq!(missing_err.kind, ErrorKind::NotFound);

        // Cancellation: mid-multipart upload cancels AND calls AbortMultipartUpload
        let cancel_token = CancellationToken::new();
        let part1 = vec![0xABu8; MIN_S3_PART_SIZE as usize];
        let part2 = vec![0xCDu8; MIN_S3_PART_SIZE as usize];
        let mut reader = CancellingChunkReader {
            chunks: vec![part1, part2],
            idx: 0,
            offset_in_chunk: 0,
            cancel_after_chunks: 2,
            token: cancel_token.clone(),
        };
        let abort_path = bucket_path.join("aborted-mp.bin").unwrap();
        let abort_req = TransferRequest {
            remote_path: abort_path,
            byte_offset: 0,
            total_size: Some(2 * MIN_S3_PART_SIZE),
            gzipped: false,
        };
        let abort_err = conn
            .upload_stream(&abort_req, &mut reader, None, &cancel_token)
            .await
            .expect_err("cancelled multipart upload must fail");
        assert_eq!(abort_err.kind, ErrorKind::Cancelled);

        let base_url = format!("http://{}:{}", creds.host, creds.port);
        let uploads_xml =
            list_minio_multipart_uploads(&base_url, &bucket, "minioadmin", "minioadmin").await;
        assert!(
            !uploads_xml.contains("<UploadId>"),
            "AbortMultipartUpload must clean up active uploads, found: {uploads_xml}"
        );

        // Transcript redaction check
        for entry in transcript.snapshot() {
            assert!(!entry.text.contains("minioadmin\n"));
            assert!(!entry.text.contains("AWS4-HMAC-SHA256 Credential="));
        }

        conn.keep_alive(&cancel).await.expect("keep_alive");
    })
    .catch_unwind()
    .await;

    // Teardown: delete prefix + objects + bucket unconditionally
    let _ = conn
        .delete(&bucket_path.join("docs").unwrap(), &cancel)
        .await;
    let _ = conn
        .delete(&bucket_path.join("big-blob.bin").unwrap(), &cancel)
        .await;
    let _ = conn
        .delete(&bucket_path.join("moved.txt").unwrap(), &cancel)
        .await;
    let _ = conn.delete(&bucket_path, &cancel).await;
    let _ = conn.disconnect().await;

    if let Err(payload) = test_result {
        std::panic::resume_unwind(payload);
    }
}

#[derive(Clone, Default)]
struct StsS3MockState {
    seen_security_tokens: Arc<Mutex<Vec<String>>>,
    seen_acls: Arc<Mutex<Vec<String>>>,
    malformed_xml: Arc<AtomicBool>,
}

#[tokio::test]
async fn s3_iam_sts_and_malformed_xml_scenarios() {
    let state = StsS3MockState::default();
    let app = Router::new()
        .route(
            "/{bucket}/{*key}",
            put({
                let st = state.clone();
                move |headers: HeaderMap| {
                    let st = st.clone();
                    async move {
                        if let Some(acl) = headers.get("x-amz-acl").and_then(|v| v.to_str().ok()) {
                            st.seen_acls.lock().unwrap().push(acl.to_string());
                        }
                        StatusCode::OK.into_response()
                    }
                }
            }),
        )
        .route(
            "/",
            post({
                let st = state.clone();
                move |body: Bytes| {
                    let st = st.clone();
                    async move {
                        let text = String::from_utf8_lossy(&body);
                        if text.contains("Action=AssumeRole") {
                            if text.contains("RoleArn=arn%3Aaws%3Aiam%3A%3A123456789012%3Arole%2FDeny") {
                                return (
                                    StatusCode::FORBIDDEN,
                                    "<ErrorResponse><Error><Code>AccessDenied</Code><Message>not authorized</Message></Error></ErrorResponse>",
                                )
                                    .into_response();
                            }
                            if st.malformed_xml.load(Ordering::SeqCst) {
                                return (StatusCode::OK, "<AssumeRoleResponse><Truncated").into_response();
                            }
                            return (
                                StatusCode::OK,
                                r#"<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult>
    <Credentials>
      <AccessKeyId>ASIATEMPKEY123</AccessKeyId>
      <SecretAccessKey>TempSecretKey456</SecretAccessKey>
      <SessionToken>StsSessionToken789</SessionToken>
      <Expiration>2026-12-06T00:00:00Z</Expiration>
    </Credentials>
  </AssumeRoleResult>
</AssumeRoleResponse>"#,
                            )
                                .into_response();
                        }
                        (StatusCode::BAD_REQUEST, "bad request").into_response()
                    }
                }
            })
            .get({
                let st = state.clone();
                move |headers: HeaderMap| {
                    let st = st.clone();
                    async move {
                        if let Some(tok) = headers.get("x-amz-security-token").and_then(|v| v.to_str().ok()) {
                            st.seen_security_tokens.lock().unwrap().push(tok.to_string());
                        }
                        if st.malformed_xml.load(Ordering::SeqCst) {
                            return (StatusCode::OK, "<ListAllMyBucketsResult><Bad").into_response();
                        }
                        (
                            StatusCode::OK,
                            r#"<ListAllMyBucketsResult><Buckets><Bucket><Name>iam-bucket</Name></Bucket></Buckets></ListAllMyBucketsResult>"#,
                        )
                            .into_response()
                    }
                }
            }),
        );

    let (base_url, handle) = spawn_axum_server(app).await;
    let cancel = CancellationToken::new();

    // Positive: STS AssumeRole + S3IamConnection forwarding X-Amz-Security-Token
    let temp = S3IamConnection::assume_role(
        &base_url,
        "arn:aws:iam::123456789012:role/RusmitSync",
        "test-sess",
        "AKIABASE",
        "SECRETBASE",
        "us-east-1",
        &TlsTrustPolicy::InsecureTestbedOnly,
        &cancel,
    )
    .await
    .expect("STS assume_role");
    assert_eq!(temp.access_key_id, "ASIATEMPKEY123");
    assert_eq!(temp.session_token, "StsSessionToken789");

    let mut iam_conn = S3IamConnection::new()
        .with_sts_config(
            &base_url,
            "arn:aws:iam::123456789012:role/RusmitSync",
            "test-sess",
            "us-east-1",
        )
        .expect("sts config");
    let creds = ConnectionCredentials {
        protocol: ProtocolKind::S3IamRole,
        host: base_url.clone(),
        port: 0,
        username: "AKIABASE".to_string(),
        password_or_token: Some("SECRETBASE".to_string()),
        initial_path: None,
        trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
    };
    iam_conn
        .connect(&creds, &cancel)
        .await
        .expect("iam connect");
    let buckets = iam_conn
        .list_dir(&VfsPath::root(), &cancel)
        .await
        .expect("list");
    assert_eq!(buckets.len(), 1);
    assert_eq!(buckets[0].name, "iam-bucket");
    iam_conn
        .change_attributes(
            &VfsPath::parse("/iam-bucket/item.txt").unwrap(),
            &FilePermissions {
                s3_acl: Some("public-read".to_string()),
                ..Default::default()
            },
            &cancel,
        )
        .await
        .expect("S3 IAM ACL PUT");
    assert_eq!(
        state.seen_acls.lock().unwrap().as_slice(),
        &["public-read".to_string()]
    );
    assert!(
        state
            .seen_security_tokens
            .lock()
            .unwrap()
            .iter()
            .any(|t| t == "StsSessionToken789")
    );
    iam_conn.disconnect().await.unwrap();

    // Negative: AccessDenied from STS
    let deny_err = S3IamConnection::assume_role(
        &base_url,
        "arn:aws:iam::123456789012:role/Deny",
        "test-sess",
        "AKIABASE",
        "SECRETBASE",
        "us-east-1",
        &TlsTrustPolicy::InsecureTestbedOnly,
        &cancel,
    )
    .await
    .expect_err("denied role");
    assert_eq!(deny_err.kind, ErrorKind::PermissionDenied);

    // Malformed XML
    state.malformed_xml.store(true, Ordering::SeqCst);
    let mal_err = S3IamConnection::assume_role(
        &base_url,
        "arn:aws:iam::123456789012:role/RusmitSync",
        "test-sess",
        "AKIABASE",
        "SECRETBASE",
        "us-east-1",
        &TlsTrustPolicy::InsecureTestbedOnly,
        &cancel,
    )
    .await
    .expect_err("malformed STS XML");
    assert_eq!(mal_err.kind, ErrorKind::MalformedResponse);

    // AwsCredentialsLoader profile INI check
    let tmp_dir = std::env::temp_dir().join(format!("aws_ini_{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let creds_file = tmp_dir.join("credentials");
    let cfg_file = tmp_dir.join("config");
    std::fs::write(
        &creds_file,
        "[dev]\naws_access_key_id = AKIADEV\naws_secret_access_key = SECDEV\n",
    )
    .unwrap();
    std::fs::write(&cfg_file, "[profile dev]\nregion = us-west-2\n").unwrap();
    let loaded = AwsCredentialsLoader::load_from_paths(Some(&creds_file), Some(&cfg_file), "dev")
        .expect("load profile");
    assert_eq!(loaded.access_key_id.as_deref(), Some("AKIADEV"));
    assert_eq!(loaded.region.as_deref(), Some("us-west-2"));
    let _ = std::fs::remove_dir_all(&tmp_dir);

    handle.abort();
}

type B2FilesMap = Arc<Mutex<BTreeMap<(String, String), (String, Vec<u8>)>>>;
type B2LargePartsMap = Arc<Mutex<HashMap<String, (String, String, BTreeMap<u32, Vec<u8>>)>>>;

#[derive(Clone)]
struct B2MockState {
    base_url: Arc<Mutex<String>>,
    token: Arc<Mutex<String>>,
    buckets: Arc<Mutex<BTreeMap<String, String>>>,
    files: B2FilesMap,
    large_parts: B2LargePartsMap,
    cancelled_large_files: Arc<Mutex<Vec<String>>>,
    inject_429_once: Arc<AtomicBool>,
    inject_401_once: Arc<AtomicBool>,
    inject_malformed_json: Arc<AtomicBool>,
}

impl B2MockState {
    fn new() -> Self {
        Self {
            base_url: Arc::new(Mutex::new(String::new())),
            token: Arc::new(Mutex::new("tok_v1".to_string())),
            buckets: Arc::new(Mutex::new(BTreeMap::new())),
            files: Arc::new(Mutex::new(BTreeMap::new())),
            large_parts: Arc::new(Mutex::new(HashMap::new())),
            cancelled_large_files: Arc::new(Mutex::new(Vec::new())),
            inject_429_once: Arc::new(AtomicBool::new(false)),
            inject_401_once: Arc::new(AtomicBool::new(false)),
            inject_malformed_json: Arc::new(AtomicBool::new(false)),
        }
    }
}

#[tokio::test]
async fn b2_mock_all_five_scenarios() {
    let state = B2MockState::new();

    let app = Router::new()
        .route(
            "/b2api/v2/b2_authorize_account",
            get({
                let st = state.clone();
                move |headers: HeaderMap| {
                    let st = st.clone();
                    async move {
                        let expected =
                            format!("Basic {}", BASE64.encode("key_id_1:app_key_secret"));
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if auth != expected {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({"code":"unauthorized","message":"invalid basic auth"})),
                            )
                                .into_response();
                        }
                        let mut tok = st.token.lock().unwrap();
                        *tok = format!("tok_{}", Uuid::new_v4().simple());
                        let base = st.base_url.lock().unwrap().clone();
                        (
                            StatusCode::OK,
                            Json(json!({
                                "accountId": "acct_001",
                                "authorizationToken": *tok,
                                "apiUrl": base,
                                "downloadUrl": base,
                                "recommendedPartSize": 1024,
                                "absoluteMinimumPartSize": 512
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/b2api/v2/b2_list_buckets",
            post({
                let st = state.clone();
                move |headers: HeaderMap, _body: Bytes| {
                    let st = st.clone();
                    async move {
                        if st.inject_401_once.swap(false, Ordering::SeqCst) {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({"code":"expired_auth_token","message":"expired"})),
                            )
                                .into_response();
                        }
                        if st.inject_429_once.swap(false, Ordering::SeqCst) {
                            return (
                                StatusCode::TOO_MANY_REQUESTS,
                                [("Retry-After", "0")],
                                Json(json!({"code":"too_many_requests","message":"slow"})),
                            )
                                .into_response();
                        }
                        let cur_tok = st.token.lock().unwrap().clone();
                        if headers.get("authorization").and_then(|v| v.to_str().ok())
                            != Some(&cur_tok)
                        {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({"code":"bad_auth_token","message":"bad token"})),
                            )
                                .into_response();
                        }
                        if st.inject_malformed_json.load(Ordering::SeqCst) {
                            return (StatusCode::OK, "{broken_b2_json").into_response();
                        }
                        let buckets: Vec<_> = st
                            .buckets
                            .lock()
                            .unwrap()
                            .iter()
                            .map(|(name, id)| json!({"bucketId": id, "bucketName": name}))
                            .collect();
                        (StatusCode::OK, Json(json!({ "buckets": buckets }))).into_response()
                    }
                }
            }),
        )
        .route(
            "/b2api/v2/b2_create_bucket",
            post({
                let st = state.clone();
                move |Json(req): Json<serde_json::Value>| {
                    let st = st.clone();
                    async move {
                        let name = req["bucketName"].as_str().unwrap().to_string();
                        let id = format!("bkt_{}", Uuid::new_v4().simple());
                        st.buckets.lock().unwrap().insert(name.clone(), id.clone());
                        (
                            StatusCode::OK,
                            Json(json!({"bucketId": id, "bucketName": name})),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/b2api/v2/b2_delete_bucket",
            post({
                let st = state.clone();
                move |Json(req): Json<serde_json::Value>| {
                    let st = st.clone();
                    async move {
                        let bid = req["bucketId"].as_str().unwrap();
                        st.buckets.lock().unwrap().retain(|_, id| id != bid);
                        (StatusCode::OK, Json(json!({"bucketId": bid}))).into_response()
                    }
                }
            }),
        )
        .route(
            "/b2api/v2/b2_list_file_names",
            post({
                let st = state.clone();
                move |Json(req): Json<serde_json::Value>| {
                    let st = st.clone();
                    async move {
                        let bid = req["bucketId"].as_str().unwrap();
                        let prefix = req["prefix"].as_str().unwrap_or("");
                        let delim = req["delimiter"].as_str();
                        let start = req["startFileName"].as_str();
                        let files_guard = st.files.lock().unwrap();
                        let mut out = Vec::new();
                        let mut seen_folders = std::collections::BTreeSet::new();
                        for ((b, name), (fid, data)) in files_guard.iter() {
                            if b != bid || !name.starts_with(prefix) {
                                continue;
                            }
                            if let Some(s) = start {
                                if name.as_str() < s {
                                    continue;
                                }
                            }
                            let rest = &name[prefix.len()..];
                            if let Some(d) = delim {
                                if let Some(pos) = rest.find(d) {
                                    let folder = format!("{}{}", prefix, &rest[..=pos]);
                                    if seen_folders.insert(folder.clone()) {
                                        out.push(json!({
                                            "fileName": folder,
                                            "contentLength": 0,
                                            "action": "folder"
                                        }));
                                    }
                                    continue;
                                }
                            }
                            out.push(json!({
                                "fileId": fid,
                                "fileName": name,
                                "contentLength": data.len(),
                                "action": "upload",
                                "uploadTimestamp": 1_700_000_000_000i64
                            }));
                        }
                        // Paginate 2 items at a time to exercise startFileName/nextFileName loop!
                        let mut next_name: Option<String> = None;
                        if out.len() > 2 && start.is_none() {
                            next_name = out[2]["fileName"].as_str().map(ToString::to_string);
                            out.truncate(2);
                        }
                        (
                            StatusCode::OK,
                            Json(json!({ "files": out, "nextFileName": next_name })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/b2api/v2/b2_list_file_versions",
            post({
                let st = state.clone();
                move |Json(req): Json<serde_json::Value>| {
                    let st = st.clone();
                    async move {
                        let bid = req["bucketId"].as_str().unwrap();
                        let prefix = req["prefix"].as_str().unwrap_or("");
                        let files_guard = st.files.lock().unwrap();
                        let out: Vec<_> = files_guard
                            .iter()
                            .filter(|((b, name), _)| b == bid && name.starts_with(prefix))
                            .map(|((_, name), (fid, data))| {
                                json!({
                                    "fileId": fid,
                                    "fileName": name,
                                    "contentLength": data.len(),
                                    "action": "upload"
                                })
                            })
                            .collect();
                        (StatusCode::OK, Json(json!({"files": out}))).into_response()
                    }
                }
            }),
        )
        .route(
            "/b2api/v2/b2_get_upload_url",
            post({
                let st = state.clone();
                move |Json(req): Json<serde_json::Value>| {
                    let st = st.clone();
                    async move {
                        let bid = req["bucketId"].as_str().unwrap();
                        let base = st.base_url.lock().unwrap().clone();
                        (
                            StatusCode::OK,
                            Json(json!({
                                "uploadUrl": format!("{base}/upload/{bid}"),
                                "authorizationToken": "up_tok"
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/upload/{bucket_id}",
            post({
                let st = state.clone();
                move |AxumPath(bucket_id): AxumPath<String>, headers: HeaderMap, body: Bytes| {
                    let st = st.clone();
                    async move {
                        let expected_sha1 = hex::encode(Sha1::digest(&body));
                        let got_sha1 = headers
                            .get("x-bz-content-sha1")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if got_sha1 != expected_sha1 {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(json!({"code":"bad_request","message":"SHA1 mismatch"})),
                            )
                                .into_response();
                        }
                        let raw_name = headers
                            .get("x-bz-file-name")
                            .and_then(|v| v.to_str().ok())
                            .unwrap();
                        let name = raw_name.replace("%20", " ");
                        let fid = format!("fid_{}", Uuid::new_v4().simple());
                        st.files
                            .lock()
                            .unwrap()
                            .insert((bucket_id, name.clone()), (fid.clone(), body.to_vec()));
                        (
                            StatusCode::OK,
                            Json(json!({"fileId": fid, "fileName": name})),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/b2api/v2/b2_start_large_file",
            post({
                let st = state.clone();
                move |Json(req): Json<serde_json::Value>| {
                    let st = st.clone();
                    async move {
                        let fid = format!("lf_{}", Uuid::new_v4().simple());
                        let bid = req["bucketId"].as_str().unwrap().to_string();
                        let name = req["fileName"].as_str().unwrap().to_string();
                        st.large_parts
                            .lock()
                            .unwrap()
                            .insert(fid.clone(), (bid, name, BTreeMap::new()));
                        (StatusCode::OK, Json(json!({"fileId": fid}))).into_response()
                    }
                }
            }),
        )
        .route(
            "/b2api/v2/b2_get_upload_part_url",
            post({
                let st = state.clone();
                move |Json(req): Json<serde_json::Value>| {
                    let st = st.clone();
                    async move {
                        let fid = req["fileId"].as_str().unwrap();
                        let base = st.base_url.lock().unwrap().clone();
                        (
                            StatusCode::OK,
                            Json(json!({
                                "uploadUrl": format!("{base}/upload_part/{fid}"),
                                "authorizationToken": "part_tok"
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/upload_part/{file_id}",
            post({
                let st = state.clone();
                move |AxumPath(file_id): AxumPath<String>, headers: HeaderMap, body: Bytes| {
                    let st = st.clone();
                    async move {
                        let part_num: u32 = headers
                            .get("x-bz-part-number")
                            .and_then(|v| v.to_str().ok())
                            .unwrap()
                            .parse()
                            .unwrap();
                        let sha1_hex = hex::encode(Sha1::digest(&body));
                        let got = headers
                            .get("x-bz-content-sha1")
                            .and_then(|v| v.to_str().ok())
                            .unwrap();
                        assert_eq!(got, sha1_hex);
                        let mut guard = st.large_parts.lock().unwrap();
                        if let Some((_, _, parts)) = guard.get_mut(&file_id) {
                            parts.insert(part_num, body.to_vec());
                        }
                        (
                            StatusCode::OK,
                            Json(json!({"fileId": file_id, "partNumber": part_num})),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/b2api/v2/b2_finish_large_file",
            post({
                let st = state.clone();
                move |Json(req): Json<serde_json::Value>| {
                    let st = st.clone();
                    async move {
                        let fid = req["fileId"].as_str().unwrap().to_string();
                        let (bid, name, parts) =
                            st.large_parts.lock().unwrap().remove(&fid).unwrap();
                        let mut combined = Vec::new();
                        for (_, p) in parts {
                            combined.extend_from_slice(&p);
                        }
                        st.files
                            .lock()
                            .unwrap()
                            .insert((bid, name.clone()), (fid.clone(), combined));
                        (
                            StatusCode::OK,
                            Json(json!({"fileId": fid, "fileName": name})),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/b2api/v2/b2_cancel_large_file",
            post({
                let st = state.clone();
                move |Json(req): Json<serde_json::Value>| {
                    let st = st.clone();
                    async move {
                        let fid = req["fileId"].as_str().unwrap().to_string();
                        st.large_parts.lock().unwrap().remove(&fid);
                        st.cancelled_large_files.lock().unwrap().push(fid.clone());
                        (StatusCode::OK, Json(json!({"fileId": fid}))).into_response()
                    }
                }
            }),
        )
        .route(
            "/b2api/v2/b2_delete_file_version",
            post({
                let st = state.clone();
                move |Json(req): Json<serde_json::Value>| {
                    let st = st.clone();
                    async move {
                        let fid = req["fileId"].as_str().unwrap();
                        st.files.lock().unwrap().retain(|_, (id, _)| id != fid);
                        (StatusCode::OK, Json(json!({"fileId": fid}))).into_response()
                    }
                }
            }),
        )
        .route(
            "/b2api/v2/b2_copy_file",
            post({
                let st = state.clone();
                move |Json(req): Json<serde_json::Value>| {
                    let st = st.clone();
                    async move {
                        let src_id = req["sourceFileId"].as_str().unwrap();
                        let dst_bid = req["destinationBucketId"].as_str().unwrap().to_string();
                        let dst_name = req["fileName"].as_str().unwrap().to_string();
                        let mut files = st.files.lock().unwrap();
                        let data = files
                            .values()
                            .find(|(id, _)| id == src_id)
                            .map(|(_, d)| d.clone())
                            .unwrap();
                        let new_id = format!("fid_{}", Uuid::new_v4().simple());
                        files.insert((dst_bid, dst_name.clone()), (new_id.clone(), data));
                        (
                            StatusCode::OK,
                            Json(json!({"fileId": new_id, "fileName": dst_name})),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/file/{bucket}/{*key}",
            get({
                let st = state.clone();
                move |AxumPath((bucket, key)): AxumPath<(String, String)>, headers: HeaderMap| {
                    let st = st.clone();
                    async move {
                        let bid = st.buckets.lock().unwrap().get(&bucket).cloned();
                        let Some(bid) = bid else {
                            return (StatusCode::NOT_FOUND, Json(json!({"code":"not_found"})))
                                .into_response();
                        };
                        let files = st.files.lock().unwrap();
                        let Some((_, data)) = files.get(&(bid, key)) else {
                            return (StatusCode::NOT_FOUND, Json(json!({"code":"not_found"})))
                                .into_response();
                        };
                        if let Some(range) = headers.get("range").and_then(|v| v.to_str().ok()) {
                            if let Some(off_str) = range
                                .strip_prefix("bytes=")
                                .and_then(|s| s.strip_suffix('-'))
                            {
                                let off: usize = off_str.parse().unwrap_or(0);
                                return (StatusCode::PARTIAL_CONTENT, data[off..].to_vec())
                                    .into_response();
                            }
                        }
                        (StatusCode::OK, data.clone()).into_response()
                    }
                }
            }),
        );

    let (base_url, handle) = spawn_axum_server(app).await;
    *state.base_url.lock().unwrap() = base_url.clone();
    let cancel = CancellationToken::new();

    // Negative: bad credentials
    let mut bad_b2 = B2Connection::new();
    let auth_err = bad_b2
        .connect(
            &ConnectionCredentials {
                protocol: ProtocolKind::B2,
                host: base_url.clone(),
                port: 0,
                username: "key_id_1".to_string(),
                password_or_token: Some("wrong_app_key".to_string()),
                initial_path: None,
                trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
            },
            &cancel,
        )
        .await
        .expect_err("bad B2 creds");
    assert_eq!(auth_err.kind, ErrorKind::AuthenticationFailed);

    // Connect valid B2
    let mut conn = B2Connection::new()
        .with_rate_limit(RestRateLimitPolicy {
            max_attempts: 3,
            base_delay_ms: 10,
            max_delay_ms: 100,
        })
        .with_part_size(1024)
        .unwrap();
    conn.connect(
        &ConnectionCredentials {
            protocol: ProtocolKind::B2,
            host: base_url.clone(),
            port: 0,
            username: "key_id_1".to_string(),
            password_or_token: Some("app_key_secret".to_string()),
            initial_path: None,
            trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
        },
        &cancel,
    )
    .await
    .expect("B2 connect");

    // 429 backoff + 401 re-auth
    state.inject_429_once.store(true, Ordering::SeqCst);
    state.inject_401_once.store(true, Ordering::SeqCst);
    let root_buckets = conn
        .list_dir(&VfsPath::root(), &cancel)
        .await
        .expect("list after 401+429");
    assert!(root_buckets.is_empty());

    // Create bucket & folder & 3 files to test pagination + small upload
    let bkt = VfsPath::parse("/b2-bucket").unwrap();
    conn.mkdir(&bkt, None, &cancel)
        .await
        .expect("create b2 bucket");
    conn.mkdir(&bkt.join("sub").unwrap(), None, &cancel)
        .await
        .expect("create .bzEmpty folder");
    for name in ["a.txt", "b.txt", "c.txt"] {
        conn.upload(
            &TransferRequest {
                remote_path: bkt.join(name).unwrap(),
                byte_offset: 0,
                total_size: Some(5),
                gzipped: false,
            },
            b"hello",
            &cancel,
        )
        .await
        .expect("small b2 upload");
    }
    let listed = conn.list_dir(&bkt, &cancel).await.expect("paginated list");
    assert!(
        listed
            .iter()
            .any(|n| n.name == "sub" && n.kind == NodeKind::Folder)
    );
    assert!(listed.iter().any(|n| n.name == "c.txt"));

    // Large file upload (2500 bytes > 1024 part size -> 3 parts)
    let large_data: Vec<u8> = (0..2500).map(|i| (i % 199) as u8).collect();
    let large_path = bkt.join("large.bin").unwrap();
    let up_len = conn
        .upload(
            &TransferRequest {
                remote_path: large_path.clone(),
                byte_offset: 0,
                total_size: Some(2500),
                gzipped: false,
            },
            &large_data,
            &cancel,
        )
        .await
        .expect("b2 large upload");
    assert_eq!(up_len, 2500);

    let dl = conn
        .download(
            &TransferRequest {
                remote_path: large_path.clone(),
                byte_offset: 500,
                total_size: None,
                gzipped: false,
            },
            &cancel,
        )
        .await
        .expect("b2 range download");
    assert_eq!(dl, &large_data[500..]);

    // Copy + delete
    conn.remote_copy(&large_path, &bkt, "large-copy.bin", &cancel)
        .await
        .expect("b2 copy");
    conn.delete(&bkt.join("large-copy.bin").unwrap(), &cancel)
        .await
        .expect("b2 delete");

    // Cancellation mid-large-file triggers b2_cancel_large_file
    let cancel_tok = CancellationToken::new();
    let mut reader = CancellingChunkReader {
        chunks: vec![vec![1u8; 1024], vec![2u8; 1024], vec![3u8; 1024]],
        idx: 0,
        offset_in_chunk: 0,
        cancel_after_chunks: 2,
        token: cancel_tok.clone(),
    };
    let cancel_err = conn
        .upload_stream(
            &TransferRequest {
                remote_path: bkt.join("cancelled-large.bin").unwrap(),
                byte_offset: 0,
                total_size: Some(3072),
                gzipped: false,
            },
            &mut reader,
            None,
            &cancel_tok,
        )
        .await
        .expect_err("cancelled large upload");
    assert_eq!(cancel_err.kind, ErrorKind::Cancelled);
    assert!(
        !state.cancelled_large_files.lock().unwrap().is_empty(),
        "b2_cancel_large_file must be called on cancellation"
    );

    // Malformed JSON
    state.inject_malformed_json.store(true, Ordering::SeqCst);
    let mal_err = conn
        .list_dir(&VfsPath::root(), &cancel)
        .await
        .expect_err("malformed JSON");
    assert_eq!(mal_err.kind, ErrorKind::MalformedResponse);
    state.inject_malformed_json.store(false, Ordering::SeqCst);

    // Teardown
    conn.delete(&bkt, &cancel).await.expect("delete b2 bucket");
    conn.disconnect().await.unwrap();
    handle.abort();
}

#[tokio::test]
async fn azure_live_azurite_blob_positive_negative_cancel_and_teardown() {
    let cancel = CancellationToken::new();
    let container = format!("az-int-{}", Uuid::new_v4().simple());
    let container_path = VfsPath::parse(&format!("/{container}")).unwrap();

    // Negative: wrong account key
    let mut bad_az = AzureConnection::new();
    let bad_key = BASE64.encode([0u8; 64]);
    let auth_err = bad_az
        .connect(&azurite_creds(DEFAULT_AZURITE_ACCOUNT, &bad_key), &cancel)
        .await
        .expect_err("bad Azurite key");
    assert_eq!(auth_err.kind, ErrorKind::AuthenticationFailed);

    let mut conn = AzureConnection::new()
        .with_block_size(128 * 1024)
        .expect("block size");
    conn.connect(
        &azurite_creds(DEFAULT_AZURITE_ACCOUNT, DEFAULT_AZURITE_KEY),
        &cancel,
    )
    .await
    .expect("Azurite connect");

    let test_result = std::panic::AssertUnwindSafe(async {
        // Create container & subfolder
        conn.mkdir(&container_path, None, &cancel)
            .await
            .expect("create Azurite container");
        let sub_path = container_path.join("folder").unwrap();
        conn.mkdir(&sub_path, None, &cancel)
            .await
            .expect("create subfolder marker");

        // Small BlockBlob upload
        let small_path = sub_path.join("note.txt").unwrap();
        let small_data = b"azurite-small-blob-payload";
        conn.upload(
            &TransferRequest {
                remote_path: small_path.clone(),
                byte_offset: 0,
                total_size: Some(small_data.len() as u64),
                gzipped: false,
            },
            small_data,
            &cancel,
        )
        .await
        .expect("small blob upload");

        // Multi-block PutBlock + PutBlockList upload (> 128 KiB block size -> 3 blocks)
        let big_size = 300 * 1024usize;
        let big_data: Vec<u8> = (0..big_size).map(|i| (i % 241) as u8).collect();
        let big_path = container_path.join("big-blocks.bin").unwrap();
        let mut cursor = std::io::Cursor::new(big_data.clone());
        let uploaded = conn
            .upload_stream(
                &TransferRequest {
                    remote_path: big_path.clone(),
                    byte_offset: 0,
                    total_size: Some(big_size as u64),
                    gzipped: false,
                },
                &mut cursor,
                None,
                &cancel,
            )
            .await
            .expect("PutBlock/PutBlockList upload_stream");
        assert_eq!(uploaded, big_size as u64);

        // List container
        let entries = conn
            .list_dir(&container_path, &cancel)
            .await
            .expect("list container");
        assert!(
            entries
                .iter()
                .any(|n| n.name == "folder" && n.kind == NodeKind::Folder)
        );
        assert!(
            entries
                .iter()
                .any(|n| n.name == "big-blocks.bin" && n.size_bytes == big_size as u64)
        );

        // Download full + Range
        let dl = conn
            .download(
                &TransferRequest {
                    remote_path: big_path.clone(),
                    byte_offset: 0,
                    total_size: None,
                    gzipped: false,
                },
                &cancel,
            )
            .await
            .expect("download big blob");
        assert_eq!(dl, big_data);

        let range_dl = conn
            .download(
                &TransferRequest {
                    remote_path: small_path.clone(),
                    byte_offset: 8,
                    total_size: None,
                    gzipped: false,
                },
                &cancel,
            )
            .await
            .expect("range download");
        assert_eq!(range_dl, &small_data[8..]);

        // Remote copy + move
        conn.remote_copy(&small_path, &container_path, "copied.txt", &cancel)
            .await
            .expect("Azurite remote_copy");
        let copied_path = container_path.join("copied.txt").unwrap();
        conn.move_node(&copied_path, &container_path, "moved.txt", &cancel)
            .await
            .expect("Azurite move_node");
        assert_eq!(
            conn.stat(&container_path.join("moved.txt").unwrap(), &cancel)
                .await
                .unwrap()
                .size_bytes,
            small_data.len() as u64
        );

        // Regression: build_authorization_header with empty x-ms-* headers must emit 12 newlines
        let az_creds = azurite_creds(DEFAULT_AZURITE_ACCOUNT, DEFAULT_AZURITE_KEY);
        let key_bytes = BASE64
            .decode(DEFAULT_AZURITE_KEY)
            .expect("valid azurite key");
        let auth_no_xms = AzureConnection::build_authorization_header(
            DEFAULT_AZURITE_ACCOUNT,
            &key_bytes,
            "GET",
            &format!("/{DEFAULT_AZURITE_ACCOUNT}/"),
            &[("comp", "list")],
            &[],
            None,
            None,
            None,
        );
        let raw_http = reqwest::Client::builder().no_proxy().build().unwrap();
        let list_url = format!(
            "http://{}:{}/{DEFAULT_AZURITE_ACCOUNT}/?comp=list",
            az_creds.host, az_creds.port
        );
        let no_xms_resp = raw_http
            .get(&list_url)
            .header("Authorization", &auth_no_xms)
            .send()
            .await
            .expect("Azurite GET without x-ms-* headers");
        assert_eq!(
            no_xms_resp.status(),
            StatusCode::OK,
            "build_authorization_header with x_ms_headers=&[] must succeed against live Azurite"
        );

        // Negative: missing blob
        let nf = conn
            .stat(&container_path.join("no-such-blob").unwrap(), &cancel)
            .await
            .expect_err("missing blob");
        assert_eq!(nf.kind, ErrorKind::NotFound);

        // Cancellation: pre-cancelled upload_stream
        let pre_cancel = CancellationToken::new();
        pre_cancel.cancel();
        let mut cur = std::io::Cursor::new(b"abc".to_vec());
        let cerr = conn
            .upload_stream(
                &TransferRequest {
                    remote_path: container_path.join("never.txt").unwrap(),
                    byte_offset: 0,
                    total_size: Some(3),
                    gzipped: false,
                },
                &mut cur,
                None,
                &pre_cancel,
            )
            .await
            .expect_err("cancelled");
        assert_eq!(cerr.kind, ErrorKind::Cancelled);
    })
    .catch_unwind()
    .await;

    // Teardown
    let _ = conn
        .delete(&container_path.join("folder").unwrap(), &cancel)
        .await;
    let _ = conn
        .delete(&container_path.join("big-blocks.bin").unwrap(), &cancel)
        .await;
    let _ = conn
        .delete(&container_path.join("moved.txt").unwrap(), &cancel)
        .await;
    let _ = conn.delete(&container_path, &cancel).await;
    let _ = conn.disconnect().await;

    if let Err(payload) = test_result {
        std::panic::resume_unwind(payload);
    }
}

type ShareFilesMap = Arc<Mutex<BTreeMap<(String, String), Vec<u8>>>>;

#[derive(Clone, Default)]
struct AzureFileShareMockState {
    shares: Arc<Mutex<std::collections::BTreeSet<String>>>,
    dirs: Arc<Mutex<std::collections::BTreeSet<(String, String)>>>,
    files: ShareFilesMap,
    put_range_calls: Arc<AtomicUsize>,
    malformed: Arc<AtomicBool>,
}

#[derive(Deserialize)]
struct ShareQuery {
    comp: Option<String>,
    restype: Option<String>,
}

#[tokio::test]
async fn azure_file_shares_mock_scenarios() {
    let state = AzureFileShareMockState::default();

    let list_shares_handler = {
        let st = state.clone();
        move |Query(q): Query<ShareQuery>| {
            let st = st.clone();
            async move {
                if st.malformed.load(Ordering::SeqCst) {
                    return (StatusCode::OK, "<EnumerationResults><Broken").into_response();
                }
                if q.comp.as_deref() == Some("list") {
                    let mut xml = String::from(
                        r#"<?xml version="1.0" encoding="utf-8"?><EnumerationResults><Shares>"#,
                    );
                    for s in st.shares.lock().unwrap().iter() {
                        xml.push_str(&format!("<Share><Name>{s}</Name></Share>"));
                    }
                    xml.push_str("</Shares></EnumerationResults>");
                    return (StatusCode::OK, xml).into_response();
                }
                (StatusCode::BAD_REQUEST, "bad query").into_response()
            }
        }
    };

    let app = Router::new()
        .route("/{account}", get(list_shares_handler.clone()))
        .route("/{account}/", get(list_shares_handler))
        .route(
            "/{account}/{share}",
            put({
                let st = state.clone();
                move |AxumPath((_, share)): AxumPath<(String, String)>, Query(q): Query<ShareQuery>| {
                    let st = st.clone();
                    async move {
                        if q.restype.as_deref() == Some("share") {
                            st.shares.lock().unwrap().insert(share);
                            return StatusCode::CREATED.into_response();
                        }
                        StatusCode::BAD_REQUEST.into_response()
                    }
                }
            })
            .get({
                let st = state.clone();
                move |AxumPath((_, share)): AxumPath<(String, String)>, Query(q): Query<ShareQuery>| {
                    let st = st.clone();
                    async move {
                        if q.restype.as_deref() == Some("directory") && q.comp.as_deref() == Some("list") {
                            let mut xml = String::from(r#"<?xml version="1.0" encoding="utf-8"?><EnumerationResults><Entries>"#);
                            for (sh, d) in st.dirs.lock().unwrap().iter() {
                                if sh == &share && !d.contains('/') {
                                    xml.push_str(&format!("<Directory><Name>{d}</Name></Directory>"));
                                }
                            }
                            for ((sh, f), data) in st.files.lock().unwrap().iter() {
                                if sh == &share && !f.contains('/') {
                                    xml.push_str(&format!(
                                        "<File><Name>{f}</Name><Properties><Content-Length>{}</Content-Length></Properties></File>",
                                        data.len()
                                    ));
                                }
                            }
                            xml.push_str("</Entries></EnumerationResults>");
                            return (StatusCode::OK, xml).into_response();
                        }
                        StatusCode::NOT_FOUND.into_response()
                    }
                }
            })
            .delete({
                let st = state.clone();
                move |AxumPath((_, share)): AxumPath<(String, String)>| {
                    let st = st.clone();
                    async move {
                        st.shares.lock().unwrap().remove(&share);
                        StatusCode::ACCEPTED.into_response()
                    }
                }
            }),
        )
        .route(
            "/{account}/{share}/{*path}",
            any({
                let st = state.clone();
                move |AxumPath((_, share, rel)): AxumPath<(String, String, String)>,
                      Query(q): Query<ShareQuery>,
                      method: axum::http::Method,
                      headers: HeaderMap,
                      body: Bytes| {
                    let st = st.clone();
                    async move {
                        if method == axum::http::Method::PUT {
                            if q.restype.as_deref() == Some("directory") {
                                st.dirs.lock().unwrap().insert((share, rel));
                                return StatusCode::CREATED.into_response();
                            }
                            if q.comp.as_deref() == Some("range") {
                                st.put_range_calls.fetch_add(1, Ordering::SeqCst);
                                let range = headers
                                    .get("x-ms-range")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap();
                                let parts: Vec<usize> = range
                                    .strip_prefix("bytes=")
                                    .unwrap()
                                    .split('-')
                                    .map(|s| s.parse().unwrap())
                                    .collect();
                                let mut files = st.files.lock().unwrap();
                                let buf = files.get_mut(&(share, rel)).unwrap();
                                buf[parts[0]..=parts[1]].copy_from_slice(&body);
                                return StatusCode::CREATED.into_response();
                            }
                            if headers.get("x-ms-type").and_then(|v| v.to_str().ok()) == Some("file") {
                                let len: usize = headers
                                    .get("x-ms-content-length")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap()
                                    .parse()
                                    .unwrap();
                                st.files.lock().unwrap().insert((share, rel), vec![0u8; len]);
                                return StatusCode::CREATED.into_response();
                            }
                        } else if method == axum::http::Method::GET {
                            if q.restype.as_deref() == Some("directory") && q.comp.as_deref() == Some("list") {
                                let prefix = format!("{rel}/");
                                let mut xml = String::from(r#"<?xml version="1.0" encoding="utf-8"?><EnumerationResults><Entries>"#);
                                for ((sh, f), data) in st.files.lock().unwrap().iter() {
                                    if sh == &share && f.starts_with(&prefix) {
                                        let name = &f[prefix.len()..];
                                        xml.push_str(&format!(
                                            "<File><Name>{name}</Name><Properties><Content-Length>{}</Content-Length></Properties></File>",
                                            data.len()
                                        ));
                                    }
                                }
                                xml.push_str("</Entries></EnumerationResults>");
                                return (StatusCode::OK, xml).into_response();
                            }
                            let files = st.files.lock().unwrap();
                            let Some(data) = files.get(&(share, rel)) else {
                                return StatusCode::NOT_FOUND.into_response();
                            };
                            return (StatusCode::OK, data.clone()).into_response();
                        } else if method == axum::http::Method::HEAD {
                            let files = st.files.lock().unwrap();
                            if let Some(data) = files.get(&(share, rel)) {
                                return (
                                    StatusCode::OK,
                                    [("content-length", data.len().to_string())],
                                )
                                    .into_response();
                            }
                            return StatusCode::NOT_FOUND.into_response();
                        } else if method == axum::http::Method::DELETE {
                            st.files.lock().unwrap().remove(&(share.clone(), rel.clone()));
                            st.dirs.lock().unwrap().remove(&(share, rel));
                            return StatusCode::ACCEPTED.into_response();
                        }
                        StatusCode::BAD_REQUEST.into_response()
                    }
                }
            }),
        );

    let (base_url, handle) = spawn_axum_server(app).await;
    let cancel = CancellationToken::new();

    let mut conn = AzureConnection::with_mode(AzureStorageMode::FileShares)
        .with_block_size(4)
        .unwrap();
    conn.connect(
        &ConnectionCredentials {
            protocol: ProtocolKind::Azure,
            host: base_url.clone(),
            port: 0,
            username: DEFAULT_AZURITE_ACCOUNT.to_string(),
            password_or_token: Some(DEFAULT_AZURITE_KEY.to_string()),
            initial_path: None,
            trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
        },
        &cancel,
    )
    .await
    .expect("Azure FileShares connect");

    let share = VfsPath::parse("/teamshare").unwrap();
    conn.mkdir(&share, None, &cancel)
        .await
        .expect("create share");
    let sub = share.join("docs").unwrap();
    conn.mkdir(&sub, None, &cancel).await.expect("create dir");
    let file_p = sub.join("report.txt").unwrap();
    let content = b"file-share-chunked-content";
    conn.upload(
        &TransferRequest {
            remote_path: file_p.clone(),
            byte_offset: 0,
            total_size: Some(content.len() as u64),
            gzipped: false,
        },
        content,
        &cancel,
    )
    .await
    .expect("Create File + Put Range upload");

    let entries = conn.list_dir(&sub, &cancel).await.expect("list dir");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "report.txt");
    assert_eq!(entries[0].size_bytes, content.len() as u64);

    let dl = conn
        .download(
            &TransferRequest {
                remote_path: file_p.clone(),
                byte_offset: 0,
                total_size: None,
                gzipped: false,
            },
            &cancel,
        )
        .await
        .expect("download share file");
    assert_eq!(dl, content);

    // Streaming upload with known total_size streams bounded Put Range chunks
    let stream_p = sub.join("streamed.bin").unwrap();
    let stream_payload = b"0123456789abcdef"; // 16 bytes -> 4 chunks of 4 bytes
    let before_ranges = state.put_range_calls.load(Ordering::SeqCst);
    let seen_progress = Arc::new(AtomicUsize::new(0));
    let sp_clone = Arc::clone(&seen_progress);
    let cb: ProgressCallback = Arc::new(move |snap| {
        sp_clone.store(snap.bytes_transferred as usize, Ordering::SeqCst);
    });
    let mut cursor = std::io::Cursor::new(stream_payload.to_vec());
    let streamed_len = conn
        .upload_stream(
            &TransferRequest {
                remote_path: stream_p.clone(),
                byte_offset: 0,
                total_size: Some(stream_payload.len() as u64),
                gzipped: false,
            },
            &mut cursor,
            Some(&cb),
            &cancel,
        )
        .await
        .expect("bounded File Shares upload_stream");
    assert_eq!(streamed_len, stream_payload.len() as u64);
    assert_eq!(seen_progress.load(Ordering::SeqCst), stream_payload.len());
    assert_eq!(
        state.put_range_calls.load(Ordering::SeqCst) - before_ranges,
        4
    );
    let stream_dl = conn
        .download(
            &TransferRequest {
                remote_path: stream_p.clone(),
                byte_offset: 0,
                total_size: None,
                gzipped: false,
            },
            &cancel,
        )
        .await
        .expect("download streamed share file");
    assert_eq!(stream_dl, stream_payload);

    // Malformed XML
    state.malformed.store(true, Ordering::SeqCst);
    let mal = conn
        .list_dir(&VfsPath::root(), &cancel)
        .await
        .expect_err("malformed share XML");
    assert_eq!(mal.kind, ErrorKind::MalformedResponse);
    state.malformed.store(false, Ordering::SeqCst);

    conn.delete(&file_p, &cancel).await.unwrap();
    conn.delete(&share, &cancel).await.unwrap();
    conn.disconnect().await.unwrap();
    handle.abort();
}

type SwiftObjectsMap = Arc<Mutex<BTreeMap<(String, String), (Vec<u8>, BTreeMap<String, String>)>>>;

#[derive(Clone)]
struct SwiftMockState {
    base_url: Arc<Mutex<String>>,
    token: Arc<Mutex<String>>,
    containers: Arc<Mutex<std::collections::BTreeSet<String>>>,
    objects: SwiftObjectsMap,
    force_401_once: Arc<AtomicBool>,
    force_malformed_json: Arc<AtomicBool>,
}

impl SwiftMockState {
    fn new() -> Self {
        Self {
            base_url: Arc::new(Mutex::new(String::new())),
            token: Arc::new(Mutex::new("swift_tok_1".to_string())),
            containers: Arc::new(Mutex::new(std::collections::BTreeSet::new())),
            objects: Arc::new(Mutex::new(BTreeMap::new())),
            force_401_once: Arc::new(AtomicBool::new(false)),
            force_malformed_json: Arc::new(AtomicBool::new(false)),
        }
    }
}

#[derive(Deserialize)]
struct SwiftListQuery {
    format: Option<String>,
    delimiter: Option<String>,
    prefix: Option<String>,
    marker: Option<String>,
}

#[tokio::test]
async fn swift_auth_v1_and_keystone_v3_all_five_scenarios() {
    let state = SwiftMockState::new();

    let app = Router::new()
        .route(
            "/auth/v1.0",
            get({
                let st = state.clone();
                move |headers: HeaderMap| {
                    let st = st.clone();
                    async move {
                        let u = headers
                            .get("x-auth-user")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        let k = headers
                            .get("x-auth-key")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if u != "swiftuser" || k != "swiftpass" {
                            return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
                        }
                        let mut tok = st.token.lock().unwrap();
                        *tok = format!("v1_tok_{}", Uuid::new_v4().simple());
                        let base = st.base_url.lock().unwrap().clone();
                        Response::builder()
                            .status(StatusCode::NO_CONTENT)
                            .header("X-Storage-Url", format!("{base}/v1/AUTH_test"))
                            .header("X-Auth-Token", tok.as_str())
                            .body(axum::body::Body::empty())
                            .unwrap()
                    }
                }
            }),
        )
        .route(
            "/v3/auth/tokens",
            post({
                let st = state.clone();
                move |Json(req): Json<serde_json::Value>| {
                    let st = st.clone();
                    async move {
                        let u = req["auth"]["identity"]["password"]["user"]["name"]
                            .as_str()
                            .unwrap_or("");
                        let p = req["auth"]["identity"]["password"]["user"]["password"]
                            .as_str()
                            .unwrap_or("");
                        if u != "swiftuser" || p != "swiftpass" {
                            return (StatusCode::UNAUTHORIZED, "bad keystone creds")
                                .into_response();
                        }
                        let mut tok = st.token.lock().unwrap();
                        *tok = format!("ks_tok_{}", Uuid::new_v4().simple());
                        let base = st.base_url.lock().unwrap().clone();
                        let body = json!({
                            "token": {
                                "catalog": [{
                                    "type": "object-store",
                                    "endpoints": [{
                                        "interface": "public",
                                        "url": format!("{base}/v1/AUTH_test")
                                    }]
                                }]
                            }
                        });
                        Response::builder()
                            .status(StatusCode::CREATED)
                            .header("X-Subject-Token", tok.as_str())
                            .header("Content-Type", "application/json")
                            .body(axum::body::Body::from(body.to_string()))
                            .unwrap()
                    }
                }
            }),
        )
        .route(
            "/v1/AUTH_test",
            any({
                let st = state.clone();
                move |method: axum::http::Method,
                      headers: HeaderMap,
                      Query(q): Query<SwiftListQuery>| {
                    let st = st.clone();
                    async move {
                        if st.force_401_once.swap(false, Ordering::SeqCst) {
                            return (StatusCode::UNAUTHORIZED, "token expired").into_response();
                        }
                        let cur = st.token.lock().unwrap().clone();
                        if headers.get("x-auth-token").and_then(|v| v.to_str().ok()) != Some(&cur) {
                            return (StatusCode::UNAUTHORIZED, "bad token").into_response();
                        }
                        if method == axum::http::Method::HEAD {
                            return StatusCode::NO_CONTENT.into_response();
                        }
                        if st.force_malformed_json.load(Ordering::SeqCst) {
                            return (StatusCode::OK, "[broken_json").into_response();
                        }
                        if q.format.as_deref() == Some("json") {
                            let list: Vec<_> = st
                                .containers
                                .lock()
                                .unwrap()
                                .iter()
                                .filter(|c| q.marker.as_deref().is_none_or(|m| c.as_str() > m))
                                .map(|c| json!({"name": c, "count": 0, "bytes": 0}))
                                .collect();
                            return (StatusCode::OK, Json(list)).into_response();
                        }
                        StatusCode::OK.into_response()
                    }
                }
            }),
        )
        .route(
            "/v1/AUTH_test/{container}",
            any({
                let st = state.clone();
                move |AxumPath(container): AxumPath<String>,
                      method: axum::http::Method,
                      headers: HeaderMap,
                      Query(q): Query<SwiftListQuery>| {
                    let st = st.clone();
                    async move {
                        let cur = st.token.lock().unwrap().clone();
                        if headers.get("x-auth-token").and_then(|v| v.to_str().ok()) != Some(&cur) {
                            return (StatusCode::UNAUTHORIZED, "bad token").into_response();
                        }
                        if method == axum::http::Method::PUT {
                            st.containers.lock().unwrap().insert(container);
                            return StatusCode::CREATED.into_response();
                        }
                        if !st.containers.lock().unwrap().contains(&container) {
                            return (StatusCode::NOT_FOUND, "no container").into_response();
                        }
                        if method == axum::http::Method::HEAD {
                            return StatusCode::NO_CONTENT.into_response();
                        }
                        if method == axum::http::Method::DELETE {
                            st.containers.lock().unwrap().remove(&container);
                            return StatusCode::NO_CONTENT.into_response();
                        }
                        if q.format.as_deref() == Some("json") {
                            let prefix = q.prefix.as_deref().unwrap_or("");
                            let delim = q.delimiter.as_deref();
                            let marker = q.marker.as_deref();
                            let objs = st.objects.lock().unwrap();
                            let mut out = Vec::new();
                            let mut seen_subdirs = std::collections::BTreeSet::new();
                            for ((c, name), (data, _)) in objs.iter() {
                                if c != &container || !name.starts_with(prefix) {
                                    continue;
                                }
                                if let Some(m) = marker {
                                    if name.as_str() <= m {
                                        continue;
                                    }
                                }
                                let rest = &name[prefix.len()..];
                                if let Some(d) = delim {
                                    if let Some(pos) = rest.find(d) {
                                        let sub = format!("{}{}", prefix, &rest[..=pos]);
                                        if seen_subdirs.insert(sub.clone()) {
                                            out.push(json!({"subdir": sub}));
                                        }
                                        continue;
                                    }
                                }
                                out.push(json!({
                                    "name": name,
                                    "bytes": data.len(),
                                    "hash": "abc123",
                                    "content_type": "application/octet-stream"
                                }));
                            }
                            return (StatusCode::OK, Json(out)).into_response();
                        }
                        StatusCode::OK.into_response()
                    }
                }
            }),
        )
        .route(
            "/v1/AUTH_test/{container}/{*object}",
            any({
                let st = state.clone();
                move |AxumPath((container, object)): AxumPath<(String, String)>,
                      method: axum::http::Method,
                      headers: HeaderMap,
                      body: Bytes| {
                    let st = st.clone();
                    async move {
                        let cur = st.token.lock().unwrap().clone();
                        if headers.get("x-auth-token").and_then(|v| v.to_str().ok()) != Some(&cur) {
                            return (StatusCode::UNAUTHORIZED, "bad token").into_response();
                        }
                        if method == axum::http::Method::PUT {
                            if let Some(copy_from) =
                                headers.get("x-copy-from").and_then(|v| v.to_str().ok())
                            {
                                let trimmed = copy_from.trim_start_matches('/');
                                let (sc, so) = trimmed.split_once('/').unwrap();
                                let so_decoded = so.replace("%20", " ");
                                let mut objs = st.objects.lock().unwrap();
                                let src = objs.get(&(sc.to_string(), so_decoded)).unwrap().clone();
                                objs.insert((container, object), src);
                                return StatusCode::CREATED.into_response();
                            }
                            st.objects
                                .lock()
                                .unwrap()
                                .insert((container, object), (body.to_vec(), BTreeMap::new()));
                            return StatusCode::CREATED.into_response();
                        }
                        if method == axum::http::Method::POST {
                            let mut objs = st.objects.lock().unwrap();
                            let Some((_, meta)) = objs.get_mut(&(container, object)) else {
                                return StatusCode::NOT_FOUND.into_response();
                            };
                            for (k, v) in headers.iter() {
                                if k.as_str().starts_with("x-object-meta-") {
                                    meta.insert(
                                        k.as_str().to_string(),
                                        v.to_str().unwrap().to_string(),
                                    );
                                }
                            }
                            return StatusCode::ACCEPTED.into_response();
                        }
                        if method == axum::http::Method::GET {
                            let objs = st.objects.lock().unwrap();
                            let Some((data, _)) = objs.get(&(container, object)) else {
                                return StatusCode::NOT_FOUND.into_response();
                            };
                            if let Some(range) = headers.get("range").and_then(|v| v.to_str().ok())
                            {
                                if let Some(off_s) = range
                                    .strip_prefix("bytes=")
                                    .and_then(|s| s.strip_suffix('-'))
                                {
                                    let off: usize = off_s.parse().unwrap_or(0);
                                    return (StatusCode::PARTIAL_CONTENT, data[off..].to_vec())
                                        .into_response();
                                }
                            }
                            return (StatusCode::OK, data.clone()).into_response();
                        }
                        if method == axum::http::Method::HEAD {
                            let objs = st.objects.lock().unwrap();
                            let Some((data, _)) = objs.get(&(container, object)) else {
                                return StatusCode::NOT_FOUND.into_response();
                            };
                            return (StatusCode::OK, [("content-length", data.len().to_string())])
                                .into_response();
                        }
                        if method == axum::http::Method::DELETE {
                            let mut objs = st.objects.lock().unwrap();
                            if objs.remove(&(container, object)).is_none() {
                                return StatusCode::NOT_FOUND.into_response();
                            }
                            return StatusCode::NO_CONTENT.into_response();
                        }
                        StatusCode::METHOD_NOT_ALLOWED.into_response()
                    }
                }
            }),
        );

    let (base_url, handle) = spawn_axum_server(app).await;
    *state.base_url.lock().unwrap() = base_url.clone();
    let cancel = CancellationToken::new();

    // Negative: bad credentials
    let mut bad_swift = SwiftConnection::new();
    let bad_err = bad_swift
        .connect(
            &ConnectionCredentials {
                protocol: ProtocolKind::OpenStackSwift,
                host: base_url.clone(),
                port: 0,
                username: "swiftuser".to_string(),
                password_or_token: Some("wrongpass".to_string()),
                initial_path: None,
                trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
            },
            &cancel,
        )
        .await
        .expect_err("bad swift auth");
    assert_eq!(bad_err.kind, ErrorKind::AuthenticationFailed);

    // Positive: Auth v1
    let mut v1_conn = SwiftConnection::with_protocol(ProtocolKind::RackspaceCloudFiles)
        .with_auth_mode(SwiftAuthMode::AuthV1);
    v1_conn
        .connect(
            &ConnectionCredentials {
                protocol: ProtocolKind::RackspaceCloudFiles,
                host: base_url.clone(),
                port: 0,
                username: "swiftuser".to_string(),
                password_or_token: Some("swiftpass".to_string()),
                initial_path: None,
                trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
            },
            &cancel,
        )
        .await
        .expect("Auth v1 connect");

    let cont = VfsPath::parse("/swift-c1").unwrap();
    v1_conn.mkdir(&cont, None, &cancel).await.unwrap();
    let obj_p = cont.join("hello.txt").unwrap();
    let mut src = std::io::Cursor::new(b"swift-stream-payload".to_vec());
    v1_conn
        .upload_stream(
            &TransferRequest {
                remote_path: obj_p.clone(),
                byte_offset: 0,
                total_size: Some(20),
                gzipped: false,
            },
            &mut src,
            None,
            &cancel,
        )
        .await
        .expect("swift upload_stream");

    // 401 refresh test
    state.force_401_once.store(true, Ordering::SeqCst);
    let containers = v1_conn
        .list_dir(&VfsPath::root(), &cancel)
        .await
        .expect("list after 401 refresh");
    assert_eq!(containers.len(), 1);

    // Keystone v3 connect + CRUD + X-Copy-From + X-Object-Meta-*
    let mut ks_conn = SwiftConnection::new()
        .with_auth_mode(SwiftAuthMode::KeystoneV3)
        .with_keystone_scope("Default", Some("demo".to_string()));
    ks_conn
        .connect(
            &ConnectionCredentials {
                protocol: ProtocolKind::OpenStackSwift,
                host: base_url.clone(),
                port: 0,
                username: "swiftuser".to_string(),
                password_or_token: Some("swiftpass".to_string()),
                initial_path: None,
                trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
            },
            &cancel,
        )
        .await
        .expect("Keystone v3 connect");

    let dl = ks_conn
        .download(
            &TransferRequest {
                remote_path: obj_p.clone(),
                byte_offset: 6,
                total_size: None,
                gzipped: false,
            },
            &cancel,
        )
        .await
        .expect("swift range download");
    assert_eq!(dl, b"stream-payload");

    ks_conn
        .remote_copy(&obj_p, &cont, "copy.txt", &cancel)
        .await
        .expect("X-Copy-From");
    ks_conn
        .change_attributes(
            &cont.join("copy.txt").unwrap(),
            &FilePermissions {
                mode: Some(0o644),
                ..Default::default()
            },
            &cancel,
        )
        .await
        .expect("X-Object-Meta-*");

    // Malformed JSON
    state.force_malformed_json.store(true, Ordering::SeqCst);
    let mal_err = ks_conn
        .list_dir(&VfsPath::root(), &cancel)
        .await
        .expect_err("malformed swift json");
    assert_eq!(mal_err.kind, ErrorKind::MalformedResponse);
    state.force_malformed_json.store(false, Ordering::SeqCst);

    // Cancellation
    let pre_cancel = CancellationToken::new();
    pre_cancel.cancel();
    let c_err = ks_conn
        .download(
            &TransferRequest {
                remote_path: obj_p.clone(),
                byte_offset: 0,
                total_size: None,
                gzipped: false,
            },
            &pre_cancel,
        )
        .await
        .expect_err("cancelled");
    assert_eq!(c_err.kind, ErrorKind::Cancelled);

    // Teardown
    ks_conn.delete(&obj_p, &cancel).await.unwrap();
    ks_conn
        .delete(&cont.join("copy.txt").unwrap(), &cancel)
        .await
        .unwrap();
    ks_conn.delete(&cont, &cancel).await.unwrap();
    ks_conn.disconnect().await.unwrap();
    v1_conn.disconnect().await.unwrap();
    handle.abort();

    // Unused variable silence
    let _ = ConnectionOptions::default();
}
