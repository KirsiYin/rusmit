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
    ConnectionCredentials, ProgressCallback, RemoteConnection, StreamingRemoteConnection,
    TransferRequest,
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

async fn exercise_minio_uploads_and_reads(
    conn: &mut S3Connection,
    bucket_path: &VfsPath,
    cancel: &CancellationToken,
) -> (VfsPath, Vec<u8>) {
    conn.mkdir(bucket_path, None, cancel)
        .await
        .expect("create MinIO bucket");
    let folder_path = bucket_path.join("docs").unwrap();
    conn.mkdir(&folder_path, None, cancel)
        .await
        .expect("create folder marker");

    let small_path = folder_path.join("hello world.txt").unwrap();
    let small_payload = b"rusmit S3 single PUT payload".to_vec();
    let small_req = TransferRequest {
        remote_path: small_path.clone(),
        byte_offset: 0,
        total_size: Some(small_payload.len() as u64),
        gzipped: false,
    };
    let written = conn
        .upload(&small_req, &small_payload, cancel)
        .await
        .expect("small upload");
    assert_eq!(written, small_payload.len() as u64);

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
        .upload_stream(&large_req, &mut cursor, Some(&progress_cb), cancel)
        .await
        .expect("multipart upload_stream >= 5 MiB");
    assert_eq!(mp_written, large_size as u64);
    assert_eq!(progress_bytes.load(Ordering::SeqCst), large_size);

    let root_entries = conn
        .list_dir(bucket_path, cancel)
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
    assert_eq!(
        conn.stat(&large_path, cancel).await.unwrap().size_bytes,
        large_size as u64
    );
    conn.change_dir(&folder_path, cancel)
        .await
        .expect("cd docs");
    assert_eq!(conn.pwd(cancel).await.unwrap(), folder_path);
    assert_eq!(
        conn.download(&large_req, cancel).await.unwrap(),
        large_payload
    );

    let mut range_sink = Vec::new();
    conn.download_stream(
        &TransferRequest {
            remote_path: small_path.clone(),
            byte_offset: 12,
            total_size: None,
            gzipped: false,
        },
        &mut range_sink,
        None,
        cancel,
    )
    .await
    .expect("range download_stream");
    assert_eq!(range_sink, &small_payload[12..]);
    (small_path, small_payload)
}

async fn exercise_minio_copy_presign_and_abort(
    conn: &S3Connection,
    creds: &ConnectionCredentials,
    bucket: &str,
    bucket_path: &VfsPath,
    small: (&VfsPath, &[u8]),
    cancel: &CancellationToken,
) {
    let (small_path, small_payload) = small;
    let presigned = conn
        .generate_signed_url(small_path, 300)
        .await
        .expect("presign URL");
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let fetched = http.get(&presigned).send().await.expect("GET presigned");
    assert_eq!(fetched.status(), StatusCode::OK);
    assert_eq!(fetched.bytes().await.unwrap().as_ref(), small_payload);

    conn.remote_copy(small_path, bucket_path, "copied.txt", cancel)
        .await
        .expect("remote_copy");
    let copied_path = bucket_path.join("copied.txt").unwrap();
    assert_eq!(
        conn.stat(&copied_path, cancel).await.unwrap().size_bytes,
        small_payload.len() as u64
    );

    let moved_path = bucket_path.join("moved.txt").unwrap();
    conn.move_node(&copied_path, bucket_path, "moved.txt", cancel)
        .await
        .expect("move_node");
    assert_eq!(
        conn.stat(&copied_path, cancel).await.unwrap_err().kind,
        ErrorKind::NotFound
    );

    let acl_res = conn
        .change_attributes(
            &moved_path,
            &FilePermissions {
                s3_acl: Some("public-read".to_string()),
                ..Default::default()
            },
            cancel,
        )
        .await;
    assert!(acl_res.is_ok() || acl_res.unwrap_err().kind == ErrorKind::UnsupportedOperation);
    assert_eq!(
        conn.stat(&bucket_path.join("does-not-exist.txt").unwrap(), cancel)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::NotFound
    );

    let cancel_token = CancellationToken::new();
    let mut reader = CancellingChunkReader {
        chunks: vec![
            vec![0xABu8; MIN_S3_PART_SIZE as usize],
            vec![0xCDu8; MIN_S3_PART_SIZE as usize],
        ],
        idx: 0,
        offset_in_chunk: 0,
        cancel_after_chunks: 2,
        token: cancel_token.clone(),
    };
    let abort_req = TransferRequest {
        remote_path: bucket_path.join("aborted-mp.bin").unwrap(),
        byte_offset: 0,
        total_size: Some(2 * MIN_S3_PART_SIZE),
        gzipped: false,
    };
    let abort_err = conn
        .upload_stream(&abort_req, &mut reader, None, &cancel_token)
        .await
        .unwrap_err();
    assert_eq!(abort_err.kind, ErrorKind::Cancelled);

    let base_url = format!("http://{}:{}", creds.host, creds.port);
    let uploads_xml =
        list_minio_multipart_uploads(&base_url, bucket, "minioadmin", "minioadmin").await;
    assert!(
        !uploads_xml.contains("<UploadId>"),
        "AbortMultipartUpload leaked: {uploads_xml}"
    );
    conn.keep_alive(cancel).await.expect("keep_alive");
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

    let bad_creds = minio_creds("minioadmin", "wrong-secret-key-999");
    assert_eq!(
        S3Connection::new()
            .connect(&bad_creds, &cancel)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::AuthenticationFailed
    );

    let creds = minio_creds("minioadmin", "minioadmin");
    conn.connect(&creds, &cancel)
        .await
        .expect("MinIO connect succeeds");
    assert_eq!(conn.pwd(&cancel).await.unwrap(), VfsPath::root());

    let test_result = std::panic::AssertUnwindSafe(async {
        let (small_path, small_payload) =
            exercise_minio_uploads_and_reads(&mut conn, &bucket_path, &cancel).await;
        exercise_minio_copy_presign_and_abort(
            &conn,
            &creds,
            &bucket,
            &bucket_path,
            (&small_path, &small_payload),
            &cancel,
        )
        .await;
        for entry in transcript.snapshot() {
            assert!(!entry.text.contains("minioadmin\n"));
            assert!(!entry.text.contains("AWS4-HMAC-SHA256 Credential="));
        }
    })
    .catch_unwind()
    .await;

    for child in ["docs", "big-blob.bin", "moved.txt"] {
        let _ = conn
            .delete(&bucket_path.join(child).unwrap(), &cancel)
            .await;
    }
    let _ = conn.delete(&bucket_path, &cancel).await;
    let _ = conn.disconnect().await;
    assert!(test_result.is_ok(), "MinIO live test panicked");
}

#[derive(Clone, Default)]
struct StsS3MockState {
    seen_security_tokens: Arc<Mutex<Vec<String>>>,
    seen_acls: Arc<Mutex<Vec<String>>>,
    malformed_xml: Arc<AtomicBool>,
}

fn build_sts_s3_mock_router(state: StsS3MockState) -> Router {
    Router::new()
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
                        if !text.contains("Action=AssumeRole") {
                            return (StatusCode::BAD_REQUEST, "bad request").into_response();
                        }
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
                        (
                            StatusCode::OK,
                            r#"<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>test-temp-key-123</AccessKeyId><SecretAccessKey>TempSecretKey456</SecretAccessKey><SessionToken>StsSessionToken789</SessionToken><Expiration>2026-12-06T00:00:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>"#,
                        )
                            .into_response()
                    }
                }
            })
            .get({
                let st = state;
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
        )
}

#[tokio::test]
async fn s3_iam_sts_and_malformed_xml_scenarios() {
    let state = StsS3MockState::default();
    let (base_url, handle) = spawn_axum_server(build_sts_s3_mock_router(state.clone())).await;
    let cancel = CancellationToken::new();
    let trust = TlsTrustPolicy::InsecureTestbedOnly;
    let role_ok = "arn:aws:iam::123456789012:role/RusmitSync";

    let temp = S3IamConnection::assume_role(
        &base_url,
        role_ok,
        "test-sess",
        "test-base-key",
        "test-base-secret",
        "us-east-1",
        &trust,
        &cancel,
    )
    .await
    .expect("STS assume_role");
    assert_eq!(
        (temp.access_key_id.as_str(), temp.session_token.as_str()),
        ("test-temp-key-123", "StsSessionToken789")
    );

    let mut iam_conn = S3IamConnection::new()
        .with_sts_config(&base_url, role_ok, "test-sess", "us-east-1")
        .expect("sts config");
    let creds = ConnectionCredentials {
        protocol: ProtocolKind::S3IamRole,
        host: base_url.clone(),
        port: 0,
        username: "test-base-key".to_string(),
        password_or_token: Some("test-base-secret".to_string()),
        initial_path: None,
        trust_policy: trust.clone(),
    };
    iam_conn
        .connect(&creds, &cancel)
        .await
        .expect("iam connect");
    let buckets = iam_conn
        .list_dir(&VfsPath::root(), &cancel)
        .await
        .expect("list");
    assert_eq!((buckets.len(), buckets[0].name.as_str()), (1, "iam-bucket"));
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

    let deny_err = S3IamConnection::assume_role(
        &base_url,
        "arn:aws:iam::123456789012:role/Deny",
        "test-sess",
        "test-base-key",
        "test-base-secret",
        "us-east-1",
        &trust,
        &cancel,
    )
    .await
    .unwrap_err();
    assert_eq!(deny_err.kind, ErrorKind::PermissionDenied);

    state.malformed_xml.store(true, Ordering::SeqCst);
    let mal_err = S3IamConnection::assume_role(
        &base_url,
        role_ok,
        "test-sess",
        "test-base-key",
        "test-base-secret",
        "us-east-1",
        &trust,
        &cancel,
    )
    .await
    .unwrap_err();
    assert_eq!(mal_err.kind, ErrorKind::MalformedResponse);

    let tmp_dir = std::env::temp_dir().join(format!("aws_ini_{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let (creds_file, cfg_file) = (tmp_dir.join("credentials"), tmp_dir.join("config"));
    std::fs::write(
        &creds_file,
        "[dev]\naws_access_key_id = test-dev-key\naws_secret_access_key = test-dev-sec\n",
    )
    .unwrap();
    std::fs::write(&cfg_file, "[profile dev]\nregion = us-west-2\n").unwrap();
    let loaded =
        AwsCredentialsLoader::load_from_paths(Some(&creds_file), Some(&cfg_file), "dev").unwrap();
    assert_eq!(
        (loaded.access_key_id.as_deref(), loaded.region.as_deref()),
        (Some("test-dev-key"), Some("us-west-2"))
    );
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

fn build_b2_auth_and_bucket_router(state: &B2MockState) -> Router {
    Router::new()
        .route(
            "/b2api/v2/b2_authorize_account",
            get({
                let st = state.clone();
                move |headers: HeaderMap| {
                    let st = st.clone();
                    async move {
                        let expected = format!("Basic {}", BASE64.encode("key_id_1:app_key_secret"));
                        if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(&expected) {
                            return (StatusCode::UNAUTHORIZED, Json(json!({"code":"unauthorized","message":"invalid basic auth"}))).into_response();
                        }
                        let mut tok = st.token.lock().unwrap();
                        *tok = format!("tok_{}", Uuid::new_v4().simple());
                        let base = st.base_url.lock().unwrap().clone();
                        (StatusCode::OK, Json(json!({
                            "accountId": "acct_001", "authorizationToken": *tok, "apiUrl": base,
                            "downloadUrl": base, "recommendedPartSize": 1024, "absoluteMinimumPartSize": 512
                        }))).into_response()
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
                            return (StatusCode::UNAUTHORIZED, Json(json!({"code":"expired_auth_token","message":"expired"}))).into_response();
                        }
                        if st.inject_429_once.swap(false, Ordering::SeqCst) {
                            return (StatusCode::TOO_MANY_REQUESTS, [("Retry-After", "0")], Json(json!({"code":"too_many_requests","message":"slow"}))).into_response();
                        }
                        let cur_tok = st.token.lock().unwrap().clone();
                        if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(&cur_tok) {
                            return (StatusCode::UNAUTHORIZED, Json(json!({"code":"bad_auth_token","message":"bad token"}))).into_response();
                        }
                        if st.inject_malformed_json.load(Ordering::SeqCst) {
                            return (StatusCode::OK, "{broken_b2_json").into_response();
                        }
                        let buckets: Vec<_> = st.buckets.lock().unwrap().iter().map(|(n, id)| json!({"bucketId": id, "bucketName": n})).collect();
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
                        (StatusCode::OK, Json(json!({"bucketId": id, "bucketName": name}))).into_response()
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
}

fn b2_list_file_names_response(st: &B2MockState, req: &serde_json::Value) -> Response {
    let bid = req["bucketId"].as_str().unwrap();
    let prefix = req["prefix"].as_str().unwrap_or("");
    let delim = req["delimiter"].as_str();
    let start = req["startFileName"].as_str();
    let files_guard = st.files.lock().unwrap();
    let mut out = Vec::new();
    let mut seen_folders = std::collections::BTreeSet::new();
    for ((b, name), (fid, data)) in files_guard.iter() {
        if b != bid || !name.starts_with(prefix) || start.is_some_and(|s| name.as_str() < s) {
            continue;
        }
        let rest = &name[prefix.len()..];
        if let Some(pos) = delim.and_then(|d| rest.find(d)) {
            let folder = format!("{}{}", prefix, &rest[..=pos]);
            if seen_folders.insert(folder.clone()) {
                out.push(json!({"fileName": folder, "contentLength": 0, "action": "folder"}));
            }
            continue;
        }
        out.push(json!({
            "fileId": fid, "fileName": name, "contentLength": data.len(),
            "action": "upload", "uploadTimestamp": 1_700_000_000_000i64
        }));
    }
    let next_name = (out.len() > 2 && start.is_none()).then(|| {
        let nm = out[2]["fileName"].as_str().unwrap().to_string();
        out.truncate(2);
        nm
    });
    (
        StatusCode::OK,
        Json(json!({ "files": out, "nextFileName": next_name })),
    )
        .into_response()
}

fn build_b2_list_and_upload_router(state: &B2MockState) -> Router {
    Router::new()
        .route(
            "/b2api/v2/b2_list_file_names",
            post({
                let st = state.clone();
                move |Json(req): Json<serde_json::Value>| {
                    let st = st.clone();
                    async move { b2_list_file_names_response(&st, &req) }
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
                            .map(|((_, name), (fid, data))| json!({"fileId": fid, "fileName": name, "contentLength": data.len(), "action": "upload"}))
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
                        (StatusCode::OK, Json(json!({"uploadUrl": format!("{base}/upload/{bid}"), "authorizationToken": "up_tok"}))).into_response()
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
                        let got_sha1 = headers.get("x-bz-content-sha1").and_then(|v| v.to_str().ok()).unwrap_or("");
                        if got_sha1 != expected_sha1 {
                            return (StatusCode::BAD_REQUEST, Json(json!({"code":"bad_request","message":"SHA1 mismatch"}))).into_response();
                        }
                        let name = headers.get("x-bz-file-name").and_then(|v| v.to_str().ok()).unwrap().replace("%20", " ");
                        let fid = format!("fid_{}", Uuid::new_v4().simple());
                        st.files.lock().unwrap().insert((bucket_id, name.clone()), (fid.clone(), body.to_vec()));
                        (StatusCode::OK, Json(json!({"fileId": fid, "fileName": name}))).into_response()
                    }
                }
            }),
        )
}

fn b2_download_file_response(
    st: &B2MockState,
    bucket: &str,
    key: String,
    headers: &HeaderMap,
) -> Response {
    let Some(bid) = st.buckets.lock().unwrap().get(bucket).cloned() else {
        return (StatusCode::NOT_FOUND, Json(json!({"code":"not_found"}))).into_response();
    };
    let files = st.files.lock().unwrap();
    let Some((_, data)) = files.get(&(bid, key)) else {
        return (StatusCode::NOT_FOUND, Json(json!({"code":"not_found"}))).into_response();
    };
    if let Some(off) = headers
        .get("range")
        .and_then(|v| v.to_str().ok())
        .and_then(|r| r.strip_prefix("bytes="))
        .and_then(|s| s.strip_suffix('-'))
        .and_then(|s| s.parse::<usize>().ok())
    {
        return (StatusCode::PARTIAL_CONTENT, data[off..].to_vec()).into_response();
    }
    (StatusCode::OK, data.clone()).into_response()
}

fn build_b2_file_mutation_router(state: &B2MockState) -> Router {
    Router::new()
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
                    async move { b2_download_file_response(&st, &bucket, key, &headers) }
                }
            }),
        )
}

fn build_b2_large_and_file_ops_router(state: &B2MockState) -> Router {
    Router::new()
        .route("/b2api/v2/b2_start_large_file", post({
            let st = state.clone();
            move |Json(req): Json<serde_json::Value>| {
                let st = st.clone();
                async move {
                    let fid = format!("lf_{}", Uuid::new_v4().simple());
                    let bid = req["bucketId"].as_str().unwrap().to_string();
                    let name = req["fileName"].as_str().unwrap().to_string();
                    st.large_parts.lock().unwrap().insert(fid.clone(), (bid, name, BTreeMap::new()));
                    (StatusCode::OK, Json(json!({"fileId": fid}))).into_response()
                }
            }
        }))
        .route("/b2api/v2/b2_get_upload_part_url", post({
            let st = state.clone();
            move |Json(req): Json<serde_json::Value>| {
                let st = st.clone();
                async move {
                    let fid = req["fileId"].as_str().unwrap();
                    let base = st.base_url.lock().unwrap().clone();
                    (StatusCode::OK, Json(json!({"uploadUrl": format!("{base}/upload_part/{fid}"), "authorizationToken": "part_tok"}))).into_response()
                }
            }
        }))
        .route("/upload_part/{file_id}", post({
            let st = state.clone();
            move |AxumPath(file_id): AxumPath<String>, headers: HeaderMap, body: Bytes| {
                let st = st.clone();
                async move {
                    let part_num: u32 = headers.get("x-bz-part-number").and_then(|v| v.to_str().ok()).unwrap().parse().unwrap();
                    assert_eq!(headers.get("x-bz-content-sha1").and_then(|v| v.to_str().ok()).unwrap(), hex::encode(Sha1::digest(&body)));
                    if let Some((_, _, parts)) = st.large_parts.lock().unwrap().get_mut(&file_id) {
                        parts.insert(part_num, body.to_vec());
                    }
                    (StatusCode::OK, Json(json!({"fileId": file_id, "partNumber": part_num}))).into_response()
                }
            }
        }))
        .route("/b2api/v2/b2_finish_large_file", post({
            let st = state.clone();
            move |Json(req): Json<serde_json::Value>| {
                let st = st.clone();
                async move {
                    let fid = req["fileId"].as_str().unwrap().to_string();
                    let (bid, name, parts) = st.large_parts.lock().unwrap().remove(&fid).unwrap();
                    let combined: Vec<u8> = parts.into_values().flatten().collect();
                    st.files.lock().unwrap().insert((bid, name.clone()), (fid.clone(), combined));
                    (StatusCode::OK, Json(json!({"fileId": fid, "fileName": name}))).into_response()
                }
            }
        }))
        .route("/b2api/v2/b2_cancel_large_file", post({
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
        }))
        .merge(build_b2_file_mutation_router(state))
}

async fn exercise_b2_bucket_and_large_uploads(
    conn: &B2Connection,
    bkt: &VfsPath,
    cancel: &CancellationToken,
) {
    conn.mkdir(bkt, None, cancel)
        .await
        .expect("create b2 bucket");
    conn.mkdir(&bkt.join("sub").unwrap(), None, cancel)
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
            cancel,
        )
        .await
        .expect("small b2 upload");
    }
    let listed = conn.list_dir(bkt, cancel).await.expect("paginated list");
    assert!(
        listed
            .iter()
            .any(|n| n.name == "sub" && n.kind == NodeKind::Folder)
    );
    assert!(listed.iter().any(|n| n.name == "c.txt"));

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
            cancel,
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
            cancel,
        )
        .await
        .expect("b2 range download");
    assert_eq!(dl, &large_data[500..]);

    conn.remote_copy(&large_path, bkt, "large-copy.bin", cancel)
        .await
        .expect("b2 copy");
    conn.delete(&bkt.join("large-copy.bin").unwrap(), cancel)
        .await
        .expect("b2 delete");
}

#[tokio::test]
async fn b2_mock_all_five_scenarios() {
    let state = B2MockState::new();
    let app = build_b2_auth_and_bucket_router(&state)
        .merge(build_b2_list_and_upload_router(&state))
        .merge(build_b2_large_and_file_ops_router(&state));

    let (base_url, handle) = spawn_axum_server(app).await;
    *state.base_url.lock().unwrap() = base_url.clone();
    let cancel = CancellationToken::new();

    let bad_creds = ConnectionCredentials {
        protocol: ProtocolKind::B2,
        host: base_url.clone(),
        port: 0,
        username: "key_id_1".to_string(),
        password_or_token: Some("wrong_app_key".to_string()),
        initial_path: None,
        trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
    };
    assert_eq!(
        B2Connection::new()
            .connect(&bad_creds, &cancel)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::AuthenticationFailed
    );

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
            password_or_token: Some("app_key_secret".to_string()),
            ..bad_creds
        },
        &cancel,
    )
    .await
    .expect("B2 connect");

    state.inject_429_once.store(true, Ordering::SeqCst);
    state.inject_401_once.store(true, Ordering::SeqCst);
    assert!(
        conn.list_dir(&VfsPath::root(), &cancel)
            .await
            .unwrap()
            .is_empty()
    );

    let bkt = VfsPath::parse("/b2-bucket").unwrap();
    exercise_b2_bucket_and_large_uploads(&conn, &bkt, &cancel).await;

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
        .unwrap_err();
    assert_eq!(cancel_err.kind, ErrorKind::Cancelled);
    assert!(!state.cancelled_large_files.lock().unwrap().is_empty());

    state.inject_malformed_json.store(true, Ordering::SeqCst);
    assert_eq!(
        conn.list_dir(&VfsPath::root(), &cancel)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::MalformedResponse
    );
    state.inject_malformed_json.store(false, Ordering::SeqCst);

    conn.delete(&bkt, &cancel).await.expect("delete b2 bucket");
    conn.disconnect().await.unwrap();
    handle.abort();
}

async fn exercise_azurite_blob_lifecycle(
    conn: &AzureConnection,
    container_path: &VfsPath,
    cancel: &CancellationToken,
) {
    conn.mkdir(container_path, None, cancel)
        .await
        .expect("create Azurite container");
    let sub_path = container_path.join("folder").unwrap();
    conn.mkdir(&sub_path, None, cancel)
        .await
        .expect("create subfolder marker");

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
        cancel,
    )
    .await
    .expect("small blob upload");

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
            cancel,
        )
        .await
        .expect("PutBlock/PutBlockList upload_stream");
    assert_eq!(uploaded, big_size as u64);

    let entries = conn
        .list_dir(container_path, cancel)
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

    let dl = conn
        .download(
            &TransferRequest {
                remote_path: big_path,
                byte_offset: 0,
                total_size: None,
                gzipped: false,
            },
            cancel,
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
            cancel,
        )
        .await
        .expect("range download");
    assert_eq!(range_dl, &small_data[8..]);

    conn.remote_copy(&small_path, container_path, "copied.txt", cancel)
        .await
        .expect("Azurite remote_copy");
    let copied_path = container_path.join("copied.txt").unwrap();
    conn.move_node(&copied_path, container_path, "moved.txt", cancel)
        .await
        .expect("Azurite move_node");
    assert_eq!(
        conn.stat(&container_path.join("moved.txt").unwrap(), cancel)
            .await
            .unwrap()
            .size_bytes,
        small_data.len() as u64
    );
}

async fn verify_azurite_shared_key_and_errors(
    conn: &AzureConnection,
    container_path: &VfsPath,
    cancel: &CancellationToken,
) {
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
    assert_eq!(no_xms_resp.status(), StatusCode::OK);

    assert_eq!(
        conn.stat(&container_path.join("no-such-blob").unwrap(), cancel)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::NotFound
    );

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
        .unwrap_err();
    assert_eq!(cerr.kind, ErrorKind::Cancelled);
}

#[tokio::test]
async fn azure_live_azurite_blob_positive_negative_cancel_and_teardown() {
    let cancel = CancellationToken::new();
    let container = format!("az-int-{}", Uuid::new_v4().simple());
    let container_path = VfsPath::parse(&format!("/{container}")).unwrap();

    let bad_key = BASE64.encode([0u8; 64]);
    assert_eq!(
        AzureConnection::new()
            .connect(&azurite_creds(DEFAULT_AZURITE_ACCOUNT, &bad_key), &cancel)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::AuthenticationFailed
    );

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
        exercise_azurite_blob_lifecycle(&conn, &container_path, &cancel).await;
        verify_azurite_shared_key_and_errors(&conn, &container_path, &cancel).await;
    })
    .catch_unwind()
    .await;

    for child in ["folder", "big-blocks.bin", "moved.txt"] {
        let _ = conn
            .delete(&container_path.join(child).unwrap(), &cancel)
            .await;
    }
    let _ = conn.delete(&container_path, &cancel).await;
    let _ = conn.disconnect().await;
    assert!(test_result.is_ok(), "Azurite live test panicked");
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

fn handle_azure_share_item_request(
    st: &AzureFileShareMockState,
    share: String,
    rel: String,
    q: &ShareQuery,
    method: &axum::http::Method,
    headers: &HeaderMap,
    body: &Bytes,
) -> Response {
    if *method == axum::http::Method::PUT {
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
            files.get_mut(&(share, rel)).unwrap()[parts[0]..=parts[1]].copy_from_slice(body);
            return StatusCode::CREATED.into_response();
        }
        if headers.get("x-ms-type").and_then(|v| v.to_str().ok()) == Some("file") {
            let len: usize = headers
                .get("x-ms-content-length")
                .and_then(|v| v.to_str().ok())
                .unwrap()
                .parse()
                .unwrap();
            st.files
                .lock()
                .unwrap()
                .insert((share, rel), vec![0u8; len]);
            return StatusCode::CREATED.into_response();
        }
    } else if *method == axum::http::Method::GET {
        if q.restype.as_deref() == Some("directory") && q.comp.as_deref() == Some("list") {
            let prefix = format!("{rel}/");
            let mut xml = String::from(
                r#"<?xml version="1.0" encoding="utf-8"?><EnumerationResults><Entries>"#,
            );
            for ((sh, f), data) in st.files.lock().unwrap().iter() {
                if sh == &share && f.starts_with(&prefix) {
                    let name = &f[prefix.len()..];
                    xml.push_str(&format!("<File><Name>{name}</Name><Properties><Content-Length>{}</Content-Length></Properties></File>", data.len()));
                }
            }
            xml.push_str("</Entries></EnumerationResults>");
            return (StatusCode::OK, xml).into_response();
        }
        return st
            .files
            .lock()
            .unwrap()
            .get(&(share, rel))
            .cloned()
            .map_or_else(
                || StatusCode::NOT_FOUND.into_response(),
                |data| (StatusCode::OK, data).into_response(),
            );
    } else if *method == axum::http::Method::HEAD {
        return st.files.lock().unwrap().get(&(share, rel)).map_or_else(
            || StatusCode::NOT_FOUND.into_response(),
            |data| (StatusCode::OK, [("content-length", data.len().to_string())]).into_response(),
        );
    } else if *method == axum::http::Method::DELETE {
        st.files
            .lock()
            .unwrap()
            .remove(&(share.clone(), rel.clone()));
        st.dirs.lock().unwrap().remove(&(share, rel));
        return StatusCode::ACCEPTED.into_response();
    }
    StatusCode::BAD_REQUEST.into_response()
}

fn build_azure_file_share_router(state: &AzureFileShareMockState) -> Router {
    let list_shares_handler = {
        let st = state.clone();
        move |Query(q): Query<ShareQuery>| {
            let st = st.clone();
            async move {
                if st.malformed.load(Ordering::SeqCst) {
                    return (StatusCode::OK, "<EnumerationResults><Broken").into_response();
                }
                if q.comp.as_deref() == Some("list") {
                    let items: String = st
                        .shares
                        .lock()
                        .unwrap()
                        .iter()
                        .map(|s| format!("<Share><Name>{s}</Name></Share>"))
                        .collect();
                    return (StatusCode::OK, format!(r#"<?xml version="1.0" encoding="utf-8"?><EnumerationResults><Shares>{items}</Shares></EnumerationResults>"#)).into_response();
                }
                (StatusCode::BAD_REQUEST, "bad query").into_response()
            }
        }
    };

    Router::new()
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
                            for (_, d) in st.dirs.lock().unwrap().iter().filter(|(sh, d)| sh == &share && !d.contains('/')) {
                                xml.push_str(&format!("<Directory><Name>{d}</Name></Directory>"));
                            }
                            for ((_, f), data) in st.files.lock().unwrap().iter().filter(|((sh, f), _)| sh == &share && !f.contains('/')) {
                                xml.push_str(&format!("<File><Name>{f}</Name><Properties><Content-Length>{}</Content-Length></Properties></File>", data.len()));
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
                    async move { handle_azure_share_item_request(&st, share, rel, &q, &method, &headers, &body) }
                }
            }),
        )
}

#[tokio::test]
async fn azure_file_shares_mock_scenarios() {
    let state = AzureFileShareMockState::default();
    let (base_url, handle) = spawn_axum_server(build_azure_file_share_router(&state)).await;
    let cancel = CancellationToken::new();

    let mut conn = AzureConnection::with_mode(AzureStorageMode::FileShares)
        .with_block_size(4)
        .unwrap();
    conn.connect(
        &ConnectionCredentials {
            protocol: ProtocolKind::Azure,
            host: base_url,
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

    let stream_p = sub.join("streamed.bin").unwrap();
    let stream_payload = b"0123456789abcdef";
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
                remote_path: stream_p,
                byte_offset: 0,
                total_size: None,
                gzipped: false,
            },
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(stream_dl, stream_payload);

    state.malformed.store(true, Ordering::SeqCst);
    assert_eq!(
        conn.list_dir(&VfsPath::root(), &cancel)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::MalformedResponse
    );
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

fn build_swift_auth_and_root_router(state: &SwiftMockState) -> Router {
    Router::new()
        .route("/auth/v1.0", get({
            let st = state.clone();
            move |headers: HeaderMap| {
                let st = st.clone();
                async move {
                    let u = headers.get("x-auth-user").and_then(|v| v.to_str().ok()).unwrap_or("");
                    let k = headers.get("x-auth-key").and_then(|v| v.to_str().ok()).unwrap_or("");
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
        }))
        .route("/v3/auth/tokens", post({
            let st = state.clone();
            move |Json(req): Json<serde_json::Value>| {
                let st = st.clone();
                async move {
                    let u = req["auth"]["identity"]["password"]["user"]["name"].as_str().unwrap_or("");
                    let p = req["auth"]["identity"]["password"]["user"]["password"].as_str().unwrap_or("");
                    if u != "swiftuser" || p != "swiftpass" {
                        return (StatusCode::UNAUTHORIZED, "bad keystone creds").into_response();
                    }
                    let mut tok = st.token.lock().unwrap();
                    *tok = format!("ks_tok_{}", Uuid::new_v4().simple());
                    let base = st.base_url.lock().unwrap().clone();
                    let body = json!({"token": {"catalog": [{"type": "object-store", "endpoints": [{"interface": "public", "url": format!("{base}/v1/AUTH_test")}]}]}});
                    Response::builder()
                        .status(StatusCode::CREATED)
                        .header("X-Subject-Token", tok.as_str())
                        .header("Content-Type", "application/json")
                        .body(axum::body::Body::from(body.to_string()))
                        .unwrap()
                }
            }
        }))
        .route("/v1/AUTH_test", any({
            let st = state.clone();
            move |method: axum::http::Method, headers: HeaderMap, Query(q): Query<SwiftListQuery>| {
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
                        let list: Vec<_> = st.containers.lock().unwrap().iter()
                            .filter(|c| q.marker.as_deref().is_none_or(|m| c.as_str() > m))
                            .map(|c| json!({"name": c, "count": 0, "bytes": 0}))
                            .collect();
                        return (StatusCode::OK, Json(list)).into_response();
                    }
                    StatusCode::OK.into_response()
                }
            }
        }))
}

fn handle_swift_container_req(
    st: &SwiftMockState,
    container: String,
    method: &axum::http::Method,
    headers: &HeaderMap,
    q: &SwiftListQuery,
) -> Response {
    let cur = st.token.lock().unwrap().clone();
    if headers.get("x-auth-token").and_then(|v| v.to_str().ok()) != Some(&cur) {
        return (StatusCode::UNAUTHORIZED, "bad token").into_response();
    }
    if *method == axum::http::Method::PUT {
        st.containers.lock().unwrap().insert(container);
        return StatusCode::CREATED.into_response();
    }
    if !st.containers.lock().unwrap().contains(&container) {
        return (StatusCode::NOT_FOUND, "no container").into_response();
    }
    if *method == axum::http::Method::HEAD {
        return StatusCode::NO_CONTENT.into_response();
    }
    if *method == axum::http::Method::DELETE {
        st.containers.lock().unwrap().remove(&container);
        return StatusCode::NO_CONTENT.into_response();
    }
    if q.format.as_deref() == Some("json") {
        let prefix = q.prefix.as_deref().unwrap_or("");
        let objs = st.objects.lock().unwrap();
        let mut out = Vec::new();
        let mut seen_subdirs = std::collections::BTreeSet::new();
        for ((c, name), (data, _)) in objs.iter() {
            if c != &container
                || !name.starts_with(prefix)
                || q.marker.as_deref().is_some_and(|m| name.as_str() <= m)
            {
                continue;
            }
            let rest = &name[prefix.len()..];
            if let Some(pos) = q.delimiter.as_deref().and_then(|d| rest.find(d)) {
                let sub = format!("{}{}", prefix, &rest[..=pos]);
                if seen_subdirs.insert(sub.clone()) {
                    out.push(json!({"subdir": sub}));
                }
                continue;
            }
            out.push(json!({"name": name, "bytes": data.len(), "hash": "abc123", "content_type": "application/octet-stream"}));
        }
        return (StatusCode::OK, Json(out)).into_response();
    }
    StatusCode::OK.into_response()
}

fn handle_swift_object_req(
    st: &SwiftMockState,
    container: String,
    object: String,
    method: &axum::http::Method,
    headers: &HeaderMap,
    body: &Bytes,
) -> Response {
    let cur = st.token.lock().unwrap().clone();
    if headers.get("x-auth-token").and_then(|v| v.to_str().ok()) != Some(&cur) {
        return (StatusCode::UNAUTHORIZED, "bad token").into_response();
    }
    if *method == axum::http::Method::PUT {
        if let Some(copy_from) = headers.get("x-copy-from").and_then(|v| v.to_str().ok()) {
            let (sc, so) = copy_from.trim_start_matches('/').split_once('/').unwrap();
            let mut objs = st.objects.lock().unwrap();
            let src = objs
                .get(&(sc.to_string(), so.replace("%20", " ")))
                .unwrap()
                .clone();
            objs.insert((container, object), src);
        } else {
            st.objects
                .lock()
                .unwrap()
                .insert((container, object), (body.to_vec(), BTreeMap::new()));
        }
        return StatusCode::CREATED.into_response();
    }
    if *method == axum::http::Method::POST {
        let mut objs = st.objects.lock().unwrap();
        let Some((_, meta)) = objs.get_mut(&(container, object)) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        for (k, v) in headers
            .iter()
            .filter(|(k, _)| k.as_str().starts_with("x-object-meta-"))
        {
            meta.insert(k.as_str().to_string(), v.to_str().unwrap().to_string());
        }
        return StatusCode::ACCEPTED.into_response();
    }
    if *method == axum::http::Method::GET {
        let objs = st.objects.lock().unwrap();
        let Some((data, _)) = objs.get(&(container, object)) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        if let Some(off) = headers
            .get("range")
            .and_then(|v| v.to_str().ok())
            .and_then(|r| r.strip_prefix("bytes="))
            .and_then(|s| s.strip_suffix('-'))
            .and_then(|s| s.parse::<usize>().ok())
        {
            return (StatusCode::PARTIAL_CONTENT, data[off..].to_vec()).into_response();
        }
        return (StatusCode::OK, data.clone()).into_response();
    }
    if *method == axum::http::Method::HEAD {
        return st
            .objects
            .lock()
            .unwrap()
            .get(&(container, object))
            .map_or_else(
                || StatusCode::NOT_FOUND.into_response(),
                |(data, _)| {
                    (StatusCode::OK, [("content-length", data.len().to_string())]).into_response()
                },
            );
    }
    if *method == axum::http::Method::DELETE {
        return if st
            .objects
            .lock()
            .unwrap()
            .remove(&(container, object))
            .is_some()
        {
            StatusCode::NO_CONTENT.into_response()
        } else {
            StatusCode::NOT_FOUND.into_response()
        };
    }
    StatusCode::METHOD_NOT_ALLOWED.into_response()
}

fn build_full_swift_mock_app(state: &SwiftMockState) -> Router {
    build_swift_auth_and_root_router(state)
        .route(
            "/v1/AUTH_test/{container}",
            any({
                let st = state.clone();
                move |AxumPath(container): AxumPath<String>,
                      method: axum::http::Method,
                      headers: HeaderMap,
                      Query(q): Query<SwiftListQuery>| {
                    let st = st.clone();
                    async move { handle_swift_container_req(&st, container, &method, &headers, &q) }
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
                        handle_swift_object_req(&st, container, object, &method, &headers, &body)
                    }
                }
            }),
        )
}

#[tokio::test]
async fn swift_auth_v1_and_keystone_v3_all_five_scenarios() {
    let state = SwiftMockState::new();
    let (base_url, handle) = spawn_axum_server(build_full_swift_mock_app(&state)).await;
    *state.base_url.lock().unwrap() = base_url.clone();
    let cancel = CancellationToken::new();

    let bad_creds = ConnectionCredentials {
        protocol: ProtocolKind::OpenStackSwift,
        host: base_url,
        port: 0,
        username: "swiftuser".to_string(),
        password_or_token: Some("wrongpass".to_string()),
        initial_path: None,
        trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
    };
    assert_eq!(
        SwiftConnection::new()
            .connect(&bad_creds, &cancel)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::AuthenticationFailed
    );

    let mut v1_conn = SwiftConnection::with_protocol(ProtocolKind::RackspaceCloudFiles)
        .with_auth_mode(SwiftAuthMode::AuthV1);
    let ok_v1 = ConnectionCredentials {
        protocol: ProtocolKind::RackspaceCloudFiles,
        password_or_token: Some("swiftpass".to_string()),
        ..bad_creds.clone()
    };
    v1_conn
        .connect(&ok_v1, &cancel)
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

    state.force_401_once.store(true, Ordering::SeqCst);
    assert_eq!(
        v1_conn
            .list_dir(&VfsPath::root(), &cancel)
            .await
            .unwrap()
            .len(),
        1
    );

    let mut ks_conn = SwiftConnection::new()
        .with_auth_mode(SwiftAuthMode::KeystoneV3)
        .with_keystone_scope("Default", Some("demo".to_string()));
    ks_conn
        .connect(
            &ConnectionCredentials {
                password_or_token: Some("swiftpass".to_string()),
                ..bad_creds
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
        .unwrap();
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

    state.force_malformed_json.store(true, Ordering::SeqCst);
    assert_eq!(
        ks_conn
            .list_dir(&VfsPath::root(), &cancel)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::MalformedResponse
    );
    state.force_malformed_json.store(false, Ordering::SeqCst);

    let pre_cancel = CancellationToken::new();
    pre_cancel.cancel();
    assert_eq!(
        ks_conn
            .download(
                &TransferRequest {
                    remote_path: obj_p.clone(),
                    byte_offset: 0,
                    total_size: None,
                    gzipped: false
                },
                &pre_cancel
            )
            .await
            .unwrap_err()
            .kind,
        ErrorKind::Cancelled
    );

    for p in [&obj_p, &cont.join("copy.txt").unwrap(), &cont] {
        ks_conn.delete(p, &cancel).await.unwrap();
    }
    ks_conn.disconnect().await.unwrap();
    v1_conn.disconnect().await.unwrap();
    handle.abort();
}
