use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, Method as AxumMethod, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post, put};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rusmit_core::{CancellationToken, RusmitError, RusmitResult, TranscriptSink};
use rusmit_protocols::{
    ConnectionCredentials, ConnectionFactory, ProtocolKind, RemoteConnection, TransferRequest,
};
use rusmit_vfs::{FilePermissions, NodeKind, VfsNode, VfsPath};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use uuid::Uuid;

pub struct MockServerHandle {
    pub base_url: String,
    pub port: u16,
    handle: JoinHandle<()>,
}

impl MockServerHandle {
    pub fn abort(self) {
        self.handle.abort();
    }
}

impl Drop for MockServerHandle {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn spawn_axum(router: Router) -> MockServerHandle {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral loopback listener");
    let addr = listener.local_addr().expect("local_addr");
    let port = addr.port();
    let base_url = format!("http://{addr}");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    MockServerHandle {
        base_url,
        port,
        handle,
    }
}

// ============================================================================
// 1. S3 IAM STS Mock
// ============================================================================

#[derive(Clone, Default)]
pub struct StsIamMockState {
    pub seen_security_tokens: Arc<Mutex<Vec<String>>>,
    pub seen_acls: Arc<Mutex<Vec<String>>>,
    pub malformed_xml: Arc<AtomicBool>,
}

async fn handle_sts_post(State(st): State<StsIamMockState>, body: Bytes) -> Response {
    let text = String::from_utf8_lossy(&body);
    if !text.contains("Action=AssumeRole") {
        return (StatusCode::BAD_REQUEST, "bad sts request").into_response();
    }
    if text.contains("role%2FDeny") || text.contains("role/Deny") {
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
        r#"<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult>
    <Credentials>
      <AccessKeyId>STS_MOCK_KEY_123</AccessKeyId>
      <SecretAccessKey>TempSecretKey456</SecretAccessKey>
      <SessionToken>StsSessionToken789</SessionToken>
      <Expiration>2099-12-31T23:59:59Z</Expiration>
    </Credentials>
  </AssumeRoleResult>
</AssumeRoleResponse>"#,
    )
        .into_response()
}

async fn handle_sts_list_buckets(
    State(st): State<StsIamMockState>,
    headers: HeaderMap,
) -> Response {
    if let Some(tok) = headers
        .get("x-amz-security-token")
        .and_then(|v| v.to_str().ok())
    {
        st.seen_security_tokens
            .lock()
            .unwrap()
            .push(tok.to_string());
    }
    if st.malformed_xml.load(Ordering::SeqCst) {
        return (StatusCode::OK, "<ListAllMyBucketsResult><Bad").into_response();
    }
    (
        StatusCode::OK,
        "<ListAllMyBucketsResult><Buckets><Bucket><Name>iam-bucket</Name></Bucket></Buckets></ListAllMyBucketsResult>",
    )
        .into_response()
}

pub async fn spawn_sts_iam_mock() -> (StsIamMockState, MockServerHandle) {
    let state = StsIamMockState::default();
    let app = Router::new()
        .route(
            "/{bucket}/{key}",
            put(
                |State(st): State<StsIamMockState>, headers: HeaderMap| async move {
                    if let Some(acl) = headers.get("x-amz-acl").and_then(|v| v.to_str().ok()) {
                        st.seen_acls.lock().unwrap().push(acl.to_string());
                    }
                    StatusCode::OK.into_response()
                },
            ),
        )
        .route("/", post(handle_sts_post).get(handle_sts_list_buckets))
        .with_state(state.clone());

    let handle = spawn_axum(app).await;
    (state, handle)
}

// ============================================================================
// 2. Backblaze B2 Mock
// ============================================================================

type B2FilesMap = Arc<Mutex<BTreeMap<(String, String), (String, Vec<u8>)>>>;
type B2LargePartsMap = Arc<Mutex<HashMap<String, (String, String, BTreeMap<u32, Vec<u8>>)>>>;

#[derive(Clone)]
pub struct B2MockState {
    pub base_url: Arc<Mutex<String>>,
    pub token: Arc<Mutex<String>>,
    pub buckets: Arc<Mutex<BTreeMap<String, String>>>,
    pub files: B2FilesMap,
    pub large_parts: B2LargePartsMap,
    pub cancelled_large_files: Arc<Mutex<Vec<String>>>,
    pub inject_429_once: Arc<AtomicBool>,
    pub inject_401_once: Arc<AtomicBool>,
    pub inject_malformed_json: Arc<AtomicBool>,
}

impl Default for B2MockState {
    fn default() -> Self {
        Self {
            base_url: Arc::new(Mutex::new(String::new())),
            token: Arc::new(Mutex::new("b2_tok_initial".to_string())),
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

#[derive(Clone)]
struct B2RouterCtx {
    state: B2MockState,
    expected_auth: String,
}

async fn handle_b2_authorize(State(ctx): State<B2RouterCtx>, headers: HeaderMap) -> Response {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if auth != ctx.expected_auth {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"code":"unauthorized","message":"invalid basic auth"})),
        )
            .into_response();
    }
    let mut tok = ctx.state.token.lock().unwrap();
    *tok = format!("tok_{}", Uuid::new_v4().simple());
    let base = ctx.state.base_url.lock().unwrap().clone();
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

async fn handle_b2_list_buckets(State(ctx): State<B2RouterCtx>, headers: HeaderMap) -> Response {
    let st = &ctx.state;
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
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(cur_tok.as_str()) {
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

async fn handle_b2_list_file_names(
    State(ctx): State<B2RouterCtx>,
    Json(req): Json<Value>,
) -> Response {
    let bid = req["bucketId"].as_str().unwrap_or("");
    let prefix = req["prefix"].as_str().unwrap_or("");
    let delim = req["delimiter"].as_str();
    let start = req["startFileName"].as_str();
    let files_guard = ctx.state.files.lock().unwrap();
    let mut out = Vec::new();
    let mut seen_folders = BTreeSet::new();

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
            "fileId": fid,
            "fileName": name,
            "contentLength": data.len(),
            "action": "upload",
            "uploadTimestamp": 1_700_000_000_000i64
        }));
    }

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

async fn handle_b2_upload(
    State(ctx): State<B2RouterCtx>,
    AxumPath(bucket_id): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let got_sha1 = headers
        .get("x-bz-content-sha1")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if got_sha1.len() != 40 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"code":"bad_request","message":"missing sha1"})),
        )
            .into_response();
    }
    let raw_name = headers
        .get("x-bz-file-name")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unnamed");
    let name = raw_name.replace("%20", " ").replace("%2F", "/");
    let fid = format!("fid_{}", Uuid::new_v4().simple());
    ctx.state
        .files
        .lock()
        .unwrap()
        .insert((bucket_id, name.clone()), (fid.clone(), body.to_vec()));
    (
        StatusCode::OK,
        Json(json!({"fileId": fid, "fileName": name})),
    )
        .into_response()
}

async fn handle_b2_copy(State(ctx): State<B2RouterCtx>, Json(req): Json<Value>) -> Response {
    let src_id = req["sourceFileId"].as_str().unwrap_or("");
    let dst_name = req["fileName"].as_str().unwrap_or("copy").to_string();
    let dst_bid = req["destinationBucketId"].as_str().map(ToString::to_string);
    let mut files = ctx.state.files.lock().unwrap();
    let found = files
        .iter()
        .find(|(_, (fid, _))| fid == src_id)
        .map(|((src_bid, _), (_, data))| (src_bid.clone(), data.clone()));
    let Some((src_bid, cloned)) = found else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"code": "not_found", "message": "missing source"})),
        )
            .into_response();
    };
    let target_bid = dst_bid.unwrap_or(src_bid);
    let new_fid = format!("fid_{}", Uuid::new_v4().simple());
    files.insert((target_bid, dst_name.clone()), (new_fid.clone(), cloned));
    (
        StatusCode::OK,
        Json(json!({"fileId": new_fid, "fileName": dst_name})),
    )
        .into_response()
}

async fn handle_b2_download(
    State(ctx): State<B2RouterCtx>,
    AxumPath((bucket_name, file_name)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let bid = ctx.state.buckets.lock().unwrap().get(&bucket_name).cloned();
    let Some(bid) = bid else {
        return (StatusCode::NOT_FOUND, Json(json!({"code": "not_found"}))).into_response();
    };
    let decoded = file_name.replace("%20", " ");
    let files = ctx.state.files.lock().unwrap();
    let Some((_, data)) = files.get(&(bid, decoded)) else {
        return (StatusCode::NOT_FOUND, Json(json!({"code": "not_found"}))).into_response();
    };
    let start_opt = headers
        .get("range")
        .and_then(|v| v.to_str().ok())
        .and_then(|r| r.strip_prefix("bytes="))
        .and_then(|s| s.strip_suffix('-'))
        .and_then(|s| s.parse::<usize>().ok());
    if let Some(start) = start_opt {
        let slice = if start < data.len() {
            &data[start..]
        } else {
            &[]
        };
        return (StatusCode::PARTIAL_CONTENT, slice.to_vec()).into_response();
    }
    (StatusCode::OK, data.clone()).into_response()
}

fn build_b2_bucket_and_file_routes() -> Router<B2RouterCtx> {
    Router::new()
        .route("/b2api/v2/b2_authorize_account", get(handle_b2_authorize))
        .route("/b2api/v2/b2_list_buckets", post(handle_b2_list_buckets))
        .route(
            "/b2api/v2/b2_create_bucket",
            post(|State(ctx): State<B2RouterCtx>, Json(req): Json<Value>| async move {
                let name = req["bucketName"].as_str().unwrap_or("bucket").to_string();
                let id = format!("bkt_{}", Uuid::new_v4().simple());
                ctx.state
                    .buckets
                    .lock()
                    .unwrap()
                    .insert(name.clone(), id.clone());
                (
                    StatusCode::OK,
                    Json(json!({"bucketId": id, "bucketName": name})),
                )
                    .into_response()
            }),
        )
        .route(
            "/b2api/v2/b2_delete_bucket",
            post(|State(ctx): State<B2RouterCtx>, Json(req): Json<Value>| async move {
                let bid = req["bucketId"].as_str().unwrap_or("");
                ctx.state.buckets.lock().unwrap().retain(|_, id| id != bid);
                (StatusCode::OK, Json(json!({"bucketId": bid}))).into_response()
            }),
        )
        .route("/b2api/v2/b2_list_file_names", post(handle_b2_list_file_names))
        .route(
            "/b2api/v2/b2_list_file_versions",
            post(|State(ctx): State<B2RouterCtx>, Json(req): Json<Value>| async move {
                let bid = req["bucketId"].as_str().unwrap_or("");
                let prefix = req["prefix"].as_str().unwrap_or("");
                let files_guard = ctx.state.files.lock().unwrap();
                let out: Vec<_> = files_guard
                    .iter()
                    .filter(|((b, name), _)| b == bid && name.starts_with(prefix))
                    .map(|((_, name), (fid, data))| {
                        json!({"fileId": fid, "fileName": name, "contentLength": data.len(), "action": "upload"})
                    })
                    .collect();
                (StatusCode::OK, Json(json!({"files": out}))).into_response()
            }),
        )
}

fn build_b2_transfer_routes() -> Router<B2RouterCtx> {
    Router::new()
        .route(
            "/b2api/v2/b2_get_upload_url",
            post(|State(ctx): State<B2RouterCtx>, Json(req): Json<Value>| async move {
                let bid = req["bucketId"].as_str().unwrap_or("");
                let base = ctx.state.base_url.lock().unwrap().clone();
                Json(json!({"uploadUrl": format!("{base}/upload/{bid}"), "authorizationToken": "up_tok"}))
            }),
        )
        .route("/upload/{bucket_id}", post(handle_b2_upload))
        .route(
            "/b2api/v2/b2_start_large_file",
            post(|State(ctx): State<B2RouterCtx>, Json(req): Json<Value>| async move {
                let fid = format!("lf_{}", Uuid::new_v4().simple());
                let bid = req["bucketId"].as_str().unwrap_or("").to_string();
                let name = req["fileName"].as_str().unwrap_or("").to_string();
                ctx.state
                    .large_parts
                    .lock()
                    .unwrap()
                    .insert(fid.clone(), (bid, name, BTreeMap::new()));
                Json(json!({"fileId": fid}))
            }),
        )
        .route(
            "/b2api/v2/b2_get_upload_part_url",
            post(|State(ctx): State<B2RouterCtx>, Json(req): Json<Value>| async move {
                let fid = req["fileId"].as_str().unwrap_or("");
                let base = ctx.state.base_url.lock().unwrap().clone();
                Json(json!({"uploadUrl": format!("{base}/upload_part/{fid}"), "authorizationToken": "part_tok"}))
            }),
        )
        .route(
            "/upload_part/{file_id}",
            post(
                |State(ctx): State<B2RouterCtx>,
                 AxumPath(file_id): AxumPath<String>,
                 headers: HeaderMap,
                 body: Bytes| async move {
                    let part_num: u32 = headers
                        .get("x-bz-part-number")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(1);
                    if let Some((_, _, parts)) = ctx.state.large_parts.lock().unwrap().get_mut(&file_id) {
                        parts.insert(part_num, body.to_vec());
                    }
                    Json(json!({"fileId": file_id, "partNumber": part_num}))
                },
            ),
        )
        .route(
            "/b2api/v2/b2_finish_large_file",
            post(|State(ctx): State<B2RouterCtx>, Json(req): Json<Value>| async move {
                let fid = req["fileId"].as_str().unwrap_or("");
                let removed = ctx.state.large_parts.lock().unwrap().remove(fid);
                let Some((bid, name, parts)) = removed else {
                    return StatusCode::NOT_FOUND.into_response();
                };
                let combined: Vec<u8> = parts.into_values().flatten().collect();
                ctx.state
                    .files
                    .lock()
                    .unwrap()
                    .insert((bid, name.clone()), (fid.to_string(), combined));
                Json(json!({"fileId": fid, "fileName": name})).into_response()
            }),
        )
        .route(
            "/b2api/v2/b2_cancel_large_file",
            post(|State(ctx): State<B2RouterCtx>, Json(req): Json<Value>| async move {
                let fid = req["fileId"].as_str().unwrap_or("").to_string();
                ctx.state.large_parts.lock().unwrap().remove(&fid);
                ctx.state.cancelled_large_files.lock().unwrap().push(fid.clone());
                Json(json!({"fileId": fid}))
            }),
        )
        .route(
            "/b2api/v2/b2_delete_file_version",
            post(|State(ctx): State<B2RouterCtx>, Json(req): Json<Value>| async move {
                let fid = req["fileId"].as_str().unwrap_or("");
                ctx.state.files.lock().unwrap().retain(|_, (id, _)| id != fid);
                Json(json!({"fileId": fid}))
            }),
        )
        .route("/b2api/v2/b2_copy_file", post(handle_b2_copy))
        .route("/file/{bucket_name}/{*file_name}", get(handle_b2_download))
}

pub async fn spawn_b2_mock(
    expected_key_id: &str,
    expected_app_key: &str,
) -> (B2MockState, MockServerHandle) {
    let state = B2MockState::default();
    let expected_auth = format!(
        "Basic {}",
        BASE64.encode(format!("{expected_key_id}:{expected_app_key}"))
    );
    let ctx = B2RouterCtx {
        state: state.clone(),
        expected_auth,
    };
    let app = build_b2_bucket_and_file_routes()
        .merge(build_b2_transfer_routes())
        .with_state(ctx);

    let handle = spawn_axum(app).await;
    *state.base_url.lock().unwrap() = handle.base_url.clone();
    (state, handle)
}

// ============================================================================
// 3. OpenStack Swift Mock (Auth v1 + Keystone v3)
// ============================================================================

type SwiftObjectsMap = Arc<Mutex<BTreeMap<(String, String), (Vec<u8>, BTreeMap<String, String>)>>>;

#[derive(Clone)]
pub struct SwiftMockState {
    pub base_url: Arc<Mutex<String>>,
    pub token: Arc<Mutex<String>>,
    pub containers: Arc<Mutex<BTreeSet<String>>>,
    pub objects: SwiftObjectsMap,
    pub force_401_once: Arc<AtomicBool>,
    pub force_malformed_json: Arc<AtomicBool>,
}

impl Default for SwiftMockState {
    fn default() -> Self {
        Self {
            base_url: Arc::new(Mutex::new(String::new())),
            token: Arc::new(Mutex::new("swift_tok_1".to_string())),
            containers: Arc::new(Mutex::new(BTreeSet::new())),
            objects: Arc::new(Mutex::new(BTreeMap::new())),
            force_401_once: Arc::new(AtomicBool::new(false)),
            force_malformed_json: Arc::new(AtomicBool::new(false)),
        }
    }
}

#[derive(Deserialize)]
struct SwiftListQuery {
    delimiter: Option<String>,
    prefix: Option<String>,
}

async fn handle_swift_auth_v1(State(st): State<SwiftMockState>, headers: HeaderMap) -> Response {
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

async fn handle_swift_keystone_v3(
    State(st): State<SwiftMockState>,
    Json(req): Json<Value>,
) -> Response {
    let pass = req["auth"]["identity"]["password"]["user"]["password"]
        .as_str()
        .unwrap_or("");
    if pass != "swiftpass" {
        return (StatusCode::UNAUTHORIZED, "bad keystone creds").into_response();
    }
    let mut tok = st.token.lock().unwrap();
    *tok = format!("ks_tok_{}", Uuid::new_v4().simple());
    let base = st.base_url.lock().unwrap().clone();
    let payload = json!({
        "token": {
            "catalog": [{
                "type": "object-store",
                "endpoints": [{"interface": "public", "url": format!("{base}/v1/AUTH_test")}]
            }]
        }
    });
    Response::builder()
        .status(StatusCode::CREATED)
        .header("X-Subject-Token", tok.as_str())
        .body(axum::body::Body::from(payload.to_string()))
        .unwrap()
}

async fn handle_swift_container(
    State(st): State<SwiftMockState>,
    AxumPath(container): AxumPath<String>,
    Query(q): Query<SwiftListQuery>,
    method: AxumMethod,
) -> Response {
    if method == AxumMethod::PUT {
        st.containers.lock().unwrap().insert(container);
        return StatusCode::CREATED.into_response();
    }
    if method == AxumMethod::DELETE {
        st.containers.lock().unwrap().remove(&container);
        return StatusCode::NO_CONTENT.into_response();
    }
    let exists = st.containers.lock().unwrap().contains(&container);
    if method == AxumMethod::HEAD {
        return if exists {
            StatusCode::NO_CONTENT.into_response()
        } else {
            StatusCode::NOT_FOUND.into_response()
        };
    }
    if method != AxumMethod::GET {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    if !exists {
        return StatusCode::NOT_FOUND.into_response();
    }
    let prefix = q.prefix.unwrap_or_default();
    let delim = q.delimiter;
    let objs = st.objects.lock().unwrap();
    let mut out = Vec::new();
    let mut subdirs = BTreeSet::new();
    for ((c, obj), (data, _)) in objs.iter() {
        if c != &container || !obj.starts_with(&prefix) {
            continue;
        }
        let rest = &obj[prefix.len()..];
        if let Some(pos) = delim.as_deref().and_then(|d| rest.find(d)) {
            let sub = format!("{}{}", prefix, &rest[..=pos]);
            if subdirs.insert(sub.clone()) {
                out.push(json!({"subdir": sub}));
            }
            continue;
        }
        out.push(json!({"name": obj, "bytes": data.len()}));
    }
    (StatusCode::OK, Json(out)).into_response()
}

async fn handle_swift_object(
    State(st): State<SwiftMockState>,
    AxumPath((container, object)): AxumPath<(String, String)>,
    method: AxumMethod,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if method == AxumMethod::PUT {
        if let Some(copy_from) = headers.get("x-copy-from").and_then(|v| v.to_str().ok()) {
            let trimmed = copy_from.trim_start_matches('/');
            let Some((sc, so)) = trimmed.split_once('/') else {
                return StatusCode::BAD_REQUEST.into_response();
            };
            let cloned = st
                .objects
                .lock()
                .unwrap()
                .get(&(sc.to_string(), so.to_string()))
                .cloned();
            return match cloned {
                Some(val) => {
                    st.objects.lock().unwrap().insert((container, object), val);
                    StatusCode::CREATED.into_response()
                }
                None => StatusCode::NOT_FOUND.into_response(),
            };
        }
        st.objects
            .lock()
            .unwrap()
            .insert((container, object), (body.to_vec(), BTreeMap::new()));
        return StatusCode::CREATED.into_response();
    }
    if method == AxumMethod::DELETE {
        st.objects.lock().unwrap().remove(&(container, object));
        return StatusCode::NO_CONTENT.into_response();
    }
    let objs = st.objects.lock().unwrap();
    let Some((data, _)) = objs.get(&(container, object)) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if method == AxumMethod::GET {
        return (StatusCode::OK, data.clone()).into_response();
    }
    if method == AxumMethod::HEAD {
        return (StatusCode::OK, [("content-length", data.len().to_string())]).into_response();
    }
    StatusCode::METHOD_NOT_ALLOWED.into_response()
}

pub async fn spawn_swift_mock() -> (SwiftMockState, MockServerHandle) {
    let state = SwiftMockState::default();
    let app = Router::new()
        .route("/auth/v1.0", get(handle_swift_auth_v1))
        .route("/v3/auth/tokens", post(handle_swift_keystone_v3))
        .route(
            "/v1/AUTH_test",
            get(
                |State(st): State<SwiftMockState>, headers: HeaderMap| async move {
                    if st.force_401_once.swap(false, Ordering::SeqCst) {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    let expected = st.token.lock().unwrap().clone();
                    if headers.get("x-auth-token").and_then(|v| v.to_str().ok())
                        != Some(expected.as_str())
                    {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    if st.force_malformed_json.load(Ordering::SeqCst) {
                        return (StatusCode::OK, "{bad_swift").into_response();
                    }
                    let out: Vec<_> = st
                        .containers
                        .lock()
                        .unwrap()
                        .iter()
                        .map(|c| json!({"name": c, "count": 0, "bytes": 0}))
                        .collect();
                    (StatusCode::OK, Json(out)).into_response()
                },
            ),
        )
        .route("/v1/AUTH_test/{container}", any(handle_swift_container))
        .route(
            "/v1/AUTH_test/{container}/{*object}",
            any(handle_swift_object),
        )
        .with_state(state.clone());

    let handle = spawn_axum(app).await;
    *state.base_url.lock().unwrap() = handle.base_url.clone();
    (state, handle)
}

// ============================================================================
// 4. OAuth2 PKCE + 4 Cloud Drives Combined Mock
// ============================================================================

pub type NamedBlobMap = Arc<AsyncMutex<HashMap<String, (String, Vec<u8>)>>>;
pub type BlobMap = Arc<AsyncMutex<HashMap<String, Vec<u8>>>>;

#[derive(Clone)]
pub struct OAuthDrivesMockState {
    pub current_token: Arc<AsyncMutex<String>>,
    pub refresh_calls: Arc<AtomicUsize>,
    pub rate_limit_hits: Arc<AtomicUsize>,
    pub force_malformed: Arc<AtomicBool>,
    pub gdrive_files: NamedBlobMap,
    pub dropbox_files: BlobMap,
    pub box_files: NamedBlobMap,
    pub onedrive_files: BlobMap,
}

impl Default for OAuthDrivesMockState {
    fn default() -> Self {
        let mut gd = HashMap::new();
        gd.insert(
            "gd_1".to_string(),
            ("gdrive-hello.txt".to_string(), b"gdrive-body".to_vec()),
        );
        let mut dbx = HashMap::new();
        dbx.insert("/dropbox-hello.txt".to_string(), b"dropbox-body".to_vec());
        let mut bx = HashMap::new();
        bx.insert(
            "box_1".to_string(),
            ("box-hello.txt".to_string(), b"box-body".to_vec()),
        );
        let mut od = HashMap::new();
        od.insert("onedrive-hello.txt".to_string(), b"onedrive-body".to_vec());
        Self {
            current_token: Arc::new(AsyncMutex::new("tok_initial_1".to_string())),
            refresh_calls: Arc::new(AtomicUsize::new(0)),
            rate_limit_hits: Arc::new(AtomicUsize::new(0)),
            force_malformed: Arc::new(AtomicBool::new(false)),
            gdrive_files: Arc::new(AsyncMutex::new(gd)),
            dropbox_files: Arc::new(AsyncMutex::new(dbx)),
            box_files: Arc::new(AsyncMutex::new(bx)),
            onedrive_files: Arc::new(AsyncMutex::new(od)),
        }
    }
}

fn build_oauth_core_routes() -> Router<OAuthDrivesMockState> {
    Router::new()
        .route(
            "/o/oauth2/v2/auth",
            get(|Query(params): Query<HashMap<String, String>>| async move {
                let redirect = params
                    .get("redirect_uri")
                    .cloned()
                    .unwrap_or_else(|| "http://127.0.0.1:1/callback".to_string());
                let st_param = params.get("state").cloned().unwrap_or_default();
                (
                    StatusCode::FOUND,
                    [(
                        axum::http::header::LOCATION,
                        format!("{redirect}?code=pkce_code_ok&state={st_param}"),
                    )],
                    "redirecting",
                )
            }),
        )
        .route(
            "/token",
            post(
                |State(st): State<OAuthDrivesMockState>, body: Bytes| async move {
                    let body_str = String::from_utf8_lossy(&body);
                    let form: HashMap<String, String> =
                        url::form_urlencoded::parse(body_str.as_bytes())
                            .into_owned()
                            .collect();
                    match form.get("grant_type").map(String::as_str) {
                        Some("authorization_code") => {
                            *st.current_token.lock().await = "tok_initial_1".to_string();
                            Json(json!({
                                "access_token": "tok_initial_1",
                                "refresh_token": "ref_initial_1",
                                "expires_in": 3600,
                                "token_type": "Bearer"
                            }))
                            .into_response()
                        }
                        Some("refresh_token") => {
                            let n = st.refresh_calls.fetch_add(1, Ordering::SeqCst) + 1;
                            let tok = format!("tok_refreshed_{n}");
                            *st.current_token.lock().await = tok.clone();
                            Json(json!({
                                "access_token": tok,
                                "refresh_token": format!("ref_{n}"),
                                "expires_in": 3600,
                                "token_type": "Bearer"
                            }))
                            .into_response()
                        }
                        _ => StatusCode::BAD_REQUEST.into_response(),
                    }
                },
            ),
        )
        .route(
            "/ratelimit",
            get(|State(st): State<OAuthDrivesMockState>| async move {
                let hit = st.rate_limit_hits.fetch_add(1, Ordering::SeqCst);
                if hit == 0 {
                    return (
                        StatusCode::TOO_MANY_REQUESTS,
                        [(axum::http::header::RETRY_AFTER, "0")],
                        "limit",
                    )
                        .into_response();
                }
                Json(json!({"ok": true, "attempts": hit + 1})).into_response()
            }),
        )
        .route(
            "/protected",
            get(
                |State(st): State<OAuthDrivesMockState>, headers: HeaderMap| async move {
                    let expected = format!("Bearer {}", *st.current_token.lock().await);
                    let got = headers
                        .get(axum::http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if got != expected {
                        return (StatusCode::UNAUTHORIZED, "expired").into_response();
                    }
                    Json(json!({"ok": true})).into_response()
                },
            ),
        )
}

fn build_gdrive_routes() -> Router<OAuthDrivesMockState> {
    Router::new()
        .route(
            "/drive/v3/files",
            get(|State(st): State<OAuthDrivesMockState>| async move {
                if st.force_malformed.swap(false, Ordering::SeqCst) {
                    return (StatusCode::OK, "{corrupt_gd").into_response();
                }
                let files: Vec<Value> = st
                    .gdrive_files
                    .lock()
                    .await
                    .iter()
                    .map(|(id, (name, data))| {
                        json!({"id": id, "name": name, "mimeType": "text/plain", "size": data.len().to_string(), "parents": ["root"]})
                    })
                    .collect();
                Json(json!({"files": files})).into_response()
            }),
        )
        .route(
            "/drive/v3/files/{id}",
            get(
                |State(st): State<OAuthDrivesMockState>,
                 AxumPath(id): AxumPath<String>,
                 Query(q): Query<HashMap<String, String>>| async move {
                    let files = st.gdrive_files.lock().await;
                    let Some((name, data)) = files.get(&id) else {
                        return StatusCode::NOT_FOUND.into_response();
                    };
                    if q.get("alt").map(String::as_str) == Some("media") {
                        return (StatusCode::OK, data.clone()).into_response();
                    }
                    Json(json!({"id": id, "name": name, "mimeType": "text/plain", "size": data.len().to_string()})).into_response()
                },
            )
            .delete(|State(st): State<OAuthDrivesMockState>, AxumPath(id): AxumPath<String>| async move {
                st.gdrive_files.lock().await.remove(&id);
                StatusCode::NO_CONTENT
            }),
        )
        .route("/drive/v3/drives", get(|| async { Json(json!({"drives": []})) }))
}

fn build_dropbox_routes() -> Router<OAuthDrivesMockState> {
    Router::new()
        .route(
            "/2/files/list_folder",
            post(|State(st): State<OAuthDrivesMockState>| async move {
                if st.force_malformed.swap(false, Ordering::SeqCst) {
                    return (StatusCode::OK, "{corrupt_dbx").into_response();
                }
                let entries: Vec<Value> = st
                    .dropbox_files
                    .lock()
                    .await
                    .iter()
                    .map(|(p, d)| json!({".tag": "file", "name": p.trim_start_matches('/'), "path_display": p, "size": d.len()}))
                    .collect();
                Json(json!({"entries": entries, "cursor": "done", "has_more": false})).into_response()
            }),
        )
        .route(
            "/2/files/download",
            post(|State(st): State<OAuthDrivesMockState>, headers: HeaderMap| async move {
                let raw = headers.get("Dropbox-API-Arg").and_then(|v| v.to_str().ok()).unwrap_or("{}");
                let v: Value = serde_json::from_str(raw).unwrap_or_default();
                let path = v["path"].as_str().unwrap_or("");
                let files = st.dropbox_files.lock().await;
                let Some(data) = files.get(path) else {
                    return (StatusCode::CONFLICT, Json(json!({"error_summary": "path/not_found"}))).into_response();
                };
                (StatusCode::OK, data.clone()).into_response()
            }),
        )
        .route(
            "/2/files/upload",
            post(|State(st): State<OAuthDrivesMockState>, headers: HeaderMap, body: Bytes| async move {
                let raw = headers.get("Dropbox-API-Arg").and_then(|v| v.to_str().ok()).unwrap_or("{}");
                let v: Value = serde_json::from_str(raw).unwrap_or_default();
                let path = v["path"].as_str().unwrap_or("/uploaded.bin").to_string();
                let sz = body.len();
                st.dropbox_files.lock().await.insert(path.clone(), body.to_vec());
                Json(json!({"name": path.trim_start_matches('/'), "path_display": path, "size": sz}))
            }),
        )
        .route(
            "/2/files/delete_v2",
            post(|State(st): State<OAuthDrivesMockState>, Json(req): Json<Value>| async move {
                let path = req["path"].as_str().unwrap_or("");
                st.dropbox_files.lock().await.remove(path);
                Json(json!({"metadata": {"path_display": path}}))
            }),
        )
}

async fn handle_onedrive_children(st: OAuthDrivesMockState, check_malformed: bool) -> Response {
    if check_malformed && st.force_malformed.swap(false, Ordering::SeqCst) {
        return (StatusCode::OK, "{corrupt_od").into_response();
    }
    let value: Vec<Value> = st
        .onedrive_files
        .lock()
        .await
        .iter()
        .map(|(name, d)| json!({"id": format!("id_{name}"), "name": name, "size": d.len()}))
        .collect();
    Json(json!({"value": value})).into_response()
}

async fn handle_onedrive_item_get(st: OAuthDrivesMockState, path: String) -> Response {
    let rel = path.trim_end_matches(":/content");
    let files = st.onedrive_files.lock().await;
    let Some(data) = files.get(rel) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if path.ends_with(":/content") {
        return (StatusCode::OK, data.clone()).into_response();
    }
    Json(json!({"id": format!("id_{rel}"), "name": rel, "size": data.len()})).into_response()
}

fn build_box_and_onedrive_routes() -> Router<OAuthDrivesMockState> {
    Router::new()
        .route(
            "/2.0/folders/{id}/items",
            get(|State(st): State<OAuthDrivesMockState>, AxumPath(_id): AxumPath<String>| async move {
                if st.force_malformed.swap(false, Ordering::SeqCst) {
                    return (StatusCode::OK, "{corrupt_box").into_response();
                }
                let entries: Vec<Value> = st
                    .box_files
                    .lock()
                    .await
                    .iter()
                    .map(|(id, (name, data))| json!({"id": id, "type": "file", "name": name, "size": data.len()}))
                    .collect();
                Json(json!({"total_count": entries.len(), "entries": entries})).into_response()
            }),
        )
        .route(
            "/2.0/files/{id}/content",
            get(|State(st): State<OAuthDrivesMockState>, AxumPath(id): AxumPath<String>| async move {
                let files = st.box_files.lock().await;
                match files.get(&id) {
                    Some((_, data)) => (StatusCode::OK, data.clone()).into_response(),
                    None => StatusCode::NOT_FOUND.into_response(),
                }
            }),
        )
        .route(
            "/2.0/files/{id}",
            delete(|State(st): State<OAuthDrivesMockState>, AxumPath(id): AxumPath<String>| async move {
                st.box_files.lock().await.remove(&id);
                StatusCode::NO_CONTENT
            }),
        )
        .route(
            "/v1.0/me/drive/root",
            get(|| async { Json(json!({"id": "root", "name": "root", "folder": {}})) }),
        )
        .route(
            "/v1.0/me/drive/root/children",
            get(|State(st): State<OAuthDrivesMockState>| handle_onedrive_children(st, true)),
        )
        .route(
            "/v1.0/sites/{site}/drive/root",
            get(|| async { Json(json!({"id": "site_root", "name": "root", "folder": {}})) }),
        )
        .route(
            "/v1.0/sites/{site}/drive/root/children",
            get(|State(st): State<OAuthDrivesMockState>| handle_onedrive_children(st, false)),
        )
        .route(
            "/v1.0/me/drive/root:/{*path}",
            get(|State(st): State<OAuthDrivesMockState>, AxumPath(path): AxumPath<String>| {
                handle_onedrive_item_get(st, path)
            })
            .put(|State(st): State<OAuthDrivesMockState>, AxumPath(path): AxumPath<String>, body: Bytes| async move {
                let rel = path.trim_end_matches(":/content").to_string();
                let sz = body.len();
                st.onedrive_files.lock().await.insert(rel.clone(), body.to_vec());
                (StatusCode::CREATED, Json(json!({"id": format!("id_{rel}"), "name": rel, "size": sz})))
            }),
        )
        .route(
            "/v1.0/sites/{site}/drive/root:/{*path}",
            get(|State(st): State<OAuthDrivesMockState>, AxumPath((_site, path)): AxumPath<(String, String)>| {
                handle_onedrive_item_get(st, path)
            }),
        )
}

pub async fn spawn_oauth_drives_mock() -> (OAuthDrivesMockState, MockServerHandle) {
    let state = OAuthDrivesMockState::default();
    let router = build_oauth_core_routes()
        .merge(build_gdrive_routes())
        .merge(build_dropbox_routes())
        .merge(build_box_and_onedrive_routes())
        .with_state(state.clone());

    let handle = spawn_axum(router).await;
    (state, handle)
}

// ============================================================================
// 5. Mock TCP FTP Server (Dialects + FXP)
// ============================================================================

#[derive(Clone, Default)]
pub struct MockFtpServerConfig {
    pub syst: String,
    pub feat_lines: Vec<String>,
    pub list_payload: Vec<u8>,
    pub mlsd_payload: Vec<u8>,
    pub files: Arc<AsyncMutex<HashMap<String, Vec<u8>>>>,
}

async fn send_passive_payload(
    w: &mut OwnedWriteHalf,
    dl: Option<TcpListener>,
    open_msg: &[u8],
    payload: &[u8],
) {
    let Some(dl) = dl else {
        let _ = w.write_all(b"425 No passive socket\r\n").await;
        return;
    };
    let _ = w.write_all(open_msg).await;
    if let Ok((mut ds, _)) = dl.accept().await {
        let _ = ds.write_all(payload).await;
        let _ = ds.shutdown().await;
    }
    let _ = w.write_all(b"226 Transfer complete\r\n").await;
}

async fn handle_ftp_retr(
    w: &mut OwnedWriteHalf,
    cfg: &MockFtpServerConfig,
    arg: &str,
    port_target: Option<SocketAddr>,
    data_listener: Option<TcpListener>,
) {
    let Some(bytes) = cfg.files.lock().await.get(arg).cloned() else {
        let _ = w.write_all(b"550 Not found\r\n").await;
        return;
    };
    if let Some(target) = port_target {
        let _ = w.write_all(b"150 FXP send\r\n").await;
        if let Ok(mut ds) = TcpStream::connect(target).await {
            let _ = ds.write_all(&bytes).await;
            let _ = ds.shutdown().await;
        }
        let _ = w.write_all(b"226 Transfer complete\r\n").await;
        return;
    }
    send_passive_payload(w, data_listener, b"150 RETR send\r\n", &bytes).await;
}

async fn handle_ftp_stor(
    w: &mut OwnedWriteHalf,
    cfg: &MockFtpServerConfig,
    arg: &str,
    dl: Option<TcpListener>,
) {
    let Some(dl) = dl else {
        let _ = w.write_all(b"425 No passive socket\r\n").await;
        return;
    };
    let _ = w.write_all(b"150 Ready for STOR\r\n").await;
    if let Ok((mut ds, _)) = dl.accept().await {
        let mut buf = Vec::new();
        let _ = ds.read_to_end(&mut buf).await;
        cfg.files.lock().await.insert(arg.to_string(), buf);
    }
    let _ = w.write_all(b"226 STOR complete\r\n").await;
}

fn parse_ftp_port_arg(arg: &str) -> Option<SocketAddr> {
    let nums: Vec<u16> = arg
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    if nums.len() != 6 {
        return None;
    }
    let ip = format!("{}.{}.{}.{}", nums[0], nums[1], nums[2], nums[3]);
    let port = (nums[4] << 8) | nums[5];
    format!("{ip}:{port}").parse().ok()
}

async fn write_ftp_feat(w: &mut OwnedWriteHalf, feat_lines: &[String]) {
    if feat_lines.is_empty() {
        let _ = w.write_all(b"211 no features\r\n").await;
        return;
    }
    let mut out = String::from("211-Features:\r\n");
    for f in feat_lines {
        out.push_str(&format!(" {f}\r\n"));
    }
    out.push_str("211 End\r\n");
    let _ = w.write_all(out.as_bytes()).await;
}

async fn serve_mock_ftp_client(r: OwnedReadHalf, mut w: OwnedWriteHalf, cfg: MockFtpServerConfig) {
    let mut reader = BufReader::new(r);
    let _ = w.write_all(b"220 Mock FTP ready\r\n").await;
    let mut data_listener: Option<TcpListener> = None;
    let mut port_target: Option<SocketAddr> = None;
    let mut line = String::new();

    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
        let trimmed = line.trim();
        let (verb, arg) = match trimmed.split_once(' ') {
            Some((v, a)) => (v.to_ascii_uppercase(), a.trim().to_string()),
            None => (trimmed.to_ascii_uppercase(), String::new()),
        };
        match verb.as_str() {
            "USER" => {
                let _ = w.write_all(b"331 Password required\r\n").await;
            }
            "PASS" => {
                let _ = w.write_all(b"230 Logged in\r\n").await;
            }
            "SYST" => {
                let _ = w
                    .write_all(format!("215 {}\r\n", cfg.syst).as_bytes())
                    .await;
            }
            "FEAT" => write_ftp_feat(&mut w, &cfg.feat_lines).await,
            "OPTS" | "TYPE" | "NOOP" | "SITE" => {
                let _ = w.write_all(b"200 OK\r\n").await;
            }
            "PWD" => {
                let _ = w.write_all(b"257 \"/\" is current\r\n").await;
            }
            "CWD" => {
                let _ = w.write_all(b"250 CWD ok\r\n").await;
            }
            "EPSV" => {
                if let Ok(dl) = TcpListener::bind("127.0.0.1:0").await {
                    let p = dl.local_addr().unwrap().port();
                    data_listener = Some(dl);
                    let _ = w
                        .write_all(
                            format!("229 Entering Extended Passive Mode (|||{p}|)\r\n").as_bytes(),
                        )
                        .await;
                }
            }
            "PASV" => {
                if let Ok(dl) = TcpListener::bind("127.0.0.1:0").await {
                    let p = dl.local_addr().unwrap().port();
                    data_listener = Some(dl);
                    let msg = format!(
                        "227 Entering Passive Mode (127,0,0,1,{},{})\r\n",
                        p >> 8,
                        p & 0xff
                    );
                    let _ = w.write_all(msg.as_bytes()).await;
                }
            }
            "PORT" => match parse_ftp_port_arg(&arg) {
                Some(addr) => {
                    port_target = Some(addr);
                    let _ = w.write_all(b"200 PORT ok\r\n").await;
                }
                None => {
                    let _ = w.write_all(b"501 Invalid PORT\r\n").await;
                }
            },
            "MLSD" => {
                send_passive_payload(
                    &mut w,
                    data_listener.take(),
                    b"150 Opening MLSD\r\n",
                    &cfg.mlsd_payload,
                )
                .await
            }
            "LIST" => {
                send_passive_payload(
                    &mut w,
                    data_listener.take(),
                    b"150 Opening LIST\r\n",
                    &cfg.list_payload,
                )
                .await
            }
            "RETR" => {
                handle_ftp_retr(&mut w, &cfg, &arg, port_target.take(), data_listener.take()).await
            }
            "STOR" => handle_ftp_stor(&mut w, &cfg, &arg, data_listener.take()).await,
            "SIZE" => match cfg.files.lock().await.get(&arg).map(Vec::len) {
                Some(sz) => {
                    let _ = w.write_all(format!("213 {sz}\r\n").as_bytes()).await;
                }
                None => {
                    let _ = w.write_all(b"550 Not found\r\n").await;
                }
            },
            "QUIT" => {
                let _ = w.write_all(b"221 Bye\r\n").await;
                break;
            }
            _ => {
                let _ = w.write_all(b"500 Unknown\r\n").await;
            }
        }
        line.clear();
    }
}

pub async fn spawn_mock_ftp_server(cfg: MockFtpServerConfig) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock FTP");
    let addr = listener.local_addr().expect("mock FTP addr");
    let handle = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let (r, w) = socket.into_split();
            tokio::spawn(serve_mock_ftp_client(r, w, cfg.clone()));
        }
    });
    (addr, handle)
}

#[derive(Default)]
pub struct InMemoryRemoteState {
    pub files: Mutex<HashMap<String, Vec<u8>>>,
    pub raw_commands: Mutex<Vec<String>>,
    pub last_raw_command: Mutex<Option<String>>,
    pub fail_uploads: AtomicBool,
}

pub struct InMemoryRemoteConn {
    pub state: Arc<InMemoryRemoteState>,
}

#[async_trait]
impl RemoteConnection for InMemoryRemoteConn {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Sftp
    }

    async fn connect(
        &mut self,
        _creds: &ConnectionCredentials,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("connect cancelled"));
        }
        Ok(())
    }

    async fn disconnect(&mut self) -> RusmitResult<()> {
        Ok(())
    }

    async fn pwd(&self, _cancel: &CancellationToken) -> RusmitResult<VfsPath> {
        VfsPath::parse("/remote")
    }

    async fn change_dir(
        &mut self,
        _path: &VfsPath,
        _cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        Ok(())
    }

    async fn list_dir(
        &self,
        dir: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<VfsNode>> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("list_dir cancelled"));
        }
        let guard = self.state.files.lock().expect("lock");
        let prefix = if dir.is_root() {
            "/".to_string()
        } else {
            format!("{}/", dir.as_str())
        };
        let mut nodes = Vec::new();
        for (k, v) in guard.iter() {
            if let Some(rest) = k.strip_prefix(&prefix) {
                if !rest.is_empty() && !rest.contains('/') {
                    nodes.push(VfsNode::new(
                        rest,
                        VfsPath::parse(k)?,
                        NodeKind::File,
                        v.len() as u64,
                    ));
                }
            }
        }
        Ok(nodes)
    }

    async fn stat(&self, path: &VfsPath, _cancel: &CancellationToken) -> RusmitResult<VfsNode> {
        let guard = self.state.files.lock().expect("lock");
        let bytes = guard
            .get(path.as_str())
            .ok_or_else(|| RusmitError::not_found(format!("missing {}", path.as_str())))?;
        Ok(VfsNode::new(
            path.file_name().unwrap_or("file"),
            path.clone(),
            NodeKind::File,
            bytes.len() as u64,
        ))
    }

    async fn mkdir(
        &self,
        _path: &VfsPath,
        _perms: Option<&FilePermissions>,
        _cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        Ok(())
    }

    async fn download(
        &self,
        req: &TransferRequest,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<u8>> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("download cancelled"));
        }
        self.state
            .files
            .lock()
            .expect("lock")
            .get(req.remote_path.as_str())
            .cloned()
            .ok_or_else(|| RusmitError::not_found("missing remote file"))
    }

    async fn upload(
        &self,
        req: &TransferRequest,
        bytes: &[u8],
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("upload cancelled"));
        }
        if self.state.fail_uploads.load(Ordering::SeqCst) {
            return Err(RusmitError::network_io("simulated remote upload failure"));
        }
        self.state
            .files
            .lock()
            .expect("lock")
            .insert(req.remote_path.as_str().to_string(), bytes.to_vec());
        Ok(bytes.len() as u64)
    }

    async fn delete(&self, path: &VfsPath, _cancel: &CancellationToken) -> RusmitResult<()> {
        self.state.files.lock().expect("lock").remove(path.as_str());
        Ok(())
    }

    async fn rename(
        &self,
        from: &VfsPath,
        to: &VfsPath,
        _cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let mut guard = self.state.files.lock().expect("lock");
        let data = guard
            .remove(from.as_str())
            .ok_or_else(|| RusmitError::not_found("missing rename source"))?;
        guard.insert(to.as_str().to_string(), data);
        Ok(())
    }

    async fn move_node(
        &self,
        from: &VfsPath,
        to_dir: &VfsPath,
        new_name: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        self.rename(from, &to_dir.join(new_name)?, cancel).await
    }

    async fn remote_copy(
        &self,
        from: &VfsPath,
        to_dir: &VfsPath,
        new_name: &str,
        _cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let dst = to_dir.join(new_name)?;
        let mut guard = self.state.files.lock().expect("lock");
        let data = guard
            .get(from.as_str())
            .cloned()
            .ok_or_else(|| RusmitError::not_found("missing copy source"))?;
        guard.insert(dst.as_str().to_string(), data);
        Ok(())
    }

    async fn change_attributes(
        &self,
        _path: &VfsPath,
        _perms: &FilePermissions,
        _cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        Ok(())
    }

    async fn resolve_symlink(
        &self,
        path: &VfsPath,
        _cancel: &CancellationToken,
    ) -> RusmitResult<VfsPath> {
        Ok(path.clone())
    }

    async fn create_symlink(
        &self,
        _link_path: &VfsPath,
        _target: &VfsPath,
        _cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        Ok(())
    }

    async fn public_url(&self, base_url: &str, path: &VfsPath) -> RusmitResult<String> {
        Ok(format!("{base_url}{}", path.as_str()))
    }

    async fn raw_command(&self, command: &str, cancel: &CancellationToken) -> RusmitResult<String> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("raw_command cancelled"));
        }
        self.state
            .raw_commands
            .lock()
            .expect("lock")
            .push(command.to_string());
        *self.state.last_raw_command.lock().expect("lock") = Some(command.to_string());
        Ok(format!("200 OK ({command})"))
    }

    async fn keep_alive(&self, _cancel: &CancellationToken) -> RusmitResult<()> {
        Ok(())
    }
}

pub struct InMemoryRemoteFactory(pub Arc<InMemoryRemoteState>);

#[async_trait]
impl ConnectionFactory for InMemoryRemoteFactory {
    async fn open(
        &self,
        _creds: &ConnectionCredentials,
        _transcript: Option<TranscriptSink>,
        cancel: &CancellationToken,
    ) -> RusmitResult<Box<dyn RemoteConnection>> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("open cancelled"));
        }
        Ok(Box::new(InMemoryRemoteConn {
            state: Arc::clone(&self.0),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusmit_core::{CancellationToken, TlsTrustPolicy};
    use rusmit_protocols::{
        B2Connection, ConnectionCredentials, ConnectionFactory, ProtocolConnectionFactory,
        ProtocolKind, RemoteConnection, RestEndpointOverrides, S3IamConnection, SwiftAuthMode,
        SwiftConnection, TransferRequest,
    };
    use rusmit_vfs::VfsPath;

    fn test_creds(
        protocol: ProtocolKind,
        host: &str,
        port: u16,
        user: &str,
        secret: &str,
    ) -> ConnectionCredentials {
        ConnectionCredentials {
            protocol,
            host: host.to_string(),
            port,
            username: user.to_string(),
            password_or_token: Some(secret.to_string()),
            initial_path: None,
            trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
        }
    }

    async fn exercise_storage_roundtrip(
        conn: &mut dyn RemoteConnection,
        container_name: &str,
        file_name: &str,
        payload: &[u8],
        cancel: &CancellationToken,
    ) -> Vec<u8> {
        let ctr = VfsPath::parse(container_name).expect("container path");
        let obj = ctr.join(file_name).expect("object path");
        conn.mkdir(&ctr, None, cancel).await.expect("mkdir");
        conn.upload(
            &TransferRequest {
                remote_path: obj.clone(),
                byte_offset: 0,
                total_size: Some(payload.len() as u64),
                gzipped: false,
            },
            payload,
            cancel,
        )
        .await
        .expect("upload");
        let dl = conn
            .download(
                &TransferRequest {
                    remote_path: obj.clone(),
                    byte_offset: 0,
                    total_size: None,
                    gzipped: false,
                },
                cancel,
            )
            .await
            .expect("download");
        conn.delete(&obj, cancel).await.expect("delete obj");
        conn.delete(&ctr, cancel).await.expect("delete ctr");
        dl
    }

    #[tokio::test]
    async fn mock_b2_swift_and_sts_iam_servers_full_roundtrip() {
        let cancel = CancellationToken::new();
        let (sts_state, sts_srv) = spawn_sts_iam_mock().await;
        let (_b2_state, b2_srv) = spawn_b2_mock("ut_b2_id", "ut_b2_secret").await;
        let (_swift_state, swift_srv) = spawn_swift_mock().await;

        let mut iam = S3IamConnection::new()
            .with_sts_config(
                &sts_srv.base_url,
                "arn:aws:iam::123456789012:role/UnitRole",
                "ut-sess",
                "us-east-1",
            )
            .expect("sts config");
        iam.connect(
            &test_creds(
                ProtocolKind::S3IamRole,
                &sts_srv.base_url,
                0,
                "TEST_BASE_ID",
                "TEST_BASE_SECRET",
            ),
            &cancel,
        )
        .await
        .expect("iam connect");
        let buckets = iam.list_dir(&VfsPath::root(), &cancel).await.expect("list");
        assert_eq!(buckets[0].name, "iam-bucket");
        assert!(!sts_state.seen_security_tokens.lock().unwrap().is_empty());

        let mut b2 = B2Connection::new();
        b2.connect(
            &test_creds(
                ProtocolKind::B2,
                &b2_srv.base_url,
                0,
                "ut_b2_id",
                "ut_b2_secret",
            ),
            &cancel,
        )
        .await
        .expect("b2 connect");
        let b2_dl =
            exercise_storage_roundtrip(&mut b2, "/ut-b2-bkt", "doc.txt", b"b2-ut-data", &cancel)
                .await;
        assert_eq!(b2_dl, b"b2-ut-data");

        for (idx, mode) in [SwiftAuthMode::AuthV1, SwiftAuthMode::KeystoneV3]
            .into_iter()
            .enumerate()
        {
            let mut sw = SwiftConnection::new().with_auth_mode(mode);
            sw.connect(
                &test_creds(
                    ProtocolKind::OpenStackSwift,
                    &swift_srv.base_url,
                    0,
                    "swiftuser",
                    "swiftpass",
                ),
                &cancel,
            )
            .await
            .expect("swift connect");
            let sw_dl = exercise_storage_roundtrip(
                &mut sw,
                &format!("/ut-swift-{idx}"),
                "item.bin",
                b"swift-ut",
                &cancel,
            )
            .await;
            assert_eq!(sw_dl, b"swift-ut");
        }
    }

    #[tokio::test]
    async fn mock_oauth_cloud_drives_and_ftp_server_roundtrip() {
        let cancel = CancellationToken::new();
        let (oauth_state, oauth_srv) = spawn_oauth_drives_mock().await;
        let overrides = RestEndpointOverrides::new()
            .with_api_base_url(&oauth_srv.base_url)
            .with_upload_base_url(&oauth_srv.base_url)
            .with_auth_base_url(&oauth_srv.base_url)
            .with_token_base_url(&oauth_srv.base_url);
        let factory = ProtocolConnectionFactory::new().with_endpoint_overrides(overrides);

        let cases = [
            (
                ProtocolKind::GoogleDrive,
                "gdrive-hello.txt",
                b"gdrive-body".as_slice(),
            ),
            (
                ProtocolKind::Dropbox,
                "dropbox-hello.txt",
                b"dropbox-body".as_slice(),
            ),
            (
                ProtocolKind::OneDrive,
                "onedrive-hello.txt",
                b"onedrive-body".as_slice(),
            ),
            (
                ProtocolKind::OneDriveForBusiness,
                "onedrive-hello.txt",
                b"onedrive-body".as_slice(),
            ),
            (ProtocolKind::Box, "box-hello.txt", b"box-body".as_slice()),
        ];
        let mut verified = 0usize;
        for (proto, expected_name, expected_body) in cases {
            let creds = test_creds(
                proto,
                "127.0.0.1",
                oauth_srv.port,
                "cloud-ut",
                "tok_initial_1",
            );
            let mut conn = factory
                .open(&creds, None, &cancel)
                .await
                .expect("open drive");
            let items = conn
                .list_dir(&VfsPath::root(), &cancel)
                .await
                .expect("list");
            let node = items
                .iter()
                .find(|n| n.name == expected_name)
                .expect("seeded");
            let body = conn
                .download(
                    &TransferRequest {
                        remote_path: node.path.clone(),
                        byte_offset: 0,
                        total_size: None,
                        gzipped: false,
                    },
                    &cancel,
                )
                .await
                .expect("download");
            assert_eq!(body.as_slice(), expected_body);
            conn.disconnect().await.expect("disconnect");
            verified += 1;
        }
        assert_eq!(verified, 5);
        assert_eq!(oauth_state.refresh_calls.load(Ordering::SeqCst), 0);

        let dbx_creds = test_creds(
            ProtocolKind::Dropbox,
            "127.0.0.1",
            oauth_srv.port,
            "u",
            "tok_initial_1",
        );
        let dbx = factory.open(&dbx_creds, None, &cancel).await.expect("dbx");
        let up_path = VfsPath::parse("/roundtrip-dbx.txt").expect("path");
        dbx.upload(
            &TransferRequest {
                remote_path: up_path.clone(),
                byte_offset: 0,
                total_size: Some(12),
                gzipped: false,
            },
            b"dbx-uploaded",
            &cancel,
        )
        .await
        .expect("dbx upload");
        dbx.delete(&up_path, &cancel).await.expect("dbx delete");

        let (ftp_addr, ftp_handle) = spawn_mock_ftp_server(MockFtpServerConfig {
            syst: "UNIX Type: L8".to_string(),
            feat_lines: vec!["UTF8".to_string(), "EPSV".to_string()],
            list_payload: b"-rw-r--r-- 1 u g 4 Jan 01 00:00 ping.txt\r\n".to_vec(),
            ..Default::default()
        })
        .await;
        let ftp_creds = test_creds(
            ProtocolKind::Ftp,
            &ftp_addr.ip().to_string(),
            ftp_addr.port(),
            "u",
            "p",
        );
        let ftp_conn = factory.open(&ftp_creds, None, &cancel).await.expect("ftp");
        let ftp_items = ftp_conn
            .list_dir(&VfsPath::root(), &cancel)
            .await
            .expect("ftp list");
        assert_eq!(ftp_items[0].name, "ping.txt");
        ftp_handle.abort();

        let mem_state = Arc::new(InMemoryRemoteState::default());
        let mem_factory = InMemoryRemoteFactory(Arc::clone(&mem_state));
        let mem_conn = mem_factory
            .open(
                &test_creds(ProtocolKind::Sftp, "127.0.0.1", 22, "u", "p"),
                None,
                &cancel,
            )
            .await
            .expect("in-memory open");
        let reply = mem_conn.raw_command("NOOP", &cancel).await.expect("raw");
        assert!(reply.contains("200 OK"));
    }
}
