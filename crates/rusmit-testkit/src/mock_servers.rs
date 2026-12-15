use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post, put};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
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

pub async fn spawn_sts_iam_mock() -> (StsIamMockState, MockServerHandle) {
    let state = StsIamMockState::default();
    let app = Router::new()
        .route(
            "/{bucket}/{key}",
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
                            if text.contains("role%2FDeny") || text.contains("role/Deny") {
                                return (
                                    StatusCode::FORBIDDEN,
                                    "<ErrorResponse><Error><Code>AccessDenied</Code><Message>not authorized</Message></Error></ErrorResponse>",
                                )
                                    .into_response();
                            }
                            if st.malformed_xml.load(Ordering::SeqCst) {
                                return (StatusCode::OK, "<AssumeRoleResponse><Truncated")
                                    .into_response();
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
                        (StatusCode::BAD_REQUEST, "bad sts request").into_response()
                    }
                }
            })
            .get({
                let st = state.clone();
                move |headers: HeaderMap| {
                    let st = st.clone();
                    async move {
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
                            return (StatusCode::OK, "<ListAllMyBucketsResult><Bad")
                                .into_response();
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

pub async fn spawn_b2_mock(
    expected_key_id: &str,
    expected_app_key: &str,
) -> (B2MockState, MockServerHandle) {
    let state = B2MockState::default();
    let expected_auth = format!(
        "Basic {}",
        BASE64.encode(format!("{expected_key_id}:{expected_app_key}"))
    );

    let app = Router::new()
        .route(
            "/b2api/v2/b2_authorize_account",
            get({
                let st = state.clone();
                let exp = expected_auth.clone();
                move |headers: HeaderMap| {
                    let st = st.clone();
                    let exp = exp.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if auth != exp {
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
                            != Some(cur_tok.as_str())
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
                move |Json(req): Json<Value>| {
                    let st = st.clone();
                    async move {
                        let name = req["bucketName"].as_str().unwrap_or("bucket").to_string();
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
                move |Json(req): Json<Value>| {
                    let st = st.clone();
                    async move {
                        let bid = req["bucketId"].as_str().unwrap_or("");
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
                move |Json(req): Json<Value>| {
                    let st = st.clone();
                    async move {
                        let bid = req["bucketId"].as_str().unwrap_or("");
                        let prefix = req["prefix"].as_str().unwrap_or("");
                        let delim = req["delimiter"].as_str();
                        let start = req["startFileName"].as_str();
                        let files_guard = st.files.lock().unwrap();
                        let mut out = Vec::new();
                        let mut seen_folders = BTreeSet::new();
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
                move |Json(req): Json<Value>| {
                    let st = st.clone();
                    async move {
                        let bid = req["bucketId"].as_str().unwrap_or("");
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
                move |Json(req): Json<Value>| {
                    let st = st.clone();
                    async move {
                        let bid = req["bucketId"].as_str().unwrap_or("");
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
                move |Json(req): Json<Value>| {
                    let st = st.clone();
                    async move {
                        let fid = format!("lf_{}", Uuid::new_v4().simple());
                        let bid = req["bucketId"].as_str().unwrap_or("").to_string();
                        let name = req["fileName"].as_str().unwrap_or("").to_string();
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
                move |Json(req): Json<Value>| {
                    let st = st.clone();
                    async move {
                        let fid = req["fileId"].as_str().unwrap_or("");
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
                            .unwrap_or("1")
                            .parse()
                            .unwrap_or(1);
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
                move |Json(req): Json<Value>| {
                    let st = st.clone();
                    async move {
                        let fid = req["fileId"].as_str().unwrap_or("");
                        if let Some((bid, name, parts)) = st.large_parts.lock().unwrap().remove(fid)
                        {
                            let mut combined = Vec::new();
                            for (_, p) in parts {
                                combined.extend_from_slice(&p);
                            }
                            st.files
                                .lock()
                                .unwrap()
                                .insert((bid, name.clone()), (fid.to_string(), combined));
                            return (
                                StatusCode::OK,
                                Json(json!({"fileId": fid, "fileName": name})),
                            )
                                .into_response();
                        }
                        StatusCode::NOT_FOUND.into_response()
                    }
                }
            }),
        )
        .route(
            "/b2api/v2/b2_cancel_large_file",
            post({
                let st = state.clone();
                move |Json(req): Json<Value>| {
                    let st = st.clone();
                    async move {
                        let fid = req["fileId"].as_str().unwrap_or("").to_string();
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
                move |Json(req): Json<Value>| {
                    let st = st.clone();
                    async move {
                        let fid = req["fileId"].as_str().unwrap_or("");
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
                move |Json(req): Json<Value>| {
                    let st = st.clone();
                    async move {
                        let src_id = req["sourceFileId"].as_str().unwrap_or("");
                        let dst_name = req["fileName"].as_str().unwrap_or("copy").to_string();
                        let dst_bid = req["destinationBucketId"].as_str().map(ToString::to_string);
                        let mut files = st.files.lock().unwrap();
                        if let Some(((src_bid, _), (_, data))) =
                            files.iter().find(|((_, _), (fid, _))| fid == src_id)
                        {
                            let target_bid = dst_bid.unwrap_or_else(|| src_bid.clone());
                            let cloned = data.clone();
                            let new_fid = format!("fid_{}", Uuid::new_v4().simple());
                            files.insert((target_bid, dst_name.clone()), (new_fid.clone(), cloned));
                            return (
                                StatusCode::OK,
                                Json(json!({"fileId": new_fid, "fileName": dst_name})),
                            )
                                .into_response();
                        }
                        (
                            StatusCode::NOT_FOUND,
                            Json(json!({"code": "not_found", "message": "missing source"})),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/file/{bucket_name}/{*file_name}",
            get({
                let st = state.clone();
                move |AxumPath((bucket_name, file_name)): AxumPath<(String, String)>,
                      headers: HeaderMap| {
                    let st = st.clone();
                    async move {
                        let bid = {
                            let bkts = st.buckets.lock().unwrap();
                            bkts.get(&bucket_name).cloned()
                        };
                        let Some(bid) = bid else {
                            return (StatusCode::NOT_FOUND, Json(json!({"code": "not_found"})))
                                .into_response();
                        };
                        let decoded = file_name.replace("%20", " ");
                        let files = st.files.lock().unwrap();
                        let Some((_, data)) = files.get(&(bid, decoded)) else {
                            return (StatusCode::NOT_FOUND, Json(json!({"code": "not_found"})))
                                .into_response();
                        };
                        if let Some(range) = headers.get("range").and_then(|v| v.to_str().ok()) {
                            if let Some(start_s) = range
                                .strip_prefix("bytes=")
                                .and_then(|s| s.strip_suffix('-'))
                            {
                                if let Ok(start) = start_s.parse::<usize>() {
                                    let slice = if start < data.len() {
                                        &data[start..]
                                    } else {
                                        &[]
                                    };
                                    return (StatusCode::PARTIAL_CONTENT, slice.to_vec())
                                        .into_response();
                                }
                            }
                        }
                        (StatusCode::OK, data.clone()).into_response()
                    }
                }
            }),
        );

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

pub async fn spawn_swift_mock() -> (SwiftMockState, MockServerHandle) {
    let state = SwiftMockState::default();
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
                move |Json(req): Json<Value>| {
                    let st = st.clone();
                    async move {
                        let pass = req["auth"]["identity"]["password"]["user"]["password"]
                            .as_str()
                            .unwrap_or("");
                        if pass != "swiftpass" {
                            return (StatusCode::UNAUTHORIZED, "bad keystone creds")
                                .into_response();
                        }
                        let mut tok = st.token.lock().unwrap();
                        *tok = format!("ks_tok_{}", Uuid::new_v4().simple());
                        let base = st.base_url.lock().unwrap().clone();
                        Response::builder()
                            .status(StatusCode::CREATED)
                            .header("X-Subject-Token", tok.as_str())
                            .body(axum::body::Body::from(
                                json!({
                                    "token": {
                                        "catalog": [{
                                            "type": "object-store",
                                            "endpoints": [{
                                                "interface": "public",
                                                "url": format!("{base}/v1/AUTH_test")
                                            }]
                                        }]
                                    }
                                })
                                .to_string(),
                            ))
                            .unwrap()
                    }
                }
            }),
        )
        .route(
            "/v1/AUTH_test",
            get({
                let st = state.clone();
                move |headers: HeaderMap| {
                    let st = st.clone();
                    async move {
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
                    }
                }
            }),
        )
        .route(
            "/v1/AUTH_test/{container}",
            any({
                let st = state.clone();
                move |AxumPath(container): AxumPath<String>,
                      Query(q): Query<SwiftListQuery>,
                      method: axum::http::Method| {
                    let st = st.clone();
                    async move {
                        if method == axum::http::Method::PUT {
                            st.containers.lock().unwrap().insert(container);
                            return StatusCode::CREATED.into_response();
                        }
                        if method == axum::http::Method::DELETE {
                            st.containers.lock().unwrap().remove(&container);
                            return StatusCode::NO_CONTENT.into_response();
                        }
                        if method == axum::http::Method::HEAD {
                            if st.containers.lock().unwrap().contains(&container) {
                                return StatusCode::NO_CONTENT.into_response();
                            }
                            return StatusCode::NOT_FOUND.into_response();
                        }
                        if method == axum::http::Method::GET {
                            if !st.containers.lock().unwrap().contains(&container) {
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
                                if let Some(ref d) = delim {
                                    if let Some(pos) = rest.find(d.as_str()) {
                                        let sub = format!("{}{}", prefix, &rest[..=pos]);
                                        if subdirs.insert(sub.clone()) {
                                            out.push(json!({"subdir": sub}));
                                        }
                                        continue;
                                    }
                                }
                                out.push(json!({"name": obj, "bytes": data.len()}));
                            }
                            return (StatusCode::OK, Json(out)).into_response();
                        }
                        StatusCode::METHOD_NOT_ALLOWED.into_response()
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
                        if method == axum::http::Method::PUT {
                            if let Some(copy_from) =
                                headers.get("x-copy-from").and_then(|v| v.to_str().ok())
                            {
                                let trimmed = copy_from.trim_start_matches('/');
                                if let Some((sc, so)) = trimmed.split_once('/') {
                                    let cloned = st
                                        .objects
                                        .lock()
                                        .unwrap()
                                        .get(&(sc.to_string(), so.to_string()))
                                        .cloned();
                                    if let Some(val) = cloned {
                                        st.objects.lock().unwrap().insert((container, object), val);
                                        return StatusCode::CREATED.into_response();
                                    }
                                    return StatusCode::NOT_FOUND.into_response();
                                }
                            }
                            st.objects
                                .lock()
                                .unwrap()
                                .insert((container, object), (body.to_vec(), BTreeMap::new()));
                            return StatusCode::CREATED.into_response();
                        }
                        if method == axum::http::Method::GET {
                            let objs = st.objects.lock().unwrap();
                            let Some((data, _)) = objs.get(&(container, object)) else {
                                return StatusCode::NOT_FOUND.into_response();
                            };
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
                            st.objects.lock().unwrap().remove(&(container, object));
                            return StatusCode::NO_CONTENT.into_response();
                        }
                        StatusCode::METHOD_NOT_ALLOWED.into_response()
                    }
                }
            }),
        );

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

pub async fn spawn_oauth_drives_mock() -> (OAuthDrivesMockState, MockServerHandle) {
    let state = OAuthDrivesMockState::default();

    let router = Router::new()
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
                    .into_response()
            }),
        )
        .route(
            "/token",
            post(|State(st): State<OAuthDrivesMockState>, body: Bytes| async move {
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
            }),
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
            get(|State(st): State<OAuthDrivesMockState>, headers: HeaderMap| async move {
                let expected = format!("Bearer {}", *st.current_token.lock().await);
                let got = headers
                    .get(axum::http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if got != expected {
                    return (StatusCode::UNAUTHORIZED, "expired").into_response();
                }
                Json(json!({"ok": true})).into_response()
            }),
        )
        // Google Drive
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
                        json!({
                            "id": id,
                            "name": name,
                            "mimeType": "text/plain",
                            "size": data.len().to_string(),
                            "parents": ["root"]
                        })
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
                    Json(json!({
                        "id": id,
                        "name": name,
                        "mimeType": "text/plain",
                        "size": data.len().to_string()
                    }))
                    .into_response()
                },
            ),
        )
        .route("/drive/v3/drives", get(|| async { Json(json!({"drives": []})) }))
        // Dropbox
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
                    .map(|(p, d)| {
                        json!({
                            ".tag": "file",
                            "name": p.trim_start_matches('/'),
                            "path_display": p,
                            "size": d.len()
                        })
                    })
                    .collect();
                Json(json!({"entries": entries, "cursor": "done", "has_more": false})).into_response()
            }),
        )
        .route(
            "/2/files/download",
            post(|State(st): State<OAuthDrivesMockState>, headers: HeaderMap| async move {
                let raw = headers
                    .get("Dropbox-API-Arg")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("{}");
                let v: Value = serde_json::from_str(raw).unwrap_or_default();
                let path = v["path"].as_str().unwrap_or("");
                let files = st.dropbox_files.lock().await;
                let Some(data) = files.get(path) else {
                    return (
                        StatusCode::CONFLICT,
                        Json(json!({"error_summary": "path/not_found"})),
                    )
                        .into_response();
                };
                (StatusCode::OK, data.clone()).into_response()
            }),
        )
        // Box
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
                    .map(|(id, (name, data))| {
                        json!({"id": id, "type": "file", "name": name, "size": data.len()})
                    })
                    .collect();
                Json(json!({"total_count": entries.len(), "entries": entries})).into_response()
            }),
        )
        .route(
            "/2.0/files/{id}/content",
            get(|State(st): State<OAuthDrivesMockState>, AxumPath(id): AxumPath<String>| async move {
                let files = st.box_files.lock().await;
                let Some((_, data)) = files.get(&id) else {
                    return StatusCode::NOT_FOUND.into_response();
                };
                (StatusCode::OK, data.clone()).into_response()
            }),
        )
        // OneDrive Personal + Business
        .route(
            "/v1.0/me/drive/root",
            get(|| async { Json(json!({"id": "root", "name": "root", "folder": {}})) }),
        )
        .route(
            "/v1.0/me/drive/root/children",
            get(|State(st): State<OAuthDrivesMockState>| async move {
                if st.force_malformed.swap(false, Ordering::SeqCst) {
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
            }),
        )
        .route(
            "/v1.0/sites/{site}/drive/root",
            get(|| async { Json(json!({"id": "site_root", "name": "root", "folder": {}})) }),
        )
        .route(
            "/v1.0/sites/{site}/drive/root/children",
            get(|State(st): State<OAuthDrivesMockState>| async move {
                let value: Vec<Value> = st
                    .onedrive_files
                    .lock()
                    .await
                    .iter()
                    .map(|(name, d)| json!({"id": format!("id_{name}"), "name": name, "size": d.len()}))
                    .collect();
                Json(json!({"value": value})).into_response()
            }),
        )
        .route(
            "/v1.0/me/drive/root:/{path}",
            get(|State(st): State<OAuthDrivesMockState>, AxumPath(path): AxumPath<String>| async move {
                let rel = path.trim_end_matches(":/content");
                let files = st.onedrive_files.lock().await;
                let Some(data) = files.get(rel) else {
                    return StatusCode::NOT_FOUND.into_response();
                };
                if path.ends_with(":/content") {
                    return (StatusCode::OK, data.clone()).into_response();
                }
                Json(json!({"id": format!("id_{rel}"), "name": rel, "size": data.len()})).into_response()
            }),
        )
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

pub async fn spawn_mock_ftp_server(cfg: MockFtpServerConfig) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock FTP");
    let addr = listener.local_addr().expect("mock FTP addr");
    let handle = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let cfg = cfg.clone();
            tokio::spawn(async move {
                let (r, mut w) = socket.into_split();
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
                        "FEAT" => {
                            if cfg.feat_lines.is_empty() {
                                let _ = w.write_all(b"211 no features\r\n").await;
                            } else {
                                let mut out = String::from("211-Features:\r\n");
                                for f in &cfg.feat_lines {
                                    out.push_str(&format!(" {f}\r\n"));
                                }
                                out.push_str("211 End\r\n");
                                let _ = w.write_all(out.as_bytes()).await;
                            }
                        }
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
                                        format!("229 Entering Extended Passive Mode (|||{p}|)\r\n")
                                            .as_bytes(),
                                    )
                                    .await;
                            }
                        }
                        "PASV" => {
                            if let Ok(dl) = TcpListener::bind("127.0.0.1:0").await {
                                let p = dl.local_addr().unwrap().port();
                                data_listener = Some(dl);
                                let _ = w
                                    .write_all(
                                        format!(
                                            "227 Entering Passive Mode (127,0,0,1,{},{})\r\n",
                                            p >> 8,
                                            p & 0xff
                                        )
                                        .as_bytes(),
                                    )
                                    .await;
                            }
                        }
                        "PORT" => {
                            let nums: Vec<u16> = arg
                                .split(',')
                                .filter_map(|s| s.trim().parse().ok())
                                .collect();
                            if nums.len() == 6 {
                                let ip = format!("{}.{}.{}.{}", nums[0], nums[1], nums[2], nums[3]);
                                let port = (nums[4] << 8) | nums[5];
                                port_target = format!("{ip}:{port}").parse().ok();
                                let _ = w.write_all(b"200 PORT ok\r\n").await;
                            } else {
                                let _ = w.write_all(b"501 Invalid PORT\r\n").await;
                            }
                        }
                        "MLSD" => match data_listener.take() {
                            Some(dl) => {
                                let _ = w.write_all(b"150 Opening MLSD\r\n").await;
                                if let Ok((mut ds, _)) = dl.accept().await {
                                    let _ = ds.write_all(&cfg.mlsd_payload).await;
                                    let _ = ds.shutdown().await;
                                }
                                let _ = w.write_all(b"226 Transfer complete\r\n").await;
                            }
                            _ => {
                                let _ = w.write_all(b"425 No passive socket\r\n").await;
                            }
                        },
                        "LIST" => match data_listener.take() {
                            Some(dl) => {
                                let _ = w.write_all(b"150 Opening LIST\r\n").await;
                                if let Ok((mut ds, _)) = dl.accept().await {
                                    let _ = ds.write_all(&cfg.list_payload).await;
                                    let _ = ds.shutdown().await;
                                }
                                let _ = w.write_all(b"226 Transfer complete\r\n").await;
                            }
                            _ => {
                                let _ = w.write_all(b"425 No passive socket\r\n").await;
                            }
                        },
                        "RETR" => {
                            let data = cfg.files.lock().await.get(&arg).cloned();
                            let Some(bytes) = data else {
                                let _ = w.write_all(b"550 Not found\r\n").await;
                                line.clear();
                                continue;
                            };
                            if let Some(target) = port_target.take() {
                                let _ = w.write_all(b"150 FXP send\r\n").await;
                                if let Ok(mut ds) = TcpStream::connect(target).await {
                                    let _ = ds.write_all(&bytes).await;
                                    let _ = ds.shutdown().await;
                                }
                                let _ = w.write_all(b"226 Transfer complete\r\n").await;
                            } else {
                                match data_listener.take() {
                                    Some(dl) => {
                                        let _ = w.write_all(b"150 RETR send\r\n").await;
                                        if let Ok((mut ds, _)) = dl.accept().await {
                                            let _ = ds.write_all(&bytes).await;
                                            let _ = ds.shutdown().await;
                                        }
                                        let _ = w.write_all(b"226 Transfer complete\r\n").await;
                                    }
                                    _ => {
                                        let _ = w.write_all(b"425 No passive socket\r\n").await;
                                    }
                                }
                            }
                        }
                        "STOR" => match data_listener.take() {
                            Some(dl) => {
                                let _ = w.write_all(b"150 Ready for STOR\r\n").await;
                                if let Ok((mut ds, _)) = dl.accept().await {
                                    let mut buf = Vec::new();
                                    let _ = ds.read_to_end(&mut buf).await;
                                    cfg.files.lock().await.insert(arg.clone(), buf);
                                }
                                let _ = w.write_all(b"226 STOR complete\r\n").await;
                            }
                            _ => {
                                let _ = w.write_all(b"425 No passive socket\r\n").await;
                            }
                        },
                        "SIZE" => {
                            if let Some(sz) = cfg.files.lock().await.get(&arg).map(|v| v.len()) {
                                let _ = w.write_all(format!("213 {sz}\r\n").as_bytes()).await;
                            } else {
                                let _ = w.write_all(b"550 Not found\r\n").await;
                            }
                        }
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
            });
        }
    });
    (addr, handle)
}
