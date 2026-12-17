use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use futures::future::join_all;
use rusmit_core::{
    CancellationToken, ErrorKind, InMemoryKeychainStore, TlsTrustPolicy, TranscriptSink,
};
use rusmit_protocols::connection::{
    ConnectionCredentials, RemoteConnection, StreamingRemoteConnection, TransferRequest,
};
use rusmit_protocols::oauth_providers::{
    BoxConnection, DropboxConnection, GoogleDriveConnection, OAuth2PkceFlow, OneDriveConnection,
    PkceOAuthTokenProvider,
};
use rusmit_protocols::protocol::ProtocolKind;
use rusmit_protocols::rest::{
    AbstractRestClient, RestEndpointKind, RestEndpointOverrides, RestRateLimitPolicy,
    RestRequestSpec,
};
use rusmit_vfs::VfsPath;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

async fn spawn_axum(router: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock listener");
    let addr = listener.local_addr().expect("local addr");
    let base_url = format!("http://{addr}");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (base_url, handle)
}

fn test_creds(protocol: ProtocolKind, host: &str, port: u16, token: &str) -> ConnectionCredentials {
    ConnectionCredentials {
        protocol,
        host: host.to_string(),
        port,
        username: "oauth-user".to_string(),
        password_or_token: Some(token.to_string()),
        initial_path: None,
        trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
    }
}

// ============================================================================
// 1. OAuth2 PKCE + Loopback Listener + 429 Backoff + 401 Single-Flight Refresh
// ============================================================================

#[derive(Clone, Default)]
struct OAuthMockState {
    token_calls: Arc<AtomicUsize>,
    refresh_calls: Arc<AtomicUsize>,
    rate_limit_hits: Arc<AtomicUsize>,
    api_calls: Arc<AtomicUsize>,
    current_token: Arc<Mutex<String>>,
}

async fn mock_oauth_authorize(Query(params): Query<HashMap<String, String>>) -> Response {
    let redirect = params
        .get("redirect_uri")
        .cloned()
        .unwrap_or_else(|| "http://127.0.0.1:1/callback".to_string());
    let state = params.get("state").cloned().unwrap_or_default();
    let target = format!("{redirect}?code=auth_code_pkce_42&state={state}");
    (
        StatusCode::FOUND,
        [(axum::http::header::LOCATION, target)],
        "redirecting",
    )
        .into_response()
}

async fn mock_oauth_token(State(st): State<OAuthMockState>, body: Bytes) -> Response {
    let body_str = String::from_utf8_lossy(&body);
    let form: HashMap<String, String> = url::form_urlencoded::parse(body_str.as_bytes())
        .into_owned()
        .collect();
    st.token_calls.fetch_add(1, Ordering::SeqCst);

    match form.get("grant_type").map(String::as_str) {
        Some("authorization_code") => {
            if form.get("code").map(String::as_str) != Some("auth_code_pkce_42")
                || form.get("code_verifier").is_none_or(|v| v.len() < 43)
            {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error": "invalid_grant",
                        "error_description": "bad code or verifier"
                    })),
                )
                    .into_response();
            }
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
            let next_tok = format!("tok_refreshed_{n}");
            *st.current_token.lock().await = next_tok.clone();
            Json(json!({
                "access_token": next_tok,
                "refresh_token": format!("ref_rotated_{n}"),
                "expires_in": 3600,
                "token_type": "Bearer"
            }))
            .into_response()
        }
        _ => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "unsupported_grant_type" })),
        )
            .into_response(),
    }
}

async fn mock_rate_limited_resource(State(st): State<OAuthMockState>) -> Response {
    let hit = st.rate_limit_hits.fetch_add(1, Ordering::SeqCst);
    if hit == 0 {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(axum::http::header::RETRY_AFTER, "0")],
            "slow down",
        )
            .into_response();
    }
    if hit == 1 {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(axum::http::header::RETRY_AFTER, "0")],
            "busy",
        )
            .into_response();
    }
    Json(json!({ "ok": true, "attempts": hit + 1 })).into_response()
}

async fn mock_always_429() -> Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(axum::http::header::RETRY_AFTER, "0")],
        "still limited",
    )
        .into_response()
}

async fn mock_protected_resource(State(st): State<OAuthMockState>, headers: HeaderMap) -> Response {
    st.api_calls.fetch_add(1, Ordering::SeqCst);
    let expected = format!("Bearer {}", *st.current_token.lock().await);
    let got = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if got != expected {
        return (StatusCode::UNAUTHORIZED, "token expired").into_response();
    }
    Json(json!({ "ok": true })).into_response()
}

async fn exercise_pkce_callback_and_exchange(flow: &OAuth2PkceFlow, cancel: &CancellationToken) {
    let (cb_addr, listener) = OAuth2PkceFlow::bind_loopback_callback_listener(0)
        .await
        .unwrap();
    let redirect_uri = format!("http://127.0.0.1:{}/callback", cb_addr.port());
    let session = flow.start_authorization(&redirect_uri).expect("auth url");
    let auth_url = session.authorization_url.clone();

    let browser_sim = tokio::spawn(async move {
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let resp = http.get(&auth_url).send().await.expect("auth redirect");
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
    });

    let code = OAuth2PkceFlow::await_loopback_callback(listener, &session.state, cancel)
        .await
        .unwrap();
    assert_eq!(code, "auth_code_pkce_42");
    browser_sim.await.unwrap();

    let tokens = flow
        .exchange_code(&code, &session.code_verifier, &redirect_uri, cancel)
        .await
        .unwrap();
    assert_eq!(tokens.access_token, "tok_initial_1");
    assert_eq!(tokens.refresh_token.as_deref(), Some("ref_initial_1"));
    assert!(flow.load_cached_tokens().await.unwrap().is_some());

    let (bad_addr, bad_listener) = OAuth2PkceFlow::bind_loopback_callback_listener(0)
        .await
        .unwrap();
    let bad_url = format!(
        "http://127.0.0.1:{}/callback?code=abc&state=wrong_state",
        bad_addr.port()
    );
    tokio::spawn(async move {
        let _ = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(&bad_url)
            .send()
            .await;
    });
    assert_eq!(
        OAuth2PkceFlow::await_loopback_callback(bad_listener, "expected_state", cancel)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::AuthenticationFailed
    );

    let pre_cancel = CancellationToken::new();
    pre_cancel.cancel();
    assert_eq!(
        OAuth2PkceFlow::run_loopback_callback_listener(0, "s", &pre_cancel)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::Cancelled
    );
}

#[tokio::test]
async fn pkce_flow_rate_limit_and_single_flight_refresh() {
    let st = OAuthMockState {
        current_token: Arc::new(Mutex::new("tok_fresh_0".to_string())),
        ..Default::default()
    };
    let router = Router::new()
        .route("/o/oauth2/v2/auth", get(mock_oauth_authorize))
        .route("/token", post(mock_oauth_token))
        .route("/ratelimit", get(mock_rate_limited_resource))
        .route("/always429", get(mock_always_429))
        .route("/protected", get(mock_protected_resource))
        .with_state(st.clone());

    let (base_url, server_task) = spawn_axum(router).await;
    let kc = Arc::new(InMemoryKeychainStore::new());
    let overrides = RestEndpointOverrides::new()
        .with_api_base_url(&base_url)
        .with_auth_base_url(&base_url)
        .with_token_base_url(&base_url);

    let flow = OAuth2PkceFlow::new(GoogleDriveConnection::default_pkce_config(), "cid-test")
        .unwrap()
        .with_client_secret("csec-super-secret-xyz")
        .with_overrides(overrides.clone())
        .with_keychain(kc, "rusmit.test.oauth", "user1");
    let cancel = CancellationToken::new();

    exercise_pkce_callback_and_exchange(&flow, &cancel).await;

    let transcript = TranscriptSink::new("rest-test", 64);
    let client = AbstractRestClient::new(
        RestRateLimitPolicy {
            max_attempts: 3,
            base_delay_ms: 5,
            max_delay_ms: 25,
        },
        &TlsTrustPolicy::InsecureTestbedOnly,
    )
    .unwrap()
    .with_overrides(overrides.clone())
    .with_transcript(Some(transcript.clone()))
    .with_bearer_token("secret_bearer_token_999");

    let ok_resp = client
        .send_bytes(
            RestRequestSpec::new(
                reqwest::Method::GET,
                "https://www.googleapis.com/ratelimit",
                RestEndpointKind::Api,
            ),
            &cancel,
        )
        .await
        .expect("recovers after 429 + 503");
    assert_eq!(ok_resp.status, 200);
    assert_eq!(ok_resp.json::<Value>().unwrap()["attempts"], 3);
    for entry in transcript.snapshot() {
        assert!(!entry.text.contains("secret_bearer_token_999"));
    }

    let exhausted = client
        .send_bytes(
            RestRequestSpec::new(
                reqwest::Method::GET,
                "https://www.googleapis.com/always429",
                RestEndpointKind::Api,
            ),
            &cancel,
        )
        .await
        .unwrap_err();
    assert!(matches!(exhausted.kind, ErrorKind::RateLimited { .. }));

    *st.current_token.lock().await = "tok_expected_after_refresh".to_string();
    st.refresh_calls.store(0, Ordering::SeqCst);
    let provider = Arc::new(PkceOAuthTokenProvider::new(
        flow,
        Some(rusmit_protocols::rest::OAuthTokenSet {
            access_token: "tok_stale_will_401".to_string(),
            refresh_token: Some("ref_initial_1".to_string()),
            expires_at: None,
            token_type: Some("Bearer".to_string()),
            scope: None,
            client_id: Some("cid-test".to_string()),
        }),
    ));
    let authed_client = AbstractRestClient::new(
        RestRateLimitPolicy::default(),
        &TlsTrustPolicy::InsecureTestbedOnly,
    )
    .unwrap()
    .with_overrides(overrides)
    .with_token_provider(provider);

    let results = join_all((0..6).map(|_| {
        let c = authed_client.clone();
        let tok = cancel.clone();
        async move {
            c.send_bytes(
                RestRequestSpec::new(
                    reqwest::Method::GET,
                    "https://www.googleapis.com/protected",
                    RestEndpointKind::Api,
                ),
                &tok,
            )
            .await
        }
    }))
    .await;
    for res in results {
        assert_eq!(res.unwrap().status, 200);
    }
    assert_eq!(st.refresh_calls.load(Ordering::SeqCst), 1);
    server_task.abort();
}

// ============================================================================
// 2. Google Drive API v3 Mock & Integration Tests
// ============================================================================

#[derive(Clone)]
struct DriveEntry {
    id: String,
    name: String,
    mime_type: String,
    parents: Vec<String>,
    data: Vec<u8>,
}

type DriveResumableMap = HashMap<String, (String, String, Vec<u8>)>;

#[derive(Clone, Default)]
struct DriveMockState {
    entries: Arc<Mutex<HashMap<String, DriveEntry>>>,
    next_id: Arc<AtomicUsize>,
    resumable_sessions: Arc<Mutex<DriveResumableMap>>,
    aborted_sessions: Arc<AtomicUsize>,
    force_malformed_list: Arc<AtomicBool>,
    force_rate_limit_403: Arc<AtomicBool>,
}

impl DriveMockState {
    fn alloc_id(&self) -> String {
        let n = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        format!("gd_{n}")
    }
}

fn parse_drive_query(q: &str) -> (Option<String>, Option<String>) {
    let mut parent = None;
    let mut name = None;
    if let Some(idx) = q.find("' in parents") {
        let before = &q[..idx];
        if let Some(start) = before.rfind('\'') {
            parent = Some(before[start + 1..].to_string());
        }
    }
    if let Some(idx) = q.find("name = '") {
        let rest = &q[idx + 8..];
        if let Some(end) = rest.find('\'') {
            name = Some(rest[..end].to_string());
        }
    }
    (parent, name)
}

async fn gdrive_create_item(st: &DriveMockState, body: &[u8]) -> Response {
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let id = st.alloc_id();
    let name = v["name"].as_str().unwrap_or("unnamed").to_string();
    let mime_type = v["mimeType"]
        .as_str()
        .unwrap_or("application/octet-stream")
        .to_string();
    let parents: Vec<String> = v["parents"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_else(|| vec!["root".to_string()]);
    st.entries.lock().await.insert(
        id.clone(),
        DriveEntry {
            id: id.clone(),
            name: name.clone(),
            mime_type: mime_type.clone(),
            parents: parents.clone(),
            data: Vec::new(),
        },
    );
    Json(json!({"id": id, "name": name, "mimeType": mime_type, "parents": parents, "modifiedTime": "2026-12-05T12:00:00Z"})).into_response()
}

async fn gdrive_list_or_create(
    State(st): State<DriveMockState>,
    Query(params): Query<HashMap<String, String>>,
    method: axum::http::Method,
    body: Bytes,
) -> Response {
    if st.force_rate_limit_403.swap(false, Ordering::SeqCst) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": {"errors": [{ "reason": "userRateLimitExceeded" }]}})),
        )
            .into_response();
    }
    if st.force_malformed_list.swap(false, Ordering::SeqCst) {
        return (StatusCode::OK, "{corrupt_drive_json").into_response();
    }
    if method == axum::http::Method::POST {
        return gdrive_create_item(&st, &body).await;
    }

    let (parent_filter, name_filter) =
        parse_drive_query(params.get("q").map(String::as_str).unwrap_or(""));
    let page_token = params.get("pageToken").cloned();
    let entries = st.entries.lock().await;
    let mut matching: Vec<&DriveEntry> = entries
        .values()
        .filter(|e| {
            parent_filter.as_ref().is_none_or(|p| e.parents.contains(p))
                && name_filter.as_ref().is_none_or(|n| &e.name == n)
        })
        .collect();
    matching.sort_by(|a, b| a.id.cmp(&b.id));

    let (slice, next_tok) = if name_filter.is_none() && matching.len() > 2 && page_token.is_none() {
        (&matching[..2], Some("page_2"))
    } else if name_filter.is_none() && page_token.as_deref() == Some("page_2") {
        (&matching[2..], None)
    } else {
        (&matching[..], None)
    };

    let files: Vec<Value> = slice
        .iter()
        .map(|e| {
            json!({
                "id": e.id, "name": e.name, "mimeType": e.mime_type, "size": e.data.len().to_string(),
                "modifiedTime": "2026-12-05T12:00:00Z", "parents": e.parents,
                "webViewLink": format!("https://drive.google.com/file/d/{}/view", e.id)
            })
        })
        .collect();
    Json(json!({ "nextPageToken": next_tok, "files": files })).into_response()
}

fn gdrive_media_response(data: &[u8], headers: &HeaderMap) -> Response {
    let start_opt = headers
        .get(axum::http::header::RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|r| r.strip_prefix("bytes="))
        .and_then(|s| s.strip_suffix('-'))
        .and_then(|s| s.parse::<usize>().ok());
    if let Some(start) = start_opt {
        let slice = data.get(start..).unwrap_or(&[]);
        return (StatusCode::PARTIAL_CONTENT, slice.to_vec()).into_response();
    }
    (StatusCode::OK, data.to_vec()).into_response()
}

async fn gdrive_item_ops(
    State(st): State<DriveMockState>,
    AxumPath(id): AxumPath<String>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    method: axum::http::Method,
    body: Bytes,
) -> Response {
    if method == axum::http::Method::GET {
        let entries = st.entries.lock().await;
        let Some(entry) = entries.get(&id) else {
            return (StatusCode::NOT_FOUND, "missing").into_response();
        };
        if params.get("alt").map(String::as_str) == Some("media") {
            return gdrive_media_response(&entry.data, &headers);
        }
        return Json(json!({
            "id": entry.id, "name": entry.name, "mimeType": entry.mime_type,
            "size": entry.data.len().to_string(), "modifiedTime": "2026-12-05T12:00:00Z",
            "parents": entry.parents, "webViewLink": format!("https://drive.google.com/file/d/{}/view", entry.id)
        }))
        .into_response();
    }
    if method == axum::http::Method::PATCH {
        let Ok(v) = serde_json::from_slice::<Value>(&body) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let mut entries = st.entries.lock().await;
        let Some(entry) = entries.get_mut(&id) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        if let Some(new_name) = v["name"].as_str() {
            entry.name = new_name.to_string();
        }
        if let Some(rem) = params.get("removeParents") {
            entry.parents.retain(|p| p != rem);
        }
        if let Some(add) = params.get("addParents") {
            entry.parents.push(add.clone());
        }
        return Json(json!({
            "id": entry.id, "name": entry.name, "mimeType": entry.mime_type, "parents": entry.parents
        }))
        .into_response();
    }
    if method == axum::http::Method::DELETE {
        let removed = st.entries.lock().await.remove(&id);
        return if removed.is_some() {
            StatusCode::NO_CONTENT.into_response()
        } else {
            StatusCode::NOT_FOUND.into_response()
        };
    }
    StatusCode::METHOD_NOT_ALLOWED.into_response()
}

async fn gdrive_copy(
    State(st): State<DriveMockState>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> Response {
    let Ok(v) = serde_json::from_slice::<Value>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let mut entries = st.entries.lock().await;
    let Some(src) = entries.get(&id).cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let new_id = st.alloc_id();
    let new_name = v["name"].as_str().unwrap_or(&src.name).to_string();
    let parents: Vec<String> = v["parents"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_else(|| src.parents.clone());
    let copy = DriveEntry {
        id: new_id.clone(),
        name: new_name.clone(),
        mime_type: src.mime_type.clone(),
        parents: parents.clone(),
        data: src.data,
    };
    entries.insert(new_id.clone(), copy);
    Json(json!({
        "id": new_id,
        "name": new_name,
        "mimeType": src.mime_type,
        "parents": parents
    }))
    .into_response()
}

async fn gdrive_permissions(AxumPath(_id): AxumPath<String>) -> Response {
    Json(json!({ "id": "anyone", "role": "reader", "type": "anyone" })).into_response()
}

async fn gdrive_drives() -> Response {
    Json(json!({
        "drives": [
            { "id": "shared_drv_1", "name": "TeamDrive" }
        ]
    }))
    .into_response()
}

async fn gdrive_about() -> Response {
    Json(json!({
        "storageQuota": {
            "limit": "10000",
            "usage": "2500"
        }
    }))
    .into_response()
}

fn parse_multipart_related_json_and_data(
    content_type: &str,
    body: &[u8],
) -> Option<(Value, Vec<u8>)> {
    let boundary = content_type.split("boundary=").nth(1)?.trim();
    let delim = format!("--{boundary}");
    let body_str = String::from_utf8_lossy(body);
    let parts: Vec<&str> = body_str.split(&delim).collect();
    if parts.len() < 3 {
        return None;
    }
    let meta_part = parts[1];
    let meta_json_str = meta_part.split("\r\n\r\n").nth(1)?.trim();
    let meta: Value = serde_json::from_str(meta_json_str).ok()?;

    // Extract raw bytes of second part
    let first_marker = format!("{delim}\r\n");
    let first_pos = body
        .windows(first_marker.len())
        .position(|w| w == first_marker.as_bytes())?;
    let second_pos = body[first_pos + first_marker.len()..]
        .windows(first_marker.len())
        .position(|w| w == first_marker.as_bytes())?
        + first_pos
        + first_marker.len();
    let after_second = &body[second_pos..];
    let hdr_end = after_second.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let payload_and_tail = &after_second[hdr_end..];
    let end_marker = format!("\r\n--{boundary}--");
    let end_pos = payload_and_tail
        .windows(end_marker.len())
        .position(|w| w == end_marker.as_bytes())?;
    Some((meta, payload_and_tail[..end_pos].to_vec()))
}

async fn gdrive_upload(
    State(st): State<DriveMockState>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match params.get("uploadType").map(String::as_str) {
        Some("multipart") => {
            let ct = headers
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let Some((meta, data)) = parse_multipart_related_json_and_data(ct, &body) else {
                return StatusCode::BAD_REQUEST.into_response();
            };
            let id = st.alloc_id();
            let name = meta["name"].as_str().unwrap_or("file.bin").to_string();
            let parents: Vec<String> = meta["parents"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_else(|| vec!["root".to_string()]);
            let entry = DriveEntry {
                id: id.clone(),
                name: name.clone(),
                mime_type: "application/octet-stream".to_string(),
                parents,
                data,
            };
            st.entries.lock().await.insert(id.clone(), entry);
            Json(json!({ "id": id, "name": name })).into_response()
        }
        Some("resumable") => {
            let Ok(meta) = serde_json::from_slice::<Value>(&body) else {
                return StatusCode::BAD_REQUEST.into_response();
            };
            let sid = st.alloc_id();
            let name = meta["name"].as_str().unwrap_or("big.bin").to_string();
            let parent = meta["parents"][0].as_str().unwrap_or("root").to_string();
            st.resumable_sessions
                .lock()
                .await
                .insert(sid.clone(), (parent, name, Vec::new()));
            let loc = format!("/upload/drive/v3/resumable/{sid}");
            (StatusCode::OK, [(axum::http::header::LOCATION, loc)], "").into_response()
        }
        _ => StatusCode::BAD_REQUEST.into_response(),
    }
}

async fn gdrive_resumable_chunk(
    State(st): State<DriveMockState>,
    AxumPath(sid): AxumPath<String>,
    headers: HeaderMap,
    method: axum::http::Method,
    body: Bytes,
) -> Response {
    if method == axum::http::Method::DELETE {
        st.resumable_sessions.lock().await.remove(&sid);
        st.aborted_sessions.fetch_add(1, Ordering::SeqCst);
        return StatusCode::NO_CONTENT.into_response();
    }
    let cr = headers
        .get(axum::http::header::CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let total_known = cr.split('/').nth(1).and_then(|t| t.parse::<usize>().ok());

    let mut sessions = st.resumable_sessions.lock().await;
    let Some((_, _, buf)) = sessions.get_mut(&sid) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    buf.extend_from_slice(&body);
    let end_len = buf.len();
    if total_known.is_some_and(|tot| end_len >= tot) {
        let (parent, name, data) = sessions.remove(&sid).unwrap();
        let id = st.alloc_id();
        st.entries.lock().await.insert(
            id.clone(),
            DriveEntry {
                id: id.clone(),
                name: name.clone(),
                mime_type: "application/octet-stream".to_string(),
                parents: vec![parent],
                data,
            },
        );
        return Json(json!({ "id": id, "name": name })).into_response();
    }
    StatusCode::from_u16(308).unwrap().into_response()
}

async fn exercise_gdrive_transfers_and_vfs(
    conn: &GoogleDriveConnection,
    cancel: &CancellationToken,
) {
    conn.mkdir(&VfsPath::parse("/docs").unwrap(), None, cancel)
        .await
        .expect("mkdir");
    for idx in 0..3 {
        let p = VfsPath::parse(&format!("/docs/f{idx}.txt")).unwrap();
        conn.upload(
            &TransferRequest {
                remote_path: p,
                byte_offset: 0,
                total_size: Some(11),
                gzipped: false,
            },
            b"hello-drive",
            cancel,
        )
        .await
        .expect("small upload");
    }
    assert_eq!(
        conn.list_dir(&VfsPath::parse("/docs").unwrap(), cancel)
            .await
            .unwrap()
            .len(),
        3
    );

    let big_data = vec![b'G'; 110];
    let big_path = VfsPath::parse("/docs/big.bin").unwrap();
    let big_req = TransferRequest {
        remote_path: big_path.clone(),
        byte_offset: 0,
        total_size: Some(big_data.len() as u64),
        gzipped: false,
    };
    let mut src_cursor = std::io::Cursor::new(big_data.clone());
    assert_eq!(
        conn.upload_stream(&big_req, &mut src_cursor, None, cancel)
            .await
            .unwrap(),
        110
    );

    let resume_dl = conn
        .download(
            &TransferRequest {
                remote_path: big_path,
                byte_offset: 100,
                total_size: None,
                gzipped: false,
            },
            cancel,
        )
        .await
        .unwrap();
    assert_eq!(resume_dl, vec![b'G'; 10]);

    let mut sink = Vec::new();
    assert_eq!(
        conn.download_stream(&big_req, &mut sink, None, cancel)
            .await
            .unwrap(),
        110
    );
    assert_eq!(sink, big_data);

    conn.rename(
        &VfsPath::parse("/docs/f0.txt").unwrap(),
        &VfsPath::parse("/docs/f0_renamed.txt").unwrap(),
        cancel,
    )
    .await
    .expect("rename");
    conn.remote_copy(
        &VfsPath::parse("/docs/f0_renamed.txt").unwrap(),
        &VfsPath::root(),
        "copied.txt",
        cancel,
    )
    .await
    .expect("copy");
    let link = conn
        .public_url(
            "https://example.com",
            &VfsPath::parse("/copied.txt").unwrap(),
        )
        .await
        .unwrap();
    assert!(link.contains("drive.google.com/file/d/"));

    let root_nodes = conn.list_dir(&VfsPath::root(), cancel).await.unwrap();
    assert!(root_nodes.iter().any(|n| n.name == "Shared Drives"));
    let sd_items = conn
        .list_dir(&VfsPath::parse("/Shared Drives/TeamDrive").unwrap(), cancel)
        .await
        .unwrap();
    assert_eq!(sd_items[0].name, "team_plan.txt");
}

#[tokio::test]
async fn google_drive_full_lifecycle_and_errors() {
    let st = DriveMockState::default();
    st.entries.lock().await.insert(
        "gd_shared_file".to_string(),
        DriveEntry {
            id: "gd_shared_file".to_string(),
            name: "team_plan.txt".to_string(),
            mime_type: "text/plain".to_string(),
            parents: vec!["shared_drv_1".to_string()],
            data: b"shared drive data".to_vec(),
        },
    );

    let router = Router::new()
        .route(
            "/drive/v3/files",
            get(gdrive_list_or_create).post(gdrive_list_or_create),
        )
        .route(
            "/drive/v3/files/{id}",
            get(gdrive_item_ops)
                .patch(gdrive_item_ops)
                .delete(gdrive_item_ops),
        )
        .route("/drive/v3/files/{id}/copy", post(gdrive_copy))
        .route("/drive/v3/files/{id}/permissions", post(gdrive_permissions))
        .route("/drive/v3/drives", get(gdrive_drives))
        .route("/drive/v3/about", get(gdrive_about))
        .route("/upload/drive/v3/files", post(gdrive_upload))
        .route(
            "/upload/drive/v3/resumable/{sid}",
            put(gdrive_resumable_chunk).delete(gdrive_resumable_chunk),
        )
        .with_state(st.clone());

    let (base_url, server_task) = spawn_axum(router).await;
    let url = url::Url::parse(&base_url).unwrap();
    let mut conn = GoogleDriveConnection::new()
        .with_overrides(
            RestEndpointOverrides::new()
                .with_api_base_url(&base_url)
                .with_upload_base_url(&base_url),
        )
        .with_rate_limit_policy(RestRateLimitPolicy {
            max_attempts: 3,
            base_delay_ms: 5,
            max_delay_ms: 20,
        })
        .with_resumable_threshold(64)
        .with_chunk_size(40);

    let cancel = CancellationToken::new();
    conn.connect(
        &test_creds(
            ProtocolKind::GoogleDrive,
            "127.0.0.1",
            url.port().unwrap(),
            "gd_tok",
        ),
        &cancel,
    )
    .await
    .expect("connect");

    exercise_gdrive_transfers_and_vfs(&conn, &cancel).await;

    let space = conn
        .stat_filesystem(&VfsPath::root(), &cancel)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(space.total_bytes, Some(10000));
    assert_eq!(space.available_bytes, Some(7500));

    st.force_rate_limit_403.store(true, Ordering::SeqCst);
    let _ = conn
        .stat(&VfsPath::parse("/copied.txt").unwrap(), &cancel)
        .await
        .expect("403 retry");

    st.force_malformed_list.store(true, Ordering::SeqCst);
    assert_eq!(
        conn.list_dir(&VfsPath::parse("/docs").unwrap(), &cancel)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::MalformedResponse
    );

    let pre_cancel = CancellationToken::new();
    pre_cancel.cancel();
    assert_eq!(
        conn.list_dir(&VfsPath::root(), &pre_cancel)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::Cancelled
    );

    conn.delete(&VfsPath::parse("/copied.txt").unwrap(), &cancel)
        .await
        .expect("delete");
    conn.disconnect().await.expect("disconnect");
    server_task.abort();
}

// ============================================================================
// 3. Dropbox API v2 Mock & Integration Tests
// ============================================================================

#[derive(Clone, Default)]
struct DropboxMockState {
    files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    folders: Arc<Mutex<Vec<String>>>,
    sessions: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    shared_links: Arc<Mutex<HashMap<String, String>>>,
    force_malformed: Arc<AtomicBool>,
}

async fn dbx_list_folder(State(st): State<DropboxMockState>, body: Bytes) -> Response {
    if st.force_malformed.swap(false, Ordering::SeqCst) {
        return (StatusCode::OK, "{bad_dropbox").into_response();
    }
    let v: Value = serde_json::from_slice(&body).unwrap_or_default();
    let path = v["path"].as_str().unwrap_or("");
    let prefix = if path.is_empty() {
        "/".to_string()
    } else {
        format!("{path}/")
    };

    let files = st.files.lock().await;
    let folders = st.folders.lock().await;
    let mut entries = Vec::new();
    for f in folders.iter() {
        if let Some(rest) = f.strip_prefix(&prefix) {
            if !rest.is_empty() && !rest.contains('/') {
                entries.push(json!({
                    ".tag": "folder",
                    "name": rest,
                    "path_display": f
                }));
            }
        }
    }
    for (p, data) in files.iter() {
        if let Some(rest) = p.strip_prefix(&prefix) {
            if !rest.is_empty() && !rest.contains('/') {
                entries.push(json!({
                    ".tag": "file",
                    "name": rest,
                    "path_display": p,
                    "size": data.len(),
                    "server_modified": "2026-12-05T12:00:00Z"
                }));
            }
        }
    }

    if entries.len() > 1 && v["limit"].as_u64() != Some(1) {
        let first = entries.drain(..1).collect::<Vec<_>>();
        let rest = serde_json::to_string(&entries).unwrap();
        let cursor = format!("cur:{rest}");
        return Json(json!({ "entries": first, "cursor": cursor, "has_more": true }))
            .into_response();
    }
    Json(json!({ "entries": entries, "cursor": "done", "has_more": false })).into_response()
}

async fn dbx_list_continue(body: Bytes) -> Response {
    let v: Value = serde_json::from_slice(&body).unwrap_or_default();
    let cursor = v["cursor"].as_str().unwrap_or("");
    let rest_str = cursor.strip_prefix("cur:").unwrap_or("[]");
    let entries: Value = serde_json::from_str(rest_str).unwrap_or_else(|_| json!([]));
    Json(json!({ "entries": entries, "cursor": "done", "has_more": false })).into_response()
}

async fn dbx_get_metadata(State(st): State<DropboxMockState>, body: Bytes) -> Response {
    let v: Value = serde_json::from_slice(&body).unwrap_or_default();
    let path = v["path"].as_str().unwrap_or("");
    if st.folders.lock().await.iter().any(|f| f == path) {
        let name = path.rsplit('/').next().unwrap_or("");
        return Json(json!({ ".tag": "folder", "name": name, "path_display": path }))
            .into_response();
    }
    if let Some(data) = st.files.lock().await.get(path) {
        let name = path.rsplit('/').next().unwrap_or("");
        return Json(json!({
            ".tag": "file",
            "name": name,
            "path_display": path,
            "size": data.len(),
            "server_modified": "2026-12-05T12:00:00Z"
        }))
        .into_response();
    }
    (
        StatusCode::CONFLICT,
        Json(json!({ "error_summary": "path/not_found/." })),
    )
        .into_response()
}

async fn dbx_create_folder(State(st): State<DropboxMockState>, body: Bytes) -> Response {
    let v: Value = serde_json::from_slice(&body).unwrap_or_default();
    let path = v["path"].as_str().unwrap_or("").to_string();
    st.folders.lock().await.push(path.clone());
    Json(json!({ "metadata": { "name": path.rsplit('/').next().unwrap_or("") } })).into_response()
}

async fn dbx_delete(State(st): State<DropboxMockState>, body: Bytes) -> Response {
    let v: Value = serde_json::from_slice(&body).unwrap_or_default();
    let path = v["path"].as_str().unwrap_or("");
    let removed_file = st.files.lock().await.remove(path).is_some();
    let mut folders = st.folders.lock().await;
    let before = folders.len();
    folders.retain(|f| f != path);
    if removed_file || folders.len() != before {
        Json(json!({ "metadata": { "name": "deleted" } })).into_response()
    } else {
        (
            StatusCode::CONFLICT,
            Json(json!({ "error_summary": "path_lookup/not_found" })),
        )
            .into_response()
    }
}

async fn dbx_move(State(st): State<DropboxMockState>, body: Bytes) -> Response {
    let v: Value = serde_json::from_slice(&body).unwrap_or_default();
    let from = v["from_path"].as_str().unwrap_or("");
    let to = v["to_path"].as_str().unwrap_or("").to_string();
    let mut files = st.files.lock().await;
    if let Some(data) = files.remove(from) {
        files.insert(to, data);
        return Json(json!({ "metadata": { "name": "moved" } })).into_response();
    }
    (
        StatusCode::CONFLICT,
        Json(json!({ "error_summary": "from_lookup/not_found" })),
    )
        .into_response()
}

async fn dbx_copy(State(st): State<DropboxMockState>, body: Bytes) -> Response {
    let v: Value = serde_json::from_slice(&body).unwrap_or_default();
    let from = v["from_path"].as_str().unwrap_or("");
    let to = v["to_path"].as_str().unwrap_or("").to_string();
    let mut files = st.files.lock().await;
    if let Some(data) = files.get(from).cloned() {
        files.insert(to, data);
        return Json(json!({ "metadata": { "name": "copied" } })).into_response();
    }
    (
        StatusCode::CONFLICT,
        Json(json!({ "error_summary": "from_lookup/not_found" })),
    )
        .into_response()
}

fn dbx_api_arg(headers: &HeaderMap) -> Value {
    let raw = headers
        .get("Dropbox-API-Arg")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("{}");
    serde_json::from_str(raw).unwrap_or_default()
}

async fn dbx_upload(
    State(st): State<DropboxMockState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let arg = dbx_api_arg(&headers);
    let path = arg["path"].as_str().unwrap_or("").to_string();
    st.files.lock().await.insert(path.clone(), body.to_vec());
    Json(json!({ "name": path.rsplit('/').next().unwrap_or(""), "size": body.len() }))
        .into_response()
}

async fn dbx_download(State(st): State<DropboxMockState>, headers: HeaderMap) -> Response {
    let arg = dbx_api_arg(&headers);
    let path = arg["path"].as_str().unwrap_or("");
    let files = st.files.lock().await;
    let Some(data) = files.get(path) else {
        return (
            StatusCode::CONFLICT,
            Json(json!({ "error_summary": "path/not_found" })),
        )
            .into_response();
    };
    if let Some(range) = headers
        .get(axum::http::header::RANGE)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(start_str) = range
            .strip_prefix("bytes=")
            .and_then(|s| s.strip_suffix('-'))
        {
            if let Ok(start) = start_str.parse::<usize>() {
                let slice = if start < data.len() {
                    &data[start..]
                } else {
                    &[]
                };
                return (StatusCode::PARTIAL_CONTENT, slice.to_vec()).into_response();
            }
        }
    }
    (StatusCode::OK, data.clone()).into_response()
}

async fn dbx_session_start(State(st): State<DropboxMockState>, body: Bytes) -> Response {
    let sid = "dbx_sess_1".to_string();
    st.sessions.lock().await.insert(sid.clone(), body.to_vec());
    Json(json!({ "session_id": sid })).into_response()
}

async fn dbx_session_append(
    State(st): State<DropboxMockState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let arg = dbx_api_arg(&headers);
    let sid = arg["cursor"]["session_id"].as_str().unwrap_or("");
    if let Some(buf) = st.sessions.lock().await.get_mut(sid) {
        buf.extend_from_slice(&body);
        return StatusCode::OK.into_response();
    }
    StatusCode::NOT_FOUND.into_response()
}

async fn dbx_session_finish(
    State(st): State<DropboxMockState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let arg = dbx_api_arg(&headers);
    let sid = arg["cursor"]["session_id"].as_str().unwrap_or("");
    let path = arg["commit"]["path"].as_str().unwrap_or("").to_string();
    let Some(mut buf) = st.sessions.lock().await.remove(sid) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    buf.extend_from_slice(&body);
    let len = buf.len();
    st.files.lock().await.insert(path, buf);
    Json(json!({ "size": len })).into_response()
}

async fn dbx_create_shared_link(State(st): State<DropboxMockState>, body: Bytes) -> Response {
    let v: Value = serde_json::from_slice(&body).unwrap_or_default();
    let path = v["path"].as_str().unwrap_or("").to_string();
    let mut links = st.shared_links.lock().await;
    if links.contains_key(&path) {
        return (
            StatusCode::CONFLICT,
            Json(json!({ "error_summary": "shared_link_already_exists/." })),
        )
            .into_response();
    }
    let url = format!("https://www.dropbox.com/s/mock{path}");
    links.insert(path, url.clone());
    Json(json!({ "url": url })).into_response()
}

async fn dbx_list_shared_links(State(st): State<DropboxMockState>, body: Bytes) -> Response {
    let v: Value = serde_json::from_slice(&body).unwrap_or_default();
    let path = v["path"].as_str().unwrap_or("");
    let links = st.shared_links.lock().await;
    let out: Vec<Value> = links
        .get(path)
        .map(|u| vec![json!({ "url": u })])
        .unwrap_or_default();
    Json(json!({ "links": out })).into_response()
}

async fn dbx_space_usage() -> Response {
    Json(json!({ "used": 100, "allocation": { "allocated": 1000 } })).into_response()
}

async fn exercise_dropbox_transfers(conn: &DropboxConnection, cancel: &CancellationToken) {
    conn.mkdir(&VfsPath::parse("/work").unwrap(), None, cancel)
        .await
        .expect("mkdir");
    conn.upload(
        &TransferRequest {
            remote_path: VfsPath::parse("/work/small.txt").unwrap(),
            byte_offset: 0,
            total_size: Some(5),
            gzipped: false,
        },
        b"hello",
        cancel,
    )
    .await
    .expect("small upload");

    let large = vec![b'D'; 90];
    let mut cursor = std::io::Cursor::new(large.clone());
    let up = conn
        .upload_stream(
            &TransferRequest {
                remote_path: VfsPath::parse("/work/large.bin").unwrap(),
                byte_offset: 0,
                total_size: Some(90),
                gzipped: false,
            },
            &mut cursor,
            None,
            cancel,
        )
        .await
        .unwrap();
    assert_eq!(up, 90);
    assert_eq!(
        conn.list_dir(&VfsPath::parse("/work").unwrap(), cancel)
            .await
            .unwrap()
            .len(),
        2
    );

    let tail = conn
        .download(
            &TransferRequest {
                remote_path: VfsPath::parse("/work/large.bin").unwrap(),
                byte_offset: 80,
                total_size: None,
                gzipped: false,
            },
            cancel,
        )
        .await
        .unwrap();
    assert_eq!(tail, vec![b'D'; 10]);

    let mut sink = Vec::new();
    conn.download_stream(
        &TransferRequest {
            remote_path: VfsPath::parse("/work/large.bin").unwrap(),
            byte_offset: 0,
            total_size: Some(90),
            gzipped: false,
        },
        &mut sink,
        None,
        cancel,
    )
    .await
    .unwrap();
    assert_eq!(sink, large);

    conn.move_node(
        &VfsPath::parse("/work/small.txt").unwrap(),
        &VfsPath::parse("/work").unwrap(),
        "moved.txt",
        cancel,
    )
    .await
    .unwrap();
    conn.remote_copy(
        &VfsPath::parse("/work/moved.txt").unwrap(),
        &VfsPath::parse("/work").unwrap(),
        "copied.txt",
        cancel,
    )
    .await
    .unwrap();
    let link1 = conn
        .public_url(
            "https://example.com",
            &VfsPath::parse("/work/copied.txt").unwrap(),
        )
        .await
        .unwrap();
    let link2 = conn
        .public_url(
            "https://example.com",
            &VfsPath::parse("/work/copied.txt").unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(link1, link2);
}

#[tokio::test]
async fn dropbox_full_lifecycle_cursor_and_sessions() {
    let st = DropboxMockState::default();
    let router = Router::new()
        .route("/2/files/list_folder", post(dbx_list_folder))
        .route("/2/files/list_folder/continue", post(dbx_list_continue))
        .route("/2/files/get_metadata", post(dbx_get_metadata))
        .route("/2/files/create_folder_v2", post(dbx_create_folder))
        .route("/2/files/delete_v2", post(dbx_delete))
        .route("/2/files/move_v2", post(dbx_move))
        .route("/2/files/copy_v2", post(dbx_copy))
        .route("/2/files/upload", post(dbx_upload))
        .route("/2/files/download", post(dbx_download))
        .route("/2/files/upload_session/start", post(dbx_session_start))
        .route(
            "/2/files/upload_session/append_v2",
            post(dbx_session_append),
        )
        .route("/2/files/upload_session/finish", post(dbx_session_finish))
        .route(
            "/2/sharing/create_shared_link_with_settings",
            post(dbx_create_shared_link),
        )
        .route("/2/sharing/list_shared_links", post(dbx_list_shared_links))
        .route("/2/users/get_space_usage", post(dbx_space_usage))
        .with_state(st.clone());

    let (base_url, server_task) = spawn_axum(router).await;
    let url = url::Url::parse(&base_url).unwrap();
    let mut conn = DropboxConnection::new()
        .with_overrides(
            RestEndpointOverrides::new()
                .with_api_base_url(&base_url)
                .with_upload_base_url(&base_url),
        )
        .with_chunk_size(32);

    let cancel = CancellationToken::new();
    conn.connect(
        &test_creds(
            ProtocolKind::Dropbox,
            "127.0.0.1",
            url.port().unwrap(),
            "dbx_tok",
        ),
        &cancel,
    )
    .await
    .expect("connect");

    exercise_dropbox_transfers(&conn, &cancel).await;

    let space = conn
        .stat_filesystem(&VfsPath::root(), &cancel)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(space.available_bytes, Some(900));
    assert_eq!(
        conn.stat(&VfsPath::parse("/work/nope.txt").unwrap(), &cancel)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::NotFound
    );

    st.force_malformed.store(true, Ordering::SeqCst);
    assert_eq!(
        conn.list_dir(&VfsPath::root(), &cancel)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::MalformedResponse
    );

    let pre_cancel = CancellationToken::new();
    pre_cancel.cancel();
    assert_eq!(
        conn.list_dir(&VfsPath::root(), &pre_cancel)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::Cancelled
    );

    conn.delete(&VfsPath::parse("/work/copied.txt").unwrap(), &cancel)
        .await
        .expect("delete");
    conn.disconnect().await.expect("disconnect");
    server_task.abort();
}

#[tokio::test]
async fn dropbox_auto_refresh_from_serialized_token_set_and_missing_scope_space_usage() {
    let refresh_hits = Arc::new(AtomicUsize::new(0));
    let refresh_hits_token = Arc::clone(&refresh_hits);

    let router = Router::new()
        .route(
            "/oauth2/token",
            post(move |body: Bytes| {
                let hits = Arc::clone(&refresh_hits_token);
                async move {
                    let form = String::from_utf8_lossy(&body).to_string();
                    assert!(form.contains("grant_type=refresh_token"));
                    assert!(form.contains("refresh_token=dbx_ref_long_lived"));
                    assert!(form.contains("client_id=dbx_app_key_123"));
                    hits.fetch_add(1, Ordering::SeqCst);
                    Json(serde_json::json!({
                        "access_token": "dbx_fresh_access_tok",
                        "token_type": "bearer",
                        "expires_in": 14400
                    }))
                }
            }),
        )
        .route(
            "/2/files/list_folder",
            post(|headers: HeaderMap| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth != "Bearer dbx_fresh_access_tok" {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(serde_json::json!({"error_summary": "expired_access_token/."})),
                    )
                        .into_response();
                }
                Json(serde_json::json!({
                    "entries": [],
                    "cursor": "cur_fresh",
                    "has_more": false
                }))
                .into_response()
            }),
        )
        .route(
            "/2/users/get_space_usage",
            post(|| async {
                (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "error_summary": "missing_scope/.",
                        "error": {
                            ".tag": "missing_scope",
                            "required_scope": "account_info.read"
                        }
                    })),
                )
                    .into_response()
            }),
        );

    let (base_url, server_task) = spawn_axum(router).await;
    let url = url::Url::parse(&base_url).unwrap();
    let expired_bundle = serde_json::to_string(&rusmit_protocols::rest::OAuthTokenSet {
        access_token: "dbx_expired_tok".to_string(),
        refresh_token: Some("dbx_ref_long_lived".to_string()),
        expires_at: Some(chrono::Utc::now() - chrono::Duration::seconds(300)),
        token_type: Some("bearer".to_string()),
        scope: None,
        client_id: Some("dbx_app_key_123".to_string()),
    })
    .unwrap();

    // No explicit token_provider or overrides: resolve_rest_client auto-builds PkceOAuthTokenProvider
    let mut conn = DropboxConnection::new();
    let cancel = CancellationToken::new();
    conn.connect(
        &test_creds(
            ProtocolKind::Dropbox,
            "127.0.0.1",
            url.port().unwrap(),
            &expired_bundle,
        ),
        &cancel,
    )
    .await
    .expect("connect should auto-refresh expired Dropbox access token");

    assert_eq!(refresh_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        conn.stat_filesystem(&VfsPath::root(), &cancel)
            .await
            .expect("missing account_info.read should degrade gracefully to None"),
        None
    );

    conn.disconnect().await.expect("disconnect");
    server_task.abort();
}

// ============================================================================
// 4. Box API 2.0 Mock & Integration Tests
// ============================================================================

#[derive(Clone)]
struct BoxItem {
    id: String,
    item_type: String,
    name: String,
    parent_id: String,
    data: Vec<u8>,
}

type BoxSessionMap = HashMap<String, (String, String, Vec<(usize, Vec<u8>)>)>;

#[derive(Clone, Default)]
struct BoxMockState {
    items: Arc<Mutex<HashMap<String, BoxItem>>>,
    next_id: Arc<AtomicUsize>,
    sessions: Arc<Mutex<BoxSessionMap>>,
    force_malformed: Arc<AtomicBool>,
}

impl BoxMockState {
    fn alloc_id(&self) -> String {
        let n = self.next_id.fetch_add(1, Ordering::SeqCst) + 100;
        n.to_string()
    }
}

async fn box_folder_items(
    State(st): State<BoxMockState>,
    AxumPath(id): AxumPath<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    if st.force_malformed.swap(false, Ordering::SeqCst) {
        return (StatusCode::OK, "{corrupt_box").into_response();
    }
    let offset = params
        .get("offset")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    let limit = params
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100);

    let items = st.items.lock().await;
    let mut children: Vec<&BoxItem> = items.values().filter(|i| i.parent_id == id).collect();
    children.sort_by(|a, b| a.id.cmp(&b.id));
    let total = children.len();
    let page: Vec<Value> = children
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|i| {
            json!({
                "id": i.id,
                "type": i.item_type,
                "name": i.name,
                "size": i.data.len(),
                "modified_at": "2026-12-05T12:00:00Z"
            })
        })
        .collect();
    Json(json!({ "total_count": total, "entries": page })).into_response()
}

async fn box_create_folder(State(st): State<BoxMockState>, body: Bytes) -> Response {
    let v: Value = serde_json::from_slice(&body).unwrap_or_default();
    let id = st.alloc_id();
    let name = v["name"].as_str().unwrap_or("folder").to_string();
    let parent_id = v["parent"]["id"].as_str().unwrap_or("0").to_string();
    st.items.lock().await.insert(
        id.clone(),
        BoxItem {
            id: id.clone(),
            item_type: "folder".to_string(),
            name: name.clone(),
            parent_id,
            data: Vec::new(),
        },
    );
    Json(json!({ "id": id, "type": "folder", "name": name })).into_response()
}

async fn box_item_get_put_delete(
    State(st): State<BoxMockState>,
    AxumPath(id): AxumPath<String>,
    method: axum::http::Method,
    body: Bytes,
) -> Response {
    let mut items = st.items.lock().await;
    if method == axum::http::Method::GET {
        let Some(i) = items.get(&id) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        return Json(json!({
            "id": i.id,
            "type": i.item_type,
            "name": i.name,
            "size": i.data.len(),
            "modified_at": "2026-12-05T12:00:00Z"
        }))
        .into_response();
    }
    if method == axum::http::Method::PUT {
        let v: Value = serde_json::from_slice(&body).unwrap_or_default();
        let Some(i) = items.get_mut(&id) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        if let Some(n) = v["name"].as_str() {
            i.name = n.to_string();
        }
        if let Some(p) = v["parent"]["id"].as_str() {
            i.parent_id = p.to_string();
        }
        let shared = v
            .get("shared_link")
            .map(|_| json!({ "url": format!("https://app.box.com/s/{id}") }));
        return Json(json!({
            "id": i.id,
            "type": i.item_type,
            "name": i.name,
            "shared_link": shared
        }))
        .into_response();
    }
    if method == axum::http::Method::DELETE {
        return if items.remove(&id).is_some() {
            StatusCode::NO_CONTENT.into_response()
        } else {
            StatusCode::NOT_FOUND.into_response()
        };
    }
    StatusCode::METHOD_NOT_ALLOWED.into_response()
}

async fn box_file_copy(
    State(st): State<BoxMockState>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> Response {
    let v: Value = serde_json::from_slice(&body).unwrap_or_default();
    let mut items = st.items.lock().await;
    let Some(src) = items.get(&id).cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let new_id = st.alloc_id();
    let new_name = v["name"].as_str().unwrap_or(&src.name).to_string();
    let parent_id = v["parent"]["id"]
        .as_str()
        .unwrap_or(&src.parent_id)
        .to_string();
    items.insert(
        new_id.clone(),
        BoxItem {
            id: new_id.clone(),
            item_type: src.item_type.clone(),
            name: new_name.clone(),
            parent_id,
            data: src.data,
        },
    );
    Json(json!({ "id": new_id, "type": src.item_type, "name": new_name })).into_response()
}

async fn box_file_content(
    State(st): State<BoxMockState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let items = st.items.lock().await;
    let Some(item) = items.get(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Some(range) = headers
        .get(axum::http::header::RANGE)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(start_str) = range
            .strip_prefix("bytes=")
            .and_then(|s| s.strip_suffix('-'))
        {
            if let Ok(start) = start_str.parse::<usize>() {
                let slice = if start < item.data.len() {
                    &item.data[start..]
                } else {
                    &[]
                };
                return (StatusCode::PARTIAL_CONTENT, slice.to_vec()).into_response();
            }
        }
    }
    (StatusCode::OK, item.data.clone()).into_response()
}

async fn box_upload_multipart(
    State(st): State<BoxMockState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ct = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let Some((attrs, data)) = parse_multipart_related_json_and_data(ct, &body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let id = st.alloc_id();
    let name = attrs["name"].as_str().unwrap_or("box.bin").to_string();
    let parent_id = attrs["parent"]["id"].as_str().unwrap_or("0").to_string();
    st.items.lock().await.insert(
        id.clone(),
        BoxItem {
            id: id.clone(),
            item_type: "file".to_string(),
            name: name.clone(),
            parent_id,
            data: data.clone(),
        },
    );
    (
        StatusCode::CREATED,
        Json(
            json!({ "entries": [{ "id": id, "type": "file", "name": name, "size": data.len() }] }),
        ),
    )
        .into_response()
}

async fn box_upload_session_start(State(st): State<BoxMockState>, body: Bytes) -> Response {
    let v: Value = serde_json::from_slice(&body).unwrap_or_default();
    let sid = format!("box_sess_{}", st.alloc_id());
    let parent_id = v["folder_id"].as_str().unwrap_or("0").to_string();
    let name = v["file_name"].as_str().unwrap_or("big.bin").to_string();
    st.sessions
        .lock()
        .await
        .insert(sid.clone(), (parent_id, name, Vec::new()));
    Json(json!({ "id": sid, "part_size": 32 })).into_response()
}

async fn box_upload_session_part(
    State(st): State<BoxMockState>,
    AxumPath(sid): AxumPath<String>,
    headers: HeaderMap,
    method: axum::http::Method,
    body: Bytes,
) -> Response {
    if method == axum::http::Method::DELETE {
        st.sessions.lock().await.remove(&sid);
        return StatusCode::NO_CONTENT.into_response();
    }
    let cr = headers
        .get(axum::http::header::CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let offset = cr
        .strip_prefix("bytes ")
        .and_then(|s| s.split('-').next())
        .and_then(|n| n.parse::<usize>().ok())
        .unwrap_or(0);
    let mut sessions = st.sessions.lock().await;
    let Some((_, _, parts)) = sessions.get_mut(&sid) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    parts.push((offset, body.to_vec()));
    Json(json!({ "part": { "part_id": format!("p_{offset}"), "offset": offset, "size": body.len() } }))
        .into_response()
}

async fn box_upload_session_commit(
    State(st): State<BoxMockState>,
    AxumPath(sid): AxumPath<String>,
) -> Response {
    let Some((parent_id, name, mut parts)) = st.sessions.lock().await.remove(&sid) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    parts.sort_by_key(|(off, _)| *off);
    let mut full = Vec::new();
    for (_, bytes) in parts {
        full.extend_from_slice(&bytes);
    }
    let id = st.alloc_id();
    let len = full.len();
    st.items.lock().await.insert(
        id.clone(),
        BoxItem {
            id: id.clone(),
            item_type: "file".to_string(),
            name: name.clone(),
            parent_id,
            data: full,
        },
    );
    (
        StatusCode::CREATED,
        Json(json!({ "entries": [{ "id": id, "type": "file", "name": name, "size": len }] })),
    )
        .into_response()
}

async fn exercise_box_transfers(conn: &BoxConnection, cancel: &CancellationToken) {
    conn.mkdir(&VfsPath::parse("/proj").unwrap(), None, cancel)
        .await
        .expect("mkdir");
    conn.upload(
        &TransferRequest {
            remote_path: VfsPath::parse("/proj/readme.txt").unwrap(),
            byte_offset: 0,
            total_size: Some(9),
            gzipped: false,
        },
        b"box-hello",
        cancel,
    )
    .await
    .expect("multipart upload");

    let chunked_data = vec![b'B'; 80];
    let mut cursor = std::io::Cursor::new(chunked_data);
    let up = conn
        .upload_stream(
            &TransferRequest {
                remote_path: VfsPath::parse("/proj/chunked.bin").unwrap(),
                byte_offset: 0,
                total_size: Some(80),
                gzipped: false,
            },
            &mut cursor,
            None,
            cancel,
        )
        .await
        .unwrap();
    assert_eq!(up, 80);
    assert_eq!(
        conn.list_dir(&VfsPath::parse("/proj").unwrap(), cancel)
            .await
            .unwrap()
            .len(),
        2
    );

    let tail = conn
        .download(
            &TransferRequest {
                remote_path: VfsPath::parse("/proj/chunked.bin").unwrap(),
                byte_offset: 70,
                total_size: None,
                gzipped: false,
            },
            cancel,
        )
        .await
        .unwrap();
    assert_eq!(tail, vec![b'B'; 10]);

    conn.rename(
        &VfsPath::parse("/proj/readme.txt").unwrap(),
        &VfsPath::parse("/proj/notes.txt").unwrap(),
        cancel,
    )
    .await
    .unwrap();
    conn.remote_copy(
        &VfsPath::parse("/proj/notes.txt").unwrap(),
        &VfsPath::parse("/proj").unwrap(),
        "notes_copy.txt",
        cancel,
    )
    .await
    .unwrap();
    let link = conn
        .public_url(
            "https://example.com",
            &VfsPath::parse("/proj/notes_copy.txt").unwrap(),
        )
        .await
        .unwrap();
    assert!(link.contains("app.box.com/s/"));
}

#[tokio::test]
async fn box_full_lifecycle_and_chunked_upload() {
    let st = BoxMockState::default();
    let router = Router::new()
        .route("/2.0/folders/{id}/items", get(box_folder_items))
        .route("/2.0/folders", post(box_create_folder))
        .route(
            "/2.0/folders/{id}",
            get(box_item_get_put_delete)
                .put(box_item_get_put_delete)
                .delete(box_item_get_put_delete),
        )
        .route(
            "/2.0/files/{id}",
            get(box_item_get_put_delete)
                .put(box_item_get_put_delete)
                .delete(box_item_get_put_delete),
        )
        .route("/2.0/files/{id}/copy", post(box_file_copy))
        .route("/2.0/files/{id}/content", get(box_file_content))
        .route("/api/2.0/files/content", post(box_upload_multipart))
        .route(
            "/api/2.0/files/upload_sessions",
            post(box_upload_session_start),
        )
        .route(
            "/api/2.0/files/upload_sessions/{sid}",
            put(box_upload_session_part).delete(box_upload_session_part),
        )
        .route(
            "/api/2.0/files/upload_sessions/{sid}/commit",
            post(box_upload_session_commit),
        )
        .with_state(st.clone());

    let (base_url, server_task) = spawn_axum(router).await;
    let url = url::Url::parse(&base_url).unwrap();
    let mut conn = BoxConnection::new()
        .with_overrides(
            RestEndpointOverrides::new()
                .with_api_base_url(&base_url)
                .with_upload_base_url(&base_url),
        )
        .with_chunk_threshold(50);

    let cancel = CancellationToken::new();
    conn.connect(
        &test_creds(
            ProtocolKind::Box,
            "127.0.0.1",
            url.port().unwrap(),
            "box_tok",
        ),
        &cancel,
    )
    .await
    .expect("connect");

    exercise_box_transfers(&conn, &cancel).await;

    st.force_malformed.store(true, Ordering::SeqCst);
    assert_eq!(
        conn.list_dir(&VfsPath::root(), &cancel)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::MalformedResponse
    );

    let pre_cancel = CancellationToken::new();
    pre_cancel.cancel();
    assert_eq!(
        conn.stat(&VfsPath::parse("/proj/notes.txt").unwrap(), &pre_cancel)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::Cancelled
    );

    conn.delete(&VfsPath::parse("/proj/notes_copy.txt").unwrap(), &cancel)
        .await
        .expect("delete");
    conn.disconnect().await.expect("disconnect");
    server_task.abort();
}

// ============================================================================
// 5. OneDrive Personal & Business Mock & Integration Tests
// ============================================================================

#[derive(Clone)]
struct GraphItem {
    is_folder: bool,
    data: Vec<u8>,
}

type OneDriveUploadSessionMap = HashMap<String, (String, Vec<u8>)>;

#[derive(Clone, Default)]
struct OneDriveMockState {
    items: Arc<Mutex<HashMap<String, GraphItem>>>,
    upload_sessions: Arc<Mutex<OneDriveUploadSessionMap>>,
    copy_monitors: Arc<Mutex<HashMap<String, usize>>>,
    force_malformed: Arc<AtomicBool>,
}

fn graph_key(drive_ns: &str, path: &str) -> String {
    let norm = path.trim_matches('/');
    if norm.is_empty() {
        drive_ns.to_string()
    } else {
        format!("{drive_ns}:/{norm}")
    }
}

fn format_od_child_json(name: &str, item: &GraphItem) -> Value {
    let mut obj = json!({
        "id": format!("id_{name}"),
        "name": name,
        "size": item.data.len(),
        "lastModifiedDateTime": "2026-12-05T12:00:00Z"
    });
    if item.is_folder {
        obj["folder"] = json!({});
    }
    obj
}

async fn od_list_or_mkdir(
    State(st): State<OneDriveMockState>,
    drive_ns: String,
    rel_path: String,
    Query(params): Query<HashMap<String, String>>,
    method: axum::http::Method,
    body: Bytes,
) -> Response {
    if st.force_malformed.swap(false, Ordering::SeqCst) {
        return (StatusCode::OK, "{corrupt_graph").into_response();
    }
    if method == axum::http::Method::POST {
        let v: Value = serde_json::from_slice(&body).unwrap_or_default();
        let name = v["name"].as_str().unwrap_or("dir");
        let full = if rel_path.is_empty() {
            name.to_string()
        } else {
            format!("{}/{}", rel_path.trim_matches('/'), name)
        };
        st.items.lock().await.insert(
            graph_key(&drive_ns, &full),
            GraphItem {
                is_folder: true,
                data: Vec::new(),
            },
        );
        return (
            StatusCode::CREATED,
            Json(json!({ "id": "od_dir", "name": name, "folder": {} })),
        )
            .into_response();
    }

    let prefix = if rel_path.is_empty() {
        format!("{drive_ns}:/")
    } else {
        format!("{drive_ns}:/{}/", rel_path.trim_matches('/'))
    };
    let items = st.items.lock().await;
    let mut children: Vec<(String, &GraphItem)> = items
        .iter()
        .filter_map(|(k, v)| {
            let rest = k.strip_prefix(&prefix)?;
            (!rest.is_empty() && !rest.contains('/')).then(|| (rest.to_string(), v))
        })
        .collect();
    children.sort_by(|a, b| a.0.cmp(&b.0));

    let skip = params
        .get("$skiptoken")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    let top = params.get("$top").and_then(|s| s.parse::<usize>().ok());
    let page_limit = top.unwrap_or(1);
    let slice: Vec<Value> = children
        .iter()
        .skip(skip)
        .take(page_limit)
        .map(|(n, item)| format_od_child_json(n, item))
        .collect();

    let next_link = (top.is_none() && skip + page_limit < children.len()).then(|| {
        let base_p = if rel_path.is_empty() {
            format!("/v1.0/{drive_ns}/root/children")
        } else {
            format!(
                "/v1.0/{drive_ns}/root:/{}:/children",
                rel_path.trim_matches('/')
            )
        };
        format!(
            "https://graph.microsoft.com{base_p}?$skiptoken={}",
            skip + page_limit
        )
    });
    Json(json!({ "value": slice, "@odata.nextLink": next_link })).into_response()
}

async fn od_dispatch_me(
    State(st): State<OneDriveMockState>,
    AxumPath(tail): AxumPath<String>,
    query: Query<HashMap<String, String>>,
    headers: HeaderMap,
    method: axum::http::Method,
    body: Bytes,
) -> Response {
    od_dispatch_common(
        st,
        "me/drive".to_string(),
        tail,
        query,
        headers,
        method,
        body,
    )
    .await
}

async fn od_dispatch_site(
    State(st): State<OneDriveMockState>,
    AxumPath((site, tail)): AxumPath<(String, String)>,
    query: Query<HashMap<String, String>>,
    headers: HeaderMap,
    method: axum::http::Method,
    body: Bytes,
) -> Response {
    od_dispatch_common(
        st,
        format!("sites/{site}/drive"),
        tail,
        query,
        headers,
        method,
        body,
    )
    .await
}

fn resolve_od_dest_rel(v: &Value, default_name: &str) -> (String, String) {
    let new_name = v["name"].as_str().unwrap_or(default_name).to_string();
    let parent_ref = v["parentReference"]["path"].as_str().unwrap_or("");
    let dest_dir = parent_ref
        .split("root:")
        .nth(1)
        .unwrap_or("")
        .trim_matches('/');
    let dest_rel = if dest_dir.is_empty() {
        new_name.clone()
    } else {
        format!("{dest_dir}/{new_name}")
    };
    (new_name, dest_rel)
}

async fn od_handle_content_action(
    st: &OneDriveMockState,
    drive_ns: &str,
    rel: &str,
    headers: &HeaderMap,
    method: &axum::http::Method,
    body: &Bytes,
) -> Response {
    let key = graph_key(drive_ns, rel);
    if *method == axum::http::Method::PUT {
        st.items.lock().await.insert(
            key,
            GraphItem {
                is_folder: false,
                data: body.to_vec(),
            },
        );
        return (StatusCode::CREATED, Json(json!({ "name": rel }))).into_response();
    }
    let items = st.items.lock().await;
    let Some(item) = items.get(&key) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Some(start) = headers
        .get(axum::http::header::RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|r| r.strip_prefix("bytes="))
        .and_then(|s| s.strip_suffix('-'))
        .and_then(|s| s.parse::<usize>().ok())
    {
        let slice = if start < item.data.len() {
            &item.data[start..]
        } else {
            &[]
        };
        return (StatusCode::PARTIAL_CONTENT, slice.to_vec()).into_response();
    }
    (StatusCode::OK, item.data.clone()).into_response()
}

async fn od_dispatch_common(
    st: OneDriveMockState,
    drive_ns: String,
    tail: String,
    query: Query<HashMap<String, String>>,
    headers: HeaderMap,
    method: axum::http::Method,
    body: Bytes,
) -> Response {
    if tail == "root/children" {
        return od_list_or_mkdir(State(st), drive_ns, String::new(), query, method, body).await;
    }
    if tail == "root" && method == axum::http::Method::GET {
        return Json(json!({ "id": "root", "name": "root", "folder": {} })).into_response();
    }

    let trimmed = tail.strip_prefix("root:/").unwrap_or(&tail);
    if let Some(rel) = trimmed.strip_suffix(":/children") {
        return od_list_or_mkdir(State(st), drive_ns, rel.to_string(), query, method, body).await;
    }
    if let Some(rel) = trimmed.strip_suffix(":/content") {
        return od_handle_content_action(&st, &drive_ns, rel, &headers, &method, &body).await;
    }
    if let Some(rel) = trimmed.strip_suffix(":/createUploadSession") {
        let key = graph_key(&drive_ns, rel);
        let sid = format!("od_sess_{}", st.upload_sessions.lock().await.len() + 1);
        st.upload_sessions
            .lock()
            .await
            .insert(sid.clone(), (key, Vec::new()));
        return Json(
            json!({"uploadUrl": format!("https://graph.microsoft.com/v1.0/upload_sessions/{sid}")}),
        )
        .into_response();
    }
    if let Some(rel) = trimmed.strip_suffix(":/copy") {
        let v: Value = serde_json::from_slice(&body).unwrap_or_default();
        let Some(src_item) = st
            .items
            .lock()
            .await
            .get(&graph_key(&drive_ns, rel))
            .cloned()
        else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let (_, dest_rel) = resolve_od_dest_rel(&v, "copy");
        st.items
            .lock()
            .await
            .insert(graph_key(&drive_ns, &dest_rel), src_item);
        let mon_id = format!("mon_{}", st.copy_monitors.lock().await.len() + 1);
        st.copy_monitors.lock().await.insert(mon_id.clone(), 0);
        let loc = format!("https://graph.microsoft.com/v1.0/copy_monitors/{mon_id}");
        return (
            StatusCode::ACCEPTED,
            [(
                axum::http::header::LOCATION,
                HeaderValue::from_str(&loc).unwrap(),
            )],
            "",
        )
            .into_response();
    }
    if let Some(rel) = trimmed.strip_suffix(":/createLink") {
        return Json(json!({"link": { "webUrl": format!("https://1drv.ms/u/s!mock/{rel}") }}))
            .into_response();
    }

    let key = graph_key(&drive_ns, trimmed);
    let mut items = st.items.lock().await;
    if method == axum::http::Method::GET {
        let Some(item) = items.get(&key) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let name = trimmed.rsplit('/').next().unwrap_or(trimmed);
        let mut obj = json!({"id": format!("id_{name}"), "name": name, "size": item.data.len(), "lastModifiedDateTime": "2026-12-05T12:00:00Z"});
        if item.is_folder {
            obj["folder"] = json!({});
        }
        return Json(obj).into_response();
    }
    if method == axum::http::Method::PATCH {
        let v: Value = serde_json::from_slice(&body).unwrap_or_default();
        let Some(item) = items.remove(&key) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let (new_name, dest_rel) = resolve_od_dest_rel(&v, "renamed");
        items.insert(graph_key(&drive_ns, &dest_rel), item);
        return Json(json!({ "name": new_name })).into_response();
    }
    if method == axum::http::Method::DELETE {
        return if items.remove(&key).is_some() {
            StatusCode::NO_CONTENT.into_response()
        } else {
            StatusCode::NOT_FOUND.into_response()
        };
    }
    StatusCode::NOT_FOUND.into_response()
}

async fn od_upload_session_put(
    State(st): State<OneDriveMockState>,
    AxumPath(sid): AxumPath<String>,
    headers: HeaderMap,
    method: axum::http::Method,
    body: Bytes,
) -> Response {
    if method == axum::http::Method::DELETE {
        st.upload_sessions.lock().await.remove(&sid);
        return StatusCode::NO_CONTENT.into_response();
    }
    let cr = headers
        .get(axum::http::header::CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let total = cr
        .split('/')
        .nth(1)
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    let mut sessions = st.upload_sessions.lock().await;
    let Some((_, buf)) = sessions.get_mut(&sid) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    buf.extend_from_slice(&body);
    if buf.len() >= total {
        let (key, data) = sessions.remove(&sid).unwrap();
        st.items.lock().await.insert(
            key,
            GraphItem {
                is_folder: false,
                data,
            },
        );
        return (StatusCode::CREATED, Json(json!({ "id": "uploaded" }))).into_response();
    }
    (
        StatusCode::ACCEPTED,
        Json(json!({ "nextExpectedRanges": [] })),
    )
        .into_response()
}

async fn od_copy_monitor(
    State(st): State<OneDriveMockState>,
    AxumPath(mon_id): AxumPath<String>,
) -> Response {
    let mut monitors = st.copy_monitors.lock().await;
    let Some(count) = monitors.get_mut(&mon_id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    *count += 1;
    if *count < 3 {
        Json(json!({ "status": "inProgress" })).into_response()
    } else {
        Json(json!({ "status": "completed" })).into_response()
    }
}

async fn od_drive_info() -> Response {
    Json(json!({ "quota": { "total": 5000, "remaining": 4000, "used": 1000 } })).into_response()
}

async fn exercise_personal_onedrive(
    personal: &OneDriveConnection,
    st: &OneDriveMockState,
    cancel: &CancellationToken,
) {
    personal
        .mkdir(&VfsPath::parse("/docs").unwrap(), None, cancel)
        .await
        .expect("mkdir");
    personal
        .upload(
            &TransferRequest {
                remote_path: VfsPath::parse("/docs/a.txt").unwrap(),
                byte_offset: 0,
                total_size: Some(7),
                gzipped: false,
            },
            b"od-text",
            cancel,
        )
        .await
        .expect("small upload");

    let big = vec![b'O'; 75];
    let mut cursor = std::io::Cursor::new(big);
    let up = personal
        .upload_stream(
            &TransferRequest {
                remote_path: VfsPath::parse("/docs/b.bin").unwrap(),
                byte_offset: 0,
                total_size: Some(75),
                gzipped: false,
            },
            &mut cursor,
            None,
            cancel,
        )
        .await
        .unwrap();
    assert_eq!(up, 75);
    assert_eq!(
        personal
            .list_dir(&VfsPath::parse("/docs").unwrap(), cancel)
            .await
            .unwrap()
            .len(),
        2
    );

    personal
        .remote_copy(
            &VfsPath::parse("/docs/a.txt").unwrap(),
            &VfsPath::parse("/docs").unwrap(),
            "a_copy.txt",
            cancel,
        )
        .await
        .expect("202 async copy completes");
    personal
        .rename(
            &VfsPath::parse("/docs/a_copy.txt").unwrap(),
            &VfsPath::parse("/docs/a_renamed.txt").unwrap(),
            cancel,
        )
        .await
        .expect("rename");
    let tail = personal
        .download(
            &TransferRequest {
                remote_path: VfsPath::parse("/docs/b.bin").unwrap(),
                byte_offset: 65,
                total_size: None,
                gzipped: false,
            },
            cancel,
        )
        .await
        .unwrap();
    assert_eq!(tail, vec![b'O'; 10]);

    let link = personal
        .public_url(
            "https://example.com",
            &VfsPath::parse("/docs/a_renamed.txt").unwrap(),
        )
        .await
        .unwrap();
    assert!(link.contains("1drv.ms"));
    let quota = personal
        .stat_filesystem(&VfsPath::root(), cancel)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(quota.available_bytes, Some(4000));

    st.force_malformed.store(true, Ordering::SeqCst);
    assert_eq!(
        personal
            .list_dir(&VfsPath::root(), cancel)
            .await
            .unwrap_err()
            .kind,
        ErrorKind::MalformedResponse
    );
    let pre_cancel = CancellationToken::new();
    pre_cancel.cancel();
    assert_eq!(
        personal
            .remote_copy(
                &VfsPath::parse("/docs/a.txt").unwrap(),
                &VfsPath::parse("/docs").unwrap(),
                "x.txt",
                &pre_cancel
            )
            .await
            .unwrap_err()
            .kind,
        ErrorKind::Cancelled
    );
}

#[tokio::test]
async fn onedrive_personal_and_business_async_copy_and_streams() {
    let st = OneDriveMockState::default();
    let router = Router::new()
        .route("/v1.0/me/drive", get(od_drive_info))
        .route("/v1.0/sites/{site}/drive", get(od_drive_info))
        .route(
            "/v1.0/me/drive/{*tail}",
            get(od_dispatch_me)
                .post(od_dispatch_me)
                .put(od_dispatch_me)
                .patch(od_dispatch_me)
                .delete(od_dispatch_me),
        )
        .route(
            "/v1.0/sites/{site}/drive/{*tail}",
            get(od_dispatch_site)
                .post(od_dispatch_site)
                .put(od_dispatch_site)
                .patch(od_dispatch_site)
                .delete(od_dispatch_site),
        )
        .route(
            "/v1.0/upload_sessions/{sid}",
            put(od_upload_session_put).delete(od_upload_session_put),
        )
        .route("/v1.0/copy_monitors/{mon_id}", get(od_copy_monitor))
        .with_state(st.clone());

    let (base_url, server_task) = spawn_axum(router).await;
    let url = url::Url::parse(&base_url).unwrap();
    let overrides = RestEndpointOverrides::new()
        .with_api_base_url(&base_url)
        .with_upload_base_url(&base_url);
    let cancel = CancellationToken::new();

    let mut personal = OneDriveConnection::personal()
        .with_overrides(overrides.clone())
        .with_chunk_threshold(50)
        .with_chunk_size(32)
        .with_poll_interval(Duration::from_millis(5));
    personal
        .connect(
            &test_creds(
                ProtocolKind::OneDrive,
                "127.0.0.1",
                url.port().unwrap(),
                "od_personal_tok",
            ),
            &cancel,
        )
        .await
        .expect("connect personal");
    exercise_personal_onedrive(&personal, &st, &cancel).await;
    personal.disconnect().await.expect("disconnect");

    let mut biz = OneDriveConnection::business("contoso-site")
        .with_overrides(overrides)
        .with_poll_interval(Duration::from_millis(5));
    biz.connect(
        &test_creds(
            ProtocolKind::OneDriveForBusiness,
            "127.0.0.1",
            url.port().unwrap(),
            "od_biz_tok",
        ),
        &cancel,
    )
    .await
    .expect("connect business");
    biz.upload(
        &TransferRequest {
            remote_path: VfsPath::parse("/team.txt").unwrap(),
            byte_offset: 0,
            total_size: Some(8),
            gzipped: false,
        },
        b"biz-data",
        &cancel,
    )
    .await
    .expect("business upload");
    let dl = biz
        .download(
            &TransferRequest {
                remote_path: VfsPath::parse("/team.txt").unwrap(),
                byte_offset: 0,
                total_size: None,
                gzipped: false,
            },
            &cancel,
        )
        .await
        .expect("business download");
    assert_eq!(dl, b"biz-data");
    biz.remote_copy(
        &VfsPath::parse("/team.txt").unwrap(),
        &VfsPath::root(),
        "team_copy.txt",
        &cancel,
    )
    .await
    .expect("business 202 async copy");
    biz.delete(&VfsPath::parse("/team_copy.txt").unwrap(), &cancel)
        .await
        .expect("business delete");
    biz.disconnect().await.expect("business disconnect");

    server_task.abort();
}
