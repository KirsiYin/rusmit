use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::IntoResponse;
use axum::routing::any;
use rusmit_core::{
    CancellationToken, ErrorKind, RusmitResult, TlsTrustPolicy, TranscriptSink,
    extract_cert_sha256_fingerprint, load_pem_certificates,
};
use rusmit_protocols::connection::{
    ConnectionCredentials, RemoteConnection, StreamingRemoteConnection, TransferRequest,
};
use rusmit_protocols::ftp::{FtpConnection, parse_epsv_response, parse_pasv_response};
use rusmit_protocols::ftp_parsers::{FtpDialect, parse_contract_line};
use rusmit_protocols::protocol::ProtocolKind;
use rusmit_protocols::webdav::{WebDavConnection, WebDavDepth, parse_propfind_multistatus};
use rusmit_vfs::{FilePermissions, NodeKind, VfsPath};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use uuid::Uuid;

fn ftps_pinned_policy() -> TlsTrustPolicy {
    let cert_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .join("infra/docker/certs/pure-ftpd.pem");
    if let Ok(bytes) = std::fs::read(&cert_path) {
        if let Ok(certs) = load_pem_certificates(&bytes) {
            if let Some(first) = certs.first() {
                let fp = extract_cert_sha256_fingerprint(first.as_ref());
                return TlsTrustPolicy::allow_fingerprint(fp);
            }
        }
    }
    TlsTrustPolicy::InsecureTestbedOnly
}

fn ftps_creds(trust_policy: TlsTrustPolicy) -> ConnectionCredentials {
    ConnectionCredentials {
        protocol: ProtocolKind::FtpExplicitTls,
        host: std::env::var("RUSMIT_TESTBED_HOST").unwrap_or_else(|_| "127.0.0.1".into()),
        port: std::env::var("RUSMIT_TESTBED_FTPS_PORT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(2121),
        username: std::env::var("RUSMIT_TESTBED_FTPS_USER").unwrap_or_else(|_| "testuser".into()),
        password_or_token: Some(
            std::env::var("RUSMIT_TESTBED_FTPS_PASS").unwrap_or_else(|_| "testpass".into()),
        ),
        initial_path: None,
        trust_policy,
    }
}

fn webdav_creds(initial_path: Option<VfsPath>) -> ConnectionCredentials {
    ConnectionCredentials {
        protocol: ProtocolKind::WebDav,
        host: std::env::var("RUSMIT_TESTBED_HOST").unwrap_or_else(|_| "127.0.0.1".into()),
        port: std::env::var("RUSMIT_TESTBED_WEBDAV_PORT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(8080),
        username: std::env::var("RUSMIT_TESTBED_WEBDAV_USER").unwrap_or_else(|_| "testuser".into()),
        password_or_token: Some(
            std::env::var("RUSMIT_TESTBED_WEBDAV_PASS").unwrap_or_else(|_| "testpass".into()),
        ),
        initial_path,
        trust_policy: TlsTrustPolicy::default(),
    }
}

#[derive(Clone, Default)]
struct MockFtpConfig {
    syst: String,
    feat_lines: Vec<String>,
    list_payload: Vec<u8>,
    mlsd_payload: Vec<u8>,
    nlst_payload: Vec<u8>,
    reject_list: bool,
    pasv_advertise_zero: bool,
    files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

async fn spawn_mock_ftp_server(cfg: MockFtpConfig) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock FTP");
    let addr = listener.local_addr().expect("mock FTP addr");

    let handle = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let cfg = cfg.clone();
            tokio::spawn(async move {
                handle_mock_ftp_client(socket, cfg).await;
            });
        }
    });

    (addr, handle)
}

async fn handle_mock_ftp_client(socket: TcpStream, cfg: MockFtpConfig) {
    let (read_half, mut write_half) = socket.into_split();
    let mut reader = BufReader::new(read_half);

    let _ = write_half.write_all(b"220 Mock FTP Server ready\r\n").await;

    let mut data_listener: Option<TcpListener> = None;
    let mut port_target: Option<SocketAddr> = None;
    let mut line = String::new();

    loop {
        line.clear();
        let Ok(n) = reader.read_line(&mut line).await else {
            break;
        };
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        let (verb, arg) = match trimmed.split_once(' ') {
            Some((v, a)) => (v.to_ascii_uppercase(), a.trim().to_string()),
            None => (trimmed.to_ascii_uppercase(), String::new()),
        };

        match verb.as_str() {
            "USER" => {
                let _ = write_half.write_all(b"331 Password required\r\n").await;
            }
            "PASS" => {
                let _ = write_half.write_all(b"230 Logged in\r\n").await;
            }
            "SYST" => {
                let resp = format!("215 {}\r\n", cfg.syst);
                let _ = write_half.write_all(resp.as_bytes()).await;
            }
            "FEAT" => {
                if cfg.feat_lines.is_empty() {
                    let _ = write_half.write_all(b"211 no features\r\n").await;
                } else {
                    let mut out = String::from("211-Features:\r\n");
                    for f in &cfg.feat_lines {
                        out.push_str(&format!(" {f}\r\n"));
                    }
                    out.push_str("211 End\r\n");
                    let _ = write_half.write_all(out.as_bytes()).await;
                }
            }
            "OPTS" => {
                let _ = write_half.write_all(b"200 UTF8 set\r\n").await;
            }
            "TYPE" => {
                let _ = write_half.write_all(b"200 Type set\r\n").await;
            }
            "PWD" => {
                let _ = write_half.write_all(b"257 \"/\" is current\r\n").await;
            }
            "CWD" => {
                let _ = write_half
                    .write_all(b"250 CWD command successful\r\n")
                    .await;
            }
            "NOOP" => {
                let _ = write_half.write_all(b"200 NOOP ok\r\n").await;
            }
            "EPSV" => {
                if let Ok(dl) = TcpListener::bind("127.0.0.1:0").await {
                    let port = dl.local_addr().expect("epsv addr").port();
                    data_listener = Some(dl);
                    let resp = format!("229 Entering Extended Passive Mode (|||{port}|)\r\n");
                    let _ = write_half.write_all(resp.as_bytes()).await;
                }
            }
            "PASV" => {
                if let Ok(dl) = TcpListener::bind("127.0.0.1:0").await {
                    let port = dl.local_addr().expect("pasv addr").port();
                    data_listener = Some(dl);
                    let p1 = port >> 8;
                    let p2 = port & 0xff;
                    let host_octets = if cfg.pasv_advertise_zero {
                        "0,0,0,0"
                    } else {
                        "127,0,0,1"
                    };
                    let resp = format!("227 Entering Passive Mode ({host_octets},{p1},{p2})\r\n");
                    let _ = write_half.write_all(resp.as_bytes()).await;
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
                    let _ = write_half
                        .write_all(b"200 PORT command successful\r\n")
                        .await;
                } else {
                    let _ = write_half.write_all(b"501 Invalid PORT\r\n").await;
                }
            }
            "MLSD" => {
                let Some(dl) = data_listener.take() else {
                    let _ = write_half.write_all(b"425 No passive socket\r\n").await;
                    continue;
                };
                let _ = write_half
                    .write_all(b"150 Opening MLSD data connection\r\n")
                    .await;
                if let Ok((mut ds, _)) = dl.accept().await {
                    let _ = ds.write_all(&cfg.mlsd_payload).await;
                    let _ = ds.shutdown().await;
                }
                let _ = write_half.write_all(b"226 Transfer complete\r\n").await;
            }
            "LIST" => {
                if cfg.reject_list {
                    let _ = write_half.write_all(b"502 LIST not implemented\r\n").await;
                    data_listener = None;
                    continue;
                }
                let Some(dl) = data_listener.take() else {
                    let _ = write_half.write_all(b"425 No passive socket\r\n").await;
                    continue;
                };
                let _ = write_half
                    .write_all(b"150 Opening ASCII mode data connection\r\n")
                    .await;
                if let Ok((mut ds, _)) = dl.accept().await {
                    let _ = ds.write_all(&cfg.list_payload).await;
                    let _ = ds.shutdown().await;
                }
                let _ = write_half.write_all(b"226 Transfer complete\r\n").await;
            }
            "NLST" => {
                let Some(dl) = data_listener.take() else {
                    let _ = write_half.write_all(b"425 No passive socket\r\n").await;
                    continue;
                };
                let _ = write_half
                    .write_all(b"150 Opening NLST data connection\r\n")
                    .await;
                if let Ok((mut ds, _)) = dl.accept().await {
                    let _ = ds.write_all(&cfg.nlst_payload).await;
                    let _ = ds.shutdown().await;
                }
                let _ = write_half.write_all(b"226 Transfer complete\r\n").await;
            }
            "RETR" => {
                let key = arg.clone();
                let data = { cfg.files.lock().await.get(&key).cloned() };
                let Some(bytes) = data else {
                    let _ = write_half.write_all(b"550 File not found\r\n").await;
                    continue;
                };
                if let Some(target) = port_target.take() {
                    let _ = write_half.write_all(b"150 FXP sending data\r\n").await;
                    if let Ok(mut ds) = TcpStream::connect(target).await {
                        let _ = ds.write_all(&bytes).await;
                        let _ = ds.shutdown().await;
                    }
                    let _ = write_half.write_all(b"226 FXP send complete\r\n").await;
                } else {
                    match data_listener.take() {
                        Some(dl) => {
                            let _ = write_half
                                .write_all(b"150 Opening binary data connection\r\n")
                                .await;
                            if let Ok((mut ds, _)) = dl.accept().await {
                                let _ = ds.write_all(&bytes).await;
                                let _ = ds.shutdown().await;
                            }
                            let _ = write_half.write_all(b"226 Transfer complete\r\n").await;
                        }
                        _ => {
                            let _ = write_half.write_all(b"425 No data channel\r\n").await;
                        }
                    }
                }
            }
            "STOR" => {
                let Some(dl) = data_listener.take() else {
                    let _ = write_half.write_all(b"425 No passive socket\r\n").await;
                    continue;
                };
                let _ = write_half.write_all(b"150 Ready to receive\r\n").await;
                if let Ok((mut ds, _)) = dl.accept().await {
                    let mut buf = Vec::new();
                    let _ = ds.read_to_end(&mut buf).await;
                    cfg.files.lock().await.insert(arg.clone(), buf);
                }
                let _ = write_half.write_all(b"226 Transfer complete\r\n").await;
            }
            "SIZE" => {
                let sz = { cfg.files.lock().await.get(&arg).map(|v| v.len()) };
                if let Some(n) = sz {
                    let _ = write_half
                        .write_all(format!("213 {n}\r\n").as_bytes())
                        .await;
                } else {
                    let _ = write_half.write_all(b"550 File not found\r\n").await;
                }
            }
            "RNFR" => {
                let exists = cfg.files.lock().await.contains_key(&arg);
                if exists {
                    port_target = None;
                    let _ = write_half.write_all(b"350 Ready for RNTO\r\n").await;
                } else {
                    let _ = write_half.write_all(b"550 Source not found\r\n").await;
                }
            }
            "RNTO" => {
                let _ = write_half.write_all(b"250 Renamed\r\n").await;
            }
            "SITE" => {
                let _ = write_half.write_all(b"200 SITE command ok\r\n").await;
            }
            "QUIT" => {
                let _ = write_half.write_all(b"221 Goodbye\r\n").await;
                break;
            }
            _ => {
                let _ = write_half.write_all(b"500 Unknown command\r\n").await;
            }
        }
    }
}

#[tokio::test]
async fn live_docker_ftps_positive_negative_cancel_and_teardown() {
    let cancel = CancellationToken::new();
    let creds = ftps_creds(ftps_pinned_policy());

    let transcript = TranscriptSink::new("ftps-live", 128);
    let mut conn =
        FtpConnection::new(ProtocolKind::FtpExplicitTls).with_transcript(transcript.clone());
    conn.connect(&creds, &cancel)
        .await
        .expect("FTPS Explicit TLS connect to Pure-FTPd must succeed");

    // Verify PASS redaction in transcript
    let entries = transcript.snapshot();
    assert!(
        entries.iter().any(|e| e.text.contains("PASS [REDACTED]")),
        "transcript must contain redacted PASS line"
    );
    assert!(
        !entries.iter().any(|e| e.text.contains("testpass")),
        "transcript must never leak password"
    );

    let root_pwd = conn.pwd(&cancel).await.expect("pwd");
    assert_eq!(root_pwd, VfsPath::root());

    let feat = conn.raw_command("FEAT", &cancel).await.expect("FEAT");
    assert!(feat.contains("211"));

    conn.keep_alive(&cancel).await.expect("NOOP keep_alive");

    let test_dir_name = format!("ftps_int_{}", Uuid::new_v4().simple());
    let test_dir = VfsPath::parse(&format!("/{test_dir_name}")).expect("dir path");
    let file_path = test_dir.join("payload.bin").expect("file path");

    let body: Vec<u8> = (0..150_000usize).map(|i| (i % 251) as u8).collect();

    let run_res: RusmitResult<()> = async {
        conn.mkdir(&test_dir, None, &cancel).await?;

        let up_req = TransferRequest {
            remote_path: file_path.clone(),
            byte_offset: 0,
            total_size: Some(body.len() as u64),
            gzipped: false,
        };
        let mut src_cursor = std::io::Cursor::new(&body);
        let uploaded = conn
            .upload_stream(&up_req, &mut src_cursor, None, &cancel)
            .await?;
        assert_eq!(uploaded, body.len() as u64);

        let listed = conn.list_dir(&test_dir, &cancel).await?;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "payload.bin");
        assert_eq!(listed[0].size_bytes, body.len() as u64);

        let st = conn.stat(&file_path, &cancel).await?;
        assert_eq!(st.size_bytes, body.len() as u64);

        // Download full
        let dl_full = conn
            .download(
                &TransferRequest {
                    remote_path: file_path.clone(),
                    byte_offset: 0,
                    total_size: Some(body.len() as u64),
                    gzipped: false,
                },
                &cancel,
            )
            .await?;
        assert_eq!(dl_full, body);

        // Download with REST resume offset
        let offset = 65_536u64;
        let mut dl_tail = Vec::new();
        let tail_bytes = conn
            .download_stream(
                &TransferRequest {
                    remote_path: file_path.clone(),
                    byte_offset: offset,
                    total_size: Some(body.len() as u64),
                    gzipped: false,
                },
                &mut dl_tail,
                None,
                &cancel,
            )
            .await?;
        assert_eq!(tail_bytes, body.len() as u64 - offset);
        assert_eq!(dl_tail, &body[offset as usize..]);

        // Negative: missing stat -> NotFound
        let missing = test_dir.join("does_not_exist.txt")?;
        let missing_err = conn
            .stat(&missing, &cancel)
            .await
            .expect_err("missing file must fail");
        assert_eq!(missing_err.kind, ErrorKind::NotFound);

        // Cancellation: pre-cancelled token aborts cleanly
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let cancel_err = conn
            .download(
                &TransferRequest {
                    remote_path: file_path.clone(),
                    byte_offset: 0,
                    total_size: None,
                    gzipped: false,
                },
                &cancelled,
            )
            .await
            .expect_err("cancelled download must fail");
        assert_eq!(cancel_err.kind, ErrorKind::Cancelled);
        assert!(!cancel_err.retryable);

        Ok(())
    }
    .await;

    // Teardown: always clean up remote directory and disconnect
    let _ = conn.delete(&test_dir, &CancellationToken::new()).await;
    let _ = conn.disconnect().await;
    if let Err(err) = run_res {
        let lines: Vec<String> = transcript
            .snapshot()
            .into_iter()
            .map(|e| format!("{:?}: {}", e.direction, e.text))
            .collect();
        panic!(
            "FTPS integration checks failed: {err:?}\nTranscript:\n{}",
            lines.join("\n")
        );
    }

    // Negative: bad password -> AuthenticationFailed
    let mut bad_auth_creds = ftps_creds(TlsTrustPolicy::InsecureTestbedOnly);
    bad_auth_creds.password_or_token = Some("definitely-wrong-password".to_string());
    let mut bad_conn = FtpConnection::new(ProtocolKind::FtpExplicitTls);
    let auth_err = bad_conn
        .connect(&bad_auth_creds, &cancel)
        .await
        .expect_err("wrong password must fail");
    assert_eq!(auth_err.kind, ErrorKind::AuthenticationFailed);

    // Negative: wrong pinned fingerprint -> TlsUntrusted
    let bad_fp_creds = ftps_creds(TlsTrustPolicy::allow_fingerprint(
        "0000000000000000000000000000000000000000000000000000000000000000",
    ));
    let mut tls_conn = FtpConnection::new(ProtocolKind::FtpExplicitTls);
    let tls_err = tls_conn
        .connect(&bad_fp_creds, &cancel)
        .await
        .expect_err("wrong cert fingerprint must fail closed");
    assert_eq!(tls_err.kind, ErrorKind::TlsUntrusted);
}

#[tokio::test]
async fn live_docker_ftps_two_uploads_then_download_same_connection() {
    let cancel = CancellationToken::new();
    let creds = ftps_creds(ftps_pinned_policy());
    let transcript = TranscriptSink::new("ftps-two-stor-retr", 128);
    let mut conn =
        FtpConnection::new(ProtocolKind::FtpExplicitTls).with_transcript(transcript.clone());
    conn.connect(&creds, &cancel).await.expect("FTPS connect");

    let test_dir = VfsPath::parse(&format!("/ftps_seq_{}", Uuid::new_v4().simple())).expect("dir");
    let file1 = test_dir.join("one.bin").expect("f1");
    let file2 = test_dir.join("two.bin").expect("f2");
    let payload1 = b"first-upload-payload-0123456789".repeat(32);
    let payload2 = b"second-upload-payload-abcdef".repeat(32);

    let res: RusmitResult<()> = async {
        conn.mkdir(&test_dir, None, &cancel).await?;
        conn.upload(
            &TransferRequest {
                remote_path: file1.clone(),
                byte_offset: 0,
                total_size: Some(payload1.len() as u64),
                gzipped: false,
            },
            &payload1,
            &cancel,
        )
        .await?;

        conn.upload(
            &TransferRequest {
                remote_path: file2.clone(),
                byte_offset: 0,
                total_size: Some(payload2.len() as u64),
                gzipped: false,
            },
            &payload2,
            &cancel,
        )
        .await?;

        // Also exercise REST resume STOR before RETR
        conn.upload(
            &TransferRequest {
                remote_path: file2.clone(),
                byte_offset: 5,
                total_size: Some(payload2.len() as u64),
                gzipped: false,
            },
            &payload2[5..],
            &cancel,
        )
        .await?;

        let got = conn
            .download(
                &TransferRequest {
                    remote_path: file1.clone(),
                    byte_offset: 0,
                    total_size: Some(payload1.len() as u64),
                    gzipped: false,
                },
                &cancel,
            )
            .await?;
        assert_eq!(got, payload1);

        let got2 = conn
            .download(
                &TransferRequest {
                    remote_path: file2.clone(),
                    byte_offset: 0,
                    total_size: Some(payload2.len() as u64),
                    gzipped: false,
                },
                &cancel,
            )
            .await?;
        assert_eq!(got2, payload2);
        Ok(())
    }
    .await;

    let _ = conn.delete(&test_dir, &CancellationToken::new()).await;
    let _ = conn.disconnect().await;
    if let Err(err) = res {
        let lines: Vec<String> = transcript
            .snapshot()
            .into_iter()
            .map(|e| format!("{:?}: {}", e.direction, e.text))
            .collect();
        panic!(
            "FTPS two-upload-then-download failed: {err:?}\nTranscript:\n{}",
            lines.join("\n")
        );
    }
}

#[tokio::test]
async fn live_docker_ftps_cancel_upload_then_delete_same_connection() {
    let cancel = CancellationToken::new();
    let creds = ftps_creds(ftps_pinned_policy());
    let transcript = TranscriptSink::new("ftps-abor-delete", 128);
    let mut conn =
        FtpConnection::new(ProtocolKind::FtpExplicitTls).with_transcript(transcript.clone());
    conn.connect(&creds, &cancel).await.expect("FTPS connect");

    let test_dir = VfsPath::parse(&format!("/ftps_abor_{}", Uuid::new_v4().simple())).expect("dir");
    let target = test_dir.join("aborted.bin").expect("file");
    conn.mkdir(&test_dir, None, &cancel).await.expect("mkdir");

    struct SlowCancelReader {
        chunks_left: usize,
        cancel: CancellationToken,
    }
    impl tokio::io::AsyncRead for SlowCancelReader {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if self.chunks_left == 0 {
                self.cancel.cancel();
                cx.waker().wake_by_ref();
                return std::task::Poll::Pending;
            }
            self.chunks_left -= 1;
            let data = [b'X'; 4096];
            let n = buf.remaining().min(data.len());
            buf.put_slice(&data[..n]);
            std::task::Poll::Ready(Ok(()))
        }
    }

    let op_cancel = CancellationToken::new();
    let mut reader = SlowCancelReader {
        chunks_left: 2,
        cancel: op_cancel.clone(),
    };
    let err = conn
        .upload_stream(
            &TransferRequest {
                remote_path: target.clone(),
                byte_offset: 0,
                total_size: None,
                gzipped: false,
            },
            &mut reader,
            None,
            &op_cancel,
        )
        .await
        .expect_err("cancelled upload_stream must fail");
    assert_eq!(err.kind, ErrorKind::Cancelled);

    // Control connection MUST remain synchronized for subsequent delete & pwd on SAME FtpConnection
    let res: RusmitResult<()> = async {
        let p = conn.pwd(&cancel).await?;
        assert_eq!(p, VfsPath::root());
        conn.delete(&test_dir, &cancel).await?;
        Ok(())
    }
    .await;

    let _ = conn.disconnect().await;
    if let Err(err) = res {
        let lines: Vec<String> = transcript
            .snapshot()
            .into_iter()
            .map(|e| format!("{:?}: {}", e.direction, e.text))
            .collect();
        panic!(
            "FTPS post-ABOR delete failed: {err:?}\nTranscript:\n{}",
            lines.join("\n")
        );
    }
}

#[tokio::test]
async fn live_docker_webdav_positive_negative_cancel_and_teardown() {
    let cancel = CancellationToken::new();
    let dav_root = VfsPath::parse("/dav").expect("dav root");
    let creds = webdav_creds(Some(dav_root.clone()));

    let mut conn = WebDavConnection::new(ProtocolKind::WebDav);
    conn.connect(&creds, &cancel)
        .await
        .expect("WebDAV connect to Apache mod_dav must succeed");

    let (dav_levels, allow_methods, _) = conn.dav_capabilities().await.expect("capabilities");
    assert!(dav_levels.iter().any(|l| l == "1"));
    assert!(dav_levels.iter().any(|l| l == "2"));
    assert!(allow_methods.iter().any(|m| m == "PROPFIND"));

    conn.keep_alive(&cancel).await.expect("WebDAV keep_alive");

    let dir_name = format!("webdav_int_{}", Uuid::new_v4().simple());
    let dir_path = dav_root.join(&dir_name).expect("dir path");
    let file_path = dir_path.join("hello world.txt").expect("space file path");
    let copy_path = dir_path.join("copied.txt").expect("copy path");
    let moved_path = dir_path.join("moved.txt").expect("moved path");

    let payload = b"webdav-integration-payload-0123456789abcdef".repeat(2048);

    let run_res: RusmitResult<()> = async {
        conn.mkdir(&dir_path, None, &cancel).await?;

        // Streamed PUT
        let mut cursor = std::io::Cursor::new(&payload);
        let sent = conn
            .upload_stream(
                &TransferRequest {
                    remote_path: file_path.clone(),
                    byte_offset: 0,
                    total_size: Some(payload.len() as u64),
                    gzipped: false,
                },
                &mut cursor,
                None,
                &cancel,
            )
            .await?;
        assert_eq!(sent, payload.len() as u64);

        let entries = conn.list_dir(&dir_path, &cancel).await?;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "hello world.txt");
        assert_eq!(entries[0].size_bytes, payload.len() as u64);

        let st = conn.stat(&file_path, &cancel).await?;
        assert_eq!(st.kind, NodeKind::File);
        assert_eq!(st.size_bytes, payload.len() as u64);

        // Full GET
        let full = conn
            .download(
                &TransferRequest {
                    remote_path: file_path.clone(),
                    byte_offset: 0,
                    total_size: Some(payload.len() as u64),
                    gzipped: false,
                },
                &cancel,
            )
            .await?;
        assert_eq!(full, payload);

        // Range GET resume
        let offset = 1024u64;
        let mut tail = Vec::new();
        let got = conn
            .download_stream(
                &TransferRequest {
                    remote_path: file_path.clone(),
                    byte_offset: offset,
                    total_size: Some(payload.len() as u64),
                    gzipped: false,
                },
                &mut tail,
                None,
                &cancel,
            )
            .await?;
        assert_eq!(got, payload.len() as u64 - offset);
        assert_eq!(tail, &payload[offset as usize..]);

        // COPY + MOVE
        conn.remote_copy(&file_path, &dir_path, "copied.txt", &cancel)
            .await?;
        let _ = conn.stat(&copy_path, &cancel).await?;

        conn.move_node(&copy_path, &dir_path, "moved.txt", &cancel)
            .await?;
        let moved_st = conn.stat(&moved_path, &cancel).await?;
        assert_eq!(moved_st.size_bytes, payload.len() as u64);
        assert_eq!(
            conn.stat(&copy_path, &cancel)
                .await
                .expect_err("old copy path removed")
                .kind,
            ErrorKind::NotFound
        );

        // Negative: missing resource -> NotFound
        let missing = dir_path.join("nope.txt")?;
        assert_eq!(
            conn.stat(&missing, &cancel)
                .await
                .expect_err("missing stat")
                .kind,
            ErrorKind::NotFound
        );

        // Cancellation
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let c_err = conn
            .download(
                &TransferRequest {
                    remote_path: moved_path.clone(),
                    byte_offset: 0,
                    total_size: None,
                    gzipped: false,
                },
                &cancelled,
            )
            .await
            .expect_err("cancelled WebDAV download");
        assert_eq!(c_err.kind, ErrorKind::Cancelled);

        Ok(())
    }
    .await;

    // Teardown
    let _ = conn.delete(&dir_path, &CancellationToken::new()).await;
    let _ = conn.disconnect().await;
    run_res.expect("WebDAV integration checks must succeed");

    // Negative: wrong password -> AuthenticationFailed
    let mut bad_creds = webdav_creds(Some(dav_root));
    bad_creds.password_or_token = Some("wrong-dav-pass".to_string());
    let mut bad_conn = WebDavConnection::new(ProtocolKind::WebDav);
    let auth_err = bad_conn
        .connect(&bad_creds, &cancel)
        .await
        .expect_err("bad WebDAV password must fail");
    assert_eq!(auth_err.kind, ErrorKind::AuthenticationFailed);
}

#[tokio::test]
async fn mock_tcp_ftp_all_eleven_dialects_shift_jis_and_malformed() {
    let cancel = CancellationToken::new();
    let root = VfsPath::root();

    type DialectCase<'a> = (FtpDialect, &'a str, bool, Vec<&'a str>, Vec<u8>, &'a str);
    let cases: Vec<DialectCase<'_>> = vec![
        (
            FtpDialect::Mlsx,
            "UNIX Type: L8",
            true,
            vec!["MLST type*;size*;modify*;"],
            b"type=file;size=42;modify=20250101000000; alpha.txt\r\ntype=dir;modify=20250101000000; docs\r\n".to_vec(),
            "alpha.txt",
        ),
        (
            FtpDialect::Unix,
            "UNIX Type: L8",
            false,
            vec![],
            b"total 8\r\ndrwxr-xr-x 2 user group 4096 Jan 01 00:00 docs\r\n-rw-r--r-- 1 user group 99 Jan 01 00:00 beta.txt\r\n".to_vec(),
            "beta.txt",
        ),
        (
            FtpDialect::Nt,
            "Windows_NT",
            false,
            vec![],
            b"01-15-25  02:30PM       <DIR>          logs\r\n01-15-25  02:31PM                 1024 report.csv\r\n".to_vec(),
            "report.csv",
        ),
        (
            FtpDialect::Vms,
            "VMS MultiNet",
            false,
            vec![],
            b"Directory DKA0:[TEST]\r\nSUBDIR.DIR;1         1/4         12-JAN-2025 14:30:00  [SYSTEM]  (RWE,RWE,RE,E)\r\nLOGIN.COM;1\r\n                     2/18        12-JAN-2025 14:35:00  [SYSTEM]  (RWED,RWED,RE,)\r\nTotal of 2 files, 3/22 blocks.\r\n".to_vec(),
            "LOGIN.COM",
        ),
        (
            FtpDialect::Os400,
            "OS/400",
            false,
            vec![],
            b"QUSER 4096 01/01/25 12:00:00 *DIR mylib/\r\nQUSER 512 01/01/25 12:00:00 *FILE DATA.MBR\r\n".to_vec(),
            "DATA.MBR",
        ),
        (
            FtpDialect::NetWare,
            "NETWARE",
            false,
            vec![],
            b"d [RWCEAFMS] admin 512 Jan 1 12:00 Public\r\n- [RWCEAFMS] admin 256 Jan 1 12:00 nw.txt\r\n".to_vec(),
            "nw.txt",
        ),
        (
            FtpDialect::MacOs,
            "MACOS",
            false,
            vec![],
            b"drwxr-xr-x               folder        0 Jan 01 00:00 Apps\r\n-rw-r--r-- 1 staff 120 Jan 1 12:00 mac.txt\r\n".to_vec(),
            "mac.txt",
        ),
        (
            FtpDialect::VanDyke,
            "VanDyke VShell",
            false,
            vec![],
            b"-rw-r--r-- 1 user group 44 2025-01-15 12:00 vd.txt\r\n".to_vec(),
            "vd.txt",
        ),
        (
            FtpDialect::DiskXtender,
            "DiskXtender",
            false,
            vec![],
            b"-rw-r--r-- M 1 user group 4096 Jan 1 12:00 dx.dat\r\n".to_vec(),
            "dx.dat",
        ),
        (
            FtpDialect::ConnectEnterprise,
            "Connect:Enterprise",
            false,
            vec![],
            b"12345 010125 batch.edi\r\n".to_vec(),
            "batch.edi",
        ),
    ];

    for (dialect, syst, is_mlsd, feat, payload, expected_file) in cases {
        let mut cfg = MockFtpConfig {
            syst: syst.to_string(),
            feat_lines: feat.into_iter().map(String::from).collect(),
            ..Default::default()
        };
        if is_mlsd {
            cfg.mlsd_payload = payload;
        } else {
            cfg.list_payload = payload;
        }
        let (addr, server_handle) = spawn_mock_ftp_server(cfg).await;

        let mut conn = FtpConnection::new(ProtocolKind::Ftp).with_dialect_override(Some(dialect));
        conn.connect(
            &ConnectionCredentials {
                protocol: ProtocolKind::Ftp,
                host: addr.ip().to_string(),
                port: addr.port(),
                username: "u".to_string(),
                password_or_token: Some("p".to_string()),
                initial_path: None,
                trust_policy: TlsTrustPolicy::default(),
            },
            &cancel,
        )
        .await
        .expect("connect mock FTP");

        let nodes = conn.list_dir(&root, &cancel).await.expect("list_dir");
        assert!(
            nodes.iter().any(|n| n.name == expected_file),
            "dialect {dialect:?} did not yield {expected_file}: {nodes:?}"
        );

        let _ = conn.disconnect().await;
        server_handle.abort();
    }

    // Dialect 11: NLST fallback when LIST returns 502
    let nlst_cfg = MockFtpConfig {
        syst: "UNIX Type: L8".to_string(),
        reject_list: true,
        nlst_payload: b"subdir/\r\nplain.txt\r\n".to_vec(),
        ..Default::default()
    };
    let (addr, server_handle) = spawn_mock_ftp_server(nlst_cfg).await;
    let mut nlst_conn = FtpConnection::new(ProtocolKind::Ftp);
    nlst_conn
        .connect(
            &ConnectionCredentials {
                protocol: ProtocolKind::Ftp,
                host: addr.ip().to_string(),
                port: addr.port(),
                username: "u".to_string(),
                password_or_token: Some("p".to_string()),
                initial_path: None,
                trust_policy: TlsTrustPolicy::default(),
            },
            &cancel,
        )
        .await
        .expect("connect NLST mock");
    let nlst_nodes = nlst_conn
        .list_dir(&root, &cancel)
        .await
        .expect("NLST fallback");
    assert_eq!(nlst_nodes.len(), 2);
    assert_eq!(nlst_nodes[0].name, "subdir");
    assert_eq!(nlst_nodes[0].kind, NodeKind::Folder);
    assert_eq!(nlst_nodes[1].name, "plain.txt");
    let _ = nlst_conn.disconnect().await;
    server_handle.abort();

    // Shift_JIS non-UTF8 filename decoding over TCP
    let mut sjis_bytes = b"-rw-r--r-- 1 user group 77 Jan 01 00:00 ".to_vec();
    sjis_bytes.extend_from_slice(&[
        0x83, 0x65, 0x83, 0x58, 0x83, 0x67, b'.', b't', b'x', b't', b'\r', b'\n',
    ]);
    let sjis_cfg = MockFtpConfig {
        syst: "UNIX Type: L8".to_string(),
        list_payload: sjis_bytes,
        ..Default::default()
    };
    let (addr, server_handle) = spawn_mock_ftp_server(sjis_cfg).await;
    let mut sjis_conn = FtpConnection::new(ProtocolKind::Ftp);
    sjis_conn
        .connect(
            &ConnectionCredentials {
                protocol: ProtocolKind::Ftp,
                host: addr.ip().to_string(),
                port: addr.port(),
                username: "u".to_string(),
                password_or_token: Some("p".to_string()),
                initial_path: None,
                trust_policy: TlsTrustPolicy::default(),
            },
            &cancel,
        )
        .await
        .expect("connect Shift_JIS mock");
    let sjis_nodes = sjis_conn
        .list_dir(&root, &cancel)
        .await
        .expect("Shift_JIS list");
    assert_eq!(sjis_nodes.len(), 1);
    assert_eq!(sjis_nodes[0].name, "テスト.txt");
    let _ = sjis_conn.disconnect().await;
    server_handle.abort();

    // Malformed & path-traversal lines over TCP
    let mal_cfg = MockFtpConfig {
        syst: "UNIX Type: L8".to_string(),
        list_payload: b"-rw-r--r-- 1 u g 10 Jan 01 00:00 ../../etc/passwd\r\n".to_vec(),
        ..Default::default()
    };
    let (addr, server_handle) = spawn_mock_ftp_server(mal_cfg).await;
    let mut mal_conn = FtpConnection::new(ProtocolKind::Ftp);
    mal_conn
        .connect(
            &ConnectionCredentials {
                protocol: ProtocolKind::Ftp,
                host: addr.ip().to_string(),
                port: addr.port(),
                username: "u".to_string(),
                password_or_token: Some("p".to_string()),
                initial_path: None,
                trust_policy: TlsTrustPolicy::default(),
            },
            &cancel,
        )
        .await
        .expect("connect traversal mock");
    let trav_err = mal_conn
        .list_dir(&root, &cancel)
        .await
        .expect_err("traversal entry must be rejected");
    assert_eq!(trav_err.kind, ErrorKind::InvalidPath);
    let _ = mal_conn.disconnect().await;
    server_handle.abort();

    // Malformed PASV/EPSV & line contracts
    assert_eq!(
        parse_pasv_response("227 bad tuple")
            .expect_err("bad pasv")
            .kind,
        ErrorKind::MalformedResponse
    );
    assert_eq!(
        parse_epsv_response("229 (bad)", "127.0.0.1")
            .expect_err("bad epsv")
            .kind,
        ErrorKind::MalformedResponse
    );
    assert_eq!(
        parse_contract_line(FtpDialect::Unix, "bad\0line", &root)
            .expect_err("NUL")
            .kind,
        ErrorKind::MalformedResponse
    );
}

#[tokio::test]
async fn mock_two_server_fxp_handshake_and_trait_dispatch() {
    let cancel = CancellationToken::new();
    let payload_a = b"FXP-SERVER-TO-SERVER-PAYLOAD-A-1234567890".to_vec();
    let payload_b = b"FXP-TRAIT-DISPATCH-PAYLOAD-B-0987654321".to_vec();

    let src_files = Arc::new(Mutex::new(HashMap::new()));
    src_files
        .lock()
        .await
        .insert("/src_a.bin".to_string(), payload_a.clone());
    src_files
        .lock()
        .await
        .insert("/src_b.bin".to_string(), payload_b.clone());

    let dst_files = Arc::new(Mutex::new(HashMap::new()));

    let (src_addr, src_handle) = spawn_mock_ftp_server(MockFtpConfig {
        syst: "UNIX Type: L8".to_string(),
        files: Arc::clone(&src_files),
        ..Default::default()
    })
    .await;
    let (dst_addr, dst_handle) = spawn_mock_ftp_server(MockFtpConfig {
        syst: "UNIX Type: L8".to_string(),
        pasv_advertise_zero: true,
        files: Arc::clone(&dst_files),
        ..Default::default()
    })
    .await;

    let mut src_conn = FtpConnection::new(ProtocolKind::Ftp);
    src_conn
        .connect(
            &ConnectionCredentials {
                protocol: ProtocolKind::Ftp,
                host: src_addr.ip().to_string(),
                port: src_addr.port(),
                username: "u".to_string(),
                password_or_token: Some("p".to_string()),
                initial_path: None,
                trust_policy: TlsTrustPolicy::default(),
            },
            &cancel,
        )
        .await
        .expect("src connect");

    let mut dst_conn = FtpConnection::new(ProtocolKind::Ftp);
    dst_conn
        .connect(
            &ConnectionCredentials {
                protocol: ProtocolKind::Ftp,
                host: dst_addr.ip().to_string(),
                port: dst_addr.port(),
                username: "u".to_string(),
                password_or_token: Some("p".to_string()),
                initial_path: None,
                trust_policy: TlsTrustPolicy::default(),
            },
            &cancel,
        )
        .await
        .expect("dst connect");

    // 1. Direct FtpConnection::fxp_transfer_between
    let sz_a = FtpConnection::fxp_transfer_between(
        &mut src_conn,
        &VfsPath::parse("/src_a.bin").expect("p"),
        &mut dst_conn,
        &VfsPath::parse("/dst_a.bin").expect("p"),
        &cancel,
    )
    .await
    .expect("fxp_transfer_between");
    assert_eq!(sz_a, payload_a.len() as u64);
    assert_eq!(dst_files.lock().await.get("/dst_a.bin"), Some(&payload_a));

    // 2. Dynamic trait dispatch via RemoteConnection::as_fxp_capable_mut()
    let src_trait: &mut dyn RemoteConnection = &mut src_conn;
    let dst_trait: &mut dyn RemoteConnection = &mut dst_conn;
    let src_fxp = src_trait.as_fxp_capable_mut().expect("src FxpCapable");
    let dst_fxp = dst_trait.as_fxp_capable_mut().expect("dst FxpCapable");
    let sz_b = src_fxp
        .fxp_transfer_to(
            &VfsPath::parse("/src_b.bin").expect("p"),
            dst_fxp,
            &VfsPath::parse("/dst_b.bin").expect("p"),
            &cancel,
        )
        .await
        .expect("fxp_transfer_to");
    assert_eq!(sz_b, payload_b.len() as u64);
    assert_eq!(dst_files.lock().await.get("/dst_b.bin"), Some(&payload_b));

    // Verify RNFR/RNTO + SITE CHMOD on mock TCP FTP server
    src_conn
        .rename(
            &VfsPath::parse("/src_a.bin").expect("p"),
            &VfsPath::parse("/src_a_renamed.bin").expect("p"),
            &cancel,
        )
        .await
        .expect("RNFR/RNTO rename");
    src_conn
        .change_attributes(
            &VfsPath::parse("/src_a.bin").expect("p"),
            &FilePermissions {
                mode: Some(0o750),
                ..FilePermissions::default()
            },
            &cancel,
        )
        .await
        .expect("SITE CHMOD");

    let _ = src_conn.disconnect().await;
    let _ = dst_conn.disconnect().await;
    src_handle.abort();
    dst_handle.abort();
}

#[derive(Clone, Default)]
struct MockDavState {
    seen_cookies: Arc<StdMutex<Vec<String>>>,
}

async fn mock_dav_handler(
    State(state): State<MockDavState>,
    method: Method,
    headers: HeaderMap,
    uri: axum::http::Uri,
) -> impl IntoResponse {
    if let Some(cookie) = headers.get("cookie").and_then(|v| v.to_str().ok()) {
        state
            .seen_cookies
            .lock()
            .expect("lock")
            .push(cookie.to_string());
    }

    let path = uri.path();
    if method == Method::OPTIONS {
        return (
            StatusCode::OK,
            [
                ("DAV", "1, 2"),
                ("Allow", "OPTIONS, PROPFIND, GET, PUT, DELETE"),
                ("Set-Cookie", "dav_session=xyz123; Path=/"),
            ],
            "",
        )
            .into_response();
    }
    if method.as_str() == "PROPFIND" {
        if path == "/ratelimit" {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [("Retry-After", "3")],
                "slow down",
            )
                .into_response();
        }
        let xml = format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>{path}</D:href>
    <D:propstat>
      <D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>"#
        );
        return (
            StatusCode::MULTI_STATUS,
            [("Content-Type", "application/xml")],
            xml,
        )
            .into_response();
    }
    if method.as_str() == "PROPPATCH" {
        return (StatusCode::NOT_IMPLEMENTED, "PROPPATCH unsupported").into_response();
    }
    StatusCode::NOT_FOUND.into_response()
}

#[tokio::test]
async fn mock_webdav_cookies_proppatch_429_and_malformed_xml() {
    let state = MockDavState::default();
    let app = Router::new()
        .route("/", any(mock_dav_handler))
        .route("/{*rest}", any(mock_dav_handler))
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock WebDAV");
    let addr = listener.local_addr().expect("mock WebDAV addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cancel = CancellationToken::new();
    let mut conn = WebDavConnection::new(ProtocolKind::WebDav);
    conn.connect(
        &ConnectionCredentials {
            protocol: ProtocolKind::WebDav,
            host: addr.ip().to_string(),
            port: addr.port(),
            username: "u".to_string(),
            password_or_token: Some("p".to_string()),
            initial_path: None,
            trust_policy: TlsTrustPolicy::default(),
        },
        &cancel,
    )
    .await
    .expect("connect mock WebDAV");

    // Subsequent request should send Set-Cookie value back
    conn.keep_alive(&cancel).await.expect("keep_alive");
    {
        let seen = state.seen_cookies.lock().expect("lock");
        assert!(
            seen.iter().any(|c| c.contains("dav_session=xyz123")),
            "cookie jar must replay Set-Cookie: {seen:?}"
        );
    }

    // PROPPATCH 501 -> UnsupportedOperation
    let prop_err = conn
        .change_attributes(
            &VfsPath::parse("/file.txt").expect("p"),
            &FilePermissions::default(),
            &cancel,
        )
        .await
        .expect_err("501 PROPPATCH");
    assert_eq!(prop_err.kind, ErrorKind::UnsupportedOperation);

    // 429 Retry-After -> RateLimited { retry_after_ms: Some(3000) }
    let rl_err = conn
        .list_dir(&VfsPath::parse("/ratelimit").expect("p"), &cancel)
        .await
        .expect_err("429 mapped");
    assert_eq!(
        rl_err.kind,
        ErrorKind::RateLimited {
            retry_after_ms: Some(3000)
        }
    );

    // Malformed XML
    let xml_err = parse_propfind_multistatus("<bad>", &VfsPath::root(), WebDavDepth::One)
        .expect_err("malformed xml");
    assert_eq!(xml_err.kind, ErrorKind::MalformedResponse);

    let _ = conn.disconnect().await;
    server.abort();
    let _ = Duration::from_millis(1);
}
