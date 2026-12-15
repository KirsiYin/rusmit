use rusmit_core::{
    CancellationToken, DeadlinePolicy, ErrorKind, ProgressSnapshot, RusmitError, TlsTrustPolicy,
    TranscriptSink,
};
use rusmit_protocols::connection::{
    ConnectionCredentials, ConnectionOptions, ProgressCallback, RemoteConnection,
    StreamingRemoteConnection, TransferRequest,
};
use rusmit_protocols::protocol::ProtocolKind;
use rusmit_protocols::sftp::{SftpConnection, SftpStatusCode, map_sftp_status_to_error_kind};
use rusmit_ssh::{
    EcdsaCurveKind, HostKeyVerifier, KeyGenSpec, MockPkcs11Backend, MockSkKeySigner, Pkcs11Backend,
    SkKeySigner, SshConfig, SshKeyLoader, SshKeyType, SshfpAlgorithm, SshfpRecord,
    StaticMockSshfpResolver, StrictHostKeyChecking, hash_known_host_entry, verify_sshfp_for_key,
};
use rusmit_vfs::{FilePermissions, NodeKind, VfsPath};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::AsyncRead;
use uuid::Uuid;

fn docker_sftp_creds(password: &str, trust_policy: TlsTrustPolicy) -> ConnectionCredentials {
    let host = std::env::var("RUSMIT_TESTBED_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let port = std::env::var("RUSMIT_TESTBED_SFTP_PORT")
        .ok()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(2222);
    let username =
        std::env::var("RUSMIT_TESTBED_SFTP_USER").unwrap_or_else(|_| "testuser".to_string());
    ConnectionCredentials {
        protocol: ProtocolKind::Sftp,
        host,
        port,
        username,
        password_or_token: Some(password.to_string()),
        initial_path: Some(VfsPath::parse("/upload").expect("upload path")),
        trust_policy,
    }
}

struct ChunkedSliceReader {
    data: Vec<u8>,
    pos: usize,
    chunk_limit: usize,
}

impl AsyncRead for ChunkedSliceReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.pos >= self.data.len() {
            return std::task::Poll::Ready(Ok(()));
        }
        let remaining = self.data.len() - self.pos;
        let to_copy = remaining.min(buf.remaining()).min(self.chunk_limit);
        buf.put_slice(&self.data[self.pos..self.pos + to_copy]);
        self.pos += to_copy;
        std::task::Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn sftp_docker_all_five_scenarios() {
    let cancel = CancellationToken::new();
    let run_dir = VfsPath::parse(&format!("/upload/sftp_int_{}", Uuid::new_v4())).expect("run_dir");
    let transcript = TranscriptSink::new("sftp-int", 128);

    let creds = docker_sftp_creds(
        &std::env::var("RUSMIT_TESTBED_SFTP_PASS").unwrap_or_else(|_| "testpass".to_string()),
        TlsTrustPolicy::InsecureTestbedOnly,
    );
    let mut conn = SftpConnection::new()
        .with_options(ConnectionOptions {
            deadline_policy: DeadlinePolicy::default(),
            insecure_testbed: true,
            ..ConnectionOptions::default()
        })
        .with_transcript(transcript.clone());

    // 1. POSITIVE: full SFTP lifecycle against live Docker OpenSSH :2222
    conn.connect(&creds, &cancel)
        .await
        .expect("SFTP connect to Docker :2222 succeeds");
    assert_eq!(conn.protocol(), ProtocolKind::Sftp);
    assert!(conn.as_streaming().is_some());

    let outcome: Result<(), RusmitError> = async {
        let cwd = conn.pwd(&cancel).await?;
        assert_eq!(cwd.as_str(), "/upload");

        conn.mkdir(&run_dir, None, &cancel).await?;
        conn.change_dir(&run_dir, &cancel).await?;
        assert_eq!(conn.pwd(&cancel).await?, run_dir);

        // Multi-chunk streaming upload (> 64 KiB) with progress callback
        let payload: Vec<u8> = (0..(150 * 1024)).map(|i| ((i * 31) % 251) as u8).collect();
        let big_file = run_dir.join("large_stream.bin")?;
        let progress_bytes = Arc::new(AtomicU64::new(0));
        let pb_clone = Arc::clone(&progress_bytes);
        let cb: ProgressCallback = Arc::new(move |snap: ProgressSnapshot| {
            pb_clone.store(snap.bytes_transferred, Ordering::SeqCst);
        });
        let mut reader = ChunkedSliceReader {
            data: payload.clone(),
            pos: 0,
            chunk_limit: 16 * 1024,
        };
        let uploaded = conn
            .upload_stream(
                &TransferRequest {
                    remote_path: big_file.clone(),
                    byte_offset: 0,
                    total_size: Some(payload.len() as u64),
                    gzipped: false,
                },
                &mut reader,
                Some(&cb),
                &cancel,
            )
            .await?;
        assert_eq!(uploaded, payload.len() as u64);
        assert_eq!(progress_bytes.load(Ordering::SeqCst), payload.len() as u64);

        // Stat & list_dir
        let st = conn.stat(&big_file, &cancel).await?;
        assert_eq!(st.kind, NodeKind::File);
        assert_eq!(st.size_bytes, payload.len() as u64);
        assert!(st.modified_at.is_some());

        // Download stream from offset (resume)
        let offset = 70_000u64;
        let mut partial_sink = Vec::new();
        let got_len = conn
            .download_stream(
                &TransferRequest {
                    remote_path: big_file.clone(),
                    byte_offset: offset,
                    total_size: Some(payload.len() as u64),
                    gzipped: false,
                },
                &mut partial_sink,
                None,
                &cancel,
            )
            .await?;
        assert_eq!(got_len as usize, payload.len() - offset as usize);
        assert_eq!(partial_sink, payload[offset as usize..]);

        // Upload resume (overwrite tail at offset)
        let mut patch_data = b"RESUMED_TAIL_DATA".to_vec();
        let mut patch_cursor = std::io::Cursor::new(patch_data.clone());
        let patch_offset = 1024u64;
        conn.upload_stream(
            &TransferRequest {
                remote_path: big_file.clone(),
                byte_offset: patch_offset,
                total_size: None,
                gzipped: false,
            },
            &mut patch_cursor,
            None,
            &cancel,
        )
        .await?;
        let patched_full = conn
            .download(
                &TransferRequest {
                    remote_path: big_file.clone(),
                    byte_offset: 0,
                    total_size: None,
                    gzipped: false,
                },
                &cancel,
            )
            .await?;
        let mut expected_patched = payload.clone();
        expected_patched[patch_offset as usize..patch_offset as usize + patch_data.len()]
            .copy_from_slice(&patch_data);
        assert_eq!(patched_full, expected_patched);

        // Create symlink + resolve_symlink + list_dir with NodeKind::Alias
        let small_file = run_dir.join("note.txt")?;
        conn.upload(
            &TransferRequest {
                remote_path: small_file.clone(),
                byte_offset: 0,
                total_size: None,
                gzipped: false,
            },
            b"hello sftp",
            &cancel,
        )
        .await?;

        let sub_dir = run_dir.join("nested")?;
        conn.mkdir(&sub_dir, None, &cancel).await?;

        let link_path = run_dir.join("note_link.txt")?;
        conn.create_symlink(&link_path, &small_file, &cancel)
            .await?;
        let resolved = conn.resolve_symlink(&link_path, &cancel).await?;
        assert_eq!(resolved, small_file);

        let entries = conn.list_dir(&run_dir, &cancel).await?;
        assert!(entries.len() >= 4);
        // Folders sort first
        assert_eq!(entries[0].kind, NodeKind::Folder);
        assert_eq!(entries[0].name, "nested");
        let link_node = entries
            .iter()
            .find(|n| n.name == "note_link.txt")
            .expect("symlink present in listing");
        assert_eq!(link_node.kind, NodeKind::Alias);
        assert_eq!(
            link_node.symlink_target.as_deref(),
            Some(small_file.as_str())
        );

        // change_attributes (chmod 0640)
        let perms = FilePermissions {
            mode: Some(0o640),
            ..FilePermissions::default()
        };
        conn.change_attributes(&small_file, &perms, &cancel).await?;
        let st_chmod = conn.stat(&small_file, &cancel).await?;
        assert_eq!(st_chmod.permissions.mode, Some(0o640));

        // remote_copy (stream relay fallback on ForceCommand internal-sftp)
        conn.remote_copy(&small_file, &sub_dir, "copied.txt", &cancel)
            .await?;
        let copied_bytes = conn
            .download(
                &TransferRequest {
                    remote_path: sub_dir.join("copied.txt")?,
                    byte_offset: 0,
                    total_size: None,
                    gzipped: false,
                },
                &cancel,
            )
            .await?;
        assert_eq!(copied_bytes, b"hello sftp");

        // rename + move_node (including overwrite fallback when target exists)
        let renamed = run_dir.join("renamed.txt")?;
        conn.rename(&small_file, &renamed, &cancel).await?;
        conn.move_node(&renamed, &sub_dir, "copied.txt", &cancel)
            .await?;

        // keep_alive + public_url
        conn.keep_alive(&cancel).await?;
        let pub_url = conn
            .public_url(
                "https://files.example.com/sftp",
                &sub_dir.join("my file.txt")?,
            )
            .await?;
        assert_eq!(
            pub_url,
            format!(
                "https://files.example.com/sftp/upload{}/nested/my%20file.txt",
                run_dir.as_str().trim_start_matches("/upload")
            )
        );

        // 2. NEGATIVE: missing file -> NotFound, root mkdir -> PermissionDenied, raw_command -> UnsupportedOperation
        let missing_err = conn
            .stat(&run_dir.join("does_not_exist.txt")?, &cancel)
            .await
            .expect_err("missing file must fail");
        assert_eq!(missing_err.kind, ErrorKind::NotFound);

        let root_mkdir_err = conn
            .mkdir(&VfsPath::parse("/forbidden_root_dir")?, None, &cancel)
            .await
            .expect_err("root mkdir denied on chroot");
        assert_eq!(root_mkdir_err.kind, ErrorKind::PermissionDenied);

        let raw_err = conn
            .raw_command("uname -a", &cancel)
            .await
            .expect_err("internal-sftp rejects shell exec");
        assert_eq!(raw_err.kind, ErrorKind::UnsupportedOperation);

        // 3. MALFORMED: invalid TransferRequest & status mapping
        let bad_req = TransferRequest {
            remote_path: big_file.clone(),
            byte_offset: 999_999_999,
            total_size: Some(10),
            gzipped: false,
        };
        let bad_req_err = conn
            .download(&bad_req, &cancel)
            .await
            .expect_err("offset > total fails");
        assert_eq!(bad_req_err.kind, ErrorKind::ConfigurationInvalid);
        assert_eq!(
            map_sftp_status_to_error_kind(SftpStatusCode::BadMessage),
            ErrorKind::MalformedResponse
        );

        // 4. CANCELLATION: pre-cancelled token aborts immediately
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let c_err = conn
            .list_dir(&run_dir, &cancelled)
            .await
            .expect_err("cancelled list_dir must fail");
        assert_eq!(c_err.kind, ErrorKind::Cancelled);

        // Mid-stream cancellation on upload_stream
        let mid_cancel = CancellationToken::new();
        let trigger = mid_cancel.clone();
        struct CancelAfterOneRead {
            fired: bool,
            trigger: CancellationToken,
        }
        impl AsyncRead for CancelAfterOneRead {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                if !self.fired {
                    self.fired = true;
                    buf.put_slice(&[0xAA; 1024]);
                    self.trigger.cancel();
                    std::task::Poll::Ready(Ok(()))
                } else {
                    std::task::Poll::Ready(Ok(()))
                }
            }
        }
        let mut cancel_reader = CancelAfterOneRead {
            fired: false,
            trigger,
        };
        let mid_err = conn
            .upload_stream(
                &TransferRequest {
                    remote_path: run_dir.join("aborted.bin")?,
                    byte_offset: 0,
                    total_size: None,
                    gzipped: false,
                },
                &mut cancel_reader,
                None,
                &mid_cancel,
            )
            .await
            .expect_err("mid-upload cancel fails");
        assert_eq!(mid_err.kind, ErrorKind::Cancelled);

        patch_data.clear();
        Ok(())
    }
    .await;

    // 5. TEARDOWN: recursive delete + clean disconnect even on failure
    let cleanup_res = conn.delete(&run_dir, &cancel).await;
    let disconnect_res = conn.disconnect().await;

    outcome.expect("SFTP positive/negative/malformed/cancellation scenarios succeeded");
    cleanup_res.expect("teardown recursive delete succeeded");
    disconnect_res.expect("teardown disconnect succeeded");

    // Verify transcript recorded events without leaking password
    let entries = transcript.snapshot();
    assert!(!entries.is_empty());
    for entry in entries {
        assert!(!entry.text.contains("testpass"));
    }

    // Verify wrong password fails with AuthenticationFailed
    let bad_creds = docker_sftp_creds("wrong_password_123", TlsTrustPolicy::InsecureTestbedOnly);
    let mut bad_conn = SftpConnection::new();
    let auth_err = bad_conn
        .connect(&bad_creds, &cancel)
        .await
        .expect_err("wrong password must fail");
    assert_eq!(auth_err.kind, ErrorKind::AuthenticationFailed);
}

#[tokio::test]
async fn sftp_docker_host_key_fail_closed_before_auth() {
    let cancel = CancellationToken::new();

    // Strict checking with empty known_hosts rejects unknown host key BEFORE auth
    let strict_creds = docker_sftp_creds("wrong_pw_never_used", TlsTrustPolicy::SystemRootsStrict);
    let empty_kh = std::env::temp_dir().join(format!("rusmit_empty_kh_{}", Uuid::new_v4()));
    std::fs::write(&empty_kh, "").expect("write empty known_hosts");
    let mut verifier = HostKeyVerifier::new(true);
    verifier
        .load_known_hosts_file(&empty_kh)
        .expect("load empty known_hosts");
    let mut strict_conn = SftpConnection::new().with_host_key_verifier(verifier);
    let hk_err = strict_conn
        .connect(&strict_creds, &cancel)
        .await
        .expect_err("unknown host key under strict checking must fail closed");
    assert_eq!(hk_err.kind, ErrorKind::HostKeyMismatch);
    let _ = std::fs::remove_file(&empty_kh);

    // Wrong pinned fingerprint fails closed with HostKeyMismatch
    let mut wrong_pins = BTreeSet::new();
    wrong_pins
        .insert("0000000000000000000000000000000000000000000000000000000000000000".to_string());
    let pinned_creds = docker_sftp_creds(
        "testpass",
        TlsTrustPolicy::AllowFingerprint {
            sha256_fingerprints: wrong_pins,
        },
    );
    let mut pin_conn = SftpConnection::new();
    let pin_err = pin_conn
        .connect(&pinned_creds, &cancel)
        .await
        .expect_err("wrong pinned fingerprint must fail closed");
    assert_eq!(pin_err.kind, ErrorKind::HostKeyMismatch);

    // Probe live Docker OpenSSH host key, write hashed |1| known_hosts, and verify strict connect succeeds
    let host = std::env::var("RUSMIT_TESTBED_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let port = std::env::var("RUSMIT_TESTBED_SFTP_PORT")
        .ok()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(2222);
    let live_pk = rusmit_ssh::RusshConnector::new()
        .probe_server_host_key(&host, port, &cancel)
        .await
        .expect("probe live Docker SFTP host key");
    let live_fp = rusmit_ssh::public_key_sha256_fingerprint(&live_pk);

    // 1) AllowFingerprint with real server SHA256 fingerprint succeeds
    let mut ok_pins = BTreeSet::new();
    ok_pins.insert(live_fp);
    let ok_pin_creds = docker_sftp_creds(
        &std::env::var("RUSMIT_TESTBED_SFTP_PASS").unwrap_or_else(|_| "testpass".to_string()),
        TlsTrustPolicy::AllowFingerprint {
            sha256_fingerprints: ok_pins,
        },
    );
    let mut ok_pin_conn = SftpConnection::new();
    ok_pin_conn
        .connect(&ok_pin_creds, &cancel)
        .await
        .expect("matching pinned SSH host key fingerprint succeeds");
    ok_pin_conn.disconnect().await.expect("disconnect");

    // 2) Hashed |1| known_hosts via SshConfig UserKnownHostsFile succeeds under SystemRootsStrict
    let tmp_dir = std::env::temp_dir().join(format!("rusmit_sftp_kh_{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).expect("mkdir");
    let kh_path = tmp_dir.join("known_hosts");
    let mut recorder = HostKeyVerifier::new(true);
    recorder
        .record_host_key(&kh_path, &host, port, &live_pk, true)
        .expect("record hashed host key");
    let kh_contents = std::fs::read_to_string(&kh_path).expect("read known_hosts");
    assert!(kh_contents.starts_with("|1|"));
    assert!(!kh_contents.contains(&host));

    let ssh_cfg_path = tmp_dir.join("ssh_config");
    std::fs::write(
        &ssh_cfg_path,
        format!("Host {host}\n  UserKnownHostsFile {}\n", kh_path.display()),
    )
    .expect("write ssh_config");

    let kh_creds = docker_sftp_creds(
        &std::env::var("RUSMIT_TESTBED_SFTP_PASS").unwrap_or_else(|_| "testpass".to_string()),
        TlsTrustPolicy::SystemRootsStrict,
    );
    let mut kh_conn = SftpConnection::new().with_options(ConnectionOptions {
        ssh_config_path: Some(ssh_cfg_path),
        ..ConnectionOptions::default()
    });
    kh_conn
        .connect(&kh_creds, &cancel)
        .await
        .expect("hashed known_hosts verification succeeds against live Docker OpenSSH");
    kh_conn.disconnect().await.expect("disconnect");

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn sftp_docker_proxy_command_tunnel() {
    let tmp_dir = std::env::temp_dir().join(format!("rusmit_proxy_cmd_{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).expect("create temp dir");
    let script_path = tmp_dir.join("tcp_stdio_relay.py");
    std::fs::write(
        &script_path,
        r#"import os, select, socket, sys
sock = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5)
stdin_fd = sys.stdin.fileno()
stdout_fd = sys.stdout.fileno()
sock_fd = sock.fileno()
while True:
    r, _, _ = select.select([stdin_fd, sock_fd], [], [], 10.0)
    if not r:
        continue
    if stdin_fd in r:
        data = os.read(stdin_fd, 65536)
        if not data:
            break
        sock.sendall(data)
    if sock_fd in r:
        data = sock.recv(65536)
        if not data:
            break
        os.write(stdout_fd, data)
sock.close()
"#,
    )
    .expect("write python relay");

    let ssh_cfg_raw = format!(
        "Host 127.0.0.1\n  ProxyCommand python3 {} %h %p\n",
        script_path.display()
    );
    let ssh_cfg = SshConfig::parse(&ssh_cfg_raw).expect("parse proxy command ssh config");
    let creds = docker_sftp_creds(
        &std::env::var("RUSMIT_TESTBED_SFTP_PASS").unwrap_or_else(|_| "testpass".to_string()),
        TlsTrustPolicy::InsecureTestbedOnly,
    );
    let cancel = CancellationToken::new();

    let mut conn = SftpConnection::new().with_ssh_config(ssh_cfg);
    conn.connect(&creds, &cancel)
        .await
        .expect("ProxyCommand SFTP connect succeeds");
    let entries = conn
        .list_dir(&VfsPath::parse("/").expect("root"), &cancel)
        .await
        .expect("list_dir over ProxyCommand succeeds");
    assert!(entries.iter().any(|n| n.name == "upload"));
    conn.disconnect().await.expect("disconnect succeeds");

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn ssh_hardware_sk_pkcs11_sshfp_and_config_contracts() {
    let cancel = CancellationToken::new();

    // 1. Key generation & encrypted PEM decryption (RSA 2048, ECDSA P-256, Ed25519)
    for spec in [
        KeyGenSpec::Ed25519,
        KeyGenSpec::Ecdsa(EcdsaCurveKind::NistP256),
        KeyGenSpec::Rsa { bits: 2048 },
    ] {
        let priv_key = SshKeyLoader::generate_key(spec, "int@rusmit").expect("keygen");
        let enc_pem = SshKeyLoader::encrypt_openssh_pem(&priv_key, "pass-123").expect("encrypt");
        let loaded = SshKeyLoader::parse_private_key(&enc_pem, Some("pass-123")).expect("decrypt");
        assert!(loaded.fingerprint_sha256.starts_with("SHA256:"));
    }

    // 2. Hashed known_hosts (|1|salt|hmac) & StrictHostKeyChecking::AcceptNew
    let host_kp = SshKeyLoader::generate_key(KeyGenSpec::Ed25519, "host").expect("gen");
    let hashed = hash_known_host_entry("bastion.example.com", 2222);
    assert!(hashed.starts_with("|1|"));
    let pub_str = host_kp.public_key().to_openssh().expect("openssh");
    let mut kh_verifier = HostKeyVerifier::from_strict_mode(StrictHostKeyChecking::Yes);
    kh_verifier
        .load_known_hosts_str(&format!("{hashed} {pub_str}\n"))
        .expect("load hashed known_hosts");
    assert!(
        kh_verifier
            .verify_presented_key("bastion.example.com", 2222, host_kp.public_key())
            .is_ok()
    );

    // 3. DNS SSHFP resolver mock
    let wire = host_kp.public_key().to_bytes().expect("wire");
    let fp_sha256 = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(&wire))
    };
    let mut resolver = StaticMockSshfpResolver::new();
    resolver.insert(
        "bastion.example.com",
        vec![SshfpRecord {
            algorithm: SshfpAlgorithm::Ed25519,
            digest_type: 2,
            fingerprint_hex: fp_sha256,
        }],
    );
    let algs = verify_sshfp_for_key(
        "bastion.example.com",
        host_kp.public_key(),
        &resolver,
        &cancel,
    )
    .await
    .expect("SSHFP verifies");
    assert_eq!(algs, vec![SshfpAlgorithm::Ed25519]);

    // 4. MockSkKeySigner (FIDO2 SK)
    let sk = MockSkKeySigner::from_generated_ed25519("yubikey@test").expect("sk");
    let sig = sk
        .sign_ssh_challenge("ssh:", 0x01, b"server-challenge", None, &cancel)
        .await
        .expect("SK sign");
    assert!(!sig.is_empty());
    assert!(SshKeyType::Ed25519Sk.is_hardware_sk());

    // 5. MockPkcs11Backend
    let pk11 = MockPkcs11Backend::new(Some("5678"));
    pk11.add_generated_ed25519_key(b"id-1".to_vec(), "SmartCard")
        .expect("add key");
    pk11.begin_session("/usr/local/lib/opensc-pkcs11.so", Some("5678"), &cancel)
        .await
        .expect("begin session");
    let keys = pk11.list_public_keys(&cancel).await.expect("list keys");
    assert_eq!(keys.len(), 1);
    let pk11_sig = pk11
        .sign(b"id-1", b"auth-msg", &cancel)
        .await
        .expect("pkcs11 sign");
    assert!(!pk11_sig.is_empty());
    pk11.end_session().await.expect("end session");
}

#[tokio::test]
async fn sftp_docker_ssh_config_dns_sshfp_and_entry_validation() {
    use rusmit_protocols::sftp::validate_sftp_entry_name;

    // Path traversal / control character validation on server-returned names
    assert_eq!(
        validate_sftp_entry_name("../../etc/passwd")
            .expect_err("traversal rejected")
            .kind,
        ErrorKind::MalformedResponse
    );
    assert_eq!(
        validate_sftp_entry_name("dir/file")
            .expect_err("slash rejected")
            .kind,
        ErrorKind::MalformedResponse
    );
    assert_eq!(
        validate_sftp_entry_name("bad\0file")
            .expect_err("NUL rejected")
            .kind,
        ErrorKind::MalformedResponse
    );

    let cancel = CancellationToken::new();
    let host = std::env::var("RUSMIT_TESTBED_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let port = std::env::var("RUSMIT_TESTBED_SFTP_PORT")
        .ok()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(2222);
    let user = std::env::var("RUSMIT_TESTBED_SFTP_USER").unwrap_or_else(|_| "testuser".to_string());
    let pass = std::env::var("RUSMIT_TESTBED_SFTP_PASS").unwrap_or_else(|_| "testpass".to_string());

    let live_pk = rusmit_ssh::RusshConnector::new()
        .probe_server_host_key(&host, port, &cancel)
        .await
        .expect("probe live SFTP key");
    let wire = live_pk.to_bytes().expect("wire");
    let fp_hex = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(&wire))
    };
    let alg =
        SshfpAlgorithm::from_key_type(SshKeyType::from_ssh_key_algorithm(&live_pk.algorithm()))
            .expect("sshfp alg");

    let mut resolver = StaticMockSshfpResolver::new();
    resolver.insert(
        &host,
        vec![SshfpRecord {
            algorithm: alg,
            digest_type: 2,
            fingerprint_hex: fp_hex,
        }],
    );

    let tmp_dir = std::env::temp_dir().join(format!("rusmit_sftp_dns_{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).expect("mkdir");
    let empty_kh = tmp_dir.join("empty_known_hosts");
    std::fs::write(&empty_kh, "").expect("write empty known_hosts");

    // Empty username in ConnectionCredentials resolves from SshConfig User; VerifyHostKeyDNS yes accepts matching SSHFP under strict mode
    let ssh_cfg = SshConfig::parse(&format!(
        "Host docker-sftp-alias\n  HostName {host}\n  Port {port}\n  User {user}\n  StrictHostKeyChecking yes\n  UserKnownHostsFile {}\n  VerifyHostKeyDNS yes\n",
        empty_kh.display()
    ))
    .expect("parse ssh config");

    let creds = ConnectionCredentials {
        protocol: ProtocolKind::Sftp,
        host: "docker-sftp-alias".to_string(),
        port: 22,
        username: "".to_string(),
        password_or_token: Some(pass),
        initial_path: Some(VfsPath::parse("/upload").expect("upload")),
        trust_policy: TlsTrustPolicy::SystemRootsStrict,
    };

    let mut conn = SftpConnection::new()
        .with_ssh_config(ssh_cfg)
        .with_dns_resolver(Arc::new(resolver));
    conn.connect(&creds, &cancel)
        .await
        .expect("VerifyHostKeyDNS=yes and empty username via SshConfig succeed");
    assert_eq!(conn.pwd(&cancel).await.expect("pwd").as_str(), "/upload");
    conn.disconnect().await.expect("disconnect");

    let _ = std::fs::remove_dir_all(&tmp_dir);
}
