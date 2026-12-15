use rusmit_core::{
    CancellationToken, ErrorKind, RusmitResult, TlsTrustPolicy, extract_cert_sha256_fingerprint,
};
use rusmit_protocols::{
    ConnectionCredentials, ConnectionFactory, ConnectionOptions, ProtocolConnectionFactory,
    ProtocolKind, TransferRequest,
};
use rusmit_testkit::docker::{
    DockerTestbed, smoke_azurite_blob_roundtrip, smoke_ftps_explicit_tls_and_list,
    smoke_minio_s3_health_and_sigv4, smoke_sftp_handshake, smoke_webdav_propfind_and_roundtrip,
};
use rusmit_vfs::VfsPath;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use uuid::Uuid;

fn ftps_pinned_trust_policy(cert_path: &Path) -> TlsTrustPolicy {
    if let Ok(file) = File::open(cert_path) {
        let mut reader = BufReader::new(file);
        if let Ok(certs) = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>() {
            if let Some(first) = certs.first() {
                return TlsTrustPolicy::allow_fingerprint(extract_cert_sha256_fingerprint(
                    first.as_ref(),
                ));
            }
        }
    }
    TlsTrustPolicy::InsecureTestbedOnly
}

struct ProtocolMatrixCase {
    label: &'static str,
    creds: ConnectionCredentials,
    insecure_testbed: bool,
    container_prefix: &'static str,
    file_name: &'static str,
    payload: &'static [u8],
}

fn build_docker_protocol_matrix(cfg: &DockerTestbed) -> Vec<ProtocolMatrixCase> {
    vec![
        ProtocolMatrixCase {
            label: "sftp",
            creds: ConnectionCredentials {
                protocol: ProtocolKind::Sftp,
                host: cfg.host.clone(),
                port: cfg.sftp_port,
                username: cfg.sftp_user.clone(),
                password_or_token: Some(cfg.sftp_pass.clone()),
                initial_path: Some(VfsPath::parse("/upload").expect("upload path")),
                trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
            },
            insecure_testbed: true,
            container_prefix: "/upload/tk_sftp_",
            file_name: "hello.bin",
            payload: b"matrix-sftp-roundtrip",
        },
        ProtocolMatrixCase {
            label: "ftps",
            creds: ConnectionCredentials {
                protocol: ProtocolKind::FtpExplicitTls,
                host: cfg.host.clone(),
                port: cfg.ftps_port,
                username: cfg.ftps_user.clone(),
                password_or_token: Some(cfg.ftps_pass.clone()),
                initial_path: None,
                trust_policy: ftps_pinned_trust_policy(&cfg.ftps_cert_path),
            },
            insecure_testbed: false,
            container_prefix: "/tk_ftps_",
            file_name: "data.txt",
            payload: b"matrix-ftps-roundtrip",
        },
        ProtocolMatrixCase {
            label: "minio-s3",
            creds: ConnectionCredentials {
                protocol: ProtocolKind::S3,
                host: cfg.host.clone(),
                port: cfg.minio_port,
                username: cfg.minio_access_key.clone(),
                password_or_token: Some(cfg.minio_secret_key.clone()),
                initial_path: None,
                trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
            },
            insecure_testbed: true,
            container_prefix: "/tk-s3-",
            file_name: "item.txt",
            payload: b"matrix-s3-roundtrip",
        },
        ProtocolMatrixCase {
            label: "webdav",
            creds: ConnectionCredentials {
                protocol: ProtocolKind::WebDav,
                host: cfg.host.clone(),
                port: cfg.webdav_port,
                username: cfg.webdav_user.clone(),
                password_or_token: Some(cfg.webdav_pass.clone()),
                initial_path: Some(VfsPath::parse("/dav").expect("dav path")),
                trust_policy: TlsTrustPolicy::default(),
            },
            insecure_testbed: false,
            container_prefix: "/dav/tk_dav_",
            file_name: "note.txt",
            payload: b"matrix-webdav-roundtrip",
        },
        ProtocolMatrixCase {
            label: "azurite",
            creds: ConnectionCredentials {
                protocol: ProtocolKind::Azure,
                host: cfg.host.clone(),
                port: cfg.azurite_port,
                username: cfg.azurite_account.clone(),
                password_or_token: Some(cfg.azurite_key.clone()),
                initial_path: None,
                trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
            },
            insecure_testbed: true,
            container_prefix: "/tkaz",
            file_name: "blob.txt",
            payload: b"matrix-azurite-roundtrip",
        },
    ]
}

async fn run_protocol_case_roundtrip(
    factory: &ProtocolConnectionFactory,
    case: &ProtocolMatrixCase,
    cancel: &CancellationToken,
) -> RusmitResult<ErrorKind> {
    let opts = ConnectionOptions {
        insecure_testbed: case.insecure_testbed,
        ..ConnectionOptions::default()
    };
    let mut conn = factory
        .open_with_options(&case.creds, &opts, None, cancel)
        .await?;

    let dir_path = VfsPath::parse(&format!(
        "{}{}",
        case.container_prefix,
        Uuid::new_v4().simple()
    ))?;
    let file_path = dir_path.join(case.file_name)?;
    let missing_path = dir_path.join("nonexistent-probe.bin")?;

    let op = async {
        conn.mkdir(&dir_path, None, cancel).await?;
        conn.upload(
            &TransferRequest {
                remote_path: file_path.clone(),
                byte_offset: 0,
                total_size: Some(case.payload.len() as u64),
                gzipped: false,
            },
            case.payload,
            cancel,
        )
        .await?;
        let entries = conn.list_dir(&dir_path, cancel).await?;
        assert!(
            entries.iter().any(|e| e.name == case.file_name),
            "{} listing missing {}",
            case.label,
            case.file_name
        );
        let downloaded = conn
            .download(
                &TransferRequest {
                    remote_path: file_path.clone(),
                    byte_offset: 0,
                    total_size: None,
                    gzipped: false,
                },
                cancel,
            )
            .await?;
        assert_eq!(downloaded.as_slice(), case.payload);

        let missing_err = conn
            .download(
                &TransferRequest {
                    remote_path: missing_path,
                    byte_offset: 0,
                    total_size: None,
                    gzipped: false,
                },
                cancel,
            )
            .await
            .expect_err("downloading missing path must return error");
        Ok::<ErrorKind, rusmit_core::RusmitError>(missing_err.kind)
    }
    .await;

    let _ = conn.delete(&file_path, cancel).await;
    let _ = conn.delete(&dir_path, cancel).await;
    let _ = conn.disconnect().await;
    op
}

#[tokio::test]
async fn docker_testbed_wire_smoke_matrix_all_five_protocols() {
    let cfg = DockerTestbed::from_env_or_default();

    let (sftp_res, ftps_res, minio_res, webdav_res, azurite_res) = tokio::join!(
        smoke_sftp_handshake(&cfg),
        smoke_ftps_explicit_tls_and_list(&cfg),
        smoke_minio_s3_health_and_sigv4(&cfg),
        smoke_webdav_propfind_and_roundtrip(&cfg),
        smoke_azurite_blob_roundtrip(&cfg),
    );

    let banner = sftp_res.expect("SFTP banner and KEXINIT handshake must succeed");
    assert!(banner.starts_with("SSH-2.0-"));
    assert!(ftps_res.is_ok(), "FTPS smoke failed: {ftps_res:?}");
    assert!(minio_res.is_ok(), "MinIO smoke failed: {minio_res:?}");
    assert!(webdav_res.is_ok(), "WebDAV smoke failed: {webdav_res:?}");
    assert!(azurite_res.is_ok(), "Azurite smoke failed: {azurite_res:?}");
}

#[tokio::test]
async fn docker_testbed_factory_roundtrip_and_negative_error_matrix() {
    let cfg = DockerTestbed::from_env_or_default();
    let factory = ProtocolConnectionFactory::new();
    let cancel = CancellationToken::new();
    let matrix = build_docker_protocol_matrix(&cfg);
    assert_eq!(matrix.len(), 5);

    let mut missing_kinds = Vec::new();
    for case in &matrix {
        let missing_kind = run_protocol_case_roundtrip(&factory, case, &cancel)
            .await
            .unwrap_or_else(|e| panic!("{} factory roundtrip failed: {e}", case.label));
        missing_kinds.push(missing_kind);
    }
    assert_eq!(missing_kinds.len(), 5);
    assert!(missing_kinds.iter().all(|k| *k == ErrorKind::NotFound));

    // Negative 1: Wrong SFTP password returns AuthenticationFailed
    let mut bad_sftp = matrix[0].creds.clone();
    bad_sftp.password_or_token = Some("definitely-wrong-password".to_string());
    let sftp_auth_err = match factory
        .open_with_options(
            &bad_sftp,
            &ConnectionOptions {
                insecure_testbed: true,
                ..ConnectionOptions::default()
            },
            None,
            &cancel,
        )
        .await
    {
        Ok(_) => panic!("wrong SFTP password must fail"),
        Err(e) => e,
    };
    assert_eq!(sftp_auth_err.kind, ErrorKind::AuthenticationFailed);

    // Negative 2: Mismatched FTPS certificate fingerprint pin returns TlsUntrusted
    let mut bad_ftps = matrix[1].creds.clone();
    bad_ftps.trust_policy = TlsTrustPolicy::allow_fingerprint("00".repeat(32));
    let ftps_tls_err = match factory.open(&bad_ftps, None, &cancel).await {
        Ok(_) => panic!("mismatched FTPS cert pin must fail"),
        Err(e) => e,
    };
    assert_eq!(ftps_tls_err.kind, ErrorKind::TlsUntrusted);

    // Negative 3: Pre-cancelled token aborts connection immediately
    let pre_cancelled = CancellationToken::new();
    pre_cancelled.cancel();
    let cancel_err = match factory.open(&matrix[3].creds, None, &pre_cancelled).await {
        Ok(_) => panic!("pre-cancelled WebDAV open must fail"),
        Err(e) => e,
    };
    assert_eq!(cancel_err.kind, ErrorKind::Cancelled);
}
