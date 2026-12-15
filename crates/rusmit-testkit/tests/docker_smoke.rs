use rusmit_core::{CancellationToken, TlsTrustPolicy, extract_cert_sha256_fingerprint};
use rusmit_protocols::{
    ConnectionCredentials, ConnectionFactory, ConnectionOptions, ProtocolConnectionFactory,
    ProtocolKind, TransferRequest,
};
use rusmit_testkit::docker::{
    DockerTestbedConfig, smoke_azurite_blob_roundtrip as run_azurite_smoke,
    smoke_ftps_explicit_tls_and_list as run_ftps_smoke,
    smoke_minio_s3_health_and_sigv4 as run_minio_smoke, smoke_sftp_handshake as run_sftp_smoke,
    smoke_webdav_propfind_and_roundtrip as run_webdav_smoke,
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

#[tokio::test]
async fn smoke_sftp_handshake() {
    let cfg = DockerTestbedConfig::from_env_or_default();
    let banner = run_sftp_smoke(&cfg)
        .await
        .expect("SFTP banner and KEXINIT handshake must succeed");
    assert!(
        banner.starts_with("SSH-2.0-"),
        "unexpected SSH banner: {banner}"
    );
}

#[tokio::test]
async fn smoke_ftps_explicit_tls_and_list() {
    let cfg = DockerTestbedConfig::from_env_or_default();
    run_ftps_smoke(&cfg)
        .await
        .expect("FTPS AUTH TLS + USER/PASS + FEAT/PASV + QUIT must succeed");
}

#[tokio::test]
async fn smoke_minio_s3_health_and_sigv4() {
    let cfg = DockerTestbedConfig::from_env_or_default();
    run_minio_smoke(&cfg)
        .await
        .expect("MinIO /minio/health/live and SigV4 PUT/GET/DELETE roundtrip must succeed");
}

#[tokio::test]
async fn smoke_webdav_propfind_and_roundtrip() {
    let cfg = DockerTestbedConfig::from_env_or_default();
    run_webdav_smoke(&cfg)
        .await
        .expect("WebDAV OPTIONS/PROPFIND/PUT/GET/DELETE roundtrip must succeed");
}

#[tokio::test]
async fn smoke_azurite_blob_roundtrip() {
    let cfg = DockerTestbedConfig::from_env_or_default();
    run_azurite_smoke(&cfg)
        .await
        .expect("Azurite SharedKey container + blob PUT/GET/DELETE roundtrip must succeed");
}

#[tokio::test]
async fn factory_sftp_docker_roundtrip() {
    let cfg = DockerTestbedConfig::from_env_or_default();
    let factory = ProtocolConnectionFactory::new();
    let cancel = CancellationToken::new();
    let creds = ConnectionCredentials {
        protocol: ProtocolKind::Sftp,
        host: cfg.host,
        port: cfg.sftp_port,
        username: cfg.sftp_user,
        password_or_token: Some(cfg.sftp_pass),
        initial_path: Some(VfsPath::parse("/upload").expect("upload path")),
        trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
    };

    let mut conn = factory
        .open_with_options(
            &creds,
            &ConnectionOptions {
                insecure_testbed: true,
                ..ConnectionOptions::default()
            },
            None,
            &cancel,
        )
        .await
        .expect("factory SFTP open succeeds");

    let run_dir = VfsPath::parse(&format!("/upload/tk_sftp_{}", Uuid::new_v4().simple())).unwrap();
    let file_path = run_dir.join("hello.bin").unwrap();
    let payload = b"testkit-factory-sftp-roundtrip";

    let op = async {
        conn.mkdir(&run_dir, None, &cancel).await?;
        conn.upload(
            &TransferRequest {
                remote_path: file_path.clone(),
                byte_offset: 0,
                total_size: Some(payload.len() as u64),
                gzipped: false,
            },
            payload,
            &cancel,
        )
        .await?;
        let entries = conn.list_dir(&run_dir, &cancel).await?;
        assert!(entries.iter().any(|e| e.name == "hello.bin"));
        let downloaded = conn
            .download(
                &TransferRequest {
                    remote_path: file_path.clone(),
                    byte_offset: 0,
                    total_size: None,
                    gzipped: false,
                },
                &cancel,
            )
            .await?;
        assert_eq!(downloaded, payload);
        Ok::<(), rusmit_core::RusmitError>(())
    }
    .await;

    let _ = conn.delete(&file_path, &cancel).await;
    let _ = conn.delete(&run_dir, &cancel).await;
    let _ = conn.disconnect().await;
    op.expect("factory SFTP roundtrip succeeds");
}

#[tokio::test]
async fn factory_ftps_docker_roundtrip() {
    let cfg = DockerTestbedConfig::from_env_or_default();
    let factory = ProtocolConnectionFactory::new();
    let cancel = CancellationToken::new();
    let creds = ConnectionCredentials {
        protocol: ProtocolKind::FtpExplicitTls,
        host: cfg.host,
        port: cfg.ftps_port,
        username: cfg.ftps_user,
        password_or_token: Some(cfg.ftps_pass),
        initial_path: None,
        trust_policy: ftps_pinned_trust_policy(&cfg.ftps_cert_path),
    };

    let mut conn = factory
        .open(&creds, None, &cancel)
        .await
        .expect("factory FTPS open succeeds");

    let run_dir = VfsPath::parse(&format!("/tk_ftps_{}", Uuid::new_v4().simple())).unwrap();
    let file_path = run_dir.join("data.txt").unwrap();
    let payload = b"testkit-factory-ftps-roundtrip";

    let op = async {
        conn.mkdir(&run_dir, None, &cancel).await?;
        conn.upload(
            &TransferRequest {
                remote_path: file_path.clone(),
                byte_offset: 0,
                total_size: Some(payload.len() as u64),
                gzipped: false,
            },
            payload,
            &cancel,
        )
        .await?;
        let entries = conn.list_dir(&run_dir, &cancel).await?;
        assert!(entries.iter().any(|e| e.name == "data.txt"));
        let downloaded = conn
            .download(
                &TransferRequest {
                    remote_path: file_path.clone(),
                    byte_offset: 0,
                    total_size: None,
                    gzipped: false,
                },
                &cancel,
            )
            .await?;
        assert_eq!(downloaded, payload);
        Ok::<(), rusmit_core::RusmitError>(())
    }
    .await;

    let _ = conn.delete(&file_path, &cancel).await;
    let _ = conn.delete(&run_dir, &cancel).await;
    let _ = conn.disconnect().await;
    op.expect("factory FTPS roundtrip succeeds");
}

#[tokio::test]
async fn factory_minio_s3_docker_roundtrip() {
    let cfg = DockerTestbedConfig::from_env_or_default();
    let factory = ProtocolConnectionFactory::new();
    let cancel = CancellationToken::new();
    let creds = ConnectionCredentials {
        protocol: ProtocolKind::S3,
        host: cfg.host,
        port: cfg.minio_port,
        username: cfg.minio_access_key,
        password_or_token: Some(cfg.minio_secret_key),
        initial_path: None,
        trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
    };

    let mut conn = factory
        .open_with_options(
            &creds,
            &ConnectionOptions {
                insecure_testbed: true,
                ..ConnectionOptions::default()
            },
            None,
            &cancel,
        )
        .await
        .expect("factory S3 open succeeds");

    let bucket = VfsPath::parse(&format!("/tk-s3-{}", Uuid::new_v4().simple())).unwrap();
    let obj = bucket.join("item.txt").unwrap();
    let payload = b"testkit-factory-s3-roundtrip";

    let op = async {
        conn.mkdir(&bucket, None, &cancel).await?;
        conn.upload(
            &TransferRequest {
                remote_path: obj.clone(),
                byte_offset: 0,
                total_size: Some(payload.len() as u64),
                gzipped: false,
            },
            payload,
            &cancel,
        )
        .await?;
        let entries = conn.list_dir(&bucket, &cancel).await?;
        assert!(entries.iter().any(|e| e.name == "item.txt"));
        let downloaded = conn
            .download(
                &TransferRequest {
                    remote_path: obj.clone(),
                    byte_offset: 0,
                    total_size: None,
                    gzipped: false,
                },
                &cancel,
            )
            .await?;
        assert_eq!(downloaded, payload);
        Ok::<(), rusmit_core::RusmitError>(())
    }
    .await;

    let _ = conn.delete(&obj, &cancel).await;
    let _ = conn.delete(&bucket, &cancel).await;
    let _ = conn.disconnect().await;
    op.expect("factory S3 roundtrip succeeds");
}

#[tokio::test]
async fn factory_webdav_docker_roundtrip() {
    let cfg = DockerTestbedConfig::from_env_or_default();
    let factory = ProtocolConnectionFactory::new();
    let cancel = CancellationToken::new();
    let creds = ConnectionCredentials {
        protocol: ProtocolKind::WebDav,
        host: cfg.host,
        port: cfg.webdav_port,
        username: cfg.webdav_user,
        password_or_token: Some(cfg.webdav_pass),
        initial_path: Some(VfsPath::parse("/dav").unwrap()),
        trust_policy: TlsTrustPolicy::default(),
    };

    let mut conn = factory
        .open(&creds, None, &cancel)
        .await
        .expect("factory WebDAV open succeeds");

    let run_dir = VfsPath::parse(&format!("/dav/tk_dav_{}", Uuid::new_v4().simple())).unwrap();
    let file_path = run_dir.join("note.txt").unwrap();
    let payload = b"testkit-factory-webdav-roundtrip";

    let op = async {
        conn.mkdir(&run_dir, None, &cancel).await?;
        conn.upload(
            &TransferRequest {
                remote_path: file_path.clone(),
                byte_offset: 0,
                total_size: Some(payload.len() as u64),
                gzipped: false,
            },
            payload,
            &cancel,
        )
        .await?;
        let entries = conn.list_dir(&run_dir, &cancel).await?;
        assert!(entries.iter().any(|e| e.name == "note.txt"));
        let downloaded = conn
            .download(
                &TransferRequest {
                    remote_path: file_path.clone(),
                    byte_offset: 0,
                    total_size: None,
                    gzipped: false,
                },
                &cancel,
            )
            .await?;
        assert_eq!(downloaded, payload);
        Ok::<(), rusmit_core::RusmitError>(())
    }
    .await;

    let _ = conn.delete(&file_path, &cancel).await;
    let _ = conn.delete(&run_dir, &cancel).await;
    let _ = conn.disconnect().await;
    op.expect("factory WebDAV roundtrip succeeds");
}

#[tokio::test]
async fn factory_azurite_docker_roundtrip() {
    let cfg = DockerTestbedConfig::from_env_or_default();
    let factory = ProtocolConnectionFactory::new();
    let cancel = CancellationToken::new();
    let creds = ConnectionCredentials {
        protocol: ProtocolKind::Azure,
        host: cfg.host,
        port: cfg.azurite_port,
        username: cfg.azurite_account,
        password_or_token: Some(cfg.azurite_key),
        initial_path: None,
        trust_policy: TlsTrustPolicy::InsecureTestbedOnly,
    };

    let mut conn = factory
        .open_with_options(
            &creds,
            &ConnectionOptions {
                insecure_testbed: true,
                ..ConnectionOptions::default()
            },
            None,
            &cancel,
        )
        .await
        .expect("factory Azurite open succeeds");

    let container = VfsPath::parse(&format!("/tkaz{}", Uuid::new_v4().simple())).unwrap();
    let blob = container.join("blob.txt").unwrap();
    let payload = b"testkit-factory-azurite-roundtrip";

    let op = async {
        conn.mkdir(&container, None, &cancel).await?;
        conn.upload(
            &TransferRequest {
                remote_path: blob.clone(),
                byte_offset: 0,
                total_size: Some(payload.len() as u64),
                gzipped: false,
            },
            payload,
            &cancel,
        )
        .await?;
        let entries = conn.list_dir(&container, &cancel).await?;
        assert!(entries.iter().any(|e| e.name == "blob.txt"));
        let downloaded = conn
            .download(
                &TransferRequest {
                    remote_path: blob.clone(),
                    byte_offset: 0,
                    total_size: None,
                    gzipped: false,
                },
                &cancel,
            )
            .await?;
        assert_eq!(downloaded, payload);
        Ok::<(), rusmit_core::RusmitError>(())
    }
    .await;

    let _ = conn.delete(&blob, &cancel).await;
    let _ = conn.delete(&container, &cancel).await;
    let _ = conn.disconnect().await;
    op.expect("factory Azurite roundtrip succeeds");
}
