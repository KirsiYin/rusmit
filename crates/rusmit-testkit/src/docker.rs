use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::Utc;
use hmac::{Hmac, Mac};
use quick_xml::Reader as XmlReader;
use quick_xml::events::Event;
use reqwest::{Client, Method, StatusCode};
use rusmit_core::{ErrorKind, RusmitError, RusmitResult, TlsTrustPolicy, TrustDecision};
use rusmit_protocols::{
    AzureConnection, AzureShareParser, SigV4Signer, WebDavConnection, WebDavDepth,
    parse_pasv_response,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

pub const DEFAULT_AZURITE_ACCOUNT: &str = "devstoreaccount1";
pub const DEFAULT_AZURITE_KEY: &str =
    "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";

/// Alias for `DockerTestbedConfig` supporting `DockerTestbed` callers.
pub type DockerTestbed = DockerTestbedConfig;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerTestbedConfig {
    pub host: String,
    pub sftp_port: u16,
    pub sftp_user: String,
    pub sftp_pass: String,
    pub ftps_port: u16,
    pub ftps_user: String,
    pub ftps_pass: String,
    pub ftps_cert_path: PathBuf,
    pub minio_port: u16,
    pub minio_access_key: String,
    pub minio_secret_key: String,
    pub webdav_port: u16,
    pub webdav_user: String,
    pub webdav_pass: String,
    pub azurite_port: u16,
    pub azurite_account: String,
    pub azurite_key: String,
}

impl DockerTestbedConfig {
    pub fn from_env_or_default() -> Self {
        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .unwrap_or_else(|| Path::new("."));
        let default_cert = workspace_root.join("infra/docker/certs/pure-ftpd.pem");

        Self {
            host: std::env::var("RUSMIT_TESTBED_HOST").unwrap_or_else(|_| "127.0.0.1".into()),
            sftp_port: env_u16("RUSMIT_TESTBED_SFTP_PORT", 2222),
            sftp_user: std::env::var("RUSMIT_TESTBED_SFTP_USER")
                .unwrap_or_else(|_| "testuser".into()),
            sftp_pass: std::env::var("RUSMIT_TESTBED_SFTP_PASS")
                .unwrap_or_else(|_| "testpass".into()),
            ftps_port: env_u16("RUSMIT_TESTBED_FTPS_PORT", 2121),
            ftps_user: std::env::var("RUSMIT_TESTBED_FTPS_USER")
                .unwrap_or_else(|_| "testuser".into()),
            ftps_pass: std::env::var("RUSMIT_TESTBED_FTPS_PASS")
                .unwrap_or_else(|_| "testpass".into()),
            ftps_cert_path: std::env::var("RUSMIT_TESTBED_FTPS_CERT")
                .map(PathBuf::from)
                .unwrap_or(default_cert),
            minio_port: env_u16("RUSMIT_TESTBED_MINIO_PORT", 9000),
            minio_access_key: std::env::var("RUSMIT_TESTBED_MINIO_USER")
                .unwrap_or_else(|_| "minioadmin".into()),
            minio_secret_key: std::env::var("RUSMIT_TESTBED_MINIO_PASS")
                .unwrap_or_else(|_| "minioadmin".into()),
            webdav_port: env_u16("RUSMIT_TESTBED_WEBDAV_PORT", 8080),
            webdav_user: std::env::var("RUSMIT_TESTBED_WEBDAV_USER")
                .unwrap_or_else(|_| "testuser".into()),
            webdav_pass: std::env::var("RUSMIT_TESTBED_WEBDAV_PASS")
                .unwrap_or_else(|_| "testpass".into()),
            azurite_port: env_u16("RUSMIT_TESTBED_AZURITE_PORT", 10000),
            azurite_account: std::env::var("RUSMIT_TESTBED_AZURITE_ACCOUNT")
                .unwrap_or_else(|_| DEFAULT_AZURITE_ACCOUNT.into()),
            azurite_key: std::env::var("RUSMIT_TESTBED_AZURITE_KEY")
                .unwrap_or_else(|_| DEFAULT_AZURITE_KEY.into()),
        }
    }

    pub fn sftp_addr(&self) -> String {
        format!("{}:{}", self.host, self.sftp_port)
    }

    pub fn ftps_addr(&self) -> String {
        format!("{}:{}", self.host, self.ftps_port)
    }

    pub fn minio_base_url(&self) -> String {
        format!("http://{}:{}", self.host, self.minio_port)
    }

    pub fn minio_endpoint(&self) -> String {
        self.minio_base_url()
    }

    pub fn webdav_base_url(&self) -> String {
        format!("http://{}:{}", self.host, self.webdav_port)
    }

    pub fn webdav_endpoint(&self) -> String {
        self.webdav_base_url()
    }

    pub fn azurite_base_url(&self) -> String {
        format!("http://{}:{}", self.host, self.azurite_port)
    }

    pub fn azurite_blob_endpoint(&self) -> String {
        format!("{}/{}", self.azurite_base_url(), self.azurite_account)
    }
}

fn env_u16(key: &str, default: u16) -> u16 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(default)
}

/// Builds a `reqwest::Client` with `.no_proxy()` so `HTTP_PROXY`/`HTTPS_PROXY`
/// in the shell environment never intercepts `127.0.0.1` testbed requests.
pub fn build_no_proxy_http_client() -> RusmitResult<Client> {
    Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| RusmitError::new(ErrorKind::NetworkIo, format!("http client init: {e}")))
}

#[derive(Debug)]
struct PinnedTlsVerifier {
    policy: TlsTrustPolicy,
}

impl ServerCertVerifier for PinnedTlsVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let fp = hex::encode(Sha256::digest(end_entity.as_ref()));
        match self.policy.evaluate(&fp, false) {
            TrustDecision::Trusted => Ok(ServerCertVerified::assertion()),
            TrustDecision::Untrusted { reason } => Err(rustls::Error::General(reason)),
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
        ]
    }
}

fn load_ftps_trust_policy(cert_path: &Path) -> RusmitResult<TlsTrustPolicy> {
    if !cert_path.exists() {
        return Ok(TlsTrustPolicy::InsecureTestbedOnly);
    }
    let file = File::open(cert_path).map_err(|e| {
        RusmitError::new(
            ErrorKind::ConfigurationInvalid,
            format!("failed to open FTPS cert {}: {e}", cert_path.display()),
        )
    })?;
    let mut reader = BufReader::new(file);
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            RusmitError::malformed_response(format!("failed to parse FTPS PEM cert: {e}"))
        })?;
    let first = certs.first().ok_or_else(|| {
        RusmitError::configuration_invalid("FTPS PEM file contains no certificates")
    })?;
    let fp = hex::encode(Sha256::digest(first.as_ref()));
    Ok(TlsTrustPolicy::allow_fingerprint(fp))
}

fn build_ssh_kexinit_packet() -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(20u8);
    payload.extend_from_slice(&[0x42u8; 16]);
    let name_lists = [
        "curve25519-sha256,diffie-hellman-group14-sha256",
        "ssh-ed25519,rsa-sha2-256",
        "chacha20-poly1305@openssh.com,aes128-ctr",
        "chacha20-poly1305@openssh.com,aes128-ctr",
        "hmac-sha2-256",
        "hmac-sha2-256",
        "none",
        "none",
        "",
        "",
    ];
    for list in name_lists {
        let bytes = list.as_bytes();
        payload.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        payload.extend_from_slice(bytes);
    }
    payload.push(0u8);
    payload.extend_from_slice(&0u32.to_be_bytes());

    let block_size = 8usize;
    let unpadded = 4 + 1 + payload.len();
    let mut padding_len = block_size - (unpadded % block_size);
    if padding_len < 4 {
        padding_len += block_size;
    }
    let packet_len = 1 + payload.len() + padding_len;

    let mut packet = Vec::with_capacity(4 + packet_len);
    packet.extend_from_slice(&(packet_len as u32).to_be_bytes());
    packet.push(padding_len as u8);
    packet.extend_from_slice(&payload);
    packet.resize(packet.len() + padding_len, 0u8);
    packet
}

/// Smoke 1: Connects to OpenSSH SFTP (`127.0.0.1:2222`), exchanges `SSH-2.0-` banners,
/// and verifies the SSH_MSG_KEXINIT binary packet exchange.
pub async fn smoke_sftp_handshake(cfg: &DockerTestbedConfig) -> RusmitResult<String> {
    let addr = cfg.sftp_addr();
    let stream = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&addr))
        .await
        .map_err(|_| RusmitError::timeout("SFTP TCP connect timed out"))?
        .map_err(|e| RusmitError::new(ErrorKind::NetworkIo, format!("SFTP connect: {e}")))?;

    let mut reader = TokioBufReader::new(stream);
    let mut banner = String::new();
    loop {
        banner.clear();
        let n = tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut banner))
            .await
            .map_err(|_| RusmitError::timeout("SFTP banner read timed out"))?
            .map_err(|e| RusmitError::new(ErrorKind::NetworkIo, format!("SFTP banner: {e}")))?;
        if n == 0 {
            return Err(RusmitError::malformed_response(
                "SFTP server closed connection before SSH banner",
            ));
        }
        if banner.starts_with("SSH-2.0-") {
            break;
        }
    }

    let mut stream = reader.into_inner();
    verify_ssh_kexinit_exchange(&mut stream).await?;
    let _ = stream.shutdown().await;
    Ok(banner.trim().to_string())
}

async fn verify_ssh_kexinit_exchange(stream: &mut TcpStream) -> RusmitResult<()> {
    stream
        .write_all(b"SSH-2.0-rusmit_testkit_0.1\r\n")
        .await
        .map_err(|e| RusmitError::new(ErrorKind::NetworkIo, format!("SFTP send banner: {e}")))?;
    let kex_pkt = build_ssh_kexinit_packet();
    stream
        .write_all(&kex_pkt)
        .await
        .map_err(|e| RusmitError::new(ErrorKind::NetworkIo, format!("SFTP send KEXINIT: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| RusmitError::new(ErrorKind::NetworkIo, format!("SFTP flush: {e}")))?;

    let mut len_buf = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| RusmitError::timeout("SFTP KEXINIT length read timed out"))?
        .map_err(|e| RusmitError::new(ErrorKind::NetworkIo, format!("SFTP KEXINIT len: {e}")))?;

    let pkt_len = u32::from_be_bytes(len_buf) as usize;
    if !(2..=65536).contains(&pkt_len) {
        return Err(RusmitError::malformed_response(format!(
            "invalid SSH packet length {pkt_len}"
        )));
    }
    let mut pkt_body = vec![0u8; pkt_len];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut pkt_body))
        .await
        .map_err(|_| RusmitError::timeout("SFTP KEXINIT body read timed out"))?
        .map_err(|e| RusmitError::new(ErrorKind::NetworkIo, format!("SFTP KEXINIT body: {e}")))?;

    let padding_len = pkt_body[0] as usize;
    if pkt_len < 2 + padding_len || pkt_body[1] != 20 {
        return Err(RusmitError::malformed_response(
            "invalid SSH_MSG_KEXINIT reply frame",
        ));
    }
    Ok(())
}

async fn read_ftp_reply<R: AsyncBufReadExt + Unpin>(reader: &mut R) -> RusmitResult<(u16, String)> {
    let mut first_line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut first_line))
        .await
        .map_err(|_| RusmitError::timeout("FTP reply timed out"))?
        .map_err(|e| RusmitError::new(ErrorKind::NetworkIo, format!("FTP read: {e}")))?;
    if n == 0 || first_line.len() < 3 {
        return Err(RusmitError::malformed_response("truncated FTP reply"));
    }
    let code: u16 = first_line[..3]
        .parse()
        .map_err(|_| RusmitError::malformed_response(format!("bad FTP code: {first_line}")))?;
    let mut full = first_line.clone();
    if first_line.as_bytes().get(3) == Some(&b'-') {
        let prefix = format!("{code:03} ");
        loop {
            let mut next = String::new();
            let m = tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut next))
                .await
                .map_err(|_| RusmitError::timeout("FTP multiline reply timed out"))?
                .map_err(|e| RusmitError::new(ErrorKind::NetworkIo, format!("FTP read: {e}")))?;
            if m == 0 {
                return Err(RusmitError::malformed_response(
                    "unexpected EOF in multiline FTP reply",
                ));
            }
            full.push_str(&next);
            if next.starts_with(&prefix) {
                break;
            }
        }
    }
    Ok((code, full))
}

async fn connect_ftps_control_tls(cfg: &DockerTestbedConfig) -> RusmitResult<TlsStream<TcpStream>> {
    let addr = cfg.ftps_addr();
    let stream = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&addr))
        .await
        .map_err(|_| RusmitError::timeout("FTPS TCP connect timed out"))?
        .map_err(|e| RusmitError::new(ErrorKind::NetworkIo, format!("FTPS connect: {e}")))?;

    let mut plain_reader = TokioBufReader::new(stream);
    let (code, greeting) = read_ftp_reply(&mut plain_reader).await?;
    if code != 220 {
        return Err(RusmitError::malformed_response(format!(
            "expected 220 greeting, got {code}: {greeting}"
        )));
    }

    let mut stream = plain_reader.into_inner();
    stream
        .write_all(b"AUTH TLS\r\n")
        .await
        .map_err(|e| RusmitError::new(ErrorKind::NetworkIo, format!("AUTH TLS write: {e}")))?;
    let mut plain_reader = TokioBufReader::new(stream);
    let (code, auth_reply) = read_ftp_reply(&mut plain_reader).await?;
    if code != 234 {
        return Err(RusmitError::malformed_response(format!(
            "expected 234 AUTH TLS, got {code}: {auth_reply}"
        )));
    }

    let policy = load_ftps_trust_policy(&cfg.ftps_cert_path)?;
    let verifier = Arc::new(PinnedTlsVerifier { policy });
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| RusmitError::new(ErrorKind::Internal, format!("rustls versions: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let server_name = ServerName::try_from(cfg.host.clone()).map_err(|e| {
        RusmitError::configuration_invalid(format!("invalid FTPS server name: {e}"))
    })?;

    tokio::time::timeout(
        Duration::from_secs(10),
        connector.connect(server_name, plain_reader.into_inner()),
    )
    .await
    .map_err(|_| RusmitError::timeout("FTPS TLS handshake timed out"))?
    .map_err(|e| RusmitError::new(ErrorKind::TlsUntrusted, format!("FTPS TLS error: {e}")))
}

async fn send_ftp_cmd(
    reader: &mut TokioBufReader<TlsStream<TcpStream>>,
    cmd: &str,
) -> RusmitResult<(u16, String)> {
    reader
        .get_mut()
        .write_all(cmd.as_bytes())
        .await
        .map_err(|e| RusmitError::new(ErrorKind::NetworkIo, format!("FTPS write: {e}")))?;
    read_ftp_reply(reader).await
}

/// Smoke 2: Connects to Pure-FTPd (`127.0.0.1:2121`), negotiates `AUTH TLS`,
/// verifies self-signed certificate via `TlsTrustPolicy`, logs in, runs `FEAT` and `PASV`,
/// and closes cleanly with `QUIT`.
pub async fn smoke_ftps_explicit_tls_and_list(cfg: &DockerTestbedConfig) -> RusmitResult<()> {
    let tls_stream = connect_ftps_control_tls(cfg).await?;
    let mut tls_reader = TokioBufReader::new(tls_stream);

    let (code, reply) =
        send_ftp_cmd(&mut tls_reader, &format!("USER {}\r\n", cfg.ftps_user)).await?;
    if code != 331 {
        return Err(RusmitError::auth_failed(format!(
            "expected 331 after USER, got {code}: {reply}"
        )));
    }

    let (code, reply) =
        send_ftp_cmd(&mut tls_reader, &format!("PASS {}\r\n", cfg.ftps_pass)).await?;
    if code != 230 {
        return Err(RusmitError::auth_failed(format!(
            "expected 230 after PASS, got {code}: {reply}"
        )));
    }

    let (code, reply) = send_ftp_cmd(&mut tls_reader, "FEAT\r\n").await?;
    if code != 211 {
        return Err(RusmitError::malformed_response(format!(
            "expected 211 FEAT, got {code}: {reply}"
        )));
    }

    let (code, pasv_reply) = send_ftp_cmd(&mut tls_reader, "PASV\r\n").await?;
    if code != 227 {
        return Err(RusmitError::malformed_response(format!(
            "expected 227 PASV, got {code}: {pasv_reply}"
        )));
    }
    let pasv_endpoint = parse_pasv_response(&pasv_reply)?;
    if !(21100..=21110).contains(&pasv_endpoint.port) {
        return Err(RusmitError::malformed_response(format!(
            "unexpected FTPS PASV port {} outside 21100..=21110",
            pasv_endpoint.port
        )));
    }

    let (code, quit_reply) = send_ftp_cmd(&mut tls_reader, "QUIT\r\n").await?;
    if code != 221 {
        return Err(RusmitError::malformed_response(format!(
            "expected 221 QUIT, got {code}: {quit_reply}"
        )));
    }

    let _ = tls_reader.into_inner().shutdown().await;
    Ok(())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

async fn send_sigv4_request(
    client: &Client,
    cfg: &DockerTestbedConfig,
    method: Method,
    canonical_uri: &str,
    body: &[u8],
) -> RusmitResult<(StatusCode, Vec<u8>)> {
    let now = Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let region = "us-east-1";
    let service = "s3";
    let host_header = format!("{}:{}", cfg.host, cfg.minio_port);
    let payload_hash = hex::encode(Sha256::digest(body));

    let mut headers = BTreeMap::new();
    headers.insert("host".to_string(), host_header.clone());
    headers.insert("x-amz-content-sha256".to_string(), payload_hash.clone());
    headers.insert("x-amz-date".to_string(), amz_date.clone());

    let query_params = BTreeMap::new();
    let canonical_request = SigV4Signer::canonical_request(
        method.as_str(),
        canonical_uri,
        &query_params,
        &headers,
        &payload_hash,
    );
    let canonical_req_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_req_hash}");

    let k_date = hmac_sha256(
        format!("AWS4{}", cfg.minio_secret_key).as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let auth_header = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={}",
        cfg.minio_access_key, scope, signature
    );

    let url = format!("{}{}", cfg.minio_base_url(), canonical_uri);
    let resp = client
        .request(method, &url)
        .header("Host", &host_header)
        .header("x-amz-content-sha256", &payload_hash)
        .header("x-amz-date", &amz_date)
        .header("Authorization", auth_header)
        .body(body.to_vec())
        .send()
        .await
        .map_err(|e| RusmitError::new(ErrorKind::NetworkIo, format!("MinIO request: {e}")))?;

    let status = resp.status();
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| RusmitError::new(ErrorKind::NetworkIo, format!("MinIO body: {e}")))?
        .to_vec();
    Ok((status, bytes))
}

/// Smoke 3: Verifies MinIO `/minio/health/live` == 200 and performs a SigV4-signed
/// bucket create + `PUT`/`GET`/`DELETE` object + bucket teardown roundtrip.
pub async fn smoke_minio_s3_health_and_sigv4(cfg: &DockerTestbedConfig) -> RusmitResult<()> {
    let client = build_no_proxy_http_client()?;

    let health_url = format!("{}/minio/health/live", cfg.minio_base_url());
    let health = client
        .get(&health_url)
        .send()
        .await
        .map_err(|e| RusmitError::new(ErrorKind::NetworkIo, format!("MinIO health: {e}")))?;
    if health.status() != StatusCode::OK {
        return Err(RusmitError::new(
            ErrorKind::NetworkIo,
            format!("MinIO /minio/health/live returned {}", health.status()),
        ));
    }

    let bucket = format!("rusmit-smoke-{}", Uuid::new_v4().simple());
    let bucket_uri = format!("/{bucket}");
    let object_uri = format!("/{bucket}/hello.txt");
    let payload = b"rusmit-minio-sigv4-roundtrip";

    let (status, body) = send_sigv4_request(&client, cfg, Method::PUT, &bucket_uri, b"").await?;
    if status != StatusCode::OK && status != StatusCode::CONFLICT {
        return Err(RusmitError::new(
            ErrorKind::NetworkIo,
            format!(
                "MinIO create bucket returned {status}: {}",
                String::from_utf8_lossy(&body)
            ),
        ));
    }

    let result = async {
        let (put_status, put_body) =
            send_sigv4_request(&client, cfg, Method::PUT, &object_uri, payload).await?;
        if put_status != StatusCode::OK {
            return Err(RusmitError::new(
                ErrorKind::NetworkIo,
                format!(
                    "MinIO PUT object returned {put_status}: {}",
                    String::from_utf8_lossy(&put_body)
                ),
            ));
        }

        let (get_status, get_body) =
            send_sigv4_request(&client, cfg, Method::GET, &object_uri, b"").await?;
        if get_status != StatusCode::OK || get_body.as_slice() != payload {
            return Err(RusmitError::new(
                ErrorKind::MalformedResponse,
                format!("MinIO GET mismatch (status {get_status})"),
            ));
        }
        Ok(())
    }
    .await;

    let (del_obj_status, _) =
        send_sigv4_request(&client, cfg, Method::DELETE, &object_uri, b"").await?;
    let (del_bkt_status, _) =
        send_sigv4_request(&client, cfg, Method::DELETE, &bucket_uri, b"").await?;

    result?;
    if !del_obj_status.is_success() && del_obj_status != StatusCode::NOT_FOUND {
        return Err(RusmitError::new(
            ErrorKind::NetworkIo,
            format!("MinIO DELETE object cleanup returned {del_obj_status}"),
        ));
    }
    if !del_bkt_status.is_success() && del_bkt_status != StatusCode::NOT_FOUND {
        return Err(RusmitError::new(
            ErrorKind::NetworkIo,
            format!("MinIO DELETE bucket cleanup returned {del_bkt_status}"),
        ));
    }
    Ok(())
}

fn validate_webdav_multistatus_xml(prop_xml: &str) -> RusmitResult<()> {
    let mut xml = XmlReader::from_str(prop_xml);
    let mut saw_multistatus = false;
    let mut saw_response = false;
    loop {
        match xml.read_event() {
            Ok(Event::Start(e) | Event::Empty(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                if name.eq_ignore_ascii_case("multistatus") {
                    saw_multistatus = true;
                } else if name.eq_ignore_ascii_case("response") {
                    saw_response = true;
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(RusmitError::malformed_response(format!(
                    "WebDAV PROPFIND XML parse failed: {e}"
                )));
            }
            _ => {}
        }
    }
    if !saw_multistatus || !saw_response {
        return Err(RusmitError::malformed_response(
            "WebDAV PROPFIND 207 missing multistatus/response elements",
        ));
    }
    Ok(())
}

async fn verify_webdav_capabilities(
    client: &Client,
    dav_root: &str,
    auth_header: &str,
) -> RusmitResult<()> {
    let opt_resp = client
        .request(Method::OPTIONS, dav_root)
        .header("Authorization", auth_header)
        .send()
        .await
        .map_err(|e| RusmitError::new(ErrorKind::NetworkIo, format!("WebDAV OPTIONS: {e}")))?;
    if !opt_resp.status().is_success() {
        return Err(RusmitError::new(
            ErrorKind::NetworkIo,
            format!("WebDAV OPTIONS returned {}", opt_resp.status()),
        ));
    }
    let dav_cap = opt_resp
        .headers()
        .get("DAV")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !dav_cap.contains('1') || !dav_cap.contains('2') {
        return Err(RusmitError::malformed_response(format!(
            "WebDAV OPTIONS missing DAV 1,2 capability header: '{dav_cap}'"
        )));
    }

    let propfind_method = Method::from_bytes(b"PROPFIND").expect("valid PROPFIND method");
    let (depth_key, depth_val) = WebDavConnection::depth_header(WebDavDepth::One);
    let prop_resp = client
        .request(propfind_method, dav_root)
        .header("Authorization", auth_header)
        .header(depth_key, depth_val)
        .send()
        .await
        .map_err(|e| RusmitError::new(ErrorKind::NetworkIo, format!("WebDAV PROPFIND: {e}")))?;
    if prop_resp.status() != StatusCode::MULTI_STATUS {
        return Err(RusmitError::malformed_response(format!(
            "WebDAV PROPFIND expected 207 Multi-Status, got {}",
            prop_resp.status()
        )));
    }
    let prop_xml = prop_resp
        .text()
        .await
        .map_err(|e| RusmitError::new(ErrorKind::NetworkIo, format!("WebDAV XML body: {e}")))?;
    validate_webdav_multistatus_xml(&prop_xml)
}

/// Smoke 4: Verifies Apache `mod_dav` WebDAV `OPTIONS`, `PROPFIND` (207 XML parsed with
/// `quick-xml`), `PUT`, `GET`, and `DELETE` teardown.
pub async fn smoke_webdav_propfind_and_roundtrip(cfg: &DockerTestbedConfig) -> RusmitResult<()> {
    let client = build_no_proxy_http_client()?;
    let auth_token = BASE64.encode(format!("{}:{}", cfg.webdav_user, cfg.webdav_pass));
    let auth_header = format!("Basic {auth_token}");
    let dav_root = format!("{}/dav/", cfg.webdav_base_url());

    verify_webdav_capabilities(&client, &dav_root, &auth_header).await?;

    let file_url = format!("{}/dav/smoke-{}.txt", cfg.webdav_base_url(), Uuid::new_v4());
    let payload = b"rusmit-webdav-smoke";

    let roundtrip = async {
        let put_resp = client
            .put(&file_url)
            .header("Authorization", &auth_header)
            .body(payload.to_vec())
            .send()
            .await
            .map_err(|e| RusmitError::new(ErrorKind::NetworkIo, format!("WebDAV PUT: {e}")))?;
        if !put_resp.status().is_success() {
            return Err(RusmitError::new(
                ErrorKind::NetworkIo,
                format!("WebDAV PUT returned {}", put_resp.status()),
            ));
        }

        let get_resp = client
            .get(&file_url)
            .header("Authorization", &auth_header)
            .send()
            .await
            .map_err(|e| RusmitError::new(ErrorKind::NetworkIo, format!("WebDAV GET: {e}")))?;
        if get_resp.status() != StatusCode::OK {
            return Err(RusmitError::new(
                ErrorKind::NetworkIo,
                format!("WebDAV GET returned {}", get_resp.status()),
            ));
        }
        let body = get_resp
            .bytes()
            .await
            .map_err(|e| RusmitError::new(ErrorKind::NetworkIo, format!("WebDAV GET body: {e}")))?;
        if body.as_ref() != payload {
            return Err(RusmitError::malformed_response(
                "WebDAV GET payload mismatch",
            ));
        }
        Ok(())
    }
    .await;

    let del_resp = client
        .delete(&file_url)
        .header("Authorization", &auth_header)
        .send()
        .await
        .map_err(|e| RusmitError::new(ErrorKind::NetworkIo, format!("WebDAV DELETE: {e}")))?;

    roundtrip?;
    if !del_resp.status().is_success() && del_resp.status() != StatusCode::NOT_FOUND {
        return Err(RusmitError::new(
            ErrorKind::NetworkIo,
            format!("WebDAV DELETE cleanup returned {}", del_resp.status()),
        ));
    }
    Ok(())
}

struct AzuriteRequest<'a> {
    method: Method,
    path: &'a str,
    query: &'a [(&'a str, &'a str)],
    extra_x_ms: &'a [(&'a str, &'a str)],
    body: &'a [u8],
}

async fn send_azurite_request(
    client: &Client,
    cfg: &DockerTestbedConfig,
    spec: AzuriteRequest<'_>,
) -> RusmitResult<(StatusCode, Vec<u8>)> {
    let ms_date = Utc::now().format("%a, %d %b %Y %H:%M:%S GMT").to_string();
    let ms_version = "2021-08-06";
    let content_length_str = if spec.body.is_empty() {
        String::new()
    } else {
        spec.body.len().to_string()
    };

    let mut x_ms_headers: Vec<(&str, &str)> = vec![
        ("x-ms-date", ms_date.as_str()),
        ("x-ms-version", ms_version),
    ];
    x_ms_headers.extend_from_slice(spec.extra_x_ms);
    let canonical_headers = AzureConnection::canonicalize_x_ms_headers(&x_ms_headers);

    let mut canonical_resource = format!(
        "/{}/{}{}",
        cfg.azurite_account, cfg.azurite_account, spec.path
    );
    if !spec.query.is_empty() {
        let mut sorted_q = BTreeMap::new();
        for (k, v) in spec.query {
            sorted_q.insert(k.to_ascii_lowercase(), *v);
        }
        for (k, v) in sorted_q {
            canonical_resource.push_str(&format!("\n{k}:{v}"));
        }
    }

    let string_to_sign = format!(
        "{}\n\n\n{}\n\n\n\n\n\n\n\n\n{}\n{}",
        spec.method.as_str(),
        content_length_str,
        canonical_headers,
        canonical_resource
    );

    let key_bytes = BASE64
        .decode(&cfg.azurite_key)
        .map_err(|e| RusmitError::configuration_invalid(format!("bad Azurite key: {e}")))?;
    let sig = BASE64.encode(hmac_sha256(&key_bytes, string_to_sign.as_bytes()));
    let auth_header = format!("SharedKey {}:{sig}", cfg.azurite_account);

    let mut url = format!(
        "{}/{}{}",
        cfg.azurite_base_url(),
        cfg.azurite_account,
        spec.path
    );
    if !spec.query.is_empty() {
        let qs = spec
            .query
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&");
        url.push('?');
        url.push_str(&qs);
    }

    let mut req = client
        .request(spec.method, &url)
        .header("x-ms-date", &ms_date)
        .header("x-ms-version", ms_version)
        .header("Authorization", auth_header);
    for (k, v) in spec.extra_x_ms {
        req = req.header(*k, *v);
    }
    let resp = req
        .body(spec.body.to_vec())
        .send()
        .await
        .map_err(|e| RusmitError::new(ErrorKind::NetworkIo, format!("Azurite request: {e}")))?;
    let status = resp.status();
    let resp_bytes = resp
        .bytes()
        .await
        .map_err(|e| RusmitError::new(ErrorKind::NetworkIo, format!("Azurite body: {e}")))?
        .to_vec();
    Ok((status, resp_bytes))
}

async fn verify_azurite_put_get_blob(
    client: &Client,
    cfg: &DockerTestbedConfig,
    blob_path: &str,
    payload: &[u8],
) -> RusmitResult<()> {
    let (p_status, p_body) = send_azurite_request(
        client,
        cfg,
        AzuriteRequest {
            method: Method::PUT,
            path: blob_path,
            query: &[],
            extra_x_ms: &[("x-ms-blob-type", "BlockBlob")],
            body: payload,
        },
    )
    .await?;
    if p_status != StatusCode::CREATED {
        return Err(RusmitError::new(
            ErrorKind::NetworkIo,
            format!(
                "Azurite PUT blob returned {p_status}: {}",
                String::from_utf8_lossy(&p_body)
            ),
        ));
    }

    let (g_status, g_body) = send_azurite_request(
        client,
        cfg,
        AzuriteRequest {
            method: Method::GET,
            path: blob_path,
            query: &[],
            extra_x_ms: &[],
            body: b"",
        },
    )
    .await?;
    if g_status != StatusCode::OK || g_body.as_slice() != payload {
        return Err(RusmitError::malformed_response(format!(
            "Azurite GET blob mismatch (status {g_status})"
        )));
    }
    Ok(())
}

/// Smoke 5: Connects to Azurite (`127.0.0.1:10000`), executes SharedKey-signed
/// container `PUT` + blob `PUT` + `GET` + container `DELETE` teardown.
pub async fn smoke_azurite_blob_roundtrip(cfg: &DockerTestbedConfig) -> RusmitResult<()> {
    let client = build_no_proxy_http_client()?;
    let container = format!("smoke-{}", Uuid::new_v4().simple());
    AzureShareParser::validate_container_name(&container)?;

    let container_path = format!("/{container}");
    let blob_path = format!("/{container}/hello.txt");
    let payload = b"rusmit-azurite-sharedkey-roundtrip";

    let (c_status, c_body) = send_azurite_request(
        &client,
        cfg,
        AzuriteRequest {
            method: Method::PUT,
            path: &container_path,
            query: &[("restype", "container")],
            extra_x_ms: &[],
            body: b"",
        },
    )
    .await?;
    if c_status != StatusCode::CREATED && c_status != StatusCode::CONFLICT {
        return Err(RusmitError::new(
            ErrorKind::NetworkIo,
            format!(
                "Azurite create container returned {c_status}: {}",
                String::from_utf8_lossy(&c_body)
            ),
        ));
    }

    let roundtrip = verify_azurite_put_get_blob(&client, cfg, &blob_path, payload).await;

    let _ = send_azurite_request(
        &client,
        cfg,
        AzuriteRequest {
            method: Method::DELETE,
            path: &blob_path,
            query: &[],
            extra_x_ms: &[],
            body: b"",
        },
    )
    .await?;
    let (dc_status, _) = send_azurite_request(
        &client,
        cfg,
        AzuriteRequest {
            method: Method::DELETE,
            path: &container_path,
            query: &[("restype", "container")],
            extra_x_ms: &[],
            body: b"",
        },
    )
    .await?;

    roundtrip?;
    if !dc_status.is_success() && dc_status != StatusCode::NOT_FOUND {
        return Err(RusmitError::new(
            ErrorKind::NetworkIo,
            format!("Azurite DELETE container cleanup returned {dc_status}"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn docker_testbed_endpoints_serialization_and_ssh_framing() {
        let cfg = DockerTestbed::from_env_or_default();
        assert_eq!(cfg.host, "127.0.0.1");
        assert_eq!(cfg.sftp_addr(), "127.0.0.1:2222");
        assert_eq!(cfg.ftps_addr(), "127.0.0.1:2121");
        assert_eq!(cfg.minio_endpoint(), "http://127.0.0.1:9000");
        assert_eq!(cfg.minio_base_url(), "http://127.0.0.1:9000");
        assert_eq!(cfg.webdav_endpoint(), "http://127.0.0.1:8080");
        assert_eq!(cfg.webdav_base_url(), "http://127.0.0.1:8080");
        assert_eq!(cfg.azurite_base_url(), "http://127.0.0.1:10000");
        assert_eq!(
            cfg.azurite_blob_endpoint(),
            format!("http://127.0.0.1:10000/{DEFAULT_AZURITE_ACCOUNT}")
        );

        let encoded = serde_json::to_string(&cfg).expect("serialize DockerTestbed");
        let decoded: DockerTestbed = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded, cfg);

        let pkt = build_ssh_kexinit_packet();
        assert_eq!(pkt.len() % 8, 0);
        let pkt_len = u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]) as usize;
        assert_eq!(pkt_len + 4, pkt.len());
        assert!(pkt[4] >= 4);
        assert_eq!(pkt[5], 20);
    }

    #[test]
    fn tls_trust_policy_verifier_and_webdav_xml_parser_unit_checks() {
        let missing = PathBuf::from("/tmp/rusmit_nonexistent_ftps_cert_000.pem");
        assert_eq!(
            load_ftps_trust_policy(&missing).expect("missing cert falls back"),
            TlsTrustPolicy::InsecureTestbedOnly
        );

        let empty_pem = std::env::temp_dir().join(format!("empty_cert_{}.pem", Uuid::new_v4()));
        std::fs::write(&empty_pem, b"# no certs here\n").expect("write empty pem");
        let empty_err = load_ftps_trust_policy(&empty_pem).expect_err("empty PEM must fail");
        let _ = std::fs::remove_file(&empty_pem);
        assert_eq!(empty_err.kind, ErrorKind::ConfigurationInvalid);

        let cfg = DockerTestbed::from_env_or_default();
        if cfg.ftps_cert_path.is_file() {
            let pinned = load_ftps_trust_policy(&cfg.ftps_cert_path).expect("load real PEM");
            assert!(matches!(pinned, TlsTrustPolicy::AllowFingerprint { .. }));
        }

        let dummy_der = CertificateDer::from(vec![1u8, 2, 3, 4]);
        let fp = hex::encode(Sha256::digest(dummy_der.as_ref()));
        let verifier = PinnedTlsVerifier {
            policy: TlsTrustPolicy::allow_fingerprint(fp),
        };
        let sname = ServerName::try_from("127.0.0.1").expect("server name");
        assert!(
            verifier
                .verify_server_cert(&dummy_der, &[], &sname, &[], UnixTime::now())
                .is_ok()
        );
        let wrong_der = CertificateDer::from(vec![9u8, 9, 9]);
        assert!(
            verifier
                .verify_server_cert(&wrong_der, &[], &sname, &[], UnixTime::now())
                .is_err()
        );
        assert!(!verifier.supported_verify_schemes().is_empty());

        assert!(
            validate_webdav_multistatus_xml(
                "<D:multistatus xmlns:D=\"DAV:\"><D:response/></D:multistatus>"
            )
            .is_ok()
        );
        assert!(validate_webdav_multistatus_xml("<D:multistatus/>").is_err());
    }

    #[tokio::test]
    async fn no_proxy_http_client_and_ftp_reply_framing_roundtrip() {
        let mut single = TokioBufReader::new(&b"220 Welcome ready\r\n"[..]);
        let (code, text) = read_ftp_reply(&mut single).await.expect("single reply");
        assert_eq!(code, 220);
        assert!(text.contains("Welcome"));

        let mut multi = TokioBufReader::new(&b"211-Features:\r\n UTF8\r\n PASV\r\n211 End\r\n"[..]);
        let (mcode, mtext) = read_ftp_reply(&mut multi).await.expect("multiline reply");
        assert_eq!(mcode, 211);
        assert!(mtext.contains("PASV") && mtext.contains("211 End"));

        let mut truncated = TokioBufReader::new(&b"22"[..]);
        let terr = read_ftp_reply(&mut truncated)
            .await
            .expect_err("truncated reply");
        assert_eq!(terr.kind, ErrorKind::MalformedResponse);

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut req_buf = [0u8; 256];
                let _ = sock.read(&mut req_buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            }
        });
        let client = build_no_proxy_http_client().expect("build no-proxy client");
        let resp = client
            .get(format!("http://{addr}/health"))
            .send()
            .await
            .expect("loopback HTTP request succeeds");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.text().await.expect("body"), "ok");
        let _ = srv.await;
    }
}
