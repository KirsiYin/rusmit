use crate::connection::{
    ConnectionCredentials, ConnectionOptions, FxpCapable, ProgressCallback, RemoteConnection,
    StreamingRemoteConnection, TransferRequest, escape_public_url_path,
};
use crate::ftp_parsers::{FtpDialect, FtpListingParserRegistry, MlsxParser};
use crate::protocol::{ProtocolFamily, ProtocolKind};
use async_trait::async_trait;
use rusmit_core::{
    CancellationToken, DeadlinePolicy, EncodingDetector, ErrorKind, ProgressSnapshot, RusmitError,
    RusmitResult, TlsTrustPolicy, TranscriptDirection, TranscriptSink, build_rustls_client_config,
    run_with_cancel_and_timeout,
};
use rusmit_vfs::{FilePermissions, NodeKind, VfsNode, VfsPath};
use rustls::ClientConfig;
use rustls::client::Resumption;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf,
};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FtpEndpoint {
    pub host: String,
    pub port: u16,
}

pub fn parse_pasv_response(line: &str) -> RusmitResult<FtpEndpoint> {
    let start = line
        .find('(')
        .ok_or_else(|| RusmitError::malformed_response("missing '(' in PASV response"))?;
    let end = line[start + 1..]
        .find(')')
        .ok_or_else(|| RusmitError::malformed_response("missing ')' in PASV response"))?;
    let nums: Vec<u16> = line[start + 1..start + 1 + end]
        .split(',')
        .map(|s| s.trim().parse::<u16>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| RusmitError::malformed_response("invalid integer in PASV tuple"))?;
    if nums.len() != 6 || nums.iter().any(|&n| n > 255) {
        return Err(RusmitError::malformed_response(
            "PASV response must contain 6 octets",
        ));
    }
    let host = format!("{}.{}.{}.{}", nums[0], nums[1], nums[2], nums[3]);
    let port = (nums[4] << 8) | nums[5];
    Ok(FtpEndpoint { host, port })
}

pub fn parse_epsv_response(line: &str, control_host: &str) -> RusmitResult<FtpEndpoint> {
    let start = line
        .find('(')
        .ok_or_else(|| RusmitError::malformed_response("missing '(' in EPSV response"))?;
    let end = line[start + 1..]
        .find(')')
        .ok_or_else(|| RusmitError::malformed_response("missing ')' in EPSV response"))?;
    let inner = &line[start + 1..start + 1 + end];
    let parts: Vec<&str> = inner.split('|').collect();
    if parts.len() != 5 {
        return Err(RusmitError::malformed_response(
            "EPSV response must match (|||port|)",
        ));
    }
    let port = parts[3]
        .parse::<u16>()
        .map_err(|_| RusmitError::malformed_response("invalid port in EPSV response"))?;
    Ok(FtpEndpoint {
        host: control_host.to_string(),
        port,
    })
}

fn is_rfc1918_ip(host: &str) -> bool {
    let Ok(ip) = host.parse::<Ipv4Addr>() else {
        return false;
    };
    let octets = ip.octets();
    octets[0] == 10
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 168)
}

fn is_loopback_host(host: &str) -> bool {
    host == "localhost"
        || host
            .parse::<Ipv4Addr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
        || host == "::1"
}

fn resolve_pasv_host(pasv_host: &str, control_host: &str) -> String {
    if pasv_host == "0.0.0.0" {
        return control_host.to_string();
    }
    if is_rfc1918_ip(pasv_host) && (is_loopback_host(control_host) || !is_rfc1918_ip(control_host))
    {
        return control_host.to_string();
    }
    pasv_host.to_string()
}

fn format_port_command(host: &str, port: u16) -> RusmitResult<String> {
    let ip: Ipv4Addr = if host.eq_ignore_ascii_case("localhost") {
        Ipv4Addr::LOCALHOST
    } else {
        host.parse().map_err(|_| {
            RusmitError::configuration_invalid(format!(
                "PORT command requires IPv4 address, got '{host}'"
            ))
        })?
    };
    let [a, b, c, d] = ip.octets();
    let p1 = port >> 8;
    let p2 = port & 0xff;
    Ok(format!("PORT {a},{b},{c},{d},{p1},{p2}"))
}

enum FtpStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for FtpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for FtpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx),
        }
    }
}

struct FtpCapabilities {
    utf8: bool,
    mlsd: bool,
    rest_stream: bool,
    size: bool,
    mdtm: bool,
    epsv: bool,
    raw_features: HashSet<String>,
}

impl Default for FtpCapabilities {
    fn default() -> Self {
        Self {
            utf8: false,
            mlsd: false,
            rest_stream: false,
            size: false,
            mdtm: false,
            epsv: true,
            raw_features: HashSet::new(),
        }
    }
}

struct FtpSession {
    reader: BufReader<FtpStream>,
    host: String,
    server_name: ServerName<'static>,
    tls_config: Option<Arc<ClientConfig>>,
    prot_p: bool,
    caps: FtpCapabilities,
    syst: Option<String>,
    dialect: FtpDialect,
    current_dir: VfsPath,
    deadline_policy: DeadlinePolicy,
    transcript: Option<TranscriptSink>,
}

impl FtpSession {
    fn log_transcript(&self, dir: TranscriptDirection, line: &str) {
        if let Some(sink) = &self.transcript {
            sink.append(dir, line.trim_end_matches(['\r', '\n']));
        }
    }

    async fn read_reply_raw(&mut self, cancel: &CancellationToken) -> RusmitResult<(u16, String)> {
        let timeout = self.deadline_policy.io_timeout;
        let reader = &mut self.reader;
        let transcript = &self.transcript;

        let (code, text) = run_with_cancel_and_timeout(cancel, timeout, async {
            let mut first_bytes = Vec::new();
            let n = reader.read_until(b'\n', &mut first_bytes).await?;
            if n == 0 {
                return Err(RusmitError::network_io(
                    "FTP control connection closed by peer",
                ));
            }
            let first_line = String::from_utf8_lossy(&first_bytes).into_owned();
            if let Some(sink) = transcript {
                sink.append(
                    TranscriptDirection::Incoming,
                    first_line.trim_end_matches(['\r', '\n']),
                );
            }
            let trimmed = first_line.trim_end_matches(['\r', '\n']);
            if trimmed.len() < 3 || !trimmed.as_bytes()[..3].iter().all(|b| b.is_ascii_digit()) {
                return Err(RusmitError::malformed_response(format!(
                    "malformed FTP reply line: '{trimmed}'"
                )));
            }
            let code: u16 = trimmed[..3].parse().map_err(|_| {
                RusmitError::malformed_response(format!("bad FTP reply code in '{trimmed}'"))
            })?;

            let mut full = trimmed.to_string();
            if trimmed.as_bytes().get(3) == Some(&b'-') {
                let end_prefix = format!("{code:03} ");
                loop {
                    let mut next_bytes = Vec::new();
                    let m = reader.read_until(b'\n', &mut next_bytes).await?;
                    if m == 0 {
                        return Err(RusmitError::malformed_response(
                            "unexpected EOF in multiline FTP reply",
                        ));
                    }
                    let next_line = String::from_utf8_lossy(&next_bytes).into_owned();
                    if let Some(sink) = transcript {
                        sink.append(
                            TranscriptDirection::Incoming,
                            next_line.trim_end_matches(['\r', '\n']),
                        );
                    }
                    let next_trimmed = next_line.trim_end_matches(['\r', '\n']);
                    full.push('\n');
                    full.push_str(next_trimmed);
                    if next_trimmed.starts_with(&end_prefix) {
                        break;
                    }
                }
            }

            Ok((code, full))
        })
        .await?;

        Ok((code, text))
    }

    async fn send_raw_line(&mut self, cmd: &str, cancel: &CancellationToken) -> RusmitResult<()> {
        if cmd.contains('\0') || cmd.contains('\r') || cmd.contains('\n') {
            return Err(RusmitError::invalid_path(
                "FTP command contains NUL or CR/LF characters",
            ));
        }
        self.log_transcript(TranscriptDirection::Outgoing, cmd);
        let timeout = self.deadline_policy.io_timeout;
        let stream = self.reader.get_mut();
        run_with_cancel_and_timeout(cancel, timeout, async {
            stream.write_all(cmd.as_bytes()).await?;
            stream.write_all(b"\r\n").await?;
            stream.flush().await?;
            Ok(())
        })
        .await
    }

    async fn command(
        &mut self,
        cmd: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<(u16, String)> {
        self.send_raw_line(cmd, cancel).await?;
        self.read_reply_raw(cancel).await
    }

    fn map_reply_error(code: u16, reply: &str, context: &str) -> RusmitError {
        let lower = reply.to_ascii_lowercase();
        let kind = match code {
            530 | 332 | 532 => ErrorKind::AuthenticationFailed,
            534..=536 => ErrorKind::TlsUntrusted,
            552 | 452 => ErrorKind::QuotaExceeded,
            553 => ErrorKind::InvalidPath,
            421 | 425 | 426 | 450 | 451 => ErrorKind::NetworkIo,
            550 => {
                if lower.contains("permission") || lower.contains("denied") {
                    ErrorKind::PermissionDenied
                } else if lower.contains("exists") {
                    ErrorKind::AlreadyExists
                } else {
                    ErrorKind::NotFound
                }
            }
            500 | 501 | 502 | 504 => ErrorKind::UnsupportedOperation,
            _ => ErrorKind::NetworkIo,
        };
        RusmitError::new(kind, format!("{context}: {reply}"))
            .with_protocol_code(format!("FTP_{code}"))
    }

    async fn open_passive_tcp(&mut self, cancel: &CancellationToken) -> RusmitResult<TcpStream> {
        let endpoint = if self.caps.epsv {
            let (code, reply) = self.command("EPSV", cancel).await?;
            if code == 229 {
                let ep = parse_epsv_response(&reply, &self.host)?;
                if ep.port == 0 {
                    return Err(RusmitError::malformed_response("EPSV returned port 0"));
                }
                ep
            } else if matches!(code, 500 | 502 | 522) {
                self.caps.epsv = false;
                self.open_pasv_endpoint(cancel).await?
            } else {
                return Err(Self::map_reply_error(code, &reply, "EPSV failed"));
            }
        } else {
            self.open_pasv_endpoint(cancel).await?
        };

        let connect_timeout = self.deadline_policy.connect_timeout;
        let addr = format!("{}:{}", endpoint.host, endpoint.port);
        run_with_cancel_and_timeout(cancel, connect_timeout, async {
            TcpStream::connect(&addr)
                .await
                .map_err(|e| RusmitError::network_io(format!("FTP data connect to {addr}: {e}")))
        })
        .await
    }

    async fn start_data_command_with_code(
        &mut self,
        cmd: &str,
        rest_offset: Option<u64>,
        cancel: &CancellationToken,
    ) -> Result<FtpStream, (Option<u16>, RusmitError)> {
        let tcp = self.open_passive_tcp(cancel).await.map_err(|e| (None, e))?;

        if let Some(offset) = rest_offset.filter(|&o| o > 0) {
            let (rc, rr) = self
                .command(&format!("REST {offset}"), cancel)
                .await
                .map_err(|e| (None, e))?;
            if rc != 350 {
                return Err((Some(rc), Self::map_reply_error(rc, &rr, "REST failed")));
            }
        }

        self.send_raw_line(cmd, cancel)
            .await
            .map_err(|e| (None, e))?;

        if !self.prot_p {
            let (code, reply) = self.read_reply_raw(cancel).await.map_err(|e| (None, e))?;
            if code != 150 && code != 125 {
                return Err((Some(code), Self::map_reply_error(code, &reply, cmd)));
            }
            return Ok(FtpStream::Plain(tcp));
        }

        let cfg = self.tls_config.clone().ok_or_else(|| {
            (
                None,
                RusmitError::tls_untrusted("PROT P active without TLS configuration"),
            )
        })?;
        let connector = TlsConnector::from(cfg);
        let server_name = self.server_name.clone();
        let connect_timeout = self.deadline_policy.connect_timeout;

        let reply_fut = async {
            let (code, reply) = self.read_reply_raw(cancel).await.map_err(|e| (None, e))?;
            if code != 150 && code != 125 {
                return Err((Some(code), Self::map_reply_error(code, &reply, cmd)));
            }
            Ok(())
        };

        let tls_fut = async {
            let tls = run_with_cancel_and_timeout(cancel, connect_timeout, async {
                connector
                    .connect(server_name, tcp)
                    .await
                    .map_err(|e| RusmitError::tls_untrusted(format!("FTPS data TLS failed: {e}")))
            })
            .await
            .map_err(|e| (None, e))?;
            Ok(FtpStream::Tls(Box::new(tls)))
        };

        match tokio::try_join!(reply_fut, tls_fut) {
            Ok(((), stream)) => Ok(stream),
            Err((code_opt, err)) => {
                if err.kind == ErrorKind::Cancelled {
                    self.abort_transfer_and_drain().await;
                }
                Err((code_opt, err))
            }
        }
    }

    async fn start_data_command(
        &mut self,
        cmd: &str,
        rest_offset: Option<u64>,
        cancel: &CancellationToken,
    ) -> RusmitResult<FtpStream> {
        self.start_data_command_with_code(cmd, rest_offset, cancel)
            .await
            .map_err(|(_, e)| e)
    }

    async fn open_pasv_endpoint(
        &mut self,
        cancel: &CancellationToken,
    ) -> RusmitResult<FtpEndpoint> {
        let (code, reply) = self.command("PASV", cancel).await?;
        if code != 227 {
            return Err(Self::map_reply_error(code, &reply, "PASV failed"));
        }
        let mut ep = parse_pasv_response(&reply)?;
        if ep.port == 0 {
            return Err(RusmitError::malformed_response("PASV returned port 0"));
        }
        ep.host = resolve_pasv_host(&ep.host, &self.host);
        Ok(ep)
    }

    async fn abort_transfer_and_drain(&mut self) {
        let short = CancellationToken::new();
        let _ = run_with_cancel_and_timeout(&short, Duration::from_millis(1000), async {
            self.send_raw_line("ABOR", &short).await?;
            if let Ok((first_code, _)) = self.read_reply_raw(&short).await {
                let drain_timeout = if first_code == 426 {
                    Duration::from_millis(500)
                } else {
                    Duration::from_millis(100)
                };
                let drain_tok = CancellationToken::new();
                let _ = run_with_cancel_and_timeout(&drain_tok, drain_timeout, async {
                    let _ = self.read_reply_raw(&drain_tok).await;
                    Ok(())
                })
                .await;
            }
            Ok(())
        })
        .await;
    }

    async fn open_listing_data_stream(
        &mut self,
        dialect_override: Option<FtpDialect>,
        cancel: &CancellationToken,
    ) -> RusmitResult<(FtpStream, Option<FtpDialect>)> {
        let list_cmd =
            if self.caps.mlsd && matches!(dialect_override, None | Some(FtpDialect::Mlsx)) {
                "MLSD"
            } else {
                "LIST -a"
            };

        match self
            .start_data_command_with_code(list_cmd, None, cancel)
            .await
        {
            Ok(s) => {
                let eff = if list_cmd == "MLSD" {
                    Some(FtpDialect::Mlsx)
                } else {
                    dialect_override
                };
                Ok((s, eff))
            }
            Err((Some(code), _))
                if list_cmd == "LIST -a" && matches!(code, 500 | 501 | 502 | 550) =>
            {
                match self
                    .start_data_command_with_code("LIST", None, cancel)
                    .await
                {
                    Ok(s) => Ok((s, dialect_override)),
                    Err((Some(500 | 502), _)) => {
                        let s = self.start_data_command("NLST", None, cancel).await?;
                        Ok((s, Some(FtpDialect::Nlst)))
                    }
                    Err((_, e2)) => Err(e2),
                }
            }
            Err((_, err)) => Err(err),
        }
    }

    async fn list_dir_inner(
        &mut self,
        path: &VfsPath,
        dialect_override: Option<FtpDialect>,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<VfsNode>> {
        let prev_dir = self.current_dir.clone();
        if path != &prev_dir {
            let (code, reply) = self
                .command(&format!("CWD {}", path.as_str()), cancel)
                .await?;
            if code != 250 {
                return Err(Self::map_reply_error(code, &reply, "CWD failed"));
            }
        }

        let res = async {
            let (mut data_stream, effective_dialect) = self
                .open_listing_data_stream(dialect_override, cancel)
                .await?;

            let raw_bytes = match self.read_all_data_stream(&mut data_stream, cancel).await {
                Ok(b) => b,
                Err(e) => {
                    drop(data_stream);
                    if e.kind == ErrorKind::Cancelled {
                        self.abort_transfer_and_drain().await;
                    }
                    return Err(e);
                }
            };
            drop(data_stream);

            let (fin_code, fin_reply) = match self.read_reply_raw(cancel).await {
                Ok(r) => r,
                Err(e) => {
                    if e.kind == ErrorKind::Cancelled {
                        self.abort_transfer_and_drain().await;
                    }
                    return Err(e);
                }
            };
            if fin_code != 226 && fin_code != 250 {
                return Err(Self::map_reply_error(
                    fin_code,
                    &fin_reply,
                    "directory listing completion failed",
                ));
            }

            let hint_charset = if self.caps.utf8 { Some("UTF-8") } else { None };
            let encoding = EncodingDetector::new(false);
            FtpListingParserRegistry::parse_listing_bytes(
                effective_dialect,
                self.syst.as_deref(),
                self.caps.mlsd,
                &raw_bytes,
                hint_charset,
                path,
                &encoding,
            )
        }
        .await;

        if path != &prev_dir {
            let _ = self
                .command(
                    &format!("CWD {}", prev_dir.as_str()),
                    &CancellationToken::new(),
                )
                .await;
        }
        res
    }

    async fn read_all_data_stream(
        &self,
        stream: &mut FtpStream,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = [0u8; 32 * 1024];
        loop {
            let timeout = self.deadline_policy.io_timeout;
            let n = match run_with_cancel_and_timeout(cancel, timeout, async {
                match stream.read(&mut buf).await {
                    Ok(n) => Ok(n),
                    Err(e)
                        if matches!(stream, FtpStream::Tls(_))
                            && e.kind() == std::io::ErrorKind::UnexpectedEof =>
                    {
                        Ok(0)
                    }
                    Err(e) => Err(RusmitError::from(e)),
                }
            })
            .await
            {
                Ok(n) => n,
                Err(e) => return Err(e),
            };
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        Ok(out)
    }

    async fn try_mlst_stat(
        &mut self,
        path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<Option<VfsNode>> {
        let (code, reply) = self
            .command(&format!("MLST {}", path.as_str()), cancel)
            .await?;
        if code == 550 {
            return Err(Self::map_reply_error(code, &reply, "MLST failed"));
        }
        if code != 250 {
            return Ok(None);
        }
        let parent = path.parent().unwrap_or_else(VfsPath::root);
        for line in reply.lines().skip(1) {
            let trimmed = line.trim();
            if trimmed.starts_with("250 ") || trimmed.is_empty() || !line.starts_with(' ') {
                continue;
            }
            let Some((facts, _)) = trimmed.split_once(' ') else {
                continue;
            };
            if !facts.contains(';') || !facts.contains('=') {
                continue;
            }
            let file_name = path.file_name().unwrap_or(trimmed);
            let synthetic = format!("{facts} {file_name}");
            if let Ok(Some(mut node)) = MlsxParser.parse_mlst_fact_line(&synthetic, &parent) {
                node.path = path.clone();
                node.name = file_name.to_string();
                return Ok(Some(node));
            }
        }
        Ok(None)
    }

    async fn stat_inner(
        &mut self,
        path: &VfsPath,
        dialect_override: Option<FtpDialect>,
        cancel: &CancellationToken,
    ) -> RusmitResult<VfsNode> {
        if path.is_root() {
            let mut root = VfsNode::new("/", VfsPath::root(), NodeKind::Folder, 0);
            root.permissions.mode = Some(0o755);
            return Ok(root);
        }

        if self.caps.mlsd
            && let Some(node) = self.try_mlst_stat(path, cancel).await?
        {
            return Ok(node);
        }

        let parent = path.parent().unwrap_or_else(VfsPath::root);
        let target_name = path
            .file_name()
            .ok_or_else(|| RusmitError::invalid_path("cannot stat path without filename"))?;
        let entries = self
            .list_dir_inner(&parent, dialect_override, cancel)
            .await?;
        entries
            .into_iter()
            .find(|n| n.name == target_name)
            .ok_or_else(|| RusmitError::not_found(format!("FTP path not found: {path}")))
    }

    async fn delete_recursive_inner(
        &mut self,
        path: &VfsPath,
        dialect_override: Option<FtpDialect>,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("FTP delete cancelled"));
        }
        if path.is_root() {
            return Err(RusmitError::permission_denied(
                "cannot delete FTP root directory",
            ));
        }

        let node = self.stat_inner(path, dialect_override, cancel).await?;
        if node.kind.is_folder_like() {
            let children = self.list_dir_inner(path, dialect_override, cancel).await?;
            for child in children {
                let child_path = child.path;
                Box::pin(self.delete_recursive_inner(&child_path, dialect_override, cancel))
                    .await?;
            }
            let (code, reply) = self
                .command(&format!("RMD {}", path.as_str()), cancel)
                .await?;
            if code != 250 {
                return Err(Self::map_reply_error(code, &reply, "RMD failed"));
            }
        } else {
            let (code, reply) = self
                .command(&format!("DELE {}", path.as_str()), cancel)
                .await?;
            if code != 250 {
                return Err(Self::map_reply_error(code, &reply, "DELE failed"));
            }
        }
        Ok(())
    }
}

fn parse_pwd_response(reply: &str) -> Option<String> {
    let first_quote = reply.find('"')?;
    let mut chars = reply[first_quote + 1..].char_indices();
    let mut out = String::new();
    while let Some((_, ch)) = chars.next() {
        if ch == '"' {
            if let Some((_, next_ch)) = chars.clone().next() {
                if next_ch == '"' {
                    chars.next();
                    out.push('"');
                    continue;
                }
            }
            return Some(out);
        }
        out.push(ch);
    }
    None
}

fn parse_feat_reply(reply: &str) -> FtpCapabilities {
    let mut caps = FtpCapabilities::default();
    for line in reply.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("211") {
            continue;
        }
        let upper = trimmed.to_ascii_uppercase();
        if upper == "UTF8" {
            caps.utf8 = true;
        } else if upper.starts_with("MLST") || upper.starts_with("MLSD") {
            caps.mlsd = true;
        } else if upper == "REST STREAM" {
            caps.rest_stream = true;
        } else if upper == "SIZE" {
            caps.size = true;
        } else if upper == "MDTM" {
            caps.mdtm = true;
        }
        if !upper.is_empty() {
            caps.raw_features.insert(upper);
        }
    }
    caps
}

fn resolve_effective_trust_policy(
    creds: &ConnectionCredentials,
    options: &ConnectionOptions,
) -> TlsTrustPolicy {
    if !matches!(creds.trust_policy, TlsTrustPolicy::SystemRootsStrict) {
        return creds.trust_policy.clone();
    }
    if options.insecure_testbed {
        return TlsTrustPolicy::InsecureTestbedOnly;
    }
    if let Some(fp) = &options.pinned_fingerprint {
        return TlsTrustPolicy::allow_fingerprint(fp);
    }
    creds.trust_policy.clone()
}

pub struct FtpConnection {
    protocol: ProtocolKind,
    options: ConnectionOptions,
    dialect_override: Option<FtpDialect>,
    transcript: Option<TranscriptSink>,
    negotiated_dialect: Arc<RwLock<Option<FtpDialect>>>,
    session: Mutex<Option<FtpSession>>,
}

impl std::fmt::Debug for FtpConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FtpConnection")
            .field("protocol", &self.protocol)
            .field("options", &self.options)
            .field("dialect_override", &self.dialect_override)
            .finish()
    }
}

impl Default for FtpConnection {
    fn default() -> Self {
        Self::new(ProtocolKind::Ftp)
    }
}

impl FtpConnection {
    pub fn new(protocol: ProtocolKind) -> Self {
        Self {
            protocol,
            options: ConnectionOptions::default(),
            dialect_override: None,
            transcript: None,
            negotiated_dialect: Arc::new(RwLock::new(None)),
            session: Mutex::new(None),
        }
    }

    pub fn with_options(protocol: ProtocolKind, options: ConnectionOptions) -> Self {
        Self {
            protocol,
            options,
            dialect_override: None,
            transcript: None,
            negotiated_dialect: Arc::new(RwLock::new(None)),
            session: Mutex::new(None),
        }
    }

    pub fn with_transcript(mut self, transcript: TranscriptSink) -> Self {
        self.transcript = Some(transcript);
        self
    }

    pub fn set_transcript(&mut self, transcript: Option<TranscriptSink>) {
        self.transcript = transcript;
    }

    pub fn with_dialect_override(mut self, dialect: Option<FtpDialect>) -> Self {
        self.dialect_override = dialect;
        self
    }

    pub fn negotiated_dialect(&self) -> Option<FtpDialect> {
        self.negotiated_dialect.read().ok().and_then(|g| *g)
    }

    pub fn fxp_transfer(src: ProtocolKind, dst: ProtocolKind) -> RusmitResult<()> {
        if src.family() != ProtocolFamily::Ftp || dst.family() != ProtocolFamily::Ftp {
            return Err(RusmitError::unsupported(
                "FXP server-to-server transfer requires two FTP/FTPS endpoints",
            ));
        }
        Ok(())
    }

    async fn execute_fxp_command_pair(
        sess: &mut FtpSession,
        cmd: &str,
        label: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let (c1, r1) = sess.command(cmd, cancel).await?;
        if c1 != 150 && c1 != 125 {
            return Err(FtpSession::map_reply_error(
                c1,
                &r1,
                &format!("{label} failed"),
            ));
        }
        let (c2, r2) = sess.read_reply_raw(cancel).await?;
        if c2 != 226 && c2 != 250 {
            return Err(FtpSession::map_reply_error(
                c2,
                &r2,
                &format!("{label} completion failed"),
            ));
        }
        Ok(())
    }

    pub async fn fxp_transfer_between(
        src: &mut FtpConnection,
        src_path: &VfsPath,
        dest: &mut FtpConnection,
        dest_path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        Self::fxp_transfer(src.protocol(), dest.protocol())?;
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("FXP transfer cancelled"));
        }

        let mut src_guard = src.session.lock().await;
        let mut dest_guard = dest.session.lock().await;
        let src_sess = src_guard.as_mut().ok_or_else(|| {
            RusmitError::configuration_invalid("source FTP connection is not connected")
        })?;
        let dest_sess = dest_guard.as_mut().ok_or_else(|| {
            RusmitError::configuration_invalid("destination FTP connection is not connected")
        })?;

        let (sc, sr) = src_sess.command("TYPE I", cancel).await?;
        if sc >= 400 {
            return Err(FtpSession::map_reply_error(sc, &sr, "source TYPE I failed"));
        }
        let (dc, dr) = dest_sess.command("TYPE I", cancel).await?;
        if dc >= 400 {
            return Err(FtpSession::map_reply_error(dc, &dr, "dest TYPE I failed"));
        }

        let pasv_ep = dest_sess.open_pasv_endpoint(cancel).await?;
        let port_cmd = format_port_command(&pasv_ep.host, pasv_ep.port)?;
        let (pc, pr) = src_sess.command(&port_cmd, cancel).await?;
        if pc != 200 {
            return Err(FtpSession::map_reply_error(pc, &pr, "source PORT failed"));
        }

        let timeout = src_sess
            .deadline_policy
            .io_timeout
            .max(dest_sess.deadline_policy.io_timeout);
        let retr_cmd = format!("RETR {}", src_path.as_str());
        let stor_cmd = format!("STOR {}", dest_path.as_str());

        run_with_cancel_and_timeout(cancel, timeout, async {
            tokio::try_join!(
                Self::execute_fxp_command_pair(src_sess, &retr_cmd, "FXP RETR", cancel),
                Self::execute_fxp_command_pair(dest_sess, &stor_cmd, "FXP STOR", cancel),
            )?;
            Ok(())
        })
        .await?;

        if let Ok((213, size_reply)) = dest_sess
            .command(&format!("SIZE {}", dest_path.as_str()), cancel)
            .await
            && let Some(sz) = size_reply
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u64>().ok())
        {
            return Ok(sz);
        }
        Ok(0)
    }

    async fn establish_control_stream(
        &self,
        protocol: ProtocolKind,
        tcp: TcpStream,
        server_name: &ServerName<'static>,
        tls_config: &Option<Arc<ClientConfig>>,
        cancel: &CancellationToken,
    ) -> RusmitResult<FtpStream> {
        let connect_timeout = self.options.deadline_policy.connect_timeout;
        let io_timeout = self.options.deadline_policy.io_timeout;
        match protocol {
            ProtocolKind::Ftp => {
                let mut reader = BufReader::new(tcp);
                let (code, greeting) =
                    read_ftp_greeting(&mut reader, io_timeout, &self.transcript, cancel).await?;
                if code != 220 {
                    return Err(FtpSession::map_reply_error(code, &greeting, "FTP greeting"));
                }
                Ok(FtpStream::Plain(reader.into_inner()))
            }
            ProtocolKind::FtpImplicitTls => {
                let connector = TlsConnector::from(tls_config.clone().expect("tls config built"));
                let sn = server_name.clone();
                let tls = run_with_cancel_and_timeout(cancel, connect_timeout, async {
                    connector.connect(sn, tcp).await.map_err(|e| {
                        RusmitError::tls_untrusted(format!("FTPS implicit TLS failed: {e}"))
                    })
                })
                .await?;
                Ok(FtpStream::Tls(Box::new(tls)))
            }
            ProtocolKind::FtpExplicitTls => {
                let mut reader = BufReader::new(tcp);
                let (code, greeting) =
                    read_ftp_greeting(&mut reader, io_timeout, &self.transcript, cancel).await?;
                if code != 220 {
                    return Err(FtpSession::map_reply_error(code, &greeting, "FTP greeting"));
                }
                let mut raw_tcp = reader.into_inner();
                if let Some(sink) = &self.transcript {
                    sink.append(TranscriptDirection::Outgoing, "AUTH TLS");
                }
                run_with_cancel_and_timeout(cancel, io_timeout, async {
                    raw_tcp.write_all(b"AUTH TLS\r\n").await?;
                    raw_tcp.flush().await?;
                    Ok(())
                })
                .await?;
                let mut reader = BufReader::new(raw_tcp);
                let (auth_code, auth_reply) =
                    read_ftp_greeting(&mut reader, io_timeout, &self.transcript, cancel).await?;
                if auth_code != 234 {
                    return Err(RusmitError::tls_untrusted(format!(
                        "AUTH TLS rejected ({auth_code}): {auth_reply}"
                    )));
                }
                let raw_tcp = reader.into_inner();
                let connector = TlsConnector::from(tls_config.clone().expect("tls config built"));
                let sn = server_name.clone();
                let tls = run_with_cancel_and_timeout(cancel, connect_timeout, async {
                    connector.connect(sn, raw_tcp).await.map_err(|e| {
                        RusmitError::tls_untrusted(format!("FTPS explicit TLS failed: {e}"))
                    })
                })
                .await?;
                Ok(FtpStream::Tls(Box::new(tls)))
            }
            _ => unreachable!(),
        }
    }

    async fn authenticate_and_negotiate(
        &self,
        sess: &mut FtpSession,
        creds: &ConnectionCredentials,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if creds.protocol == ProtocolKind::FtpImplicitTls {
            let (code, greeting) = sess.read_reply_raw(cancel).await?;
            if code != 220 {
                return Err(FtpSession::map_reply_error(
                    code,
                    &greeting,
                    "FTPS greeting",
                ));
            }
        }

        let user = if creds.username.is_empty() {
            "anonymous"
        } else {
            creds.username.as_str()
        };
        let (ucode, ureply) = sess.command(&format!("USER {user}"), cancel).await?;
        match ucode {
            230 => {}
            331 => {
                let pass = creds.password_or_token.as_deref().unwrap_or("");
                let (pcode, preply) = sess.command(&format!("PASS {pass}"), cancel).await?;
                if pcode != 230 {
                    return Err(FtpSession::map_reply_error(pcode, &preply, "PASS failed"));
                }
            }
            _ => return Err(FtpSession::map_reply_error(ucode, &ureply, "USER failed")),
        }

        if creds.protocol.uses_tls() {
            let (pb_code, pb_reply) = sess.command("PBSZ 0", cancel).await?;
            if pb_code != 200 {
                return Err(RusmitError::tls_untrusted(format!(
                    "PBSZ 0 failed ({pb_code}): {pb_reply}"
                )));
            }
            let (pr_code, pr_reply) = sess.command("PROT P", cancel).await?;
            if pr_code != 200 {
                return Err(RusmitError::tls_untrusted(format!(
                    "PROT P failed ({pr_code}): {pr_reply}"
                )));
            }
            sess.prot_p = true;
        }

        if let Ok((211, feat_reply)) = sess.command("FEAT", cancel).await {
            sess.caps = parse_feat_reply(&feat_reply);
        }
        if sess.caps.utf8 {
            let _ = sess.command("OPTS UTF8 ON", cancel).await;
        }
        if let Ok((215, syst_reply)) = sess.command("SYST", cancel).await {
            sess.syst = Some(syst_reply);
        }
        sess.dialect = self.dialect_override.unwrap_or_else(|| {
            FtpListingParserRegistry::detect_dialect_from_syst(sess.syst.as_deref(), sess.caps.mlsd)
        });
        if let Ok(mut guard) = self.negotiated_dialect.write() {
            *guard = Some(sess.dialect);
        }

        let (tcode, treply) = sess.command("TYPE I", cancel).await?;
        if tcode != 200 {
            return Err(FtpSession::map_reply_error(tcode, &treply, "TYPE I failed"));
        }
        if let Ok((257, pwd_reply)) = sess.command("PWD", cancel).await
            && let Some(dir_str) = parse_pwd_response(&pwd_reply)
            && let Ok(parsed) = VfsPath::parse(&dir_str)
        {
            sess.current_dir = parsed;
        }
        if let Some(init_path) = &creds.initial_path
            && !init_path.is_root()
        {
            let (ccode, creply) = sess
                .command(&format!("CWD {}", init_path.as_str()), cancel)
                .await?;
            if ccode != 250 {
                return Err(FtpSession::map_reply_error(
                    ccode,
                    &creply,
                    "initial CWD failed",
                ));
            }
            sess.current_dir = init_path.clone();
        }
        Ok(())
    }

    async fn read_preliminary_and_final_on_self(
        &self,
        cmd: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let mut guard = self.session.lock().await;
        let sess = guard
            .as_mut()
            .ok_or_else(|| RusmitError::configuration_invalid("FTP connection is not connected"))?;
        let (c1, r1) = sess.command(cmd, cancel).await?;
        if c1 != 150 && c1 != 125 {
            return Err(FtpSession::map_reply_error(c1, &r1, "FXP RETR failed"));
        }
        let (c2, r2) = sess.read_reply_raw(cancel).await?;
        if c2 != 226 && c2 != 250 {
            return Err(FtpSession::map_reply_error(
                c2,
                &r2,
                "FXP RETR completion failed",
            ));
        }
        Ok(())
    }
}

async fn read_ftp_greeting(
    reader: &mut BufReader<TcpStream>,
    timeout: Duration,
    transcript: &Option<TranscriptSink>,
    cancel: &CancellationToken,
) -> RusmitResult<(u16, String)> {
    run_with_cancel_and_timeout(cancel, timeout, async {
        let mut first_bytes = Vec::new();
        let n = reader.read_until(b'\n', &mut first_bytes).await?;
        if n == 0 {
            return Err(RusmitError::network_io("FTP server closed before greeting"));
        }
        let first_line = String::from_utf8_lossy(&first_bytes).into_owned();
        if let Some(sink) = transcript {
            sink.append(
                TranscriptDirection::Incoming,
                first_line.trim_end_matches(['\r', '\n']),
            );
        }
        let trimmed = first_line.trim_end_matches(['\r', '\n']);
        if trimmed.len() < 3 || !trimmed.as_bytes()[..3].iter().all(|b| b.is_ascii_digit()) {
            return Err(RusmitError::malformed_response(
                "truncated or invalid FTP greeting",
            ));
        }
        let code: u16 = trimmed[..3]
            .parse()
            .map_err(|_| RusmitError::malformed_response("invalid FTP greeting code"))?;
        let mut full = trimmed.to_string();
        if trimmed.as_bytes().get(3) == Some(&b'-') {
            let prefix = format!("{code:03} ");
            loop {
                let mut next_bytes = Vec::new();
                let m = reader.read_until(b'\n', &mut next_bytes).await?;
                if m == 0 {
                    return Err(RusmitError::malformed_response(
                        "truncated multiline greeting",
                    ));
                }
                let next_line = String::from_utf8_lossy(&next_bytes).into_owned();
                if let Some(sink) = transcript {
                    sink.append(
                        TranscriptDirection::Incoming,
                        next_line.trim_end_matches(['\r', '\n']),
                    );
                }
                let next_trimmed = next_line.trim_end_matches(['\r', '\n']);
                full.push('\n');
                full.push_str(next_trimmed);
                if next_trimmed.starts_with(&prefix) {
                    break;
                }
            }
        }
        Ok((code, full))
    })
    .await
}

#[async_trait]
impl RemoteConnection for FtpConnection {
    fn protocol(&self) -> ProtocolKind {
        self.protocol
    }

    fn transcript(&self) -> Option<&TranscriptSink> {
        self.transcript.as_ref()
    }

    fn as_fxp_capable_mut(&mut self) -> Option<&mut dyn FxpCapable> {
        Some(self)
    }

    fn as_streaming(&self) -> Option<&dyn StreamingRemoteConnection> {
        Some(self)
    }

    async fn connect(
        &mut self,
        creds: &ConnectionCredentials,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if creds.protocol.family() != ProtocolFamily::Ftp {
            return Err(RusmitError::configuration_invalid(format!(
                "FtpConnection cannot connect to non-FTP protocol {:?}",
                creds.protocol
            )));
        }
        self.protocol = creds.protocol;
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("FTP connect cancelled"));
        }

        let port = if creds.port == 0 {
            creds.protocol.default_port()
        } else {
            creds.port
        };
        let addr = format!("{}:{}", creds.host, port);
        let connect_timeout = self.options.deadline_policy.connect_timeout;

        let tcp = run_with_cancel_and_timeout(cancel, connect_timeout, async {
            TcpStream::connect(&addr)
                .await
                .map_err(|e| RusmitError::network_io(format!("FTP connect to {addr}: {e}")))
        })
        .await?;

        let server_name = ServerName::try_from(creds.host.clone()).map_err(|e| {
            RusmitError::configuration_invalid(format!("invalid FTP host '{}': {e}", creds.host))
        })?;

        let tls_config = if creds.protocol.uses_tls() {
            let policy = resolve_effective_trust_policy(creds, &self.options);
            let mut cfg = build_rustls_client_config(&policy)?;
            cfg.resumption = Resumption::in_memory_sessions(32);
            Some(Arc::new(cfg))
        } else {
            None
        };

        let stream = self
            .establish_control_stream(creds.protocol, tcp, &server_name, &tls_config, cancel)
            .await?;

        let mut sess = FtpSession {
            reader: BufReader::new(stream),
            host: creds.host.clone(),
            server_name,
            tls_config,
            prot_p: false,
            caps: FtpCapabilities::default(),
            syst: None,
            dialect: FtpDialect::Unix,
            current_dir: VfsPath::root(),
            deadline_policy: self.options.deadline_policy.clone(),
            transcript: self.transcript.clone(),
        };

        self.authenticate_and_negotiate(&mut sess, creds, cancel)
            .await?;
        *self.session.lock().await = Some(sess);
        Ok(())
    }

    async fn disconnect(&mut self) -> RusmitResult<()> {
        let mut guard = self.session.lock().await;
        if let Some(mut sess) = guard.take() {
            let cancel = CancellationToken::new();
            let _ = run_with_cancel_and_timeout(&cancel, Duration::from_secs(2), async {
                let _ = sess.command("QUIT", &cancel).await;
                let _ = sess.reader.get_mut().shutdown().await;
                Ok(())
            })
            .await;
        }
        Ok(())
    }

    async fn pwd(&self, cancel: &CancellationToken) -> RusmitResult<VfsPath> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("FTP pwd cancelled"));
        }
        let mut guard = self.session.lock().await;
        let sess = guard
            .as_mut()
            .ok_or_else(|| RusmitError::configuration_invalid("FTP connection is not connected"))?;
        let (code, reply) = sess.command("PWD", cancel).await?;
        if code != 257 {
            return Err(FtpSession::map_reply_error(code, &reply, "PWD failed"));
        }
        let dir_str = parse_pwd_response(&reply).ok_or_else(|| {
            RusmitError::malformed_response(format!("unparseable PWD reply: {reply}"))
        })?;
        let parsed = VfsPath::parse(&dir_str)?;
        sess.current_dir = parsed.clone();
        Ok(parsed)
    }

    async fn change_dir(&mut self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("FTP CWD cancelled"));
        }
        let mut guard = self.session.lock().await;
        let sess = guard
            .as_mut()
            .ok_or_else(|| RusmitError::configuration_invalid("FTP connection is not connected"))?;
        let (code, reply) = sess
            .command(&format!("CWD {}", path.as_str()), cancel)
            .await?;
        if code != 250 {
            return Err(FtpSession::map_reply_error(code, &reply, "CWD failed"));
        }
        sess.current_dir = path.clone();
        Ok(())
    }

    async fn list_dir(
        &self,
        path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<VfsNode>> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("FTP list_dir cancelled"));
        }
        let mut guard = self.session.lock().await;
        let sess = guard
            .as_mut()
            .ok_or_else(|| RusmitError::configuration_invalid("FTP connection is not connected"))?;
        sess.list_dir_inner(path, self.dialect_override, cancel)
            .await
    }

    async fn stat(&self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<VfsNode> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("FTP stat cancelled"));
        }
        let mut guard = self.session.lock().await;
        let sess = guard
            .as_mut()
            .ok_or_else(|| RusmitError::configuration_invalid("FTP connection is not connected"))?;
        sess.stat_inner(path, self.dialect_override, cancel).await
    }

    async fn mkdir(
        &self,
        path: &VfsPath,
        perms: Option<&FilePermissions>,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("FTP mkdir cancelled"));
        }
        let mode = perms.and_then(|p| p.mode);
        let mut guard = self.session.lock().await;
        let sess = guard
            .as_mut()
            .ok_or_else(|| RusmitError::configuration_invalid("FTP connection is not connected"))?;
        let (code, reply) = sess
            .command(&format!("MKD {}", path.as_str()), cancel)
            .await?;
        if code != 257 && code != 250 {
            return Err(FtpSession::map_reply_error(code, &reply, "MKD failed"));
        }
        if let Some(m) = mode {
            let octal = format!("{:04o}", m & 0o7777);
            let _ = sess
                .command(&format!("SITE CHMOD {octal} {}", path.as_str()), cancel)
                .await;
        }
        Ok(())
    }

    async fn download(
        &self,
        req: &TransferRequest,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<u8>> {
        req.validate()?;
        let mut sink = Vec::new();
        self.download_stream(req, &mut sink, None, cancel).await?;
        Ok(sink)
    }

    async fn upload(
        &self,
        req: &TransferRequest,
        bytes: &[u8],
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        req.validate()?;
        let mut cursor = std::io::Cursor::new(bytes);
        self.upload_stream(req, &mut cursor, None, cancel).await
    }

    async fn delete(&self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("FTP delete cancelled"));
        }
        let mut guard = self.session.lock().await;
        let sess = guard
            .as_mut()
            .ok_or_else(|| RusmitError::configuration_invalid("FTP connection is not connected"))?;
        sess.delete_recursive_inner(path, self.dialect_override, cancel)
            .await
    }

    async fn rename(
        &self,
        from: &VfsPath,
        to: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("FTP rename cancelled"));
        }
        let mut guard = self.session.lock().await;
        let sess = guard
            .as_mut()
            .ok_or_else(|| RusmitError::configuration_invalid("FTP connection is not connected"))?;
        let (c1, r1) = sess
            .command(&format!("RNFR {}", from.as_str()), cancel)
            .await?;
        if c1 != 350 {
            return Err(FtpSession::map_reply_error(c1, &r1, "RNFR failed"));
        }
        let (c2, r2) = sess
            .command(&format!("RNTO {}", to.as_str()), cancel)
            .await?;
        if c2 != 250 {
            return Err(FtpSession::map_reply_error(c2, &r2, "RNTO failed"));
        }
        Ok(())
    }

    async fn move_node(
        &self,
        from: &VfsPath,
        to_dir: &VfsPath,
        new_name: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let dest = to_dir.join(new_name)?;
        self.rename(from, &dest, cancel).await
    }

    async fn remote_copy(
        &self,
        _from: &VfsPath,
        _to_dir: &VfsPath,
        _new_name: &str,
        _cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        Err(RusmitError::unsupported(
            "single-server remote copy is not supported by standard FTP",
        ))
    }

    async fn change_attributes(
        &self,
        path: &VfsPath,
        perms: &FilePermissions,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("FTP chmod cancelled"));
        }
        let octal = perms.octal_mode().ok_or_else(|| {
            RusmitError::configuration_invalid("FilePermissions::mode required for SITE CHMOD")
        })?;
        let mut guard = self.session.lock().await;
        let sess = guard
            .as_mut()
            .ok_or_else(|| RusmitError::configuration_invalid("FTP connection is not connected"))?;
        let (code, reply) = sess
            .command(&format!("SITE CHMOD {octal} {}", path.as_str()), cancel)
            .await?;
        if code != 200 && code != 250 {
            return Err(FtpSession::map_reply_error(
                code,
                &reply,
                "SITE CHMOD failed",
            ));
        }
        Ok(())
    }

    async fn resolve_symlink(
        &self,
        path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<VfsPath> {
        let node = self.stat(path, cancel).await?;
        let target = node.symlink_target.ok_or_else(|| {
            RusmitError::unsupported(format!("'{path}' is not a symlink or target unknown"))
        })?;
        if target.starts_with('/') {
            VfsPath::parse(&target)
        } else {
            let parent = path.parent().unwrap_or_else(VfsPath::root);
            parent.join(&target)
        }
    }

    async fn create_symlink(
        &self,
        _link_path: &VfsPath,
        _target: &VfsPath,
        _cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        Err(RusmitError::unsupported(
            "standard FTP does not support creating symbolic links",
        ))
    }

    async fn public_url(&self, base_url: &str, path: &VfsPath) -> RusmitResult<String> {
        escape_public_url_path(base_url, path)
    }

    async fn raw_command(&self, command: &str, cancel: &CancellationToken) -> RusmitResult<String> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("FTP raw_command cancelled"));
        }
        let mut guard = self.session.lock().await;
        let sess = guard
            .as_mut()
            .ok_or_else(|| RusmitError::configuration_invalid("FTP connection is not connected"))?;
        let (mut code, mut reply) = sess.command(command, cancel).await?;
        let mut combined = reply.clone();
        // If preliminary 1xx reply (e.g. FXP STOR), wait for final completion reply.
        while (100..200).contains(&code) {
            let next = sess.read_reply_raw(cancel).await?;
            code = next.0;
            reply = next.1;
            combined.push('\n');
            combined.push_str(&reply);
        }
        if code >= 400 {
            return Err(FtpSession::map_reply_error(
                code,
                &reply,
                "FTP command failed",
            ));
        }
        Ok(combined)
    }

    async fn keep_alive(&self, cancel: &CancellationToken) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("FTP keep_alive cancelled"));
        }
        let mut guard = self.session.lock().await;
        let sess = guard
            .as_mut()
            .ok_or_else(|| RusmitError::configuration_invalid("FTP connection is not connected"))?;
        let (code, reply) = sess.command("NOOP", cancel).await?;
        if !(200..300).contains(&code) {
            return Err(FtpSession::map_reply_error(code, &reply, "NOOP failed"));
        }
        Ok(())
    }
}

async fn copy_ftp_data_to_sink(
    sess: &mut FtpSession,
    mut data_stream: FtpStream,
    req: &TransferRequest,
    sink: &mut (dyn AsyncWrite + Send + Unpin),
    progress: Option<&ProgressCallback>,
    cancel: &CancellationToken,
) -> RusmitResult<u64> {
    let mut total_read = 0u64;
    let mut buf = [0u8; 64 * 1024];
    let timeout = sess.deadline_policy.io_timeout;

    loop {
        let read_res = run_with_cancel_and_timeout(cancel, timeout, async {
            match data_stream.read(&mut buf).await {
                Ok(n) => Ok(n),
                Err(e)
                    if matches!(data_stream, FtpStream::Tls(_))
                        && e.kind() == std::io::ErrorKind::UnexpectedEof =>
                {
                    Ok(0)
                }
                Err(e) => Err(RusmitError::from(e)),
            }
        })
        .await;

        let n = match read_res {
            Ok(n) => n,
            Err(e) => {
                drop(data_stream);
                if e.kind == ErrorKind::Cancelled {
                    sess.abort_transfer_and_drain().await;
                }
                return Err(e);
            }
        };
        if n == 0 {
            break;
        }
        sink.write_all(&buf[..n]).await?;
        total_read += n as u64;
        if let Some(cb) = progress {
            cb(ProgressSnapshot {
                bytes_transferred: total_read,
                total_bytes: req.total_size,
                items_completed: 0,
                total_items: Some(1),
                bytes_per_second: 0,
                current_item: Some(req.remote_path.as_str().to_string()),
            });
        }
    }
    sink.flush().await?;
    Ok(total_read)
}

async fn copy_source_to_ftp_data(
    sess: &mut FtpSession,
    mut data_stream: FtpStream,
    req: &TransferRequest,
    source: &mut (dyn AsyncRead + Send + Unpin),
    progress: Option<&ProgressCallback>,
    cancel: &CancellationToken,
) -> RusmitResult<(FtpStream, u64)> {
    let mut total_written = 0u64;
    let mut buf = [0u8; 64 * 1024];
    let timeout = sess.deadline_policy.io_timeout;

    loop {
        if cancel.is_cancelled() {
            drop(data_stream);
            sess.abort_transfer_and_drain().await;
            return Err(RusmitError::cancelled("FTP upload cancelled"));
        }
        let n = match run_with_cancel_and_timeout(cancel, timeout, async {
            source.read(&mut buf).await.map_err(RusmitError::from)
        })
        .await
        {
            Ok(n) => n,
            Err(e) => {
                drop(data_stream);
                if e.kind == ErrorKind::Cancelled {
                    sess.abort_transfer_and_drain().await;
                }
                return Err(e);
            }
        };
        if n == 0 {
            break;
        }
        if let Err(e) = run_with_cancel_and_timeout(cancel, timeout, async {
            data_stream
                .write_all(&buf[..n])
                .await
                .map_err(RusmitError::from)
        })
        .await
        {
            drop(data_stream);
            if e.kind == ErrorKind::Cancelled {
                sess.abort_transfer_and_drain().await;
            }
            return Err(e);
        }
        total_written += n as u64;
        if let Some(cb) = progress {
            cb(ProgressSnapshot {
                bytes_transferred: total_written,
                total_bytes: req.total_size,
                items_completed: 0,
                total_items: Some(1),
                bytes_per_second: 0,
                current_item: Some(req.remote_path.as_str().to_string()),
            });
        }
    }

    if let Err(e) = run_with_cancel_and_timeout(cancel, timeout, async {
        data_stream.flush().await?;
        data_stream.shutdown().await?;
        Ok(())
    })
    .await
    {
        drop(data_stream);
        if e.kind == ErrorKind::Cancelled {
            sess.abort_transfer_and_drain().await;
        }
        return Err(e);
    }
    Ok((data_stream, total_written))
}

async fn finish_ftp_stor_reply(
    sess: &mut FtpSession,
    mut data_stream: FtpStream,
    cancel: &CancellationToken,
) -> RusmitResult<()> {
    let drain_fut = async {
        if matches!(data_stream, FtpStream::Tls(_)) {
            let mut drain = [0u8; 256];
            let drain_tok = CancellationToken::new();
            let _ = run_with_cancel_and_timeout(&drain_tok, Duration::from_millis(500), async {
                loop {
                    match data_stream.read(&mut drain).await {
                        Ok(0) => break,
                        Ok(_) => continue,
                        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                        Err(e) => return Err(RusmitError::from(e)),
                    }
                }
                Ok(())
            })
            .await;
        }
    };

    let (_, fin_res) = tokio::join!(drain_fut, sess.read_reply_raw(cancel));
    drop(data_stream);

    let (fin_code, fin_reply) = match fin_res {
        Ok(r) => r,
        Err(e) => {
            if e.kind == ErrorKind::Cancelled {
                sess.abort_transfer_and_drain().await;
            }
            return Err(e);
        }
    };
    if fin_code != 226 && fin_code != 250 {
        return Err(FtpSession::map_reply_error(
            fin_code,
            &fin_reply,
            "STOR completion failed",
        ));
    }
    Ok(())
}

#[async_trait]
impl StreamingRemoteConnection for FtpConnection {
    async fn download_stream(
        &self,
        req: &TransferRequest,
        sink: &mut (dyn AsyncWrite + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        req.validate()?;
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("FTP download_stream cancelled"));
        }
        let mut guard = self.session.lock().await;
        let sess = guard
            .as_mut()
            .ok_or_else(|| RusmitError::configuration_invalid("FTP connection is not connected"))?;
        let (tc, tr) = sess.command("TYPE I", cancel).await?;
        if tc != 200 {
            return Err(FtpSession::map_reply_error(tc, &tr, "TYPE I failed"));
        }
        let rest_opt = (req.byte_offset > 0).then_some(req.byte_offset);
        let data_stream = sess
            .start_data_command(
                &format!("RETR {}", req.remote_path.as_str()),
                rest_opt,
                cancel,
            )
            .await?;

        let total_read =
            copy_ftp_data_to_sink(sess, data_stream, req, sink, progress, cancel).await?;

        let (fin_code, fin_reply) = match sess.read_reply_raw(cancel).await {
            Ok(r) => r,
            Err(e) => {
                if e.kind == ErrorKind::Cancelled {
                    sess.abort_transfer_and_drain().await;
                }
                return Err(e);
            }
        };
        if fin_code != 226 && fin_code != 250 {
            return Err(FtpSession::map_reply_error(
                fin_code,
                &fin_reply,
                "RETR completion failed",
            ));
        }
        if let Some(cb) = progress {
            cb(ProgressSnapshot {
                bytes_transferred: total_read,
                total_bytes: req.total_size.or(Some(total_read)),
                items_completed: 1,
                total_items: Some(1),
                bytes_per_second: 0,
                current_item: Some(req.remote_path.as_str().to_string()),
            });
        }
        Ok(total_read)
    }

    async fn upload_stream(
        &self,
        req: &TransferRequest,
        source: &mut (dyn AsyncRead + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        req.validate()?;
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("FTP upload_stream cancelled"));
        }
        let mut guard = self.session.lock().await;
        let sess = guard
            .as_mut()
            .ok_or_else(|| RusmitError::configuration_invalid("FTP connection is not connected"))?;
        let (tc, tr) = sess.command("TYPE I", cancel).await?;
        if tc != 200 {
            return Err(FtpSession::map_reply_error(tc, &tr, "TYPE I failed"));
        }
        let (cmd, rest_opt) = if req.byte_offset > 0 && !sess.caps.rest_stream {
            (format!("APPE {}", req.remote_path.as_str()), None)
        } else {
            (
                format!("STOR {}", req.remote_path.as_str()),
                (req.byte_offset > 0).then_some(req.byte_offset),
            )
        };
        let data_stream = sess.start_data_command(&cmd, rest_opt, cancel).await?;
        let (data_stream, total_written) =
            copy_source_to_ftp_data(sess, data_stream, req, source, progress, cancel).await?;
        finish_ftp_stor_reply(sess, data_stream, cancel).await?;

        if let Some(cb) = progress {
            cb(ProgressSnapshot {
                bytes_transferred: total_written,
                total_bytes: req.total_size.or(Some(total_written)),
                items_completed: 1,
                total_items: Some(1),
                bytes_per_second: 0,
                current_item: Some(req.remote_path.as_str().to_string()),
            });
        }
        Ok(total_written)
    }
}

#[async_trait]
impl FxpCapable for FtpConnection {
    async fn fxp_transfer_to(
        &mut self,
        src_path: &VfsPath,
        dest: &mut dyn FxpCapable,
        dest_path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        Self::fxp_transfer(self.protocol(), dest.protocol())?;
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("FXP transfer cancelled"));
        }

        let src_host = {
            let guard = self.session.lock().await;
            guard
                .as_ref()
                .ok_or_else(|| {
                    RusmitError::configuration_invalid("source FTP connection is not connected")
                })?
                .host
                .clone()
        };

        self.raw_command("TYPE I", cancel).await?;
        dest.raw_command("TYPE I", cancel).await?;

        let pasv_reply = dest.raw_command("PASV", cancel).await?;
        let mut ep = parse_pasv_response(&pasv_reply)?;
        ep.host = resolve_pasv_host(&ep.host, &src_host);
        let port_cmd = format_port_command(&ep.host, ep.port)?;
        self.raw_command(&port_cmd, cancel).await?;

        let retr_cmd = format!("RETR {}", src_path.as_str());
        let stor_cmd = format!("STOR {}", dest_path.as_str());
        tokio::try_join!(
            self.read_preliminary_and_final_on_self(&retr_cmd, cancel),
            async {
                dest.raw_command(&stor_cmd, cancel).await?;
                Ok(())
            }
        )?;

        if let Ok(size_reply) = dest
            .raw_command(&format!("SIZE {}", dest_path.as_str()), cancel)
            .await
        {
            if let Some(sz) = size_reply
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u64>().ok())
            {
                return Ok(sz);
            }
        }
        if let Ok(node) = dest.stat(dest_path, cancel).await {
            return Ok(node.size_bytes);
        }
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusmit_core::ErrorKind;

    #[test]
    fn pasv_epsv_port_command_and_reply_error_matrix() {
        let pasv = parse_pasv_response("227 Entering Passive Mode (127,0,0,1,82,108).").unwrap();
        assert_eq!((pasv.host.as_str(), pasv.port), ("127.0.0.1", 21100));
        for bad_pasv in [
            "227 none",
            "227 (1,2,3,4,5)",
            "227 (1,2,3,4,5,999)",
            "227 (1,2",
        ] {
            assert_eq!(
                parse_pasv_response(bad_pasv).unwrap_err().kind,
                ErrorKind::MalformedResponse
            );
        }

        let epsv = parse_epsv_response(
            "229 Entering Extended Passive Mode (|||21105|)",
            "127.0.0.1",
        )
        .unwrap();
        assert_eq!((epsv.host.as_str(), epsv.port), ("127.0.0.1", 21105));
        for bad_epsv in ["229 none", "229 (||80|)", "229 (|||abc|)", "229 (|||1"] {
            assert_eq!(
                parse_epsv_response(bad_epsv, "h").unwrap_err().kind,
                ErrorKind::MalformedResponse
            );
        }

        assert_eq!(
            format_port_command("192.0.2.10", 21100).unwrap(),
            "PORT 192,0,2,10,82,108"
        );
        assert_eq!(
            format_port_command("localhost", 258).unwrap(),
            "PORT 127,0,0,1,1,2"
        );
        assert_eq!(
            format_port_command("::1", 21).unwrap_err().kind,
            ErrorKind::ConfigurationInvalid
        );

        let reply_matrix = [
            (530, "Login incorrect", ErrorKind::AuthenticationFailed),
            (534, "Policy requires SSL", ErrorKind::TlsUntrusted),
            (552, "Exceeded storage allocation", ErrorKind::QuotaExceeded),
            (553, "File name not allowed", ErrorKind::InvalidPath),
            (425, "Can't open data connection", ErrorKind::NetworkIo),
            (550, "Permission denied", ErrorKind::PermissionDenied),
            (550, "File already exists", ErrorKind::AlreadyExists),
            (550, "No such file", ErrorKind::NotFound),
            (
                502,
                "Command not implemented",
                ErrorKind::UnsupportedOperation,
            ),
        ];
        for (code, msg, expected) in reply_matrix {
            assert_eq!(FtpSession::map_reply_error(code, msg, "ctx").kind, expected);
        }
    }

    #[tokio::test]
    async fn ftp_builders_set_transcript_and_negotiated_dialect_on_mock_server() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let Ok((sock, _)) = listener.accept().await else {
                return;
            };
            let mut reader = BufReader::new(sock);
            let _ = reader
                .get_mut()
                .write_all(b"220-Welcome\r\n220 Ready\r\n")
                .await;
            let mut line = String::new();
            while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                let cmd = line.trim();
                let resp = if cmd.starts_with("USER") {
                    "331 Password required\r\n"
                } else if cmd.starts_with("PASS") {
                    "230 Logged in\r\n"
                } else if cmd == "FEAT" {
                    "211-Features:\r\n UTF8\r\n SIZE\r\n MDTM\r\n211 End\r\n"
                } else if cmd == "OPTS UTF8 ON" || cmd == "TYPE I" || cmd == "NOOP" {
                    "200 OK\r\n"
                } else if cmd == "SYST" {
                    "215 Windows_NT\r\n"
                } else if cmd == "PWD" {
                    "257 \"/data\" is current\r\n"
                } else if cmd == "QUIT" {
                    let _ = reader.get_mut().write_all(b"221 Bye\r\n").await;
                    break;
                } else {
                    "250 OK\r\n"
                };
                let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                line.clear();
            }
        });

        let mut conn = FtpConnection::default().with_dialect_override(None);
        assert_eq!(conn.negotiated_dialect(), None);
        let sink = TranscriptSink::new("ftp-ut", 32);
        conn.set_transcript(Some(sink.clone()));
        assert!(conn.transcript().is_some());
        assert!(format!("{conn:?}").contains("FtpConnection"));

        let cancel = CancellationToken::new();
        let creds = ConnectionCredentials {
            protocol: ProtocolKind::Ftp,
            host: "127.0.0.1".to_string(),
            port,
            username: "ftpuser".to_string(),
            password_or_token: Some("ftppass".to_string()),
            initial_path: None,
            trust_policy: TlsTrustPolicy::default(),
        };
        conn.connect(&creds, &cancel)
            .await
            .expect("mock ftp connect");
        assert_eq!(conn.negotiated_dialect(), Some(FtpDialect::Nt));
        assert_eq!(conn.pwd(&cancel).await.unwrap().as_str(), "/data");
        conn.keep_alive(&cancel).await.unwrap();
        assert!(!sink.snapshot().is_empty());
        conn.disconnect().await.unwrap();
        srv.abort();
    }

    #[test]
    fn pasv_rewrites_unroutable_and_nat_hosts() {
        assert_eq!(resolve_pasv_host("0.0.0.0", "203.0.113.5"), "203.0.113.5");
        assert_eq!(resolve_pasv_host("172.17.0.2", "127.0.0.1"), "127.0.0.1");
        assert_eq!(
            resolve_pasv_host("192.168.1.5", "203.0.113.5"),
            "203.0.113.5"
        );
        assert_eq!(resolve_pasv_host("10.0.0.8", "10.0.0.8"), "10.0.0.8");
    }

    #[test]
    fn fxp_requires_two_ftp_endpoints() {
        assert!(
            FtpConnection::fxp_transfer(ProtocolKind::Ftp, ProtocolKind::FtpExplicitTls).is_ok()
        );
        let err = FtpConnection::fxp_transfer(ProtocolKind::Ftp, ProtocolKind::Sftp)
            .expect_err("FXP across FTP and SFTP must reject");
        assert_eq!(err.kind, ErrorKind::UnsupportedOperation);
    }

    #[test]
    fn parses_pwd_and_feat_responses() {
        assert_eq!(
            parse_pwd_response("257 \"/home/testuser\" is your current location"),
            Some("/home/testuser".to_string())
        );
        assert_eq!(
            parse_pwd_response("257 \"/dir\"\"quote\" is current"),
            Some("/dir\"quote".to_string())
        );
        let caps = parse_feat_reply(
            "211-Extensions supported:\n UTF8\n MLST size*;type*;modify*;\n REST STREAM\n211 End.",
        );
        assert!(caps.utf8);
        assert!(caps.mlsd);
        assert!(caps.rest_stream);
    }

    #[tokio::test]
    async fn malformed_multibyte_greeting_does_not_panic() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let _ = s.write_all("\u{1F600}ab\r\n".as_bytes()).await;
            }
        });

        let stream = TcpStream::connect(addr).await.expect("connect");
        let mut reader = BufReader::new(stream);
        let cancel = CancellationToken::new();
        let err = read_ftp_greeting(&mut reader, Duration::from_secs(2), &None, &cancel)
            .await
            .expect_err("multibyte greeting must fail cleanly without panic");
        assert_eq!(err.kind, ErrorKind::MalformedResponse);
        srv.abort();
    }
}
