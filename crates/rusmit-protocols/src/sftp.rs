use crate::connection::{
    ConnectionCredentials, ConnectionOptions, FilesystemSpace, ProgressCallback, RemoteConnection,
    StreamingRemoteConnection, TransferRequest, escape_public_url_path,
};
use crate::protocol::ProtocolKind;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rusmit_core::{
    CancellationToken, ErrorKind, ProgressSnapshot, RusmitError, RusmitResult, TlsTrustPolicy,
    TranscriptDirection, TranscriptSink, run_with_cancel_and_timeout,
};
use rusmit_ssh::{
    HostKeyVerifier, RusshConnector, RusshSession, SshAuthPipeline, SshConfig, SshEndpoint,
    SshKeyLoader, SshSession, SshfpDnsResolver,
};
use rusmit_vfs::{FilePermissions, NodeKind, VfsNode, VfsPath};
use russh_sftp::client::SftpSession;
use russh_sftp::client::error::Error as SftpClientError;
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode as RusshStatusCode};
use std::future::Future;
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex;

const STREAM_CHUNK_SIZE: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum SftpStatusCode {
    Ok = 0,
    Eof = 1,
    NoSuchFile = 2,
    PermissionDenied = 3,
    Failure = 4,
    BadMessage = 5,
    NoConnection = 6,
    ConnectionLost = 7,
    OpUnsupported = 8,
}

impl From<RusshStatusCode> for SftpStatusCode {
    fn from(code: RusshStatusCode) -> Self {
        match code {
            RusshStatusCode::Ok => Self::Ok,
            RusshStatusCode::Eof => Self::Eof,
            RusshStatusCode::NoSuchFile => Self::NoSuchFile,
            RusshStatusCode::PermissionDenied => Self::PermissionDenied,
            RusshStatusCode::Failure => Self::Failure,
            RusshStatusCode::BadMessage => Self::BadMessage,
            RusshStatusCode::NoConnection => Self::NoConnection,
            RusshStatusCode::ConnectionLost => Self::ConnectionLost,
            RusshStatusCode::OpUnsupported => Self::OpUnsupported,
        }
    }
}

pub fn map_sftp_status_to_error_kind(code: SftpStatusCode) -> ErrorKind {
    match code {
        SftpStatusCode::Ok | SftpStatusCode::Eof => ErrorKind::Internal,
        SftpStatusCode::NoSuchFile => ErrorKind::NotFound,
        SftpStatusCode::PermissionDenied => ErrorKind::PermissionDenied,
        SftpStatusCode::Failure => ErrorKind::NetworkIo,
        SftpStatusCode::BadMessage => ErrorKind::MalformedResponse,
        SftpStatusCode::NoConnection | SftpStatusCode::ConnectionLost => ErrorKind::NetworkIo,
        SftpStatusCode::OpUnsupported => ErrorKind::UnsupportedOperation,
    }
}

struct ActiveSftpState {
    sftp: Arc<SftpSession>,
    ssh: RusshSession,
    cwd: VfsPath,
}

pub struct SftpConnection {
    options: ConnectionOptions,
    ssh_config: Option<SshConfig>,
    host_key_verifier: Option<HostKeyVerifier>,
    auth_pipeline: SshAuthPipeline,
    dns_resolver: Option<Arc<dyn SshfpDnsResolver>>,
    transcript: Option<TranscriptSink>,
    state: Arc<Mutex<Option<ActiveSftpState>>>,
}

impl Default for SftpConnection {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for SftpConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SftpConnection")
            .field("options", &self.options)
            .field("has_ssh_config", &self.ssh_config.is_some())
            .field("has_verifier", &self.host_key_verifier.is_some())
            .field("auth_pipeline", &self.auth_pipeline)
            .finish()
    }
}

impl SftpConnection {
    pub fn new() -> Self {
        Self {
            options: ConnectionOptions::default(),
            ssh_config: None,
            host_key_verifier: None,
            auth_pipeline: SshAuthPipeline::default(),
            dns_resolver: None,
            transcript: None,
            state: Arc::new(Mutex::new(None)),
        }
    }

    pub fn with_options(mut self, options: ConnectionOptions) -> Self {
        self.options = options;
        self
    }

    pub fn with_ssh_config(mut self, config: SshConfig) -> Self {
        self.ssh_config = Some(config);
        self
    }

    pub fn with_host_key_verifier(mut self, verifier: HostKeyVerifier) -> Self {
        self.host_key_verifier = Some(verifier);
        self
    }

    pub fn with_auth_pipeline(mut self, auth: SshAuthPipeline) -> Self {
        self.auth_pipeline = auth;
        self
    }

    pub fn with_dns_resolver(mut self, resolver: Arc<dyn SshfpDnsResolver>) -> Self {
        self.dns_resolver = Some(resolver);
        self
    }

    pub fn with_transcript(mut self, transcript: TranscriptSink) -> Self {
        self.transcript = Some(transcript);
        self
    }

    pub fn default_mkdir_mode() -> u32 {
        0o755
    }

    pub fn ssh_endpoint(host: &str, port: u16, username: &str) -> RusmitResult<SshEndpoint> {
        SshEndpoint::new(host, port, username)
    }

    pub fn stat_and_mkdir_error(code: SftpStatusCode, detail: &str) -> RusmitError {
        RusmitError::new(map_sftp_status_to_error_kind(code), detail)
            .with_protocol_code(format!("SFTP_{:?}", code))
    }

    fn log_transcript(&self, dir: TranscriptDirection, line: &str) {
        if let Some(ref sink) = self.transcript {
            sink.append(dir, line);
        }
    }

    async fn active_sftp(&self) -> RusmitResult<Arc<SftpSession>> {
        let guard = self.state.lock().await;
        guard
            .as_ref()
            .map(|s| Arc::clone(&s.sftp))
            .ok_or_else(|| RusmitError::network_io("SFTP session is not connected"))
    }

    fn build_effective_ssh_config(&self) -> RusmitResult<SshConfig> {
        if let Some(ref cfg) = self.ssh_config {
            return Ok(cfg.clone());
        }
        if let Some(ref path) = self.options.ssh_config_path {
            return SshConfig::parse_file(path);
        }
        Ok(SshConfig::from_default_path().unwrap_or_default())
    }

    fn build_effective_verifier(
        &self,
        creds: &ConnectionCredentials,
        ssh_config: &SshConfig,
    ) -> HostKeyVerifier {
        if let Some(ref v) = self.host_key_verifier {
            return v.clone();
        }
        if self.options.insecure_testbed
            || matches!(creds.trust_policy, TlsTrustPolicy::InsecureTestbedOnly)
        {
            return HostKeyVerifier::new(false);
        }
        let mut verifier = HostKeyVerifier::new(true);
        if let TlsTrustPolicy::AllowFingerprint {
            ref sha256_fingerprints,
        } = creds.trust_policy
        {
            for fp in sha256_fingerprints {
                verifier.add_pinned_fingerprint(fp);
            }
        }
        if let Some(ref fp) = self.options.pinned_fingerprint {
            verifier.add_pinned_fingerprint(fp);
        }
        if verifier.pinned_sha256_fingerprints.is_empty() {
            let lookup_host = self
                .options
                .ssh_config_host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&creds.host);
            let resolved = ssh_config.resolve_for_host(lookup_host);
            if !resolved.user_known_hosts_files.is_empty() {
                for kh in &resolved.user_known_hosts_files {
                    let _ = verifier.load_known_hosts_file(kh);
                }
            } else {
                let _ = verifier.load_default_known_hosts();
            }
        }
        verifier
    }

    fn build_effective_auth(
        &self,
        creds: &ConnectionCredentials,
        ssh_config: &SshConfig,
    ) -> RusmitResult<SshAuthPipeline> {
        let mut auth = self.auth_pipeline.clone();
        if let Some(use_agent) = self.options.use_ssh_agent {
            auth.use_agent = use_agent;
        }
        if let Some(ref key_path) = self.options.ssh_key_path {
            let expanded = expand_tilde_path(key_path);
            let pass = self
                .options
                .ssh_key_passphrase
                .as_deref()
                .filter(|s| !s.is_empty());
            let loaded = SshKeyLoader::load_private_key_file(&expanded, pass)?;
            auth.explicit_keys.insert(0, loaded);
        }
        if let Some(alias) = self
            .options
            .ssh_config_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let alias_resolved = ssh_config.resolve_for_host(alias);
            for id_file in alias_resolved.identity_files {
                if !auth.identity_files.contains(&id_file) {
                    auth.identity_files.push(id_file);
                }
            }
            if alias_resolved.identities_only {
                auth.identities_only = true;
            }
        }
        if let Some(ref secret) = creds.password_or_token {
            if secret.trim_start().starts_with("-----BEGIN ") {
                let pass = self
                    .options
                    .ssh_key_passphrase
                    .as_deref()
                    .filter(|s| !s.is_empty());
                let loaded = SshKeyLoader::parse_private_key(secret, pass)?;
                auth.explicit_keys.push(loaded);
            } else if auth.password.is_none() {
                auth.password = Some(secret.clone());
            }
        }
        Ok(auth)
    }

    fn delete_recursive<'a>(
        &'a self,
        sftp: Arc<SftpSession>,
        path: &'a VfsPath,
        cancel: &'a CancellationToken,
    ) -> Pin<Box<dyn Future<Output = RusmitResult<()>> + Send + 'a>> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("SFTP delete cancelled"));
            }
            let meta = sftp
                .symlink_metadata(path.as_str())
                .await
                .map_err(|e| map_sftp_error(e, path.as_str()))?;
            if meta.is_dir() {
                let entries = sftp
                    .read_dir(path.as_str())
                    .await
                    .map_err(|e| map_sftp_error(e, path.as_str()))?;
                for entry in entries {
                    let name = entry.file_name();
                    if name == "." || name == ".." {
                        continue;
                    }
                    validate_sftp_entry_name(&name)?;
                    let child = path.join(&name)?;
                    self.delete_recursive(Arc::clone(&sftp), &child, cancel)
                        .await?;
                }
                sftp.remove_dir(path.as_str())
                    .await
                    .map_err(|e| map_sftp_error(e, path.as_str()))?;
            } else {
                sftp.remove_file(path.as_str())
                    .await
                    .map_err(|e| map_sftp_error(e, path.as_str()))?;
            }
            Ok(())
        })
    }

    async fn stream_relay_copy(
        &self,
        sftp: &SftpSession,
        from: &VfsPath,
        to: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let mut src = sftp
            .open(from.as_str())
            .await
            .map_err(|e| map_sftp_error(e, from.as_str()))?;
        let mut dst = sftp
            .open_with_flags(
                to.as_str(),
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
            )
            .await
            .map_err(|e| map_sftp_error(e, to.as_str()))?;

        let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
        loop {
            if cancel.is_cancelled() {
                let _ = dst.shutdown().await;
                return Err(RusmitError::cancelled("SFTP remote_copy cancelled"));
            }
            let n = src.read(&mut buf).await.map_err(RusmitError::from)?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n]).await.map_err(RusmitError::from)?;
        }
        dst.shutdown().await.map_err(RusmitError::from)?;
        Ok(())
    }
    fn resolve_connect_username(
        &self,
        creds: &ConnectionCredentials,
        ssh_config: &SshConfig,
    ) -> String {
        if !creds.username.trim().is_empty() {
            return creds.username.clone();
        }
        if let Some(alias) = self
            .options
            .ssh_config_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return ssh_config
                .resolve_for_host(alias)
                .user
                .unwrap_or_else(|| creds.username.clone());
        }
        creds.username.clone()
    }

    async fn initialize_sftp_session(
        &self,
        ssh_session: &mut RusshSession,
        creds: &ConnectionCredentials,
        cancel: &CancellationToken,
    ) -> RusmitResult<(SftpSession, VfsPath)> {
        let stream = match ssh_session.open_sftp_stream(cancel).await {
            Ok(s) => s,
            Err(e) => {
                let _ = ssh_session.close().await;
                return Err(e);
            }
        };

        let sftp = match run_with_cancel_and_timeout(
            cancel,
            self.options.deadline_policy.connect_timeout,
            async {
                SftpSession::new(stream)
                    .await
                    .map_err(|e| map_sftp_error(e, "sftp_init"))
            },
        )
        .await
        {
            Ok(s) => s,
            Err(e) => {
                let _ = ssh_session.close().await;
                return Err(e);
            }
        };

        let timeout_secs = self.options.deadline_policy.io_timeout.as_secs().max(1);
        sftp.set_timeout(timeout_secs);

        let pwd_str = if let Some(ref init_path) = creds.initial_path {
            sftp.canonicalize(init_path.as_str())
                .await
                .unwrap_or_else(|_| init_path.as_str().to_string())
        } else {
            sftp.canonicalize(".")
                .await
                .unwrap_or_else(|_| "/".to_string())
        };
        let cwd = VfsPath::parse(&pwd_str).unwrap_or_else(|_| VfsPath::root());
        Ok((sftp, cwd))
    }
}

#[async_trait]
impl RemoteConnection for SftpConnection {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Sftp
    }

    fn transcript(&self) -> Option<&TranscriptSink> {
        self.transcript.as_ref()
    }

    fn as_streaming(&self) -> Option<&dyn StreamingRemoteConnection> {
        Some(self)
    }

    async fn connect(
        &mut self,
        creds: &ConnectionCredentials,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("SFTP connect cancelled"));
        }
        if creds.protocol != ProtocolKind::Sftp {
            return Err(RusmitError::configuration_invalid(format!(
                "SftpConnection requires ProtocolKind::Sftp, got {:?}",
                creds.protocol
            )));
        }

        let port = if creds.port == 0 {
            ProtocolKind::Sftp.default_port()
        } else {
            creds.port
        };
        let ssh_config = self.build_effective_ssh_config()?;
        let effective_username = self.resolve_connect_username(creds, &ssh_config);
        let endpoint = Self::ssh_endpoint(&creds.host, port, &effective_username)?;
        let verifier = self.build_effective_verifier(creds, &ssh_config);
        let auth = self.build_effective_auth(creds, &ssh_config)?;

        self.log_transcript(
            TranscriptDirection::System,
            &format!(
                "SFTP connecting to {}@{}:{}",
                endpoint.username, endpoint.host, endpoint.port
            ),
        );

        let mut connector =
            RusshConnector::new().with_deadline_policy(self.options.deadline_policy.clone());
        if let Some(ref resolver) = self.dns_resolver {
            connector = connector.with_dns_resolver(Arc::clone(resolver));
        }
        if let Some(ref sink) = self.transcript {
            connector = connector.with_transcript(sink.clone());
        }

        let mut ssh_session = connector
            .connect_russh(&endpoint, &ssh_config, &verifier, &auth, cancel)
            .await?;
        let (sftp, cwd) = self
            .initialize_sftp_session(&mut ssh_session, creds, cancel)
            .await?;

        self.log_transcript(
            TranscriptDirection::Incoming,
            &format!("SFTP session initialized; pwd={cwd}"),
        );

        let mut guard = self.state.lock().await;
        if let Some(mut prev) = guard.take() {
            let _ = prev.sftp.close().await;
            let _ = prev.ssh.close().await;
        }
        *guard = Some(ActiveSftpState {
            sftp: Arc::new(sftp),
            ssh: ssh_session,
            cwd,
        });
        Ok(())
    }

    async fn disconnect(&mut self) -> RusmitResult<()> {
        let mut guard = self.state.lock().await;
        if let Some(mut active) = guard.take() {
            self.log_transcript(TranscriptDirection::Outgoing, "SFTP CLOSE");
            let cancel = CancellationToken::new();
            let _ =
                run_with_cancel_and_timeout(&cancel, std::time::Duration::from_secs(2), async {
                    let _ = active.sftp.close().await;
                    let _ = active.ssh.close().await;
                    Ok(())
                })
                .await;
        }
        Ok(())
    }

    async fn pwd(&self, cancel: &CancellationToken) -> RusmitResult<VfsPath> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("SFTP pwd cancelled"));
        }
        let guard = self.state.lock().await;
        let active = guard
            .as_ref()
            .ok_or_else(|| RusmitError::network_io("SFTP session is not connected"))?;
        Ok(active.cwd.clone())
    }

    async fn change_dir(&mut self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("SFTP change_dir cancelled"));
        }
        let sftp = self.active_sftp().await?;
        self.log_transcript(TranscriptDirection::Outgoing, &format!("SFTP STAT {path}"));
        let meta =
            run_with_cancel_and_timeout(cancel, self.options.deadline_policy.io_timeout, async {
                sftp.metadata(path.as_str())
                    .await
                    .map_err(|e| map_sftp_error(e, path.as_str()))
            })
            .await?;
        if !meta.is_dir() {
            return Err(RusmitError::invalid_path(format!(
                "remote path '{path}' is not a directory"
            )));
        }
        let canon = sftp
            .canonicalize(path.as_str())
            .await
            .ok()
            .and_then(|s| VfsPath::parse(&s).ok())
            .unwrap_or_else(|| path.clone());
        let mut guard = self.state.lock().await;
        if let Some(ref mut active) = *guard {
            active.cwd = canon;
        }
        Ok(())
    }

    async fn list_dir(
        &self,
        path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<VfsNode>> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("SFTP list_dir cancelled"));
        }
        let sftp = self.active_sftp().await?;
        self.log_transcript(
            TranscriptDirection::Outgoing,
            &format!("SFTP READDIR {path}"),
        );

        let entries =
            run_with_cancel_and_timeout(cancel, self.options.deadline_policy.io_timeout, async {
                sftp.read_dir(path.as_str())
                    .await
                    .map_err(|e| map_sftp_error(e, path.as_str()))
            })
            .await?;

        let mut nodes = Vec::new();
        for entry in entries {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("SFTP list_dir cancelled"));
            }
            let name = entry.file_name();
            if name == "." || name == ".." {
                continue;
            }
            validate_sftp_entry_name(&name)?;
            let node_path = path.join(&name)?;
            let attrs = entry.metadata();
            let mut node = attrs_to_vfs_node(&name, node_path.clone(), &attrs);
            if node.kind == NodeKind::Alias {
                if let Ok(target) = sftp.read_link(node_path.as_str()).await {
                    node.symlink_target = Some(target);
                }
            }
            nodes.push(node);
        }

        nodes.sort_by(VfsNode::compare_folders_first);
        Ok(nodes)
    }

    async fn stat(&self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<VfsNode> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("SFTP stat cancelled"));
        }
        let sftp = self.active_sftp().await?;
        self.log_transcript(TranscriptDirection::Outgoing, &format!("SFTP LSTAT {path}"));
        let attrs =
            run_with_cancel_and_timeout(cancel, self.options.deadline_policy.io_timeout, async {
                sftp.symlink_metadata(path.as_str())
                    .await
                    .map_err(|e| map_sftp_error(e, path.as_str()))
            })
            .await?;

        let name = path.file_name().unwrap_or("/");
        let mut node = attrs_to_vfs_node(name, path.clone(), &attrs);
        if node.kind == NodeKind::Alias {
            if let Ok(target) = sftp.read_link(path.as_str()).await {
                node.symlink_target = Some(target);
            }
        }
        Ok(node)
    }

    async fn mkdir(
        &self,
        path: &VfsPath,
        perms: Option<&FilePermissions>,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("SFTP mkdir cancelled"));
        }
        let sftp = self.active_sftp().await?;
        self.log_transcript(TranscriptDirection::Outgoing, &format!("SFTP MKDIR {path}"));
        run_with_cancel_and_timeout(cancel, self.options.deadline_policy.io_timeout, async {
            sftp.create_dir(path.as_str())
                .await
                .map_err(|e| map_sftp_error(e, path.as_str()))
        })
        .await?;

        if let Some(p) = perms {
            let mode = p.mode.unwrap_or_else(Self::default_mkdir_mode);
            let attrs = FileAttributes {
                permissions: Some(mode),
                uid: p.uid,
                gid: p.gid,
                ..FileAttributes::empty()
            };
            let _ = sftp.set_metadata(path.as_str(), attrs).await;
        }
        Ok(())
    }

    async fn download(
        &self,
        req: &TransferRequest,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<u8>> {
        let mut out = Vec::new();
        self.download_stream(req, &mut out, None, cancel).await?;
        Ok(out)
    }

    async fn upload(
        &self,
        req: &TransferRequest,
        bytes: &[u8],
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        let mut cursor = std::io::Cursor::new(bytes);
        self.upload_stream(req, &mut cursor, None, cancel).await
    }

    async fn delete(&self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("SFTP delete cancelled"));
        }
        let sftp = self.active_sftp().await?;
        self.log_transcript(
            TranscriptDirection::Outgoing,
            &format!("SFTP DELETE {path}"),
        );
        self.delete_recursive(sftp, path, cancel).await
    }

    async fn rename(
        &self,
        from: &VfsPath,
        to: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("SFTP rename cancelled"));
        }
        let sftp = self.active_sftp().await?;
        self.log_transcript(
            TranscriptDirection::Outgoing,
            &format!("SFTP RENAME {from} -> {to}"),
        );

        let res =
            run_with_cancel_and_timeout(cancel, self.options.deadline_policy.io_timeout, async {
                sftp.rename(from.as_str(), to.as_str())
                    .await
                    .map_err(|e| map_sftp_error(e, from.as_str()))
            })
            .await;

        match res {
            Ok(()) => Ok(()),
            Err(err) if err.protocol_code.as_deref() == Some("SFTP_Failure") => {
                // OpenSSH SFTP v3 fails POSIX rename if destination file exists; unlink non-dir target and retry
                if let Ok(dest_meta) = sftp.symlink_metadata(to.as_str()).await {
                    if !dest_meta.is_dir() {
                        sftp.remove_file(to.as_str())
                            .await
                            .map_err(|e| map_sftp_error(e, to.as_str()))?;
                        return sftp
                            .rename(from.as_str(), to.as_str())
                            .await
                            .map_err(|e| map_sftp_error(e, from.as_str()));
                    }
                }
                Err(err)
            }
            Err(err) => Err(err),
        }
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
        from: &VfsPath,
        to_dir: &VfsPath,
        new_name: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("SFTP remote_copy cancelled"));
        }
        let dest = to_dir.join(new_name)?;
        self.log_transcript(
            TranscriptDirection::Outgoing,
            &format!("SFTP COPY {from} -> {dest}"),
        );

        // Try remote `cp -p` over SSH exec if shell execution is permitted on the server
        let exec_ok = {
            let guard = self.state.lock().await;
            if let Some(ref active) = *guard {
                let cmd = format!(
                    "cp -p {} {}",
                    posix_shell_quote(from.as_str()),
                    posix_shell_quote(dest.as_str())
                );
                matches!(active.ssh.exec_command(&cmd, cancel).await, Ok((0, _, _)))
            } else {
                return Err(RusmitError::network_io("SFTP session is not connected"));
            }
        };

        if exec_ok {
            return Ok(());
        }

        // Fallback: streaming SFTP relay (e.g. ForceCommand internal-sftp servers)
        let sftp = self.active_sftp().await?;
        self.stream_relay_copy(&sftp, from, &dest, cancel).await
    }

    async fn change_attributes(
        &self,
        path: &VfsPath,
        perms: &FilePermissions,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("SFTP change_attributes cancelled"));
        }
        let sftp = self.active_sftp().await?;
        self.log_transcript(
            TranscriptDirection::Outgoing,
            &format!("SFTP SETSTAT {path}"),
        );
        let attrs = FileAttributes {
            permissions: perms.mode,
            uid: perms.uid,
            gid: perms.gid,
            ..FileAttributes::empty()
        };
        run_with_cancel_and_timeout(cancel, self.options.deadline_policy.io_timeout, async {
            sftp.set_metadata(path.as_str(), attrs)
                .await
                .map_err(|e| map_sftp_error(e, path.as_str()))
        })
        .await
    }

    async fn resolve_symlink(
        &self,
        path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<VfsPath> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("SFTP resolve_symlink cancelled"));
        }
        let sftp = self.active_sftp().await?;
        self.log_transcript(
            TranscriptDirection::Outgoing,
            &format!("SFTP READLINK {path}"),
        );
        let target =
            run_with_cancel_and_timeout(cancel, self.options.deadline_policy.io_timeout, async {
                sftp.read_link(path.as_str())
                    .await
                    .map_err(|e| map_sftp_error(e, path.as_str()))
            })
            .await?;

        if target.starts_with('/') {
            VfsPath::parse(&target)
        } else {
            let parent = path.parent().unwrap_or_else(VfsPath::root);
            parent.join(&target)
        }
    }

    async fn create_symlink(
        &self,
        link_path: &VfsPath,
        target: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("SFTP create_symlink cancelled"));
        }
        let sftp = self.active_sftp().await?;
        self.log_transcript(
            TranscriptDirection::Outgoing,
            &format!("SFTP SYMLINK {link_path} -> {target}"),
        );
        // OpenSSH sftp-server expects (targetpath, linkpath) on the wire in SSH_FXP_SYMLINK.
        run_with_cancel_and_timeout(cancel, self.options.deadline_policy.io_timeout, async {
            sftp.symlink(target.as_str(), link_path.as_str())
                .await
                .map_err(|e| map_sftp_error(e, link_path.as_str()))
        })
        .await
    }

    async fn public_url(&self, base_url: &str, path: &VfsPath) -> RusmitResult<String> {
        escape_public_url_path(base_url, path)
    }

    async fn raw_command(&self, command: &str, cancel: &CancellationToken) -> RusmitResult<String> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("SFTP raw_command cancelled"));
        }
        self.log_transcript(TranscriptDirection::Outgoing, command);
        let guard = self.state.lock().await;
        let active = guard
            .as_ref()
            .ok_or_else(|| RusmitError::network_io("SFTP session is not connected"))?;
        let (code, stdout, stderr) = active.ssh.exec_command(command, cancel).await?;
        let combined_trimmed = if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        };
        if code != 0
            && (combined_trimmed.contains("allows sftp connections only")
                || (stdout.trim().is_empty() && !stderr.trim().is_empty()))
        {
            return Err(RusmitError::new(
                ErrorKind::UnsupportedOperation,
                format!("remote command exited with {code}: {combined_trimmed}"),
            ));
        }
        if stderr.is_empty() {
            Ok(stdout)
        } else if stdout.is_empty() {
            Ok(stderr)
        } else {
            Ok(format!("{stdout}\n{stderr}"))
        }
    }

    async fn keep_alive(&self, cancel: &CancellationToken) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("SFTP keep_alive cancelled"));
        }
        let sftp = self.active_sftp().await?;
        run_with_cancel_and_timeout(cancel, self.options.deadline_policy.io_timeout, async {
            sftp.metadata(".")
                .await
                .map(|_| ())
                .map_err(|e| map_sftp_error(e, "."))
        })
        .await
    }
}

#[async_trait]
impl StreamingRemoteConnection for SftpConnection {
    async fn download_stream(
        &self,
        req: &TransferRequest,
        sink: &mut (dyn AsyncWrite + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        req.validate()?;
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("SFTP download cancelled"));
        }
        let sftp = self.active_sftp().await?;
        self.log_transcript(
            TranscriptDirection::Outgoing,
            &format!("SFTP GET {} (offset={})", req.remote_path, req.byte_offset),
        );

        let mut file =
            run_with_cancel_and_timeout(cancel, self.options.deadline_policy.io_timeout, async {
                sftp.open(req.remote_path.as_str())
                    .await
                    .map_err(|e| map_sftp_error(e, req.remote_path.as_str()))
            })
            .await?;

        let total_size = match req.total_size {
            Some(s) => Some(s),
            None => file.metadata().await.ok().and_then(|m| m.size),
        };

        if req.byte_offset > 0 {
            file.seek(SeekFrom::Start(req.byte_offset))
                .await
                .map_err(RusmitError::from)?;
        }

        let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
        let mut total_written = 0u64;
        let item_label = progress.map(|_| req.remote_path.as_str().to_string());
        loop {
            if cancel.is_cancelled() {
                drop(file);
                return Err(RusmitError::cancelled("SFTP download cancelled"));
            }
            let n = tokio::select! {
                _ = cancel.cancelled() => {
                    drop(file);
                    return Err(RusmitError::cancelled("SFTP download cancelled"));
                }
                res = file.read(&mut buf) => res.map_err(RusmitError::from)?,
            };
            if n == 0 {
                break;
            }
            sink.write_all(&buf[..n]).await.map_err(RusmitError::from)?;
            total_written += n as u64;
            if let Some(cb) = progress {
                cb(ProgressSnapshot {
                    bytes_transferred: total_written,
                    total_bytes: total_size.map(|s| s.saturating_sub(req.byte_offset)),
                    items_completed: 0,
                    total_items: Some(1),
                    bytes_per_second: 0,
                    current_item: item_label.clone(),
                });
            }
        }
        sink.flush().await.map_err(RusmitError::from)?;
        if let Some(cb) = progress {
            cb(ProgressSnapshot {
                bytes_transferred: total_written,
                total_bytes: total_size
                    .map(|s| s.saturating_sub(req.byte_offset))
                    .or(Some(total_written)),
                items_completed: 1,
                total_items: Some(1),
                bytes_per_second: 0,
                current_item: item_label,
            });
        }
        Ok(total_written)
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
            return Err(RusmitError::cancelled("SFTP upload cancelled"));
        }
        let sftp = self.active_sftp().await?;
        self.log_transcript(
            TranscriptDirection::Outgoing,
            &format!("SFTP PUT {} (offset={})", req.remote_path, req.byte_offset),
        );

        let flags = if req.byte_offset == 0 {
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE
        } else {
            OpenFlags::CREATE | OpenFlags::WRITE
        };

        let mut file =
            run_with_cancel_and_timeout(cancel, self.options.deadline_policy.io_timeout, async {
                sftp.open_with_flags(req.remote_path.as_str(), flags)
                    .await
                    .map_err(|e| map_sftp_error(e, req.remote_path.as_str()))
            })
            .await?;

        if req.byte_offset > 0 {
            file.seek(SeekFrom::Start(req.byte_offset))
                .await
                .map_err(RusmitError::from)?;
        }

        let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
        let mut uploaded = 0u64;
        let item_label = progress.map(|_| req.remote_path.as_str().to_string());
        loop {
            if cancel.is_cancelled() {
                let _ = file.shutdown().await;
                return Err(RusmitError::cancelled("SFTP upload cancelled"));
            }
            let n = tokio::select! {
                _ = cancel.cancelled() => {
                    let _ = file.shutdown().await;
                    return Err(RusmitError::cancelled("SFTP upload cancelled"));
                }
                res = source.read(&mut buf) => res.map_err(RusmitError::from)?,
            };
            if n == 0 {
                break;
            }
            tokio::select! {
                _ = cancel.cancelled() => {
                    let _ = file.shutdown().await;
                    return Err(RusmitError::cancelled("SFTP upload cancelled"));
                }
                res = file.write_all(&buf[..n]) => res.map_err(RusmitError::from)?,
            }
            uploaded += n as u64;
            if let Some(cb) = progress {
                cb(ProgressSnapshot {
                    bytes_transferred: uploaded,
                    total_bytes: req.total_size,
                    items_completed: 0,
                    total_items: Some(1),
                    bytes_per_second: 0,
                    current_item: item_label.clone(),
                });
            }
        }
        file.shutdown().await.map_err(RusmitError::from)?;
        if let Some(cb) = progress {
            cb(ProgressSnapshot {
                bytes_transferred: uploaded,
                total_bytes: req.total_size.or(Some(uploaded)),
                items_completed: 1,
                total_items: Some(1),
                bytes_per_second: 0,
                current_item: Some(req.remote_path.as_str().to_string()),
            });
        }
        Ok(uploaded)
    }

    async fn stat_filesystem(
        &self,
        path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<Option<FilesystemSpace>> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("SFTP stat_filesystem cancelled"));
        }
        let sftp = self.active_sftp().await?;
        let Ok(Some(vfs)) = sftp.fs_info(path.as_str()).await else {
            return Ok(None);
        };
        let total = vfs.blocks.saturating_mul(vfs.fragment_size);
        let avail = vfs.blocks_avail.saturating_mul(vfs.fragment_size);
        let free = vfs.blocks_free.saturating_mul(vfs.fragment_size);
        let used = total.saturating_sub(free);
        Ok(Some(FilesystemSpace {
            total_bytes: Some(total),
            available_bytes: Some(avail),
            used_bytes: Some(used),
        }))
    }
}

fn attrs_to_vfs_node(name: &str, path: VfsPath, attrs: &FileAttributes) -> VfsNode {
    let kind = if attrs.is_symlink() {
        NodeKind::Alias
    } else if attrs.is_dir() {
        NodeKind::Folder
    } else {
        NodeKind::File
    };
    let size_bytes = attrs.size.unwrap_or(0);
    let modified_at = attrs
        .mtime
        .and_then(|sec| DateTime::<Utc>::from_timestamp(sec as i64, 0));
    let permissions = FilePermissions {
        mode: attrs.permissions.map(|m| m & 0o7777),
        uid: attrs.uid,
        gid: attrs.gid,
        owner: attrs.user.clone(),
        group: attrs.group.clone(),
        s3_acl: None,
    };

    let mut node = VfsNode::new(name, path, kind, size_bytes);
    node.modified_at = modified_at;
    node.permissions = permissions;
    node
}

fn map_sftp_error(err: SftpClientError, context: &str) -> RusmitError {
    match err {
        SftpClientError::Status(status) => {
            let code = SftpStatusCode::from(status.status_code);
            let msg = if status.error_message.is_empty() {
                format!("SFTP {:?} on '{context}'", code)
            } else {
                format!("{}: {}", context, status.error_message)
            };
            SftpConnection::stat_and_mkdir_error(code, &msg)
        }
        SftpClientError::Timeout => RusmitError::timeout(format!("SFTP timeout on '{context}'")),
        SftpClientError::IO(msg) => {
            RusmitError::network_io(format!("SFTP I/O error on '{context}': {msg}"))
        }
        SftpClientError::Limited(msg) => {
            RusmitError::network_io(format!("SFTP limit exceeded on '{context}': {msg}"))
        }
        SftpClientError::UnexpectedPacket => {
            RusmitError::malformed_response(format!("unexpected SFTP packet on '{context}'"))
        }
        SftpClientError::UnexpectedBehavior(msg) => {
            RusmitError::network_io(format!("SFTP protocol error on '{context}': {msg}"))
        }
    }
}

pub fn validate_sftp_entry_name(name: &str) -> RusmitResult<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.contains("..")
        || name.chars().any(|c| c.is_control())
    {
        return Err(RusmitError::malformed_response(format!(
            "unsafe SFTP directory entry name '{}'",
            name.replace('\0', "\\0")
        )));
    }
    Ok(())
}

fn posix_shell_quote(arg: &str) -> String {
    let escaped = arg.replace('\'', "'\\''");
    format!("'{escaped}'")
}

fn expand_tilde_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    if trimmed == "~" {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home);
        }
    } else if let Some(rest) = trimmed.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sftp_status_codes_errors_and_shell_helpers_matrix() {
        let matrix = [
            (RusshStatusCode::Ok, SftpStatusCode::Ok, ErrorKind::Internal),
            (
                RusshStatusCode::Eof,
                SftpStatusCode::Eof,
                ErrorKind::Internal,
            ),
            (
                RusshStatusCode::NoSuchFile,
                SftpStatusCode::NoSuchFile,
                ErrorKind::NotFound,
            ),
            (
                RusshStatusCode::PermissionDenied,
                SftpStatusCode::PermissionDenied,
                ErrorKind::PermissionDenied,
            ),
            (
                RusshStatusCode::Failure,
                SftpStatusCode::Failure,
                ErrorKind::NetworkIo,
            ),
            (
                RusshStatusCode::BadMessage,
                SftpStatusCode::BadMessage,
                ErrorKind::MalformedResponse,
            ),
            (
                RusshStatusCode::NoConnection,
                SftpStatusCode::NoConnection,
                ErrorKind::NetworkIo,
            ),
            (
                RusshStatusCode::ConnectionLost,
                SftpStatusCode::ConnectionLost,
                ErrorKind::NetworkIo,
            ),
            (
                RusshStatusCode::OpUnsupported,
                SftpStatusCode::OpUnsupported,
                ErrorKind::UnsupportedOperation,
            ),
        ];
        assert_eq!(matrix.len(), 9);
        for (raw, mapped, expected_kind) in matrix {
            let code = SftpStatusCode::from(raw);
            assert_eq!(code, mapped);
            assert_eq!(map_sftp_status_to_error_kind(code), expected_kind);
            let err = SftpConnection::stat_and_mkdir_error(code, "ctx");
            assert_eq!(err.kind, expected_kind);
            assert_eq!(
                err.protocol_code.as_deref(),
                Some(format!("SFTP_{mapped:?}").as_str())
            );
        }

        assert_eq!(SftpConnection::default_mkdir_mode(), 0o755);
        assert_eq!(posix_shell_quote("/a b/o'clock"), "'/a b/o'\\''clock'");
        assert_eq!(
            expand_tilde_path(Path::new("/var/key")),
            PathBuf::from("/var/key")
        );
        assert!(
            !expand_tilde_path(Path::new("~/id_test"))
                .as_os_str()
                .is_empty()
        );
        assert!(!expand_tilde_path(Path::new("~")).as_os_str().is_empty());

        assert_eq!(
            map_sftp_error(SftpClientError::Timeout, "op").kind,
            ErrorKind::Timeout
        );
        assert_eq!(
            map_sftp_error(SftpClientError::IO("x".into()), "op").kind,
            ErrorKind::NetworkIo
        );
        assert_eq!(
            map_sftp_error(SftpClientError::Limited("x".into()), "op").kind,
            ErrorKind::NetworkIo
        );
        assert_eq!(
            map_sftp_error(SftpClientError::UnexpectedPacket, "op").kind,
            ErrorKind::MalformedResponse
        );
        assert_eq!(
            map_sftp_error(SftpClientError::UnexpectedBehavior("x".into()), "op").kind,
            ErrorKind::NetworkIo
        );
    }

    #[tokio::test]
    async fn sftp_builders_endpoints_and_disconnected_guards() {
        let ep = SftpConnection::ssh_endpoint("sftp.example.test", 2222, "alice").unwrap();
        assert_eq!(ep.port, 2222);
        assert_eq!(
            SftpConnection::ssh_endpoint("", 22, "alice")
                .unwrap_err()
                .kind,
            ErrorKind::ConfigurationInvalid
        );

        let sink = TranscriptSink::new("sftp-ut", 16);
        let mut conn = SftpConnection::default()
            .with_options(ConnectionOptions {
                use_ssh_agent: Some(false),
                pinned_fingerprint: Some("aa11bb22".to_string()),
                ..ConnectionOptions::default()
            })
            .with_ssh_config(SshConfig::default())
            .with_host_key_verifier(HostKeyVerifier::new(false))
            .with_auth_pipeline(SshAuthPipeline::default().with_password("mock-pw"))
            .with_transcript(sink);

        assert_eq!(conn.protocol(), ProtocolKind::Sftp);
        assert!(conn.transcript().is_some());
        assert!(conn.as_streaming().is_some());
        assert!(format!("{conn:?}").contains("SftpConnection"));

        let cancel = CancellationToken::new();
        let wrong_proto = ConnectionCredentials {
            protocol: ProtocolKind::Ftp,
            host: "127.0.0.1".to_string(),
            port: 21,
            username: "u".to_string(),
            password_or_token: None,
            initial_path: None,
            trust_policy: TlsTrustPolicy::default(),
        };
        assert_eq!(
            conn.connect(&wrong_proto, &cancel).await.unwrap_err().kind,
            ErrorKind::ConfigurationInvalid
        );
        assert_eq!(
            conn.pwd(&cancel).await.unwrap_err().kind,
            ErrorKind::NetworkIo
        );
        assert_eq!(
            conn.keep_alive(&cancel).await.unwrap_err().kind,
            ErrorKind::NetworkIo
        );
        assert_eq!(
            conn.public_url(
                "https://dl.example.test",
                &VfsPath::parse("/a b.txt").unwrap()
            )
            .await
            .unwrap(),
            "https://dl.example.test/a%20b.txt"
        );
        conn.disconnect().await.unwrap();
    }

    #[test]
    fn maps_russh_sftp_attributes_to_vfs_node() {
        let mut attrs = FileAttributes::empty();
        attrs.size = Some(4096);
        attrs.uid = Some(1001);
        attrs.gid = Some(1001);
        attrs.mtime = Some(1_700_000_000);
        attrs.permissions = Some(0o100644);
        attrs.set_regular(true);

        let node = attrs_to_vfs_node(
            "report.csv",
            VfsPath::parse("/upload/report.csv").expect("path"),
            &attrs,
        );
        assert_eq!(node.kind, NodeKind::File);
        assert_eq!(node.size_bytes, 4096);
        assert_eq!(node.permissions.mode, Some(0o644));
        assert_eq!(node.permissions.uid, Some(1001));
        assert!(node.modified_at.is_some());
    }

    #[test]
    fn rejects_malicious_sftp_entry_names() {
        assert!(validate_sftp_entry_name("report.csv").is_ok());
        assert!(validate_sftp_entry_name(".env").is_ok());

        for bad in [
            "../../etc/passwd",
            "sub/file.txt",
            "sub\\file.txt",
            "bad\0name",
            "foo..bar",
            "..hidden",
            "line\nbreak",
            "",
            ".",
            "..",
        ] {
            let err = validate_sftp_entry_name(bad)
                .expect_err("malicious server entry name must be rejected");
            assert_eq!(err.kind, ErrorKind::MalformedResponse);
        }
    }
}
