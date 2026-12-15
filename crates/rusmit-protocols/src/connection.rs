use crate::protocol::ProtocolKind;
use async_trait::async_trait;
use rusmit_core::{
    CancellationToken, DeadlinePolicy, ProgressSnapshot, RusmitError, RusmitResult, TlsTrustPolicy,
    TranscriptSink,
};
use rusmit_vfs::{FilePermissions, VfsNode, VfsPath};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub type ProgressCallback = Arc<dyn Fn(ProgressSnapshot) + Send + Sync>;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesystemSpace {
    pub total_bytes: Option<u64>,
    pub available_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionCredentials {
    pub protocol: ProtocolKind,
    pub host: String,
    pub port: u16,
    pub username: String,
    #[serde(skip_serializing)]
    pub password_or_token: Option<String>,
    pub initial_path: Option<VfsPath>,
    pub trust_policy: TlsTrustPolicy,
}

impl fmt::Debug for ConnectionCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionCredentials")
            .field("protocol", &self.protocol)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field(
                "password_or_token",
                &self.password_or_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("initial_path", &self.initial_path)
            .field("trust_policy", &self.trust_policy)
            .finish()
    }
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionOptions {
    pub deadline_policy: DeadlinePolicy,
    pub aws_profile: Option<String>,
    pub ssh_config_path: Option<PathBuf>,
    #[serde(default)]
    pub ssh_key_path: Option<PathBuf>,
    #[serde(default, skip_serializing)]
    pub ssh_key_passphrase: Option<String>,
    #[serde(default)]
    pub use_ssh_agent: Option<bool>,
    #[serde(default)]
    pub ssh_config_host: Option<String>,
    #[serde(default)]
    pub s3_region: Option<String>,
    #[serde(default)]
    pub s3_path_style: Option<bool>,
    pub insecure_testbed: bool,
    pub pinned_fingerprint: Option<String>,
}

impl fmt::Debug for ConnectionOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionOptions")
            .field("deadline_policy", &self.deadline_policy)
            .field("aws_profile", &self.aws_profile)
            .field("ssh_config_path", &self.ssh_config_path)
            .field("ssh_key_path", &self.ssh_key_path)
            .field(
                "ssh_key_passphrase",
                &self.ssh_key_passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .field("use_ssh_agent", &self.use_ssh_agent)
            .field("ssh_config_host", &self.ssh_config_host)
            .field("s3_region", &self.s3_region)
            .field("s3_path_style", &self.s3_path_style)
            .field("insecure_testbed", &self.insecure_testbed)
            .field("pinned_fingerprint", &self.pinned_fingerprint)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferRequest {
    pub remote_path: VfsPath,
    pub byte_offset: u64,
    pub total_size: Option<u64>,
    pub gzipped: bool,
}

impl TransferRequest {
    pub fn validate(&self) -> RusmitResult<()> {
        if let Some(total) = self.total_size {
            if self.byte_offset > total {
                return Err(RusmitError::configuration_invalid(format!(
                    "resume byte_offset {} exceeds total_size {}",
                    self.byte_offset, total
                )));
            }
        }
        Ok(())
    }
}

pub fn escape_public_url_path(base_url: &str, path: &VfsPath) -> RusmitResult<String> {
    let mut parsed = url::Url::parse(base_url).map_err(|e| {
        RusmitError::configuration_invalid(format!("invalid public base URL '{base_url}': {e}"))
    })?;
    {
        let mut segs = parsed
            .path_segments_mut()
            .map_err(|_| RusmitError::configuration_invalid("public base URL cannot be a base"))?;
        for seg in path.segments() {
            segs.push(seg);
        }
    }
    Ok(parsed.into())
}

#[async_trait]
pub trait RemoteConnection: Send + Sync {
    fn protocol(&self) -> ProtocolKind;
    fn transcript(&self) -> Option<&TranscriptSink> {
        None
    }

    fn as_fxp_capable_mut(&mut self) -> Option<&mut dyn FxpCapable> {
        None
    }

    fn as_streaming(&self) -> Option<&dyn StreamingRemoteConnection> {
        None
    }

    async fn connect(
        &mut self,
        creds: &ConnectionCredentials,
        cancel: &CancellationToken,
    ) -> RusmitResult<()>;
    async fn disconnect(&mut self) -> RusmitResult<()>;
    async fn pwd(&self, cancel: &CancellationToken) -> RusmitResult<VfsPath>;
    async fn change_dir(&mut self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<()>;
    async fn list_dir(
        &self,
        path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<VfsNode>>;
    async fn stat(&self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<VfsNode>;
    async fn mkdir(
        &self,
        path: &VfsPath,
        perms: Option<&FilePermissions>,
        cancel: &CancellationToken,
    ) -> RusmitResult<()>;
    async fn download(
        &self,
        req: &TransferRequest,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<u8>>;
    async fn upload(
        &self,
        req: &TransferRequest,
        bytes: &[u8],
        cancel: &CancellationToken,
    ) -> RusmitResult<u64>;
    async fn delete(&self, path: &VfsPath, cancel: &CancellationToken) -> RusmitResult<()>;
    async fn rename(
        &self,
        from: &VfsPath,
        to: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<()>;
    async fn move_node(
        &self,
        from: &VfsPath,
        to_dir: &VfsPath,
        new_name: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<()>;
    async fn remote_copy(
        &self,
        from: &VfsPath,
        to_dir: &VfsPath,
        new_name: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<()>;
    async fn change_attributes(
        &self,
        path: &VfsPath,
        perms: &FilePermissions,
        cancel: &CancellationToken,
    ) -> RusmitResult<()>;
    async fn resolve_symlink(
        &self,
        path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<VfsPath>;
    async fn create_symlink(
        &self,
        link_path: &VfsPath,
        target: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<()>;
    async fn public_url(&self, base_url: &str, path: &VfsPath) -> RusmitResult<String>;
    async fn raw_command(&self, command: &str, cancel: &CancellationToken) -> RusmitResult<String>;
    async fn keep_alive(&self, cancel: &CancellationToken) -> RusmitResult<()>;
}

#[async_trait]
pub trait StreamingRemoteConnection: RemoteConnection {
    async fn download_stream(
        &self,
        req: &TransferRequest,
        sink: &mut (dyn AsyncWrite + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64>;

    async fn upload_stream(
        &self,
        req: &TransferRequest,
        source: &mut (dyn AsyncRead + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64>;

    async fn stat_filesystem(
        &self,
        path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<Option<FilesystemSpace>> {
        let _ = (path, cancel);
        Ok(None)
    }
}

pub struct DefaultStreamingAdapter<'a, C: RemoteConnection + ?Sized>(pub &'a C);

impl<'a, C: RemoteConnection + ?Sized> DefaultStreamingAdapter<'a, C> {
    pub async fn download_stream(
        &self,
        req: &TransferRequest,
        sink: &mut (dyn AsyncWrite + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("download_stream cancelled"));
        }
        let data = self.0.download(req, cancel).await?;
        let total = data.len() as u64;
        let mut written = 0u64;
        for chunk in data.chunks(64 * 1024) {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("download_stream cancelled"));
            }
            sink.write_all(chunk).await?;
            written += chunk.len() as u64;
            if let Some(cb) = progress {
                cb(ProgressSnapshot {
                    bytes_transferred: written,
                    total_bytes: Some(total),
                    items_completed: if written == total { 1 } else { 0 },
                    total_items: Some(1),
                    bytes_per_second: 0,
                    current_item: Some(req.remote_path.as_str().to_string()),
                });
            }
        }
        sink.flush().await?;
        Ok(written)
    }

    pub async fn upload_stream(
        &self,
        req: &TransferRequest,
        source: &mut (dyn AsyncRead + Send + Unpin),
        progress: Option<&ProgressCallback>,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("upload_stream cancelled"));
        }
        let mut buf = Vec::new();
        let mut scratch = [0u8; 64 * 1024];
        loop {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("upload_stream cancelled"));
            }
            let n = source.read(&mut scratch).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&scratch[..n]);
        }
        let uploaded = self.0.upload(req, &buf, cancel).await?;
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
}

#[async_trait]
pub trait FxpCapable: RemoteConnection {
    async fn fxp_transfer_to(
        &mut self,
        src_path: &VfsPath,
        dest: &mut dyn FxpCapable,
        dest_path: &VfsPath,
        cancel: &CancellationToken,
    ) -> RusmitResult<u64>;

    fn as_fxp_trait_mut(&mut self) -> &mut dyn FxpCapable
    where
        Self: Sized,
    {
        self
    }
}

#[async_trait]
pub trait ConnectionFactory: Send + Sync {
    async fn open(
        &self,
        creds: &ConnectionCredentials,
        transcript: Option<TranscriptSink>,
        cancel: &CancellationToken,
    ) -> RusmitResult<Box<dyn RemoteConnection>>;

    async fn open_with_options(
        &self,
        creds: &ConnectionCredentials,
        options: &ConnectionOptions,
        transcript: Option<TranscriptSink>,
        cancel: &CancellationToken,
    ) -> RusmitResult<Box<dyn RemoteConnection>> {
        let _ = options;
        self.open(creds, transcript, cancel).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusmit_core::ErrorKind;
    use std::sync::Mutex;

    struct DummyRemote {
        data: Mutex<Vec<u8>>,
    }

    #[async_trait]
    impl RemoteConnection for DummyRemote {
        fn protocol(&self) -> ProtocolKind {
            ProtocolKind::Sftp
        }
        async fn connect(
            &mut self,
            _creds: &ConnectionCredentials,
            _cancel: &CancellationToken,
        ) -> RusmitResult<()> {
            Ok(())
        }
        async fn disconnect(&mut self) -> RusmitResult<()> {
            Ok(())
        }
        async fn pwd(&self, _cancel: &CancellationToken) -> RusmitResult<VfsPath> {
            Ok(VfsPath::root())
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
            _path: &VfsPath,
            _cancel: &CancellationToken,
        ) -> RusmitResult<Vec<VfsNode>> {
            Ok(Vec::new())
        }
        async fn stat(&self, path: &VfsPath, _cancel: &CancellationToken) -> RusmitResult<VfsNode> {
            Ok(VfsNode::new(
                "f",
                path.clone(),
                rusmit_vfs::NodeKind::File,
                0,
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
            _req: &TransferRequest,
            _cancel: &CancellationToken,
        ) -> RusmitResult<Vec<u8>> {
            Ok(self.data.lock().expect("lock").clone())
        }
        async fn upload(
            &self,
            _req: &TransferRequest,
            bytes: &[u8],
            _cancel: &CancellationToken,
        ) -> RusmitResult<u64> {
            *self.data.lock().expect("lock") = bytes.to_vec();
            Ok(bytes.len() as u64)
        }
        async fn delete(&self, _path: &VfsPath, _cancel: &CancellationToken) -> RusmitResult<()> {
            Ok(())
        }
        async fn rename(
            &self,
            _from: &VfsPath,
            _to: &VfsPath,
            _cancel: &CancellationToken,
        ) -> RusmitResult<()> {
            Ok(())
        }
        async fn move_node(
            &self,
            _from: &VfsPath,
            _to_dir: &VfsPath,
            _new_name: &str,
            _cancel: &CancellationToken,
        ) -> RusmitResult<()> {
            Ok(())
        }
        async fn remote_copy(
            &self,
            _from: &VfsPath,
            _to_dir: &VfsPath,
            _new_name: &str,
            _cancel: &CancellationToken,
        ) -> RusmitResult<()> {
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
            escape_public_url_path(base_url, path)
        }
        async fn raw_command(
            &self,
            _command: &str,
            _cancel: &CancellationToken,
        ) -> RusmitResult<String> {
            Ok(String::new())
        }
        async fn keep_alive(&self, _cancel: &CancellationToken) -> RusmitResult<()> {
            Ok(())
        }
    }

    #[async_trait]
    impl StreamingRemoteConnection for DummyRemote {
        async fn download_stream(
            &self,
            req: &TransferRequest,
            sink: &mut (dyn AsyncWrite + Send + Unpin),
            progress: Option<&ProgressCallback>,
            cancel: &CancellationToken,
        ) -> RusmitResult<u64> {
            DefaultStreamingAdapter(self)
                .download_stream(req, sink, progress, cancel)
                .await
        }

        async fn upload_stream(
            &self,
            req: &TransferRequest,
            source: &mut (dyn AsyncRead + Send + Unpin),
            progress: Option<&ProgressCallback>,
            cancel: &CancellationToken,
        ) -> RusmitResult<u64> {
            DefaultStreamingAdapter(self)
                .upload_stream(req, source, progress, cancel)
                .await
        }
    }

    #[async_trait]
    impl FxpCapable for DummyRemote {
        async fn fxp_transfer_to(
            &mut self,
            _src_path: &VfsPath,
            _dest: &mut dyn FxpCapable,
            _dest_path: &VfsPath,
            _cancel: &CancellationToken,
        ) -> RusmitResult<u64> {
            Ok(42)
        }
    }

    struct DummyFactory;

    #[async_trait]
    impl ConnectionFactory for DummyFactory {
        async fn open(
            &self,
            _creds: &ConnectionCredentials,
            _transcript: Option<TranscriptSink>,
            _cancel: &CancellationToken,
        ) -> RusmitResult<Box<dyn RemoteConnection>> {
            Ok(Box::new(DummyRemote {
                data: Mutex::new(Vec::new()),
            }))
        }
    }

    #[test]
    fn connection_options_and_credentials_matrix_across_all_protocols() {
        let opts = ConnectionOptions {
            deadline_policy: DeadlinePolicy::new(
                std::time::Duration::from_secs(5),
                std::time::Duration::from_secs(15),
            ),
            aws_profile: Some("prod".to_string()),
            ssh_config_path: Some(PathBuf::from("/tmp/ssh_cfg")),
            ssh_key_path: Some(PathBuf::from("/tmp/id_ed25519")),
            ssh_key_passphrase: Some("hidden_pass_42".to_string()),
            use_ssh_agent: Some(false),
            ssh_config_host: Some("bastion".to_string()),
            s3_region: Some("eu-west-1".to_string()),
            s3_path_style: Some(true),
            insecure_testbed: false,
            pinned_fingerprint: Some("aa11bb22".to_string()),
        };
        let opts_dbg = format!("{opts:?}");
        assert!(!opts_dbg.contains("hidden_pass_42"));
        assert!(opts_dbg.contains("[REDACTED]"));
        let opts_json = serde_json::to_string(&opts).expect("serialize opts");
        assert!(!opts_json.contains("hidden_pass_42"));

        let policies = [
            TlsTrustPolicy::SystemRootsStrict,
            TlsTrustPolicy::InsecureTestbedOnly,
            TlsTrustPolicy::allow_fingerprint("DEADBEEF"),
        ];
        assert_eq!(ProtocolKind::all_variants().len(), 18);
        for (idx, &protocol) in ProtocolKind::all_variants().iter().enumerate() {
            let creds = ConnectionCredentials {
                protocol,
                host: format!("host-{idx}.example.test"),
                port: protocol.default_port(),
                username: "matrix_user".to_string(),
                password_or_token: Some("top_secret_pass_999".to_string()),
                initial_path: Some(VfsPath::root()),
                trust_policy: policies[idx % policies.len()].clone(),
            };
            let dbg = format!("{creds:?}");
            assert!(!dbg.contains("top_secret_pass_999"));
            assert!(dbg.contains("[REDACTED]"));
            let json = serde_json::to_string(&creds).expect("serialize creds");
            assert!(!json.contains("top_secret_pass_999"));
        }
    }

    #[tokio::test]
    async fn traits_defaults_and_object_safety_contracts() {
        let mut dummy = DummyRemote {
            data: Mutex::new(Vec::new()),
        };
        let cancel = CancellationToken::new();
        assert!(dummy.transcript().is_none());
        assert!(dummy.as_fxp_capable_mut().is_none());
        assert!(dummy.as_streaming().is_none());
        assert_eq!(
            dummy
                .stat_filesystem(&VfsPath::root(), &cancel)
                .await
                .expect("default stat_filesystem"),
            None
        );

        let fxp_ref: &mut dyn FxpCapable = dummy.as_fxp_trait_mut();
        assert_eq!(fxp_ref.protocol(), ProtocolKind::Sftp);

        let stream_ref: &dyn StreamingRemoteConnection = &dummy;
        assert_eq!(stream_ref.protocol(), ProtocolKind::Sftp);

        let factory: &dyn ConnectionFactory = &DummyFactory;
        let creds = ConnectionCredentials {
            protocol: ProtocolKind::Sftp,
            host: "127.0.0.1".to_string(),
            port: 22,
            username: "u".to_string(),
            password_or_token: None,
            initial_path: None,
            trust_policy: TlsTrustPolicy::default(),
        };
        let opened = factory
            .open_with_options(&creds, &ConnectionOptions::default(), None, &cancel)
            .await
            .expect("default open_with_options");
        assert_eq!(opened.protocol(), ProtocolKind::Sftp);
    }

    #[tokio::test]
    async fn default_streaming_adapter_progress_and_cancellation() {
        let conn = DummyRemote {
            data: Mutex::new(Vec::new()),
        };
        let cancel = CancellationToken::new();
        let req = TransferRequest {
            remote_path: VfsPath::parse("/upload/blob.bin").expect("path"),
            byte_offset: 0,
            total_size: Some(11),
            gzipped: false,
        };
        let events = Arc::new(Mutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let cb: ProgressCallback = Arc::new(move |snap| {
            events_cb.lock().expect("lock").push(snap.bytes_transferred);
        });

        let adapter = DefaultStreamingAdapter(&conn);
        let mut src = std::io::Cursor::new(b"hello-world".to_vec());
        let uploaded = adapter
            .upload_stream(&req, &mut src, Some(&cb), &cancel)
            .await
            .expect("upload_stream");
        assert_eq!(uploaded, 11);

        let mut sink = Vec::new();
        let downloaded = adapter
            .download_stream(&req, &mut sink, Some(&cb), &cancel)
            .await
            .expect("download_stream");
        assert_eq!(downloaded, 11);
        assert_eq!(sink, b"hello-world");
        assert_eq!(events.lock().expect("lock").len(), 2);

        let pre_cancel = CancellationToken::new();
        pre_cancel.cancel();
        let mut src2 = std::io::Cursor::new(b"x".to_vec());
        assert_eq!(
            adapter
                .upload_stream(&req, &mut src2, None, &pre_cancel)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::Cancelled
        );
        assert_eq!(
            adapter
                .download_stream(&req, &mut sink, None, &pre_cancel)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::Cancelled
        );
    }

    #[test]
    fn transfer_request_and_public_url_validation() {
        let ok_req = TransferRequest {
            remote_path: VfsPath::parse("/upload/file.bin").expect("path"),
            byte_offset: 512,
            total_size: Some(1024),
            gzipped: false,
        };
        assert!(ok_req.validate().is_ok());

        let bad_req = TransferRequest {
            byte_offset: 2048,
            ..ok_req
        };
        assert_eq!(
            bad_req.validate().unwrap_err().kind,
            ErrorKind::ConfigurationInvalid
        );

        let path = VfsPath::parse("/my folder/hello world.txt").expect("valid path");
        let url =
            escape_public_url_path("https://cdn.example.com/root", &path).expect("escapes cleanly");
        assert_eq!(
            url,
            "https://cdn.example.com/root/my%20folder/hello%20world.txt"
        );
        assert_eq!(
            escape_public_url_path("://bad", &path).unwrap_err().kind,
            ErrorKind::ConfigurationInvalid
        );
        assert_eq!(
            escape_public_url_path("data:text/plain,hi", &path)
                .unwrap_err()
                .kind,
            ErrorKind::ConfigurationInvalid
        );
    }
}
