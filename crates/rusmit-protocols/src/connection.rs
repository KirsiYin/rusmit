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

    #[test]
    fn connection_credentials_redact_debug() {
        let creds = ConnectionCredentials {
            protocol: ProtocolKind::Sftp,
            host: "127.0.0.1".to_string(),
            port: 2222,
            username: "testuser".to_string(),
            password_or_token: Some("top_secret_pass_999".to_string()),
            initial_path: None,
            trust_policy: TlsTrustPolicy::default(),
        };
        let dbg = format!("{creds:?}");
        assert!(!dbg.contains("top_secret_pass_999"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn remote_connection_and_fxp_traits_object_safe() {
        fn _assert_object_safe(_: &dyn RemoteConnection) {}
        fn _assert_streaming_object_safe(_: &dyn StreamingRemoteConnection) {}
        fn _assert_fxp_object_safe(_: &dyn FxpCapable) {}
        fn _assert_factory_object_safe(_: &dyn ConnectionFactory) {}
    }

    #[tokio::test]
    async fn default_streaming_adapter_roundtrips_and_respects_cancel() {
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

        let adapter = DefaultStreamingAdapter(&conn);
        let mut src = std::io::Cursor::new(b"hello-world".to_vec());
        let uploaded = adapter
            .upload_stream(&req, &mut src, None, &cancel)
            .await
            .expect("upload_stream");
        assert_eq!(uploaded, 11);

        let mut sink = Vec::new();
        let downloaded = adapter
            .download_stream(&req, &mut sink, None, &cancel)
            .await
            .expect("download_stream");
        assert_eq!(downloaded, 11);
        assert_eq!(sink, b"hello-world");

        let pre_cancel = CancellationToken::new();
        pre_cancel.cancel();
        let err = adapter
            .download_stream(&req, &mut sink, None, &pre_cancel)
            .await
            .expect_err("cancelled download_stream must fail");
        assert_eq!(err.kind, ErrorKind::Cancelled);
    }

    #[test]
    fn transfer_request_validates_resume_offset() {
        let ok_req = TransferRequest {
            remote_path: VfsPath::parse("/upload/file.bin").expect("path"),
            byte_offset: 512,
            total_size: Some(1024),
            gzipped: false,
        };
        assert!(ok_req.validate().is_ok());

        let bad_req = TransferRequest {
            remote_path: VfsPath::parse("/upload/file.bin").expect("path"),
            byte_offset: 2048,
            total_size: Some(1024),
            gzipped: false,
        };
        let err = bad_req.validate().expect_err("offset > total must fail");
        assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);
    }

    #[test]
    fn public_url_escapes_path_segments() {
        let path = VfsPath::parse("/my folder/hello world.txt").expect("valid path");
        let url =
            escape_public_url_path("https://cdn.example.com/root", &path).expect("escapes cleanly");
        assert_eq!(
            url,
            "https://cdn.example.com/root/my%20folder/hello%20world.txt"
        );
    }
}
