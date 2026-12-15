use crate::auth::SshAuthPipeline;
use crate::config::{
    JumpHop, ResolvedSshHostConfig, SshConfig, StrictHostKeyChecking, VerifyHostKeyDns,
};
use crate::host_key::{
    HostKeyDecision, HostKeyVerifier, SshfpDnsResolver, SystemSshfpDnsResolver,
    verify_sshfp_for_key,
};
use crate::keys::russh_public_to_ssh_key;
use async_trait::async_trait;
use rusmit_core::{
    CancellationToken, DeadlinePolicy, RusmitError, RusmitResult, TranscriptDirection,
    TranscriptSink, run_with_cancel_and_timeout,
};
use russh::client::{self, Handle, Msg};
use russh::{Channel, ChannelMsg, Disconnect};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex as AsyncMutex;

pub trait SshStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin + ?Sized> SshStream for T {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshEndpoint {
    pub host: String,
    pub port: u16,
    pub username: String,
}

impl SshEndpoint {
    pub fn new(
        host: impl Into<String>,
        port: u16,
        username: impl Into<String>,
    ) -> RusmitResult<Self> {
        let host = host.into();
        let username = username.into();
        if host.trim().is_empty() || port == 0 {
            return Err(RusmitError::configuration_invalid(
                "SSH endpoint requires non-empty host and port >= 1",
            ));
        }
        Ok(Self {
            host,
            port,
            username,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortForwardSpec {
    pub local_port: u16,
    pub remote_host: String,
    pub remote_port: u16,
}

impl PortForwardSpec {
    pub fn new(
        local_port: u16,
        remote_host: impl Into<String>,
        remote_port: u16,
    ) -> RusmitResult<Self> {
        let remote_host = remote_host.into();
        if local_port == 0 || remote_port == 0 || remote_host.trim().is_empty() {
            return Err(RusmitError::configuration_invalid(
                "PortForwardSpec requires non-empty remote host and ports >= 1",
            ));
        }
        Ok(Self {
            local_port,
            remote_host,
            remote_port,
        })
    }
}

#[async_trait]
pub trait SshSession: Send + Sync {
    async fn exec_command(
        &self,
        command: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<(i32, String, String)>;

    async fn open_sftp_stream(
        &self,
        cancel: &CancellationToken,
    ) -> RusmitResult<Box<dyn SshStream>> {
        let _ = cancel;
        Err(RusmitError::unsupported(
            "SFTP subsystem channel is not supported on this SSH session",
        ))
    }

    async fn close(&mut self) -> RusmitResult<()>;
}

#[async_trait]
pub trait SshConnector: Send + Sync {
    async fn connect(
        &self,
        endpoint: &SshEndpoint,
        config: &SshConfig,
        verifier: &HostKeyVerifier,
        cancel: &CancellationToken,
    ) -> RusmitResult<Box<dyn SshSession>>;
}

// --- ProxyCommand stdio transport ---

struct ChildStdioStream {
    stdin: ChildStdin,
    stdout: ChildStdout,
    _child: Child,
}

impl ChildStdioStream {
    fn spawn(command: &str) -> RusmitResult<Self> {
        if command.trim().is_empty() || command.chars().any(|c| c.is_control() && c != '\t') {
            return Err(RusmitError::configuration_invalid("invalid ProxyCommand"));
        }
        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg(command)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut child = cmd.spawn().map_err(|e| {
            RusmitError::network_io(format!("failed to spawn ProxyCommand '{command}': {e}"))
        })?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| RusmitError::network_io("ProxyCommand child missing stdin pipe"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| RusmitError::network_io("ProxyCommand child missing stdout pipe"))?;
        Ok(Self {
            stdin,
            stdout,
            _child: child,
        })
    }
}

impl AsyncRead for ChildStdioStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

impl AsyncWrite for ChildStdioStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stdin).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdin).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdin).poll_shutdown(cx)
    }
}

// --- russh client::Handler ---

type RemoteForwardMap = Arc<Mutex<HashMap<(String, u32), (String, u16)>>>;

pub(crate) struct ClientHandler {
    host: String,
    port: u16,
    verifier: HostKeyVerifier,
    verify_dns: crate::config::VerifyHostKeyDns,
    dns_resolver: Option<Arc<dyn SshfpDnsResolver>>,
    host_key_error: Arc<Mutex<Option<RusmitError>>>,
    remote_forwards: RemoteForwardMap,
    cancel: CancellationToken,
}

#[async_trait]
impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::key::PublicKey,
    ) -> Result<bool, Self::Error> {
        let ssh_pk = match russh_public_to_ssh_key(server_public_key) {
            Ok(pk) => pk,
            Err(e) => {
                if let Ok(mut guard) = self.host_key_error.lock() {
                    *guard = Some(e);
                }
                return Ok(false);
            }
        };

        // 1. Check @revoked, pinned fingerprints, and existing known_hosts entries first
        let known_decision = match self
            .verifier
            .check_known_hosts_only(&self.host, self.port, &ssh_pk)
        {
            Ok(d) => d,
            Err(e) => {
                if let Ok(mut guard) = self.host_key_error.lock() {
                    *guard = Some(e);
                }
                return Ok(false);
            }
        };

        // 2. Verify DNS SSHFP when VerifyHostKeyDNS is Yes or Ask (before rejecting unknown keys!)
        let mut dns_verified = false;
        if matches!(
            self.verify_dns,
            VerifyHostKeyDns::Yes | VerifyHostKeyDns::Ask
        ) {
            if let Some(ref resolver) = self.dns_resolver {
                match verify_sshfp_for_key(&self.host, &ssh_pk, resolver.as_ref(), &self.cancel)
                    .await
                {
                    Ok(matched) => {
                        dns_verified = !matched.is_empty();
                    }
                    Err(e) => {
                        if let Ok(mut guard) = self.host_key_error.lock() {
                            *guard = Some(e);
                        }
                        return Ok(false);
                    }
                }
            }
        }

        if let Some(decision) = known_decision {
            return match decision {
                HostKeyDecision::Trusted | HostKeyDecision::AcceptedNew => Ok(true),
                HostKeyDecision::Rejected { reason } => {
                    if let Ok(mut guard) = self.host_key_error.lock() {
                        *guard = Some(RusmitError::host_key_mismatch(reason));
                    }
                    Ok(false)
                }
            };
        }

        // 3. Unknown host key: accept immediately if VerifyHostKeyDNS=yes verified it
        if dns_verified && matches!(self.verify_dns, VerifyHostKeyDns::Yes) {
            return Ok(true);
        }

        // 4. Otherwise enforce StrictHostKeyChecking policy
        match self
            .verifier
            .verify_presented_key(&self.host, self.port, &ssh_pk)
        {
            Ok(HostKeyDecision::Trusted | HostKeyDecision::AcceptedNew) => Ok(true),
            Ok(HostKeyDecision::Rejected { reason }) => {
                if let Ok(mut guard) = self.host_key_error.lock() {
                    *guard = Some(RusmitError::host_key_mismatch(reason));
                }
                Ok(false)
            }
            Err(e) => {
                if let Ok(mut guard) = self.host_key_error.lock() {
                    *guard = Some(e);
                }
                Ok(false)
            }
        }
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let target = {
            let guard = self.remote_forwards.lock().ok();
            guard.and_then(|map| {
                map.get(&(connected_address.to_string(), connected_port))
                    .or_else(|| map.get(&("".to_string(), connected_port)))
                    .or_else(|| map.get(&("127.0.0.1".to_string(), connected_port)))
                    .cloned()
            })
        };
        if let Some((local_host, local_port)) = target {
            tokio::spawn(async move {
                if let Ok(mut tcp) = TcpStream::connect((local_host.as_str(), local_port)).await {
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut stream).await;
                }
            });
        }
        Ok(())
    }
}

// --- Port Forward Handles ---

pub struct PortForwardHandle {
    local_addr: SocketAddr,
    cancel: CancellationToken,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl std::fmt::Debug for PortForwardHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortForwardHandle")
            .field("local_addr", &self.local_addr)
            .finish()
    }
}

impl PortForwardHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn stop(&mut self) {
        self.cancel.cancel();
        if let Some(join) = self.join.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), join).await;
        }
    }
}

impl Drop for PortForwardHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

pub struct RemotePortForwardHandle {
    bind_addr: String,
    bound_port: u32,
    handle: Arc<AsyncMutex<Option<Handle<ClientHandler>>>>,
    remote_forwards: RemoteForwardMap,
}

impl std::fmt::Debug for RemotePortForwardHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemotePortForwardHandle")
            .field("bind_addr", &self.bind_addr)
            .field("bound_port", &self.bound_port)
            .finish()
    }
}

impl RemotePortForwardHandle {
    pub fn bound_port(&self) -> u32 {
        self.bound_port
    }

    pub async fn stop(&self) -> RusmitResult<()> {
        if let Ok(mut map) = self.remote_forwards.lock() {
            map.remove(&(self.bind_addr.clone(), self.bound_port));
        }
        let guard = self.handle.lock().await;
        if let Some(ref h) = *guard {
            h.cancel_tcpip_forward(self.bind_addr.clone(), self.bound_port)
                .await
                .map_err(|e| {
                    RusmitError::network_io(format!("cancel_tcpip_forward failed: {e}"))
                })?;
        }
        Ok(())
    }
}

// --- RusshSession & RusshConnector ---

pub struct RusshSession {
    handle: Arc<AsyncMutex<Option<Handle<ClientHandler>>>>,
    jump_sessions: Vec<RusshSession>,
    remote_forwards: RemoteForwardMap,
    endpoint: SshEndpoint,
    auth_method_used: String,
    deadline_policy: DeadlinePolicy,
}

impl std::fmt::Debug for RusshSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RusshSession")
            .field("endpoint", &self.endpoint)
            .field("auth_method_used", &self.auth_method_used)
            .finish()
    }
}

impl RusshSession {
    pub fn endpoint(&self) -> &SshEndpoint {
        &self.endpoint
    }

    pub fn auth_method_used(&self) -> &str {
        &self.auth_method_used
    }

    pub async fn open_direct_tcpip_stream(
        &self,
        remote_host: &str,
        remote_port: u16,
        cancel: &CancellationToken,
    ) -> RusmitResult<Box<dyn SshStream>> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("direct-tcpip cancelled"));
        }
        let guard = self.handle.lock().await;
        let handle = guard
            .as_ref()
            .ok_or_else(|| RusmitError::network_io("SSH session is closed"))?;
        let chan = run_with_cancel_and_timeout(cancel, self.deadline_policy.io_timeout, async {
            handle
                .channel_open_direct_tcpip(remote_host, remote_port as u32, "127.0.0.1", 0)
                .await
                .map_err(map_russh_err)
        })
        .await?;
        Ok(Box::new(chan.into_stream()))
    }

    pub async fn start_local_port_forward(
        &self,
        spec: &PortForwardSpec,
        cancel: &CancellationToken,
    ) -> RusmitResult<PortForwardHandle> {
        self.start_local_port_forward_inner(
            spec.local_port,
            &spec.remote_host,
            spec.remote_port,
            cancel,
        )
        .await
    }

    pub async fn start_local_port_forward_ephemeral(
        &self,
        remote_host: &str,
        remote_port: u16,
        cancel: &CancellationToken,
    ) -> RusmitResult<PortForwardHandle> {
        if remote_port == 0 || remote_host.trim().is_empty() {
            return Err(RusmitError::configuration_invalid(
                "remote_host and remote_port >= 1 required",
            ));
        }
        self.start_local_port_forward_inner(0, remote_host, remote_port, cancel)
            .await
    }

    async fn start_local_port_forward_inner(
        &self,
        local_port: u16,
        remote_host: &str,
        remote_port: u16,
        cancel: &CancellationToken,
    ) -> RusmitResult<PortForwardHandle> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("port forward cancelled"));
        }
        {
            let guard = self.handle.lock().await;
            if guard.is_none() {
                return Err(RusmitError::network_io("SSH session is closed"));
            }
        }
        let listener = TcpListener::bind(("127.0.0.1", local_port))
            .await
            .map_err(|e| {
                RusmitError::network_io(format!(
                    "failed to bind local port forward 127.0.0.1:{local_port}: {e}"
                ))
            })?;
        let local_addr = listener.local_addr().map_err(RusmitError::from)?;

        let fwd_cancel = cancel.child_token();
        let loop_cancel = fwd_cancel.clone();
        let handle_arc = Arc::clone(&self.handle);
        let rhost = remote_host.to_string();

        let join = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = loop_cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((mut tcp_stream, peer_addr)) = accepted else {
                            break;
                        };
                        let h_arc = Arc::clone(&handle_arc);
                        let target_host = rhost.clone();
                        let conn_cancel = loop_cancel.clone();
                        tokio::spawn(async move {
                            let chan_res = {
                                let guard = h_arc.lock().await;
                                match guard.as_ref() {
                                    Some(h) => {
                                        h.channel_open_direct_tcpip(
                                            target_host,
                                            remote_port as u32,
                                            peer_addr.ip().to_string(),
                                            peer_addr.port() as u32,
                                        ).await
                                    }
                                    None => return,
                                }
                            };
                            if let Ok(channel) = chan_res {
                                let mut ssh_stream = channel.into_stream();
                                tokio::select! {
                                    _ = conn_cancel.cancelled() => {}
                                    _ = tokio::io::copy_bidirectional(&mut tcp_stream, &mut ssh_stream) => {}
                                }
                            }
                        });
                    }
                }
            }
        });

        Ok(PortForwardHandle {
            local_addr,
            cancel: fwd_cancel,
            join: Some(join),
        })
    }

    pub async fn start_remote_port_forward(
        &self,
        bind_addr: &str,
        bind_port: u32,
        local_host: &str,
        local_port: u16,
        cancel: &CancellationToken,
    ) -> RusmitResult<RemotePortForwardHandle> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("remote port forward cancelled"));
        }
        let mut guard = self.handle.lock().await;
        let handle = guard
            .as_mut()
            .ok_or_else(|| RusmitError::network_io("SSH session is closed"))?;
        let bound = handle
            .tcpip_forward(bind_addr, bind_port)
            .await
            .map_err(map_russh_err)?;
        let actual_port = if bound == 0 { bind_port } else { bound };
        if let Ok(mut map) = self.remote_forwards.lock() {
            map.insert(
                (bind_addr.to_string(), actual_port),
                (local_host.to_string(), local_port),
            );
        }
        Ok(RemotePortForwardHandle {
            bind_addr: bind_addr.to_string(),
            bound_port: actual_port,
            handle: Arc::clone(&self.handle),
            remote_forwards: Arc::clone(&self.remote_forwards),
        })
    }
}

#[async_trait]
impl SshSession for RusshSession {
    async fn exec_command(
        &self,
        command: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<(i32, String, String)> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("exec_command cancelled"));
        }
        let mut channel = {
            let guard = self.handle.lock().await;
            let handle = guard
                .as_ref()
                .ok_or_else(|| RusmitError::network_io("SSH session is closed"))?;
            run_with_cancel_and_timeout(cancel, self.deadline_policy.io_timeout, async {
                handle.channel_open_session().await.map_err(map_russh_err)
            })
            .await?
        };

        run_with_cancel_and_timeout(cancel, self.deadline_policy.io_timeout, async {
            channel
                .exec(true, command.as_bytes())
                .await
                .map_err(map_russh_err)?;

            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut exit_code: Option<i32> = None;

            loop {
                match channel.wait().await {
                    Some(ChannelMsg::Data { ref data }) => {
                        stdout.extend_from_slice(data);
                    }
                    Some(ChannelMsg::ExtendedData { ref data, ext: 1 }) => {
                        stderr.extend_from_slice(data);
                    }
                    Some(ChannelMsg::ExitStatus { exit_status }) => {
                        exit_code = Some(exit_status as i32);
                    }
                    Some(ChannelMsg::Close) | None => break,
                    _ => {}
                }
            }

            Ok((
                exit_code.unwrap_or(0),
                String::from_utf8_lossy(&stdout).into_owned(),
                String::from_utf8_lossy(&stderr).into_owned(),
            ))
        })
        .await
    }

    async fn open_sftp_stream(
        &self,
        cancel: &CancellationToken,
    ) -> RusmitResult<Box<dyn SshStream>> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("open_sftp_stream cancelled"));
        }
        let mut channel = {
            let guard = self.handle.lock().await;
            let handle = guard
                .as_ref()
                .ok_or_else(|| RusmitError::network_io("SSH session is closed"))?;
            run_with_cancel_and_timeout(cancel, self.deadline_policy.io_timeout, async {
                handle.channel_open_session().await.map_err(map_russh_err)
            })
            .await?
        };

        run_with_cancel_and_timeout(cancel, self.deadline_policy.io_timeout, async {
            channel
                .request_subsystem(true, "sftp")
                .await
                .map_err(map_russh_err)?;
            loop {
                match channel.wait().await {
                    Some(ChannelMsg::Success) => break,
                    Some(ChannelMsg::Failure) => {
                        return Err(RusmitError::unsupported(
                            "remote SSH server rejected SFTP subsystem request",
                        ));
                    }
                    Some(ChannelMsg::Close) | None => {
                        return Err(RusmitError::network_io(
                            "SSH channel closed while starting SFTP subsystem",
                        ));
                    }
                    _ => {}
                }
            }
            Ok(Box::new(channel.into_stream()) as Box<dyn SshStream>)
        })
        .await
    }

    async fn close(&mut self) -> RusmitResult<()> {
        if let Some(handle) = self.handle.lock().await.take() {
            let _ = handle
                .disconnect(Disconnect::ByApplication, "closing", "en")
                .await;
        }
        for jump in self.jump_sessions.iter_mut().rev() {
            let _ = jump.close().await;
        }
        self.jump_sessions.clear();
        Ok(())
    }
}

#[derive(Clone)]
pub struct RusshConnector {
    pub auth: SshAuthPipeline,
    pub deadline_policy: DeadlinePolicy,
    pub dns_resolver: Option<Arc<dyn SshfpDnsResolver>>,
    pub transcript: Option<TranscriptSink>,
}

impl Default for RusshConnector {
    fn default() -> Self {
        Self {
            auth: SshAuthPipeline::default(),
            deadline_policy: DeadlinePolicy::default(),
            dns_resolver: Some(Arc::new(SystemSshfpDnsResolver)),
            transcript: None,
        }
    }
}

impl std::fmt::Debug for RusshConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RusshConnector")
            .field("auth", &self.auth)
            .field("deadline_policy", &self.deadline_policy)
            .finish()
    }
}

impl RusshConnector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_auth(mut self, auth: SshAuthPipeline) -> Self {
        self.auth = auth;
        self
    }

    pub fn with_deadline_policy(mut self, policy: DeadlinePolicy) -> Self {
        self.deadline_policy = policy;
        self
    }

    pub fn with_dns_resolver(mut self, resolver: Arc<dyn SshfpDnsResolver>) -> Self {
        self.dns_resolver = Some(resolver);
        self
    }

    pub fn with_transcript(mut self, sink: TranscriptSink) -> Self {
        self.transcript = Some(sink);
        self
    }

    pub async fn probe_server_host_key(
        &self,
        host: &str,
        port: u16,
        cancel: &CancellationToken,
    ) -> RusmitResult<ssh_key::PublicKey> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("SSH host key probe cancelled"));
        }
        struct ProbeHandler {
            captured: Arc<Mutex<Option<ssh_key::PublicKey>>>,
        }
        #[async_trait]
        impl client::Handler for ProbeHandler {
            type Error = russh::Error;
            async fn check_server_key(
                &mut self,
                server_public_key: &russh::keys::key::PublicKey,
            ) -> Result<bool, Self::Error> {
                if let Ok(pk) = russh_public_to_ssh_key(server_public_key) {
                    if let Ok(mut guard) = self.captured.lock() {
                        *guard = Some(pk);
                    }
                }
                Ok(false)
            }
        }
        let captured = Arc::new(Mutex::new(None));
        let handler = ProbeHandler {
            captured: Arc::clone(&captured),
        };
        let cfg = Arc::new(client::Config::default());
        let tcp =
            run_with_cancel_and_timeout(cancel, self.deadline_policy.connect_timeout, async {
                TcpStream::connect((host, port))
                    .await
                    .map_err(RusmitError::from)
            })
            .await?;
        let _ = run_with_cancel_and_timeout(cancel, self.deadline_policy.connect_timeout, async {
            client::connect_stream(cfg, tcp, handler)
                .await
                .map_err(map_russh_err)
        })
        .await;
        let maybe_pk = captured.lock().ok().and_then(|mut g| g.take());
        maybe_pk.ok_or_else(|| {
            RusmitError::network_io(format!("failed to capture SSH host key from {host}:{port}"))
        })
    }

    pub async fn connect_russh(
        &self,
        endpoint: &SshEndpoint,
        config: &SshConfig,
        verifier: &HostKeyVerifier,
        auth: &SshAuthPipeline,
        cancel: &CancellationToken,
    ) -> RusmitResult<RusshSession> {
        self.connect_internal(endpoint, config, verifier, auth, cancel, 0)
            .await
    }

    fn connect_internal<'a>(
        &'a self,
        endpoint: &'a SshEndpoint,
        config: &'a SshConfig,
        verifier: &'a HostKeyVerifier,
        auth: &'a SshAuthPipeline,
        cancel: &'a CancellationToken,
        depth: usize,
    ) -> Pin<Box<dyn Future<Output = RusmitResult<RusshSession>> + Send + 'a>> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("SSH connect cancelled"));
            }
            if depth > 8 {
                return Err(RusmitError::configuration_invalid(
                    "ProxyJump depth exceeds limit (8)",
                ));
            }

            let resolved = config.resolve_for_host(&endpoint.host);
            let target_host = if resolved.hostname.is_empty() {
                endpoint.host.clone()
            } else {
                resolved.hostname.clone()
            };
            let target_port = if endpoint.port != 22 {
                endpoint.port
            } else {
                resolved.port.unwrap_or(endpoint.port)
            };
            let target_user = if !endpoint.username.trim().is_empty() {
                endpoint.username.clone()
            } else {
                resolved.user.clone().unwrap_or_default()
            };
            if target_user.trim().is_empty() {
                return Err(RusmitError::configuration_invalid(
                    "SSH username is empty and not configured in SSH config",
                ));
            }

            let (effective_verifier, effective_auth) =
                self.resolve_verifier_and_auth(&resolved, verifier, auth);

            let client_cfg = Arc::new(build_russh_client_config(&resolved));
            let host_key_error = Arc::new(Mutex::new(None));
            let remote_forwards: RemoteForwardMap = Arc::new(Mutex::new(HashMap::new()));
            let handler = ClientHandler {
                host: target_host.clone(),
                port: target_port,
                verifier: effective_verifier,
                verify_dns: resolved.verify_host_key_dns,
                dns_resolver: self.dns_resolver.clone(),
                host_key_error: Arc::clone(&host_key_error),
                remote_forwards: Arc::clone(&remote_forwards),
                cancel: cancel.clone(),
            };

            let mut jump_sessions = Vec::new();
            let mut handle = if !resolved.proxy_jump.is_empty() {
                self.connect_via_proxy_jump(
                    &resolved.proxy_jump,
                    &target_host,
                    target_port,
                    &target_user,
                    config,
                    verifier,
                    &effective_auth,
                    client_cfg,
                    handler,
                    &host_key_error,
                    &mut jump_sessions,
                    cancel,
                    depth,
                )
                .await?
            } else if let Some(ref proxy_cmd) = resolved.proxy_command {
                let expanded = SshConfig::expand_proxy_command_with_alias(
                    proxy_cmd,
                    &target_host,
                    &endpoint.host,
                    target_port,
                    &target_user,
                )?;
                self.log_transcript(
                    TranscriptDirection::System,
                    &format!("spawning SSH ProxyCommand for {target_host}:{target_port}"),
                );
                let stream = ChildStdioStream::spawn(&expanded)?;
                self.connect_over_stream(client_cfg, stream, handler, &host_key_error, cancel)
                    .await?
            } else {
                self.log_transcript(
                    TranscriptDirection::System,
                    &format!("connecting TCP to {target_host}:{target_port}"),
                );
                let tcp = run_with_cancel_and_timeout(
                    cancel,
                    self.deadline_policy.connect_timeout,
                    async {
                        TcpStream::connect((target_host.as_str(), target_port))
                            .await
                            .map_err(RusmitError::from)
                    },
                )
                .await?;
                self.connect_over_stream(client_cfg, tcp, handler, &host_key_error, cancel)
                    .await?
            };

            let auth_method = effective_auth
                .authenticate(&mut handle, &target_host, &target_user, cancel)
                .await?;

            self.log_transcript(
                TranscriptDirection::System,
                &format!(
                    "authenticated {target_user}@{target_host}:{target_port} via {auth_method}"
                ),
            );

            Ok(RusshSession {
                handle: Arc::new(AsyncMutex::new(Some(handle))),
                jump_sessions,
                remote_forwards,
                endpoint: SshEndpoint {
                    host: target_host,
                    port: target_port,
                    username: target_user,
                },
                auth_method_used: auth_method,
                deadline_policy: self.deadline_policy.clone(),
            })
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn connect_via_proxy_jump(
        &self,
        hops: &[JumpHop],
        target_host: &str,
        target_port: u16,
        target_user: &str,
        config: &SshConfig,
        verifier: &HostKeyVerifier,
        auth: &SshAuthPipeline,
        client_cfg: Arc<client::Config>,
        handler: ClientHandler,
        host_key_error: &Arc<Mutex<Option<RusmitError>>>,
        jump_sessions: &mut Vec<RusshSession>,
        cancel: &CancellationToken,
        depth: usize,
    ) -> RusmitResult<Handle<ClientHandler>> {
        // Connect first hop (possibly with its own SSH config!)
        let first = &hops[0];
        let first_user = first
            .user
            .clone()
            .unwrap_or_else(|| target_user.to_string());
        let first_ep = SshEndpoint::new(&first.host, first.port, first_user)?;
        let mut current_session = self
            .connect_internal(&first_ep, config, verifier, auth, cancel, depth + 1)
            .await?;

        for hop in &hops[1..] {
            let hop_resolved = config.resolve_for_host(&hop.host);
            let hop_host = if hop_resolved.hostname.is_empty() {
                hop.host.clone()
            } else {
                hop_resolved.hostname.clone()
            };
            let hop_port = if hop.port != 22 {
                hop.port
            } else {
                hop_resolved.port.unwrap_or(hop.port)
            };
            let hop_stream = current_session
                .open_direct_tcpip_stream(&hop_host, hop_port, cancel)
                .await?;
            let hop_user = hop
                .user
                .clone()
                .or_else(|| hop_resolved.user.clone())
                .unwrap_or_else(|| target_user.to_string());
            let (hop_verifier, hop_auth) =
                self.resolve_verifier_and_auth(&hop_resolved, verifier, auth);
            let hop_cfg = Arc::new(build_russh_client_config(&hop_resolved));
            let hop_hk_err = Arc::new(Mutex::new(None));
            let hop_rf = Arc::new(Mutex::new(HashMap::new()));
            let hop_handler = ClientHandler {
                host: hop_host.clone(),
                port: hop_port,
                verifier: hop_verifier,
                verify_dns: hop_resolved.verify_host_key_dns,
                dns_resolver: self.dns_resolver.clone(),
                host_key_error: Arc::clone(&hop_hk_err),
                remote_forwards: hop_rf.clone(),
                cancel: cancel.clone(),
            };
            let mut hop_handle = self
                .connect_over_stream(hop_cfg, hop_stream, hop_handler, &hop_hk_err, cancel)
                .await?;
            let method = hop_auth
                .authenticate(&mut hop_handle, &hop_host, &hop_user, cancel)
                .await?;
            jump_sessions.push(current_session);
            current_session = RusshSession {
                handle: Arc::new(AsyncMutex::new(Some(hop_handle))),
                jump_sessions: Vec::new(),
                remote_forwards: hop_rf,
                endpoint: SshEndpoint::new(&hop_host, hop_port, hop_user)?,
                auth_method_used: method,
                deadline_policy: self.deadline_policy.clone(),
            };
        }

        let target_stream = current_session
            .open_direct_tcpip_stream(target_host, target_port, cancel)
            .await?;
        jump_sessions.push(current_session);
        self.connect_over_stream(client_cfg, target_stream, handler, host_key_error, cancel)
            .await
    }

    async fn connect_over_stream<R>(
        &self,
        config: Arc<client::Config>,
        stream: R,
        handler: ClientHandler,
        host_key_error: &Arc<Mutex<Option<RusmitError>>>,
        cancel: &CancellationToken,
    ) -> RusmitResult<Handle<ClientHandler>>
    where
        R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let res =
            run_with_cancel_and_timeout(cancel, self.deadline_policy.connect_timeout, async {
                client::connect_stream(config, stream, handler)
                    .await
                    .map_err(|e| {
                        if let Ok(mut guard) = host_key_error.lock() {
                            if let Some(hk_err) = guard.take() {
                                return hk_err;
                            }
                        }
                        map_russh_err(e)
                    })
            })
            .await;

        if let Err(err) = res {
            if let Ok(mut guard) = host_key_error.lock() {
                if let Some(hk_err) = guard.take() {
                    return Err(hk_err);
                }
            }
            return Err(err);
        }
        res
    }

    fn resolve_verifier_and_auth(
        &self,
        resolved: &ResolvedSshHostConfig,
        base_verifier: &HostKeyVerifier,
        base_auth: &SshAuthPipeline,
    ) -> (HostKeyVerifier, SshAuthPipeline) {
        let mut effective_verifier = base_verifier.clone();
        if effective_verifier.parsed_entries.is_empty()
            && effective_verifier.known_hosts.is_empty()
            && !resolved.user_known_hosts_files.is_empty()
        {
            for kh_path in &resolved.user_known_hosts_files {
                let _ = effective_verifier.load_known_hosts_file(kh_path);
            }
        }
        if effective_verifier.pinned_sha256_fingerprints.is_empty() {
            if let Some(mode) = resolved.strict_host_key_checking {
                effective_verifier.strict_mode = mode;
                effective_verifier.strict_host_key_checking =
                    matches!(mode, StrictHostKeyChecking::Yes);
            }
        }

        let mut effective_auth = base_auth.clone();
        for id_file in &resolved.identity_files {
            if !effective_auth.identity_files.contains(id_file) {
                effective_auth.identity_files.push(id_file.clone());
            }
        }
        if resolved.identities_only {
            effective_auth.identities_only = true;
        }
        if effective_auth.pkcs11_provider.is_none() {
            effective_auth.pkcs11_provider = resolved.pkcs11_provider.clone();
        }
        (effective_verifier, effective_auth)
    }

    fn log_transcript(&self, dir: TranscriptDirection, line: &str) {
        if let Some(ref sink) = self.transcript {
            sink.append(dir, line);
        }
    }
}

#[async_trait]
impl SshConnector for RusshConnector {
    async fn connect(
        &self,
        endpoint: &SshEndpoint,
        config: &SshConfig,
        verifier: &HostKeyVerifier,
        cancel: &CancellationToken,
    ) -> RusmitResult<Box<dyn SshSession>> {
        let session = self
            .connect_russh(endpoint, config, verifier, &self.auth, cancel)
            .await?;
        Ok(Box::new(session))
    }
}

fn build_russh_client_config(resolved: &ResolvedSshHostConfig) -> client::Config {
    let mut cfg = client::Config::default();
    if let Some(secs) = resolved.server_alive_interval_secs {
        cfg.keepalive_interval = Some(Duration::from_secs(secs));
    }
    let mut preferred = russh::Preferred::default();
    if !resolved.kex_algorithms.is_empty() {
        let kex: Vec<russh::kex::Name> = resolved
            .kex_algorithms
            .iter()
            .filter_map(|s| russh::kex::Name::try_from(s.as_str()).ok())
            .collect();
        if !kex.is_empty() {
            preferred.kex = Cow::Owned(kex);
        }
    }
    if !resolved.ciphers.is_empty() {
        let ciphers: Vec<russh::cipher::Name> = resolved
            .ciphers
            .iter()
            .filter_map(|s| russh::cipher::Name::try_from(s.as_str()).ok())
            .collect();
        if !ciphers.is_empty() {
            preferred.cipher = Cow::Owned(ciphers);
        }
    }
    if !resolved.macs.is_empty() {
        let macs: Vec<russh::mac::Name> = resolved
            .macs
            .iter()
            .filter_map(|s| russh::mac::Name::try_from(s.as_str()).ok())
            .collect();
        if !macs.is_empty() {
            preferred.mac = Cow::Owned(macs);
        }
    }
    if !resolved.host_key_algorithms.is_empty() {
        let keys: Vec<russh::keys::key::Name> = resolved
            .host_key_algorithms
            .iter()
            .filter_map(|s| russh::keys::key::Name::try_from(s.as_str()).ok())
            .collect();
        if !keys.is_empty() {
            preferred.key = Cow::Owned(keys);
        }
    }
    if resolved.compression {
        preferred.compression = Cow::Borrowed(&[
            russh::compression::ZLIB,
            russh::compression::ZLIB_LEGACY,
            russh::compression::NONE,
        ]);
    }
    cfg.preferred = preferred;
    cfg
}

fn map_russh_err(err: russh::Error) -> RusmitError {
    match err {
        russh::Error::UnknownKey | russh::Error::KeyChanged { .. } => {
            RusmitError::host_key_mismatch(format!("SSH host key verification failed: {err}"))
        }
        russh::Error::ConnectionTimeout
        | russh::Error::KeepaliveTimeout
        | russh::Error::InactivityTimeout
        | russh::Error::Elapsed(_) => RusmitError::timeout(format!("SSH timeout: {err}")),
        russh::Error::NoAuthMethod => {
            RusmitError::auth_failed("no compatible SSH authentication method")
        }
        russh::Error::IO(io_err) => RusmitError::from(io_err),
        other => RusmitError::network_io(format!("SSH error: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusmit_core::ErrorKind;

    #[test]
    fn session_endpoint_validates_host_and_port() {
        assert!(SshEndpoint::new("127.0.0.1", 2222, "testuser").is_ok());
        let err = SshEndpoint::new("", 0, "user").expect_err("invalid endpoint must fail");
        assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);
    }

    #[test]
    fn port_forward_spec_validates_ports() {
        assert!(PortForwardSpec::new(10022, "127.0.0.1", 22).is_ok());
        let err_port = PortForwardSpec::new(0, "127.0.0.1", 22).expect_err("port 0 must fail");
        assert_eq!(err_port.kind, ErrorKind::ConfigurationInvalid);
        let err_host = PortForwardSpec::new(8080, " ", 80).expect_err("empty host must fail");
        assert_eq!(err_host.kind, ErrorKind::ConfigurationInvalid);
    }

    #[test]
    fn builds_russh_config_from_resolved_host() {
        let cfg = SshConfig::parse(
            "Host jump\n  ServerAliveInterval 15\n  Compression yes\n  KexAlgorithms curve25519-sha256\n  Ciphers chacha20-poly1305@openssh.com\n  MACs hmac-sha2-256-etm@openssh.com\n  HostKeyAlgorithms ssh-ed25519\n",
        )
        .expect("parse");
        let resolved = cfg.resolve_for_host("jump");
        let russh_cfg = build_russh_client_config(&resolved);
        assert_eq!(russh_cfg.keepalive_interval, Some(Duration::from_secs(15)));
        assert_eq!(russh_cfg.preferred.kex.len(), 1);
        assert_eq!(russh_cfg.preferred.cipher.len(), 1);
        assert_eq!(russh_cfg.preferred.mac.len(), 1);
        assert_eq!(russh_cfg.preferred.key.len(), 1);
        assert_eq!(russh_cfg.preferred.compression[0], russh::compression::ZLIB);
    }

    #[derive(Clone)]
    struct MockSshServer {
        allowed_password: String,
    }

    impl russh::server::Server for MockSshServer {
        type Handler = Self;
        fn new_client(&mut self, _: Option<SocketAddr>) -> Self {
            self.clone()
        }
    }

    #[async_trait]
    impl russh::server::Handler for MockSshServer {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            user: &str,
            password: &str,
        ) -> Result<russh::server::Auth, Self::Error> {
            if user == "testuser" && password == self.allowed_password {
                Ok(russh::server::Auth::Accept)
            } else {
                Ok(russh::server::Auth::Reject {
                    proceed_with_methods: None,
                })
            }
        }

        async fn auth_publickey(
            &mut self,
            user: &str,
            _key: &russh::keys::key::PublicKey,
        ) -> Result<russh::server::Auth, Self::Error> {
            if user == "testuser" {
                Ok(russh::server::Auth::Accept)
            } else {
                Ok(russh::server::Auth::Reject {
                    proceed_with_methods: None,
                })
            }
        }

        async fn channel_open_session(
            &mut self,
            _channel: russh::Channel<russh::server::Msg>,
            _session: &mut russh::server::Session,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }

        async fn exec_request(
            &mut self,
            channel: russh::ChannelId,
            data: &[u8],
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            let cmd = String::from_utf8_lossy(data).into_owned();
            session.channel_success(channel);
            session.data(channel, russh::CryptoVec::from(format!("ok:{cmd}")));
            session.extended_data(channel, 1, russh::CryptoVec::from("warn:none".to_string()));
            session.exit_status_request(channel, 0);
            session.eof(channel);
            session.close(channel);
            Ok(())
        }

        async fn channel_open_direct_tcpip(
            &mut self,
            channel: russh::Channel<russh::server::Msg>,
            host_to_connect: &str,
            port_to_connect: u32,
            _originator_address: &str,
            _originator_port: u32,
            _session: &mut russh::server::Session,
        ) -> Result<bool, Self::Error> {
            let addr = format!("{host_to_connect}:{port_to_connect}");
            let Ok(mut tcp) = TcpStream::connect(addr).await else {
                return Ok(false);
            };
            tokio::spawn(async move {
                let mut stream = channel.into_stream();
                let _ = tokio::io::copy_bidirectional(&mut tcp, &mut stream).await;
            });
            Ok(true)
        }
    }

    async fn spawn_mock_ssh_server(
        allowed_password: &str,
    ) -> (SocketAddr, ssh_key::PublicKey, tokio::task::JoinHandle<()>) {
        use russh::server::Server as _;
        let keypair = russh::keys::key::KeyPair::generate_ed25519();
        let pub_ssh =
            russh_public_to_ssh_key(&keypair.clone_public_key().expect("pk")).expect("conv");
        let cfg = Arc::new(russh::server::Config {
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            keys: vec![keypair.clone()],
            ..Default::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut server = MockSshServer {
            allowed_password: allowed_password.to_string(),
        };
        let join = tokio::spawn(async move {
            let _ = server.run_on_socket(cfg, &listener).await;
        });
        (addr, pub_ssh, join)
    }

    #[tokio::test]
    async fn proxy_jump_exec_local_forward_pkcs11_and_host_key_mismatch() {
        use crate::auth::MockPkcs11Backend;
        use crate::keys::public_key_sha256_fingerprint;
        use rusmit_core::ErrorKind;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (jump_addr, jump_pk, jump_task) = spawn_mock_ssh_server("jumppass").await;
        let (target_addr, target_pk, target_task) = spawn_mock_ssh_server("jumppass").await;

        // Spawn TCP echo server behind target SSH server for local port forwarding
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.expect("echo bind");
        let echo_addr = echo_listener.local_addr().expect("echo addr");
        let echo_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf).await {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let cancel = CancellationToken::new();

        // 1. Multi-hop ProxyJump + exec_command + local port forwarding
        let cfg_raw = format!(
            "Host target-alias\n  HostName {}\n  Port {}\n  User testuser\n  ProxyJump testuser@{}:{}\n",
            target_addr.ip(),
            target_addr.port(),
            jump_addr.ip(),
            jump_addr.port()
        );
        let ssh_cfg = SshConfig::parse(&cfg_raw).expect("parse jump cfg");
        let mut verifier = HostKeyVerifier::new(true);
        verifier.add_pinned_fingerprint(public_key_sha256_fingerprint(&jump_pk));
        verifier.add_pinned_fingerprint(public_key_sha256_fingerprint(&target_pk));

        let connector =
            RusshConnector::new().with_auth(SshAuthPipeline::default().with_password("jumppass"));
        let endpoint = SshEndpoint::new("target-alias", 22, "testuser").expect("ep");
        let mut session = connector
            .connect_russh(&endpoint, &ssh_cfg, &verifier, &connector.auth, &cancel)
            .await
            .expect("ProxyJump connect succeeds");

        let (code, stdout, stderr) = session
            .exec_command("echo hello", &cancel)
            .await
            .expect("exec_command");
        assert_eq!(code, 0);
        assert_eq!(stdout, "ok:echo hello");
        assert_eq!(stderr, "warn:none");

        // Local port forwarding through the ProxyJump session to echo_addr
        let mut fwd = session
            .start_local_port_forward_ephemeral(
                &echo_addr.ip().to_string(),
                echo_addr.port(),
                &cancel,
            )
            .await
            .expect("start local port forward");
        let mut client_tcp = TcpStream::connect(fwd.local_addr())
            .await
            .expect("connect forwarded local port");
        client_tcp.write_all(b"ping-tunnel").await.expect("write");
        let mut reply = [0u8; 11];
        client_tcp.read_exact(&mut reply).await.expect("read");
        assert_eq!(&reply, b"ping-tunnel");
        fwd.stop().await;
        session.close().await.expect("close");

        // 2. PKCS#11 authentication over real SSH session
        let pkcs11 = Arc::new(MockPkcs11Backend::new(None));
        let _ = pkcs11
            .add_generated_ed25519_key(b"slot-0".to_vec(), "mock-token")
            .expect("add pkcs11 key");
        let pkcs11_auth = SshAuthPipeline {
            use_agent: false,
            pkcs11_provider: Some("/mock/pkcs11.so".to_string()),
            pkcs11_backend: Some(pkcs11),
            ..SshAuthPipeline::default()
        };
        let mut pk11_verifier = HostKeyVerifier::new(true);
        pk11_verifier.add_pinned_fingerprint(public_key_sha256_fingerprint(&target_pk));
        let mut pk11_sess = connector
            .connect_russh(
                &SshEndpoint::new("127.0.0.1", target_addr.port(), "testuser").expect("ep"),
                &SshConfig::default(),
                &pk11_verifier,
                &pkcs11_auth,
                &cancel,
            )
            .await
            .expect("PKCS#11 auth succeeds");
        assert_eq!(pk11_sess.auth_method_used(), "publickey(pkcs11)");
        pk11_sess.close().await.expect("close");

        // 3. Host key mismatch fails closed BEFORE auth
        let mut bad_verifier = HostKeyVerifier::new(true);
        bad_verifier.add_pinned_fingerprint("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        let hk_err = connector
            .connect_russh(
                &SshEndpoint::new("127.0.0.1", target_addr.port(), "testuser").expect("ep"),
                &SshConfig::default(),
                &bad_verifier,
                &connector.auth,
                &cancel,
            )
            .await
            .expect_err("host key mismatch must fail closed");
        assert_eq!(hk_err.kind, ErrorKind::HostKeyMismatch);

        jump_task.abort();
        target_task.abort();
        echo_task.abort();
    }

    #[tokio::test]
    async fn sk_signer_ssh_config_strict_sshfp_empty_user_and_multihop_per_hop_config() {
        use crate::auth::MockSkKeySigner;
        use crate::host_key::{SshfpAlgorithm, SshfpRecord, StaticMockSshfpResolver};
        use crate::keys::public_key_sha256_fingerprint;
        use sha2::{Digest, Sha256};

        let (hop1_addr, hop1_pk, hop1_task) = spawn_mock_ssh_server("pass1").await;
        let (hop2_addr, hop2_pk, hop2_task) = spawn_mock_ssh_server("pass2").await;
        let (target_addr, target_pk, target_task) = spawn_mock_ssh_server("pass3").await;
        let cancel = CancellationToken::new();

        // 1. SshAuthPipeline::sk_signer wired end-to-end against MockSshServer
        let sk_signer = Arc::new(
            MockSkKeySigner::from_generated_ed25519("sk-pipeline@test")
                .expect("sk")
                .with_raw_challenge_for_mock_server(true),
        );
        let sk_auth = SshAuthPipeline {
            use_agent: false,
            sk_signer: Some(sk_signer),
            ..SshAuthPipeline::default()
        };
        let mut sk_verifier = HostKeyVerifier::new(true);
        sk_verifier.add_pinned_fingerprint(public_key_sha256_fingerprint(&target_pk));
        let connector = RusshConnector::new();
        let mut sk_sess = connector
            .connect_russh(
                &SshEndpoint::new("127.0.0.1", target_addr.port(), "testuser").expect("ep"),
                &SshConfig::default(),
                &sk_verifier,
                &sk_auth,
                &cancel,
            )
            .await
            .expect("SshAuthPipeline sk_signer auth succeeds");
        assert_eq!(sk_sess.auth_method_used(), "publickey(sk)");
        sk_sess.close().await.expect("close");

        // 2. Empty username in SshEndpoint::new resolves from SshConfig User, and fails if unresolved
        let cfg_user = SshConfig::parse(&format!(
            "Host my-alias\n  HostName 127.0.0.1\n  Port {}\n  User testuser\n  StrictHostKeyChecking accept-new\n",
            target_addr.port()
        ))
        .expect("parse");
        let empty_user_ep = SshEndpoint::new("my-alias", 22, "").expect("empty user allowed");
        let mut alias_sess = connector
            .connect_russh(
                &empty_user_ep,
                &cfg_user,
                &HostKeyVerifier::new(true), // StrictHostKeyChecking accept-new in config overrides unknown rejection
                &SshAuthPipeline::default().with_password("pass3"),
                &cancel,
            )
            .await
            .expect("resolves User from SshConfig and honors StrictHostKeyChecking accept-new");
        assert_eq!(alias_sess.endpoint().username, "testuser");
        alias_sess.close().await.expect("close");

        let no_user_err = connector
            .connect_russh(
                &SshEndpoint::new("127.0.0.1", target_addr.port(), "").expect("ep"),
                &SshConfig::default(),
                &HostKeyVerifier::new(false),
                &SshAuthPipeline::default().with_password("pass3"),
                &cancel,
            )
            .await
            .expect_err("missing username after config resolution must fail");
        assert_eq!(no_user_err.kind, ErrorKind::ConfigurationInvalid);

        // 3. VerifyHostKeyDNS yes accepts unknown key under StrictHostKeyChecking=yes via SSHFP
        let wire = target_pk.to_bytes().expect("wire");
        let fp_hex = hex::encode(Sha256::digest(&wire));
        let mut dns = StaticMockSshfpResolver::new();
        dns.insert(
            "127.0.0.1",
            vec![SshfpRecord {
                algorithm: SshfpAlgorithm::Ed25519,
                digest_type: 2,
                fingerprint_hex: fp_hex,
            }],
        );
        let dns_connector = RusshConnector::new().with_dns_resolver(Arc::new(dns));
        let dns_cfg = SshConfig::parse(&format!(
            "Host 127.0.0.1\n  Port {}\n  StrictHostKeyChecking yes\n  VerifyHostKeyDNS yes\n",
            target_addr.port()
        ))
        .expect("dns cfg");
        let mut dns_sess = dns_connector
            .connect_russh(
                &SshEndpoint::new("127.0.0.1", target_addr.port(), "testuser").expect("ep"),
                &dns_cfg,
                &HostKeyVerifier::new(true),
                &SshAuthPipeline::default().with_password("pass3"),
                &cancel,
            )
            .await
            .expect("VerifyHostKeyDNS yes accepts matching SSHFP under strict mode");
        dns_sess.close().await.expect("close");

        // 4. Multi-hop ProxyJump (hop1 -> hop2 -> target) with per-hop known_hosts on hop2
        let tmp_dir = std::env::temp_dir().join(format!(
            "rusmit_hop_kh_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).expect("mkdir");
        let kh_hop2 = tmp_dir.join("kh_hop2");
        let mut rec = HostKeyVerifier::new(true);
        rec.record_host_key(&kh_hop2, "127.0.0.1", hop2_addr.port(), &hop2_pk, true)
            .expect("record hop2");
        let kh_hop1 = tmp_dir.join("kh_hop1");
        rec.record_host_key(&kh_hop1, "127.0.0.1", hop1_addr.port(), &hop1_pk, true)
            .expect("record hop1");
        let kh_target = tmp_dir.join("kh_target");
        rec.record_host_key(
            &kh_target,
            "127.0.0.1",
            target_addr.port(),
            &target_pk,
            true,
        )
        .expect("record target");

        let multihop_cfg = SshConfig::parse(&format!(
            "Host hop1-alias\n  HostName 127.0.0.1\n  Port {}\n  User testuser\n  StrictHostKeyChecking yes\n  UserKnownHostsFile {}\n\nHost hop2-alias\n  HostName 127.0.0.1\n  Port {}\n  User testuser\n  StrictHostKeyChecking yes\n  UserKnownHostsFile {}\n\nHost final-target\n  HostName 127.0.0.1\n  Port {}\n  User testuser\n  ProxyJump hop1-alias,hop2-alias\n  StrictHostKeyChecking yes\n  UserKnownHostsFile {}\n",
            hop1_addr.port(),
            kh_hop1.display(),
            hop2_addr.port(),
            kh_hop2.display(),
            target_addr.port(),
            kh_target.display(),
        ))
        .expect("parse multihop cfg");

        let mut mh_sess = connector
            .connect_russh(
                &SshEndpoint::new("final-target", 22, "").expect("ep"),
                &multihop_cfg,
                &HostKeyVerifier::new(true),
                &SshAuthPipeline::default().with_explicit_key(
                    crate::keys::SshKeyLoader::parse_private_key(
                        &crate::keys::SshKeyLoader::generate_key(
                            crate::keys::KeyGenSpec::Ed25519,
                            "hop",
                        )
                        .expect("gen")
                        .to_openssh(ssh_key::LineEnding::LF)
                        .expect("pem"),
                        None,
                    )
                    .expect("load"),
                ),
                &cancel,
            )
            .await
            .expect("2-hop ProxyJump with per-hop known_hosts succeeds");
        mh_sess.close().await.expect("close");

        let _ = std::fs::remove_dir_all(&tmp_dir);
        hop1_task.abort();
        hop2_task.abort();
        target_task.abort();
    }
}
