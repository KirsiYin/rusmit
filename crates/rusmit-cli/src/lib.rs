use clap::{Parser, Subcommand};
use rusmit_core::{
    CancellationToken, DeadlinePolicy, ErrorKind, InMemoryKeychainStore, KeychainStore,
    RusmitError, RusmitResult, TlsTrustPolicy, default_keychain_store,
};
use rusmit_favorites::{
    FavoriteRecord, FavoriteStore, JsonFavoriteStore, RusmitUrlAction, format_secret_ref,
    redact_url_credentials,
};
use rusmit_protocols::{
    AzureStorageMode, ConnectionCredentials, ConnectionFactory, ConnectionOptions, FtpConnection,
    ProtocolConnectionFactory, ProtocolFamily, ProtocolKind, RemoteConnection, TransferRequest,
};
use rusmit_queue::{
    ActivityQueue, ConnectionPool, EndpointKey, PoolConfig, TransferEndpoint, TransferJob,
};
use rusmit_sync::{
    BidirectionalAction, BidirectionalSyncOptions, ComparisonCriterion,
    DEFAULT_MODTIME_TOLERANCE_SECS, FolderSyncEngine, SyncAction, SyncConflictPolicy,
    SyncDirection, SyncEndpoint, SyncOptions, SyncPlan, SyncReport, collect_endpoint_tree,
};
use rusmit_vfs::{
    ChecksumAlgorithm, ChecksumReader, ChecksumWriter, ConflictMode, NodeKind, VfsNode, VfsPath,
    hash_async_reader,
};
use serde::Serialize;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncSeekExt, AsyncWriteExt};

#[derive(Debug, Parser)]
#[command(
    name = "rusmit-cli",
    version,
    about = "Rusmit — Rust file transfer CLI & automation engine"
)]
pub struct Cli {
    #[arg(long, global = true, help = "Emit machine-readable JSON output")]
    pub json: bool,

    #[arg(
        long,
        global = true,
        value_name = "SECS",
        help = "Connect and I/O deadline timeout in seconds"
    )]
    pub timeout_secs: Option<u64>,

    #[arg(
        long,
        global = true,
        help = "Allow insecure/self-signed TLS certificates and SSH host keys for local testbed"
    )]
    pub insecure_testbed: bool,

    #[arg(
        long,
        global = true,
        value_name = "SHA256",
        help = "Pinned SHA-256 certificate or host key fingerprint"
    )]
    pub pinned_fp: Option<String>,

    #[arg(
        long,
        global = true,
        value_name = "VAR",
        help = "Read password or token from the named environment variable"
    )]
    pub password_env: Option<String>,

    #[arg(
        long,
        global = true,
        value_name = "NAME",
        help = "AWS credentials/config profile name"
    )]
    pub aws_profile: Option<String>,

    #[arg(
        long,
        global = true,
        value_name = "PATH",
        help = "Path to OpenSSH config file"
    )]
    pub ssh_config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: CliCommand,
}

#[derive(Debug, Subcommand, Clone, PartialEq, Eq)]
pub enum CliCommand {
    /// List all supported protocol families and variants
    Protocols,
    /// Validate and parse a connection or action URL
    ValidateUrl { url: String },
    /// Open a remote connection and report pwd
    Connect { target: String },
    /// List remote directory entries
    Ls { target: String },
    /// Download remote path to local destination
    Get {
        remote: String,
        local: Option<String>,
        #[arg(long, help = "Resume partial local download from existing byte offset")]
        resume: bool,
    },
    /// Upload local path to remote destination
    Put {
        local: String,
        remote: String,
        #[arg(long, help = "Resume partial remote upload from existing remote size")]
        resume: bool,
    },
    /// Synchronize local and remote trees
    Sync {
        source: String,
        destination: String,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        delete_orphaned: bool,
        #[arg(long, value_name = "CRITERION", help = "modtime | size | checksum")]
        criterion: Option<String>,
        #[arg(long, help = "Enable bidirectional synchronization")]
        bidirectional: bool,
    },
    /// Perform server-to-server FXP transfer (FTP/FTPS only)
    Fxp { source: String, destination: String },
    /// Manage saved favorites and places (list, add, remove, export)
    Favorites {
        #[arg(default_value = "list")]
        action: String,
        #[arg(long, value_name = "PATH", help = "Path to favorites JSON store")]
        store: Option<PathBuf>,
        #[arg(long, help = "Favorite name (for add)")]
        name: Option<String>,
        #[arg(long, help = "Target URL (for add)")]
        url: Option<String>,
        #[arg(long, help = "Favorite UUID (for remove)")]
        id: Option<String>,
        #[arg(long, value_name = "PATH", help = "Output file path (for export)")]
        out: Option<PathBuf>,
        #[arg(
            help = "Optional positional argument (URL for add, UUID for remove, path for export)"
        )]
        arg: Option<String>,
    },
    /// Send a raw protocol command
    Raw { target: String, command: String },
}

#[derive(Debug, Serialize)]
pub struct CliErrorEnvelope<'a> {
    pub ok: bool,
    pub error: &'a RusmitError,
}

#[derive(Debug, Clone)]
pub struct ParsedTargetUrl {
    pub protocol: ProtocolKind,
    pub azure_mode: Option<AzureStorageMode>,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password_or_token: Option<String>,
    pub path: VfsPath,
}

#[derive(Debug, Serialize)]
struct ConnectOutput {
    ok: bool,
    protocol: ProtocolKind,
    host: String,
    port: u16,
    pwd: String,
}

#[derive(Debug, Serialize)]
struct TransferOutput {
    ok: bool,
    remote: String,
    local: String,
    bytes_transferred: u64,
    resumed_from: u64,
    sha256: String,
}

#[derive(Debug, Serialize)]
struct SyncOutput {
    ok: bool,
    direction: SyncDirection,
    dry_run: bool,
    plan: SyncPlan,
    report: SyncReport,
}

#[derive(Debug, Serialize)]
struct FxpOutput {
    ok: bool,
    source: String,
    destination: String,
    bytes_transferred: u64,
}

#[derive(Debug, Serialize)]
struct FavoriteRemovedOutput {
    ok: bool,
    deleted: bool,
    id: String,
}

#[derive(Debug, Serialize)]
struct FavoriteExportOutput {
    ok: bool,
    count: usize,
    output_path: Option<String>,
    favorites: Vec<FavoriteRecord>,
}

#[derive(Debug, Serialize)]
struct RawOutput {
    ok: bool,
    protocol: ProtocolKind,
    command: String,
    response: String,
}

pub fn run_cli(cli: Cli) -> RusmitResult<String> {
    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::scope(|s| {
            s.spawn(|| {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| {
                        RusmitError::new(
                            ErrorKind::Internal,
                            format!("failed to create CLI Tokio runtime: {e}"),
                        )
                    })?;
                rt.block_on(run_cli_async(cli, CancellationToken::new()))
            })
            .join()
            .map_err(|_| RusmitError::new(ErrorKind::Internal, "CLI worker thread panicked"))?
        })
    } else {
        let rt = tokio::runtime::Runtime::new().map_err(|e| {
            RusmitError::new(
                ErrorKind::Internal,
                format!("failed to create CLI Tokio runtime: {e}"),
            )
        })?;
        rt.block_on(run_cli_async(cli, CancellationToken::new()))
    }
}

pub async fn run_cli_async(cli: Cli, cancel: CancellationToken) -> RusmitResult<String> {
    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("CLI operation cancelled"));
    }

    match &cli.command {
        CliCommand::Protocols => cmd_protocols(cli.json),
        CliCommand::ValidateUrl { url } => cmd_validate_url(url, cli.json),
        CliCommand::Connect { target } => cmd_connect(&cli, target, &cancel).await,
        CliCommand::Ls { target } => cmd_ls(&cli, target, &cancel).await,
        CliCommand::Get {
            remote,
            local,
            resume,
        } => cmd_get(&cli, remote, local.as_deref(), *resume, &cancel).await,
        CliCommand::Put {
            local,
            remote,
            resume,
        } => cmd_put(&cli, local, remote, *resume, &cancel).await,
        CliCommand::Sync {
            source,
            destination,
            dry_run,
            delete_orphaned,
            criterion,
            bidirectional,
        } => {
            cmd_sync(
                &cli,
                SyncCmdArgs {
                    source,
                    destination,
                    dry_run: *dry_run,
                    delete_orphaned: *delete_orphaned,
                    criterion: criterion.as_deref(),
                    bidirectional: *bidirectional,
                },
                &cancel,
            )
            .await
        }
        CliCommand::Fxp {
            source,
            destination,
        } => cmd_fxp(&cli, source, destination, &cancel).await,
        CliCommand::Favorites {
            action,
            store,
            name,
            url,
            id,
            out,
            arg,
        } => {
            cmd_favorites(
                &cli,
                FavoritesCmdArgs {
                    action,
                    store_path: store.as_deref(),
                    name: name.as_deref(),
                    url: url.as_deref(),
                    id: id.as_deref(),
                    out: out.as_deref(),
                    arg: arg.as_deref(),
                },
                &cancel,
            )
            .await
        }
        CliCommand::Raw { target, command } => cmd_raw(&cli, target, command, &cancel).await,
    }
}

fn cmd_protocols(json: bool) -> RusmitResult<String> {
    let protocols = ProtocolKind::registry_info();
    if json {
        return serialize_json(&protocols, "protocol list");
    }
    let lines: Vec<String> = protocols
        .iter()
        .map(|p| {
            format!(
                "{:<14} {:<22} default_port={:<4} tls={}",
                p.family_id, p.display_name, p.default_port, p.supports_tls
            )
        })
        .collect();
    Ok(lines.join("\n"))
}

fn cmd_validate_url(url: &str, json: bool) -> RusmitResult<String> {
    let parsed = RusmitUrlAction::parse(url)?;
    if json {
        serialize_json(&parsed, "parsed URL")
    } else {
        Ok(format!(
            "scheme={} protocol={:?} host={} port={} path={}",
            parsed.scheme, parsed.protocol, parsed.host, parsed.port, parsed.path
        ))
    }
}

pub fn format_cli_error(err: &RusmitError, json: bool) -> String {
    if json {
        let env = CliErrorEnvelope {
            ok: false,
            error: err,
        };
        serde_json::to_string_pretty(&env).unwrap_or_else(|_| err.to_string())
    } else {
        format!("error: {err}")
    }
}

fn unique_tmp_suffix() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}_{}", std::process::id(), nanos)
}

fn serialize_json<T: Serialize>(value: &T, label: &str) -> RusmitResult<String> {
    serde_json::to_string_pretty(value).map_err(|e| {
        RusmitError::new(
            ErrorKind::Internal,
            format!("failed to serialize {label}: {e}"),
        )
    })
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_component(raw: &str) -> RusmitResult<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                let byte = (hi << 4) | lo;
                if byte == 0 {
                    return Err(RusmitError::invalid_path(
                        "URL component contains percent-encoded NUL byte",
                    ));
                }
                out.push(byte);
                i += 3;
                continue;
            }
        }
        if bytes[i] == 0 {
            return Err(RusmitError::invalid_path("URL component contains NUL byte"));
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).map_err(|_| {
        RusmitError::configuration_invalid(
            "URL component is not valid UTF-8 after percent-decoding",
        )
    })
}

fn resolve_password_override(
    cli: &Cli,
    url_password: Option<String>,
) -> RusmitResult<Option<String>> {
    if let Some(ref var_name) = cli.password_env {
        let trimmed = var_name.trim();
        if trimmed.is_empty() {
            return Err(RusmitError::configuration_invalid(
                "--password-env variable name must not be empty",
            ));
        }
        let val = std::env::var(trimmed).map_err(|_| {
            RusmitError::configuration_invalid(format!(
                "environment variable '{trimmed}' specified via --password-env is not set"
            ))
        })?;
        return Ok(Some(val));
    }
    Ok(url_password)
}

fn map_url_scheme_to_protocol(
    scheme: &str,
) -> RusmitResult<(ProtocolKind, Option<AzureStorageMode>)> {
    let mapped = match scheme {
        "ftp" => (ProtocolKind::Ftp, None),
        "ftps" => (ProtocolKind::FtpImplicitTls, None),
        "ftp+tls" | "ftpe" => (ProtocolKind::FtpExplicitTls, None),
        "sftp" => (ProtocolKind::Sftp, None),
        "webdav" | "http" => (ProtocolKind::WebDav, None),
        "webdavs" | "https" => (ProtocolKind::WebDavHttps, None),
        "s3" => (ProtocolKind::S3, None),
        "s3iam" | "s3+iam" => (ProtocolKind::S3IamRole, None),
        "dreamobjects" => (ProtocolKind::DreamObjects, None),
        "b2" => (ProtocolKind::B2, None),
        "azure" | "azblob" => (ProtocolKind::Azure, Some(AzureStorageMode::Blob)),
        "azfiles" | "azure+files" => (ProtocolKind::Azure, Some(AzureStorageMode::FileShares)),
        "swift" => (ProtocolKind::OpenStackSwift, None),
        "cloudfiles" | "rackspace" => (ProtocolKind::RackspaceCloudFiles, None),
        "gdrive" | "google-drive" => (ProtocolKind::GoogleDrive, None),
        "dropbox" => (ProtocolKind::Dropbox, None),
        "box" => (ProtocolKind::Box, None),
        "onedrive" => (ProtocolKind::OneDrive, None),
        "onedriveb" | "onedrive-business" => (ProtocolKind::OneDriveForBusiness, None),
        other => {
            return Err(RusmitError::configuration_invalid(format!(
                "unsupported target URL scheme '{other}'"
            )));
        }
    };
    Ok(mapped)
}

pub fn parse_target_url(raw: &str, cli: &Cli) -> RusmitResult<ParsedTargetUrl> {
    let trimmed = raw.trim();
    let parsed = url::Url::parse(trimmed).map_err(|e| {
        let safe = redact_url_credentials(trimmed);
        RusmitError::configuration_invalid(format!("invalid target URL '{safe}': {e}"))
    })?;

    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme == "x-rusmit-reg" {
        return Err(RusmitError::unsupported(
            "registration URL schemes are excluded in Rusmit",
        ));
    }
    if scheme == "x-rusmit-action" {
        let action = RusmitUrlAction::parse(trimmed)?;
        let password_or_token = resolve_password_override(cli, None)?;
        let path = VfsPath::parse(&action.path)?;
        return Ok(ParsedTargetUrl {
            protocol: action.protocol,
            azure_mode: None,
            host: action.host,
            port: action.port,
            username: action.username.unwrap_or_default(),
            password_or_token,
            path,
        });
    }

    let (protocol, azure_mode) = map_url_scheme_to_protocol(&scheme)?;
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| {
            RusmitError::configuration_invalid("target URL must include a non-empty host")
        })?
        .to_string();

    let port = parsed.port().unwrap_or_else(|| protocol.default_port());
    let username = if parsed.username().is_empty() {
        String::new()
    } else {
        percent_decode_component(parsed.username())?
    };
    let url_pw = parsed
        .password()
        .map(percent_decode_component)
        .transpose()?;
    let password_or_token = resolve_password_override(cli, url_pw)?;
    let raw_path = if parsed.path().is_empty() {
        "/"
    } else {
        parsed.path()
    };
    let path = VfsPath::parse(&percent_decode_component(raw_path)?)?;

    Ok(ParsedTargetUrl {
        protocol,
        azure_mode,
        host,
        port,
        username,
        password_or_token,
        path,
    })
}

fn build_trust_policy(cli: &Cli) -> TlsTrustPolicy {
    if cli.insecure_testbed {
        TlsTrustPolicy::InsecureTestbedOnly
    } else if let Some(ref fp) = cli.pinned_fp {
        TlsTrustPolicy::allow_fingerprint(fp)
    } else {
        TlsTrustPolicy::SystemRootsStrict
    }
}

fn build_connection_options(cli: &Cli) -> ConnectionOptions {
    let deadline_policy = match cli.timeout_secs {
        Some(secs) => {
            let d = Duration::from_secs(secs.max(1));
            DeadlinePolicy {
                connect_timeout: d,
                io_timeout: d,
                total_timeout: Some(d),
                ..DeadlinePolicy::default()
            }
        }
        None => DeadlinePolicy::default(),
    };
    ConnectionOptions {
        deadline_policy,
        aws_profile: cli.aws_profile.clone(),
        ssh_config_path: cli.ssh_config.clone(),
        insecure_testbed: cli.insecure_testbed,
        pinned_fingerprint: cli.pinned_fp.clone(),
        ..ConnectionOptions::default()
    }
}

fn build_factory_and_creds(
    parsed: &ParsedTargetUrl,
    cli: &Cli,
    initial_path: Option<VfsPath>,
) -> (
    ProtocolConnectionFactory,
    ConnectionCredentials,
    ConnectionOptions,
) {
    let options = build_connection_options(cli);
    let mut factory = ProtocolConnectionFactory::new().with_options(options.clone());
    if let Some(mode) = parsed.azure_mode {
        factory = factory.with_azure_mode(mode);
    }
    let creds = ConnectionCredentials {
        protocol: parsed.protocol,
        host: parsed.host.clone(),
        port: parsed.port,
        username: parsed.username.clone(),
        password_or_token: parsed.password_or_token.clone(),
        initial_path,
        trust_policy: build_trust_policy(cli),
    };
    (factory, creds, options)
}

async fn cmd_connect(cli: &Cli, target: &str, cancel: &CancellationToken) -> RusmitResult<String> {
    let parsed = parse_target_url(target, cli)?;
    let init_path = if parsed.path.is_root() {
        None
    } else {
        Some(parsed.path.clone())
    };
    let (factory, creds, options) = build_factory_and_creds(&parsed, cli, init_path);

    let mut conn = factory
        .open_with_options(&creds, &options, None, cancel)
        .await?;
    let pwd_res = conn.pwd(cancel).await;
    let _ = conn.disconnect().await;
    let pwd = pwd_res?;

    if cli.json {
        serialize_json(
            &ConnectOutput {
                ok: true,
                protocol: parsed.protocol,
                host: parsed.host,
                port: parsed.port,
                pwd: pwd.as_str().to_string(),
            },
            "connect output",
        )
    } else {
        Ok(format!(
            "Connected to {:?}://{}:{} (pwd: {})",
            parsed.protocol, parsed.host, parsed.port, pwd
        ))
    }
}

async fn cmd_ls(cli: &Cli, target: &str, cancel: &CancellationToken) -> RusmitResult<String> {
    let parsed = parse_target_url(target, cli)?;
    let init_path = if parsed.path.is_root() {
        None
    } else {
        Some(parsed.path.clone())
    };
    let (factory, creds, options) = build_factory_and_creds(&parsed, cli, init_path);

    let mut conn = factory
        .open_with_options(&creds, &options, None, cancel)
        .await?;
    let list_res = conn.list_dir(&parsed.path, cancel).await;
    let _ = conn.disconnect().await;
    let mut nodes = list_res?;
    nodes.sort_by(VfsNode::compare_folders_first);

    if cli.json {
        serialize_json(&nodes, "directory listing")
    } else if nodes.is_empty() {
        Ok("(empty)".to_string())
    } else {
        let lines: Vec<String> = nodes
            .iter()
            .map(|n| {
                let kind_ch = match n.kind {
                    NodeKind::Folder | NodeKind::SmartFolder => 'd',
                    NodeKind::Alias => 'l',
                    NodeKind::File => '-',
                };
                let mode_str = n
                    .permissions
                    .octal_mode()
                    .unwrap_or_else(|| "---".to_string());
                let mtime_str = n
                    .modified_at
                    .map(|dt| dt.to_rfc3339())
                    .unwrap_or_else(|| "-".to_string());
                format!(
                    "{kind_ch} {mode_str:<4} {:>10}  {mtime_str:<25}  {}",
                    n.size_bytes, n.name
                )
            })
            .collect();
        Ok(lines.join("\n"))
    }
}

async fn resolve_local_get_destination(
    local: Option<&str>,
    file_name: &str,
) -> RusmitResult<PathBuf> {
    let local_path = match local {
        Some(p) => {
            let candidate = PathBuf::from(p);
            if candidate.is_dir() {
                candidate.join(file_name)
            } else {
                candidate
            }
        }
        None => PathBuf::from(file_name),
    };
    if let Some(parent) = local_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        tokio::fs::create_dir_all(parent).await?;
    }
    Ok(local_path)
}

async fn download_get_stream(
    conn: &dyn rusmit_protocols::StreamingRemoteConnection,
    remote_path: &VfsPath,
    local_path: &Path,
    resume: bool,
    cancel: &CancellationToken,
) -> RusmitResult<(u64, u64, String)> {
    let total_size = conn
        .stat(remote_path, cancel)
        .await
        .ok()
        .map(|m| m.size_bytes);
    let mut resumed_from = if resume && local_path.exists() {
        tokio::fs::metadata(local_path).await?.len()
    } else {
        0
    };
    if let Some(total) = total_size {
        if resumed_from > total {
            resumed_from = 0;
        } else if resumed_from == total && resumed_from > 0 {
            let mut f = tokio::fs::File::open(local_path).await?;
            let sha = hash_async_reader(&mut f, ChecksumAlgorithm::Sha256, cancel).await?;
            return Ok((0, resumed_from, sha));
        }
    }

    let req = TransferRequest {
        remote_path: remote_path.clone(),
        byte_offset: resumed_from,
        total_size,
        gzipped: false,
    };
    req.validate()?;

    if resumed_from > 0 {
        return download_get_resumed(conn, &req, local_path, resumed_from, cancel).await;
    }
    download_get_atomic(conn, &req, local_path, cancel).await
}

async fn download_get_resumed(
    conn: &dyn rusmit_protocols::StreamingRemoteConnection,
    req: &TransferRequest,
    local_path: &Path,
    resumed_from: u64,
    cancel: &CancellationToken,
) -> RusmitResult<(u64, u64, String)> {
    let file = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(local_path)
        .await?;
    let mut writer = ChecksumWriter::new(file, ChecksumAlgorithm::Sha256);
    let bytes = conn.download_stream(req, &mut writer, None, cancel).await?;
    writer.flush().await?;
    let (mut file, _) = writer.into_inner();
    file.flush().await?;
    drop(file);
    let mut full_file = tokio::fs::File::open(local_path).await?;
    let full_sha = hash_async_reader(&mut full_file, ChecksumAlgorithm::Sha256, cancel).await?;
    Ok((bytes, resumed_from, full_sha))
}

async fn download_get_atomic(
    conn: &dyn rusmit_protocols::StreamingRemoteConnection,
    req: &TransferRequest,
    local_path: &Path,
    cancel: &CancellationToken,
) -> RusmitResult<(u64, u64, String)> {
    let tmp_name = format!(
        ".{}.rusmit_part_{}",
        local_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("download"),
        unique_tmp_suffix()
    );
    let tmp_path = local_path.with_file_name(tmp_name);
    let dl_res: RusmitResult<(u64, String)> = async {
        let file = tokio::fs::File::create(&tmp_path).await?;
        let mut writer = ChecksumWriter::new(file, ChecksumAlgorithm::Sha256);
        let bytes = conn.download_stream(req, &mut writer, None, cancel).await?;
        writer.flush().await?;
        let (mut file, sha) = writer.into_inner();
        file.flush().await?;
        drop(file);
        tokio::fs::rename(&tmp_path, local_path).await?;
        Ok((bytes, sha))
    }
    .await;

    match dl_res {
        Ok((bytes, sha)) => Ok((bytes, 0, sha)),
        Err(e) => {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            Err(e)
        }
    }
}

async fn run_queue_folder_transfer(
    factory: ProtocolConnectionFactory,
    source: TransferEndpoint,
    destination: TransferEndpoint,
    src_vfs: VfsPath,
    dst_vfs: VfsPath,
    resume: bool,
    cancel: &CancellationToken,
) -> RusmitResult<u64> {
    let factory: Arc<dyn ConnectionFactory> = Arc::new(factory);
    let pool = ConnectionPool::new(PoolConfig::new(2, Duration::from_secs(60))?);
    let mut queue = ActivityQueue::with_config(1, 2, false);
    let mut job = TransferJob::new(src_vfs, dst_vfs);
    job.conflict_mode = if resume {
        ConflictMode::Resume
    } else {
        ConflictMode::Overwrite
    };
    let job_id = queue.enqueue_with_endpoints(job, source, destination);
    let report = queue.run_pending(&pool, &factory, cancel).await?;
    if report.failed > 0 {
        return Err(queue
            .job_error(job_id)
            .cloned()
            .unwrap_or_else(|| RusmitError::network_io("folder transfer failed")));
    }
    Ok(report.bytes_transferred)
}

async fn cmd_get(
    cli: &Cli,
    remote: &str,
    local: Option<&str>,
    resume: bool,
    cancel: &CancellationToken,
) -> RusmitResult<String> {
    let parsed = parse_target_url(remote, cli)?;
    let file_name = parsed
        .path
        .file_name()
        .ok_or_else(|| RusmitError::invalid_path("remote path must identify a file or folder"))?
        .to_string();
    let local_path = resolve_local_get_destination(local, &file_name).await?;
    let init_path = parsed.path.parent().filter(|p| !p.is_root());
    let (factory, creds, options) = build_factory_and_creds(&parsed, cli, init_path);

    let mut conn = factory
        .open_streaming(&creds, &options, None, cancel)
        .await?;
    let is_remote_folder = conn
        .stat(&parsed.path, cancel)
        .await
        .map(|n| n.kind.is_folder_like())
        .unwrap_or(false);
    let (bytes_transferred, resumed_from, sha256) = if is_remote_folder {
        let _ = conn.disconnect().await;
        let dst_vfs = VfsPath::parse(&local_path.to_string_lossy())?;
        let src_ep = TransferEndpoint::Remote {
            key: EndpointKey::from_credentials(&creds),
            creds,
            path: parsed.path.clone(),
            options,
        };
        let bytes = run_queue_folder_transfer(
            factory,
            src_ep,
            TransferEndpoint::Local(local_path.clone()),
            parsed.path.clone(),
            dst_vfs,
            resume,
            cancel,
        )
        .await?;
        (bytes, 0, String::new())
    } else {
        let op_res = download_get_stream(&*conn, &parsed.path, &local_path, resume, cancel).await;
        let _ = conn.disconnect().await;
        op_res?
    };

    if cli.json {
        serialize_json(
            &TransferOutput {
                ok: true,
                remote: parsed.path.as_str().to_string(),
                local: local_path.display().to_string(),
                bytes_transferred,
                resumed_from,
                sha256,
            },
            "get output",
        )
    } else {
        Ok(format!(
            "Downloaded {} bytes from {} to {} (resumed_from={}, sha256={})",
            bytes_transferred,
            parsed.path,
            local_path.display(),
            resumed_from,
            sha256
        ))
    }
}

async fn upload_put_stream(
    conn: &dyn rusmit_protocols::StreamingRemoteConnection,
    local_path: &Path,
    remote_path: &VfsPath,
    total_size: u64,
    resume: bool,
    cancel: &CancellationToken,
) -> RusmitResult<(u64, u64, String)> {
    let mut resumed_from = 0u64;
    if resume
        && let Ok(remote_node) = conn.stat(remote_path, cancel).await
        && remote_node.size_bytes > 0
        && remote_node.size_bytes <= total_size
    {
        resumed_from = remote_node.size_bytes;
    }

    let mut hash_file = tokio::fs::File::open(local_path).await?;
    let full_sha = hash_async_reader(&mut hash_file, ChecksumAlgorithm::Sha256, cancel).await?;
    if resumed_from == total_size && total_size > 0 {
        return Ok((0, resumed_from, full_sha));
    }

    let mut file = tokio::fs::File::open(local_path).await?;
    if resumed_from > 0 {
        file.seek(std::io::SeekFrom::Start(resumed_from)).await?;
    }
    let mut reader = ChecksumReader::new(file, ChecksumAlgorithm::Sha256);
    let req = TransferRequest {
        remote_path: remote_path.clone(),
        byte_offset: resumed_from,
        total_size: Some(total_size),
        gzipped: false,
    };
    req.validate()?;
    let uploaded = conn.upload_stream(&req, &mut reader, None, cancel).await?;
    Ok((uploaded, resumed_from, full_sha))
}

async fn cmd_put(
    cli: &Cli,
    local: &str,
    remote: &str,
    resume: bool,
    cancel: &CancellationToken,
) -> RusmitResult<String> {
    let local_path = Path::new(local);
    let meta = tokio::fs::metadata(local_path).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            RusmitError::not_found(format!("local file not found: {}", local_path.display()))
        } else {
            RusmitError::from(e)
        }
    })?;
    if !meta.is_file() && !meta.is_dir() {
        return Err(RusmitError::invalid_path(format!(
            "local path is not a regular file or folder: {}",
            local_path.display()
        )));
    }

    let parsed = parse_target_url(remote, cli)?;
    if parsed.path.is_root() {
        return Err(RusmitError::invalid_path(
            "remote upload path must include a file or folder name",
        ));
    }
    let init_path = parsed.path.parent().filter(|p| !p.is_root());
    let (factory, creds, options) = build_factory_and_creds(&parsed, cli, init_path);

    let (bytes_transferred, resumed_from, sha256) = if meta.is_dir() {
        let src_vfs = VfsPath::parse(&local_path.to_string_lossy())?;
        let dst_ep = TransferEndpoint::Remote {
            key: EndpointKey::from_credentials(&creds),
            creds,
            path: parsed.path.clone(),
            options,
        };
        let bytes = run_queue_folder_transfer(
            factory,
            TransferEndpoint::Local(local_path.to_path_buf()),
            dst_ep,
            src_vfs,
            parsed.path.clone(),
            resume,
            cancel,
        )
        .await?;
        (bytes, 0, String::new())
    } else {
        let mut conn = factory
            .open_streaming(&creds, &options, None, cancel)
            .await?;
        let op_res =
            upload_put_stream(&*conn, local_path, &parsed.path, meta.len(), resume, cancel).await;
        let _ = conn.disconnect().await;
        op_res?
    };

    if cli.json {
        serialize_json(
            &TransferOutput {
                ok: true,
                remote: parsed.path.as_str().to_string(),
                local: local_path.display().to_string(),
                bytes_transferred,
                resumed_from,
                sha256,
            },
            "put output",
        )
    } else {
        Ok(format!(
            "Uploaded {} bytes from {} to {} (resumed_from={}, sha256={})",
            bytes_transferred,
            local_path.display(),
            parsed.path,
            resumed_from,
            sha256
        ))
    }
}

fn is_remote_target_spec(spec: &str) -> bool {
    let trimmed = spec.trim();
    if let Some((scheme, _)) = trimmed.split_once("://") {
        !scheme.is_empty()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    } else {
        false
    }
}

fn parse_comparison_criterion(raw: Option<&str>) -> RusmitResult<ComparisonCriterion> {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("modtime") | Some("mtime") => Ok(ComparisonCriterion::ModTime),
        Some("size") => Ok(ComparisonCriterion::Size),
        Some("checksum") | Some("sha256") => Ok(ComparisonCriterion::Checksum),
        Some(other) => Err(RusmitError::configuration_invalid(format!(
            "invalid sync comparison criterion '{other}' (expected modtime, size, or checksum)"
        ))),
    }
}

fn lexical_normalize_path(path: PathBuf) -> PathBuf {
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    normalized.push(comp);
                }
            }
            _ => normalized.push(comp),
        }
    }
    if normalized.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        normalized
    }
}

async fn resolve_sync_endpoint(
    spec: &str,
    cli: &Cli,
    cancel: &CancellationToken,
) -> RusmitResult<(SyncEndpoint, Option<Arc<dyn RemoteConnection>>)> {
    if is_remote_target_spec(spec) {
        let parsed = parse_target_url(spec, cli)?;
        let init_path = if parsed.path.is_root() {
            None
        } else {
            Some(parsed.path.clone())
        };
        let (factory, creds, options) = build_factory_and_creds(&parsed, cli, init_path);
        let boxed = factory
            .open_with_options(&creds, &options, None, cancel)
            .await?;
        let arc: Arc<dyn RemoteConnection> = Arc::from(boxed);
        let ep = SyncEndpoint::remote(Arc::clone(&arc), parsed.path);
        Ok((ep, Some(arc)))
    } else {
        let raw_path = PathBuf::from(spec);
        let abs = if raw_path.is_relative() {
            let cwd = std::env::current_dir().map_err(|e| {
                RusmitError::network_io(format!("failed to resolve current directory: {e}"))
            })?;
            cwd.join(raw_path)
        } else {
            raw_path
        };
        Ok((SyncEndpoint::local(lexical_normalize_path(abs)), None))
    }
}

struct SyncCmdArgs<'a> {
    source: &'a str,
    destination: &'a str,
    dry_run: bool,
    delete_orphaned: bool,
    criterion: Option<&'a str>,
    bidirectional: bool,
}

fn infer_cli_sync_direction(
    src_ep: &SyncEndpoint,
    dst_ep: &SyncEndpoint,
    bidirectional: bool,
) -> SyncDirection {
    if bidirectional {
        return SyncDirection::Bidirectional;
    }
    match (src_ep, dst_ep) {
        (SyncEndpoint::Local { .. }, SyncEndpoint::Remote { .. })
        | (SyncEndpoint::Local { .. }, SyncEndpoint::Local { .. }) => SyncDirection::LocalToRemote,
        (SyncEndpoint::Remote { .. }, SyncEndpoint::Local { .. }) => SyncDirection::RemoteToLocal,
        (SyncEndpoint::Remote { .. }, SyncEndpoint::Remote { .. }) => SyncDirection::RemoteToRemote,
    }
}

async fn disconnect_optional_arc(arc_opt: &mut Option<Arc<dyn RemoteConnection>>) {
    if let Some(arc) = arc_opt.as_mut()
        && let Some(conn) = Arc::get_mut(arc)
    {
        let _ = conn.disconnect().await;
    }
}

fn convert_bi_action_to_sync_action(
    action: BidirectionalAction,
    left_root: &VfsPath,
) -> RusmitResult<SyncAction> {
    match action {
        BidirectionalAction::LeftToRight {
            source,
            destination,
            size_bytes,
        }
        | BidirectionalAction::RightToLeft {
            source,
            destination,
            size_bytes,
        } => Ok(SyncAction::Transfer {
            source,
            destination,
            size_bytes,
        }),
        BidirectionalAction::DeleteLeft { target }
        | BidirectionalAction::DeleteRight { target } => Ok(SyncAction::DeleteOrphan { target }),
        BidirectionalAction::Skip { path, reason } => Ok(SyncAction::Skip { path, reason }),
        BidirectionalAction::Conflict {
            relative_path,
            reason,
        } => Ok(SyncAction::Skip {
            path: left_root.join(&relative_path)?,
            reason,
        }),
        BidirectionalAction::KeepBoth {
            left_path,
            left_copy_on_right,
            left_size,
            ..
        } => Ok(SyncAction::Transfer {
            source: left_path,
            destination: left_copy_on_right,
            size_bytes: left_size,
        }),
    }
}

async fn run_cli_bidirectional_sync(
    engine: &FolderSyncEngine,
    src_ep: &SyncEndpoint,
    dst_ep: &SyncEndpoint,
    sync_opts: &SyncOptions,
    delete_orphaned: bool,
    cancel: &CancellationToken,
) -> RusmitResult<(SyncPlan, SyncReport)> {
    let left_nodes = collect_endpoint_tree(src_ep, false, cancel).await?;
    let right_nodes = collect_endpoint_tree(dst_ep, false, cancel).await?;
    let left_root = src_ep.root_vfs_path()?;
    let right_root = dst_ep.root_vfs_path()?;
    let bi_opts = BidirectionalSyncOptions {
        base: sync_opts.clone(),
        conflict_policy: SyncConflictPolicy::NewerWins,
        baseline: None,
        delete_propagates: delete_orphaned,
        modtime_tolerance_secs: DEFAULT_MODTIME_TOLERANCE_SECS,
    };
    let bi_plan = engine
        .plan_bidirectional_with_roots(
            &left_nodes,
            &right_nodes,
            Some(&left_root),
            Some(&right_root),
            &bi_opts,
            cancel,
        )
        .await?;
    let bi_report = engine
        .execute_bidirectional(&bi_plan, &bi_opts, src_ep, dst_ep, cancel)
        .await?;
    let mut actions = Vec::with_capacity(bi_plan.actions.len());
    for a in bi_plan.actions {
        actions.push(convert_bi_action_to_sync_action(a, &left_root)?);
    }
    let report = SyncReport {
        transferred_count: bi_report.left_to_right_count + bi_report.right_to_left_count,
        deleted_count: bi_report.deleted_left_count + bi_report.deleted_right_count,
        skipped_count: bi_report.skipped_count,
        bytes_transferred: bi_report.bytes_transferred,
        errors: bi_report.errors,
    };
    Ok((SyncPlan { actions }, report))
}

async fn cmd_sync(
    cli: &Cli,
    args: SyncCmdArgs<'_>,
    cancel: &CancellationToken,
) -> RusmitResult<String> {
    let parsed_criterion = parse_comparison_criterion(args.criterion)?;
    let (src_ep, mut src_arc) = resolve_sync_endpoint(args.source, cli, cancel).await?;
    let (dst_ep, mut dst_arc) = match resolve_sync_endpoint(args.destination, cli, cancel).await {
        Ok(res) => res,
        Err(e) => {
            drop(src_ep);
            disconnect_optional_arc(&mut src_arc).await;
            return Err(e);
        }
    };

    let direction = infer_cli_sync_direction(&src_ep, &dst_ep, args.bidirectional);
    let sync_opts = SyncOptions {
        direction,
        criterion: parsed_criterion,
        delete_orphaned: args.delete_orphaned,
        dry_run: args.dry_run,
        ..SyncOptions::default()
    };

    let engine = FolderSyncEngine::new();
    let sync_res = if args.bidirectional {
        run_cli_bidirectional_sync(
            &engine,
            &src_ep,
            &dst_ep,
            &sync_opts,
            args.delete_orphaned,
            cancel,
        )
        .await
    } else {
        engine
            .sync_endpoints(&src_ep, &dst_ep, &sync_opts, cancel)
            .await
    };

    drop(src_ep);
    drop(dst_ep);
    disconnect_optional_arc(&mut src_arc).await;
    disconnect_optional_arc(&mut dst_arc).await;

    let (plan, report) = sync_res?;
    if cli.json {
        serialize_json(
            &SyncOutput {
                ok: true,
                direction,
                dry_run: args.dry_run,
                plan,
                report,
            },
            "sync output",
        )
    } else {
        Ok(format!(
            "Sync {:?} (dry_run={}): transferred={} deleted={} skipped={} bytes={} errors={}",
            direction,
            args.dry_run,
            report.transferred_count,
            report.deleted_count,
            report.skipped_count,
            report.bytes_transferred,
            report.errors.len()
        ))
    }
}

async fn cmd_fxp(
    cli: &Cli,
    source: &str,
    destination: &str,
    cancel: &CancellationToken,
) -> RusmitResult<String> {
    let src_parsed = parse_target_url(source, cli)?;
    let dst_parsed = parse_target_url(destination, cli)?;

    if src_parsed.protocol.family() != ProtocolFamily::Ftp
        || dst_parsed.protocol.family() != ProtocolFamily::Ftp
    {
        return Err(RusmitError::unsupported(
            "FXP server-to-server transfer requires two FTP/FTPS endpoints",
        ));
    }

    let options = build_connection_options(cli);
    let trust = build_trust_policy(cli);

    let src_creds = ConnectionCredentials {
        protocol: src_parsed.protocol,
        host: src_parsed.host.clone(),
        port: src_parsed.port,
        username: src_parsed.username.clone(),
        password_or_token: src_parsed.password_or_token.clone(),
        initial_path: None,
        trust_policy: trust.clone(),
    };
    let dst_creds = ConnectionCredentials {
        protocol: dst_parsed.protocol,
        host: dst_parsed.host.clone(),
        port: dst_parsed.port,
        username: dst_parsed.username.clone(),
        password_or_token: dst_parsed.password_or_token.clone(),
        initial_path: None,
        trust_policy: trust,
    };

    let mut src_conn = FtpConnection::with_options(src_parsed.protocol, options.clone());
    let mut dst_conn = FtpConnection::with_options(dst_parsed.protocol, options);

    src_conn.connect(&src_creds, cancel).await?;
    if let Err(e) = dst_conn.connect(&dst_creds, cancel).await {
        let _ = src_conn.disconnect().await;
        return Err(e);
    }

    let fxp_res = FtpConnection::fxp_transfer_between(
        &mut src_conn,
        &src_parsed.path,
        &mut dst_conn,
        &dst_parsed.path,
        cancel,
    )
    .await;

    let _ = src_conn.disconnect().await;
    let _ = dst_conn.disconnect().await;
    let bytes_transferred = fxp_res?;

    if cli.json {
        serialize_json(
            &FxpOutput {
                ok: true,
                source: src_parsed.path.as_str().to_string(),
                destination: dst_parsed.path.as_str().to_string(),
                bytes_transferred,
            },
            "fxp output",
        )
    } else {
        Ok(format!(
            "FXP transferred {} bytes from {} to {}",
            bytes_transferred, src_parsed.path, dst_parsed.path
        ))
    }
}

fn cli_keychain_store() -> Arc<dyn KeychainStore> {
    if cfg!(test) || std::env::var("RUSMIT_KEYCHAIN_MODE").as_deref() == Ok("memory") {
        static IN_MEM: OnceLock<Arc<InMemoryKeychainStore>> = OnceLock::new();
        return Arc::clone(IN_MEM.get_or_init(|| Arc::new(InMemoryKeychainStore::new())))
            as Arc<dyn KeychainStore>;
    }
    default_keychain_store()
}

fn resolve_store_path(store: Option<&Path>) -> PathBuf {
    if let Some(p) = store {
        return p.to_path_buf();
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home)
            .join(".config")
            .join("rusmit")
            .join("favorites.json");
    }
    std::env::temp_dir().join("rusmit-favorites.json")
}

struct FavoritesCmdArgs<'a> {
    action: &'a str,
    store_path: Option<&'a Path>,
    name: Option<&'a str>,
    url: Option<&'a str>,
    id: Option<&'a str>,
    out: Option<&'a Path>,
    arg: Option<&'a str>,
}

async fn favorites_list(store: &JsonFavoriteStore, json: bool) -> RusmitResult<String> {
    let favorites = store.load_favorites().await?;
    if json {
        serialize_json(&favorites, "favorites list")
    } else if favorites.is_empty() {
        Ok("(no favorites)".to_string())
    } else {
        let lines: Vec<String> = favorites
            .iter()
            .map(|f| {
                format!(
                    "{}  {:<20} {:?}://{}:{}  user={}",
                    f.id,
                    f.name,
                    f.protocol,
                    f.host,
                    f.port,
                    f.username.as_deref().unwrap_or("-")
                )
            })
            .collect();
        Ok(lines.join("\n"))
    }
}

async fn favorites_add(
    cli: &Cli,
    store: &JsonFavoriteStore,
    name: Option<&str>,
    url: Option<&str>,
    arg: Option<&str>,
) -> RusmitResult<String> {
    let target_url = url.or(arg).ok_or_else(|| {
        RusmitError::configuration_invalid("favorites add requires --url <URL> (or positional URL)")
    })?;
    let parsed = parse_target_url(target_url, cli)?;
    let fav_name = name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| parsed.host.clone());
    let mut rec = FavoriteRecord::new(fav_name, parsed.protocol, parsed.host.clone());
    rec.port = parsed.port;
    if !parsed.username.is_empty() {
        rec.username = Some(parsed.username.clone());
    }
    if !parsed.path.is_root() {
        rec.initial_path = Some(parsed.path.as_str().to_string());
    }
    if let Some(secret) = parsed.password_or_token {
        let service = "rusmit.favorites";
        let account = rec.id.to_string();
        cli_keychain_store()
            .set_secret(service, &account, &secret)
            .await?;
        rec.secret_ref = Some(format_secret_ref(service, &account)?);
    }

    store.save_favorite(rec.clone()).await?;
    if cli.json {
        serialize_json(&rec, "added favorite")
    } else {
        Ok(format!(
            "Saved favorite {} ({}) -> {:?}://{}:{}",
            rec.id, rec.name, rec.protocol, rec.host, rec.port
        ))
    }
}

async fn favorites_remove(
    cli: &Cli,
    store: &JsonFavoriteStore,
    id: Option<&str>,
    arg: Option<&str>,
) -> RusmitResult<String> {
    let raw_id = id.or(arg).ok_or_else(|| {
        RusmitError::configuration_invalid(
            "favorites remove requires --id <UUID> (or positional UUID)",
        )
    })?;
    let uuid = serde_json::from_str(&format!("\"{}\"", raw_id.trim())).map_err(|e| {
        RusmitError::configuration_invalid(format!("invalid favorite UUID '{raw_id}': {e}"))
    })?;
    let keychain = cli_keychain_store();
    let deleted = store
        .delete_favorite_with_secret(uuid, keychain.as_ref())
        .await?;
    if !deleted {
        return Err(RusmitError::not_found(format!(
            "favorite with id {uuid} not found"
        )));
    }
    if cli.json {
        serialize_json(
            &FavoriteRemovedOutput {
                ok: true,
                deleted,
                id: uuid.to_string(),
            },
            "favorite removed",
        )
    } else {
        Ok(format!("Removed favorite {uuid}"))
    }
}

async fn atomic_write_export_file(dest: &Path, json_payload: &str) -> RusmitResult<()> {
    if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
        tokio::fs::create_dir_all(parent).await?;
    }
    let tmp = dest.with_file_name(format!(
        ".{}.tmp.{}",
        dest.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("favorites.json"),
        unique_tmp_suffix()
    ));
    let write_res: Result<(), std::io::Error> = async {
        tokio::fs::write(&tmp, json_payload.as_bytes()).await?;
        tokio::fs::rename(&tmp, dest).await?;
        Ok(())
    }
    .await;
    if let Err(e) = write_res {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(RusmitError::from(e));
    }
    Ok(())
}

async fn favorites_export(
    cli: &Cli,
    store: &JsonFavoriteStore,
    out: Option<&Path>,
    arg: Option<&str>,
) -> RusmitResult<String> {
    let favorites = store.load_favorites().await?;
    let out_path = out.or_else(|| arg.map(Path::new));
    let json_payload = serialize_json(&favorites, "exported favorites")?;
    if let Some(dest) = out_path {
        atomic_write_export_file(dest, &json_payload).await?;
    }
    if cli.json {
        serialize_json(
            &FavoriteExportOutput {
                ok: true,
                count: favorites.len(),
                output_path: out_path.map(|p| p.display().to_string()),
                favorites,
            },
            "favorite export output",
        )
    } else if let Some(dest) = out_path {
        Ok(format!(
            "Exported {} favorite(s) to {}",
            favorites.len(),
            dest.display()
        ))
    } else {
        Ok(json_payload)
    }
}

async fn cmd_favorites(
    cli: &Cli,
    args: FavoritesCmdArgs<'_>,
    cancel: &CancellationToken,
) -> RusmitResult<String> {
    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("favorites operation cancelled"));
    }
    let resolved_store = resolve_store_path(args.store_path);
    let store = JsonFavoriteStore::open_or_create(&resolved_store).await?;

    match args.action.trim().to_ascii_lowercase().as_str() {
        "list" => favorites_list(&store, cli.json).await,
        "add" => favorites_add(cli, &store, args.name, args.url, args.arg).await,
        "remove" | "delete" => favorites_remove(cli, &store, args.id, args.arg).await,
        "export" => favorites_export(cli, &store, args.out, args.arg).await,
        other => Err(RusmitError::configuration_invalid(format!(
            "unknown favorites action '{other}' (expected list, add, remove, or export)"
        ))),
    }
}

async fn cmd_raw(
    cli: &Cli,
    target: &str,
    command: &str,
    cancel: &CancellationToken,
) -> RusmitResult<String> {
    let parsed = parse_target_url(target, cli)?;
    let init_path = if parsed.path.is_root() {
        None
    } else {
        Some(parsed.path.clone())
    };
    let (factory, creds, options) = build_factory_and_creds(&parsed, cli, init_path);

    let mut conn = factory
        .open_with_options(&creds, &options, None, cancel)
        .await?;
    let raw_res = conn.raw_command(command, cancel).await;
    let _ = conn.disconnect().await;
    let response = raw_res?;

    if cli.json {
        serialize_json(
            &RawOutput {
                ok: true,
                protocol: parsed.protocol,
                command: command.to_string(),
                response,
            },
            "raw command output",
        )
    } else {
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusmit_favorites::parse_secret_ref;
    use uuid::Uuid;

    #[test]
    fn parses_protocols_validate_url_and_error_envelopes_human_and_json() {
        let proto_json =
            run_cli(Cli::try_parse_from(["rusmit-cli", "protocols", "--json"]).unwrap())
                .expect("protocols json");
        let arr: serde_json::Value = serde_json::from_str(&proto_json).unwrap();
        assert_eq!(arr.as_array().map(|a| a.len()), Some(11));

        let proto_human =
            run_cli(Cli::try_parse_from(["rusmit-cli", "protocols"]).unwrap()).expect("human");
        assert!(proto_human.contains("default_port="));

        let url_json = run_cli(
            Cli::try_parse_from([
                "rusmit-cli",
                "validate-url",
                "sftp://testuser@127.0.0.1:2222/upload",
                "--json",
            ])
            .unwrap(),
        )
        .expect("validate-url json");
        let uj: serde_json::Value = serde_json::from_str(&url_json).unwrap();
        assert_eq!(
            (uj["host"].as_str(), uj["port"].as_u64()),
            (Some("127.0.0.1"), Some(2222))
        );

        let url_human = run_cli(
            Cli::try_parse_from([
                "rusmit-cli",
                "validate-url",
                "sftp://testuser@127.0.0.1:2222/upload",
            ])
            .unwrap(),
        )
        .expect("validate-url human");
        assert!(url_human.contains("scheme=sftp"));

        let sample_err = RusmitError::not_found("missing.txt");
        assert!(format_cli_error(&sample_err, false).starts_with("error:"));
        let err_j: serde_json::Value =
            serde_json::from_str(&format_cli_error(&sample_err, true)).unwrap();
        assert_eq!(err_j["ok"], false);
    }

    #[test]
    fn parses_global_flags_builders_isolated_paths_and_all_subcommands() {
        let cli = Cli::try_parse_from([
            "rusmit-cli",
            "--json",
            "--timeout-secs",
            "15",
            "--insecure-testbed",
            "--pinned-fp",
            "deadbeef",
            "--password-env",
            "MY_PASS",
            "--aws-profile",
            "dev",
            "--ssh-config",
            "/tmp/ssh_config",
            "sync",
            "./dist",
            "sftp://host/var/www",
            "--dry-run",
            "--delete-orphaned",
            "--criterion",
            "checksum",
            "--bidirectional",
        ])
        .expect("full flags parse");
        assert!(cli.json && cli.insecure_testbed);
        assert_eq!(
            build_trust_policy(&cli),
            TlsTrustPolicy::InsecureTestbedOnly
        );
        let opts = build_connection_options(&cli);
        assert_eq!(opts.aws_profile.as_deref(), Some("dev"));
        assert_eq!(
            opts.deadline_policy.connect_timeout,
            Duration::from_secs(15)
        );

        let mut pinned_cli = Cli::try_parse_from([
            "rusmit-cli",
            "--pinned-fp",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "get",
            "sftp://host/a.txt",
            "./a.txt",
            "--resume",
        ])
        .unwrap();
        assert!(matches!(
            build_trust_policy(&pinned_cli),
            TlsTrustPolicy::AllowFingerprint { .. }
        ));
        pinned_cli.pinned_fp = None;
        assert_eq!(
            build_trust_policy(&pinned_cli),
            TlsTrustPolicy::SystemRootsStrict
        );

        let custom_store = Path::new("/tmp/isolated/favs.json");
        assert_eq!(resolve_store_path(Some(custom_store)), custom_store);
        assert!(resolve_store_path(None).ends_with("favorites.json"));
        assert_eq!(
            lexical_normalize_path(PathBuf::from("./a/../b")),
            PathBuf::from("b")
        );
        assert_eq!(
            lexical_normalize_path(PathBuf::from(".")),
            PathBuf::from(".")
        );
        assert!(is_remote_target_spec("ftp+tls://host/dir"));
        assert!(!is_remote_target_spec("./local/dir"));
    }

    #[test]
    fn target_url_parser_covers_all_schemes_percent_decoding_and_redaction() {
        let base_cli = Cli::try_parse_from(["rusmit-cli", "protocols"]).unwrap();
        let matrix = [
            ("ftp://h/p", ProtocolKind::Ftp, None),
            ("ftps://h/p", ProtocolKind::FtpImplicitTls, None),
            ("ftp+tls://h/p", ProtocolKind::FtpExplicitTls, None),
            ("sftp://h/p", ProtocolKind::Sftp, None),
            ("webdav://h/p", ProtocolKind::WebDav, None),
            ("webdavs://h/p", ProtocolKind::WebDavHttps, None),
            ("s3://ak:sk@h:9000/b/k", ProtocolKind::S3, None),
            ("s3+iam://h/b", ProtocolKind::S3IamRole, None),
            ("dreamobjects://h/b", ProtocolKind::DreamObjects, None),
            ("b2://h/b", ProtocolKind::B2, None),
            (
                "azure://h/c",
                ProtocolKind::Azure,
                Some(AzureStorageMode::Blob),
            ),
            (
                "azfiles://h/s",
                ProtocolKind::Azure,
                Some(AzureStorageMode::FileShares),
            ),
            ("swift://h/c", ProtocolKind::OpenStackSwift, None),
            ("cloudfiles://h/c", ProtocolKind::RackspaceCloudFiles, None),
            ("gdrive://h/d", ProtocolKind::GoogleDrive, None),
            ("dropbox://h/d", ProtocolKind::Dropbox, None),
            ("box://h/d", ProtocolKind::Box, None),
            ("onedrive://h/d", ProtocolKind::OneDrive, None),
            ("onedriveb://h/d", ProtocolKind::OneDriveForBusiness, None),
            (
                "x-rusmit-action://connect?protocol=sftp&host=h&port=22&path=/p",
                ProtocolKind::Sftp,
                None,
            ),
        ];
        for (url, expected_proto, expected_az) in matrix {
            let parsed = parse_target_url(url, &base_cli).expect(url);
            assert_eq!(
                (parsed.protocol, parsed.azure_mode),
                (expected_proto, expected_az)
            );
        }

        let special = parse_target_url(
            "sftp://user%261:pass%262+plus@127.0.0.1:2222/upload/probe%26eq%3D1%2Bcaf%C3%A9.txt",
            &base_cli,
        )
        .unwrap();
        assert_eq!(special.username, "user&1");
        assert_eq!(special.password_or_token.as_deref(), Some("pass&2+plus"));
        assert_eq!(special.path.as_str(), "/upload/probe&eq=1+café.txt");

        assert_eq!(
            parse_target_url("x-rusmit-reg://license?key=1", &base_cli)
                .unwrap_err()
                .kind,
            ErrorKind::UnsupportedOperation
        );
        assert_eq!(
            parse_target_url("gopher://host/1", &base_cli)
                .unwrap_err()
                .kind,
            ErrorKind::ConfigurationInvalid
        );
        assert_eq!(
            parse_target_url("sftp://host/bad%00nul", &base_cli)
                .unwrap_err()
                .kind,
            ErrorKind::InvalidPath
        );
        assert_eq!(
            parse_target_url("sftp://host/bad%FFutf8", &base_cli)
                .unwrap_err()
                .kind,
            ErrorKind::ConfigurationInvalid
        );

        let bad =
            parse_target_url("sftp://alice:TopSecretPw99@:2222/upload", &base_cli).unwrap_err();
        assert!(!bad.message.contains("TopSecretPw99") && bad.message.contains("[REDACTED]"));
    }

    fn exec_cli_args(args: &[&str]) -> RusmitResult<String> {
        run_cli(Cli::try_parse_from(args).expect("valid args"))
    }

    #[tokio::test]
    async fn favorites_human_and_json_lifecycle_inside_tokio_runtime() {
        let store_path = std::env::temp_dir().join(format!("cli_favs_{}.json", Uuid::new_v4()));
        let s = store_path.to_str().unwrap();

        assert_eq!(
            exec_cli_args(&["rusmit-cli", "favorites", "list", "--store", s]).unwrap(),
            "(no favorites)"
        );

        let add_out = exec_cli_args(&[
            "rusmit-cli",
            "--json",
            "favorites",
            "add",
            "--store",
            s,
            "--name",
            "Local SFTP",
            "--url",
            "sftp://testuser:testpass@127.0.0.1:2222/upload",
        ])
        .expect("favorites add");
        let added: serde_json::Value = serde_json::from_str(&add_out).unwrap();
        let fav_id = added["id"].as_str().unwrap().to_string();
        let (svc, acct) = parse_secret_ref(added["secret_ref"].as_str().unwrap()).unwrap();
        assert_eq!(
            cli_keychain_store()
                .get_secret(svc, acct)
                .await
                .unwrap()
                .as_deref(),
            Some("testpass")
        );

        assert!(
            exec_cli_args(&["rusmit-cli", "favorites", "list", "--store", s])
                .unwrap()
                .contains("Local SFTP")
        );

        let export_path = std::env::temp_dir().join(format!("cli_exp_{}.json", Uuid::new_v4()));
        let exp_human = exec_cli_args(&[
            "rusmit-cli",
            "favorites",
            "export",
            "--store",
            s,
            "--out",
            export_path.to_str().unwrap(),
        ])
        .unwrap();
        assert!(exp_human.contains("Exported 1 favorite(s)") && export_path.exists());

        let rm_human = exec_cli_args(&[
            "rusmit-cli",
            "favorites",
            "remove",
            "--store",
            s,
            "--id",
            &fav_id,
        ])
        .unwrap();
        assert!(rm_human.contains("Removed favorite"));
        assert!(
            cli_keychain_store()
                .get_secret(svc, acct)
                .await
                .unwrap()
                .is_none()
        );

        assert_eq!(
            exec_cli_args(&[
                "rusmit-cli",
                "favorites",
                "remove",
                "--store",
                s,
                "--id",
                &fav_id
            ])
            .unwrap_err()
            .kind,
            ErrorKind::NotFound
        );
        assert_eq!(
            exec_cli_args(&["rusmit-cli", "favorites", "bogus", "--store", s])
                .unwrap_err()
                .kind,
            ErrorKind::ConfigurationInvalid
        );
        let _ = std::fs::remove_file(&store_path);
        let _ = std::fs::remove_file(&export_path);
    }

    #[tokio::test]
    async fn local_sync_bidirectional_criteria_and_negative_cli_cases() {
        let base = std::env::temp_dir().join(format!("cli_sync_{}", Uuid::new_v4()));
        let (src, dst) = (base.join("src"), base.join("dst"));
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&dst).unwrap();
        std::fs::write(src.join("keep.txt"), b"hello-sync").unwrap();
        std::fs::write(dst.join("orphan.txt"), b"old").unwrap();

        let dry_out = exec_cli_args(&[
            "rusmit-cli",
            "--json",
            "sync",
            src.to_str().unwrap(),
            dst.to_str().unwrap(),
            "--dry-run",
            "--delete-orphaned",
            "--criterion",
            "size",
        ])
        .expect("dry-run sync");
        let dry_json: serde_json::Value = serde_json::from_str(&dry_out).unwrap();
        assert_eq!(dry_json["dry_run"], true);
        assert!(!dst.join("keep.txt").exists());

        let live_human = exec_cli_args(&[
            "rusmit-cli",
            "sync",
            src.to_str().unwrap(),
            dst.to_str().unwrap(),
            "--delete-orphaned",
            "--criterion",
            "sha256",
        ])
        .expect("live human sync");
        assert!(live_human.contains("transferred=1") && !dst.join("orphan.txt").exists());

        std::fs::write(dst.join("from_dst.txt"), b"bi-back").unwrap();
        let bi_out = exec_cli_args(&[
            "rusmit-cli",
            "--json",
            "sync",
            src.to_str().unwrap(),
            dst.to_str().unwrap(),
            "--bidirectional",
        ])
        .expect("bi sync");
        let bi_j: serde_json::Value = serde_json::from_str(&bi_out).unwrap();
        assert_eq!(bi_j["direction"], "bidirectional");
        assert!(src.join("from_dst.txt").exists());

        assert_eq!(
            parse_comparison_criterion(Some("bogus")).unwrap_err().kind,
            ErrorKind::ConfigurationInvalid
        );
        assert_eq!(
            exec_cli_args(&["rusmit-cli", "fxp", "sftp://a/1", "sftp://b/1"])
                .unwrap_err()
                .kind,
            ErrorKind::UnsupportedOperation
        );
        assert_eq!(
            exec_cli_args(&[
                "rusmit-cli",
                "--password-env",
                "RUSMIT_NONEXISTENT_ENV_VAR_XYZ",
                "connect",
                "sftp://127.0.0.1:2222"
            ])
            .unwrap_err()
            .kind,
            ErrorKind::ConfigurationInvalid
        );

        let pre_cancelled = CancellationToken::new();
        pre_cancelled.cancel();
        assert_eq!(
            run_cli_async(
                Cli::try_parse_from(["rusmit-cli", "protocols"]).unwrap(),
                pre_cancelled
            )
            .await
            .unwrap_err()
            .kind,
            ErrorKind::Cancelled
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
