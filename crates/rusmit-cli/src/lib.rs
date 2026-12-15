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
use rusmit_sync::{
    BidirectionalAction, BidirectionalSyncOptions, ComparisonCriterion,
    DEFAULT_MODTIME_TOLERANCE_SECS, FolderSyncEngine, SyncAction, SyncConflictPolicy,
    SyncDirection, SyncEndpoint, SyncOptions, SyncPlan, SyncReport, collect_endpoint_tree,
};
use rusmit_vfs::{
    ChecksumAlgorithm, ChecksumReader, ChecksumWriter, NodeKind, VfsNode, VfsPath,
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
        CliCommand::Protocols => {
            let protocols = ProtocolKind::registry_info();
            if cli.json {
                serialize_json(&protocols, "protocol list")
            } else {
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
        }
        CliCommand::ValidateUrl { url } => {
            let parsed = RusmitUrlAction::parse(url)?;
            if cli.json {
                serialize_json(&parsed, "parsed URL")
            } else {
                Ok(format!(
                    "scheme={} protocol={:?} host={} port={} path={}",
                    parsed.scheme, parsed.protocol, parsed.host, parsed.port, parsed.path
                ))
            }
        }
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
                source,
                destination,
                *dry_run,
                *delete_orphaned,
                criterion.as_deref(),
                *bidirectional,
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
                action,
                store.as_deref(),
                name.as_deref(),
                url.as_deref(),
                id.as_deref(),
                out.as_deref(),
                arg.as_deref(),
                &cancel,
            )
            .await
        }
        CliCommand::Raw { target, command } => cmd_raw(&cli, target, command, &cancel).await,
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

    let (protocol, azure_mode) = match scheme.as_str() {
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
    let decoded_path = percent_decode_component(raw_path)?;
    let path = VfsPath::parse(&decoded_path)?;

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
        .ok_or_else(|| RusmitError::invalid_path("remote path must identify a file"))?
        .to_string();

    let local_path = match local {
        Some(p) => {
            let candidate = PathBuf::from(p);
            if candidate.is_dir() {
                candidate.join(&file_name)
            } else {
                candidate
            }
        }
        None => PathBuf::from(&file_name),
    };

    if let Some(parent) = local_path.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent).await?;
        }
    }

    let init_path = match parsed.path.parent() {
        Some(p) if !p.is_root() => Some(p),
        _ => None,
    };
    let (factory, creds, options) = build_factory_and_creds(&parsed, cli, init_path);

    let mut conn = factory
        .open_streaming(&creds, &options, None, cancel)
        .await?;

    let op_res: RusmitResult<(u64, u64, String)> = async {
        let remote_meta = conn.stat(&parsed.path, cancel).await.ok();
        let total_size = remote_meta.as_ref().map(|m| m.size_bytes);

        let mut resumed_from = 0u64;
        if resume && local_path.exists() {
            let meta = tokio::fs::metadata(&local_path).await?;
            resumed_from = meta.len();
        }

        if let Some(total) = total_size {
            if resumed_from > total {
                resumed_from = 0;
            } else if resumed_from == total && resumed_from > 0 {
                let mut f = tokio::fs::File::open(&local_path).await?;
                let sha = hash_async_reader(&mut f, ChecksumAlgorithm::Sha256, cancel).await?;
                return Ok((0, resumed_from, sha));
            }
        }

        let req = TransferRequest {
            remote_path: parsed.path.clone(),
            byte_offset: resumed_from,
            total_size,
            gzipped: false,
        };
        req.validate()?;

        if resumed_from > 0 {
            let file = tokio::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&local_path)
                .await?;
            let mut writer = ChecksumWriter::new(file, ChecksumAlgorithm::Sha256);
            let bytes = conn
                .download_stream(&req, &mut writer, None, cancel)
                .await?;
            writer.flush().await?;
            let (mut file, _) = writer.into_inner();
            file.flush().await?;
            drop(file);
            let mut full_file = tokio::fs::File::open(&local_path).await?;
            let full_sha =
                hash_async_reader(&mut full_file, ChecksumAlgorithm::Sha256, cancel).await?;
            Ok((bytes, resumed_from, full_sha))
        } else {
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
                let bytes = conn
                    .download_stream(&req, &mut writer, None, cancel)
                    .await?;
                writer.flush().await?;
                let (mut file, sha) = writer.into_inner();
                file.flush().await?;
                drop(file);
                tokio::fs::rename(&tmp_path, &local_path).await?;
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
    }
    .await;

    let _ = conn.disconnect().await;
    let (bytes_transferred, resumed_from, sha256) = op_res?;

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
    if !meta.is_file() {
        return Err(RusmitError::invalid_path(format!(
            "local path is not a regular file: {}",
            local_path.display()
        )));
    }
    let total_size = meta.len();

    let parsed = parse_target_url(remote, cli)?;
    if parsed.path.is_root() {
        return Err(RusmitError::invalid_path(
            "remote upload path must include a filename",
        ));
    }
    let init_path = match parsed.path.parent() {
        Some(p) if !p.is_root() => Some(p),
        _ => None,
    };
    let (factory, creds, options) = build_factory_and_creds(&parsed, cli, init_path);

    let mut conn = factory
        .open_streaming(&creds, &options, None, cancel)
        .await?;

    let op_res: RusmitResult<(u64, u64, String)> = async {
        let mut resumed_from = 0u64;
        if resume {
            if let Ok(remote_node) = conn.stat(&parsed.path, cancel).await {
                if remote_node.size_bytes > 0 && remote_node.size_bytes <= total_size {
                    resumed_from = remote_node.size_bytes;
                }
            }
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
            remote_path: parsed.path.clone(),
            byte_offset: resumed_from,
            total_size: Some(total_size),
            gzipped: false,
        };
        req.validate()?;

        let uploaded = conn.upload_stream(&req, &mut reader, None, cancel).await?;
        Ok((uploaded, resumed_from, full_sha))
    }
    .await;

    let _ = conn.disconnect().await;
    let (bytes_transferred, resumed_from, sha256) = op_res?;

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

#[allow(clippy::too_many_arguments)]
async fn cmd_sync(
    cli: &Cli,
    source: &str,
    destination: &str,
    dry_run: bool,
    delete_orphaned: bool,
    criterion: Option<&str>,
    bidirectional: bool,
    cancel: &CancellationToken,
) -> RusmitResult<String> {
    let parsed_criterion = parse_comparison_criterion(criterion)?;

    let (src_ep, mut src_arc) = resolve_sync_endpoint(source, cli, cancel).await?;
    let (dst_ep, mut dst_arc) = match resolve_sync_endpoint(destination, cli, cancel).await {
        Ok(res) => res,
        Err(e) => {
            drop(src_ep);
            if let Some(ref mut arc) = src_arc {
                if let Some(conn) = Arc::get_mut(arc) {
                    let _ = conn.disconnect().await;
                }
            }
            return Err(e);
        }
    };

    let direction = if bidirectional {
        SyncDirection::Bidirectional
    } else {
        match (&src_ep, &dst_ep) {
            (SyncEndpoint::Local { .. }, SyncEndpoint::Remote { .. }) => {
                SyncDirection::LocalToRemote
            }
            (SyncEndpoint::Remote { .. }, SyncEndpoint::Local { .. }) => {
                SyncDirection::RemoteToLocal
            }
            (SyncEndpoint::Remote { .. }, SyncEndpoint::Remote { .. }) => {
                SyncDirection::RemoteToRemote
            }
            (SyncEndpoint::Local { .. }, SyncEndpoint::Local { .. }) => {
                SyncDirection::LocalToRemote
            }
        }
    };

    let sync_opts = SyncOptions {
        direction,
        criterion: parsed_criterion,
        delete_orphaned,
        dry_run,
        ..SyncOptions::default()
    };

    let engine = FolderSyncEngine::new();
    let sync_res: RusmitResult<(SyncPlan, SyncReport)> = if bidirectional {
        async {
            let left_nodes = collect_endpoint_tree(&src_ep, false, cancel).await?;
            let right_nodes = collect_endpoint_tree(&dst_ep, false, cancel).await?;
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
                .execute_bidirectional(&bi_plan, &bi_opts, &src_ep, &dst_ep, cancel)
                .await?;
            let mut actions = Vec::with_capacity(bi_plan.actions.len());
            for a in bi_plan.actions {
                match a {
                    BidirectionalAction::LeftToRight {
                        source,
                        destination,
                        size_bytes,
                    }
                    | BidirectionalAction::RightToLeft {
                        source,
                        destination,
                        size_bytes,
                    } => actions.push(SyncAction::Transfer {
                        source,
                        destination,
                        size_bytes,
                    }),
                    BidirectionalAction::DeleteLeft { target }
                    | BidirectionalAction::DeleteRight { target } => {
                        actions.push(SyncAction::DeleteOrphan { target });
                    }
                    BidirectionalAction::Skip { path, reason } => {
                        actions.push(SyncAction::Skip { path, reason });
                    }
                    BidirectionalAction::Conflict {
                        relative_path,
                        reason,
                    } => {
                        let p = left_root.join(&relative_path)?;
                        actions.push(SyncAction::Skip { path: p, reason });
                    }
                    BidirectionalAction::KeepBoth {
                        left_path,
                        left_copy_on_right,
                        left_size,
                        ..
                    } => actions.push(SyncAction::Transfer {
                        source: left_path,
                        destination: left_copy_on_right,
                        size_bytes: left_size,
                    }),
                }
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
        .await
    } else {
        engine
            .sync_endpoints(&src_ep, &dst_ep, &sync_opts, cancel)
            .await
    };

    drop(src_ep);
    drop(dst_ep);
    if let Some(ref mut arc) = src_arc {
        if let Some(conn) = Arc::get_mut(arc) {
            let _ = conn.disconnect().await;
        }
    }
    if let Some(ref mut arc) = dst_arc {
        if let Some(conn) = Arc::get_mut(arc) {
            let _ = conn.disconnect().await;
        }
    }

    let (plan, report) = sync_res?;

    if cli.json {
        serialize_json(
            &SyncOutput {
                ok: true,
                direction,
                dry_run,
                plan,
                report,
            },
            "sync output",
        )
    } else {
        Ok(format!(
            "Sync {:?} (dry_run={}): transferred={} deleted={} skipped={} bytes={} errors={}",
            direction,
            dry_run,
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

#[allow(clippy::too_many_arguments)]
async fn cmd_favorites(
    cli: &Cli,
    action: &str,
    store_path: Option<&Path>,
    name: Option<&str>,
    url: Option<&str>,
    id: Option<&str>,
    out: Option<&Path>,
    arg: Option<&str>,
    cancel: &CancellationToken,
) -> RusmitResult<String> {
    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("favorites operation cancelled"));
    }

    let resolved_store = resolve_store_path(store_path);
    let store = JsonFavoriteStore::open_or_create(&resolved_store).await?;

    match action.trim().to_ascii_lowercase().as_str() {
        "list" => {
            let favorites = store.load_favorites().await?;
            if cli.json {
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
        "add" => {
            let target_url = url.or(arg).ok_or_else(|| {
                RusmitError::configuration_invalid(
                    "favorites add requires --url <URL> (or positional URL)",
                )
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
                let keychain = cli_keychain_store();
                keychain.set_secret(service, &account, &secret).await?;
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
        "remove" | "delete" => {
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
        "export" => {
            let favorites = store.load_favorites().await?;
            let out_path = out.or_else(|| arg.map(Path::new));
            let json_payload = serialize_json(&favorites, "exported favorites")?;
            if let Some(dest) = out_path {
                if let Some(parent) = dest.parent() {
                    if !parent.as_os_str().is_empty() {
                        tokio::fs::create_dir_all(parent).await?;
                    }
                }
                let tmp = dest.with_file_name(format!(
                    ".{}.tmp.{}",
                    dest.file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("favorites.json"),
                    unique_tmp_suffix()
                ));
                let write_res = async {
                    tokio::fs::write(&tmp, json_payload.as_bytes()).await?;
                    tokio::fs::rename(&tmp, dest).await?;
                    Ok::<(), std::io::Error>(())
                }
                .await;
                if let Err(e) = write_res {
                    let _ = tokio::fs::remove_file(&tmp).await;
                    return Err(RusmitError::from(e));
                }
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
    fn parses_protocols_and_validate_url_commands() {
        let proto_cli =
            Cli::try_parse_from(["rusmit-cli", "protocols", "--json"]).expect("protocols parses");
        assert!(proto_cli.json);
        let out = run_cli(proto_cli).expect("protocols executes");
        let parsed_json: serde_json::Value = serde_json::from_str(&out).expect("valid JSON output");
        assert_eq!(parsed_json.as_array().map(|a| a.len()), Some(11));

        let url_cli = Cli::try_parse_from([
            "rusmit-cli",
            "validate-url",
            "sftp://testuser@127.0.0.1:2222/upload",
            "--json",
        ])
        .expect("validate-url parses");
        let url_out = run_cli(url_cli).expect("validate-url executes");
        let url_json: serde_json::Value = serde_json::from_str(&url_out).expect("valid URL JSON");
        assert_eq!(url_json["host"], "127.0.0.1");
        assert_eq!(url_json["port"], 2222);
    }

    #[test]
    fn parses_global_flags_and_all_subcommands() {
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
        assert!(cli.json);
        assert_eq!(cli.timeout_secs, Some(15));
        assert!(cli.insecure_testbed);
        assert_eq!(cli.pinned_fp.as_deref(), Some("deadbeef"));
        assert_eq!(cli.password_env.as_deref(), Some("MY_PASS"));
        assert_eq!(cli.aws_profile.as_deref(), Some("dev"));
        assert_eq!(
            cli.ssh_config.as_deref(),
            Some(Path::new("/tmp/ssh_config"))
        );
        assert!(matches!(
            cli.command,
            CliCommand::Sync {
                dry_run: true,
                delete_orphaned: true,
                bidirectional: true,
                ..
            }
        ));

        let get_cli = Cli::try_parse_from([
            "rusmit-cli",
            "get",
            "sftp://host/a.txt",
            "./a.txt",
            "--resume",
        ])
        .expect("get --resume parses");
        assert!(matches!(
            get_cli.command,
            CliCommand::Get { resume: true, .. }
        ));

        let put_cli = Cli::try_parse_from([
            "rusmit-cli",
            "put",
            "./a.txt",
            "sftp://host/a.txt",
            "--resume",
        ])
        .expect("put --resume parses");
        assert!(matches!(
            put_cli.command,
            CliCommand::Put { resume: true, .. }
        ));
    }

    #[test]
    fn target_url_parser_maps_schemes_and_redacts_secrets_on_error() {
        let base_cli = Cli::try_parse_from(["rusmit-cli", "protocols"]).unwrap();
        let s3 = parse_target_url("s3://ak:sk@127.0.0.1:9000/mybucket/dir", &base_cli).unwrap();
        assert_eq!(s3.protocol, ProtocolKind::S3);
        assert_eq!(s3.port, 9000);
        assert_eq!(s3.username, "ak");
        assert_eq!(s3.password_or_token.as_deref(), Some("sk"));
        assert_eq!(s3.path.as_str(), "/mybucket/dir");

        let azf = parse_target_url("azfiles://acct@127.0.0.1:10002/share", &base_cli).unwrap();
        assert_eq!(azf.protocol, ProtocolKind::Azure);
        assert_eq!(azf.azure_mode, Some(AzureStorageMode::FileShares));

        let special = parse_target_url(
            "sftp://user%26name%3D1:pass%26word%3D2+plus@127.0.0.1:2222/upload/probe%26eq%3D1%2Bcaf%C3%A9.txt",
            &base_cli,
        )
        .unwrap();
        assert_eq!(special.username, "user&name=1");
        assert_eq!(
            special.password_or_token.as_deref(),
            Some("pass&word=2+plus")
        );
        assert_eq!(special.path.as_str(), "/upload/probe&eq=1+café.txt");

        let literal_amp = parse_target_url(
            "sftp://testuser:testpass&extra=1@127.0.0.1:2222/upload/probe&eq=1.txt",
            &base_cli,
        )
        .unwrap();
        assert_eq!(
            literal_amp.password_or_token.as_deref(),
            Some("testpass&extra=1")
        );
        assert_eq!(literal_amp.path.as_str(), "/upload/probe&eq=1.txt");

        let bad = parse_target_url("sftp://alice:TopSecretPw99@:2222/upload", &base_cli)
            .expect_err("empty host fails");
        assert_eq!(bad.kind, ErrorKind::ConfigurationInvalid);
        assert!(!bad.message.contains("TopSecretPw99"));
        assert!(bad.message.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn run_cli_works_safely_inside_tokio_runtime() {
        let store_path = std::env::temp_dir().join(format!("cli_favs_{}.json", Uuid::new_v4()));
        let add_cli = Cli::try_parse_from([
            "rusmit-cli",
            "--json",
            "favorites",
            "add",
            "--store",
            store_path.to_str().unwrap(),
            "--name",
            "Local SFTP",
            "--url",
            "sftp://testuser:testpass@127.0.0.1:2222/upload",
        ])
        .expect("favorites add parses");
        let add_out = run_cli(add_cli).expect("run_cli inside tokio runtime succeeds");
        let added: serde_json::Value = serde_json::from_str(&add_out).expect("json");
        let fav_id = added["id"].as_str().expect("uuid").to_string();
        let secret_ref = added["secret_ref"]
            .as_str()
            .expect("secret_ref present")
            .to_string();
        assert!(secret_ref.starts_with("keychain:"));
        let (svc, acct) = parse_secret_ref(&secret_ref).expect("valid secret_ref");
        assert_eq!(
            cli_keychain_store()
                .get_secret(svc, acct)
                .await
                .expect("read secret")
                .as_deref(),
            Some("testpass")
        );

        let list_cli = Cli::try_parse_from([
            "rusmit-cli",
            "--json",
            "favorites",
            "list",
            "--store",
            store_path.to_str().unwrap(),
        ])
        .unwrap();
        let list_out = run_cli(list_cli).expect("favorites list");
        let list_json: serde_json::Value = serde_json::from_str(&list_out).unwrap();
        assert_eq!(list_json.as_array().map(|a| a.len()), Some(1));

        let export_path = std::env::temp_dir().join(format!("cli_exp_{}.json", Uuid::new_v4()));
        let exp_cli = Cli::try_parse_from([
            "rusmit-cli",
            "--json",
            "favorites",
            "export",
            "--store",
            store_path.to_str().unwrap(),
            "--out",
            export_path.to_str().unwrap(),
        ])
        .unwrap();
        run_cli(exp_cli).expect("favorites export");
        assert!(export_path.exists());

        let rm_cli = Cli::try_parse_from([
            "rusmit-cli",
            "--json",
            "favorites",
            "remove",
            "--store",
            store_path.to_str().unwrap(),
            "--id",
            &fav_id,
        ])
        .unwrap();
        run_cli(rm_cli).expect("favorites remove");
        assert_eq!(
            cli_keychain_store()
                .get_secret(svc, acct)
                .await
                .expect("read secret after remove"),
            None
        );

        let rm_missing = Cli::try_parse_from([
            "rusmit-cli",
            "favorites",
            "remove",
            "--store",
            store_path.to_str().unwrap(),
            "--id",
            &fav_id,
        ])
        .unwrap();
        let err = run_cli(rm_missing).expect_err("missing id returns NotFound");
        assert_eq!(err.kind, ErrorKind::NotFound);

        let _ = std::fs::remove_file(&store_path);
        let _ = std::fs::remove_file(&export_path);
    }

    #[tokio::test]
    async fn local_sync_and_negative_cli_cases() {
        let base = std::env::temp_dir().join(format!("cli_sync_{}", Uuid::new_v4()));
        let src = base.join("src");
        let dst = base.join("dst");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&dst).unwrap();
        std::fs::write(src.join("keep.txt"), b"hello-sync").unwrap();
        std::fs::write(dst.join("orphan.txt"), b"old").unwrap();

        let dry = Cli::try_parse_from([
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
        .unwrap();
        let dry_out = run_cli(dry).expect("dry-run sync");
        let dry_json: serde_json::Value = serde_json::from_str(&dry_out).unwrap();
        assert_eq!(dry_json["dry_run"], true);
        assert!(!dst.join("keep.txt").exists());
        assert!(dst.join("orphan.txt").exists());

        let live = Cli::try_parse_from([
            "rusmit-cli",
            "--json",
            "sync",
            src.to_str().unwrap(),
            dst.to_str().unwrap(),
            "--delete-orphaned",
            "--criterion",
            "checksum",
        ])
        .unwrap();
        let live_out = run_cli(live).expect("live sync");
        let live_json: serde_json::Value = serde_json::from_str(&live_out).unwrap();
        assert_eq!(live_json["report"]["transferred_count"], 1);
        assert_eq!(live_json["report"]["deleted_count"], 1);
        assert_eq!(std::fs::read(dst.join("keep.txt")).unwrap(), b"hello-sync");
        assert!(!dst.join("orphan.txt").exists());

        let bad_fxp =
            Cli::try_parse_from(["rusmit-cli", "fxp", "sftp://a/1", "sftp://b/1"]).unwrap();
        let fxp_err = run_cli(bad_fxp).expect_err("FXP on non-FTP fails");
        assert_eq!(fxp_err.kind, ErrorKind::UnsupportedOperation);

        let bad_env = Cli::try_parse_from([
            "rusmit-cli",
            "--password-env",
            "RUSMIT_NONEXISTENT_ENV_VAR_XYZ",
            "connect",
            "sftp://127.0.0.1:2222",
        ])
        .unwrap();
        let env_err = run_cli(bad_env).expect_err("missing password env fails");
        assert_eq!(env_err.kind, ErrorKind::ConfigurationInvalid);

        let _ = std::fs::remove_dir_all(&base);
    }
}
