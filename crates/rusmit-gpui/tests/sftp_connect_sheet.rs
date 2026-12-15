use async_trait::async_trait;
use rusmit_core::{CancellationToken, ErrorKind, TlsTrustPolicy};
use rusmit_gpui::engine::AppEngineBridge;
use rusmit_gpui::state::{
    CertificateSheetModel, ConnectSheetModel, PreferencesModel, normalize_ssh_key_path,
    parse_unknown_ssh_host_key_error,
};
use rusmit_protocols::ProtocolKind;
use rusmit_ssh::{
    HostKeyVerifier, KeyGenSpec, SshKeyLoader, public_key_sha256_fingerprint,
    russh_public_to_ssh_key,
};
use rusmit_vfs::VfsPath;
use russh::server::{Auth, Msg, Server as _, Session};
use russh::{Channel, ChannelId};
use russh_sftp::protocol::{
    File, FileAttributes, Handle, Name, Status, StatusCode as SftpStatusCode,
};
use ssh_key::LineEnding;
use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use uuid::Uuid;

#[derive(Default)]
struct InMemorySftpHandler {
    open_dirs: HashMap<String, bool>,
    next_id: u64,
}

impl russh_sftp::server::Handler for InMemorySftpHandler {
    type Error = SftpStatusCode;

    fn unimplemented(&self) -> Self::Error {
        SftpStatusCode::OpUnsupported
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let canonical = if path.is_empty() || path == "." {
            "/".to_string()
        } else {
            path
        };
        Ok(Name {
            id,
            files: vec![File::dummy(canonical)],
        })
    }

    async fn opendir(&mut self, id: u32, _path: String) -> Result<Handle, Self::Error> {
        self.next_id += 1;
        let handle = format!("dir-{}", self.next_id);
        self.open_dirs.insert(handle.clone(), false);
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: String) -> Result<Name, Self::Error> {
        let Some(already_read) = self.open_dirs.get_mut(&handle) else {
            return Err(SftpStatusCode::Failure);
        };
        if *already_read {
            return Err(SftpStatusCode::Eof);
        }
        *already_read = true;
        let mut attrs = FileAttributes::empty();
        attrs.size = Some(42);
        attrs.permissions = Some(0o100644);
        attrs.mtime = Some(1_700_000_000);
        Ok(Name {
            id,
            files: vec![File::new("ubuntu_ready.txt", attrs)],
        })
    }

    async fn close(&mut self, id: u32, handle: String) -> Result<Status, Self::Error> {
        self.open_dirs.remove(&handle);
        Ok(Status {
            id,
            status_code: SftpStatusCode::Ok,
            error_message: "Ok".to_string(),
            language_tag: "en-US".to_string(),
        })
    }
}

#[derive(Clone)]
struct KeyOnlySftpServer {
    allowed_user: String,
    authorized_fingerprints: Arc<BTreeSet<String>>,
    channels: Arc<tokio::sync::Mutex<HashMap<ChannelId, Channel<Msg>>>>,
}

impl russh::server::Server for KeyOnlySftpServer {
    type Handler = Self;

    fn new_client(&mut self, _: Option<SocketAddr>) -> Self {
        Self {
            allowed_user: self.allowed_user.clone(),
            authorized_fingerprints: Arc::clone(&self.authorized_fingerprints),
            channels: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        }
    }
}

#[async_trait]
impl russh::server::Handler for KeyOnlySftpServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Reject {
            proceed_with_methods: None,
        })
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        public_key: &russh::keys::key::PublicKey,
    ) -> Result<Auth, Self::Error> {
        if user != self.allowed_user {
            return Ok(Auth::Reject {
                proceed_with_methods: None,
            });
        }
        let Ok(ssh_pk) = russh_public_to_ssh_key(public_key) else {
            return Ok(Auth::Reject {
                proceed_with_methods: None,
            });
        };
        let fp = public_key_sha256_fingerprint(&ssh_pk);
        if self.authorized_fingerprints.contains(&fp) {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: None,
            })
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.channels.lock().await.insert(channel.id(), channel);
        Ok(true)
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "sftp" {
            if let Some(channel) = self.channels.lock().await.remove(&channel_id) {
                session.channel_success(channel_id);
                tokio::spawn(async move {
                    russh_sftp::server::run(channel.into_stream(), InMemorySftpHandler::default())
                        .await;
                });
                return Ok(());
            }
        }
        session.channel_failure(channel_id);
        Ok(())
    }
}

async fn spawn_key_only_sftp_server(
    allowed_user: &str,
    authorized_fingerprints: BTreeSet<String>,
) -> (SocketAddr, ssh_key::PublicKey, tokio::task::JoinHandle<()>) {
    let host_kp = russh::keys::key::KeyPair::generate_ed25519();
    let host_pk =
        russh_public_to_ssh_key(&host_kp.clone_public_key().expect("host pubkey")).expect("conv");
    let cfg = Arc::new(russh::server::Config {
        auth_rejection_time: Duration::from_millis(5),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![host_kp],
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral SFTP server");
    let addr = listener.local_addr().expect("local_addr");
    let mut server = KeyOnlySftpServer {
        allowed_user: allowed_user.to_string(),
        authorized_fingerprints: Arc::new(authorized_fingerprints),
        channels: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
    };
    let join = tokio::spawn(async move {
        let _ = server.run_on_socket(cfg, &listener).await;
    });
    (addr, host_pk, join)
}

struct GeneratedKeyFixtures {
    ed_plain_path: PathBuf,
    ed_enc_path: PathBuf,
    rsa_path: PathBuf,
    authorized: BTreeSet<String>,
}

fn generate_sftp_key_fixtures(key_dir: &Path) -> GeneratedKeyFixtures {
    std::fs::create_dir_all(key_dir).expect("create custom key dir");
    let mut authorized = BTreeSet::new();

    let ed_plain = SshKeyLoader::generate_key(KeyGenSpec::Ed25519, "ubuntu@custom").expect("ed");
    authorized.insert(public_key_sha256_fingerprint(ed_plain.public_key()));
    let ed_plain_path = key_dir.join("id_ed25519");
    std::fs::write(
        &ed_plain_path,
        ed_plain.to_openssh(LineEnding::LF).expect("pem").as_bytes(),
    )
    .expect("write plain ed25519");

    let ed_enc = SshKeyLoader::generate_key(KeyGenSpec::Ed25519, "ubuntu@enc").expect("ed enc");
    authorized.insert(public_key_sha256_fingerprint(ed_enc.public_key()));
    let ed_enc_pem =
        SshKeyLoader::encrypt_openssh_pem(&ed_enc, "s3cr3t-pass!").expect("encrypt pem");
    let ed_enc_path = key_dir.join("id_ed25519_enc");
    std::fs::write(&ed_enc_path, ed_enc_pem.as_bytes()).expect("write encrypted ed25519");

    let rsa_key =
        SshKeyLoader::generate_key(KeyGenSpec::Rsa { bits: 2048 }, "ubuntu@rsa").expect("rsa");
    authorized.insert(public_key_sha256_fingerprint(rsa_key.public_key()));
    let rsa_path = key_dir.join("id_rsa");
    std::fs::write(
        &rsa_path,
        rsa_key.to_openssh(LineEnding::LF).expect("pem").as_bytes(),
    )
    .expect("write rsa key");

    GeneratedKeyFixtures {
        ed_plain_path,
        ed_enc_path,
        rsa_path,
        authorized,
    }
}

async fn verify_host_key_trust_and_plain_ed25519(
    bridge: &AppEngineBridge,
    addr: SocketAddr,
    expected_server_fp: &str,
    ed_plain_path: &Path,
    cancel: &CancellationToken,
) -> ConnectSheetModel {
    let mut sheet = ConnectSheetModel::default();
    sheet.set_protocol(ProtocolKind::Sftp);
    sheet.host = addr.ip().to_string();
    sheet.port = addr.port();
    sheet.username = "ubuntu".to_string();
    sheet.initial_path = "/".to_string();
    sheet.ssh_key_path = Some(ed_plain_path.display().to_string());
    sheet.form_fields.sftp_key_path = sheet.ssh_key_path.clone();
    sheet.form_fields.use_ssh_agent = false;
    sheet.save_to_favorites = true;
    sheet.favorite_name = "Ubuntu Prod".to_string();

    let tab_a = Uuid::new_v4();
    let first_err = bridge
        .connect_tab_with_sheet(tab_a, &sheet, cancel)
        .await
        .expect_err("unknown SSH host key must prompt before trusting");
    assert_eq!(first_err.kind, ErrorKind::HostKeyMismatch);

    let (parsed_fp, parsed_host, parsed_port) =
        parse_unknown_ssh_host_key_error(&first_err.message, &sheet.host, sheet.port)
            .expect("extract unknown SSH host key fingerprint");
    assert_eq!(parsed_fp, expected_server_fp);

    let cert_sheet = CertificateSheetModel {
        open: true,
        host: parsed_host,
        port: parsed_port,
        sha256_fingerprint: parsed_fp,
        always_trust: false,
        ..Default::default()
    };
    sheet.trust_policy = cert_sheet.accept_policy();
    assert!(matches!(
        sheet.trust_policy,
        TlsTrustPolicy::AllowFingerprint { .. }
    ));

    let probed_fp = bridge
        .trust_and_record_ssh_host_key(
            &addr.ip().to_string(),
            addr.port(),
            Some(expected_server_fp),
            cancel,
        )
        .await
        .expect("probed SSH host key matches approved fingerprint");
    assert_eq!(probed_fp, expected_server_fp);
    assert!(
        bridge
            .trust_and_record_ssh_host_key(
                &addr.ip().to_string(),
                addr.port(),
                Some("SHA256:WrongFingerprintPin0000000000000000000000000"),
                cancel,
            )
            .await
            .is_err()
    );

    let pwd = bridge
        .connect_tab_with_sheet(tab_a, &sheet, cancel)
        .await
        .expect("SFTP connect with explicit Private Key Path succeeds");
    assert_eq!(pwd.as_str(), "/");
    let nodes = bridge
        .list_remote_dir(tab_a, &VfsPath::root(), cancel)
        .await
        .expect("list");
    assert_eq!(nodes[0].name, "ubuntu_ready.txt");

    let snap = bridge.load_favorites_snapshot().await.expect("favorites");
    assert_eq!(snap.favorites.len(), 1);
    assert_eq!(
        bridge
            .load_favorite_ssh_key(snap.favorites[0].id)
            .as_deref(),
        Some(ed_plain_path.to_string_lossy().as_ref())
    );
    bridge.disconnect_tab(tab_a).await;
    sheet
}

async fn verify_encrypted_rsa_and_ssh_config_alias(
    bridge: &AppEngineBridge,
    base_sheet: &ConnectSheetModel,
    keys: &GeneratedKeyFixtures,
    addr: SocketAddr,
    server_host_pk: &ssh_key::PublicKey,
    temp_root: &Path,
    cancel: &CancellationToken,
) -> usize {
    // Scenario B: Encrypted Private Key -> KEY_ENCRYPTED without passphrase, succeeds with passphrase
    let mut enc_sheet = base_sheet.clone();
    enc_sheet.save_to_favorites = false;
    enc_sheet.ssh_key_path = Some(keys.ed_enc_path.display().to_string());
    enc_sheet.form_fields.sftp_key_path = enc_sheet.ssh_key_path.clone();
    enc_sheet.ssh_key_passphrase = None;

    let tab_b = Uuid::new_v4();
    let enc_err = bridge
        .connect_tab_with_sheet(tab_b, &enc_sheet, cancel)
        .await
        .expect_err("encrypted key without passphrase must return KEY_ENCRYPTED");
    assert_eq!(enc_err.protocol_code.as_deref(), Some("KEY_ENCRYPTED"));

    enc_sheet.ssh_key_passphrase = Some("s3cr3t-pass!".to_string());
    assert_eq!(
        bridge
            .connect_tab_with_sheet(tab_b, &enc_sheet, cancel)
            .await
            .expect("enc")
            .as_str(),
        "/"
    );
    enc_sheet.clear_secrets();
    assert!(enc_sheet.ssh_key_passphrase.is_none());
    bridge.disconnect_tab(tab_b).await;

    // Scenario C: Quoted RSA key path normalizes & negotiates RSA SHA-2
    let mut rsa_sheet = base_sheet.clone();
    rsa_sheet.save_to_favorites = false;
    rsa_sheet.ssh_key_path = Some(format!("'{}'", keys.rsa_path.display()));
    rsa_sheet.form_fields.sftp_key_path = rsa_sheet.ssh_key_path.clone();
    let tab_c = Uuid::new_v4();
    assert_eq!(
        bridge
            .connect_tab_with_sheet(tab_c, &rsa_sheet, cancel)
            .await
            .expect("rsa")
            .as_str(),
        "/"
    );
    bridge.disconnect_tab(tab_c).await;

    // Scenario D: SSH Config Host alias with empty Server & Username
    let kh_file = temp_root.join("known_hosts");
    HostKeyVerifier::new(true)
        .record_host_key(
            &kh_file,
            &addr.ip().to_string(),
            addr.port(),
            server_host_pk,
            false,
        )
        .expect("write known_hosts");
    let ssh_cfg_file = temp_root.join("ssh_config");
    std::fs::write(
        &ssh_cfg_file,
        format!(
            "Host prod-ubuntu\n  HostName {}\n  Port {}\n  User ubuntu\n  IdentityFile {}\n  IdentitiesOnly yes\n  UserKnownHostsFile {}\n",
            addr.ip(),
            addr.port(),
            keys.ed_plain_path.display(),
            kh_file.display()
        ),
    )
    .expect("write ssh_config");

    let prefs = PreferencesModel {
        ssh_config_path: Some(ssh_cfg_file.display().to_string()),
        ..PreferencesModel::default()
    };
    bridge
        .apply_preferences_to_engine(&prefs)
        .await
        .expect("apply ssh_config");

    let mut alias_sheet = ConnectSheetModel::default();
    alias_sheet.set_protocol(ProtocolKind::Sftp);
    alias_sheet.form_fields.ssh_config_host = Some("prod-ubuntu".to_string());
    alias_sheet.form_fields.use_ssh_agent = false;

    let tab_d = Uuid::new_v4();
    assert_eq!(
        bridge
            .connect_tab_with_sheet(tab_d, &alias_sheet, cancel)
            .await
            .expect("alias")
            .as_str(),
        "/"
    );
    bridge.disconnect_tab(tab_d).await;
    4
}

#[test]
fn connect_sheet_sftp_private_key_passphrase_rsa_and_host_key_trust_e2e() {
    let temp_root = std::env::temp_dir().join(format!("rusmit_sftp_sheet_{}", Uuid::new_v4()));
    let keys = generate_sftp_key_fixtures(&temp_root.join("beer"));
    assert_eq!(keys.authorized.len(), 3);
    assert_eq!(
        normalize_ssh_key_path(&format!(" '{}' ", keys.rsa_path.display())),
        Some(keys.rsa_path.clone())
    );

    let bridge = AppEngineBridge::isolated(&temp_root).expect("create isolated bridge");
    let cancel = CancellationToken::new();

    let completed_scenarios = bridge.block_on(async {
        let (addr, server_host_pk, server_task) =
            spawn_key_only_sftp_server("ubuntu", keys.authorized.clone()).await;
        let expected_server_fp = public_key_sha256_fingerprint(&server_host_pk);

        let base_sheet = verify_host_key_trust_and_plain_ed25519(
            &bridge,
            addr,
            &expected_server_fp,
            &keys.ed_plain_path,
            &cancel,
        )
        .await;

        let count = verify_encrypted_rsa_and_ssh_config_alias(
            &bridge,
            &base_sheet,
            &keys,
            addr,
            &server_host_pk,
            &temp_root,
            &cancel,
        )
        .await;

        server_task.abort();
        count
    });

    assert_eq!(completed_scenarios, 4);
    let _ = std::fs::remove_dir_all(&temp_root);
    assert!(!temp_root.exists());
}
