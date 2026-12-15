use rand::RngCore;
use rand::rngs::OsRng;
use rusmit_core::{ErrorKind, RusmitError, RusmitResult};
use russh::keys::{PublicKeyBase64, decode_secret_key, ec, key as rkey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey, PublicKey, private::RsaKeypair};
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshKeyType {
    Rsa,
    Dsa,
    Ecdsa,
    Ed25519,
    EcdsaSk,
    Ed25519Sk,
    Pkcs11,
}

impl SshKeyType {
    pub fn from_openssh_id(id: &str) -> RusmitResult<Self> {
        match id.trim() {
            "ssh-rsa" | "rsa-sha2-256" | "rsa-sha2-512" => Ok(Self::Rsa),
            "ssh-dss" => Ok(Self::Dsa),
            "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => {
                Ok(Self::Ecdsa)
            }
            "ssh-ed25519" => Ok(Self::Ed25519),
            "sk-ecdsa-sha2-nistp256@openssh.com" => Ok(Self::EcdsaSk),
            "sk-ssh-ed25519@openssh.com" => Ok(Self::Ed25519Sk),
            "pkcs11" => Ok(Self::Pkcs11),
            other => Err(RusmitError::auth_failed(format!(
                "unsupported SSH key identifier: {other}"
            ))),
        }
    }

    pub fn from_ssh_key_algorithm(alg: &Algorithm) -> Self {
        match alg {
            Algorithm::Rsa { .. } => Self::Rsa,
            Algorithm::Dsa => Self::Dsa,
            Algorithm::Ecdsa { .. } => Self::Ecdsa,
            Algorithm::Ed25519 => Self::Ed25519,
            Algorithm::SkEcdsaSha2NistP256 => Self::EcdsaSk,
            Algorithm::SkEd25519 => Self::Ed25519Sk,
            _ => Self::Rsa,
        }
    }

    pub fn is_hardware_sk(self) -> bool {
        matches!(self, Self::EcdsaSk | Self::Ed25519Sk | Self::Pkcs11)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcdsaCurveKind {
    NistP256,
    NistP384,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyGenSpec {
    Ed25519,
    Ecdsa(EcdsaCurveKind),
    Rsa { bits: usize },
}

#[derive(Clone)]
pub struct LoadedSshKey {
    pub keypair: Arc<rkey::KeyPair>,
    pub public_key: PublicKey,
    pub key_type: SshKeyType,
    pub fingerprint_sha256: String,
}

impl std::fmt::Debug for LoadedSshKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadedSshKey")
            .field("key_type", &self.key_type)
            .field("fingerprint_sha256", &self.fingerprint_sha256)
            .finish()
    }
}

pub struct SshKeyLoader;

impl SshKeyLoader {
    pub fn parse_private_key(pem: &str, passphrase: Option<&str>) -> RusmitResult<LoadedSshKey> {
        let trimmed = pem.trim();
        if trimmed.is_empty() {
            return Err(RusmitError::malformed_response("empty SSH private key"));
        }

        // First try ssh-key for OpenSSH PEM format (supports decryption + rich metadata)
        if trimmed.contains("BEGIN OPENSSH PRIVATE KEY") {
            let parsed = PrivateKey::from_openssh(trimmed).map_err(|e| {
                RusmitError::malformed_response(format!("invalid OpenSSH private key: {e}"))
            })?;
            let decrypted = if parsed.is_encrypted() {
                let pass = passphrase.ok_or_else(|| {
                    RusmitError::auth_failed("passphrase required for encrypted SSH private key")
                        .with_protocol_code("KEY_ENCRYPTED")
                })?;
                parsed.decrypt(pass).map_err(|e| {
                    RusmitError::auth_failed(format!("failed to decrypt SSH private key: {e}"))
                })?
            } else {
                parsed
            };

            let public_key = decrypted.public_key().clone();
            let key_type = SshKeyType::from_ssh_key_algorithm(&public_key.algorithm());
            let fingerprint_sha256 = public_key_sha256_fingerprint(&public_key);

            let unencrypted_pem = decrypted.to_openssh(LineEnding::LF).map_err(|e| {
                RusmitError::internal_error_msg(format!("failed to re-encode OpenSSH key: {e}"))
            });
            let pem_str = unencrypted_pem?;
            let kp = decode_secret_key(&pem_str, None).map_err(|e| {
                RusmitError::malformed_response(format!(
                    "failed to convert OpenSSH private key: {e}"
                ))
            })?;
            return Ok(LoadedSshKey {
                keypair: Arc::new(kp),
                public_key,
                key_type,
                fingerprint_sha256,
            });
        }

        // Fallback to russh-keys for PKCS#8 (plain & encrypted) and PKCS#1/PKCS#5 RSA PEMs
        if passphrase.is_none()
            && (trimmed.contains("BEGIN ENCRYPTED PRIVATE KEY") || trimmed.contains("DEK-Info:"))
        {
            return Err(RusmitError::auth_failed(
                "passphrase required for encrypted PEM private key",
            )
            .with_protocol_code("KEY_ENCRYPTED"));
        }
        let kp = decode_secret_key(trimmed, passphrase).map_err(|err| match err {
            russh::keys::Error::KeyIsEncrypted => {
                RusmitError::auth_failed("passphrase required for encrypted PEM private key")
                    .with_protocol_code("KEY_ENCRYPTED")
            }
            russh::keys::Error::IO(_) | russh::keys::Error::CouldNotReadKey => {
                RusmitError::malformed_response(format!("failed to parse PEM private key: {err}"))
            }
            other => {
                if passphrase.is_some()
                    && (trimmed.contains("ENCRYPTED") || trimmed.contains("DEK-Info"))
                {
                    RusmitError::auth_failed(format!("failed to decrypt PEM private key: {other}"))
                } else {
                    RusmitError::malformed_response(format!(
                        "failed to parse PEM private key: {other}"
                    ))
                }
            }
        })?;

        let rpk = kp.clone_public_key().map_err(|e| {
            RusmitError::malformed_response(format!("failed to derive public key: {e}"))
        })?;
        let public_key = russh_public_to_ssh_key(&rpk)?;
        let key_type = SshKeyType::from_ssh_key_algorithm(&public_key.algorithm());
        let fingerprint_sha256 = public_key_sha256_fingerprint(&public_key);

        Ok(LoadedSshKey {
            keypair: Arc::new(kp),
            public_key,
            key_type,
            fingerprint_sha256,
        })
    }

    pub fn load_private_key_file(
        path: &Path,
        passphrase: Option<&str>,
    ) -> RusmitResult<LoadedSshKey> {
        let pem = std::fs::read_to_string(path).map_err(|e| {
            let kind = if e.kind() == std::io::ErrorKind::NotFound {
                ErrorKind::NotFound
            } else if e.kind() == std::io::ErrorKind::PermissionDenied {
                ErrorKind::PermissionDenied
            } else {
                ErrorKind::NetworkIo
            };
            RusmitError::new(
                kind,
                format!("failed to read SSH key {}: {e}", path.display()),
            )
        })?;
        Self::parse_private_key(&pem, passphrase)
    }

    pub fn parse_public_key(openssh_pub: &str) -> RusmitResult<PublicKey> {
        PublicKey::from_openssh(openssh_pub.trim()).map_err(|e| {
            RusmitError::malformed_response(format!("invalid OpenSSH public key: {e}"))
        })
    }

    pub fn generate_key(spec: KeyGenSpec, comment: &str) -> RusmitResult<PrivateKey> {
        let mut rng = OsRng;
        let mut key = match spec {
            KeyGenSpec::Ed25519 => {
                PrivateKey::random(&mut rng, Algorithm::Ed25519).map_err(|e| {
                    RusmitError::new(
                        ErrorKind::Internal,
                        format!("SSH key generation failed: {e}"),
                    )
                })?
            }
            KeyGenSpec::Ecdsa(curve) => generate_ecdsa_key(curve, comment)?,
            KeyGenSpec::Rsa { bits } => {
                if !(2048..=8192).contains(&bits) {
                    return Err(RusmitError::configuration_invalid(format!(
                        "unsupported RSA key size {bits}; expected 2048..=8192"
                    )));
                }
                let rsa_kp = RsaKeypair::random(&mut rng, bits).map_err(|e| {
                    RusmitError::new(
                        ErrorKind::Internal,
                        format!("RSA key generation failed: {e}"),
                    )
                })?;
                PrivateKey::new(ssh_key::private::KeypairData::from(rsa_kp), comment).map_err(
                    |e| {
                        RusmitError::new(
                            ErrorKind::Internal,
                            format!("SSH key generation failed: {e}"),
                        )
                    },
                )?
            }
        };
        key.set_comment(comment);
        Ok(key)
    }

    pub fn encrypt_openssh_pem(key: &PrivateKey, passphrase: &str) -> RusmitResult<String> {
        let mut rng = OsRng;
        let enc = key.encrypt(&mut rng, passphrase).map_err(|e| {
            RusmitError::new(ErrorKind::Internal, format!("failed to encrypt key: {e}"))
        })?;
        enc.to_openssh(LineEnding::LF)
            .map(|z| z.to_string())
            .map_err(|e| {
                RusmitError::new(
                    ErrorKind::Internal,
                    format!("failed to serialize encrypted key: {e}"),
                )
            })
    }
}

fn generate_ecdsa_key(curve: EcdsaCurveKind, comment: &str) -> RusmitResult<PrivateKey> {
    use russh::keys::encoding::Encoding;

    let (alg_id, ident, size) = match curve {
        EcdsaCurveKind::NistP256 => ("ecdsa-sha2-nistp256", "nistp256", 32usize),
        EcdsaCurveKind::NistP384 => ("ecdsa-sha2-nistp384", "nistp384", 48usize),
    };
    let mut scalar = vec![0u8; size];
    let ec_priv = loop {
        OsRng.fill_bytes(&mut scalar);
        if let Ok(pk) = ec::PrivateKey::new_from_secret_scalar(alg_id.as_bytes(), &scalar) {
            break pk;
        }
    };
    let sec1_pub = ec_priv.to_public_key().to_sec1_bytes();

    let mut pub_blob = Vec::new();
    pub_blob.extend_ssh_string(alg_id.as_bytes());
    pub_blob.extend_ssh_string(ident.as_bytes());
    pub_blob.extend_ssh_string(&sec1_pub);

    let checkint = OsRng.next_u32();
    let mut priv_blob = Vec::new();
    priv_blob.extend_from_slice(&checkint.to_be_bytes());
    priv_blob.extend_from_slice(&checkint.to_be_bytes());
    priv_blob.extend_ssh_string(alg_id.as_bytes());
    priv_blob.extend_ssh_string(ident.as_bytes());
    priv_blob.extend_ssh_string(&sec1_pub);
    priv_blob.extend_ssh_string(&scalar);
    priv_blob.extend_ssh_string(comment.as_bytes());
    let pad_len = (8 - (priv_blob.len() % 8)) % 8;
    for i in 1..=pad_len {
        priv_blob.push(i as u8);
    }

    let mut out = Vec::new();
    out.extend_from_slice(b"openssh-key-v1\0");
    out.extend_ssh_string(b"none");
    out.extend_ssh_string(b"none");
    out.extend_ssh_string(b"");
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_ssh_string(&pub_blob);
    out.extend_ssh_string(&priv_blob);

    PrivateKey::from_bytes(&out).map_err(|e| {
        RusmitError::new(
            ErrorKind::Internal,
            format!("failed to construct ECDSA PrivateKey: {e}"),
        )
    })
}

pub fn public_key_sha256_fingerprint(pk: &PublicKey) -> String {
    pk.fingerprint(HashAlg::Sha256).to_string()
}

pub fn wire_bytes_sha256_fingerprint(wire: &[u8]) -> String {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD_NO_PAD;
    let digest = Sha256::digest(wire);
    format!("SHA256:{}", STANDARD_NO_PAD.encode(digest))
}

pub fn russh_public_to_ssh_key(pk: &rkey::PublicKey) -> RusmitResult<PublicKey> {
    let wire = pk.public_key_bytes();
    PublicKey::from_bytes(&wire).map_err(|e| {
        RusmitError::malformed_response(format!("failed to convert russh public key: {e}"))
    })
}

pub fn ssh_key_to_russh_public(pk: &PublicKey) -> RusmitResult<rkey::PublicKey> {
    let normalized: PublicKey = match pk.key_data() {
        ssh_key::public::KeyData::SkEd25519(sk) => {
            PublicKey::from(ssh_key::public::KeyData::Ed25519(*sk.public_key()))
        }
        ssh_key::public::KeyData::SkEcdsaSha2NistP256(sk) => {
            PublicKey::from(ssh_key::public::KeyData::Ecdsa(
                ssh_key::public::EcdsaPublicKey::NistP256(*sk.ec_point()),
            ))
        }
        _ => pk.clone(),
    };
    let wire = normalized.to_bytes().map_err(|e| {
        RusmitError::malformed_response(format!("failed to encode SSH public key: {e}"))
    })?;
    rkey::parse_public_key(&wire, Some(rkey::SignatureHash::SHA2_256)).map_err(|e| {
        RusmitError::malformed_response(format!("failed to decode SSH public key: {e}"))
    })
}

pub fn sk_application_id(pk: &PublicKey) -> &str {
    match pk.key_data() {
        ssh_key::public::KeyData::SkEd25519(sk) => sk.application(),
        ssh_key::public::KeyData::SkEcdsaSha2NistP256(sk) => sk.application(),
        _ => "ssh:",
    }
}

trait InternalErrorExt {
    fn internal_error_msg(msg: String) -> Self;
}

impl InternalErrorExt for RusmitError {
    fn internal_error_msg(msg: String) -> Self {
        RusmitError::new(ErrorKind::Internal, msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_type_mapping_public_key_wire_fingerprints_and_sk_app_id_matrix() {
        let id_cases = [
            ("ssh-rsa", SshKeyType::Rsa, false),
            ("rsa-sha2-256", SshKeyType::Rsa, false),
            ("rsa-sha2-512", SshKeyType::Rsa, false),
            ("ssh-dss", SshKeyType::Dsa, false),
            ("ecdsa-sha2-nistp256", SshKeyType::Ecdsa, false),
            ("ecdsa-sha2-nistp384", SshKeyType::Ecdsa, false),
            ("ecdsa-sha2-nistp521", SshKeyType::Ecdsa, false),
            ("ssh-ed25519", SshKeyType::Ed25519, false),
            (
                "sk-ecdsa-sha2-nistp256@openssh.com",
                SshKeyType::EcdsaSk,
                true,
            ),
            ("sk-ssh-ed25519@openssh.com", SshKeyType::Ed25519Sk, true),
            ("pkcs11", SshKeyType::Pkcs11, true),
        ];
        let mut checked = 0usize;
        for (raw_id, expected_type, expected_hw) in &id_cases {
            let kt = SshKeyType::from_openssh_id(raw_id).expect("valid key id");
            assert_eq!(kt, *expected_type);
            assert_eq!(kt.is_hardware_sk(), *expected_hw);
            checked += 1;
        }
        assert_eq!(checked, id_cases.len());
        assert_eq!(
            SshKeyType::from_openssh_id("unknown-key").unwrap_err().kind,
            ErrorKind::AuthenticationFailed
        );

        // parse_public_key, wire_bytes_sha256_fingerprint, ssh_key <-> russh conversion, sk_application_id
        let generated = SshKeyLoader::generate_key(KeyGenSpec::Ed25519, "pub@test").expect("gen");
        let openssh_pub = generated.public_key().to_openssh().expect("to_openssh");
        let parsed_pub = SshKeyLoader::parse_public_key(&openssh_pub).expect("parse_public_key");
        assert_eq!(&parsed_pub, generated.public_key());
        assert_eq!(sk_application_id(&parsed_pub), "ssh:");
        assert_eq!(
            SshKeyLoader::parse_public_key("not-a-valid-pubkey")
                .unwrap_err()
                .kind,
            ErrorKind::MalformedResponse
        );

        let wire = parsed_pub.to_bytes().expect("wire bytes");
        assert_eq!(
            wire_bytes_sha256_fingerprint(&wire),
            public_key_sha256_fingerprint(&parsed_pub)
        );

        let russh_pk = ssh_key_to_russh_public(&parsed_pub).expect("to russh");
        let roundtrip_pk = russh_public_to_ssh_key(&russh_pk).expect("from russh");
        assert_eq!(roundtrip_pk.key_data(), parsed_pub.key_data());

        // Construct SkEd25519 public key dynamically to verify sk_application_id & ssh_key_to_russh_public
        let ed_data = match parsed_pub.key_data() {
            ssh_key::public::KeyData::Ed25519(ed) => *ed,
            _ => panic!("expected ed25519"),
        };
        let sk_ed = PublicKey::from(ssh_key::public::KeyData::SkEd25519(
            ssh_key::public::SkEd25519::new(ed_data, "ssh:fido-custom"),
        ));
        assert_eq!(sk_application_id(&sk_ed), "ssh:fido-custom");
        assert_eq!(
            SshKeyType::from_ssh_key_algorithm(&sk_ed.algorithm()),
            SshKeyType::Ed25519Sk
        );
        assert!(ssh_key_to_russh_public(&sk_ed).is_ok());
    }

    #[test]
    fn keygen_load_private_key_file_and_encrypted_pem_matrix() {
        assert_eq!(
            SshKeyLoader::parse_private_key("   ", None)
                .unwrap_err()
                .kind,
            ErrorKind::MalformedResponse
        );
        assert_eq!(
            SshKeyLoader::generate_key(KeyGenSpec::Rsa { bits: 1024 }, "small")
                .unwrap_err()
                .kind,
            ErrorKind::ConfigurationInvalid
        );

        let tmp_dir = std::env::temp_dir().join(format!("rusmit_keys_{}", OsRng.next_u64()));
        std::fs::create_dir_all(&tmp_dir).expect("mkdir");
        assert_eq!(
            SshKeyLoader::load_private_key_file(&tmp_dir.join("missing_id"), None)
                .unwrap_err()
                .kind,
            ErrorKind::NotFound
        );

        let specs = [
            (KeyGenSpec::Ed25519, SshKeyType::Ed25519),
            (
                KeyGenSpec::Ecdsa(EcdsaCurveKind::NistP256),
                SshKeyType::Ecdsa,
            ),
            (
                KeyGenSpec::Ecdsa(EcdsaCurveKind::NistP384),
                SshKeyType::Ecdsa,
            ),
            (KeyGenSpec::Rsa { bits: 2048 }, SshKeyType::Rsa),
        ];

        let mut tested = 0usize;
        for (idx, (spec, expected_type)) in specs.iter().enumerate() {
            let generated = SshKeyLoader::generate_key(*spec, "test-user@rusmit").expect("gen");
            let plain_pem = generated
                .to_openssh(LineEnding::LF)
                .expect("pem")
                .to_string();
            let plain_path = tmp_dir.join(format!("id_plain_{idx}"));
            std::fs::write(&plain_path, &plain_pem).expect("write plain");

            let loaded = SshKeyLoader::load_private_key_file(&plain_path, None).expect("load file");
            assert_eq!(loaded.key_type, *expected_type);
            assert!(loaded.fingerprint_sha256.starts_with("SHA256:"));
            assert!(format!("{loaded:?}").contains("LoadedSshKey"));
            let rpk = ssh_key_to_russh_public(&loaded.public_key).expect("to russh");
            assert_eq!(
                russh_public_to_ssh_key(&rpk)
                    .expect("back")
                    .fingerprint(HashAlg::Sha256)
                    .to_string(),
                loaded.fingerprint_sha256
            );

            let enc_pem = SshKeyLoader::encrypt_openssh_pem(&generated, "dummy-pass").expect("enc");
            let enc_path = tmp_dir.join(format!("id_enc_{idx}"));
            std::fs::write(&enc_path, &enc_pem).expect("write enc");

            let no_pass = SshKeyLoader::load_private_key_file(&enc_path, None).unwrap_err();
            assert_eq!(no_pass.kind, ErrorKind::AuthenticationFailed);
            assert_eq!(no_pass.protocol_code.as_deref(), Some("KEY_ENCRYPTED"));
            assert_eq!(
                SshKeyLoader::load_private_key_file(&enc_path, Some("wrong"))
                    .unwrap_err()
                    .kind,
                ErrorKind::AuthenticationFailed
            );
            let dec =
                SshKeyLoader::load_private_key_file(&enc_path, Some("dummy-pass")).expect("d");
            assert_eq!(dec.fingerprint_sha256, loaded.fingerprint_sha256);
            tested += 1;
        }
        assert_eq!(tested, specs.len());

        // Encrypted PKCS#8 PEM fallback branch
        let kp = SshKeyLoader::generate_key(KeyGenSpec::Ed25519, "pkcs8@test").expect("gen");
        let loaded = SshKeyLoader::parse_private_key(&kp.to_openssh(LineEnding::LF).unwrap(), None)
            .expect("load");
        let mut pkcs8_buf = Vec::new();
        russh::keys::encode_pkcs8_pem_encrypted(&loaded.keypair, b"dummy-pass", 8, &mut pkcs8_buf)
            .expect("pkcs8");
        let pkcs8_str = String::from_utf8(pkcs8_buf).expect("utf8");
        assert_eq!(
            SshKeyLoader::parse_private_key(&pkcs8_str, None)
                .unwrap_err()
                .protocol_code
                .as_deref(),
            Some("KEY_ENCRYPTED")
        );
        let ok = SshKeyLoader::parse_private_key(&pkcs8_str, Some("dummy-pass")).expect("pkcs8 ok");
        assert_eq!(ok.fingerprint_sha256, loaded.fingerprint_sha256);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
