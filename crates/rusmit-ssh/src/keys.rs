use rand::rngs::OsRng;
use rand::RngCore;
use rusmit_core::{ErrorKind, RusmitError, RusmitResult};
use russh::keys::{decode_secret_key, ec, key as rkey, PublicKeyBase64};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use ssh_key::{private::RsaKeypair, Algorithm, HashAlg, LineEnding, PrivateKey, PublicKey};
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
    use base64::engine::general_purpose::STANDARD_NO_PAD;
    use base64::Engine as _;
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
    use crate::auth::Pkcs11ProviderContract;

    #[test]
    fn parses_key_type_identifiers() {
        assert_eq!(
            SshKeyType::from_openssh_id("ssh-ed25519").expect("ed25519"),
            SshKeyType::Ed25519
        );
        assert_eq!(
            SshKeyType::from_openssh_id("rsa-sha2-512").expect("rsa"),
            SshKeyType::Rsa
        );
        assert_eq!(
            SshKeyType::from_openssh_id("ecdsa-sha2-nistp256").expect("ecdsa"),
            SshKeyType::Ecdsa
        );
        let err = SshKeyType::from_openssh_id("unknown-key").expect_err("unknown fails");
        assert_eq!(err.kind, ErrorKind::AuthenticationFailed);
    }

    #[test]
    fn pkcs11_rejects_empty_module_path() {
        let err = Pkcs11ProviderContract::new("   ", true)
            .expect_err("empty PKCS#11 provider path must fail");
        assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);
    }

    #[test]
    fn detects_sk_hardware_key_types() {
        let ed_sk = SshKeyType::from_openssh_id("sk-ssh-ed25519@openssh.com").expect("ed25519-sk");
        let ecdsa_sk =
            SshKeyType::from_openssh_id("sk-ecdsa-sha2-nistp256@openssh.com").expect("ecdsa-sk");
        assert!(ed_sk.is_hardware_sk());
        assert!(ecdsa_sk.is_hardware_sk());
        assert!(!SshKeyType::Ed25519.is_hardware_sk());
    }

    #[test]
    fn generates_and_decrypts_ed25519_ecdsa_rsa_keys() {
        for (spec, expected_type) in [
            (KeyGenSpec::Ed25519, SshKeyType::Ed25519),
            (
                KeyGenSpec::Ecdsa(EcdsaCurveKind::NistP256),
                SshKeyType::Ecdsa,
            ),
            (KeyGenSpec::Rsa { bits: 2048 }, SshKeyType::Rsa),
        ] {
            let generated =
                SshKeyLoader::generate_key(spec, "test@rusmit").expect("key generation succeeds");
            let plain_pem = generated
                .to_openssh(LineEnding::LF)
                .expect("serialize plain")
                .to_string();
            let loaded = SshKeyLoader::parse_private_key(&plain_pem, None).expect("parse plain");
            assert_eq!(loaded.key_type, expected_type);
            assert!(loaded.fingerprint_sha256.starts_with("SHA256:"));

            let enc_pem =
                SshKeyLoader::encrypt_openssh_pem(&generated, "hunter42").expect("encrypt key");
            let missing_pass = SshKeyLoader::parse_private_key(&enc_pem, None)
                .expect_err("encrypted key without passphrase fails");
            assert_eq!(missing_pass.kind, ErrorKind::AuthenticationFailed);

            let wrong_pass = SshKeyLoader::parse_private_key(&enc_pem, Some("wrong"))
                .expect_err("wrong passphrase fails");
            assert_eq!(wrong_pass.kind, ErrorKind::AuthenticationFailed);

            let decrypted =
                SshKeyLoader::parse_private_key(&enc_pem, Some("hunter42")).expect("decrypts");
            assert_eq!(decrypted.fingerprint_sha256, loaded.fingerprint_sha256);
        }
    }

    #[test]
    fn parses_encrypted_pkcs8_pem() {
        let kp = SshKeyLoader::generate_key(KeyGenSpec::Ed25519, "pkcs8@test").expect("gen");
        let plain_pem = kp.to_openssh(LineEnding::LF).expect("pem");
        let loaded = SshKeyLoader::parse_private_key(&plain_pem, None).expect("load");
        let mut buf = Vec::new();
        russh::keys::encode_pkcs8_pem_encrypted(&loaded.keypair, b"pkcs8pass", 16, &mut buf)
            .expect("encode pkcs8");
        let pkcs8_pem = String::from_utf8(buf).expect("utf8");

        let no_pass = SshKeyLoader::parse_private_key(&pkcs8_pem, None)
            .expect_err("encrypted pkcs8 requires passphrase");
        assert_eq!(no_pass.kind, ErrorKind::AuthenticationFailed);

        let ok =
            SshKeyLoader::parse_private_key(&pkcs8_pem, Some("pkcs8pass")).expect("decrypt pkcs8");
        assert_eq!(ok.key_type, SshKeyType::Ed25519);
        assert_eq!(ok.fingerprint_sha256, loaded.fingerprint_sha256);
    }
}
