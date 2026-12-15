use crate::config::{StrictHostKeyChecking, glob_match, home_dir};
use crate::keys::{SshKeyType, public_key_sha256_fingerprint};
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use rusmit_core::{CancellationToken, ErrorKind, RusmitError, RusmitResult};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use ssh_key::PublicKey;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

type HmacSha1 = Hmac<Sha1>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshfpAlgorithm {
    Rsa = 1,
    Dsa = 2,
    Ecdsa = 3,
    Ed25519 = 4,
}

impl SshfpAlgorithm {
    pub fn from_rfc_code(code: u8) -> RusmitResult<Self> {
        match code {
            1 => Ok(Self::Rsa),
            2 => Ok(Self::Dsa),
            3 => Ok(Self::Ecdsa),
            4 => Ok(Self::Ed25519),
            _ => Err(RusmitError::malformed_response(format!(
                "unknown SSHFP algorithm code {code}"
            ))),
        }
    }

    pub fn to_key_type(self) -> SshKeyType {
        match self {
            Self::Rsa => SshKeyType::Rsa,
            Self::Dsa => SshKeyType::Dsa,
            Self::Ecdsa => SshKeyType::Ecdsa,
            Self::Ed25519 => SshKeyType::Ed25519,
        }
    }

    pub fn from_key_type(kt: SshKeyType) -> Option<Self> {
        match kt {
            SshKeyType::Rsa => Some(Self::Rsa),
            SshKeyType::Dsa => Some(Self::Dsa),
            SshKeyType::Ecdsa | SshKeyType::EcdsaSk => Some(Self::Ecdsa),
            SshKeyType::Ed25519 | SshKeyType::Ed25519Sk => Some(Self::Ed25519),
            SshKeyType::Pkcs11 => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostKeyRecord {
    pub host: String,
    pub key_type: SshKeyType,
    pub fingerprint_sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KnownHostMarker {
    Regular,
    CertAuthority,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownHostsEntry {
    pub line_number: usize,
    pub marker: KnownHostMarker,
    pub host_patterns: Vec<String>,
    pub key_type: SshKeyType,
    pub public_key: PublicKey,
    pub fingerprint_sha256: String,
    pub comment: Option<String>,
}

impl KnownHostsEntry {
    pub fn matches_host(&self, host: &str, port: u16) -> bool {
        let target = format_known_host_token(host, port);
        let mut matched = false;
        for pat in &self.host_patterns {
            if let Some(neg) = pat.strip_prefix('!') {
                if match_single_known_host_pattern(neg, &target, host, port) {
                    return false;
                }
            } else if match_single_known_host_pattern(pat, &target, host, port) {
                matched = true;
            }
        }
        matched
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostKeyDecision {
    Trusted,
    AcceptedNew,
    Rejected { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshfpRecord {
    pub algorithm: SshfpAlgorithm,
    pub digest_type: u8,
    pub fingerprint_hex: String,
}

#[async_trait]
pub trait SshfpDnsResolver: Send + Sync {
    async fn lookup_sshfp(
        &self,
        host: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<SshfpRecord>>;
}

#[derive(Debug, Default, Clone)]
pub struct StaticMockSshfpResolver {
    records: BTreeMap<String, Vec<SshfpRecord>>,
}

impl StaticMockSshfpResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, host: impl Into<String>, records: Vec<SshfpRecord>) {
        self.records
            .insert(host.into().to_ascii_lowercase(), records);
    }
}

#[async_trait]
impl SshfpDnsResolver for StaticMockSshfpResolver {
    async fn lookup_sshfp(
        &self,
        host: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<SshfpRecord>> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("SSHFP lookup cancelled"));
        }
        Ok(self
            .records
            .get(&host.to_ascii_lowercase())
            .cloned()
            .unwrap_or_default())
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemSshfpDnsResolver;

#[async_trait]
impl SshfpDnsResolver for SystemSshfpDnsResolver {
    async fn lookup_sshfp(
        &self,
        host: &str,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<SshfpRecord>> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("SSHFP lookup cancelled"));
        }
        if host.trim().is_empty()
            || host
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || c == ';')
        {
            return Err(RusmitError::configuration_invalid(
                "invalid hostname for SSHFP lookup",
            ));
        }

        let mut cmd = tokio::process::Command::new("dig");
        cmd.arg("+short").arg("SSHFP").arg(host).kill_on_drop(true);

        let output = tokio::select! {
            _ = cancel.cancelled() => {
                return Err(RusmitError::cancelled("SSHFP DNS lookup cancelled"));
            }
            res = cmd.output() => {
                match res {
                    Ok(out) => out,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
                    Err(e) => return Err(RusmitError::network_io(format!("SSHFP dig failed: {e}"))),
                }
            }
        };

        if !output.status.success() {
            return Ok(Vec::new());
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_dig_sshfp_output(&stdout)
    }
}

pub fn parse_dig_sshfp_output(raw: &str) -> RusmitResult<Vec<SshfpRecord>> {
    let mut records = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(';') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let alg_code = parts[0].parse::<u8>().map_err(|_| {
            RusmitError::malformed_response(format!("invalid SSHFP algorithm '{}'", parts[0]))
        })?;
        let digest_type = parts[1].parse::<u8>().map_err(|_| {
            RusmitError::malformed_response(format!("invalid SSHFP digest type '{}'", parts[1]))
        })?;
        let fp_hex: String = parts[2..].join("").to_ascii_lowercase();
        let algorithm = SshfpAlgorithm::from_rfc_code(alg_code)?;
        records.push(SshfpRecord {
            algorithm,
            digest_type,
            fingerprint_hex: fp_hex,
        });
    }
    Ok(records)
}

pub async fn verify_sshfp_for_key(
    host: &str,
    key: &PublicKey,
    resolver: &dyn SshfpDnsResolver,
    cancel: &CancellationToken,
) -> RusmitResult<Vec<SshfpAlgorithm>> {
    let records = resolver.lookup_sshfp(host, cancel).await?;
    if records.is_empty() {
        return Ok(Vec::new());
    }
    let key_type = SshKeyType::from_ssh_key_algorithm(&key.algorithm());
    let Some(expected_alg) = SshfpAlgorithm::from_key_type(key_type) else {
        return Ok(Vec::new());
    };
    let wire = key.to_bytes().map_err(|e| {
        RusmitError::malformed_response(format!("failed to serialize SSH key for SSHFP: {e}"))
    })?;
    let sha1_hex = hex::encode(Sha1::digest(&wire));
    let sha256_hex = hex::encode(Sha256::digest(&wire));

    let mut matched = Vec::new();
    for rec in &records {
        if rec.algorithm != expected_alg {
            continue;
        }
        let expected_fp = match rec.digest_type {
            1 => sha1_hex.as_str(),
            2 => sha256_hex.as_str(),
            _ => continue,
        };
        if rec.fingerprint_hex.eq_ignore_ascii_case(expected_fp) {
            matched.push(rec.algorithm);
        } else {
            return Err(RusmitError::host_key_mismatch(format!(
                "DNS SSHFP mismatch for {host} (alg {:?}, digest_type {})",
                rec.algorithm, rec.digest_type
            )));
        }
    }
    if matched.is_empty() {
        return Err(RusmitError::host_key_mismatch(format!(
            "DNS SSHFP records for {host} did not match presented {:?} key",
            expected_alg
        )));
    }
    Ok(matched)
}

#[derive(Debug, Default, Clone)]
pub struct HostKeyVerifier {
    pub known_hosts: Vec<HostKeyRecord>,
    pub strict_host_key_checking: bool,
    pub strict_mode: StrictHostKeyChecking,
    pub parsed_entries: Vec<KnownHostsEntry>,
    pub pinned_sha256_fingerprints: BTreeSet<String>,
}

impl HostKeyVerifier {
    pub fn new(strict_host_key_checking: bool) -> Self {
        Self {
            known_hosts: Vec::new(),
            strict_host_key_checking,
            strict_mode: if strict_host_key_checking {
                StrictHostKeyChecking::Yes
            } else {
                StrictHostKeyChecking::No
            },
            parsed_entries: Vec::new(),
            pinned_sha256_fingerprints: BTreeSet::new(),
        }
    }

    pub fn from_strict_mode(mode: StrictHostKeyChecking) -> Self {
        Self {
            known_hosts: Vec::new(),
            strict_host_key_checking: matches!(mode, StrictHostKeyChecking::Yes),
            strict_mode: mode,
            parsed_entries: Vec::new(),
            pinned_sha256_fingerprints: BTreeSet::new(),
        }
    }

    pub fn add_pinned_fingerprint(&mut self, fingerprint: impl Into<String>) {
        self.pinned_sha256_fingerprints
            .insert(normalize_ssh_fingerprint(&fingerprint.into()));
    }

    pub fn load_known_hosts_str(&mut self, raw: &str) -> RusmitResult<usize> {
        let entries = parse_known_hosts(raw)?;
        let count = entries.len();
        for e in &entries {
            for pat in &e.host_patterns {
                if !pat.starts_with('!') && !pat.starts_with("|1|") {
                    self.known_hosts.push(HostKeyRecord {
                        host: pat.clone(),
                        key_type: e.key_type,
                        fingerprint_sha256: e.fingerprint_sha256.clone(),
                    });
                }
            }
        }
        self.parsed_entries.extend(entries);
        Ok(count)
    }

    pub fn load_known_hosts_file(&mut self, path: &Path) -> RusmitResult<usize> {
        if !path.exists() {
            return Ok(0);
        }
        let raw = std::fs::read_to_string(path).map_err(|e| {
            RusmitError::new(
                ErrorKind::NetworkIo,
                format!("failed to read known_hosts {}: {e}", path.display()),
            )
        })?;
        self.load_known_hosts_str(&raw)
    }

    pub fn load_default_known_hosts(&mut self) -> RusmitResult<usize> {
        let Some(home) = home_dir() else {
            return Ok(0);
        };
        let path = home.join(".ssh").join("known_hosts");
        self.load_known_hosts_file(&path)
    }

    pub fn verify_known_hosts(&self, presented: &HostKeyRecord) -> RusmitResult<()> {
        if let Some(existing) = self
            .known_hosts
            .iter()
            .find(|r| r.host == presented.host && r.key_type == presented.key_type)
        {
            if existing.fingerprint_sha256 == presented.fingerprint_sha256 {
                return Ok(());
            }
            return Err(RusmitError::host_key_mismatch(format!(
                "SSH host key mismatch for {} ({:?})",
                presented.host, presented.key_type
            )));
        }
        if self.strict_host_key_checking {
            return Err(RusmitError::host_key_mismatch(format!(
                "unknown SSH host key for {} under strict checking",
                presented.host
            )));
        }
        Ok(())
    }

    pub fn check_known_hosts_only(
        &self,
        host: &str,
        port: u16,
        key: &PublicKey,
    ) -> RusmitResult<Option<HostKeyDecision>> {
        let key_type = SshKeyType::from_ssh_key_algorithm(&key.algorithm());
        let fp_sha256 = public_key_sha256_fingerprint(key);
        let wire = key.to_bytes().map_err(|e| {
            RusmitError::malformed_response(format!("failed to encode server host key: {e}"))
        })?;
        let hex_fp = hex::encode(Sha256::digest(&wire));

        // 1. Scan ALL @revoked entries first so earlier Regular entries cannot shadow revocations
        for entry in &self.parsed_entries {
            if entry.marker == KnownHostMarker::Revoked
                && entry.matches_host(host, port)
                && entry.fingerprint_sha256 == fp_sha256
            {
                return Err(RusmitError::host_key_mismatch(format!(
                    "SSH host key for {host}:{port} is marked @revoked on line {}",
                    entry.line_number
                )));
            }
        }

        // 2. Explicit pinned fingerprint check
        if !self.pinned_sha256_fingerprints.is_empty() {
            let norm_b64 = normalize_ssh_fingerprint(&fp_sha256);
            let norm_hex = normalize_ssh_fingerprint(&hex_fp);
            if self.pinned_sha256_fingerprints.contains(&norm_b64)
                || self.pinned_sha256_fingerprints.contains(&norm_hex)
            {
                return Ok(Some(HostKeyDecision::Trusted));
            }
            return Err(RusmitError::host_key_mismatch(format!(
                "SSH host key fingerprint {fp_sha256} for {host}:{port} does not match pinned fingerprint"
            )));
        }

        // 3. Check Regular / CertAuthority parsed known_hosts entries
        let mut saw_same_algo_mismatch = false;
        for entry in &self.parsed_entries {
            if !entry.matches_host(host, port) {
                continue;
            }
            match entry.marker {
                KnownHostMarker::Revoked => {}
                KnownHostMarker::Regular | KnownHostMarker::CertAuthority => {
                    if entry.fingerprint_sha256 == fp_sha256 {
                        return Ok(Some(HostKeyDecision::Trusted));
                    }
                    if entry.key_type == key_type {
                        saw_same_algo_mismatch = true;
                    }
                }
            }
        }

        if saw_same_algo_mismatch {
            return Err(RusmitError::host_key_mismatch(format!(
                "REMOTE HOST IDENTIFICATION HAS CHANGED for {host}:{port} ({key_type:?})"
            )));
        }

        // 4. Check in-memory HostKeyRecord entries for backwards compatibility
        let host_token = format_known_host_token(host, port);
        let alt_token = format!("{host}:{port}");
        if let Some(existing) = self.known_hosts.iter().find(|r| {
            r.key_type == key_type
                && (r.host == host_token || r.host == alt_token || (port == 22 && r.host == host))
        }) {
            if existing.fingerprint_sha256 == fp_sha256 {
                return Ok(Some(HostKeyDecision::Trusted));
            }
            return Err(RusmitError::host_key_mismatch(format!(
                "SSH host key mismatch for {host}:{port} ({key_type:?})"
            )));
        }

        Ok(None)
    }

    pub fn verify_presented_key(
        &self,
        host: &str,
        port: u16,
        key: &PublicKey,
    ) -> RusmitResult<HostKeyDecision> {
        if let Some(decision) = self.check_known_hosts_only(host, port, key)? {
            return Ok(decision);
        }

        let fp_sha256 = public_key_sha256_fingerprint(key);
        match self.effective_strict_mode() {
            StrictHostKeyChecking::Yes => Err(RusmitError::host_key_mismatch(format!(
                "unknown SSH host key {fp_sha256} for {host}:{port} under StrictHostKeyChecking=yes"
            ))),
            StrictHostKeyChecking::AcceptNew | StrictHostKeyChecking::No => {
                Ok(HostKeyDecision::AcceptedNew)
            }
        }
    }

    pub fn record_host_key(
        &mut self,
        known_hosts_path: &Path,
        host: &str,
        port: u16,
        key: &PublicKey,
        hash_known_hosts: bool,
    ) -> RusmitResult<()> {
        if let Some(parent) = known_hosts_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let host_field = if hash_known_hosts {
            hash_known_host_entry(host, port)
        } else {
            format_known_host_token(host, port)
        };
        let openssh_pub = key.to_openssh().map_err(|e| {
            RusmitError::malformed_response(format!("failed to encode OpenSSH public key: {e}"))
        })?;
        // Ensure OpenSSH line ends with newline cleanly
        let needs_leading_newline = match std::fs::read(known_hosts_path) {
            Ok(bytes) if !bytes.is_empty() => !bytes.ends_with(b"\n"),
            _ => false,
        };
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(known_hosts_path)?;
        if needs_leading_newline {
            writeln!(file)?;
        }
        writeln!(file, "{host_field} {openssh_pub}")?;

        let key_type = SshKeyType::from_ssh_key_algorithm(&key.algorithm());
        let fp = public_key_sha256_fingerprint(key);
        self.parsed_entries.push(KnownHostsEntry {
            line_number: self.parsed_entries.len() + 1,
            marker: KnownHostMarker::Regular,
            host_patterns: vec![host_field],
            key_type,
            public_key: key.clone(),
            fingerprint_sha256: fp.clone(),
            comment: None,
        });
        self.known_hosts.push(HostKeyRecord {
            host: format_known_host_token(host, port),
            key_type,
            fingerprint_sha256: fp,
        });
        Ok(())
    }

    pub fn verify_sshfp(
        &self,
        algorithm_code: u8,
        expected_fp_hex: &str,
        presented_fp_hex: &str,
    ) -> RusmitResult<SshfpAlgorithm> {
        let alg = SshfpAlgorithm::from_rfc_code(algorithm_code)?;
        if !expected_fp_hex.eq_ignore_ascii_case(presented_fp_hex) {
            return Err(RusmitError::host_key_mismatch(
                "DNS SSHFP fingerprint mismatch",
            ));
        }
        Ok(alg)
    }

    fn effective_strict_mode(&self) -> StrictHostKeyChecking {
        if self.strict_host_key_checking {
            StrictHostKeyChecking::Yes
        } else {
            self.strict_mode
        }
    }
}

pub fn parse_known_hosts(raw: &str) -> RusmitResult<Vec<KnownHostsEntry>> {
    let mut entries = Vec::new();
    for (idx, raw_line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let first = match parts.next() {
            Some(tok) => tok,
            None => continue,
        };
        let (marker, hosts_field) = if first == "@cert-authority" {
            let Some(h) = parts.next() else {
                continue;
            };
            (KnownHostMarker::CertAuthority, h)
        } else if first == "@revoked" {
            let Some(h) = parts.next() else {
                continue;
            };
            (KnownHostMarker::Revoked, h)
        } else {
            (KnownHostMarker::Regular, first)
        };

        let Some(alg_str) = parts.next() else {
            continue;
        };
        let Some(b64_key) = parts.next() else {
            continue;
        };
        let comment = {
            let rest: Vec<&str> = parts.collect();
            if rest.is_empty() {
                None
            } else {
                Some(rest.join(" "))
            }
        };

        let key_type = match SshKeyType::from_openssh_id(alg_str) {
            Ok(kt) => kt,
            Err(_) => continue,
        };
        let pub_line = format!("{alg_str} {b64_key}");
        let public_key = PublicKey::from_openssh(&pub_line).map_err(|e| {
            RusmitError::malformed_response(format!(
                "invalid key in known_hosts line {line_no}: {e}"
            ))
        })?;
        let fingerprint_sha256 = public_key_sha256_fingerprint(&public_key);
        let host_patterns = hosts_field
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        entries.push(KnownHostsEntry {
            line_number: line_no,
            marker,
            host_patterns,
            key_type,
            public_key,
            fingerprint_sha256,
            comment,
        });
    }
    Ok(entries)
}

pub fn format_known_host_token(host: &str, port: u16) -> String {
    if port == 22 {
        host.to_string()
    } else {
        format!("[{host}]:{port}")
    }
}

pub fn hash_known_host_entry(host: &str, port: u16) -> String {
    let mut salt = [0u8; 20];
    OsRng.fill_bytes(&mut salt);
    let token = format_known_host_token(host, port);
    let mut mac = HmacSha1::new_from_slice(&salt).expect("HMAC-SHA1 accepts any key length");
    mac.update(token.as_bytes());
    let digest = mac.finalize().into_bytes();
    format!("|1|{}|{}", BASE64.encode(salt), BASE64.encode(digest))
}

fn match_single_known_host_pattern(pattern: &str, target: &str, host: &str, port: u16) -> bool {
    if let Some(rest) = pattern.strip_prefix("|1|") {
        let mut split = rest.split('|');
        let (Some(salt_b64), Some(hash_b64)) = (split.next(), split.next()) else {
            return false;
        };
        let Ok(salt) = BASE64.decode(salt_b64.as_bytes()) else {
            return false;
        };
        let Ok(expected_hash) = BASE64.decode(hash_b64.as_bytes()) else {
            return false;
        };
        let Ok(mut mac) = HmacSha1::new_from_slice(&salt) else {
            return false;
        };
        mac.update(target.as_bytes());
        return mac.verify_slice(&expected_hash).is_ok();
    }

    if glob_match(pattern, target) {
        return true;
    }
    if port == 22 && glob_match(pattern, host) {
        return true;
    }
    false
}

fn normalize_ssh_fingerprint(fp: &str) -> String {
    let trimmed = fp.trim();
    if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("sha256:") {
        let rest = trimmed[7..].trim_end_matches('=');
        if rest.len() == 64 && rest.chars().all(|c| c.is_ascii_hexdigit()) {
            return rest.to_ascii_lowercase();
        }
        format!("sha256:{rest}")
    } else {
        trimmed
            .chars()
            .filter(|c| *c != ':' && !c.is_ascii_whitespace())
            .collect::<String>()
            .to_ascii_lowercase()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{KeyGenSpec, SshKeyLoader};

    #[test]
    fn mismatch_yields_host_key_mismatch() {
        let mut verifier = HostKeyVerifier::new(true);
        verifier.known_hosts.push(HostKeyRecord {
            host: "127.0.0.1:2222".to_string(),
            key_type: SshKeyType::Ed25519,
            fingerprint_sha256: "SHA256:expected_fp".to_string(),
        });

        let err = verifier
            .verify_known_hosts(&HostKeyRecord {
                host: "127.0.0.1:2222".to_string(),
                key_type: SshKeyType::Ed25519,
                fingerprint_sha256: "SHA256:rogue_fp".to_string(),
            })
            .expect_err("mismatch must fail closed");
        assert_eq!(err.kind, ErrorKind::HostKeyMismatch);
    }

    #[test]
    fn sshfp_algorithm_mapping() {
        assert_eq!(
            SshfpAlgorithm::from_rfc_code(4).expect("ed25519"),
            SshfpAlgorithm::Ed25519
        );
        assert_eq!(SshfpAlgorithm::Ed25519.to_key_type(), SshKeyType::Ed25519);
        assert_eq!(
            SshfpAlgorithm::from_rfc_code(99)
                .expect_err("invalid sshfp code")
                .kind,
            ErrorKind::MalformedResponse
        );
    }

    #[test]
    fn hashed_known_hosts_roundtrip_and_revoked_rejection() {
        let kp1 = SshKeyLoader::generate_key(KeyGenSpec::Ed25519, "host1").expect("gen1");
        let kp2 = SshKeyLoader::generate_key(KeyGenSpec::Ed25519, "host2").expect("gen2");
        let pk1 = kp1.public_key().clone();
        let pk2 = kp2.public_key().clone();

        let kh_path = std::env::temp_dir().join(format!(
            "rusmit_kh_{}.txt",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        let mut writer_verifier = HostKeyVerifier::new(true);
        writer_verifier
            .record_host_key(&kh_path, "127.0.0.1", 2222, &pk1, true)
            .expect("record hashed host key");

        let contents = std::fs::read_to_string(&kh_path).expect("read known_hosts");
        assert!(contents.starts_with("|1|"));
        assert!(!contents.contains("127.0.0.1"));

        let mut reader_verifier = HostKeyVerifier::new(true);
        reader_verifier
            .load_known_hosts_file(&kh_path)
            .expect("load hashed known_hosts");
        assert_eq!(
            reader_verifier
                .verify_presented_key("127.0.0.1", 2222, &pk1)
                .expect("trusted"),
            HostKeyDecision::Trusted
        );

        let mismatch = reader_verifier
            .verify_presented_key("127.0.0.1", 2222, &pk2)
            .expect_err("changed key must fail closed");
        assert_eq!(mismatch.kind, ErrorKind::HostKeyMismatch);

        // @revoked entry
        let mut revoked_verifier = HostKeyVerifier::new(false);
        let pub_line = pk2.to_openssh().expect("openssh");
        revoked_verifier
            .load_known_hosts_str(&format!("@revoked [127.0.0.1]:2222 {pub_line}\n"))
            .expect("parse revoked");
        let rev_err = revoked_verifier
            .verify_presented_key("127.0.0.1", 2222, &pk2)
            .expect_err("revoked key rejected");
        assert_eq!(rev_err.kind, ErrorKind::HostKeyMismatch);

        // @revoked entry even when an earlier Regular entry exists for the same key
        let mut revoked_after_regular = HostKeyVerifier::new(true);
        let pub_line1 = pk1.to_openssh().expect("openssh1");
        revoked_after_regular
            .load_known_hosts_str(&format!(
                "bastion.test {pub_line1}\n@revoked bastion.test {pub_line1}\n"
            ))
            .expect("parse regular then revoked");
        let rev_after_err = revoked_after_regular
            .verify_presented_key("bastion.test", 22, &pk1)
            .expect_err("later @revoked entry must override earlier regular entry");
        assert_eq!(rev_after_err.kind, ErrorKind::HostKeyMismatch);

        let _ = std::fs::remove_file(&kh_path);
    }

    #[tokio::test]
    async fn sshfp_resolver_verifies_sha1_and_sha256() {
        let kp = SshKeyLoader::generate_key(KeyGenSpec::Ed25519, "sshfp").expect("gen");
        let pk = kp.public_key();
        let wire = pk.to_bytes().expect("wire");
        let sha256_hex = hex::encode(Sha256::digest(&wire));

        let mut resolver = StaticMockSshfpResolver::new();
        resolver.insert(
            "sshfp.example.com",
            vec![SshfpRecord {
                algorithm: SshfpAlgorithm::Ed25519,
                digest_type: 2,
                fingerprint_hex: sha256_hex,
            }],
        );
        let cancel = CancellationToken::new();
        let matched = verify_sshfp_for_key("sshfp.example.com", pk, &resolver, &cancel)
            .await
            .expect("sshfp verifies");
        assert_eq!(matched, vec![SshfpAlgorithm::Ed25519]);

        let kp_other = SshKeyLoader::generate_key(KeyGenSpec::Ed25519, "other").expect("gen2");
        let err = verify_sshfp_for_key(
            "sshfp.example.com",
            kp_other.public_key(),
            &resolver,
            &cancel,
        )
        .await
        .expect_err("wrong key fails sshfp");
        assert_eq!(err.kind, ErrorKind::HostKeyMismatch);
    }
}
