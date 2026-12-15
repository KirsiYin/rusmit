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
    fn known_hosts_matches_host_plain_bracketed_hashed_and_markers_matrix() {
        let kp1 = SshKeyLoader::generate_key(KeyGenSpec::Ed25519, "host1").expect("gen1");
        let pk1 = kp1.public_key().clone();
        let pub_line = pk1.to_openssh().expect("openssh");

        assert_eq!(
            format_known_host_token("git.example.com", 22),
            "git.example.com"
        );
        assert_eq!(
            format_known_host_token("git.example.com", 2222),
            "[git.example.com]:2222"
        );

        let hashed_22 = hash_known_host_entry("alpha.example.com", 22);
        let hashed_2222 = hash_known_host_entry("alpha.example.com", 2222);
        assert!(hashed_22.starts_with("|1|"));

        let raw = format!(
            "# comment\n\n*.corp.test,!blocked.corp.test,[bastion.corp.test]:2022 {pub_line} trailing note\n{hashed_22} {pub_line}\n{hashed_2222} {pub_line}\n|1|bad_b64|bad {pub_line}\n@cert-authority *.ca.test {pub_line}\nunknown-alg AAAA\n"
        );
        let entries = parse_known_hosts(&raw).expect("parse known_hosts");
        assert_eq!(entries.len(), 5);
        assert_eq!(entries[0].comment.as_deref(), Some("host1 trailing note"));
        assert_eq!(entries[4].marker, KnownHostMarker::CertAuthority);

        let match_cases = [
            (0usize, "api.corp.test", 22u16, true),
            (0, "blocked.corp.test", 22, false),
            (0, "bastion.corp.test", 2022, true),
            (0, "bastion.corp.test", 22, true),
            (1, "alpha.example.com", 22, true),
            (1, "alpha.example.com", 2222, false),
            (2, "alpha.example.com", 2222, true),
            (3, "alpha.example.com", 22, false),
            (4, "node.ca.test", 22, true),
        ];
        let mut checked = 0usize;
        for (idx, host, port, expected) in &match_cases {
            assert_eq!(entries[*idx].matches_host(host, *port), *expected);
            checked += 1;
        }
        assert_eq!(checked, match_cases.len());

        assert_eq!(
            parse_known_hosts("example.com ssh-ed25519 @@@corrupt@@@")
                .unwrap_err()
                .kind,
            ErrorKind::MalformedResponse
        );
    }

    #[test]
    fn tofu_strict_pinned_revoked_and_default_known_hosts_matrix() {
        let kp1 = SshKeyLoader::generate_key(KeyGenSpec::Ed25519, "h1").expect("gen1");
        let kp2 = SshKeyLoader::generate_key(KeyGenSpec::Ed25519, "h2").expect("gen2");
        let pk1 = kp1.public_key().clone();
        let pk2 = kp2.public_key().clone();

        // Safe non-panicking load_default_known_hosts + missing file returns Ok(0)
        let mut def_v = HostKeyVerifier::from_strict_mode(StrictHostKeyChecking::AcceptNew);
        let _ = def_v.load_default_known_hosts();
        let kh_dir = std::env::temp_dir().join(format!("rusmit_kh_{}", OsRng.next_u64()));
        assert_eq!(
            def_v
                .load_known_hosts_file(&kh_dir.join("missing"))
                .expect("missing"),
            0
        );

        // check_known_hosts_only returns None for unknown, TOFU accepts, strict rejects
        assert_eq!(
            def_v
                .check_known_hosts_only("new.test", 22, &pk1)
                .expect("check"),
            None
        );
        assert_eq!(
            def_v
                .verify_presented_key("new.test", 22, &pk1)
                .expect("tofu"),
            HostKeyDecision::AcceptedNew
        );
        let strict_empty = HostKeyVerifier::new(true);
        assert_eq!(
            strict_empty
                .verify_presented_key("new.test", 22, &pk1)
                .unwrap_err()
                .kind,
            ErrorKind::HostKeyMismatch
        );

        // record_host_key (unhashed without trailing newline, then hashed) + reload
        let kh_path = kh_dir.join("known_hosts");
        std::fs::create_dir_all(&kh_dir).expect("mkdir");
        let pub1 = pk1.to_openssh().expect("pub1");
        std::fs::write(&kh_path, format!("seed.test {pub1}")).expect("no trailing nl");
        let mut writer = HostKeyVerifier::new(true);
        writer
            .record_host_key(&kh_path, "127.0.0.1", 2222, &pk1, true)
            .expect("rec hashed");
        writer
            .record_host_key(&kh_path, "plain.test", 22, &pk1, false)
            .expect("rec plain");

        let mut reader = HostKeyVerifier::new(true);
        assert_eq!(reader.load_known_hosts_file(&kh_path).expect("load"), 3);
        assert_eq!(
            reader
                .check_known_hosts_only("127.0.0.1", 2222, &pk1)
                .expect("known"),
            Some(HostKeyDecision::Trusted)
        );
        assert_eq!(
            reader
                .verify_presented_key("127.0.0.1", 2222, &pk2)
                .unwrap_err()
                .kind,
            ErrorKind::HostKeyMismatch
        );

        // Pinned SHA256 fingerprint (OpenSSH Base64 & hex) & @revoked precedence over Regular
        let mut pinned = HostKeyVerifier::new(true);
        pinned.add_pinned_fingerprint(public_key_sha256_fingerprint(&pk1));
        assert_eq!(
            pinned
                .check_known_hosts_only("any.host", 22, &pk1)
                .expect("pin ok"),
            Some(HostKeyDecision::Trusted)
        );
        assert_eq!(
            pinned
                .check_known_hosts_only("any.host", 22, &pk2)
                .unwrap_err()
                .kind,
            ErrorKind::HostKeyMismatch
        );

        let mut rev = HostKeyVerifier::new(false);
        rev.load_known_hosts_str(&format!("rev.test {pub1}\n@revoked rev.test {pub1}\n"))
            .expect("rev");
        assert_eq!(
            rev.check_known_hosts_only("rev.test", 22, &pk1)
                .unwrap_err()
                .kind,
            ErrorKind::HostKeyMismatch
        );

        // Legacy verify_known_hosts path
        assert!(writer.verify_known_hosts(&writer.known_hosts[0]).is_ok());
        assert_eq!(
            writer
                .verify_known_hosts(&HostKeyRecord {
                    host: "plain.test".into(),
                    key_type: SshKeyType::Ed25519,
                    fingerprint_sha256: "SHA256:rogue".into(),
                })
                .unwrap_err()
                .kind,
            ErrorKind::HostKeyMismatch
        );
        let _ = std::fs::remove_dir_all(&kh_dir);
    }

    #[tokio::test]
    async fn sshfp_dig_parsing_algorithm_mapping_and_dns_verification_matrix() {
        let alg_cases = [
            (1u8, SshfpAlgorithm::Rsa, SshKeyType::Rsa),
            (2, SshfpAlgorithm::Dsa, SshKeyType::Dsa),
            (3, SshfpAlgorithm::Ecdsa, SshKeyType::Ecdsa),
            (4, SshfpAlgorithm::Ed25519, SshKeyType::Ed25519),
        ];
        for (code, alg, kt) in &alg_cases {
            assert_eq!(SshfpAlgorithm::from_rfc_code(*code).unwrap(), *alg);
            assert_eq!(alg.to_key_type(), *kt);
            assert_eq!(SshfpAlgorithm::from_key_type(*kt), Some(*alg));
        }
        assert_eq!(
            SshfpAlgorithm::from_key_type(SshKeyType::Ed25519Sk),
            Some(SshfpAlgorithm::Ed25519)
        );
        assert_eq!(
            SshfpAlgorithm::from_key_type(SshKeyType::EcdsaSk),
            Some(SshfpAlgorithm::Ecdsa)
        );
        assert_eq!(SshfpAlgorithm::from_key_type(SshKeyType::Pkcs11), None);
        assert_eq!(
            SshfpAlgorithm::from_rfc_code(99).unwrap_err().kind,
            ErrorKind::MalformedResponse
        );

        // parse_dig_sshfp_output matrix
        let dig_out = "; <<>> DiG <<>>\n4 2 AB CD\n3 1 112233\nshortline\n";
        let parsed_dig = parse_dig_sshfp_output(dig_out).expect("parse dig");
        assert_eq!(parsed_dig.len(), 2);
        assert_eq!(parsed_dig[0].algorithm, SshfpAlgorithm::Ed25519);
        assert_eq!(parsed_dig[0].fingerprint_hex, "abcd");
        assert!(parse_dig_sshfp_output("bad 2 aabb").is_err());
        assert!(parse_dig_sshfp_output("4 bad aabb").is_err());

        let v = HostKeyVerifier::new(true);
        assert_eq!(
            v.verify_sshfp(4, "AABB", "aabb").unwrap(),
            SshfpAlgorithm::Ed25519
        );
        assert_eq!(
            v.verify_sshfp(4, "AABB", "ccdd").unwrap_err().kind,
            ErrorKind::HostKeyMismatch
        );

        // StaticMockSshfpResolver (SHA-1 & SHA-256) + SystemSshfpDnsResolver validation
        let kp = SshKeyLoader::generate_key(KeyGenSpec::Ed25519, "sshfp").expect("gen");
        let pk = kp.public_key();
        let wire = pk.to_bytes().expect("wire");
        let sha1_hex = hex::encode(Sha1::digest(&wire));
        let sha256_hex = hex::encode(Sha256::digest(&wire));

        let mut resolver = StaticMockSshfpResolver::new();
        let cancel = CancellationToken::new();
        assert!(
            verify_sshfp_for_key("empty.test", pk, &resolver, &cancel)
                .await
                .unwrap()
                .is_empty()
        );

        resolver.insert(
            "sshfp.example.com",
            vec![
                SshfpRecord {
                    algorithm: SshfpAlgorithm::Ed25519,
                    digest_type: 1,
                    fingerprint_hex: sha1_hex,
                },
                SshfpRecord {
                    algorithm: SshfpAlgorithm::Ed25519,
                    digest_type: 2,
                    fingerprint_hex: sha256_hex,
                },
            ],
        );
        let matched = verify_sshfp_for_key("sshfp.example.com", pk, &resolver, &cancel)
            .await
            .unwrap();
        assert_eq!(matched.len(), 2);

        let other = SshKeyLoader::generate_key(KeyGenSpec::Ed25519, "o").expect("gen2");
        assert_eq!(
            verify_sshfp_for_key("sshfp.example.com", other.public_key(), &resolver, &cancel)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::HostKeyMismatch
        );

        let pre = CancellationToken::new();
        pre.cancel();
        assert_eq!(
            resolver
                .lookup_sshfp("sshfp.example.com", &pre)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::Cancelled
        );
        assert_eq!(
            SystemSshfpDnsResolver
                .lookup_sshfp("bad;host", &cancel)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::ConfigurationInvalid
        );
    }
}
