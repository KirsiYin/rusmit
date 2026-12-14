use rusmit_core::{RusmitError, RusmitResult};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum StrictHostKeyChecking {
    Yes,
    No,
    #[default]
    AcceptNew,
}

impl StrictHostKeyChecking {
    pub fn parse(raw: &str) -> RusmitResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "yes" | "true" => Ok(Self::Yes),
            "no" | "false" => Ok(Self::No),
            "accept-new" | "ask" => Ok(Self::AcceptNew),
            other => Err(RusmitError::configuration_invalid(format!(
                "invalid StrictHostKeyChecking value '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum VerifyHostKeyDns {
    Yes,
    Ask,
    #[default]
    No,
}

impl VerifyHostKeyDns {
    pub fn parse(raw: &str) -> RusmitResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "yes" | "true" => Ok(Self::Yes),
            "ask" => Ok(Self::Ask),
            "no" | "false" => Ok(Self::No),
            other => Err(RusmitError::configuration_invalid(format!(
                "invalid VerifyHostKeyDNS value '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JumpHop {
    pub user: Option<String>,
    pub host: String,
    pub port: u16,
}

impl JumpHop {
    pub fn parse(raw: &str) -> RusmitResult<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(RusmitError::configuration_invalid("empty ProxyJump hop"));
        }
        let (user, host_port) = match trimmed.rsplit_once('@') {
            Some((u, hp)) => {
                if u.trim().is_empty() {
                    return Err(RusmitError::configuration_invalid(
                        "empty user in ProxyJump hop",
                    ));
                }
                (Some(u.trim().to_string()), hp.trim())
            }
            None => (None, trimmed),
        };
        let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
            let (h, p_part) = rest.split_once(']').ok_or_else(|| {
                RusmitError::configuration_invalid(format!(
                    "unclosed IPv6 bracket in ProxyJump '{trimmed}'"
                ))
            })?;
            let port = if let Some(p_str) = p_part.strip_prefix(':') {
                p_str.parse::<u16>().map_err(|_| {
                    RusmitError::configuration_invalid(format!(
                        "invalid port in ProxyJump '{trimmed}'"
                    ))
                })?
            } else if p_part.is_empty() {
                22
            } else {
                return Err(RusmitError::configuration_invalid(format!(
                    "unexpected suffix in ProxyJump '{trimmed}'"
                )));
            };
            (h.to_string(), port)
        } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
            let port = p_str.parse::<u16>().map_err(|_| {
                RusmitError::configuration_invalid(format!("invalid port in ProxyJump '{trimmed}'"))
            })?;
            (h.to_string(), port)
        } else {
            (host_port.to_string(), 22)
        };
        if host.is_empty() || port == 0 {
            return Err(RusmitError::configuration_invalid(format!(
                "invalid host or port in ProxyJump '{trimmed}'"
            )));
        }
        Ok(Self { user, host, port })
    }

    pub fn parse_list(raw: &str) -> RusmitResult<Vec<Self>> {
        if raw.trim().eq_ignore_ascii_case("none") {
            return Ok(Vec::new());
        }
        raw.split(',')
            .map(|part| part.trim())
            .filter(|part| !part.is_empty())
            .map(Self::parse)
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SshHostEntry {
    pub host_pattern: String,
    pub hostname: Option<String>,
    pub user: Option<String>,
    pub port: Option<u16>,
    pub proxy_jump: Option<String>,
    pub proxy_command: Option<String>,
    pub identity_files: Vec<String>,
    pub identities_only: bool,
    pub forward_agent: bool,
    #[serde(default)]
    pub identities_only_set: Option<bool>,
    #[serde(default)]
    pub forward_agent_set: Option<bool>,
    #[serde(default)]
    pub strict_host_key_checking: Option<StrictHostKeyChecking>,
    #[serde(default)]
    pub user_known_hosts_files: Vec<String>,
    #[serde(default)]
    pub hash_known_hosts: Option<bool>,
    #[serde(default)]
    pub verify_host_key_dns: Option<VerifyHostKeyDns>,
    #[serde(default)]
    pub server_alive_interval_secs: Option<u64>,
    #[serde(default)]
    pub compression: Option<bool>,
    #[serde(default)]
    pub pkcs11_provider: Option<String>,
    #[serde(default)]
    pub kex_algorithms: Vec<String>,
    #[serde(default)]
    pub ciphers: Vec<String>,
    #[serde(default)]
    pub macs: Vec<String>,
    #[serde(default)]
    pub host_key_algorithms: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ResolvedSshHostConfig {
    pub alias: String,
    pub hostname: String,
    pub user: Option<String>,
    pub port: Option<u16>,
    pub proxy_jump: Vec<JumpHop>,
    pub proxy_command: Option<String>,
    pub identity_files: Vec<PathBuf>,
    pub identities_only: bool,
    pub forward_agent: bool,
    pub strict_host_key_checking: Option<StrictHostKeyChecking>,
    pub user_known_hosts_files: Vec<PathBuf>,
    pub hash_known_hosts: bool,
    pub verify_host_key_dns: VerifyHostKeyDns,
    pub server_alive_interval_secs: Option<u64>,
    pub compression: bool,
    pub pkcs11_provider: Option<String>,
    pub kex_algorithms: Vec<String>,
    pub ciphers: Vec<String>,
    pub macs: Vec<String>,
    pub host_key_algorithms: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SshConfig {
    pub entries: Vec<SshHostEntry>,
}

impl SshConfig {
    pub fn from_default_path() -> RusmitResult<Self> {
        let Some(home) = home_dir() else {
            return Ok(Self::default());
        };
        let path = home.join(".ssh").join("config");
        if !path.exists() {
            return Ok(Self::default());
        }
        Self::parse_file(&path)
    }

    pub fn parse_file(path: &Path) -> RusmitResult<Self> {
        let mut visited = HashSet::new();
        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
        Self::parse_file_recursive(path, base_dir, &mut visited, 0)
    }

    fn parse_file_recursive(
        path: &Path,
        base_dir: &Path,
        visited: &mut HashSet<PathBuf>,
        depth: usize,
    ) -> RusmitResult<Self> {
        if depth > 8 {
            return Err(RusmitError::configuration_invalid(
                "SSH config Include nesting depth exceeds limit (8)",
            ));
        }
        let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if !visited.insert(canon) {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path).map_err(|e| {
            RusmitError::configuration_invalid(format!(
                "failed to read SSH config {}: {e}",
                path.display()
            ))
        })?;
        Self::parse_with_includes(&raw, base_dir, visited, depth)
    }

    pub fn parse(raw: &str) -> RusmitResult<Self> {
        let mut visited = HashSet::new();
        let base_dir = home_dir()
            .map(|h| h.join(".ssh"))
            .unwrap_or_else(|| PathBuf::from("."));
        Self::parse_with_includes(raw, &base_dir, &mut visited, 0)
    }

    fn parse_with_includes(
        raw: &str,
        base_dir: &Path,
        visited: &mut HashSet<PathBuf>,
        depth: usize,
    ) -> RusmitResult<Self> {
        let mut entries: Vec<SshHostEntry> = Vec::new();
        let mut current: Option<SshHostEntry> = None;

        for (line_idx, raw_line) in raw.lines().enumerate() {
            let line = strip_inline_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            let (key, val) = split_directive(line).ok_or_else(|| {
                RusmitError::configuration_invalid(format!(
                    "malformed ssh config directive on line {}",
                    line_idx + 1
                ))
            })?;

            if key.eq_ignore_ascii_case("Include") {
                if let Some(prev) = current.take() {
                    entries.push(prev);
                }
                for pattern in split_ssh_tokens(val) {
                    let expanded = expand_include_paths(&pattern, base_dir)?;
                    for inc_path in expanded {
                        if inc_path.is_file() {
                            let sub = Self::parse_file_recursive(
                                &inc_path,
                                base_dir,
                                visited,
                                depth + 1,
                            )?;
                            entries.extend(sub.entries);
                        }
                    }
                }
                continue;
            }

            if key.eq_ignore_ascii_case("Host") {
                if let Some(prev) = current.take() {
                    entries.push(prev);
                }
                current = Some(SshHostEntry {
                    host_pattern: val.to_string(),
                    ..SshHostEntry::default()
                });
                continue;
            }

            if key.eq_ignore_ascii_case("Match") {
                if let Some(prev) = current.take() {
                    entries.push(prev);
                }
                // Translate `Match host <pattern>` or `Match all` into an equivalent host_pattern
                let lower = val.to_ascii_lowercase();
                let pattern = if lower.trim() == "all" {
                    "*".to_string()
                } else if let Some(rest) = lower.strip_prefix("host ") {
                    rest.trim().to_string()
                } else {
                    // Unsupported Match criteria never match blindly
                    "!*".to_string()
                };
                current = Some(SshHostEntry {
                    host_pattern: pattern,
                    ..SshHostEntry::default()
                });
                continue;
            }

            let entry = current.get_or_insert_with(|| SshHostEntry {
                host_pattern: "*".to_string(),
                ..SshHostEntry::default()
            });

            match key.to_ascii_lowercase().as_str() {
                "hostname" => entry.hostname = Some(val.to_string()),
                "user" => entry.user = Some(val.to_string()),
                "port" => {
                    let parsed = val.parse::<u16>().map_err(|_| {
                        RusmitError::configuration_invalid(format!(
                            "invalid SSH Port value '{val}' on line {}",
                            line_idx + 1
                        ))
                    })?;
                    if parsed == 0 {
                        return Err(RusmitError::configuration_invalid(format!(
                            "invalid SSH Port value '0' on line {}",
                            line_idx + 1
                        )));
                    }
                    entry.port = Some(parsed);
                }
                "proxyjump" => {
                    if !val.eq_ignore_ascii_case("none") {
                        let _ = JumpHop::parse_list(val)?;
                    }
                    entry.proxy_jump = Some(val.to_string());
                }
                "proxycommand" => entry.proxy_command = Some(val.to_string()),
                "identityfile" => entry.identity_files.push(val.to_string()),
                "identitiesonly" => {
                    let b = parse_ssh_yes_no(val, key, line_idx + 1)?;
                    entry.identities_only = b;
                    entry.identities_only_set = Some(b);
                }
                "forwardagent" => {
                    let b = parse_ssh_yes_no(val, key, line_idx + 1)?;
                    entry.forward_agent = b;
                    entry.forward_agent_set = Some(b);
                }
                "stricthostkeychecking" => {
                    entry.strict_host_key_checking = Some(StrictHostKeyChecking::parse(val)?);
                }
                "userknownhostsfile" => {
                    for tok in split_ssh_tokens(val) {
                        entry.user_known_hosts_files.push(tok);
                    }
                }
                "hashknownhosts" => {
                    entry.hash_known_hosts = Some(parse_ssh_yes_no(val, key, line_idx + 1)?);
                }
                "verifyhostkeydns" => {
                    entry.verify_host_key_dns = Some(VerifyHostKeyDns::parse(val)?);
                }
                "serveraliveinterval" => {
                    let secs = val.parse::<u64>().map_err(|_| {
                        RusmitError::configuration_invalid(format!(
                            "invalid ServerAliveInterval '{val}' on line {}",
                            line_idx + 1
                        ))
                    })?;
                    entry.server_alive_interval_secs = Some(secs);
                }
                "compression" => {
                    entry.compression = Some(parse_ssh_yes_no(val, key, line_idx + 1)?);
                }
                "pkcs11provider" => {
                    entry.pkcs11_provider = Some(val.to_string());
                }
                "kexalgorithms" => {
                    entry.kex_algorithms = parse_algo_list(val);
                }
                "ciphers" => {
                    entry.ciphers = parse_algo_list(val);
                }
                "macs" => {
                    entry.macs = parse_algo_list(val);
                }
                "hostkeyalgorithms" => {
                    entry.host_key_algorithms = parse_algo_list(val);
                }
                _ => {}
            }
        }

        if let Some(last) = current {
            entries.push(last);
        }

        Ok(Self { entries })
    }

    pub fn resolve_for_host(&self, alias: &str) -> ResolvedSshHostConfig {
        let mut resolved = ResolvedSshHostConfig {
            alias: alias.to_string(),
            hostname: alias.to_string(),
            hash_known_hosts: true,
            ..ResolvedSshHostConfig::default()
        };

        let mut hostname_set = false;
        let mut user_set = false;
        let mut port_set = false;
        let mut proxy_jump_set = false;
        let mut proxy_command_set = false;
        let mut identities_only_set = false;
        let mut forward_agent_set = false;
        let mut strict_set = false;
        let mut known_hosts_set = false;
        let mut hash_known_hosts_set = false;
        let mut verify_dns_set = false;
        let mut keepalive_set = false;
        let mut compression_set = false;
        let mut pkcs11_set = false;
        let mut kex_set = false;
        let mut ciphers_set = false;
        let mut macs_set = false;
        let mut hostkey_set = false;

        for entry in &self.entries {
            if !matches_host_pattern_list(&entry.host_pattern, alias) {
                continue;
            }
            if !hostname_set {
                if let Some(ref hn) = entry.hostname {
                    resolved.hostname = hn.replace("%h", alias);
                    hostname_set = true;
                }
            }
            if !user_set {
                if let Some(ref u) = entry.user {
                    resolved.user = Some(u.clone());
                    user_set = true;
                }
            }
            if !port_set {
                if let Some(p) = entry.port {
                    resolved.port = Some(p);
                    port_set = true;
                }
            }
            if !proxy_jump_set {
                if let Some(ref pj) = entry.proxy_jump {
                    if pj.trim().eq_ignore_ascii_case("none") {
                        resolved.proxy_jump = Vec::new();
                    } else if let Ok(hops) = JumpHop::parse_list(pj) {
                        resolved.proxy_jump = hops;
                    }
                    proxy_jump_set = true;
                }
            }
            if !proxy_command_set {
                if let Some(ref pc) = entry.proxy_command {
                    if pc.trim().eq_ignore_ascii_case("none") {
                        resolved.proxy_command = None;
                    } else {
                        resolved.proxy_command = Some(pc.clone());
                    }
                    proxy_command_set = true;
                }
            }
            for id_file in &entry.identity_files {
                let expanded = expand_tilde_path(id_file);
                if !resolved.identity_files.contains(&expanded) {
                    resolved.identity_files.push(expanded);
                }
            }
            if !identities_only_set {
                if let Some(b) = entry.identities_only_set {
                    resolved.identities_only = b;
                    identities_only_set = true;
                } else if entry.identities_only {
                    resolved.identities_only = true;
                    identities_only_set = true;
                }
            }
            if !forward_agent_set {
                if let Some(b) = entry.forward_agent_set {
                    resolved.forward_agent = b;
                    forward_agent_set = true;
                } else if entry.forward_agent {
                    resolved.forward_agent = true;
                    forward_agent_set = true;
                }
            }
            if !strict_set {
                if let Some(s) = entry.strict_host_key_checking {
                    resolved.strict_host_key_checking = Some(s);
                    strict_set = true;
                }
            }
            if !known_hosts_set && !entry.user_known_hosts_files.is_empty() {
                resolved.user_known_hosts_files = entry
                    .user_known_hosts_files
                    .iter()
                    .filter(|p| !p.eq_ignore_ascii_case("none"))
                    .map(|p| expand_tilde_path(p))
                    .collect();
                known_hosts_set = true;
            }
            if !hash_known_hosts_set {
                if let Some(b) = entry.hash_known_hosts {
                    resolved.hash_known_hosts = b;
                    hash_known_hosts_set = true;
                }
            }
            if !verify_dns_set {
                if let Some(v) = entry.verify_host_key_dns {
                    resolved.verify_host_key_dns = v;
                    verify_dns_set = true;
                }
            }
            if !keepalive_set {
                if let Some(s) = entry.server_alive_interval_secs {
                    resolved.server_alive_interval_secs = if s == 0 { None } else { Some(s) };
                    keepalive_set = true;
                }
            }
            if !compression_set {
                if let Some(b) = entry.compression {
                    resolved.compression = b;
                    compression_set = true;
                }
            }
            if !pkcs11_set {
                if let Some(ref p) = entry.pkcs11_provider {
                    resolved.pkcs11_provider = if p.trim().eq_ignore_ascii_case("none") {
                        None
                    } else {
                        Some(expand_tilde_path(p).to_string_lossy().into_owned())
                    };
                    pkcs11_set = true;
                }
            }
            if !kex_set && !entry.kex_algorithms.is_empty() {
                resolved.kex_algorithms = entry.kex_algorithms.clone();
                kex_set = true;
            }
            if !ciphers_set && !entry.ciphers.is_empty() {
                resolved.ciphers = entry.ciphers.clone();
                ciphers_set = true;
            }
            if !macs_set && !entry.macs.is_empty() {
                resolved.macs = entry.macs.clone();
                macs_set = true;
            }
            if !hostkey_set && !entry.host_key_algorithms.is_empty() {
                resolved.host_key_algorithms = entry.host_key_algorithms.clone();
                hostkey_set = true;
            }
        }

        resolved
    }

    pub fn expand_proxy_command(
        template: &str,
        host: &str,
        port: u16,
        user: &str,
    ) -> RusmitResult<String> {
        Self::expand_proxy_command_with_alias(template, host, host, port, user)
    }

    pub fn expand_proxy_command_with_alias(
        template: &str,
        host: &str,
        original_host: &str,
        port: u16,
        user: &str,
    ) -> RusmitResult<String> {
        validate_ssh_token("host", host)?;
        validate_ssh_token("original_host", original_host)?;
        validate_ssh_token("user", user)?;
        if port == 0 {
            return Err(RusmitError::configuration_invalid(
                "SSH proxy port must be >= 1",
            ));
        }
        if template.chars().any(|c| c.is_control() && c != '\t') {
            return Err(RusmitError::configuration_invalid(
                "SSH ProxyCommand template contains control characters",
            ));
        }
        let port_str = port.to_string();
        let mut out = String::with_capacity(template.len() + 32);
        let mut chars = template.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '%' {
                match chars.next() {
                    Some('%') => out.push('%'),
                    Some('h') => out.push_str(host),
                    Some('n') => out.push_str(original_host),
                    Some('p') => out.push_str(&port_str),
                    Some('r') => out.push_str(user),
                    Some(other) => {
                        out.push('%');
                        out.push(other);
                    }
                    None => out.push('%'),
                }
            } else {
                out.push(c);
            }
        }
        Ok(out)
    }
}

pub fn matches_host_pattern_list(pattern_list: &str, host: &str) -> bool {
    let mut positive_matched = false;
    let tokens = pattern_list
        .split(|c: char| c.is_whitespace() || c == ',')
        .map(str::trim)
        .filter(|s| !s.is_empty());

    for pat in tokens {
        if let Some(neg) = pat.strip_prefix('!') {
            if glob_match(neg, host) {
                return false;
            }
        } else if glob_match(pat, host) {
            positive_matched = true;
        }
    }
    positive_matched
}

pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn expand_tilde_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("~/") {
        if let Some(home) = home_dir() {
            return home.join(rest);
        }
    } else if trimmed == "~" {
        if let Some(home) = home_dir() {
            return home;
        }
    }
    PathBuf::from(trimmed)
}

pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn strip_inline_comment(line: &str) -> &str {
    let trimmed = line.trim_start();
    if trimmed.starts_with('#') {
        return "";
    }
    let mut in_quotes = false;
    for (idx, ch) in line.char_indices() {
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == '#' && !in_quotes {
            let prev_is_ws = idx == 0 || line[..idx].ends_with(char::is_whitespace);
            if prev_is_ws {
                return &line[..idx];
            }
        }
    }
    line
}

fn split_directive(line: &str) -> Option<(&str, &str)> {
    let mut parts = line.splitn(2, |c: char| c.is_whitespace() || c == '=');
    let key = parts.next()?.trim();
    let val = parts.next()?.trim().trim_start_matches('=').trim();
    if key.is_empty() || val.is_empty() {
        return None;
    }
    let val = if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
        &val[1..val.len() - 1]
    } else {
        val
    };
    Some((key, val))
}

fn split_ssh_tokens(val: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in val.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn parse_ssh_yes_no(val: &str, key: &str, line_no: usize) -> RusmitResult<bool> {
    match val.trim().to_ascii_lowercase().as_str() {
        "yes" | "true" => Ok(true),
        "no" | "false" => Ok(false),
        other => Err(RusmitError::configuration_invalid(format!(
            "invalid boolean '{other}' for SSH {key} on line {line_no}"
        ))),
    }
}

fn parse_algo_list(val: &str) -> Vec<String> {
    val.split(',')
        .map(|s| s.trim().trim_start_matches(['+', '-', '^']).to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn expand_include_paths(pattern: &str, base_dir: &Path) -> RusmitResult<Vec<PathBuf>> {
    let expanded = expand_tilde_path(pattern);
    let full = if expanded.is_absolute() {
        expanded
    } else {
        base_dir.join(expanded)
    };
    let Some(file_pat) = full.file_name().and_then(|s| s.to_str()) else {
        return Ok(Vec::new());
    };
    if !file_pat.contains('*') && !file_pat.contains('?') {
        return Ok(if full.exists() {
            vec![full]
        } else {
            Vec::new()
        });
    }
    let Some(parent) = full.parent() else {
        return Ok(Vec::new());
    };
    if !parent.is_dir() {
        return Ok(Vec::new());
    }
    let mut matched = Vec::new();
    for entry in std::fs::read_dir(parent)? {
        let entry = entry?;
        let path = entry.path();
        if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
            if glob_match(file_pat, name) {
                matched.push(path);
            }
        }
    }
    matched.sort();
    Ok(matched)
}

fn validate_ssh_token(field: &str, val: &str) -> RusmitResult<()> {
    if val.is_empty()
        || val.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(
                    c,
                    ';' | '&'
                        | '|'
                        | '$'
                        | '`'
                        | '>'
                        | '<'
                        | '('
                        | ')'
                        | '{'
                        | '}'
                        | '"'
                        | '\''
                        | '\\'
                        | '*'
                        | '?'
                        | '['
                        | ']'
                        | '#'
                        | '~'
                )
        })
    {
        return Err(RusmitError::configuration_invalid(format!(
            "invalid characters in SSH {field} token"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusmit_core::ErrorKind;

    #[test]
    fn parses_host_jump_and_identity_directives() {
        let raw = r#"
Host prod-bastion
    HostName 10.0.1.50
    User deploy
    Port 2222
    ProxyJump jump.internal:22
    IdentityFile ~/.ssh/id_ed25519
    IdentitiesOnly yes
    ForwardAgent no
"#;
        let cfg = SshConfig::parse(raw).expect("valid ssh config parses");
        assert_eq!(cfg.entries.len(), 1);
        let e = &cfg.entries[0];
        assert_eq!(e.host_pattern, "prod-bastion");
        assert_eq!(e.hostname.as_deref(), Some("10.0.1.50"));
        assert_eq!(e.user.as_deref(), Some("deploy"));
        assert_eq!(e.port, Some(2222));
        assert_eq!(e.proxy_jump.as_deref(), Some("jump.internal:22"));
        assert_eq!(e.identity_files, vec!["~/.ssh/id_ed25519"]);
        assert!(e.identities_only);
        assert!(!e.forward_agent);

        let bad = SshConfig::parse("Host foo\n  Port notanumber\n")
            .expect_err("invalid port fails cleanly");
        assert_eq!(bad.kind, ErrorKind::ConfigurationInvalid);
    }

    #[test]
    fn expands_proxy_command_tokens() {
        let expanded = SshConfig::expand_proxy_command(
            "ssh -W %h:%p bastion -l %r",
            "app.internal",
            2222,
            "alice",
        )
        .expect("valid tokens expand");
        assert_eq!(expanded, "ssh -W app.internal:2222 bastion -l alice");

        let expanded_alias = SshConfig::expand_proxy_command_with_alias(
            "nc -X connect -x proxy:3128 %h %p # %n %%",
            "10.0.0.5",
            "prod-db",
            22,
            "bob",
        )
        .expect("alias and percent escape expand");
        assert_eq!(
            expanded_alias,
            "nc -X connect -x proxy:3128 10.0.0.5 22 # prod-db %"
        );

        let err = SshConfig::expand_proxy_command("nc %h %p", "bad;rm -rf /", 22, "alice")
            .expect_err("shell metacharacters rejected");
        assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);

        for bad_host in [
            "127.0.0.1 -e /bin/sh",
            "host\t--option",
            "host*glob",
            "host?glob",
            "host[0]",
            "host#comment",
            "~root",
        ] {
            let inj = SshConfig::expand_proxy_command("nc %h %p", bad_host, 22, "alice")
                .expect_err("whitespace/glob/comment/tilde injection rejected");
            assert_eq!(inj.kind, ErrorKind::ConfigurationInvalid);
        }
    }

    #[test]
    fn resolves_wildcards_negation_first_match_and_include() {
        let dir = std::env::temp_dir().join(format!(
            "rusmit_ssh_cfg_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(dir.join("conf.d")).expect("create conf.d");
        let inc_file = dir.join("conf.d").join("10-prod.conf");
        std::fs::write(
            &inc_file,
            r#"
Host *.prod.internal !db.prod.internal
    User ops
    Port 2200
    ProxyJump alice@bastion1:22,bob@bastion2:2222
    StrictHostKeyChecking accept-new
    HashKnownHosts yes
    VerifyHostKeyDNS ask
    ServerAliveInterval 30
    Compression yes
    PKCS11Provider /usr/local/lib/opensc-pkcs11.so
    KexAlgorithms curve25519-sha256
    Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
    MACs hmac-sha2-256-etm@openssh.com
    HostKeyAlgorithms ssh-ed25519
"#,
        )
        .expect("write include");

        let main_file = dir.join("config");
        std::fs::write(
            &main_file,
            "Include conf.d/*.conf\n\nHost app.prod.internal\n    HostName 10.9.0.10\n    User override_ignored_because_first_match_wins\n    IdentityFile ~/.ssh/app_ed25519\n\nHost *\n    User fallback\n    Port 22\n",
        )
        .expect("write main config");

        let cfg = SshConfig::parse_file(&main_file).expect("parse config with include");
        let resolved_app = cfg.resolve_for_host("app.prod.internal");
        assert_eq!(resolved_app.hostname, "10.9.0.10");
        assert_eq!(resolved_app.user.as_deref(), Some("ops"));
        assert_eq!(resolved_app.port, Some(2200));
        assert_eq!(resolved_app.proxy_jump.len(), 2);
        assert_eq!(resolved_app.proxy_jump[0].host, "bastion1");
        assert_eq!(resolved_app.proxy_jump[1].port, 2222);
        assert_eq!(
            resolved_app.strict_host_key_checking,
            Some(StrictHostKeyChecking::AcceptNew)
        );
        assert!(resolved_app.hash_known_hosts);
        assert_eq!(resolved_app.verify_host_key_dns, VerifyHostKeyDns::Ask);
        assert_eq!(resolved_app.server_alive_interval_secs, Some(30));
        assert!(resolved_app.compression);
        assert_eq!(
            resolved_app.pkcs11_provider.as_deref(),
            Some("/usr/local/lib/opensc-pkcs11.so")
        );
        assert_eq!(resolved_app.kex_algorithms, vec!["curve25519-sha256"]);

        // Negated host skips *.prod.internal and falls back to Host *
        let resolved_db = cfg.resolve_for_host("db.prod.internal");
        assert_eq!(resolved_db.user.as_deref(), Some("fallback"));
        assert_eq!(resolved_db.port, Some(22));
        assert!(resolved_db.proxy_jump.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
