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
            let line_no = line_idx + 1;
            let (key, val) = split_directive(line).ok_or_else(|| {
                RusmitError::configuration_invalid(format!(
                    "malformed ssh config directive on line {line_no}"
                ))
            })?;

            if key.eq_ignore_ascii_case("Include") {
                if let Some(prev) = current.take() {
                    entries.push(prev);
                }
                Self::collect_included_entries(val, base_dir, visited, depth, &mut entries)?;
                continue;
            }
            if key.eq_ignore_ascii_case("Host") || key.eq_ignore_ascii_case("Match") {
                if let Some(prev) = current.take() {
                    entries.push(prev);
                }
                let host_pattern = if key.eq_ignore_ascii_case("Host") {
                    val.to_string()
                } else {
                    match_criteria_to_host_pattern(val)
                };
                current = Some(SshHostEntry {
                    host_pattern,
                    ..SshHostEntry::default()
                });
                continue;
            }

            let entry = current.get_or_insert_with(|| SshHostEntry {
                host_pattern: "*".to_string(),
                ..SshHostEntry::default()
            });
            apply_entry_directive(entry, key, val, line_no)?;
        }

        if let Some(last) = current {
            entries.push(last);
        }
        Ok(Self { entries })
    }

    fn collect_included_entries(
        val: &str,
        base_dir: &Path,
        visited: &mut HashSet<PathBuf>,
        depth: usize,
        entries: &mut Vec<SshHostEntry>,
    ) -> RusmitResult<()> {
        for pattern in split_ssh_tokens(val) {
            for inc_path in expand_include_paths(&pattern, base_dir)? {
                if inc_path.is_file() {
                    let sub = Self::parse_file_recursive(&inc_path, base_dir, visited, depth + 1)?;
                    entries.extend(sub.entries);
                }
            }
        }
        Ok(())
    }

    pub fn resolve_for_host(&self, alias: &str) -> ResolvedSshHostConfig {
        let mut state = HostResolveTracker::new(alias);
        for entry in &self.entries {
            if matches_host_pattern_list(&entry.host_pattern, alias) {
                state.merge_entry(alias, entry);
            }
        }
        state.resolved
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

fn match_criteria_to_host_pattern(val: &str) -> String {
    let lower = val.to_ascii_lowercase();
    if lower.trim() == "all" {
        "*".to_string()
    } else if let Some(rest) = lower.strip_prefix("host ") {
        rest.trim().to_string()
    } else {
        "!*".to_string()
    }
}

fn apply_entry_directive(
    entry: &mut SshHostEntry,
    key: &str,
    val: &str,
    line_no: usize,
) -> RusmitResult<()> {
    match key.to_ascii_lowercase().as_str() {
        "hostname" => entry.hostname = Some(val.to_string()),
        "user" => entry.user = Some(val.to_string()),
        "port" => {
            let parsed = val.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(|| {
                RusmitError::configuration_invalid(format!(
                    "invalid SSH Port value '{val}' on line {line_no}"
                ))
            })?;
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
            let b = parse_ssh_yes_no(val, key, line_no)?;
            entry.identities_only = b;
            entry.identities_only_set = Some(b);
        }
        "forwardagent" => {
            let b = parse_ssh_yes_no(val, key, line_no)?;
            entry.forward_agent = b;
            entry.forward_agent_set = Some(b);
        }
        "stricthostkeychecking" => {
            entry.strict_host_key_checking = Some(StrictHostKeyChecking::parse(val)?);
        }
        "userknownhostsfile" => entry.user_known_hosts_files.extend(split_ssh_tokens(val)),
        "hashknownhosts" => entry.hash_known_hosts = Some(parse_ssh_yes_no(val, key, line_no)?),
        "verifyhostkeydns" => entry.verify_host_key_dns = Some(VerifyHostKeyDns::parse(val)?),
        "serveraliveinterval" => {
            let secs = val.parse::<u64>().map_err(|_| {
                RusmitError::configuration_invalid(format!(
                    "invalid ServerAliveInterval '{val}' on line {line_no}"
                ))
            })?;
            entry.server_alive_interval_secs = Some(secs);
        }
        "compression" => entry.compression = Some(parse_ssh_yes_no(val, key, line_no)?),
        "pkcs11provider" => entry.pkcs11_provider = Some(val.to_string()),
        "kexalgorithms" => entry.kex_algorithms = parse_algo_list(val),
        "ciphers" => entry.ciphers = parse_algo_list(val),
        "macs" => entry.macs = parse_algo_list(val),
        "hostkeyalgorithms" => entry.host_key_algorithms = parse_algo_list(val),
        _ => {}
    }
    Ok(())
}

#[derive(Default)]
struct HostResolveTracker {
    resolved: ResolvedSshHostConfig,
    seen: HashSet<&'static str>,
}

impl HostResolveTracker {
    fn new(alias: &str) -> Self {
        Self {
            resolved: ResolvedSshHostConfig {
                alias: alias.to_string(),
                hostname: alias.to_string(),
                hash_known_hosts: true,
                ..ResolvedSshHostConfig::default()
            },
            seen: HashSet::new(),
        }
    }

    fn take_slot(&mut self, slot: &'static str) -> bool {
        self.seen.insert(slot)
    }

    fn merge_entry(&mut self, alias: &str, entry: &SshHostEntry) {
        if let Some(ref hn) = entry.hostname {
            if self.take_slot("hostname") {
                self.resolved.hostname = hn.replace("%h", alias);
            }
        }
        if entry.user.is_some() && self.take_slot("user") {
            self.resolved.user.clone_from(&entry.user);
        }
        if entry.port.is_some() && self.take_slot("port") {
            self.resolved.port = entry.port;
        }
        if let Some(ref pj) = entry.proxy_jump {
            if self.take_slot("proxy_jump") {
                self.resolved.proxy_jump = JumpHop::parse_list(pj).unwrap_or_default();
            }
        }
        if let Some(ref pc) = entry.proxy_command {
            if self.take_slot("proxy_command") {
                self.resolved.proxy_command =
                    (!pc.trim().eq_ignore_ascii_case("none")).then(|| pc.clone());
            }
        }
        for id_file in &entry.identity_files {
            let expanded = expand_tilde_path(id_file);
            if !self.resolved.identity_files.contains(&expanded) {
                self.resolved.identity_files.push(expanded);
            }
        }
        self.merge_security_and_transport(entry);
    }

    fn merge_security_and_transport(&mut self, entry: &SshHostEntry) {
        if let Some(b) = entry
            .identities_only_set
            .or(entry.identities_only.then_some(true))
        {
            if self.take_slot("identities_only") {
                self.resolved.identities_only = b;
            }
        }
        if let Some(b) = entry
            .forward_agent_set
            .or(entry.forward_agent.then_some(true))
        {
            if self.take_slot("forward_agent") {
                self.resolved.forward_agent = b;
            }
        }
        if entry.strict_host_key_checking.is_some() && self.take_slot("strict") {
            self.resolved.strict_host_key_checking = entry.strict_host_key_checking;
        }
        if !entry.user_known_hosts_files.is_empty() && self.take_slot("known_hosts") {
            self.resolved.user_known_hosts_files = entry
                .user_known_hosts_files
                .iter()
                .filter(|p| !p.eq_ignore_ascii_case("none"))
                .map(|p| expand_tilde_path(p))
                .collect();
        }
        if let Some(b) = entry.hash_known_hosts {
            if self.take_slot("hash_kh") {
                self.resolved.hash_known_hosts = b;
            }
        }
        if let Some(v) = entry.verify_host_key_dns {
            if self.take_slot("verify_dns") {
                self.resolved.verify_host_key_dns = v;
            }
        }
        if let Some(s) = entry.server_alive_interval_secs {
            if self.take_slot("keepalive") {
                self.resolved.server_alive_interval_secs = (s > 0).then_some(s);
            }
        }
        if let Some(b) = entry.compression {
            if self.take_slot("compression") {
                self.resolved.compression = b;
            }
        }
        if let Some(ref p) = entry.pkcs11_provider {
            if self.take_slot("pkcs11") {
                self.resolved.pkcs11_provider = (!p.trim().eq_ignore_ascii_case("none"))
                    .then(|| expand_tilde_path(p).to_string_lossy().into_owned());
            }
        }
        if !entry.kex_algorithms.is_empty() && self.take_slot("kex") {
            self.resolved
                .kex_algorithms
                .clone_from(&entry.kex_algorithms);
        }
        if !entry.ciphers.is_empty() && self.take_slot("ciphers") {
            self.resolved.ciphers.clone_from(&entry.ciphers);
        }
        if !entry.macs.is_empty() && self.take_slot("macs") {
            self.resolved.macs.clone_from(&entry.macs);
        }
        if !entry.host_key_algorithms.is_empty() && self.take_slot("hostkey") {
            self.resolved
                .host_key_algorithms
                .clone_from(&entry.host_key_algorithms);
        }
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
    use rand::RngCore;
    use rand::rngs::OsRng;
    use rusmit_core::ErrorKind;

    #[test]
    fn jump_hop_strict_dns_glob_tilde_and_default_path_matrix() {
        // Safe non-panicking behavior for home_dir, expand_tilde_path, from_default_path
        let _ = SshConfig::from_default_path();
        if let Some(home) = home_dir() {
            assert_eq!(expand_tilde_path("~"), home);
            assert_eq!(
                expand_tilde_path("~/.ssh/id_ed25519"),
                home.join(".ssh/id_ed25519")
            );
        }
        assert_eq!(
            expand_tilde_path("/etc/ssh/ssh_config"),
            PathBuf::from("/etc/ssh/ssh_config")
        );

        // JumpHop::parse and JumpHop::parse_list matrix (IPv4, IPv6, user, ports, "none", errors)
        assert!(JumpHop::parse_list("none").expect("none list").is_empty());
        let hops = JumpHop::parse_list("test-user@bastion1, [2001:db8::1]:2222, [::1], hop3:2200")
            .expect("valid hop list");
        assert_eq!(hops.len(), 4);
        assert_eq!(hops[0].user.as_deref(), Some("test-user"));
        assert_eq!(hops[0].port, 22);
        assert_eq!(hops[1].host, "2001:db8::1");
        assert_eq!(hops[1].port, 2222);
        assert_eq!(hops[2].port, 22);
        assert_eq!(hops[3].port, 2200);

        for bad_hop in [
            "",
            "  ",
            "@host",
            "[::1",
            "[::1]:bad",
            "[::1]extra",
            "host:0",
            ":22",
        ] {
            assert_eq!(
                JumpHop::parse(bad_hop).unwrap_err().kind,
                ErrorKind::ConfigurationInvalid
            );
        }

        // StrictHostKeyChecking & VerifyHostKeyDns matrix
        assert_eq!(
            StrictHostKeyChecking::parse("yes").unwrap(),
            StrictHostKeyChecking::Yes
        );
        assert_eq!(
            StrictHostKeyChecking::parse("false").unwrap(),
            StrictHostKeyChecking::No
        );
        assert_eq!(
            StrictHostKeyChecking::parse("ask").unwrap(),
            StrictHostKeyChecking::AcceptNew
        );
        assert!(StrictHostKeyChecking::parse("invalid").is_err());

        assert_eq!(
            VerifyHostKeyDns::parse("true").unwrap(),
            VerifyHostKeyDns::Yes
        );
        assert_eq!(
            VerifyHostKeyDns::parse("ask").unwrap(),
            VerifyHostKeyDns::Ask
        );
        assert_eq!(VerifyHostKeyDns::parse("no").unwrap(), VerifyHostKeyDns::No);
        assert!(VerifyHostKeyDns::parse("invalid").is_err());

        // glob_match & matches_host_pattern_list (*, ?, !negation, comma & whitespace lists)
        let glob_cases = [
            ("*.prod.internal", "app.prod.internal", true),
            ("db-?.internal", "db-1.internal", true),
            ("db-?.internal", "db-12.internal", false),
            ("*a*b*", "xxayybzz", true),
        ];
        let mut checked = 0usize;
        for (pat, txt, exp) in &glob_cases {
            assert_eq!(glob_match(pat, txt), *exp);
            checked += 1;
        }
        assert_eq!(checked, glob_cases.len());
        assert!(matches_host_pattern_list(
            "*.prod.*, !db.prod.*",
            "api.prod.local"
        ));
        assert!(!matches_host_pattern_list(
            "*.prod.*, !db.prod.*",
            "db.prod.local"
        ));
    }

    #[test]
    fn proxy_command_expansion_and_directive_validation_matrix() {
        let expanded = SshConfig::expand_proxy_command(
            "ssh -W %h:%p bastion -l %r",
            "app.internal",
            2222,
            "test-user",
        )
        .expect("valid tokens expand");
        assert_eq!(expanded, "ssh -W app.internal:2222 bastion -l test-user");

        let expanded_alias = SshConfig::expand_proxy_command_with_alias(
            "nc -x proxy:3128 %h %p %n %% %z %",
            "10.0.0.5",
            "prod-db",
            22,
            "bob",
        )
        .expect("alias, unknown %z, trailing %");
        assert_eq!(
            expanded_alias,
            "nc -x proxy:3128 10.0.0.5 22 prod-db % %z %"
        );

        assert!(SshConfig::expand_proxy_command("nc %h %p", "app", 0, "u").is_err());
        assert!(SshConfig::expand_proxy_command("nc %h\nrm", "app", 22, "u").is_err());
        for bad_host in [
            "bad;rm",
            "127.0.0.1 -e /bin/sh",
            "host\t--opt",
            "host*glob",
            "host?glob",
            "host[0]",
            "host#c",
            "~root",
        ] {
            let err = SshConfig::expand_proxy_command("nc %h %p", bad_host, 22, "u").unwrap_err();
            assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);
        }

        // Invalid directive shapes fail closed with ConfigurationInvalid
        for bad_cfg in [
            "MalformedSingleToken\n",
            "Host a\n  Port 0\n",
            "Host a\n  Port nope\n",
            "Host a\n  IdentitiesOnly maybe\n",
            "Host a\n  ServerAliveInterval -5\n",
        ] {
            assert_eq!(
                SshConfig::parse(bad_cfg).unwrap_err().kind,
                ErrorKind::ConfigurationInvalid
            );
        }
    }

    #[test]
    fn include_inheritance_match_blocks_and_cycle_guard_matrix() {
        let dir = std::env::temp_dir().join(format!("rusmit_ssh_cfg_{}", OsRng.next_u64()));
        std::fs::create_dir_all(dir.join("conf.d")).expect("create conf.d");
        let inc_file = dir.join("conf.d").join("10-prod.conf");
        std::fs::write(
            &inc_file,
            r#"
# Comment line
Host *.prod.internal !db.prod.internal
    HostName=%h.corp.local # inline comment
    User = "ops"
    Port 2200
    ProxyJump test-user@bastion1:22,bob@bastion2:2222
    IdentityFile ~/.ssh/prod_ed25519
    IdentitiesOnly yes
    ForwardAgent yes
    StrictHostKeyChecking accept-new
    UserKnownHostsFile ~/.ssh/kh_prod none
    HashKnownHosts no
    VerifyHostKeyDNS ask
    ServerAliveInterval 30
    Compression yes
    PKCS11Provider /usr/local/lib/opensc-pkcs11.so
    KexAlgorithms +curve25519-sha256
    Ciphers ^chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
    MACs hmac-sha2-256-etm@openssh.com
    HostKeyAlgorithms ssh-ed25519
"#,
        )
        .expect("write include");

        let main_file = dir.join("config");
        std::fs::write(
            &main_file,
            format!(
                "Include conf.d/*.conf\nInclude {}\nMatch host app.prod.internal\n  IdentityFile ~/.ssh/app_extra\nMatch exec \"false\"\n  User ignored\nMatch all\n  User fallback\n  Port 22\n  ProxyJump none\n  ProxyCommand none\n  PKCS11Provider none\n  ServerAliveInterval 0\n",
                main_file.display()
            ),
        )
        .expect("write main config");

        let cfg = SshConfig::parse_file(&main_file).expect("parse config with cyclic include");
        let app = cfg.resolve_for_host("app.prod.internal");
        assert_eq!(app.hostname, "app.prod.internal.corp.local");
        assert_eq!(app.user.as_deref(), Some("ops"));
        assert_eq!(app.port, Some(2200));
        assert_eq!(app.proxy_jump.len(), 2);
        assert_eq!(app.identity_files.len(), 2);
        assert!(app.identities_only);
        assert!(app.forward_agent);
        assert!(!app.hash_known_hosts);
        assert_eq!(app.user_known_hosts_files.len(), 1);
        assert_eq!(app.verify_host_key_dns, VerifyHostKeyDns::Ask);
        assert_eq!(app.server_alive_interval_secs, Some(30));
        assert!(app.compression);
        assert_eq!(app.kex_algorithms, vec!["curve25519-sha256"]);

        let db = cfg.resolve_for_host("db.prod.internal");
        assert_eq!(db.user.as_deref(), Some("fallback"));
        assert_eq!(db.port, Some(22));
        assert!(db.proxy_jump.is_empty());
        assert_eq!(db.proxy_command, None);
        assert_eq!(db.pkcs11_provider, None);
        assert_eq!(db.server_alive_interval_secs, None);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
