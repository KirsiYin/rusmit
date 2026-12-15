use chrono::{DateTime, Datelike, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use rusmit_core::{EncodingDetector, RusmitError, RusmitResult};
use rusmit_vfs::{FilePermissions, NodeKind, VfsNode, VfsPath};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FtpDialect {
    Mlsx,
    Unix,
    Nt,
    Vms,
    Os400,
    NetWare,
    MacOs,
    VanDyke,
    DiskXtender,
    ConnectEnterprise,
    Nlst,
}

impl FtpDialect {
    pub const ALL: [Self; 11] = [
        Self::Mlsx,
        Self::Unix,
        Self::Nt,
        Self::Vms,
        Self::Os400,
        Self::NetWare,
        Self::MacOs,
        Self::VanDyke,
        Self::DiskXtender,
        Self::ConnectEnterprise,
        Self::Nlst,
    ];

    pub fn all() -> &'static [Self] {
        &Self::ALL
    }

    pub fn id(self) -> &'static str {
        match self {
            Self::Mlsx => "mlsx",
            Self::Unix => "unix",
            Self::Nt => "nt",
            Self::Vms => "vms",
            Self::Os400 => "os400",
            Self::NetWare => "netware",
            Self::MacOs => "macos",
            Self::VanDyke => "vandyke",
            Self::DiskXtender => "diskxtender",
            Self::ConnectEnterprise => "connect_enterprise",
            Self::Nlst => "nlst",
        }
    }
}

pub trait FtpDialectParser: Send + Sync {
    fn dialect(&self) -> FtpDialect;
    fn parse_line(&self, line: &str, base_dir: &VfsPath) -> RusmitResult<Option<VfsNode>>;

    fn parse_lines(&self, lines: &[&str], base_dir: &VfsPath) -> RusmitResult<Vec<VfsNode>> {
        let mut nodes = Vec::new();
        for &line in lines {
            if let Some(node) = self.parse_line(line, base_dir)? {
                nodes.push(node);
            }
        }
        nodes.sort_by(VfsNode::compare_folders_first);
        Ok(nodes)
    }
}

/// Validates a listing entry name against NUL bytes, control chars, and path traversal (`../`).
fn validate_entry_name(name: &str) -> RusmitResult<()> {
    if name.contains('\0') {
        return Err(RusmitError::malformed_response(
            "FTP listing entry name contains NUL byte",
        ));
    }
    if name.chars().any(|c| c.is_control()) {
        return Err(RusmitError::invalid_path(
            "FTP listing entry name contains control characters",
        ));
    }
    if name.is_empty() {
        return Err(RusmitError::malformed_response(
            "FTP listing entry name is empty",
        ));
    }
    if name.starts_with('/') || name.starts_with('\\') {
        return Err(RusmitError::invalid_path(format!(
            "FTP listing entry '{name}' has leading path separator"
        )));
    }
    for seg in name.split(['/', '\\']) {
        if seg == ".." {
            return Err(RusmitError::invalid_path(format!(
                "FTP listing entry '{name}' contains path traversal"
            )));
        }
    }
    if name.contains('/') || name.contains('\\') {
        return Err(RusmitError::invalid_path(format!(
            "FTP listing entry '{name}' contains nested path separator"
        )));
    }
    Ok(())
}

fn check_line_clean(line: &str) -> RusmitResult<&str> {
    if line.contains('\0') {
        return Err(RusmitError::malformed_response(
            "FTP listing line contains NUL byte",
        ));
    }
    Ok(line.trim_end_matches(['\r', '\n']))
}

fn safe_join_entry(base_dir: &VfsPath, raw_name: &str) -> RusmitResult<VfsPath> {
    validate_entry_name(raw_name)?;
    base_dir.join(raw_name)
}

fn is_dot_entry(name: &str) -> bool {
    name == "." || name == ".."
}

fn month_name_to_num(token: &str) -> Option<u32> {
    let clean = token.trim().trim_end_matches('.').to_ascii_lowercase();
    match clean.as_str() {
        "jan" | "january" | "janv" | "janvier" => Some(1),
        "feb" | "february" | "fevr" | "févr" | "fév" | "fevrier" | "février" => Some(2),
        "mar" | "march" | "mars" => Some(3),
        "apr" | "april" | "avr" | "avril" => Some(4),
        "may" | "mai" => Some(5),
        "jun" | "june" | "juin" => Some(6),
        "jul" | "july" | "juil" | "juillet" => Some(7),
        "aug" | "august" | "aout" | "août" => Some(8),
        "sep" | "sept" | "september" | "septembre" => Some(9),
        "oct" | "october" | "octobre" => Some(10),
        "nov" | "november" | "novembre" => Some(11),
        "dec" | "december" | "decembre" | "déc" | "décembre" => Some(12),
        _ => None,
    }
}

fn pivot_two_digit_year(yy: i32) -> i32 {
    if yy < 70 { 2000 + yy } else { 1900 + yy }
}

fn infer_year_for_month_day(month: u32, day: u32) -> i32 {
    let now = Utc::now().date_naive();
    let candidate = NaiveDate::from_ymd_opt(now.year(), month, day);
    match candidate {
        Some(d) if d > now + chrono::Duration::days(1) => now.year() - 1,
        Some(_) => now.year(),
        None => now.year(),
    }
}

fn make_utc_datetime(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<DateTime<Utc>> {
    let date = NaiveDate::from_ymd_opt(year, month, day)?;
    let time = NaiveTime::from_hms_opt(hour, minute, second)?;
    Some(Utc.from_utc_datetime(&NaiveDateTime::new(date, time)))
}

fn parse_hh_mm_or_ss(token: &str) -> Option<(u32, u32, u32)> {
    let parts: Vec<&str> = token.split(':').collect();
    match parts.as_slice() {
        [hh, mm] => {
            let h: u32 = hh.parse().ok()?;
            let m: u32 = mm.parse().ok()?;
            if h < 24 && m < 60 {
                Some((h, m, 0))
            } else {
                None
            }
        }
        [hh, mm, ss] => {
            let h: u32 = hh.parse().ok()?;
            let m: u32 = mm.parse().ok()?;
            let s: u32 = ss.parse().ok()?;
            if h < 24 && m < 60 && s < 60 {
                Some((h, m, s))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn parse_unix_mode_string(mode_str: &str) -> Option<(NodeKind, u32)> {
    let chars: Vec<char> = mode_str.chars().collect();
    if chars.len() < 10 {
        return None;
    }
    let kind = match chars[0] {
        'd' => NodeKind::Folder,
        'l' => NodeKind::Alias,
        '-' | 'b' | 'c' | 'p' | 's' | 'D' => NodeKind::File,
        _ => return None,
    };
    let valid_perm_char = |c: char| matches!(c, 'r' | 'w' | 'x' | '-' | 's' | 'S' | 't' | 'T');
    if !chars[1..10].iter().copied().all(valid_perm_char) {
        return None;
    }
    let mut mode = 0u32;
    if chars[1] == 'r' {
        mode |= 0o400;
    }
    if chars[2] == 'w' {
        mode |= 0o200;
    }
    match chars[3] {
        'x' => mode |= 0o100,
        's' => mode |= 0o4100,
        'S' => mode |= 0o4000,
        _ => {}
    }
    if chars[4] == 'r' {
        mode |= 0o040;
    }
    if chars[5] == 'w' {
        mode |= 0o020;
    }
    match chars[6] {
        'x' => mode |= 0o010,
        's' => mode |= 0o2010,
        'S' => mode |= 0o2000,
        _ => {}
    }
    if chars[7] == 'r' {
        mode |= 0o004;
    }
    if chars[8] == 'w' {
        mode |= 0o002;
    }
    match chars[9] {
        'x' => mode |= 0o001,
        't' => mode |= 0o1001,
        'T' => mode |= 0o1000,
        _ => {}
    }
    Some((kind, mode))
}

#[derive(Debug, Clone, Copy)]
struct TokenSpan<'a> {
    text: &'a str,
    start: usize,
    end: usize,
}

fn tokenize_with_spans(line: &str) -> Vec<TokenSpan<'_>> {
    let mut tokens = Vec::new();
    let mut start: Option<usize> = None;
    for (idx, ch) in line.char_indices() {
        if ch.is_ascii_whitespace() {
            if let Some(s) = start.take() {
                tokens.push(TokenSpan {
                    text: &line[s..idx],
                    start: s,
                    end: idx,
                });
            }
        } else if start.is_none() {
            start = Some(idx);
        }
    }
    if let Some(s) = start {
        tokens.push(TokenSpan {
            text: &line[s..],
            start: s,
            end: line.len(),
        });
    }
    tokens
}

fn extract_trailing_name<'a>(line: &'a str, last_meta_token: &TokenSpan<'_>) -> Option<&'a str> {
    let rest = line.get(last_meta_token.end..)?;
    if let Some(stripped) = rest.strip_prefix(' ') {
        let trimmed_end = stripped.trim_end_matches(['\r', '\n']);
        if trimmed_end.is_empty() {
            None
        } else {
            Some(trimmed_end)
        }
    } else {
        let trimmed = rest.trim_start();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    }
}

fn extract_trailing_name_trimmed<'a>(
    line: &'a str,
    last_meta_token: &TokenSpan<'_>,
) -> Option<&'a str> {
    let rest = line.get(last_meta_token.end..)?;
    let trimmed = rest.trim_start().trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn parse_japanese_date_tokens(
    tokens: &[TokenSpan<'_>],
    idx: usize,
) -> Option<(usize, DateTime<Utc>)> {
    let t0 = tokens.get(idx)?.text;
    if let Some(year_str) = t0.strip_suffix('年') {
        let year: i32 = year_str.parse().ok()?;
        let month: u32 = tokens.get(idx + 1)?.text.strip_suffix('月')?.parse().ok()?;
        let day: u32 = tokens.get(idx + 2)?.text.strip_suffix('日')?.parse().ok()?;
        if let Some(t3) = tokens.get(idx + 3) {
            if let Some((h, m, s)) = parse_hh_mm_or_ss(t3.text) {
                let dt = make_utc_datetime(year, month, day, h, m, s)?;
                return Some((idx + 4, dt));
            }
        }
        let dt = make_utc_datetime(year, month, day, 0, 0, 0)?;
        return Some((idx + 3, dt));
    }
    if let Some(month_str) = t0.strip_suffix('月') {
        let month: u32 = month_str.parse().ok()?;
        let day: u32 = tokens.get(idx + 1)?.text.strip_suffix('日')?.parse().ok()?;
        let t2 = tokens.get(idx + 2)?.text;
        if let Some((h, m, s)) = parse_hh_mm_or_ss(t2) {
            let year = infer_year_for_month_day(month, day);
            let dt = make_utc_datetime(year, month, day, h, m, s)?;
            return Some((idx + 3, dt));
        }
        if let Ok(year) = t2.trim_end_matches('年').parse::<i32>() {
            let dt = make_utc_datetime(year, month, day, 0, 0, 0)?;
            return Some((idx + 3, dt));
        }
    }
    None
}

fn parse_iso_or_us_date_tokens(
    tokens: &[TokenSpan<'_>],
    idx: usize,
) -> Option<(usize, DateTime<Utc>)> {
    let d_str = tokens.get(idx)?.text;
    let sep = if d_str.contains('-') {
        '-'
    } else if d_str.contains('/') {
        '/'
    } else {
        return None;
    };
    let parts: Vec<&str> = d_str.split(sep).collect();
    if parts.len() != 3 {
        return None;
    }
    let (year, month, day) = if parts[0].len() == 4 {
        (
            parts[0].parse::<i32>().ok()?,
            parts[1].parse::<u32>().ok()?,
            parts[2].parse::<u32>().ok()?,
        )
    } else if parts[2].len() == 4 {
        (
            parts[2].parse::<i32>().ok()?,
            parts[0].parse::<u32>().ok()?,
            parts[1].parse::<u32>().ok()?,
        )
    } else {
        let yy = parts[2].parse::<i32>().ok()?;
        (
            pivot_two_digit_year(yy),
            parts[0].parse::<u32>().ok()?,
            parts[1].parse::<u32>().ok()?,
        )
    };
    let t1 = tokens.get(idx + 1)?;
    if let Some((h, m, s)) = parse_hh_mm_or_ss(t1.text) {
        let dt = make_utc_datetime(year, month, day, h, m, s)?;
        return Some((idx + 2, dt));
    }
    let dt = make_utc_datetime(year, month, day, 0, 0, 0)?;
    Some((idx + 1, dt))
}

/// Parses standard `MMM DD (HH:MM|YYYY)`, `DD MMM (HH:MM|YYYY)`, ISO, or Japanese date
/// starting at `idx`. Returns `(next_token_idx_after_date, DateTime<Utc>)`.
fn parse_flexible_date_tokens(
    tokens: &[TokenSpan<'_>],
    idx: usize,
) -> Option<(usize, DateTime<Utc>)> {
    if let Some(res) = parse_japanese_date_tokens(tokens, idx) {
        return Some(res);
    }
    if let Some(res) = parse_iso_or_us_date_tokens(tokens, idx) {
        return Some(res);
    }

    let t0 = tokens.get(idx)?.text;
    let t1 = tokens.get(idx + 1)?.text;
    let t2 = tokens.get(idx + 2)?.text;

    let (month, day) = if let Some(m) = month_name_to_num(t0) {
        let d: u32 = t1.parse().ok()?;
        (m, d)
    } else {
        let m = month_name_to_num(t1)?;
        let d: u32 = t0.parse().ok()?;
        (m, d)
    };

    if !(1..=31).contains(&day) {
        return None;
    }

    if let Some((h, m, s)) = parse_hh_mm_or_ss(t2) {
        let year = infer_year_for_month_day(month, day);
        let dt = make_utc_datetime(year, month, day, h, m, s)?;
        return Some((idx + 3, dt));
    }

    if t2.len() == 4 {
        if let Ok(year) = t2.parse::<i32>() {
            let dt = make_utc_datetime(year, month, day, 0, 0, 0)?;
            return Some((idx + 3, dt));
        }
    }

    None
}

fn parse_mlsx_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    let base = raw.split('.').next().unwrap_or(raw).trim();
    if base.len() < 14 {
        return None;
    }
    let year: i32 = base.get(0..4)?.parse().ok()?;
    let month: u32 = base.get(4..6)?.parse().ok()?;
    let day: u32 = base.get(6..8)?.parse().ok()?;
    let hour: u32 = base.get(8..10)?.parse().ok()?;
    let minute: u32 = base.get(10..12)?.parse().ok()?;
    let second: u32 = base.get(12..14)?.parse().ok()?;
    make_utc_datetime(year, month, day, hour, minute, second)
}

struct UnixNodeMeta {
    kind: NodeKind,
    mode: u32,
    owner: Option<String>,
    group: Option<String>,
    size_bytes: u64,
    modified_at: Option<DateTime<Utc>>,
}

fn build_unix_node(
    meta: UnixNodeMeta,
    raw_name: &str,
    base_dir: &VfsPath,
) -> RusmitResult<Option<VfsNode>> {
    let (name, symlink_target) = if meta.kind == NodeKind::Alias {
        if let Some((link, target)) = raw_name.split_once(" -> ") {
            (link.trim(), Some(target.trim().to_string()))
        } else {
            (raw_name.trim(), None)
        }
    } else {
        (raw_name.trim(), None)
    };

    if is_dot_entry(name) {
        return Ok(None);
    }

    let path = safe_join_entry(base_dir, name)?;
    let mut node = VfsNode::new(name, path, meta.kind, meta.size_bytes);
    node.modified_at = meta.modified_at;
    node.permissions = FilePermissions {
        mode: Some(meta.mode),
        uid: None,
        gid: None,
        owner: meta.owner,
        group: meta.group,
        s3_acl: None,
    };
    node.symlink_target = symlink_target;
    Ok(Some(node))
}

// -----------------------------------------------------------------------------
// 1. MlsxParser (RFC 3659 MLSD / MLST)
// -----------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Copy)]
pub struct MlsxParser;

impl MlsxParser {
    pub fn parse_mlst_fact_line(
        &self,
        line: &str,
        base_dir: &VfsPath,
    ) -> RusmitResult<Option<VfsNode>> {
        self.parse_line(line, base_dir)
    }
}

#[derive(Default)]
struct MlsxFactAcc {
    skip_entry: bool,
    kind: Option<NodeKind>,
    size_bytes: u64,
    modified_at: Option<DateTime<Utc>>,
    perms: FilePermissions,
    symlink_target: Option<String>,
    unique_id: Option<String>,
}

fn apply_mlsx_fact(acc: &mut MlsxFactAcc, key: &str, val: &str) -> RusmitResult<()> {
    match key {
        "type" => {
            let lower_val = val.to_ascii_lowercase();
            if lower_val == "cdir" || lower_val == "pdir" {
                acc.skip_entry = true;
            } else if lower_val == "dir" {
                acc.kind = Some(NodeKind::Folder);
            } else if lower_val == "file" {
                acc.kind = Some(NodeKind::File);
            } else if let Some(rest) = lower_val.strip_prefix("os.unix=slink") {
                acc.kind = Some(NodeKind::Alias);
                if let Some(target) = val.get("os.unix=slink:".len()..).filter(|t| !t.is_empty()) {
                    acc.symlink_target = Some(target.to_string());
                } else if let Some(t) = rest.strip_prefix(':').filter(|t| !t.is_empty()) {
                    acc.symlink_target = Some(t.to_string());
                }
            } else if lower_val == "slink" {
                acc.kind = Some(NodeKind::Alias);
            }
        }
        "size" => {
            acc.size_bytes = val.parse::<u64>().map_err(|_| {
                RusmitError::malformed_response(format!("invalid MLSx size '{val}'"))
            })?;
        }
        "modify" => acc.modified_at = parse_mlsx_timestamp(val),
        "unix.mode" => acc.perms.mode = u32::from_str_radix(val, 8).ok(),
        "unix.uid" => acc.perms.uid = val.parse::<u32>().ok(),
        "unix.gid" => acc.perms.gid = val.parse::<u32>().ok(),
        "unix.owner" | "unix.ownername" => acc.perms.owner = Some(val.to_string()),
        "unix.group" | "unix.groupname" => acc.perms.group = Some(val.to_string()),
        "unix.slink" => {
            acc.kind = Some(NodeKind::Alias);
            acc.symlink_target = Some(val.to_string());
        }
        "unique" => acc.unique_id = Some(val.to_string()),
        _ => {}
    }
    Ok(())
}

impl FtpDialectParser for MlsxParser {
    fn dialect(&self) -> FtpDialect {
        FtpDialect::Mlsx
    }

    fn parse_line(&self, line: &str, base_dir: &VfsPath) -> RusmitResult<Option<VfsNode>> {
        let clean = check_line_clean(line)?;
        if clean.trim().is_empty() {
            return Ok(None);
        }

        let (facts_part, raw_name) = clean.split_once(' ').ok_or_else(|| {
            RusmitError::malformed_response("MLSx line missing facts/filename space separator")
        })?;
        if !facts_part.contains(';') || !facts_part.contains('=') {
            return Err(RusmitError::malformed_response(
                "MLSx line missing semicolon-delimited facts",
            ));
        }

        let name = raw_name.trim_end_matches(['\r', '\n']);
        if is_dot_entry(name) {
            return Ok(None);
        }

        let mut acc = MlsxFactAcc::default();
        for fact in facts_part
            .split(';')
            .map(str::trim)
            .filter(|f| !f.is_empty())
        {
            let Some((k, v)) = fact.split_once('=') else {
                return Err(RusmitError::malformed_response(format!(
                    "invalid MLSx fact token '{fact}'"
                )));
            };
            apply_mlsx_fact(&mut acc, &k.trim().to_ascii_lowercase(), v.trim())?;
            if acc.skip_entry {
                return Ok(None);
            }
        }

        let kind = acc.kind.unwrap_or(NodeKind::File);
        let path = safe_join_entry(base_dir, name)?;
        let mut node = VfsNode::new(name, path, kind, acc.size_bytes);
        node.modified_at = acc.modified_at;
        if acc.perms.mode.is_none() {
            acc.perms.mode = Some(if kind == NodeKind::Folder {
                0o755
            } else {
                0o644
            });
        }
        node.permissions = acc.perms;
        node.symlink_target = acc.symlink_target;
        if let Some(uid_str) = acc.unique_id {
            node.extended_attributes
                .insert("unique".to_string(), uid_str);
        }
        Ok(Some(node))
    }
}

// -----------------------------------------------------------------------------
// 2. UnixParser
// -----------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Copy)]
pub struct UnixParser;

impl FtpDialectParser for UnixParser {
    fn dialect(&self) -> FtpDialect {
        FtpDialect::Unix
    }

    fn parse_line(&self, line: &str, base_dir: &VfsPath) -> RusmitResult<Option<VfsNode>> {
        let clean = check_line_clean(line)?;
        let trimmed = clean.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("total ") && lower[6..].trim().chars().all(|c| c.is_ascii_digit()) {
            return Ok(None);
        }

        let tokens = tokenize_with_spans(clean);
        if tokens.len() < 6 {
            return Err(RusmitError::malformed_response(
                "UNIX listing line has too few fields",
            ));
        }

        let (kind, mode) = parse_unix_mode_string(tokens[0].text).ok_or_else(|| {
            RusmitError::malformed_response(format!("invalid UNIX mode token '{}'", tokens[0].text))
        })?;

        // Find `<size> <date>` window starting from token index 2 (or 1 if link count omitted).
        let mut idx = 1usize;
        if tokens[idx].text.parse::<u64>().is_ok() {
            // Usually link count, unless only 1 column before size. Check if there's an owner.
            if tokens.len() > 6 && tokens[idx + 1].text.parse::<u64>().is_err() {
                idx += 1;
            }
        }

        let mut parsed: Option<(usize, usize, DateTime<Utc>)> = None;
        for date_start in (idx + 2)..tokens.len() {
            if tokens[date_start - 1].text.parse::<u64>().is_ok() {
                if let Some((after_date, dt)) = parse_flexible_date_tokens(&tokens, date_start) {
                    if after_date < tokens.len() {
                        parsed = Some((date_start - 1, after_date, dt));
                        break;
                    }
                }
            }
        }

        let (size_idx, after_date, dt) = parsed.ok_or_else(|| {
            RusmitError::malformed_response("UNIX listing line missing size or date")
        })?;

        let size_bytes: u64 = tokens[size_idx]
            .text
            .parse()
            .map_err(|_| RusmitError::malformed_response("invalid UNIX size field"))?;

        let meta_col_count = size_idx - idx;
        let owner = if meta_col_count >= 1 {
            Some(tokens[idx].text.to_string())
        } else {
            None
        };
        let group = if meta_col_count >= 2 {
            Some(tokens[idx + 1].text.to_string())
        } else {
            None
        };

        let raw_name = extract_trailing_name(clean, &tokens[after_date - 1])
            .ok_or_else(|| RusmitError::malformed_response("UNIX listing line missing filename"))?;

        build_unix_node(
            UnixNodeMeta {
                kind,
                mode,
                owner,
                group,
                size_bytes,
                modified_at: Some(dt),
            },
            raw_name,
            base_dir,
        )
    }
}

// -----------------------------------------------------------------------------
// 3. NtParser (Windows / IIS)
// -----------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Copy)]
pub struct NtParser;

fn parse_nt_time(token: &str) -> Option<(u32, u32, u32)> {
    let upper = token.to_ascii_uppercase();
    if let Some(body) = upper.strip_suffix("AM") {
        let (h, m, s) = parse_hh_mm_or_ss(body)?;
        let hour = if h == 12 { 0 } else { h };
        return Some((hour, m, s));
    }
    if let Some(body) = upper.strip_suffix("PM") {
        let (h, m, s) = parse_hh_mm_or_ss(body)?;
        let hour = if h == 12 { 12 } else { h + 12 };
        return Some((hour, m, s));
    }
    parse_hh_mm_or_ss(token)
}

impl FtpDialectParser for NtParser {
    fn dialect(&self) -> FtpDialect {
        FtpDialect::Nt
    }

    fn parse_line(&self, line: &str, base_dir: &VfsPath) -> RusmitResult<Option<VfsNode>> {
        let clean = check_line_clean(line)?;
        let trimmed = clean.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }

        // Fall back to UnixParser if Windows server outputs UNIX-style lines.
        if let Some(first) = trimmed.split_whitespace().next() {
            if parse_unix_mode_string(first).is_some() {
                return UnixParser.parse_line(clean, base_dir);
            }
        }

        let tokens = tokenize_with_spans(clean);
        if tokens.len() < 4 {
            return Err(RusmitError::malformed_response(
                "NT listing line has too few fields",
            ));
        }

        let date_parts: Vec<&str> = tokens[0].text.split('-').collect();
        if date_parts.len() != 3 {
            return Err(RusmitError::malformed_response(format!(
                "invalid NT date '{}'",
                tokens[0].text
            )));
        }
        let month: u32 = date_parts[0]
            .parse()
            .map_err(|_| RusmitError::malformed_response("invalid NT month"))?;
        let day: u32 = date_parts[1]
            .parse()
            .map_err(|_| RusmitError::malformed_response("invalid NT day"))?;
        let raw_year: i32 = date_parts[2]
            .parse()
            .map_err(|_| RusmitError::malformed_response("invalid NT year"))?;
        let year = if date_parts[2].len() <= 2 {
            pivot_two_digit_year(raw_year)
        } else {
            raw_year
        };

        let (hour, minute, second) = parse_nt_time(tokens[1].text).ok_or_else(|| {
            RusmitError::malformed_response(format!("invalid NT time '{}'", tokens[1].text))
        })?;
        let modified_at = make_utc_datetime(year, month, day, hour, minute, second);

        let (kind, size_bytes) = if tokens[2].text.eq_ignore_ascii_case("<DIR>") {
            (NodeKind::Folder, 0)
        } else {
            let sz = tokens[2].text.parse::<u64>().map_err(|_| {
                RusmitError::malformed_response(format!(
                    "invalid NT size/dir token '{}'",
                    tokens[2].text
                ))
            })?;
            (NodeKind::File, sz)
        };

        let name = extract_trailing_name_trimmed(clean, &tokens[2])
            .ok_or_else(|| RusmitError::malformed_response("NT listing line missing filename"))?;
        if is_dot_entry(name) {
            return Ok(None);
        }

        let path = safe_join_entry(base_dir, name)?;
        let mut node = VfsNode::new(name, path, kind, size_bytes);
        node.modified_at = modified_at;
        node.permissions.mode = Some(if kind == NodeKind::Folder {
            0o755
        } else {
            0o644
        });
        Ok(Some(node))
    }
}

// -----------------------------------------------------------------------------
// 4. VmsParser (OpenVMS multiline & single-line)
// -----------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Copy)]
pub struct VmsParser;

fn parse_vms_prot_group(s: &str) -> u32 {
    let mut bits = 0u32;
    let upper = s.to_ascii_uppercase();
    if upper.contains('R') {
        bits |= 4;
    }
    if upper.contains('W') || upper.contains('D') {
        bits |= 2;
    }
    if upper.contains('E') {
        bits |= 1;
    }
    bits
}

fn parse_vms_prot(token: &str) -> Option<u32> {
    let inner = token.strip_prefix('(')?.strip_suffix(')')?;
    let parts: Vec<&str> = inner.split(',').collect();
    if parts.len() != 4 {
        return None;
    }
    let owner = parse_vms_prot_group(parts[1]);
    let group = parse_vms_prot_group(parts[2]);
    let world = parse_vms_prot_group(parts[3]);
    Some((owner << 6) | (group << 3) | world)
}

fn parse_vms_date(date_tok: &str, time_tok: Option<&str>) -> Option<DateTime<Utc>> {
    let parts: Vec<&str> = date_tok.split('-').collect();
    if parts.len() != 3 {
        return None;
    }
    let day: u32 = parts[0].parse().ok()?;
    let month = month_name_to_num(parts[1])?;
    let year: i32 = parts[2].parse().ok()?;
    let (h, m, s) = time_tok.and_then(parse_hh_mm_or_ss).unwrap_or((0, 0, 0));
    make_utc_datetime(year, month, day, h, m, s)
}

fn is_vms_header_or_footer(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("directory ") || lower.starts_with("total of ")
}

fn is_vms_name_only_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || line.starts_with(char::is_whitespace)
        || is_vms_header_or_footer(trimmed)
    {
        return false;
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    parts.len() == 1 && parts[0].contains(';')
}

impl FtpDialectParser for VmsParser {
    fn dialect(&self) -> FtpDialect {
        FtpDialect::Vms
    }

    fn parse_line(&self, line: &str, base_dir: &VfsPath) -> RusmitResult<Option<VfsNode>> {
        let clean = check_line_clean(line)?;
        let trimmed = clean.trim();
        if trimmed.is_empty() || is_vms_header_or_footer(trimmed) {
            return Ok(None);
        }

        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.is_empty() {
            return Ok(None);
        }
        let raw_ident = tokens[0];
        let (base_ident, _ver) = raw_ident.split_once(';').ok_or_else(|| {
            RusmitError::malformed_response(format!("VMS entry '{raw_ident}' missing ';version'"))
        })?;

        let (kind, clean_name) = if let Some(stripped) = base_ident
            .strip_suffix(".DIR")
            .or_else(|| base_ident.strip_suffix(".dir"))
        {
            if stripped.is_empty() {
                (NodeKind::Folder, base_ident)
            } else {
                (NodeKind::Folder, stripped)
            }
        } else {
            (NodeKind::File, base_ident)
        };

        if is_dot_entry(clean_name) {
            return Ok(None);
        }

        let mut size_bytes = 0u64;
        let mut modified_at = None;
        let mut perms = FilePermissions {
            mode: Some(if kind == NodeKind::Folder {
                0o755
            } else {
                0o644
            }),
            ..FilePermissions::default()
        };

        let mut i = 1usize;
        if let Some(&blk_tok) = tokens.get(i) {
            let used_str = blk_tok.split('/').next().unwrap_or(blk_tok);
            if let Ok(blocks) = used_str.parse::<u64>() {
                size_bytes = blocks.saturating_mul(512);
                i += 1;
            }
        }

        while i < tokens.len() {
            let tok = tokens[i];
            if modified_at.is_none() && tok.contains('-') {
                let next_time = tokens.get(i + 1).copied();
                if let Some(dt) = parse_vms_date(tok, next_time) {
                    modified_at = Some(dt);
                    i += if next_time.and_then(parse_hh_mm_or_ss).is_some() {
                        2
                    } else {
                        1
                    };
                    continue;
                }
            }
            if tok.starts_with('[') && tok.ends_with(']') {
                let inner = &tok[1..tok.len() - 1];
                if let Some((grp, own)) = inner.split_once(',') {
                    perms.group = Some(grp.trim().to_string());
                    perms.owner = Some(own.trim().to_string());
                } else if !inner.is_empty() {
                    perms.owner = Some(inner.trim().to_string());
                }
            } else if tok.starts_with('(') && tok.ends_with(')') {
                if let Some(m) = parse_vms_prot(tok) {
                    perms.mode = Some(m);
                }
            }
            i += 1;
        }

        let path = safe_join_entry(base_dir, clean_name)?;
        let mut node = VfsNode::new(clean_name, path, kind, size_bytes);
        node.modified_at = modified_at;
        node.permissions = perms;
        Ok(Some(node))
    }

    fn parse_lines(&self, lines: &[&str], base_dir: &VfsPath) -> RusmitResult<Vec<VfsNode>> {
        let mut joined: Vec<String> = Vec::with_capacity(lines.len());
        let mut idx = 0usize;
        while idx < lines.len() {
            let clean = check_line_clean(lines[idx])?;
            if is_vms_name_only_line(clean) {
                if let Some(&next_raw) = lines.get(idx + 1) {
                    let next_clean = check_line_clean(next_raw)?;
                    if next_clean.starts_with(char::is_whitespace) && !next_clean.trim().is_empty()
                    {
                        joined.push(format!("{} {}", clean.trim(), next_clean.trim()));
                        idx += 2;
                        continue;
                    }
                }
            }
            joined.push(clean.to_string());
            idx += 1;
        }

        let mut nodes = Vec::new();
        for entry in &joined {
            if let Some(node) = self.parse_line(entry, base_dir)? {
                nodes.push(node);
            }
        }
        nodes.sort_by(VfsNode::compare_folders_first);
        Ok(nodes)
    }
}

// -----------------------------------------------------------------------------
// 5. Os400Parser (IBM i / AS/400)
// -----------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Copy)]
pub struct Os400Parser;

fn parse_os400_date_token(tok: &str, next_tok: Option<&str>) -> Option<DateTime<Utc>> {
    let parts: Vec<&str> = tok.split('/').collect();
    if parts.len() != 3 {
        return None;
    }
    let (year, month, day) = if parts[0].len() == 4 {
        (
            parts[0].parse::<i32>().ok()?,
            parts[1].parse::<u32>().ok()?,
            parts[2].parse::<u32>().ok()?,
        )
    } else {
        let raw_y = parts[2].parse::<i32>().ok()?;
        let yy = if parts[2].len() <= 2 {
            pivot_two_digit_year(raw_y)
        } else {
            raw_y
        };
        (
            yy,
            parts[0].parse::<u32>().ok()?,
            parts[1].parse::<u32>().ok()?,
        )
    };
    let time = next_tok.and_then(parse_hh_mm_or_ss).unwrap_or((0, 0, 0));
    make_utc_datetime(year, month, day, time.0, time.1, time.2)
}

impl FtpDialectParser for Os400Parser {
    fn dialect(&self) -> FtpDialect {
        FtpDialect::Os400
    }

    fn parse_line(&self, line: &str, base_dir: &VfsPath) -> RusmitResult<Option<VfsNode>> {
        let clean = check_line_clean(line)?;
        if clean.trim().is_empty() {
            return Ok(None);
        }

        let tokens = tokenize_with_spans(clean);
        let type_idx = tokens
            .iter()
            .position(|t| t.text.starts_with('*'))
            .ok_or_else(|| {
                RusmitError::malformed_response("OS/400 listing line missing *TYPE marker")
            })?;

        if type_idx + 1 >= tokens.len() {
            return Err(RusmitError::malformed_response(
                "OS/400 listing line missing entry name",
            ));
        }

        let obj_type = tokens[type_idx].text.to_ascii_uppercase();
        let kind = if matches!(obj_type.as_str(), "*DIR" | "*LIB" | "*FLR") {
            NodeKind::Folder
        } else {
            NodeKind::File
        };

        let owner = tokens.first().map(|t| t.text.to_string());
        let mut size_bytes = 0u64;
        let mut modified_at = None;

        for idx in 1..type_idx {
            let tok = tokens[idx].text;
            if let Ok(sz) = tok.parse::<u64>() {
                size_bytes = sz;
            } else if tok.contains('/') {
                let next_tok = tokens
                    .get(idx + 1)
                    .filter(|t| t.start < tokens[type_idx].start)
                    .map(|t| t.text);
                modified_at = parse_os400_date_token(tok, next_tok);
            }
        }

        let raw_name =
            extract_trailing_name_trimmed(clean, &tokens[type_idx]).ok_or_else(|| {
                RusmitError::malformed_response("OS/400 listing line missing entry name")
            })?;
        let name = if kind == NodeKind::Folder {
            raw_name.trim_end_matches('/')
        } else {
            raw_name
        };

        if is_dot_entry(name) {
            return Ok(None);
        }

        let path = safe_join_entry(base_dir, name)?;
        let mut node = VfsNode::new(name, path, kind, size_bytes);
        node.modified_at = modified_at;
        node.permissions.owner = owner;
        node.permissions.mode = Some(if kind == NodeKind::Folder {
            0o755
        } else {
            0o644
        });
        Ok(Some(node))
    }
}

// -----------------------------------------------------------------------------
// 6. NetWareParser (Novell NetWare)
// -----------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Copy)]
pub struct NetWareParser;

fn parse_netware_perms(bracketed: &str, is_dir: bool) -> Option<u32> {
    let inner = bracketed.strip_prefix('[')?.strip_suffix(']')?;
    let upper = inner.to_ascii_uppercase();
    let mut mode = 0u32;
    if upper.contains('R') {
        mode |= 0o444;
    }
    if upper.contains('W') || upper.contains('C') || upper.contains('E') || upper.contains('M') {
        mode |= 0o200;
    }
    if is_dir {
        mode |= 0o111;
    }
    Some(mode)
}

fn consume_netware_perm_tokens(
    tokens: &[TokenSpan<'_>],
    is_dir: bool,
) -> RusmitResult<(usize, u32)> {
    let mut idx = 1usize;
    if tokens[idx].text.starts_with('[') && tokens[idx].text.ends_with(']') {
        let m = parse_netware_perms(tokens[idx].text, is_dir)
            .ok_or_else(|| RusmitError::malformed_response("invalid NetWare permissions"))?;
        return Ok((idx + 1, m));
    }
    if !tokens[idx].text.starts_with('[') {
        return Err(RusmitError::malformed_response(
            "NetWare listing missing permissions bracket",
        ));
    }
    let mut combined = String::new();
    let mut found_end = false;
    while idx < tokens.len() {
        combined.push_str(tokens[idx].text);
        if tokens[idx].text.ends_with(']') {
            idx += 1;
            found_end = true;
            break;
        }
        idx += 1;
    }
    if !found_end {
        return Err(RusmitError::malformed_response(
            "unterminated NetWare permissions bracket",
        ));
    }
    let default_mode = if is_dir { 0o755 } else { 0o644 };
    Ok((
        idx,
        parse_netware_perms(&combined, is_dir).unwrap_or(default_mode),
    ))
}

fn find_size_and_date_anchor(
    tokens: &[TokenSpan<'_>],
    min_date_start: usize,
) -> Option<(usize, usize, DateTime<Utc>)> {
    for date_start in min_date_start..tokens.len() {
        if tokens[date_start - 1].text.parse::<u64>().is_ok()
            && let Some((after_date, dt)) = parse_flexible_date_tokens(tokens, date_start)
            && after_date < tokens.len()
        {
            return Some((date_start - 1, after_date, dt));
        }
    }
    None
}

impl FtpDialectParser for NetWareParser {
    fn dialect(&self) -> FtpDialect {
        FtpDialect::NetWare
    }

    fn parse_line(&self, line: &str, base_dir: &VfsPath) -> RusmitResult<Option<VfsNode>> {
        let clean = check_line_clean(line)?;
        let trimmed = clean.trim();
        if trimmed.is_empty() || trimmed.to_ascii_lowercase().starts_with("total ") {
            return Ok(None);
        }

        let tokens = tokenize_with_spans(clean);
        if tokens.len() < 7 {
            return Err(RusmitError::malformed_response(
                "NetWare listing line has too few fields",
            ));
        }

        let kind = match tokens[0].text {
            "d" | "D" => NodeKind::Folder,
            "-" | "f" | "F" => NodeKind::File,
            other => {
                return Err(RusmitError::malformed_response(format!(
                    "invalid NetWare type token '{other}'"
                )));
            }
        };

        let (mut idx, mode) = consume_netware_perm_tokens(&tokens, kind == NodeKind::Folder)?;
        if idx + 4 >= tokens.len() {
            return Err(RusmitError::malformed_response(
                "NetWare listing line truncated after permissions",
            ));
        }

        let owner = Some(tokens[idx].text.to_string());
        idx += 1;
        let size_bytes: u64 = tokens[idx].text.parse().map_err(|_| {
            RusmitError::malformed_response(format!("invalid NetWare size '{}'", tokens[idx].text))
        })?;
        idx += 1;

        let (after_date, modified_at) = parse_flexible_date_tokens(&tokens, idx)
            .ok_or_else(|| RusmitError::malformed_response("NetWare listing missing valid date"))?;

        let raw_name = extract_trailing_name(clean, &tokens[after_date - 1])
            .ok_or_else(|| RusmitError::malformed_response("NetWare listing missing filename"))?;
        if is_dot_entry(raw_name) {
            return Ok(None);
        }

        let path = safe_join_entry(base_dir, raw_name)?;
        let mut node = VfsNode::new(raw_name, path, kind, size_bytes);
        node.modified_at = Some(modified_at);
        node.permissions = FilePermissions {
            mode: Some(mode),
            owner,
            ..FilePermissions::default()
        };
        Ok(Some(node))
    }
}

// -----------------------------------------------------------------------------
// 7. MacOsParser (MacOS / NetPresenz / WebSTAR)
// -----------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Copy)]
pub struct MacOsParser;

impl MacOsParser {
    /// Detects misaligned / omitted-group MacOS server listings (e.g. `folder` token or
    /// single owner column before size/date).
    pub fn is_misaligned_line(line: &str) -> bool {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 6 {
            return false;
        }
        tokens[1].eq_ignore_ascii_case("folder")
            || (tokens[1].parse::<u64>().is_ok()
                && tokens.get(3).and_then(|s| s.parse::<u64>().ok()).is_some())
    }
}

fn extract_macos_columns(
    tokens: &[TokenSpan<'_>],
    size_idx: usize,
) -> RusmitResult<(Option<String>, Option<String>, u64)> {
    let start_col = if size_idx <= 1 {
        size_idx
    } else if tokens[1].text.eq_ignore_ascii_case("folder") || tokens[1].text.parse::<u64>().is_ok()
    {
        2usize
    } else {
        1usize
    };

    let mut owner = None;
    let mut group = None;
    let mut size_bytes = tokens[size_idx]
        .text
        .parse::<u64>()
        .map_err(|_| RusmitError::malformed_response("invalid MacOS size"))?;

    let between = size_idx - start_col;
    if between >= 1 {
        if tokens[start_col].text.parse::<u64>().is_err() {
            owner = Some(tokens[start_col].text.to_string());
            if between >= 2 {
                if let Ok(data_fork) = tokens[start_col + 1].text.parse::<u64>() {
                    size_bytes = data_fork;
                } else {
                    group = Some(tokens[start_col + 1].text.to_string());
                }
            }
        } else if between == 1
            && let Ok(data_fork) = tokens[start_col].text.parse::<u64>()
        {
            size_bytes = data_fork;
        }
    }
    Ok((owner, group, size_bytes))
}

impl FtpDialectParser for MacOsParser {
    fn dialect(&self) -> FtpDialect {
        FtpDialect::MacOs
    }

    fn parse_line(&self, line: &str, base_dir: &VfsPath) -> RusmitResult<Option<VfsNode>> {
        let clean = check_line_clean(line)?;
        let trimmed = clean.trim();
        if trimmed.is_empty() || trimmed.to_ascii_lowercase().starts_with("total ") {
            return Ok(None);
        }

        let tokens = tokenize_with_spans(clean);
        if tokens.len() < 6 {
            return Err(RusmitError::malformed_response(
                "MacOS listing line has too few fields",
            ));
        }

        let (kind, mode) = parse_unix_mode_string(tokens[0].text).ok_or_else(|| {
            RusmitError::malformed_response(format!(
                "invalid MacOS mode token '{}'",
                tokens[0].text
            ))
        })?;

        let (size_idx, after_date, dt) = find_size_and_date_anchor(&tokens, 2)
            .ok_or_else(|| RusmitError::malformed_response("MacOS listing missing size or date"))?;
        let (owner, group, size_bytes) = extract_macos_columns(&tokens, size_idx)?;
        let raw_name = extract_trailing_name(clean, &tokens[after_date - 1])
            .ok_or_else(|| RusmitError::malformed_response("MacOS listing missing filename"))?;

        build_unix_node(
            UnixNodeMeta {
                kind,
                mode,
                owner,
                group,
                size_bytes,
                modified_at: Some(dt),
            },
            raw_name,
            base_dir,
        )
    }
}

// -----------------------------------------------------------------------------
// 8. VanDykeParser (VanDyke VShell / SecureFX)
// -----------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Copy)]
pub struct VanDykeParser;

impl FtpDialectParser for VanDykeParser {
    fn dialect(&self) -> FtpDialect {
        FtpDialect::VanDyke
    }

    fn parse_line(&self, line: &str, base_dir: &VfsPath) -> RusmitResult<Option<VfsNode>> {
        UnixParser.parse_line(line, base_dir)
    }
}

// -----------------------------------------------------------------------------
// 9. DiskXtenderParser (Legato / EMC DiskXtender)
// -----------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Copy)]
pub struct DiskXtenderParser;

impl FtpDialectParser for DiskXtenderParser {
    fn dialect(&self) -> FtpDialect {
        FtpDialect::DiskXtender
    }

    fn parse_line(&self, line: &str, base_dir: &VfsPath) -> RusmitResult<Option<VfsNode>> {
        let clean = check_line_clean(line)?;
        let trimmed = clean.trim();
        if trimmed.is_empty() || trimmed.to_ascii_lowercase().starts_with("total ") {
            return Ok(None);
        }

        let tokens = tokenize_with_spans(clean);
        if tokens.len() < 6 {
            return Err(RusmitError::malformed_response(
                "DiskXtender listing line has too few fields",
            ));
        }

        let (kind, mode) = parse_unix_mode_string(tokens[0].text).ok_or_else(|| {
            RusmitError::malformed_response(format!(
                "invalid DiskXtender mode token '{}'",
                tokens[0].text
            ))
        })?;

        let mut status_token: Option<String> = None;
        let mut idx = 1usize;
        if matches!(tokens[idx].text, "@" | "M" | "O" | "D") {
            status_token = Some(tokens[idx].text.to_string());
            idx += 1;
        }
        if idx < tokens.len()
            && tokens[idx].text.parse::<u64>().is_ok()
            && tokens.len() > idx + 1
            && tokens[idx + 1].text.parse::<u64>().is_err()
        {
            idx += 1;
        }

        let (size_idx, after_date, dt) =
            find_size_and_date_anchor(&tokens, idx + 2).ok_or_else(|| {
                RusmitError::malformed_response("DiskXtender listing missing size or date")
            })?;

        let size_bytes: u64 = tokens[size_idx]
            .text
            .parse()
            .map_err(|_| RusmitError::malformed_response("invalid DiskXtender size field"))?;

        let mut meta_tokens = Vec::new();
        for tok in &tokens[idx..size_idx] {
            if matches!(tok.text, "@" | "M" | "O" | "D") && status_token.is_none() {
                status_token = Some(tok.text.to_string());
            } else {
                meta_tokens.push(tok.text);
            }
        }

        let raw_name = extract_trailing_name(clean, &tokens[after_date - 1]).ok_or_else(|| {
            RusmitError::malformed_response("DiskXtender listing missing filename")
        })?;

        let mut node_opt = build_unix_node(
            UnixNodeMeta {
                kind,
                mode,
                owner: meta_tokens.first().map(|s| (*s).to_string()),
                group: meta_tokens.get(1).map(|s| (*s).to_string()),
                size_bytes,
                modified_at: Some(dt),
            },
            raw_name,
            base_dir,
        )?;
        if let (Some(node), Some(status)) = (&mut node_opt, status_token) {
            node.extended_attributes
                .insert("diskxtender_status".to_string(), status);
        }
        Ok(node_opt)
    }
}

// -----------------------------------------------------------------------------
// 10. ConnectEnterpriseParser (Sterling Connect:Enterprise)
// -----------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Copy)]
pub struct ConnectEnterpriseParser;

fn parse_ce_compact_date(date_tok: &str, time_tok: Option<&str>) -> Option<DateTime<Utc>> {
    if date_tok.contains('/') || date_tok.contains('-') {
        let sep = if date_tok.contains('/') { '/' } else { '-' };
        let parts: Vec<&str> = date_tok.split(sep).collect();
        if parts.len() == 3 {
            let m: u32 = parts[0].parse().ok()?;
            let d: u32 = parts[1].parse().ok()?;
            let raw_y: i32 = parts[2].parse().ok()?;
            let y = if parts[2].len() <= 2 {
                pivot_two_digit_year(raw_y)
            } else {
                raw_y
            };
            let (hh, mm, ss) = time_tok.and_then(parse_hh_mm_or_ss).unwrap_or((0, 0, 0));
            return make_utc_datetime(y, m, d, hh, mm, ss);
        }
    }
    if date_tok.len() == 6 && date_tok.chars().all(|c| c.is_ascii_digit()) {
        let p0: u32 = date_tok[0..2].parse().ok()?;
        let p1: u32 = date_tok[2..4].parse().ok()?;
        let p2: u32 = date_tok[4..6].parse().ok()?;
        let (y, m, d) = if (1..=12).contains(&p0) && (1..=31).contains(&p1) {
            (pivot_two_digit_year(p2 as i32), p0, p1)
        } else {
            (pivot_two_digit_year(p0 as i32), p1, p2)
        };
        let (hh, mm, ss) = if let Some(t) = time_tok {
            if t.len() == 6 && t.chars().all(|c| c.is_ascii_digit()) {
                (
                    t[0..2].parse().ok()?,
                    t[2..4].parse().ok()?,
                    t[4..6].parse().ok()?,
                )
            } else {
                parse_hh_mm_or_ss(t).unwrap_or((0, 0, 0))
            }
        } else {
            (0, 0, 0)
        };
        return make_utc_datetime(y, m, d, hh, mm, ss);
    }
    None
}

impl FtpDialectParser for ConnectEnterpriseParser {
    fn dialect(&self) -> FtpDialect {
        FtpDialect::ConnectEnterprise
    }

    fn parse_line(&self, line: &str, base_dir: &VfsPath) -> RusmitResult<Option<VfsNode>> {
        let clean = check_line_clean(line)?;
        let trimmed = clean.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }

        let tokens = tokenize_with_spans(clean);
        if tokens.len() < 3 {
            return Err(RusmitError::malformed_response(
                "Connect:Enterprise listing line has too few fields",
            ));
        }

        // Locate date token (either MM/DD/YY, MM-DD-YY, or 6-digit YYMMDD/MMDDYY)
        let mut date_idx = None;
        let mut dt = None;
        for i in 1..(tokens.len() - 1) {
            let next_tok = tokens.get(i + 1).map(|t| t.text);
            if let Some(parsed_dt) = parse_ce_compact_date(tokens[i].text, next_tok) {
                date_idx = Some(i);
                dt = Some(parsed_dt);
                break;
            }
        }

        let d_idx = date_idx.ok_or_else(|| {
            RusmitError::malformed_response("Connect:Enterprise listing missing timestamp")
        })?;

        let mut last_meta_idx = d_idx;
        if d_idx + 2 < tokens.len() {
            let maybe_time = tokens[d_idx + 1].text;
            if parse_hh_mm_or_ss(maybe_time).is_some()
                || (maybe_time.len() == 6 && maybe_time.chars().all(|c| c.is_ascii_digit()))
            {
                last_meta_idx = d_idx + 1;
            }
        }

        // Determine size from numeric token preceding the date (or first token if 3-token form).
        let size_bytes = (0..d_idx)
            .rev()
            .find_map(|i| tokens[i].text.parse::<u64>().ok())
            .unwrap_or(0);

        let name =
            extract_trailing_name_trimmed(clean, &tokens[last_meta_idx]).ok_or_else(|| {
                RusmitError::malformed_response("Connect:Enterprise listing missing dataset name")
            })?;
        if is_dot_entry(name) {
            return Ok(None);
        }

        let path = safe_join_entry(base_dir, name)?;
        let mut node = VfsNode::new(name, path, NodeKind::File, size_bytes);
        node.modified_at = dt;
        node.permissions.mode = Some(0o644);
        Ok(Some(node))
    }
}

// -----------------------------------------------------------------------------
// 11. NlstParser (Plain NLST)
// -----------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Copy)]
pub struct NlstParser;

impl FtpDialectParser for NlstParser {
    fn dialect(&self) -> FtpDialect {
        FtpDialect::Nlst
    }

    fn parse_line(&self, line: &str, base_dir: &VfsPath) -> RusmitResult<Option<VfsNode>> {
        let clean = check_line_clean(line)?;
        let trimmed = clean.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        if is_dot_entry(trimmed) {
            return Ok(None);
        }

        let (kind, name) = if let Some(stripped) = trimmed.strip_suffix('/') {
            if stripped.is_empty() || is_dot_entry(stripped) {
                return Ok(None);
            }
            (NodeKind::Folder, stripped)
        } else {
            (NodeKind::File, trimmed)
        };

        let path = safe_join_entry(base_dir, name)?;
        let mut node = VfsNode::new(name, path, kind, 0);
        node.permissions.mode = Some(if kind == NodeKind::Folder {
            0o755
        } else {
            0o644
        });
        Ok(Some(node))
    }
}

// -----------------------------------------------------------------------------
// Registry & Auto-Detection
// -----------------------------------------------------------------------------

pub struct FtpListingParserRegistry;

impl FtpListingParserRegistry {
    pub fn parser_for(dialect: FtpDialect) -> Box<dyn FtpDialectParser> {
        match dialect {
            FtpDialect::Mlsx => Box::new(MlsxParser),
            FtpDialect::Unix => Box::new(UnixParser),
            FtpDialect::Nt => Box::new(NtParser),
            FtpDialect::Vms => Box::new(VmsParser),
            FtpDialect::Os400 => Box::new(Os400Parser),
            FtpDialect::NetWare => Box::new(NetWareParser),
            FtpDialect::MacOs => Box::new(MacOsParser),
            FtpDialect::VanDyke => Box::new(VanDykeParser),
            FtpDialect::DiskXtender => Box::new(DiskXtenderParser),
            FtpDialect::ConnectEnterprise => Box::new(ConnectEnterpriseParser),
            FtpDialect::Nlst => Box::new(NlstParser),
        }
    }

    pub fn detect_dialect_from_syst(syst: Option<&str>, feat_mlst: bool) -> FtpDialect {
        if feat_mlst {
            return FtpDialect::Mlsx;
        }
        let Some(raw) = syst else {
            return FtpDialect::Unix;
        };
        let upper = raw.to_ascii_uppercase();
        if upper.contains("CONNECT:ENTERPRISE") || upper.contains("STERLING") {
            FtpDialect::ConnectEnterprise
        } else if upper.contains("WINDOWS") || upper.contains("NT") {
            FtpDialect::Nt
        } else if upper.contains("VMS") {
            FtpDialect::Vms
        } else if upper.contains("OS/400") || upper.contains("OS400") || upper.contains("IBM I") {
            FtpDialect::Os400
        } else if upper.contains("NETWARE") {
            FtpDialect::NetWare
        } else if upper.contains("MACOS")
            || upper.contains("MAC OS")
            || upper.contains("NETPRESENZ")
        {
            FtpDialect::MacOs
        } else if upper.contains("VANDYKE") || upper.contains("VSHELL") {
            FtpDialect::VanDyke
        } else if upper.contains("DISKXTENDER") {
            FtpDialect::DiskXtender
        } else {
            FtpDialect::Unix
        }
    }

    pub fn detect_dialect(syst: Option<&str>, feat_mlst: bool, lines: &[&str]) -> FtpDialect {
        let non_empty: Vec<&str> = lines
            .iter()
            .copied()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.to_ascii_lowercase().starts_with("total "))
            .collect();

        if let Some(first) = non_empty.first() {
            if let Some((facts, _)) = first.split_once(' ') {
                if facts.contains(';') && facts.contains('=') {
                    return FtpDialect::Mlsx;
                }
            }
            if (is_vms_header_or_footer(first)
                || non_empty
                    .iter()
                    .any(|l| l.split_whitespace().next().is_some_and(|t| t.contains(';'))))
                && non_empty.iter().any(|l| {
                    l.contains("Directory ")
                        || l.split_whitespace()
                            .next()
                            .is_some_and(|t| t.contains(';') && !t.contains('='))
                })
            {
                return FtpDialect::Vms;
            }
            if first.contains("*FILE")
                || first.contains("*DIR")
                || first.contains("*LIB")
                || first.contains("*MEM")
            {
                return FtpDialect::Os400;
            }
            if (first.starts_with("d [") || first.starts_with("- [")) && first.contains(']') {
                return FtpDialect::NetWare;
            }
            let toks: Vec<&str> = first.split_whitespace().collect();
            if toks.len() >= 4
                && toks[0].contains('-')
                && (toks[1].to_ascii_uppercase().ends_with("AM")
                    || toks[1].to_ascii_uppercase().ends_with("PM"))
            {
                return FtpDialect::Nt;
            }
            if MacOsParser::is_misaligned_line(first) {
                return FtpDialect::MacOs;
            }
        }

        Self::detect_dialect_from_syst(syst, feat_mlst)
    }

    pub fn parse_listing(
        dialect_hint: Option<FtpDialect>,
        syst: Option<&str>,
        feat_mlst: bool,
        lines: &[&str],
        base_dir: &VfsPath,
        encoding: &EncodingDetector,
    ) -> RusmitResult<Vec<VfsNode>> {
        let _ = encoding;
        let dialect = dialect_hint.unwrap_or_else(|| Self::detect_dialect(syst, feat_mlst, lines));
        let parser = Self::parser_for(dialect);
        match parser.parse_lines(lines, base_dir) {
            Ok(nodes) => Ok(nodes),
            Err(err) if dialect == FtpDialect::Mlsx && dialect_hint.is_none() => {
                // Fallback to UNIX if MLSx auto-detection failed on a non-MLSx line
                UnixParser.parse_lines(lines, base_dir).or(Err(err))
            }
            Err(err) => Err(err),
        }
    }

    pub fn parse_listing_bytes(
        dialect_hint: Option<FtpDialect>,
        syst: Option<&str>,
        feat_mlst: bool,
        raw_bytes: &[u8],
        hint_charset: Option<&str>,
        base_dir: &VfsPath,
        encoding: &EncodingDetector,
    ) -> RusmitResult<Vec<VfsNode>> {
        if raw_bytes.contains(&0) {
            return Err(RusmitError::malformed_response(
                "FTP listing payload contains NUL byte",
            ));
        }
        let decoded = encoding.decode_with_hint(raw_bytes, hint_charset)?;
        let lines: Vec<&str> = decoded.decoded.lines().collect();
        Self::parse_listing(dialect_hint, syst, feat_mlst, &lines, base_dir, encoding)
    }
}

pub fn parse_contract_line(
    dialect: FtpDialect,
    line: &str,
    base_dir: &VfsPath,
) -> RusmitResult<Option<VfsNode>> {
    FtpListingParserRegistry::parser_for(dialect).parse_line(line, base_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusmit_core::ErrorKind;
    use std::collections::HashSet;

    type DialectLineCase = (
        FtpDialect,
        &'static str,
        Option<(&'static str, NodeKind, u64)>,
    );

    const DIALECT_SINGLE_LINE_CASES: &[DialectLineCase] = &[
        (
            FtpDialect::Mlsx,
            "type=file;size=12;modify=20250101123045;UNIX.mode=0640;unique=u1; readme.md",
            Some(("readme.md", NodeKind::File, 12)),
        ),
        (FtpDialect::Mlsx, "type=cdir;size=0; .", None),
        (
            FtpDialect::Mlsx,
            "type=OS.unix=slink:/var/www;size=8; current",
            Some(("current", NodeKind::Alias, 8)),
        ),
        (
            FtpDialect::Unix,
            "drwxr-xr-x 2 user group 4096 Jan 01 00:00 upload",
            Some(("upload", NodeKind::Folder, 4096)),
        ),
        (
            FtpDialect::Unix,
            "lrwxrwxrwx 1 root root 11 2025-01-10 08:30 latest -> /opt/v2",
            Some(("latest", NodeKind::Alias, 11)),
        ),
        (
            FtpDialect::Unix,
            "-rw-r--r-- 1 user group 2048 03月 15日 14:20 report.pdf",
            Some(("report.pdf", NodeKind::File, 2048)),
        ),
        (FtpDialect::Unix, "total 64", None),
        (
            FtpDialect::Nt,
            "01-01-25 12:00PM 1024 report.csv",
            Some(("report.csv", NodeKind::File, 1024)),
        ),
        (
            FtpDialect::Nt,
            "12-31-2024  03:45AM       <DIR>          Program Files",
            Some(("Program Files", NodeKind::Folder, 0)),
        ),
        (
            FtpDialect::Vms,
            "LOGIN.COM;1 2/18 1-JAN-2025",
            Some(("LOGIN.COM", NodeKind::File, 1024)),
        ),
        (
            FtpDialect::Os400,
            "QSYS 4096 01/01/25 *FILE TEST.MBR",
            Some(("TEST.MBR", NodeKind::File, 4096)),
        ),
        (
            FtpDialect::Os400,
            "QUSER 0 2024/12/31 23:59:59 *DIR SUBDIR/",
            Some(("SUBDIR", NodeKind::Folder, 0)),
        ),
        (
            FtpDialect::NetWare,
            "- [RWCEAFMS] admin 512 Jan 1 12:00 nw.txt",
            Some(("nw.txt", NodeKind::File, 512)),
        ),
        (
            FtpDialect::NetWare,
            "d [ R W C ] admin 0 Jan 1 12:00 nwdir",
            Some(("nwdir", NodeKind::Folder, 0)),
        ),
        (
            FtpDialect::MacOs,
            "drwxr-xr-x               folder        0 Jan 01 00:00 Public Folder",
            Some(("Public Folder", NodeKind::Folder, 0)),
        ),
        (
            FtpDialect::MacOs,
            "-rw-r--r--               1200 Jan 01 00:00 readme.txt",
            Some(("readme.txt", NodeKind::File, 1200)),
        ),
        (
            FtpDialect::MacOs,
            "-rw-r--r-- 1 staff 120 64 Jan 1 12:00 mac_rsrc.bin",
            Some(("mac_rsrc.bin", NodeKind::File, 120)),
        ),
        (
            FtpDialect::VanDyke,
            "-rw-r--r-- 1 user group 44 Jan 1 12:00 vd.txt",
            Some(("vd.txt", NodeKind::File, 44)),
        ),
        (
            FtpDialect::DiskXtender,
            "-rw-r--r-- M 1 user group 8192 Jan 1 12:00 archived.dat",
            Some(("archived.dat", NodeKind::File, 8192)),
        ),
        (
            FtpDialect::ConnectEnterprise,
            "12345 010125 143000 batch.edi",
            Some(("batch.edi", NodeKind::File, 12345)),
        ),
        (
            FtpDialect::ConnectEnterprise,
            "678 01/15/25 12:00:00 slash.edi",
            Some(("slash.edi", NodeKind::File, 678)),
        ),
        (
            FtpDialect::Nlst,
            "subdir/",
            Some(("subdir", NodeKind::Folder, 0)),
        ),
        (
            FtpDialect::Nlst,
            "plain_entry.txt",
            Some(("plain_entry.txt", NodeKind::File, 0)),
        ),
    ];

    #[test]
    fn all_eleven_dialects_single_line_matrix() {
        let base = VfsPath::root();
        let all = FtpDialect::all();
        assert_eq!(all.len(), 11);
        let ids: HashSet<&str> = all.iter().map(|d| d.id()).collect();
        assert_eq!(ids.len(), 11);

        for &(dialect, line, expected) in DIALECT_SINGLE_LINE_CASES {
            let parsed = parse_contract_line(dialect, line, &base).expect("matrix line parses");
            match expected {
                Some((name, kind, size)) => {
                    let node = parsed.expect("expected Some(VfsNode)");
                    assert_eq!(node.name, name);
                    assert_eq!(node.kind, kind);
                    assert_eq!(node.size_bytes, size);
                }
                None => assert!(parsed.is_none()),
            }
        }
    }

    #[test]
    fn mlst_fact_line_and_vms_multiline_matrix() {
        let base = VfsPath::parse("/srv").unwrap();
        let mlst_node = MlsxParser
            .parse_mlst_fact_line(
                "type=dir;modify=20260101000000;unix.uid=501;unix.gid=20;unix.owner=alice;unix.group=staff; logs",
                &base,
            )
            .expect("parse_mlst_fact_line")
            .expect("node");
        assert_eq!(mlst_node.name, "logs");
        assert_eq!(mlst_node.kind, NodeKind::Folder);
        assert_eq!(mlst_node.permissions.uid, Some(501));
        assert_eq!(mlst_node.permissions.owner.as_deref(), Some("alice"));

        let multiline = [
            "Directory DKA0:[USERS.ALICE]",
            "SUBDIR.DIR;1         1/4         12-JAN-2025 14:30:00  [SYSTEM]           (RWE,RWE,RE,E)",
            "README.TXT;3",
            "                     10/12       15-FEB-2025 09:15     [ALICE,USERS]      (RWED,RWED,RE,)",
            "Total of 2 files, 11/16 blocks.",
        ];
        let enc = EncodingDetector::new(false);
        let nodes = FtpListingParserRegistry::parse_listing(
            Some(FtpDialect::Vms),
            Some("VMS"),
            false,
            &multiline,
            &base,
            &enc,
        )
        .expect("multiline VMS");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].name, "SUBDIR");
        assert_eq!(nodes[0].kind, NodeKind::Folder);
        assert_eq!(nodes[1].name, "README.TXT");
        assert_eq!(nodes[1].size_bytes, 5120);
    }

    #[test]
    fn registry_parser_for_syst_and_content_detection_matrix() {
        for &d in FtpDialect::all() {
            let parser = FtpListingParserRegistry::parser_for(d);
            assert_eq!(parser.dialect(), d);
        }
        assert_eq!(
            FtpListingParserRegistry::detect_dialect_from_syst(Some("UNIX"), true),
            FtpDialect::Mlsx
        );
        assert_eq!(
            FtpListingParserRegistry::detect_dialect_from_syst(None, false),
            FtpDialect::Unix
        );

        let syst_matrix = [
            ("Windows_NT", FtpDialect::Nt),
            ("VMS OpenVMS V8.4", FtpDialect::Vms),
            ("OS/400 is the remote operating system", FtpDialect::Os400),
            ("NETWARE Type: L8", FtpDialect::NetWare),
            ("MACOS NetPresenz", FtpDialect::MacOs),
            ("VanDyke VShell", FtpDialect::VanDyke),
            ("DiskXtender FTP", FtpDialect::DiskXtender),
            ("Sterling Connect:Enterprise", FtpDialect::ConnectEnterprise),
            ("UNIX Type: L8", FtpDialect::Unix),
        ];
        for (banner, expected) in syst_matrix {
            assert_eq!(
                FtpListingParserRegistry::detect_dialect_from_syst(Some(banner), false),
                expected
            );
        }

        let content_matrix: &[(&[&str], FtpDialect)] = &[
            (&["type=file;size=4; a.txt"], FtpDialect::Mlsx),
            (
                &["Directory DKA0:[SYS]", "A.TXT;1 1/2 1-JAN-2025"],
                FtpDialect::Vms,
            ),
            (&["QSYS 10 01/01/25 *FILE A.MBR"], FtpDialect::Os400),
            (
                &["- [RWCEAFMS] adm 10 Jan 1 12:00 a.txt"],
                FtpDialect::NetWare,
            ),
            (&["01-01-25 12:00PM 10 a.txt"], FtpDialect::Nt),
            (&["drwxr-xr-x folder 0 Jan 01 00:00 Pub"], FtpDialect::MacOs),
        ];
        for &(lines, expected) in content_matrix {
            assert_eq!(
                FtpListingParserRegistry::detect_dialect(None, false, lines),
                expected
            );
        }

        // MLSx auto-detect fallback to Unix when server advertises MLST in FEAT but sends Unix LIST
        let enc = EncodingDetector::new(false);
        let fallback_nodes = FtpListingParserRegistry::parse_listing(
            None,
            Some("UNIX"),
            true,
            &["-rw-r--r-- 1 u g 99 Jan 01 00:00 fallback.txt"],
            &VfsPath::root(),
            &enc,
        )
        .expect("MLSx fallback to Unix");
        assert_eq!(fallback_nodes.len(), 1);
        assert_eq!(fallback_nodes[0].name, "fallback.txt");
    }

    #[test]
    fn rejects_traversal_nul_and_handles_shift_jis_bytes() {
        let base = VfsPath::parse("/upload").expect("base");
        for &dialect in FtpDialect::all() {
            let nul_err = parse_contract_line(dialect, "bad\0entry", &base).unwrap_err();
            assert_eq!(nul_err.kind, ErrorKind::MalformedResponse);
            assert!(
                parse_contract_line(dialect, "   ", &base)
                    .unwrap()
                    .is_none()
            );
        }

        let trav_err = parse_contract_line(
            FtpDialect::Mlsx,
            "type=file;size=5; ../../etc/passwd",
            &base,
        )
        .unwrap_err();
        assert_eq!(trav_err.kind, ErrorKind::InvalidPath);
        assert_eq!(
            parse_contract_line(FtpDialect::Nlst, "../secret.txt", &base)
                .unwrap_err()
                .kind,
            ErrorKind::InvalidPath
        );

        let enc = EncodingDetector::new(false);
        assert_eq!(
            FtpListingParserRegistry::parse_listing_bytes(
                Some(FtpDialect::Unix),
                None,
                false,
                b"bad\0raw",
                None,
                &base,
                &enc,
            )
            .unwrap_err()
            .kind,
            ErrorKind::MalformedResponse
        );

        let mut sjis_line = b"-rw-r--r-- 1 user group 42 Jan 01 00:00 ".to_vec();
        sjis_line.extend_from_slice(&[
            0x83, 0x65, 0x83, 0x58, 0x83, 0x67, b'.', b't', b'x', b't', b'\r', b'\n',
        ]);
        let nodes = FtpListingParserRegistry::parse_listing_bytes(
            Some(FtpDialect::Unix),
            Some("UNIX"),
            false,
            &sjis_line,
            None,
            &base,
            &enc,
        )
        .expect("shift_jis listing parses");
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].name, "テスト.txt");
    }
}
