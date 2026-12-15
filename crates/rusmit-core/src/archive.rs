use crate::cancel::CancellationToken;
use crate::error::{RusmitError, RusmitResult};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;
use zip::result::ZipError;
use zip::write::{FileOptions, SimpleFileOptions};
use zip::{AesMode, CompressionMethod, ZipArchive, ZipWriter};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AesStrength {
    None,
    Aes128,
    Aes192,
    Aes256,
}

impl AesStrength {
    pub fn key_bits(self) -> u16 {
        match self {
            AesStrength::None => 0,
            AesStrength::Aes128 => 128,
            AesStrength::Aes192 => 192,
            AesStrength::Aes256 => 256,
        }
    }

    fn to_zip_aes_mode(self) -> Option<AesMode> {
        match self {
            AesStrength::None => None,
            AesStrength::Aes128 => Some(AesMode::Aes128),
            AesStrength::Aes192 => Some(AesMode::Aes192),
            AesStrength::Aes256 => Some(AesMode::Aes256),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZipEntryMeta {
    pub file_name: String,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub encryption: AesStrength,
}

impl ZipEntryMeta {
    pub fn validate_entry_path(name: &str) -> RusmitResult<()> {
        if name.is_empty() || name.contains('\0') {
            return Err(RusmitError::invalid_path(
                "zip entry name cannot be empty or contain NUL",
            ));
        }
        if name.starts_with('/') || name.starts_with('\\') {
            return Err(RusmitError::invalid_path(
                "zip entry path cannot be absolute",
            ));
        }
        if name
            .split(['/', '\\'])
            .any(|seg| seg == ".." || seg.contains(':'))
        {
            return Err(RusmitError::invalid_path(format!(
                "zip entry contains forbidden traversal or drive component: {name}"
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesZipDecryptStream {
    pub entry_name: String,
    pub strength: AesStrength,
}

impl AesZipDecryptStream {
    pub fn new(entry_name: impl Into<String>, strength: AesStrength) -> Self {
        Self {
            entry_name: entry_name.into(),
            strength,
        }
    }
}

#[async_trait]
pub trait ZipArchiveService: Send + Sync {
    async fn open(&self, archive_path: &Path) -> RusmitResult<Vec<ZipEntryMeta>>;
    async fn write_entries(
        &self,
        archive_path: &Path,
        entries: &[ZipEntryMeta],
    ) -> RusmitResult<()>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct LocalZipArchiveService;

async fn spawn_zip_blocking<T, F>(f: F) -> RusmitResult<T>
where
    T: Send + 'static,
    F: FnOnce() -> RusmitResult<T> + Send + 'static,
{
    tokio::task::spawn_blocking(f).await.map_err(|e| {
        RusmitError::new(
            crate::error::ErrorKind::Internal,
            format!("zip task panicked: {e}"),
        )
    })?
}

fn map_zip_read_io_error(e: std::io::Error) -> RusmitError {
    let msg = e.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("password") || lower.contains("authentication") {
        RusmitError::auth_failed(format!("ZIP decryption failed: {msg}"))
    } else {
        RusmitError::from(e)
    }
}

impl LocalZipArchiveService {
    pub fn new() -> Self {
        Self
    }

    pub async fn read_entry_decrypted(
        &self,
        archive_path: &Path,
        entry_name: &str,
        password: Option<&str>,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<u8>> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("zip read_entry_decrypted cancelled"));
        }
        ZipEntryMeta::validate_entry_path(entry_name)?;

        let archive_path = archive_path.to_path_buf();
        let entry_name = entry_name.to_string();
        let password = password.map(str::to_string);
        let cancel = cancel.clone();

        spawn_zip_blocking(move || {
            read_entry_decrypted_blocking(&archive_path, &entry_name, password.as_deref(), &cancel)
        })
        .await
    }

    pub async fn extract_all(
        &self,
        archive_path: &Path,
        dest_dir: &Path,
        password: Option<&str>,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<PathBuf>> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("zip extract_all cancelled"));
        }
        let archive_path = archive_path.to_path_buf();
        let dest_dir = dest_dir.to_path_buf();
        let password = password.map(str::to_string);
        let cancel = cancel.clone();

        spawn_zip_blocking(move || {
            extract_all_blocking(&archive_path, &dest_dir, password.as_deref(), &cancel)
        })
        .await
    }

    pub async fn create_from_paths(
        &self,
        archive_path: &Path,
        sources: &[(&Path, String)],
        password: Option<&str>,
        strength: AesStrength,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("zip create_from_paths cancelled"));
        }
        let owned_sources: Vec<(PathBuf, String)> = sources
            .iter()
            .map(|(p, name)| (p.to_path_buf(), name.clone()))
            .collect();
        for (_, name) in &owned_sources {
            ZipEntryMeta::validate_entry_path(name)?;
        }
        if strength != AesStrength::None && password.map(|p| p.is_empty()).unwrap_or(true) {
            return Err(RusmitError::configuration_invalid(
                "non-empty password required for AES-encrypted ZIP archive",
            ));
        }

        let archive_path = archive_path.to_path_buf();
        let password = password.map(str::to_string);
        let cancel = cancel.clone();

        spawn_zip_blocking(move || {
            create_from_paths_blocking(
                &archive_path,
                &owned_sources,
                password.as_deref(),
                strength,
                &cancel,
            )
        })
        .await
    }
}

#[async_trait]
impl ZipArchiveService for LocalZipArchiveService {
    async fn open(&self, archive_path: &Path) -> RusmitResult<Vec<ZipEntryMeta>> {
        let archive_path = archive_path.to_path_buf();
        spawn_zip_blocking(move || open_blocking(&archive_path)).await
    }

    async fn write_entries(
        &self,
        archive_path: &Path,
        entries: &[ZipEntryMeta],
    ) -> RusmitResult<()> {
        for e in entries {
            ZipEntryMeta::validate_entry_path(&e.file_name)?;
        }
        let archive_path = archive_path.to_path_buf();
        let entries = entries.to_vec();
        spawn_zip_blocking(move || write_entries_blocking(&archive_path, &entries)).await
    }
}

fn map_zip_error(err: ZipError) -> RusmitError {
    match err {
        ZipError::Io(io_err) => RusmitError::from(io_err),
        ZipError::InvalidPassword => {
            RusmitError::auth_failed("incorrect ZIP archive decryption password")
        }
        ZipError::UnsupportedArchive(msg) if msg == ZipError::PASSWORD_REQUIRED => {
            RusmitError::auth_failed("password required to decrypt ZIP entry")
        }
        ZipError::FileNotFound => RusmitError::not_found("ZIP entry not found"),
        ZipError::InvalidArchive(msg) => {
            RusmitError::malformed_response(format!("corrupt ZIP archive: {msg}"))
        }
        ZipError::UnsupportedArchive(msg) => {
            RusmitError::malformed_response(format!("unsupported ZIP archive: {msg}"))
        }
        other => RusmitError::malformed_response(format!("ZIP error: {other}")),
    }
}

fn decode_aes_extra_field(payload: &[u8]) -> Option<AesStrength> {
    if payload.len() != 7 {
        return None;
    }
    let vendor_id = u16::from_le_bytes([payload[2], payload[3]]);
    if vendor_id != 0x4541 {
        return None;
    }
    let strength = match payload[4] {
        0x01 => AesStrength::Aes128,
        0x02 => AesStrength::Aes192,
        0x03 => AesStrength::Aes256,
        _ => AesStrength::None,
    };
    Some(strength)
}

fn parse_aes_strength_from_extra(encrypted: bool, extra_data: Option<&[u8]>) -> AesStrength {
    if !encrypted {
        return AesStrength::None;
    }
    let Some(data) = extra_data else {
        return AesStrength::None;
    };
    let mut idx = 0usize;
    while idx + 4 <= data.len() {
        let header_id = u16::from_le_bytes([data[idx], data[idx + 1]]);
        let size = u16::from_le_bytes([data[idx + 2], data[idx + 3]]) as usize;
        let Some(payload_end) = (idx + 4).checked_add(size) else {
            break;
        };
        if payload_end > data.len() {
            break;
        }
        if let (0x9901, Some(strength)) = (
            header_id,
            decode_aes_extra_field(&data[idx + 4..payload_end]),
        ) {
            return strength;
        }
        idx = payload_end;
    }
    AesStrength::None
}

fn temp_archive_path(archive_path: &Path) -> PathBuf {
    let parent = archive_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = archive_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("archive.zip");
    parent.join(format!(".{file_name}.tmp.{}", Uuid::new_v4()))
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn open_existing_zip_archive(archive_path: &Path) -> RusmitResult<ZipArchive<BufReader<File>>> {
    if !archive_path.exists() {
        return Err(RusmitError::not_found(format!(
            "ZIP archive not found: {}",
            archive_path.display()
        )));
    }
    let file = File::open(archive_path)?;
    ZipArchive::new(BufReader::new(file)).map_err(map_zip_error)
}

fn open_blocking(archive_path: &Path) -> RusmitResult<Vec<ZipEntryMeta>> {
    let mut archive = open_existing_zip_archive(archive_path)?;
    let mut out = Vec::with_capacity(archive.len());
    for i in 0..archive.len() {
        let entry = archive.by_index_raw(i).map_err(map_zip_error)?;
        let name = entry.name().to_string();
        ZipEntryMeta::validate_entry_path(&name)?;
        let encryption = parse_aes_strength_from_extra(entry.encrypted(), entry.extra_data());
        out.push(ZipEntryMeta {
            file_name: name,
            compressed_size: entry.compressed_size(),
            uncompressed_size: entry.size(),
            encryption,
        });
    }
    Ok(out)
}

fn write_entries_blocking(archive_path: &Path, entries: &[ZipEntryMeta]) -> RusmitResult<()> {
    if let Some(parent) = archive_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = temp_archive_path(archive_path);
    let mut guard = TempFileGuard::new(tmp_path.clone());
    {
        let file = File::create(&tmp_path)?;
        let mut writer = ZipWriter::new(BufWriter::new(file));
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for entry in entries {
            if entry.file_name.ends_with('/') {
                writer
                    .add_directory(&entry.file_name, opts)
                    .map_err(map_zip_error)?;
            } else {
                writer
                    .start_file(&entry.file_name, opts)
                    .map_err(map_zip_error)?;
            }
        }
        let buf = writer.finish().map_err(map_zip_error)?;
        buf.into_inner()
            .map_err(|e| RusmitError::from(e.into_error()))?
            .sync_all()?;
    }
    fs::rename(&tmp_path, archive_path)?;
    guard.disarm();
    Ok(())
}

fn read_entry_decrypted_blocking(
    archive_path: &Path,
    entry_name: &str,
    password: Option<&str>,
    cancel: &CancellationToken,
) -> RusmitResult<Vec<u8>> {
    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("zip read_entry_decrypted cancelled"));
    }
    let mut archive = open_existing_zip_archive(archive_path)?;

    // Inspect raw entry first to validate path and detect missing entry vs auth error cleanly.
    {
        let raw = archive.by_name(entry_name);
        if let Err(ZipError::FileNotFound) = raw {
            return Err(RusmitError::not_found(format!(
                "ZIP entry not found: {entry_name}"
            )));
        }
    }

    let mut entry = match password {
        Some(pw) => archive
            .by_name_decrypt(entry_name, pw.as_bytes())
            .map_err(map_zip_error)?,
        None => archive.by_name(entry_name).map_err(map_zip_error)?,
    };

    let mut out = Vec::with_capacity(entry.size().min(4 * 1024 * 1024) as usize);
    let mut buf = [0u8; 64 * 1024];
    loop {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("zip read_entry_decrypted cancelled"));
        }
        let n = entry.read(&mut buf).map_err(map_zip_read_io_error)?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn extract_all_blocking(
    archive_path: &Path,
    dest_dir: &Path,
    password: Option<&str>,
    cancel: &CancellationToken,
) -> RusmitResult<Vec<PathBuf>> {
    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("zip extract_all cancelled"));
    }
    // Pre-validate every entry path before creating any files on disk (ZipSlip fail-closed).
    let mut archive = open_existing_zip_archive(archive_path)?;
    for i in 0..archive.len() {
        let raw = archive.by_index_raw(i).map_err(map_zip_error)?;
        ZipEntryMeta::validate_entry_path(raw.name())?;
    }

    fs::create_dir_all(dest_dir)?;
    let mut extracted = Vec::new();
    let mut buf = [0u8; 64 * 1024];

    for i in 0..archive.len() {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("zip extract_all cancelled"));
        }
        let mut entry = match password {
            Some(pw) => archive
                .by_index_decrypt(i, pw.as_bytes())
                .map_err(map_zip_error)?,
            None => archive.by_index(i).map_err(map_zip_error)?,
        };
        let rel_path = entry
            .enclosed_name()
            .ok_or_else(|| RusmitError::invalid_path("unsafe zip entry path"))?;
        let out_path = dest_dir.join(rel_path);

        if entry.is_dir() {
            fs::create_dir_all(&out_path)?;
            extracted.push(out_path);
            continue;
        }

        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut out_file = File::create(&out_path)?;
        loop {
            if cancel.is_cancelled() {
                drop(out_file);
                let _ = fs::remove_file(&out_path);
                return Err(RusmitError::cancelled("zip extract_all cancelled"));
            }
            let n = entry.read(&mut buf).map_err(map_zip_read_io_error)?;
            if n == 0 {
                break;
            }
            out_file.write_all(&buf[..n])?;
        }
        out_file.flush()?;
        extracted.push(out_path);
    }

    Ok(extracted)
}

fn create_from_paths_blocking(
    archive_path: &Path,
    sources: &[(PathBuf, String)],
    password: Option<&str>,
    strength: AesStrength,
    cancel: &CancellationToken,
) -> RusmitResult<()> {
    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("zip create_from_paths cancelled"));
    }
    if let Some(parent) = archive_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }

    let tmp_path = temp_archive_path(archive_path);
    let mut guard = TempFileGuard::new(tmp_path.clone());

    {
        let file = File::create(&tmp_path)?;
        let mut writer = ZipWriter::new(BufWriter::new(file));
        let mut buf = [0u8; 64 * 1024];

        for (src_path, entry_name) in sources {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("zip create_from_paths cancelled"));
            }
            ZipEntryMeta::validate_entry_path(entry_name)?;
            if !src_path.exists() {
                return Err(RusmitError::not_found(format!(
                    "source path not found: {}",
                    src_path.display()
                )));
            }
            write_path_recursive(
                &mut writer,
                src_path,
                entry_name,
                password,
                strength,
                cancel,
                &mut buf,
            )?;
        }

        let buf_writer = writer.finish().map_err(map_zip_error)?;
        buf_writer
            .into_inner()
            .map_err(|e| RusmitError::from(e.into_error()))?
            .sync_all()?;
    }

    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("zip create_from_paths cancelled"));
    }
    fs::rename(&tmp_path, archive_path)?;
    guard.disarm();
    Ok(())
}

fn build_file_options<'a>(password: Option<&'a str>, strength: AesStrength) -> FileOptions<'a, ()> {
    let base = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    match (strength.to_zip_aes_mode(), password) {
        (Some(mode), Some(pw)) => base.with_aes_encryption(mode, pw),
        _ => base,
    }
}

fn write_path_recursive<W: Write + std::io::Seek>(
    writer: &mut ZipWriter<W>,
    src_path: &Path,
    entry_name: &str,
    password: Option<&str>,
    strength: AesStrength,
    cancel: &CancellationToken,
    buf: &mut [u8],
) -> RusmitResult<()> {
    if cancel.is_cancelled() {
        return Err(RusmitError::cancelled("zip create_from_paths cancelled"));
    }
    let meta = fs::metadata(src_path)?;
    if meta.is_dir() {
        let dir_name = if entry_name.ends_with('/') {
            entry_name.to_string()
        } else {
            format!("{entry_name}/")
        };
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        writer
            .add_directory(&dir_name, opts)
            .map_err(map_zip_error)?;
        for child in fs::read_dir(src_path)? {
            let child = child?;
            let child_name = child.file_name().to_string_lossy().into_owned();
            let child_entry = format!("{dir_name}{child_name}");
            ZipEntryMeta::validate_entry_path(&child_entry)?;
            write_path_recursive(
                writer,
                &child.path(),
                &child_entry,
                password,
                strength,
                cancel,
                buf,
            )?;
        }
    } else {
        let opts = build_file_options(password, strength);
        writer.start_file(entry_name, opts).map_err(map_zip_error)?;
        let mut src_file = File::open(src_path)?;
        loop {
            if cancel.is_cancelled() {
                return Err(RusmitError::cancelled("zip create_from_paths cancelled"));
            }
            let n = src_file.read(buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;

    fn build_aes_extra(vendor: [u8; 2], mode: u8) -> Vec<u8> {
        vec![
            0x01, 0x00, 0x02, 0x00, 0xAA, 0xBB, // preceding non-AES extra block
            0x01, 0x99, 0x07, 0x00, 0x02, 0x00, vendor[0], vendor[1], mode, 0x08, 0x00,
        ]
    }

    #[test]
    fn zip_meta_aes_extra_error_mapping_and_temp_guard_matrix() {
        let strength_cases = [
            (AesStrength::None, 0u16, None),
            (AesStrength::Aes128, 128, Some(AesMode::Aes128)),
            (AesStrength::Aes192, 192, Some(AesMode::Aes192)),
            (AesStrength::Aes256, 256, Some(AesMode::Aes256)),
        ];
        let mut s_checked = 0usize;
        for (st, bits, mode) in &strength_cases {
            assert_eq!(st.key_bits(), *bits);
            assert_eq!(st.to_zip_aes_mode(), *mode);
            let stream = AesZipDecryptStream::new("payload.bin", *st);
            assert_eq!(stream.strength, *st);
            s_checked += 1;
        }
        assert_eq!(s_checked, 4);

        let path_cases = [
            ("docs/readme.txt", true),
            ("nested/dir/", true),
            ("", false),
            ("bad\0name.txt", false),
            ("/abs/file.txt", false),
            ("\\win\\abs.txt", false),
            ("../etc/passwd", false),
            ("a/../../b", false),
            ("C:\\evil.txt", false),
        ];
        for (p, ok) in &path_cases {
            assert_eq!(ZipEntryMeta::validate_entry_path(p).is_ok(), *ok);
        }

        let extra_128 = build_aes_extra([0x41, 0x45], 0x01);
        let extra_192 = build_aes_extra([0x41, 0x45], 0x02);
        let extra_256 = build_aes_extra([0x41, 0x45], 0x03);
        let extra_unk = build_aes_extra([0x41, 0x45], 0x7F);
        let extra_bad_vendor = build_aes_extra([0x00, 0x00], 0x03);
        let extra_trunc = vec![0x01, 0x99, 0x10, 0x00, 0x01];
        assert_eq!(
            parse_aes_strength_from_extra(false, Some(&extra_256)),
            AesStrength::None
        );
        assert_eq!(parse_aes_strength_from_extra(true, None), AesStrength::None);
        assert_eq!(
            parse_aes_strength_from_extra(true, Some(&extra_128)),
            AesStrength::Aes128
        );
        assert_eq!(
            parse_aes_strength_from_extra(true, Some(&extra_192)),
            AesStrength::Aes192
        );
        assert_eq!(
            parse_aes_strength_from_extra(true, Some(&extra_256)),
            AesStrength::Aes256
        );
        assert_eq!(
            parse_aes_strength_from_extra(true, Some(&extra_unk)),
            AesStrength::None
        );
        assert_eq!(
            parse_aes_strength_from_extra(true, Some(&extra_bad_vendor)),
            AesStrength::None
        );
        assert_eq!(
            parse_aes_strength_from_extra(true, Some(&extra_trunc)),
            AesStrength::None
        );

        assert_eq!(
            map_zip_error(ZipError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "x"
            )))
            .kind,
            ErrorKind::NotFound
        );
        assert_eq!(
            map_zip_error(ZipError::InvalidPassword).kind,
            ErrorKind::AuthenticationFailed
        );
        assert_eq!(
            map_zip_error(ZipError::UnsupportedArchive(ZipError::PASSWORD_REQUIRED)).kind,
            ErrorKind::AuthenticationFailed
        );
        assert_eq!(
            map_zip_error(ZipError::UnsupportedArchive("other")).kind,
            ErrorKind::MalformedResponse
        );
        assert_eq!(
            map_zip_error(ZipError::FileNotFound).kind,
            ErrorKind::NotFound
        );
        assert_eq!(
            map_zip_error(ZipError::InvalidArchive("bad".into())).kind,
            ErrorKind::MalformedResponse
        );

        let tmp_p = temp_archive_path(Path::new("relative.zip"));
        assert!(tmp_p.to_string_lossy().contains(".relative.zip.tmp."));
        let guard_file = std::env::temp_dir().join(format!("rusmit_guard_{}", Uuid::new_v4()));
        fs::write(&guard_file, b"tmp").expect("write guard");
        drop(TempFileGuard::new(guard_file.clone()));
        assert!(!guard_file.exists());
    }

    async fn verify_zip_mode_roundtrip(
        svc: &LocalZipArchiveService,
        tmp_dir: &Path,
        single_src: &Path,
        idx: usize,
        strength: AesStrength,
        pw: Option<&str>,
    ) {
        let cancel = CancellationToken::new();
        let zip_path = tmp_dir.join(format!("bundle_{idx}.zip"));
        svc.create_from_paths(
            &zip_path,
            &[
                (single_src, "docs/note.txt".to_string()),
                (tmp_dir.join("tree").as_path(), "tree".to_string()),
            ],
            pw,
            strength,
            &cancel,
        )
        .await
        .expect("create_from_paths");

        let entries = svc.open(&zip_path).await.expect("open");
        assert!(entries.len() >= 3);
        let note_meta = entries
            .iter()
            .find(|e| e.file_name == "docs/note.txt")
            .expect("note");
        assert_eq!(note_meta.encryption, strength);

        let bytes = svc
            .read_entry_decrypted(&zip_path, "docs/note.txt", pw, &cancel)
            .await
            .expect("decrypt");
        assert_eq!(bytes, b"top secret payload 12345");

        if pw.is_some() {
            assert_eq!(
                svc.read_entry_decrypted(&zip_path, "docs/note.txt", Some("wrong"), &cancel)
                    .await
                    .expect_err("wrong pw")
                    .kind,
                ErrorKind::AuthenticationFailed
            );
            assert_eq!(
                svc.read_entry_decrypted(&zip_path, "docs/note.txt", None, &cancel)
                    .await
                    .expect_err("missing pw")
                    .kind,
                ErrorKind::AuthenticationFailed
            );
        }

        let out_dir = tmp_dir.join(format!("out_{idx}"));
        let extracted = svc
            .extract_all(&zip_path, &out_dir, pw, &cancel)
            .await
            .expect("ext");
        assert!(extracted.len() >= 3);
        assert_eq!(
            fs::read(out_dir.join("tree/sub/hello.txt")).expect("read nested"),
            b"nested payload"
        );
    }

    #[tokio::test]
    async fn local_zip_service_aes_strengths_nested_dirs_and_write_entries_matrix() {
        let tmp_dir = std::env::temp_dir().join(format!("rusmit_zip_mat_{}", Uuid::new_v4()));
        let nested_src = tmp_dir.join("tree/sub");
        fs::create_dir_all(&nested_src).expect("mkdir");
        fs::write(nested_src.join("hello.txt"), b"nested payload").expect("write nested");
        let single_src = tmp_dir.join("note.txt");
        fs::write(&single_src, b"top secret payload 12345").expect("write single");

        let svc = LocalZipArchiveService::new();
        let skel_zip = tmp_dir.join("skeleton.zip");
        svc.write_entries(
            &skel_zip,
            &[
                ZipEntryMeta {
                    file_name: "docs/".to_string(),
                    compressed_size: 0,
                    uncompressed_size: 0,
                    encryption: AesStrength::None,
                },
                ZipEntryMeta {
                    file_name: "docs/empty.txt".to_string(),
                    compressed_size: 0,
                    uncompressed_size: 0,
                    encryption: AesStrength::None,
                },
            ],
        )
        .await
        .expect("write_entries");
        assert_eq!(svc.open(&skel_zip).await.expect("open skel").len(), 2);

        let modes = [
            (AesStrength::None, None),
            (AesStrength::Aes128, Some("dummy-pass-128")),
            (AesStrength::Aes192, Some("dummy-pass-192")),
            (AesStrength::Aes256, Some("dummy-pass-256")),
        ];
        let mut tested = 0usize;
        for (idx, (strength, pw)) in modes.iter().enumerate() {
            verify_zip_mode_roundtrip(&svc, &tmp_dir, &single_src, idx, *strength, *pw).await;
            tested += 1;
        }
        assert_eq!(tested, modes.len());
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn local_zip_negative_missing_corrupt_zipslip_and_cancel_matrix() {
        let tmp_dir = std::env::temp_dir().join(format!("rusmit_zip_neg_{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).expect("create temp dir");
        let svc = LocalZipArchiveService::new();
        let cancel = CancellationToken::new();

        let missing_zip = tmp_dir.join("missing.zip");
        assert_eq!(
            svc.open(&missing_zip).await.unwrap_err().kind,
            ErrorKind::NotFound
        );
        assert_eq!(
            svc.read_entry_decrypted(&missing_zip, "a.txt", None, &cancel)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::NotFound
        );
        assert_eq!(
            svc.extract_all(&missing_zip, &tmp_dir.join("o"), None, &cancel)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::NotFound
        );

        let src = tmp_dir.join("in.txt");
        fs::write(&src, b"data").expect("write src");
        let bad_aes = svc
            .create_from_paths(
                &tmp_dir.join("b.zip"),
                &[(src.as_path(), "in.txt".into())],
                Some(""),
                AesStrength::Aes256,
                &cancel,
            )
            .await;
        assert_eq!(bad_aes.unwrap_err().kind, ErrorKind::ConfigurationInvalid);
        let no_src = svc
            .create_from_paths(
                &tmp_dir.join("n.zip"),
                &[(tmp_dir.join("x").as_path(), "x".into())],
                None,
                AesStrength::None,
                &cancel,
            )
            .await;
        assert_eq!(no_src.unwrap_err().kind, ErrorKind::NotFound);

        let corrupt = tmp_dir.join("corrupt.zip");
        fs::write(&corrupt, b"NOT_A_ZIP_HEADER").expect("write corrupt");
        assert_eq!(
            svc.open(&corrupt).await.unwrap_err().kind,
            ErrorKind::MalformedResponse
        );

        let slip_zip = tmp_dir.join("slip.zip");
        {
            let mut w = ZipWriter::new(File::create(&slip_zip).expect("slip file"));
            w.start_file("../escaped.txt", SimpleFileOptions::default())
                .expect("slip entry");
            w.write_all(b"evil").expect("write");
            w.finish().expect("finish");
        }
        assert_eq!(
            svc.open(&slip_zip).await.unwrap_err().kind,
            ErrorKind::InvalidPath
        );
        assert_eq!(
            svc.extract_all(&slip_zip, &tmp_dir.join("extract"), None, &cancel)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::InvalidPath
        );
        assert!(!tmp_dir.join("escaped.txt").exists());

        let valid_zip = tmp_dir.join("valid.zip");
        svc.create_from_paths(
            &valid_zip,
            &[(src.as_path(), "in.txt".into())],
            None,
            AesStrength::None,
            &cancel,
        )
        .await
        .expect("valid zip");
        assert_eq!(
            svc.read_entry_decrypted(&valid_zip, "absent.txt", None, &cancel)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::NotFound
        );

        let pre = CancellationToken::new();
        pre.cancel();
        let aborted = tmp_dir.join("aborted.zip");
        assert_eq!(
            svc.create_from_paths(
                &aborted,
                &[(src.as_path(), "in.txt".into())],
                None,
                AesStrength::None,
                &pre
            )
            .await
            .unwrap_err()
            .kind,
            ErrorKind::Cancelled
        );
        assert_eq!(
            svc.read_entry_decrypted(&valid_zip, "in.txt", None, &pre)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::Cancelled
        );
        assert_eq!(
            svc.extract_all(&valid_zip, &tmp_dir.join("co"), None, &pre)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::Cancelled
        );
        assert!(!aborted.exists());
        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
