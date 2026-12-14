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

        tokio::task::spawn_blocking(move || {
            read_entry_decrypted_blocking(&archive_path, &entry_name, password.as_deref(), &cancel)
        })
        .await
        .map_err(|e| {
            RusmitError::new(
                crate::error::ErrorKind::Internal,
                format!("zip task panicked: {e}"),
            )
        })?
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

        tokio::task::spawn_blocking(move || {
            extract_all_blocking(&archive_path, &dest_dir, password.as_deref(), &cancel)
        })
        .await
        .map_err(|e| {
            RusmitError::new(
                crate::error::ErrorKind::Internal,
                format!("zip task panicked: {e}"),
            )
        })?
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

        tokio::task::spawn_blocking(move || {
            create_from_paths_blocking(
                &archive_path,
                &owned_sources,
                password.as_deref(),
                strength,
                &cancel,
            )
        })
        .await
        .map_err(|e| {
            RusmitError::new(
                crate::error::ErrorKind::Internal,
                format!("zip task panicked: {e}"),
            )
        })?
    }
}

#[async_trait]
impl ZipArchiveService for LocalZipArchiveService {
    async fn open(&self, archive_path: &Path) -> RusmitResult<Vec<ZipEntryMeta>> {
        let archive_path = archive_path.to_path_buf();
        tokio::task::spawn_blocking(move || open_blocking(&archive_path))
            .await
            .map_err(|e| {
                RusmitError::new(
                    crate::error::ErrorKind::Internal,
                    format!("zip task panicked: {e}"),
                )
            })?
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
        tokio::task::spawn_blocking(move || write_entries_blocking(&archive_path, &entries))
            .await
            .map_err(|e| {
                RusmitError::new(
                    crate::error::ErrorKind::Internal,
                    format!("zip task panicked: {e}"),
                )
            })?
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

fn parse_aes_strength_from_extra(encrypted: bool, extra_data: Option<&[u8]>) -> AesStrength {
    if !encrypted {
        return AesStrength::None;
    }
    if let Some(data) = extra_data {
        let mut idx = 0usize;
        while idx + 4 <= data.len() {
            let header_id = u16::from_le_bytes([data[idx], data[idx + 1]]);
            let size = u16::from_le_bytes([data[idx + 2], data[idx + 3]]) as usize;
            let payload_start = idx + 4;
            let Some(payload_end) = payload_start.checked_add(size) else {
                break;
            };
            if payload_end > data.len() {
                break;
            }
            if header_id == 0x9901 && size == 7 {
                let vendor_id =
                    u16::from_le_bytes([data[payload_start + 2], data[payload_start + 3]]);
                if vendor_id == 0x4541 {
                    return match data[payload_start + 4] {
                        0x01 => AesStrength::Aes128,
                        0x02 => AesStrength::Aes192,
                        0x03 => AesStrength::Aes256,
                        _ => AesStrength::None,
                    };
                }
            }
            idx = payload_end;
        }
    }
    // Legacy ZipCrypto or unspecified encryption: default indicator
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

fn open_blocking(archive_path: &Path) -> RusmitResult<Vec<ZipEntryMeta>> {
    if !archive_path.exists() {
        return Err(RusmitError::not_found(format!(
            "ZIP archive not found: {}",
            archive_path.display()
        )));
    }
    let file = File::open(archive_path)?;
    let mut archive = ZipArchive::new(BufReader::new(file)).map_err(map_zip_error)?;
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
    if !archive_path.exists() {
        return Err(RusmitError::not_found(format!(
            "ZIP archive not found: {}",
            archive_path.display()
        )));
    }
    let file = File::open(archive_path)?;
    let mut archive = ZipArchive::new(BufReader::new(file)).map_err(map_zip_error)?;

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
        let n = entry.read(&mut buf).map_err(|e| {
            // zip crate surfaces InvalidPassword or corrupt AEAD MAC via io::Error on read
            let msg = e.to_string();
            if msg.to_ascii_lowercase().contains("password")
                || msg.to_ascii_lowercase().contains("authentication")
            {
                RusmitError::auth_failed(format!("ZIP decryption failed: {msg}"))
            } else {
                RusmitError::from(e)
            }
        })?;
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
    if !archive_path.exists() {
        return Err(RusmitError::not_found(format!(
            "ZIP archive not found: {}",
            archive_path.display()
        )));
    }

    // Pre-validate every entry path before creating any files on disk (ZipSlip fail-closed).
    let file = File::open(archive_path)?;
    let mut archive = ZipArchive::new(BufReader::new(file)).map_err(map_zip_error)?;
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
            let n = entry.read(&mut buf).map_err(|e| {
                let msg = e.to_string();
                if msg.to_ascii_lowercase().contains("password")
                    || msg.to_ascii_lowercase().contains("authentication")
                {
                    RusmitError::auth_failed(format!("ZIP decryption failed: {msg}"))
                } else {
                    RusmitError::from(e)
                }
            })?;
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

    #[test]
    fn zip_archive_contract_shapes() {
        let meta = ZipEntryMeta {
            file_name: "docs/readme.txt".to_string(),
            compressed_size: 128,
            uncompressed_size: 256,
            encryption: AesStrength::Aes256,
        };
        assert!(ZipEntryMeta::validate_entry_path(&meta.file_name).is_ok());
        assert_eq!(meta.encryption.key_bits(), 256);
    }

    #[test]
    fn zip_entry_rejects_traversal() {
        let err = ZipEntryMeta::validate_entry_path("../etc/passwd")
            .expect_err("traversal must be rejected");
        assert_eq!(err.kind, ErrorKind::InvalidPath);
        assert!(ZipEntryMeta::validate_entry_path("/abs/file").is_err());
        assert!(ZipEntryMeta::validate_entry_path("C:\\evil.txt").is_err());
    }

    #[test]
    fn aes_strength_enum_maps_256() {
        let stream = AesZipDecryptStream::new("secret.bin", AesStrength::Aes256);
        assert_eq!(stream.strength, AesStrength::Aes256);
        assert_eq!(stream.strength.key_bits(), 256);
    }

    #[tokio::test]
    async fn local_zip_aes256_roundtrip_and_wrong_password_rejected() {
        let tmp_dir = std::env::temp_dir().join(format!("rusmit_zip_test_{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).expect("create temp dir");
        let src_file = tmp_dir.join("secret.txt");
        fs::write(&src_file, b"top secret payload 12345").expect("write source");
        let zip_path = tmp_dir.join("bundle.zip");
        let extract_dir = tmp_dir.join("out");

        let svc = LocalZipArchiveService::new();
        let cancel = CancellationToken::new();

        svc.create_from_paths(
            &zip_path,
            &[(src_file.as_path(), "docs/secret.txt".to_string())],
            Some("correct-horse-battery"),
            AesStrength::Aes256,
            &cancel,
        )
        .await
        .expect("create encrypted zip");

        let entries = svc.open(&zip_path).await.expect("open zip");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].file_name, "docs/secret.txt");
        assert_eq!(entries[0].encryption, AesStrength::Aes256);

        let decrypted = svc
            .read_entry_decrypted(
                &zip_path,
                "docs/secret.txt",
                Some("correct-horse-battery"),
                &cancel,
            )
            .await
            .expect("decrypt with right password");
        assert_eq!(decrypted, b"top secret payload 12345");

        let wrong_pw = svc
            .read_entry_decrypted(&zip_path, "docs/secret.txt", Some("wrong-pw"), &cancel)
            .await
            .expect_err("wrong password must fail");
        assert_eq!(wrong_pw.kind, ErrorKind::AuthenticationFailed);

        let missing_pw = svc
            .read_entry_decrypted(&zip_path, "docs/secret.txt", None, &cancel)
            .await
            .expect_err("missing password must fail");
        assert_eq!(missing_pw.kind, ErrorKind::AuthenticationFailed);

        let extracted = svc
            .extract_all(
                &zip_path,
                &extract_dir,
                Some("correct-horse-battery"),
                &cancel,
            )
            .await
            .expect("extract all");
        assert_eq!(extracted.len(), 1);
        assert_eq!(
            fs::read(extract_dir.join("docs/secret.txt")).expect("read extracted"),
            b"top secret payload 12345"
        );

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn local_zip_rejects_zipslip_and_corrupt_and_cleans_temp_on_cancel() {
        let tmp_dir = std::env::temp_dir().join(format!("rusmit_zip_neg_{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).expect("create temp dir");
        let svc = LocalZipArchiveService::new();
        let cancel = CancellationToken::new();

        // Corrupt ZIP -> MalformedResponse
        let corrupt = tmp_dir.join("corrupt.zip");
        fs::write(&corrupt, b"NOT_A_ZIP_HEADER").expect("write corrupt");
        let err = svc.open(&corrupt).await.expect_err("corrupt zip must fail");
        assert_eq!(err.kind, ErrorKind::MalformedResponse);

        // Craft ZipSlip archive directly with zip::ZipWriter raw name
        let slip_zip = tmp_dir.join("slip.zip");
        {
            let f = File::create(&slip_zip).expect("create slip zip");
            let mut w = ZipWriter::new(f);
            w.start_file("../escaped.txt", SimpleFileOptions::default())
                .expect("start slip entry");
            w.write_all(b"evil").expect("write slip entry");
            w.finish().expect("finish slip");
        }
        let open_err = svc
            .open(&slip_zip)
            .await
            .expect_err("ZipSlip must fail on open");
        assert_eq!(open_err.kind, ErrorKind::InvalidPath);

        let extract_err = svc
            .extract_all(&slip_zip, &tmp_dir.join("extract"), None, &cancel)
            .await
            .expect_err("ZipSlip must fail on extract_all");
        assert_eq!(extract_err.kind, ErrorKind::InvalidPath);
        assert!(!tmp_dir.join("escaped.txt").exists());

        // Cancelled create_from_paths leaves no archive or .tmp.* leftover
        let src = tmp_dir.join("in.txt");
        fs::write(&src, b"data").expect("write src");
        let aborted_zip = tmp_dir.join("aborted.zip");
        let pre_cancel = CancellationToken::new();
        pre_cancel.cancel();
        let cancel_err = svc
            .create_from_paths(
                &aborted_zip,
                &[(src.as_path(), "in.txt".to_string())],
                None,
                AesStrength::None,
                &pre_cancel,
            )
            .await
            .expect_err("cancelled create must fail");
        assert_eq!(cancel_err.kind, ErrorKind::Cancelled);
        assert!(!aborted_zip.exists());
        let leftovers: Vec<_> = fs::read_dir(&tmp_dir)
            .expect("read_dir")
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "temp files must be cleaned up");

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
