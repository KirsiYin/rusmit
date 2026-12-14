use std::path::Path;

#[derive(Debug, Default, Clone, Copy)]
pub struct MimeTypeRegistry;

impl MimeTypeRegistry {
    pub fn mime_for_extension(ext: &str) -> &'static str {
        let norm = ext.trim().trim_start_matches('.').to_ascii_lowercase();
        match norm.as_str() {
            "txt" | "log" | "conf" | "ini" | "env" => "text/plain",
            "md" | "markdown" => "text/markdown",
            "csv" => "text/csv",
            "tsv" => "text/tab-separated-values",
            "html" | "htm" => "text/html",
            "css" => "text/css",
            "js" | "mjs" | "cjs" => "application/javascript",
            "ts" | "tsx" => "application/typescript",
            "json" => "application/json",
            "xml" | "plist" | "svg" if norm == "svg" => "image/svg+xml",
            "xml" | "plist" => "application/xml",
            "yaml" | "yml" => "application/yaml",
            "toml" => "application/toml",
            "rs" => "text/x-rust",
            "py" => "text/x-python",
            "swift" => "text/x-swift",
            "c" | "h" => "text/x-c",
            "cc" | "cpp" | "cxx" | "hpp" => "text/x-c++",
            "java" => "text/x-java-source",
            "go" => "text/x-go",
            "sh" | "bash" | "zsh" => "application/x-sh",
            "sql" => "application/sql",
            "pdf" => "application/pdf",
            "rtf" => "application/rtf",
            "png" => "image/png",
            "jpg" | "jpeg" => "image/jpeg",
            "gif" => "image/gif",
            "webp" => "image/webp",
            "ico" => "image/x-icon",
            "heic" | "heif" => "image/heic",
            "tif" | "tiff" => "image/tiff",
            "bmp" => "image/bmp",
            "mp3" => "audio/mpeg",
            "wav" => "audio/wav",
            "flac" => "audio/flac",
            "aac" | "m4a" => "audio/mp4",
            "ogg" => "audio/ogg",
            "mp4" | "m4v" => "video/mp4",
            "mov" => "video/quicktime",
            "mkv" => "video/x-matroska",
            "webm" => "video/webm",
            "avi" => "video/x-msvideo",
            "zip" => "application/zip",
            "gz" | "gzip" => "application/gzip",
            "tar" => "application/x-tar",
            "bz2" => "application/x-bzip2",
            "xz" => "application/x-xz",
            "7z" => "application/x-7z-compressed",
            "rar" => "application/vnd.rar",
            "dmg" => "application/x-apple-diskimage",
            "iso" => "application/x-iso9660-image",
            "wasm" => "application/wasm",
            _ => "application/octet-stream",
        }
    }

    pub fn uttype_for_extension(ext: &str) -> &'static str {
        let norm = ext.trim().trim_start_matches('.').to_ascii_lowercase();
        match norm.as_str() {
            "txt" | "log" | "conf" | "ini" | "env" => "public.plain-text",
            "md" | "markdown" => "net.daringfireball.markdown",
            "csv" => "public.comma-separated-values-text",
            "tsv" => "public.tab-separated-values-text",
            "html" | "htm" => "public.html",
            "css" => "public.css",
            "js" | "mjs" | "cjs" => "com.netscape.javascript-source",
            "ts" | "tsx" => "public.typescript-source",
            "json" => "public.json",
            "xml" => "public.xml",
            "plist" => "com.apple.property-list",
            "yaml" | "yml" => "public.yaml",
            "toml" => "public.toml",
            "rs" => "public.rust-source",
            "py" => "public.python-script",
            "swift" => "public.swift-source",
            "c" => "public.c-source",
            "h" => "public.c-header",
            "cc" | "cpp" | "cxx" => "public.c-plus-plus-source",
            "hpp" => "public.c-plus-plus-header",
            "java" => "com.sun.java-source",
            "go" => "public.go-source",
            "sh" | "bash" | "zsh" => "public.shell-script",
            "sql" => "public.sql",
            "pdf" => "com.adobe.pdf",
            "rtf" => "public.rtf",
            "png" => "public.png",
            "jpg" | "jpeg" => "public.jpeg",
            "gif" => "com.compuserve.gif",
            "webp" => "org.webmproject.webp",
            "svg" => "public.svg-image",
            "ico" => "com.microsoft.ico",
            "heic" => "public.heic",
            "heif" => "public.heif",
            "tif" | "tiff" => "public.tiff",
            "bmp" => "com.microsoft.bmp",
            "mp3" => "public.mp3",
            "wav" => "com.microsoft.waveform-audio",
            "flac" => "org.xiph.flac",
            "aac" => "public.aac-audio",
            "m4a" => "public.mpeg-4-audio",
            "ogg" => "org.xiph.ogg-vorbis",
            "mp4" | "m4v" => "public.mpeg-4",
            "mov" => "com.apple.quicktime-movie",
            "mkv" => "org.matroska.mkv",
            "webm" => "org.webmproject.webm",
            "avi" => "public.avi",
            "zip" => "public.zip-archive",
            "gz" | "gzip" => "org.gnu.gnu-zip-archive",
            "tar" => "public.tar-archive",
            "bz2" => "public.bzip2-archive",
            "xz" => "org.tukaani.xz-archive",
            "7z" => "org.7-zip.7-zip-archive",
            "rar" => "com.rarlab.rar-archive",
            "dmg" => "com.apple.disk-image-udif",
            "iso" => "public.iso-image",
            "wasm" => "org.webassembly.wasm",
            _ => "public.data",
        }
    }

    pub fn mime_for_path(path: &Path) -> &'static str {
        path.extension()
            .and_then(|e| e.to_str())
            .map(Self::mime_for_extension)
            .unwrap_or("application/octet-stream")
    }

    pub fn uttype_for_path(path: &Path) -> &'static str {
        path.extension()
            .and_then(|e| e.to_str())
            .map(Self::uttype_for_extension)
            .unwrap_or("public.data")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_common_mime_and_uttype() {
        assert_eq!(MimeTypeRegistry::mime_for_extension("txt"), "text/plain");
        assert_eq!(MimeTypeRegistry::mime_for_extension(".PNG"), "image/png");
        assert_eq!(
            MimeTypeRegistry::mime_for_extension("zip"),
            "application/zip"
        );
        assert_eq!(
            MimeTypeRegistry::mime_for_extension("unknown_xyz"),
            "application/octet-stream"
        );

        assert_eq!(
            MimeTypeRegistry::uttype_for_extension("txt"),
            "public.plain-text"
        );
        assert_eq!(
            MimeTypeRegistry::uttype_for_extension(".zip"),
            "public.zip-archive"
        );
        assert_eq!(
            MimeTypeRegistry::uttype_for_extension("unknown_xyz"),
            "public.data"
        );
    }

    #[test]
    fn resolves_from_paths() {
        assert_eq!(
            MimeTypeRegistry::mime_for_path(Path::new("/tmp/archive.tar.gz")),
            "application/gzip"
        );
        assert_eq!(
            MimeTypeRegistry::uttype_for_path(Path::new("README")),
            "public.data"
        );
    }
}
