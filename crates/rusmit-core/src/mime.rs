use std::path::Path;

#[derive(Debug, Default, Clone, Copy)]
pub struct MimeTypeRegistry;

impl MimeTypeRegistry {
    fn classify_extension(ext: &str) -> (&'static str, &'static str) {
        let norm = ext.trim().trim_start_matches('.').to_ascii_lowercase();
        match norm.as_str() {
            "txt" | "log" | "conf" | "ini" | "env" => ("text/plain", "public.plain-text"),
            "md" | "markdown" => ("text/markdown", "net.daringfireball.markdown"),
            "csv" => ("text/csv", "public.comma-separated-values-text"),
            "tsv" => (
                "text/tab-separated-values",
                "public.tab-separated-values-text",
            ),
            "html" | "htm" => ("text/html", "public.html"),
            "css" => ("text/css", "public.css"),
            "js" | "mjs" | "cjs" => ("application/javascript", "com.netscape.javascript-source"),
            "ts" | "tsx" => ("application/typescript", "public.typescript-source"),
            "json" => ("application/json", "public.json"),
            "xml" => ("application/xml", "public.xml"),
            "plist" => ("application/xml", "com.apple.property-list"),
            "svg" => ("image/svg+xml", "public.svg-image"),
            "yaml" | "yml" => ("application/yaml", "public.yaml"),
            "toml" => ("application/toml", "public.toml"),
            "rs" => ("text/x-rust", "public.rust-source"),
            "py" => ("text/x-python", "public.python-script"),
            "swift" => ("text/x-swift", "public.swift-source"),
            "c" => ("text/x-c", "public.c-source"),
            "h" => ("text/x-c", "public.c-header"),
            "cc" | "cpp" | "cxx" => ("text/x-c++", "public.c-plus-plus-source"),
            "hpp" => ("text/x-c++", "public.c-plus-plus-header"),
            "java" => ("text/x-java-source", "com.sun.java-source"),
            "go" => ("text/x-go", "public.go-source"),
            "sh" | "bash" | "zsh" => ("application/x-sh", "public.shell-script"),
            "sql" => ("application/sql", "public.sql"),
            "pdf" => ("application/pdf", "com.adobe.pdf"),
            "rtf" => ("application/rtf", "public.rtf"),
            "png" => ("image/png", "public.png"),
            "jpg" | "jpeg" => ("image/jpeg", "public.jpeg"),
            "gif" => ("image/gif", "com.compuserve.gif"),
            "webp" => ("image/webp", "org.webmproject.webp"),
            "ico" => ("image/x-icon", "com.microsoft.ico"),
            "heic" => ("image/heic", "public.heic"),
            "heif" => ("image/heic", "public.heif"),
            "tif" | "tiff" => ("image/tiff", "public.tiff"),
            "bmp" => ("image/bmp", "com.microsoft.bmp"),
            "mp3" => ("audio/mpeg", "public.mp3"),
            "wav" => ("audio/wav", "com.microsoft.waveform-audio"),
            "flac" => ("audio/flac", "org.xiph.flac"),
            "aac" => ("audio/mp4", "public.aac-audio"),
            "m4a" => ("audio/mp4", "public.mpeg-4-audio"),
            "ogg" => ("audio/ogg", "org.xiph.ogg-vorbis"),
            "mp4" | "m4v" => ("video/mp4", "public.mpeg-4"),
            "mov" => ("video/quicktime", "com.apple.quicktime-movie"),
            "mkv" => ("video/x-matroska", "org.matroska.mkv"),
            "webm" => ("video/webm", "org.webmproject.webm"),
            "avi" => ("video/x-msvideo", "public.avi"),
            "zip" => ("application/zip", "public.zip-archive"),
            "gz" | "gzip" => ("application/gzip", "org.gnu.gnu-zip-archive"),
            "tar" => ("application/x-tar", "public.tar-archive"),
            "bz2" => ("application/x-bzip2", "public.bzip2-archive"),
            "xz" => ("application/x-xz", "org.tukaani.xz-archive"),
            "7z" => ("application/x-7z-compressed", "org.7-zip.7-zip-archive"),
            "rar" => ("application/vnd.rar", "com.rarlab.rar-archive"),
            "dmg" => ("application/x-apple-diskimage", "com.apple.disk-image-udif"),
            "iso" => ("application/x-iso9660-image", "public.iso-image"),
            "wasm" => ("application/wasm", "org.webassembly.wasm"),
            _ => ("application/octet-stream", "public.data"),
        }
    }

    pub fn mime_for_extension(ext: &str) -> &'static str {
        Self::classify_extension(ext).0
    }

    pub fn uttype_for_extension(ext: &str) -> &'static str {
        Self::classify_extension(ext).1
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
    fn mime_and_uttype_extension_and_path_matrix() {
        let ext_cases = [
            ("txt", "text/plain", "public.plain-text"),
            (" .ENV ", "text/plain", "public.plain-text"),
            ("md", "text/markdown", "net.daringfireball.markdown"),
            ("csv", "text/csv", "public.comma-separated-values-text"),
            (
                "tsv",
                "text/tab-separated-values",
                "public.tab-separated-values-text",
            ),
            ("html", "text/html", "public.html"),
            ("css", "text/css", "public.css"),
            (
                "mjs",
                "application/javascript",
                "com.netscape.javascript-source",
            ),
            ("tsx", "application/typescript", "public.typescript-source"),
            ("json", "application/json", "public.json"),
            ("svg", "image/svg+xml", "public.svg-image"),
            ("xml", "application/xml", "public.xml"),
            ("plist", "application/xml", "com.apple.property-list"),
            ("yaml", "application/yaml", "public.yaml"),
            ("toml", "application/toml", "public.toml"),
            ("rs", "text/x-rust", "public.rust-source"),
            ("py", "text/x-python", "public.python-script"),
            ("swift", "text/x-swift", "public.swift-source"),
            ("c", "text/x-c", "public.c-source"),
            ("h", "text/x-c", "public.c-header"),
            ("cpp", "text/x-c++", "public.c-plus-plus-source"),
            ("hpp", "text/x-c++", "public.c-plus-plus-header"),
            ("java", "text/x-java-source", "com.sun.java-source"),
            ("go", "text/x-go", "public.go-source"),
            ("zsh", "application/x-sh", "public.shell-script"),
            ("sql", "application/sql", "public.sql"),
            ("pdf", "application/pdf", "com.adobe.pdf"),
            ("rtf", "application/rtf", "public.rtf"),
            (".PNG", "image/png", "public.png"),
            ("jpeg", "image/jpeg", "public.jpeg"),
            ("gif", "image/gif", "com.compuserve.gif"),
            ("webp", "image/webp", "org.webmproject.webp"),
            ("ico", "image/x-icon", "com.microsoft.ico"),
            ("heic", "image/heic", "public.heic"),
            ("heif", "image/heic", "public.heif"),
            ("tiff", "image/tiff", "public.tiff"),
            ("bmp", "image/bmp", "com.microsoft.bmp"),
            ("mp3", "audio/mpeg", "public.mp3"),
            ("wav", "audio/wav", "com.microsoft.waveform-audio"),
            ("flac", "audio/flac", "org.xiph.flac"),
            ("aac", "audio/mp4", "public.aac-audio"),
            ("m4a", "audio/mp4", "public.mpeg-4-audio"),
            ("ogg", "audio/ogg", "org.xiph.ogg-vorbis"),
            ("mp4", "video/mp4", "public.mpeg-4"),
            ("mov", "video/quicktime", "com.apple.quicktime-movie"),
            ("mkv", "video/x-matroska", "org.matroska.mkv"),
            ("webm", "video/webm", "org.webmproject.webm"),
            ("avi", "video/x-msvideo", "public.avi"),
            ("zip", "application/zip", "public.zip-archive"),
            ("gz", "application/gzip", "org.gnu.gnu-zip-archive"),
            ("tar", "application/x-tar", "public.tar-archive"),
            ("bz2", "application/x-bzip2", "public.bzip2-archive"),
            ("xz", "application/x-xz", "org.tukaani.xz-archive"),
            (
                "7z",
                "application/x-7z-compressed",
                "org.7-zip.7-zip-archive",
            ),
            ("rar", "application/vnd.rar", "com.rarlab.rar-archive"),
            (
                "dmg",
                "application/x-apple-diskimage",
                "com.apple.disk-image-udif",
            ),
            ("iso", "application/x-iso9660-image", "public.iso-image"),
            ("wasm", "application/wasm", "org.webassembly.wasm"),
            ("unknown_xyz", "application/octet-stream", "public.data"),
        ];

        let mut checked = 0usize;
        for (ext, exp_mime, exp_uti) in &ext_cases {
            assert_eq!(MimeTypeRegistry::mime_for_extension(ext), *exp_mime);
            assert_eq!(MimeTypeRegistry::uttype_for_extension(ext), *exp_uti);
            checked += 1;
        }
        assert_eq!(checked, ext_cases.len());

        let path_cases = [
            (
                "/tmp/archive.tar.gz",
                "application/gzip",
                "org.gnu.gnu-zip-archive",
            ),
            ("/var/www/logo.SVG", "image/svg+xml", "public.svg-image"),
            ("Makefile", "application/octet-stream", "public.data"),
        ];
        for (p, exp_mime, exp_uti) in &path_cases {
            assert_eq!(MimeTypeRegistry::mime_for_path(Path::new(p)), *exp_mime);
            assert_eq!(MimeTypeRegistry::uttype_for_path(Path::new(p)), *exp_uti);
        }
        assert_eq!(
            MimeTypeRegistry::mime_for_path(Path::new("README")),
            "application/octet-stream"
        );
    }
}
