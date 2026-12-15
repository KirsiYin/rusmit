use chrono::{DateTime, Utc};
use rusmit_core::{EncodingDetector, MimeTypeRegistry};
use rusmit_vfs::VfsPath;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EditorSyntax {
    #[default]
    PlainText,
    Json,
    Toml,
    Yaml,
    Markdown,
    Rust,
    Html,
    Css,
    JavaScript,
    Shell,
    Xml,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseEditorGuard {
    AllowImmediate,
    ConfirmSaveDiscardCancel,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuickLookPreviewKind {
    #[default]
    Text,
    Hex,
    Image,
    Metadata,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickLookPreviewModel {
    pub active: bool,
    pub preview_path: Option<VfsPath>,
    pub kind: QuickLookPreviewKind,
    pub title: String,
    pub text_preview: Option<String>,
    pub hex_preview: Option<String>,
    pub mime_type: Option<String>,
    pub size_bytes: u64,
    pub modified_at: Option<DateTime<Utc>>,
    pub image_bytes: Option<Vec<u8>>,
}

impl Default for QuickLookPreviewModel {
    fn default() -> Self {
        Self {
            active: false,
            preview_path: None,
            kind: QuickLookPreviewKind::Text,
            title: String::new(),
            text_preview: None,
            hex_preview: None,
            mime_type: None,
            size_bytes: 0,
            modified_at: None,
            image_bytes: None,
        }
    }
}

impl QuickLookPreviewModel {
    pub fn open_bytes(&mut self, path: VfsPath, bytes: &[u8], modified_at: Option<DateTime<Utc>>) {
        let name = path.file_name().unwrap_or(path.as_str()).to_string();
        let mime = MimeTypeRegistry::mime_for_path(Path::new(path.as_str())).to_string();
        self.active = true;
        self.preview_path = Some(path);
        self.title = name;
        self.mime_type = Some(mime.clone());
        self.size_bytes = bytes.len() as u64;
        self.modified_at = modified_at;
        self.text_preview = None;
        self.hex_preview = None;
        self.image_bytes = None;

        if mime.starts_with("image/") {
            self.kind = QuickLookPreviewKind::Image;
            self.image_bytes = Some(bytes.to_vec());
            return;
        }

        let sample = &bytes[..bytes.len().min(4096)];
        let looks_binary = sample.contains(&0);
        if looks_binary {
            self.kind = QuickLookPreviewKind::Hex;
            self.hex_preview = Some(format_hex_dump(&bytes[..bytes.len().min(1024)]));
        } else {
            self.kind = QuickLookPreviewKind::Text;
            let text = EncodingDetector::new(false)
                .detect(bytes)
                .map(|d| d.decoded)
                .unwrap_or_else(|_| String::from_utf8_lossy(bytes).into_owned());
            let preview_text: String = text.chars().take(64 * 1024).collect();
            self.text_preview = Some(preview_text);
        }
    }

    pub fn close(&mut self) {
        self.active = false;
    }
}

fn format_hex_dump(bytes: &[u8]) -> String {
    let mut lines = Vec::new();
    for (offset, chunk) in bytes.chunks(16).enumerate() {
        let hex_parts: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        let ascii: String = chunk
            .iter()
            .map(|&b| {
                if b.is_ascii_graphic() || b == b' ' {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        lines.push(format!(
            "{:08x}  {:<47}  |{ascii}|",
            offset * 16,
            hex_parts.join(" ")
        ));
    }
    lines.join("\n")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteEditorModel {
    pub remote_path: VfsPath,
    pub encoding: String,
    pub content: String,
    pub dirty: bool,
    pub quicklook: QuickLookPreviewModel,
    pub open: bool,
    pub local_staging_path: Option<PathBuf>,
    pub syntax: EditorSyntax,
    pub show_line_numbers: bool,
    pub word_wrap: bool,
    pub cursor_line: usize,
    pub cursor_col: usize,
    pub remote_modified_at: Option<DateTime<Utc>>,
    pub remote_size_bytes: Option<u64>,
    pub conflict_detected: bool,
    pub saving: bool,
    pub save_error: Option<String>,
    pub available_encodings: Vec<String>,
}

impl Default for RemoteEditorModel {
    fn default() -> Self {
        Self {
            remote_path: VfsPath::root(),
            encoding: "UTF-8".to_string(),
            content: String::new(),
            dirty: false,
            quicklook: QuickLookPreviewModel::default(),
            open: false,
            local_staging_path: None,
            syntax: EditorSyntax::PlainText,
            show_line_numbers: true,
            word_wrap: false,
            cursor_line: 1,
            cursor_col: 1,
            remote_modified_at: None,
            remote_size_bytes: None,
            conflict_detected: false,
            saving: false,
            save_error: None,
            available_encodings: vec![
                "UTF-8".to_string(),
                "ISO-8859-1".to_string(),
                "Windows-1252".to_string(),
                "UTF-16LE".to_string(),
                "Shift_JIS".to_string(),
            ],
        }
    }
}

impl RemoteEditorModel {
    pub fn edit_content(&mut self, next: impl Into<String>) {
        self.content = next.into();
        self.dirty = true;
        self.save_error = None;
    }

    /// Marks the document as saved ONLY after remote upload completes successfully.
    pub fn mark_saved(&mut self) {
        self.dirty = false;
        self.saving = false;
        self.save_error = None;
        self.conflict_detected = false;
    }

    pub fn mark_save_failed(&mut self, error: impl Into<String>) {
        self.saving = false;
        self.dirty = true;
        self.save_error = Some(error.into());
    }

    pub fn line_count(&self) -> usize {
        self.content.split('\n').count().max(1)
    }

    pub fn line_numbers(&self) -> Vec<usize> {
        (1..=self.line_count()).collect()
    }

    pub fn request_close(&self) -> CloseEditorGuard {
        if self.dirty {
            CloseEditorGuard::ConfirmSaveDiscardCancel
        } else {
            CloseEditorGuard::AllowImmediate
        }
    }

    pub fn detect_syntax_from_path(path: &VfsPath) -> EditorSyntax {
        let ext = path
            .file_name()
            .and_then(|n| n.rsplit_once('.'))
            .map(|(_, e)| e.to_ascii_lowercase())
            .unwrap_or_default();
        match ext.as_str() {
            "json" => EditorSyntax::Json,
            "toml" => EditorSyntax::Toml,
            "yml" | "yaml" => EditorSyntax::Yaml,
            "md" | "markdown" => EditorSyntax::Markdown,
            "rs" => EditorSyntax::Rust,
            "html" | "htm" => EditorSyntax::Html,
            "css" => EditorSyntax::Css,
            "js" | "ts" | "jsx" | "tsx" => EditorSyntax::JavaScript,
            "sh" | "zsh" | "bash" => EditorSyntax::Shell,
            "xml" | "plist" => EditorSyntax::Xml,
            _ => EditorSyntax::PlainText,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_editor_lifecycle_dirty_save_guards_and_quicklook() {
        let mut editor = RemoteEditorModel::default();
        assert_eq!(editor.encoding, "UTF-8");
        assert!(!editor.dirty && !editor.open);
        assert_eq!(editor.line_count(), 1);
        assert_eq!(editor.line_numbers(), vec![1]);
        assert_eq!(editor.request_close(), CloseEditorGuard::AllowImmediate);
        assert_eq!(editor.available_encodings.len(), 5);

        editor.open = true;
        editor.edit_content("alpha\nbeta\ngamma");
        assert!(editor.dirty);
        assert_eq!(editor.line_count(), 3);
        assert_eq!(editor.line_numbers(), vec![1, 2, 3]);
        assert_eq!(
            editor.request_close(),
            CloseEditorGuard::ConfirmSaveDiscardCancel
        );

        editor.saving = true;
        editor.conflict_detected = true;
        editor.mark_save_failed("network timeout");
        assert!(!editor.saving && editor.dirty);
        assert_eq!(editor.save_error.as_deref(), Some("network timeout"));
        assert_eq!(
            editor.request_close(),
            CloseEditorGuard::ConfirmSaveDiscardCancel
        );

        editor.edit_content("alpha\nbeta\ngamma\ndelta");
        assert!(editor.save_error.is_none());
        editor.mark_saved();
        assert!(!editor.dirty && !editor.saving && !editor.conflict_detected);
        assert_eq!(editor.request_close(), CloseEditorGuard::AllowImmediate);

        let mut ql = QuickLookPreviewModel::default();
        ql.open_bytes(
            VfsPath::parse("/docs/readme.txt").expect("txt"),
            b"hello quicklook",
            None,
        );
        assert!(ql.active);
        assert_eq!(ql.kind, QuickLookPreviewKind::Text);
        assert_eq!(ql.text_preview.as_deref(), Some("hello quicklook"));

        let mut bin_payload = vec![0u8; 20];
        bin_payload[2] = b'Z';
        ql.open_bytes(
            VfsPath::parse("/bin/raw.dat").expect("bin"),
            &bin_payload,
            None,
        );
        assert_eq!(ql.kind, QuickLookPreviewKind::Hex);
        assert!(ql.hex_preview.as_deref().unwrap_or("").contains("00000010"));

        ql.open_bytes(
            VfsPath::parse("/img/banner.png").expect("png"),
            &[0x89, 0x50, 0x4e, 0x47],
            None,
        );
        assert_eq!(ql.kind, QuickLookPreviewKind::Image);
        assert_eq!(ql.image_bytes.as_ref().map(Vec::len), Some(4));
        ql.close();
        assert!(!ql.active);
    }

    #[test]
    fn detect_syntax_from_path_extension_matrix() {
        let cases = [
            ("/src/main.rs", EditorSyntax::Rust),
            ("/src/LIB.RS", EditorSyntax::Rust),
            ("/cfg/app.json", EditorSyntax::Json),
            ("/Cargo.toml", EditorSyntax::Toml),
            ("/ci/workflow.yml", EditorSyntax::Yaml),
            ("/ci/config.yaml", EditorSyntax::Yaml),
            ("/README.md", EditorSyntax::Markdown),
            ("/notes.markdown", EditorSyntax::Markdown),
            ("/web/index.html", EditorSyntax::Html),
            ("/web/page.htm", EditorSyntax::Html),
            ("/web/site.css", EditorSyntax::Css),
            ("/web/app.js", EditorSyntax::JavaScript),
            ("/web/types.ts", EditorSyntax::JavaScript),
            ("/web/view.jsx", EditorSyntax::JavaScript),
            ("/web/panel.tsx", EditorSyntax::JavaScript),
            ("/bin/run.sh", EditorSyntax::Shell),
            ("/bin/env.zsh", EditorSyntax::Shell),
            ("/bin/init.bash", EditorSyntax::Shell),
            ("/Info.plist", EditorSyntax::Xml),
            ("/feed.xml", EditorSyntax::Xml),
            ("/scripts/tool.py", EditorSyntax::PlainText),
            ("/Makefile", EditorSyntax::PlainText),
            ("/", EditorSyntax::PlainText),
        ];
        let actual: Vec<EditorSyntax> = cases
            .iter()
            .map(|(p, _)| {
                RemoteEditorModel::detect_syntax_from_path(&VfsPath::parse(p).expect("path"))
            })
            .collect();
        let expected: Vec<EditorSyntax> = cases.iter().map(|(_, s)| *s).collect();
        assert_eq!(actual, expected);
    }
}
