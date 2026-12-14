use rusmit_core::{RusmitError, RusmitResult};
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct VfsPath(String);

impl VfsPath {
    pub fn root() -> Self {
        Self("/".to_string())
    }

    pub fn parse(raw: &str) -> RusmitResult<Self> {
        if raw.contains('\0') {
            return Err(RusmitError::invalid_path("path contains NUL byte"));
        }
        if raw.chars().any(|c| c.is_control()) {
            return Err(RusmitError::invalid_path(
                "path contains control characters",
            ));
        }
        let normalized_slashes = raw.replace('\\', "/");
        let mut stack: Vec<&str> = Vec::new();
        for segment in normalized_slashes.split('/') {
            match segment {
                "" | "." => {}
                ".." => {
                    stack.pop();
                }
                s => stack.push(s),
            }
        }
        if stack.is_empty() {
            Ok(Self::root())
        } else {
            Ok(Self(format!("/{}", stack.join("/"))))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_root(&self) -> bool {
        self.0 == "/"
    }

    pub fn segments(&self) -> Vec<&str> {
        if self.is_root() {
            Vec::new()
        } else {
            self.0[1..].split('/').collect()
        }
    }

    pub fn file_name(&self) -> Option<&str> {
        if self.is_root() {
            None
        } else {
            self.0.rsplit('/').next()
        }
    }

    pub fn parent(&self) -> Option<Self> {
        if self.is_root() {
            return None;
        }
        match self.0.rfind('/') {
            Some(0) | None => Some(Self::root()),
            Some(idx) => Some(Self(self.0[..idx].to_string())),
        }
    }

    pub fn join(&self, child: &str) -> RusmitResult<Self> {
        if child.contains('\0') || child.chars().any(|c| c.is_control()) {
            return Err(RusmitError::invalid_path(
                "child segment contains NUL or control characters",
            ));
        }
        let combined = if self.is_root() {
            format!("/{child}")
        } else {
            format!("{}/{child}", self.0)
        };
        Self::parse(&combined)
    }
}

impl fmt::Display for VfsPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusmit_core::ErrorKind;

    #[test]
    fn normalizes_and_rejects_traversal_and_nul() {
        let p = VfsPath::parse("/a//b/./c/../d/").expect("valid path");
        assert_eq!(p.as_str(), "/a/b/d");
        assert_eq!(p.file_name(), Some("d"));
        assert_eq!(
            p.parent().map(|x| x.as_str().to_string()),
            Some("/a/b".to_string())
        );

        // Parent traversal never escapes root
        let clamped = VfsPath::parse("/../../../etc/passwd").expect("clamps at root");
        assert_eq!(clamped.as_str(), "/etc/passwd");
        let root_clamped = VfsPath::parse("/../../..").expect("clamps to root");
        assert_eq!(root_clamped, VfsPath::root());

        // NUL and control characters fail closed
        let nul_err = VfsPath::parse("/a\0b").expect_err("NUL must be rejected");
        assert_eq!(nul_err.kind, ErrorKind::InvalidPath);
        let ctrl_err = VfsPath::parse("/a\nb").expect_err("control char must be rejected");
        assert_eq!(ctrl_err.kind, ErrorKind::InvalidPath);
    }
}
