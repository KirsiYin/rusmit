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
    fn vfs_path_parse_segments_parent_join_and_invalid_matrix() {
        let root = VfsPath::root();
        assert!(root.is_root());
        assert_eq!(root.as_str(), "/");
        assert_eq!(root.to_string(), "/");
        assert!(root.segments().is_empty());
        assert_eq!(root.file_name(), None);
        assert_eq!(root.parent(), None);

        struct PathCase<'a> {
            raw: &'a str,
            exp_str: &'a str,
            exp_segs: &'a [&'a str],
            exp_name: Option<&'a str>,
            exp_parent: Option<&'a str>,
        }
        let valid_cases = [
            PathCase {
                raw: "",
                exp_str: "/",
                exp_segs: &[],
                exp_name: None,
                exp_parent: None,
            },
            PathCase {
                raw: "///./../../",
                exp_str: "/",
                exp_segs: &[],
                exp_name: None,
                exp_parent: None,
            },
            PathCase {
                raw: "relative/file.txt",
                exp_str: "/relative/file.txt",
                exp_segs: &["relative", "file.txt"],
                exp_name: Some("file.txt"),
                exp_parent: Some("/relative"),
            },
            PathCase {
                raw: "/a//b/./c/../d/",
                exp_str: "/a/b/d",
                exp_segs: &["a", "b", "d"],
                exp_name: Some("d"),
                exp_parent: Some("/a/b"),
            },
            PathCase {
                raw: "win\\dir\\item.bin",
                exp_str: "/win/dir/item.bin",
                exp_segs: &["win", "dir", "item.bin"],
                exp_name: Some("item.bin"),
                exp_parent: Some("/win/dir"),
            },
            PathCase {
                raw: "/../../../etc/hosts",
                exp_str: "/etc/hosts",
                exp_segs: &["etc", "hosts"],
                exp_name: Some("hosts"),
                exp_parent: Some("/etc"),
            },
            PathCase {
                raw: "/single",
                exp_str: "/single",
                exp_segs: &["single"],
                exp_name: Some("single"),
                exp_parent: Some("/"),
            },
        ];

        let mut checked = 0usize;
        for c in &valid_cases {
            let p = VfsPath::parse(c.raw).expect("valid vfs path");
            assert_eq!(p.as_str(), c.exp_str);
            assert_eq!(p.to_string(), c.exp_str);
            assert_eq!(p.is_root(), c.exp_str == "/");
            assert_eq!(p.segments(), c.exp_segs);
            assert_eq!(p.file_name(), c.exp_name);
            assert_eq!(p.parent().as_ref().map(VfsPath::as_str), c.exp_parent);
            checked += 1;
        }
        assert_eq!(checked, valid_cases.len());

        // Join from root and non-root including traversal normalization
        let from_root = root.join("var/log/app.log").expect("join root");
        assert_eq!(from_root.as_str(), "/var/log/app.log");
        assert_eq!(from_root.segments(), vec!["var", "log", "app.log"]);

        let sibling = from_root
            .parent()
            .unwrap()
            .join("../tmp/run.pid")
            .expect("join rel");
        assert_eq!(sibling.as_str(), "/var/tmp/run.pid");

        // Invalid NUL and control characters rejected in both parse() and join()
        for bad in ["/a\0b", "/a\nb", "/a\rb", "/a\x07b"] {
            assert_eq!(
                VfsPath::parse(bad)
                    .expect_err("parse rejects ctrl/nul")
                    .kind,
                ErrorKind::InvalidPath
            );
            assert_eq!(
                from_root.join(bad).expect_err("join rejects ctrl/nul").kind,
                ErrorKind::InvalidPath
            );
        }
    }
}
