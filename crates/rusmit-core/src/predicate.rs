use crate::error::{RusmitError, RusmitResult};
use regex::Regex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipDecision {
    Transfer,
    Skip,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SkipRuleKind {
    Dotfiles,
    Extension { ext: String },
    Glob { pattern: String },
    Regex { pattern: String },
    MinSizeBytes { bytes: u64 },
    MaxSizeBytes { bytes: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkipRule {
    pub name: String,
    pub enabled: bool,
    pub rule: SkipRuleKind,
}

#[derive(Debug, Clone)]
enum CompiledRule {
    Dotfiles,
    Extension(String),
    Glob(Regex),
    Regex(Regex),
    MinSizeBytes(u64),
    MaxSizeBytes(u64),
}

#[derive(Debug, Clone, Default)]
pub struct SkipPredicate {
    compiled: Vec<CompiledRule>,
}

impl SkipPredicate {
    pub fn compile(rules: &[SkipRule]) -> RusmitResult<Self> {
        let mut compiled = Vec::new();
        for rule in rules {
            if !rule.enabled {
                continue;
            }
            let c = match &rule.rule {
                SkipRuleKind::Dotfiles => CompiledRule::Dotfiles,
                SkipRuleKind::Extension { ext } => {
                    CompiledRule::Extension(ext.trim_start_matches('.').to_ascii_lowercase())
                }
                SkipRuleKind::Glob { pattern } => {
                    let regex_pat = glob_to_regex(pattern);
                    let re = Regex::new(&regex_pat).map_err(|e| {
                        RusmitError::configuration_invalid(format!(
                            "invalid glob pattern '{}': {e}",
                            pattern
                        ))
                    })?;
                    CompiledRule::Glob(re)
                }
                SkipRuleKind::Regex { pattern } => {
                    let re = Regex::new(pattern).map_err(|e| {
                        RusmitError::configuration_invalid(format!(
                            "invalid regex pattern '{}': {e}",
                            pattern
                        ))
                    })?;
                    CompiledRule::Regex(re)
                }
                SkipRuleKind::MinSizeBytes { bytes } => CompiledRule::MinSizeBytes(*bytes),
                SkipRuleKind::MaxSizeBytes { bytes } => CompiledRule::MaxSizeBytes(*bytes),
            };
            compiled.push(c);
        }
        Ok(Self { compiled })
    }

    pub fn matches(&self, file_name: &str, relative_path: &str, size_bytes: u64) -> SkipDecision {
        for rule in &self.compiled {
            let matched = match rule {
                CompiledRule::Dotfiles => file_name.starts_with('.'),
                CompiledRule::Extension(ext) => file_name
                    .rsplit_once('.')
                    .map(|(_, e)| e.eq_ignore_ascii_case(ext))
                    .unwrap_or(false),
                CompiledRule::Glob(re) => re.is_match(file_name) || re.is_match(relative_path),
                CompiledRule::Regex(re) => re.is_match(file_name) || re.is_match(relative_path),
                CompiledRule::MinSizeBytes(min) => size_bytes < *min,
                CompiledRule::MaxSizeBytes(max) => size_bytes > *max,
            };
            if matched {
                return SkipDecision::Skip;
            }
        }
        SkipDecision::Transfer
    }
}

fn glob_to_regex(glob: &str) -> String {
    let mut out = String::from("^");
    for ch in glob.chars() {
        match ch {
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            '.' | '+' | '(' | ')' | '|' | '^' | '$' | '[' | ']' | '{' | '}' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            c => out.push(c),
        }
    }
    out.push('$');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;

    #[test]
    fn skip_predicate_all_rule_kinds_disabled_and_error_matrix() {
        assert_eq!(
            SkipPredicate::default().matches(".hidden", ".hidden", 0),
            SkipDecision::Transfer
        );

        let rules = vec![
            SkipRule {
                name: "dotfiles".to_string(),
                enabled: true,
                rule: SkipRuleKind::Dotfiles,
            },
            SkipRule {
                name: "disabled html".to_string(),
                enabled: false,
                rule: SkipRuleKind::Extension {
                    ext: ".html".to_string(),
                },
            },
            SkipRule {
                name: "tmp ext".to_string(),
                enabled: true,
                rule: SkipRuleKind::Extension {
                    ext: ".TMP".to_string(),
                },
            },
            SkipRule {
                name: "glob special".to_string(),
                enabled: true,
                rule: SkipRuleKind::Glob {
                    pattern: "snap-[1]+(a)?.bak".to_string(),
                },
            },
            SkipRule {
                name: "regex path".to_string(),
                enabled: true,
                rule: SkipRuleKind::Regex {
                    pattern: r"^target/build-\d+/".to_string(),
                },
            },
            SkipRule {
                name: "min size 10".to_string(),
                enabled: true,
                rule: SkipRuleKind::MinSizeBytes { bytes: 10 },
            },
            SkipRule {
                name: "max size 1000".to_string(),
                enabled: true,
                rule: SkipRuleKind::MaxSizeBytes { bytes: 1000 },
            },
        ];

        let pred = SkipPredicate::compile(&rules).expect("valid rules compile");
        let cases = [
            (".DS_Store", ".DS_Store", 128u64, SkipDecision::Skip),
            (
                "index.html",
                "public/index.html",
                512,
                SkipDecision::Transfer,
            ),
            ("cache.tmp", "var/cache.tmp", 64, SkipDecision::Skip),
            ("README", "docs/README", 64, SkipDecision::Transfer),
            (
                "snap-[1]+(a)X.bak",
                "backups/snap-[1]+(a)X.bak",
                64,
                SkipDecision::Skip,
            ),
            (
                "artifact.bin",
                "target/build-42/artifact.bin",
                64,
                SkipDecision::Skip,
            ),
            ("tiny.txt", "tiny.txt", 9, SkipDecision::Skip),
            ("exact_min.txt", "exact_min.txt", 10, SkipDecision::Transfer),
            (
                "exact_max.txt",
                "exact_max.txt",
                1000,
                SkipDecision::Transfer,
            ),
            ("huge.iso", "huge.iso", 1001, SkipDecision::Skip),
        ];

        let mut checked = 0usize;
        for (name, rel, size, expected) in &cases {
            assert_eq!(pred.matches(name, rel, *size), *expected);
            checked += 1;
        }
        assert_eq!(checked, cases.len());
        assert_eq!(glob_to_regex("a?*.(c|d)"), r"^a..*\.\(c\|d\)$");

        let bad_rules = vec![SkipRule {
            name: "bad regex".to_string(),
            enabled: true,
            rule: SkipRuleKind::Regex {
                pattern: "[unclosed".to_string(),
            },
        }];
        let err = SkipPredicate::compile(&bad_rules).expect_err("invalid regex must fail");
        assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);
    }
}
