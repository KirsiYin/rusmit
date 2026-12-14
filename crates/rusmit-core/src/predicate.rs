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
    fn evaluates_glob_and_regex_skip_rules() {
        let rules = vec![
            SkipRule {
                name: "skip dotfiles".to_string(),
                enabled: true,
                rule: SkipRuleKind::Dotfiles,
            },
            SkipRule {
                name: "skip tmp".to_string(),
                enabled: true,
                rule: SkipRuleKind::Extension {
                    ext: "tmp".to_string(),
                },
            },
            SkipRule {
                name: "skip glob".to_string(),
                enabled: true,
                rule: SkipRuleKind::Glob {
                    pattern: "*.bak".to_string(),
                },
            },
            SkipRule {
                name: "skip regex".to_string(),
                enabled: true,
                rule: SkipRuleKind::Regex {
                    pattern: r"^build-\d+/$".to_string(),
                },
            },
        ];

        let pred = SkipPredicate::compile(&rules).expect("valid rules compile");
        assert_eq!(
            pred.matches(".DS_Store", ".DS_Store", 128),
            SkipDecision::Skip
        );
        assert_eq!(
            pred.matches("cache.tmp", "cache.tmp", 64),
            SkipDecision::Skip
        );
        assert_eq!(
            pred.matches("notes.bak", "docs/notes.bak", 64),
            SkipDecision::Skip
        );
        assert_eq!(
            pred.matches("build-42/", "build-42/", 0),
            SkipDecision::Skip
        );
        assert_eq!(
            pred.matches("index.html", "public/index.html", 2048),
            SkipDecision::Transfer
        );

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
