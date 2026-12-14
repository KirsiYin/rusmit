use rusmit_core::{ErrorKind, RusmitError, RusmitResult};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;

/// Canonical 5-scenario behavioral vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScenarioKind {
    Positive,
    Negative,
    Malformed,
    Cancellation,
    Teardown,
}

impl ScenarioKind {
    pub const ALL: [Self; 5] = [
        Self::Positive,
        Self::Negative,
        Self::Malformed,
        Self::Cancellation,
        Self::Teardown,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Positive => "positive",
            Self::Negative => "negative",
            Self::Malformed => "malformed",
            Self::Cancellation => "cancellation",
            Self::Teardown => "teardown",
        }
    }
}

impl fmt::Display for ScenarioKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioOutcome {
    pub name: String,
    pub kind: ScenarioKind,
    pub passed: bool,
    pub detail: String,
}

/// Standard 5-scenario test harness ensuring Positive, Negative, Malformed,
/// Cancellation, and Teardown coverage with deterministic teardown tracking.
#[derive(Debug, Default)]
pub struct ScenarioHarness {
    suite_name: String,
    outcomes: Vec<ScenarioOutcome>,
    teardown_runs: usize,
}

impl ScenarioHarness {
    pub fn new(suite_name: impl Into<String>) -> Self {
        Self {
            suite_name: suite_name.into(),
            outcomes: Vec::new(),
            teardown_runs: 0,
        }
    }

    pub fn suite_name(&self) -> &str {
        &self.suite_name
    }

    pub fn outcomes(&self) -> &[ScenarioOutcome] {
        &self.outcomes
    }

    pub fn teardown_count(&self) -> usize {
        self.teardown_runs
    }

    pub fn record_outcome(
        &mut self,
        name: impl Into<String>,
        kind: ScenarioKind,
        passed: bool,
        detail: impl Into<String>,
    ) {
        self.outcomes.push(ScenarioOutcome {
            name: name.into(),
            kind,
            passed,
            detail: detail.into(),
        });
    }

    pub async fn run_scenario<F, Fut>(
        &mut self,
        name: impl Into<String>,
        kind: ScenarioKind,
        f: F,
    ) -> RusmitResult<()>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = RusmitResult<String>>,
    {
        let name = name.into();
        match f().await {
            Ok(detail) => {
                self.record_outcome(name, kind, true, detail);
                Ok(())
            }
            Err(err) => {
                self.record_outcome(name, kind, false, err.to_string());
                Err(err)
            }
        }
    }

    /// Executes `operation` and unconditionally runs `teardown` afterward, even if
    /// `operation` returns an error (such as Negative, Malformed, or Cancellation).
    pub async fn run_with_teardown<Op, OpFut, T, Td, TdFut>(
        &mut self,
        name: impl Into<String>,
        kind: ScenarioKind,
        operation: Op,
        teardown: Td,
    ) -> RusmitResult<T>
    where
        Op: FnOnce() -> OpFut,
        OpFut: Future<Output = RusmitResult<T>>,
        Td: FnOnce() -> TdFut,
        TdFut: Future<Output = RusmitResult<()>>,
    {
        let name = name.into();
        let op_res = operation().await;
        let td_res = teardown().await;
        self.teardown_runs += 1;

        match (&op_res, &td_res) {
            (Ok(_), Ok(())) => {
                self.record_outcome(name.clone(), kind, true, "operation and teardown succeeded");
                self.record_outcome(
                    format!("{name}::teardown"),
                    ScenarioKind::Teardown,
                    true,
                    "cleanup verified",
                );
            }
            (Err(e), Ok(())) => {
                self.record_outcome(name.clone(), kind, false, format!("operation error: {e}"));
                self.record_outcome(
                    format!("{name}::teardown"),
                    ScenarioKind::Teardown,
                    true,
                    "cleanup verified after error",
                );
            }
            (Ok(_), Err(te)) => {
                self.record_outcome(
                    format!("{name}::teardown"),
                    ScenarioKind::Teardown,
                    false,
                    format!("teardown error: {te}"),
                );
                return Err(te.clone());
            }
            (Err(e), Err(te)) => {
                self.record_outcome(
                    format!("{name}::teardown"),
                    ScenarioKind::Teardown,
                    false,
                    format!("operation error ({e}) and teardown error ({te})"),
                );
                return Err(te.clone());
            }
        }

        op_res
    }

    pub fn assert_all_five_present(&self) -> RusmitResult<()> {
        let mut seen = BTreeSet::new();
        for outcome in &self.outcomes {
            if !outcome.passed {
                return Err(RusmitError::new(
                    ErrorKind::Internal,
                    format!(
                        "scenario '{}' ({}) failed in suite '{}': {}",
                        outcome.name, outcome.kind, self.suite_name, outcome.detail
                    ),
                ));
            }
            seen.insert(outcome.kind);
        }

        let missing: Vec<&str> = ScenarioKind::ALL
            .iter()
            .filter(|k| !seen.contains(k))
            .map(|k| k.as_str())
            .collect();

        if !missing.is_empty() {
            return Err(RusmitError::configuration_invalid(format!(
                "suite '{}' missing required scenario kinds: {}",
                self.suite_name,
                missing.join(", ")
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn scenario_harness_executes_all_five_kinds() {
        let mut harness = ScenarioHarness::new("harness_self_test");

        harness
            .run_scenario("positive", ScenarioKind::Positive, || async {
                Ok("valid path".to_string())
            })
            .await
            .expect("positive passes");

        harness
            .run_scenario("negative", ScenarioKind::Negative, || async {
                Ok("structured auth error verified".to_string())
            })
            .await
            .expect("negative passes");

        harness
            .run_scenario("malformed", ScenarioKind::Malformed, || async {
                Ok("malformed payload rejected without panic".to_string())
            })
            .await
            .expect("malformed passes");

        harness
            .run_scenario("cancellation", ScenarioKind::Cancellation, || async {
                Ok("cancelled within deadline".to_string())
            })
            .await
            .expect("cancellation passes");

        let err = harness
            .run_with_teardown(
                "teardown_after_error",
                ScenarioKind::Negative,
                || async { Err::<(), _>(RusmitError::not_found("missing")) },
                || async { Ok(()) },
            )
            .await
            .expect_err("operation error propagated");
        assert_eq!(err.kind, ErrorKind::NotFound);
        assert_eq!(harness.teardown_count(), 1);

        // Positive outcome for the teardown suite assertion (reset negative outcome check by building clean suite)
        let mut clean = ScenarioHarness::new("clean_five");
        for kind in ScenarioKind::ALL {
            clean
                .run_scenario(kind.as_str(), kind, || async move {
                    Ok(format!("{kind} verified"))
                })
                .await
                .expect("scenario passes");
        }
        clean
            .assert_all_five_present()
            .expect("all 5 scenario kinds covered");
    }
}
