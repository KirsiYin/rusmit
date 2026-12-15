use rusmit_core::{ErrorKind, RusmitError, RusmitResult};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;

/// Alias for `ScenarioHarness` supporting callers using the `TestHarness` name.
pub type TestHarness = ScenarioHarness;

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
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn test_harness_metadata_outcomes_and_validation_errors() {
        let mut harness = TestHarness::new("unit_metadata_suite");
        assert_eq!(harness.suite_name(), "unit_metadata_suite");
        assert!(harness.outcomes().is_empty());
        assert_eq!(harness.teardown_count(), 0);

        for (expected_str, kind) in [
            ("positive", ScenarioKind::Positive),
            ("negative", ScenarioKind::Negative),
            ("malformed", ScenarioKind::Malformed),
            ("cancellation", ScenarioKind::Cancellation),
            ("teardown", ScenarioKind::Teardown),
        ] {
            assert_eq!(kind.as_str(), expected_str);
            assert_eq!(kind.to_string(), expected_str);
        }

        harness.record_outcome("step_ok", ScenarioKind::Positive, true, "done");
        assert_eq!(harness.outcomes().len(), 1);
        let json = serde_json::to_string(&harness.outcomes()[0]).expect("serialize outcome");
        let decoded: ScenarioOutcome = serde_json::from_str(&json).expect("deserialize outcome");
        assert_eq!(decoded, harness.outcomes()[0]);

        let missing_err = harness
            .assert_all_five_present()
            .expect_err("incomplete suite must fail");
        assert_eq!(missing_err.kind, ErrorKind::ConfigurationInvalid);
        assert!(missing_err.message.contains("negative"));

        harness.record_outcome("step_fail", ScenarioKind::Negative, false, "boom");
        let failed_err = harness
            .assert_all_five_present()
            .expect_err("failed outcome must fail validation");
        assert_eq!(failed_err.kind, ErrorKind::Internal);
        assert!(failed_err.message.contains("step_fail"));
    }

    #[tokio::test]
    async fn test_harness_teardown_guarantee_on_success_and_errors() {
        let mut harness = TestHarness::new("teardown_guarantees");
        let cleanup_hits = Arc::new(AtomicUsize::new(0));

        let c1 = Arc::clone(&cleanup_hits);
        let ok_val = harness
            .run_with_teardown(
                "op_ok",
                ScenarioKind::Positive,
                || async { Ok::<_, RusmitError>(99u32) },
                || async move {
                    c1.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
            )
            .await
            .expect("ok op + ok teardown");
        assert_eq!(ok_val, 99);

        let c2 = Arc::clone(&cleanup_hits);
        let op_err = harness
            .run_with_teardown(
                "op_err",
                ScenarioKind::Negative,
                || async { Err::<(), _>(RusmitError::not_found("missing")) },
                || async move {
                    c2.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
            )
            .await
            .expect_err("op err propagated after teardown");
        assert_eq!(op_err.kind, ErrorKind::NotFound);

        let c3 = Arc::clone(&cleanup_hits);
        let td_err = harness
            .run_with_teardown(
                "td_err",
                ScenarioKind::Teardown,
                || async { Ok::<_, RusmitError>(()) },
                || async move {
                    c3.fetch_add(1, Ordering::SeqCst);
                    Err(RusmitError::timeout("cleanup timed out"))
                },
            )
            .await
            .expect_err("teardown err propagated");
        assert_eq!(td_err.kind, ErrorKind::Timeout);

        let c4 = Arc::clone(&cleanup_hits);
        let both_err = harness
            .run_with_teardown(
                "both_err",
                ScenarioKind::Malformed,
                || async { Err::<(), _>(RusmitError::malformed_response("bad payload")) },
                || async move {
                    c4.fetch_add(1, Ordering::SeqCst);
                    Err(RusmitError::auth_failed("teardown auth revoked"))
                },
            )
            .await
            .expect_err("double error returns teardown error");
        assert_eq!(both_err.kind, ErrorKind::AuthenticationFailed);
        assert_eq!(cleanup_hits.load(Ordering::SeqCst), 4);
        assert_eq!(harness.teardown_count(), 4);

        let mut clean = ScenarioHarness::new("all_five_ok");
        let run_err = harness
            .run_scenario("direct_err", ScenarioKind::Negative, || async {
                Err(RusmitError::cancelled("aborted"))
            })
            .await
            .expect_err("run_scenario records failure");
        assert_eq!(run_err.kind, ErrorKind::Cancelled);

        for kind in ScenarioKind::ALL {
            clean
                .run_scenario(
                    kind.as_str(),
                    kind,
                    || async move { Ok(format!("{kind} ok")) },
                )
                .await
                .expect("clean scenario passes");
        }
        assert!(clean.assert_all_five_present().is_ok());
    }
}
