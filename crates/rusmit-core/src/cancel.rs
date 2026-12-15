use crate::error::{RusmitError, RusmitResult};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::time::Duration;

pub type CancellationToken = tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadlinePolicy {
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
    pub total_timeout: Option<Duration>,
    pub retry_on_timeout: bool,
}

impl Default for DeadlinePolicy {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(15),
            io_timeout: Duration::from_secs(60),
            total_timeout: None,
            retry_on_timeout: true,
        }
    }
}

impl DeadlinePolicy {
    pub fn new(connect_timeout: Duration, io_timeout: Duration) -> Self {
        Self {
            connect_timeout,
            io_timeout,
            total_timeout: None,
            retry_on_timeout: true,
        }
    }

    pub fn with_total_timeout(mut self, total: Duration) -> Self {
        self.total_timeout = Some(total);
        self
    }

    pub fn with_retry_on_timeout(mut self, retry: bool) -> Self {
        self.retry_on_timeout = retry;
        self
    }
}

pub async fn run_with_cancel_and_timeout<F, T>(
    token: &CancellationToken,
    timeout: Duration,
    fut: F,
) -> RusmitResult<T>
where
    F: Future<Output = RusmitResult<T>>,
{
    if token.is_cancelled() {
        return Err(RusmitError::cancelled("operation cancelled before start"));
    }

    tokio::select! {
        biased;
        _ = token.cancelled() => {
            Err(RusmitError::cancelled("operation cancelled via CancellationToken"))
        }
        _ = tokio::time::sleep(timeout) => {
            Err(RusmitError::timeout(format!("operation timed out after {}ms", timeout.as_millis())))
        }
        res = fut => res,
    }
}

pub async fn run_with_policy<F, T>(
    token: &CancellationToken,
    policy: &DeadlinePolicy,
    fut: F,
) -> RusmitResult<T>
where
    F: Future<Output = RusmitResult<T>>,
{
    let effective = policy.total_timeout.unwrap_or(policy.io_timeout);
    match run_with_cancel_and_timeout(token, effective, fut).await {
        Err(mut err) if matches!(err.kind, crate::error::ErrorKind::Timeout) => {
            err = err.with_retryable(policy.retry_on_timeout);
            Err(err)
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Instant;
    use tokio::sync::Notify;

    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn deadline_policy_builder_and_timeout_retry_matrix() {
        let def = DeadlinePolicy::default();
        assert_eq!(def.connect_timeout, Duration::from_secs(15));
        assert_eq!(def.io_timeout, Duration::from_secs(60));
        assert_eq!(def.total_timeout, None);
        assert!(def.retry_on_timeout);

        let token = CancellationToken::new();
        let cases = [
            (
                DeadlinePolicy::new(Duration::from_millis(25), Duration::from_millis(15))
                    .with_retry_on_timeout(true),
                true,
            ),
            (
                DeadlinePolicy::new(Duration::from_millis(25), Duration::from_secs(5))
                    .with_total_timeout(Duration::from_millis(15))
                    .with_retry_on_timeout(false),
                false,
            ),
        ];

        let mut ran = 0usize;
        for (policy, expected_retry) in &cases {
            let err = run_with_policy(&token, policy, std::future::pending::<RusmitResult<u8>>())
                .await
                .expect_err("pending future must time out");
            assert_eq!(err.kind, ErrorKind::Timeout);
            assert_eq!(err.retryable, *expected_retry);
            ran += 1;
        }
        assert_eq!(ran, cases.len());

        // Fast completion within total_timeout and non-timeout error pass-through
        let fast_policy = DeadlinePolicy::new(Duration::from_millis(50), Duration::from_millis(50))
            .with_total_timeout(Duration::from_millis(200));
        let ok_val = run_with_policy(&token, &fast_policy, async { Ok(42u32) })
            .await
            .expect("fast future succeeds");
        assert_eq!(ok_val, 42);

        let pass_err = run_with_policy(&token, &fast_policy, async {
            Err::<u32, _>(RusmitError::not_found("missing"))
        })
        .await
        .expect_err("non-timeout error passes through");
        assert_eq!(pass_err.kind, ErrorKind::NotFound);
        assert!(!pass_err.retryable);
    }

    #[tokio::test]
    async fn cancellation_propagation_pause_resume_and_abort_matrix() {
        // 1. Pre-cancelled parent immediately propagates to child without polling future
        let pre = CancellationToken::new();
        let pre_child = pre.child_token();
        pre.cancel();
        let pre_err =
            run_with_cancel_and_timeout(&pre_child, Duration::from_secs(1), async { Ok(99u8) })
                .await
                .expect_err("pre-cancelled child must fail before start");
        assert_eq!(pre_err.kind, ErrorKind::Cancelled);
        assert!(!pre_err.retryable);

        // 2. Pause -> resume -> idle window reset succeeds when unpaused before deadline
        let pause_gate = Arc::new(Notify::new());
        let gate_worker = Arc::clone(&pause_gate);
        let steps = Arc::new(AtomicUsize::new(0));
        let steps_worker = Arc::clone(&steps);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            gate_worker.notify_one();
        });
        let active_tok = CancellationToken::new();
        let resumed =
            run_with_cancel_and_timeout(&active_tok, Duration::from_secs(1), async move {
                steps_worker.fetch_add(1, Ordering::SeqCst);
                pause_gate.notified().await;
                steps_worker.fetch_add(1, Ordering::SeqCst);
                Ok("completed")
            })
            .await
            .expect("paused then resumed task completes");
        assert_eq!(resumed, "completed");
        assert_eq!(steps.load(Ordering::SeqCst), 2);

        // 3. Parent cancel aborts child future mid-flight and drops guards promptly
        let parent = CancellationToken::new();
        let child = parent.child_token();
        let dropped = Arc::new(AtomicBool::new(false));
        let dropped_clone = Arc::clone(&dropped);
        let parent_trigger = parent.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            parent_trigger.cancel();
        });

        let start = Instant::now();
        let policy = DeadlinePolicy::default().with_retry_on_timeout(true);
        let mid_err = run_with_policy(&child, &policy, async move {
            let _guard = DropFlag(dropped_clone);
            std::future::pending::<RusmitResult<()>>().await
        })
        .await
        .expect_err("parent cancellation must abort child future");
        assert_eq!(mid_err.kind, ErrorKind::Cancelled);
        assert!(!mid_err.retryable);
        assert!(dropped.load(Ordering::SeqCst));
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}
