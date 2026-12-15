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
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn cancel_aborts_pending_future() {
        let token = CancellationToken::new();
        let dropped = Arc::new(AtomicBool::new(false));
        let dropped_clone = Arc::clone(&dropped);

        let token_clone = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            token_clone.cancel();
        });

        let start = Instant::now();
        let res: RusmitResult<()> =
            run_with_cancel_and_timeout(&token, Duration::from_secs(5), async move {
                let _guard = DropFlag(dropped_clone);
                std::future::pending::<RusmitResult<()>>().await
            })
            .await;

        let err = res.expect_err("expected cancellation error");
        assert_eq!(err.kind, ErrorKind::Cancelled);
        assert!(!err.retryable);
        assert!(dropped.load(Ordering::SeqCst));
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn deadline_timeout_returns_retryable_timeout() {
        let token = CancellationToken::new();
        let policy = DeadlinePolicy::new(Duration::from_millis(20), Duration::from_millis(20))
            .with_retry_on_timeout(true);

        let res: RusmitResult<()> =
            run_with_policy(&token, &policy, std::future::pending::<RusmitResult<()>>()).await;

        let err = res.expect_err("expected timeout error");
        assert_eq!(err.kind, ErrorKind::Timeout);
        assert!(err.retryable);
    }
}
