use rusmit_core::{CancellationToken, RusmitError, RusmitResult};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    Upload,
    Download,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BandwidthThrottle {
    pub upload_kib_per_sec: Option<u64>,
    pub download_kib_per_sec: Option<u64>,
}

impl BandwidthThrottle {
    pub fn unlimited() -> Self {
        Self {
            upload_kib_per_sec: None,
            download_kib_per_sec: None,
        }
    }

    pub fn limit_bytes_per_sec(&self, dir: TransferDirection) -> Option<u64> {
        let kib = match dir {
            TransferDirection::Upload => self.upload_kib_per_sec,
            TransferDirection::Download => self.download_kib_per_sec,
        }?;
        if kib == 0 {
            None
        } else {
            Some(kib.saturating_mul(1024))
        }
    }

    pub fn delay_for_bytes(
        &self,
        dir: TransferDirection,
        bytes: u64,
        elapsed: Duration,
    ) -> Duration {
        let Some(rate) = self.limit_bytes_per_sec(dir) else {
            return Duration::ZERO;
        };
        let target_ms = (bytes as u128).saturating_mul(1000) / (rate as u128);
        let target = Duration::from_millis(target_ms as u64);
        target.saturating_sub(elapsed)
    }

    pub async fn pace(
        &self,
        dir: TransferDirection,
        bytes: u64,
        elapsed: Duration,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        let delay = self.delay_for_bytes(dir, bytes, elapsed);
        if delay.is_zero() {
            return Ok(());
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(RusmitError::cancelled("throttled transfer cancelled")),
            _ = tokio::time::sleep(delay) => Ok(()),
        }
    }
}

#[derive(Debug)]
struct BucketState {
    limits: BandwidthThrottle,
    next_upload_slot: Instant,
    next_download_slot: Instant,
}

#[derive(Debug, Clone)]
pub struct SharedBandwidthThrottle {
    state: Arc<Mutex<BucketState>>,
}

impl Default for SharedBandwidthThrottle {
    fn default() -> Self {
        Self::unlimited()
    }
}

impl SharedBandwidthThrottle {
    pub fn new(limits: BandwidthThrottle) -> Self {
        let now = Instant::now();
        Self {
            state: Arc::new(Mutex::new(BucketState {
                limits,
                next_upload_slot: now,
                next_download_slot: now,
            })),
        }
    }

    pub fn unlimited() -> Self {
        Self::new(BandwidthThrottle::unlimited())
    }

    pub fn set_limits(&self, limits: BandwidthThrottle) {
        if let Ok(mut guard) = self.state.lock() {
            let now = Instant::now();
            guard.limits = limits;
            guard.next_upload_slot = now;
            guard.next_download_slot = now;
        }
    }

    pub fn limits(&self) -> BandwidthThrottle {
        self.state
            .lock()
            .map(|g| g.limits.clone())
            .unwrap_or_else(|_| BandwidthThrottle::unlimited())
    }

    pub async fn pace_chunk(
        &self,
        dir: TransferDirection,
        chunk_bytes: usize,
        cancel: &CancellationToken,
    ) -> RusmitResult<()> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("throttled transfer cancelled"));
        }
        if chunk_bytes == 0 {
            return Ok(());
        }

        let wait_until = {
            let mut guard = self.state.lock().map_err(|_| {
                RusmitError::new(rusmit_core::ErrorKind::Internal, "throttle lock poisoned")
            })?;
            let Some(rate_bps) = guard.limits.limit_bytes_per_sec(dir) else {
                return Ok(());
            };
            let now = Instant::now();
            let slot_ref = match dir {
                TransferDirection::Upload => &mut guard.next_upload_slot,
                TransferDirection::Download => &mut guard.next_download_slot,
            };
            let start = (*slot_ref).max(now);
            let nanos = (chunk_bytes as u128).saturating_mul(1_000_000_000) / (rate_bps as u128);
            let dur = Duration::from_nanos(nanos.min(u64::MAX as u128) as u64);
            let end = start + dur;
            *slot_ref = end;
            end
        };

        let now = Instant::now();
        if wait_until <= now {
            return Ok(());
        }

        let deadline = tokio::time::Instant::from_std(wait_until);
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(RusmitError::cancelled("throttled transfer cancelled")),
            _ = tokio::time::sleep_until(deadline) => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusmit_core::ErrorKind;

    #[test]
    fn bandwidth_throttle_limits_and_delays_matrix() {
        let unl = BandwidthThrottle::unlimited();
        assert_eq!(unl.limit_bytes_per_sec(TransferDirection::Upload), None);
        assert_eq!(unl.limit_bytes_per_sec(TransferDirection::Download), None);
        assert_eq!(
            unl.delay_for_bytes(TransferDirection::Upload, 1_000_000, Duration::ZERO),
            Duration::ZERO
        );

        let zero_cfg = BandwidthThrottle {
            upload_kib_per_sec: Some(0),
            download_kib_per_sec: Some(100),
        };
        assert_eq!(
            zero_cfg.limit_bytes_per_sec(TransferDirection::Upload),
            None
        );
        assert_eq!(
            zero_cfg.limit_bytes_per_sec(TransferDirection::Download),
            Some(102_400)
        );
        assert_eq!(
            zero_cfg.delay_for_bytes(TransferDirection::Download, 204_800, Duration::ZERO),
            Duration::from_secs(2)
        );
        assert_eq!(
            zero_cfg.delay_for_bytes(
                TransferDirection::Download,
                204_800,
                Duration::from_millis(500)
            ),
            Duration::from_millis(1500)
        );
        assert_eq!(
            zero_cfg.delay_for_bytes(TransferDirection::Download, 204_800, Duration::from_secs(3)),
            Duration::ZERO
        );
    }

    #[tokio::test]
    async fn pace_and_shared_throttle_limits_dynamic_updates_and_cancellation() {
        let cancel = CancellationToken::new();
        let default_shared = SharedBandwidthThrottle::default();
        assert_eq!(default_shared.limits(), BandwidthThrottle::unlimited());
        default_shared
            .pace_chunk(TransferDirection::Download, 0, &cancel)
            .await
            .expect("zero chunk immediate");

        let direct = BandwidthThrottle {
            upload_kib_per_sec: Some(100),
            download_kib_per_sec: Some(0),
        };
        direct
            .pace(TransferDirection::Download, 4096, Duration::ZERO, &cancel)
            .await
            .expect("0 kib/s unlimited");
        direct
            .pace(TransferDirection::Upload, 2048, Duration::ZERO, &cancel)
            .await
            .expect("20ms pace ok");

        let pre_cancelled = CancellationToken::new();
        pre_cancelled.cancel();
        assert_eq!(
            direct
                .pace(
                    TransferDirection::Upload,
                    102_400,
                    Duration::ZERO,
                    &pre_cancelled
                )
                .await
                .unwrap_err()
                .kind,
            ErrorKind::Cancelled
        );
        assert_eq!(
            default_shared
                .pace_chunk(TransferDirection::Upload, 1024, &pre_cancelled)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::Cancelled
        );

        let shared = SharedBandwidthThrottle::new(BandwidthThrottle {
            upload_kib_per_sec: Some(20),
            download_kib_per_sec: Some(500),
        });
        assert_eq!(shared.limits().upload_kib_per_sec, Some(20));

        let t0 = Instant::now();
        tokio::try_join!(
            shared.pace_chunk(TransferDirection::Upload, 2048, &cancel),
            shared.pace_chunk(TransferDirection::Upload, 2048, &cancel),
            shared.pace_chunk(TransferDirection::Download, 2048, &cancel),
        )
        .expect("concurrent upload + independent download pace");
        assert!(t0.elapsed() >= Duration::from_millis(160));

        shared.set_limits(BandwidthThrottle::unlimited());
        assert_eq!(shared.limits(), BandwidthThrottle::unlimited());
        shared
            .pace_chunk(TransferDirection::Upload, 1_048_576, &cancel)
            .await
            .expect("unlimited fast");

        shared.set_limits(BandwidthThrottle {
            upload_kib_per_sec: Some(1),
            download_kib_per_sec: None,
        });
        let c_abort = CancellationToken::new();
        let trigger = c_abort.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            trigger.cancel();
        });
        assert_eq!(
            shared
                .pace_chunk(TransferDirection::Upload, 100 * 1024, &c_abort)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::Cancelled
        );
    }
}
