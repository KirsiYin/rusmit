use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgressSnapshot {
    pub bytes_transferred: u64,
    pub total_bytes: Option<u64>,
    pub items_completed: u64,
    pub total_items: Option<u64>,
    pub bytes_per_second: u64,
    pub current_item: Option<String>,
}

impl ProgressSnapshot {
    pub fn clamped_byte_fraction(&self) -> Option<f64> {
        let total = self.total_bytes?;
        if total == 0 {
            return Some(if self.bytes_transferred == 0 {
                0.0
            } else {
                1.0
            });
        }
        Some((self.bytes_transferred as f64 / total as f64).clamp(0.0, 1.0))
    }

    pub fn clamped_item_fraction(&self) -> Option<f64> {
        let total = self.total_items?;
        if total == 0 {
            return Some(if self.items_completed == 0 { 0.0 } else { 1.0 });
        }
        Some((self.items_completed as f64 / total as f64).clamp(0.0, 1.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_snapshot_construction_clamping_and_serde_matrix() {
        let def = ProgressSnapshot::default();
        assert_eq!(def.bytes_transferred, 0);
        assert_eq!(def.total_bytes, None);
        assert_eq!(def.items_completed, 0);
        assert_eq!(def.total_items, None);
        assert_eq!(def.bytes_per_second, 0);
        assert_eq!(def.current_item, None);
        assert_eq!(def.clamped_byte_fraction(), None);
        assert_eq!(def.clamped_item_fraction(), None);

        let cases = [
            (0u64, Some(0u64), 0u64, Some(0u64), Some(0.0), Some(0.0)),
            (10, Some(0), 1, Some(0), Some(1.0), Some(1.0)),
            (250, Some(1000), 2, Some(8), Some(0.25), Some(0.25)),
            (1000, Some(1000), 8, Some(8), Some(1.0), Some(1.0)),
            (2500, Some(1000), 12, Some(8), Some(1.0), Some(1.0)),
            (u64::MAX, None, u64::MAX, None, None, None),
        ];

        let mut checked = 0usize;
        for (bt, tb, ic, ti, exp_bf, exp_if) in &cases {
            let snap = ProgressSnapshot {
                bytes_transferred: *bt,
                total_bytes: *tb,
                items_completed: *ic,
                total_items: *ti,
                bytes_per_second: 4096,
                current_item: Some("archive.tar".to_string()),
            };
            assert_eq!(snap.clamped_byte_fraction(), *exp_bf);
            assert_eq!(snap.clamped_item_fraction(), *exp_if);
            assert_eq!(snap.clone(), snap);
            checked += 1;
        }
        assert_eq!(checked, cases.len());
    }
}
