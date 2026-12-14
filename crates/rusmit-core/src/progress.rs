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
