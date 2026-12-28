use serde::{Deserialize, Serialize};
use std::time::Duration;

pub const MAX_THREAD_MESSAGES: usize = 300;
pub const MAX_TEXT_CHARS: usize = 4000;
pub const RATE_WINDOW: Duration = Duration::from_secs(10);
pub const RATE_LIMIT: usize = 10;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactRequest {
    #[serde(rename = "fromId")]
    pub from_id: String,
    #[serde(rename = "fromName")]
    pub from_name: String,
    #[serde(rename = "toId", default)]
    pub to_id: String,
    #[serde(rename = "requestedAt")]
    pub requested_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub id: String,
    #[serde(rename = "fromId")]
    pub from_id: String,
    #[serde(rename = "toId")]
    pub to_id: String,
    pub text: String,
    pub time: u64,
    #[serde(rename = "isRead")]
    pub is_read: bool,
}
