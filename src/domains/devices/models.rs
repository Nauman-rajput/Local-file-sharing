use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const ADMIN_ID: &str = "ADMIN";

/// Per-user preferences stored server-side so they follow the Device ID across browsers.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UserSettings {
    #[serde(rename = "viewMode")]
    pub view_mode: String,
    #[serde(rename = "parallelStreams")]
    pub parallel_streams: u8,
    #[serde(rename = "autoAcceptContacts")]
    pub auto_accept_contacts: bool,
    #[serde(rename = "messageSounds")]
    pub message_sounds: bool,
}

impl Default for UserSettings {
    fn default() -> Self {
        Self {
            view_mode: "grid".to_string(),
            parallel_streams: 4,
            auto_accept_contacts: false,
            message_sounds: true,
        }
    }
}

/// Partial update for UserSettings (only present fields are applied).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SettingsPatch {
    #[serde(rename = "viewMode")]
    pub view_mode: Option<String>,
    #[serde(rename = "parallelStreams")]
    pub parallel_streams: Option<u8>,
    #[serde(rename = "autoAcceptContacts")]
    pub auto_accept_contacts: Option<bool>,
    #[serde(rename = "messageSounds")]
    pub message_sounds: Option<bool>,
}

/// Writes data to a unique temp file in the same directory, flushes to disk with `sync_all`,

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisteredDevice {
    pub id: String,
    #[serde(default)]
    pub username: String,
    pub name: String,
    pub role: String, // "admin" | "device"
    pub password_salt: String,
    pub password_hash: String,
    pub created_at: u64,
    pub last_ip: String,
    #[serde(default)]
    pub bio: String,
    #[serde(default)]
    pub avatar_ext: String,
    #[serde(default)]
    pub device_model: String,
    #[serde(default)]
    pub settings: UserSettings,
    #[serde(default)]
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PublicDevice {
    pub id: String,
    pub username: String,
    pub name: String,
    pub role: String,
    #[serde(rename = "createdAt")]
    pub created_at: u64,
    #[serde(rename = "lastIp")]
    pub last_ip: String,
    #[serde(rename = "hasPassword")]
    pub has_password: bool,
    #[serde(rename = "bio")]
    pub bio: String,
    #[serde(rename = "deviceModel")]
    pub device_model: String,
    #[serde(rename = "hasAvatar")]
    pub has_avatar: bool,
}

impl RegisteredDevice {
    pub fn has_avatar(&self) -> bool {
        if self.id == ADMIN_ID {
            self.avatar_ext != "none"
        } else {
            !self.avatar_ext.is_empty() && self.avatar_ext != "none"
        }
    }

    pub fn to_public(&self) -> PublicDevice {
        PublicDevice {
            id: self.id.clone(),
            username: self.username.clone(),
            name: self.name.clone(),
            role: self.role.clone(),
            created_at: self.created_at,
            last_ip: self.last_ip.clone(),
            has_password: !self.password_hash.is_empty(),
            bio: self.bio.clone(),
            device_model: self.device_model.clone(),
            has_avatar: self.has_avatar(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionInfo {
    /// SHA-256 hex digest of the raw `ld_token` cookie (raw token is never persisted to disk).
    pub token: String,
    pub device_id: String,
    pub ip: String,
    #[serde(skip)]
    pub unlocked_vaults: HashSet<String>,
    #[serde(default)]
    pub persistent: bool,
    #[serde(default)]
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeerRequest {
    #[serde(rename = "fromId")]
    pub from_id: String,
    #[serde(rename = "fromName")]
    pub from_name: String,
    #[serde(rename = "fromIp")]
    pub from_ip: String,
    #[serde(rename = "targetId")]
    pub target_id: String,
    #[serde(rename = "requestedAt")]
    pub requested_at: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AllStorageRequest {
    #[serde(rename = "deviceId")]
    pub device_id: String,
    #[serde(rename = "deviceName")]
    pub device_name: String,
    pub ip: String,
    #[serde(rename = "requestedAt")]
    pub requested_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginErr {
    Invalid,
    Ambiguous,
    UsernameRequired,
}

/// Trims whitespace, removes optional leading `@`, and lowercases a username.
pub fn normalize_username(raw: &str) -> String {
    raw.trim().trim_start_matches('@').to_ascii_lowercase()
}

/// Validates and normalizes an optional username. Empty normalized input clears/unsets it.
pub fn validate_username(raw: &str) -> Result<String, String> {
    let norm = normalize_username(raw);
    if norm.is_empty() {
        return Ok(String::new());
    }
    let len = norm.len();
    if !(3..=24).contains(&len) {
        return Err("Username must be 3 to 24 characters".to_string());
    }
    let mut chars = norm.chars();
    let first = chars.next().unwrap_or(' ');
    if !first.is_ascii_alphanumeric() {
        return Err("Username must start with a letter or number".to_string());
    }
    if !norm
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    {
        return Err("Username can only contain letters, numbers, '_', '.', and '-'".to_string());
    }
    if norm == "admin" {
        return Err("Username 'admin' is reserved".to_string());
    }
    if let Some(rest) = norm.strip_prefix("ld-") {
        if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
            return Err("Username cannot match a Device ID (LD-XXXX)".to_string());
        }
    }
    Ok(norm)
}

pub fn canonical_pair(a: &str, b: &str) -> (String, String) {
    let a_up = a.trim().to_uppercase();
    let b_up = b.trim().to_uppercase();
    if a_up <= b_up {
        (a_up, b_up)
    } else {
        (b_up, a_up)
    }
}

pub fn is_valid_device_id(id: &str) -> bool {
    let trimmed = id.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 24
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}
