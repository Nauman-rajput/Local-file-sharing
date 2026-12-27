use crate::security::{ct_eq, generate_token};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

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

/// Writes data to a temp file first, then swaps it in, so a crash never truncates state files.
pub(crate) fn atomic_write(path: &Path, data: &[u8]) {
    let tmp = path.with_extension("tmp");
    if std::fs::write(&tmp, data).is_ok() {
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
        let _ = std::fs::rename(&tmp, path);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisteredDevice {
    pub id: String,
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
    pub fn to_public(&self) -> PublicDevice {
        PublicDevice {
            id: self.id.clone(),
            name: self.name.clone(),
            role: self.role.clone(),
            created_at: self.created_at,
            last_ip: self.last_ip.clone(),
            has_password: !self.password_hash.is_empty(),
            bio: self.bio.clone(),
            device_model: self.device_model.clone(),
            has_avatar: !self.avatar_ext.is_empty(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub token: String,
    pub device_id: String,
    pub ip: String,
    pub unlocked_vaults: HashSet<String>,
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
}

pub struct DeviceManager {
    storage_file: PathBuf,
    admin_default_name: String,
    devices: HashMap<String, RegisteredDevice>,
    sessions: HashMap<String, SessionInfo>,
    admin_unlocked_vaults: HashSet<String>,
    peer_requests: HashMap<(String, String), PeerRequest>, // (from_id, target_id) -> req
    peer_grants: HashSet<(String, String)>,                // canonical sorted (min, max)
    all_storage_granted: HashSet<String>,
    all_storage_pending: HashMap<String, AllStorageRequest>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn blank_device(id: &str, name: &str, role: &str) -> RegisteredDevice {
    RegisteredDevice {
        id: id.to_string(),
        name: name.to_string(),
        role: role.to_string(),
        password_salt: String::new(),
        password_hash: String::new(),
        created_at: now_ms(),
        last_ip: "127.0.0.1".to_string(),
        bio: String::new(),
        avatar_ext: String::new(),
        device_model: String::new(),
        settings: UserSettings::default(),
        updated_at: 0,
    }
}

pub fn hash_password(salt: &str, password: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(format!("{}:{}", salt, password).as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{:02x}", b));
    }
    out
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

impl DeviceManager {
    pub fn load(storage_file: PathBuf, admin_default_name: String) -> Self {
        let mut devices = HashMap::new();
        if let Ok(raw) = std::fs::read_to_string(&storage_file) {
            if let Ok(list) = serde_json::from_str::<Vec<RegisteredDevice>>(&raw) {
                for mut d in list {
                    d.id = d.id.trim().to_uppercase();
                    if !d.id.is_empty() {
                        devices.insert(d.id.clone(), d);
                    }
                }
            }
        }

        // Ensure ADMIN record exists (password optional until configured by host)
        devices
            .entry(ADMIN_ID.to_string())
            .or_insert_with(|| blank_device(ADMIN_ID, &admin_default_name, "admin"));

        Self {
            storage_file,
            admin_default_name,
            devices,
            sessions: HashMap::new(),
            admin_unlocked_vaults: HashSet::new(),
            peer_requests: HashMap::new(),
            peer_grants: HashSet::new(),
            all_storage_granted: HashSet::new(),
            all_storage_pending: HashMap::new(),
        }
    }

    fn save(&self) {
        let mut list: Vec<&RegisteredDevice> = self.devices.values().collect();
        list.sort_by(|a, b| a.id.cmp(&b.id));
        if let Ok(data) = serde_json::to_string_pretty(&list) {
            atomic_write(&self.storage_file, data.as_bytes());
        }
    }

    fn generate_unique_id(&self) -> String {
        let mut rng = rand::thread_rng();
        for _ in 0..500 {
            let num: u16 = rng.gen_range(1000..10000);
            let candidate = format!("LD-{:04}", num);
            if !self.devices.contains_key(&candidate) {
                return candidate;
            }
        }
        for num in 0..10000u16 {
            let candidate = format!("LD-{:04}", num);
            if !self.devices.contains_key(&candidate) {
                return candidate;
            }
        }
        format!("LD-{}", &generate_token(3).to_uppercase())
    }

    pub fn admin_device(&self) -> RegisteredDevice {
        self.devices
            .get(ADMIN_ID)
            .cloned()
            .unwrap_or_else(|| blank_device(ADMIN_ID, &self.admin_default_name, "admin"))
    }

    pub fn set_admin_password(&mut self, password: &str) -> Result<RegisteredDevice, String> {
        let pw_len = password.chars().count();
        let entry = self
            .devices
            .entry(ADMIN_ID.to_string())
            .or_insert_with(|| blank_device(ADMIN_ID, &self.admin_default_name, "admin"));

        if pw_len == 0 {
            entry.password_salt.clear();
            entry.password_hash.clear();
        } else if !(4..=64).contains(&pw_len) {
            return Err("Admin password must be 4 to 64 characters".to_string());
        } else {
            let salt = generate_token(16);
            let hash = hash_password(&salt, password);
            entry.password_salt = salt;
            entry.password_hash = hash;
        }

        let cloned = entry.clone();
        self.save();
        Ok(cloned)
    }

    /// Updates display name / bio / device model for any device (fields only when provided).
    pub fn update_profile(
        &mut self,
        device_id: &str,
        name: Option<&str>,
        bio: Option<&str>,
        device_model: Option<&str>,
    ) -> Result<RegisteredDevice, String> {
        let key = device_id.trim().to_uppercase();
        if let Some(n) = name {
            let name_len = n.trim().chars().count();
            if !(1..=40).contains(&name_len) {
                return Err("Device name must be 1 to 40 characters".to_string());
            }
        }
        if let Some(b) = bio {
            if b.trim().chars().count() > 280 {
                return Err("Bio must be 280 characters or fewer".to_string());
            }
        }
        if let Some(m) = device_model {
            if m.trim().chars().count() > 60 {
                return Err("Device model must be 60 characters or fewer".to_string());
            }
        }

        let entry = self.devices.get_mut(&key).ok_or("Device not found")?;
        if let Some(n) = name {
            entry.name = n.trim().to_string();
        }
        if let Some(b) = bio {
            entry.bio = b.trim().to_string();
        }
        if let Some(m) = device_model {
            entry.device_model = m.trim().to_string();
        }
        entry.updated_at = now_ms();
        let cloned = entry.clone();
        self.save();
        Ok(cloned)
    }

    /// Sets a password without checking the current one (host-laptop / local flows only).
    pub fn set_password_direct(&mut self, device_id: &str, password: &str) -> Result<(), String> {
        let key = device_id.trim().to_uppercase();
        let pw_len = password.chars().count();
        if !(4..=64).contains(&pw_len) {
            return Err("Password must be 4 to 64 characters".to_string());
        }
        let entry = self.devices.get_mut(&key).ok_or("Device not found")?;
        let salt = generate_token(16);
        entry.password_salt = salt.clone();
        entry.password_hash = hash_password(&salt, password);
        entry.updated_at = now_ms();
        self.save();
        Ok(())
    }

    /// Remote password change: verifies the current password first, then rotates the salt.
    #[allow(dead_code)]
    pub fn change_password(
        &mut self,
        device_id: &str,
        current: &str,
        next: &str,
    ) -> Result<(), String> {
        let key = device_id.trim().to_uppercase();
        let next_len = next.chars().count();
        if !(4..=64).contains(&next_len) {
            return Err("New password must be 4 to 64 characters".to_string());
        }
        {
            let dev = self.devices.get(&key).ok_or("Device not found")?;
            if !dev.password_hash.is_empty() {
                let cand = hash_password(&dev.password_salt, current);
                if !ct_eq(&dev.password_hash, &cand) {
                    return Err("Current password is incorrect".to_string());
                }
            }
        }
        self.set_password_direct(&key, next)
    }

    /// Applies a partial settings patch and returns the resulting UserSettings.
    pub fn update_settings(
        &mut self,
        device_id: &str,
        patch: SettingsPatch,
    ) -> Result<UserSettings, String> {
        let key = device_id.trim().to_uppercase();
        let entry = self.devices.get_mut(&key).ok_or("Device not found")?;
        if let Some(v) = patch.view_mode {
            if v == "grid" || v == "list" {
                entry.settings.view_mode = v;
            }
        }
        if let Some(v) = patch.parallel_streams {
            entry.settings.parallel_streams = v.clamp(1, 6);
        }
        if let Some(v) = patch.auto_accept_contacts {
            entry.settings.auto_accept_contacts = v;
        }
        if let Some(v) = patch.message_sounds {
            entry.settings.message_sounds = v;
        }
        entry.updated_at = now_ms();
        let settings = entry.settings.clone();
        self.save();
        Ok(settings)
    }

    pub fn set_avatar_ext(&mut self, device_id: &str, ext: &str) -> Result<(), String> {
        let key = device_id.trim().to_uppercase();
        let entry = self.devices.get_mut(&key).ok_or("Device not found")?;
        entry.avatar_ext = ext.trim().to_lowercase();
        entry.updated_at = now_ms();
        self.save();
        Ok(())
    }

    /// Ends every session of this device except `keep_token` (empty keeps nothing extra).
    pub fn revoke_other_sessions(&mut self, device_id: &str, keep_token: &str) -> usize {
        let key = device_id.trim().to_uppercase();
        let before = self.sessions.len();
        let keep = keep_token.trim();
        self.sessions
            .retain(|tok, s| s.device_id != key || tok == keep);
        before - self.sessions.len()
    }

    pub fn register_device(
        &mut self,
        name: &str,
        password: &str,
        ip: &str,
    ) -> Result<RegisteredDevice, String> {
        let trimmed_name = name.trim();
        let name_len = trimmed_name.chars().count();
        if !(1..=40).contains(&name_len) {
            return Err("Device name must be 1 to 40 characters".to_string());
        }
        let pw_len = password.chars().count();
        if !(4..=64).contains(&pw_len) {
            return Err("Device password must be 4 to 64 characters".to_string());
        }

        let id = self.generate_unique_id();
        let salt = generate_token(16);
        let mut dev = blank_device(&id, trimmed_name, "device");
        dev.password_salt = salt.clone();
        dev.password_hash = hash_password(&salt, password);
        dev.last_ip = ip.to_string();
        self.devices.insert(id, dev.clone());
        self.save();
        Ok(dev)
    }

    pub fn verify_login(
        &self,
        device_id_opt: Option<&str>,
        password: &str,
    ) -> Result<RegisteredDevice, LoginErr> {
        if password.is_empty() {
            return Err(LoginErr::Invalid);
        }

        let explicit_id = device_id_opt
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_uppercase());

        if let Some(id) = explicit_id {
            let Some(dev) = self.devices.get(&id) else {
                return Err(LoginErr::Invalid);
            };
            if dev.password_hash.is_empty() {
                return Err(LoginErr::Invalid);
            }
            let cand = hash_password(&dev.password_salt, password);
            if ct_eq(&dev.password_hash, &cand) {
                Ok(dev.clone())
            } else {
                Err(LoginErr::Invalid)
            }
        } else {
            let mut matches: Vec<&RegisteredDevice> = Vec::new();
            for dev in self.devices.values() {
                if dev.password_hash.is_empty() {
                    continue;
                }
                let cand = hash_password(&dev.password_salt, password);
                if ct_eq(&dev.password_hash, &cand) {
                    matches.push(dev);
                }
            }
            match matches.len() {
                1 => Ok(matches[0].clone()),
                0 => Err(LoginErr::Invalid),
                _ => Err(LoginErr::Ambiguous),
            }
        }
    }

    pub fn touch_device_ip(&mut self, device_id: &str, ip: &str) {
        let key = device_id.trim().to_uppercase();
        if let Some(dev) = self.devices.get_mut(&key) {
            if dev.last_ip != ip {
                dev.last_ip = ip.to_string();
                self.save();
            }
        }
    }

    pub fn get_device(&self, device_id: &str) -> Option<RegisteredDevice> {
        self.devices.get(&device_id.trim().to_uppercase()).cloned()
    }

    pub fn list_registered(&self) -> Vec<PublicDevice> {
        let mut list: Vec<PublicDevice> = self.devices.values().map(|d| d.to_public()).collect();
        list.sort_by(|a, b| {
            let a_admin = a.id == ADMIN_ID;
            let b_admin = b.id == ADMIN_ID;
            if a_admin != b_admin {
                return b_admin.cmp(&a_admin);
            }
            a.created_at.cmp(&b.created_at)
        });
        list
    }

    pub fn registered_device_ids(&self) -> Vec<String> {
        self.devices
            .values()
            .filter(|d| d.id != ADMIN_ID)
            .map(|d| d.id.clone())
            .collect()
    }

    pub fn create_session(&mut self, device_id: &str, ip: &str) -> String {
        let token = generate_token(24);
        let info = SessionInfo {
            token: token.clone(),
            device_id: device_id.trim().to_uppercase(),
            ip: ip.to_string(),
            unlocked_vaults: HashSet::new(),
        };
        self.sessions.insert(token.clone(), info);
        token
    }

    pub fn get_session(&self, token: &str, ip: &str) -> Option<SessionInfo> {
        let sess = self.sessions.get(token)?;
        if sess.ip == ip {
            Some(sess.clone())
        } else {
            None
        }
    }

    pub fn active_session_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn unlock_vault_for_session(&mut self, token: &str, vault_id: &str) -> Option<Vec<String>> {
        let sess = self.sessions.get_mut(token)?;
        sess.unlocked_vaults.insert(vault_id.trim().to_uppercase());
        let mut list: Vec<String> = sess.unlocked_vaults.iter().cloned().collect();
        list.sort();
        Some(list)
    }

    pub fn unlock_vault_for_admin(&mut self, vault_id: &str) -> Vec<String> {
        self.admin_unlocked_vaults
            .insert(vault_id.trim().to_uppercase());
        let mut list: Vec<String> = self.admin_unlocked_vaults.iter().cloned().collect();
        list.sort();
        list
    }

    pub fn admin_unlocked_vaults(&self) -> HashSet<String> {
        self.admin_unlocked_vaults.clone()
    }

    fn cleanup_orphaned_peers(&mut self, device_ids: HashSet<String>) {
        for dev_id in device_ids {
            if dev_id == ADMIN_ID {
                continue;
            }
            let still_has_session = self.sessions.values().any(|s| s.device_id == dev_id);
            if !still_has_session {
                self.peer_grants
                    .retain(|(a, b)| a != &dev_id && b != &dev_id);
                self.peer_requests
                    .retain(|(from, target), _| from != &dev_id && target != &dev_id);
                self.all_storage_granted.remove(&dev_id);
                self.all_storage_pending.remove(&dev_id);
            }
        }
    }

    pub fn revoke_session(&mut self, token: &str) -> Option<String> {
        let removed = self.sessions.remove(token)?;
        let dev_id = removed.device_id;
        let mut set = HashSet::new();
        set.insert(dev_id.clone());
        self.cleanup_orphaned_peers(set);
        Some(dev_id)
    }

    pub fn revoke_sessions_for_ip(&mut self, ip: &str) -> Vec<String> {
        let mut affected = HashSet::new();
        self.sessions.retain(|_, s| {
            if s.ip == ip {
                affected.insert(s.device_id.clone());
                false
            } else {
                true
            }
        });
        let list: Vec<String> = affected.iter().cloned().collect();
        self.cleanup_orphaned_peers(affected);
        list
    }

    pub fn revoke_all_sessions(&mut self) {
        self.sessions.clear();
        self.peer_grants.clear();
        self.peer_requests.clear();
        self.admin_unlocked_vaults.clear();
        self.all_storage_granted.clear();
        self.all_storage_pending.clear();
    }

    pub fn request_all_storage(
        &mut self,
        device_id: &str,
        device_name: &str,
        ip: &str,
    ) -> &'static str {
        let id = device_id.trim().to_uppercase();
        if id == ADMIN_ID || self.all_storage_granted.contains(&id) {
            return "granted";
        }
        self.all_storage_pending.insert(
            id.clone(),
            AllStorageRequest {
                device_id: id,
                device_name: device_name.to_string(),
                ip: ip.to_string(),
                requested_at: now_ms(),
            },
        );
        "pending"
    }

    pub fn set_all_storage_grant(&mut self, device_id: &str, grant: bool) {
        let id = device_id.trim().to_uppercase();
        self.all_storage_pending.remove(&id);
        if grant {
            if id != ADMIN_ID {
                self.all_storage_granted.insert(id);
            }
        } else {
            self.all_storage_granted.remove(&id);
        }
    }

    pub fn has_all_storage_grant(&self, device_id: &str) -> bool {
        let id = device_id.trim().to_uppercase();
        id == ADMIN_ID || self.all_storage_granted.contains(&id)
    }

    pub fn has_all_storage_pending(&self, device_id: &str) -> bool {
        let id = device_id.trim().to_uppercase();
        self.all_storage_pending.contains_key(&id)
    }

    pub fn list_all_storage_pending(&self) -> Vec<AllStorageRequest> {
        let mut list: Vec<AllStorageRequest> =
            self.all_storage_pending.values().cloned().collect();
        list.sort_by(|a, b| b.requested_at.cmp(&a.requested_at));
        list
    }

    pub fn list_all_storage_granted(&self) -> Vec<String> {
        let mut list: Vec<String> = self.all_storage_granted.iter().cloned().collect();
        list.sort();
        list
    }

    pub fn list_all_active_peer_pairs(&self) -> Vec<(String, String)> {
        let mut list: Vec<(String, String)> = self.peer_grants.iter().cloned().collect();
        list.sort();
        list
    }

    pub fn list_all_pending_requests(&self) -> Vec<PeerRequest> {
        let mut list: Vec<PeerRequest> = self.peer_requests.values().cloned().collect();
        list.sort_by(|a, b| b.requested_at.cmp(&a.requested_at));
        list
    }

    pub fn list_all_vault_links(&self) -> Vec<(String, String)> {
        let mut set: HashSet<(String, String)> = HashSet::new();
        for vault_id in &self.admin_unlocked_vaults {
            set.insert((ADMIN_ID.to_string(), vault_id.clone()));
        }
        for sess in self.sessions.values() {
            for vault_id in &sess.unlocked_vaults {
                set.insert((sess.device_id.clone(), vault_id.clone()));
            }
        }
        let mut list: Vec<(String, String)> = set.into_iter().collect();
        list.sort();
        list
    }

    pub fn request_peer(
        &mut self,
        from_id: &str,
        from_name: &str,
        from_ip: &str,
        target_id: &str,
    ) -> &'static str {
        let from = from_id.trim().to_uppercase();
        let target = target_id.trim().to_uppercase();
        if from == target || self.has_peer_grant(&from, &target) {
            return "active";
        }
        self.peer_requests.insert(
            (from.clone(), target.clone()),
            PeerRequest {
                from_id: from,
                from_name: from_name.to_string(),
                from_ip: from_ip.to_string(),
                target_id: target,
                requested_at: now_ms(),
            },
        );
        "pending"
    }

    /// Only grants a peer pair when the requester actually has a pending request —
    /// a forged "accept" for a device that never asked must not create access.
    pub fn respond_peer(&mut self, target_id: &str, from_id: &str, accept: bool) -> bool {
        let target = target_id.trim().to_uppercase();
        let from = from_id.trim().to_uppercase();
        let removed = self
            .peer_requests
            .remove(&(from.clone(), target.clone()))
            .is_some();
        if accept {
            self.peer_requests.remove(&(target.clone(), from.clone()));
            if removed {
                self.peer_grants.insert(canonical_pair(&from, &target));
            }
            return removed;
        }
        removed
    }

    pub fn revoke_peer(&mut self, id_a: &str, id_b: &str) {
        let a = id_a.trim().to_uppercase();
        let b = id_b.trim().to_uppercase();
        self.peer_grants.remove(&canonical_pair(&a, &b));
        self.peer_requests.remove(&(a.clone(), b.clone()));
        self.peer_requests.remove(&(b, a));
    }

    pub fn has_peer_grant(&self, a: &str, b: &str) -> bool {
        let a_up = a.trim().to_uppercase();
        let b_up = b.trim().to_uppercase();
        if a_up == b_up {
            return false;
        }
        self.peer_grants.contains(&canonical_pair(&a_up, &b_up))
    }

    pub fn incoming_requests_for(&self, id: &str) -> Vec<PeerRequest> {
        let me = id.trim().to_uppercase();
        let mut list: Vec<PeerRequest> = self
            .peer_requests
            .values()
            .filter(|r| r.target_id == me)
            .cloned()
            .collect();
        list.sort_by(|a, b| b.requested_at.cmp(&a.requested_at));
        list
    }

    pub fn outgoing_requests_for(&self, id: &str) -> Vec<PeerRequest> {
        let me = id.trim().to_uppercase();
        let mut list: Vec<PeerRequest> = self
            .peer_requests
            .values()
            .filter(|r| r.from_id == me)
            .cloned()
            .collect();
        list.sort_by(|a, b| b.requested_at.cmp(&a.requested_at));
        list
    }

    pub fn active_peers_for(&self, id: &str) -> Vec<String> {
        let me = id.trim().to_uppercase();
        let mut peers: Vec<String> = self
            .peer_grants
            .iter()
            .filter_map(|(a, b)| {
                if a == &me {
                    Some(b.clone())
                } else if b == &me {
                    Some(a.clone())
                } else {
                    None
                }
            })
            .collect();
        peers.sort();
        peers
    }
}
