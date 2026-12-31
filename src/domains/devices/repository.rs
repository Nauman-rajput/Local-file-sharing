use crate::domains::devices::models::{
    canonical_pair, normalize_username, validate_username, AllStorageRequest, LoginErr,
    PeerRequest, PublicDevice, RegisteredDevice, SessionInfo, SettingsPatch, UserSettings,
    ADMIN_ID,
};
use crate::infrastructure::persistence::json_store::{atomic_write, DeviceRepository};
use crate::infrastructure::security::manager::{ct_eq, generate_token};
use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use rand::Rng;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

impl DeviceRepository for DeviceManager {}

pub const PERSISTENT_SESSION_MS: u64 = 180 * 24 * 60 * 60 * 1000; // 180 days
pub const TRANSIENT_SESSION_MS: u64 = 24 * 60 * 60 * 1000; // 24 hours
pub const MIN_PASSWORD_LEN: usize = 8;
pub const MAX_PASSWORD_LEN: usize = 64;

fn hash_session_token(raw_token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw_token.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

pub struct DeviceManager {
    storage_file: PathBuf,
    sessions_file: PathBuf,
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
        username: String::new(),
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

pub const ARGON2_PREFIX: &str = "a2$";

/// Legacy salted SHA-256 hash retained only for verifying & upgrading pre-Argon2id records.
pub fn hash_password_legacy(salt: &str, password: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(format!("{}:{}", salt, password).as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

/// Computes a versioned Argon2id password hash prefixed with `a2$`.
pub fn hash_password_argon2(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| format!("Password hashing failed: {}", e))?;
    Ok(format!("{}{}", ARGON2_PREFIX, hash))
}

/// Verifies a password against either a versioned `a2$` Argon2id hash or a legacy salted SHA-256 hash.
/// Returns `(matched, needs_upgrade)`.
pub fn verify_password_hash(salt: &str, stored_hash: &str, password: &str) -> (bool, bool) {
    if stored_hash.is_empty() || password.is_empty() {
        return (false, false);
    }
    if let Some(encoded) = stored_hash.strip_prefix(ARGON2_PREFIX) {
        let Ok(parsed) = PasswordHash::new(encoded) else {
            return (false, false);
        };
        let ok = Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok();
        (ok, false)
    } else {
        let cand = hash_password_legacy(salt, password);
        let ok = ct_eq(stored_hash, &cand);
        (ok, ok)
    }
}

#[allow(dead_code)]
pub fn hash_password(salt: &str, password: &str) -> String {
    hash_password_legacy(salt, password)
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

        // Ensure ADMIN record exists with clean default name and hostname as device model
        devices.entry(ADMIN_ID.to_string()).or_insert_with(|| {
            let mut admin = blank_device(ADMIN_ID, "Admin", "admin");
            admin.device_model = admin_default_name.clone();
            admin
        });

        let sessions_file = storage_file.with_file_name(".localdrop_sessions.json");
        let now = now_ms();
        let mut sessions = HashMap::new();
        if let Ok(raw) = std::fs::read_to_string(&sessions_file) {
            if let Ok(list) = serde_json::from_str::<Vec<SessionInfo>>(&raw) {
                for s in list {
                    if s.persistent
                        && s.expires_at > now
                        && !s.token.is_empty()
                        && devices.contains_key(&s.device_id)
                    {
                        sessions.insert(s.token.clone(), s);
                    }
                }
            }
        }

        Self {
            storage_file,
            sessions_file,
            admin_default_name,
            devices,
            sessions,
            admin_unlocked_vaults: HashSet::new(),
            peer_requests: HashMap::new(),
            peer_grants: HashSet::new(),
            all_storage_granted: HashSet::new(),
            all_storage_pending: HashMap::new(),
        }
    }

    fn save_sessions(&self) -> Result<(), String> {
        let now = now_ms();
        let mut list: Vec<&SessionInfo> = self
            .sessions
            .values()
            .filter(|s| {
                s.persistent && s.expires_at > now && self.devices.contains_key(&s.device_id)
            })
            .collect();
        list.sort_by(|a, b| a.token.cmp(&b.token));
        let data = serde_json::to_string_pretty(&list)
            .map_err(|e| format!("Failed to serialize sessions: {}", e))?;
        atomic_write(&self.sessions_file, data.as_bytes())
            .map_err(|e| format!("Failed to persist sessions: {}", e))
    }

    fn save(&self) -> Result<(), String> {
        let mut list: Vec<&RegisteredDevice> = self.devices.values().collect();
        list.sort_by(|a, b| a.id.cmp(&b.id));
        let data = serde_json::to_string_pretty(&list)
            .map_err(|e| format!("Failed to serialize devices: {}", e))?;
        atomic_write(&self.storage_file, data.as_bytes())
            .map_err(|e| format!("Failed to persist devices: {}", e))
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
        format!("LD-{}", generate_token(3).to_uppercase())
    }

    pub fn admin_device(&self) -> RegisteredDevice {
        self.devices.get(ADMIN_ID).cloned().unwrap_or_else(|| {
            let mut admin = blank_device(ADMIN_ID, "Admin", "admin");
            admin.device_model = self.admin_default_name.clone();
            admin
        })
    }

    pub fn set_admin_password_hash(
        &mut self,
        password_hash: Option<String>,
    ) -> Result<RegisteredDevice, String> {
        let prev = self.devices.get(ADMIN_ID).cloned();
        let entry = self
            .devices
            .entry(ADMIN_ID.to_string())
            .or_insert_with(|| blank_device(ADMIN_ID, &self.admin_default_name, "admin"));

        match password_hash {
            None => {
                entry.password_salt.clear();
                entry.password_hash.clear();
            }
            Some(hash) => {
                entry.password_salt.clear();
                entry.password_hash = hash;
            }
        }
        entry.updated_at = now_ms();
        let cloned = entry.clone();
        if let Err(e) = self.save() {
            if let Some(old) = prev {
                self.devices.insert(ADMIN_ID.to_string(), old);
            } else {
                self.devices.remove(ADMIN_ID);
            }
            return Err(e);
        }
        Ok(cloned)
    }

    #[allow(dead_code)]
    pub fn set_admin_password(&mut self, password: &str) -> Result<RegisteredDevice, String> {
        let pw_len = password.chars().count();
        if pw_len == 0 {
            self.set_admin_password_hash(None)
        } else if !(MIN_PASSWORD_LEN..=MAX_PASSWORD_LEN).contains(&pw_len) {
            Err(format!(
                "Admin password must be {} to {} characters",
                MIN_PASSWORD_LEN, MAX_PASSWORD_LEN
            ))
        } else {
            let hash = hash_password_argon2(password)?;
            self.set_admin_password_hash(Some(hash))
        }
    }

    pub fn is_username_taken(&self, normalized: &str, exclude_device_id: Option<&str>) -> bool {
        if normalized.is_empty() {
            return false;
        }
        let excl = exclude_device_id.map(|s| s.trim().to_uppercase());
        self.devices.values().any(|d| {
            if let Some(ref ex) = excl {
                if &d.id == ex {
                    return false;
                }
            }
            !d.username.is_empty() && d.username == normalized
        })
    }

    /// Resolves a login identifier:
    /// - If it matches a device's `username`, returns `Ok(Some(device_id))`.
    /// - If it matches a Device ID with NO username set, returns `Ok(Some(device_id))`.
    /// - If it matches a Device ID that HAS a username set, returns `Err(LoginErr::UsernameRequired)`.
    /// - Otherwise returns `Ok(None)`.
    pub fn resolve_login_identifier(&self, identifier: &str) -> Result<Option<String>, LoginErr> {
        let trimmed = identifier.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let norm_u = normalize_username(trimmed);
        if !norm_u.is_empty() {
            if let Some(dev) = self
                .devices
                .values()
                .find(|d| !d.username.is_empty() && d.username == norm_u)
            {
                return Ok(Some(dev.id.clone()));
            }
        }
        let id_up = trimmed.to_uppercase();
        if let Some(dev) = self.devices.get(&id_up) {
            if !dev.username.is_empty() {
                return Err(LoginErr::UsernameRequired);
            }
            return Ok(Some(dev.id.clone()));
        }
        Ok(None)
    }

    /// Resolves either a username or a Device ID (used for Vault Unlock where both work).
    pub fn resolve_device_identifier(&self, identifier: &str) -> Option<String> {
        let trimmed = identifier.trim();
        if trimmed.is_empty() {
            return None;
        }
        let norm_u = normalize_username(trimmed);
        if !norm_u.is_empty() {
            if let Some(dev) = self
                .devices
                .values()
                .find(|d| !d.username.is_empty() && d.username == norm_u)
            {
                return Some(dev.id.clone());
            }
        }
        let id_up = trimmed.to_uppercase();
        if self.devices.contains_key(&id_up) {
            return Some(id_up);
        }
        None
    }

    /// Updates display name / bio / device model / optional username for any device.
    #[allow(dead_code)]
    pub fn update_profile(
        &mut self,
        device_id: &str,
        name: Option<&str>,
        bio: Option<&str>,
        device_model: Option<&str>,
    ) -> Result<RegisteredDevice, String> {
        self.update_profile_with_username(device_id, name, bio, device_model, None)
    }

    pub fn update_profile_with_username(
        &mut self,
        device_id: &str,
        name: Option<&str>,
        bio: Option<&str>,
        device_model: Option<&str>,
        username: Option<&str>,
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
        let next_username = if key == ADMIN_ID {
            None
        } else if let Some(raw_u) = username {
            let norm = validate_username(raw_u)?;
            if !norm.is_empty() && self.is_username_taken(&norm, Some(&key)) {
                return Err("Username is already taken".to_string());
            }
            Some(norm)
        } else {
            None
        };

        let prev = self.devices.get(&key).cloned().ok_or("Device not found")?;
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
        if let Some(u) = next_username {
            entry.username = u;
        }
        entry.updated_at = now_ms();
        let cloned = entry.clone();
        if let Err(e) = self.save() {
            self.devices.insert(key, prev);
            return Err(e);
        }
        Ok(cloned)
    }

    /// Applies a pre-computed password hash (e.g. from Argon2id inside `spawn_blocking`).
    pub fn apply_password_hash(
        &mut self,
        device_id: &str,
        password_hash: String,
    ) -> Result<(), String> {
        let key = device_id.trim().to_uppercase();
        let prev = self.devices.get(&key).cloned().ok_or("Device not found")?;
        let entry = self.devices.get_mut(&key).ok_or("Device not found")?;
        entry.password_salt.clear();
        entry.password_hash = password_hash;
        entry.updated_at = now_ms();
        if let Err(e) = self.save() {
            self.devices.insert(key, prev);
            return Err(e);
        }
        Ok(())
    }

    /// Sets a password without checking the current one (host-laptop / local flows only).
    #[allow(dead_code)]
    pub fn set_password_direct(&mut self, device_id: &str, password: &str) -> Result<(), String> {
        let pw_len = password.chars().count();
        if !(MIN_PASSWORD_LEN..=MAX_PASSWORD_LEN).contains(&pw_len) {
            return Err(format!(
                "Password must be {} to {} characters",
                MIN_PASSWORD_LEN, MAX_PASSWORD_LEN
            ));
        }
        let hash = hash_password_argon2(password)?;
        self.apply_password_hash(device_id, hash)
    }

    /// Remote password change: verifies the current password first, then stores an Argon2id hash.
    #[allow(dead_code)]
    pub fn change_password(
        &mut self,
        device_id: &str,
        current: &str,
        next: &str,
    ) -> Result<(), String> {
        let key = device_id.trim().to_uppercase();
        let next_len = next.chars().count();
        if !(MIN_PASSWORD_LEN..=MAX_PASSWORD_LEN).contains(&next_len) {
            return Err(format!(
                "New password must be {} to {} characters",
                MIN_PASSWORD_LEN, MAX_PASSWORD_LEN
            ));
        }
        {
            let dev = self.devices.get(&key).ok_or("Device not found")?;
            if !dev.password_hash.is_empty() {
                let (ok, _) = verify_password_hash(&dev.password_salt, &dev.password_hash, current);
                if !ok {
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
        let prev = self.devices.get(&key).cloned().ok_or("Device not found")?;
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
        if let Err(e) = self.save() {
            self.devices.insert(key, prev);
            return Err(e);
        }
        Ok(settings)
    }

    pub fn set_avatar_ext(&mut self, device_id: &str, ext: &str) -> Result<(), String> {
        let key = device_id.trim().to_uppercase();
        let prev = self.devices.get(&key).cloned().ok_or("Device not found")?;
        let entry = self.devices.get_mut(&key).ok_or("Device not found")?;
        entry.avatar_ext = ext.trim().to_lowercase();
        entry.updated_at = now_ms();
        if let Err(e) = self.save() {
            self.devices.insert(key, prev);
            return Err(e);
        }
        Ok(())
    }

    /// Ends every session of this device except `keep_token` (empty keeps nothing extra).
    pub fn revoke_other_sessions(&mut self, device_id: &str, keep_token: &str) -> usize {
        let key = device_id.trim().to_uppercase();
        let before = self.sessions.len();
        let keep_hash = if keep_token.trim().is_empty() {
            String::new()
        } else {
            hash_session_token(keep_token.trim())
        };
        self.sessions.retain(|tok_hash, s| {
            s.device_id != key || (!keep_hash.is_empty() && tok_hash == &keep_hash)
        });
        let removed = before - self.sessions.len();
        if removed > 0 {
            let _ = self.save_sessions();
        }
        removed
    }

    /// Revokes every vault unlock (in all sessions and admin) and peer grant involving `device_id`.
    /// Returns `(revoked_vault_unlocks, revoked_peer_grants)`.
    pub fn revoke_vault_and_peer_access(&mut self, device_id: &str) -> (usize, usize) {
        let key = device_id.trim().to_uppercase();
        let mut vault_unlocks_removed = 0usize;
        for s in self.sessions.values_mut() {
            if s.unlocked_vaults.remove(&key) {
                vault_unlocks_removed += 1;
            }
        }
        if self.admin_unlocked_vaults.remove(&key) {
            vault_unlocks_removed += 1;
        }
        let before_grants = self.peer_grants.len();
        self.peer_grants.retain(|(a, b)| a != &key && b != &key);
        let peer_grants_removed = before_grants.saturating_sub(self.peer_grants.len());
        self.peer_requests
            .retain(|(from, target), _| from != &key && target != &key);
        (vault_unlocks_removed, peer_grants_removed)
    }

    pub fn register_device_with_hash_and_username(
        &mut self,
        name: &str,
        password_hash: String,
        ip: &str,
        username: Option<&str>,
    ) -> Result<RegisteredDevice, String> {
        let trimmed_name = name.trim();
        let name_len = trimmed_name.chars().count();
        if !(1..=40).contains(&name_len) {
            return Err("Device name must be 1 to 40 characters".to_string());
        }
        let norm_username = match username {
            Some(raw) => {
                let u = validate_username(raw)?;
                if !u.is_empty() && self.is_username_taken(&u, None) {
                    return Err("Username is already taken".to_string());
                }
                u
            }
            None => String::new(),
        };

        let id = self.generate_unique_id();
        let mut dev = blank_device(&id, trimmed_name, "device");
        dev.username = norm_username;
        dev.password_salt.clear();
        dev.password_hash = password_hash;
        dev.last_ip = ip.to_string();
        self.devices.insert(id.clone(), dev.clone());
        if let Err(e) = self.save() {
            self.devices.remove(&id);
            return Err(e);
        }
        Ok(dev)
    }

    #[allow(dead_code)]
    pub fn register_device_with_hash(
        &mut self,
        name: &str,
        password_hash: String,
        ip: &str,
    ) -> Result<RegisteredDevice, String> {
        self.register_device_with_hash_and_username(name, password_hash, ip, None)
    }

    #[allow(dead_code)]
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
        if !(MIN_PASSWORD_LEN..=MAX_PASSWORD_LEN).contains(&pw_len) {
            return Err(format!(
                "Device password must be {} to {} characters",
                MIN_PASSWORD_LEN, MAX_PASSWORD_LEN
            ));
        }
        let hash = hash_password_argon2(password)?;
        self.register_device_with_hash(trimmed_name, hash, ip)
    }

    /// Snapshot of `(device_id, salt, password_hash)` candidates so callers can run Argon2id
    /// verification inside `spawn_blocking` without holding any `RwLock`.
    /// Explicit `device_id` is required so a single password guess never probes every account.
    pub fn credential_candidates(
        &self,
        device_id_opt: Option<&str>,
    ) -> Vec<(String, String, String)> {
        let Some(id) = device_id_opt
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_uppercase())
        else {
            return Vec::new();
        };

        match self.devices.get(&id) {
            Some(dev) if !dev.password_hash.is_empty() => {
                vec![(
                    dev.id.clone(),
                    dev.password_salt.clone(),
                    dev.password_hash.clone(),
                )]
            }
            _ => Vec::new(),
        }
    }

    #[allow(dead_code)]
    pub fn verify_login(
        &self,
        device_id_opt: Option<&str>,
        password: &str,
    ) -> Result<RegisteredDevice, LoginErr> {
        if password.is_empty() {
            return Err(LoginErr::Invalid);
        }

        let candidates = self.credential_candidates(device_id_opt);
        let mut matches: Vec<String> = Vec::new();
        for (id, salt, hash) in candidates {
            let (ok, _) = verify_password_hash(&salt, &hash, password);
            if ok {
                matches.push(id);
            }
        }
        match matches.len() {
            1 => self
                .devices
                .get(&matches[0])
                .cloned()
                .ok_or(LoginErr::Invalid),
            0 => Err(LoginErr::Invalid),
            _ => Err(LoginErr::Ambiguous),
        }
    }

    pub fn touch_device_ip(&mut self, device_id: &str, ip: &str) {
        let key = device_id.trim().to_uppercase();
        if let Some(dev) = self.devices.get_mut(&key) {
            if dev.last_ip != ip {
                let prev = dev.last_ip.clone();
                dev.last_ip = ip.to_string();
                if self.save().is_err() {
                    if let Some(d) = self.devices.get_mut(&key) {
                        d.last_ip = prev;
                    }
                }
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

    pub fn create_session_with_options(
        &mut self,
        device_id: &str,
        ip: &str,
        persistent: bool,
    ) -> Result<String, String> {
        let raw_token = generate_token(24);
        let token_hash = hash_session_token(&raw_token);
        let now = now_ms();
        let expires_at = if persistent {
            now.saturating_add(PERSISTENT_SESSION_MS)
        } else {
            now.saturating_add(TRANSIENT_SESSION_MS)
        };
        let info = SessionInfo {
            token: token_hash.clone(),
            device_id: device_id.trim().to_uppercase(),
            ip: ip.to_string(),
            unlocked_vaults: HashSet::new(),
            persistent,
            expires_at,
        };
        self.sessions.insert(token_hash.clone(), info);
        if persistent {
            if let Err(e) = self.save_sessions() {
                self.sessions.remove(&token_hash);
                return Err(e);
            }
        }
        Ok(raw_token)
    }

    #[allow(dead_code)]
    pub fn create_session(&mut self, device_id: &str, ip: &str) -> String {
        self.create_session_with_options(device_id, ip, false)
            .unwrap_or_default()
    }

    pub fn set_session_persistence(
        &mut self,
        raw_token: &str,
        persistent: bool,
    ) -> Result<bool, String> {
        let token_hash = hash_session_token(raw_token);
        let Some(prev) = self.sessions.get(&token_hash).cloned() else {
            return Ok(false);
        };
        let now = now_ms();
        if let Some(sess) = self.sessions.get_mut(&token_hash) {
            sess.persistent = persistent;
            sess.expires_at = if persistent {
                now.saturating_add(PERSISTENT_SESSION_MS)
            } else {
                now.saturating_add(TRANSIENT_SESSION_MS)
            };
        }
        if prev.persistent != persistent || persistent {
            if let Err(e) = self.save_sessions() {
                self.sessions.insert(token_hash, prev);
                return Err(e);
            }
        }
        Ok(true)
    }

    pub fn get_session(&self, raw_token: &str, ip: &str) -> Option<SessionInfo> {
        let token_hash = hash_session_token(raw_token);
        let sess = self.sessions.get(&token_hash)?;
        if sess.expires_at > 0 && now_ms() >= sess.expires_at {
            return None;
        }
        if !self.devices.contains_key(&sess.device_id) {
            return None;
        }
        if sess.persistent || sess.ip == ip {
            Some(sess.clone())
        } else {
            None
        }
    }

    pub fn active_session_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn unlock_vault_for_session(
        &mut self,
        raw_token: &str,
        vault_id: &str,
    ) -> Option<Vec<String>> {
        let token_hash = hash_session_token(raw_token);
        let sess = self.sessions.get_mut(&token_hash)?;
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

    pub fn lock_vault_for_session(
        &mut self,
        raw_token: &str,
        vault_id: &str,
    ) -> Option<Vec<String>> {
        let token_hash = hash_session_token(raw_token);
        let sess = self.sessions.get_mut(&token_hash)?;
        sess.unlocked_vaults.remove(&vault_id.trim().to_uppercase());
        let mut list: Vec<String> = sess.unlocked_vaults.iter().cloned().collect();
        list.sort();
        Some(list)
    }

    pub fn lock_vault_for_admin(&mut self, vault_id: &str) -> Vec<String> {
        self.admin_unlocked_vaults
            .remove(&vault_id.trim().to_uppercase());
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

    pub fn revoke_session(&mut self, raw_token: &str) -> Option<String> {
        let token_hash = hash_session_token(raw_token);
        let removed = self.sessions.remove(&token_hash)?;
        if removed.persistent {
            let _ = self.save_sessions();
        }
        let dev_id = removed.device_id;
        let mut set = HashSet::new();
        set.insert(dev_id.clone());
        self.cleanup_orphaned_peers(set);
        Some(dev_id)
    }

    pub fn revoke_sessions_for_ip(&mut self, ip: &str) -> Vec<String> {
        let mut affected = HashSet::new();
        let mut had_persistent = false;
        self.sessions.retain(|_, s| {
            if s.ip == ip {
                affected.insert(s.device_id.clone());
                if s.persistent {
                    had_persistent = true;
                }
                false
            } else {
                true
            }
        });
        if had_persistent {
            let _ = self.save_sessions();
        }
        let list: Vec<String> = affected.iter().cloned().collect();
        self.cleanup_orphaned_peers(affected);
        list
    }

    pub fn exists(&self, device_id: &str) -> bool {
        let key = device_id.trim().to_uppercase();
        key == ADMIN_ID || self.devices.contains_key(&key)
    }

    pub fn delete_device(&mut self, device_id: &str) -> Result<RegisteredDevice, String> {
        let key = device_id.trim().to_uppercase();
        if key.is_empty() || key == ADMIN_ID {
            return Err("Cannot delete the ADMIN host account".to_string());
        }
        let removed = self
            .devices
            .remove(&key)
            .ok_or_else(|| "User does not exist".to_string())?;
        if let Err(e) = self.save() {
            self.devices.insert(key, removed);
            return Err(e);
        }
        let prev_len = self.sessions.len();
        self.sessions.retain(|_, s| s.device_id != key);
        if self.sessions.len() != prev_len {
            let _ = self.save_sessions();
        }
        for s in self.sessions.values_mut() {
            s.unlocked_vaults.remove(&key);
        }
        self.admin_unlocked_vaults.remove(&key);
        self.peer_grants.retain(|(a, b)| a != &key && b != &key);
        self.peer_requests
            .retain(|(from, target), _| from != &key && target != &key);
        self.all_storage_granted.remove(&key);
        self.all_storage_pending.remove(&key);
        Ok(removed)
    }

    pub fn revoke_all_sessions(&mut self) {
        let had_any = !self.sessions.is_empty();
        self.sessions.clear();
        if had_any {
            let _ = self.save_sessions();
        }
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
        let mut list: Vec<AllStorageRequest> = self.all_storage_pending.values().cloned().collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.requested_at));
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
        list.sort_by_key(|a| std::cmp::Reverse(a.requested_at));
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
        list.sort_by_key(|a| std::cmp::Reverse(a.requested_at));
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
        list.sort_by_key(|a| std::cmp::Reverse(a.requested_at));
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
