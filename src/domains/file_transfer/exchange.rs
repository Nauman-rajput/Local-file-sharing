use crate::infrastructure::security::manager::generate_token;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

pub const MAX_EXCHANGES: usize = 300;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileIdRef {
    #[serde(rename = "fromId")]
    pub from_id: String,
    #[serde(rename = "fromName")]
    pub from_name: String,
    #[serde(rename = "toId")]
    pub to_id: String,
    #[serde(rename = "toName")]
    pub to_name: String,
    #[serde(rename = "ownerId")]
    pub owner_id: String,
    #[serde(rename = "uploadedAt")]
    pub uploaded_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExchangeLog {
    pub id: String,
    pub time: u64,
    #[serde(rename = "fromId")]
    pub from_id: String,
    #[serde(rename = "fromName")]
    pub from_name: String,
    #[serde(rename = "toId")]
    pub to_id: String,
    #[serde(rename = "toName")]
    pub to_name: String,
    #[serde(rename = "fileName")]
    pub file_name: String,
    pub path: String,
    pub size: u64,
    pub category: String,
    pub direction: String,
}

impl crate::infrastructure::persistence::json_store::ExchangeRepository for ExchangeTracker {}

pub struct ExchangeTracker {
    meta_file: PathBuf,
    exchanges_file: PathBuf,
    file_meta: HashMap<String, FileIdRef>,
    exchanges: VecDeque<ExchangeLog>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn normalize_path_key(path: &str) -> String {
    path.replace('\\', "/").trim_matches('/').to_string()
}

impl ExchangeTracker {
    pub fn load(meta_file: PathBuf, exchanges_file: PathBuf) -> Self {
        let mut file_meta = HashMap::new();
        if let Ok(raw) = std::fs::read_to_string(&meta_file) {
            if let Ok(map) = serde_json::from_str::<HashMap<String, FileIdRef>>(&raw) {
                for (k, v) in map {
                    let norm = normalize_path_key(&k);
                    if !norm.is_empty() {
                        file_meta.insert(norm, v);
                    }
                }
            }
        }

        let mut exchanges = VecDeque::with_capacity(MAX_EXCHANGES);
        if let Ok(raw) = std::fs::read_to_string(&exchanges_file) {
            if let Ok(list) = serde_json::from_str::<Vec<ExchangeLog>>(&raw) {
                for item in list.into_iter().take(MAX_EXCHANGES) {
                    exchanges.push_back(item);
                }
            }
        }

        Self {
            meta_file,
            exchanges_file,
            file_meta,
            exchanges,
        }
    }

    fn save_meta(&self) -> Result<(), String> {
        let data = serde_json::to_string_pretty(&self.file_meta)
            .map_err(|e| format!("Failed to serialize file metadata: {}", e))?;
        crate::infrastructure::persistence::json_store::atomic_write(
            &self.meta_file,
            data.as_bytes(),
        )
        .map_err(|e| format!("Failed to persist file metadata: {}", e))
    }

    fn save_exchanges(&self) -> Result<(), String> {
        let list: Vec<&ExchangeLog> = self.exchanges.iter().collect();
        let data = serde_json::to_string_pretty(&list)
            .map_err(|e| format!("Failed to serialize exchange log: {}", e))?;
        crate::infrastructure::persistence::json_store::atomic_write(
            &self.exchanges_file,
            data.as_bytes(),
        )
        .map_err(|e| format!("Failed to persist exchange log: {}", e))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_upload(
        &mut self,
        path: &str,
        file_name: &str,
        size: u64,
        category: &str,
        direction: &str,
        from_id: &str,
        from_name: &str,
        to_id: &str,
        to_name: &str,
        owner_id: &str,
    ) -> Result<ExchangeLog, String> {
        let key = normalize_path_key(path);
        let now = now_ms();

        let prev_meta = if !key.is_empty() {
            self.file_meta.get(&key).cloned()
        } else {
            None
        };
        let id_ref = FileIdRef {
            from_id: from_id.to_string(),
            from_name: from_name.to_string(),
            to_id: to_id.to_string(),
            to_name: to_name.to_string(),
            owner_id: owner_id.to_string(),
            uploaded_at: now,
        };
        if !key.is_empty() {
            self.file_meta.insert(key.clone(), id_ref);
        }

        let log = ExchangeLog {
            id: generate_token(6),
            time: now,
            from_id: from_id.to_string(),
            from_name: from_name.to_string(),
            to_id: to_id.to_string(),
            to_name: to_name.to_string(),
            file_name: file_name.to_string(),
            path: key.clone(),
            size,
            category: category.to_string(),
            direction: direction.to_string(),
        };

        let popped = if self.exchanges.len() >= MAX_EXCHANGES {
            self.exchanges.pop_back()
        } else {
            None
        };
        self.exchanges.push_front(log.clone());

        if let Err(e) = self.save_meta().and_then(|()| self.save_exchanges()) {
            // Roll back in-memory mutation when durable write fails
            self.exchanges.pop_front();
            if let Some(old_tail) = popped {
                self.exchanges.push_back(old_tail);
            }
            if !key.is_empty() {
                if let Some(prev) = prev_meta {
                    self.file_meta.insert(key, prev);
                } else {
                    self.file_meta.remove(&key);
                }
            }
            return Err(e);
        }
        Ok(log)
    }

    pub fn rename_path(&mut self, old_path: &str, new_path: &str) -> Result<(), String> {
        let old_key = normalize_path_key(old_path);
        let new_key = normalize_path_key(new_path);
        if old_key.is_empty() || new_key.is_empty() || old_key == new_key {
            return Ok(());
        }

        let snapshot = self.file_meta.clone();
        let mut changed = false;
        if let Some(val) = self.file_meta.remove(&old_key) {
            self.file_meta.insert(new_key.clone(), val);
            changed = true;
        }

        let old_prefix = format!("{}/", old_key);
        let matching_keys: Vec<String> = self
            .file_meta
            .keys()
            .filter(|k| k.starts_with(&old_prefix))
            .cloned()
            .collect();

        for k in matching_keys {
            if let Some(val) = self.file_meta.remove(&k) {
                let suffix = &k[old_prefix.len()..];
                let updated = format!("{}/{}", new_key, suffix);
                self.file_meta.insert(updated, val);
                changed = true;
            }
        }

        if changed {
            if let Err(e) = self.save_meta() {
                self.file_meta = snapshot;
                return Err(e);
            }
        }
        Ok(())
    }

    pub fn delete_path(&mut self, path: &str) -> Result<(), String> {
        let key = normalize_path_key(path);
        if key.is_empty() {
            return Ok(());
        }
        let snapshot = self.file_meta.clone();
        let prefix = format!("{}/", key);
        let before = self.file_meta.len();
        self.file_meta
            .retain(|k, _| k != &key && !k.starts_with(&prefix));
        if self.file_meta.len() != before {
            if let Err(e) = self.save_meta() {
                self.file_meta = snapshot;
                return Err(e);
            }
        }
        Ok(())
    }

    pub fn get_ref_or_fallback(&self, path: &str) -> FileIdRef {
        let key = normalize_path_key(path);
        if let Some(found) = self.file_meta.get(&key) {
            return found.clone();
        }

        let parts: Vec<&str> = key.split('/').filter(|s| !s.is_empty()).collect();
        if let Some(&first) = parts.first() {
            if first.eq_ignore_ascii_case("Received") {
                return FileIdRef {
                    from_id: "LAN".to_string(),
                    from_name: "Mobile/LAN".to_string(),
                    to_id: "ADMIN".to_string(),
                    to_name: "Admin Laptop".to_string(),
                    owner_id: "ADMIN".to_string(),
                    uploaded_at: 0,
                };
            }
            if first.eq_ignore_ascii_case("Shared") {
                return FileIdRef {
                    from_id: "ADMIN".to_string(),
                    from_name: "Admin Laptop".to_string(),
                    to_id: "SHARED".to_string(),
                    to_name: "Shared LAN".to_string(),
                    owner_id: "ADMIN".to_string(),
                    uploaded_at: 0,
                };
            }
            if first.eq_ignore_ascii_case("Personal") {
                return FileIdRef {
                    from_id: "ADMIN".to_string(),
                    from_name: "Admin Laptop".to_string(),
                    to_id: "ADMIN".to_string(),
                    to_name: "Admin Personal".to_string(),
                    owner_id: "ADMIN".to_string(),
                    uploaded_at: 0,
                };
            }
            if first.eq_ignore_ascii_case("Devices") && parts.len() >= 3 {
                let id = parts[1].to_uppercase();
                let sec = parts[2];
                if sec.eq_ignore_ascii_case("Received") {
                    return FileIdRef {
                        from_id: "PEER".to_string(),
                        from_name: "Peer".to_string(),
                        to_id: id.clone(),
                        to_name: id.clone(),
                        owner_id: id,
                        uploaded_at: 0,
                    };
                }
                if sec.eq_ignore_ascii_case("Shared") {
                    return FileIdRef {
                        from_id: id.clone(),
                        from_name: id.clone(),
                        to_id: "VAULT".to_string(),
                        to_name: format!("{} Vault", id),
                        owner_id: id,
                        uploaded_at: 0,
                    };
                }
                if sec.eq_ignore_ascii_case("Personal") {
                    return FileIdRef {
                        from_id: id.clone(),
                        from_name: id.clone(),
                        to_id: id.clone(),
                        to_name: format!("{} Personal", id),
                        owner_id: id,
                        uploaded_at: 0,
                    };
                }
            }
        }

        FileIdRef {
            from_id: "LAN".to_string(),
            from_name: "LAN".to_string(),
            to_id: "ADMIN".to_string(),
            to_name: "Admin Laptop".to_string(),
            owner_id: "ADMIN".to_string(),
            uploaded_at: 0,
        }
    }

    pub fn pair_exchange_count(&self, a_id: &str, b_id: &str) -> usize {
        let a = a_id.trim();
        let b = b_id.trim();
        self.exchanges
            .iter()
            .filter(|e| {
                (e.from_id.eq_ignore_ascii_case(a) && e.to_id.eq_ignore_ascii_case(b))
                    || (e.from_id.eq_ignore_ascii_case(b) && e.to_id.eq_ignore_ascii_case(a))
            })
            .count()
    }

    pub fn recent_logs(&self, limit: usize) -> Vec<ExchangeLog> {
        self.exchanges.iter().take(limit).cloned().collect()
    }
}
