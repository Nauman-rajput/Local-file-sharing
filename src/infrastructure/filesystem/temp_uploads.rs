use axum::http::StatusCode;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

pub(crate) const MAX_ACTIVE_UPLOADS_GLOBAL: usize = 64;
pub(crate) const MAX_ACTIVE_UPLOADS_PER_DEVICE: usize = 16;
pub(crate) const MAX_RESERVED_UPLOAD_BYTES: u64 = 16 * 1024 * 1024 * 1024; // 16 GiB across active uploads
pub(crate) const MAX_UPLOAD_CHUNK_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB per chunk request
pub(crate) const DEFAULT_UPLOAD_IDLE_SECS: u64 = 1800; // 30 minutes
pub(crate) const DISK_CHECK_INTERVAL_BYTES: u64 = 16 * 1024 * 1024; // Recheck free disk every 16 MiB on direct stream

#[derive(Debug, Default)]
pub(crate) struct ActiveUploadTracker {
    pub(crate) global_count: usize,
    pub(crate) per_device: HashMap<String, usize>,
    pub(crate) reserved_bytes: u64,
}

impl ActiveUploadTracker {
    pub(crate) fn try_reserve(
        &mut self,
        device_id: &str,
        reserve_bytes: u64,
    ) -> Result<(), (StatusCode, &'static str)> {
        if self.global_count >= MAX_ACTIVE_UPLOADS_GLOBAL {
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                "Server is busy: maximum concurrent uploads reached. Try again shortly.",
            ));
        }
        let dev_key = device_id.trim().to_uppercase();
        let dev_cur = self.per_device.get(&dev_key).copied().unwrap_or(0);
        if dev_cur >= MAX_ACTIVE_UPLOADS_PER_DEVICE {
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                "Too many concurrent uploads from this device. Wait for one to finish.",
            ));
        }
        let next_reserved = self.reserved_bytes.saturating_add(reserve_bytes);
        if reserve_bytes > 0 && next_reserved > MAX_RESERVED_UPLOAD_BYTES {
            return Err((
                StatusCode::INSUFFICIENT_STORAGE,
                "Total reserved upload capacity exceeded. Wait for active uploads to finish.",
            ));
        }
        self.global_count += 1;
        *self.per_device.entry(dev_key).or_insert(0) += 1;
        self.reserved_bytes = next_reserved;
        Ok(())
    }

    pub(crate) fn release(&mut self, device_id: &str, reserve_bytes: u64) {
        self.global_count = self.global_count.saturating_sub(1);
        let dev_key = device_id.trim().to_uppercase();
        if let Some(cnt) = self.per_device.get_mut(&dev_key) {
            if *cnt <= 1 {
                self.per_device.remove(&dev_key);
            } else {
                *cnt -= 1;
            }
        }
        self.reserved_bytes = self.reserved_bytes.saturating_sub(reserve_bytes);
    }
}

#[derive(Debug, Default)]

pub(crate) struct DirectUploadGuard {
    pub(crate) tracker: Arc<RwLock<ActiveUploadTracker>>,
    pub(crate) device_id: String,
    pub(crate) temp_path: PathBuf,
    pub(crate) finished: bool,
}

impl Drop for DirectUploadGuard {
    fn drop(&mut self) {
        self.tracker.write().unwrap().release(&self.device_id, 0);
        if !self.finished {
            let _ = std::fs::remove_file(&self.temp_path);
        }
    }
}

pub(crate) fn cleanup_orphaned_part_files(roots: &[PathBuf]) -> usize {
    fn walk(dir: &Path, removed: &mut usize) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                walk(&p, removed);
            } else if ft.is_file()
                && p.extension().and_then(|s| s.to_str()) == Some("ldpart")
                && std::fs::remove_file(&p).is_ok()
            {
                *removed += 1;
            }
        }
    }
    let mut removed = 0usize;
    for root in roots {
        walk(root, &mut removed);
    }
    removed
}
