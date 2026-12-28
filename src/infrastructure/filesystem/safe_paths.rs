use crate::app::state::AppState;
use crate::domains::devices::models::{is_valid_device_id, ADMIN_ID};
use crate::infrastructure::network::lan;
use crate::shared::errors::json_err;
use crate::shared::validation::CATEGORY_FOLDERS;
use axum::http::StatusCode;
use axum::response::Response;
use std::path::{Component, Path, PathBuf};

pub(crate) const HOST_DISK_RESERVE_BYTES: u64 = 512 * 1024 * 1024; // Keep at least 512 MB free on host disk

pub(crate) fn strip_win_unc(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        p
    }
}

pub(crate) fn ensure_category_dirs(root: &Path) {
    let _ = std::fs::create_dir_all(root);
    for folder in CATEGORY_FOLDERS {
        let _ = std::fs::create_dir_all(root.join(folder));
    }
}

pub(crate) fn ensure_device_dirs(devices_dir: &Path, device_id: &str) {
    let id = device_id.trim().to_uppercase();
    if id == ADMIN_ID || !is_valid_device_id(&id) {
        return;
    }
    let dev_root = devices_dir.join(&id);
    ensure_category_dirs(&dev_root.join("Received"));
    ensure_category_dirs(&dev_root.join("Shared"));
    ensure_category_dirs(&dev_root.join("Personal"));
}

pub(crate) fn parse_owner_and_section(api_path: &str) -> (String, String) {
    let parts: Vec<&str> = api_path.split('/').filter(|s| !s.is_empty()).collect();
    if let Some(&first) = parts.first() {
        if first.eq_ignore_ascii_case("Received") {
            return (ADMIN_ID.to_string(), "Received".to_string());
        }
        if first.eq_ignore_ascii_case("Shared") {
            return (ADMIN_ID.to_string(), "Shared".to_string());
        }
        if first.eq_ignore_ascii_case("Personal") {
            return (ADMIN_ID.to_string(), "Personal".to_string());
        }
        if first.eq_ignore_ascii_case("Devices") && parts.len() >= 3 {
            let oid = parts[1].to_uppercase();
            let sec = if parts[2].eq_ignore_ascii_case("Received") {
                "Received"
            } else if parts[2].eq_ignore_ascii_case("Shared") {
                "Shared"
            } else if parts[2].eq_ignore_ascii_case("Personal") {
                "Personal"
            } else {
                parts[2]
            };
            return (oid, sec.to_string());
        }
    }
    (ADMIN_ID.to_string(), "Received".to_string())
}

pub(crate) struct ResolvedPath {
    pub(crate) section_root: PathBuf,
    pub(crate) section_prefix: String,
    pub(crate) owner_id: String,
    pub(crate) kind: &'static str,
    pub(crate) abs_path: PathBuf,
    pub(crate) api_rel: String,
}

/// Resolves a unified API path like "Received/Images/pic.png", "Shared/Videos/a.mp4",
/// "Personal/Documents/a.pdf", or "Devices/LD-1234/(Received|Shared|Personal)/..." into a verified ResolvedPath.
pub(crate) fn resolve_scoped_path(
    state: &AppState,
    raw_path: &str,
) -> Result<ResolvedPath, String> {
    let cleaned = raw_path.replace('\\', "/");
    let parts: Vec<&str> = cleaned
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    if parts.is_empty() {
        return Err(
            "Section path required (Received, Shared, Personal, or Devices/<ID>/...)".into(),
        );
    }
    for p in &parts {
        if *p == ".." {
            return Err("Invalid path traversal".into());
        }
    }

    let (section_root, section_prefix, owner_id, kind, rest_parts): (
        PathBuf,
        String,
        String,
        &'static str,
        &[&str],
    ) = match parts[0].to_lowercase().as_str() {
        "received" => (
            state.received_dir.clone(),
            "Received".to_string(),
            ADMIN_ID.to_string(),
            "Received",
            &parts[1..],
        ),
        "shared" => (
            state.shared_dir.clone(),
            "Shared".to_string(),
            ADMIN_ID.to_string(),
            "Shared",
            &parts[1..],
        ),
        "personal" => (
            state.personal_dir.clone(),
            "Personal".to_string(),
            ADMIN_ID.to_string(),
            "Personal",
            &parts[1..],
        ),
        "devices" => {
            if parts.len() < 3 {
                return Err(
                    "Device path must be Devices/<ID>/Received, Shared, or Personal".into(),
                );
            }
            let dev_id = parts[1].trim().to_uppercase();
            if dev_id == ADMIN_ID || !is_valid_device_id(&dev_id) {
                return Err("Invalid device ID in path".into());
            }
            let kind_str = match parts[2].to_lowercase().as_str() {
                "received" => "Received",
                "shared" => "Shared",
                "personal" => "Personal",
                _ => return Err("Device folder must be Received, Shared, or Personal".into()),
            };
            let root = state.devices_dir.join(&dev_id).join(kind_str);
            let prefix = format!("Devices/{}/{}", dev_id, kind_str);
            (root, prefix, dev_id, kind_str, &parts[3..])
        }
        _ => return Err("Path must start with Received, Shared, Personal, or Devices".into()),
    };

    let mut sub = PathBuf::new();
    for p in rest_parts {
        sub.push(p);
    }
    for comp in sub.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err("Invalid path component".into());
        }
    }

    let abs = section_root.join(&sub);
    if abs.exists() {
        if let Ok(canon) = std::fs::canonicalize(&abs).map(strip_win_unc) {
            let allowed_root = if section_root.exists() {
                std::fs::canonicalize(&section_root)
                    .map(strip_win_unc)
                    .unwrap_or_else(|_| section_root.clone())
            } else if owner_id != ADMIN_ID {
                state.devices_dir.clone()
            } else {
                section_root.clone()
            };
            if !canon.starts_with(&allowed_root) {
                return Err("Symlink outside storage folder is blocked".into());
            }
        }
    }

    let rel_sub = sub
        .to_string_lossy()
        .replace('\\', "/")
        .trim_start_matches('/')
        .to_string();
    let api_rel = if rel_sub.is_empty() {
        section_prefix.clone()
    } else {
        format!("{}/{}", section_prefix, rel_sub)
    };
    Ok(ResolvedPath {
        section_root,
        section_prefix,
        owner_id,
        kind,
        abs_path: abs,
        api_rel,
    })
}

pub(crate) fn check_host_disk_reserve(path: &Path, incoming_bytes: u64) -> Result<(), Response> {
    if let Some(free) = lan::get_disk_free_bytes(path) {
        let needed = incoming_bytes.saturating_add(HOST_DISK_RESERVE_BYTES);
        if free < needed {
            return Err(json_err(
                StatusCode::INSUFFICIENT_STORAGE,
                "Host disk space reserve reached (at least 512 MB must remain free)",
            ));
        }
    }
    Ok(())
}

pub(crate) fn get_unique_path_sync(target: &Path) -> PathBuf {
    if !target.exists() {
        return target.to_path_buf();
    }
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let stem = target
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let ext = target.extension().and_then(|s| s.to_str());
    let mut counter = 1u32;
    loop {
        let candidate_name = match ext {
            Some(e) if !e.is_empty() => format!("{} ({}).{}", stem, counter, e),
            _ => format!("{} ({})", stem, counter),
        };
        let cand = parent.join(candidate_name);
        if !cand.exists() {
            return cand;
        }
        counter += 1;
    }
}
