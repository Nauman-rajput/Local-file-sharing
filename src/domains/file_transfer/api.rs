use crate::app::state::AppState;
use crate::domains::devices::models::{is_valid_device_id, ADMIN_ID};
use crate::domains::file_transfer::download::PathsReq;
use crate::domains::file_transfer::exchange::ExchangeTracker;
use crate::infrastructure::filesystem::safe_paths::{
    check_host_disk_reserve, ensure_device_dirs, get_unique_path_sync, parse_owner_and_section,
    resolve_scoped_path,
};
use crate::infrastructure::observability::logging::log_event;
use crate::infrastructure::persistence::json_store::{atomic_write, NoteRepository};
use crate::infrastructure::realtime::sse::broadcast;
use crate::infrastructure::security::middleware::{
    enforce_access, enforce_device_path_permission, enforce_lan_delete, enforce_lan_write, PathOp,
};
use crate::shared::errors::json_err;
use crate::shared::ids::random_hex;
use crate::shared::time::now_ms;
use crate::shared::validation::{
    category_to_folder, get_category, get_mime, is_protected_category_dir, sanitize_segment,
    CATEGORY_FOLDERS,
};
use axum::{
    extract::{ConnectInfo, Path as AxumPath, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, UNIX_EPOCH};
use tokio::fs;

impl NoteRepository for NoteItem {}

#[derive(Debug, Clone)]
pub(crate) struct StorageSummary {
    pub(crate) received_files: usize,
    pub(crate) received_size: u64,
    pub(crate) shared_files: usize,
    pub(crate) shared_size: u64,
    pub(crate) personal_files: usize,
    pub(crate) personal_size: u64,
    pub(crate) all_storage_files: usize,
    pub(crate) all_storage_size: u64,
    pub(crate) received_cats: HashMap<String, usize>,
    pub(crate) shared_cats: HashMap<String, usize>,
    pub(crate) personal_cats: HashMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct NoteItem {
    pub(crate) id: String,
    pub(crate) text: String,
    pub(crate) sender: String,
    #[serde(rename = "createdAt")]
    pub(crate) created_at: u64,
}

pub(crate) fn walk_section_stats_sync(root: &Path) -> (usize, u64, HashMap<String, usize>) {
    let mut file_count = 0usize;
    let mut total_size = 0u64;
    let mut cats: HashMap<String, usize> = CATEGORY_FOLDERS
        .iter()
        .map(|c| (c.to_string(), 0usize))
        .collect();

    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(entries) = std::fs::read_dir(&d) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.ends_with(".ldpart") {
                    continue;
                }
                if let Ok(meta) = entry.metadata() {
                    if meta.is_dir() {
                        stack.push(entry.path());
                    } else if meta.is_file() {
                        file_count += 1;
                        total_size += meta.len();
                        // Count by top-level category folder if inside one, else by file extension
                        let rel = entry
                            .path()
                            .strip_prefix(root)
                            .ok()
                            .and_then(|p| p.components().next())
                            .map(|c| c.as_os_str().to_string_lossy().to_string());
                        let cat_key = match rel {
                            Some(top) if CATEGORY_FOLDERS.iter().any(|c| *c == top) => top,
                            _ => category_to_folder(get_category(&name)).to_string(),
                        };
                        *cats.entry(cat_key).or_insert(0) += 1;
                    }
                }
            }
        }
    }
    (file_count, total_size, cats)
}

pub(crate) async fn get_cached_stats(state: &AppState) -> StorageSummary {
    {
        let guard = state.stats_cache.read().unwrap();
        if let Some((ts, ref stats)) = *guard {
            if ts.elapsed() < Duration::from_millis(1200) {
                return stats.clone();
            }
        }
    }
    let rec_dir = state.received_dir.clone();
    let shr_dir = state.shared_dir.clone();
    let per_dir = state.personal_dir.clone();
    let dev_dir = state.devices_dir.clone();
    let valid_dev_ids: HashSet<String> = state
        .device_mgr
        .read()
        .unwrap()
        .registered_device_ids()
        .into_iter()
        .collect();
    let summary = tokio::task::spawn_blocking(move || {
        let (rf, rs, rc) = walk_section_stats_sync(&rec_dir);
        let (sf, ss, sc) = walk_section_stats_sync(&shr_dir);
        let (pf, ps, pc) = walk_section_stats_sync(&per_dir);
        let mut all_f = rf + sf + pf;
        let mut all_s = rs + ss + ps;
        if let Ok(entries) = std::fs::read_dir(&dev_dir) {
            for entry in entries.flatten() {
                if entry.metadata().map(|m| m.is_dir()).unwrap_or(false) {
                    let id = entry.file_name().to_string_lossy().to_uppercase();
                    if !valid_dev_ids.contains(&id) {
                        continue;
                    }
                    let root = entry.path();
                    for sub in ["Received", "Shared", "Personal"] {
                        let p = root.join(sub);
                        if p.exists() {
                            let (df, ds, _) = walk_section_stats_sync(&p);
                            all_f += df;
                            all_s += ds;
                        }
                    }
                }
            }
        }
        StorageSummary {
            received_files: rf,
            received_size: rs,
            shared_files: sf,
            shared_size: ss,
            personal_files: pf,
            personal_size: ps,
            all_storage_files: all_f,
            all_storage_size: all_s,
            received_cats: rc,
            shared_cats: sc,
            personal_cats: pc,
        }
    })
    .await
    .unwrap_or_else(|_| StorageSummary {
        received_files: 0,
        received_size: 0,
        shared_files: 0,
        shared_size: 0,
        personal_files: 0,
        personal_size: 0,
        all_storage_files: 0,
        all_storage_size: 0,
        received_cats: HashMap::new(),
        shared_cats: HashMap::new(),
        personal_cats: HashMap::new(),
    });
    *state.stats_cache.write().unwrap() = Some((Instant::now(), summary.clone()));
    summary
}

pub(crate) fn invalidate_stats(state: &AppState) {
    *state.stats_cache.write().unwrap() = None;
}

pub(crate) async fn save_notes_durable(
    state: &AppState,
    snapshot: Vec<NoteItem>,
) -> Result<(), String> {
    let path = state.notes_file.clone();
    let data = serde_json::to_string_pretty(&snapshot)
        .map_err(|e| format!("Failed to serialize notes: {}", e))?;
    match tokio::task::spawn_blocking(move || atomic_write(&path, data.as_bytes())).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => {
            state
                .metrics
                .persistence_errors
                .fetch_add(1, Ordering::Relaxed);
            log_event("error", "notes_persist_failed", &e.to_string());
            Err(format!("Failed to save notes: {}", e))
        }
        Err(e) => {
            state
                .metrics
                .persistence_errors
                .fetch_add(1, Ordering::Relaxed);
            log_event("error", "notes_persist_join_failed", &e.to_string());
            Err(format!("Failed to save notes: {}", e))
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct DirQuery {
    pub(crate) scope: Option<String>,
    pub(crate) section: Option<String>,
    #[serde(rename = "vaultId")]
    pub(crate) vault_id: Option<String>,
    #[serde(rename = "ownerFilter")]
    pub(crate) owner_filter: Option<String>,
    #[serde(rename = "sectionFilter")]
    pub(crate) section_filter: Option<String>,
    pub(crate) category: Option<String>,
    pub(crate) dir: Option<String>,
}

pub(crate) fn attach_file_refs(exchange: &ExchangeTracker, items: &mut [Value]) {
    for item in items.iter_mut() {
        let Some(obj) = item.as_object_mut() else {
            continue;
        };
        let path_str = obj
            .get("path")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let is_dir = obj.get("isDir").and_then(|v| v.as_bool()).unwrap_or(false);
        let (owner_id, section) = parse_owner_and_section(&path_str);
        obj.insert("ownerId".to_string(), json!(owner_id));
        obj.insert("section".to_string(), json!(section));
        if !is_dir {
            let id_ref = exchange.get_ref_or_fallback(&path_str);
            obj.insert(
                "idRef".to_string(),
                serde_json::to_value(id_ref).unwrap_or_else(|_| json!({})),
            );
        }
    }
}

pub(crate) fn collect_all_section_files_sync(root: &Path, section_name: &str) -> Vec<Value> {
    let mut items = Vec::new();
    let mut stack = vec![root.to_path_buf()];

    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".ldpart") {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let full = entry.path();
            if meta.is_dir() {
                stack.push(full);
            } else if meta.is_file() {
                let rel_inside = full
                    .strip_prefix(root)
                    .unwrap_or(&full)
                    .to_string_lossy()
                    .replace('\\', "/");
                let api_path = format!("{}/{}", section_name, rel_inside);
                let folder_tag = rel_inside
                    .split('/')
                    .next()
                    .filter(|s| CATEGORY_FOLDERS.iter().any(|c| c == s))
                    .unwrap_or(category_to_folder(get_category(&name)))
                    .to_string();
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                let ext = Path::new(&name)
                    .extension()
                    .and_then(|s| s.to_str())
                    .map(|e| format!(".{}", e.to_lowercase()))
                    .unwrap_or_default();

                items.push(json!({
                    "name": name,
                    "path": api_path,
                    "isDir": false,
                    "size": meta.len(),
                    "mtime": mtime,
                    "ext": ext,
                    "mime": get_mime(&full),
                    "category": get_category(&name),
                    "folder": folder_tag,
                }));
            }
        }
    }

    items.sort_by(|a, b| {
        let a_t = a["mtime"].as_u64().unwrap_or(0);
        let b_t = b["mtime"].as_u64().unwrap_or(0);
        b_t.cmp(&a_t)
    });
    items
}

pub(crate) fn collect_multi_roots_sync(roots: Vec<(PathBuf, String)>) -> Vec<Value> {
    let mut all_items = Vec::new();
    for (root, prefix) in roots {
        if root.exists() {
            all_items.extend(collect_all_section_files_sync(&root, &prefix));
        }
    }
    all_items.sort_by(|a, b| {
        let a_t = a["mtime"].as_u64().unwrap_or(0);
        let b_t = b["mtime"].as_u64().unwrap_or(0);
        b_t.cmp(&a_t)
    });
    all_items
}

pub(crate) async fn api_list_files(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<DirQuery>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let default_scope = if caller.is_local || caller.id == ADMIN_ID {
        "received"
    } else {
        "my_received"
    };
    let scope_raw = q
        .scope
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            q.section
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or(default_scope)
        .to_lowercase();

    let cat_param = q.category.unwrap_or_else(|| "all".to_string());
    let dir_param = q.dir.unwrap_or_default();
    let vault_id_clean = q
        .vault_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_uppercase());
    let owner_filter = q
        .owner_filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("all")
        .to_string();
    let section_filter = q
        .section_filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("all")
        .to_string();

    let stats = get_cached_stats(&state).await;

    // Compute per-device counts & personal counts
    let (
        my_received_count,
        my_shared_count,
        my_personal_count,
        my_rec_cats,
        my_shr_cats,
        my_per_cats,
    ) = if caller.is_local || caller.id == ADMIN_ID {
        (
            stats.received_files,
            stats.shared_files,
            stats.personal_files,
            stats.received_cats.clone(),
            stats.shared_cats.clone(),
            stats.personal_cats.clone(),
        )
    } else {
        let rec_d = state.devices_dir.join(&caller.id).join("Received");
        let shr_d = state.devices_dir.join(&caller.id).join("Shared");
        let per_d = state.devices_dir.join(&caller.id).join("Personal");
        tokio::task::spawn_blocking(move || {
            let (rf, _, rc) = walk_section_stats_sync(&rec_d);
            let (sf, _, sc) = walk_section_stats_sync(&shr_d);
            let (pf, _, pc) = walk_section_stats_sync(&per_d);
            (rf, sf, pf, rc, sc, pc)
        })
        .await
        .unwrap_or_else(|_| (0, 0, 0, HashMap::new(), HashMap::new(), HashMap::new()))
    };

    let counts_json = json!({
        "received": stats.received_files,
        "shared": stats.shared_files,
        "myReceived": my_received_count,
        "myShared": my_shared_count,
        "personal": my_personal_count,
        "allStorage": stats.all_storage_files,
    });

    // Special scope: all_storage (Admin or Admin-granted All-Storage device)
    if scope_raw == "all_storage" {
        if !caller.is_local && !caller.has_all_storage {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "Admin permission required to access All Storage",
                    "allStorageRequired": true
                })),
            )
                .into_response();
        }

        let rec_dir = state.received_dir.clone();
        let shr_dir = state.shared_dir.clone();
        let per_dir = state.personal_dir.clone();
        let dev_dir = state.devices_dir.clone();
        let owner_f = owner_filter.clone();
        let sec_f = section_filter.clone();
        let cat_f = cat_param.clone();

        let valid_dev_ids: HashSet<String> = state
            .device_mgr
            .read()
            .unwrap()
            .registered_device_ids()
            .into_iter()
            .collect();

        let (mut items, cat_counts) = tokio::task::spawn_blocking(move || {
            let mut roots: Vec<(PathBuf, String)> = Vec::new();
            let want_owner =
                |id: &str| owner_f.eq_ignore_ascii_case("all") || owner_f.eq_ignore_ascii_case(id);
            let want_sec =
                |sec: &str| sec_f.eq_ignore_ascii_case("all") || sec_f.eq_ignore_ascii_case(sec);

            if want_owner(ADMIN_ID) {
                if want_sec("Received") {
                    roots.push((rec_dir, "Received".to_string()));
                }
                if want_sec("Shared") {
                    roots.push((shr_dir, "Shared".to_string()));
                }
                if want_sec("Personal") {
                    roots.push((per_dir, "Personal".to_string()));
                }
            }

            if let Ok(entries) = std::fs::read_dir(&dev_dir) {
                for entry in entries.flatten() {
                    if !entry.metadata().map(|m| m.is_dir()).unwrap_or(false) {
                        continue;
                    }
                    let id = entry.file_name().to_string_lossy().to_uppercase();
                    if !valid_dev_ids.contains(&id) || !want_owner(&id) {
                        continue;
                    }
                    let base = entry.path();
                    for sec in ["Received", "Shared", "Personal"] {
                        if want_sec(sec) {
                            roots.push((base.join(sec), format!("Devices/{}/{}", id, sec)));
                        }
                    }
                }
            }

            let all_matching = collect_multi_roots_sync(roots);
            let mut cats: HashMap<String, usize> = CATEGORY_FOLDERS
                .iter()
                .map(|c| (c.to_string(), 0usize))
                .collect();
            for item in &all_matching {
                if let Some(f) = item["folder"].as_str() {
                    *cats.entry(f.to_string()).or_insert(0) += 1;
                }
            }

            let filtered: Vec<Value> = if cat_f.eq_ignore_ascii_case("all") || cat_f.is_empty() {
                all_matching
            } else {
                all_matching
                    .into_iter()
                    .filter(|item| {
                        item["folder"]
                            .as_str()
                            .map(|f| f.eq_ignore_ascii_case(&cat_f))
                            .unwrap_or(false)
                            || item["category"]
                                .as_str()
                                .map(|c| c.eq_ignore_ascii_case(&cat_f))
                                .unwrap_or(false)
                    })
                    .collect()
            };

            (filtered, cats)
        })
        .await
        .unwrap_or_else(|_| (Vec::new(), HashMap::new()));

        {
            let ex = state.exchange.read().unwrap();
            attach_file_refs(&ex, &mut items);
        }

        return Json(json!({
            "scope": "all_storage",
            "section": "all_storage",
            "vaultId": Value::Null,
            "ownerFilter": owner_filter,
            "sectionFilter": section_filter,
            "category": cat_param,
            "dir": "AllStorage",
            "items": items,
            "categoryCounts": cat_counts,
            "counts": counts_json,
            "receivedCount": stats.received_files,
            "sharedCount": stats.shared_files,
            "personalCount": stats.personal_files,
            "totalFiles": stats.all_storage_files,
            "totalSize": stats.all_storage_size,
        }))
        .into_response();
    }

    // Special scope: user_files (Host/Admin ONLY — inspect any user's Received/Shared/Personal)
    if scope_raw == "user_files" {
        if !caller.is_local {
            return json_err(
                StatusCode::FORBIDDEN,
                "User storage inspector is only accessible from the host Admin laptop",
            );
        }
        let target_id = vault_id_clean
            .clone()
            .or_else(|| {
                if !owner_filter.eq_ignore_ascii_case("all") {
                    Some(owner_filter.to_uppercase())
                } else {
                    None
                }
            })
            .unwrap_or_else(|| ADMIN_ID.to_string());

        if target_id != ADMIN_ID && !is_valid_device_id(&target_id) {
            return json_err(StatusCode::BAD_REQUEST, "Invalid vaultId");
        }
        if target_id != ADMIN_ID && !state.device_mgr.read().unwrap().exists(&target_id) {
            return json_err(StatusCode::NOT_FOUND, "User does not exist");
        }

        let rec_dir = state.received_dir.clone();
        let shr_dir = state.shared_dir.clone();
        let per_dir = state.personal_dir.clone();
        let dev_dir = state.devices_dir.clone();
        let tid_clone = target_id.clone();
        let sec_f = section_filter.clone();
        let cat_f = cat_param.clone();

        let (mut items, cat_counts) = tokio::task::spawn_blocking(move || {
            let mut roots: Vec<(PathBuf, String)> = Vec::new();
            let want_sec =
                |sec: &str| sec_f.eq_ignore_ascii_case("all") || sec_f.eq_ignore_ascii_case(sec);

            if tid_clone == ADMIN_ID {
                if want_sec("Received") {
                    roots.push((rec_dir, "Received".to_string()));
                }
                if want_sec("Shared") {
                    roots.push((shr_dir, "Shared".to_string()));
                }
                if want_sec("Personal") {
                    roots.push((per_dir, "Personal".to_string()));
                }
            } else {
                let base = dev_dir.join(&tid_clone);
                for sec in ["Received", "Shared", "Personal"] {
                    if want_sec(sec) {
                        roots.push((base.join(sec), format!("Devices/{}/{}", tid_clone, sec)));
                    }
                }
            }

            let all_matching = collect_multi_roots_sync(roots);
            let mut cats: HashMap<String, usize> = CATEGORY_FOLDERS
                .iter()
                .map(|c| (c.to_string(), 0usize))
                .collect();
            for item in &all_matching {
                if let Some(f) = item["folder"].as_str() {
                    *cats.entry(f.to_string()).or_insert(0) += 1;
                }
            }

            let filtered: Vec<Value> = if cat_f.eq_ignore_ascii_case("all") || cat_f.is_empty() {
                all_matching
            } else {
                all_matching
                    .into_iter()
                    .filter(|item| {
                        item["folder"]
                            .as_str()
                            .map(|f| f.eq_ignore_ascii_case(&cat_f))
                            .unwrap_or(false)
                            || item["category"]
                                .as_str()
                                .map(|c| c.eq_ignore_ascii_case(&cat_f))
                                .unwrap_or(false)
                    })
                    .collect()
            };

            (filtered, cats)
        })
        .await
        .unwrap_or_else(|_| (Vec::new(), HashMap::new()));

        {
            let ex = state.exchange.read().unwrap();
            attach_file_refs(&ex, &mut items);
        }

        return Json(json!({
            "scope": "user_files",
            "section": "user_files",
            "vaultId": target_id,
            "sectionFilter": section_filter,
            "category": cat_param,
            "dir": if target_id == ADMIN_ID { "ADMIN".to_string() } else { format!("Devices/{}", target_id) },
            "items": items,
            "categoryCounts": cat_counts,
            "counts": counts_json,
            "receivedCount": stats.received_files,
            "sharedCount": stats.shared_files,
            "personalCount": stats.personal_files,
            "totalFiles": stats.all_storage_files,
            "totalSize": stats.all_storage_size,
        }))
        .into_response();
    }

    let (sec_root, sec_prefix, eff_scope, eff_vault_id): (PathBuf, String, String, Option<String>) =
        match scope_raw.as_str() {
            "shared" => (
                state.shared_dir.clone(),
                "Shared".to_string(),
                "shared".to_string(),
                None,
            ),
            "personal" => {
                if caller.is_local || caller.id == ADMIN_ID {
                    (
                        state.personal_dir.clone(),
                        "Personal".to_string(),
                        "personal".to_string(),
                        None,
                    )
                } else {
                    ensure_device_dirs(&state.devices_dir, &caller.id);
                    (
                        state.devices_dir.join(&caller.id).join("Personal"),
                        format!("Devices/{}/Personal", caller.id),
                        "personal".to_string(),
                        Some(caller.id.clone()),
                    )
                }
            }
            "my_received" => {
                if caller.is_local || caller.id == ADMIN_ID {
                    (
                        state.received_dir.clone(),
                        "Received".to_string(),
                        "my_received".to_string(),
                        None,
                    )
                } else {
                    ensure_device_dirs(&state.devices_dir, &caller.id);
                    (
                        state.devices_dir.join(&caller.id).join("Received"),
                        format!("Devices/{}/Received", caller.id),
                        "my_received".to_string(),
                        Some(caller.id.clone()),
                    )
                }
            }
            "my_shared" => {
                if caller.is_local || caller.id == ADMIN_ID {
                    (
                        state.shared_dir.clone(),
                        "Shared".to_string(),
                        "my_shared".to_string(),
                        None,
                    )
                } else {
                    ensure_device_dirs(&state.devices_dir, &caller.id);
                    (
                        state.devices_dir.join(&caller.id).join("Shared"),
                        format!("Devices/{}/Shared", caller.id),
                        "my_shared".to_string(),
                        Some(caller.id.clone()),
                    )
                }
            }
            "vault" => {
                let Some(vid) = vault_id_clean.clone() else {
                    return json_err(
                        StatusCode::BAD_REQUEST,
                        "vaultId is required for vault scope",
                    );
                };
                if vid == ADMIN_ID {
                    (
                        state.shared_dir.clone(),
                        "Shared".to_string(),
                        "vault".to_string(),
                        Some(ADMIN_ID.to_string()),
                    )
                } else {
                    if !is_valid_device_id(&vid)
                        || state.device_mgr.read().unwrap().get_device(&vid).is_none()
                    {
                        return json_err(StatusCode::NOT_FOUND, "Vault device not found");
                    }
                    let prefix = format!("Devices/{}/Shared", vid);
                    if let Err(resp) = enforce_device_path_permission(
                        &state,
                        &caller.id,
                        caller.is_local,
                        caller.has_all_storage,
                        &caller.unlocked_vaults,
                        &prefix,
                        PathOp::Read,
                    ) {
                        return resp;
                    }
                    ensure_device_dirs(&state.devices_dir, &vid);
                    (
                        state.devices_dir.join(&vid).join("Shared"),
                        prefix,
                        "vault".to_string(),
                        Some(vid),
                    )
                }
            }
            _ => {
                if !caller.is_local && caller.id != ADMIN_ID && !caller.has_all_storage {
                    return (
                    StatusCode::FORBIDDEN,
                    Json(json!({
                        "error": "Admin Received inbox is private. Use My Inbox or request All-Storage permission.",
                        "allStorageRequired": true
                    })),
                )
                    .into_response();
                }
                (
                    state.received_dir.clone(),
                    "Received".to_string(),
                    "received".to_string(),
                    None,
                )
            }
        };

    let cat_counts = match eff_scope.as_str() {
        "shared" => stats.shared_cats.clone(),
        "received" => stats.received_cats.clone(),
        "personal" => my_per_cats,
        "my_received" => my_rec_cats,
        "my_shared" => my_shr_cats,
        "vault" => {
            if eff_vault_id.as_deref() == Some(ADMIN_ID) {
                stats.shared_cats.clone()
            } else {
                let r = sec_root.clone();
                tokio::task::spawn_blocking(move || walk_section_stats_sync(&r).2)
                    .await
                    .unwrap_or_default()
            }
        }
        _ => stats.received_cats.clone(),
    };

    // Flattened "All" view inside a scope (shows every file across all category folders immediately!)
    if dir_param.trim().is_empty() && cat_param.eq_ignore_ascii_case("all") {
        if let Err(resp) = enforce_device_path_permission(
            &state,
            &caller.id,
            caller.is_local,
            caller.has_all_storage,
            &caller.unlocked_vaults,
            &sec_prefix,
            PathOp::Read,
        ) {
            return resp;
        }
        let root_clone = sec_root.clone();
        let prefix_clone = sec_prefix.clone();
        let mut items = tokio::task::spawn_blocking(move || {
            collect_all_section_files_sync(&root_clone, &prefix_clone)
        })
        .await
        .unwrap_or_default();

        {
            let ex = state.exchange.read().unwrap();
            attach_file_refs(&ex, &mut items);
        }

        return Json(json!({
            "scope": eff_scope,
            "section": eff_scope,
            "vaultId": eff_vault_id,
            "category": "all",
            "dir": sec_prefix,
            "items": items,
            "categoryCounts": cat_counts,
            "counts": counts_json,
            "receivedCount": stats.received_files,
            "sharedCount": stats.shared_files,
            "personalCount": stats.personal_files,
            "totalFiles": stats.received_files + stats.shared_files,
            "totalSize": stats.received_size + stats.shared_size,
        }))
        .into_response();
    }

    // Specific category folder or nested subfolder view
    let target_rel = if !dir_param.trim().is_empty() {
        dir_param.trim().to_string()
    } else {
        format!("{}/{}", sec_prefix, cat_param)
    };

    let resolved = match resolve_scoped_path(&state, &target_rel) {
        Ok(v) => v,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, &e),
    };
    if let Err(resp) = enforce_device_path_permission(
        &state,
        &caller.id,
        caller.is_local,
        caller.has_all_storage,
        &caller.unlocked_vaults,
        &resolved.api_rel,
        PathOp::Read,
    ) {
        return resp;
    }
    let abs = resolved.abs_path;
    let api_dir = resolved.api_rel;

    let mut items = Vec::new();
    if let Ok(mut rd) = fs::read_dir(&abs).await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".ldpart") {
                continue;
            }
            let Ok(meta) = entry.metadata().await else {
                continue;
            };
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let item_rel = format!("{}/{}", api_dir, name);

            if meta.is_dir() {
                let mut child_count = 0usize;
                if let Ok(mut sub) = fs::read_dir(entry.path()).await {
                    while let Ok(Some(se)) = sub.next_entry().await {
                        if !se.file_name().to_string_lossy().ends_with(".ldpart") {
                            child_count += 1;
                        }
                    }
                }
                items.push(json!({
                    "name": name,
                    "path": item_rel,
                    "isDir": true,
                    "size": 0,
                    "childCount": child_count,
                    "mtime": mtime,
                    "category": "folder",
                }));
            } else if meta.is_file() {
                let ext = Path::new(&name)
                    .extension()
                    .and_then(|s| s.to_str())
                    .map(|e| format!(".{}", e.to_lowercase()))
                    .unwrap_or_default();
                items.push(json!({
                    "name": name,
                    "path": item_rel,
                    "isDir": false,
                    "size": meta.len(),
                    "mtime": mtime,
                    "ext": ext,
                    "mime": get_mime(&entry.path()),
                    "category": get_category(&name),
                    "folder": cat_param,
                }));
            }
        }
    }

    items.sort_by(|a, b| {
        let a_dir = a["isDir"].as_bool().unwrap_or(false);
        let b_dir = b["isDir"].as_bool().unwrap_or(false);
        if a_dir != b_dir {
            return b_dir.cmp(&a_dir);
        }
        let a_t = a["mtime"].as_u64().unwrap_or(0);
        let b_t = b["mtime"].as_u64().unwrap_or(0);
        b_t.cmp(&a_t)
    });

    {
        let ex = state.exchange.read().unwrap();
        attach_file_refs(&ex, &mut items);
    }

    Json(json!({
        "scope": eff_scope,
        "section": eff_scope,
        "vaultId": eff_vault_id,
        "category": cat_param,
        "dir": api_dir,
        "items": items,
        "categoryCounts": cat_counts,
        "counts": counts_json,
        "receivedCount": stats.received_files,
        "sharedCount": stats.shared_files,
        "personalCount": stats.personal_files,
        "totalFiles": stats.received_files + stats.shared_files,
        "totalSize": stats.received_size + stats.shared_size,
    }))
    .into_response()
}

// ---------- Direct Streaming Upload (/api/upload) ----------
#[derive(Deserialize)]
pub(crate) struct CreateFolderReq {
    dir: Option<String>,
    name: Option<String>,
}

pub(crate) async fn api_create_folder(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CreateFolderReq>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let dir = body.dir.unwrap_or_else(|| {
        if caller.is_local {
            "Shared".to_string()
        } else {
            "Received".to_string()
        }
    });
    let folder = sanitize_segment(&body.name.unwrap_or_default());
    let resolved = match resolve_scoped_path(&state, &dir) {
        Ok(v) => v,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, &e),
    };
    if let Err(resp) = enforce_device_path_permission(
        &state,
        &caller.id,
        caller.is_local,
        caller.has_all_storage,
        &caller.unlocked_vaults,
        &resolved.api_rel,
        PathOp::Write,
    ) {
        return resp;
    }
    let target = resolved.abs_path.join(&folder);
    if fs::create_dir_all(&target).await.is_err() {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Could not create folder");
    }
    invalidate_stats(&state);
    let rel_out = format!("{}/{}", resolved.api_rel, folder);
    broadcast(
        &state,
        "files",
        json!({ "action": "mkdir", "path": rel_out }),
    );
    Json(json!({ "ok": true, "name": folder })).into_response()
}

#[derive(Deserialize)]
pub(crate) struct RenameReq {
    path: Option<String>,
    #[serde(rename = "newName")]
    new_name: Option<String>,
}

pub(crate) async fn api_rename(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<RenameReq>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let resolved = match resolve_scoped_path(&state, &body.path.unwrap_or_default()) {
        Ok(v) => v,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, &e),
    };
    if let Err(resp) = enforce_device_path_permission(
        &state,
        &caller.id,
        caller.is_local,
        caller.has_all_storage,
        &caller.unlocked_vaults,
        &resolved.api_rel,
        PathOp::Delete,
    ) {
        return resp;
    }
    let old_rel = resolved.api_rel;
    let old_abs = resolved.abs_path;
    let sec_root = resolved.section_root;
    let sec_prefix = resolved.section_prefix;
    if is_protected_category_dir(&old_rel) {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Cannot rename default category folders",
        );
    }
    let new_name = sanitize_segment(&body.new_name.unwrap_or_default());
    let new_abs = old_abs.parent().unwrap_or(&sec_root).join(&new_name);
    if new_abs == old_abs {
        return Json(json!({ "ok": true })).into_response();
    }
    if new_abs.exists() {
        return json_err(
            StatusCode::CONFLICT,
            "An item with that name already exists",
        );
    }
    if fs::rename(&old_abs, &new_abs).await.is_err() {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Rename failed");
    }
    let new_rel_inside = new_abs
        .strip_prefix(&sec_root)
        .unwrap_or(&new_abs)
        .to_string_lossy()
        .replace('\\', "/");
    let new_rel = if new_rel_inside.is_empty() {
        sec_prefix
    } else {
        format!("{}/{}", sec_prefix, new_rel_inside)
    };
    if let Err(e) = state
        .exchange
        .write()
        .unwrap()
        .rename_path(&old_rel, &new_rel)
    {
        state
            .metrics
            .persistence_errors
            .fetch_add(1, Ordering::Relaxed);
        log_event("error", "rename_meta_persist_failed", &e);
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    invalidate_stats(&state);
    state.security.write().unwrap().log(
        "info",
        &caller.ip,
        "rename",
        &format!("{} -> {}", old_rel, new_name),
    );
    broadcast(&state, "files", json!({ "action": "rename" }));
    Json(json!({ "ok": true })).into_response()
}

pub(crate) async fn api_delete(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<PathsReq>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let list = match (body.paths, body.path) {
        (Some(v), _) if !v.is_empty() => v,
        (_, Some(p)) if !p.is_empty() => vec![p],
        _ => return json_err(StatusCode::BAD_REQUEST, "No paths provided"),
    };

    let mut targets = Vec::new();
    for p in &list {
        let resolved = match resolve_scoped_path(&state, p) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if let Err(resp) = enforce_device_path_permission(
            &state,
            &caller.id,
            caller.is_local,
            caller.has_all_storage,
            &caller.unlocked_vaults,
            &resolved.api_rel,
            PathOp::Delete,
        ) {
            return resp;
        }
        if is_protected_category_dir(&resolved.api_rel) {
            continue;
        }
        targets.push((resolved.abs_path, resolved.api_rel));
    }

    let mut deleted = 0usize;
    let mut deleted_rels = Vec::new();
    for (abs, api_rel) in targets {
        if abs.is_dir() {
            if fs::remove_dir_all(&abs).await.is_ok() {
                deleted += 1;
                deleted_rels.push(api_rel);
            }
        } else if abs.exists() && fs::remove_file(&abs).await.is_ok() {
            deleted += 1;
            deleted_rels.push(api_rel);
        }
    }
    if !deleted_rels.is_empty() {
        let mut ex = state.exchange.write().unwrap();
        for rel in deleted_rels {
            if let Err(e) = ex.delete_path(&rel) {
                state
                    .metrics
                    .persistence_errors
                    .fetch_add(1, Ordering::Relaxed);
                log_event("error", "delete_meta_persist_failed", &e);
            }
        }
    }
    invalidate_stats(&state);
    state.security.write().unwrap().log(
        "warn",
        &caller.ip,
        "delete",
        &format!("{} deleted {} item(s)", caller.id, deleted),
    );
    broadcast(
        &state,
        "files",
        json!({ "action": "delete", "count": deleted }),
    );
    Json(json!({ "ok": true, "deleted": deleted })).into_response()
}

// ---------- Share Files from Personal (or any readable scope) ----------
#[derive(Deserialize)]
pub(crate) struct ShareFilesReq {
    pub(crate) paths: Vec<String>,
    pub(crate) targets: Vec<String>,
}

pub(crate) async fn api_share_files(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<ShareFilesReq>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if let Err(resp) = enforce_lan_write(&state, &addr, &headers) {
        return resp;
    }
    if body.paths.is_empty() || body.targets.is_empty() {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Select at least one file and one share target",
        );
    }

    // Validate all source files upfront
    let mut sources: Vec<(PathBuf, String, u64)> = Vec::new();
    for raw_p in &body.paths {
        let resolved = match resolve_scoped_path(&state, raw_p) {
            Ok(v) => v,
            Err(e) => return json_err(StatusCode::BAD_REQUEST, &e),
        };
        if let Err(resp) = enforce_device_path_permission(
            &state,
            &caller.id,
            caller.is_local,
            caller.has_all_storage,
            &caller.unlocked_vaults,
            &resolved.api_rel,
            PathOp::Read,
        ) {
            return resp;
        }
        let Ok(meta) = fs::metadata(&resolved.abs_path).await else {
            return json_err(StatusCode::NOT_FOUND, "Source file not found");
        };
        if !meta.is_file() {
            return json_err(StatusCode::BAD_REQUEST, "Only files can be shared");
        }
        let fname = resolved
            .abs_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("file")
            .to_string();
        sources.push((resolved.abs_path, fname, meta.len()));
    }

    let mut results: Vec<Value> = Vec::new();
    let mut errors: Vec<(StatusCode, String)> = Vec::new();
    let mut shared_count = 0usize;

    for raw_target in &body.targets {
        let t = raw_target.trim();
        if t.is_empty() {
            continue;
        }
        let t_lower = t.to_lowercase();
        type ShareDest = (PathBuf, String, Option<String>, String, String, String);
        let dest_info: Result<ShareDest, (StatusCode, String)> =
            if t_lower == "shared" {
                Ok((
                    state.shared_dir.clone(),
                    "Shared".to_string(),
                    None,
                    "SHARED".to_string(),
                    "Shared LAN".to_string(),
                    "shared_lan".to_string(),
                ))
            } else if t_lower == "my_shared" {
                if caller.is_local || caller.id == ADMIN_ID {
                    Ok((
                        state.shared_dir.clone(),
                        "Shared".to_string(),
                        None,
                        "SHARED".to_string(),
                        "Shared LAN".to_string(),
                        "shared_lan".to_string(),
                    ))
                } else {
                    Ok((
                        state.devices_dir.join(&caller.id).join("Shared"),
                        format!("Devices/{}/Shared", caller.id),
                        None,
                        "VAULT".to_string(),
                        format!("{} Vault", caller.name),
                        "vault_upload".to_string(),
                    ))
                }
            } else if let Some(peer_raw) = t_lower.strip_prefix("peer:") {
                let tid = peer_raw.trim().to_uppercase();
                if tid == ADMIN_ID {
                    Ok((
                        state.received_dir.clone(),
                        "Received".to_string(),
                        Some(ADMIN_ID.to_string()),
                        ADMIN_ID.to_string(),
                        state
                            .device_mgr
                            .read()
                            .unwrap()
                            .admin_device()
                            .name,
                        "to_admin".to_string(),
                    ))
                } else if !is_valid_device_id(&tid) {
                    Err((StatusCode::BAD_REQUEST, format!("Invalid target ID: {}", tid)))
                } else if let Some(dev) = state.device_mgr.read().unwrap().get_device(&tid) {
                    Ok((
                        state.devices_dir.join(&tid).join("Received"),
                        format!("Devices/{}/Received", tid),
                        Some(tid.clone()),
                        tid,
                        dev.name,
                        "peer_send".to_string(),
                    ))
                } else {
                    Err((StatusCode::NOT_FOUND, format!("Target device {} not found", tid)))
                }
            } else if let Some(vault_raw) = t_lower.strip_prefix("vault:") {
                let tid = vault_raw.trim().to_uppercase();
                if tid == ADMIN_ID {
                    Ok((
                        state.shared_dir.clone(),
                        "Shared".to_string(),
                        None,
                        "SHARED".to_string(),
                        "Shared LAN".to_string(),
                        "shared_lan".to_string(),
                    ))
                } else if !is_valid_device_id(&tid) {
                    Err((StatusCode::BAD_REQUEST, format!("Invalid vault ID: {}", tid)))
                } else if let Some(dev) = state.device_mgr.read().unwrap().get_device(&tid) {
                    Ok((
                        state.devices_dir.join(&tid).join("Shared"),
                        format!("Devices/{}/Shared", tid),
                        None,
                        "VAULT".to_string(),
                        format!("{} Vault", dev.name),
                        "vault_upload".to_string(),
                    ))
                } else {
                    Err((StatusCode::NOT_FOUND, format!("Target vault {} not found", tid)))
                }
            } else {
                Err((StatusCode::BAD_REQUEST, format!("Invalid share target: {}", t)))
            };

        let (sec_root, sec_prefix, peer_target_id, to_id, to_name, direction) = match dest_info {
            Ok(v) => v,
            Err((code, msg)) => {
                errors.push((code, msg.clone()));
                results.push(json!({ "target": t, "ok": false, "error": msg }));
                continue;
            }
        };

        if let Err(resp) = enforce_device_path_permission(
            &state,
            &caller.id,
            caller.is_local,
            caller.has_all_storage,
            &caller.unlocked_vaults,
            &sec_prefix,
            PathOp::Write,
        ) {
            let status = resp.status();
            let err_bytes = axum::body::to_bytes(resp.into_body(), 16384)
                .await
                .unwrap_or_default();
            let err_msg = serde_json::from_slice::<Value>(&err_bytes)
                .ok()
                .and_then(|v| v["error"].as_str().map(str::to_string))
                .unwrap_or_else(|| "Permission denied".to_string());
            errors.push((status, err_msg.clone()));
            results.push(json!({ "target": t, "ok": false, "error": err_msg }));
            continue;
        }

        let (owner_id, section_name) = parse_owner_and_section(&sec_prefix);
        if owner_id != ADMIN_ID {
            ensure_device_dirs(&state.devices_dir, &owner_id);
        }

        for (src_abs, fname, fsize) in &sources {
            if !caller.is_local {
                if let Err(resp) = check_host_disk_reserve(&sec_root, *fsize) {
                    let status = resp.status();
                    let err_msg = "Insufficient free disk space on host laptop".to_string();
                    errors.push((status, err_msg.clone()));
                    results.push(json!({ "target": t, "file": fname, "ok": false, "error": err_msg }));
                    continue;
                }
            }
            let cat_folder = category_to_folder(get_category(fname));
            let dst_dir = sec_root.join(cat_folder);
            if fs::create_dir_all(&dst_dir).await.is_err() {
                errors.push((StatusCode::INTERNAL_SERVER_ERROR, "Failed to prepare destination".to_string()));
                continue;
            }
            let final_path = get_unique_path_sync(&dst_dir.join(fname));
            if let Err(e) = fs::copy(src_abs, &final_path).await {
                let msg = format!("Copy failed: {}", e);
                errors.push((StatusCode::INTERNAL_SERVER_ERROR, msg.clone()));
                results.push(json!({ "target": t, "file": fname, "ok": false, "error": msg }));
                continue;
            }
            let final_name = final_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(fname)
                .to_string();
            let rel_inside = final_path
                .strip_prefix(&sec_root)
                .unwrap_or(&final_path)
                .to_string_lossy()
                .replace('\\', "/");
            let rel_out = format!("{}/{}", sec_prefix, rel_inside);

            if let Ok(ex_log) = state.exchange.write().unwrap().record_upload(
                &rel_out,
                &final_name,
                *fsize,
                cat_folder,
                &direction,
                &caller.id,
                &caller.name,
                &to_id,
                &to_name,
                &owner_id,
            ) {
                broadcast(&state, "exchange", serde_json::to_value(&ex_log).unwrap_or_default());
            }

            if let Some(ref pid) = peer_target_id {
                broadcast(
                    &state,
                    "peer_file",
                    json!({
                        "fromId": caller.id,
                        "fromName": caller.name,
                        "targetId": pid,
                        "name": final_name,
                        "size": fsize,
                        "path": rel_out,
                    }),
                );
            }
            broadcast(
                &state,
                "files",
                json!({
                    "action": "upload",
                    "section": section_name.to_lowercase(),
                    "name": final_name,
                    "size": fsize,
                    "fromId": caller.id,
                    "fromName": caller.name,
                    "toId": to_id,
                    "ownerId": owner_id,
                    "path": rel_out,
                }),
            );

            shared_count += 1;
            results.push(json!({
                "target": t,
                "file": final_name,
                "path": rel_out,
                "ok": true,
            }));
        }
    }

    if shared_count == 0 {
        let (code, msg) = errors
            .into_iter()
            .next()
            .unwrap_or((StatusCode::BAD_REQUEST, "Could not share files".to_string()));
        return (
            code,
            Json(json!({ "ok": false, "error": msg, "results": results })),
        )
            .into_response();
    }

    invalidate_stats(&state);
    state.security.write().unwrap().log(
        "info",
        &caller.ip,
        "share_files",
        &format!("{} shared {} file transfer(s)", caller.id, shared_count),
    );
    broadcast(&state, "security", json!({ "audit": true }));

    Json(json!({
        "ok": true,
        "sharedCount": shared_count,
        "results": results,
    }))
    .into_response()
}

// ---------- Shared Clipboard / Notes ----------
pub(crate) async fn api_get_notes(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = enforce_access(&state, &addr, &headers) {
        return resp;
    }
    let notes = state.notes.read().unwrap().clone();
    Json(json!({ "notes": notes })).into_response()
}

#[derive(Deserialize)]
pub(crate) struct NoteReq {
    pub(crate) text: Option<String>,
}

pub(crate) async fn api_add_note(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<NoteReq>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if let Err(resp) = enforce_lan_write(&state, &addr, &headers) {
        return resp;
    }
    let text = body.text.unwrap_or_default().trim().to_string();
    if text.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "Text cannot be empty");
    }
    let note = NoteItem {
        id: random_hex(6),
        text: text.chars().take(20_000).collect(),
        sender: format!("{} ({})", caller.name, caller.id),
        created_at: now_ms(),
    };
    let (prev_notes, snapshot) = {
        let mut notes = state.notes.write().unwrap();
        let prev = notes.clone();
        notes.insert(0, note.clone());
        if notes.len() > 100 {
            notes.truncate(100);
        }
        (prev, notes.clone())
    };
    if let Err(e) = save_notes_durable(&state, snapshot).await {
        *state.notes.write().unwrap() = prev_notes;
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    broadcast(&state, "notes", json!({ "action": "add", "note": note }));
    Json(json!({ "ok": true, "note": note })).into_response()
}

pub(crate) async fn api_delete_note(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(resp) = enforce_access(&state, &addr, &headers) {
        return resp;
    }
    if let Err(resp) = enforce_lan_delete(&state, &addr, &headers) {
        return resp;
    }
    let (prev_notes, snapshot) = {
        let mut notes = state.notes.write().unwrap();
        let prev = notes.clone();
        notes.retain(|n| n.id != id);
        (prev, notes.clone())
    };
    if let Err(e) = save_notes_durable(&state, snapshot).await {
        *state.notes.write().unwrap() = prev_notes;
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    broadcast(&state, "notes", json!({ "action": "delete", "id": id }));
    Json(json!({ "ok": true })).into_response()
}
