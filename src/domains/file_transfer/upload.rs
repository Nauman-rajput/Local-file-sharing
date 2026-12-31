use crate::app::state::AppState;
use crate::domains::devices::models::ADMIN_ID;
use crate::domains::file_transfer::api::invalidate_stats;
use crate::infrastructure::filesystem::safe_paths::{
    check_host_disk_reserve, ensure_device_dirs, get_unique_path_sync, parse_owner_and_section,
    resolve_scoped_path,
};
use crate::infrastructure::filesystem::temp_uploads::{
    DirectUploadGuard, DISK_CHECK_INTERVAL_BYTES, MAX_UPLOAD_CHUNK_BYTES,
};
use crate::infrastructure::network::address::client_ip_str;
use crate::infrastructure::observability::logging::log_event;
use crate::infrastructure::realtime::sse::broadcast;
use crate::infrastructure::security::middleware::{
    enforce_access, enforce_device_path_permission, enforce_lan_write, CallerIdentity, PathOp,
};
use crate::shared::errors::json_err;
use crate::shared::ids::random_hex;
use crate::shared::time::now_ms;
use crate::shared::validation::{category_to_folder, get_category, sanitize_rel_upload_path};
use axum::{
    body::Body,
    extract::{ConnectInfo, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::json;
use std::fs::OpenOptions;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};
use std::time::Instant;
use tokio::fs;
use tokio::io::{AsyncWriteExt, BufWriter};

/// Tracks uploaded byte ranges `[start, end)` so incomplete chunked uploads are rejected (`409`).
#[derive(Debug, Default, Clone)]
pub(crate) struct ByteRanges(Vec<(u64, u64)>);

impl ByteRanges {
    pub(crate) fn add(&mut self, start: u64, end: u64, total: u64) -> bool {
        if start > end || end > total {
            return false;
        }
        if start == end {
            return true;
        }
        self.0.push((start, end));
        self.0.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(self.0.len());
        for (s, e) in self.0.drain(..) {
            if let Some(last) = merged.last_mut() {
                if s <= last.1 {
                    last.1 = last.1.max(e);
                    continue;
                }
            }
            merged.push((s, e));
        }
        self.0 = merged;
        true
    }

    pub(crate) fn complete(&self, total: u64) -> bool {
        if total == 0 {
            return true;
        }
        let mut reached = 0u64;
        for &(s, e) in &self.0 {
            if s > reached {
                break;
            }
            reached = reached.max(e);
        }
        reached >= total
    }
}

pub(crate) struct ChunkedSession {
    pub(crate) temp_path: PathBuf,
    pub(crate) final_path: PathBuf,
    pub(crate) section_prefix: String,
    pub(crate) section_root: PathBuf,
    pub(crate) peer_target_id: Option<String>,
    pub(crate) from_id: String,
    pub(crate) from_name: String,
    pub(crate) to_id: String,
    pub(crate) to_name: String,
    pub(crate) owner_id: String,
    pub(crate) direction: String,
    pub(crate) total_size: u64,
    pub(crate) ranges: RwLock<ByteRanges>,
    pub(crate) file: std::fs::File,
    pub(crate) last_active: RwLock<Instant>,
}

#[derive(Debug, Clone)]

pub(crate) struct UploadDestination {
    sec_root: PathBuf,
    sec_prefix: String,
    target_path: PathBuf,
    peer_target_id: Option<String>,
    from_id: String,
    from_name: String,
    to_id: String,
    to_name: String,
    owner_id: String,
    direction: String,
}

pub(crate) fn build_upload_destination(
    state: &AppState,
    caller: &CallerIdentity,
    sec_root: PathBuf,
    sec_prefix: String,
    target_path: PathBuf,
    peer_target_id: Option<String>,
) -> UploadDestination {
    let (owner_id, section) = parse_owner_and_section(&sec_prefix);
    let owner_name = state
        .device_mgr
        .read()
        .unwrap()
        .get_device(&owner_id)
        .map(|d| d.name)
        .unwrap_or_else(|| owner_id.clone());

    let (to_id, to_name, direction) = match (owner_id.as_str(), section.as_str()) {
        (ADMIN_ID, "Personal") => (
            ADMIN_ID.to_string(),
            "Admin Personal".to_string(),
            "personal".to_string(),
        ),
        (_, "Personal") => (
            owner_id.clone(),
            format!("{} Personal", owner_name),
            "personal".to_string(),
        ),
        (ADMIN_ID, "Shared") => (
            "SHARED".to_string(),
            "Shared LAN".to_string(),
            "shared_lan".to_string(),
        ),
        (ADMIN_ID, "Received") => (
            ADMIN_ID.to_string(),
            owner_name,
            if caller.id == ADMIN_ID {
                "self_received".to_string()
            } else {
                "to_admin".to_string()
            },
        ),
        (_, "Shared") => (
            "VAULT".to_string(),
            format!("{} Vault", owner_name),
            "vault_upload".to_string(),
        ),
        _ => (
            owner_id.clone(),
            owner_name,
            if caller.id == owner_id {
                "self_received".to_string()
            } else {
                "peer_send".to_string()
            },
        ),
    };

    UploadDestination {
        sec_root,
        sec_prefix,
        target_path,
        peer_target_id,
        from_id: caller.id.clone(),
        from_name: caller.name.clone(),
        to_id,
        to_name,
        owner_id,
        direction,
    }
}

/// Computes the target upload path with permission checks and automatic category sorting.
pub(crate) fn compute_upload_destination(
    state: &AppState,
    caller: &CallerIdentity,
    target_opt: Option<&str>,
    section_opt: Option<&str>,
    dir_opt: Option<&str>,
    raw_name: &str,
    raw_relpath: &str,
) -> Result<UploadDestination, Response> {
    let safe_sub = sanitize_rel_upload_path(if raw_relpath.is_empty() {
        raw_name
    } else {
        raw_relpath
    });
    let safe_sub = if safe_sub.is_empty() {
        format!("file_{}", now_ms())
    } else {
        safe_sub
    };
    let is_single_file = !safe_sub.contains('/');

    let target_str = target_opt.map(str::trim).filter(|s| !s.is_empty());
    let dir_str = dir_opt.map(str::trim).filter(|s| !s.is_empty());

    // Case 1: Explicit target (peer:<ID>, vault:<ID>, personal, my_shared, my_received, received, shared)
    if let Some(t) = target_str {
        if !t.eq_ignore_ascii_case("auto") {
            let t_lower = t.to_lowercase();
            if let Some(peer_raw) = t_lower
                .strip_prefix("peer:")
                .or_else(|| t_lower.strip_prefix("vault:"))
            {
                let tid = peer_raw.trim().to_uppercase();
                if tid.is_empty() {
                    return Err(json_err(
                        StatusCode::BAD_REQUEST,
                        "Target device ID required",
                    ));
                }
                if tid == ADMIN_ID {
                    enforce_device_path_permission(
                        state,
                        &caller.id,
                        caller.is_local,
                        caller.has_all_storage,
                        &caller.unlocked_vaults,
                        "Received",
                        PathOp::Write,
                    )?;
                    let sec_root = state.received_dir.clone();
                    let target_path = if is_single_file {
                        sec_root
                            .join(category_to_folder(get_category(&safe_sub)))
                            .join(&safe_sub)
                    } else {
                        sec_root.join(&safe_sub)
                    };
                    return Ok(build_upload_destination(
                        state,
                        caller,
                        sec_root,
                        "Received".to_string(),
                        target_path,
                        Some(ADMIN_ID.to_string()),
                    ));
                }

                if state.device_mgr.read().unwrap().get_device(&tid).is_none() {
                    return Err(json_err(StatusCode::NOT_FOUND, "Target device not found"));
                }
                let sec_prefix = format!("Devices/{}/Received", tid);
                enforce_device_path_permission(
                    state,
                    &caller.id,
                    caller.is_local,
                    caller.has_all_storage,
                    &caller.unlocked_vaults,
                    &sec_prefix,
                    PathOp::Write,
                )?;
                ensure_device_dirs(&state.devices_dir, &tid);
                let sec_root = state.devices_dir.join(&tid).join("Received");
                let target_path = if is_single_file {
                    sec_root
                        .join(category_to_folder(get_category(&safe_sub)))
                        .join(&safe_sub)
                } else {
                    sec_root.join(&safe_sub)
                };
                return Ok(build_upload_destination(
                    state,
                    caller,
                    sec_root,
                    sec_prefix,
                    target_path,
                    Some(tid),
                ));
            }

            let (sec_root, sec_prefix) = match t_lower.as_str() {
                "received" => (state.received_dir.clone(), "Received".to_string()),
                "shared" => (state.shared_dir.clone(), "Shared".to_string()),
                "personal" => {
                    if caller.is_local || caller.id == ADMIN_ID {
                        (state.personal_dir.clone(), "Personal".to_string())
                    } else {
                        ensure_device_dirs(&state.devices_dir, &caller.id);
                        (
                            state.devices_dir.join(&caller.id).join("Personal"),
                            format!("Devices/{}/Personal", caller.id),
                        )
                    }
                }
                "my_shared" => {
                    if caller.is_local || caller.id == ADMIN_ID {
                        (state.shared_dir.clone(), "Shared".to_string())
                    } else {
                        ensure_device_dirs(&state.devices_dir, &caller.id);
                        (
                            state.devices_dir.join(&caller.id).join("Shared"),
                            format!("Devices/{}/Shared", caller.id),
                        )
                    }
                }
                "my_received" => {
                    if caller.is_local || caller.id == ADMIN_ID {
                        (state.received_dir.clone(), "Received".to_string())
                    } else {
                        ensure_device_dirs(&state.devices_dir, &caller.id);
                        (
                            state.devices_dir.join(&caller.id).join("Received"),
                            format!("Devices/{}/Received", caller.id),
                        )
                    }
                }
                _ => return Err(json_err(StatusCode::BAD_REQUEST, "Invalid upload target")),
            };

            enforce_device_path_permission(
                state,
                &caller.id,
                caller.is_local,
                caller.has_all_storage,
                &caller.unlocked_vaults,
                &sec_prefix,
                PathOp::Write,
            )?;
            let target_path = if is_single_file {
                sec_root
                    .join(category_to_folder(get_category(&safe_sub)))
                    .join(&safe_sub)
            } else {
                sec_root.join(&safe_sub)
            };
            return Ok(build_upload_destination(
                state,
                caller,
                sec_root,
                sec_prefix,
                target_path,
                None,
            ));
        }
    }

    // Case 2: User explicitly uploaded while inside a specific subfolder (e.g. "Received/Images/Trip", "Personal/Documents", or "Devices/LD-1234/Shared")
    if let Some(d) = dir_str {
        let resolved =
            resolve_scoped_path(state, d).map_err(|e| json_err(StatusCode::BAD_REQUEST, &e))?;
        enforce_device_path_permission(
            state,
            &caller.id,
            caller.is_local,
            caller.has_all_storage,
            &caller.unlocked_vaults,
            &resolved.api_rel,
            PathOp::Write,
        )?;
        if resolved.owner_id != ADMIN_ID {
            ensure_device_dirs(&state.devices_dir, &resolved.owner_id);
        }
        let is_section_root = resolved.api_rel == resolved.section_prefix;
        let target_path = if is_section_root && is_single_file {
            let cat_folder = category_to_folder(get_category(&safe_sub));
            resolved.abs_path.join(cat_folder).join(&safe_sub)
        } else {
            resolved.abs_path.join(&safe_sub)
        };
        let peer_target_id = if resolved.owner_id != ADMIN_ID
            && resolved.kind == "Received"
            && resolved.owner_id != caller.id
        {
            Some(resolved.owner_id)
        } else {
            None
        };
        return Ok(build_upload_destination(
            state,
            caller,
            resolved.section_root,
            resolved.section_prefix,
            target_path,
            peer_target_id,
        ));
    }

    // Case 3: Default auto-direction (Laptop -> Shared, Remote -> Received) or legacy section param
    let (sec_root, sec_prefix) = match section_opt.unwrap_or("auto").to_lowercase().as_str() {
        "received" => (state.received_dir.clone(), "Received".to_string()),
        "shared" => (state.shared_dir.clone(), "Shared".to_string()),
        "personal" => {
            if caller.is_local || caller.id == ADMIN_ID {
                (state.personal_dir.clone(), "Personal".to_string())
            } else {
                ensure_device_dirs(&state.devices_dir, &caller.id);
                (
                    state.devices_dir.join(&caller.id).join("Personal"),
                    format!("Devices/{}/Personal", caller.id),
                )
            }
        }
        "my_shared" => {
            if caller.is_local || caller.id == ADMIN_ID {
                (state.shared_dir.clone(), "Shared".to_string())
            } else {
                ensure_device_dirs(&state.devices_dir, &caller.id);
                (
                    state.devices_dir.join(&caller.id).join("Shared"),
                    format!("Devices/{}/Shared", caller.id),
                )
            }
        }
        "my_received" => {
            if caller.is_local || caller.id == ADMIN_ID {
                (state.received_dir.clone(), "Received".to_string())
            } else {
                ensure_device_dirs(&state.devices_dir, &caller.id);
                (
                    state.devices_dir.join(&caller.id).join("Received"),
                    format!("Devices/{}/Received", caller.id),
                )
            }
        }
        _ => {
            if caller.is_local || caller.id == ADMIN_ID {
                (state.personal_dir.clone(), "Personal".to_string())
            } else {
                ensure_device_dirs(&state.devices_dir, &caller.id);
                (
                    state.devices_dir.join(&caller.id).join("Personal"),
                    format!("Devices/{}/Personal", caller.id),
                )
            }
        }
    };

    enforce_device_path_permission(
        state,
        &caller.id,
        caller.is_local,
        caller.has_all_storage,
        &caller.unlocked_vaults,
        &sec_prefix,
        PathOp::Write,
    )?;
    let target_path = if is_single_file {
        let cat_folder = category_to_folder(get_category(&safe_sub));
        sec_root.join(cat_folder).join(&safe_sub)
    } else {
        sec_root.join(&safe_sub)
    };
    Ok(build_upload_destination(
        state,
        caller,
        sec_root,
        sec_prefix,
        target_path,
        None,
    ))
}

#[derive(Deserialize)]
pub(crate) struct UploadQuery {
    target: Option<String>,
    section: Option<String>,
    dir: Option<String>,
    name: Option<String>,
    relpath: Option<String>,
}

pub(crate) async fn api_upload_direct(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<UploadQuery>,
    body: Body,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let raw_name = q.name.unwrap_or_else(|| format!("upload_{}", now_ms()));
    let raw_rel = q.relpath.unwrap_or_else(|| raw_name.clone());
    let dest = match compute_upload_destination(
        &state,
        &caller,
        q.target.as_deref(),
        q.section.as_deref(),
        q.dir.as_deref(),
        &raw_name,
        &raw_rel,
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let sec_root = dest.sec_root;
    let sec_prefix = dest.sec_prefix;
    let target_raw = dest.target_path;
    let peer_target_id = dest.peer_target_id;
    let from_id = dest.from_id;
    let from_name = dest.from_name;
    let to_id = dest.to_id;
    let to_name = dest.to_name;
    let owner_id = dest.owner_id;
    let direction = dest.direction;

    if !caller.is_local {
        if let Err(resp) = check_host_disk_reserve(&sec_root, 0) {
            return resp;
        }
    }

    if let Err((status, msg)) = state
        .upload_tracker
        .write()
        .unwrap()
        .try_reserve(&caller.id, 0)
    {
        return json_err(status, msg);
    }

    if let Some(parent) = target_raw.parent() {
        if fs::create_dir_all(parent).await.is_err() {
            state.upload_tracker.write().unwrap().release(&caller.id, 0);
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Upload write failed");
        }
    }

    let final_path = get_unique_path_sync(&target_raw);
    let temp_path = PathBuf::from(format!(
        "{}.{}.ldpart",
        final_path.to_string_lossy(),
        random_hex(4)
    ));
    let mut upload_guard = DirectUploadGuard {
        tracker: state.upload_tracker.clone(),
        device_id: caller.id.clone(),
        temp_path: temp_path.clone(),
        finished: false,
    };

    let file = match fs::File::create(&temp_path).await {
        Ok(f) => f,
        Err(_) => {
            state.metrics.uploads_failed.fetch_add(1, Ordering::Relaxed);
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Upload write failed");
        }
    };
    let mut writer = BufWriter::with_capacity(4 * 1024 * 1024, file);
    let mut stream = body.into_data_stream();
    let mut written: u64 = 0;
    let mut bytes_since_disk_check: u64 = 0;

    while let Some(chunk_res) = stream.next().await {
        match chunk_res {
            Ok(chunk) => {
                let len = chunk.len() as u64;
                if !caller.is_local {
                    bytes_since_disk_check = bytes_since_disk_check.saturating_add(len);
                    if bytes_since_disk_check >= DISK_CHECK_INTERVAL_BYTES {
                        bytes_since_disk_check = 0;
                        if let Err(resp) = check_host_disk_reserve(&sec_root, len) {
                            drop(writer);
                            state.metrics.uploads_failed.fetch_add(1, Ordering::Relaxed);
                            return resp;
                        }
                    }
                }
                if writer.write_all(&chunk).await.is_err() {
                    drop(writer);
                    state.metrics.uploads_failed.fetch_add(1, Ordering::Relaxed);
                    return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Upload write failed");
                }
                written += len;
            }
            Err(_) => {
                drop(writer);
                state.metrics.uploads_failed.fetch_add(1, Ordering::Relaxed);
                return json_err(StatusCode::BAD_REQUEST, "Invalid upload stream");
            }
        }
    }

    if writer.flush().await.is_err() {
        drop(writer);
        state.metrics.uploads_failed.fetch_add(1, Ordering::Relaxed);
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Upload write failed");
    }
    drop(writer);

    let unique_final = get_unique_path_sync(&final_path);
    if fs::rename(&temp_path, &unique_final).await.is_err() {
        state.metrics.uploads_failed.fetch_add(1, Ordering::Relaxed);
        return json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not finalize upload",
        );
    }
    upload_guard.finished = true;
    drop(upload_guard);
    state
        .metrics
        .uploads_completed
        .fetch_add(1, Ordering::Relaxed);

    invalidate_stats(&state);
    let rel_inside = unique_final
        .strip_prefix(&sec_root)
        .unwrap_or(&unique_final)
        .to_string_lossy()
        .replace('\\', "/");
    let rel_out = format!("{}/{}", sec_prefix, rel_inside);
    let final_name = unique_final
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file")
        .to_string();

    let ex_log = match state.exchange.write().unwrap().record_upload(
        &rel_out,
        &final_name,
        written,
        get_category(&final_name),
        &direction,
        &from_id,
        &from_name,
        &to_id,
        &to_name,
        &owner_id,
    ) {
        Ok(l) => l,
        Err(e) => {
            state
                .metrics
                .persistence_errors
                .fetch_add(1, Ordering::Relaxed);
            log_event("error", "exchange_persist_failed", &e);
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e);
        }
    };

    state.security.write().unwrap().log(
        "info",
        &caller.ip,
        "upload",
        &format!("{} saved to {}", caller.id, rel_out),
    );

    broadcast(
        &state,
        "exchange",
        serde_json::to_value(&ex_log).unwrap_or_else(|_| json!({})),
    );

    if let Some(tid) = peer_target_id {
        broadcast(
            &state,
            "peer_file",
            json!({
                "fromId": caller.id,
                "fromName": caller.name,
                "targetId": tid,
                "name": final_name,
                "path": rel_out,
            }),
        );
    }

    broadcast(
        &state,
        "files",
        json!({
            "action": "upload",
            "path": rel_out,
            "name": final_name,
            "section": sec_prefix.to_lowercase(),
            "fromId": from_id,
            "fromName": from_name,
            "toId": to_id,
            "toName": to_name,
            "size": written,
        }),
    );
    Json(json!({ "ok": true, "name": final_name, "path": rel_out, "size": written }))
        .into_response()
}

// ---------- Turbo Parallel Chunked Upload ----------
#[derive(Deserialize)]
pub(crate) struct ChunkInitReq {
    pub(crate) target: Option<String>,
    pub(crate) section: Option<String>,
    pub(crate) dir: Option<String>,
    pub(crate) name: Option<String>,
    pub(crate) relpath: Option<String>,
    pub(crate) size: Option<u64>,
}

pub(crate) async fn api_upload_init(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<ChunkInitReq>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let raw_name = body.name.unwrap_or_else(|| format!("upload_{}", now_ms()));
    let raw_rel = body.relpath.unwrap_or_else(|| raw_name.clone());
    let dest = match compute_upload_destination(
        &state,
        &caller,
        body.target.as_deref(),
        body.section.as_deref(),
        body.dir.as_deref(),
        &raw_name,
        &raw_rel,
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let sec_root = dest.sec_root;
    let sec_prefix = dest.sec_prefix;
    let target_raw = dest.target_path;
    let peer_target_id = dest.peer_target_id;
    let from_id = dest.from_id;
    let from_name = dest.from_name;
    let to_id = dest.to_id;
    let to_name = dest.to_name;
    let owner_id = dest.owner_id;
    let direction = dest.direction;

    let total_size = body.size.unwrap_or(0);
    if !caller.is_local {
        if let Err(resp) = check_host_disk_reserve(&sec_root, total_size) {
            return resp;
        }
    }
    if let Err((status, msg)) = state
        .upload_tracker
        .write()
        .unwrap()
        .try_reserve(&caller.id, total_size)
    {
        return json_err(status, msg);
    }

    if let Some(parent) = target_raw.parent() {
        if fs::create_dir_all(parent).await.is_err() {
            state
                .upload_tracker
                .write()
                .unwrap()
                .release(&caller.id, total_size);
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Upload write failed");
        }
    }

    let final_path = get_unique_path_sync(&target_raw);
    let upload_id = random_hex(12);
    let temp_path = PathBuf::from(format!(
        "{}.{}.ldpart",
        final_path.to_string_lossy(),
        &upload_id[..8]
    ));

    let tp = temp_path.clone();
    let file_res = tokio::task::spawn_blocking(move || -> std::io::Result<std::fs::File> {
        let f = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&tp)?;
        if total_size > 0 {
            if let Err(e) = f.set_len(total_size) {
                drop(f);
                let _ = std::fs::remove_file(&tp);
                return Err(e);
            }
        }
        Ok(f)
    })
    .await;

    let file = match file_res {
        Ok(Ok(f)) => f,
        _ => {
            let _ = fs::remove_file(&temp_path).await;
            state
                .upload_tracker
                .write()
                .unwrap()
                .release(&caller.id, total_size);
            state.metrics.uploads_failed.fetch_add(1, Ordering::Relaxed);
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Upload write failed (could not allocate temp file)",
            );
        }
    };

    let final_name = final_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file")
        .to_string();

    let session = Arc::new(ChunkedSession {
        temp_path,
        final_path,
        section_prefix: sec_prefix,
        section_root: sec_root,
        peer_target_id,
        from_id,
        from_name,
        to_id,
        to_name,
        owner_id,
        direction,
        total_size,
        ranges: RwLock::new(ByteRanges::default()),
        file,
        last_active: RwLock::new(Instant::now()),
    });
    state
        .chunked_uploads
        .write()
        .unwrap()
        .insert(upload_id.clone(), session);

    Json(json!({ "ok": true, "uploadId": upload_id, "name": final_name })).into_response()
}

#[derive(Deserialize)]
pub(crate) struct ChunkQuery {
    id: String,
    offset: u64,
}

#[cfg(windows)]
pub(crate) fn write_all_at(
    file: &std::fs::File,
    mut data: &[u8],
    mut offset: u64,
) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !data.is_empty() {
        let n = file.seek_write(data, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "failed to write chunk",
            ));
        }
        data = &data[n..];
        offset += n as u64;
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn write_all_at(
    file: &std::fs::File,
    mut data: &[u8],
    mut offset: u64,
) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    while !data.is_empty() {
        let n = file.write_at(data, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "failed to write chunk",
            ));
        }
        data = &data[n..];
        offset += n as u64;
    }
    Ok(())
}

pub(crate) async fn api_upload_chunk(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<ChunkQuery>,
    body: Body,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if let Err(resp) = enforce_lan_write(&state, &addr, &headers) {
        return resp;
    }
    let session = { state.chunked_uploads.read().unwrap().get(&q.id).cloned() };
    let Some(session) = session else {
        return json_err(StatusCode::NOT_FOUND, "Invalid upload session");
    };
    if !caller.is_local && session.from_id != caller.id {
        return json_err(
            StatusCode::FORBIDDEN,
            "Upload session belongs to another device",
        );
    }
    if q.offset > session.total_size {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Chunk offset exceeds declared total file size",
        );
    }
    *session.last_active.write().unwrap() = Instant::now();

    if let Some(len) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
    {
        if len > MAX_UPLOAD_CHUNK_BYTES {
            return json_err(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Chunk exceeds maximum allowed chunk size (64 MiB)",
            );
        }
    }

    let mut stream = body.into_data_stream();
    let mut write_pos = q.offset;
    let mut total_chunk_bytes: u64 = 0;
    let mut batch = Vec::with_capacity(1024 * 1024);

    while let Some(piece_res) = stream.next().await {
        let piece = match piece_res {
            Ok(b) => b,
            Err(e) => return json_err(StatusCode::BAD_REQUEST, &e.to_string()),
        };
        if total_chunk_bytes.saturating_add(piece.len() as u64) > MAX_UPLOAD_CHUNK_BYTES {
            return json_err(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Chunk exceeds maximum allowed chunk size (64 MiB)",
            );
        }
        let next_end = match q
            .offset
            .checked_add(total_chunk_bytes)
            .and_then(|v| v.checked_add(piece.len() as u64))
        {
            Some(v) if v <= session.total_size => v,
            _ => {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    "Chunk writes beyond declared total file size",
                );
            }
        };
        let _ = next_end;
        total_chunk_bytes += piece.len() as u64;
        batch.extend_from_slice(&piece);

        if batch.len() >= 1024 * 1024 {
            let to_write = std::mem::replace(&mut batch, Vec::with_capacity(1024 * 1024));
            let pos = write_pos;
            write_pos += to_write.len() as u64;
            let sess = session.clone();
            let res =
                tokio::task::spawn_blocking(move || write_all_at(&sess.file, &to_write, pos)).await;
            if res.is_err() || matches!(res, Ok(Err(_))) {
                return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Upload write failed");
            }
        }
    }

    if !batch.is_empty() {
        let pos = write_pos;
        let sess = session.clone();
        let res = tokio::task::spawn_blocking(move || write_all_at(&sess.file, &batch, pos)).await;
        if res.is_err() || matches!(res, Ok(Err(_))) {
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Upload write failed");
        }
    }

    let chunk_end = q.offset.saturating_add(total_chunk_bytes);
    if !session
        .ranges
        .write()
        .unwrap()
        .add(q.offset, chunk_end, session.total_size)
    {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Chunk range exceeds declared total file size",
        );
    }

    *session.last_active.write().unwrap() = Instant::now();
    Json(json!({ "ok": true, "bytes": total_chunk_bytes })).into_response()
}

#[derive(Deserialize)]
pub(crate) struct UploadIdReq {
    #[serde(rename = "uploadId")]
    pub(crate) upload_id: String,
}

pub(crate) async fn api_upload_complete(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<UploadIdReq>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    {
        let map = state.chunked_uploads.read().unwrap();
        let Some(sess) = map.get(&body.upload_id) else {
            return json_err(StatusCode::NOT_FOUND, "Upload session not found");
        };
        if !caller.is_local && sess.from_id != caller.id {
            return json_err(
                StatusCode::FORBIDDEN,
                "Upload session belongs to another device",
            );
        }
        if !sess.ranges.read().unwrap().complete(sess.total_size) {
            return (
                StatusCode::CONFLICT,
                Json(json!({
                    "error": "Upload is incomplete: missing chunk byte ranges",
                    "incomplete": true
                })),
            )
                .into_response();
        }
    }
    let session = state
        .chunked_uploads
        .write()
        .unwrap()
        .remove(&body.upload_id);
    let Some(session) = session else {
        return json_err(StatusCode::NOT_FOUND, "Upload session not found");
    };

    let temp_path = session.temp_path.clone();
    let final_path = session.final_path.clone();
    let sec_prefix = session.section_prefix.clone();
    let sec_root = session.section_root.clone();
    let peer_target_id = session.peer_target_id.clone();
    let from_id = session.from_id.clone();
    let from_name = session.from_name.clone();
    let to_id = session.to_id.clone();
    let to_name = session.to_name.clone();
    let owner_id = session.owner_id.clone();
    let direction = session.direction.clone();
    let total_size = session.total_size;
    drop(session);

    let unique_final = get_unique_path_sync(&final_path);
    state
        .upload_tracker
        .write()
        .unwrap()
        .release(&from_id, total_size);
    if fs::rename(&temp_path, &unique_final).await.is_err() {
        let _ = fs::remove_file(&temp_path).await;
        state.metrics.uploads_failed.fetch_add(1, Ordering::Relaxed);
        return json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not finalize upload",
        );
    }
    state
        .metrics
        .uploads_completed
        .fetch_add(1, Ordering::Relaxed);

    invalidate_stats(&state);
    let rel_inside = unique_final
        .strip_prefix(&sec_root)
        .unwrap_or(&unique_final)
        .to_string_lossy()
        .replace('\\', "/");
    let rel_out = format!("{}/{}", sec_prefix, rel_inside);
    let final_name = unique_final
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file")
        .to_string();

    let ex_log = match state.exchange.write().unwrap().record_upload(
        &rel_out,
        &final_name,
        total_size,
        get_category(&final_name),
        &direction,
        &from_id,
        &from_name,
        &to_id,
        &to_name,
        &owner_id,
    ) {
        Ok(l) => l,
        Err(e) => {
            state
                .metrics
                .persistence_errors
                .fetch_add(1, Ordering::Relaxed);
            log_event("error", "exchange_persist_failed", &e);
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e);
        }
    };

    state.security.write().unwrap().log(
        "info",
        &client_ip_str(&addr),
        "upload",
        &format!("{} turbo saved to {}", from_id, rel_out),
    );

    broadcast(
        &state,
        "exchange",
        serde_json::to_value(&ex_log).unwrap_or_else(|_| json!({})),
    );

    if let Some(tid) = peer_target_id {
        broadcast(
            &state,
            "peer_file",
            json!({
                "fromId": from_id,
                "fromName": from_name,
                "targetId": tid,
                "name": final_name,
                "path": rel_out,
            }),
        );
    }

    broadcast(
        &state,
        "files",
        json!({
            "action": "upload",
            "path": rel_out,
            "name": final_name,
            "section": sec_prefix.to_lowercase(),
            "fromId": from_id,
            "fromName": from_name,
            "toId": to_id,
            "toName": to_name,
            "size": total_size,
        }),
    );
    Json(json!({ "ok": true, "name": final_name, "path": rel_out, "size": total_size }))
        .into_response()
}

pub(crate) async fn api_upload_abort(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<UploadIdReq>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    {
        let map = state.chunked_uploads.read().unwrap();
        if let Some(sess) = map.get(&body.upload_id) {
            if !caller.is_local && sess.from_id != caller.id {
                return json_err(
                    StatusCode::FORBIDDEN,
                    "Upload session belongs to another device",
                );
            }
        }
    }
    let removed = state
        .chunked_uploads
        .write()
        .unwrap()
        .remove(&body.upload_id);
    if let Some(session) = removed {
        state
            .upload_tracker
            .write()
            .unwrap()
            .release(&session.from_id, session.total_size);
        let temp_path = session.temp_path.clone();
        drop(session);
        let _ = fs::remove_file(&temp_path).await;
    }
    Json(json!({ "ok": true })).into_response()
}
