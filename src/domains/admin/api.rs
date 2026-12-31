use crate::app::state::AppState;
use crate::domains::devices::api::{get_device_stats, get_device_stats_for_viewer};
use crate::domains::devices::models::{is_valid_device_id, ADMIN_ID};
use crate::domains::devices::repository::{MAX_PASSWORD_LEN, MIN_PASSWORD_LEN};
use crate::domains::file_transfer::api::{
    get_cached_stats, invalidate_stats, walk_section_stats_sync,
};
use crate::infrastructure::filesystem::safe_paths::resolve_scoped_path;
use crate::infrastructure::realtime::sse::broadcast;
use crate::infrastructure::security::manager::generate_numeric_pin;
use crate::infrastructure::security::middleware::{enforce_access, is_admin_request};
use crate::shared::errors::json_err;
use crate::shared::validation::CATEGORY_FOLDERS;
use axum::{
    extract::{ConnectInfo, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use qrcode::{render::svg, EcLevel, QrCode};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use tokio::fs;

pub(crate) async fn api_admin_dashboard(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if !is_admin_request(&state, &addr, &headers) {
        return json_err(
            StatusCode::FORBIDDEN,
            "Admin Dashboard is only accessible from the host laptop",
        );
    }

    let (
        registered,
        active_pairs,
        pending_reqs,
        vault_links,
        all_storage_pending,
        all_storage_granted,
    ) = {
        let dev_mgr = state.device_mgr.read().unwrap();
        (
            dev_mgr.list_registered(),
            dev_mgr.list_all_active_peer_pairs(),
            dev_mgr.list_all_pending_requests(),
            dev_mgr.list_all_vault_links(),
            dev_mgr.list_all_storage_pending(),
            dev_mgr.list_all_storage_granted(),
        )
    };

    let mut name_map: HashMap<String, String> = HashMap::new();
    let mut valid_ids: HashSet<String> = HashSet::new();
    for d in &registered {
        name_map.insert(d.id.clone(), d.name.clone());
        valid_ids.insert(d.id.clone());
    }
    valid_ids.insert(ADMIN_ID.to_string());
    let all_storage_pending: Vec<_> = all_storage_pending
        .into_iter()
        .filter(|r| valid_ids.contains(&r.device_id))
        .collect();
    let all_storage_granted: Vec<String> = all_storage_granted
        .into_iter()
        .filter(|id| valid_ids.contains(id))
        .collect();
    let granted_set: HashSet<String> = all_storage_granted.iter().cloned().collect();

    let online_map: HashMap<String, String> = {
        let map = state.devices.read().unwrap();
        let mut out = HashMap::new();
        out.insert(ADMIN_ID.to_string(), "127.0.0.1".to_string());
        for d in map.values() {
            if valid_ids.contains(&d.id) {
                out.insert(d.id.clone(), d.ip.clone());
            }
        }
        out
    };

    let (exchanges, active_sessions) = {
        let ex = state.exchange.read().unwrap();
        let logs: Vec<_> = ex
            .recent_logs(200)
            .into_iter()
            .filter(|l| {
                let from_ok =
                    l.from_id == "ALL" || l.from_id == "Shared" || valid_ids.contains(&l.from_id);
                let to_ok = l.to_id == "ALL"
                    || l.to_id == "Shared"
                    || l.to_id == "Personal"
                    || valid_ids.contains(&l.to_id);
                from_ok && to_ok
            })
            .collect();
        let sessions: Vec<Value> = active_pairs
            .iter()
            .filter(|(a_id, b_id)| valid_ids.contains(a_id) && valid_ids.contains(b_id))
            .map(|(a_id, b_id)| {
                let a_name = name_map.get(a_id).cloned().unwrap_or_else(|| a_id.clone());
                let b_name = name_map.get(b_id).cloned().unwrap_or_else(|| b_id.clone());
                let count = ex.pair_exchange_count(a_id, b_id);
                json!({
                    "aId": a_id,
                    "aName": a_name,
                    "bId": b_id,
                    "bName": b_name,
                    "exchangeCount": count,
                })
            })
            .collect();
        (logs, sessions)
    };

    let pending_requests_json: Vec<Value> = pending_reqs
        .into_iter()
        .filter(|r| valid_ids.contains(&r.from_id) && valid_ids.contains(&r.target_id))
        .map(|r| {
            let target_name = name_map
                .get(&r.target_id)
                .cloned()
                .unwrap_or_else(|| r.target_id.clone());
            json!({
                "fromId": r.from_id,
                "fromName": r.from_name,
                "targetId": r.target_id,
                "targetName": target_name,
                "requestedAt": r.requested_at,
            })
        })
        .collect();

    let vault_links_json: Vec<Value> = vault_links
        .into_iter()
        .filter(|(viewer_id, vault_id)| {
            valid_ids.contains(viewer_id) && valid_ids.contains(vault_id)
        })
        .map(|(viewer_id, vault_id)| {
            let viewer_name = name_map
                .get(&viewer_id)
                .cloned()
                .unwrap_or_else(|| viewer_id.clone());
            let vault_name = name_map
                .get(&vault_id)
                .cloned()
                .unwrap_or_else(|| vault_id.clone());
            json!({
                "viewerId": viewer_id,
                "viewerName": viewer_name,
                "vaultId": vault_id,
                "vaultName": vault_name,
            })
        })
        .collect();

    let rec_dir = state.received_dir.clone();
    let shr_dir = state.shared_dir.clone();
    let per_dir = state.personal_dir.clone();
    let dev_dir = state.devices_dir.clone();
    let reg_ids: Vec<String> = registered.iter().map(|d| d.id.clone()).collect();

    let counts_map = tokio::task::spawn_blocking(move || {
        let mut out: HashMap<String, (usize, usize, usize)> = HashMap::new();
        for id in reg_ids {
            if id == ADMIN_ID {
                let (rf, _, _) = walk_section_stats_sync(&rec_dir);
                let (sf, _, _) = walk_section_stats_sync(&shr_dir);
                let (pf, _, _) = walk_section_stats_sync(&per_dir);
                out.insert(id, (sf, rf, pf));
            } else {
                let base = dev_dir.join(&id);
                let (sf, _, _) = walk_section_stats_sync(&base.join("Shared"));
                let (rf, _, _) = walk_section_stats_sync(&base.join("Received"));
                let (pf, _, _) = walk_section_stats_sync(&base.join("Personal"));
                out.insert(id, (sf, rf, pf));
            }
        }
        out
    })
    .await
    .unwrap_or_default();

    let users_json: Vec<Value> = registered
        .into_iter()
        .map(|d| {
            let (shared_c, received_c, personal_c) =
                counts_map.get(&d.id).copied().unwrap_or((0, 0, 0));
            let is_admin = d.id == ADMIN_ID;
            let online = is_admin || online_map.contains_key(&d.id);
            let ip = online_map
                .get(&d.id)
                .cloned()
                .unwrap_or_else(|| d.last_ip.clone());
            let all_storage_granted_flag = is_admin || granted_set.contains(&d.id);
            json!({
                "id": d.id,
                "name": d.name,
                "role": d.role,
                "online": online,
                "ip": ip,
                "sharedCount": shared_c,
                "receivedCount": received_c,
                "personalCount": personal_c,
                "allStorageGranted": all_storage_granted_flag,
            })
        })
        .collect();

    Json(json!({
        "users": users_json,
        "interactions": {
            "activeSessions": active_sessions,
            "pendingRequests": pending_requests_json,
            "vaultLinks": vault_links_json,
        },
        "exchanges": exchanges,
        "allStoragePending": all_storage_pending,
        "allStorageGranted": all_storage_granted,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub(crate) struct AdminTerminatePeerReq {
    #[serde(rename = "aId")]
    a_id: String,
    #[serde(rename = "bId")]
    b_id: String,
}

#[derive(Deserialize)]
pub(crate) struct AdminDeleteUserReq {
    #[serde(rename = "deviceId")]
    device_id: String,
}

pub(crate) async fn api_admin_delete_user(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<AdminDeleteUserReq>,
) -> Response {
    if !is_admin_request(&state, &addr, &headers) {
        return json_err(
            StatusCode::FORBIDDEN,
            "Only the host Admin can delete users",
        );
    }

    let dev_id = body.device_id.trim().to_uppercase();
    if dev_id.is_empty() || dev_id == ADMIN_ID {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Cannot delete the ADMIN host account",
        );
    }

    let removed = match state.device_mgr.write().unwrap().delete_device(&dev_id) {
        Ok(d) => d,
        Err(e) => return json_err(StatusCode::NOT_FOUND, &e),
    };

    state.devices.write().unwrap().retain(|_, d| d.id != dev_id);
    state.messaging.write().unwrap().purge_user(&dev_id);

    let dev_folder = state.devices_dir.join(&dev_id);
    let prof_folder = state.profile_dir.join(&dev_id);
    let _ = tokio::task::spawn_blocking(move || {
        let _ = std::fs::remove_dir_all(&dev_folder);
        let _ = std::fs::remove_dir_all(&prof_folder);
    })
    .await;

    invalidate_stats(&state);
    state.security.write().unwrap().log(
        "warn",
        "127.0.0.1",
        "admin_delete_user",
        &format!("Admin deleted user {} ({})", removed.name, dev_id),
    );

    broadcast(&state, "devices", get_device_stats(&state));
    broadcast(
        &state,
        "peer",
        json!({ "action": "revoked", "fromId": dev_id }),
    );
    broadcast(&state, "contact", json!({}));
    broadcast(&state, "security", json!({ "audit": true }));

    Json(json!({ "ok": true, "deletedId": dev_id })).into_response()
}

pub(crate) async fn api_admin_terminate_peer(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<AdminTerminatePeerReq>,
) -> Response {
    if !is_admin_request(&state, &addr, &headers) {
        return json_err(
            StatusCode::FORBIDDEN,
            "Only the host Admin can terminate peer sessions",
        );
    }

    let a_id = body.a_id.trim().to_uppercase();
    let b_id = body.b_id.trim().to_uppercase();
    if a_id.is_empty() || b_id.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "Both aId and bId are required");
    }

    state.device_mgr.write().unwrap().revoke_peer(&a_id, &b_id);

    state.security.write().unwrap().log(
        "warn",
        "127.0.0.1",
        "admin_terminate_peer",
        &format!(
            "Admin terminated peer session between {} and {}",
            a_id, b_id
        ),
    );

    broadcast(
        &state,
        "peer",
        json!({
            "action": "revoked",
            "fromId": a_id,
            "targetId": b_id,
        }),
    );
    broadcast(&state, "security", json!({ "audit": true }));

    Json(json!({ "ok": true })).into_response()
}

/// Host-only Security Center overview
pub(crate) async fn api_security_overview(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if !is_admin_request(&state, &addr, &headers) {
        return json_err(
            StatusCode::FORBIDDEN,
            "Security Center is only accessible from the host laptop",
        );
    }
    let sec = state.security.read().unwrap();
    let pending: Vec<_> = sec.pending_devices.values().cloned().collect();
    let blocked: Vec<_> = sec.blocked_ips.iter().cloned().collect();
    let approved: Vec<_> = sec.approved_ips.iter().cloned().collect();
    let audit: Vec<_> = sec.audit_log.iter().cloned().collect();
    let policy = sec.policy.clone();
    let pin = sec.pin.clone();
    let pair_token = sec.pair_token.clone();
    drop(sec);

    let (active_sessions, admin_has_password, registered_devices) = {
        let dev_mgr = state.device_mgr.read().unwrap();
        (
            dev_mgr.active_session_count(),
            !dev_mgr.admin_device().password_hash.is_empty(),
            dev_mgr.list_registered(),
        )
    };

    Json(json!({
        "pin": pin,
        "pairToken": pair_token,
        "policy": policy,
        "adminHasPassword": admin_has_password,
        "activeSessions": active_sessions,
        "registeredDevices": registered_devices,
        "devices": get_device_stats(&state),
        "pending": pending,
        "blocked": blocked,
        "approved": approved,
        "audit": audit,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub(crate) struct PolicyUpdateReq {
    #[serde(rename = "pinEnabled")]
    pin_enabled: Option<bool>,
    pin: Option<String>,
    #[serde(rename = "regeneratePin")]
    regenerate_pin: Option<bool>,
    #[serde(rename = "requireApproval")]
    require_approval: Option<bool>,
    #[serde(rename = "protectDelete")]
    protect_delete: Option<bool>,
    #[serde(rename = "readOnlyLan")]
    read_only_lan: Option<bool>,
    #[serde(rename = "rotatePair")]
    rotate_pair: Option<bool>,
    #[serde(rename = "revokeAllSessions")]
    revoke_all_sessions: Option<bool>,
    #[serde(rename = "adminPassword")]
    admin_password: Option<String>,
}

pub(crate) async fn api_security_policy(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<PolicyUpdateReq>,
) -> Response {
    if !is_admin_request(&state, &addr, &headers) {
        return json_err(
            StatusCode::FORBIDDEN,
            "Only the host laptop can modify LAN security settings",
        );
    }

    if let Some(ref ap) = body.admin_password {
        let pw_len = ap.chars().count();
        let new_hash = if pw_len == 0 {
            None
        } else if !(MIN_PASSWORD_LEN..=MAX_PASSWORD_LEN).contains(&pw_len) {
            return json_err(
                StatusCode::BAD_REQUEST,
                &format!(
                    "Admin password must be {} to {} characters",
                    MIN_PASSWORD_LEN, MAX_PASSWORD_LEN
                ),
            );
        } else {
            let _permit = match state.argon2_semaphore.acquire().await {
                Ok(p) => p,
                Err(_) => return json_err(StatusCode::SERVICE_UNAVAILABLE, "Server busy"),
            };
            let pw_clone = ap.clone();
            let res = tokio::task::spawn_blocking(move || {
                crate::domains::devices::repository::hash_password_argon2(&pw_clone)
            })
            .await;
            drop(_permit);
            match res {
                Ok(Ok(h)) => Some(h),
                Ok(Err(e)) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e),
                Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            }
        };
        {
            let mut dev_mgr = state.device_mgr.write().unwrap();
            if let Err(e) = dev_mgr.set_admin_password_hash(new_hash) {
                return json_err(StatusCode::BAD_REQUEST, &e);
            }
            dev_mgr.revoke_vault_and_peer_access(ADMIN_ID);
        }
        broadcast(
            &state,
            "peer",
            json!({ "action": "revoked", "fromId": ADMIN_ID }),
        );
        let msg = if ap.is_empty() {
            "Laptop Admin vault password cleared"
        } else {
            "Laptop Admin vault password updated"
        };
        state
            .security
            .write()
            .unwrap()
            .log("info", "127.0.0.1", "admin_password", msg);
    }

    let mut revoke_device_sessions = false;
    let (policy, pin) = {
        let mut sec = state.security.write().unwrap();

        if body.regenerate_pin == Some(true) {
            sec.pin = generate_numeric_pin(6);
            sec.policy.pin_enabled = true;
            sec.sessions.clear();
            sec.qr_approved_ips.clear();
            sec.log(
                "info",
                "127.0.0.1",
                "pin_rotated",
                "Generated new 6-digit LAN Join PIN",
            );
        } else if let Some(pin_val) = body.pin {
            let p = pin_val.trim().to_string();
            if p.len() < 4 || p.len() > 8 || !p.chars().all(|c| c.is_ascii_digit()) {
                return json_err(StatusCode::BAD_REQUEST, "PIN must be 4 to 8 digits");
            }
            sec.pin = p;
            sec.policy.pin_enabled = true;
            sec.sessions.clear();
            sec.qr_approved_ips.clear();
            sec.log("info", "127.0.0.1", "pin_updated", "LAN Join PIN updated");
        } else if let Some(en) = body.pin_enabled {
            sec.policy.pin_enabled = en;
            if en && sec.pin.is_empty() {
                sec.pin = generate_numeric_pin(6);
            }
            sec.log(
                "info",
                "127.0.0.1",
                "pin_toggle",
                if en {
                    "Optional LAN Join PIN enabled"
                } else {
                    "Optional LAN Join PIN disabled"
                },
            );
        }

        if let Some(req_app) = body.require_approval {
            sec.policy.require_approval = req_app;
            sec.log(
                "info",
                "127.0.0.1",
                "approval_toggle",
                if req_app {
                    "Manual Device Approval enabled"
                } else {
                    "Manual Device Approval disabled"
                },
            );
        }

        if let Some(pd) = body.protect_delete {
            sec.policy.protect_delete = pd;
            sec.log(
                "info",
                "127.0.0.1",
                "delete_protect",
                if pd {
                    "LAN Delete/Rename protection ON"
                } else {
                    "LAN Delete/Rename protection OFF"
                },
            );
        }

        if let Some(ro) = body.read_only_lan {
            sec.policy.read_only_lan = ro;
            sec.log(
                "info",
                "127.0.0.1",
                "readonly_toggle",
                if ro {
                    "Read-Only LAN mode ON"
                } else {
                    "Read-Only LAN mode OFF"
                },
            );
        }

        if body.rotate_pair == Some(true) {
            sec.rotate_pair_token();
        }

        if body.revoke_all_sessions == Some(true) {
            sec.sessions.clear();
            sec.approved_ips.clear();
            sec.qr_approved_ips.clear();
            revoke_device_sessions = true;
            sec.log(
                "warn",
                "127.0.0.1",
                "revoke_all",
                "All LAN sessions and peer grants revoked by host",
            );
        }

        (sec.policy.clone(), sec.pin.clone())
    };

    if revoke_device_sessions {
        state.device_mgr.write().unwrap().revoke_all_sessions();
        broadcast(&state, "peer", json!({ "action": "revoked", "all": true }));
    }

    let admin_has_password = !state
        .device_mgr
        .read()
        .unwrap()
        .admin_device()
        .password_hash
        .is_empty();

    broadcast(&state, "security", json!({ "policy": policy }));
    Json(json!({
        "ok": true,
        "policy": policy,
        "pin": pin,
        "adminHasPassword": admin_has_password,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub(crate) struct DeviceActionReq {
    action: String,
    ip: String,
}

pub(crate) async fn api_security_device(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<DeviceActionReq>,
) -> Response {
    if !is_admin_request(&state, &addr, &headers) {
        return json_err(
            StatusCode::FORBIDDEN,
            "Only the host laptop can manage LAN devices",
        );
    }
    let ip = body.ip.trim().to_string();
    if ip.is_empty() || ip == "127.0.0.1" || ip == "::1" {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Cannot perform action on host localhost",
        );
    }

    let mut revoked_ids = Vec::new();
    {
        let mut sec = state.security.write().unwrap();
        match body.action.as_str() {
            "approve" => sec.approve_ip(&ip),
            "kick" => {
                sec.kick_ip(&ip);
                drop(sec);
                revoked_ids = state
                    .device_mgr
                    .write()
                    .unwrap()
                    .revoke_sessions_for_ip(&ip);
            }
            "block" => {
                sec.block_ip(&ip);
                drop(sec);
                revoked_ids = state
                    .device_mgr
                    .write()
                    .unwrap()
                    .revoke_sessions_for_ip(&ip);
            }
            "unblock" => sec.unblock_ip(&ip),
            _ => return json_err(StatusCode::BAD_REQUEST, "Unknown action"),
        }
    }

    for dev_id in revoked_ids {
        broadcast(
            &state,
            "peer",
            json!({ "action": "revoked", "fromId": dev_id }),
        );
    }

    broadcast(
        &state,
        "security",
        json!({ "deviceAction": body.action, "ip": ip }),
    );
    Json(json!({ "ok": true })).into_response()
}

// Legacy /api/security/pin compatibility
#[derive(Deserialize)]
pub(crate) struct LegacyPinReq {
    enabled: Option<bool>,
    pin: Option<String>,
}

pub(crate) async fn api_security_pin_legacy(
    State(state): State<AppState>,
    addr: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<LegacyPinReq>,
) -> Response {
    api_security_policy(
        State(state),
        addr,
        headers,
        Json(PolicyUpdateReq {
            pin_enabled: body.enabled,
            pin: if body.enabled == Some(false) {
                None
            } else {
                body.pin
            },
            regenerate_pin: None,
            require_approval: None,
            protect_delete: None,
            read_only_lan: None,
            rotate_pair: None,
            revoke_all_sessions: None,
            admin_password: None,
        }),
    )
    .await
}

// ---------- Info & QR ----------
pub(crate) async fn api_info(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let ifaces = crate::infrastructure::network::lan::get_lan_interfaces(state.port);
    let primary_ip = ifaces
        .first()
        .map(|i| i.ip.clone())
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let primary_url = format!("http://{}:{}", primary_ip, state.port);
    let local_url = format!("http://localhost:{}", state.port);
    let stats = get_cached_stats(&state).await;
    let disk_free = crate::infrastructure::network::lan::get_disk_free_bytes(&state.shared_dir);
    let is_local = caller.is_local;

    let (policy, pin_opt, pair_url_opt, pending_count) = {
        let sec = state.security.read().unwrap();
        let p_url = if is_local {
            Some(format!("{}/?pair={}", primary_url, sec.pair_token))
        } else {
            None
        };
        (
            sec.policy.clone(),
            if is_local {
                Some(sec.pin.clone())
            } else {
                None
            },
            p_url,
            if is_local {
                sec.pending_devices.len()
            } else {
                0
            },
        )
    };

    let (admin_has_password, all_storage_pending_count) = {
        let dev_mgr = state.device_mgr.read().unwrap();
        (
            !dev_mgr.admin_device().password_hash.is_empty(),
            if is_local {
                dev_mgr.list_all_storage_pending().len()
            } else {
                0
            },
        )
    };

    Json(json!({
        "hostname": crate::infrastructure::network::lan::get_hostname(),
        "engine": "Rust (Axum + Tokio)",
        "platform": std::env::consts::OS,
        "receivedDir": if is_local { state.received_dir.to_string_lossy().to_string() } else { "Received".to_string() },
        "sharedDir": if is_local { state.shared_dir.to_string_lossy().to_string() } else { "Shared".to_string() },
        "personalDir": if is_local { state.personal_dir.to_string_lossy().to_string() } else { "Personal".to_string() },
        "devicesDir": if is_local { state.devices_dir.to_string_lossy().to_string() } else { "Devices".to_string() },
        "categories": CATEGORY_FOLDERS,
        "isLocal": is_local,
        "me": caller.me_json(),
        "unlockedVaults": caller.sorted_unlocked(),
        "allStorageGranted": caller.has_all_storage,
        "allStoragePending": caller.all_storage_pending,
        "allStoragePendingCount": all_storage_pending_count,
        "adminHasPassword": admin_has_password,
        "pinEnabled": policy.pin_enabled,
        "pin": pin_opt,
        "pairUrl": pair_url_opt,
        "policy": policy,
        "pendingCount": pending_count,
        "fileCount": stats.received_files + stats.shared_files,
        "totalSize": stats.received_size + stats.shared_size,
        "receivedCount": stats.received_files,
        "receivedSize": stats.received_size,
        "sharedCount": stats.shared_files,
        "sharedSize": stats.shared_size,
        "personalCount": stats.personal_files,
        "personalSize": stats.personal_size,
        "allStorageCount": stats.all_storage_files,
        "allStorageSize": stats.all_storage_size,
        "receivedCategories": stats.received_cats,
        "sharedCategories": stats.shared_cats,
        "personalCategories": stats.personal_cats,
        "diskFree": disk_free,
        "devices": get_device_stats_for_viewer(&state, &caller.id, is_local),
        "primaryIp": primary_ip,
        "primaryUrl": primary_url,
        "localUrl": local_url,
        "port": state.port,
        "interfaces": ifaces,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub(crate) struct QrQuery {
    url: Option<String>,
}

pub(crate) async fn api_qr(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<QrQuery>,
) -> Response {
    if let Err(resp) = enforce_access(&state, &addr, &headers) {
        return resp;
    }

    let base_url = match q.url {
        Some(u) if u.starts_with("http://") || u.starts_with("https://") => {
            u.trim_end_matches('/').to_string()
        }
        _ => {
            let ifaces = crate::infrastructure::network::lan::get_lan_interfaces(state.port);
            let ip = ifaces
                .first()
                .map(|i| i.ip.clone())
                .unwrap_or_else(|| "127.0.0.1".to_string());
            format!("http://{}:{}", ip, state.port)
        }
    };

    // On laptop host, automatically embed the 1-tap secure pair token in the QR code!
    let target = if is_admin_request(&state, &addr, &headers) {
        let pair_tok = state.security.read().unwrap().pair_token.clone();
        if base_url.contains("?pair=") {
            base_url
        } else {
            format!("{}/?pair={}", base_url, pair_tok)
        }
    } else {
        base_url
    };

    match QrCode::with_error_correction_level(target.as_bytes(), EcLevel::M) {
        Ok(code) => {
            let svg_str = code
                .render::<svg::Color>()
                .quiet_zone(true)
                .dark_color(svg::Color("#0b1120"))
                .light_color(svg::Color("#ffffff"))
                .build();
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "image/svg+xml; charset=utf-8"),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                svg_str,
            )
                .into_response()
        }
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

// ---------- Open Folder (Host Only) ----------
#[derive(Deserialize)]
pub(crate) struct PathBody {
    path: Option<String>,
}

pub(crate) async fn api_open_folder(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<PathBody>,
) -> Response {
    if !is_admin_request(&state, &addr, &headers) {
        return json_err(StatusCode::FORBIDDEN, "Only available on the host laptop");
    }
    let rel = body.path.unwrap_or_else(|| "Received".to_string());
    let trimmed = rel.trim().replace('\\', "/");
    let parts: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    let abs = if parts.is_empty() {
        state.received_dir.clone()
    } else if parts.len() == 1 && parts[0].eq_ignore_ascii_case("Devices") {
        state.devices_dir.clone()
    } else if parts.len() == 2 && parts[0].eq_ignore_ascii_case("Devices") {
        let dev_id = parts[1].trim().to_uppercase();
        if !is_valid_device_id(&dev_id) || dev_id == ADMIN_ID {
            return json_err(StatusCode::BAD_REQUEST, "Invalid device ID");
        }
        state.devices_dir.join(dev_id)
    } else {
        match resolve_scoped_path(&state, &trimmed) {
            Ok(r) => r.abs_path,
            Err(e) => return json_err(StatusCode::BAD_REQUEST, &e),
        }
    };
    let _ = fs::create_dir_all(&abs).await;
    let abs_str = abs.to_string_lossy().to_string();
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("explorer").arg(&abs_str).spawn();
    }
    Json(json!({ "ok": true, "opened": abs_str })).into_response()
}

// ---------- SSE Live Sync ----------
