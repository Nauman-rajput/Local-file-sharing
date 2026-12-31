use crate::app::state::AppState;
use crate::domains::devices::models::ADMIN_ID;
use crate::infrastructure::realtime::sse::broadcast;
use crate::infrastructure::security::middleware::{enforce_access, is_admin_request};
use crate::shared::errors::json_err;
use axum::{
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::net::SocketAddr;

pub(crate) fn get_device_stats(state: &AppState) -> Value {
    let map = state.devices.read().unwrap();
    let dev_mgr = state.device_mgr.read().unwrap();
    let mut seen = HashSet::new();
    let mut list = Vec::new();
    for d in map.values() {
        if d.id != ADMIN_ID && !dev_mgr.exists(&d.id) {
            continue;
        }
        if seen.insert(d.id.clone()) {
            list.push(d.clone());
        }
    }
    let count = list.len().max(1);
    json!({ "count": count, "devices": list })
}

/// Viewer-scoped connected devices list: only the host Admin sees connected devices and their IPs.
pub(crate) fn get_device_stats_for_viewer(
    state: &AppState,
    _viewer_id: &str,
    viewer_is_admin: bool,
) -> Value {
    if viewer_is_admin {
        get_device_stats(state)
    } else {
        json!({ "count": 0, "devices": [] })
    }
}

pub(crate) async fn api_peers(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let (admin_dev, registered_raw, incoming, outgoing, active_peers) = {
        let dev_mgr = state.device_mgr.read().unwrap();
        (
            dev_mgr.admin_device(),
            dev_mgr.list_registered(),
            dev_mgr.incoming_requests_for(&caller.id),
            dev_mgr.outgoing_requests_for(&caller.id),
            dev_mgr.active_peers_for(&caller.id),
        )
    };

    let mut online: Vec<Value> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();

    if caller.is_local {
        // Always include ADMIN as online (Admin-only view)
        seen_ids.insert(ADMIN_ID.to_string());
        online.push(json!({
            "id": ADMIN_ID,
            "name": admin_dev.name,
            "role": "admin",
            "ip": "127.0.0.1",
            "isLocal": true,
            "online": true,
            "bio": admin_dev.bio,
            "deviceModel": admin_dev.device_model,
            "hasAvatar": admin_dev.has_avatar(),
            "avatarUrl": format!("/api/profile/{}/avatar", ADMIN_ID),
        }));

        let map = state.devices.read().unwrap();
        let dev_mgr = state.device_mgr.read().unwrap();
        for d in map.values() {
            if d.id != ADMIN_ID && !dev_mgr.exists(&d.id) {
                continue;
            }
            if seen_ids.insert(d.id.clone()) {
                let reg = dev_mgr.get_device(&d.id);
                let (bio, device_model, has_avatar, disp_name) = match reg {
                    Some(r) => {
                        let has_av = r.has_avatar();
                        (r.bio, r.device_model, has_av, r.name)
                    }
                    None => (String::new(), String::new(), false, d.name.clone()),
                };
                online.push(json!({
                    "id": d.id,
                    "name": disp_name,
                    "role": d.role,
                    "ip": d.ip.as_str(),
                    "isLocal": d.is_local,
                    "online": true,
                    "bio": bio,
                    "deviceModel": device_model,
                    "hasAvatar": has_avatar,
                    "avatarUrl": format!("/api/profile/{}/avatar", d.id),
                }));
            }
        }
    }

    let registered: Vec<Value> = registered_raw
        .into_iter()
        .map(|d| {
            let is_on = caller.is_local && seen_ids.contains(&d.id);
            let show_ip = caller.is_local || d.id == caller.id;
            json!({
                "id": d.id,
                "username": d.username,
                "name": d.name,
                "role": d.role,
                "createdAt": d.created_at,
                "lastIp": if show_ip { d.last_ip.as_str() } else { "" },
                "hasPassword": d.has_password,
                "bio": d.bio,
                "deviceModel": d.device_model,
                "hasAvatar": d.has_avatar,
                "avatarUrl": format!("/api/profile/{}/avatar", d.id),
                "online": is_on,
            })
        })
        .collect();

    Json(json!({
        "me": caller.me_json(),
        "online": online,
        "registered": registered,
        "incomingRequests": incoming,
        "outgoingRequests": outgoing,
        "activePeers": active_peers,
        "unlockedVaults": caller.sorted_unlocked(),
    }))
    .into_response()
}

#[derive(Deserialize)]
pub(crate) struct PeerRequestBody {
    #[serde(rename = "targetId")]
    target_id: String,
}

pub(crate) async fn api_peer_request(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<PeerRequestBody>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let target_id = body.target_id.trim().to_uppercase();
    if target_id.is_empty() || target_id == caller.id {
        return json_err(StatusCode::BAD_REQUEST, "Invalid target device ID");
    }

    let status = {
        let mut dev_mgr = state.device_mgr.write().unwrap();
        if dev_mgr.get_device(&target_id).is_none() {
            return json_err(StatusCode::NOT_FOUND, "Target device not found");
        }
        dev_mgr.request_peer(&caller.id, &caller.name, &caller.ip, &target_id)
    };

    state.security.write().unwrap().log(
        "info",
        &caller.ip,
        "peer_request",
        &format!(
            "{} ({}) requested sharing with {}",
            caller.name, caller.id, target_id
        ),
    );

    if status == "pending" {
        broadcast(
            &state,
            "peer",
            json!({
                "action": "request",
                "fromId": caller.id,
                "fromName": caller.name,
                "targetId": target_id,
            }),
        );
    }

    Json(json!({ "ok": true, "status": status })).into_response()
}

#[derive(Deserialize)]
pub(crate) struct PeerRespondBody {
    #[serde(rename = "fromId")]
    from_id: String,
    accept: bool,
}

pub(crate) async fn api_peer_respond(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<PeerRespondBody>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let from_id = body.from_id.trim().to_uppercase();
    if from_id.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "fromId is required");
    }

    let existed = state
        .device_mgr
        .write()
        .unwrap()
        .respond_peer(&caller.id, &from_id, body.accept);
    if !existed {
        return json_err(
            StatusCode::NOT_FOUND,
            "No pending share request from this device",
        );
    }

    let action = if body.accept { "accepted" } else { "declined" };
    state.security.write().unwrap().log(
        "info",
        &caller.ip,
        "peer_respond",
        &format!(
            "{} ({}) {} peer request from {}",
            caller.name, caller.id, action, from_id
        ),
    );

    broadcast(
        &state,
        "peer",
        json!({
            "action": action,
            "fromId": from_id,
            "targetId": caller.id,
            "targetName": caller.name,
        }),
    );

    Json(json!({ "ok": true, "accepted": body.accept })).into_response()
}

#[derive(Deserialize)]
pub(crate) struct PeerRevokeBody {
    #[serde(rename = "peerId")]
    peer_id: String,
}

pub(crate) async fn api_peer_revoke(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<PeerRevokeBody>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let peer_id = body.peer_id.trim().to_uppercase();
    if peer_id.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "peerId is required");
    }

    state
        .device_mgr
        .write()
        .unwrap()
        .revoke_peer(&caller.id, &peer_id);

    state.security.write().unwrap().log(
        "warn",
        &caller.ip,
        "peer_revoke",
        &format!(
            "{} ({}) ended peer sharing with {}",
            caller.name, caller.id, peer_id
        ),
    );

    broadcast(
        &state,
        "peer",
        json!({
            "action": "revoked",
            "fromId": caller.id,
            "targetId": peer_id,
        }),
    );

    Json(json!({ "ok": true })).into_response()
}

// ---------- All-Storage Permission & Admin Master Dashboard ----------
pub(crate) async fn api_storage_request_all(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    if caller.is_local || caller.id == ADMIN_ID {
        return Json(json!({ "ok": true, "status": "granted" })).into_response();
    }

    let status =
        state
            .device_mgr
            .write()
            .unwrap()
            .request_all_storage(&caller.id, &caller.name, &caller.ip);

    state.security.write().unwrap().log(
        "warn",
        &caller.ip,
        "all_storage_request",
        &format!(
            "{} ({}) requested All-Storage access ({})",
            caller.name, caller.id, status
        ),
    );

    if status == "pending" {
        broadcast(
            &state,
            "storage_perm",
            json!({
                "action": "request",
                "deviceId": caller.id,
                "deviceName": caller.name,
                "ip": caller.ip,
            }),
        );
    }
    broadcast(&state, "security", json!({ "audit": true }));

    Json(json!({ "ok": true, "status": status })).into_response()
}

#[derive(Deserialize)]
pub(crate) struct GrantAllStorageReq {
    #[serde(rename = "deviceId")]
    device_id: String,
    grant: bool,
}

pub(crate) async fn api_storage_grant_all(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<GrantAllStorageReq>,
) -> Response {
    if !is_admin_request(&state, &addr, &headers) {
        return json_err(
            StatusCode::FORBIDDEN,
            "Only the host Admin can grant or revoke All-Storage access",
        );
    }

    let dev_id = body.device_id.trim().to_uppercase();
    if dev_id.is_empty() || dev_id == ADMIN_ID {
        return json_err(StatusCode::BAD_REQUEST, "Valid deviceId is required");
    }

    state
        .device_mgr
        .write()
        .unwrap()
        .set_all_storage_grant(&dev_id, body.grant);

    let action = if body.grant { "granted" } else { "revoked" };
    state.security.write().unwrap().log(
        if body.grant { "warn" } else { "info" },
        "127.0.0.1",
        "all_storage_grant",
        &format!("Admin {} All-Storage access for {}", action, dev_id),
    );

    broadcast(
        &state,
        "storage_perm",
        json!({
            "action": action,
            "deviceId": dev_id,
        }),
    );
    broadcast(&state, "security", json!({ "audit": true }));

    Json(json!({ "ok": true, "granted": body.grant })).into_response()
}
