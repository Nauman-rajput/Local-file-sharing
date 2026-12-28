use crate::app::state::AppState;
use crate::domains::devices::models::ADMIN_ID;
use crate::domains::messaging::models::MAX_TEXT_CHARS;
use crate::infrastructure::realtime::sse::broadcast;
use crate::infrastructure::security::middleware::enforce_access;
use crate::shared::errors::json_err;
use axum::{
    extract::{ConnectInfo, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::net::SocketAddr;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/contacts", get(api_contacts_get))
        .route("/api/contacts/request", post(api_contacts_request))
        .route("/api/contacts/respond", post(api_contacts_respond))
        .route("/api/contacts/remove", post(api_contacts_remove))
        .route("/api/messages/summary", get(api_messages_summary))
        .route("/api/messages", get(api_messages_list))
        .route("/api/messages/send", post(api_messages_send))
        .route("/api/messages/read", post(api_messages_read))
}

fn peer_public_json(state: &AppState, id: &str) -> Value {
    let dev_mgr = state.device_mgr.read().unwrap();
    let online = id == ADMIN_ID || state.devices.read().unwrap().values().any(|d| d.id == id);
    match dev_mgr.get_device(id) {
        Some(d) => json!({
            "id": d.id,
            "name": d.name,
            "role": d.role,
            "bio": d.bio,
            "deviceModel": d.device_model,
            "hasAvatar": !d.avatar_ext.is_empty(),
            "avatarUrl": format!("/api/profile/{}/avatar", d.id),
            "online": online,
        }),
        None if id == ADMIN_ID => {
            let admin = dev_mgr.admin_device();
            json!({
                "id": ADMIN_ID,
                "name": admin.name,
                "role": "admin",
                "bio": admin.bio,
                "deviceModel": admin.device_model,
                "hasAvatar": !admin.avatar_ext.is_empty(),
                "avatarUrl": format!("/api/profile/{}/avatar", ADMIN_ID),
                "online": true,
            })
        }
        None => json!({ "id": id, "name": id, "online": false, "hasAvatar": false }),
    }
}

async fn api_contacts_get(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let (contact_ids, incoming_raw, outgoing_raw) = {
        let store = state.messaging.read().unwrap();
        (
            store.contacts_of(&caller.id),
            store.incoming_for(&caller.id),
            store.outgoing_for(&caller.id),
        )
    };

    let mut contacts_json: Vec<Value> = Vec::new();
    if caller.id != ADMIN_ID {
        // The laptop Admin is always reachable — pin it at the top of the list.
        let admin = peer_public_json(&state, ADMIN_ID);
        contacts_json.push(admin);
    }
    let valid_ids: HashSet<String> = {
        let dev_mgr = state.device_mgr.read().unwrap();
        let mut set: HashSet<String> = dev_mgr.registered_device_ids().into_iter().collect();
        set.insert(ADMIN_ID.to_string());
        set
    };
    for peer_id in contact_ids {
        if peer_id != caller.id && peer_id != ADMIN_ID && valid_ids.contains(&peer_id) {
            contacts_json.push(peer_public_json(&state, &peer_id));
        }
    }

    let incoming_json: Vec<Value> = incoming_raw
        .iter()
        .filter(|r| valid_ids.contains(&r.from_id))
        .map(|r| {
            let mut info = peer_public_json(&state, &r.from_id);
            if let Some(obj) = info.as_object_mut() {
                obj.insert("fromId".to_string(), json!(r.from_id));
                obj.insert("fromName".to_string(), json!(r.from_name));
                obj.insert("requestedAt".to_string(), json!(r.requested_at));
            }
            info
        })
        .collect();
    let outgoing_json: Vec<Value> = outgoing_raw
        .iter()
        .filter(|(target_id, _)| valid_ids.contains(target_id))
        .map(|(target_id, requested_at)| {
            let target_name = state
                .device_mgr
                .read()
                .unwrap()
                .get_device(target_id)
                .map(|d| d.name)
                .unwrap_or_else(|| target_id.clone());
            json!({
                "targetId": target_id,
                "targetName": target_name,
                "requestedAt": requested_at,
            })
        })
        .collect();

    Json(json!({
        "contacts": contacts_json,
        "incoming": incoming_json,
        "outgoing": outgoing_json,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct ContactTargetReq {
    #[serde(rename = "targetId")]
    target_id: String,
}

async fn api_contacts_request(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<ContactTargetReq>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let target = body.target_id.trim().to_uppercase();
    if target.is_empty() || target == caller.id {
        return json_err(StatusCode::BAD_REQUEST, "Invalid target device ID");
    }

    let (registered, auto_accept) = {
        let dev_mgr = state.device_mgr.read().unwrap();
        match dev_mgr.get_device(&target) {
            Some(dev) => (true, dev.settings.auto_accept_contacts),
            None if target == ADMIN_ID => (true, true), // Admin contact is instant
            None => (false, false),
        }
    };
    if !registered {
        return json_err(StatusCode::NOT_FOUND, "Target device not found");
    }

    let status = match state.messaging.write().unwrap().request_contact(
        &caller.id,
        &caller.name,
        &target,
        auto_accept,
    ) {
        Ok(s) => s,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e),
    };

    state.security.write().unwrap().log(
        "info",
        &caller.ip,
        "contact_request",
        &format!(
            "{} ({}) sent a contact request to {}",
            caller.name, caller.id, target
        ),
    );
    broadcast(&state, "contact", json!({}));

    Json(json!({ "ok": true, "status": status })).into_response()
}

#[derive(Deserialize)]
struct ContactRespondReq {
    #[serde(rename = "fromId")]
    from_id: String,
    accept: bool,
}

async fn api_contacts_respond(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<ContactRespondReq>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let from = body.from_id.trim().to_uppercase();
    if from.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "fromId is required");
    }

    let existed =
        match state
            .messaging
            .write()
            .unwrap()
            .respond_contact(&caller.id, &from, body.accept)
        {
            Ok(v) => v,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e),
        };
    if !existed {
        return json_err(StatusCode::NOT_FOUND, "No pending request from this device");
    }

    let action = if body.accept { "accepted" } else { "declined" };
    state.security.write().unwrap().log(
        "info",
        &caller.ip,
        "contact_respond",
        &format!(
            "{} ({}) {} contact request from {}",
            caller.name, caller.id, action, from
        ),
    );
    broadcast(&state, "contact", json!({}));

    Json(json!({ "ok": true, "accepted": body.accept })).into_response()
}

#[derive(Deserialize)]
struct ContactRemoveReq {
    #[serde(rename = "contactId")]
    contact_id: String,
}

async fn api_contacts_remove(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<ContactRemoveReq>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let target = body.contact_id.trim().to_uppercase();
    if target == ADMIN_ID || target.is_empty() {
        return json_err(
            StatusCode::BAD_REQUEST,
            "The Admin contact cannot be removed",
        );
    }
    if let Err(e) = state
        .messaging
        .write()
        .unwrap()
        .remove_contact(&caller.id, &target)
    {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    state.security.write().unwrap().log(
        "info",
        &caller.ip,
        "contact_remove",
        &format!("{} removed contact {}", caller.id, target),
    );
    broadcast(&state, "contact", json!({}));
    Json(json!({ "ok": true })).into_response()
}

async fn api_messages_summary(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let valid_ids: HashSet<String> = {
        let dev_mgr = state.device_mgr.read().unwrap();
        let mut set: HashSet<String> = dev_mgr.registered_device_ids().into_iter().collect();
        set.insert(ADMIN_ID.to_string());
        set
    };

    let store = state.messaging.read().unwrap();
    let mut peer_ids: HashSet<String> = store.thread_peers(&caller.id).into_iter().collect();
    peer_ids.extend(store.contacts_of(&caller.id));
    if caller.id != ADMIN_ID {
        peer_ids.insert(ADMIN_ID.to_string());
    }
    peer_ids.retain(|id| valid_ids.contains(id));
    let unread_map = store.unread_counts(&caller.id);
    drop(store);

    let mut threads: Vec<Value> = Vec::new();
    let mut total_unread: usize = 0;
    for peer_id in peer_ids {
        if peer_id == caller.id {
            continue;
        }
        let (last, is_contact) = {
            let store = state.messaging.read().unwrap();
            let last_msg = store.thread_last(&caller.id, &peer_id);
            let allowed = caller.id == ADMIN_ID
                || peer_id == ADMIN_ID
                || store.is_contact(&caller.id, &peer_id);
            (last_msg, allowed)
        };
        let unread = unread_map.get(&peer_id).copied().unwrap_or(0);
        total_unread += unread;
        let mut thread = peer_public_json(&state, &peer_id);
        if let Some(obj) = thread.as_object_mut() {
            obj.insert(
                "lastText".to_string(),
                json!(last.as_ref().map(|m| m.text.clone()).unwrap_or_default()),
            );
            obj.insert(
                "lastTime".to_string(),
                json!(last.as_ref().map(|m| m.time).unwrap_or(0)),
            );
            obj.insert(
                "lastFromMe".to_string(),
                json!(last
                    .as_ref()
                    .map(|m| m.from_id == caller.id)
                    .unwrap_or(false)),
            );
            obj.insert("unread".to_string(), json!(unread));
            obj.insert("isContact".to_string(), json!(is_contact));
        }
        threads.push(thread);
    }

    threads.sort_by(|a, b| {
        let a_t = a["lastTime"].as_u64().unwrap_or(0);
        let b_t = b["lastTime"].as_u64().unwrap_or(0);
        b_t.cmp(&a_t).then_with(|| {
            let a_n = a["name"].as_str().unwrap_or("");
            let b_n = b["name"].as_str().unwrap_or("");
            a_n.cmp(b_n)
        })
    });

    Json(json!({ "threads": threads, "totalUnread": total_unread })).into_response()
}

#[derive(Deserialize)]
struct MessageListQuery {
    with: Option<String>,
}

async fn api_messages_list(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<MessageListQuery>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let peer = q.with.unwrap_or_default().trim().to_uppercase();
    if peer.is_empty() || peer == caller.id {
        return json_err(StatusCode::BAD_REQUEST, "Invalid chat partner");
    }
    let registered =
        peer == ADMIN_ID || state.device_mgr.read().unwrap().get_device(&peer).is_some();
    if !registered {
        return json_err(StatusCode::NOT_FOUND, "Device not found");
    }

    state
        .messaging
        .write()
        .unwrap()
        .mark_thread_read(&caller.id, &peer);
    let messages = {
        let store = state.messaging.read().unwrap();
        store.thread_messages(&caller.id, &peer)
    };

    let is_contact = caller.id == ADMIN_ID
        || peer == ADMIN_ID
        || state
            .messaging
            .read()
            .unwrap()
            .is_contact(&caller.id, &peer);

    Json(json!({
        "peer": peer_public_json(&state, &peer),
        "messages": messages,
        "isContact": is_contact,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct MessageReadReq {
    with: Option<String>,
}

async fn api_messages_read(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<MessageReadReq>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let peer = body.with.unwrap_or_default().trim().to_uppercase();
    if peer.is_empty() || peer == caller.id {
        return json_err(StatusCode::BAD_REQUEST, "Invalid chat partner");
    }
    let marked = state
        .messaging
        .write()
        .unwrap()
        .mark_thread_read(&caller.id, &peer);
    if marked > 0 {
        broadcast(&state, "dm", json!({}));
    }
    Json(json!({ "ok": true, "marked": marked })).into_response()
}

#[derive(Deserialize)]
struct MessageSendReq {
    #[serde(rename = "toId")]
    to_id: String,
    text: Option<String>,
}

async fn api_messages_send(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<MessageSendReq>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let target = body.to_id.trim().to_uppercase();
    if target.is_empty() || target == caller.id {
        return json_err(StatusCode::BAD_REQUEST, "Invalid chat partner");
    }
    let registered = target == ADMIN_ID
        || state
            .device_mgr
            .read()
            .unwrap()
            .get_device(&target)
            .is_some();
    if !registered {
        return json_err(StatusCode::NOT_FOUND, "Device not found");
    }

    // Devices may message the Admin or their accepted contacts; the Admin can
    // message any registered device.
    let allowed = caller.id == ADMIN_ID
        || target == ADMIN_ID
        || state
            .messaging
            .read()
            .unwrap()
            .is_contact(&caller.id, &target);
    if !allowed {
        return json_err(
            StatusCode::FORBIDDEN,
            "You can only message the Admin or your contacts. Send a contact request first.",
        );
    }

    let text = body.text.unwrap_or_default().trim().to_string();
    if text.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "Message cannot be empty");
    }
    if text.chars().count() > MAX_TEXT_CHARS {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Message too long (max 4000 characters)",
        );
    }

    let msg = match state
        .messaging
        .write()
        .unwrap()
        .send_message(&caller.id, &target, &text)
    {
        Ok(m) => m,
        Err("rate") => {
            return json_err(
                StatusCode::TOO_MANY_REQUESTS,
                "Sending too fast — slow down a little",
            );
        }
        Err(_) => {
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Could not send message");
        }
    };

    broadcast(&state, "dm", json!({}));
    Json(json!({ "ok": true, "message": msg })).into_response()
}
