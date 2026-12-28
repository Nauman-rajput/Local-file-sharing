// ---------- Contacts & Private Messaging ----------
// Contacts are canonical device-ID pairs; chat history is an append-only JSONL
// store capped at the newest MAX_THREAD_MESSAGES per thread. SSE events carry
// no payload — every client refetches its own authorized view.
use crate::devices::{canonical_pair, atomic_write, ADMIN_ID};
use crate::security::generate_token;
use crate::{broadcast, enforce_access, json_err, AppState};
use axum::{
    extract::{ConnectInfo, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    io::Write,
    net::SocketAddr,
    path::PathBuf,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const MAX_THREAD_MESSAGES: usize = 300;
pub const MAX_TEXT_CHARS: usize = 4000;
pub const RATE_WINDOW: Duration = Duration::from_secs(10);
pub const RATE_LIMIT: usize = 10;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactRequest {
    #[serde(rename = "fromId")]
    pub from_id: String,
    #[serde(rename = "fromName")]
    pub from_name: String,
    #[serde(rename = "toId", default)]
    pub to_id: String,
    #[serde(rename = "requestedAt")]
    pub requested_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub id: String,
    #[serde(rename = "fromId")]
    pub from_id: String,
    #[serde(rename = "toId")]
    pub to_id: String,
    pub text: String,
    pub time: u64,
    #[serde(rename = "isRead")]
    pub is_read: bool,
}

pub struct MessagingStore {
    contacts_file: PathBuf,
    messages_file: PathBuf,
    contacts: HashSet<(String, String)>,     // canonical sorted pairs
    requests: HashMap<(String, String), ContactRequest>, // (from, to)
    messages: Vec<Message>,                  // oldest-first
    send_times: HashMap<String, VecDeque<Instant>>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl MessagingStore {
    pub fn load(contacts_file: PathBuf, messages_file: PathBuf) -> Self {
        let mut contacts = HashSet::new();
        let mut requests: HashMap<(String, String), ContactRequest> = HashMap::new();
        if let Ok(raw) = std::fs::read_to_string(&contacts_file) {
            if let Ok(data) = serde_json::from_str::<serde_json::Value>(&raw) {
                // Support both new { "contacts": [...], "requests": [...] } and legacy [[a, b], ...] format.
                let pairs_opt = if let Some(obj) = data.as_object() {
                    if let Some(reqs) = obj.get("requests").and_then(|v| v.as_array()) {
                        for rval in reqs {
                            if let Ok(mut r) = serde_json::from_value::<ContactRequest>(rval.clone()) {
                                r.from_id = r.from_id.trim().to_uppercase();
                                r.to_id = r.to_id.trim().to_uppercase();
                                if !r.from_id.is_empty() && !r.to_id.is_empty() && r.from_id != r.to_id {
                                    requests.insert((r.from_id.clone(), r.to_id.clone()), r);
                                }
                            }
                        }
                    }
                    obj.get("contacts").and_then(|v| v.as_array())
                } else {
                    data.as_array()
                };

                if let Some(arr) = pairs_opt {
                    for pair in arr {
                        if let Some(elems) = pair.as_array() {
                            if elems.len() == 2 {
                                let a = elems[0].as_str().unwrap_or("").trim().to_uppercase();
                                let b = elems[1].as_str().unwrap_or("").trim().to_uppercase();
                                if !a.is_empty() && !b.is_empty() && a != b {
                                    contacts.insert(canonical_pair(&a, &b));
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut messages: Vec<Message> = Vec::new();
        if let Ok(raw) = std::fs::read_to_string(&messages_file) {
            for line in raw.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                if let Ok(m) = serde_json::from_str::<Message>(line) {
                    messages.push(m);
                }
            }
        }

        // Keep only the newest MAX_THREAD_MESSAGES per thread, then compact the file.
        messages.sort_by_key(|m| m.time);
        let mut per_thread: HashMap<(String, String), usize> = HashMap::new();
        let mut kept: Vec<Message> = Vec::new();
        for m in messages.into_iter().rev() {
            let key = canonical_pair(&m.from_id, &m.to_id);
            let count = per_thread.entry(key).or_insert(0);
            if *count >= MAX_THREAD_MESSAGES {
                continue;
            }
            *count += 1;
            kept.push(m);
        }
        kept.reverse();

        let store = Self {
            contacts_file,
            messages_file,
            contacts,
            requests,
            messages: kept,
            send_times: HashMap::new(),
        };
        let _ = store.save_contacts();
        let _ = store.rewrite_messages();
        store
    }

    fn save_contacts(&self) -> Result<(), String> {
        let pairs: Vec<(&str, &str)> = self
            .contacts
            .iter()
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect();
        let mut reqs: Vec<&ContactRequest> = self.requests.values().collect();
        reqs.sort_by_key(|r| r.requested_at);
        let payload = json!({
            "contacts": pairs,
            "requests": reqs,
        });
        let data = serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("Failed to serialize contacts: {}", e))?;
        atomic_write(&self.contacts_file, data.as_bytes())
            .map_err(|e| format!("Failed to persist contacts: {}", e))
    }

    fn append_message(&self, msg: &Message) -> Result<(), String> {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.messages_file)
            .map_err(|e| format!("Failed to open messages log: {}", e))?;
        let line = serde_json::to_string(msg)
            .map_err(|e| format!("Failed to serialize message: {}", e))?;
        writeln!(f, "{}", line).map_err(|e| format!("Failed to append message: {}", e))?;
        f.sync_all()
            .map_err(|e| format!("Failed to flush message: {}", e))
    }

    fn rewrite_messages(&self) -> Result<(), String> {
        let mut buf = String::new();
        for m in &self.messages {
            let line = serde_json::to_string(m)
                .map_err(|e| format!("Failed to serialize message: {}", e))?;
            buf.push_str(&line);
            buf.push('\n');
        }
        atomic_write(&self.messages_file, buf.as_bytes())
            .map_err(|e| format!("Failed to persist messages: {}", e))
    }

    pub fn is_contact(&self, a: &str, b: &str) -> bool {
        self.contacts.contains(&canonical_pair(a, b))
    }

    pub fn contacts_of(&self, me: &str) -> Vec<String> {
        let me = me.trim().to_uppercase();
        let mut out: Vec<String> = self
            .contacts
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
        out.sort();
        out
    }

    pub fn incoming_for(&self, me: &str) -> Vec<ContactRequest> {
        let me = me.trim().to_uppercase();
        let mut list: Vec<ContactRequest> = self
            .requests
            .iter()
            .filter(|((_, to), _)| to == &me)
            .map(|(_, r)| r.clone())
            .collect();
        list.sort_by_key(|r| std::cmp::Reverse(r.requested_at));
        list
    }

    pub fn outgoing_for(&self, me: &str) -> Vec<(String, u64)> {
        let me = me.trim().to_uppercase();
        let mut list: Vec<(String, u64)> = self
            .requests
            .iter()
            .filter(|((from, _), _)| from == &me)
            .map(|((_, to), r)| (to.clone(), r.requested_at))
            .collect();
        list.sort_by_key(|(_, ts)| std::cmp::Reverse(*ts));
        list
    }

    /// Returns "invalid", "active" (already contacts), "added" (immediate) or "pending".
    pub fn request_contact(
        &mut self,
        from_id: &str,
        from_name: &str,
        to_id: &str,
        auto_accept: bool,
    ) -> Result<&'static str, String> {
        let from = from_id.trim().to_uppercase();
        let to = to_id.trim().to_uppercase();
        if from == to {
            return Ok("invalid");
        }
        if self.is_contact(&from, &to) {
            return Ok("active");
        }
        let prev_contacts = self.contacts.clone();
        let prev_requests = self.requests.clone();
        if to == ADMIN_ID || auto_accept {
            self.contacts.insert(canonical_pair(&from, &to));
            self.requests.remove(&(from.clone(), to.clone()));
            self.requests.remove(&(to, from));
            if let Err(e) = self.save_contacts() {
                self.contacts = prev_contacts;
                self.requests = prev_requests;
                return Err(e);
            }
            return Ok("added");
        }
        self.requests.insert(
            (from.clone(), to.clone()),
            ContactRequest {
                from_id: from,
                from_name: from_name.to_string(),
                to_id: to,
                requested_at: now_ms(),
            },
        );
        if let Err(e) = self.save_contacts() {
            self.requests = prev_requests;
            return Err(e);
        }
        Ok("pending")
    }

    /// Only accepts when `from_id` really has a pending request towards `me`.
    /// Returns whether such a request existed.
    pub fn respond_contact(&mut self, me: &str, from_id: &str, accept: bool) -> Result<bool, String> {
        let me = me.trim().to_uppercase();
        let from = from_id.trim().to_uppercase();
        let prev_contacts = self.contacts.clone();
        let prev_requests = self.requests.clone();
        let removed = self.requests.remove(&(from.clone(), me.clone())).is_some();
        if accept && removed {
            self.requests.remove(&(me.clone(), from.clone()));
            self.contacts.insert(canonical_pair(&from, &me));
        }
        if removed {
            if let Err(e) = self.save_contacts() {
                self.contacts = prev_contacts;
                self.requests = prev_requests;
                return Err(e);
            }
        }
        Ok(removed)
    }

    pub fn remove_contact(&mut self, me: &str, other: &str) -> Result<bool, String> {
        let me = me.trim().to_uppercase();
        let other = other.trim().to_uppercase();
        let prev_contacts = self.contacts.clone();
        let prev_requests = self.requests.clone();
        let pair = canonical_pair(&me, &other);
        let existed = self.contacts.remove(&pair);
        let req_removed = self.requests.remove(&(me.clone(), other.clone())).is_some()
            | self.requests.remove(&(other, me)).is_some();
        if existed || req_removed {
            if let Err(e) = self.save_contacts() {
                self.contacts = prev_contacts;
                self.requests = prev_requests;
                return Err(e);
            }
        }
        Ok(existed)
    }

    /// Rate-limited message create. Errors: "rate" or "persist".
    pub fn send_message(&mut self, from_id: &str, to_id: &str, text: &str) -> Result<Message, &'static str> {
        let now = Instant::now();
        let key = from_id.trim().to_uppercase();
        let queue = self.send_times.entry(key.clone()).or_default();
        queue.retain(|t| now.duration_since(*t) < RATE_WINDOW);
        if queue.len() >= RATE_LIMIT {
            return Err("rate");
        }

        let msg = Message {
            id: generate_token(8),
            from_id: key.clone(),
            to_id: to_id.trim().to_uppercase(),
            text: text.to_string(),
            time: now_ms(),
            is_read: false,
        };
        if let Err(e) = self.append_message(&msg) {
            eprintln!(
                "{{\"level\":\"error\",\"event\":\"message_persist_failed\",\"error\":{:?}}}",
                e
            );
            return Err("persist");
        }
        self.send_times.entry(key).or_default().push_back(now);
        self.messages.push(msg.clone());
        Ok(msg)
    }

    pub fn thread_messages(&self, a: &str, b: &str) -> Vec<Message> {
        let key = canonical_pair(a, b);
        let mut list: Vec<Message> = self
            .messages
            .iter()
            .filter(|m| canonical_pair(&m.from_id, &m.to_id) == key)
            .cloned()
            .collect();
        list.sort_by_key(|m| m.time);
        list
    }

    pub fn thread_last(&self, a: &str, b: &str) -> Option<Message> {
        self.thread_messages(a, b).pop()
    }

    pub fn mark_thread_read(&mut self, me: &str, peer: &str) -> usize {
        let me = me.trim().to_uppercase();
        let peer = peer.trim().to_uppercase();
        let mut changed = 0usize;
        for m in self.messages.iter_mut() {
            if m.from_id == peer && m.to_id == me && !m.is_read {
                m.is_read = true;
                changed += 1;
            }
        }
        if changed > 0 {
            if let Err(e) = self.rewrite_messages() {
                eprintln!(
                    "{{\"level\":\"error\",\"event\":\"mark_read_persist_failed\",\"error\":{:?}}}",
                    e
                );
            }
        }
        changed
    }

    pub fn purge_user(&mut self, device_id: &str) {
        let id = device_id.trim().to_uppercase();
        if id.is_empty() || id == ADMIN_ID {
            return;
        }
        let prev_c = self.contacts.len();
        let prev_r = self.requests.len();
        self.contacts.retain(|(a, b)| a != &id && b != &id);
        self.requests.retain(|(from, to), _| from != &id && to != &id);
        if self.contacts.len() != prev_c || self.requests.len() != prev_r {
            if let Err(e) = self.save_contacts() {
                eprintln!(
                    "{{\"level\":\"error\",\"event\":\"purge_contacts_persist_failed\",\"error\":{:?}}}",
                    e
                );
            }
        }
        let prev_m = self.messages.len();
        self.messages.retain(|m| m.from_id != id && m.to_id != id);
        if self.messages.len() != prev_m {
            if let Err(e) = self.rewrite_messages() {
                eprintln!(
                    "{{\"level\":\"error\",\"event\":\"purge_messages_persist_failed\",\"error\":{:?}}}",
                    e
                );
            }
        }
    }

    pub fn unread_counts(&self, me: &str) -> HashMap<String, usize> {
        let me = me.trim().to_uppercase();
        let mut out: HashMap<String, usize> = HashMap::new();
        for m in &self.messages {
            if m.to_id == me && !m.is_read {
                *out.entry(m.from_id.clone()).or_insert(0) += 1;
            }
        }
        out
    }

    /// Every device ID this user has ever exchanged a message with.
    pub fn thread_peers(&self, me: &str) -> Vec<String> {
        let me = me.trim().to_uppercase();
        let mut out: Vec<String> = Vec::new();
        for m in &self.messages {
            let peer = if m.from_id == me {
                &m.to_id
            } else if m.to_id == me {
                &m.from_id
            } else {
                continue;
            };
            if !out.contains(peer) {
                out.push(peer.clone());
            }
        }
        out
    }
}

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
    let online = id == ADMIN_ID
        || state
            .devices
            .read()
            .unwrap()
            .values()
            .any(|d| d.id == id);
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

    let status = match state
        .messaging
        .write()
        .unwrap()
        .request_contact(&caller.id, &caller.name, &target, auto_accept)
    {
        Ok(s) => s,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e),
    };

    state.security.write().unwrap().log(
        "info",
        &caller.ip,
        "contact_request",
        &format!("{} ({}) sent a contact request to {}", caller.name, caller.id, target),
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

    let existed = match state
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
        &format!("{} ({}) {} contact request from {}", caller.name, caller.id, action, from),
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
        return json_err(StatusCode::BAD_REQUEST, "The Admin contact cannot be removed");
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
                json!(last.as_ref().map(|m| m.from_id == caller.id).unwrap_or(false)),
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
    let registered = peer == ADMIN_ID
        || state.device_mgr.read().unwrap().get_device(&peer).is_some();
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
        || state.messaging.read().unwrap().is_contact(&caller.id, &peer);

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
        || state.device_mgr.read().unwrap().get_device(&target).is_some();
    if !registered {
        return json_err(StatusCode::NOT_FOUND, "Device not found");
    }

    // Devices may message the Admin or their accepted contacts; the Admin can
    // message any registered device.
    let allowed = caller.id == ADMIN_ID
        || target == ADMIN_ID
        || state.messaging.read().unwrap().is_contact(&caller.id, &target);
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
        return json_err(StatusCode::BAD_REQUEST, "Message too long (max 4000 characters)");
    }

    let msg = match state.messaging.write().unwrap().send_message(&caller.id, &target, &text) {
        Ok(m) => m,
        Err("rate") => {
            return json_err(StatusCode::TOO_MANY_REQUESTS, "Sending too fast — slow down a little");
        }
        Err(_) => {
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Could not send message");
        }
    };

    broadcast(&state, "dm", json!({}));
    Json(json!({ "ok": true, "message": msg })).into_response()
}
