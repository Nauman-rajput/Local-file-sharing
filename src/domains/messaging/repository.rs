use crate::domains::devices::models::{canonical_pair, ADMIN_ID};
use crate::domains::messaging::models::{
    ContactRequest, Message, MAX_THREAD_MESSAGES, RATE_LIMIT, RATE_WINDOW,
};
use crate::infrastructure::persistence::json_store::{atomic_write, MessagingRepository};
use crate::infrastructure::security::manager::generate_token;
use serde_json::json;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

impl MessagingRepository for MessagingStore {}

pub struct MessagingStore {
    contacts_file: PathBuf,
    messages_file: PathBuf,
    contacts: HashSet<(String, String)>, // canonical sorted pairs
    requests: HashMap<(String, String), ContactRequest>, // (from, to)
    messages: Vec<Message>,              // oldest-first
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
                            if let Ok(mut r) =
                                serde_json::from_value::<ContactRequest>(rval.clone())
                            {
                                r.from_id = r.from_id.trim().to_uppercase();
                                r.to_id = r.to_id.trim().to_uppercase();
                                if !r.from_id.is_empty()
                                    && !r.to_id.is_empty()
                                    && r.from_id != r.to_id
                                {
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
    pub fn respond_contact(
        &mut self,
        me: &str,
        from_id: &str,
        accept: bool,
    ) -> Result<bool, String> {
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
    pub fn send_message(
        &mut self,
        from_id: &str,
        to_id: &str,
        text: &str,
    ) -> Result<Message, &'static str> {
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
        self.requests
            .retain(|(from, to), _| from != &id && to != &id);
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
