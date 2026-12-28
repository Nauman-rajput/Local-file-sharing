mod devices;
mod exchange;
mod messaging;
mod net;
mod profile;
mod security;
mod zip_stream;

use axum::{
    body::Body,
    extract::{ConnectInfo, DefaultBodyLimit, Path as AxumPath, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::{delete, get, post},
    Json, Router,
};
use bytes::Bytes;
use devices::{is_valid_device_id, DeviceManager, LoginErr, ADMIN_ID};
use exchange::ExchangeTracker;
use futures_util::StreamExt;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use qrcode::{render::svg, EcLevel, QrCode};
use rand::Rng;
use security::{ct_eq, generate_numeric_pin, SecurityManager};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    convert::Infallible,
    fs::OpenOptions,
    net::SocketAddr,
    path::{Component, Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, RwLock,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    fs,
    io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufWriter},
    net::TcpListener,
    sync::broadcast,
};
use tokio_util::io::ReaderStream;
use zip_stream::{spawn_zip_stream, validate_zip32_limits, ZipEntry};

const EMBED_INDEX: &str = include_str!("../public/index.html");
const EMBED_ERROR_HTML: &str = include_str!("../public/error.html");
const EMBED_STYLES: &str = include_str!("../public/styles.css");
const EMBED_REDESIGN: &str = include_str!("../public/redesign.css");
const EMBED_APP: &str = include_str!("../public/app.js");
const EMBED_LOGO_SVG: &str = include_str!("../public/logo.svg");
const EMBED_LOGO_PNG: &[u8] = include_bytes!("../public/logo.png");
const EMBED_LOGO_ICO: &[u8] = include_bytes!("../public/logo.ico");

const STATIC_ALLOWED_FILES: &[&str] = &[
    "index.html",
    "error.html",
    "styles.css",
    "redesign.css",
    "app.js",
    "logo.svg",
    "logo.png",
    "logo.ico",
];

const HOST_DISK_RESERVE_BYTES: u64 = 512 * 1024 * 1024; // Keep at least 512 MB free on host disk
const MAX_ACTIVE_UPLOADS_GLOBAL: usize = 64;
const MAX_ACTIVE_UPLOADS_PER_DEVICE: usize = 16;
const MAX_RESERVED_UPLOAD_BYTES: u64 = 16 * 1024 * 1024 * 1024; // 16 GiB across active uploads
const MAX_UPLOAD_CHUNK_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB per chunk request
const DEFAULT_UPLOAD_IDLE_SECS: u64 = 1800; // 30 minutes
const DISK_CHECK_INTERVAL_BYTES: u64 = 16 * 1024 * 1024; // Recheck free disk every 16 MiB on direct stream

#[derive(Debug, Default)]
pub(crate) struct ActiveUploadTracker {
    pub(crate) global_count: usize,
    pub(crate) per_device: HashMap<String, usize>,
    pub(crate) reserved_bytes: u64,
}

impl ActiveUploadTracker {
    pub(crate) fn try_reserve(&mut self, device_id: &str, reserve_bytes: u64) -> Result<(), (StatusCode, &'static str)> {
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
pub(crate) struct Metrics {
    pub(crate) uploads_completed: AtomicU64,
    pub(crate) uploads_failed: AtomicU64,
    pub(crate) persistence_errors: AtomicU64,
    pub(crate) auth_failures: AtomicU64,
}

fn log_event(level: &str, event: &str, detail: &str) {
    eprintln!(
        "{}",
        json!({
            "ts": now_ms(),
            "level": level,
            "event": event,
            "detail": detail,
        })
    );
}

struct DirectUploadGuard {
    tracker: Arc<RwLock<ActiveUploadTracker>>,
    device_id: String,
    temp_path: PathBuf,
    finished: bool,
}

impl Drop for DirectUploadGuard {
    fn drop(&mut self) {
        self.tracker.write().unwrap().release(&self.device_id, 0);
        if !self.finished {
            let _ = std::fs::remove_file(&self.temp_path);
        }
    }
}

fn cleanup_orphaned_part_files(roots: &[PathBuf]) -> usize {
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

const CATEGORY_FOLDERS: &[&str] = &[
    "Images",
    "Videos",
    "Audio",
    "Documents",
    "Archives",
    "Apps",
    "Code",
    "Others",
];

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) received_dir: PathBuf,
    pub(crate) shared_dir: PathBuf,
    pub(crate) personal_dir: PathBuf,
    pub(crate) devices_dir: PathBuf,
    pub(crate) public_dir: PathBuf,
    pub(crate) notes_file: PathBuf,
    pub(crate) profile_dir: PathBuf,
    pub(crate) port: u16,
    pub(crate) admin_token: Option<String>,
    pub(crate) allowed_hosts: Vec<String>,
    pub(crate) sse_tx: broadcast::Sender<(String, String)>,
    pub(crate) security: Arc<RwLock<SecurityManager>>,
    pub(crate) device_mgr: Arc<RwLock<DeviceManager>>,
    pub(crate) exchange: Arc<RwLock<ExchangeTracker>>,
    pub(crate) messaging: Arc<RwLock<messaging::MessagingStore>>,
    pub(crate) notes: Arc<RwLock<Vec<NoteItem>>>,
    pub(crate) devices: Arc<RwLock<HashMap<u64, ConnectedDevice>>>,
    pub(crate) next_client_id: Arc<AtomicU64>,
    pub(crate) chunked_uploads: Arc<RwLock<HashMap<String, Arc<ChunkedSession>>>>,
    pub(crate) upload_tracker: Arc<RwLock<ActiveUploadTracker>>,
    pub(crate) metrics: Arc<Metrics>,
    pub(crate) stats_cache: Arc<RwLock<Option<(Instant, StorageSummary)>>>,
}

#[derive(Debug, Clone)]
struct StorageSummary {
    received_files: usize,
    received_size: u64,
    shared_files: usize,
    shared_size: u64,
    personal_files: usize,
    personal_size: u64,
    all_storage_files: usize,
    all_storage_size: u64,
    received_cats: HashMap<String, usize>,
    shared_cats: HashMap<String, usize>,
    personal_cats: HashMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NoteItem {
    id: String,
    text: String,
    sender: String,
    #[serde(rename = "createdAt")]
    created_at: u64,
}

#[derive(Debug, Clone, Serialize)]
struct ConnectedDevice {
    id: String,
    ip: String,
    name: String,
    role: String,
    #[serde(rename = "isLocal")]
    is_local: bool,
    online: bool,
}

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

struct ChunkedSession {
    temp_path: PathBuf,
    final_path: PathBuf,
    section_prefix: String,
    section_root: PathBuf,
    peer_target_id: Option<String>,
    from_id: String,
    from_name: String,
    to_id: String,
    to_name: String,
    owner_id: String,
    direction: String,
    total_size: u64,
    ranges: RwLock<ByteRanges>,
    file: std::fs::File,
    last_active: RwLock<Instant>,
}

#[derive(Debug, Clone)]
pub(crate) struct CallerIdentity {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) role: String,
    pub(crate) ip: String,
    pub(crate) is_local: bool,
    pub(crate) token: Option<String>,
    pub(crate) unlocked_vaults: HashSet<String>,
    pub(crate) has_all_storage: bool,
    pub(crate) all_storage_pending: bool,
}

impl CallerIdentity {
    fn me_json(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "role": self.role,
            "ip": self.ip,
        })
    }

    fn sorted_unlocked(&self) -> Vec<String> {
        let mut v: Vec<String> = self.unlocked_vaults.iter().cloned().collect();
        v.sort();
        v
    }
}

enum AccessCheck {
    Allowed(CallerIdentity),
    Blocked,
    AuthRequired,
    PendingApproval(CallerIdentity),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathOp {
    Read,
    Write,
    Delete,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn random_hex(bytes_len: usize) -> String {
    let mut rng = rand::thread_rng();
    let mut out = String::with_capacity(bytes_len * 2);
    for _ in 0..bytes_len {
        let b: u8 = rng.gen();
        out.push_str(&format!("{:02x}", b));
    }
    out
}

pub(crate) fn is_local_ip(addr: &SocketAddr) -> bool {
    addr.ip().is_loopback()
}

/// Detects common reverse-proxy forwarding headers so proxied traffic arriving over
/// loopback is never mistakenly elevated to Host Admin.
fn has_proxy_headers(headers: &HeaderMap) -> bool {
    const PROXY_HEADERS: &[&str] = &[
        "x-forwarded-for",
        "forwarded",
        "x-real-ip",
        "cf-connecting-ip",
    ];
    PROXY_HEADERS.iter().any(|h| headers.contains_key(*h))
}

/// Strictly local-only Admin check:
/// - Always requires a loopback source IP (`127.0.0.1` / `::1`).
/// - By default (`admin_token: None`), grants automatic Admin to direct localhost requests
///   that do NOT carry reverse-proxy forwarding headers.
/// - When `LOCALDROP_ADMIN_TOKEN` is configured (`admin_token: Some(tok)`), also requires
///   the matching `ld_admin` `HttpOnly; SameSite=Strict` cookie.
pub(crate) fn is_admin_request(state: &AppState, addr: &SocketAddr, headers: &HeaderMap) -> bool {
    if !is_local_ip(addr) {
        return false;
    }
    if let Some(ref tok) = state.admin_token {
        parse_cookie(headers, "ld_admin")
            .map(|c| ct_eq(&c, tok))
            .unwrap_or(false)
    } else {
        !has_proxy_headers(headers)
    }
}

/// BUG-02: Allowlist check for HTTP `Host` headers to prevent DNS-rebinding attacks.
pub(crate) fn host_allowed(host: &str, extra: &[String]) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return false;
    }
    let name = match trimmed.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or(""),
        None => trimmed.split(':').next().unwrap_or(""),
    };
    if name.is_empty() {
        return false;
    }
    name.eq_ignore_ascii_case("localhost")
        || name.parse::<std::net::IpAddr>().is_ok()
        || extra.iter().any(|h| h.eq_ignore_ascii_case(name))
}

fn is_builtin_ui_asset(path: &str) -> bool {
    matches!(
        path,
        "/" | "/index.html"
            | "/error.html"
            | "/styles.css"
            | "/redesign.css"
            | "/app.js"
            | "/logo.svg"
            | "/logo.png"
            | "/logo.ico"
    )
}

/// BUG-05 + CSP gadget hardening: Every non-UI HTTP response (including `/api/files/*` and any
/// future file route) rewrites JavaScript MIME to `text/plain` and applies `CSP: sandbox` to
/// HTML/SVG/XML so uploaded content can never execute script on the LocalDrop origin.
pub(crate) fn harden_file_response_headers(path: &str, hdrs: &mut HeaderMap) {
    if is_builtin_ui_asset(path) {
        return;
    }
    let media_type = hdrs
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or("").trim().to_ascii_lowercase())
        .unwrap_or_default();

    let is_js = matches!(
        media_type.as_str(),
        "text/javascript"
            | "application/javascript"
            | "application/x-javascript"
            | "text/ecmascript"
            | "application/ecmascript"
    );
    if is_js {
        hdrs.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
    }

    let is_active_markup = matches!(
        media_type.as_str(),
        "text/html" | "application/xhtml+xml" | "image/svg+xml" | "text/xml" | "application/xml"
    ) || media_type.ends_with("+xml");
    if is_active_markup {
        hdrs.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("sandbox"),
        );
    }
}

/// BUG-06: Scope private transfer/exchange SSE events so unrelated clients receive `{}`.
pub(crate) fn filter_sse_event(
    ev: &str,
    data: &str,
    viewer_id: &str,
    viewer_is_admin: bool,
    viewer_all_storage: bool,
) -> String {
    if viewer_is_admin || viewer_all_storage {
        return data.to_string();
    }
    if !matches!(ev, "files" | "peer_file" | "exchange" | "peer" | "storage_perm") {
        return data.to_string();
    }
    let Ok(val) = serde_json::from_str::<Value>(data) else {
        return "{}".to_string();
    };
    let viewer_up = viewer_id.trim().to_uppercase();
    let matches_id = |field: &str| {
        val.get(field)
            .and_then(|v| v.as_str())
            .map(|s| s.trim().eq_ignore_ascii_case(&viewer_up))
            .unwrap_or(false)
    };
    let is_shared_path = || {
        val.get("path")
            .and_then(|v| v.as_str())
            .map(|p| {
                let norm = p.replace('\\', "/");
                norm.eq_ignore_ascii_case("Shared")
                    || norm.len() >= 7 && norm[..7].eq_ignore_ascii_case("Shared/")
            })
            .unwrap_or(false)
    };

    let allow = match ev {
        "files" => {
            let is_shared_sec = val
                .get("section")
                .and_then(|v| v.as_str())
                .map(|s| s.eq_ignore_ascii_case("shared"))
                .unwrap_or(false);
            let is_generic_change = val
                .get("action")
                .and_then(|v| v.as_str())
                .map(|s| matches!(s, "rename" | "delete"))
                .unwrap_or(false);
            is_shared_sec
                || is_shared_path()
                || matches_id("fromId")
                || matches_id("toId")
                || matches_id("ownerId")
                || is_generic_change
        }
        "peer_file" => matches_id("fromId") || matches_id("targetId"),
        "exchange" => matches_id("fromId") || matches_id("toId") || is_shared_path(),
        "peer" => {
            matches_id("fromId")
                || matches_id("targetId")
                || val.get("all").and_then(|v| v.as_bool()).unwrap_or(false)
        }
        "storage_perm" => matches_id("deviceId"),
        _ => true,
    };

    if allow {
        data.to_string()
    } else {
        "{}".to_string()
    }
}

/// BUG-07: Verifies credentials in `spawn_blocking` outside any `RwLock`, automatically
/// upgrading matched legacy SHA-256 hashes to versioned `a2$` Argon2id hashes.
pub(crate) async fn verify_login_async(
    state: &AppState,
    device_id_opt: Option<String>,
    password: String,
) -> Result<devices::RegisteredDevice, LoginErr> {
    if password.is_empty() {
        return Err(LoginErr::Invalid);
    }
    let candidates = state
        .device_mgr
        .read()
        .unwrap()
        .credential_candidates(device_id_opt.as_deref());
    if candidates.is_empty() {
        return Err(LoginErr::Invalid);
    }

    let pw_check = password.clone();
    let matches = tokio::task::spawn_blocking(move || {
        let mut found = Vec::new();
        for (id, salt, hash) in candidates {
            let (ok, needs_upgrade) = devices::verify_password_hash(&salt, &hash, &pw_check);
            if ok {
                found.push((id, needs_upgrade));
            }
        }
        found
    })
    .await
    .unwrap_or_default();

    match matches.len() {
        1 => {
            let (matched_id, needs_upgrade) = &matches[0];
            if *needs_upgrade {
                let pw_upgrade = password;
                if let Ok(Ok(new_hash)) =
                    tokio::task::spawn_blocking(move || devices::hash_password_argon2(&pw_upgrade))
                        .await
                {
                    let _ = state
                        .device_mgr
                        .write()
                        .unwrap()
                        .apply_password_hash(matched_id, new_hash);
                }
            }
            state
                .device_mgr
                .read()
                .unwrap()
                .get_device(matched_id)
                .ok_or(LoginErr::Invalid)
        }
        0 => Err(LoginErr::Invalid),
        _ => Err(LoginErr::Ambiguous),
    }
}

pub(crate) fn client_ip_str(addr: &SocketAddr) -> String {
    match addr.ip() {
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.to_string()
            } else {
                v6.to_string()
            }
        }
        std::net::IpAddr::V4(v4) => v4.to_string(),
    }
}

fn parse_cookie(headers: &HeaderMap, key: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim() == key {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn extract_token(headers: &HeaderMap) -> Option<String> {
    if let Some(tok) = parse_cookie(headers, "ld_token") {
        return Some(tok);
    }
    headers
        .get("x-auth-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

fn check_access(state: &AppState, addr: &SocketAddr, headers: &HeaderMap) -> AccessCheck {
    if is_admin_request(state, addr, headers) {
        let dev_mgr = state.device_mgr.read().unwrap();
        let admin = dev_mgr.admin_device();
        let unlocked = dev_mgr.admin_unlocked_vaults();
        return AccessCheck::Allowed(CallerIdentity {
            id: ADMIN_ID.to_string(),
            name: admin.name,
            role: "admin".to_string(),
            ip: "127.0.0.1".to_string(),
            is_local: true,
            token: None,
            unlocked_vaults: unlocked,
            has_all_storage: true,
            all_storage_pending: false,
        });
    }

    let ip = client_ip_str(addr);
    let (blocked, require_approval, is_approved) = {
        let sec = state.security.read().unwrap();
        (
            sec.is_blocked(&ip),
            sec.policy.require_approval,
            sec.approved_ips.contains(&ip),
        )
    };

    if blocked {
        return AccessCheck::Blocked;
    }

    let Some(token) = extract_token(headers) else {
        return AccessCheck::AuthRequired;
    };

    let dev_mgr = state.device_mgr.read().unwrap();
    let Some(sess) = dev_mgr.get_session(&token, &ip) else {
        return AccessCheck::AuthRequired;
    };
    let Some(dev) = dev_mgr.get_device(&sess.device_id) else {
        return AccessCheck::AuthRequired;
    };
    let has_all_storage = dev_mgr.has_all_storage_grant(&dev.id);
    let all_storage_pending = dev_mgr.has_all_storage_pending(&dev.id);

    let ident = CallerIdentity {
        id: dev.id,
        name: dev.name,
        role: dev.role,
        ip: ip.clone(),
        is_local: false,
        token: Some(sess.token),
        unlocked_vaults: sess.unlocked_vaults,
        has_all_storage,
        all_storage_pending,
    };

    if require_approval && !is_approved {
        return AccessCheck::PendingApproval(ident);
    }

    AccessCheck::Allowed(ident)
}

pub(crate) fn enforce_access(
    state: &AppState,
    addr: &SocketAddr,
    headers: &HeaderMap,
) -> Result<CallerIdentity, Response> {
    match check_access(state, addr, headers) {
        AccessCheck::Allowed(ident) => Ok(ident),
        AccessCheck::Blocked => Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "This device has been blocked by the laptop host", "blocked": true })),
        )
            .into_response()),
        AccessCheck::PendingApproval(ident) => {
            let added = state
                .security
                .write()
                .unwrap()
                .register_pending(&ident.ip, &ident.name);
            if added {
                broadcast(
                    state,
                    "security",
                    json!({ "pendingAdded": true, "ip": ident.ip, "name": ident.name }),
                );
            }
            Err((
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "Waiting for approval on laptop host",
                    "approvalRequired": true
                })),
            )
                .into_response())
        }
        AccessCheck::AuthRequired => Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "Device sign-in required",
                "authRequired": true,
                "pinRequired": true
            })),
        )
            .into_response()),
    }
}

fn enforce_device_path_permission(
    state: &AppState,
    caller_id: &str,
    is_local: bool,
    has_all_storage: bool,
    unlocked_vaults: &HashSet<String>,
    api_rel: &str,
    op: PathOp,
) -> Result<(), Response> {
    if is_local {
        return Ok(());
    }

    let (read_only_lan, protect_delete) = {
        let sec = state.security.read().unwrap();
        (sec.policy.read_only_lan, sec.policy.protect_delete)
    };

    let parts: Vec<&str> = api_rel.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Err(json_err(StatusCode::BAD_REQUEST, "Invalid path"));
    }

    if parts[0].eq_ignore_ascii_case("Shared") {
        return match op {
            PathOp::Read => Ok(()),
            PathOp::Write => {
                if read_only_lan {
                    Err(json_err(
                        StatusCode::FORBIDDEN,
                        "Read-Only LAN mode is enabled on the laptop host",
                    ))
                } else {
                    Ok(())
                }
            }
            PathOp::Delete => {
                if read_only_lan {
                    Err(json_err(
                        StatusCode::FORBIDDEN,
                        "Read-Only LAN mode is enabled on the laptop host",
                    ))
                } else if protect_delete {
                    Err(json_err(
                        StatusCode::FORBIDDEN,
                        "Delete & Rename are locked for LAN devices (enable in Laptop Security Center if needed)",
                    ))
                } else {
                    Ok(())
                }
            }
        };
    }

    if parts[0].eq_ignore_ascii_case("Received") {
        return match op {
            PathOp::Read => {
                if has_all_storage {
                    Ok(())
                } else {
                    Err(json_err(
                        StatusCode::FORBIDDEN,
                        "Admin Received inbox is private. Use My Inbox or request All-Storage permission.",
                    ))
                }
            }
            PathOp::Write => {
                if read_only_lan {
                    Err(json_err(
                        StatusCode::FORBIDDEN,
                        "Read-Only LAN mode is enabled on the laptop host",
                    ))
                } else {
                    Ok(())
                }
            }
            PathOp::Delete => {
                if !has_all_storage {
                    Err(json_err(
                        StatusCode::FORBIDDEN,
                        "Admin Received inbox is private. Request All-Storage permission from Admin.",
                    ))
                } else if read_only_lan {
                    Err(json_err(
                        StatusCode::FORBIDDEN,
                        "Read-Only LAN mode is enabled on the laptop host",
                    ))
                } else if protect_delete {
                    Err(json_err(
                        StatusCode::FORBIDDEN,
                        "Delete & Rename are locked for LAN devices (enable in Laptop Security Center if needed)",
                    ))
                } else {
                    Ok(())
                }
            }
        };
    }

    if parts[0].eq_ignore_ascii_case("Personal") {
        return match op {
            PathOp::Read => {
                if has_all_storage {
                    Ok(())
                } else {
                    Err(json_err(
                        StatusCode::FORBIDDEN,
                        "Admin Personal storage is private. Request All-Storage permission from Admin.",
                    ))
                }
            }
            PathOp::Write | PathOp::Delete => Err(json_err(
                StatusCode::FORBIDDEN,
                "Only the Admin host can modify files in Admin Personal storage",
            )),
        };
    }

    if parts[0].eq_ignore_ascii_case("Devices") {
        if parts.len() < 3 {
            return Err(json_err(StatusCode::FORBIDDEN, "Invalid device vault path"));
        }
        let owner_id = parts[1].to_uppercase();
        let kind = parts[2];
        let caller_up = caller_id.to_uppercase();
        let is_owner = caller_up == owner_id;
        let is_unlocked = unlocked_vaults.contains(&owner_id);
        let has_grant = state
            .device_mgr
            .read()
            .unwrap()
            .has_peer_grant(&caller_up, &owner_id);

        if kind.eq_ignore_ascii_case("Personal") {
            return match op {
                PathOp::Read => {
                    if is_owner || has_all_storage {
                        Ok(())
                    } else {
                        Err(json_err(
                            StatusCode::FORBIDDEN,
                            "Personal storage is private to its owner",
                        ))
                    }
                }
                PathOp::Write | PathOp::Delete => {
                    if read_only_lan {
                        Err(json_err(
                            StatusCode::FORBIDDEN,
                            "Read-Only LAN mode is enabled on the laptop host",
                        ))
                    } else if is_owner {
                        Ok(())
                    } else {
                        Err(json_err(
                            StatusCode::FORBIDDEN,
                            "Only the owner can modify files in their Personal directory",
                        ))
                    }
                }
            };
        }

        if kind.eq_ignore_ascii_case("Shared") {
            return match op {
                PathOp::Read => {
                    if is_owner || has_all_storage || is_unlocked || has_grant {
                        Ok(())
                    } else {
                        Err(json_err(
                            StatusCode::FORBIDDEN,
                            "This device vault is locked. Enter its password or request peer sharing access.",
                        ))
                    }
                }
                PathOp::Write | PathOp::Delete => {
                    if read_only_lan {
                        Err(json_err(
                            StatusCode::FORBIDDEN,
                            "Read-Only LAN mode is enabled on the laptop host",
                        ))
                    } else if is_owner {
                        Ok(())
                    } else {
                        Err(json_err(
                            StatusCode::FORBIDDEN,
                            "Only the owner can modify files in their Shared vault",
                        ))
                    }
                }
            };
        }

        if kind.eq_ignore_ascii_case("Received") {
            return match op {
                PathOp::Read => {
                    if is_owner || has_all_storage {
                        Ok(())
                    } else {
                        Err(json_err(
                            StatusCode::FORBIDDEN,
                            "Only the device owner can view their Received inbox",
                        ))
                    }
                }
                PathOp::Write => {
                    if read_only_lan {
                        Err(json_err(
                            StatusCode::FORBIDDEN,
                            "Read-Only LAN mode is enabled on the laptop host",
                        ))
                    } else if is_owner || has_grant || is_unlocked {
                        Ok(())
                    } else {
                        Err(json_err(
                            StatusCode::FORBIDDEN,
                            "Peer consent or device password required before sending files to this device",
                        ))
                    }
                }
                PathOp::Delete => {
                    if read_only_lan {
                        Err(json_err(
                            StatusCode::FORBIDDEN,
                            "Read-Only LAN mode is enabled on the laptop host",
                        ))
                    } else if is_owner {
                        Ok(())
                    } else {
                        Err(json_err(
                            StatusCode::FORBIDDEN,
                            "Only the owner can delete or rename files in their Received inbox",
                        ))
                    }
                }
            };
        }
    }

    Err(json_err(StatusCode::FORBIDDEN, "Access denied for this path"))
}

fn enforce_lan_write(
    state: &AppState,
    addr: &SocketAddr,
    headers: &HeaderMap,
) -> Result<(), Response> {
    if is_admin_request(state, addr, headers) {
        return Ok(());
    }
    let sec = state.security.read().unwrap();
    if sec.policy.read_only_lan {
        return Err(json_err(
            StatusCode::FORBIDDEN,
            "Read-Only LAN mode is enabled on the laptop host",
        ));
    }
    Ok(())
}

fn enforce_lan_delete(
    state: &AppState,
    addr: &SocketAddr,
    headers: &HeaderMap,
) -> Result<(), Response> {
    if is_admin_request(state, addr, headers) {
        return Ok(());
    }
    let sec = state.security.read().unwrap();
    if sec.policy.read_only_lan {
        return Err(json_err(
            StatusCode::FORBIDDEN,
            "Read-Only LAN mode is enabled on the laptop host",
        ));
    }
    if sec.policy.protect_delete {
        return Err(json_err(
            StatusCode::FORBIDDEN,
            "Delete & Rename are locked for LAN devices (enable in Laptop Security Center if needed)",
        ));
    }
    Ok(())
}

/// Host Allowlist (DNS-rebinding) + CSRF Origin + Security Headers + `/api/files/*` XSS Hardening.
async fn security_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();

    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !host_allowed(host, &state.allowed_hosts) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Host header rejected by LocalDrop DNS-rebinding protection" })),
        )
            .into_response();
    }

    // Block cross-site forged POST/DELETE calls from malicious web pages
    if path.starts_with("/api/") && (method == Method::POST || method == Method::DELETE) {
        if let Some(origin) = req.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
            let expected_http = format!("http://{}", host);
            let expected_https = format!("https://{}", host);
            if !host.is_empty() && origin != expected_http && origin != expected_https {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "error": "Cross-origin request blocked by LocalDrop LAN Security" })),
                )
                    .into_response();
            }
        }
    }

    let mut resp = next.run(req).await;
    let hdrs = resp.headers_mut();
    hdrs.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    hdrs.insert(
        header::X_FRAME_OPTIONS,
        HeaderValue::from_static("SAMEORIGIN"),
    );
    hdrs.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    hdrs.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'self'",
        ),
    );
    harden_file_response_headers(&path, hdrs);
    resp
}

fn detect_device_name(addr: &SocketAddr, headers: &HeaderMap) -> String {
    if is_local_ip(addr) {
        return format!("{} (Laptop)", net::get_hostname());
    }
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let lower = ua.to_lowercase();
    if lower.contains("iphone") {
        return "iPhone".into();
    }
    if lower.contains("ipad") {
        return "iPad".into();
    }
    if lower.contains("android") {
        if let Some(idx) = ua.find("Android") {
            let sub = &ua[idx..];
            if let Some(end) = sub.find(')') {
                let inner = &sub[..end];
                if let Some(last_semi) = inner.rfind(';') {
                    let model = inner[last_semi + 1..]
                        .split("Build/")
                        .next()
                        .unwrap_or("")
                        .trim();
                    if model.len() > 2 && model.len() <= 28 && model != "K" {
                        return model.to_string();
                    }
                }
            }
        }
        return "Android Phone".into();
    }
    if lower.contains("windows") {
        return "Windows PC".into();
    }
    if lower.contains("macintosh") {
        return "Mac".into();
    }
    if lower.contains("linux") {
        return "Linux Device".into();
    }
    "LAN Device".into()
}

fn sanitize_segment(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if matches!(
                c,
                '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' | '\0'..='\x1f'
            ) {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed.chars().all(|c| c == '.') {
        "file".to_string()
    } else {
        trimmed.chars().take(200).collect()
    }
}

fn sanitize_rel_upload_path(raw: &str) -> String {
    raw.replace('\\', "/")
        .split('/')
        .map(str::trim)
        .filter(|p| !p.is_empty() && *p != "." && *p != "..")
        .map(sanitize_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn strip_win_unc(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        p
    }
}

fn category_to_folder(cat: &str) -> &'static str {
    match cat {
        "image" => "Images",
        "video" => "Videos",
        "audio" => "Audio",
        "document" => "Documents",
        "archive" => "Archives",
        "app" => "Apps",
        "code" => "Code",
        _ => "Others",
    }
}

fn ensure_category_dirs(root: &Path) {
    let _ = std::fs::create_dir_all(root);
    for folder in CATEGORY_FOLDERS {
        let _ = std::fs::create_dir_all(root.join(folder));
    }
}

fn ensure_device_dirs(devices_dir: &Path, device_id: &str) {
    let id = device_id.trim().to_uppercase();
    if id == ADMIN_ID || !is_valid_device_id(&id) {
        return;
    }
    let dev_root = devices_dir.join(&id);
    ensure_category_dirs(&dev_root.join("Received"));
    ensure_category_dirs(&dev_root.join("Shared"));
    ensure_category_dirs(&dev_root.join("Personal"));
}

fn parse_owner_and_section(api_path: &str) -> (String, String) {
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

struct ResolvedPath {
    section_root: PathBuf,
    section_prefix: String,
    owner_id: String,
    kind: &'static str,
    abs_path: PathBuf,
    api_rel: String,
}

/// Resolves a unified API path like "Received/Images/pic.png", "Shared/Videos/a.mp4",
/// "Personal/Documents/a.pdf", or "Devices/LD-1234/(Received|Shared|Personal)/..." into a verified ResolvedPath.
fn resolve_scoped_path(state: &AppState, raw_path: &str) -> Result<ResolvedPath, String> {
    let cleaned = raw_path.replace('\\', "/");
    let parts: Vec<&str> = cleaned
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    if parts.is_empty() {
        return Err("Section path required (Received, Shared, Personal, or Devices/<ID>/...)".into());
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

struct UploadDestination {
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

fn build_upload_destination(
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
fn compute_upload_destination(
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
                    return Err(json_err(StatusCode::BAD_REQUEST, "Target device ID required"));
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
            if caller.is_local {
                (state.shared_dir.clone(), "Shared".to_string())
            } else {
                (state.received_dir.clone(), "Received".to_string())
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

fn check_host_disk_reserve(path: &Path, incoming_bytes: u64) -> Result<(), Response> {
    if let Some(free) = net::get_disk_free_bytes(path) {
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

fn is_protected_category_dir(api_rel: &str) -> bool {
    let parts: Vec<&str> = api_rel
        .split('/')
        .map(|s| s.trim_end_matches(['.', ' ']))
        .filter(|s| !s.is_empty())
        .collect();
    match parts.as_slice() {
        ["Received"] | ["Shared"] | ["Personal"] => true,
        ["Received", cat] | ["Shared", cat] | ["Personal", cat] => {
            CATEGORY_FOLDERS.iter().any(|c| c.eq_ignore_ascii_case(cat))
        }
        ["Devices"] | ["Devices", _] => true,
        ["Devices", _, sec]
            if sec.eq_ignore_ascii_case("Received")
                || sec.eq_ignore_ascii_case("Shared")
                || sec.eq_ignore_ascii_case("Personal") =>
        {
            true
        }
        ["Devices", _, sec, cat]
            if sec.eq_ignore_ascii_case("Received")
                || sec.eq_ignore_ascii_case("Shared")
                || sec.eq_ignore_ascii_case("Personal") =>
        {
            CATEGORY_FOLDERS.iter().any(|c| c.eq_ignore_ascii_case(cat))
        }
        _ => false,
    }
}

fn get_unique_path_sync(target: &Path) -> PathBuf {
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

fn get_category(name: &str) -> &'static str {
    let ext = Path::new(name)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();
    match ext.as_str() {
        "jpg" | "jpeg" | "png" | "gif" | "webp" | "avif" | "bmp" | "svg" | "heic" | "ico" => {
            "image"
        }
        "mp4" | "webm" | "mov" | "mkv" | "avi" | "m4v" | "3gp" | "wmv" | "flv" => "video",
        "mp3" | "wav" | "ogg" | "m4a" | "flac" | "aac" | "wma" | "opus" => "audio",
        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "md" | "csv" | "rtf"
        | "odt" => "document",
        "zip" | "rar" | "7z" | "tar" | "gz" | "bz2" | "xz" | "iso" => "archive",
        "apk" | "aab" | "exe" | "msi" | "dmg" | "deb" | "pkg" | "appimage" => "app",
        "js" | "ts" | "rs" | "py" | "java" | "c" | "cpp" | "h" | "html" | "css" | "json"
        | "xml" | "yml" | "yaml" | "sh" | "bat" | "ps1" | "sql" | "toml" => "code",
        _ => "other",
    }
}

fn get_mime(path: &Path) -> String {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();
    match ext.as_str() {
        "apk" => "application/vnd.android.package-archive".into(),
        "mkv" => "video/x-matroska".into(),
        "ts" | "rs" | "toml" | "md" | "log" | "yaml" | "yml" | "ps1" | "bat" => {
            "text/plain; charset=utf-8".into()
        }
        _ => mime_guess::from_path(path)
            .first_or_octet_stream()
            .essence_str()
            .to_string(),
    }
}

fn encode_content_disposition(filename: &str, inline: bool) -> String {
    let ascii: String = filename
        .chars()
        .map(|c| {
            if c.is_ascii() && !c.is_ascii_control() && c != '"' && c != '\\' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let utf8 = utf8_percent_encode(filename, NON_ALPHANUMERIC).to_string();
    let kind = if inline { "inline" } else { "attachment" };
    format!("{}; filename=\"{}\"; filename*=UTF-8''{}", kind, ascii, utf8)
}

fn walk_section_stats_sync(root: &Path) -> (usize, u64, HashMap<String, usize>) {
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

async fn get_cached_stats(state: &AppState) -> StorageSummary {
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

fn invalidate_stats(state: &AppState) {
    *state.stats_cache.write().unwrap() = None;
}

pub(crate) fn broadcast(state: &AppState, event: &str, payload: Value) {
    let _ = state.sse_tx.send((event.to_string(), payload.to_string()));
}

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

async fn save_notes_durable(state: &AppState, snapshot: Vec<NoteItem>) -> Result<(), String> {
    let path = state.notes_file.clone();
    let data = serde_json::to_string_pretty(&snapshot)
        .map_err(|e| format!("Failed to serialize notes: {}", e))?;
    match tokio::task::spawn_blocking(move || devices::atomic_write(&path, data.as_bytes())).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => {
            state.metrics.persistence_errors.fetch_add(1, Ordering::Relaxed);
            log_event("error", "notes_persist_failed", &e.to_string());
            Err(format!("Failed to save notes: {}", e))
        }
        Err(e) => {
            state.metrics.persistence_errors.fetch_add(1, Ordering::Relaxed);
            log_event("error", "notes_persist_join_failed", &e.to_string());
            Err(format!("Failed to save notes: {}", e))
        }
    }
}

pub(crate) fn json_err(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({ "error": msg }))).into_response()
}

fn build_session_cookie(token: &str) -> HeaderValue {
    let cookie = format!(
        "ld_token={}; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400",
        token
    );
    HeaderValue::from_str(&cookie).unwrap_or_else(|_| HeaderValue::from_static(""))
}

fn build_clear_cookie() -> HeaderValue {
    HeaderValue::from_static("ld_token=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
}

fn build_admin_cookie(token: &str) -> HeaderValue {
    let cookie = format!(
        "ld_admin={}; Path=/; HttpOnly; SameSite=Strict",
        token
    );
    HeaderValue::from_str(&cookie).unwrap_or_else(|_| HeaderValue::from_static(""))
}

#[derive(Deserialize)]
struct IndexQuery {
    admin: Option<String>,
}

// ---------- Static frontend serving ----------
async fn serve_index(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<IndexQuery>,
) -> Response {
    if is_local_ip(&addr) {
        if let (Some(ref expected), Some(tok)) = (&state.admin_token, q.admin.as_deref()) {
            if !tok.is_empty() && ct_eq(tok, expected) {
                return (
                    StatusCode::SEE_OTHER,
                    [
                        (header::LOCATION, HeaderValue::from_static("/")),
                        (header::SET_COOKIE, build_admin_cookie(expected)),
                    ],
                    "",
                )
                    .into_response();
            }
        }
    }
    serve_static(State(state), headers, None).await
}

fn wants_html_error_page(rel: &str, headers: &HeaderMap) -> bool {
    if rel.starts_with("api/") {
        return false;
    }
    let lower = rel.to_ascii_lowercase();
    const ASSET_EXTS: &[&str] = &[
        ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".json", ".map",
        ".woff", ".woff2", ".ttf",
    ];
    if ASSET_EXTS.iter().any(|ext| lower.ends_with(ext)) {
        return false;
    }
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|a| a.contains("text/html") || a.contains("*/*"))
        .unwrap_or(true)
}

async fn serve_static(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Option<AxumPath<String>>,
) -> Response {
    let req_path = path.map(|p| p.0).unwrap_or_default();
    let trimmed = req_path.trim_start_matches('/');
    let rel = if trimmed.is_empty() {
        "index.html"
    } else {
        trimmed
    };

    // Block traversal, Windows drive-letter absolute paths (`C:/...`), and UNC paths (`//...`).
    let is_suspicious = rel.contains("..")
        || rel.contains('\\')
        || rel.contains(':')
        || rel.contains('\0')
        || req_path.starts_with("//")
        || rel.starts_with('/');
    if is_suspicious {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }

    let is_single_normal = {
        let mut comps = Path::new(rel).components();
        matches!(comps.next(), Some(Component::Normal(_))) && comps.next().is_none()
    };

    if is_single_normal && STATIC_ALLOWED_FILES.contains(&rel) {
        let disk_path = state.public_dir.join(rel);
        if let (Ok(pub_canon), Ok(disk_canon)) = (
            std::fs::canonicalize(&state.public_dir).map(strip_win_unc),
            std::fs::canonicalize(&disk_path).map(strip_win_unc),
        ) {
            if disk_canon.starts_with(&pub_canon) && disk_canon.is_file() {
                if let Ok(bytes) = fs::read(&disk_canon).await {
                    let mime = if rel == "logo.ico" {
                        "image/x-icon".to_string()
                    } else {
                        get_mime(&disk_canon)
                    };
                    return (
                        StatusCode::OK,
                        [
                            (header::CONTENT_TYPE, mime),
                            (header::CACHE_CONTROL, "no-cache".to_string()),
                        ],
                        bytes,
                    )
                        .into_response();
                }
            }
        }
    }

    match rel {
        "index.html" => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            EMBED_INDEX,
        )
            .into_response(),
        "error.html" => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            EMBED_ERROR_HTML,
        )
            .into_response(),
        "styles.css" => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
            EMBED_STYLES,
        )
            .into_response(),
        "redesign.css" => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
            EMBED_REDESIGN,
        )
            .into_response(),
        "app.js" => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            )],
            EMBED_APP,
        )
            .into_response(),
        "logo.svg" => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "image/svg+xml; charset=utf-8")],
            EMBED_LOGO_SVG,
        )
            .into_response(),
        "logo.png" => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "image/png")],
            EMBED_LOGO_PNG,
        )
            .into_response(),
        "logo.ico" => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "image/x-icon")],
            EMBED_LOGO_ICO,
        )
            .into_response(),
        _ => {
            if wants_html_error_page(rel, &headers) {
                let html = match fs::read_to_string(state.public_dir.join("error.html")).await {
                    Ok(s) => s,
                    Err(_) => EMBED_ERROR_HTML.to_string(),
                };
                (
                    StatusCode::NOT_FOUND,
                    [
                        (header::CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
                        (header::CACHE_CONTROL, "no-store".to_string()),
                    ],
                    html,
                )
                    .into_response()
            } else {
                (StatusCode::NOT_FOUND, "Not Found").into_response()
            }
        }
    }
}

// ---------- Auth, Vault Unlock, Peer Consent & Security Center endpoints ----------
async fn api_auth_status(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Json<Value> {
    let ip = client_ip_str(&addr);
    let is_local = is_admin_request(&state, &addr, &headers);
    let check = check_access(&state, &addr, &headers);
    let (pin_enabled, policy, lockout_secs, qr_paired) = {
        let mut sec = state.security.write().unwrap();
        let lock = if is_local {
            None
        } else {
            sec.lockout_remaining_secs(&ip)
        };
        let qr = sec.qr_approved_ips.contains(&ip);
        (sec.policy.pin_enabled, sec.policy.clone(), lock, qr)
    };

    let join_pin_required = !is_local && pin_enabled && !qr_paired;

    let (
        authorized,
        blocked,
        approval_required,
        me_json,
        unlocked_vaults,
        all_storage_granted,
        all_storage_pending,
    ) = match check {
        AccessCheck::Allowed(ident) => (
            true,
            false,
            false,
            Some(ident.me_json()),
            ident.sorted_unlocked(),
            ident.has_all_storage,
            ident.all_storage_pending,
        ),
        AccessCheck::Blocked => (false, true, false, None, Vec::new(), false, false),
        AccessCheck::PendingApproval(ident) => {
            let added = state
                .security
                .write()
                .unwrap()
                .register_pending(&ident.ip, &ident.name);
            if added {
                broadcast(
                    &state,
                    "security",
                    json!({ "pendingAdded": true, "ip": ident.ip, "name": ident.name }),
                );
            }
            (
                false,
                false,
                true,
                Some(ident.me_json()),
                ident.sorted_unlocked(),
                ident.has_all_storage,
                ident.all_storage_pending,
            )
        }
        AccessCheck::AuthRequired => (false, false, false, None, Vec::new(), false, false),
    };

    Json(json!({
        "authorized": authorized,
        "blocked": blocked,
        "approvalRequired": approval_required,
        "joinPinRequired": join_pin_required,
        "pinEnabled": pin_enabled,
        "qrPaired": qr_paired,
        "isLocal": is_local,
        "lockoutSeconds": lockout_secs,
        "me": me_json,
        "unlockedVaults": unlocked_vaults,
        "allStorageGranted": all_storage_granted,
        "allStoragePending": all_storage_pending,
        "policy": policy,
    }))
}

#[derive(Deserialize)]
struct RegisterReq {
    name: Option<String>,
    password: Option<String>,
    #[serde(rename = "joinPin")]
    join_pin: Option<String>,
}

async fn api_auth_register(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<RegisterReq>,
) -> Response {
    let ip = client_ip_str(&addr);
    let is_local = is_admin_request(&state, &addr, &headers);
    let default_name = detect_device_name(&addr, &headers);
    let name = body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&default_name)
        .to_string();
    let password = body.password.unwrap_or_default();
    let join_pin = body.join_pin.unwrap_or_default().trim().to_string();

    // Validate block status, rate-limit, and optional LAN Join PIN
    {
        let mut sec = state.security.write().unwrap();
        if !is_local && sec.is_blocked(&ip) {
            return json_err(StatusCode::FORBIDDEN, "This device is blocked by laptop host");
        }
        if !is_local {
            if let Some(secs) = sec.lockout_remaining_secs(&ip) {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({
                        "error": format!("Too many failed attempts. Try again in {} seconds.", secs),
                        "lockoutSeconds": secs
                    })),
                )
                    .into_response();
            }
            if let Some(wait) = sec.check_and_record_registration(&ip) {
                drop(sec);
                broadcast(&state, "security", json!({ "audit": true }));
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({
                        "error": format!("Too many device registrations from this IP. Try again in {} seconds.", wait),
                        "retryAfter": wait
                    })),
                )
                    .into_response();
            }
        }
        let needs_join_pin = !is_local && sec.policy.pin_enabled && !sec.qr_approved_ips.contains(&ip);
        if needs_join_pin && !ct_eq(&sec.pin, &join_pin) {
            let (attempts, locked_secs) = sec.record_failed_attempt(&ip);
            drop(sec);
            broadcast(&state, "security", json!({ "audit": true }));
            if let Some(secs) = locked_secs {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({
                        "error": format!("Too many wrong PINs. Locked for {} seconds.", secs),
                        "lockoutSeconds": secs
                    })),
                )
                    .into_response();
            }
            let left = security::MAX_FAILED_ATTEMPTS.saturating_sub(attempts);
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": format!("Incorrect LAN Join PIN ({} attempts left)", left),
                    "attemptsLeft": left
                })),
            )
                .into_response();
        }
    }

    let name_len = name.chars().count();
    if !(1..=40).contains(&name_len) {
        return json_err(StatusCode::BAD_REQUEST, "Device name must be 1 to 40 characters");
    }
    let pw_len = password.chars().count();
    if !(4..=64).contains(&pw_len) {
        return json_err(StatusCode::BAD_REQUEST, "Device password must be 4 to 64 characters");
    }
    let pw_for_hash = password.clone();
    let pw_hash = match tokio::task::spawn_blocking(move || devices::hash_password_argon2(&pw_for_hash)).await {
        Ok(Ok(h)) => h,
        Ok(Err(e)) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };

    let (dev, token) = {
        let mut dev_mgr = state.device_mgr.write().unwrap();
        let dev = match dev_mgr.register_device_with_hash(&name, pw_hash, &ip) {
            Ok(d) => d,
            Err(e) => return json_err(StatusCode::BAD_REQUEST, &e),
        };
        let token = dev_mgr.create_session(&dev.id, &ip);
        (dev, token)
    };

    ensure_device_dirs(&state.devices_dir, &dev.id);

    let approval_required = {
        let mut sec = state.security.write().unwrap();
        let needs_approval =
            !is_local && sec.policy.require_approval && !sec.approved_ips.contains(&ip);
        if needs_approval {
            sec.register_pending(&ip, &dev.name);
        }
        sec.log(
            "info",
            &ip,
            "device_register",
            &format!("Registered {} ({})", dev.name, dev.id),
        );
        needs_approval
    };

    broadcast(&state, "security", json!({ "audit": true }));
    broadcast(&state, "devices", get_device_stats(&state));

    let dev_json = json!({
        "id": dev.id,
        "name": dev.name,
        "role": dev.role,
        "ip": ip,
        "createdAt": dev.created_at,
    });
    let mut resp = Json(json!({
        "ok": true,
        "device": dev_json,
        "approvalRequired": approval_required,
    }))
    .into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, build_session_cookie(&token));
    resp
}

#[derive(Deserialize)]
struct LoginReq {
    #[serde(rename = "deviceId")]
    device_id: Option<String>,
    password: Option<String>,
}

async fn api_auth_login(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<LoginReq>,
) -> Response {
    let ip = client_ip_str(&addr);
    let is_local = is_admin_request(&state, &addr, &headers);
    let password = body.password.unwrap_or_default();
    let acct_key = body.device_id.as_deref().unwrap_or("_").trim().to_uppercase();

    {
        let mut sec = state.security.write().unwrap();
        if !is_local && sec.is_blocked(&ip) {
            return json_err(StatusCode::FORBIDDEN, "This device is blocked by laptop host");
        }
        if !is_local {
            if let Some(secs) = sec.lockout_remaining_secs_for(&ip, &acct_key) {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({
                        "error": format!("Too many failed attempts. Try again in {} seconds.", secs),
                        "lockoutSeconds": secs
                    })),
                )
                    .into_response();
            }
        }
    }

    let login_res = verify_login_async(&state, body.device_id.clone(), password).await;

    match login_res {
        Ok(dev) => {
            if !is_local && dev.id == ADMIN_ID {
                return json_err(
                    StatusCode::FORBIDDEN,
                    "Admin account is only accessible from the local host laptop",
                );
            }
            if dev.role != "admin" {
                ensure_device_dirs(&state.devices_dir, &dev.id);
            }
            let token = {
                let mut dev_mgr = state.device_mgr.write().unwrap();
                dev_mgr.touch_device_ip(&dev.id, &ip);
                dev_mgr.create_session(&dev.id, &ip)
            };

            let approval_required = {
                let mut sec = state.security.write().unwrap();
                sec.clear_failed_attempts_for(&ip, &acct_key);
                let needs_approval =
                    !is_local && sec.policy.require_approval && !sec.approved_ips.contains(&ip);
                if needs_approval {
                    sec.register_pending(&ip, &dev.name);
                }
                sec.log(
                    "info",
                    &ip,
                    "device_login",
                    &format!("Signed in as {} ({})", dev.name, dev.id),
                );
                needs_approval
            };

            broadcast(&state, "security", json!({ "audit": true }));
            broadcast(&state, "devices", get_device_stats(&state));

            let dev_json = json!({
                "id": dev.id,
                "name": dev.name,
                "role": dev.role,
                "ip": ip,
                "createdAt": dev.created_at,
            });
            let mut resp = Json(json!({
                "ok": true,
                "device": dev_json,
                "approvalRequired": approval_required,
            }))
            .into_response();
            resp.headers_mut()
                .insert(header::SET_COOKIE, build_session_cookie(&token));
            resp
        }
        Err(LoginErr::Ambiguous) => (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "Multiple devices match this password. Please enter your Device ID (e.g. LD-1234) too.",
                "ambiguous": true
            })),
        )
            .into_response(),
        Err(LoginErr::Invalid) => {
            if is_local {
                return json_err(StatusCode::UNAUTHORIZED, "Invalid Device ID or password");
            }
            state.metrics.auth_failures.fetch_add(1, Ordering::Relaxed);
            let (attempts, locked_secs) = state
                .security
                .write()
                .unwrap()
                .record_failed_attempt_for(&ip, &acct_key);
            let delay_ms = security::progressive_delay_ms(attempts);
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            broadcast(&state, "security", json!({ "audit": true }));
            if let Some(secs) = locked_secs {
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({
                        "error": format!("Too many failed logins. Locked for {} seconds.", secs),
                        "lockoutSeconds": secs
                    })),
                )
                    .into_response()
            } else {
                let left = security::MAX_FAILED_ATTEMPTS.saturating_sub(attempts);
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "error": format!("Invalid Device ID or password ({} attempts left)", left),
                        "attemptsLeft": left
                    })),
                )
                    .into_response()
            }
        }
    }
}

#[derive(Deserialize)]
struct UnlockVaultReq {
    #[serde(rename = "deviceId")]
    device_id: Option<String>,
    password: Option<String>,
}

async fn api_auth_unlock_vault(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<UnlockVaultReq>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let password = body.password.unwrap_or_default();

    if !caller.is_local {
        let mut sec = state.security.write().unwrap();
        if let Some(secs) = sec.lockout_remaining_secs(&caller.ip) {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({
                    "error": format!("Too many failed attempts. Try again in {} seconds.", secs),
                    "lockoutSeconds": secs
                })),
            )
                .into_response();
        }
    }

    let verify_res = verify_login_async(&state, body.device_id.clone(), password).await;

    match verify_res {
        Ok(target_dev) => {
            let unlocked_list = {
                let mut dev_mgr = state.device_mgr.write().unwrap();
                if caller.is_local {
                    dev_mgr.unlock_vault_for_admin(&target_dev.id)
                } else if let Some(ref tok) = caller.token {
                    dev_mgr
                        .unlock_vault_for_session(tok, &target_dev.id)
                        .unwrap_or_default()
                } else {
                    Vec::new()
                }
            };

            {
                let mut sec = state.security.write().unwrap();
                sec.log(
                    "info",
                    &caller.ip,
                    "vault_unlock",
                    &format!(
                        "{} unlocked vault {} ({})",
                        caller.id, target_dev.name, target_dev.id
                    ),
                );
            }
            broadcast(&state, "security", json!({ "audit": true }));

            Json(json!({
                "ok": true,
                "unlockedId": target_dev.id,
                "unlockedName": target_dev.name,
                "unlockedVaults": unlocked_list,
            }))
            .into_response()
        }
        Err(LoginErr::Ambiguous) => (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "Multiple devices share this password. Please also enter the Device ID (e.g. LD-1234).",
                "ambiguous": true
            })),
        )
            .into_response(),
        Err(LoginErr::Invalid) => {
            if caller.is_local {
                return json_err(StatusCode::UNAUTHORIZED, "Incorrect vault password");
            }
            let (attempts, locked_secs) = state
                .security
                .write()
                .unwrap()
                .record_failed_attempt(&caller.ip);
            broadcast(&state, "security", json!({ "audit": true }));
            if let Some(secs) = locked_secs {
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({
                        "error": format!("Too many wrong passwords. Locked for {} seconds.", secs),
                        "lockoutSeconds": secs
                    })),
                )
                    .into_response()
            } else {
                let left = security::MAX_FAILED_ATTEMPTS.saturating_sub(attempts);
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "error": format!("Incorrect vault password ({} attempts left)", left),
                        "attemptsLeft": left
                    })),
                )
                    .into_response()
            }
        }
    }
}

async fn api_auth_logout(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let ip = client_ip_str(&addr);
    if let Some(tok) = extract_token(&headers) {
        let revoked_dev = state.device_mgr.write().unwrap().revoke_session(&tok);
        state.security.write().unwrap().sessions.remove(&tok);
        if let Some(dev_id) = revoked_dev {
            state
                .security
                .write()
                .unwrap()
                .log("info", &ip, "logout", &format!("{} signed out", dev_id));
            broadcast(
                &state,
                "peer",
                json!({ "action": "revoked", "fromId": dev_id }),
            );
            broadcast(&state, "devices", get_device_stats(&state));
            broadcast(&state, "security", json!({ "audit": true }));
        }
    }

    let mut resp = Json(json!({ "ok": true })).into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, build_clear_cookie());
    resp
}

#[derive(Deserialize)]
struct PinVerifyReq {
    pin: Option<String>,
}

async fn api_auth_verify(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<PinVerifyReq>,
) -> Response {
    let ip = client_ip_str(&addr);
    let is_local = is_admin_request(&state, &addr, &headers);
    let dev_name = detect_device_name(&addr, &headers);
    let input = body.pin.unwrap_or_default().trim().to_string();

    let mut sec = state.security.write().unwrap();
    if !is_local && sec.is_blocked(&ip) {
        return json_err(StatusCode::FORBIDDEN, "This device is blocked by laptop host");
    }
    if let Some(secs) = sec.lockout_remaining_secs(&ip) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "error": format!("Too many failed attempts. Try again in {} seconds.", secs),
                "lockoutSeconds": secs
            })),
        )
            .into_response();
    }

    if !sec.policy.pin_enabled || ct_eq(&sec.pin, &input) {
        sec.qr_approved_ips.insert(ip.clone());
        sec.log(
            "info",
            &ip,
            "pin_verified",
            &format!("{} verified LAN Join PIN", dev_name),
        );
        drop(sec);

        let has_session = is_local
            || extract_token(&headers)
                .and_then(|t| state.device_mgr.read().unwrap().get_session(&t, &ip))
                .is_some();

        broadcast(&state, "security", json!({ "audit": true }));
        Json(json!({
            "ok": true,
            "pinVerified": true,
            "needsRegistration": !has_session,
        }))
        .into_response()
    } else {
        let (attempts, locked_secs) = sec.record_failed_attempt(&ip);
        drop(sec);
        broadcast(&state, "security", json!({ "audit": true }));
        if let Some(secs) = locked_secs {
            (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({
                    "error": format!("Too many wrong PINs. Locked for {} seconds.", secs),
                    "lockoutSeconds": secs
                })),
            )
                .into_response()
        } else {
            let left = security::MAX_FAILED_ATTEMPTS.saturating_sub(attempts);
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": format!("Incorrect PIN ({} attempts left)", left),
                    "attemptsLeft": left
                })),
            )
                .into_response()
        }
    }
}

#[derive(Deserialize)]
struct PairReq {
    token: Option<String>,
}

/// 1-Tap QR Pairing: approves the phone IP (bypassing optional Join PIN & manual approval)
/// while letting new phones immediately set their Device Name & Password to get their Unique ID.
async fn api_auth_pair(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<PairReq>,
) -> Response {
    let ip = client_ip_str(&addr);
    let is_local = is_admin_request(&state, &addr, &headers);
    let dev_name = detect_device_name(&addr, &headers);
    let provided = body.token.unwrap_or_default().trim().to_string();

    let mut sec = state.security.write().unwrap();
    if !is_local && sec.is_blocked(&ip) {
        return json_err(StatusCode::FORBIDDEN, "This device is blocked by laptop host");
    }
    if let Some(secs) = sec.lockout_remaining_secs(&ip) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": format!("Locked out for {}s", secs), "lockoutSeconds": secs })),
        )
            .into_response();
    }

    if !provided.is_empty() && ct_eq(&sec.pair_token, &provided) {
        sec.approved_ips.insert(ip.clone());
        sec.qr_approved_ips.insert(ip.clone());
        sec.pending_devices.remove(&ip);
        sec.log(
            "info",
            &ip,
            "qr_pair",
            &format!("{} paired via laptop QR code", dev_name),
        );
        drop(sec);

        let has_session = is_local
            || extract_token(&headers)
                .and_then(|t| state.device_mgr.read().unwrap().get_session(&t, &ip))
                .is_some();

        broadcast(&state, "security", json!({ "audit": true }));
        Json(json!({
            "ok": true,
            "qrPaired": true,
            "qrVerified": true,
            "needsRegistration": !has_session,
            "needsSetup": !has_session,
        }))
        .into_response()
    } else {
        sec.record_failed_attempt(&ip);
        drop(sec);
        broadcast(&state, "security", json!({ "audit": true }));
        json_err(StatusCode::UNAUTHORIZED, "Invalid or expired QR pair link")
    }
}

// ---------- Peer-to-Peer Consent Endpoints ----------
async fn api_peers(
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

    // Always include ADMIN as online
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
        "hasAvatar": !admin_dev.avatar_ext.is_empty(),
        "avatarUrl": format!("/api/profile/{}/avatar", ADMIN_ID),
    }));

    {
        let map = state.devices.read().unwrap();
        let dev_mgr = state.device_mgr.read().unwrap();
        for d in map.values() {
            if d.id != ADMIN_ID && !dev_mgr.exists(&d.id) {
                continue;
            }
            if seen_ids.insert(d.id.clone()) {
                let reg = dev_mgr.get_device(&d.id);
                let (bio, device_model, has_avatar, disp_name) = match reg {
                    Some(r) => (r.bio, r.device_model, !r.avatar_ext.is_empty(), r.name),
                    None => (String::new(), String::new(), false, d.name.clone()),
                };
                online.push(json!({
                    "id": d.id,
                    "name": disp_name,
                    "role": d.role,
                    "ip": if caller.is_local || d.id == caller.id { d.ip.as_str() } else { "" },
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
            let is_on = seen_ids.contains(&d.id);
            let show_ip = caller.is_local || d.id == caller.id;
            json!({
                "id": d.id,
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
struct PeerRequestBody {
    #[serde(rename = "targetId")]
    target_id: String,
}

async fn api_peer_request(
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
        &format!("{} ({}) requested sharing with {}", caller.name, caller.id, target_id),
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
struct PeerRespondBody {
    #[serde(rename = "fromId")]
    from_id: String,
    accept: bool,
}

async fn api_peer_respond(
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
        &format!("{} ({}) {} peer request from {}", caller.name, caller.id, action, from_id),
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
struct PeerRevokeBody {
    #[serde(rename = "peerId")]
    peer_id: String,
}

async fn api_peer_revoke(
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
        &format!("{} ({}) ended peer sharing with {}", caller.name, caller.id, peer_id),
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
async fn api_storage_request_all(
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

    let status = state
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
struct GrantAllStorageReq {
    #[serde(rename = "deviceId")]
    device_id: String,
    grant: bool,
}

async fn api_storage_grant_all(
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

async fn api_admin_dashboard(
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
                let from_ok = l.from_id == "ALL" || l.from_id == "Shared" || valid_ids.contains(&l.from_id);
                let to_ok = l.to_id == "ALL" || l.to_id == "Shared" || l.to_id == "Personal" || valid_ids.contains(&l.to_id);
                from_ok && to_ok
            })
            .collect();
        let sessions: Vec<Value> = active_pairs
            .iter()
            .filter(|(a_id, b_id)| valid_ids.contains(a_id) && valid_ids.contains(b_id))
            .map(|(a_id, b_id)| {
                let a_name = name_map
                    .get(a_id)
                    .cloned()
                    .unwrap_or_else(|| a_id.clone());
                let b_name = name_map
                    .get(b_id)
                    .cloned()
                    .unwrap_or_else(|| b_id.clone());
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
        .filter(|(viewer_id, vault_id)| valid_ids.contains(viewer_id) && valid_ids.contains(vault_id))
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
struct AdminTerminatePeerReq {
    #[serde(rename = "aId")]
    a_id: String,
    #[serde(rename = "bId")]
    b_id: String,
}

#[derive(Deserialize)]
struct AdminDeleteUserReq {
    #[serde(rename = "deviceId")]
    device_id: String,
}

async fn api_admin_delete_user(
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
        return json_err(StatusCode::BAD_REQUEST, "Cannot delete the ADMIN host account");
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
    broadcast(&state, "peer", json!({ "action": "revoked", "fromId": dev_id }));
    broadcast(&state, "contact", json!({}));
    broadcast(&state, "security", json!({ "audit": true }));

    Json(json!({ "ok": true, "deletedId": dev_id })).into_response()
}

async fn api_admin_terminate_peer(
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
        &format!("Admin terminated peer session between {} and {}", a_id, b_id),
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
async fn api_security_overview(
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
struct PolicyUpdateReq {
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

async fn api_security_policy(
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
        } else if !(4..=64).contains(&pw_len) {
            return json_err(
                StatusCode::BAD_REQUEST,
                "Admin password must be 4 to 64 characters",
            );
        } else {
            let pw_clone = ap.clone();
            match tokio::task::spawn_blocking(move || devices::hash_password_argon2(&pw_clone)).await
            {
                Ok(Ok(h)) => Some(h),
                Ok(Err(e)) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e),
                Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            }
        };
        if let Err(e) = state
            .device_mgr
            .write()
            .unwrap()
            .set_admin_password_hash(new_hash)
        {
            return json_err(StatusCode::BAD_REQUEST, &e);
        }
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
struct DeviceActionReq {
    action: String,
    ip: String,
}

async fn api_security_device(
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
        return json_err(StatusCode::BAD_REQUEST, "Cannot perform action on host localhost");
    }

    let mut revoked_ids = Vec::new();
    {
        let mut sec = state.security.write().unwrap();
        match body.action.as_str() {
            "approve" => sec.approve_ip(&ip),
            "kick" => {
                sec.kick_ip(&ip);
                drop(sec);
                revoked_ids = state.device_mgr.write().unwrap().revoke_sessions_for_ip(&ip);
            }
            "block" => {
                sec.block_ip(&ip);
                drop(sec);
                revoked_ids = state.device_mgr.write().unwrap().revoke_sessions_for_ip(&ip);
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

    broadcast(&state, "security", json!({ "deviceAction": body.action, "ip": ip }));
    Json(json!({ "ok": true })).into_response()
}

// Legacy /api/security/pin compatibility
#[derive(Deserialize)]
struct LegacyPinReq {
    enabled: Option<bool>,
    pin: Option<String>,
}

async fn api_security_pin_legacy(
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
            pin: if body.enabled == Some(false) { None } else { body.pin },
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
async fn api_info(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let ifaces = net::get_lan_interfaces(state.port);
    let primary_ip = ifaces
        .first()
        .map(|i| i.ip.clone())
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let primary_url = format!("http://{}:{}", primary_ip, state.port);
    let local_url = format!("http://localhost:{}", state.port);
    let stats = get_cached_stats(&state).await;
    let disk_free = net::get_disk_free_bytes(&state.shared_dir);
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
            if is_local { Some(sec.pin.clone()) } else { None },
            p_url,
            if is_local { sec.pending_devices.len() } else { 0 },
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
        "hostname": net::get_hostname(),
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
        "devices": get_device_stats(&state),
        "primaryIp": primary_ip,
        "primaryUrl": primary_url,
        "localUrl": local_url,
        "port": state.port,
        "interfaces": ifaces,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct QrQuery {
    url: Option<String>,
}

async fn api_qr(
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
            let ifaces = net::get_lan_interfaces(state.port);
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
struct PathBody {
    path: Option<String>,
}

async fn api_open_folder(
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
struct DeviceGuard {
    state: AppState,
    id: u64,
}

impl Drop for DeviceGuard {
    fn drop(&mut self) {
        self.state.devices.write().unwrap().remove(&self.id);
        let stats = get_device_stats(&self.state);
        broadcast(&self.state, "devices", stats);
    }
}

async fn api_events(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let id = state.next_client_id.fetch_add(1, Ordering::Relaxed);
    let viewer_id = caller.id.to_uppercase();
    let viewer_is_admin = caller.is_local || viewer_id == ADMIN_ID;
    let dev = ConnectedDevice {
        id: caller.id,
        ip: caller.ip,
        name: caller.name,
        role: caller.role,
        is_local: caller.is_local,
        online: true,
    };
    state.devices.write().unwrap().insert(id, dev);
    let stats = get_device_stats(&state);
    broadcast(&state, "devices", stats.clone());

    let rx = state.sse_tx.subscribe();
    let guard = DeviceGuard {
        state: state.clone(),
        id,
    };

    let stream = async_stream::stream(state.clone(), rx, guard, stats, viewer_id, viewer_is_admin);
    Sse::new(stream)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(20))
                .text("ping"),
        )
        .into_response()
}

mod async_stream {
    use super::{broadcast, filter_sse_event, AppState, DeviceGuard, Event, Infallible, Value};
    use futures_util::Stream;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    pub fn stream(
        state: AppState,
        mut rx: broadcast::Receiver<(String, String)>,
        guard: DeviceGuard,
        initial_devices: Value,
        viewer_id: String,
        viewer_is_admin: bool,
    ) -> impl Stream<Item = Result<Event, Infallible>> {
        let (tx, mrx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(32);
        tokio::spawn(async move {
            let _keep_alive_guard = guard;
            let _ = tx
                .send(Ok(Event::default()
                    .event("devices")
                    .data(initial_devices.to_string())))
                .await;
            loop {
                match rx.recv().await {
                    Ok((ev, data)) => {
                        let viewer_all_storage = viewer_is_admin
                            || state
                                .device_mgr
                                .read()
                                .unwrap()
                                .has_all_storage_grant(&viewer_id);
                        let filtered = filter_sse_event(
                            &ev,
                            &data,
                            &viewer_id,
                            viewer_is_admin,
                            viewer_all_storage,
                        );
                        if tx
                            .send(Ok(Event::default().event(ev).data(filtered)))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });

        struct ReceiverStream(tokio::sync::mpsc::Receiver<Result<Event, Infallible>>);
        impl Stream for ReceiverStream {
            type Item = Result<Event, Infallible>;
            fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
                self.0.poll_recv(cx)
            }
        }
        ReceiverStream(mrx)
    }
}

// ---------- File Listing (Scopes, Vaults, Personal, All-Storage & Categories) ----------
#[derive(Deserialize)]
struct DirQuery {
    scope: Option<String>,
    section: Option<String>,
    #[serde(rename = "vaultId")]
    vault_id: Option<String>,
    #[serde(rename = "ownerFilter")]
    owner_filter: Option<String>,
    #[serde(rename = "sectionFilter")]
    section_filter: Option<String>,
    category: Option<String>,
    dir: Option<String>,
}

fn attach_file_refs(exchange: &ExchangeTracker, items: &mut [Value]) {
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

fn collect_all_section_files_sync(root: &Path, section_name: &str) -> Vec<Value> {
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

fn collect_multi_roots_sync(roots: Vec<(PathBuf, String)>) -> Vec<Value> {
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

async fn api_list_files(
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
        .or_else(|| q.section.as_deref().map(str::trim).filter(|s| !s.is_empty()))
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
        .unwrap_or_else(|_| {
            (
                0,
                0,
                0,
                HashMap::new(),
                HashMap::new(),
                HashMap::new(),
            )
        })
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
            let want_owner = |id: &str| {
                owner_f.eq_ignore_ascii_case("all") || owner_f.eq_ignore_ascii_case(id)
            };
            let want_sec = |sec: &str| {
                sec_f.eq_ignore_ascii_case("all") || sec_f.eq_ignore_ascii_case(sec)
            };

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
            let want_sec = |sec: &str| {
                sec_f.eq_ignore_ascii_case("all") || sec_f.eq_ignore_ascii_case(sec)
            };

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

    let (sec_root, sec_prefix, eff_scope, eff_vault_id): (
        PathBuf,
        String,
        String,
        Option<String>,
    ) = match scope_raw.as_str() {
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
                return json_err(StatusCode::BAD_REQUEST, "vaultId is required for vault scope");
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
struct UploadQuery {
    target: Option<String>,
    section: Option<String>,
    dir: Option<String>,
    name: Option<String>,
    relpath: Option<String>,
}

async fn api_upload_direct(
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

    if let Err((status, msg)) = state.upload_tracker.write().unwrap().try_reserve(&caller.id, 0) {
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
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Could not finalize upload");
    }
    upload_guard.finished = true;
    drop(upload_guard);
    state.metrics.uploads_completed.fetch_add(1, Ordering::Relaxed);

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
            state.metrics.persistence_errors.fetch_add(1, Ordering::Relaxed);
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
    Json(json!({ "ok": true, "name": final_name, "path": rel_out, "size": written })).into_response()
}

// ---------- Turbo Parallel Chunked Upload ----------
#[derive(Deserialize)]
struct ChunkInitReq {
    target: Option<String>,
    section: Option<String>,
    dir: Option<String>,
    name: Option<String>,
    relpath: Option<String>,
    size: Option<u64>,
}

async fn api_upload_init(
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
struct ChunkQuery {
    id: String,
    offset: u64,
}

#[cfg(windows)]
fn write_all_at(file: &std::fs::File, mut data: &[u8], mut offset: u64) -> std::io::Result<()> {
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
fn write_all_at(file: &std::fs::File, mut data: &[u8], mut offset: u64) -> std::io::Result<()> {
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

async fn api_upload_chunk(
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
    let session = {
        state
            .chunked_uploads
            .read()
            .unwrap()
            .get(&q.id)
            .cloned()
    };
    let Some(session) = session else {
        return json_err(StatusCode::NOT_FOUND, "Invalid upload session");
    };
    if !caller.is_local && session.from_id != caller.id {
        return json_err(StatusCode::FORBIDDEN, "Upload session belongs to another device");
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
            let res = tokio::task::spawn_blocking(move || write_all_at(&sess.file, &to_write, pos))
                .await;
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
struct UploadIdReq {
    #[serde(rename = "uploadId")]
    upload_id: String,
}

async fn api_upload_complete(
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
            return json_err(StatusCode::FORBIDDEN, "Upload session belongs to another device");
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
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Could not finalize upload");
    }
    state.metrics.uploads_completed.fetch_add(1, Ordering::Relaxed);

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
            state.metrics.persistence_errors.fetch_add(1, Ordering::Relaxed);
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

async fn api_upload_abort(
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
                return json_err(StatusCode::FORBIDDEN, "Upload session belongs to another device");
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

// ---------- Download / Preview with HTTP Range 206 ----------
#[derive(Deserialize)]
struct PathQuery {
    path: Option<String>,
}

fn collect_zip_entries_sync(abs: &Path, prefix: &str, out: &mut Vec<ZipEntry>) {
    let Ok(meta) = std::fs::metadata(abs) else {
        return;
    };
    if meta.is_file() {
        out.push(ZipEntry {
            abs_path: abs.to_path_buf(),
            zip_name: prefix.to_string(),
            mtime: meta.modified().unwrap_or(SystemTime::now()),
            size: meta.len(),
        });
    } else if meta.is_dir() {
        if let Ok(entries) = std::fs::read_dir(abs) {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if name.ends_with(".ldpart") {
                    continue;
                }
                let child_prefix = if prefix.is_empty() {
                    name
                } else {
                    format!("{}/{}", prefix, name)
                };
                collect_zip_entries_sync(&e.path(), &child_prefix, out);
            }
        }
    }
}

async fn serve_file_range(abs: &Path, headers: &HeaderMap, inline: bool) -> Response {
    let Ok(meta) = fs::metadata(abs).await else {
        return json_err(StatusCode::NOT_FOUND, "File not found");
    };
    if !meta.is_file() {
        return json_err(StatusCode::NOT_FOUND, "Not a file");
    }
    let total = meta.len();
    let mime = get_mime(abs);
    let fname = abs
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let disp = encode_content_disposition(fname, inline);

    let Ok(mut file) = fs::File::open(abs).await else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Cannot open file");
    };

    if let Some(range_hdr) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        if let Some(spec) = range_hdr.strip_prefix("bytes=") {
            if let Some((start_s, end_s)) = spec.split_once('-') {
                let (start, end) = if start_s.is_empty() {
                    let suffix: u64 = end_s.parse().unwrap_or(0);
                    (total.saturating_sub(suffix), total.saturating_sub(1))
                } else {
                    let s: u64 = start_s.parse().unwrap_or(0);
                    let e: u64 = if end_s.is_empty() {
                        total.saturating_sub(1)
                    } else {
                        end_s
                            .parse()
                            .unwrap_or(total.saturating_sub(1))
                            .min(total.saturating_sub(1))
                    };
                    (s, e)
                };

                if start > end || start >= total {
                    return (
                        StatusCode::RANGE_NOT_SATISFIABLE,
                        [(header::CONTENT_RANGE, format!("bytes */{}", total))],
                    )
                        .into_response();
                }

                let len = end - start + 1;
                if file.seek(std::io::SeekFrom::Start(start)).await.is_err() {
                    return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Seek failed");
                }
                let limited = file.take(len);
                let stream = ReaderStream::with_capacity(limited, 512 * 1024);
                return (
                    StatusCode::PARTIAL_CONTENT,
                    [
                        (header::CONTENT_TYPE, mime),
                        (header::ACCEPT_RANGES, "bytes".into()),
                        (header::CONTENT_DISPOSITION, disp),
                        (
                            header::CONTENT_RANGE,
                            format!("bytes {}-{}/{}", start, end, total),
                        ),
                        (header::CONTENT_LENGTH, len.to_string()),
                        (header::CACHE_CONTROL, "no-cache".into()),
                    ],
                    Body::from_stream(stream),
                )
                    .into_response();
            }
        }
    }

    let stream = ReaderStream::with_capacity(file, 1024 * 1024);
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, mime),
            (header::ACCEPT_RANGES, "bytes".into()),
            (header::CONTENT_DISPOSITION, disp),
            (header::CONTENT_LENGTH, total.to_string()),
            (header::CACHE_CONTROL, "no-cache".into()),
        ],
        Body::from_stream(stream),
    )
        .into_response()
}

async fn api_download(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<PathQuery>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let rel = q.path.unwrap_or_default();
    let resolved = match resolve_scoped_path(&state, &rel) {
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

    if abs.is_dir() {
        let folder_name = abs
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("folder")
            .to_string();
        let abs_clone = abs.clone();
        let prefix = folder_name.clone();
        let entries = tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            collect_zip_entries_sync(&abs_clone, &prefix, &mut out);
            out
        })
        .await
        .unwrap_or_default();

        if let Err(msg) = validate_zip32_limits(&entries) {
            return json_err(StatusCode::PAYLOAD_TOO_LARGE, &msg);
        }

        let rx = spawn_zip_stream(entries);
        let stream = receiver_to_stream(rx);
        let disp = encode_content_disposition(&format!("{}.zip", folder_name), false);
        return (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/zip".to_string()),
                (header::CONTENT_DISPOSITION, disp),
                (header::CACHE_CONTROL, "no-store".to_string()),
            ],
            Body::from_stream(stream),
        )
            .into_response();
    }

    serve_file_range(&abs, &headers, false).await
}

async fn api_preview(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<PathQuery>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let rel = q.path.unwrap_or_default();
    let resolved = match resolve_scoped_path(&state, &rel) {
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
    serve_file_range(&resolved.abs_path, &headers, true).await
}

#[derive(Deserialize)]
struct PathsReq {
    paths: Option<Vec<String>>,
    path: Option<String>,
}

fn receiver_to_stream(
    rx: tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>,
) -> impl futures_util::Stream<Item = Result<Bytes, std::io::Error>> {
    struct ChanStream(tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>);
    impl futures_util::Stream for ChanStream {
        type Item = Result<Bytes, std::io::Error>;
        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            self.0.poll_recv(cx)
        }
    }
    ChanStream(rx)
}

async fn api_zip_download(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<PathsReq>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let paths = body.paths.unwrap_or_default();
    if paths.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "No files selected");
    }

    let mut allowed_abs = Vec::new();
    for p in paths {
        if let Ok(resolved) = resolve_scoped_path(&state, &p) {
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
            allowed_abs.push(resolved.abs_path);
        }
    }

    let entries = tokio::task::spawn_blocking(move || {
        let mut out = Vec::new();
        for abs in allowed_abs {
            let base = abs
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("item")
                .to_string();
            collect_zip_entries_sync(&abs, &base, &mut out);
        }
        out
    })
    .await
    .unwrap_or_default();

    if entries.is_empty() {
        return json_err(StatusCode::NOT_FOUND, "No valid files found");
    }
    if let Err(msg) = validate_zip32_limits(&entries) {
        return json_err(StatusCode::PAYLOAD_TOO_LARGE, &msg);
    }

    let rx = spawn_zip_stream(entries);
    let stream = receiver_to_stream(rx);
    let stamp = chrono::Local::now().format("%Y-%m-%d-%H-%M");
    let disp = encode_content_disposition(&format!("LocalDrop-{}.zip", stamp), false);
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/zip".to_string()),
            (header::CONTENT_DISPOSITION, disp),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        Body::from_stream(stream),
    )
        .into_response()
}

// ---------- Folder Create, Rename, Delete ----------
#[derive(Deserialize)]
struct CreateFolderReq {
    dir: Option<String>,
    name: Option<String>,
}

async fn api_create_folder(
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
    broadcast(&state, "files", json!({ "action": "mkdir", "path": rel_out }));
    Json(json!({ "ok": true, "name": folder })).into_response()
}

#[derive(Deserialize)]
struct RenameReq {
    path: Option<String>,
    #[serde(rename = "newName")]
    new_name: Option<String>,
}

async fn api_rename(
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
        return json_err(StatusCode::BAD_REQUEST, "Cannot rename default category folders");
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
        state.metrics.persistence_errors.fetch_add(1, Ordering::Relaxed);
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

async fn api_delete(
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
                state.metrics.persistence_errors.fetch_add(1, Ordering::Relaxed);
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
    broadcast(&state, "files", json!({ "action": "delete", "count": deleted }));
    Json(json!({ "ok": true, "deleted": deleted })).into_response()
}

// ---------- Shared Clipboard / Notes ----------
async fn api_get_notes(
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
struct NoteReq {
    text: Option<String>,
}

async fn api_add_note(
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

async fn api_delete_note(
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

#[tokio::main]
async fn main() {
    let base_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let received_dir = std::env::var("RECEIVED_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| base_dir.join("Received"));
    let shared_dir = std::env::var("SHARED_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| base_dir.join("Shared"));
    let personal_dir = std::env::var("PERSONAL_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| base_dir.join("Personal"));
    let devices_dir = std::env::var("DEVICES_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| base_dir.join("Devices"));
    let public_dir = base_dir.join("public");
    let notes_file = base_dir.join(".localdrop_notes.json");
    let devices_file = base_dir.join(".localdrop_devices.json");
    let file_meta_file = base_dir.join(".localdrop_file_meta.json");
    let exchanges_file = base_dir.join(".localdrop_exchanges.json");
    let profile_dir = base_dir.join("Profile");
    let _ = std::fs::create_dir_all(&profile_dir);
    let profile_dir = std::fs::canonicalize(&profile_dir)
        .map(strip_win_unc)
        .unwrap_or(profile_dir);
    let contacts_file = base_dir.join(".localdrop_contacts.json");
    let messages_file = base_dir.join(".localdrop_messages.jsonl");
    let messaging_store = messaging::MessagingStore::load(contacts_file, messages_file);

    ensure_category_dirs(&received_dir);
    ensure_category_dirs(&shared_dir);
    ensure_category_dirs(&personal_dir);
    let _ = std::fs::create_dir_all(&devices_dir);
    let received_dir = std::fs::canonicalize(&received_dir)
        .map(strip_win_unc)
        .unwrap_or(received_dir);
    let shared_dir = std::fs::canonicalize(&shared_dir)
        .map(strip_win_unc)
        .unwrap_or(shared_dir);
    let personal_dir = std::fs::canonicalize(&personal_dir)
        .map(strip_win_unc)
        .unwrap_or(personal_dir);
    let devices_dir = std::fs::canonicalize(&devices_dir)
        .map(strip_win_unc)
        .unwrap_or(devices_dir);

    let admin_default_name = format!("{} (Laptop)", net::get_hostname());
    let device_mgr = DeviceManager::load(devices_file, admin_default_name);
    for dev_id in device_mgr.registered_device_ids() {
        ensure_device_dirs(&devices_dir, &dev_id);
    }

    let exchange_tracker = ExchangeTracker::load(file_meta_file, exchanges_file);

    let initial_notes: Vec<NoteItem> = std::fs::read_to_string(&notes_file)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let initial_pin_env = std::env::var("LOCALDROP_PIN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let security_mgr = SecurityManager::new(initial_pin_env);
    let startup_pin = security_mgr.pin.clone();
    let startup_pin_on = security_mgr.policy.pin_enabled;

    let default_port: u16 = std::env::var("PORT")
        .ok()
        .or_else(|| std::env::args().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(8080);

    let mut listener_opt = None;
    let mut active_port = default_port;
    for attempt in 0..10u16 {
        let try_port = default_port.saturating_add(attempt);
        match TcpListener::bind(("0.0.0.0", try_port)).await {
            Ok(l) => {
                active_port = try_port;
                listener_opt = Some(l);
                break;
            }
            Err(_) => {
                println!("Port {} is busy, trying {}...", try_port, try_port + 1);
            }
        }
    }
    let listener = listener_opt.expect("Failed to bind any port starting from default port");

    let (sse_tx, _) = broadcast::channel::<(String, String)>(256);

    let admin_token: Option<String> = std::env::var("LOCALDROP_ADMIN_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| s.len() >= 16);

    let allowed_hosts: Vec<String> = std::env::var("LOCALDROP_ALLOWED_HOSTS")
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let cleaned_parts = cleanup_orphaned_part_files(&[
        received_dir.clone(),
        shared_dir.clone(),
        personal_dir.clone(),
        devices_dir.clone(),
    ]);
    if cleaned_parts > 0 {
        log_event(
            "info",
            "startup_orphan_cleanup",
            &format!("Removed {} orphaned .ldpart file(s)", cleaned_parts),
        );
    }

    let upload_idle_secs: u64 = std::env::var("LOCALDROP_UPLOAD_IDLE_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&v| v >= 30)
        .unwrap_or(DEFAULT_UPLOAD_IDLE_SECS);
    let upload_idle_timeout = Duration::from_secs(upload_idle_secs);

    let state = AppState {
        received_dir: received_dir.clone(),
        shared_dir: shared_dir.clone(),
        personal_dir: personal_dir.clone(),
        devices_dir: devices_dir.clone(),
        public_dir,
        notes_file,
        profile_dir: profile_dir.clone(),
        port: active_port,
        admin_token: admin_token.clone(),
        allowed_hosts,
        sse_tx,
        security: Arc::new(RwLock::new(security_mgr)),
        device_mgr: Arc::new(RwLock::new(device_mgr)),
        exchange: Arc::new(RwLock::new(exchange_tracker)),
        messaging: Arc::new(RwLock::new(messaging_store)),
        notes: Arc::new(RwLock::new(initial_notes)),
        devices: Arc::new(RwLock::new(HashMap::new())),
        next_client_id: Arc::new(AtomicU64::new(1)),
        chunked_uploads: Arc::new(RwLock::new(HashMap::new())),
        upload_tracker: Arc::new(RwLock::new(ActiveUploadTracker::default())),
        metrics: Arc::new(Metrics::default()),
        stats_cache: Arc::new(RwLock::new(None)),
    };

    // Supervised background janitor for abandoned chunked uploads
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let cleanup_map = state.chunked_uploads.clone();
    let cleanup_tracker = state.upload_tracker.clone();
    let janitor_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(300));
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    let mut expired: Vec<(PathBuf, String, u64)> = Vec::new();
                    {
                        let mut map = cleanup_map.write().unwrap();
                        map.retain(|_, sess| {
                            let idle = sess.last_active.read().unwrap().elapsed();
                            if idle > upload_idle_timeout {
                                expired.push((sess.temp_path.clone(), sess.from_id.clone(), sess.total_size));
                                false
                            } else {
                                true
                            }
                        });
                    }
                    for (p, dev_id, sz) in expired {
                        cleanup_tracker.write().unwrap().release(&dev_id, sz);
                        let _ = fs::remove_file(p).await;
                    }
                }
                _ = shutdown_rx.changed() => {
                    let remaining: Vec<(PathBuf, String, u64)> = {
                        let mut map = cleanup_map.write().unwrap();
                        map.drain()
                            .map(|(_, sess)| (sess.temp_path.clone(), sess.from_id.clone(), sess.total_size))
                            .collect()
                    };
                    for (p, dev_id, sz) in remaining {
                        cleanup_tracker.write().unwrap().release(&dev_id, sz);
                        let _ = fs::remove_file(p).await;
                    }
                    break;
                }
            }
        }
    });

    let app = Router::new()
        .route("/", get(serve_index))
        .route("/api/auth/status", get(api_auth_status))
        .route("/api/auth/register", post(api_auth_register))
        .route("/api/auth/login", post(api_auth_login))
        .route("/api/auth/unlock-vault", post(api_auth_unlock_vault))
        .route("/api/auth/logout", post(api_auth_logout))
        .route("/api/auth/verify", post(api_auth_verify))
        .route("/api/auth/pair", post(api_auth_pair))
        .route("/api/peers", get(api_peers))
        .route("/api/peer/request", post(api_peer_request))
        .route("/api/peer/respond", post(api_peer_respond))
        .route("/api/peer/revoke", post(api_peer_revoke))
        .route("/api/storage/request-all", post(api_storage_request_all))
        .route("/api/storage/grant-all", post(api_storage_grant_all))
        .route("/api/admin/dashboard", get(api_admin_dashboard))
        .route("/api/admin/terminate-peer", post(api_admin_terminate_peer))
        .route("/api/admin/delete-user", post(api_admin_delete_user))
        .route("/api/security/pin", post(api_security_pin_legacy))
        .route("/api/security/overview", get(api_security_overview))
        .route("/api/security/policy", post(api_security_policy))
        .route("/api/security/device", post(api_security_device))
        .route("/api/info", get(api_info))
        .route("/api/qr", get(api_qr))
        .route("/api/open-folder", post(api_open_folder))
        .route("/api/events", get(api_events))
        .route("/api/files", get(api_list_files))
        .route("/api/files/download", get(api_download))
        .route("/api/files/preview", get(api_preview))
        .route("/api/files/zip", post(api_zip_download))
        .route("/api/files/rename", post(api_rename))
        .route("/api/files/delete", post(api_delete))
        .route("/api/folders", post(api_create_folder))
        .route("/api/upload", post(api_upload_direct))
        .route("/api/upload/init", post(api_upload_init))
        .route("/api/upload/chunk", post(api_upload_chunk))
        .route("/api/upload/complete", post(api_upload_complete))
        .route("/api/upload/abort", post(api_upload_abort))
        .route("/api/notes", get(api_get_notes).post(api_add_note))
        .route("/api/notes/{id}", delete(api_delete_note))
        .merge(profile::router())
        .merge(messaging::router())
        .route("/{*path}", get(|st, h, p| serve_static(st, h, Some(p))))
        .layer(DefaultBodyLimit::disable())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_middleware,
        ))
        .with_state(state);

    let ifaces = net::get_lan_interfaces(active_port);
    let primary_url = ifaces
        .first()
        .map(|i| i.url.clone())
        .unwrap_or_else(|| format!("http://127.0.0.1:{}", active_port));

    println!();
    println!("===============================================================");
    println!("   LocalDrop [RUST TURBO + MULTI-DEVICE VAULTS] — Live!");
    println!("===============================================================");
    if let Some(ref tok) = admin_token {
        println!(
            "   Laptop URL : http://localhost:{}/?admin={}   (Admin Token Mode ON)",
            active_port, tok
        );
    } else {
        println!(
            "   Laptop URL : http://localhost:{}   (Direct Localhost = Admin Only)",
            active_port
        );
    }
    println!("   Mobile URL : {}   <-- Open on Phone!", primary_url);
    if startup_pin_on {
        println!(
            "   Join PIN   : {}   (Optional LAN Join PIN ON; or scan QR)",
            startup_pin
        );
    } else {
        println!("   Join PIN   : OPTIONAL (Per-Device Passwords & Peer Consent Active)");
    }
    println!("   Safety     : Per-Device Vaults | Peer Consent | Delete Protection ON");
    println!(
        "   Received   : {} (Admin Inbox, auto-categorized)",
        received_dir.display()
    );
    println!(
        "   Shared     : {} (Admin Shared, auto-categorized)",
        shared_dir.display()
    );
    println!(
        "   Personal   : {} (Admin Personal, auto-categorized)",
        personal_dir.display()
    );
    println!(
        "   Devices    : {} (Per-Device Private Vaults)",
        devices_dir.display()
    );
    println!("===============================================================");
    println!("   Keep this window open while sharing files. Press Ctrl+C to stop.");
    println!();

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let _ = tokio::signal::ctrl_c().await;
        log_event("info", "shutdown", "Graceful shutdown initiated");
        let _ = shutdown_tx.send(true);
    })
    .await
    .expect("Server error");

    let _ = janitor_handle.await;
    log_event("info", "shutdown_complete", "All supervised tasks stopped");
}

#[cfg(test)]
mod security_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn make_test_state(tmp: &Path) -> AppState {
        let _ = std::fs::create_dir_all(tmp.join("Received"));
        let _ = std::fs::create_dir_all(tmp.join("Shared"));
        let _ = std::fs::create_dir_all(tmp.join("Personal"));
        let _ = std::fs::create_dir_all(tmp.join("Devices"));
        let _ = std::fs::create_dir_all(tmp.join("Profile"));
        let (sse_tx, _) = broadcast::channel(16);
        AppState {
            received_dir: tmp.join("Received"),
            shared_dir: tmp.join("Shared"),
            personal_dir: tmp.join("Personal"),
            devices_dir: tmp.join("Devices"),
            public_dir: tmp.join("public"),
            notes_file: tmp.join(".localdrop_notes.json"),
            profile_dir: tmp.join("Profile"),
            port: 8080,
            admin_token: None,
            allowed_hosts: vec!["localdrop.lan".to_string()],
            sse_tx,
            security: Arc::new(RwLock::new(SecurityManager::new(None))),
            device_mgr: Arc::new(RwLock::new(DeviceManager::load(
                tmp.join(".localdrop_devices.json"),
                "TestHost".to_string(),
            ))),
            exchange: Arc::new(RwLock::new(ExchangeTracker::load(
                tmp.join(".localdrop_file_meta.json"),
                tmp.join(".localdrop_exchanges.json"),
            ))),
            messaging: Arc::new(RwLock::new(messaging::MessagingStore::load(
                tmp.join(".localdrop_contacts.json"),
                tmp.join(".localdrop_messages.jsonl"),
            ))),
            notes: Arc::new(RwLock::new(Vec::new())),
            devices: Arc::new(RwLock::new(HashMap::new())),
            next_client_id: Arc::new(AtomicU64::new(1)),
            chunked_uploads: Arc::new(RwLock::new(HashMap::new())),
            upload_tracker: Arc::new(RwLock::new(ActiveUploadTracker::default())),
            metrics: Arc::new(Metrics::default()),
            stats_cache: Arc::new(RwLock::new(None)),
        }
    }

    fn temp_test_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "localdrop_test_{}_{}_{}",
            label,
            std::process::id(),
            random_hex(4)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn bug01_local_only_admin_and_optional_token() {
        let tmp = temp_test_dir("bug01");
        let mut state = make_test_state(&tmp);
        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 55555);
        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 55555);

        // Default mode: direct localhost is auto-Admin, remote IP is never Admin.
        let empty = HeaderMap::new();
        assert!(is_admin_request(&state, &loopback, &empty));
        assert!(!is_admin_request(&state, &remote, &empty));

        // Reverse-proxy headers on loopback must NOT get Admin.
        for hdr in ["x-forwarded-for", "forwarded", "x-real-ip", "cf-connecting-ip"] {
            let mut proxied = HeaderMap::new();
            proxied.insert(hdr, HeaderValue::from_static("203.0.113.5"));
            assert!(!is_admin_request(&state, &loopback, &proxied));
        }

        // Optional LOCALDROP_ADMIN_TOKEN mode: requires matching ld_admin cookie too.
        let tok = "test_admin_token_0123456789abcdef".to_string();
        state.admin_token = Some(tok.clone());
        assert!(!is_admin_request(&state, &loopback, &empty));

        let mut wrong_cookie = HeaderMap::new();
        wrong_cookie.insert(
            header::COOKIE,
            HeaderValue::from_static("ld_admin=wrong_token_value"),
        );
        assert!(!is_admin_request(&state, &loopback, &wrong_cookie));

        let mut valid_cookie = HeaderMap::new();
        valid_cookie.insert(header::COOKIE, build_admin_cookie(&tok));
        assert!(is_admin_request(&state, &loopback, &valid_cookie));
        assert!(!is_admin_request(&state, &remote, &valid_cookie));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn bug02_host_allowlist_blocks_dns_rebinding() {
        let extra = vec!["my-pc.local".to_string()];
        assert!(host_allowed("localhost", &extra));
        assert!(host_allowed("localhost:8080", &extra));
        assert!(host_allowed("127.0.0.1:8080", &extra));
        assert!(host_allowed("192.168.1.15:8080", &extra));
        assert!(host_allowed("[::1]:8080", &extra));
        assert!(host_allowed("my-pc.local:8080", &extra));
        assert!(!host_allowed("", &extra));
        assert!(!host_allowed("evil.com:8080", &extra));
        assert!(!host_allowed("localhost.evil.com", &extra));
    }

    #[test]
    fn bug03_lockout_persists_until_expiry() {
        let mut sec = SecurityManager::new(None);
        let ip = "192.168.1.99";
        for i in 1..security::MAX_FAILED_ATTEMPTS {
            let (cnt, locked) = sec.record_failed_attempt(ip);
            assert_eq!(cnt, i);
            assert!(locked.is_none());
        }
        let (cnt, locked) = sec.record_failed_attempt(ip);
        assert_eq!(cnt, security::MAX_FAILED_ATTEMPTS);
        assert!(locked.is_some());
        assert!(sec.lockout_remaining_secs(ip).is_some());

        // Host unblock clears lockout cleanly
        sec.unblock_ip(ip);
        assert!(sec.lockout_remaining_secs(ip).is_none());

        // Stale record older than LOCKOUT_DURATION resets before incrementing
        sec.failed_attempts.insert(
            ip.to_string(),
            security::FailedAttemptRecord {
                count: 4,
                locked_until: None,
                last: Instant::now() - security::LOCKOUT_DURATION - Duration::from_secs(1),
            },
        );
        let (cnt_after_expiry, locked_after_expiry) = sec.record_failed_attempt(ip);
        assert_eq!(cnt_after_expiry, 1);
        assert!(locked_after_expiry.is_none());
    }

    #[test]
    fn bug04_admin_received_is_private_to_non_admin() {
        let tmp = temp_test_dir("bug04");
        let state = make_test_state(&tmp);
        let empty = HashSet::new();

        // Non-admin without All-Storage cannot read Admin Received
        let res = enforce_device_path_permission(
            &state,
            "LD-1234",
            false,
            false,
            &empty,
            "Received/secret.pdf",
            PathOp::Read,
        );
        assert_eq!(res.unwrap_err().status(), StatusCode::FORBIDDEN);

        // Non-admin with All-Storage CAN read Admin Received
        assert!(enforce_device_path_permission(
            &state,
            "LD-1234",
            false,
            true,
            &empty,
            "Received/secret.pdf",
            PathOp::Read,
        )
        .is_ok());

        // Non-admin CAN still upload into Admin Received and read Shared
        assert!(enforce_device_path_permission(
            &state,
            "LD-1234",
            false,
            false,
            &empty,
            "Received/upload.pdf",
            PathOp::Write,
        )
        .is_ok());
        assert!(enforce_device_path_permission(
            &state,
            "LD-1234",
            false,
            false,
            &empty,
            "Shared/public.pdf",
            PathOp::Read,
        )
        .is_ok());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn bug05_file_responses_hardened_against_xss() {
        let mut js_hdrs = HeaderMap::new();
        js_hdrs.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/javascript; charset=utf-8"),
        );
        harden_file_response_headers("/api/files/preview", &mut js_hdrs);
        assert_eq!(
            js_hdrs.get(header::CONTENT_TYPE).unwrap().to_str().unwrap(),
            "text/plain; charset=utf-8"
        );

        for mime in ["text/html; charset=utf-8", "image/svg+xml", "application/xml"] {
            let mut hdrs = HeaderMap::new();
            hdrs.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
            harden_file_response_headers("/api/files/download", &mut hdrs);
            assert_eq!(
                hdrs.get(header::CONTENT_SECURITY_POLICY)
                    .unwrap()
                    .to_str()
                    .unwrap(),
                "sandbox"
            );
        }

        // Non-file routes untouched
        let mut api_hdrs = HeaderMap::new();
        api_hdrs.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
        harden_file_response_headers("/", &mut api_hdrs);
        assert!(api_hdrs.get(header::CONTENT_SECURITY_POLICY).is_none());
    }

    #[test]
    fn bug06_sse_events_scoped_by_viewer() {
        let priv_upload = json!({
            "action": "upload",
            "path": "Received/secret.pdf",
            "section": "received",
            "fromId": "LD-1111",
            "toId": "ADMIN",
            "name": "secret.pdf"
        })
        .to_string();

        assert_eq!(
            filter_sse_event("files", &priv_upload, "LD-9999", false, false),
            "{}"
        );
        assert_eq!(
            filter_sse_event("files", &priv_upload, "LD-1111", false, false),
            priv_upload
        );
        assert_eq!(
            filter_sse_event("files", &priv_upload, "ADMIN", true, false),
            priv_upload
        );
        assert_eq!(
            filter_sse_event("files", &priv_upload, "LD-9999", false, true),
            priv_upload
        );

        let shared_upload = json!({
            "action": "upload",
            "path": "Shared/brochure.pdf",
            "section": "shared",
            "fromId": "ADMIN",
            "toId": "ALL"
        })
        .to_string();
        assert_eq!(
            filter_sse_event("files", &shared_upload, "LD-9999", false, false),
            shared_upload
        );
    }

    #[test]
    fn bug07_argon2_hash_and_legacy_upgrade() {
        let argon_hash = devices::hash_password_argon2("super-secret-123").unwrap();
        assert!(argon_hash.starts_with(devices::ARGON2_PREFIX));
        assert_eq!(
            devices::verify_password_hash("", &argon_hash, "super-secret-123"),
            (true, false)
        );
        assert_eq!(
            devices::verify_password_hash("", &argon_hash, "wrong-password"),
            (false, false)
        );

        let legacy_salt = "deadbeef";
        let legacy_hash = devices::hash_password_legacy(legacy_salt, "legacy-pass");
        assert_eq!(
            devices::verify_password_hash(legacy_salt, &legacy_hash, "legacy-pass"),
            (true, true)
        );
        assert_eq!(
            devices::verify_password_hash(legacy_salt, &legacy_hash, "bad-pass"),
            (false, false)
        );
    }

    #[test]
    fn bug08_byte_ranges_reject_gaps_and_oob() {
        let mut r = ByteRanges::default();
        assert!(!r.add(5, 12, 10)); // out of bounds
        assert!(!r.add(6, 4, 10)); // inverted
        assert!(r.add(0, 4, 10));
        assert!(r.add(8, 10, 10));
        assert!(!r.complete(10)); // gap [4, 8)
        assert!(r.add(4, 8, 10));
        assert!(r.complete(10));

        let empty = ByteRanges::default();
        assert!(empty.complete(0));
        assert!(!empty.complete(1));
    }

    #[test]
    fn bug09_zip32_limits_enforced() {
        let ok_entry = ZipEntry {
            abs_path: PathBuf::from("a"),
            zip_name: "a.bin".to_string(),
            mtime: SystemTime::now(),
            size: 1024,
        };
        assert_eq!(
            validate_zip32_limits(std::slice::from_ref(&ok_entry)).unwrap(),
            1024
        );

        let huge_entry = ZipEntry {
            size: zip_stream::MAX_ZIP32_BYTES + 1,
            ..ok_entry.clone()
        };
        assert!(validate_zip32_limits(&[huge_entry]).is_err());

        let too_many: Vec<ZipEntry> = (0..=zip_stream::MAX_ZIP32_ENTRIES)
            .map(|_| ZipEntry {
                size: 0,
                ..ok_entry.clone()
            })
            .collect();
        assert!(validate_zip32_limits(&too_many).is_err());
    }

    #[test]
    fn bug10_atomic_write_replaces_safely_without_leftover_tmp() {
        let tmp = temp_test_dir("bug10");
        let target = tmp.join("state.json");
        devices::atomic_write(&target, br#"{"v":1}"#).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), br#"{"v":1}"#);

        devices::atomic_write(&target, br#"{"v":2,"ok":true}"#).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), br#"{"v":2,"ok":true}"#);

        let leftovers: Vec<_> = std::fs::read_dir(&tmp)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ipv6_loopback_admin_check() {
        let tmp = temp_test_dir("bug01_v6");
        let mut state = make_test_state(&tmp);
        let loopback_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 44444);
        assert!(is_admin_request(&state, &loopback_v6, &HeaderMap::new()));

        let mut proxied = HeaderMap::new();
        proxied.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.7"));
        assert!(!is_admin_request(&state, &loopback_v6, &proxied));

        let tok = "test_admin_token_v6_0123456789abc".to_string();
        state.admin_token = Some(tok.clone());
        let mut valid_cookie = HeaderMap::new();
        valid_cookie.insert(header::COOKIE, build_admin_cookie(&tok));
        assert!(is_admin_request(&state, &loopback_v6, &valid_cookie));
        assert!(!is_admin_request(&state, &loopback_v6, &HeaderMap::new()));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn non_existent_users_hidden_and_delete_cleans_state() {
        let tmp = temp_test_dir("ghost_users");
        let state = make_test_state(&tmp);

        let dev = state
            .device_mgr
            .write()
            .unwrap()
            .register_device("Phone One", "secret123", "192.168.1.40")
            .unwrap();
        let dev_id = dev.id.clone();
        assert!(state.device_mgr.read().unwrap().exists(&dev_id));

        // Insert both the real device and a non-existent ghost device into live map
        {
            let mut live = state.devices.write().unwrap();
            live.insert(
                1,
                ConnectedDevice {
                    id: dev_id.clone(),
                    ip: "192.168.1.40".to_string(),
                    name: "Phone One".to_string(),
                    role: "device".to_string(),
                    is_local: false,
                    online: true,
                },
            );
            live.insert(
                2,
                ConnectedDevice {
                    id: "LD-9999".to_string(),
                    ip: "192.168.1.99".to_string(),
                    name: "Ghost".to_string(),
                    role: "device".to_string(),
                    is_local: false,
                    online: true,
                },
            );
        }

        let stats = get_device_stats(&state);
        let ids: Vec<&str> = stats["devices"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|d| d["id"].as_str())
            .collect();
        assert!(ids.contains(&dev_id.as_str()));
        assert!(!ids.contains(&"LD-9999"));

        // Grant All-Storage & delete user -> removed everywhere
        state
            .device_mgr
            .write()
            .unwrap()
            .set_all_storage_grant(&dev_id, true);
        assert!(state.device_mgr.write().unwrap().delete_device(&dev_id).is_ok());
        assert!(!state.device_mgr.read().unwrap().exists(&dev_id));
        assert!(!state
            .device_mgr
            .read()
            .unwrap()
            .has_all_storage_grant(&dev_id));
        assert!(state
            .device_mgr
            .write()
            .unwrap()
            .delete_device(ADMIN_ID)
            .is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn missing_html_route_serves_branded_error_page() {
        let tmp = temp_test_dir("error_404");
        let state = make_test_state(&tmp);

        let mut html_hdrs = HeaderMap::new();
        html_hdrs.insert(header::ACCEPT, HeaderValue::from_static("text/html"));
        let resp = serve_static(
            State(state.clone()),
            html_hdrs,
            Some(AxumPath("nonexistent-page".to_string())),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap().to_str().unwrap(),
            "text/html; charset=utf-8"
        );

        let mut asset_hdrs = HeaderMap::new();
        asset_hdrs.insert(header::ACCEPT, HeaderValue::from_static("*/*"));
        let asset_resp = serve_static(
            State(state),
            asset_hdrs,
            Some(AxumPath("missing.js".to_string())),
        )
        .await;
        assert_eq!(asset_resp.status(), StatusCode::NOT_FOUND);
        assert_ne!(
            asset_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or(""),
            "text/html; charset=utf-8"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn critical_serve_static_blocks_windows_abs_and_unc_paths() {
        let tmp = temp_test_dir("static_sec");
        let pub_dir = tmp.join("public");
        std::fs::create_dir_all(&pub_dir).unwrap();
        std::fs::write(pub_dir.join("index.html"), "<html>ok</html>").unwrap();
        std::fs::write(tmp.join("secret.json"), "{\"hash\":\"secret\"}").unwrap();
        let state = make_test_state(&tmp);

        for bad in [
            "C:/Windows/win.ini",
            "D:/LocalDrop-Rust/.localdrop_devices.json",
            "//localhost/c$/Windows/win.ini",
            "..\\secret.json",
            "../secret.json",
            "Shared/Code/evil.js",
        ] {
            let mut h = HeaderMap::new();
            h.insert(header::ACCEPT, HeaderValue::from_static("*/*"));
            let r = serve_static(State(state.clone()), h, Some(AxumPath(bad.to_string()))).await;
            assert!(
                r.status() == StatusCode::FORBIDDEN || r.status() == StatusCode::NOT_FOUND,
                "path '{}' unexpectedly returned {}",
                bad,
                r.status()
            );
        }

        for good in ["index.html", "logo.png", "logo.ico"] {
            let r = serve_static(
                State(state.clone()),
                HeaderMap::new(),
                Some(AxumPath(good.to_string())),
            )
            .await;
            assert_eq!(r.status(), StatusCode::OK, "expected 200 for '{}'", good);
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn critical_harden_headers_protects_non_ui_routes() {
        let mut evil_html = HeaderMap::new();
        evil_html.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        harden_file_response_headers("/D:/Shared/Code/evil.html", &mut evil_html);
        assert_eq!(
            evil_html
                .get(header::CONTENT_SECURITY_POLICY)
                .unwrap()
                .to_str()
                .unwrap(),
            "sandbox"
        );

        let mut evil_js = HeaderMap::new();
        evil_js.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/javascript"),
        );
        harden_file_response_headers("/anything/evil.js", &mut evil_js);
        assert_eq!(
            evil_js.get(header::CONTENT_TYPE).unwrap().to_str().unwrap(),
            "text/plain; charset=utf-8"
        );

        let mut ui_js = HeaderMap::new();
        ui_js.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/javascript; charset=utf-8"),
        );
        harden_file_response_headers("/app.js", &mut ui_js);
        assert_eq!(
            ui_js.get(header::CONTENT_TYPE).unwrap().to_str().unwrap(),
            "application/javascript; charset=utf-8"
        );
    }

    #[test]
    fn high_protected_category_dir_catches_trailing_dots() {
        assert!(is_protected_category_dir("Shared/Images."));
        assert!(is_protected_category_dir("Received/Videos. "));
        assert!(is_protected_category_dir("Devices/LD-1234/Shared/Code."));
        assert!(is_protected_category_dir("Personal."));
        assert!(!is_protected_category_dir("Shared/Images/vacation"));
    }

    #[test]
    fn high_registration_rate_limit_enforced() {
        let mut sec = SecurityManager::new(None);
        let ip = "192.168.0.55";
        for _ in 0..security::MAX_REGISTRATIONS_PER_WINDOW {
            assert!(sec.check_and_record_registration(ip).is_none());
        }
        assert!(sec.check_and_record_registration(ip).is_some());
        sec.unblock_ip(ip);
        assert!(sec.check_and_record_registration(ip).is_none());
    }

    #[test]
    fn low_sse_scopes_peer_and_storage_perm_events() {
        let peer_ev = json!({
            "action": "request",
            "fromId": "LD-1111",
            "targetId": "LD-2222"
        })
        .to_string();
        assert_eq!(filter_sse_event("peer", &peer_ev, "LD-9999", false, false), "{}");
        assert_eq!(filter_sse_event("peer", &peer_ev, "LD-1111", false, false), peer_ev);
        assert_eq!(filter_sse_event("peer", &peer_ev, "LD-2222", false, false), peer_ev);
        assert_eq!(filter_sse_event("peer", &peer_ev, "ADMIN", true, false), peer_ev);

        let perm_ev = json!({ "action": "request", "deviceId": "LD-1111" }).to_string();
        assert_eq!(
            filter_sse_event("storage_perm", &perm_ev, "LD-9999", false, false),
            "{}"
        );
        assert_eq!(
            filter_sse_event("storage_perm", &perm_ev, "LD-1111", false, false),
            perm_ev
        );
        assert_eq!(
            filter_sse_event("storage_perm", &perm_ev, "ADMIN", true, false),
            perm_ev
        );
    }

    #[tokio::test]
    async fn high_api_list_files_does_not_create_dirs() {
        let tmp = temp_test_dir("no_get_mkdir");
        let state = make_test_state(&tmp);
        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51234);
        let ghost_dir = state.shared_dir.join("should_not_exist");
        assert!(!ghost_dir.exists());

        let resp = api_list_files(
            State(state),
            ConnectInfo(loopback),
            HeaderMap::new(),
            Query(DirQuery {
                scope: Some("shared".to_string()),
                section: None,
                category: None,
                dir: Some("Shared/should_not_exist".to_string()),
                vault_id: None,
                owner_filter: None,
                section_filter: None,
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(!ghost_dir.exists());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn phase1_zip32_boundary_validation() {
        let ok_entry = ZipEntry {
            abs_path: PathBuf::from("a"),
            zip_name: "a.bin".to_string(),
            mtime: SystemTime::now(),
            size: 1024,
        };
        // Empty filename rejected
        assert!(validate_zip32_limits(&[ZipEntry {
            zip_name: String::new(),
            ..ok_entry.clone()
        }])
        .is_err());
        // Filename at exact u16::MAX allowed, u16::MAX + 1 rejected
        let exact_name = "a".repeat(zip_stream::MAX_ZIP32_FILENAME_BYTES);
        assert!(validate_zip32_limits(&[ZipEntry {
            zip_name: exact_name.clone(),
            size: 0,
            ..ok_entry.clone()
        }])
        .is_ok());
        let long_name = "a".repeat(zip_stream::MAX_ZIP32_FILENAME_BYTES + 1);
        assert!(validate_zip32_limits(&[ZipEntry {
            zip_name: long_name,
            size: 0,
            ..ok_entry.clone()
        }])
        .is_err());
        // Header + central directory overhead pushing archive past MAX_ZIP32_BYTES rejected
        let near_max = ZipEntry {
            zip_name: "big.bin".to_string(),
            size: zip_stream::MAX_ZIP32_BYTES - 10,
            ..ok_entry.clone()
        };
        assert!(validate_zip32_limits(&[near_max]).is_err());
        // Entry count exact limit allowed, +1 rejected
        let max_entries: Vec<ZipEntry> = (0..zip_stream::MAX_ZIP32_ENTRIES)
            .map(|_| ZipEntry {
                size: 0,
                ..ok_entry.clone()
            })
            .collect();
        assert!(validate_zip32_limits(&max_entries).is_ok());
        let mut over_entries = max_entries;
        over_entries.push(ZipEntry {
            size: 0,
            ..ok_entry
        });
        assert!(validate_zip32_limits(&over_entries).is_err());
    }

    #[tokio::test]
    async fn phase1_persistence_failure_propagates_and_rolls_back() {
        let tmp = temp_test_dir("persist_fail");
        let state = make_test_state(&tmp);
        // Point notes_file at an existing directory so atomic_write fails cleanly
        let notes_dir = tmp.join("notes_is_dir");
        std::fs::create_dir_all(&notes_dir).unwrap();
        let mut bad_state = state.clone();
        bad_state.notes_file = notes_dir;
        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50001);
        let resp = api_add_note(
            State(bad_state.clone()),
            ConnectInfo(loopback),
            HeaderMap::new(),
            Json(NoteReq {
                text: Some("should fail durably".to_string()),
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(bad_state.notes.read().unwrap().is_empty());

        // ExchangeTracker fails cleanly and rolls back when meta file is a directory
        let meta_dir = tmp.join("meta_is_dir");
        std::fs::create_dir_all(&meta_dir).unwrap();
        let mut ex = ExchangeTracker::load(meta_dir, tmp.join("exchanges.json"));
        assert!(ex
            .record_upload(
                "Shared/a.txt",
                "a.txt",
                5,
                "Documents",
                "upload",
                "ADMIN",
                "Admin",
                "ALL",
                "All",
                "ADMIN"
            )
            .is_err());
        assert!(ex.recent_logs(10).is_empty());

        // DeviceManager fails cleanly and rolls back when storage file is a directory
        let dev_dir = tmp.join("dev_is_dir");
        std::fs::create_dir_all(&dev_dir).unwrap();
        let mut dm = DeviceManager::load(dev_dir, "Host".to_string());
        assert!(dm.register_device("Rollback Phone", "secret1", "192.168.1.9").is_err());
        assert!(dm.list_registered().iter().all(|d| d.id == ADMIN_ID));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn phase1_cookie_only_auth_and_login_rate_limit_decoupled() {
        let tmp = temp_test_dir("cookie_auth");
        let state = make_test_state(&tmp);
        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 77)), 50010);

        let reg_resp = api_auth_register(
            State(state.clone()),
            ConnectInfo(remote),
            HeaderMap::new(),
            Json(RegisterReq {
                name: Some("Phone A".to_string()),
                password: Some("pass1234".to_string()),
                join_pin: None,
            }),
        )
        .await;
        assert_eq!(reg_resp.status(), StatusCode::OK);
        let set_cookie = reg_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(set_cookie.contains("ld_token="));
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
        let reg_bytes = axum::body::to_bytes(reg_resp.into_body(), 65536).await.unwrap();
        let reg_json: Value = serde_json::from_slice(&reg_bytes).unwrap();
        assert!(reg_json.get("token").is_none(), "register must not expose token in JSON");
        let dev_id = reg_json["device"]["id"].as_str().unwrap().to_string();

        // Repeated logins must NOT trigger registration rate limit
        for _ in 0..8 {
            let login_resp = api_auth_login(
                State(state.clone()),
                ConnectInfo(remote),
                HeaderMap::new(),
                Json(LoginReq {
                    device_id: Some(dev_id.clone()),
                    password: Some("pass1234".to_string()),
                }),
            )
            .await;
            assert_eq!(login_resp.status(), StatusCode::OK);
            let login_bytes = axum::body::to_bytes(login_resp.into_body(), 65536).await.unwrap();
            let login_json: Value = serde_json::from_slice(&login_bytes).unwrap();
            assert!(login_json.get("token").is_none(), "login must not expose token in JSON");
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn phase1_combined_ip_and_account_rate_limiting() {
        let mut sec = SecurityManager::new(None);
        let ip = "192.168.1.200";
        // Lock out account A on shared NAT IP
        for _ in 0..security::MAX_FAILED_ATTEMPTS {
            sec.record_failed_attempt_for(ip, "LD-1111");
        }
        assert!(sec.lockout_remaining_secs_for(ip, "LD-1111").is_some());
        // Legitimate user B behind the same router is NOT locked out
        assert!(sec.lockout_remaining_secs_for(ip, "LD-2222").is_none());
        // IP-wide brute-force spray ceiling still triggers at MAX_IP_FAILED_ATTEMPTS
        for i in 0..security::MAX_IP_FAILED_ATTEMPTS {
            sec.record_failed_attempt_for(ip, &format!("LD-9{:03}", i));
        }
        assert!(sec.lockout_remaining_secs_for(ip, "LD-3333").is_some());
    }

    #[test]
    fn phase1_upload_limits_and_orphan_cleanup() {
        let tmp = temp_test_dir("upload_limits");
        let mut tracker = ActiveUploadTracker::default();
        for _ in 0..MAX_ACTIVE_UPLOADS_PER_DEVICE {
            assert!(tracker.try_reserve("LD-1001", 1024).is_ok());
        }
        assert!(tracker.try_reserve("LD-1001", 1024).is_err());
        assert!(tracker.try_reserve("LD-1002", 1024).is_ok());
        tracker.release("LD-1001", 1024);
        assert!(tracker.try_reserve("LD-1001", 1024).is_ok());
        assert!(tracker
            .try_reserve("LD-1003", MAX_RESERVED_UPLOAD_BYTES + 1)
            .is_err());

        // Orphan .ldpart sweep removes abandoned files while keeping real files
        let orphan = tmp.join("stale.bin.ldpart");
        let real = tmp.join("keep.bin");
        std::fs::write(&orphan, b"partial").unwrap();
        std::fs::write(&real, b"complete").unwrap();
        let removed = cleanup_orphaned_part_files(std::slice::from_ref(&tmp));
        assert_eq!(removed, 1);
        assert!(!orphan.exists());
        assert!(real.exists());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn phase1_http_range_206_and_416() {
        let tmp = temp_test_dir("range_test");
        let file = tmp.join("sample.bin");
        std::fs::write(&file, b"0123456789").unwrap();

        let mut ok_hdrs = HeaderMap::new();
        ok_hdrs.insert(header::RANGE, HeaderValue::from_static("bytes=2-5"));
        let r206 = serve_file_range(&file, &ok_hdrs, false).await;
        assert_eq!(r206.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            r206.headers().get(header::CONTENT_RANGE).unwrap().to_str().unwrap(),
            "bytes 2-5/10"
        );
        let body = axum::body::to_bytes(r206.into_body(), 1024).await.unwrap();
        assert_eq!(&body[..], b"2345");

        let mut bad_hdrs = HeaderMap::new();
        bad_hdrs.insert(header::RANGE, HeaderValue::from_static("bytes=50-60"));
        let r416 = serve_file_range(&file, &bad_hdrs, false).await;
        assert_eq!(r416.status(), StatusCode::RANGE_NOT_SATISFIABLE);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
