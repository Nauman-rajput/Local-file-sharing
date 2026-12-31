use crate::app::router::{serve_static, STATIC_ALLOWED_FILES};
use crate::app::state::{AppState, ConnectedDevice};
use crate::domains::auth::api::{
    api_auth_cookie_consent, api_auth_lock_vault, api_auth_login, api_auth_register,
    api_auth_unlock_vault, CookieConsentReq, LockVaultReq, LoginReq, RegisterReq, UnlockVaultReq,
};
use crate::domains::devices::api::{get_device_stats, get_device_stats_for_viewer};
use crate::domains::devices::models::ADMIN_ID;
use crate::domains::devices::repository::{self as devices, DeviceManager};
use crate::domains::file_transfer::api::{
    api_add_note, api_list_files, api_share_files, DirQuery, NoteReq, ShareFilesReq,
};
use crate::domains::file_transfer::download::serve_file_range;
use crate::domains::file_transfer::exchange::ExchangeTracker;
use crate::domains::file_transfer::upload::{
    api_upload_abort, api_upload_complete, api_upload_init, ByteRanges, ChunkInitReq, UploadIdReq,
};
use crate::domains::file_transfer::zip::{self as zip_stream, validate_zip32_limits, ZipEntry};
use crate::domains::messaging::repository as messaging;
use crate::domains::profiles::api::{
    api_profile_avatar_serve, api_profile_password, api_profile_update, PasswordChangeReq,
    ProfileUpdateReq,
};
use crate::infrastructure::filesystem::safe_paths::resolve_scoped_path;
use crate::infrastructure::filesystem::temp_uploads::{
    cleanup_orphaned_part_files, ActiveUploadTracker, MAX_ACTIVE_UPLOADS_PER_DEVICE,
    MAX_RESERVED_UPLOAD_BYTES,
};
use crate::infrastructure::network::address::host_allowed;
use crate::infrastructure::observability::metrics::Metrics;
use crate::infrastructure::persistence::json_store::atomic_write;
use crate::infrastructure::realtime::sse::filter_sse_event;
use crate::infrastructure::security::cookies::build_admin_cookie;
use crate::infrastructure::security::manager::{self as security, SecurityManager};
use crate::infrastructure::security::middleware::{
    enforce_device_path_permission, harden_file_response_headers, is_admin_request, PathOp,
};
use crate::shared::ids::random_hex;
use crate::shared::validation::is_protected_category_dir;
use axum::extract::{ConnectInfo, Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::Json;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::broadcast;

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
        argon2_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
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
    for hdr in [
        "x-forwarded-for",
        "forwarded",
        "x-real-ip",
        "cf-connecting-ip",
    ] {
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

    for mime in [
        "text/html; charset=utf-8",
        "image/svg+xml",
        "application/xml",
    ] {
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
    atomic_write(&target, br#"{"v":1}"#).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), br#"{"v":1}"#);

    atomic_write(&target, br#"{"v":2,"ok":true}"#).unwrap();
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
    assert!(state
        .device_mgr
        .write()
        .unwrap()
        .delete_device(&dev_id)
        .is_ok());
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
        resp.headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap(),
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
    assert_eq!(
        filter_sse_event("peer", &peer_ev, "LD-9999", false, false),
        "{}"
    );
    assert_eq!(
        filter_sse_event("peer", &peer_ev, "LD-1111", false, false),
        peer_ev
    );
    assert_eq!(
        filter_sse_event("peer", &peer_ev, "LD-2222", false, false),
        peer_ev
    );
    assert_eq!(
        filter_sse_event("peer", &peer_ev, "ADMIN", true, false),
        peer_ev
    );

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
    assert!(dm
        .register_device("Rollback Phone", "secret123", "192.168.1.9")
        .is_err());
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
            username: None,
            name: Some("Phone A".to_string()),
            password: Some("pass1234".to_string()),
            join_pin: None,
            remember_cookies: None,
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
    let reg_bytes = axum::body::to_bytes(reg_resp.into_body(), 65536)
        .await
        .unwrap();
    let reg_json: Value = serde_json::from_slice(&reg_bytes).unwrap();
    assert!(
        reg_json.get("token").is_none(),
        "register must not expose token in JSON"
    );
    let dev_id = reg_json["device"]["id"].as_str().unwrap().to_string();

    // Repeated logins must NOT trigger registration rate limit
    for _ in 0..8 {
        let login_resp = api_auth_login(
            State(state.clone()),
            ConnectInfo(remote),
            HeaderMap::new(),
            Json(LoginReq {
                identifier: None,
                username: None,
                device_id: Some(dev_id.clone()),
                password: Some("pass1234".to_string()),
                join_pin: None,
                remember_cookies: None,
            }),
        )
        .await;
        assert_eq!(login_resp.status(), StatusCode::OK);
        let login_bytes = axum::body::to_bytes(login_resp.into_body(), 65536)
            .await
            .unwrap();
        let login_json: Value = serde_json::from_slice(&login_bytes).unwrap();
        assert!(
            login_json.get("token").is_none(),
            "login must not expose token in JSON"
        );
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
        r206.headers()
            .get(header::CONTENT_RANGE)
            .unwrap()
            .to_str()
            .unwrap(),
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

#[test]
fn phase2_path_traversal_and_symlink_containment() {
    let tmp = temp_test_dir("path_contain");
    let state = make_test_state(&tmp);
    let outside = tmp.join("outside_secret.txt");
    std::fs::write(&outside, b"top-secret").unwrap();

    for bad in [
        "Shared/../outside_secret.txt",
        "Shared/../../Windows/win.ini",
        "Received\\..\\outside_secret.txt",
        "Devices/LD-1234/Shared/../../../../../etc/passwd",
    ] {
        assert!(
            resolve_scoped_path(&state, bad).is_err(),
            "expected traversal rejection for '{}'",
            bad
        );
    }

    #[cfg(windows)]
    let link_res =
        std::os::windows::fs::symlink_file(&outside, state.shared_dir.join("escape_link.txt"));
    #[cfg(unix)]
    let link_res = std::os::unix::fs::symlink(&outside, state.shared_dir.join("escape_link.txt"));
    if link_res.is_ok() {
        assert!(
            resolve_scoped_path(&state, "Shared/escape_link.txt").is_err(),
            "symlink pointing outside section root must be rejected"
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn phase2_chunked_upload_incomplete_409_and_abort_cleanup() {
    let tmp = temp_test_dir("chunk_lifecycle");
    let state = make_test_state(&tmp);
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50099);

    let init_resp = api_upload_init(
        State(state.clone()),
        ConnectInfo(loopback),
        HeaderMap::new(),
        Json(ChunkInitReq {
            target: Some("shared".to_string()),
            section: None,
            dir: None,
            name: Some("partial.bin".to_string()),
            relpath: None,
            size: Some(1024),
        }),
    )
    .await;
    assert_eq!(init_resp.status(), StatusCode::OK);
    let init_bytes = axum::body::to_bytes(init_resp.into_body(), 65536)
        .await
        .unwrap();
    let init_json: Value = serde_json::from_slice(&init_bytes).unwrap();
    let upload_id = init_json["uploadId"].as_str().unwrap().to_string();

    let temp_path = state
        .chunked_uploads
        .read()
        .unwrap()
        .get(&upload_id)
        .unwrap()
        .temp_path
        .clone();
    assert!(temp_path.exists());
    assert_eq!(state.upload_tracker.read().unwrap().global_count, 1);

    let complete_resp = api_upload_complete(
        State(state.clone()),
        ConnectInfo(loopback),
        HeaderMap::new(),
        Json(UploadIdReq {
            upload_id: upload_id.clone(),
        }),
    )
    .await;
    assert_eq!(complete_resp.status(), StatusCode::CONFLICT);
    assert!(temp_path.exists());

    let abort_resp = api_upload_abort(
        State(state.clone()),
        ConnectInfo(loopback),
        HeaderMap::new(),
        Json(UploadIdReq { upload_id }),
    )
    .await;
    assert_eq!(abort_resp.status(), StatusCode::OK);
    assert!(!temp_path.exists());
    assert_eq!(state.upload_tracker.read().unwrap().global_count, 0);
    assert_eq!(state.upload_tracker.read().unwrap().reserved_bytes, 0);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn phase3_static_es_modules_served_and_traversal_blocked() {
    let tmp = temp_test_dir("es_modules");
    let state = make_test_state(&tmp);

    for rel in STATIC_ALLOWED_FILES
        .iter()
        .filter(|p| p.starts_with("assets/js/"))
    {
        let resp = serve_static(
            State(state.clone()),
            HeaderMap::new(),
            Some(AxumPath((*rel).to_string())),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "expected 200 for '{}'", rel);
        let ct = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(ct, "application/javascript; charset=utf-8");

        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/javascript; charset=utf-8"),
        );
        let full_path = format!("/{}", rel);
        harden_file_response_headers(&full_path, &mut hdrs);
        assert_eq!(
            hdrs.get(header::CONTENT_TYPE).unwrap().to_str().unwrap(),
            "application/javascript; charset=utf-8"
        );
    }

    let mut evil = HeaderMap::new();
    evil.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/javascript; charset=utf-8"),
    );
    harden_file_response_headers("/assets/js/evil.js", &mut evil);
    assert_eq!(
        evil.get(header::CONTENT_TYPE).unwrap().to_str().unwrap(),
        "text/plain; charset=utf-8"
    );

    let trav = serve_static(
        State(state),
        HeaderMap::new(),
        Some(AxumPath("assets/js/../../Cargo.toml".to_string())),
    )
    .await;
    assert_eq!(trav.status(), StatusCode::FORBIDDEN);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn admin_default_profile_and_builtin_logo_avatar() {
    let tmp = temp_test_dir("admin_profile");
    let state = make_test_state(&tmp);
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50123);

    // Fresh ADMIN gets clean display name "Admin", hostname in device_model, and built-in logo avatar
    let admin = state.device_mgr.read().unwrap().admin_device();
    assert_eq!(admin.name, "Admin");
    assert_eq!(admin.device_model, "TestHost");
    assert!(admin.has_avatar());

    // Even with an empty Profile/ADMIN/ folder, /api/profile/ADMIN/avatar returns embedded PNG logo
    let resp = api_profile_avatar_serve(
        State(state.clone()),
        ConnectInfo(loopback),
        HeaderMap::new(),
        AxumPath("ADMIN".to_string()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap(),
        "image/png"
    );
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    assert!(body.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]));

    // Removing Admin avatar sets "none" -> has_avatar() false & 404
    state
        .device_mgr
        .write()
        .unwrap()
        .set_avatar_ext(ADMIN_ID, "none")
        .unwrap();
    assert!(!state.device_mgr.read().unwrap().admin_device().has_avatar());
    let removed_resp = api_profile_avatar_serve(
        State(state),
        ConnectInfo(loopback),
        HeaderMap::new(),
        AxumPath("ADMIN".to_string()),
    )
    .await;
    assert_eq!(removed_resp.status(), StatusCode::NOT_FOUND);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn cookie_consent_persistent_session_survives_restart_and_ip_change() {
    let tmp = temp_test_dir("cookie_consent");
    let state = make_test_state(&tmp);
    let remote_ip1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 88)), 51001);
    let sessions_file = tmp.join(".localdrop_sessions.json");

    // 1. Register without consent -> session-only cookie (no Max-Age), no sessions file on disk
    let reg_resp = api_auth_register(
        State(state.clone()),
        ConnectInfo(remote_ip1),
        HeaderMap::new(),
        Json(RegisterReq {
            username: None,
            name: Some("Cookie Phone".to_string()),
            password: Some("cookiepass".to_string()),
            join_pin: None,
            remember_cookies: None,
        }),
    )
    .await;
    assert_eq!(reg_resp.status(), StatusCode::OK);
    let reg_cookie = reg_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(reg_cookie.contains("ld_token="));
    assert!(reg_cookie.contains("HttpOnly"));
    assert!(reg_cookie.contains("SameSite=Strict"));
    assert!(
        !reg_cookie.contains("Max-Age="),
        "declined/default cookie must be session-only"
    );
    assert!(!sessions_file.exists());

    let raw_tok = reg_cookie
        .split(';')
        .next()
        .unwrap()
        .strip_prefix("ld_token=")
        .unwrap()
        .to_string();
    let reg_bytes = axum::body::to_bytes(reg_resp.into_body(), 65536)
        .await
        .unwrap();
    let reg_json: Value = serde_json::from_slice(&reg_bytes).unwrap();
    let dev_id = reg_json["device"]["id"].as_str().unwrap().to_string();

    // 2. Accept cookies -> persistent Max-Age cookie & hashed token persisted to .localdrop_sessions.json
    let mut auth_hdrs = HeaderMap::new();
    auth_hdrs.insert(
        header::COOKIE,
        HeaderValue::from_str(&format!("ld_token={}", raw_tok)).unwrap(),
    );
    let accept_resp = api_auth_cookie_consent(
        State(state.clone()),
        ConnectInfo(remote_ip1),
        auth_hdrs.clone(),
        Json(CookieConsentReq { accept: true }),
    )
    .await;
    assert_eq!(accept_resp.status(), StatusCode::OK);
    let accept_cookie = accept_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(accept_cookie.contains("Max-Age=15552000"));
    assert!(sessions_file.exists());
    let disk_raw = std::fs::read_to_string(&sessions_file).unwrap();
    assert!(
        !disk_raw.contains(&raw_tok),
        "raw cookie token must NEVER be stored on disk"
    );

    // 3. Simulate server restart & DHCP IP change -> persistent session still authenticates!
    let reloaded = DeviceManager::load(tmp.join(".localdrop_devices.json"), "TestHost".to_string());
    let sess = reloaded
        .get_session(&raw_tok, "192.168.1.222")
        .expect("persistent session must survive restart and LAN IP change");
    assert_eq!(sess.device_id, dev_id);
    assert!(sess.persistent);

    // 4. Decline cookies -> downgrades cookie (no Max-Age) and clears from .localdrop_sessions.json
    let decline_resp = api_auth_cookie_consent(
        State(state.clone()),
        ConnectInfo(remote_ip1),
        auth_hdrs,
        Json(CookieConsentReq { accept: false }),
    )
    .await;
    assert_eq!(decline_resp.status(), StatusCode::OK);
    let decline_cookie = decline_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(!decline_cookie.contains("Max-Age="));

    let reloaded_after_decline =
        DeviceManager::load(tmp.join(".localdrop_devices.json"), "TestHost".to_string());
    assert!(reloaded_after_decline
        .get_session(&raw_tok, "192.168.1.222")
        .is_none());

    // 5. Re-accept and then delete device -> purged from .localdrop_sessions.json
    state
        .device_mgr
        .write()
        .unwrap()
        .set_session_persistence(&raw_tok, true)
        .unwrap();
    state
        .device_mgr
        .write()
        .unwrap()
        .delete_device(&dev_id)
        .unwrap();
    let reloaded_after_del =
        DeviceManager::load(tmp.join(".localdrop_devices.json"), "TestHost".to_string());
    assert!(reloaded_after_del
        .get_session(&raw_tok, "192.168.1.222")
        .is_none());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn high_parallel_login_lockout_not_bypassed_and_constraints_enforced() {
    let tmp = temp_test_dir("parallel_lockout");
    let state = make_test_state(&tmp);
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 88)), 50120);

    // 1. Short password (< 8 chars) rejected on registration
    let short_resp = api_auth_register(
        State(state.clone()),
        ConnectInfo(remote),
        HeaderMap::new(),
        Json(RegisterReq {
            username: None,
            name: Some("ShortPw".to_string()),
            password: Some("1234".to_string()),
            join_pin: None,
            remember_cookies: None,
        }),
    )
    .await;
    assert_eq!(short_resp.status(), StatusCode::BAD_REQUEST);

    // 2. Register with valid >= 8 char password
    let reg_resp = api_auth_register(
        State(state.clone()),
        ConnectInfo(remote),
        HeaderMap::new(),
        Json(RegisterReq {
            username: None,
            name: Some("Alice".to_string()),
            password: Some("alicepass1".to_string()),
            join_pin: None,
            remember_cookies: None,
        }),
    )
    .await;
    assert_eq!(reg_resp.status(), StatusCode::OK);
    let reg_bytes = axum::body::to_bytes(reg_resp.into_body(), 65536)
        .await
        .unwrap();
    let reg_json: Value = serde_json::from_slice(&reg_bytes).unwrap();
    let alice_id = reg_json["device"]["id"].as_str().unwrap().to_string();

    // 3. Missing deviceId rejected on login and unlock-vault
    let no_id_login = api_auth_login(
        State(state.clone()),
        ConnectInfo(remote),
        HeaderMap::new(),
        Json(LoginReq {
            identifier: None,
            username: None,
            device_id: None,
            password: Some("alicepass1".to_string()),
            join_pin: None,
            remember_cookies: None,
        }),
    )
    .await;
    assert_eq!(no_id_login.status(), StatusCode::BAD_REQUEST);

    // 4. Enable Join PIN -> login without PIN or wrong PIN must fail, valid PIN succeeds
    {
        let mut sec = state.security.write().unwrap();
        sec.policy.pin_enabled = true;
        sec.pin = "654321".to_string();
    }
    let bad_pin_login = api_auth_login(
        State(state.clone()),
        ConnectInfo(remote),
        HeaderMap::new(),
        Json(LoginReq {
            identifier: None,
            username: None,
            device_id: Some(alice_id.clone()),
            password: Some("alicepass1".to_string()),
            join_pin: Some("000000".to_string()),
            remember_cookies: None,
        }),
    )
    .await;
    assert_eq!(bad_pin_login.status(), StatusCode::UNAUTHORIZED);

    // Clear that PIN typo and disable PIN to isolate parallel password lockout check
    {
        let mut sec = state.security.write().unwrap();
        sec.clear_failed_attempts(&remote.ip().to_string());
        sec.policy.pin_enabled = false;
    }

    // 5. Fire 20 parallel login requests (all wrong) against a fresh IP.
    // Because slots are reserved atomically BEFORE Argon2, at most MAX_FAILED_ATTEMPTS (5)
    // guesses can ever enter verification; the rest are rejected immediately with 429.
    let atk_ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 91)), 50121);
    let mut handles = Vec::new();
    for i in 0..20 {
        let st = state.clone();
        let aid = alice_id.clone();
        handles.push(tokio::spawn(async move {
            let pw = format!("wrong-guess-{:03}", i);
            let resp = api_auth_login(
                State(st),
                ConnectInfo(atk_ip),
                HeaderMap::new(),
                Json(LoginReq {
                    identifier: None,
                    username: None,
                    device_id: Some(aid),
                    password: Some(pw),
                    join_pin: None,
                    remember_cookies: None,
                }),
            )
            .await;
            resp.status()
        }));
    }
    let mut ok_count = 0usize;
    let mut unauth_count = 0usize;
    let mut too_many_count = 0usize;
    for h in handles {
        match h.await.unwrap() {
            StatusCode::OK => ok_count += 1,
            StatusCode::UNAUTHORIZED => unauth_count += 1,
            StatusCode::TOO_MANY_REQUESTS => too_many_count += 1,
            other => panic!("unexpected status: {}", other),
        }
    }
    assert_eq!(ok_count, 0);
    assert!(
        unauth_count < security::MAX_FAILED_ATTEMPTS as usize,
        "expected fewer than {} 401 responses, got {} (429={})",
        security::MAX_FAILED_ATTEMPTS,
        unauth_count,
        too_many_count
    );
    assert!(
        too_many_count >= 15,
        "expected parallel flood to hit 429 lockout, got {} 429s",
        too_many_count
    );

    // Even the REAL password must now be locked out with 429!
    let locked_real = api_auth_login(
        State(state.clone()),
        ConnectInfo(atk_ip),
        HeaderMap::new(),
        Json(LoginReq {
            identifier: None,
            username: None,
            device_id: Some(alice_id),
            password: Some("alicepass1".to_string()),
            join_pin: None,
            remember_cookies: None,
        }),
    )
    .await;
    assert_eq!(locked_real.status(), StatusCode::TOO_MANY_REQUESTS);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn high_password_change_revokes_other_users_vault_and_peer_grants() {
    let tmp = temp_test_dir("pw_revoke_vaults");
    let state = make_test_state(&tmp);
    let alice_ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 51)), 51001);
    let bob_ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 52)), 51002);

    let alice_reg = api_auth_register(
        State(state.clone()),
        ConnectInfo(alice_ip),
        HeaderMap::new(),
        Json(RegisterReq {
            username: None,
            name: Some("Alice".to_string()),
            password: Some("alice-old-pw".to_string()),
            join_pin: None,
            remember_cookies: None,
        }),
    )
    .await;
    let alice_cookie = alice_reg
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let alice_json: Value =
        serde_json::from_slice(&axum::body::to_bytes(alice_reg.into_body(), 65536).await.unwrap())
            .unwrap();
    let alice_id = alice_json["device"]["id"].as_str().unwrap().to_string();
    let mut alice_hdrs = HeaderMap::new();
    alice_hdrs.insert(header::COOKIE, HeaderValue::from_str(&alice_cookie).unwrap());

    let bob_reg = api_auth_register(
        State(state.clone()),
        ConnectInfo(bob_ip),
        HeaderMap::new(),
        Json(RegisterReq {
            username: None,
            name: Some("Bob".to_string()),
            password: Some("bob-pass-123".to_string()),
            join_pin: None,
            remember_cookies: None,
        }),
    )
    .await;
    let bob_cookie = bob_reg
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let bob_json: Value =
        serde_json::from_slice(&axum::body::to_bytes(bob_reg.into_body(), 65536).await.unwrap())
            .unwrap();
    let bob_id = bob_json["device"]["id"].as_str().unwrap().to_string();
    let mut bob_hdrs = HeaderMap::new();
    bob_hdrs.insert(header::COOKIE, HeaderValue::from_str(&bob_cookie).unwrap());

    // Bob unlocks Alice's vault + Admin unlocks Alice's vault + Bob-Alice peer grant
    let unlock_resp = api_auth_unlock_vault(
        State(state.clone()),
        ConnectInfo(bob_ip),
        bob_hdrs.clone(),
        Json(UnlockVaultReq {
            identifier: None,
            device_id: Some(alice_id.clone()),
            password: Some("alice-old-pw".to_string()),
        }),
    )
    .await;
    assert_eq!(unlock_resp.status(), StatusCode::OK);
    {
        let mut dm = state.device_mgr.write().unwrap();
        dm.unlock_vault_for_admin(&alice_id);
        dm.request_peer(&bob_id, "Bob", "192.168.1.52", &alice_id);
        assert!(dm.respond_peer(&alice_id, &bob_id, true));
    }

    // Bob can read Alice's vault right now
    let before = api_list_files(
        State(state.clone()),
        ConnectInfo(bob_ip),
        bob_hdrs.clone(),
        Query(DirQuery {
            scope: Some("vault".to_string()),
            section: None,
            vault_id: Some(alice_id.clone()),
            owner_filter: None,
            section_filter: None,
            category: Some("all".to_string()),
            dir: Some(String::new()),
        }),
    )
    .await;
    assert_eq!(before.status(), StatusCode::OK);

    // Alice changes her password
    let pw_resp = api_profile_password(
        State(state.clone()),
        ConnectInfo(alice_ip),
        alice_hdrs,
        Json(PasswordChangeReq {
            current_password: Some("alice-old-pw".to_string()),
            new_password: Some("alice-new-pw".to_string()),
        }),
    )
    .await;
    assert_eq!(pw_resp.status(), StatusCode::OK);

    // Bob MUST immediately get 403 on Alice's vault, Admin unlock cleared, peer grant revoked
    let after = api_list_files(
        State(state.clone()),
        ConnectInfo(bob_ip),
        bob_hdrs,
        Query(DirQuery {
            scope: Some("vault".to_string()),
            section: None,
            vault_id: Some(alice_id.clone()),
            owner_filter: None,
            section_filter: None,
            category: Some("all".to_string()),
            dir: Some(String::new()),
        }),
    )
    .await;
    assert_eq!(after.status(), StatusCode::FORBIDDEN);
    assert!(!state
        .device_mgr
        .read()
        .unwrap()
        .admin_unlocked_vaults()
        .contains(&alice_id));
    assert!(!state
        .device_mgr
        .read()
        .unwrap()
        .has_peer_grant(&bob_id, &alice_id));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn high_device_stats_and_sse_hide_ips_and_connected_devices_for_non_admin() {
    let tmp = temp_test_dir("device_stats_privacy");
    let state = make_test_state(&tmp);

    let alice = state
        .device_mgr
        .write()
        .unwrap()
        .register_device("Alice", "alicepass1", "192.168.1.10")
        .unwrap();
    let bob = state
        .device_mgr
        .write()
        .unwrap()
        .register_device("Bob", "bobpass123", "192.168.1.20")
        .unwrap();
    {
        let mut live = state.devices.write().unwrap();
        live.insert(
            1,
            ConnectedDevice {
                id: alice.id.clone(),
                ip: "192.168.1.10".to_string(),
                name: "Alice".to_string(),
                role: "device".to_string(),
                is_local: false,
                online: true,
            },
        );
        live.insert(
            2,
            ConnectedDevice {
                id: bob.id.clone(),
                ip: "192.168.1.20".to_string(),
                name: "Bob".to_string(),
                role: "device".to_string(),
                is_local: false,
                online: true,
            },
        );
    }

    let admin_stats = get_device_stats_for_viewer(&state, ADMIN_ID, true);
    assert_eq!(admin_stats["count"].as_u64(), Some(2));
    assert_eq!(admin_stats["devices"].as_array().unwrap().len(), 2);

    let bob_stats = get_device_stats_for_viewer(&state, &bob.id, false);
    assert_eq!(bob_stats["count"].as_u64(), Some(0));
    assert!(bob_stats["devices"].as_array().unwrap().is_empty());

    // Even if Bob holds All-Storage grant, SSE `devices` event must NOT leak connected devices/IPs
    let raw_ev = admin_stats.to_string();
    assert_eq!(
        filter_sse_event("devices", &raw_ev, &bob.id, false, true),
        r#"{"count":0,"devices":[]}"#
    );
    assert_eq!(
        filter_sse_event("devices", &raw_ev, ADMIN_ID, true, true),
        raw_ev
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn own_vault_requires_account_password_and_share_copies_from_personal() {
    let tmp = temp_test_dir("vault_pw_share");
    let state = make_test_state(&tmp);
    let user_ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 66)), 52001);

    let reg = api_auth_register(
        State(state.clone()),
        ConnectInfo(user_ip),
        HeaderMap::new(),
        Json(RegisterReq {
            username: None,
            name: Some("VaultOwner".to_string()),
            password: Some("ownerpass9".to_string()),
            join_pin: None,
            remember_cookies: None,
        }),
    )
    .await;
    assert_eq!(reg.status(), StatusCode::OK);
    let cookie = reg
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let reg_json: Value =
        serde_json::from_slice(&axum::body::to_bytes(reg.into_body(), 65536).await.unwrap())
            .unwrap();
    let uid = reg_json["device"]["id"].as_str().unwrap().to_string();
    let mut hdrs = HeaderMap::new();
    hdrs.insert(header::COOKIE, HeaderValue::from_str(&cookie).unwrap());

    // 1. Reading own Vault BEFORE unlocking must return 403 { vaultLocked: true }
    let locked_resp = api_list_files(
        State(state.clone()),
        ConnectInfo(user_ip),
        hdrs.clone(),
        Query(DirQuery {
            scope: Some("my_shared".to_string()),
            section: None,
            vault_id: None,
            owner_filter: None,
            section_filter: None,
            category: Some("all".to_string()),
            dir: Some(String::new()),
        }),
    )
    .await;
    assert_eq!(locked_resp.status(), StatusCode::FORBIDDEN);
    let locked_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(locked_resp.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(locked_json["vaultLocked"].as_bool(), Some(true));

    // 2. Unlock own Vault with account password -> 200
    let unlock = api_auth_unlock_vault(
        State(state.clone()),
        ConnectInfo(user_ip),
        hdrs.clone(),
        Json(UnlockVaultReq {
            identifier: None,
            device_id: Some(uid.clone()),
            password: Some("ownerpass9".to_string()),
        }),
    )
    .await;
    assert_eq!(unlock.status(), StatusCode::OK);

    let unlocked_resp = api_list_files(
        State(state.clone()),
        ConnectInfo(user_ip),
        hdrs.clone(),
        Query(DirQuery {
            scope: Some("my_shared".to_string()),
            section: None,
            vault_id: None,
            owner_filter: None,
            section_filter: None,
            category: Some("all".to_string()),
            dir: Some(String::new()),
        }),
    )
    .await;
    assert_eq!(unlocked_resp.status(), StatusCode::OK);

    // 3. Lock own Vault -> 403 again
    let lock = api_auth_lock_vault(
        State(state.clone()),
        ConnectInfo(user_ip),
        hdrs.clone(),
        Json(LockVaultReq {
            device_id: Some(uid.clone()),
        }),
    )
    .await;
    assert_eq!(lock.status(), StatusCode::OK);
    let relocked_resp = api_list_files(
        State(state.clone()),
        ConnectInfo(user_ip),
        hdrs.clone(),
        Query(DirQuery {
            scope: Some("my_shared".to_string()),
            section: None,
            vault_id: None,
            owner_filter: None,
            section_filter: None,
            category: Some("all".to_string()),
            dir: Some(String::new()),
        }),
    )
    .await;
    assert_eq!(relocked_resp.status(), StatusCode::FORBIDDEN);

    // 4. Write file in user's Personal dir and share it to "shared" LAN
    let personal_doc = state
        .devices_dir
        .join(&uid)
        .join("Personal")
        .join("Documents")
        .join("note.txt");
    std::fs::create_dir_all(personal_doc.parent().unwrap()).unwrap();
    std::fs::write(&personal_doc, b"hello shared world").unwrap();

    let share_resp = api_share_files(
        State(state.clone()),
        ConnectInfo(user_ip),
        hdrs,
        Json(ShareFilesReq {
            paths: vec![format!("Devices/{}/Personal/Documents/note.txt", uid)],
            targets: vec!["shared".to_string()],
        }),
    )
    .await;
    assert_eq!(share_resp.status(), StatusCode::OK);
    assert!(state.shared_dir.join("Documents").join("note.txt").exists());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn username_login_and_profile_update_rules() {
    let tmp = temp_test_dir("username_login");
    let state = make_test_state(&tmp);
    let alice_ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 101)), 53001);
    let bob_ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 102)), 53002);

    // 1. Reserved / invalid usernames rejected
    for bad in ["admin", "LD-1234", "ab", "bad user!"] {
        let r = api_auth_register(
            State(state.clone()),
            ConnectInfo(alice_ip),
            HeaderMap::new(),
            Json(RegisterReq {
                name: Some("Bad".to_string()),
                username: Some(bad.to_string()),
                password: Some("validpass1".to_string()),
                join_pin: None,
                remember_cookies: None,
            }),
        )
        .await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "expected 400 for {}", bad);
    }

    // 2. Register Alice with username "@Alice_01" -> normalized "alice_01"
    let alice_reg = api_auth_register(
        State(state.clone()),
        ConnectInfo(alice_ip),
        HeaderMap::new(),
        Json(RegisterReq {
            name: Some("Alice".to_string()),
            username: Some("@Alice_01".to_string()),
            password: Some("alicepass1".to_string()),
            join_pin: None,
            remember_cookies: None,
        }),
    )
    .await;
    assert_eq!(alice_reg.status(), StatusCode::OK);
    let alice_json: Value =
        serde_json::from_slice(&axum::body::to_bytes(alice_reg.into_body(), 65536).await.unwrap())
            .unwrap();
    let alice_id = alice_json["device"]["id"].as_str().unwrap().to_string();
    assert_eq!(alice_json["device"]["username"].as_str(), Some("alice_01"));

    // 3. Duplicate username rejected with 409 Conflict
    let dup = api_auth_register(
        State(state.clone()),
        ConnectInfo(bob_ip),
        HeaderMap::new(),
        Json(RegisterReq {
            name: Some("Dup".to_string()),
            username: Some("ALICE_01".to_string()),
            password: Some("otherpass1".to_string()),
            join_pin: None,
            remember_cookies: None,
        }),
    )
    .await;
    assert_eq!(dup.status(), StatusCode::CONFLICT);

    // 4. Alice MUST login with username (not Device ID)
    let id_login = api_auth_login(
        State(state.clone()),
        ConnectInfo(alice_ip),
        HeaderMap::new(),
        Json(LoginReq {
            identifier: Some(alice_id.clone()),
            username: None,
            device_id: None,
            password: Some("alicepass1".to_string()),
            join_pin: None,
            remember_cookies: None,
        }),
    )
    .await;
    assert_eq!(id_login.status(), StatusCode::UNAUTHORIZED);
    let id_err: Value =
        serde_json::from_slice(&axum::body::to_bytes(id_login.into_body(), 65536).await.unwrap())
            .unwrap();
    assert_eq!(id_err["usernameRequired"].as_bool(), Some(true));

    let user_login = api_auth_login(
        State(state.clone()),
        ConnectInfo(alice_ip),
        HeaderMap::new(),
        Json(LoginReq {
            identifier: Some("@ALICE_01".to_string()),
            username: None,
            device_id: None,
            password: Some("alicepass1".to_string()),
            join_pin: None,
            remember_cookies: None,
        }),
    )
    .await;
    assert_eq!(user_login.status(), StatusCode::OK);

    // 5. Register Bob WITHOUT username -> logs in with Device ID
    let bob_reg = api_auth_register(
        State(state.clone()),
        ConnectInfo(bob_ip),
        HeaderMap::new(),
        Json(RegisterReq {
            name: Some("Bob".to_string()),
            username: None,
            password: Some("bobpass123".to_string()),
            join_pin: None,
            remember_cookies: None,
        }),
    )
    .await;
    assert_eq!(bob_reg.status(), StatusCode::OK);
    let bob_cookie = bob_reg
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let bob_json: Value =
        serde_json::from_slice(&axum::body::to_bytes(bob_reg.into_body(), 65536).await.unwrap())
            .unwrap();
    let bob_id = bob_json["device"]["id"].as_str().unwrap().to_string();
    let mut bob_hdrs = HeaderMap::new();
    bob_hdrs.insert(header::COOKIE, HeaderValue::from_str(&bob_cookie).unwrap());

    let bob_id_login = api_auth_login(
        State(state.clone()),
        ConnectInfo(bob_ip),
        HeaderMap::new(),
        Json(LoginReq {
            identifier: Some(bob_id.clone()),
            username: None,
            device_id: None,
            password: Some("bobpass123".to_string()),
            join_pin: None,
            remember_cookies: None,
        }),
    )
    .await;
    assert_eq!(bob_id_login.status(), StatusCode::OK);

    // 6. Bob unlocks Alice's vault using Alice's username
    let unlock = api_auth_unlock_vault(
        State(state.clone()),
        ConnectInfo(bob_ip),
        bob_hdrs.clone(),
        Json(UnlockVaultReq {
            identifier: Some("alice_01".to_string()),
            device_id: None,
            password: Some("alicepass1".to_string()),
        }),
    )
    .await;
    assert_eq!(unlock.status(), StatusCode::OK);

    // 7. Bob sets username in profile -> ID login blocked, username login works
    let set_u = api_profile_update(
        State(state.clone()),
        ConnectInfo(bob_ip),
        bob_hdrs.clone(),
        Json(ProfileUpdateReq {
            name: None,
            username: Some("bob.dev".to_string()),
            bio: None,
            device_model: None,
        }),
    )
    .await;
    assert_eq!(set_u.status(), StatusCode::OK);

    let bob_id_blocked = api_auth_login(
        State(state.clone()),
        ConnectInfo(bob_ip),
        HeaderMap::new(),
        Json(LoginReq {
            identifier: Some(bob_id.clone()),
            username: None,
            device_id: None,
            password: Some("bobpass123".to_string()),
            join_pin: None,
            remember_cookies: None,
        }),
    )
    .await;
    assert_eq!(bob_id_blocked.status(), StatusCode::UNAUTHORIZED);

    let bob_user_ok = api_auth_login(
        State(state.clone()),
        ConnectInfo(bob_ip),
        HeaderMap::new(),
        Json(LoginReq {
            identifier: Some("bob.dev".to_string()),
            username: None,
            device_id: None,
            password: Some("bobpass123".to_string()),
            join_pin: None,
            remember_cookies: None,
        }),
    )
    .await;
    assert_eq!(bob_user_ok.status(), StatusCode::OK);

    // 8. Bob clears username -> ID login works again
    let clear_u = api_profile_update(
        State(state.clone()),
        ConnectInfo(bob_ip),
        bob_hdrs,
        Json(ProfileUpdateReq {
            name: None,
            username: Some(String::new()),
            bio: None,
            device_model: None,
        }),
    )
    .await;
    assert_eq!(clear_u.status(), StatusCode::OK);

    let bob_id_again = api_auth_login(
        State(state.clone()),
        ConnectInfo(bob_ip),
        HeaderMap::new(),
        Json(LoginReq {
            identifier: Some(bob_id),
            username: None,
            device_id: None,
            password: Some("bobpass123".to_string()),
            join_pin: None,
            remember_cookies: None,
        }),
    )
    .await;
    assert_eq!(bob_id_again.status(), StatusCode::OK);

    let _ = std::fs::remove_dir_all(&tmp);
}
