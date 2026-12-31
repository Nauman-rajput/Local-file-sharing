// ---------- Profile & Settings endpoints ----------
// Own profile (name / bio / model / password / settings / avatar) plus public
// profiles of other registered devices. Password data never leaves the server.
use crate::app::state::AppState;
use crate::domains::auth::service::verify_login_async;
use crate::domains::devices::api::get_device_stats;
use crate::domains::devices::models::{SettingsPatch, ADMIN_ID};
use crate::domains::devices::repository::{
    hash_password_argon2, MAX_PASSWORD_LEN, MIN_PASSWORD_LEN,
};
use crate::infrastructure::realtime::sse::broadcast;
use crate::infrastructure::security::manager::{
    progressive_delay_ms, AttemptReservation, MAX_FAILED_ATTEMPTS,
};
use crate::infrastructure::security::middleware::enforce_access;
use crate::shared::errors::json_err;
use axum::{
    body::Body,
    extract::{ConnectInfo, Path as AxumPath, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;

pub const AVATAR_MAX_BYTES: usize = 512 * 1024;
const AVATAR_EXTS: &[&str] = &["png", "jpg", "jpeg", "gif", "webp"];

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/profile",
            get(api_profile_get).post(api_profile_update),
        )
        .route("/api/profile/password", post(api_profile_password))
        .route("/api/profile/settings", post(api_profile_settings))
        .route(
            "/api/profile/avatar",
            post(api_profile_avatar_upload).delete(api_profile_avatar_delete),
        )
        .route("/api/profile/{id}", get(api_profile_public))
        .route("/api/profile/{id}/avatar", get(api_profile_avatar_serve))
}

fn avatar_dir(state: &AppState, device_id: &str) -> std::path::PathBuf {
    state.profile_dir.join(device_id.trim().to_uppercase())
}

fn remove_avatar_files(state: &AppState, device_id: &str) {
    let dir = avatar_dir(state, device_id);
    for ext in AVATAR_EXTS {
        let _ = std::fs::remove_file(dir.join(format!("avatar.{}", ext)));
    }
}

fn detect_image(buf: &[u8]) -> Option<(&'static str, &'static str)> {
    if buf.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some(("png", "image/png"))
    } else if buf.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some(("jpg", "image/jpeg"))
    } else if buf.starts_with(b"GIF87a") || buf.starts_with(b"GIF89a") {
        Some(("gif", "image/gif"))
    } else if buf.len() > 12 && &buf[0..4] == b"RIFF" && &buf[8..12] == b"WEBP" {
        Some(("webp", "image/webp"))
    } else {
        None
    }
}

async fn api_profile_get(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let dev = match state.device_mgr.read().unwrap().get_device(&caller.id) {
        Some(d) => d,
        None => return json_err(StatusCode::NOT_FOUND, "Device not found"),
    };
    Json(json!({
        "id": dev.id,
        "username": dev.username,
        "name": dev.name,
        "role": dev.role,
        "bio": dev.bio,
        "deviceModel": dev.device_model,
        "hasAvatar": dev.has_avatar(),
        "avatarUrl": format!("/api/profile/{}/avatar", dev.id),
        "createdAt": dev.created_at,
        "updatedAt": dev.updated_at,
        "settings": dev.settings,
        "isLocal": caller.is_local,
        "online": true,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub(crate) struct ProfileUpdateReq {
    pub(crate) name: Option<String>,
    pub(crate) username: Option<String>,
    pub(crate) bio: Option<String>,
    #[serde(rename = "deviceModel")]
    pub(crate) device_model: Option<String>,
}

pub(crate) async fn api_profile_update(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<ProfileUpdateReq>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let dev = match state.device_mgr.write().unwrap().update_profile_with_username(
        &caller.id,
        body.name.as_deref(),
        body.bio.as_deref(),
        body.device_model.as_deref(),
        body.username.as_deref(),
    ) {
        Ok(d) => d,
        Err(e) => {
            let status = if e.contains("already taken") {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_REQUEST
            };
            return json_err(status, &e);
        }
    };

    // Keep online device list display names in sync when a user renames their profile.
    if body.name.is_some() {
        {
            let mut map = state.devices.write().unwrap();
            for d in map.values_mut() {
                if d.id == dev.id {
                    d.name = dev.name.clone();
                }
            }
        }
        let stats = get_device_stats(&state);
        broadcast(&state, "devices", stats);
    }

    state.security.write().unwrap().log(
        "info",
        &caller.ip,
        "profile_update",
        &format!("{} updated their profile", caller.id),
    );
    broadcast(
        &state,
        "profile",
        json!({ "action": "update", "id": dev.id }),
    );

    Json(json!({
        "ok": true,
        "id": dev.id,
        "username": dev.username,
        "name": dev.name,
        "bio": dev.bio,
        "deviceModel": dev.device_model,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub(crate) struct PasswordChangeReq {
    #[serde(rename = "currentPassword")]
    pub(crate) current_password: Option<String>,
    #[serde(rename = "newPassword")]
    pub(crate) new_password: Option<String>,
}

pub(crate) async fn api_profile_password(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<PasswordChangeReq>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Some(next) = body.new_password.as_deref().filter(|s| !s.is_empty()) else {
        return json_err(StatusCode::BAD_REQUEST, "New password is required");
    };

    // Remote callers must prove the current password (with atomic pre-verify lockout);
    // the host laptop is trusted by admin token + loopback identity.
    let acct_key = format!("pw:{}", caller.id);
    if !caller.is_local {
        {
            let mut sec = state.security.write().unwrap();
            match sec.check_and_reserve_attempt_for(&caller.ip, &acct_key) {
                AttemptReservation::Locked { lockout_secs } => {
                    return (
                        StatusCode::TOO_MANY_REQUESTS,
                        Json(json!({
                            "error": format!("Too many failed attempts. Try again in {} seconds.", lockout_secs),
                            "lockoutSeconds": lockout_secs
                        })),
                    )
                        .into_response();
                }
                AttemptReservation::Allowed { .. } => {}
            }
        }
        let current = body.current_password.as_deref().unwrap_or("").to_string();
        let verify = verify_login_async(&state, Some(caller.id.clone()), current).await;
        if verify.is_err() {
            let (attempts, locked_secs) = state
                .security
                .write()
                .unwrap()
                .finalize_failed_attempt_for(&caller.ip, &acct_key);
            let delay_ms = progressive_delay_ms(attempts);
            if delay_ms > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            }
            broadcast(&state, "security", json!({ "audit": true }));
            if let Some(secs) = locked_secs {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({
                        "error": format!("Too many failed attempts. Locked for {} seconds.", secs),
                        "lockoutSeconds": secs
                    })),
                )
                    .into_response();
            }
            let left = MAX_FAILED_ATTEMPTS.saturating_sub(attempts);
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": format!("Current password is incorrect ({} attempts left)", left),
                    "attemptsLeft": left
                })),
            )
                .into_response();
        }
        state
            .security
            .write()
            .unwrap()
            .refund_reserved_attempt_for(&caller.ip, &acct_key);
    }

    let next_len = next.chars().count();
    if !(MIN_PASSWORD_LEN..=MAX_PASSWORD_LEN).contains(&next_len) {
        return json_err(
            StatusCode::BAD_REQUEST,
            &format!(
                "Password must be {} to {} characters",
                MIN_PASSWORD_LEN, MAX_PASSWORD_LEN
            ),
        );
    }
    let _permit = match state.argon2_semaphore.acquire().await {
        Ok(p) => p,
        Err(_) => return json_err(StatusCode::SERVICE_UNAVAILABLE, "Server busy"),
    };
    let next_pw = next.to_string();
    let hash_res = tokio::task::spawn_blocking(move || hash_password_argon2(&next_pw)).await;
    drop(_permit);
    let new_hash = match hash_res {
        Ok(Ok(h)) => h,
        Ok(Err(e)) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };

    let (revoked, revoked_vaults, revoked_peers) = {
        let mut dev_mgr = state.device_mgr.write().unwrap();
        if let Err(e) = dev_mgr.apply_password_hash(&caller.id, new_hash) {
            return json_err(StatusCode::BAD_REQUEST, &e);
        }
        let revoked = dev_mgr.revoke_other_sessions(&caller.id, caller.token.as_deref().unwrap_or(""));
        let (rv, rp) = dev_mgr.revoke_vault_and_peer_access(&caller.id);
        (revoked, rv, rp)
    };

    state.security.write().unwrap().log(
        "info",
        &caller.ip,
        "password_change",
        &format!(
            "{} changed their password ({} other session(s), {} vault unlock(s), {} peer grant(s) revoked)",
            caller.id, revoked, revoked_vaults, revoked_peers
        ),
    );
    broadcast(
        &state,
        "peer",
        json!({ "action": "revoked", "fromId": caller.id }),
    );
    broadcast(&state, "security", json!({ "audit": true }));

    Json(json!({
        "ok": true,
        "revokedSessions": revoked,
        "revokedVaultUnlocks": revoked_vaults,
        "revokedPeerGrants": revoked_peers,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct SettingsReq {
    #[serde(rename = "viewMode")]
    view_mode: Option<String>,
    #[serde(rename = "parallelStreams")]
    parallel_streams: Option<u8>,
    #[serde(rename = "autoAcceptContacts")]
    auto_accept_contacts: Option<bool>,
    #[serde(rename = "messageSounds")]
    message_sounds: Option<bool>,
}

async fn api_profile_settings(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<SettingsReq>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let patch = SettingsPatch {
        view_mode: body.view_mode,
        parallel_streams: body.parallel_streams,
        auto_accept_contacts: body.auto_accept_contacts,
        message_sounds: body.message_sounds,
    };
    let settings = match state
        .device_mgr
        .write()
        .unwrap()
        .update_settings(&caller.id, patch)
    {
        Ok(s) => s,
        Err(e) => return json_err(StatusCode::NOT_FOUND, &e),
    };
    Json(json!({ "ok": true, "settings": settings })).into_response()
}

async fn api_profile_avatar_upload(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    if let Some(len) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
    {
        if len > AVATAR_MAX_BYTES {
            return json_err(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Avatar must be 512 KB or smaller",
            );
        }
    }

    let mut buf: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut stream = body.into_data_stream();
    while let Some(chunk_res) = stream.next().await {
        match chunk_res {
            Ok(chunk) => {
                if buf.len() + chunk.len() > AVATAR_MAX_BYTES {
                    return json_err(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "Avatar must be 512 KB or smaller",
                    );
                }
                buf.extend_from_slice(&chunk);
            }
            Err(e) => return json_err(StatusCode::BAD_REQUEST, &e.to_string()),
        }
    }

    let Some((ext, mime)) = detect_image(&buf) else {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Only PNG, JPEG, GIF or WebP images are supported",
        );
    };

    let dir = avatar_dir(&state, &caller.id);
    if std::fs::create_dir_all(&dir).is_err() {
        return json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Cannot create avatar folder",
        );
    }
    remove_avatar_files(&state, &caller.id);
    let file_path = dir.join(format!("avatar.{}", ext));
    if std::fs::write(&file_path, &buf).is_err() {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Cannot save avatar");
    }
    if state
        .device_mgr
        .write()
        .unwrap()
        .set_avatar_ext(&caller.id, ext)
        .is_err()
    {
        return json_err(StatusCode::NOT_FOUND, "Device not found");
    }

    state.security.write().unwrap().log(
        "info",
        &caller.ip,
        "avatar_update",
        &format!("{} updated their profile photo", caller.id),
    );
    broadcast(
        &state,
        "profile",
        json!({ "action": "avatar", "id": caller.id }),
    );

    Json(json!({
        "ok": true,
        "avatarUrl": format!("/api/profile/{}/avatar", caller.id),
        "mime": mime,
    }))
    .into_response()
}

async fn api_profile_avatar_delete(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    remove_avatar_files(&state, &caller.id);
    let cleared_ext = if caller.id == ADMIN_ID { "none" } else { "" };
    if let Err(e) = state
        .device_mgr
        .write()
        .unwrap()
        .set_avatar_ext(&caller.id, cleared_ext)
    {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    broadcast(
        &state,
        "profile",
        json!({ "action": "avatar", "id": caller.id }),
    );
    Json(json!({ "ok": true })).into_response()
}

async fn api_profile_public(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let target = id.trim().to_uppercase();
    if target != ADMIN_ID
        && state
            .device_mgr
            .read()
            .unwrap()
            .get_device(&target)
            .is_none()
    {
        return json_err(StatusCode::NOT_FOUND, "Device not found");
    }
    let dev = state.device_mgr.read().unwrap().get_device(&target);
    let online = target == ADMIN_ID
        || target == caller.id
        || state
            .devices
            .read()
            .unwrap()
            .values()
            .any(|d| d.id == target);
    let (username, name, role, bio, device_model, has_avatar, created_at) = match dev {
        Some(d) => {
            let has_av = d.has_avatar();
            (
                d.username,
                d.name,
                d.role,
                d.bio,
                d.device_model,
                has_av,
                d.created_at,
            )
        }
        None if target == ADMIN_ID => {
            let admin = state.device_mgr.read().unwrap().admin_device();
            let has_av = admin.has_avatar();
            (
                admin.username,
                admin.name,
                admin.role,
                admin.bio,
                admin.device_model,
                has_av,
                admin.created_at,
            )
        }
        None => return json_err(StatusCode::NOT_FOUND, "Device not found"),
    };

    Json(json!({
        "id": target,
        "username": username,
        "name": name,
        "role": role,
        "bio": bio,
        "deviceModel": device_model,
        "hasAvatar": has_avatar,
        "avatarUrl": format!("/api/profile/{}/avatar", target),
        "createdAt": created_at,
        "online": online,
        "isSelf": target == caller.id,
    }))
    .into_response()
}

pub(crate) async fn api_profile_avatar_serve(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(resp) = enforce_access(&state, &addr, &headers) {
        return resp;
    }
    let target = id.trim().to_uppercase();
    let ext = match state.device_mgr.read().unwrap().get_device(&target) {
        Some(d) => d.avatar_ext,
        None if target == ADMIN_ID => String::new(),
        None => return json_err(StatusCode::NOT_FOUND, "No avatar set"),
    };
    if ext == "none" {
        return json_err(StatusCode::NOT_FOUND, "No avatar set");
    }
    if ext.is_empty() {
        if target == ADMIN_ID {
            return (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "image/png"),
                    (header::CACHE_CONTROL, "private, max-age=300"),
                ],
                crate::app::router::EMBED_LOGO_PNG,
            )
                .into_response();
        }
        return json_err(StatusCode::NOT_FOUND, "No avatar set");
    }
    let mime = match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        _ => return json_err(StatusCode::NOT_FOUND, "No avatar set"),
    };
    let path = avatar_dir(&state, &target).join(format!("avatar.{}", ext));
    match tokio::fs::read(&path).await {
        Ok(bytes) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, mime.to_string()),
                (header::CACHE_CONTROL, "private, max-age=60".to_string()),
            ],
            bytes,
        )
            .into_response(),
        Err(_) if target == ADMIN_ID => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "image/png"),
                (header::CACHE_CONTROL, "private, max-age=300"),
            ],
            crate::app::router::EMBED_LOGO_PNG,
        )
            .into_response(),
        Err(_) => json_err(StatusCode::NOT_FOUND, "Avatar file missing"),
    }
}
