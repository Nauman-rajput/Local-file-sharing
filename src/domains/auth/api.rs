use crate::app::state::AppState;
use crate::domains::auth::service::verify_login_async;
use crate::domains::devices::api::get_device_stats;
use crate::domains::devices::models::{normalize_username, validate_username, LoginErr, ADMIN_ID};
use crate::domains::devices::repository::{
    hash_password_argon2, MAX_PASSWORD_LEN, MIN_PASSWORD_LEN,
};
use crate::infrastructure::filesystem::safe_paths::ensure_device_dirs;
use crate::infrastructure::network::address::{client_ip_str, detect_device_name};
use crate::infrastructure::realtime::sse::broadcast;
use crate::infrastructure::security::cookies::{
    build_clear_cookie, build_session_cookie_with_persistence, extract_token,
};
use crate::infrastructure::security::manager::{ct_eq, AttemptReservation};
use crate::infrastructure::security::middleware::{
    check_access, enforce_access, is_admin_request, AccessCheck,
};
use crate::shared::errors::json_err;
use axum::{
    extract::{ConnectInfo, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;

pub(crate) async fn api_auth_status(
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

    let cookie_persistent = extract_token(&headers)
        .and_then(|t| state.device_mgr.read().unwrap().get_session(&t, &ip))
        .map(|s| s.persistent)
        .unwrap_or(false);

    Json(json!({
        "authorized": authorized,
        "blocked": blocked,
        "approvalRequired": approval_required,
        "joinPinRequired": join_pin_required,
        "pinEnabled": pin_enabled,
        "qrPaired": qr_paired,
        "isLocal": is_local,
        "cookiePersistent": cookie_persistent,
        "lockoutSeconds": lockout_secs,
        "me": me_json,
        "unlockedVaults": unlocked_vaults,
        "allStorageGranted": all_storage_granted,
        "allStoragePending": all_storage_pending,
        "policy": policy,
    }))
}

#[derive(Deserialize)]
pub(crate) struct RegisterReq {
    pub(crate) name: Option<String>,
    pub(crate) username: Option<String>,
    pub(crate) password: Option<String>,
    #[serde(rename = "joinPin")]
    pub(crate) join_pin: Option<String>,
    #[serde(rename = "rememberCookies")]
    pub(crate) remember_cookies: Option<bool>,
}

pub(crate) async fn api_auth_register(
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
            return json_err(
                StatusCode::FORBIDDEN,
                "This device is blocked by laptop host",
            );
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
        let needs_join_pin =
            !is_local && sec.policy.pin_enabled && !sec.qr_approved_ips.contains(&ip);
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
            let left = crate::infrastructure::security::manager::MAX_FAILED_ATTEMPTS
                .saturating_sub(attempts);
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
        return json_err(
            StatusCode::BAD_REQUEST,
            "Device name must be 1 to 40 characters",
        );
    }
    let pw_len = password.chars().count();
    if !(MIN_PASSWORD_LEN..=MAX_PASSWORD_LEN).contains(&pw_len) {
        return json_err(
            StatusCode::BAD_REQUEST,
            &format!(
                "Device password must be {} to {} characters",
                MIN_PASSWORD_LEN, MAX_PASSWORD_LEN
            ),
        );
    }
    let clean_username = if let Some(ref raw_u) = body.username {
        match validate_username(raw_u) {
            Ok(u) => {
                if !u.is_empty() && state.device_mgr.read().unwrap().is_username_taken(&u, None) {
                    return json_err(StatusCode::CONFLICT, "Username is already taken");
                }
                u
            }
            Err(e) => return json_err(StatusCode::BAD_REQUEST, &e),
        }
    } else {
        String::new()
    };
    let _permit = match state.argon2_semaphore.acquire().await {
        Ok(p) => p,
        Err(_) => return json_err(StatusCode::SERVICE_UNAVAILABLE, "Server busy"),
    };
    let pw_for_hash = password.clone();
    let pw_hash =
        match tokio::task::spawn_blocking(move || hash_password_argon2(&pw_for_hash)).await {
            Ok(Ok(h)) => h,
            Ok(Err(e)) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e),
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
        };
    drop(_permit);

    let persistent = body.remember_cookies.unwrap_or(false);
    let (dev, token) = {
        let mut dev_mgr = state.device_mgr.write().unwrap();
        let dev = match dev_mgr.register_device_with_hash_and_username(
            &name,
            pw_hash,
            &ip,
            if clean_username.is_empty() {
                None
            } else {
                Some(&clean_username)
            },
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
        let token = match dev_mgr.create_session_with_options(&dev.id, &ip, persistent) {
            Ok(t) => t,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e),
        };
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
        "username": dev.username,
        "name": dev.name,
        "role": dev.role,
        "ip": ip,
        "createdAt": dev.created_at,
    });
    let mut resp = Json(json!({
        "ok": true,
        "device": dev_json,
        "approvalRequired": approval_required,
        "cookiePersistent": persistent,
    }))
    .into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        build_session_cookie_with_persistence(&token, persistent),
    );
    resp
}

#[derive(Deserialize)]
pub(crate) struct LoginReq {
    pub(crate) identifier: Option<String>,
    pub(crate) username: Option<String>,
    #[serde(rename = "deviceId")]
    pub(crate) device_id: Option<String>,
    pub(crate) password: Option<String>,
    #[serde(rename = "joinPin")]
    pub(crate) join_pin: Option<String>,
    #[serde(rename = "rememberCookies")]
    pub(crate) remember_cookies: Option<bool>,
}

pub(crate) async fn api_auth_login(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<LoginReq>,
) -> Response {
    let ip = client_ip_str(&addr);
    let is_local = is_admin_request(&state, &addr, &headers);
    let password = body.password.unwrap_or_default();
    let join_pin = body.join_pin.unwrap_or_default().trim().to_string();
    let raw_ident = body
        .identifier
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            body.username
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            body.device_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("")
        .to_string();
    if raw_ident.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "Username or Device ID is required");
    }

    let resolved_res = state
        .device_mgr
        .read()
        .unwrap()
        .resolve_login_identifier(&raw_ident);
    let acct_key = match &resolved_res {
        Ok(Some(id)) => id.clone(),
        _ => normalize_username(&raw_ident),
    };

    if !is_local {
        let mut sec = state.security.write().unwrap();
        if sec.is_blocked(&ip) {
            return json_err(
                StatusCode::FORBIDDEN,
                "This device is blocked by laptop host",
            );
        }
        let needs_join_pin = sec.policy.pin_enabled && !sec.qr_approved_ips.contains(&ip);
        if needs_join_pin && !ct_eq(&sec.pin, &join_pin) {
            let (attempts, locked_secs) = sec.record_failed_attempt_for(&ip, &acct_key);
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
            let left = crate::infrastructure::security::manager::MAX_FAILED_ATTEMPTS
                .saturating_sub(attempts);
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": format!("Incorrect LAN Join PIN ({} attempts left)", left),
                    "attemptsLeft": left
                })),
            )
                .into_response();
        }
        match sec.check_and_reserve_attempt_for(&ip, &acct_key) {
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

    let login_res = match resolved_res {
        Err(e) => Err(e),
        Ok(Some(dev_id)) => verify_login_async(&state, Some(dev_id), password).await,
        Ok(None) => Err(LoginErr::Invalid),
    };

    match login_res {
        Ok(dev) => {
            if !is_local && dev.id == ADMIN_ID {
                state
                    .security
                    .write()
                    .unwrap()
                    .refund_reserved_attempt_for(&ip, &acct_key);
                return json_err(
                    StatusCode::FORBIDDEN,
                    "Admin account is only accessible from the local host laptop",
                );
            }
            if dev.role != "admin" {
                ensure_device_dirs(&state.devices_dir, &dev.id);
            }
            let persistent = body.remember_cookies.unwrap_or(false);
            let token = {
                let mut dev_mgr = state.device_mgr.write().unwrap();
                dev_mgr.touch_device_ip(&dev.id, &ip);
                match dev_mgr.create_session_with_options(&dev.id, &ip, persistent) {
                    Ok(t) => t,
                    Err(e) => {
                        if !is_local {
                            state
                                .security
                                .write()
                                .unwrap()
                                .refund_reserved_attempt_for(&ip, &acct_key);
                        }
                        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e);
                    }
                }
            };

            let approval_required = {
                let mut sec = state.security.write().unwrap();
                if !is_local {
                    sec.refund_reserved_attempt_for(&ip, &acct_key);
                }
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
                "username": dev.username,
                "name": dev.name,
                "role": dev.role,
                "ip": ip,
                "createdAt": dev.created_at,
            });
            let mut resp = Json(json!({
                "ok": true,
                "device": dev_json,
                "approvalRequired": approval_required,
                "cookiePersistent": persistent,
            }))
            .into_response();
            resp.headers_mut().insert(
                header::SET_COOKIE,
                build_session_cookie_with_persistence(&token, persistent),
            );
            resp
        }
        Err(LoginErr::UsernameRequired) => {
            if !is_local {
                state
                    .security
                    .write()
                    .unwrap()
                    .refund_reserved_attempt_for(&ip, &acct_key);
            }
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": "This account has a username set. Please sign in with your username.",
                    "usernameRequired": true
                })),
            )
                .into_response()
        }
        Err(LoginErr::Ambiguous) => {
            if !is_local {
                state
                    .security
                    .write()
                    .unwrap()
                    .refund_reserved_attempt_for(&ip, &acct_key);
            }
            (
                StatusCode::CONFLICT,
                Json(json!({
                    "error": "Multiple devices match this password. Please enter your Device ID (e.g. LD-1234) too.",
                    "ambiguous": true
                })),
            )
                .into_response()
        }
        Err(LoginErr::Invalid) => {
            if is_local {
                return json_err(
                    StatusCode::UNAUTHORIZED,
                    "Invalid username/Device ID or password",
                );
            }
            state.metrics.auth_failures.fetch_add(1, Ordering::Relaxed);
            let (attempts, locked_secs) = state
                .security
                .write()
                .unwrap()
                .finalize_failed_attempt_for(&ip, &acct_key);
            let delay_ms = crate::infrastructure::security::manager::progressive_delay_ms(attempts);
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
                let left = crate::infrastructure::security::manager::MAX_FAILED_ATTEMPTS
                    .saturating_sub(attempts);
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "error": format!("Invalid username/Device ID or password ({} attempts left)", left),
                        "attemptsLeft": left
                    })),
                )
                    .into_response()
            }
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct UnlockVaultReq {
    pub(crate) identifier: Option<String>,
    #[serde(rename = "deviceId")]
    pub(crate) device_id: Option<String>,
    pub(crate) password: Option<String>,
}

pub(crate) async fn api_auth_unlock_vault(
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
    let raw_ident = body
        .identifier
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            body.device_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("")
        .to_string();
    if raw_ident.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "Username or Device ID is required");
    }
    let resolved_id = state
        .device_mgr
        .read()
        .unwrap()
        .resolve_device_identifier(&raw_ident);
    let acct_key = format!(
        "vault:{}",
        resolved_id
            .clone()
            .unwrap_or_else(|| normalize_username(&raw_ident))
    );

    if !caller.is_local {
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

    let verify_res = match resolved_id {
        Some(dev_id) => verify_login_async(&state, Some(dev_id), password).await,
        None => Err(LoginErr::Invalid),
    };

    match verify_res {
        Ok(target_dev) => {
            if !caller.is_local {
                state
                    .security
                    .write()
                    .unwrap()
                    .refund_reserved_attempt_for(&caller.ip, &acct_key);
            }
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
        Err(LoginErr::UsernameRequired) | Err(LoginErr::Ambiguous) => {
            if !caller.is_local {
                state
                    .security
                    .write()
                    .unwrap()
                    .refund_reserved_attempt_for(&caller.ip, &acct_key);
            }
            (
                StatusCode::CONFLICT,
                Json(json!({
                    "error": "Multiple devices share this password. Please also enter the Device ID (e.g. LD-1234).",
                    "ambiguous": true
                })),
            )
                .into_response()
        }
        Err(LoginErr::Invalid) => {
            if caller.is_local {
                return json_err(StatusCode::UNAUTHORIZED, "Incorrect vault password");
            }
            let (attempts, locked_secs) = state
                .security
                .write()
                .unwrap()
                .finalize_failed_attempt_for(&caller.ip, &acct_key);
            let delay_ms = crate::infrastructure::security::manager::progressive_delay_ms(attempts);
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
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
                let left = crate::infrastructure::security::manager::MAX_FAILED_ATTEMPTS.saturating_sub(attempts);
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

#[derive(Deserialize)]
pub(crate) struct LockVaultReq {
    #[serde(rename = "deviceId")]
    pub(crate) device_id: Option<String>,
}

pub(crate) async fn api_auth_lock_vault(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<LockVaultReq>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let target_id = body
        .device_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_uppercase())
        .unwrap_or_else(|| caller.id.clone());

    let unlocked_list = {
        let mut dev_mgr = state.device_mgr.write().unwrap();
        if caller.is_local {
            dev_mgr.lock_vault_for_admin(&target_id)
        } else if let Some(ref tok) = caller.token {
            dev_mgr
                .lock_vault_for_session(tok, &target_id)
                .unwrap_or_default()
        } else {
            Vec::new()
        }
    };

    state.security.write().unwrap().log(
        "info",
        &caller.ip,
        "vault_lock",
        &format!("{} locked vault {}", caller.id, target_id),
    );
    broadcast(&state, "security", json!({ "audit": true }));

    Json(json!({
        "ok": true,
        "lockedId": target_id,
        "unlockedVaults": unlocked_list,
    }))
    .into_response()
}

pub(crate) async fn api_auth_logout(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let ip = client_ip_str(&addr);
    if let Some(tok) = extract_token(&headers) {
        let revoked_dev = state.device_mgr.write().unwrap().revoke_session(&tok);
        state.security.write().unwrap().sessions.remove(&tok);
        if let Some(dev_id) = revoked_dev {
            state.security.write().unwrap().log(
                "info",
                &ip,
                "logout",
                &format!("{} signed out", dev_id),
            );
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
pub(crate) struct CookieConsentReq {
    pub(crate) accept: bool,
}

/// Upgrades or downgrades the caller's active `ld_token` cookie/session based on cookie consent.
pub(crate) async fn api_auth_cookie_consent(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CookieConsentReq>,
) -> Response {
    let caller = match enforce_access(&state, &addr, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if caller.is_local {
        return Json(json!({ "ok": true, "persistent": body.accept })).into_response();
    }
    let Some(tok) = caller.token.or_else(|| extract_token(&headers)) else {
        return json_err(StatusCode::UNAUTHORIZED, "Active session cookie required");
    };
    match state
        .device_mgr
        .write()
        .unwrap()
        .set_session_persistence(&tok, body.accept)
    {
        Ok(true) => {}
        Ok(false) => return json_err(StatusCode::UNAUTHORIZED, "Session not found"),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }

    let detail = if body.accept {
        format!("{} accepted persistent login cookies", caller.id)
    } else {
        format!(
            "{} declined persistent login cookies (session only)",
            caller.id
        )
    };
    state
        .security
        .write()
        .unwrap()
        .log("info", &caller.ip, "cookie_consent", &detail);
    broadcast(&state, "security", json!({ "audit": true }));

    let mut resp = Json(json!({ "ok": true, "persistent": body.accept })).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        build_session_cookie_with_persistence(&tok, body.accept),
    );
    resp
}

#[derive(Deserialize)]
pub(crate) struct PinVerifyReq {
    pin: Option<String>,
}

pub(crate) async fn api_auth_verify(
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
        return json_err(
            StatusCode::FORBIDDEN,
            "This device is blocked by laptop host",
        );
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
            let left = crate::infrastructure::security::manager::MAX_FAILED_ATTEMPTS
                .saturating_sub(attempts);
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
pub(crate) struct PairReq {
    token: Option<String>,
}

/// 1-Tap QR Pairing: approves the phone IP (bypassing optional Join PIN & manual approval)
/// while letting new phones immediately set their Device Name & Password to get their Unique ID.
pub(crate) async fn api_auth_pair(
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
        return json_err(
            StatusCode::FORBIDDEN,
            "This device is blocked by laptop host",
        );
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
