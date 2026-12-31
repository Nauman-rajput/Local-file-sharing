use crate::app::state::AppState;
use crate::domains::devices::models::ADMIN_ID;
use crate::infrastructure::network::address::{
    client_ip_str, has_proxy_headers, host_allowed, is_local_ip,
};
use crate::infrastructure::realtime::sse::broadcast;
use crate::infrastructure::security::cookies::{extract_token, parse_cookie};
use crate::infrastructure::security::manager::ct_eq;
use crate::shared::errors::json_err;
use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::net::SocketAddr;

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

pub(crate) struct CallerIdentity {
    pub(crate) id: String,
    pub(crate) username: String,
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
    pub(crate) fn me_json(&self) -> Value {
        json!({
            "id": self.id,
            "username": self.username,
            "name": self.name,
            "role": self.role,
            "ip": self.ip,
        })
    }

    pub(crate) fn sorted_unlocked(&self) -> Vec<String> {
        let mut v: Vec<String> = self.unlocked_vaults.iter().cloned().collect();
        v.sort();
        v
    }
}

pub(crate) enum AccessCheck {
    Allowed(CallerIdentity),
    Blocked,
    AuthRequired,
    PendingApproval(CallerIdentity),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathOp {
    Read,
    Write,
    Delete,
}

pub(crate) fn is_builtin_ui_asset(path: &str) -> bool {
    path == "/"
        || path
            .strip_prefix('/')
            .is_some_and(|r| crate::app::router::STATIC_ALLOWED_FILES.contains(&r))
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
        .map(|s| {
            s.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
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

pub(crate) fn check_access(
    state: &AppState,
    addr: &SocketAddr,
    headers: &HeaderMap,
) -> AccessCheck {
    if is_admin_request(state, addr, headers) {
        let dev_mgr = state.device_mgr.read().unwrap();
        let admin = dev_mgr.admin_device();
        let unlocked = dev_mgr.admin_unlocked_vaults();
        return AccessCheck::Allowed(CallerIdentity {
            id: ADMIN_ID.to_string(),
            username: String::new(),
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
        username: dev.username,
        name: dev.name,
        role: dev.role,
        ip: ip.clone(),
        is_local: false,
        token: Some(token),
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

pub(crate) fn enforce_device_path_permission(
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
                    if is_unlocked || has_all_storage || has_grant {
                        Ok(())
                    } else if is_owner {
                        Err((
                            StatusCode::FORBIDDEN,
                            Json(json!({
                                "error": "Your vault is locked. Enter your account password to unlock it.",
                                "vaultLocked": true,
                                "vaultId": owner_id,
                            })),
                        )
                            .into_response())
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
                        if is_unlocked {
                            Ok(())
                        } else {
                            Err((
                                StatusCode::FORBIDDEN,
                                Json(json!({
                                    "error": "Your vault is locked. Enter your account password to unlock it.",
                                    "vaultLocked": true,
                                    "vaultId": owner_id,
                                })),
                            )
                                .into_response())
                        }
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

    Err(json_err(
        StatusCode::FORBIDDEN,
        "Access denied for this path",
    ))
}

pub(crate) fn enforce_lan_write(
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

pub(crate) fn enforce_lan_delete(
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
pub(crate) async fn security_middleware(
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
        if let Some(origin) = req
            .headers()
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
        {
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
