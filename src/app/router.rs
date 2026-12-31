use crate::app::state::AppState;
use crate::domains::admin::api::{
    api_admin_dashboard, api_admin_delete_user, api_admin_terminate_peer, api_info,
    api_open_folder, api_qr, api_security_device, api_security_overview, api_security_pin_legacy,
    api_security_policy,
};
use crate::domains::auth::api::{
    api_auth_cookie_consent, api_auth_lock_vault, api_auth_login, api_auth_logout, api_auth_pair,
    api_auth_register, api_auth_status, api_auth_unlock_vault, api_auth_verify,
};
use crate::domains::devices::api::{
    api_peer_request, api_peer_respond, api_peer_revoke, api_peers, api_storage_grant_all,
    api_storage_request_all,
};
use crate::domains::file_transfer::api::{
    api_add_note, api_create_folder, api_delete, api_delete_note, api_get_notes, api_list_files,
    api_rename, api_share_files,
};
use crate::domains::file_transfer::download::{api_download, api_preview, api_zip_download};
use crate::domains::file_transfer::upload::{
    api_upload_abort, api_upload_chunk, api_upload_complete, api_upload_direct, api_upload_init,
};
use crate::domains::{messaging, profiles};
use crate::infrastructure::filesystem::safe_paths::strip_win_unc;
use crate::infrastructure::network::address::is_local_ip;
use crate::infrastructure::realtime::sse::api_events;
use crate::infrastructure::security::cookies::build_admin_cookie;
use crate::infrastructure::security::manager::ct_eq;
use crate::infrastructure::security::middleware::security_middleware;
use crate::shared::validation::get_mime;
use axum::{
    extract::{ConnectInfo, DefaultBodyLimit, Path as AxumPath, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Router,
};
use serde::Deserialize;
use std::net::SocketAddr;
use std::path::{Component, Path};
use tokio::fs;

pub(crate) const EMBED_INDEX: &str = include_str!("../../public/index.html");
pub(crate) const EMBED_ERROR_HTML: &str = include_str!("../../public/error.html");
pub(crate) const EMBED_STYLES: &str = include_str!("../../public/styles.css");
pub(crate) const EMBED_REDESIGN: &str = include_str!("../../public/redesign.css");
pub(crate) const EMBED_APP: &str = include_str!("../../public/app.js");
pub(crate) const EMBED_LOGO_SVG: &str = include_str!("../../public/logo.svg");
pub(crate) const EMBED_LOGO_PNG: &[u8] = include_bytes!("../../public/logo.png");
pub(crate) const EMBED_LOGO_ICO: &[u8] = include_bytes!("../../public/logo.ico");

pub(crate) const EMBED_JS_MODULES: &[(&str, &str)] = &[
    (
        "assets/js/app.js",
        include_str!("../../public/assets/js/app.js"),
    ),
    (
        "assets/js/core/state.js",
        include_str!("../../public/assets/js/core/state.js"),
    ),
    (
        "assets/js/core/registry.js",
        include_str!("../../public/assets/js/core/registry.js"),
    ),
    (
        "assets/js/core/api.js",
        include_str!("../../public/assets/js/core/api.js"),
    ),
    (
        "assets/js/core/events.js",
        include_str!("../../public/assets/js/core/events.js"),
    ),
    (
        "assets/js/utils/format.js",
        include_str!("../../public/assets/js/utils/format.js"),
    ),
    (
        "assets/js/components/toast.js",
        include_str!("../../public/assets/js/components/toast.js"),
    ),
    (
        "assets/js/components/sound.js",
        include_str!("../../public/assets/js/components/sound.js"),
    ),
    (
        "assets/js/components/notifications.js",
        include_str!("../../public/assets/js/components/notifications.js"),
    ),
    (
        "assets/js/features/auth/index.js",
        include_str!("../../public/assets/js/features/auth/index.js"),
    ),
    (
        "assets/js/features/devices/index.js",
        include_str!("../../public/assets/js/features/devices/index.js"),
    ),
    (
        "assets/js/features/transfers/files.js",
        include_str!("../../public/assets/js/features/transfers/files.js"),
    ),
    (
        "assets/js/features/transfers/upload.js",
        include_str!("../../public/assets/js/features/transfers/upload.js"),
    ),
    (
        "assets/js/features/transfers/notes.js",
        include_str!("../../public/assets/js/features/transfers/notes.js"),
    ),
    (
        "assets/js/features/messaging/index.js",
        include_str!("../../public/assets/js/features/messaging/index.js"),
    ),
    (
        "assets/js/features/profile/index.js",
        include_str!("../../public/assets/js/features/profile/index.js"),
    ),
    (
        "assets/js/features/admin/index.js",
        include_str!("../../public/assets/js/features/admin/index.js"),
    ),
];

pub(crate) const STATIC_ALLOWED_FILES: &[&str] = &[
    "index.html",
    "error.html",
    "styles.css",
    "redesign.css",
    "app.js",
    "logo.svg",
    "logo.png",
    "logo.ico",
    "assets/js/app.js",
    "assets/js/core/state.js",
    "assets/js/core/registry.js",
    "assets/js/core/api.js",
    "assets/js/core/events.js",
    "assets/js/utils/format.js",
    "assets/js/components/toast.js",
    "assets/js/components/sound.js",
    "assets/js/components/notifications.js",
    "assets/js/features/auth/index.js",
    "assets/js/features/devices/index.js",
    "assets/js/features/transfers/files.js",
    "assets/js/features/transfers/upload.js",
    "assets/js/features/transfers/notes.js",
    "assets/js/features/messaging/index.js",
    "assets/js/features/profile/index.js",
    "assets/js/features/admin/index.js",
];

#[derive(Deserialize)]
pub(crate) struct IndexQuery {
    admin: Option<String>,
}

// ---------- Static frontend serving ----------
pub(crate) async fn serve_index(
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

pub(crate) fn wants_html_error_page(rel: &str, headers: &HeaderMap) -> bool {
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

pub(crate) async fn serve_static(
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

    let all_normal = {
        let mut comps = Path::new(rel).components().peekable();
        comps.peek().is_some() && comps.all(|c| matches!(c, Component::Normal(_)))
    };

    if all_normal && STATIC_ALLOWED_FILES.contains(&rel) {
        let disk_path = state.public_dir.join(rel);
        if let (Ok(pub_canon), Ok(disk_canon)) = (
            std::fs::canonicalize(&state.public_dir).map(strip_win_unc),
            std::fs::canonicalize(&disk_path).map(strip_win_unc),
        ) {
            if disk_canon.starts_with(&pub_canon) && disk_canon.is_file() {
                if let Ok(bytes) = fs::read(&disk_canon).await {
                    let mime = if rel == "logo.ico" {
                        "image/x-icon".to_string()
                    } else if rel.ends_with(".js") {
                        "application/javascript; charset=utf-8".to_string()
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

    if let Some((_, body)) = EMBED_JS_MODULES.iter().find(|(p, _)| *p == rel) {
        return (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            )],
            *body,
        )
            .into_response();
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

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/api/auth/status", get(api_auth_status))
        .route("/api/auth/register", post(api_auth_register))
        .route("/api/auth/login", post(api_auth_login))
        .route("/api/auth/unlock-vault", post(api_auth_unlock_vault))
        .route("/api/auth/lock-vault", post(api_auth_lock_vault))
        .route("/api/auth/logout", post(api_auth_logout))
        .route("/api/auth/cookie-consent", post(api_auth_cookie_consent))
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
        .route("/api/files/share", post(api_share_files))
        .route("/api/folders", post(api_create_folder))
        .route("/api/upload", post(api_upload_direct))
        .route("/api/upload/init", post(api_upload_init))
        .route("/api/upload/chunk", post(api_upload_chunk))
        .route("/api/upload/complete", post(api_upload_complete))
        .route("/api/upload/abort", post(api_upload_abort))
        .route("/api/notes", get(api_get_notes).post(api_add_note))
        .route("/api/notes/{id}", delete(api_delete_note))
        .merge(profiles::api::router())
        .merge(messaging::api::router())
        .route("/{*path}", get(|st, h, p| serve_static(st, h, Some(p))))
        .layer(DefaultBodyLimit::disable())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_middleware,
        ))
        .with_state(state)
}
