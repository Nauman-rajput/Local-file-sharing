use axum::http::{header, HeaderMap, HeaderValue};

pub(crate) fn parse_cookie(headers: &HeaderMap, key: &str) -> Option<String> {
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

pub(crate) fn extract_token(headers: &HeaderMap) -> Option<String> {
    if let Some(tok) = parse_cookie(headers, "ld_token") {
        return Some(tok);
    }
    headers
        .get("x-auth-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

pub(crate) fn build_session_cookie(token: &str) -> HeaderValue {
    let cookie = format!(
        "ld_token={}; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400",
        token
    );
    HeaderValue::from_str(&cookie).unwrap_or_else(|_| HeaderValue::from_static(""))
}

pub(crate) fn build_clear_cookie() -> HeaderValue {
    HeaderValue::from_static("ld_token=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
}

pub(crate) fn build_admin_cookie(token: &str) -> HeaderValue {
    let cookie = format!("ld_admin={}; Path=/; HttpOnly; SameSite=Strict", token);
    HeaderValue::from_str(&cookie).unwrap_or_else(|_| HeaderValue::from_static(""))
}
