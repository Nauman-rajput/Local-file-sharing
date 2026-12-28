use crate::infrastructure::network::lan;
use axum::http::{header, HeaderMap};
use std::net::SocketAddr;

pub(crate) fn is_local_ip(addr: &SocketAddr) -> bool {
    addr.ip().is_loopback()
}

/// Detects common reverse-proxy forwarding headers so proxied traffic arriving over
/// loopback is never mistakenly elevated to Host Admin.
pub(crate) fn has_proxy_headers(headers: &HeaderMap) -> bool {
    const PROXY_HEADERS: &[&str] = &[
        "x-forwarded-for",
        "forwarded",
        "x-real-ip",
        "cf-connecting-ip",
    ];
    PROXY_HEADERS.iter().any(|h| headers.contains_key(*h))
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

pub(crate) fn detect_device_name(addr: &SocketAddr, headers: &HeaderMap) -> String {
    if is_local_ip(addr) {
        return format!("{} (Laptop)", lan::get_hostname());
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
