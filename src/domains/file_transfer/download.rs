use crate::app::state::AppState;
use crate::domains::file_transfer::zip::{spawn_zip_stream, validate_zip32_limits, ZipEntry};
use crate::infrastructure::filesystem::safe_paths::resolve_scoped_path;
use crate::infrastructure::security::middleware::{
    enforce_access, enforce_device_path_permission, PathOp,
};
use crate::shared::errors::json_err;
use crate::shared::validation::{encode_content_disposition, get_mime};
use axum::{
    body::Body,
    extract::{ConnectInfo, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use bytes::Bytes;
use serde::Deserialize;
use std::net::SocketAddr;
use std::path::Path;
use std::time::SystemTime;
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio_util::io::ReaderStream;

#[derive(Deserialize)]
pub(crate) struct PathQuery {
    path: Option<String>,
}

pub(crate) fn collect_zip_entries_sync(abs: &Path, prefix: &str, out: &mut Vec<ZipEntry>) {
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

pub(crate) async fn serve_file_range(abs: &Path, headers: &HeaderMap, inline: bool) -> Response {
    let Ok(meta) = fs::metadata(abs).await else {
        return json_err(StatusCode::NOT_FOUND, "File not found");
    };
    if !meta.is_file() {
        return json_err(StatusCode::NOT_FOUND, "Not a file");
    }
    let total = meta.len();
    let mime = get_mime(abs);
    let fname = abs.file_name().and_then(|s| s.to_str()).unwrap_or("file");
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

pub(crate) async fn api_download(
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

pub(crate) async fn api_preview(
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
pub(crate) struct PathsReq {
    pub(crate) paths: Option<Vec<String>>,
    pub(crate) path: Option<String>,
}

pub(crate) fn receiver_to_stream(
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

pub(crate) async fn api_zip_download(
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
