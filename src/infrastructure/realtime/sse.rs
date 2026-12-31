use crate::app::state::{AppState, ConnectedDevice};
use crate::domains::devices::api::{get_device_stats, get_device_stats_for_viewer};
use crate::domains::devices::models::ADMIN_ID;
use crate::infrastructure::security::middleware::enforce_access;
use axum::{
    extract::{ConnectInfo, State},
    http::HeaderMap,
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
};
use serde_json::Value;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::broadcast;

pub(crate) fn filter_sse_event(
    ev: &str,
    data: &str,
    viewer_id: &str,
    viewer_is_admin: bool,
    viewer_all_storage: bool,
) -> String {
    // Connected devices list (and IPs) are strictly Admin-only, even for All-Storage holders.
    if ev == "devices" {
        return if viewer_is_admin {
            data.to_string()
        } else {
            r#"{"count":0,"devices":[]}"#.to_string()
        };
    }
    if viewer_is_admin || viewer_all_storage {
        return data.to_string();
    }
    if !matches!(
        ev,
        "files" | "peer_file" | "exchange" | "peer" | "storage_perm"
    ) {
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

pub(crate) fn broadcast(state: &AppState, event: &str, payload: Value) {
    let _ = state.sse_tx.send((event.to_string(), payload.to_string()));
}

pub(crate) struct DeviceGuard {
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

pub(crate) async fn api_events(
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
    broadcast(&state, "devices", stats);
    let initial_devices = get_device_stats_for_viewer(&state, &viewer_id, viewer_is_admin);

    let rx = state.sse_tx.subscribe();
    let guard = DeviceGuard {
        state: state.clone(),
        id,
    };

    let stream = async_stream::stream(
        state.clone(),
        rx,
        guard,
        initial_devices,
        viewer_id,
        viewer_is_admin,
    );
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
            fn poll_next(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Option<Self::Item>> {
                self.0.poll_recv(cx)
            }
        }
        ReceiverStream(mrx)
    }
}

// ---------- File Listing (Scopes, Vaults, Personal, All-Storage & Categories) ----------
