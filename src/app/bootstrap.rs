use crate::app::config::AppConfig;
use crate::app::router::build_router;
use crate::app::state::AppState;
use crate::domains::devices::repository::DeviceManager;
use crate::domains::file_transfer::api::NoteItem;
use crate::domains::file_transfer::exchange::ExchangeTracker;
use crate::domains::messaging::repository::MessagingStore;
use crate::infrastructure::filesystem::safe_paths::{
    ensure_category_dirs, ensure_device_dirs, strip_win_unc,
};
use crate::infrastructure::filesystem::temp_uploads::{
    cleanup_orphaned_part_files, ActiveUploadTracker,
};
use crate::infrastructure::network::lan;
use crate::infrastructure::observability::logging::log_event;
use crate::infrastructure::observability::metrics::Metrics;
use crate::infrastructure::security::manager::SecurityManager;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::fs;
use tokio::net::TcpListener;
use tokio::sync::broadcast;

pub async fn run() {
    let cfg = AppConfig::from_env();

    let _ = std::fs::create_dir_all(&cfg.profile_dir);
    let profile_dir = std::fs::canonicalize(&cfg.profile_dir)
        .map(strip_win_unc)
        .unwrap_or(cfg.profile_dir);

    ensure_category_dirs(&cfg.received_dir);
    ensure_category_dirs(&cfg.shared_dir);
    ensure_category_dirs(&cfg.personal_dir);
    let _ = std::fs::create_dir_all(&cfg.devices_dir);

    let received_dir = std::fs::canonicalize(&cfg.received_dir)
        .map(strip_win_unc)
        .unwrap_or(cfg.received_dir);
    let shared_dir = std::fs::canonicalize(&cfg.shared_dir)
        .map(strip_win_unc)
        .unwrap_or(cfg.shared_dir);
    let personal_dir = std::fs::canonicalize(&cfg.personal_dir)
        .map(strip_win_unc)
        .unwrap_or(cfg.personal_dir);
    let devices_dir = std::fs::canonicalize(&cfg.devices_dir)
        .map(strip_win_unc)
        .unwrap_or(cfg.devices_dir);

    let admin_default_name = format!("{} (Laptop)", lan::get_hostname());
    let device_mgr = DeviceManager::load(cfg.devices_file, admin_default_name);
    for dev_id in device_mgr.registered_device_ids() {
        ensure_device_dirs(&devices_dir, &dev_id);
    }

    let messaging_store = MessagingStore::load(cfg.contacts_file, cfg.messages_file);
    let exchange_tracker = ExchangeTracker::load(cfg.file_meta_file, cfg.exchanges_file);

    let initial_notes: Vec<NoteItem> = std::fs::read_to_string(&cfg.notes_file)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let security_mgr = SecurityManager::new(cfg.initial_pin_env);
    let startup_pin = security_mgr.pin.clone();
    let startup_pin_on = security_mgr.policy.pin_enabled;

    let mut listener_opt = None;
    let mut active_port = cfg.default_port;
    for attempt in 0..10u16 {
        let try_port = cfg.default_port.saturating_add(attempt);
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

    let state = AppState {
        received_dir: received_dir.clone(),
        shared_dir: shared_dir.clone(),
        personal_dir: personal_dir.clone(),
        devices_dir: devices_dir.clone(),
        public_dir: cfg.public_dir,
        notes_file: cfg.notes_file,
        profile_dir,
        port: active_port,
        admin_token: cfg.admin_token.clone(),
        allowed_hosts: cfg.allowed_hosts,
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
        argon2_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
    };

    // Supervised background janitor for abandoned chunked uploads
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let cleanup_map = state.chunked_uploads.clone();
    let cleanup_tracker = state.upload_tracker.clone();
    let upload_idle_timeout = cfg.upload_idle_timeout;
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

    let app = build_router(state);

    let ifaces = lan::get_lan_interfaces(active_port);
    let primary_url = ifaces
        .first()
        .map(|i| i.url.clone())
        .unwrap_or_else(|| format!("http://127.0.0.1:{}", active_port));

    println!();
    println!("===============================================================");
    println!("   LocalDrop [RUST TURBO + MULTI-DEVICE VAULTS] — Live!");
    println!("===============================================================");
    if let Some(ref tok) = cfg.admin_token {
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
