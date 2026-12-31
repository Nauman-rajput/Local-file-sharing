use crate::domains::devices::repository::DeviceManager;
use crate::domains::file_transfer::api::{NoteItem, StorageSummary};
use crate::domains::file_transfer::exchange::ExchangeTracker;
use crate::domains::file_transfer::upload::ChunkedSession;
use crate::domains::messaging::repository::MessagingStore;
use crate::infrastructure::filesystem::temp_uploads::ActiveUploadTracker;
use crate::infrastructure::observability::metrics::Metrics;
use crate::infrastructure::security::manager::SecurityManager;
use serde::Serialize;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, RwLock};
use std::time::Instant;
use tokio::sync::broadcast;

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) received_dir: PathBuf,
    pub(crate) shared_dir: PathBuf,
    pub(crate) personal_dir: PathBuf,
    pub(crate) devices_dir: PathBuf,
    pub(crate) public_dir: PathBuf,
    pub(crate) notes_file: PathBuf,
    pub(crate) profile_dir: PathBuf,
    pub(crate) port: u16,
    pub(crate) admin_token: Option<String>,
    pub(crate) allowed_hosts: Vec<String>,
    pub(crate) sse_tx: broadcast::Sender<(String, String)>,
    pub(crate) security: Arc<RwLock<SecurityManager>>,
    pub(crate) device_mgr: Arc<RwLock<DeviceManager>>,
    pub(crate) exchange: Arc<RwLock<ExchangeTracker>>,
    pub(crate) messaging: Arc<RwLock<MessagingStore>>,
    pub(crate) notes: Arc<RwLock<Vec<NoteItem>>>,
    pub(crate) devices: Arc<RwLock<HashMap<u64, ConnectedDevice>>>,
    pub(crate) next_client_id: Arc<AtomicU64>,
    pub(crate) chunked_uploads: Arc<RwLock<HashMap<String, Arc<ChunkedSession>>>>,
    pub(crate) upload_tracker: Arc<RwLock<ActiveUploadTracker>>,
    pub(crate) metrics: Arc<Metrics>,
    pub(crate) stats_cache: Arc<RwLock<Option<(Instant, StorageSummary)>>>,
    pub(crate) argon2_semaphore: Arc<tokio::sync::Semaphore>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ConnectedDevice {
    pub(crate) id: String,
    pub(crate) ip: String,
    pub(crate) name: String,
    pub(crate) role: String,
    #[serde(rename = "isLocal")]
    pub(crate) is_local: bool,
    pub(crate) online: bool,
}
