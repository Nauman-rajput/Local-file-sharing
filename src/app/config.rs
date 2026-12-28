use crate::infrastructure::filesystem::temp_uploads::DEFAULT_UPLOAD_IDLE_SECS;
use std::path::PathBuf;
use std::time::Duration;

pub struct AppConfig {
    pub received_dir: PathBuf,
    pub shared_dir: PathBuf,
    pub personal_dir: PathBuf,
    pub devices_dir: PathBuf,
    pub public_dir: PathBuf,
    pub profile_dir: PathBuf,
    pub notes_file: PathBuf,
    pub devices_file: PathBuf,
    pub file_meta_file: PathBuf,
    pub exchanges_file: PathBuf,
    pub contacts_file: PathBuf,
    pub messages_file: PathBuf,
    pub initial_pin_env: Option<String>,
    pub default_port: u16,
    pub admin_token: Option<String>,
    pub allowed_hosts: Vec<String>,
    pub upload_idle_timeout: Duration,
}

impl AppConfig {
    pub fn from_env() -> Self {
        let base_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let received_dir = std::env::var("RECEIVED_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| base_dir.join("Received"));
        let shared_dir = std::env::var("SHARED_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| base_dir.join("Shared"));
        let personal_dir = std::env::var("PERSONAL_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| base_dir.join("Personal"));
        let devices_dir = std::env::var("DEVICES_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| base_dir.join("Devices"));

        let initial_pin_env = std::env::var("LOCALDROP_PIN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let default_port: u16 = std::env::var("PORT")
            .ok()
            .or_else(|| std::env::args().nth(1))
            .and_then(|s| s.parse().ok())
            .unwrap_or(8080);

        let admin_token: Option<String> = std::env::var("LOCALDROP_ADMIN_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| s.len() >= 16);

        let allowed_hosts: Vec<String> = std::env::var("LOCALDROP_ALLOWED_HOSTS")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let upload_idle_secs: u64 = std::env::var("LOCALDROP_UPLOAD_IDLE_SECS")
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|&v| v >= 30)
            .unwrap_or(DEFAULT_UPLOAD_IDLE_SECS);

        Self {
            received_dir,
            shared_dir,
            personal_dir,
            devices_dir,
            public_dir: base_dir.join("public"),
            profile_dir: base_dir.join("Profile"),
            notes_file: base_dir.join(".localdrop_notes.json"),
            devices_file: base_dir.join(".localdrop_devices.json"),
            file_meta_file: base_dir.join(".localdrop_file_meta.json"),
            exchanges_file: base_dir.join(".localdrop_exchanges.json"),
            contacts_file: base_dir.join(".localdrop_contacts.json"),
            messages_file: base_dir.join(".localdrop_messages.jsonl"),
            initial_pin_env,
            default_port,
            admin_token,
            allowed_hosts,
            upload_idle_timeout: Duration::from_secs(upload_idle_secs),
        }
    }
}
