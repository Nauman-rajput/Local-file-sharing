use crate::shared::time::now_ms;
use serde_json::json;

pub(crate) fn log_event(level: &str, event: &str, detail: &str) {
    eprintln!(
        "{}",
        json!({
            "ts": now_ms(),
            "level": level,
            "event": event,
            "detail": detail,
        })
    );
}
