use std::sync::atomic::AtomicU64;

#[derive(Debug, Default)]
pub(crate) struct Metrics {
    pub(crate) uploads_completed: AtomicU64,
    pub(crate) uploads_failed: AtomicU64,
    pub(crate) persistence_errors: AtomicU64,
    pub(crate) auth_failures: AtomicU64,
}
