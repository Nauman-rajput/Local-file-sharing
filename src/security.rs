use rand::Rng;
use serde::Serialize;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const MAX_FAILED_ATTEMPTS: u32 = 5;
pub const LOCKOUT_DURATION: Duration = Duration::from_secs(5 * 60);
pub const MAX_REGISTRATIONS_PER_WINDOW: usize = 5;
pub const REGISTRATION_WINDOW: Duration = Duration::from_secs(10 * 60);
pub const MAX_AUDIT_ENTRIES: usize = 60;

#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent {
    pub time: u64,
    pub level: String, // "info" | "warn" | "danger"
    pub ip: String,
    pub action: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PendingDevice {
    pub ip: String,
    pub name: String,
    #[serde(rename = "requestedAt")]
    pub requested_at: u64,
}

#[derive(Debug, Clone)]
pub struct FailedAttemptRecord {
    pub count: u32,
    pub locked_until: Option<Instant>,
    pub last: Instant,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecurityPolicy {
    #[serde(rename = "pinEnabled")]
    pub pin_enabled: bool,
    #[serde(rename = "requireApproval")]
    pub require_approval: bool,
    #[serde(rename = "protectDelete")]
    pub protect_delete: bool,
    #[serde(rename = "readOnlyLan")]
    pub read_only_lan: bool,
}

pub struct SecurityManager {
    pub pin: String,
    pub pair_token: String,
    pub policy: SecurityPolicy,
    pub sessions: HashMap<String, String>, // token -> client IP
    pub approved_ips: HashSet<String>,
    pub qr_approved_ips: HashSet<String>,
    pub blocked_ips: HashSet<String>,
    pub pending_devices: HashMap<String, PendingDevice>, // ip -> pending info
    pub failed_attempts: HashMap<String, FailedAttemptRecord>,
    pub registration_times: HashMap<String, VecDeque<Instant>>,
    pub audit_log: VecDeque<AuditEvent>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn generate_numeric_pin(digits: usize) -> String {
    let mut rng = rand::thread_rng();
    (0..digits)
        .map(|_| (b'0' + rng.gen_range(0..10)) as char)
        .collect()
}

pub fn generate_token(bytes_len: usize) -> String {
    let mut rng = rand::thread_rng();
    let mut out = String::with_capacity(bytes_len * 2);
    for _ in 0..bytes_len {
        let b: u8 = rng.gen();
        out.push_str(&format!("{:02x}", b));
    }
    out
}

/// Constant-time string comparison to avoid timing side-channels on PIN/token checks.
pub fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let max_len = ab.len().max(bb.len());
    let mut diff = ab.len() ^ bb.len();
    for i in 0..max_len {
        let x = *ab.get(i).unwrap_or(&0) as usize;
        let y = *bb.get(i).unwrap_or(&0) as usize;
        diff |= x ^ y;
    }
    diff == 0
}

impl SecurityManager {
    pub fn new(initial_pin_env: Option<String>) -> Self {
        let (pin, pin_enabled) = match initial_pin_env {
            Some(p) if p.eq_ignore_ascii_case("off") || p.eq_ignore_ascii_case("none") => {
                (generate_numeric_pin(6), false)
            }
            Some(p) if p.len() >= 4 && p.len() <= 8 && p.chars().all(|c| c.is_ascii_digit()) => {
                (p, true)
            }
            _ => (generate_numeric_pin(6), false),
        };

        let mut mgr = Self {
            pin,
            pair_token: generate_token(16),
            policy: SecurityPolicy {
                pin_enabled,
                require_approval: false,
                protect_delete: true, // Safe default: prevent accidental deletes from phones
                read_only_lan: false,
            },
            sessions: HashMap::new(),
            approved_ips: HashSet::new(),
            qr_approved_ips: HashSet::new(),
            blocked_ips: HashSet::new(),
            pending_devices: HashMap::new(),
            failed_attempts: HashMap::new(),
            registration_times: HashMap::new(),
            audit_log: VecDeque::with_capacity(MAX_AUDIT_ENTRIES),
        };

        mgr.log(
            "info",
            "127.0.0.1",
            "startup",
            if mgr.policy.pin_enabled {
                "LAN Security active (Optional Join PIN + Per-Device Passwords + Delete Protection ON)"
            } else {
                "LAN Security active (Per-Device Passwords + Delete Protection ON; Join PIN optional)"
            },
        );
        mgr
    }

    pub fn log(&mut self, level: &str, ip: &str, action: &str, detail: &str) {
        if self.audit_log.len() >= MAX_AUDIT_ENTRIES {
            self.audit_log.pop_back();
        }
        self.audit_log.push_front(AuditEvent {
            time: now_ms(),
            level: level.to_string(),
            ip: ip.to_string(),
            action: action.to_string(),
            detail: detail.to_string(),
        });
    }

    pub fn is_blocked(&self, ip: &str) -> bool {
        self.blocked_ips.contains(ip)
    }

    /// Returns remaining lockout seconds if IP is currently rate-limited.
    pub fn lockout_remaining_secs(&mut self, ip: &str) -> Option<u64> {
        if let Some(rec) = self.failed_attempts.get_mut(ip) {
            if let Some(until) = rec.locked_until {
                let now = Instant::now();
                if until > now {
                    return Some((until - now).as_secs().max(1));
                } else {
                    rec.locked_until = None;
                    rec.count = 0;
                }
            }
        }
        None
    }

    pub fn record_failed_attempt(&mut self, ip: &str) -> (u32, Option<u64>) {
        let now = Instant::now();
        let entry = self
            .failed_attempts
            .entry(ip.to_string())
            .or_insert(FailedAttemptRecord {
                count: 0,
                locked_until: None,
                last: now,
            });
        if entry.last.elapsed() > LOCKOUT_DURATION {
            entry.count = 0;
            entry.locked_until = None;
        }
        entry.last = now;
        entry.count += 1;
        let count = entry.count;
        if count >= MAX_FAILED_ATTEMPTS {
            entry.locked_until = Some(Instant::now() + LOCKOUT_DURATION);
            let secs = LOCKOUT_DURATION.as_secs();
            self.log(
                "danger",
                ip,
                "lockout",
                &format!(
                    "Locked out for {}s after {} failed auth attempts",
                    secs, count
                ),
            );
            (count, Some(secs))
        } else {
            self.log(
                "warn",
                ip,
                "auth_failed",
                &format!("Incorrect password/PIN ({}/{})", count, MAX_FAILED_ATTEMPTS),
            );
            (count, None)
        }
    }

    #[allow(dead_code)]
    pub fn clear_failed_attempts(&mut self, ip: &str) {
        self.failed_attempts.remove(ip);
    }

    #[allow(dead_code)]
    pub fn create_session(&mut self, ip: &str) -> String {
        let token = generate_token(24);
        self.sessions.insert(token.clone(), ip.to_string());
        token
    }

    #[allow(dead_code)]
    pub fn is_session_valid(&self, token: &str, ip: &str) -> bool {
        match self.sessions.get(token) {
            Some(bound_ip) => bound_ip == ip,
            None => false,
        }
    }

    pub fn kick_ip(&mut self, ip: &str) {
        self.sessions.retain(|_, v| v != ip);
        self.approved_ips.remove(ip);
        self.qr_approved_ips.remove(ip);
        self.pending_devices.remove(ip);
        self.log("warn", ip, "kick", "Session revoked by laptop host");
    }

    pub fn block_ip(&mut self, ip: &str) {
        self.sessions.retain(|_, v| v != ip);
        self.approved_ips.remove(ip);
        self.qr_approved_ips.remove(ip);
        self.pending_devices.remove(ip);
        self.blocked_ips.insert(ip.to_string());
        self.log("danger", ip, "block_ip", "Device IP blocked by laptop host");
    }

    /// Enforces a per-IP registration rate limit (`MAX_REGISTRATIONS_PER_WINDOW` per `REGISTRATION_WINDOW`).
    /// Returns `Some(retry_after_secs)` when blocked, or `None` after recording this attempt.
    pub fn check_and_record_registration(&mut self, ip: &str) -> Option<u64> {
        let now = Instant::now();
        let queue = self.registration_times.entry(ip.to_string()).or_default();
        while let Some(&front) = queue.front() {
            if now.duration_since(front) >= REGISTRATION_WINDOW {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.len() >= MAX_REGISTRATIONS_PER_WINDOW {
            let wait = queue
                .front()
                .map(|&f| REGISTRATION_WINDOW.saturating_sub(now.duration_since(f)).as_secs().max(1))
                .unwrap_or(REGISTRATION_WINDOW.as_secs());
            self.log(
                "warn",
                ip,
                "register_rate_limit",
                &format!("Blocked registration flood (retry in {}s)", wait),
            );
            return Some(wait);
        }
        queue.push_back(now);
        None
    }

    pub fn unblock_ip(&mut self, ip: &str) {
        self.blocked_ips.remove(ip);
        self.failed_attempts.remove(ip);
        self.registration_times.remove(ip);
        self.log("info", ip, "unblock_ip", "Device IP unblocked by laptop host");
    }

    pub fn approve_ip(&mut self, ip: &str) {
        self.blocked_ips.remove(ip);
        self.pending_devices.remove(ip);
        self.approved_ips.insert(ip.to_string());
        self.log("info", ip, "approve_ip", "Device approved by laptop host");
    }

    pub fn register_pending(&mut self, ip: &str, name: &str) -> bool {
        if self.pending_devices.contains_key(ip) {
            return false;
        }
        self.pending_devices.insert(
            ip.to_string(),
            PendingDevice {
                ip: ip.to_string(),
                name: name.to_string(),
                requested_at: now_ms(),
            },
        );
        self.log(
            "warn",
            ip,
            "approval_pending",
            &format!("{} requested LAN access", name),
        );
        true
    }

    pub fn rotate_pair_token(&mut self) {
        self.pair_token = generate_token(16);
        self.qr_approved_ips.clear();
        self.log("info", "127.0.0.1", "rotate_qr", "QR pair link rotated");
    }
}
