use rand::Rng;
use serde::Serialize;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const MAX_FAILED_ATTEMPTS: u32 = 5;
pub const MAX_IP_FAILED_ATTEMPTS: u32 = 15;
pub const LOCKOUT_DURATION: Duration = Duration::from_secs(5 * 60);
pub const MAX_REGISTRATIONS_PER_WINDOW: usize = 5;
pub const REGISTRATION_WINDOW: Duration = Duration::from_secs(10 * 60);
pub const MAX_AUDIT_ENTRIES: usize = 60;

/// Progressive backoff delay (ms) applied to repeated failed auth attempts so brute force slows
/// even before hard lockout triggers.
pub fn progressive_delay_ms(attempt_count: u32) -> u64 {
    match attempt_count {
        0 | 1 => 0,
        2 => 200,
        3 => 450,
        4 => 900,
        _ => 1500,
    }
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptReservation {
    Allowed { attempt_num: u32 },
    Locked { lockout_secs: u64 },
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
    pub ip_failed_attempts: HashMap<String, FailedAttemptRecord>,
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
            ip_failed_attempts: HashMap::new(),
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

    fn attempt_key(ip: &str, account: &str) -> String {
        let acct = account.trim().to_uppercase();
        if acct.is_empty() || acct == "_" {
            ip.to_string()
        } else {
            format!("{}|{}", ip, acct)
        }
    }

    fn check_record_lockout(rec: &mut FailedAttemptRecord) -> Option<u64> {
        if let Some(until) = rec.locked_until {
            let now = Instant::now();
            if until > now {
                return Some((until - now).as_secs().max(1));
            }
            rec.locked_until = None;
            rec.count = 0;
        }
        None
    }

    /// Returns remaining lockout seconds if IP is currently rate-limited.
    pub fn lockout_remaining_secs(&mut self, ip: &str) -> Option<u64> {
        if let Some(rec) = self.ip_failed_attempts.get_mut(ip) {
            if let Some(secs) = Self::check_record_lockout(rec) {
                return Some(secs);
            }
        }
        if let Some(rec) = self.failed_attempts.get_mut(ip) {
            if let Some(secs) = Self::check_record_lockout(rec) {
                return Some(secs);
            }
        }
        None
    }

    /// Checks combined `(ip, account)` lockout as well as the higher IP-wide brute-force ceiling
    /// so multiple legitimate users behind one NAT/router are not locked out by one account's typos.
    #[allow(dead_code)]
    pub fn lockout_remaining_secs_for(&mut self, ip: &str, account: &str) -> Option<u64> {
        if let Some(rec) = self.ip_failed_attempts.get_mut(ip) {
            if let Some(secs) = Self::check_record_lockout(rec) {
                return Some(secs);
            }
        }
        let key = Self::attempt_key(ip, account);
        if let Some(rec) = self.failed_attempts.get_mut(&key) {
            if let Some(secs) = Self::check_record_lockout(rec) {
                return Some(secs);
            }
        }
        None
    }

    pub fn record_failed_attempt_for(&mut self, ip: &str, account: &str) -> (u32, Option<u64>) {
        let now = Instant::now();
        let key = Self::attempt_key(ip, account);
        let acct_entry = self
            .failed_attempts
            .entry(key)
            .or_insert(FailedAttemptRecord {
                count: 0,
                locked_until: None,
                last: now,
            });
        if acct_entry.last.elapsed() > LOCKOUT_DURATION {
            acct_entry.count = 0;
            acct_entry.locked_until = None;
        }
        acct_entry.last = now;
        acct_entry.count += 1;
        let acct_count = acct_entry.count;
        let acct_locked = if acct_count >= MAX_FAILED_ATTEMPTS {
            acct_entry.locked_until = Some(Instant::now() + LOCKOUT_DURATION);
            Some(LOCKOUT_DURATION.as_secs())
        } else {
            None
        };

        // Track higher IP-wide ceiling across accounts to stop distributed/password-spray attacks
        let ip_entry =
            self.ip_failed_attempts
                .entry(ip.to_string())
                .or_insert(FailedAttemptRecord {
                    count: 0,
                    locked_until: None,
                    last: now,
                });
        if ip_entry.last.elapsed() > LOCKOUT_DURATION {
            ip_entry.count = 0;
            ip_entry.locked_until = None;
        }
        ip_entry.last = now;
        ip_entry.count += 1;
        let ip_locked = if ip_entry.count >= MAX_IP_FAILED_ATTEMPTS {
            ip_entry.locked_until = Some(Instant::now() + LOCKOUT_DURATION);
            Some(LOCKOUT_DURATION.as_secs())
        } else {
            None
        };

        let locked = ip_locked.or(acct_locked);
        if let Some(secs) = locked {
            self.log(
                "danger",
                ip,
                "lockout",
                &format!(
                    "Locked out for {}s after {} failed auth attempts",
                    secs, acct_count
                ),
            );
            (acct_count, Some(secs))
        } else {
            self.log(
                "warn",
                ip,
                "auth_failed",
                &format!(
                    "Incorrect password/PIN ({}/{})",
                    acct_count, MAX_FAILED_ATTEMPTS
                ),
            );
            (acct_count, None)
        }
    }

    pub fn record_failed_attempt(&mut self, ip: &str) -> (u32, Option<u64>) {
        self.record_failed_attempt_for(ip, "_")
    }

    #[allow(dead_code)]
    pub fn clear_failed_attempts(&mut self, ip: &str) {
        self.failed_attempts
            .retain(|k, _| k != ip && !k.starts_with(&format!("{}|", ip)));
        self.ip_failed_attempts.remove(ip);
    }

    #[allow(dead_code)]
    pub fn clear_failed_attempts_for(&mut self, ip: &str, account: &str) {
        let key = Self::attempt_key(ip, account);
        self.failed_attempts.remove(&key);
    }

    /// Atomically checks lockout and reserves an auth attempt slot BEFORE expensive password
    /// verification runs, preventing parallel brute-force requests from bypassing `MAX_FAILED_ATTEMPTS`.
    pub fn check_and_reserve_attempt_for(&mut self, ip: &str, account: &str) -> AttemptReservation {
        let now = Instant::now();
        let key = Self::attempt_key(ip, account);

        // 1. Check active lockouts first
        if let Some(rec) = self.ip_failed_attempts.get_mut(ip) {
            if let Some(secs) = Self::check_record_lockout(rec) {
                return AttemptReservation::Locked { lockout_secs: secs };
            }
        }
        if let Some(rec) = self.failed_attempts.get_mut(&key) {
            if let Some(secs) = Self::check_record_lockout(rec) {
                return AttemptReservation::Locked { lockout_secs: secs };
            }
        }

        // 2. Get or create entries and reset stale records older than LOCKOUT_DURATION
        let acct_entry = self
            .failed_attempts
            .entry(key)
            .or_insert(FailedAttemptRecord {
                count: 0,
                locked_until: None,
                last: now,
            });
        if acct_entry.last.elapsed() > LOCKOUT_DURATION {
            acct_entry.count = 0;
            acct_entry.locked_until = None;
        }
        if acct_entry.count >= MAX_FAILED_ATTEMPTS {
            acct_entry.locked_until = Some(now + LOCKOUT_DURATION);
            return AttemptReservation::Locked {
                lockout_secs: LOCKOUT_DURATION.as_secs(),
            };
        }

        let ip_entry =
            self.ip_failed_attempts
                .entry(ip.to_string())
                .or_insert(FailedAttemptRecord {
                    count: 0,
                    locked_until: None,
                    last: now,
                });
        if ip_entry.last.elapsed() > LOCKOUT_DURATION {
            ip_entry.count = 0;
            ip_entry.locked_until = None;
        }
        if ip_entry.count >= MAX_IP_FAILED_ATTEMPTS {
            ip_entry.locked_until = Some(now + LOCKOUT_DURATION);
            return AttemptReservation::Locked {
                lockout_secs: LOCKOUT_DURATION.as_secs(),
            };
        }

        // 3. Reserve slot atomically before yielding to Argon2
        acct_entry.last = now;
        acct_entry.count += 1;
        let attempt_num = acct_entry.count;

        ip_entry.last = now;
        ip_entry.count += 1;

        AttemptReservation::Allowed { attempt_num }
    }

    /// Finalizes a previously reserved attempt after password verification failed (does NOT double-count).
    pub fn finalize_failed_attempt_for(&mut self, ip: &str, account: &str) -> (u32, Option<u64>) {
        let now = Instant::now();
        let key = Self::attempt_key(ip, account);

        let (acct_count, acct_locked) = if let Some(acct_entry) = self.failed_attempts.get_mut(&key)
        {
            let locked = if acct_entry.count >= MAX_FAILED_ATTEMPTS {
                acct_entry.locked_until = Some(now + LOCKOUT_DURATION);
                Some(LOCKOUT_DURATION.as_secs())
            } else {
                None
            };
            (acct_entry.count, locked)
        } else {
            (0, None)
        };

        let ip_locked = if let Some(ip_entry) = self.ip_failed_attempts.get_mut(ip) {
            if ip_entry.count >= MAX_IP_FAILED_ATTEMPTS {
                ip_entry.locked_until = Some(now + LOCKOUT_DURATION);
                Some(LOCKOUT_DURATION.as_secs())
            } else {
                None
            }
        } else {
            None
        };

        let locked = ip_locked.or(acct_locked);
        if let Some(secs) = locked {
            self.log(
                "danger",
                ip,
                "lockout",
                &format!(
                    "Locked out for {}s after {} failed auth attempts",
                    secs, acct_count
                ),
            );
            (acct_count, Some(secs))
        } else {
            self.log(
                "warn",
                ip,
                "auth_failed",
                &format!(
                    "Incorrect password/PIN ({}/{})",
                    acct_count, MAX_FAILED_ATTEMPTS
                ),
            );
            (acct_count, None)
        }
    }

    /// Refunds a single reserved attempt slot after successful verification without wiping prior failures.
    pub fn refund_reserved_attempt_for(&mut self, ip: &str, account: &str) {
        let key = Self::attempt_key(ip, account);
        if let Some(acct_entry) = self.failed_attempts.get_mut(&key) {
            acct_entry.count = acct_entry.count.saturating_sub(1);
        }
        if let Some(ip_entry) = self.ip_failed_attempts.get_mut(ip) {
            ip_entry.count = ip_entry.count.saturating_sub(1);
        }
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
                .map(|&f| {
                    REGISTRATION_WINDOW
                        .saturating_sub(now.duration_since(f))
                        .as_secs()
                        .max(1)
                })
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
        let prefix = format!("{}|", ip);
        self.failed_attempts
            .retain(|k, _| k != ip && !k.starts_with(&prefix));
        self.ip_failed_attempts.remove(ip);
        self.registration_times.remove(ip);
        self.log(
            "info",
            ip,
            "unblock_ip",
            "Device IP unblocked by laptop host",
        );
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
