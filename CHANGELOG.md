# Changelog

All notable changes to **LocalDrop Rust** are documented in this file.

## [1.2.0] - 2026-12-31

### Added
- **Username Login (`3–24` chars, optional & unique):** Accounts with a username set sign in strictly using their username (`@` prefix & case-insensitive normalized); accounts without a username continue signing in with their `LD-XXXX` Device ID. Supported on Register, Login, Profile edit/clear, Public Profile display, and Vault Unlock (accepts either username or Device ID).
- **Personal-First Upload & Auto-Share Modal:** Default uploads land in `Personal` first and automatically open `#shareUploadedModal` (`POST /api/files/share`) so users choose recipients (`Shared LAN`, `Laptop Admin`, unlocked `My Vault`, or active peers with 1-click `Request Share`). Added per-file `↗` Share button in `Personal`.
- **Password-Protected Own Vault:** `My Vault` (`Devices/<ID>/Shared`) now requires unlocking with the same account password (`#myVaultLockGate`, `POST /api/auth/lock-vault`, `403 { vaultLocked: true }`). Sidebar clarifies `Other Vaults` vs `My Vault`.
- **Cookie Consent & Persistent Login Sessions:** First-time `Accept Cookies` / `Decline (Session Only)` modal (`#cookieConsentModal`), Settings toggle (`Keep Browser Signed In`), and `POST /api/auth/cookie-consent`. Accepting persists a 180-day `HttpOnly; SameSite=Strict` `ld_token` cookie backed by SHA-256-hashed sessions in `.localdrop_sessions.json` (survives browser/server restarts and LAN DHCP IP changes; unlocked third-party vaults remain memory-only).
- **Embedded Windows `.exe` Icon & Version Metadata:** Added `build.rs` and `resources.rc` embedding multi-size `public/logo.ico` (`256/64/32`) and PE `VERSIONINFO` (`1.2.0.0`).

### Changed & Fixed
- **Upload-Free Received Tab:** Hidden `#dropzone` / `+ New Folder` and blocked drag-and-drop uploads on `Received` / `My Inbox` tabs.
- **Admin Default Profile & UI Polish:** Clean default display name `"Admin"` with hostname in `device_model`, built-in embedded `logo.png` avatar fallback (`Remove` stores `"none"`), alphanumeric `getInitials()`, and Profile modal scroll reset on tab switch.
- **Messages / Private Chat UI Fix:** Moved `white-space: pre-wrap` from `.chat-bubble` to `.chat-bubble-text` and removed indented template newlines inside bubbles to eliminate stretched vertical spacing, added `flex-shrink: 0` and clean timestamp styling, consolidated duplicate `.chat-composer textarea` rules, and aligned the Send button to `40px` height.
- **Raw Session Token Fix:** Fixed `check_access` to store the raw cookie token in `CallerIdentity.token` instead of the hashed session token.

### Security & Privacy Fixes (High)
- **Parallel Login Lockout Bypass & Auth Hardening:** Atomic pre-verify attempt reservation (`check_and_reserve_attempt_for`) inside the lock before Argon2 runs, Argon2 concurrency semaphore (`4`), required identifier (`username` / `deviceId`) on login & vault unlock, Join PIN enforcement on login when enabled, and minimum `8`-character password policy (`8–64`).
- **Vault & Peer Revocation on Password Change:** Changing a password removes that device from every session's `unlocked_vaults`, `admin_unlocked_vaults`, and all `peer_grants` / `peer_requests`.
- **Viewer-Scoped IP & Connected-Devices Privacy:** `get_device_stats_for_viewer`, `/api/info`, `/api/peers`, SSE `devices`, and UI hide connected devices and other users' IPs from non-Admin clients (even with All-Storage grant).

### Verification
- `cargo clippy --all-targets` (`0` warnings), `cargo test` (**35/35 passed**), `node --check` on all modified ES modules, and live browser verification.

## [1.1.0] - 2026-12-29

### Architecture
- **Backend Domain-Oriented Modular Monolith (`src/`):** Decomposed the single-file backend into clear layers: `src/app/` (`config`, `state`, `bootstrap`, `router`), `src/shared/` (`errors`, `ids`, `time`, `validation`), `src/infrastructure/` (`persistence`, `filesystem`, `network`, `realtime`, `security`, `observability`), `src/domains/` (`auth`, `devices`, `file_transfer`, `messaging`, `profiles`, `admin`), and `src/tests.rs`. `src/main.rs` is now a slim entrypoint.
- **Frontend Modularization (`public/assets/js/`):** Split `public/app.js` (4,836 lines) into **17 native Vanilla ES modules** with zero build step, zero circular imports (`core/registry.js`), and **zero visual design change** (CSS, HTML layout, classes, labels, and animations frozen). All 17 modules are embedded via `include_str!` and strictly allowlisted in `STATIC_ALLOWED_FILES` so standalone `localdrop.exe` runs offline with zero external files.

### Security & Reliability Hardening
- **Durable Persistence & Rollback:** `atomic_write()` logs structured JSON errors to stderr; `DeviceManager`, `ExchangeTracker`, `MessagingStore`, `profiles`, and Quick Text notes (`save_notes_durable`) propagate durable write errors, roll back in-memory state, and return `HTTP 500` instead of silent success.
- **Strict ZIP32 Boundary Validation:** Validates entry count (`65,000`), normalized UTF-8 filename length (`u16::MAX`), individual file size, running local-header + payload + data-descriptor offsets, central directory size, and EOCD total against `u32::MAX` / `MAX_ZIP32_BYTES`, plus runtime growth checks during streaming.
- **Cookie-Only Auth & Combined Rate Limits:** Removed raw `"token"` from `/api/auth/register` and `/api/auth/login` JSON bodies (sessions delivered strictly via `HttpOnly; SameSite=Strict` `ld_token` cookie). Fixed login erroneously consuming registration rate-limit slots. Added combined `(ip, account)` lockout (`5` attempts) + IP-wide ceiling (`15` attempts) + progressive backoff delays.
- **Upload Resource Limits & Cleanup:** Enforces global (`64`) and per-device (`16`) concurrent caps, `16 GiB` reserved capacity cap, `64 MiB` per-chunk cap, RAII `DirectUploadGuard` cleanup on disconnect, `f.set_len` error propagation, periodic `16 MiB` disk-reserve checks on direct streams, and startup `*.ldpart` orphan sweeping.
- **Supervision & Observability:** Supervised chunked-upload janitor with `watch` shutdown channel + `JoinHandle`, `axum::serve(...).with_graceful_shutdown(...)`, structured JSON stderr logging (`log_event`), and atomic operational `Metrics`.

### Documentation & Verification
- Added `docs/ARCHITECTURE.md` (layer map, ES module contract, operational limits, and non-destructive future SQLite migration & rollback guide) and updated `SECURITY.md` with the explicit plain-HTTP/LAN threat model and `LOCALDROP_ADMIN_TOKEN` guidance.
- Expanded automated suite to **28/28 passing tests**, **0 clippy warnings**, and verified **38/38 live E2E checks** against the standalone release binary.

## [1.0.2] - 2026-12-28

### Security Fixes (Critical / High / Low)
- **CRITICAL — Blocked Arbitrary File Read & UNC SSRF (`serve_static`):** Replaced raw `public_dir.join(rel)` with a strict static allowlist (`STATIC_ALLOWED_FILES`), rejecting `..`, `\`, `:`, `\0`, Windows drive-letter paths (`C:/...`), and UNC paths (`//...`) with `HTTP 403`, plus `canonicalize()` containment inside `public_dir`.
- **CRITICAL — Closed CSP Gadget Chain (`harden_file_response_headers`):** Applied JS→`text/plain` MIME rewriting and `Content-Security-Policy: sandbox` (for HTML/SVG/XML) to **every** non-UI HTTP response, not only `/api/files/*`.
- **HIGH — Stopped `GET /api/files` Directory Creation:** Removed `fs::create_dir_all` from `api_list_files` so read requests can never bypass Read-Only LAN mode.
- **HIGH — Hid Host Disk Paths & Added Abuse Limits:** `/api/info` returns relative root labels (`Received`, `Shared`, `Personal`, `Devices`) to non-admin clients; added per-IP registration rate limiting (`5` per `10 min` → `HTTP 429`) and a `512 MB` host disk reserve check on LAN uploads (`HTTP 507`).
- **LOW — Privacy, Category & Error Hardening:** `/api/peers` strips other users' IPs for non-admin clients; SSE scopes `peer` and `storage_perm` events to participants/Admin; `is_protected_category_dir` trims trailing dots/spaces (`Images.`); filesystem `500` responses return generic error messages instead of raw OS errors; embedded `public/logo.ico`; and logout clears cached notifications from `localStorage`.

## [1.0.1] - 2026-12-27

### Added
- **Pre-Compiled Windows Binary on GitHub:** Tracked `localdrop.exe` in the repository root so users can download and launch immediately without installing Rust or Cargo.
- **Automated Windows Setup Wizard (`setup.bat` & `setup.ps1`):** Checks OS/architecture, verifies `localdrop.exe` (or auto-installs Rust via `winget` / `rustup-init.exe` and compiles if missing or `-Rebuild` is passed), prepares categorized storage folders, detects LAN IPv4 / port `8080`, configures the `LocalSubnet`-only Windows Firewall rule, creates a Desktop shortcut with `public/logo.ico`, and optionally launches LocalDrop. Supports `-CheckOnly`, `-NoLaunch`, `-NoFirewall`, `-NoShortcut`, and `-Rebuild`.
- **Multi-Size Windows App Icon:** Added `public/logo.ico` (`256×256`, `64×64`, `32×32`) for the Desktop shortcut.
- **Automated GitHub Releases Workflow (`.github/workflows/release.yml`):** Publishes tagged releases with `localdrop.exe`, portable `LocalDrop-Rust-<tag>-win64.zip`, `setup.bat`, `setup.ps1`, and `SHA256SUMS.txt`.

## [1.0.0] - 2026-12-27

Initial production release of **LocalDrop Rust** — a zero-cloud, hardened, high-speed local IP file sharing, multi-device vault, and private chat platform built with Rust (`Axum 0.8 + Tokio`).

### Added
- **Turbo Transfer Engine:**
  - Lock-free 4x–6x parallel chunked disk I/O (`seek_write` / `write_at`) with 1 MB batched positional writes.
  - 4 MB buffered direct streaming uploads for small and medium files.
  - Async HTTP Range (`206 Partial Content`) media seeking and streaming `STORE` ZIP archives (`crc32fast`).
- **Multi-Device Identities & Peer Consent:**
  - Persistent `LD-XXXX` device IDs with per-device vaults (`Devices/`, `Received/`, `Shared/`, `Personal/`).
  - Explicit per-session recipient approval before direct peer-to-peer file transfers.
  - Host-only `ADMIN` separation on direct localhost (`127.0.0.1` / `::1`) with proxy-header blocking and remote `ADMIN` login rejection (`403`).
- **Admin Server Monitor & User Governance:**
  - Live monitoring of registered users, active peer sessions, pending requests, vault links, All-Storage grants, and exchange logs with ID references.
  - Strict existing-user filtering across backend & UI (orphan folders, deleted IDs, and ghost devices never appear).
  - Host-only `POST /api/admin/delete-user` endpoint and Server Monitor **Delete** button for cleanly purging non-admin users.
- **Profile, Settings, Contacts & Private Chat:**
  - Server-synced display name, bio, device model, avatar upload (`≤ 512 KB`, magic-byte verified), password change (revokes other sessions), and synced preferences.
  - Request/accept Contacts (with optional auto-accept) and 1-to-1 private DMs persisted in JSONL (rate-limited `10/10s`, 300 messages/thread).
- **UI Refresh, Custom Branding, Sound & Polish:**
  - Additive dark navy + cyan-teal/electric-indigo visual refresh (`public/redesign.css`).
  - Custom droplet-shield **LocalDrop** logo (`public/logo.png`, `public/logo.svg` favicon, embedded in binary and `README.md`).
  - Collapsible side panel navigation, Home quick-access dashboard, and top-header Notification Bell Center with inline approval actions.
  - Web Audio API **Notification Sound Engine** with 4 distinct chimes (`file_received`, `send_ok`, `approval`, `message`), 1-click mute toggle in the bell dropdown, and **Test Sound** preview in Settings.
  - First-load boot splash animation (`#splashOverlay`, `?splash=1`) and branded `404` / offline error pages (`public/error.html`, `#errorOverlay`, `?error=1`).
- **Repository Governance & Documentation:**
  - `LICENSE` (MIT), `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `.github/` issue/PR templates, and comprehensive `README.md`.

### Security Hardening (`BUG-01` – `BUG-10`)
- **Local-Only Admin & Optional Token (`BUG-01`):** Rejects reverse-proxy forwarding headers on loopback and remote `ADMIN` login (`403`); optional `LOCALDROP_ADMIN_TOKEN` cookie gate.
- **DNS-Rebinding Defense (`BUG-02`):** Strict `Host` header allowlist (`localhost`, IP literals, optional `LOCALDROP_ALLOWED_HOSTS`).
- **Lockout Integrity (`BUG-03`):** Removed `clear_failed_attempts` resets from auth endpoints; counters expire naturally after `LOCKOUT_DURATION`.
- **Admin Inbox Privacy (`BUG-04`):** Admin `Received/` read restricted to Admin or All-Storage grant holders; remote clients default to `my_received`.
- **Stored XSS Hardening (`BUG-05`):** `/api/files/*` rewrites JavaScript MIME to `text/plain; charset=utf-8` and enforces `Content-Security-Policy: sandbox` on HTML/SVG/XML.
- **Scoped SSE Broadcasts (`BUG-06`):** `files`, `peer_file`, and `exchange` events filtered per viewer; unrelated clients receive `{}`.
- **Argon2id Passwords (`BUG-07`):** Versioned `a2$` Argon2id hashing computed in `spawn_blocking` outside locks, with automatic upgrade of legacy SHA-256 hashes on sign-in.
- **Chunked Upload Integrity (`BUG-08`):** Tracks byte ranges `[start, end)`; rejects out-of-bounds chunks (`400`) and incomplete completions (`409`).
- **ZIP32 Limits (`BUG-09`):** Rejects archives exceeding `4 GB` or `65,000` entries with `HTTP 413`.
- **Crash-Safe Atomic Writes (`BUG-10`):** Unique temp file + `sync_all` + Windows `MoveFileExW` (`REPLACE_EXISTING | WRITE_THROUGH`) / Unix `rename` without deleting the target first.
