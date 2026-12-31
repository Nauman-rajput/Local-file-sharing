<div align="center">

<img src="public/logo.png" alt="LocalDrop Rust Logo" width="112" height="112" />

# LocalDrop Rust

**Zero-Cloud, Hardened, High-Speed Local Network File Sharing, Multi-Device Vault & Private Chat Platform**

[![Rust](https://img.shields.io/badge/Rust-2021_Edition-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Axum](https://img.shields.io/badge/Axum-0.8-2c5282)](https://docs.rs/axum/)
[![Tokio](https://img.shields.io/badge/Tokio-1.x_Async-0a7d58)](https://tokio.rs/)
[![Local-First](https://img.shields.io/badge/Architecture-Zero_Cloud_%7C_LAN_Only-1d4ed8)](#security-architecture--requirements)
[![Security](https://img.shields.io/badge/LAN_Security-Hardened-b91c1c)](#security-requirements-checklist)
[![Tests](https://img.shields.io/badge/Tests-35%2F35_Passing-16a34a)](#project-structure)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/Nauman-rajput/Local-file-sharing?label=Release&color=2bc9bb)](https://github.com/Nauman-rajput/Local-file-sharing/releases/latest)

*Blazing-fast **Laptop ↔ Mobile ↔ Tablet** file transfers, username/ID login, password-protected device vaults, Personal-first auto-share, per-session peer consent, and 1-to-1 private messaging — compiled into a single native Rust binary with embedded icon, metadata, and 17 ES modules.*

</div>

---

## Description

**LocalDrop Rust** (`v1.2.0`) is a self-hosted, zero-cloud local IP file sharing platform built with **Rust (`Axum 0.8 + Tokio`)** as a domain-oriented modular monolith. It turns your Windows laptop or desktop into a secure LAN transfer hub accessible from any phone, tablet, or computer on the same Wi-Fi, Ethernet, phone hotspot (even with mobile data OFF), or USB tethering subnet — **no third-party servers, no internet dependency, no cloud upload caps, and no mobile app installation required**.

Unlike simple static HTTP file servers, LocalDrop Rust implements:
- **Lock-free parallel chunked disk I/O** (`seek_write` / `write_at`) for maximum LAN throughput on large files.
- **Optional unique Username login & Device IDs (`LD-XXXX`):** Accounts with a username sign in strictly with their username; accounts without one sign in with their Device ID.
- **Personal-first uploads with automatic sharing modal:** Uploaded files land safely in **Personal** first, then automatically prompt who to share them with (`Shared LAN`, `Laptop Admin`, unlocked `My Vault`, or active peers).
- **Password-protected own & peer vaults:** Your **My Vault** stays locked until unlocked with your account password, and **Other Vaults** tracks unlocked remote vaults separately.
- **Admin-only connected devices & Server Monitor:** Live connected devices and IP visibility are strictly restricted to the host `ADMIN` — non-Admin clients never see other users' IPs or connected device lists (even with All-Storage access).
- **Cookie Consent & durable persistent sessions:** First-time sign-up/sign-in prompts `Accept Cookies` / `Decline (Session Only)`; accepted sessions persist across browser closes, server restarts, and LAN DHCP IP changes using SHA-256-hashed tokens in `.localdrop_sessions.json`.
- **Real-time private 1-to-1 messaging**, contacts, server-synced profiles/settings, and a unified **Notification Bell Center** with inline approval actions and synthesized chimes.
- **Defense-in-depth LAN security** engineered with atomic pre-verify lockout reservation, Argon2id concurrency semaphore, constant-time secret comparisons, CSRF Origin enforcement, strict CSP/HTTP security headers, path traversal canonicalization, and `LocalSubnet`-scoped Windows Firewall rules.

---

## Table of Contents

- [Description](#description)
- [Core Features](#core-features)
- [Security Architecture & Requirements](#security-architecture--requirements)
  - [Network Boundary & Threat Model](#network-boundary--threat-model)
  - [Authentication & Session Security](#authentication--session-security)
  - [Access Control & Least Privilege](#access-control--least-privilege)
  - [Abuse, Brute-Force & Input Protections](#abuse-brute-force--input-protections)
  - [HTTP, Filesystem & Data Isolation Hardening](#http-filesystem--data-isolation-hardening)
  - [Security Requirements Checklist](#security-requirements-checklist)
- [System Architecture](#system-architecture)
- [Project Structure](#project-structure)
- [Getting Started](#getting-started)
  - [Prerequisites](#prerequisites)
  - [Quick Start (No Rust Required!)](#quick-start-no-rust-required)
  - [Offline / No Wi-Fi Tip](#offline--no-wi-fi-tip)
  - [Building Manually from Source](#building-manually-from-source)
- [Configuration & Environment Variables](#configuration--environment-variables)
- [Privacy & Runtime Data](#privacy--runtime-data)
- [Tech Stack](#tech-stack)
- [Security Policy](#security-policy)
- [Contributing](#contributing)
- [License](#license)

---

## Core Features

### Turbo Transfer Engine (`Axum 0.8 + Tokio`)
- **4x–6x Parallel Chunked Uploads:** Writes large files concurrently across multiple TCP streams using Windows `FileExt::seek_write` (Unix `write_at`) with 1 MB batched positional writes.
- **4 MB Buffered Direct Streaming:** Streams small and medium files straight to disk with minimal RAM overhead.
- **Async HTTP Range Streaming (`206 Partial Content` / `416`):** Instant seeking and smooth in-browser playback for HD/4K video and audio files.
- **On-the-Fly Streaming ZIP (`STORE` + `crc32fast`):** Downloads multiple files or entire folders as a streamed ZIP archive with strict ZIP32 boundary checks (`65,000` entries, filename byte length, running offsets, central directory, and EOCD total).

### Multi-Device Identity, Username Login & Vault Security
- **Unique Persistent Device IDs (`LD-XXXX`):** Every connecting LAN device registers with a password (min `8` characters) and receives a persistent identifier linked to its own isolated storage (`Received/`, `Shared/`, `Personal/`).
- **Optional Unique Username (`3–24` chars):** Settable on Sign-Up or edited/cleared anytime in **Profile** (`@` prefix & case-insensitive normalized; `admin` and `LD-XXXX` formats reserved; duplicates rejected with `HTTP 409`). When a username is set, login requires the username; when unset, login uses the `LD-XXXX` Device ID.
- **Password-Protected Own Vault (`My Vault`):** `Devices/<ID>/Shared` stays locked by default and unlocks only with your account password (`#myVaultLockGate`, `POST /api/auth/lock-vault`). Sidebar clearly separates **My Vault** from **Other Vaults**.
- **Per-Session Peer Approval:** Sending files directly to another LAN device requires explicit recipient consent for that session. Forged or stale accepts return `HTTP 404`, and orphaned grants/requests clear when a device's sessions end.
- **Host Admin Separation:** The local machine (`127.0.0.1` / `::1`) operates as the `ADMIN` host, strictly separated from remote LAN identities.

### Personal-First Upload, Auto-Share & Upload-Free Received Tab
- **Personal-First Workflow:** Default uploads save into your private **Personal** folder first (auto-sorted into `Images/`, `Videos/`, `Audio/`, `Documents/`, `Archives/`, `Apps/`, `Code/`, `Others/`).
- **Automatic Share Prompt (`#shareUploadedModal`):** Immediately after an upload finishes in Personal, a modal asks who to share with (`Shared LAN`, `Laptop Admin`, unlocked `My Vault`, or active peers — with 1-click `Request Share` for unapproved peers) backed by `POST /api/files/share`. Every file card in Personal also includes a `↗` Share button.
- **Upload-Free Received Tab:** **Received** and **My Inbox** strictly show incoming files only — the upload dropzone, `+ New Folder`, and drag-and-drop uploads are hidden/disabled on those views.

### Cookie Consent & Persistent Login Sessions
- **First-Time Consent Modal (`#cookieConsentModal`):** On first sign-up/sign-in, users choose **`Accept Cookies`** or **`Decline (Session Only)`** (`POST /api/auth/cookie-consent`), changeable anytime in **Settings → Keep Browser Signed In**.
- **Accept = Durable 180-Day Login:** Issues an `HttpOnly; SameSite=Strict` `ld_token` cookie (`Max-Age=15552000`) backed by SHA-256-hashed session records in `.localdrop_sessions.json` — survives browser closes, server restarts, and LAN DHCP IP changes. Unlocked third-party vaults stay memory-only (`#[serde(skip)]`) for security.
- **Decline = Session-Only & IP-Bound:** No `Max-Age`, never persisted to disk, expires when the browser closes.

### Admin Server Monitor, Privacy & Governance
- **Admin-Only Connected Devices:** Live connected devices and IP addresses are exposed **only** to the host `ADMIN` across `/api/info`, `/api/peers`, SSE `devices`, Home Peer Mesh, and QR modal. Non-Admin clients (even with All-Storage access) see zero connected device lists or other users' IPs.
- **Host Audit Dashboard:** Live overview of registered devices, active sessions, unlocked vault links, file exchange logs with ID references, and host-only **Delete User** (`POST /api/admin/delete-user`).
- **Explicit All-Storage Approval:** Remote devices cannot browse global server storage across other users' files unless the Host Admin explicitly grants All-Storage access.

### Responsive UI, Branding & Live Notification Center
- **Collapsible Side Panel Navigation:** Unified workspace covering `Home`, `Received`, `Shared`, `My Inbox`, `My Vault`, `Other Vaults`, `Personal`, `Library`, `Messages`, `Quick Text`, `Server Monitor`, `Profile`, and `Settings`.
- **17 Native Vanilla ES Modules (`public/assets/js/`):** Zero build step, zero circular imports (`core/registry.js`), all embedded directly inside `localdrop.exe` via `include_str!`.
- **Embedded Windows `.exe` Icon & Metadata:** `build.rs` + `resources.rc` embed multi-size `public/logo.ico` (`256/64/32`) and PE `VERSIONINFO` (`1.2.0.0`, `LocalDrop Rust`).
- **Top-Header Notification Bell Center & Sound Engine:** Categorized into `All`, `Approvals`, `Messages`, and `Transfers` with inline Approve / Accept / Grant actions, live unread badges, 4 synthesized Web Audio API chimes, 1-click mute toggle, and **Test Sound** preview.
- **Clean Private Chat & Server-Synced Profile/Settings:** Compact flex message bubbles (`white-space: pre-wrap` scoped to `.chat-bubble-text`), 1-to-1 DMs capped at `300` messages/thread, avatar upload (`≤ 512 KB`, magic-byte verified), clean default `"Admin"` profile with built-in logo fallback, synced preferences, splash animation (`?splash=1`), and branded `404` / offline error pages (`?error=1`).

---

## Security Architecture & Requirements

LocalDrop Rust is built with a **defense-in-depth, fail-closed** posture tailored for local networks. See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`SECURITY.md`](SECURITY.md) for the full design and threat model.

### Network Boundary & Threat Model

> [!WARNING]
> **LAN-Only Deployment — Do NOT Expose Directly to the Public Internet**
>
> LocalDrop Rust serves plain HTTP on your local subnet for maximum LAN compatibility and zero-setup QR pairing on phones. **Never port-forward port `8080` to the public WAN/internet.**
> - Use LocalDrop on **trusted private Wi-Fi, Ethernet, USB tethering, or Hotspot LANs**.
> - If you must access it over an untrusted/shared network or remotely, place it behind an **HTTPS/TLS reverse proxy** (e.g., Caddy/Nginx) or a private **WireGuard/VPN** tunnel.
> - Run [`allow-firewall.bat`](allow-firewall.bat) so Windows Defender Firewall restricts inbound connections strictly to `remoteip=LocalSubnet`.

### Authentication & Session Security
- **Local-Only Host Admin & Role Isolation:** Host `ADMIN` access requires direct loopback (`127.0.0.1` / `::1`) with no reverse-proxy forwarding headers (`X-Forwarded-For`, `Forwarded`, `X-Real-IP`, `CF-Connecting-IP`). Remote `ADMIN` logins return `HTTP 403`. Setting optional `LOCALDROP_ADMIN_TOKEN` (≥ 16 chars) also requires the `ld_admin` `HttpOnly; SameSite=Strict` cookie via `http://localhost:PORT/?admin=<token>`.
- **DNS-Rebinding Protection:** Every request validates `Host` against an explicit allowlist (`localhost`, valid IP literals, and optional `LOCALDROP_ALLOWED_HOSTS`) and rejects unknown hosts with `HTTP 403`.
- **Argon2id Hashing + Concurrency Semaphore:** Passwords (`8–64` chars minimum enforced everywhere) are hashed with versioned `a2$` **Argon2id** inside `spawn_blocking`, bounded by a `tokio::sync::Semaphore` (`4` concurrent permits) to prevent CPU/RAM exhaustion. Legacy salted `SHA-256` hashes auto-upgrade to Argon2id on successful sign-in.
- **Atomic Pre-Verify Lockout Reservation:** `check_and_reserve_attempt_for` checks lockout and reserves an attempt slot **inside the same write lock before Argon2 runs**, closing parallel brute-force race bypasses. Verification failure calls `finalize_failed_attempt_for`; success refunds only the single reserved slot without wiping prior failures.
- **Required Identifier & Join PIN on Login:** Login and vault-unlock require an explicit `username` or `deviceId` (password-only account enumeration is disabled), and optional LAN Join PIN is enforced on **both** registration and login when enabled.
- **Cookie-Only Auth & SHA-256 Hashed Sessions:** Raw `"token"` is never returned in JSON bodies or persisted to disk. `ld_token` cookies use `HttpOnly; SameSite=Strict; Path=/`. Accepted persistent cookies carry `Max-Age=15552000` (180 days) and store only SHA-256 digests in `.localdrop_sessions.json`; declined cookies remain session-only and IP-bound.
- **Full Access Revocation on Password Change:** Changing a password revokes all other sessions of that device **and** calls `revoke_vault_and_peer_access` to clear that device from every session's `unlocked_vaults`, `admin_unlocked_vaults`, and all `peer_grants` / `peer_requests`.
- **Constant-Time Verification (`ct_eq`):** Admin tokens, PINs, QR pair tokens, and legacy digests are verified in constant time.

### Access Control & Least Privilege
- **Role & Origin Isolation:** Only loopback requests assume `ADMIN`. All remote LAN devices operate strictly as scoped `LD-XXXX` identities.
- **Safe Default Policies:**
  - `protect_delete: true` (default) — blocks delete/rename from LAN devices unless explicitly enabled in the Laptop Security Center.
  - `read_only_lan` — optionally makes the server read-only for remote devices.
  - `require_approval` — optionally gates newly connected LAN devices behind manual Host Admin approval.
  - `LOCALDROP_PIN` + **16-byte QR Pair Token** — optional 4–8 digit numeric Join PIN.
- **Password-Gated Vault Access:** Owners must unlock `My Vault` (`Devices/<ID>/Shared`) with their account password; other devices require password unlock or an active peer consent grant.
- **Viewer-Scoped Privacy:** `get_device_stats_for_viewer`, `/api/info`, `/api/peers`, and SSE `devices` hide connected devices and other users' IPs from all non-Admin clients (even All-Storage holders).

### Abuse, Brute-Force & Input Protections
- **Combined Rate Limits & Progressive Backoff:** `(ip, account)` lockout (`5` failed attempts → `5` min lockout, `HTTP 429`) + IP-wide spray ceiling (`15` attempts) + progressive backoff delays (`200ms → 450ms → 900ms → 1500ms`) + per-IP registration limit (`5` per `10` min).
- **Upload Resource Caps & Orphan Sweeping:** Global (`64`) / per-device (`16`) concurrent upload caps, `16 GiB` reserved capacity cap, `64 MiB` per-chunk cap, `512 MB` host disk reserve check (`HTTP 507`), periodic `16 MiB` disk checks on direct streams, RAII `DirectUploadGuard` disconnect cleanup, and startup `*.ldpart` orphan sweeping.
- **Private Message Rate Limiting:** `10` messages per `10` seconds per sender (`HTTP 429`), max `4,000` chars/message, rolling `300` messages/thread.
- **Avatar Upload Hardening:** `512 KB` max + binary magic-byte validation (`PNG`, `JPEG`, `GIF87a`/`GIF89a`, `RIFF`/`WEBP`).
- **Live IP Blocklist & Audit Log:** Hosts can block/unblock abusive IPs instantly; 60-event rolling audit log records `info`, `warn`, and `danger` events.

### HTTP, Filesystem & Data Isolation Hardening
- **Security Headers on Every Response:** `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: no-referrer`, and strict `Content-Security-Policy`.
- **CSRF Origin Protection:** Cross-origin `POST` / `DELETE` requests to `/api/*` whose `Origin` does not match `Host` return `HTTP 403`.
- **Path Traversal Protection:** Paths are canonicalized and verified inside the caller's authorized storage root (Windows UNC prefixes stripped cleanly).
- **Stored XSS Defense on All Non-UI Routes:** JavaScript MIME responses are rewritten to `text/plain; charset=utf-8`, and HTML / SVG / XML responses receive `Content-Security-Policy: sandbox`.
- **Scoped SSE Broadcasts:** Private DMs/contacts carry zero payload on SSE; `devices` is Admin-only (before All-Storage bypass); `files`, `peer_file`, `exchange`, `peer`, and `storage_perm` are filtered per viewer (others receive `{}`).
- **Crash-Safe Atomic Persistence with Rollback:** `atomic_write()` writes to a unique temp file, calls `sync_all()`, and atomically replaces (`MoveFileExW` / `rename`). Write failures log structured JSON errors, roll back in-memory state, and return `HTTP 500`.

### Security Requirements Checklist

| Requirement | Mechanism / Default | Enforced In |
| :--- | :--- | :--- |
| **Network Isolation** | Windows Firewall rule restricted to `remoteip=LocalSubnet` | `allow-firewall.bat` |
| **Transport Confidentiality** | Plain HTTP for trusted LAN; use TLS reverse proxy / VPN on untrusted networks | Deployment requirement |
| **Password Policy & Hashing** | Min `8` chars (`8–64`), versioned `a2$` **Argon2id** + semaphore (`4`) + legacy SHA-256 upgrade | `src/domains/devices/repository.rs`, `src/domains/auth/service.rs`, `src/app/state.rs` |
| **Parallel Lockout Protection** | Atomic pre-verify attempt reservation (`check_and_reserve_attempt_for`) + `(ip, account)` & IP-wide ceilings | `src/infrastructure/security/manager.rs`, `src/domains/auth/api.rs` |
| **Join PIN & Identifier** | Explicit `username` / `deviceId` required on login & vault unlock; Join PIN enforced on login | `src/domains/auth/api.rs`, `src/domains/devices/repository.rs` |
| **Vault Password & Revocation** | Own `My Vault` locked behind account password; password change revokes all sessions, vault unlocks & peer grants | `src/infrastructure/security/middleware.rs`, `src/domains/devices/repository.rs`, `src/domains/profiles/api.rs` |
| **Admin-Only Devices & IPs** | `get_device_stats_for_viewer`, `/api/info`, `/api/peers`, SSE `devices` hide connected devices & IPs from non-Admin | `src/domains/devices/api.rs`, `src/domains/admin/api.rs`, `src/infrastructure/realtime/sse.rs` |
| **Admin Proxy Defense** | Local-only `ADMIN` (blocks proxy headers & remote `ADMIN` login); optional `LOCALDROP_ADMIN_TOKEN` cookie | `src/infrastructure/security/middleware.rs` |
| **DNS-Rebinding Defense** | Explicit `Host` header allowlist (`LOCALDROP_ALLOWED_HOSTS`) | `src/infrastructure/network/address.rs`, `src/infrastructure/security/middleware.rs` |
| **Static File Containment** | Strict allowlist (`STATIC_ALLOWED_FILES`) + rejects `..`, `\`, `:`, drive-letter & UNC paths (`403`) + `canonicalize()` | `src/app/router.rs` |
| **Stored XSS on Files** | Every non-UI route: JS → `text/plain`, HTML/SVG/XML → `CSP: sandbox` | `src/infrastructure/security/middleware.rs` |
| **Upload Limits & Integrity** | Global `64` / device `16` / `16 GiB` cap / `64 MiB` chunk / `512 MB` disk reserve (`507`) / RAII cleanup / byte ranges (`409`) | `src/infrastructure/filesystem/temp_uploads.rs`, `src/domains/file_transfer/upload.rs` |
| **ZIP32 Limits** | Validates entry count (`65,000`), filename length, offsets, CD size & EOCD (`413`) | `src/domains/file_transfer/zip.rs` |
| **Session & Cookie Security** | Cookie-only `ld_token` (`HttpOnly; SameSite=Strict`); session-only by default, 180-day SHA-256-hashed persistent on consent | `src/infrastructure/security/cookies.rs`, `src/domains/devices/repository.rs`, `src/domains/auth/api.rs` |
| **CSRF & Timing Resistance** | Strict `Origin` vs. `Host` check on `/api/*` `POST`/`DELETE` (`403`); constant-time `ct_eq` | `src/infrastructure/security/middleware.rs`, `src/infrastructure/security/manager.rs` |
| **Path Traversal Prevention** | `canonicalize()` containment checks + trailing-dot category protection | `src/infrastructure/filesystem/safe_paths.rs`, `src/shared/validation.rs` |
| **Messaging Privacy & Anti-Spam** | Payload-less SSE signals, 10 msgs / 10s limit (`429`), 4,000-char cap | `src/domains/messaging/api.rs`, `src/domains/messaging/repository.rs` |
| **Avatar Upload Hardening** | ≤ `512 KB` + magic-byte validation (`PNG`/`JPEG`/`GIF`/`WEBP`) | `src/domains/profiles/api.rs` |
| **Durable State & Rollback** | Unique temp + `sync_all` + `MoveFileExW` / `rename` + in-memory rollback + JSON stderr logs | `src/infrastructure/persistence/json_store.rs`, `src/infrastructure/observability/logging.rs` |
| **Repo Secret Hygiene** | All `.localdrop_*` state, user folders, and temp artifacts excluded via `.gitignore` | `.gitignore` |

**Operator Security Checklist:**
1. Run `allow-firewall.bat` once as Administrator instead of adding wide-open `Any` inbound firewall rules.
2. Enable `LOCALDROP_PIN` or **Require Approval** in the Security Center when sharing Wi-Fi with guests.
3. Keep `Protect Delete` enabled unless LAN devices specifically need delete/rename rights.
4. Use unique usernames + strong 8+ character passwords (changing a password automatically revokes other sessions, vault unlocks, and peer grants).
5. **Never** commit `.localdrop_*.json`, `.localdrop_*.jsonl`, or user media directories (`Received/`, `Shared/`, `Personal/`, `Devices/`, `Profile/`) to version control.

---

## System Architecture

```mermaid
flowchart LR
    subgraph Clients["LAN & Host Clients"]
        Host["Laptop Host (127.0.0.1 / ADMIN)"]
        Phone["Mobile / Tablet (Username or LD-XXXX)"]
        Peer["Other LAN PC (Username or LD-XXXX)"]
    end

    subgraph Server["LocalDrop Rust v1.2.0 (Modular Monolith :8080)"]
        MW["infrastructure/security (Host Allowlist, CSRF, CSP, Sandbox)"]
        Auth["domains/auth (Atomic Lockout, Argon2 Semaphore, Cookie Consent)"]
        Files["domains/file_transfer (Personal-First, Auto-Share, Range 206, ZIP32)"]
        Vaults["domains/devices & profiles (Username, Vault Lock, Revocation)"]
        DM["domains/messaging & admin (DMs, Admin Monitor, Scoped SSE)"]
    end

    subgraph Storage["Local Storage (Git-Ignored Runtime Data)"]
        Dirs["Received/ | Shared/ | Personal/ | Devices/ | Profile/"]
        State[".localdrop_*.json / .jsonl (Atomic Writes + Rollback)"]
    end

    Host --> MW
    Phone --> MW
    Peer --> MW
    MW --> Auth
    Auth --> Files
    Auth --> Vaults
    Auth --> DM
    Files --> Dirs
    Vaults --> State
    DM --> State
```

---

## Project Structure

```text
LocalDrop-Rust/
├── src/
│   ├── main.rs                             # Slim entrypoint calling app::bootstrap::run()
│   ├── tests.rs                            # 35 automated unit & integration security/feature tests
│   ├── app/
│   │   ├── bootstrap.rs                    # Startup dir setup, orphan sweep, supervised janitor, graceful shutdown
│   │   ├── config.rs                       # Env-based configuration & limits
│   │   ├── router.rs                       # Route registration, STATIC_ALLOWED_FILES, embedded HTML/CSS/17 JS modules
│   │   └── state.rs                        # Shared AppState (including Argon2 semaphore & Metrics)
│   ├── domains/
│   │   ├── admin/api.rs                    # Server Monitor, security policy/devices, /api/info, QR, open-folder
│   │   ├── auth/
│   │   │   ├── api.rs                      # Register, login (username/ID + PIN), vault unlock/lock, cookie consent, pair
│   │   │   └── service.rs                  # Semaphore-bounded async Argon2id verification & legacy upgrade
│   │   ├── devices/
│   │   │   ├── api.rs                      # Viewer-scoped get_device_stats_for_viewer, /api/peers, peer consent, All-Storage
│   │   │   ├── models.rs                   # RegisteredDevice (username), PublicDevice, SessionInfo, username validation
│   │   │   └── repository.rs               # DeviceManager, persistent SHA-256 sessions, vault/peer revocation
│   │   ├── file_transfer/
│   │   │   ├── api.rs                      # Scoped file listing, mkdir, rename, delete, share API, Quick Text notes
│   │   │   ├── download.rs                 # Async HTTP Range (206/416) previews & downloads
│   │   │   ├── exchange.rs                 # Per-file ID reference metadata & exchange logs
│   │   │   ├── upload.rs                   # Personal-first default uploads, direct stream, parallel chunked turbo I/O
│   │   │   └── zip.rs                      # Streaming STORE ZIP32 builder (crc32fast + strict boundary checks)
│   │   ├── messaging/
│   │   │   ├── api.rs                      # Contacts & rate-limited 1-to-1 private DM endpoints
│   │   │   ├── models.rs                   # Contact & DM models
│   │   │   └── repository.rs               # Durable JSON/JSONL messaging store
│   │   └── profiles/api.rs                 # Profile CRUD (username), password change (+ full revocation), settings, avatar
│   ├── infrastructure/
│   │   ├── filesystem/
│   │   │   ├── safe_paths.rs               # Canonicalized root containment, disk reserve check, category dirs
│   │   │   └── temp_uploads.rs             # Upload concurrency/capacity tracker, RAII DirectUploadGuard, orphan sweep
│   │   ├── network/
│   │   │   ├── address.rs                  # Loopback/proxy checks, Host allowlist (DNS-rebinding), client IP
│   │   │   └── lan.rs                      # LAN IPv4 interface ranking & Windows disk free space lookup
│   │   ├── observability/
│   │   │   ├── logging.rs                  # Structured JSON stderr logging (log_event)
│   │   │   └── metrics.rs                  # Atomic operational counters
│   │   ├── persistence/json_store.rs       # Crash-safe atomic_write() (temp + sync_all + MoveFileExW/rename)
│   │   ├── realtime/sse.rs                 # Admin-only `devices` & viewer-scoped SSE event filtering
│   │   └── security/
│   │       ├── cookies.rs                  # HttpOnly; SameSite=Strict cookie builders (session vs 180-day persistent)
│   │       ├── manager.rs                  # Atomic pre-verify lockout, combined rate limits, PIN, QR token, audit log
│   │       └── middleware.rs               # Local-only Admin, vault-lock enforcement, CSRF, CSP, non-UI XSS sandbox
│   └── shared/
│       ├── errors.rs                       # Standard JSON error helper
│       ├── ids.rs                          # Random hex ID generator
│       ├── time.rs                         # Epoch millisecond clock helper
│       └── validation.rs                   # Path sanitization, category mapping, MIME lookup
├── public/
│   ├── index.html                          # SPA shell, auth/cookie/share/vault modals, side panel, notification center
│   ├── error.html                          # Standalone CSP-clean branded HTTP 404 error page
│   ├── styles.css                          # Core responsive layout, chat bubbles, and component styles
│   ├── redesign.css                        # Additive visual refresh, splash animations, responsive refinements
│   ├── app.js                              # Legacy root shim (retained for compatibility)
│   ├── logo.png                            # 512×512 custom LocalDrop logo (embedded fallback & Admin default avatar)
│   ├── logo.ico                            # Multi-size Windows icon (256/64/32) embedded in exe & Desktop shortcut
│   ├── logo.svg                            # Vector browser tab favicon
│   └── assets/js/                          # 17 native Vanilla ES modules (zero build step, embedded in exe)
│       ├── app.js                          # Entrypoint, boot flow, event bindings, modal wiring
│       ├── core/                           # state.js, registry.js, api.js, events.js
│       ├── components/                     # toast.js, sound.js, notifications.js
│       ├── utils/                          # format.js
│       └── features/
│           ├── admin/index.js              # Server Monitor, security UI, Admin-only peer mesh visibility
│           ├── auth/index.js               # Lock screen, Join PIN gating, cookie consent modal & toggle
│           ├── devices/index.js            # Connected devices (Admin-only), Other Vaults, peer consent
│           ├── messaging/index.js          # Contacts, 1-to-1 private chat bubbles & composer
│           ├── profile/index.js            # Profile (username), password, settings, avatar, public profile
│           └── transfers/                  # files.js (Share modal, Vault lock gate), upload.js, notes.js
├── docs/
│   └── ARCHITECTURE.md                     # Layer map, ES module contract, limits & future SQLite migration guide
├── .github/workflows/release.yml           # Automated GitHub Release workflow (EXE, ZIP, SHA256SUMS)
├── build.rs                                # Windows resource compiler integration (logo.ico + VERSIONINFO)
├── resources.rc                            # Embedded PE icon & version metadata (1.2.0.0)
├── localdrop.exe                           # Pre-compiled Windows 64-bit native binary (ready to launch)
├── setup.bat / setup.ps1                   # Double-click automated setup & requirements checker wizard
├── start.bat                               # One-click launch helper
├── allow-firewall.bat                      # Hardened LocalSubnet-only Windows Firewall rule installer
├── Cargo.toml / Cargo.lock                 # Dependencies & optimized release profile (opt-level=3, LTO, strip)
├── CHANGELOG.md                            # Release history (v1.0.0 → v1.2.0)
├── SECURITY.md                             # Vulnerability reporting policy & LAN threat model
├── CONTRIBUTING.md                         # Contribution guide & security invariants
├── CODE_OF_CONDUCT.md                      # Contributor Covenant v2.1
├── LICENSE                                 # MIT License
└── README.md                               # Project documentation
```

---

## Getting Started

### Prerequisites

- **OS:** Windows 10/11 recommended (uses `GetDiskFreeSpaceExW`, `seek_write`, and embedded PE icon/version resources; helper `.bat` scripts target Windows).
- **Build Toolchain:** [Rust](https://rustup.rs/) `1.75+` and `Cargo` (only needed if rebuilding `localdrop.exe` from source).
- **Network:** Devices connected to the same local Wi-Fi, Ethernet, router/extender, phone hotspot, or USB tethering subnet.

### Quick Start (No Rust Required!)

> [!TIP]
> **Pre-compiled `localdrop.exe` is included!** Download the latest portable bundle from [GitHub Releases](https://github.com/Nauman-rajput/Local-file-sharing/releases/latest) or clone this repository directly — no compiler needed on Windows 10/11 64-bit.

1. **Clone or Download:**
   ```powershell
   git clone https://github.com/Nauman-rajput/Local-file-sharing.git
   cd Local-file-sharing
   ```
   *(Or extract **`LocalDrop-Rust-v1.2.0-win64.zip`** from Releases.)*
2. **Run Automated Setup (`setup.bat`):**
   Double-click **`setup.bat`**. It automatically checks your system, verifies `localdrop.exe` (or installs Rust & builds if missing), creates categorized storage folders, detects your LAN IP & port `8080`, configures the hardened `LocalSubnet`-only Windows Firewall rule, creates a Desktop shortcut with the LocalDrop icon, and offers to launch immediately.
   ```powershell
   # Optional flags:
   .\setup.bat -CheckOnly   # Verify requirements without modifying anything
   .\setup.bat -Rebuild     # Force rebuild localdrop.exe from source
   ```
3. **Daily Launch (`start.bat`):**
   Double-click **`start.bat`** (or the Desktop shortcut) to start the server and open **`http://localhost:8080`** (auto-Admin).
4. **Connect mobile / other devices:**
   Scan the QR code shown in the UI or open the displayed local IP (e.g., `http://192.168.0.106:8080`) in your device browser.

### Offline / No Wi-Fi Tip

LocalDrop needs **zero internet data** and works without a Wi-Fi router:
- **Phone Hotspot (Mobile Data OFF):** Turn OFF mobile data on your phone, turn ON **Personal/Portable Hotspot**, connect your laptop to it, and open the displayed IP/QR code on the phone.
- **USB Tethering (Fastest, no Wi-Fi needed):** Plug your phone into the laptop via USB cable, enable **USB Tethering** in phone Settings (data OFF), restart `localdrop.exe` if needed, and open the new local IP in your phone browser.

### Building Manually from Source

```powershell
cargo test
cargo build --release
```

On Windows, `build.rs` automatically embeds `public/logo.ico` and `VERSIONINFO` (`1.2.0.0`) from `resources.rc`. Depending on your toolchain target, the release binary is emitted at `target\release\localdrop.exe` or `target\<triple>\release\localdrop.exe`.

---

## Configuration & Environment Variables

All settings are optional and have safe local defaults:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` | `8080` | TCP listening port (automatically increments if the port is already busy). |
| `RECEIVED_DIR` | `.\Received` | Root directory for categorized received files. |
| `SHARED_DIR` | `.\Shared` | Root directory for categorized shared files. |
| `PERSONAL_DIR` | `.\Personal` | Root directory for personal/private files. |
| `DEVICES_DIR` | `.\Devices` | Root directory holding per-device `LD-XXXX` vaults. |
| `LOCALDROP_PIN` | *(disabled)* | Optional 4–8 digit numeric Join PIN enabled at startup (`off` / `none` disables). Enforced on both Register and Login. |
| `LOCALDROP_ADMIN_TOKEN` | *(disabled)* | Optional opt-in token (≥ 16 chars) to require `ld_admin` cookie on `http://localhost:PORT/?admin=<token>` when behind a reverse proxy. |
| `LOCALDROP_ALLOWED_HOSTS` | *(localhost + IP literals)* | Optional comma-separated extra hostnames allowed by the DNS-rebinding `Host` filter. |

**PowerShell Example:**

```powershell
# Custom port & Join PIN
$env:PORT=9000
$env:LOCALDROP_PIN="2580"
.\localdrop.exe

# Custom storage directories
$env:SHARED_DIR="D:\Transfers\Shared"
$env:RECEIVED_DIR="D:\Transfers\Received"
.\localdrop.exe
```

---

## Privacy & Runtime Data

When `localdrop.exe` runs, it automatically creates local runtime storage and state files inside its working directory:

- **Storage Folders:** `Received/`, `Shared/`, `Personal/`, `Devices/`, `Profile/`
- **State Files:** `.localdrop_devices.json`, `.localdrop_devices.json.bak`, `.localdrop_sessions.json` *(SHA-256 hashed persistent tokens only)*, `.localdrop_contacts.json`, `.localdrop_messages.jsonl`, `.localdrop_exchanges.json`, `.localdrop_file_meta.json`, `.localdrop_notes.json`

All of these paths — along with `target/`, `*.pdb`, and local tool metadata — are strictly excluded from Git via [`.gitignore`](.gitignore) so private files, chats, contacts, sessions, and password hashes are never committed.

---

## Tech Stack

- **Backend:** Rust (`2021`), `axum 0.8`, `tokio 1`, `tokio-util`, `futures-util`, `bytes`, `serde`, `serde_json`, `chrono`
- **Security & Utilities:** `argon2 0.5`, `sha2`, `rand`, `crc32fast`, `qrcode` (SVG), `if-addrs`, `mime_guess`, `percent-encoding`
- **Frontend:** Vanilla HTML5, CSS3, and **17 native Vanilla ES modules** (zero frameworks, zero build step, zero external CDN dependencies)
- **Windows Packaging:** `build.rs` + `resources.rc` (embedded multi-size `.ico` & PE `VERSIONINFO 1.2.0.0`)
- **Release Profile:** `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = true`
- **Verification:** `35/35` passing tests, `0` Clippy warnings

---

## Security Policy

Please report security vulnerabilities privately via [GitHub Private Security Advisories](https://github.com/Nauman-rajput/Local-file-sharing/security/advisories/new) or email `muhammadnumaan8@gmail.com` — **never** via public issues. See [`SECURITY.md`](SECURITY.md) for supported versions, scope, and deployment hardening rules.

---

## Contributing

Contributions are welcome! Read [`CONTRIBUTING.md`](CONTRIBUTING.md) for build commands, PR guidelines, and mandatory security invariants, and follow our [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

---

## License

This project is licensed under the **MIT License** — see the [`LICENSE`](LICENSE) file for full details.
