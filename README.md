<div align="center">

<img src="public/logo.png" alt="LocalDrop Rust Logo" width="112" height="112" />

# LocalDrop Rust

**Zero-Cloud, Hardened, High-Speed Local Network File Sharing, Multi-Device Vault & Private Chat Platform**

[![Rust](https://img.shields.io/badge/Rust-2021_Edition-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Axum](https://img.shields.io/badge/Axum-0.8-2c5282)](https://docs.rs/axum/)
[![Tokio](https://img.shields.io/badge/Tokio-1.x_Async-0a7d58)](https://tokio.rs/)
[![Local-First](https://img.shields.io/badge/Architecture-Zero_Cloud_%7C_LAN_Only-1d4ed8)](#security-architecture--requirements)
[![Security](https://img.shields.io/badge/LAN_Security-Hardened-b91c1c)](#security-requirements-checklist)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/Nauman-rajput/Local-file-sharing?label=Release&color=2bc9bb)](https://github.com/Nauman-rajput/Local-file-sharing/releases/latest)

*Blazing-fast **Laptop ↔ Mobile ↔ Tablet** file transfers, persistent device vaults, per-session peer consent, admin audit trails, and 1-to-1 private messaging — compiled into a single native Rust binary.*

</div>

---

## Description

**LocalDrop Rust** is a self-hosted, zero-cloud local IP file sharing platform built with **Rust (`Axum + Tokio`)**. It turns your Windows laptop or desktop into a secure LAN transfer hub accessible from any phone, tablet, or computer on the same Wi-Fi, Ethernet, mobile hotspot, or router/extender subnet — **no third-party servers, no internet dependency, no cloud upload caps, and no mobile app installation required**.

Unlike simple static HTTP file servers, LocalDrop Rust implements:
- **Lock-free parallel chunked disk I/O** (`seek_write`) for maximum LAN throughput on large files.
- **Multi-device persistent identities (`LD-XXXX`)** with password-protected personal vaults and explicit **per-session peer transfer approval** before sending files directly between devices.
- **Host-side Server Monitor & All-Storage governance**, giving the laptop administrator complete visibility over exchanges, file ID references, peer interactions, and storage access approvals.
- **Real-time private 1-to-1 messaging**, contacts, server-synced profiles/settings, and a unified **Notification Bell Center** with inline approval actions.
- **Defense-in-depth LAN security** engineered with constant-time secret comparisons, IP-bound `HttpOnly; SameSite=Strict` sessions, CSRF Origin enforcement, strict CSP/HTTP security headers, brute-force lockouts, path traversal canonicalization, and `LocalSubnet`-scoped Windows Firewall rules.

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
  - [Quick Start](#quick-start)
  - [Building Manually from Source](#building-manually-from-source)
- [Configuration & Environment Variables](#configuration--environment-variables)
- [Privacy & Runtime Data](#privacy--runtime-data)
- [Tech Stack](#tech-stack)
- [Security Policy](#security-policy)
- [Contributing](#contributing)
- [License](#license)

---

## Core Features

### Turbo Transfer Engine (`Axum + Tokio`)
- **4x–6x Parallel Chunked Uploads:** Writes large files concurrently across multiple TCP streams using Windows `FileExt::seek_write` with 1 MB batched positional writes.
- **4 MB Buffered Direct Streaming:** Streams small and medium files straight to disk with minimal RAM overhead.
- **Async HTTP Range Streaming (`206 Partial Content`):** Instant seeking and smooth in-browser playback for HD/4K video and audio files.
- **On-the-Fly Streaming ZIP (`STORE` + `crc32fast`):** Downloads multiple files or entire folders as a streamed ZIP archive without buffering everything into memory.

### Multi-Device Identity & Per-Session Peer Consent
- **Unique Persistent Device IDs (`LD-XXXX`):** Every connecting LAN device registers with a password and receives a persistent identifier linked to its own vault.
- **Per-Session Peer Approval:** Sending files directly to another connected LAN device requires explicit recipient consent for that session. Forged or stale accept requests are rejected (`HTTP 404`), and orphaned grants/requests are automatically cleared when a device's sessions end.
- **Host Admin Separation:** The local machine (`127.0.0.1` / `localhost`) operates as the `ADMIN` host, strictly separated from remote LAN identities.

### Categorized Storage & Exchange Traceability
- **Organized Storage Roots:** Auto-managed `Received/`, `Shared/`, `Personal/`, and per-device `Devices/` directories created on startup.
- **Per-File ID References & Exchange Logs:** Tracks sender ID, recipient ID, timestamps, and file metadata in `.localdrop_file_meta.json` and `.localdrop_exchanges.json`.

### Admin Server Monitor & All-Storage Governance
- **Host Audit Dashboard:** Live overview of registered devices, active sessions, file exchange history, and a peer interaction map showing which IDs are communicating.
- **Explicit All-Storage Approval:** Remote devices cannot browse global server storage across other users' files unless the Host Admin explicitly grants All-Storage access.

### Responsive UI & Live Notification Center
- **Collapsible Side Panel Navigation:** Unified workspace covering `Home`, `Received`, `Shared`, `My Inbox`, `My Vault`, `Vaults`, `Personal`, `Library`, `Messages`, `Quick Text`, `Server Monitor`, `Profile`, and `Settings`.
- **Dedicated Home Dashboard:** 4×2 Quick Access Grid, QR connect banner, peer mesh view, and live recent activity feed.
- **Top-Header Notification Bell Center & Sound Engine:** Categorized into `All`, `Approvals`, `Messages`, and `Transfers` with inline Approve / Accept / Grant actions, live unread badges, 4 synthesized Web Audio API chimes (zero external audio files), a 1-click **`🔊 On / 🔇 Off`** mute toggle, and a **Test Sound** preview in Settings.
- **First-Load Splash Animation & Branded Error Pages:** Smooth boot animation on first tab load (`?splash=1` to replay), standalone CSP-clean `404` page (`public/error.html`), and full-screen offline/unreachable error overlay (`?error=1` to preview).
- **Strict Existing-User Filtering & Delete User:** Admin views, live peer lists, contacts, messages, and storage stats strictly exclude non-existent/orphan users; Server Monitor provides a host-only **Delete** button (`POST /api/admin/delete-user`).
- **Cross-Device Responsive Layout:** Verified clean (zero horizontal overflow) across Desktop (`1440×900`), Laptop (`1280×800`), Tablet (`768×1024`), and Mobile (`390×844`) viewports.

### Server-Synced Profile, Settings & 1-to-1 Private Chat
- **Synced Profiles:** Edit display name, bio, device model, and profile avatar (PNG/JPEG/GIF/WebP, ≤ 512 KB). Password updates automatically revoke all other active sessions for that device ID.
- **Synced Preferences:** `viewMode`, `parallelStreams`, `autoAcceptContacts`, and `messageSounds` persist server-side and follow your Device ID across browsers.
- **Contacts & Private DMs:** Request/accept contact model (with optional auto-accept) and persistent 1-to-1 private chat capped at 300 messages per thread with live unread indicators.

---

## Security Architecture & Requirements

LocalDrop Rust is built with a **defense-in-depth, fail-closed** posture tailored for local networks.

### Network Boundary & Threat Model

> [!WARNING]
> **LAN-Only Deployment — Do NOT Expose Directly to the Public Internet**
>
> LocalDrop Rust serves plain HTTP on your local subnet for maximum LAN compatibility and zero-setup QR pairing on phones. **Never port-forward port `8080` to the public WAN/internet.**
> - Use LocalDrop on **trusted private Wi-Fi, Ethernet, or Hotspot LANs**.
> - If you must access it over an untrusted/shared network or remotely, place it behind an **HTTPS/TLS reverse proxy** (e.g., Caddy/Nginx) or a private **WireGuard/VPN** tunnel.
> - Use the bundled [`allow-firewall.bat`](allow-firewall.bat) script so Windows Defender Firewall restricts inbound connections strictly to `remoteip=LocalSubnet`.

### Authentication & Session Security
- **Local-Only Host Admin & Role Isolation:** Host `ADMIN` access is strictly limited to direct localhost (`127.0.0.1` / `::1`) connections with no reverse-proxy forwarding headers (`X-Forwarded-For`, `Forwarded`, `X-Real-IP`, `CF-Connecting-IP`). Remote LAN logins into the `ADMIN` account are rejected with `HTTP 403`. When deploying behind a reverse proxy, set optional `LOCALDROP_ADMIN_TOKEN` (≥ 16 chars) to also require the `ld_admin` `HttpOnly; SameSite=Strict` cookie via `http://localhost:PORT/?admin=<token>`.
- **DNS-Rebinding Protection:** Every HTTP request validates the `Host` header against an explicit allowlist (`localhost`, valid IP literals, and optional `LOCALDROP_ALLOWED_HOSTS`) and rejects unknown hosts with `HTTP 403`.
- **Argon2id Password Hashing:** Passwords are stored using versioned `a2$` **Argon2id** hashes computed in `spawn_blocking` outside global locks. Legacy salted `SHA-256` records remain compatible and auto-upgrade to Argon2id on next successful sign-in. Raw passwords, salts, and hashes are **never** returned by any API endpoint or broadcast event.
- **Constant-Time Verification (`ct_eq`):** Admin tokens, PINs, QR pair tokens, and legacy digests are verified in constant time (`src/security.rs`).
- **Hardened Session Cookies:** Cryptographically random 24-byte hex session tokens (`ld_token`) are issued with:
  ```text
  HttpOnly; SameSite=Strict; Path=/; Max-Age=86400
  ```
- **IP-Bound Sessions:** Every authenticated session is pinned to the client IP (`session.ip == client_ip`). Stolen cookies cannot be replayed from a different device on the LAN.
- **Automatic Session Revocation:** Changing a device's password immediately revokes all other active sessions for that Device ID. Blocking an IP immediately terminates all sessions bound to that IP.

### Access Control & Least Privilege
- **Role & Origin Isolation:** Only loopback requests (`127.0.0.1` / `::1`) assume the `ADMIN` role. All remote LAN devices operate strictly as scoped `LD-XXXX` identities.
- **Safe Default Policies:**
  - `protect_delete: true` (default) — blocks delete and rename operations from LAN devices unless explicitly enabled in the Laptop Security Center.
  - `read_only_lan` — optionally turns the server into read-only mode for all LAN devices.
  - `require_approval` — optionally gates newly connected LAN devices behind manual Host Admin admission before access.
  - `LOCALDROP_PIN` + **16-byte QR Pair Token** — optional 4–8 digit numeric Join PIN for extra admission control.
- **Explicit All-Storage Governance:** Accessing files outside a device's own scope requires explicit Admin approval.
- **Peer Consent Integrity:** Device-to-device transfer approvals verify the target relationship server-side; forged accepts return `HTTP 404`.

### Abuse, Brute-Force & Input Protections
- **Brute-Force Lockout:** `5` consecutive failed authentication attempts lock out the offending IP for `5` minutes (`HTTP 429`).
- **Private Message Rate Limiting:** Capped at `10` messages per `10` seconds per sender (`HTTP 429`), max `4,000` characters per message, and rolling retention of `300` messages per thread.
- **Avatar Upload Hardening:** Enforces a strict `512 KB` limit and validates **binary magic bytes** (`PNG`, `JPEG`, `GIF87a`/`GIF89a`, `RIFF`/`WEBP`) rather than trusting file extensions or `Content-Type` headers.
- **Live IP Blocklist & Audit Log:** Hosts can block/unblock abusive IPs instantly. Security-relevant actions are recorded in a rolling 60-event audit log categorized as `info`, `warn`, or `danger`.

### HTTP, Filesystem & Data Isolation Hardening
- **Security Headers on Every Response:**
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: SAMEORIGIN`
  - `Referrer-Policy: no-referrer`
  - `Content-Security-Policy: default-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'self'`
- **CSRF Origin Protection:** Cross-origin `POST` and `DELETE` requests to `/api/*` whose `Origin` does not match the request `Host` are blocked with `HTTP 403`.
- **Path Traversal Protection:** File paths are resolved through `std::fs::canonicalize` and verified to remain strictly inside the caller's authorized storage root (Windows UNC prefixes stripped cleanly before comparison).
- **Admin Inbox Privacy:** Remote LAN devices can upload to `Received/`, but reading the Host Admin `Received/` inbox requires explicit Admin All-Storage permission; remote clients default to their isolated `my_received` inbox.
- **Stored XSS Defense on `/api/files/*`:** JavaScript MIME responses are rewritten to `text/plain; charset=utf-8`, and HTML / SVG / XML responses receive `Content-Security-Policy: sandbox`.
- **Payload-Less & Scoped SSE Signals:** Private DMs/contacts carry zero payload on SSE, and `files`/`peer_file`/`exchange` events are scoped strictly to Admin, sender, recipient, All-Storage viewers, or `Shared` scope (others receive `{}`).
- **Chunked Upload Integrity & ZIP32 Limits:** Every chunked upload tracks written byte ranges `[start, end)` — out-of-bounds writes return `HTTP 400`, and completing an incomplete upload returns `HTTP 409` without deleting the session. ZIP downloads exceeding `4 GB` or `65,000` entries fail fast with `HTTP 413`.
- **Crash-Safe Atomic Persistence:** State files (`.localdrop_*.json`) are written to a unique temp file in the same directory, flushed via `sync_all()`, and atomically swapped in (`MoveFileExW` on Windows / `rename` on Unix) without deleting the previous file first.

### Security Requirements Checklist

| Requirement | Mechanism / Default | Enforced In |
| :--- | :--- | :--- |
| **Network Isolation** | Windows Firewall rule restricted to `remoteip=LocalSubnet` | `allow-firewall.bat` |
| **Transport Confidentiality** | Plain HTTP for trusted LAN; use TLS reverse proxy / VPN on untrusted networks | Deployment requirement |
| **Password Protection** | Versioned `a2$` **Argon2id** hashing (`spawn_blocking`) + automatic legacy SHA-256 upgrade | `src/devices.rs`, `src/main.rs` |
| **Admin Proxy Defense** | Local-only `ADMIN` (blocks proxy headers & remote `ADMIN` login); optional `LOCALDROP_ADMIN_TOKEN` cookie | `src/main.rs` |
| **DNS-Rebinding Defense** | Explicit `Host` header allowlist (`LOCALDROP_ALLOWED_HOSTS`) | `src/main.rs` |
| **Static File Containment** | Strict allowlist + rejects `..`, `\`, `:`, drive-letter & UNC paths (`403`) + `canonicalize()` | `src/main.rs` |
| **Stored XSS on Files** | Every non-UI route: JS → `text/plain`, HTML/SVG/XML → `CSP: sandbox` | `src/main.rs` |
| **Abuse & Disk-Fill Defense** | Per-IP registration rate limit (`5/10m` → `429`), `512 MB` free-disk upload guard (`507`) | `src/security.rs`, `src/main.rs` |
| **Upload & Archive Integrity** | Chunk byte-range completeness (`409`), ZIP32 limits (`413`) | `src/main.rs`, `src/zip_stream.rs` |
| **Timing Attack Resistance** | Constant-time string comparison (`ct_eq`) | `src/security.rs` |
| **Session Integrity** | 24-byte random hex token, `HttpOnly; SameSite=Strict`, IP-bound, `Max-Age=86400` | `src/devices.rs`, `src/main.rs` |
| **Brute-Force Defense** | 5 failed attempts → 5-minute IP lockout (`HTTP 429`) | `src/security.rs` |
| **CSRF Protection** | Strict `Origin` vs. `Host` validation on `/api/*` `POST`/`DELETE` (`HTTP 403`) | `src/main.rs` |
| **XSS / Clickjacking Headers** | Strict `CSP`, `X-Frame-Options: SAMEORIGIN`, `nosniff`, `no-referrer` | `src/main.rs` |
| **Path Traversal Prevention** | `canonicalize()` containment checks against authorized storage roots | `src/main.rs` |
| **Safe LAN Defaults** | `protect_delete: true`; optional `read_only_lan`, `require_approval`, `LOCALDROP_PIN` | `src/security.rs`, `src/main.rs` |
| **Upload Hardening** | Avatar ≤ `512 KB` + magic-byte validation (`PNG`/`JPEG`/`GIF`/`WEBP`) | `src/profile.rs` |
| **Messaging Privacy & Anti-Spam** | Payload-less SSE signals, 10 msgs / 10s rate limit (`HTTP 429`), 4,000-char cap | `src/messaging.rs` |
| **Auditability** | 60-event security audit log + full exchange & ID-reference logs | `src/security.rs`, `src/exchange.rs` |
| **State Durability** | Unique temp + `sync_all` + `MoveFileExW` / `rename` (never deletes old first) | `src/devices.rs`, `src/exchange.rs` |
| **Repo Secret Hygiene** | All `.localdrop_*` state, user folders, and binaries excluded via `.gitignore` | `.gitignore` |

**Operator Security Checklist:**
1. Run `allow-firewall.bat` once as Administrator instead of adding wide-open `Any` inbound firewall rules.
2. Enable `LOCALDROP_PIN` or **Require Approval** in the Security Center when sharing a Wi-Fi network with guests.
3. Keep `Protect Delete` enabled unless LAN devices specifically need delete/rename rights.
4. Change default or shared device passwords promptly (other active sessions are auto-revoked).
5. **Never** commit `.localdrop_*.json`, `.localdrop_*.jsonl`, or user media directories (`Received/`, `Shared/`, `Personal/`, `Devices/`, `Profile/`) to version control.

---

## System Architecture

```mermaid
flowchart LR
    subgraph Clients["LAN & Host Clients"]
        Host["Laptop Host (127.0.0.1 / ADMIN)"]
        Phone["Mobile / Tablet (LD-XXXX)"]
        Peer["Other LAN PC (LD-XXXX)"]
    end

    subgraph Server["LocalDrop Rust Server (Axum + Tokio :8080)"]
        MW["Security Middleware (CSP, CSRF Origin, Headers)"]
        Auth["Auth & Security (IP-Bound Sessions, Lockout, PIN, QR)"]
        Routes["API & SSE Router (Parallel Chunked I/O, Range 206, ZIP)"]
        DM["Contacts & 1-to-1 Chat (Rate-Limited, Payload-Less SSE)"]
    end

    subgraph Storage["Local Storage (Git-Ignored Runtime Data)"]
        Dirs["Received/ | Shared/ | Personal/ | Devices/ | Profile/"]
        State[".localdrop_*.json / .jsonl (Atomic Writes)"]
    end

    Host --> MW
    Phone --> MW
    Peer --> MW
    MW --> Auth
    Auth --> Routes
    Auth --> DM
    Routes --> Dirs
    Routes --> State
    DM --> State
```

---

## Project Structure

```text
LocalDrop-Rust/
├── src/
│   ├── main.rs         # Axum/Tokio server, middleware, parallel uploads, Range 206, SSE, Admin monitor
│   ├── devices.rs      # LD-XXXX identities, salted SHA-256 auth, IP-bound sessions, peer consent, settings
│   ├── security.rs     # Constant-time checks, lockout (5/5m), PIN, QR pair token, IP blocklist, audit log
│   ├── exchange.rs     # Per-file ID reference metadata and transfer exchange logs
│   ├── profile.rs      # Profile CRUD, password change (+ session revoke), synced settings, avatar upload
│   ├── messaging.rs    # Contacts, pending requests, 1-to-1 private DMs (JSONL, rate-limited)
│   ├── zip_stream.rs   # Streaming STORE ZIP archive builder using crc32fast
│   └── net.rs          # LAN IPv4 interface ranking & Windows disk free space lookup
├── public/
│   ├── index.html      # Responsive SPA shell, splash overlay, side panel, notification center, modals
│   ├── error.html      # Standalone CSP-clean branded HTTP 404 error page
│   ├── styles.css      # Core responsive layout and component styles
│   ├── redesign.css    # Additive visual refresh, splash animations, and responsive refinements
│   ├── app.js          # Client logic, parallel uploader, live SSE sync, sound engine, chat, notifications
│   ├── logo.png        # 512×512 custom LocalDrop logo (embedded fallback)
│   ├── logo.ico        # Multi-size Windows icon (256/64/32) for Desktop shortcut
│   └── logo.svg        # Vector browser tab favicon
├── .github/
│   └── workflows/
│       └── release.yml # Automated GitHub Release workflow (EXE, ZIP, SHA256SUMS)
├── localdrop.exe       # Pre-compiled Windows 64-bit native binary (ready to launch)
├── setup.bat           # Double-click setup & requirements checker launcher
├── setup.ps1           # Automated Windows setup wizard (binary/Rust, folders, firewall, shortcut)
├── start.bat           # One-click launch helper
├── allow-firewall.bat  # Hardened LocalSubnet-only Windows Firewall rule installer
├── Cargo.toml          # Dependencies & release optimization profile (opt-level=3, LTO, strip)
├── Cargo.lock          # Pinned dependency versions
├── LICENSE             # MIT License
├── SECURITY.md         # Vulnerability reporting policy & threat model
├── CONTRIBUTING.md     # Contribution guide & security invariants
├── CODE_OF_CONDUCT.md  # Contributor Covenant v2.1
├── CHANGELOG.md        # Release history
├── .gitignore          # Strict exclusion of private runtime state, uploads & build outputs
└── README.md           # Project documentation
```

---

## Getting Started

### Prerequisites

- **OS:** Windows 10/11 recommended (uses `GetDiskFreeSpaceExW` and `seek_write` optimizations; helper `.bat` scripts target Windows).
- **Build Toolchain:** [Rust](https://rustup.rs/) `1.75+` and `Cargo` (required on first run if `localdrop.exe` is not yet built).
- **Network:** Devices connected to the same local Wi-Fi, Ethernet, router/extender, or mobile hotspot subnet.

### Quick Start (No Rust Required!)

> [!TIP]
> **Pre-compiled `localdrop.exe` is included!** Download the latest portable bundle from [GitHub Releases](https://github.com/Nauman-rajput/Local-file-sharing/releases/latest) or clone this repository directly — no compiler needed on Windows 10/11 64-bit.

1. **Clone or Download:**
   ```powershell
   git clone https://github.com/Nauman-rajput/Local-file-sharing.git
   cd Local-file-sharing
   ```
   *(Or extract `LocalDrop-Rust-v1.0.2-win64.zip` from Releases.)*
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
   Scan the QR code shown in the UI or open the displayed local IP (e.g., `http://192.168.1.15:8080`) in your device browser.

### Building Manually from Source

```powershell
cargo build --release
```

On standard toolchains the binary is emitted at `target\release\localdrop.exe` (or `target\<triple>\release\localdrop.exe` if a custom Cargo target is configured).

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
| `LOCALDROP_PIN` | *(disabled)* | Optional 4–8 digit numeric Join PIN enabled at startup (`off` / `none` disables). |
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
- **State Files:** `.localdrop_devices.json`, `.localdrop_devices.json.bak`, `.localdrop_contacts.json`, `.localdrop_messages.jsonl`, `.localdrop_exchanges.json`, `.localdrop_file_meta.json`, `.localdrop_notes.json`

All of these paths — along with `target/`, `*.exe`, `*.pdb`, and local tool metadata — are strictly excluded from Git via [`.gitignore`](.gitignore) so private files, chats, contacts, and password hashes are never committed.

---

## Tech Stack

- **Backend:** Rust (`2021`), `axum 0.8`, `tokio 1`, `tokio-util`, `futures-util`, `bytes`, `serde`, `serde_json`, `chrono`
- **Security & Utilities:** `sha2`, `rand`, `crc32fast`, `qrcode` (SVG), `if-addrs`, `mime_guess`, `percent-encoding`
- **Frontend:** Vanilla HTML5, CSS3, and ES6 JavaScript (zero heavy frameworks, zero external CDN dependencies)
- **Release Profile:** `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = true`

---

## Security Policy

Please report security vulnerabilities privately via [GitHub Private Security Advisories](https://github.com/Nauman-rajput/Local-file-sharing/security/advisories/new) or email `muhammadnumaan8@gmail.com` — **never** via public issues. See [`SECURITY.md`](SECURITY.md) for supported versions, scope, and deployment hardening rules.

---

## Contributing

Contributions are welcome! Read [`CONTRIBUTING.md`](CONTRIBUTING.md) for build commands, PR guidelines, and mandatory security invariants, and follow our [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

---

## License

This project is licensed under the **MIT License** — see the [`LICENSE`](LICENSE) file for full details.
