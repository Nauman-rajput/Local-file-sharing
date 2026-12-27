# LocalDrop (Rust Turbo Edition)

Blazing-fast native Rust (`Axum + Tokio`) local IP file sharing, multi-device vault, and private chat platform for **Laptop ↔ Mobile** transfers over Wi-Fi / LAN / Hotspot.

## Quick Start

1. Double-click **`start.bat`** — it automatically compiles `localdrop.exe` via `cargo build --release` if missing, starts the server, and opens `http://localhost:8080`.
2. Scan the QR code or open the displayed Local IP (e.g. `http://192.168.1.15:8080`) on your phone or other LAN devices.
3. If Windows Firewall blocks incoming connections from mobile, run **`allow-firewall.bat`** once as Administrator to open port `8080`.

## Key Features

- **Turbo Transfer Engine (`Axum + Tokio`)**:
  - Lock-free 4x–6x parallel chunked disk I/O (`seek_write`) for large files.
  - 4 MB buffered direct streaming uploads for small/medium files.
  - Async HTTP Range streaming (`206`) for instant audio/video seeking in the browser.
  - Streaming STORE ZIP + `crc32fast` for low-RAM multi-file and folder downloads.
- **Multi-Device Vaults & Peer Consent**:
  - Persistent `LD-XXXX` device IDs with salted SHA-256 passwords and IP-bound sessions.
  - Per-session peer transfer approval before sending files directly to another connected device.
  - Categorized `Received/`, `Shared/`, `Personal/`, and per-device `Devices/` storage folders (auto-created at runtime).
- **Modern Responsive UI**:
  - Collapsible side panel navigation (`Home`, `Received`, `Shared`, `My Inbox`, `My Vault`, `Vaults`, `Personal`, `Library`, `Messages`, `Quick Text`, `Server Monitor`, `Profile`, `Settings`).
  - Dedicated Home dashboard with quick-access grid, QR connect banner, peer mesh, and recent activity.
  - Top-header Notification Bell Center (`All`, `Approvals`, `Messages`, `Transfers`) with inline approval actions.
  - Fully responsive layout tuned across Desktop, Laptop, Tablet, and Mobile viewports.
- **Admin Server Monitor & All-Storage Access**:
  - Host-side audit dashboard tracking all shared and received files with unique ID references and peer interaction map.
  - Explicit Admin approval required before other devices can access All-Storage.
- **Profile, Settings & 1-to-1 Private Chat**:
  - Server-synced profile (display name, bio, device model, avatar upload PNG/JPEG/GIF/WebP ≤ 512 KB).
  - Password change flow (revokes other active sessions) and synced UI preferences.
  - Contacts & 1-to-1 private DMs persisted in `.localdrop_messages.jsonl` (300/thread, rate-limited) with live unread badges and payload-less SSE alerts.
- **LAN Security**:
  - 5-attempt 5-minute brute-force lockout (`429`), optional Join PIN, QR pair token, IP blocklist, and audit log.

## Custom Environment Variables

```powershell
# Custom port (default 8080)
$env:PORT=9000; .\localdrop.exe

# Custom shared folder (default .\shared_files)
$env:SHARED_DIR="D:\MyTransfers"; .\localdrop.exe

# Start with PIN lock enabled
$env:LOCALDROP_PIN="2580"; .\localdrop.exe
```

## Notes

Runtime user data, uploaded files, profile avatars, password hashes, exchange logs, and chat history are excluded from Git via `.gitignore` and generated locally when the server runs.
