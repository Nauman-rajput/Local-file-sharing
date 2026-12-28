# Security Policy

LocalDrop Rust takes local-network security and user privacy seriously. Please read this policy before reporting a vulnerability or deploying the server on a shared network.

## Supported Versions

Only the latest release on the `main` branch receives security updates and fixes.

| Version | Supported |
| :--- | :--- |
| `1.x` (`main`) | ✅ Supported |
| `< 1.0` | ❌ Unsupported |

## Reporting a Vulnerability

> [!CAUTION]
> **Please do NOT report active security vulnerabilities via public GitHub issues or pull requests.**

Report security issues privately using either of these channels:

1. **GitHub Private Security Advisory (Preferred):**
   [Open a private advisory](https://github.com/Nauman-rajput/Local-file-sharing/security/advisories/new)
2. **Email:**
   `muhammadnumaan8@gmail.com` (subject: `[SECURITY] LocalDrop Rust — <short summary>`)

When submitting a report, please include:
- A clear description of the vulnerability and its potential impact.
- Step-by-step reproduction instructions (or a minimal proof of concept).
- Affected endpoint(s), file path(s), or module(s) (e.g., `src/infrastructure/security/manager.rs`, `src/domains/devices/repository.rs`, `src/app/router.rs`).
- Expected vs. actual behavior, plus your OS / Rust / browser versions.

### Response Target
- **Initial acknowledgement:** within **72 hours**.
- **Triage & fix plan:** shared privately as soon as the issue is reproduced.
- **Disclosure:** coordinated after a patch is committed and pushed to `main`.

## Security Scope & Threat Model

### In Scope
- Authentication bypass or weak credential handling (`src/domains/devices/repository.rs`, `src/infrastructure/security/manager.rs`).
- Session hijacking, cookie fixation, or IP-binding bypass.
- Privilege escalation from a remote LAN identity (`LD-XXXX`) to Host `ADMIN` or unauthorized All-Storage access.
- Peer consent bypass (accepting/forging transfers without recipient session approval).
- Path traversal or arbitrary file read/write/delete outside authorized storage roots.
- CSRF, XSS, or Content-Security-Policy (CSP) bypasses in the web UI or API middleware.
- Denial of service or bypass of brute-force lockouts / DM rate limits.
- Leakage of private message payloads, password hashes/salts, or other devices' private data via API or SSE.

### Out of Scope
- Exposing port `8080` directly to the public WAN/internet via port forwarding without a TLS reverse proxy or VPN (unsupported deployment model).
- Attacks requiring physical access or existing Administrator/SYSTEM privileges on the host machine running `localdrop.exe`.
- Vulnerabilities in third-party browsers or operating systems outside LocalDrop Rust's control.

## Plain-HTTP / LAN Threat Model (Important)

> [!WARNING]
> **A private Wi-Fi or LAN is NOT inherently secure.** Plain `http://` traffic can be intercepted or tampered with on shared Wi-Fi, public hotspots, cafes, dorms, or compromised LANs.

LocalDrop Rust defaults to plain HTTP strictly for zero-configuration QR pairing on **trusted home/office networks**. On any shared, guest, or untrusted network:
1. **Encrypt transport:** Put LocalDrop Rust behind a trusted **HTTPS/TLS reverse proxy** (e.g., Caddy or Nginx) or access it strictly inside a private **WireGuard / VPN** tunnel.
2. **Expect no `Secure` cookie flag on plain HTTP:** Session cookies (`ld_token`, `ld_admin`) are delivered **cookie-only** (never in JSON login/register response bodies) with `HttpOnly; SameSite=Strict`. Without HTTPS, cookies travel over plaintext on the wire.
3. **Host-local Admin trust boundary:** By default, direct loopback (`127.0.0.1` / `::1`) connections without reverse-proxy forwarding headers (`X-Forwarded-For`, `Forwarded`, `X-Real-IP`, `CF-Connecting-IP`) receive implicit Host `ADMIN` privileges. If other untrusted local users or processes share the host machine, **always set `LOCALDROP_ADMIN_TOKEN`** (≥ 16 characters) so even localhost requests require the `ld_admin` cookie.

## Deployment & Hardening Requirements

To run LocalDrop Rust safely:

1. **Restrict Firewall Access to LAN Only:** Run [`allow-firewall.bat`](allow-firewall.bat) as Administrator so inbound rules apply strictly to `remoteip=LocalSubnet` — never open port `8080` to `Any` or forward it on your router.
2. **Local-Only Host Admin:** Only direct localhost (`127.0.0.1` / `::1`) requests without proxy forwarding headers receive Host `ADMIN` access, and remote LAN logins to `ADMIN` are rejected with `HTTP 403`. Set `LOCALDROP_ADMIN_TOKEN` (≥ 16 chars) to require the `HttpOnly; SameSite=Strict` `ld_admin` cookie via `http://localhost:PORT/?admin=<token>`.
3. **Use Trusted Networks (or Encrypt Traffic):** Wrap LocalDrop Rust behind an **HTTPS/TLS reverse proxy** (Caddy/Nginx) or a private **WireGuard/VPN** tunnel on untrusted networks, and configure `LOCALDROP_ALLOWED_HOSTS` if using a custom hostname.
4. **Gate New Devices & Rate Limits:** Enable `LOCALDROP_PIN` (4–8 digits) or turn on **Require Approval** in the Laptop Security Center when sharing a network with guests. Failed logins are tracked by combined `(ip, account)` (`5` attempts) plus an IP-wide ceiling (`15` attempts) with progressive backoff delays so one user's typos behind NAT do not lock out legitimate devices. LAN registrations are rate-limited separately (`5 / 10 min`) and decoupled from login.
5. **Keep Safe Defaults & Upload Limits Enabled:** Leave `protect_delete` enabled unless LAN clients explicitly require delete/rename permissions. Static serving uses a strict allowlist (`STATIC_ALLOWED_FILES` in `src/app/router.rs`), blocking traversal, Windows drive-letter/UNC paths, and symlinks outside `public/`. Non-UI file responses are sandboxed, and uploads enforce:
   - Global concurrent upload cap (`64`) & per-device cap (`16`)
   - Total reserved upload capacity cap (`16 GiB`) & per-chunk cap (`64 MiB`)
   - Host free-disk reserve floor (`512 MB`, rechecked every `16 MiB` during direct streams)
   - Startup orphan `*.ldpart` sweep & supervised idle-upload janitor (`LOCALDROP_UPLOAD_IDLE_SECS`, default `1800s`)
6. **Protect Runtime Data:** Never commit `.localdrop_*.json`, `.localdrop_*.jsonl`, `*.bak`, or storage folders (`Received/`, `Shared/`, `Personal/`, `Devices/`, `Profile/`) to version control. They are excluded via [`.gitignore`](.gitignore).
7. **Rotate Shared Passwords:** Passwords use versioned `a2$` **Argon2id** hashing (legacy SHA-256 records upgrade automatically on login), and changing a password immediately revokes all other active sessions bound to that Device ID.
8. **Verification Distinction:** Automated unit/in-process tests (`cargo test`) and static code review do not substitute for full external penetration testing or TLS deployment review.
