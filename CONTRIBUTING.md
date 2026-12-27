# Contributing to LocalDrop Rust

Thank you for helping improve **LocalDrop Rust**! Contributions, bug reports, UI polish, and security improvements are welcome.

Please also review our [Code of Conduct](CODE_OF_CONDUCT.md) and [Security Policy](SECURITY.md) before contributing.

## Getting Started

1. **Fork** the repository on GitHub and **clone** your fork locally:
   ```powershell
   git clone https://github.com/<your-username>/Local-file-sharing.git
   cd Local-file-sharing
   ```
2. **Create a feature branch:**
   ```powershell
   git checkout -b feat/your-feature-name
   ```
3. **Build and check locally:**
   ```powershell
   cargo build
   cargo clippy
   node --check public/app.js
   ```
4. **Run the server and test changes:**
   Test across both localhost (`ADMIN`) and a LAN client view (`LD-XXXX`) on desktop and mobile viewports where applicable.

## Security & Privacy Requirements for Contributors

Because LocalDrop Rust handles local files, credentials, and private messages, every Pull Request **must** preserve these invariants:

- **Never commit runtime state or user data:** Verify `git status --short` contains no `.localdrop_*` files, `target/`, `*.exe`, or media folders (`Received/`, `Shared/`, `Personal/`, `Devices/`, `Profile/`).
- **Keep constant-time comparisons:** Use `ct_eq` in `src/security.rs` for secret/PIN/token comparisons.
- **Preserve session & auth boundaries:** Keep `HttpOnly; SameSite=Strict` cookies, IP-bound sessions, and strict Host `ADMIN` (`127.0.0.1`) vs. remote `LD-XXXX` separation.
- **Enforce path containment:** Resolve user-supplied paths via `std::fs::canonicalize` against their authorized storage root.
- **Maintain HTTP & CSRF defenses:** Do not weaken `CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, or `Origin` validation in `security_middleware`.
- **Keep SSE broadcasts payload-less for private data:** Do not send message text, hashes, or private file contents on shared SSE channels.
- **Validate uploads strictly:** Preserve size caps and magic-byte verification (never trust client extensions or `Content-Type` alone).
- **Escape untrusted input in the UI:** Avoid inserting unescaped user text via `innerHTML` in `public/app.js`.

## Reporting Security Issues

If you discover a security vulnerability, **do not open a public issue or PR**. Follow the private reporting instructions in [SECURITY.md](SECURITY.md).

## Submitting a Pull Request

- Keep PRs focused, readable, and reasonably scoped.
- Document any new environment variables, API routes, or security policy changes in [README.md](README.md).
- Complete the checklist in the Pull Request template before requesting review.
- By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
