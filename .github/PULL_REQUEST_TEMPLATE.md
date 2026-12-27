## Summary
Briefly describe what this PR changes and why.

## Type of Change
- [ ] Bug fix
- [ ] New feature / UI enhancement
- [ ] Security hardening
- [ ] Documentation / config update

## Testing Performed
- [ ] `cargo clippy` passed
- [ ] `cargo build --release` passed (if Rust code changed)
- [ ] `node --check public/app.js` passed (if JS changed)
- [ ] Tested on Desktop (`localhost` Admin) and Mobile / LAN viewport (`LD-XXXX`)

## Security & Privacy Checklist
- [ ] No `.localdrop_*` runtime state, password hashes, personal media, or compiled binaries (`target/`, `*.exe`) are included.
- [ ] Authentication, IP-bound session handling, `ADMIN` vs. `LD-XXXX` separation, and peer consent checks remain intact.
- [ ] Path traversal canonicalization, CSRF `Origin` checks, security headers / CSP, and rate limits were not weakened.
- [ ] Private message/file payloads are not leaked over shared SSE events.
- [ ] Documentation (`README.md` / `SECURITY.md`) updated if behavior, config, or security posture changed.
