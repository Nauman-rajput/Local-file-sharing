# LocalDrop Rust Architecture Guide

LocalDrop Rust is structured as a **domain-oriented Modular Monolith** (single Rust executable, zero microservices) paired with a **Vanilla ES module frontend** that preserves the exact existing UI design without a build step.

---

## 1. Backend Modular Monolith (`src/`)

```text
src/
  main.rs                        # Slim entrypoint calling app::bootstrap::run()
  tests.rs                       # Unit & in-process security/reliability regression tests
  app/
    mod.rs
    config.rs                    # Env/CLI config loader (AppConfig)
    state.rs                     # Shared AppState & ConnectedDevice
    bootstrap.rs                 # Dirs, stores, orphan cleanup, supervised janitor, graceful shutdown
    router.rs                    # Axum router + embedded/allowlisted static asset serving
  shared/
    mod.rs
    errors.rs                    # json_err HTTP response helper
    ids.rs                       # random_hex()
    time.rs                      # now_ms()
    validation.rs                # Path/filename sanitization, categories, MIME, Content-Disposition
  infrastructure/
    mod.rs
    persistence/
      mod.rs
      json_store.rs              # Hardened atomic_write() + future SQLite repository traits
    filesystem/
      mod.rs
      safe_paths.rs              # Canonical path containment, disk reserve check, unique filenames
      temp_uploads.rs            # ActiveUploadTracker, DirectUploadGuard, orphan .ldpart sweep
    network/
      mod.rs
      lan.rs                     # Active LAN IPv4 adapter discovery & Windows disk space probe
      address.rs                 # Client IP, loopback/proxy checks, Host allowlist, device naming
    realtime/
      mod.rs
      sse.rs                     # SSE event broadcast, viewer scoping, stream lifecycle guard
    security/
      mod.rs
      manager.rs                 # SecurityManager: combined (ip, account) + IP-wide rate limits, audit log
      cookies.rs                 # HttpOnly SameSite=Strict cookie builders & parsers
      middleware.rs              # Admin isolation, Host/Origin checks, CSP/MIME hardening
    observability/
      mod.rs
      logging.rs                 # Structured JSON-line stderr logging (no secrets/passwords/tokens)
      metrics.rs                 # Atomic operational counters (uploads, persistence errors, auth fails)
  domains/
    mod.rs
    auth/         (api.rs, service.rs)
    devices/      (api.rs, models.rs, repository.rs)
    file_transfer/(api.rs, upload.rs, download.rs, zip.rs, exchange.rs)
    messaging/    (api.rs, models.rs, repository.rs)
    profiles/     (api.rs)
    admin/        (api.rs)
```

### Dependency Rules
- `shared/` holds pure utilities with zero domain dependencies.
- `infrastructure/` implements filesystem, network, persistence, realtime, security, and observability primitives.
- `domains/` own business rules, API handlers, and repository implementations; `domains/*/models.rs` and `repository.rs` do not depend on Axum HTTP response types.
- `app/` wires configuration, shared state, router, background janitor supervision, and graceful shutdown.
- All HTTP endpoint paths, methods, status codes, and response shapes are preserved for compatibility (session tokens are delivered strictly via `HttpOnly; SameSite=Strict` cookies rather than JSON response bodies).

---

## 2. Frontend ES Modules (`public/assets/js/`)

> **Visual Design Contract:** `public/styles.css`, `public/redesign.css`, `public/error.html`, and the HTML layout/classes/IDs/labels of `public/index.html` are **frozen**. Only the `<script>` tag in `public/index.html` loads `/assets/js/app.js` as a native ES module (`public/app.js` remains a 1-line compatibility shim).

```text
public/assets/js/
  app.js                         # Bootstrap & DOM event wiring (imports all modules)
  core/
    state.js                     # Shared state, $(), canAccessAllStorage, syncAuthStorageFlags
    registry.js                  # Lightweight runtime callback registry (zero circular imports)
    api.js                       # apiFetch, refreshAuthGate, tryAutoPairFromUrl
    events.js                    # SSE connection, reconnect, and event routing
  utils/
    format.js                    # Formatters, escapeHtml, linkify, copyText, avatars
  components/
    toast.js                     # Toast notifications, modal & sidebar open/close
    sound.js                     # Web Audio notification chimes & toggle UI
    notifications.js             # Persistent notification center & live approvals
  features/
    auth/index.js                # Auth gate, splash overlay, error page
    devices/index.js             # Peer mesh, consent requests, unlocked vaults
    transfers/
      files.js                   # File browser, filters, previews, zip, rename/delete
      upload.js                  # Direct streaming + parallel chunked turbo uploads
      notes.js                   # Quick Text / shared clipboard
    messaging/index.js           # Contacts & direct messages
    profile/index.js             # Profile editor, password change, settings, avatar
    admin/index.js               # Server monitor, All-Storage, exchange logs, security center
```

Every module under `public/assets/js/` is:
1. Explicitly allowlisted in `STATIC_ALLOWED_FILES` (`src/app/router.rs`).
2. Embedded into the Rust binary via `include_str!` so standalone `localdrop.exe` runs with zero external files.
3. Matched strictly by `is_builtin_ui_asset()` so unlisted `.js` paths still get rewritten to `text/plain; charset=utf-8` by `harden_file_response_headers()`.

---

## 3. Operational Reliability & Limits

| Control | Value / Env Override | Behavior |
| :--- | :--- | :--- |
| Global concurrent uploads | `64` | Returns `429 Too Many Requests` when saturated |
| Per-device concurrent uploads | `16` | Prevents one client from exhausting server slots |
| Total reserved upload capacity | `16 GiB` | Returns `507 Insufficient Storage` on over-reservation |
| Per-chunk upload body limit | `64 MiB` | Returns `413 Payload Too Large` |
| Host free-disk reserve floor | `512 MB` | Checked at init and every `16 MiB` during direct LAN streams |
| Idle upload janitor timeout | `1800s` (`LOCALDROP_UPLOAD_IDLE_SECS`, min `30`) | Releases reservation and deletes abandoned `.ldpart` files |
| Startup orphan cleanup | Always on startup | Sweeps leftover `*.ldpart` under storage roots (skipping symlinks) |
| Graceful shutdown | `Ctrl+C` + `watch` channel | Drains remaining active chunked `.ldpart` files and awaits janitor `JoinHandle` |

### Durable Persistence Guarantees
- `atomic_write()` (`src/infrastructure/persistence/json_store.rs`) writes to a PID+random unique `.tmp` file, calls `sync_all()`, atomically replaces the target (`MoveFileExW` on Windows / `rename` on Unix), and logs structured JSON errors on any failure.
- `DeviceManager`, `ExchangeTracker`, `MessagingStore`, and notes (`save_notes_durable`) propagate durable write errors up to HTTP handlers and roll back in-memory state instead of silently returning `200 OK`.

---

## 4. Persistence Evolution & SQLite Migration Plan (Non-Destructive)

Existing runtime data stays on the original JSON/JSONL files untouched:
- `.localdrop_devices.json`
- `.localdrop_contacts.json`
- `.localdrop_messages.jsonl`
- `.localdrop_file_meta.json`
- `.localdrop_exchanges.json`
- `.localdrop_notes.json`

File bytes always remain on the filesystem (`Received/`, `Shared/`, `Personal/`, `Devices/`, `Profile/`).

When migrating structured records to SQLite in a future phase:
1. **Backup First:** Copy all `.localdrop_*` files to a timestamped backup folder outside the repo before running any importer.
2. **Implement Repository Traits:** Implement `DeviceRepository`, `ExchangeRepository`, `MessagingRepository`, and `NoteRepository` (defined in `src/infrastructure/persistence/json_store.rs`) using SQLite (`WAL` mode, foreign keys ON, schema version table).
3. **Repeatable Dry-Run Import:** Build an idempotent JSON/JSONL importer targeting a **separate test database file** (`localdrop.sqlite.test`).
4. **Verify Parity:** Compare record counts, IDs, password hash prefixes (`a2$`), contact pairs, message counts, exchange log counts, and file metadata keys between JSON/JSONL and SQLite.
5. **Cutover & Rollback:** Keep original `.localdrop_*.json*` files untouched until full sign-off. Rollback is a single switch back to the JSON/JSONL repository adapter using the untouched original files (or timestamped backup).
