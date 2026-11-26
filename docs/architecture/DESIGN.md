# CloudDock — Architecture Specification

**Runtime Target:** Go 1.27 (`CGO_ENABLED=0`), single static binary (`Windows / macOS / Linux / Docker-NAS`), SQLite via `modernc.org/sqlite` (WAL), embedded vanilla HTML/CSS/JS WebUI via `embed.FS` (zero npm/Node runtime or build step, zero CDN assets, zero telemetry).

---

## 1. Go Package Layout

Acyclic dependency graph: `cmd` -> `api` -> `engine` / `indexer` / `security` / `store` -> `provider` -> `domain`.

```text
clouddock/
├── cmd/clouddock/
│   └── main.go                     # CLI flags, signal.NotifyContext, DI wiring, browser open, graceful shutdown
├── web/
│   ├── embed.go                    # //go:embed all:static
│   └── static/
│       ├── index.html              # SPA shell + strict CSP
│       ├── css/app.css             # Responsive light/dark theme, zero external fonts/CDNs
│       └── js/
│           ├── app.js              # Hash router, SSE client, API client, view controller
│           └── views.js            # Views: Dashboard, Pinned Folders, Storages/NAS, Jobs, Diff, Dedup, Security
├── internal/
│   ├── config/
│   │   └── config.go               # CLI flags/env/config.json, OS data/log paths, validation
│   ├── domain/
│   │   ├── types.go                # Entry, Quota, PinnedFolder, SyncJob, SyncPlan, DiffItem, DuplicateGroup, TaskProgress
│   │   └── errors.go               # Sentinel errors
│   ├── security/
│   │   ├── vault/                  # AES-256-GCM envelope encryption, AAD binding, strict keyfile permissions
│   │   └── netguard/               # Outbound allowlist dialer + RoundTripper + redirect/IP checks + logs/network.log
│   ├── store/
│   │   ├── db.go                   # Dual-pool SQLite (1 writer + N readers), WAL pragmas, migrations
│   │   ├── migrations/001_init.sql # Core schema & partial indexes for 100k-2M+ files
│   │   ├── endpoints.go            # Endpoint CRUD + encrypted credentials
│   │   ├── pinned.go               # SugarSync pinned folders + target mappings
│   │   ├── index.go                # Batched file_index upsert, mark-and-sweep, dedup & diff queries
│   │   ├── jobs.go                 # Sync jobs, run history, per-file run items
│   │   ├── syncstate.go            # 3-way baseline sync_state snapshots
│   │   └── security_store.go       # NetGuard rules & app_settings
│   ├── filter/
│   │   └── matcher.go              # Glob / doublestar ignore rules + OS junk presets
│   ├── provider/
│   │   ├── provider.go             # StorageProvider, LocalRootLister, Capabilities, Factory
│   │   ├── pathutil.go             # Safe POSIX path normalization & traversal guard
│   │   ├── local/                  # Local FS + cross-platform drive/mount enumeration + atomic temp-rename writes
│   │   ├── webdav/                 # Pure-Go RFC 4918 WebDAV (Yandex, Mail.ru, Nextcloud, NAS)
│   │   ├── ftp/                    # FTP & Explicit/Implicit FTPS via NetGuard dialer + PASV IP validation
│   │   ├── sftp/                   # Pure-Go SSH/SFTP via NetGuard dialer + TOFU/pinned host key fingerprint
│   │   ├── s3/                     # Pure-Go S3-compatible (AWS, Yandex OS, MinIO, B2, R2) with SigV4
│   │   ├── yadisk/                 # Yandex Disk REST API v1
│   │   ├── gdrive/                 # Google Drive REST API v3
│   │   └── dropbox/                # Dropbox HTTP API v2 (4MiB content_hash)
│   ├── indexer/
│   │   └── indexer.go              # Streaming Walk -> batched SQLite upsert -> mark-and-sweep
│   ├── engine/
│   │   ├── planner.go              # 3-way diff/sync planner + rename collapse + conflict classifier
│   │   ├── syncer.go               # Bounded worker pool executor + atomic write + per-file sync_state checkpoint
│   │   ├── replicator.go           # Read-once/hash-once streaming Fan-Out (3-2-1) + Cloud Archive Pull
│   │   ├── diff.go                 # Multi-storage N-way comparator + cherry-pick apply
│   │   ├── dedup.go                # Cross-cloud deduplicator (size -> native/lazy hash) + safe batch delete
│   │   ├── scheduler.go            # Periodic interval/cron scheduler + debounced fsnotify watcher
│   │   └── taskmgr.go              # Active task registry, cancellation, throttled SSE event broker
│   └── api/
│       ├── server.go               # Go 1.22+ ServeMux, 127.0.0.1 default, Host/Origin/CSRF/Token/CSP middleware
│       ├── sse.go                  # GET /api/v1/events with replay ring buffer + 15s heartbeat
│       └── handlers_*.go           # REST handlers for endpoints, fs, pinned, jobs, backup, diff, dedup, security
```

---

## 2. Core Design Decisions

1. **SugarSync Selective Folders:** Users select arbitrary folders across any OS drives (`C:\`, `D:\`, `E:\` on Windows; `/`, `/Volumes`, `/mnt`, `~` on Unix) via checkboxes. Each `PinnedFolder` maps to 1..N target clouds/NAS with independent sync modes (`two_way`, `mirror_up`, `mirror_down`, `backup_append`) and ignore rules.
2. **Unlimited Multi-Cloud Index:** SQLite WAL with dual pools (single writer, concurrent readers) and partial indexes (`size`, `sha256`, `md5`, `name_lower+size`, `parent_path`) handles 100k-2M+ files with zero artificial file caps.
3. **3-Way Sync Baseline:** `sync_state` stores `local_*` and `remote_*` metadata separately so providers that rewrite mtime (WebDAV/S3/FTP) never cause false-positive conflicts.
4. **3-2-1 Streaming Fan-Out:** Source is read and SHA-256/MD5 hashed once, distributed to N targets concurrently with slow-target/retry isolation and SHA-256 post-write verification.
5. **Cross-Cloud Deduplication & Safe Delete:** Size pre-filter -> native/cheap-side hash matching -> optional lazy range+stream hashing -> two-step dry-run + `confirm_token` delete enforcing `kept_copies >= 1` by default plus pre-delete liveness `Stat` check on a surviving copy.
6. **Zero-Trust Local Security:** AES-256-GCM credential vault with strict OS permissions; default-deny `NetGuard` outbound firewall logging every dial/HTTP request to `logs/network.log`; `127.0.0.1` binding with `Host` + `Origin` + `X-CloudDock-UI` CSRF checks and strict CSP.

---

## 3. WebUI Screen Map (`web/static/`)

1. **Центр Бэкапов (`#/`)** — Storage quota cards, active tasks & live Fan-Out progress, 4 one-click actions (*Скачать облака на ПК*, *Размножить по облакам 3-2-1*, *Сравнить и очистить дубли*, *Подключить NAS*), recent runs.
2. **Папки с ПК (`#/pinned`)** — SugarSync-style drive tree browser (`C:\`, `D:\`, `E:\`) with checkboxes, target cloud bindings, sync mode/conflict policy, ignore filters, fsnotify toggle, dry-run preview & instant sync.
3. **Облака и NAS (`#/storages`)** — Add/test/edit/delete Local, WebDAV, FTP/FTPS, SFTP, S3, Yandex Disk, Google Drive, Dropbox; quota & index refresh; remote file browser.
4. **Задания и история (`#/jobs`)** — Scheduled/manual sync, archive-pull & fan-out jobs, dry-run plan modal, live progress/cancel, run logs, error breakdown, manual conflict resolution.
5. **Сравнение (`#/diff`)** — Multi-storage side-by-side comparison across 2..N storages with filters (`modified`, `missing_some`, `conflict`, `identical`) and cherry-pick copy/delete.
6. **Дубликаты (`#/dedup`)** — Cross-cloud duplicate groups (exact hash + probable name/size), reclaimable space counter, per-copy selection with safety guard («всегда сохранять минимум 1 копию»), two-step dry-run delete.
7. **Безопасность и сеть (`#/security`)** — Live `NetGuard` feed from `logs/network.log`, outbound allowlist rules, Vault status, zero-telemetry verification checklist.
