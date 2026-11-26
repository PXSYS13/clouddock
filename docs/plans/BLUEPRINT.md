# CloudDock — Multi-Agent Implementation Blueprint

**Module:** `github.com/PXSYS13/clouddock` (Go 1.27, `CGO_ENABLED=0`, SQLite WAL via `modernc.org/sqlite`, embedded WebUI).

## Execution Waves

- **Wave 1 (Foundation — Parallel):** `internal/domain`, `internal/config`, `internal/filter`, `internal/events`, `internal/provider` + `providertest`, `internal/security` (Vault, NetGuard, PlanSigner), `internal/store` (SQLite WAL).
- **Wave 2 (All 8 Storage Providers — Parallel):** `local` (with OS drive/volume lister), `webdav`, `ftp`, `sftp`, `s3`, `yadisk`, `gdrive`, `dropbox`, plus `provider/all`. Every provider passes `providertest.RunContractSuite` + protocol edge-case tests.
- **Wave 3 (Core Engines — Parallel):** `internal/indexer`, `internal/engine` (`planner`/`syncer`, `replicator`, `diff`, `dedup`, `scheduler`/`watcher`, `taskmgr`).
- **Wave 4 (API & Embedded WebUI — Parallel):** `internal/api` (REST + SSE + Host/Origin/CSRF/Token/CSP middleware), `internal/web` (Russian WebUI «CloudDock — Центр Бэкапов», 7 screens, Light/Dark theme, zero CDN).
- **Wave 5 (App Wiring & CLI):** `internal/app` (DI wiring + E2E full-stack tests), `cmd/clouddock/main.go`.
- **Wave 6 (Review, Security Audit, Docs & Verification):** `ecc-go-reviewer`, `ecc-security-reviewer`, `ecc-silent-failure-hunter`, AST banned-API guard, `README.md`, `SECURITY.md`, full `go vet` + `go test -count=1 -cover` + static build + live smoke test.
