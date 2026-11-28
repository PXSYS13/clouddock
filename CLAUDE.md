# CloudDock — Project Instructions

Local-first multi-cloud backup control center: single static Go binary that serves
an embedded WebUI on `127.0.0.1`, runs the sync engine, and talks to 23 storage
backends plus 3 virtual wrappers (`crypt`, `compress`, `union`).

## Tech Stack

- Go 1.27, `CGO_ENABLED=0` everywhere (static binary, cross-compiled by GoReleaser).
- Storage: SQLite via pure-Go `modernc.org/sqlite`, WAL, one writer + reader pool.
  Schema: `internal/store/migrations/001_init.sql`.
- HTTP: stdlib `net/http` with Go 1.22+ method patterns (`"GET /api/v1/jobs/{id}"`).
  No web framework. UI is vanilla JS/CSS in `internal/web/static/`, embedded with `embed`.
- Protocol libs: `pkg/sftp`, `jlaffaye/ftp`, `cloudsoda/go-smb2`, `t3rm1n4l/go-mega`,
  `klauspost/compress` (zstd). Cloud APIs (S3, GDrive, OneDrive…) are hand-written REST clients.
- Logging: `log/slog`.

## Build & Run

- Run: `go run ./cmd/clouddock` (opens browser; `--no-browser`, `--addr`, `--data-dir`, `--lan`)
- Build: `make build` or `CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o clouddock ./cmd/clouddock`
- CLI subcommands: `serve | providers | doctor | ls | sync | dedup | search | versions | config | version`
- Docker: `docker compose up` (see `Dockerfile`, `docker-compose.yml`)

## Testing & Checks (CI runs all of these)

- Tests: `CGO_ENABLED=0 go test -count=1 -cover ./...` — CI matrix: Linux, Windows, macOS.
- Format: `gofmt -l .` must print nothing.
- Vet / lint / security: `go vet ./...`, `staticcheck ./...`, `govulncheck ./...`,
  `gosec -severity=medium -confidence=medium ./...`
- Fuzz: `make fuzz`; benchmarks: `make bench`.
- Test files sit next to code as `*_test.go`; table-driven with `t.Run`; HTTP backends are
  faked with `httptest.Server`. No testify/gomock — stdlib `testing` only.
- New provider: run `providertest.RunContractSuite(t, p)` against it.
  `providertest.NewMemoryProvider` is the in-memory fake for syncer/app tests.

## Architecture Rules (enforced by tests — do not break)

- **All outbound network goes through NetGuard.** `internal/security/arch_guard_test.go`
  parses the source tree and fails on `http.DefaultClient`, `http.DefaultTransport`,
  `http.Get/Post/PostForm/Head`, `net.Dial/DialTimeout` and similar outside
  `internal/security/netguard.go`. Providers must use the injected
  `provider.NetTransport` (`HTTPClient(...)`, `DialContext(...)`) and declare `AllowedHosts()`.
- Strict CSP in the WebUI: no `innerHTML`/`outerHTML`/`insertAdjacentHTML`, inline scripts
  or styles, or external URLs in `internal/web/static/` (`TestStaticSecurityAndCSPAudit`).
  Check JS syntax with `node --check` on `internal/web/static/js/**/*.js`.
- Every provider path goes through `provider/pathguard.go` validation (no traversal).
- Credentials live only in the AES-256-GCM vault (`internal/security/vault.go`); never log
  or return them in API responses.
- Destructive dedup deletes need a two-step plan + `confirm_token` and keep at least one copy
  (`domain.ErrLastCopyProtected`). Mirror sync has a safety valve (`ErrSafetyValveTriggered`).
  Keep these guarantees when touching `dedup`, `syncer`, `replicator`.
- API is loopback-only by default; LAN mode requires a bearer token. Middleware chain in
  `internal/api/middleware.go`: panic recovery, security headers/CSP, Host allowlist,
  Origin + `X-CloudDock-UI` CSRF guard.

## Project Structure

- `cmd/clouddock/` — flag parsing, subcommands, graceful shutdown.
- `internal/app/` — composition root (`app.go`) and the business service that implements
  `api.Service`: shared type and helpers in `service.go`, one `service_<domain>.go` per API
  area (endpoints, fs, pinned, jobs, backup, diff, dedup, security, settings, search, config).
- `internal/api/` — routes (`server.go`), handlers, middleware, SSE (`/api/v1/events`).
- `internal/provider/` — `StorageProvider` interface, registry, presets, rate limiting;
  one sub-package per backend; `all/` registers them.
- `internal/syncer/` — planner + executor for pinned-folder/job sync (3-way baseline in `sync_state`).
- `internal/replicator/` — 3-2-1 streaming fan-out and archive pull.
- `internal/dedup/`, `indexer/`, `versions/`, `filter/`, `scheduler/`, `events/`, `oauth/` (PKCE).
- `internal/store/` — SQLite repositories, one file per aggregate.
- `internal/domain/` — shared types and sentinel errors.
- `docs/` — `architecture/DESIGN.md`, `security/THREAT_MODEL.md`, `plans/`, `MANUAL_TEST.md`.

## Conventions

- Errors: wrap with `fmt.Errorf("context: %w", err)`; compare with `errors.Is` against
  sentinels in `internal/domain/errors.go`. The API maps them to HTTP status in
  `api.mapDomainError` — add a mapping when adding a new sentinel.
- JSON responses go through `writeJSON` / `writeError`; request bodies through `decodeJSON`.
- Every I/O method takes `context.Context` first.
- `golangci-lint` config enables `govet shadow`, `errcheck` with type assertions,
  `bodyclose`, `noctx` — close every response body, build requests with a context.
- Commits: Conventional Commits with scopes, e.g. `fix(security,ci): ...`, `feat: ...`,
  `chore(release): ...`. Work lands on `main`; releases via `.github/workflows/release.yml`
  (GoReleaser + GHCR). Update `CHANGELOG.md` for user-visible changes.
- Version string: `internal/config.Version`, overridden by `-ldflags -X` at release.

## Known Hotspots

- Several provider files exceed 1.2k lines (e.g. `swift`, `opendrive`, `b2`, `compress`,
  `onedrive`), as does `internal/security/netguard.go`. Prefer adding new logic in a
  focused new file inside the same package rather than growing these.
- New `app` service methods go into the matching `service_<domain>.go`; keep each file
  under ~800 lines.
- Every package targets >= 80% coverage (except `internal/domain`, types only, and the
  `provider/providertest` helper). The lowest are `internal/app` (~81%) and
  `provider/sftp` (~82%) — add tests alongside any change there.
