# CloudDock v0.2 — Multi-Cloud Expansion Plan

## Goal
Expand CloudDock from 9 to **20 native storage backends** (plus 24 one-click cloud/NAS presets), add **rclone-grade E2EE client-side encryption (`crypt`)**, **bandwidth throttling (`x/time/rate`)**, **OAuth2 PKCE loopback wizard**, **file versioning (`.clouddock_versions`)**, **power-user CLI subcommands**, and **industry-standard Go developer tooling** (`staticcheck`, `govulncheck`, `.golangci.yml`, `.goreleaser.yaml`, fuzz tests & benchmarks).

## Parallel Implementation Waves
- **Wave A (Foundation & Tooling):** Expand `internal/domain` (`ProviderKind`, `HashAlgo`), `internal/provider/presets.go`, `internal/provider/ratelimit.go`, fix 3 `staticcheck` findings, add `.golangci.yml` & `.goreleaser.yaml`.
- **Wave B (11 New Backends — 5 Parallel Agents):**
  1. `smb` (SMB2/SMB3 NAS) + `seafile` (Self-hosted NAS)
  2. `onedrive` (Microsoft Graph v1 + QuickXorHash + Resumable Upload) + `box` (Box REST v2)
  3. `b2` (Backblaze B2 Native API v2) + `pcloud` (pCloud EU/US REST + SHA-256)
  4. `azureblob` (Azure Blob SharedKey + SAS + Block List) + `gcs` (Google Cloud Storage JSON v1 + Service Account JWT)
  5. `mega` (`go-mega` over NetGuard) + `koofr` (Koofr API v2) + `crypt` (Zero-Knowledge AES-256-GCM 64 KiB chunked E2EE wrapper + filename encryption)
- **Wave C (Platform Capabilities — Parallel):**
  1. `internal/oauth` (OAuth2 PKCE S256 + HMAC state + loopback callback for YaDisk/GDrive/Dropbox/OneDrive/Box/pCloud)
  2. `internal/security/netguard.go` (NetGuard profiles for all 20 provider kinds) + `internal/syncer` versioning (`.clouddock_versions`)
- **Wave D (Wiring, API, CLI & WebUI — Parallel):**
  1. `internal/provider/all`, `internal/api` (`/api/v1/presets`, `/api/v1/oauth/{kind}/start`, `/api/v1/oauth/callback`, `/api/v1/settings`), `internal/app`, `cmd/clouddock` subcommands (`serve`, `providers`, `doctor`, `ls`, `sync`, `dedup`).
  2. `internal/web` (24-preset one-click Cloud/NAS picker modal, forms for all 20 backends including Crypt E2EE container & SMB NAS, OAuth2 connect button, bandwidth limit setting).
- **Wave E (Verification & Independent Audit):**
  - Fuzz tests (`FuzzValidateRelPath`, `FuzzCryptRoundTrip`, `FuzzParseSchedule`) + Benchmarks.
  - Independent `ecc-go-reviewer` + `ecc-security-reviewer` + `staticcheck ./...` (0 warnings) + `go vet ./...` + `go test -count=1 -cover ./...` + `TestArchitectureSecurityGuard` + `govulncheck` + 4-platform cross-build + live smoke test + `README.md` / `SECURITY.md` update + clean `git commit`.
