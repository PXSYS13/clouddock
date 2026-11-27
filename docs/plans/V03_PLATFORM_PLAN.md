# CloudDock v0.3.0 — Multi-Cloud Union Pool, Zstd Compress, Global Search, Version Manager & Portable Encrypted Backups

## Goals
1. **26 Native Backends & 44 Curated Presets:**
   - 4 new cloud/network backends (`swift`, `hidrive`, `opendrive`, `http`) routed strictly through `NetGuard`.
   - 2 new virtual meta-backends (`union` multi-cloud pool with `mfs`/`first`/`round_robin`/`all` policies, `compress` transparent Zstd streaming wrapper with auto-skip for incompressible media/archives, composable with `crypt`).
   - 18 new presets covering Cloud.ru S3, Beget S3, Reg.ru S3, Wasabi, DigitalOcean Spaces, Scaleway, Hetzner S3 & Storage Box (SFTP/SMB), Storj DCS, Oracle OCI S3, Backblaze B2 S3, OpenStack Swift, HiDrive, OpenDrive, HTTP Mirror, Union Pool, Zstd Compress.
   - OAuth2 PKCE support extended to `hidrive` (7 OAuth2 providers).
2. **Unified Cross-Cloud File Search:**
   - Instant indexed search across ALL configured clouds & NAS (`GET /api/v1/search`, CLI `clouddock search`, WebUI `#/search` view) with filtering by query, endpoint, extension, size range, and sorting.
3. **Version History & Retention Policy Manager (`.clouddock_versions`):**
   - `internal/versions` package: `ListVersions`, `RestoreVersion` (SHA-256 verified), `PruneVersions` (`keep_last`, `keep_days`, `dry_run`).
   - API routes (`/api/v1/endpoints/{id}/versions`, `/restore`, `/prune`), CLI `clouddock versions`, WebUI version drawer on every storage card.
4. **Encrypted Portable Config Backup (`.cdbackup`):**
   - `internal/security/backup.go`: Argon2id (RFC 9106) + AES-256-GCM authenticated bundle exporting/importing endpoints (with Vault credentials re-encrypted under export passphrase), pinned folders, sync jobs, NetGuard rules, and settings.
   - API routes (`/api/v1/config/export`, `/api/v1/config/import`), CLI `clouddock config export|import`, WebUI controls in `#/security`.
5. **Expanded Go Tooling:**
   - Add `gosec` security scanner alongside `go vet`, `staticcheck`, `govulncheck`, fuzzers (`FuzzZstdCompressRoundTrip`, `FuzzHTMLIndexParse`), and benchmarks (`BenchmarkCompressZstd`).
