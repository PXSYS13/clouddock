# CloudDock — Security Specification & Threat Model

## Threat Model & Defenses

| Threat Class | Attack Vector | Defense |
|---|---|---|
| Browser -> Localhost | DNS rebinding, cross-site CSRF, filename Stored XSS | `HostAllowlistMiddleware` + Go 1.27 `http.CrossOriginProtection` + per-boot `X-CloudDock-Token` + strict CSP (`default-src 'self'`) + `.textContent`-only DOM rendering |
| Credential Theft | Plaintext DB/config, log dumps, multi-user file read, row-swap | AES-256-GCM vault with HKDF subkeys + AAD (`v1|<endpointID>|<field>`) + `0600` (Unix) / owner-only DACL (Windows) + `SecretString` redaction + SQLite `secure_delete=ON` |
| Unauthorized Egress / SSRF | Telemetry, HTTP 30x redirects to metadata/LAN, DNS rebinding, FTP PASV bounce | Mandatory `NetGuard` `DialContext` & `RoundTripper` default-deny allowlist + single-lookup IP pinning + `169.254.0.0/16` block + cross-origin auth header stripping + `logs/network.log` JSONL |
| Path Traversal | `../`, Windows ADS (`file:stream`), UNC paths, symlinks, hostile remote listings | `ValidateRelPath` on all inputs & remote listings + Go 1.27 `os.OpenRoot` + symlink skip default + self-exclusion of `dataDir` |
| Transport MITM | Plaintext FTP downgrade, blind `InsecureSkipVerify`, `ssh.InsecureIgnoreHostKey` | Explicit/Implicit FTPS TLS 1.2+ default, opt-in plaintext warning, pinned SFTP SHA-256 host key fingerprint + two-step TOFU probe before auth |
| Catastrophic Data Loss | Dedupe deleting last copy, replayed delete, mirror wiping after unmounted drive | `minKeep >= 1` domain invariant, single-use HMAC-SHA256 signed dry-run plans, pre-delete live `Stat` check, mirror `max_delete_percent` & empty-source safety valve |
