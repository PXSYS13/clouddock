# GitHub Ecosystem Research: Multi-Cloud Sync & Backup Tools

Исследование открытой экосистемы на GitHub, ключевых проектов, разработчиков, поддерживаемых облачных сервисов и инженерных инструментов, на которых строится **CloudDock v0.3**.

## 1. Эталонные Open-Source проекты и их авторы

| Проект | GitHub / Автор | Язык | Ключевые архитектурные идеи, перенятые в CloudDock |
|---|---|---|---|
| **Rclone** | `rclone/rclone` (Nick Craig-Wood) | Go | Единая абстракция 70+ облачных бэкендов, `backend/all` регистрация, виртуальный E2EE-бэкенд `crypt` (чанковое потоковое шифрование + шифрование имён), OAuth2 PKCE loopback flow, `--bwlimit` token-bucket троттлинг, `dedupe`, `bisync`, нативные хеши провайдеров (`sha256`, `md5`, `sha1`, `quickXorHash`, `dropbox_content_hash`). |
| **Restic** | `restic/restic` (Alexander Neumann) | Go | Нулевое доверие к облаку (client-side AEAD шифрование с KDF), проверка целостности при чтении/записи, детерминированный CLI (`doctor`/`check`), zero-CGO статические бинарники. |
| **Kopia** | `kopia/kopia` (Jarek Kowalski) | Go | Быстрый кросс-платформенный веб-интерфейс + CLI на одном бинарнике, многопоточная дедупликация, политики хранения и версионирования, широкая поддержка S3/Azure/GCS/B2/WebDAV/SFTP. |
| **Syncthing** | `syncthing/syncthing` (Jakob Borg) | Go | Инкрементальное наблюдение за локальной ФС (`fsnotify` + debounce), гибкие `.stignore`-правила, сохранение конфликтующих копий (`keep_both`) и версионирование при перезаписи без потери данных. |
| **OpenList / AList** | `alist-org/alist` | Go | Удобный каталог популярных личных облаков (включая СНГ: Яндекс.Диск, Облако Mail.ru, WebDAV, SMB, MEGA, OneDrive, pCloud, Box, Koofr, Seafile) под единым веб-интерфейсом. |

## 2. Инструментарий Go-разработчиков в этом направлении

Команды `rclone`, `restic`, `kopia` и `syncthing` используют единый профессиональный стек:
- **Pure-Go (`CGO_ENABLED=0`) библиотеки без C-зависимостей:**
  - `modernc.org/sqlite` — встроенный SQLite без CGO
  - `github.com/cloudsoda/go-smb2` — активно поддерживаемый чистый Go клиент SMB2/SMB3 с исправлением GO-2026-5051 (Synology/QNAP/TrueNAS/Windows/Keenetic)
  - `github.com/pkg/sftp` + `golang.org/x/crypto` — SSH/SFTP и Argon2id
  - `github.com/jlaffaye/ftp` — FTP/FTPS
  - `github.com/t3rm1n4l/go-mega` — MEGA.nz клиент с клиентским шифрованием (тот же пакет, что использует `rclone`)
  - `golang.org/x/time/rate` — token-bucket ограничитель пропускной способности (`--bwlimit`)
  - `github.com/fsnotify/fsnotify` — отслеживание изменений ФС в реальном времени
  - `github.com/klauspost/compress/zstd` — высокопроизводительное pure-Go Zstd-сжатие (~1.6 ГБ/с, то же ядро, что в `kopia`/`restic`/`rclone`)
  - Чистый `net/http` + `crypto/hmac` + `crypto/rsa` + `encoding/xml` — без тяжёлых монолитных SDK для S3 SigV4, WebDAV, Azure Blob SharedKey, GCS JSON v1, OpenStack Swift, OneDrive Graph v1, Backblaze B2, pCloud, Box, HiDrive, OpenDrive, HTTP Mirror, Yandex Disk, Google Drive, Dropbox, Seafile, Koofr.
- **Инструменты качества, аудита и релиза:**
  - `go vet ./...` — базовый статический анализ
  - `staticcheck ./...` (Honnef) — глубокий статический анализ (цель: 0 замечаний)
  - `gosec -severity=medium -confidence=medium ./...` — автоматический SAST-аудит безопасности Go (0 замечаний)
  - `govulncheck ./...` — официальный сканер уязвимостей Go Vulnerability Database
  - `.golangci.yml` — единый конфиг для `golangci-lint` в CI
  - Go native Fuzzing (`go test -fuzz=...`) и Benchmarks (`go test -bench=...`) для критических парсеров, HTML-индексов, Zstd и E2EE-криптографии
  - `.goreleaser.yaml` — воспроизводимая кросс-сборка релизов Windows / Linux / macOS (`amd64` + `arm64`) + `SHA256SUMS` + Docker.

## 3. Матрица облаков и протоколов CloudDock v0.3 (26 нативных движков + 44 пресета)

1. **Личные и массовые облака (11):** Яндекс.Диск (REST v1 + WebDAV), Облако Mail.ru (WebDAV пресет), Google Drive (REST v3), Microsoft OneDrive (Graph v1 + Resumable + QuickXorHash), Dropbox (API v2 + 4 MiB content_hash), MEGA.nz (E2EE), pCloud (EU/US + нативный SHA-256), Box (REST v2), Koofr (REST v2 + WebDAV), IONOS / STRATO HiDrive (REST API + OAuth2 PKCE), OpenDrive (REST v1).
2. **Объектные и корпоративные облака (5 движков, 20+ пресетов):** S3-совместимые (Yandex Object Storage, VK Cloud, Selectel, Timeweb, Cloud.ru, Beget, Reg.ru, AWS S3, Cloudflare R2, Wasabi, DigitalOcean Spaces, Scaleway, Hetzner S3, Storj, Oracle OCI, Backblaze B2 S3, MinIO), **OpenStack Swift** (Selectel / OVH / Rackspace), Backblaze B2 Native API, Microsoft Azure Blob Storage (SharedKey + SAS), Google Cloud Storage (GCS JSON v1 + Service Account JWT).
3. **Личный NAS, зеркала и self-hosted (6):** SMB/CIFS (SMB2/SMB3 — Synology/QNAP/TrueNAS/Windows/Keenetic/Hetzner Storage Box), SFTP (SSH + TOFU pinned host key), FTPS/FTP (Explicit/Implicit TLS + `VerifyConnection` cert pin), WebDAV (Nextcloud/OwnCloud/NAS), Seafile (Web API v2.1), **HTTP/HTTPS Directory Mirror** (read-only Apache/Nginx/Caddy/Go).
4. **Локальные диски и виртуальные мета-бэкенды (4):** Local FS (`os.OpenRoot` + дерево дисков `C:\`/`D:\`/`E:\`), **Union Pool** (`mfs`/`first`/`round_robin`/`all`), **Compress** (прозрачное Zstd `CDZSTD1`), **Crypt** (Zero-Knowledge E2EE поверх любого облака/NAS/Union/Compress).
