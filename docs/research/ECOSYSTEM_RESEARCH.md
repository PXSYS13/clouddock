# GitHub Ecosystem Research: Multi-Cloud Sync & Backup Tools

Исследование открытой экосистемы на GitHub, ключевых проектов, разработчиков, поддерживаемых облачных сервисов и инженерных инструментов, на которых строится **CloudDock v0.2**.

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
  - `github.com/hirochachacha/go-smb2` — чистый Go клиент SMB2/SMB3 (Synology/QNAP/TrueNAS/Windows/Keenetic)
  - `github.com/pkg/sftp` + `golang.org/x/crypto` — SSH/SFTP и Argon2id
  - `github.com/jlaffaye/ftp` — FTP/FTPS
  - `github.com/t3rm1n4l/go-mega` — MEGA.nz клиент с клиентским шифрованием (тот же пакет, что использует `rclone`)
  - `golang.org/x/time/rate` — token-bucket ограничитель пропускной способности (`--bwlimit`)
  - `github.com/fsnotify/fsnotify` — отслеживание изменений ФС в реальном времени
  - Чистый `net/http` + `crypto/hmac` + `crypto/rsa` + `encoding/xml` — без тяжёлых монолитных SDK для S3 SigV4, WebDAV, Azure Blob SharedKey, GCS JSON v1, OneDrive Graph v1, Backblaze B2, pCloud, Box, Yandex Disk, Google Drive, Dropbox, Seafile, Koofr.
- **Инструменты качества, аудита и релиза:**
  - `go vet ./...` — базовый статический анализ
  - `staticcheck ./...` (Honnef) — глубокий статический анализ (цель: 0 замечаний)
  - `govulncheck ./...` — официальный сканер уязвимостей Go Vulnerability Database
  - `.golangci.yml` — единый конфиг для `golangci-lint` в CI
  - Go native Fuzzing (`go test -fuzz=...`) и Benchmarks (`go test -bench=...`) для критических парсеров и криптографии
  - `.goreleaser.yaml` — воспроизводимая кросс-сборка релизов Windows / Linux / macOS (`amd64` + `arm64`) + `SHA256SUMS` + Docker.

## 3. Матрица облаков и протоколов CloudDock v0.2 (20 нативных движков + 24 пресета)

1. **Личные и массовые облака (9):** Яндекс.Диск (REST v1 + WebDAV), Облако Mail.ru (WebDAV пресет), Google Drive (REST v3), Microsoft OneDrive (Graph v1 + Resumable + QuickXorHash), Dropbox (API v2 + 4 MiB content_hash), MEGA.nz (E2EE), pCloud (EU/US + нативный SHA-256), Box (REST v2), Koofr (REST v2 + WebDAV).
2. **Объектные и корпоративные облака (4 движка, 12+ пресетов):** S3-совместимые (Yandex Object Storage, VK Cloud, Selectel, Timeweb S3, Cloud.ru, AWS S3, Cloudflare R2, Wasabi, DigitalOcean Spaces, Hetzner, Storj, MinIO), Backblaze B2 Native API, Microsoft Azure Blob Storage (SharedKey + SAS), Google Cloud Storage (GCS JSON v1 + Service Account JWT).
3. **Личный NAS и self-hosted (5):** SMB/CIFS (SMB2/SMB3 — Synology/QNAP/TrueNAS/Windows/Keenetic), SFTP (SSH + TOFU pinned host key), FTPS/FTP (Explicit/Implicit TLS), WebDAV (Nextcloud/OwnCloud/NAS), Seafile (Web API v2.1).
4. **Локальные диски и виртуальный E2EE (2):** Local FS (`os.OpenRoot` + дерево дисков `C:\`/`D:\`/`E:\`), **Crypt (Zero-Knowledge E2EE поверх любого облака/NAS)**.
