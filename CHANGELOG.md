# История изменений CloudDock

Все заметные изменения проекта фиксируются в этом файле.

## [Unreleased]

## [v0.3.0-beta.2] — Вторая бета для открытого тестирования

Функциональность не менялась относительно `v0.3.0-beta.1`: релиз про удобство тестирования, документацию и внутреннее качество кода. Данные и настройки `beta.1` подходят без миграции — достаточно заменить исполняемый файл.

### Для тестировщиков
- **Гид тестировщика [`docs/TESTING.md`](docs/TESTING.md):** установка беты на Windows/macOS/Linux/Docker, проверка `SHA256SUMS.txt`, обход Gatekeeper на macOS (`xattr -d com.apple.quarantine`), обновление между бетами без потери настроек, отдельный тестовый профиль `--data-dir`, сбор диагностики, приоритеты проверки и известные ограничения. Гид входит в архивы релиза.
- **OAuth-облака:** описано, что для входа через браузер нужен свой Client ID (Redirect URI `http://127.0.0.1:8090/oauth/callback`) или готовый токен.
- **`SECURITY.md`:** добавлен раздел «Как сообщить об уязвимости» с приватным каналом; ссылка на него — в формах issue.
- В `INSTRUCTION.md` новые пункты FAQ (Gatekeeper, Client ID), в формах issue — ссылки на гид и актуальная версия в подсказках.

### Для разработчиков
- **Рефакторинг `internal/app`:** бизнес-сервис из `service.go` (~3.5 тыс. строк) разнесён по 12 файлам `service_<домен>.go` (самый большой — 590 строк). Поведение и публичные API не изменились.
- **Покрытие тестами:** шесть пакетов подняты до 80% и выше — `cmd/clouddock` 89.9%, `internal/provider` 93.5%, `internal/config` 91.7%, `provider/local` 85.2%, `provider/sftp` 82.0%, `internal/app` 81.0%. Только тесты, без изменений продового кода.
- **Документация:** добавлен `CLAUDE.md` с инструкциями для Claude Code (стек, команды CI, архитектурные инварианты, соглашения); обновлена карта репозитория в `CONTRIBUTING.md`.

## [v0.3.0-beta.1] — Открытое тестирование

Первый публичный релиз для открытого тестирования на Windows, macOS, Linux и Docker/NAS.

### Хранилища и мета-бэкенды (26 типов, 44 готовых пресета)
- **Личные облака:** Яндекс.Диск REST API v1, Google Drive v3, Microsoft OneDrive (QuickXorHash + Upload Sessions), Dropbox v2, MEGA.nz (2FA), pCloud EU/US, Box v2, Koofr, IONOS/STRATO HiDrive, OpenDrive.
- **Личный NAS и self-hosted:** SMB2/SMB3 (`github.com/cloudsoda/go-smb2` через `NetGuard`), SFTP с обязательной двухшаговой проверкой отпечатка (TOFU), Explicit/Implicit FTPS (TLS 1.2+, пиннинг сертификата `VerifyConnection`) и опциональный FTP, WebDAV (Яндекс, Mail.ru, Nextcloud, Synology/QNAP), Seafile Web API v2.1, HTTP/HTTPS Directory Mirror, локальные и внешние USB-диски (`os.OpenRoot`).
- **S3 и корпоративные облака:** 17 S3-пресетов (AWS, Yandex Object Storage, VK Cloud, Selectel, Timeweb, Cloud.ru, Beget, Reg.ru, Cloudflare R2, Wasabi, DigitalOcean, Scaleway, Hetzner, Storj, Oracle OCI, B2 S3, MinIO/Ceph), OpenStack Swift (TempAuth v1 / Keystone v3 / SLO), Backblaze B2, Azure Blob Storage, Google Cloud Storage.
- **Виртуальные мета-бэкенды:** `union` (мульти-облачный пул с политиками `mfs`/`first`/`round_robin`/`all`), `compress` (прозрачное Zstd-сжатие `CDZSTD1` с авто-пропуском несжимаемых файлов), `crypt` (клиентское сквозное шифрование Argon2id + HKDF-SHA256 + 64 KiB AES-256-GCM + шифрование имён).

### Синхронизация, бэкапы и управление файлами
- **SugarSync-режим (`#/pinned`):** выбор произвольных папок галочками с любых дисков ПК, отслеживание изменений `fsnotify`, cron-расписания, `ignore_rules` и предохранитель `mirror` (`safety_valve_triggered`).
- **Центр Бэкапов 3-2-1 (`#/`):** потоковая Fan-Out репликация «прочитать 1 раз -> записать в N хранилищ» с проверкой SHA-256 и скачивание архивов на ПК.
- **Сравнение (`#/diff`) и Дубликаты (`#/dedup`):** точные и вероятные дубли, двухшаговое удаление (Dry-Run с HMAC-подписью) и серверный инвариант защиты последней копии (`minKeep >= 1`).
- **Единый поиск (`#/search`):** мгновенный поиск по SQLite-индексу всех облаков (кириллица, фильтры, сортировка).
- **Менеджер версий (`.clouddock_versions`):** история, восстановление в 1 клик и политика очистки (`keep_last`/`keep_days`) с Dry-Run.
- **Портативный зашифрованный бэкап настроек (`.cdbackup`):** перенос хранилищ, секретов Vault, папок, заданий и правил NetGuard (Argon2id + AES-256-GCM).
- **Лимит скорости (`--bwlimit` / WebUI):** глобальный token-bucket лимитер в КиБ/с без перезапуска.

### Безопасность и приватность
- **Ноль телеметрии и `NetGuard` (default-deny):** единая точка выхода с защитой от SSRF/DNS-rebinding, JSONL-журналом `logs/network.log` и AST-стражем в тестах.
- **Локальный `Vault`:** AES-256-GCM + HKDF-SHA256 + AAD, права `0600` / NTFS DACL на `data/vault.key`.
- **OAuth2 Authorization Code + PKCE S256** и строгий CSP WebUI без inline-скриптов и внешних CDN.
- Закрыта уязвимость `GO-2026-5051` переходом на патченный `github.com/cloudsoda/go-smb2`, исправлено безопасное вычисление квот `statfs` на Unix (`gosec G115`).

### Интерфейс, документация и поддержка проекта
- 9 экранов встроенного WebUI (тёмная/светлая тема, живой прогресс SSE, поиск по 44 пресетам, аудит UI/UX в реальном браузере).
- Вкладка **«Поддержать»** (`#/support`) с встроенным локальным QR-кодом и списком поддержавших + редкие неинвазивные уведомления только после успешных бэкапов и очистки дублей (отключаемые в 1 клик, без слежки).
- Полная открытая документация (`README.md`, `INSTRUCTION.md`, `docs/MANUAL_TEST.md`, `CONTRIBUTING.md`, `SECURITY.md`) и формы отчётов тестировщиков на GitHub.
