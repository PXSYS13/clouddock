<div align="center">

# CloudDock — Центр Бэкапов и мульти-облачной синхронизации

**Бесплатная программа с открытым кодом в одном бинарнике на Go:<br>синхронизация любых папок с разных дисков, 26 типов хранилищ (44 готовых пресета облаков и NAS), объединение облаков в пул (`union`), прозрачное Zstd-сжатие (`compress`), клиентское E2EE-шифрование (`crypt`), мгновенный поиск по всем облакам, менеджер версий, портативный зашифрованный бэкап настроек (`.cdbackup`), OAuth2 PKCE, 3-2-1 репликация и безопасная очистка дубликатов — без лимита на 100 файлов и без телеметрии.**

Один статический бинарник (`CGO_ENABLED=0`) без Python, Node.js и внешних зависимостей.<br>
Работает локально на вашем ПК или в Docker на домашнем NAS — пульт управления открывается прямо в браузере, а для автоматизации доступны CLI-подкоманды.

[![Скачать релиз](https://img.shields.io/badge/Скачать-готовый_релиз-2ea44f?style=for-the-badge)](https://github.com/PXSYS13/clouddock/releases)
[![Инструкция](https://img.shields.io/badge/Инструкция-как_начать-2563eb?style=for-the-badge)](INSTRUCTION.md)
[![Поддержать](https://img.shields.io/badge/Поддержать-DonationAlerts-ff375f?style=for-the-badge)](https://dalink.to/davronsvv)
[![Безопасность](https://img.shields.io/badge/Безопасность-как_проверить_самому-5b5bd6?style=for-the-badge)](SECURITY.md)

[![CI](https://github.com/PXSYS13/clouddock/actions/workflows/ci.yml/badge.svg)](https://github.com/PXSYS13/clouddock/actions/workflows/ci.yml)
[![Тестирование](https://img.shields.io/badge/Открытое_тестирование-нужны_отзывы-f59e0b)](docs/MANUAL_TEST.md)
[![Telegram](https://img.shields.io/badge/Telegram-@davronsv-2CA5E0?logo=telegram&logoColor=white)](https://t.me/davronsv)
[![YouTube](https://img.shields.io/badge/YouTube-@davronsv-FF0000?logo=youtube&logoColor=white)](https://www.youtube.com/@davronsv)
![Windows · macOS · Linux · Docker NAS](https://img.shields.io/badge/Windows_·_macOS_·_Linux_·_Docker_NAS-555)
![Go 1.27 · Zero CGO](https://img.shields.io/badge/Go_1.27-CGO__ENABLED%3D0-00ADD8)
![26 провайдеров · 44 пресета](https://img.shields.io/badge/26_провайдеров-44_пресета-10b981)
![Лицензия MIT](https://img.shields.io/badge/лицензия-MIT-green)

</div>

> [!IMPORTANT]
> **Открытое тестирование (`v0.3.0-beta`) — помогите сделать CloudDock лучше!**
> Программа уже полностью работоспособна и открыта для тестирования на реальных облаках и домашних NAS.
> - С чего начать тестировщику (установка беты, macOS Gatekeeper, диагностика): [**docs/TESTING.md**](docs/TESTING.md)
> - Пошаговый запуск и настройка: [**INSTRUCTION.md**](INSTRUCTION.md)
> - Чек-лист проверки всех функций: [**docs/MANUAL_TEST.md**](docs/MANUAL_TEST.md)
> - Оставить отзыв или отчёт: [**Отчёт тестировщика**](https://github.com/PXSYS13/clouddock/issues/new?template=test-report.yml) · [**Сообщить о баге**](https://github.com/PXSYS13/clouddock/issues/new?template=bug-report.yml) · [**Telegram @davronsv**](https://t.me/davronsv)
> - **CloudDock полностью бесплатен и поддерживается добровольными донатами** ([DonationAlerts](https://dalink.to/davronsvv)) — без подписок, без платных «Pro»-версий и без телеметрии.

---

## Интерфейс программы

Пульт управления открывается локально на `http://127.0.0.1:8090`, поддерживает **тёмную и светлую тему** и работает без единого внешнего CDN-запроса:

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/dashboard-light.png">
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dashboard-dark.png">
    <img src="docs/screenshots/dashboard-dark.png" alt="CloudDock — Главный экран «Центр Бэкапов»" width="100%">
  </picture>
</p>

<details>
<summary><b>Ещё скриншоты: светлая тема, каталог 44 пресетов облаков и NAS, экран «Поддержать»</b></summary>

<p align="center">
  <b>Светлая тема — «Центр Бэкапов»</b><br>
  <img src="docs/screenshots/dashboard-light.png" alt="CloudDock — Светлая тема" width="100%">
</p>

<p align="center">
  <b>«Облака и NAS» — подключённые хранилища и поиск по 44 пресетам</b><br>
  <img src="docs/screenshots/storages-dark.png" alt="CloudDock — Облака и NAS (44 пресета)" width="100%">
</p>

<p align="center">
  <b>«Поддержать» — локальный QR-код, список поддержавших и ноль телеметрии</b><br>
  <img src="docs/screenshots/support-dark.png" alt="CloudDock — Экран Поддержать" width="100%">
</p>

</details>

---

## Зачем нужен CloudDock

CloudDock закрывает сразу четыре частые задачи пользователей облаков и домашних серверов в одном понятном интерфейсе:

### 1. Выбор папок галочками с любых дисков (как SugarSync)

Больше не нужно сваливать всё в одну локальную «папку-помойку» вроде `C:\Users\...\Cloud`.

- Выбирайте галочками произвольные папки с любых дисков и разделов (`C:\`, `D:\`, `E:\` на Windows; `/`, `/Volumes`, `/mnt`, `~` на macOS и Linux).
- Каждую закреплённую папку можно привязать сразу к **нескольким облакам или NAS** с разными режимами (`two_way`, `mirror_up`, `mirror_down`, `backup_append`).
- Отслеживание изменений в реальном времени через `fsnotify`, запуск по расписанию (cron), гибкие правила исключений (`ignore_rules`: `.DS_Store`, `Thumbs.db`, `node_modules/**`, временные файлы) и опциональное **версионирование (`.clouddock_versions/<UTC_TS>/`)** перед перезаписью или удалением.

### 2. Мульти-облако без лимитов (аналог GoodSync) — 26 бэкендов и 44 пресета

Никаких искусственных ограничений на 100 файлов или платных подписок — индекс SQLite (WAL) рассчитан на сотни тысяч и миллионы файлов и поддерживает мгновенный поиск по всем облакам сразу (`#/search` и `clouddock search`).

| Категория | Провайдер (`kind`) | Готовые пресеты и возможности |
|---|---|---|
| **Личные облака** | `yadisk` | Яндекс.Диск REST API v1 (нативный SHA-256, квоты, OAuth2 PKCE) |
| | `gdrive` | Google Drive REST API v3 (OAuth2 PKCE + автообновление токена) |
| | `onedrive` | Microsoft OneDrive Graph API v1.0 (Resumable Upload Sessions, нативный **QuickXorHash**, OAuth2 PKCE) |
| | `dropbox` | Dropbox API v2 (сессии загрузки, кириллица, нативный `content_hash`, OAuth2 PKCE) |
| | `mega` | MEGA.nz (20 ГБ бесплатно, сквозное шифрование MEGA, поддержка 2FA) |
| | `pcloud` | pCloud REST API EU и US (нативный SHA-256, квоты, OAuth2 PKCE) |
| | `box` | Box REST API v2.0 (нативный SHA-1, квоты, OAuth2 PKCE) |
| | `koofr` | Koofr REST API v2 (автопоиск основного mount, Basic/Bearer) |
| | `hidrive` | IONOS / STRATO HiDrive REST API (нативный SHA-1, квоты, OAuth2 PKCE) |
| | `opendrive` | OpenDrive REST API v1 (чанковая загрузка, нативный MD5, авто-переавторизация) |
| **Личный NAS / Self-Hosted** | `smb` | **SMB2 / SMB3** (Synology, QNAP, TrueNAS, Windows-шары, роутеры Keenetic, Hetzner Storage Box — чистый Go через `NetGuard`) |
| | `sftp` | SSH/SFTP к личному NAS, VPS или Hetzner Storage Box с обязательной двухшаговой проверкой SHA-256 отпечатка (TOFU) |
| | `ftps` | Explicit и Implicit FTPS (TLS 1.2+ по умолчанию, защита от PASV bounce, пиннинг сертификата `VerifyConnection`) |
| | `ftp` | Обычный FTP — только по явному опт-ину с предупреждением |
| | `webdav` | Яндекс.Диск WebDAV, Облако Mail.ru WebDAV, Nextcloud / OwnCloud, Synology/QNAP WebDAV |
| | `seafile` | Нативный Seafile Web API v2.1 для домашних серверов и командных библиотек |
| | `http` | HTTP / HTTPS Directory Mirror (чтение публичных и приватных каталогов Apache/Nginx/Caddy/Go с поддержкой Range) |
| | `local` | Локальные и внешние USB-диски, смонтированные разделы (`os.OpenRoot`) |
| **S3 и корпоративные облака** | `s3` | AWS S3, Yandex Object Storage, VK Cloud S3, Selectel S3, Timeweb S3, Cloud.ru S3, Beget S3, Reg.ru S3, Cloudflare R2, Wasabi, DigitalOcean Spaces, Scaleway, Hetzner S3, Storj, Oracle OCI, Backblaze B2 S3, MinIO / Ceph (чистый AWS SigV4 + Multipart) |
| | `swift` | **OpenStack Swift** (Selectel Cloud Storage, OVH Object Storage, Rackspace — TempAuth v1 / Keystone v3 / SLO Multipart) |
| | `b2` | Нативный Backblaze B2 API v2 (SHA-1, Large File Multipart, автопереавторизация) |
| | `azureblob` | Microsoft Azure Blob Storage (SharedKey HMAC-SHA256 и SAS, Put Block List) |
| | `gcs` | Google Cloud Storage JSON API v1 (OAuth2 и чистый Go RSA-256 Service Account JWT) |
| **Виртуальные мета-бэкенды** | `union` | **Мульти-облачный пул** — объединяет 2..N облаков и NAS в единый виртуальный диск (политики `mfs`, `first`, `round_robin`, `all`) |
| | `compress` | **Zstd-сжатие на лету** (`CDZSTD1`, до 1.6 ГБ/с) поверх любого облака/NAS с авто-пропуском `.jpg`/`.mp4`/`.zip`, защитой от раздувания и проверкой SHA-256 |
| | `crypt` | Клиентское сквозное шифрование (как `rclone crypt`) поверх **ЛЮБОГО** бэкенда (включая стек `compress -> crypt -> union -> облака`): Argon2id + HKDF-SHA256 + 64 KiB чанки AES-256-GCM + шифрование имён |

- **Честная 3-way синхронизация:** хранит базовое состояние обеих сторон отдельно, корректно распознаёт переименования и не плодит ложные конфликты, когда облако перезаписывает `mtime`.
- **Сравнение нескольких хранилищ (`#/diff`):** наглядное сопоставление 2..N облаков и дисков с точечным копированием нужных файлов.
- **Поиск дубликатов с защитой последней копии (`#/dedup`):** находит точные дубли (по хешу) и вероятные (по имени и размеру), считает освобождаемое место и **физически не позволяет удалить все копии файла** — серверный инвариант `minKeep >= 1` плюс двухшаговое удаление (Dry-Run с одноразовой HMAC-подписью и живой проверкой `Stat` выживающей копии прямо перед удалением).
- **Единый поиск по всем облакам (`#/search` и `clouddock search`):** мгновенный поиск по имени и пути (включая кириллицу без учёта регистра) с фильтрами по облаку, расширению, размеру и сортировке.
- **Менеджер версий (`.clouddock_versions`):** просмотр истории версий каждого файла прямо с карточки хранилища, восстановление в 1 клик с сохранением текущей копии и политика очистки (`keep_last`, `keep_days`, режим Dry-Run).
- **Портативный зашифрованный бэкап настроек (`.cdbackup`):** перенос всех хранилищ, зашифрованных секретов Vault, папок, заданий и правил NetGuard на новый ПК/NAS в одном файле, защищённом Argon2id + AES-256-GCM.
- **Ограничение скорости (`--bwlimit` и настройка в WebUI):** глобальный token-bucket лимитер в КиБ/с, переключаемый на лету без перезапуска.

### 3. Центр Бэкапов + личный NAS

Главный экран даёт **4 быстрые операции в один клик**, без сложной возни с конфигами:

1. **Скачать облака на ПК** — забрать архивную копию из одного или нескольких облаков на локальный или внешний диск.
2. **Размножить по облакам (3-2-1)** — потоковая репликация «прочитать один раз -> раздать сразу в N хранилищ» с изоляцией медленных/недоступных целей и проверкой целостности **SHA-256**.
3. **Сравнить и очистить** — найти расхождения между дисками и облаками и безопасно удалить лишние дубликаты.
4. **Подключить личный NAS** — быстрый мастер для Synology, QNAP, TrueNAS, роутеров Keenetic и Linux-серверов по **SMB, SFTP, FTPS, WebDAV или Seafile**.

### 4. Шифрование Zero-Knowledge (`crypt`)

Оберните любое облако (Яндекс.Диск, Mail.ru, Google Drive, S3, NAS) в `crypt`-контейнер прямо из WebUI:

- Ключ выводится из вашей парольной фразы через **Argon2id** (RFC 9106: `time=3, memory=64 MiB, threads=4`) и разделяется через **HKDF-SHA256** (`data` + `name` + уникальный ключ на файл).
- Содержимое режется на 64 KiB чанки **AES-256-GCM** (производительность ~900 МБ/с) с поддержкой произвольного `Range`-чтения и защитой от подмены, перестановки и обрезания чанков.
- В режиме `filename_encryption = standard` имена файлов и папок детерминированно шифруются (SIV-подобный `HMAC-SHA256 + AES-256-GCM` в `base32hex`), поэтому облачный провайдер не видит ни содержимого, ни названий файлов.

---

## Быстрый старт

Полная пошаговая инструкция с разбором подключения каждого типа хранилищ и частых ошибок — в [**INSTRUCTION.md**](INSTRUCTION.md).

### Готовый бинарник (без установки Go)

1. Откройте страницу [**Releases**](https://github.com/PXSYS13/clouddock/releases) и скачайте архив для вашей системы (`windows_amd64.zip`, `darwin_arm64.tar.gz`, `linux_amd64.tar.gz` и др.).
2. Распакуйте и запустите `clouddock.exe` (Windows) или `./clouddock` (macOS / Linux) — внутри архива также лежат `INSTRUCTION.md`, `start.bat`, `start.command`, `start.sh`.

### Сборка из исходного кода

Требуется **Go 1.27+** (только для первой сборки; готовый бинарник работает сам по себе, без Go).

- **Windows:** двойной клик по `start.bat` (при первом запуске соберёт `clouddock.exe` и откроет WebUI).
- **macOS:** двойной клик по `start.command`.
- **Linux:** выполните в папке проекта:
  ```bash
  bash start.sh
  ```
- **Ручная сборка одного статического бинарника:**
  ```bash
  CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o clouddock ./cmd/clouddock
  ./clouddock
  ```

По умолчанию CloudDock запускается на `http://127.0.0.1:8090` и сам открывает страницу управления в браузере.

### CLI-подкоманды для автоматизации и диагностики

```bash
clouddock serve [--addr 127.0.0.1:8090] [--bwlimit 5120] [--workers 4]  # Веб-пульт и движок (по умолчанию)
clouddock providers                                                     # Список 26 бэкендов и 44 пресетов
clouddock doctor [--data-dir ./data]                                    # Проверка Vault, SQLite WAL, NetGuard и дисков
clouddock ls [--data-dir ./data] <endpoint_id> [prefix]                 # Просмотр файлов в облаке, NAS, union, compress или crypt
clouddock sync [--data-dir ./data] [--dry-run] [--bwlimit 2048] <job_id># Dry-run или запуск задания из терминала
clouddock dedup [--data-dir ./data] [--mode exact|probable|both]        # Поиск кросс-облачных дубликатов
clouddock search [--data-dir ./data] [--ext pdf] [query]                # Единый поиск файлов по всем облакам
clouddock versions list|restore|prune [--data-dir ./data] <ep_id>       # История версий, восстановление и очистка .clouddock_versions
CLOUDDOCK_BACKUP_PASS="..." clouddock config export --out backup.cdbackup # Зашифрованный переносимый экспорт конфига
CLOUDDOCK_BACKUP_PASS="..." clouddock config import --in backup.cdbackup  # Импорт на новом ПК/NAS с перешифровкой в новый Vault
clouddock version                                                       # Показать версию
```

### Docker (для домашнего NAS / сервера)

Готовый мультиархитектурный образ (`linux/amd64`, `linux/arm64`) публикуется в GitHub Container Registry:

```bash
docker run -d --name clouddock \
  -p 127.0.0.1:8090:8090 \
  -v ./data:/data -v ./logs:/logs \
  -e CLOUDDOCK_API_TOKEN="ваш-длинный-случайный-токен" \
  ghcr.io/pxsys13/clouddock:v0.3.0-beta.2
```

Или через локальную сборку `docker compose up -d`: в `docker-compose.yml` уже настроены тома `./data:/data` и `./logs:/logs`, а при необходимости можно пробросить каталоги вашего NAS (например `/mnt/nas/backups:/mnt/backups`).

Для доступа к веб-интерфейсу по локальной сети (LAN) включите явный режим `--lan`, задайте Bearer-токен и при желании TLS-сертификаты:

```bash
CLOUDDOCK_API_TOKEN="ваш-длинный-случайный-токен" \
  ./clouddock serve --addr 0.0.0.0:8090 --lan --no-browser \
  --tls-cert /certs/fullchain.pem --tls-key /certs/privkey.pem
```

<details>
<summary><b>Все флаги команды serve</b></summary>

| Флаг | По умолчанию | Описание |
|---|---|---|
| `--addr` | `127.0.0.1:8090` | Адрес и порт локального веб-сервера |
| `--data-dir` | `./data` | Каталог для базы `clouddock.db` и ключа `vault.key` |
| `--log-dir` | `./logs` | Каталог для сетевого журнала `network.log` |
| `--no-browser` | `false` | Не открывать браузер автоматически при старте |
| `--lan` | `false` | Разрешить привязку вне loopback (требует API-токен) |
| `--api-token` | `""` | Bearer-токен для LAN-режима (альтернатива: переменная `CLOUDDOCK_API_TOKEN`) |
| `--tls-cert` | `""` | Путь к PEM-сертификату для HTTPS |
| `--tls-key` | `""` | Путь к приватному PEM-ключу для HTTPS |
| `--workers` | `4` | Максимум одновременных потоков передачи/синхронизации |
| `--bwlimit` | `0` | Глобальный лимит скорости передачи в КиБ/с (`0` = без лимита) |
| `--version` | `false` | Показать версию (`CloudDock v...`) и выйти |

</details>

---

## Безопасность — коротко

Подробный разбор без веры на слово — в [**SECURITY.md**](SECURITY.md) и [**docs/security/THREAT_MODEL.md**](docs/security/THREAT_MODEL.md).

- **Ноль телеметрии и Сетевой замок (`NetGuard`):** при старте действует политика *default-deny* — пока вы не добавили облако или NAS, программа физически не может открыть ни одного исходящего соединения. Все хосты и IP (включая SMB TCP/445, MEGA API, OAuth2 token exchange) проверяются внутри `internal/security/netguard.go` (единичный DNS-резолвинг с IP-пиннингом, блокировка `169.254.0.0/16` и self-SSRF, контроль редиректов).
- **Прозрачный сетевой журнал (`logs/network.log`):** каждое разрешённое (`ALLOW`) и заблокированное (`BLOCK`) соединение записывается в JSONL без токенов и query-параметров и отображается вживую на экране **«Безопасность и сеть»**.
- **Хранилище секретов (`Vault`):** пароли, S3/B2/Azure-ключи, SSH-ключи, E2EE-парольные фразы и OAuth-токены шифруются **AES-256-GCM** с раздельными ключами **HKDF-SHA256** и AAD-привязкой к конкретному хранилищу. Файл ключа `data/vault.key` защищён правами `0600` (Linux/macOS) или закрытым NTFS DACL только для текущего пользователя (Windows).
- **OAuth2 Authorization Code + PKCE S256:** встроенный локальный callback `/oauth/callback` использует 32-байтный CSPRNG `code_verifier`, одноразовый HMAC-подписанный `state` с TTL 5 минут и фиксированный редирект внутри WebUI без риска Open Redirect.
- **AST-страж в тестах (`internal/security/arch_guard_test.go`):** автоматический статический анализатор на базе `go/parser` и `go/ast` проверяет весь код `internal/` и `cmd/` и роняет тесты при любой попытке использовать `ssh.InsecureIgnoreHostKey`, `http.DefaultClient`, `http.Get/Post/Head`, прямой `net.Dial`/`tls.Dial` вне `netguard.go` или `ftp.DialWithTrustPasvIP(true)`.
- **Защита локального WebUI:** строгий `Host`-allowlist от DNS-rebinding, встроенный Go 1.27 `http.CrossOriginProtection`, одноразовый токен запуска `X-CloudDock-Token` (строго изолированный в `--lan` режиме), строгий CSP без inline-скриптов и внешних CDN.

---

## Открытая документация

Вся документация проекта выложена в открытом доступе для тестировщиков и разработчиков:

| Документ | О чём |
|---|---|
| [**INSTRUCTION.md**](INSTRUCTION.md) | Пошаговая инструкция для пользователей и тестировщиков: установка, облака, NAS, 3-2-1, E2EE, `.cdbackup`, частые ошибки |
| [**docs/TESTING.md**](docs/TESTING.md) | Гид тестировщика: установка беты, обновление, OAuth Client ID, сбор диагностики, куда сообщать, известные ограничения |
| [**docs/MANUAL_TEST.md**](docs/MANUAL_TEST.md) | Готовый чек-лист ручного тестирования всех 9 экранов WebUI, CLI, NetGuard и провайдеров |
| [**CHANGELOG.md**](CHANGELOG.md) | История релизов и изменений CloudDock |
| [**CONTRIBUTING.md**](CONTRIBUTING.md) | Руководство для тестировщиков и разработчиков: карта кода, команды проверок и инварианты безопасности |
| [**SECURITY.md**](SECURITY.md) | Детали криптографии, `NetGuard`, SFTP TOFU, `.cdbackup`, нулевой телеметрии и самопроверки |
| [**docs/security/THREAT_MODEL.md**](docs/security/THREAT_MODEL.md) | Модель угроз и матрица защитных механизмов |
| [**docs/architecture/DESIGN.md**](docs/architecture/DESIGN.md) | Архитектурная спецификация, схема SQLite WAL, 3-way планировщик и 3-2-1 Fan-Out |
| [**docs/research/ECOSYSTEM_RESEARCH.md**](docs/research/ECOSYSTEM_RESEARCH.md) | Исследование GitHub-экосистемы (`rclone`, `restic`, `kopia`, `syncthing`, `alist`) |
| [**docs/plans/V03_PLATFORM_PLAN.md**](docs/plans/V03_PLATFORM_PLAN.md) | Дорожная карта и архитектура платформы v0.3 (`union`, `compress`, поиск, версии, `.cdbackup`) |

---

## Разработка, аудит и релизы

Инструментарий синхронизирован с практиками `rclone`, `restic` и `kopia` (`.golangci.yml`, `.goreleaser.yaml`, GitHub Actions CI, fuzzing и бенчмарки):

```bash
# Полный прогон тестов с покрытием (включая AST-страж и аудит CSP WebUI)
CGO_ENABLED=0 go test -count=1 -cover ./...

# Статический анализ, аудит безопасности и проверка уязвимостей
go vet ./...
staticcheck ./...
gosec -severity=medium -confidence=medium ./...
govulncheck ./...

# Фаззинг парсеров путей, cron, E2EE-шифрования, Zstd-контейнеров и HTML-индексов
go test -fuzz=FuzzValidateRelPath -fuzztime=5s ./internal/provider
go test -fuzz=FuzzParseSchedule -fuzztime=5s ./internal/scheduler
go test -fuzz=FuzzCryptRoundTrip -fuzztime=5s ./internal/provider/crypt
go test -fuzz=FuzzZstdCompressRoundTrip -fuzztime=5s ./internal/provider/compress
go test -fuzz=FuzzHTMLIndexParse -fuzztime=5s ./internal/provider/httpmirror

# Бенчмарки шифрования, Zstd-сжатия, валидации путей и фильтров
go test -bench=. -benchmem ./internal/provider/crypt ./internal/provider/compress ./internal/provider ./internal/filter

# Кросс-компиляция статических бинарников (6 платформ: windows/linux/darwin x amd64/arm64)
make cross
```

---

## Поддержать проект

**CloudDock полностью бесплатен и таким останется** — без подписок, без «Pro»-ограничений и без рекламы. Мы делаем бесплатные программы с открытым кодом для людей, а развитие проекта, новые провайдеры и поддержка обновлений живут за счёт **добровольных донатов сообщества** (так же, как и [Яндекс Бэкап](https://github.com/PXSYS13/yadisk_backup)):

<p align="center">
  <a href="https://dalink.to/davronsvv"><img src="https://img.shields.io/badge/Поддержать_на_DonationAlerts-карта,_СБП,_кошельки-ff375f?style=for-the-badge" alt="Поддержать на DonationAlerts"></a>
</p>

<p align="center">
  <a href="https://dalink.to/davronsvv"><img src="internal/web/static/donate-qr.png" width="180" alt="QR-код: поддержать CloudDock через DonationAlerts"></a><br>
  <sub>С телефона — наведите камеру на QR-код: откроется <a href="https://dalink.to/davronsvv">dalink.to/davronsvv</a></sub>
</p>

В сообщении к донату можно написать «CloudDock» — так видно, какая программа пригодилась. Имя и сообщение видны всем; если хотите остаться инкогнито — подпишитесь «Аноним».

- **Нас поддерживают:** имена людей, поддержавших программы автора, отображаются в разделе **«Поддержать»** (`#/support`) прямо из встроенного локального файла — за списком программа в интернет не ходит.
- **Уважительные уведомления без навязчивости:** внутри CloudDock нет всплывающих окон на старте или во время ошибок. Лишь изредка после **успешно завершённого бэкапа или очистки дубликатов** появляется аккуратное уведомление с кнопкой «Поддержать», которое можно навсегда отключить в один клик на вкладке «Поддержать». Программа никуда не отправляет информацию о том, нажимали ли вы на ссылки.
- **Будем на связи:** новости релизов, тестирование и обсуждение — в Telegram-канале [**@davronsv**](https://t.me/davronsv) и на YouTube [**@davronsv**](https://www.youtube.com/@davronsv). Помочь можно и без денег: поставьте звезду репозиторию, пройдите [чек-лист тестировщика](docs/MANUAL_TEST.md) или расскажите друзьям.

### Другие бесплатные программы автора

- [**Яндекс Бэкап**](https://github.com/PXSYS13/yadisk_backup) — сохраняет весь Яндекс.Диск на компьютер и работает, даже когда Яндекс недоступен.
- [**iCloud Бэкап**](https://github.com/PXSYS13/icloud_backup) — скачивает всю медиатеку iCloud Фото на компьютер.
- [**Бэкап ВКонтакте**](https://github.com/PXSYS13/vk_backup) — сохраняет переписки с фото и голосовыми, альбомы, стену и музыку из официального архива ВК.

---

## Лицензия

[MIT](LICENSE). Распространяется «как есть», без гарантий. Перед массовыми операциями всегда используйте режим предпросмотра (**Dry-Run**) и храните резервные копии критичных данных по правилу 3-2-1.
