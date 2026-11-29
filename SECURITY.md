# Безопасность CloudDock

**CloudDock** проектировался по принципу прозрачности и доверия без веры на слово: локальная работа на вашем компьютере или личном NAS, открытый исходный код, ноль телеметрии, ноль серверов автора и строгий контроль каждого исходящего соединения.

## 1. Нулевая телеметрия и Сетевой замок (`NetGuard`)

- **Default-Deny при старте:** пока вы не добавили ни одного облака или NAS, CloudDock физически не может открыть ни одного исходящего TCP/HTTP соединения.
- **Единая точка выхода:** все 23 прямых сетевых и локальных бэкенда (`local`, `webdav`, `ftp`, `ftps`, `sftp`, `smb`, `s3`, `yadisk`, `gdrive`, `dropbox`, `onedrive`, `mega`, `b2`, `pcloud`, `box`, `azureblob`, `gcs`, `seafile`, `koofr`, `swift`, `hidrive`, `opendrive`, `http`), 3 виртуальных мета-бэкенда (`crypt`, `compress`, `union`) и обмен кодов `internal/oauth` обязаны открывать соединения исключительно через `internal/security/netguard.go`. Использование `http.DefaultClient`, `http.Get`, `net.Dial`, `tls.Dial` запрещено автоматическим AST-тестом (`internal/security/arch_guard_test.go`).
- **Защита от DNS Rebinding и SSRF:**
  - DNS-резолвинг выполняется один раз внутри `NetGuard.DialContext` с последующим подключением строго к проверенному IP.
  - Link-local и cloud metadata адреса (`169.254.0.0/16`, `fe80::/10`), multicast и зарезервированные диапазоны блокируются всегда.
  - Широкие CIDR-маски (`0.0.0.0/0`, `::/0`, префиксы короче `/8` для IPv4 и `/32` для IPv6) и wildcard-шаблоны уровня TLD (`*.com`) отклоняются на входе.
  - Локальные/LAN адреса (`127.0.0.0/8`, RFC1918, `100.64.0.0/10`) блокируются по умолчанию и разрешаются только для явно добавленных пользователем NAS-подключений (`allow_lan_ip = true`). Self-SSRF на порт самого CloudDock заблокирован всегда.
  - HTTP-редиректы проверяются через `NetGuard` на каждом шаге (не более 5 переходов, запрет даунгрейда HTTPS -> HTTP); при переходе на другой хост заголовки `Authorization`, `Cookie`, `Proxy-Authorization`, `X-Amz-Security-Token` автоматически удаляются. Подписанные URL скачивания/загрузки (Яндекс.Диск, pCloud, Seafile, OneDrive Upload Session) никогда не получают `Authorization`-заголовок.
- **Прозрачный журнал (`logs/network.log`):** каждое разрешённое (`ALLOW`) и заблокированное (`BLOCK`) соединение пишется в JSONL-файл без query-параметров и заголовков авторизации и отображается вживую на экране **«Безопасность и сеть»**.

## 2. Хранилище учётных данных (`Vault`) и Zero-Knowledge E2EE (`crypt`)

- **Хранилище секретов (`internal/security/vault.go`):**
  - Пароли, S3/B2/Azure-ключи, SSH-ключи, Service Account JSON, E2EE-парольные фразы и OAuth-токены никогда не сохраняются в открытом виде в SQLite или JSON.
  - Шифрование: **AES-256-GCM** (96-битный CSPRNG nonce на каждую запись, 128-битный тег аутентификации) с раздельными ключами через **HKDF-SHA256** (`credKey`, `planKey`, `oauthKey`).
  - **AAD-привязка:** каждая зашифрованная запись связана с контекстом `v1|<endpointID>|<field>`, что не позволяет подменить шифртекст между разными хранилищами в базе.
  - **Права доступа к ключу `data/vault.key`:** `0600` (Linux/macOS) или защищённый NTFS DACL (`PROTECTED_DACL_SECURITY_INFORMATION`) только для текущего SID пользователя (Windows).
  - **Защита от утечек:** секреты обёрнуты в `SecretString` (`"[REDACTED]"`), SQLite работает с `PRAGMA secure_delete = ON`, REST API никогда не возвращает пароли/токены браузеру.
- **Клиентское E2EE-шифрование контейнера (`internal/provider/crypt`):**
  - Мастер-ключ выводится из парольной фразы пользователя через **Argon2id** (RFC 9106: `time=3, memory=64 MiB, threads=4`) и разделяется через **HKDF-SHA256** на `dataRootKey` и `nameKey`; для каждого файла выводится уникальный ключ из 16-байтной случайной соли в заголовке `CDCRYPT1`.
  - Файлы шифруются чанками по 64 KiB (**AES-256-GCM**) с привязкой индекса чанка и флага конца файла (`finalFlag`) в AAD — защищает от обрезания, перестановки и подмены блоков.
  - В режиме `standard` имена сегментов пути шифруются детерминированно (SIV-конструкция `HMAC-SHA256 + AES-256-GCM` в `base32hex`). При `Close()` ключевой материал затирается через `clear(...)`.

## 3. OAuth2 PKCE и защита локальной ФС и протоколов

- **OAuth2 Authorization Code + PKCE S256 (`internal/oauth`):** 32-байтный CSPRNG `code_verifier`, вызов `code_challenge_method=S256`, одноразовый HMAC-подписанный `state` с TTL 5 минут (защита от replay и CSRF), строгая проверка локального `redirect_uri`, `Cache-Control: no-store` на `/oauth/callback` и жёстко заданный относительный редирект `/#/storages?...` (защита от Open Redirect).
- **Локальные папки (`internal/provider/local`):** операции изолированы через Go 1.27 `os.OpenRoot`, блокируются симлинки, Windows NTFS junctions, UNC-пути (`\\host\share`, `\/host\share`, `/\host\share`), NT-пути (`\??\`), NTFS Alternate Data Streams (`file:ads`) и зарезервированные имена (`CON`, `NUL`, `COM1`..`LPT9`). Флаг `allow_unc` запрещён на уровне API.
- **Самозащита `data/`:** каталог `data/` (содержащий `vault.key` и `clouddock.db`) принудительно исключён из индексации, выгрузки и `ArchivePull`.
- **Входящие списки от облаков:** каждый путь, полученный от любого из 22 удалённых провайдеров, проходит строгий `ValidateRelPath` до записи на диск.
- **SFTP (личный NAS):** `ssh.InsecureIgnoreHostKey()` полностью запрещён. Двухшаговый **TOFU-зонд (`ProbeHostKey`)** получает SHA-256 отпечаток на этапе KEX до отправки пароля/ключа.
- **SMB2/SMB3 (личный NAS):** TCP-соединение открывается строго через `NetGuard.DialContext` и передаётся в `smb2.Dialer.DialConn` (`github.com/cloudsoda/go-smb2`, с исправлением `GO-2026-5051`); атомарная запись через временный файл и запрет следования симлинкам.
- **FTP / FTPS:** по умолчанию требуется Explicit/Implicit FTPS (TLS 1.2+) с `DialWithTrustPasvIP(false)` и опциональной привязкой SHA-256 отпечатка сертификата. Незашифрованный FTP включается только явной галочкой с предупреждением.

## 4. Защита WebUI и локального API

- Сервер слушает строго `127.0.0.1:8090`. В режиме `--lan` токен `bootToken` **не внедряется** в `index.html` и **не принимается** middleware — работает исключительно `Authorization: Bearer <APIToken>`.
- **Анти-DNS-Rebinding:** `HostAllowlistMiddleware` отклоняет запросы с чужим заголовком `Host` кодом `403` на всех маршрутах (включая `GET /` и `GET /oauth/callback`).
- **Анти-CSRF:** комбинация Go 1.27 `http.CrossOriginProtection`, одноразового токена запуска `X-CloudDock-Token` (`Cache-Control: no-store`) и заголовка `X-CloudDock-UI: 1`.
- **Строгий CSP и защита от Stored XSS:** `default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'`. Во всём фронтенде запрещены `innerHTML`, inline-скрипты, inline-стили и внешние CDN — это проверяется автоматическим тестом `TestStaticSecurityAndCSPAudit`.

## 5. Защита от случайной потери данных

- **Удаление дублей (`minKeep >= 1`):** серверный инвариант запрещает удалять все копии файла в группе (`422 ErrLastCopyProtected`). Удаление всегда двухфазное (Dry-Run план с HMAC-SHA256 подписью + одноразовое погашение `ConsumeActionPlan`) с предварительной живой проверкой `Stat` выживающей копии прямо перед удалением и защитой от параллельного TOCTOU.
- **Предохранитель Mirror Sync:** при зеркалировании (`mirror_up` и `mirror_down`), если источник внезапно пуст или к удалению запланировано более 25% файлов, срабатывает предохранитель (`safety_valve_triggered`).
- **Версионирование (`.clouddock_versions`):** опциональная защита сохраняет предыдущую копию файла в `.clouddock_versions/<UTC_TS>/<relPath>` перед перезаписью или удалением.
- **Честная верификация SHA-256:** `syncer` и `replicator` доверяют серверному SHA-256 только у провайдеров с нативным SHA-256 (`local`, `yadisk`, `pcloud`); для остальных выполняется контрольное перечитывание `Open()`.

- **Портативный зашифрованный бэкап конфигурации (`.cdbackup`, `internal/security/backup.go`):**
  - Шифрование **Argon2id** (RFC 9106: `time=3, memory=64 MiB, threads=4`, 32-байтная CSPRNG соль) + **AES-256-GCM** (96-битный CSPRNG nonce, AAD `clouddock-backup-v1`).
  - Строгая проверка границ KDF до вычисления (`time 1..6`, `memory 8..128 MiB`, `threads 1..8`, `raw <= 32 MiB`, не более 2 одновременных KDF-вычислений через семафор) для защиты от DoS при импорте недоверенных файлов; при импорте каждое хранилище, путь, правило NetGuard и задание повторно валидируются, а секреты перешифровываются в локальный `Vault` нового хоста.
- **Пиннинг TLS-сертификатов (`VerifyConnection`):** проверка SHA-256 отпечатка в `internal/security/tls.go` и `internal/provider/ftp/ftp.go` выполняется через `VerifyConnection` с `SessionTicketsDisabled: true`, исключая обход проверки при возобновлении TLS-сессий (gosec G123).

## 6. Экран «Поддержать» и уведомления без телеметрии

- **Встроенные локальные ресурсы:** QR-код (`internal/web/static/donate-qr.png`) и список поддержавших (`internal/web/static/supporters.json`) вшиты в бинарник через `//go:embed` — вкладка **«Поддержать»** (`#/support`) не делает ни одного запроса в интернет.
- **Только обычные внешние ссылки:** переход на DonationAlerts (`https://dalink.to/davronsvv`), Telegram (`https://t.me/davronsv`), YouTube или GitHub происходит только по явному клику пользователя (`target="_blank" rel="noopener noreferrer"`). Список разрешённых ссылок в `js/support_nudge.js` зафиксирован строгим белым списком в `internal/web/embed_test.go`.
- **Никакой слежки:** настройки показа редких уведомлений после успешных бэкапов хранятся только в `localStorage` вашего браузера (фиксируются лишь метки времени и флаг «Скрыть напоминания», без идентификаторов и без отправки куда-либо).

## Как проверить самостоятельно

```bash
CGO_ENABLED=0 go test -count=1 ./internal/security/... ./internal/web/... ./internal/api/... ./internal/oauth/... ./internal/provider/crypt/... ./internal/provider/compress/...
staticcheck ./...
gosec -severity=medium -confidence=medium ./...
govulncheck ./...
```

Проверьте файл `logs/network.log` во время работы программы — там фиксируется каждое сетевое обращение с указанием хоста, IP и решения (`ALLOW` / `BLOCK`).

## Как сообщить об уязвимости

Пожалуйста, **не публикуйте уязвимости в открытых issue и обсуждениях**.

1. Откройте приватный отчёт: [Security → Report a vulnerability](https://github.com/PXSYS13/clouddock/security/advisories/new). Отчёт видит только автор проекта.
2. Если форма недоступна, напишите личное сообщение в Telegram [@davronsv](https://t.me/davronsv) с пометкой «CloudDock security».

Укажите версию (`clouddock version`), ОС, шаги воспроизведения и возможные последствия. Не прикладывайте реальные пароли, токены и файл `data/vault.key`. Поддерживается только последняя опубликованная версия; исправления выходят в следующем релизе с отметкой в `CHANGELOG.md`.
