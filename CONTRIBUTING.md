# Участие в разработке и тестировании CloudDock

Спасибо за интерес к **CloudDock**! Проект полностью открыт (лицензия MIT), бесплатен для пользователей и развивается вместе с сообществом. Помочь можно тремя способами: **тестированием**, **кодом/переводами/документацией** или **добровольным донатом** ([DonationAlerts](https://dalink.to/davronsvv)).

---

## 1. Как помочь тестировщику

1. Запустите CloudDock по [инструкции](INSTRUCTION.md).
2. Пройдите нужные вам пункты из [чек-листа ручного тестирования](docs/MANUAL_TEST.md) (особенно ценны проверки реальных облаков и домашних NAS — Synology, QNAP, TrueNAS, Keenetic, MinIO, S3-провайдеров).
3. Оставьте обратную связь через:
   - [Отчёт тестировщика](https://github.com/PXSYS13/clouddock/issues/new?template=test-report.yml)
   - [Сообщение об ошибке](https://github.com/PXSYS13/clouddock/issues/new?template=bug-report.yml)
   - [Предложение функции / нового провайдера](https://github.com/PXSYS13/clouddock/issues/new?template=feature-request.yml)

---

## 2. Как помочь разработчику

### Требования к окружению
- **Go 1.27+** (сборка строго с `CGO_ENABLED=0`).
- **Node.js** (только для быстрой синтаксической проверки `node --check` файлов встроенного WebUI — на рантайм Node не требуется).
- Опционально для локального аудита: `staticcheck`, `gosec`, `govulncheck`.

### Карта репозитория
- `cmd/clouddock/` — точка входа CLI и веб-сервера (`serve`, `providers`, `doctor`, `ls`, `sync`, `dedup`, `search`, `versions`, `config`).
- `internal/security/` — `NetGuard` (default-deny, анти-SSRF/DNS-rebinding, JSONL-лог), `Vault` (AES-256-GCM + HKDF-SHA256), `.cdbackup`, TLS-пиннинг и AST-страж `arch_guard_test.go`.
- `internal/provider/` — единый интерфейс `Provider`, валидатор путей `ValidateRelPath`, каталог 44 пресетов и 26 реализаций бэкендов (включая `crypt`, `compress`, `union`).
- `internal/oauth/` — OAuth2 Authorization Code + PKCE S256 и локальный callback.
- `internal/store/` — SQLite (WAL, pure Go `modernc.org/sqlite`), миграции, индекс, глобальный поиск, токены планов.
- `internal/indexer/`, `internal/syncer/`, `internal/replicator/`, `internal/diff/`, `internal/dedup/`, `internal/versions/`, `internal/scheduler/`, `internal/watcher/`, `internal/ratelimit/` — движок синхронизации, 3-2-1 Fan-Out, сравнения, дедупликации и версионирования.
- `internal/api/` — HTTP API, защита от CSRF/DNS-rebinding, SSE-прогресс.
- `internal/web/` — встроенный через `//go:embed` WebUI без сборщиков, фреймворков и внешних CDN.

### Обязательные инварианты безопасности (проверяются тестами!)
Прежде чем открывать Pull Request, убедитесь, что не нарушены ключевые правила проекта:

1. **Никакой телеметрии и внешних CDN.** Все сетевые вызовы из Go-кода обязаны проходить через `NetGuard` (`internal/security/netguard.go`). Прямые `http.DefaultClient`, `http.Get`, `net.Dial`, `tls.Dial`, `ssh.InsecureIgnoreHostKey` и `ftp.DialWithTrustPasvIP(true)` запрещены тестом `internal/security/arch_guard_test.go`.
2. **Строгий CSP в WebUI.** В `internal/web/static/` запрещены `innerHTML`, `outerHTML`, `insertAdjacentHTML`, inline-скрипты, inline-стили и внешние URL в `<script>`/`<link>`/`<img>`. Проверяется тестом `TestStaticSecurityAndCSPAudit`.
3. **Защита последней копии.** Серверный инвариант `minKeep >= 1` при очистке дубликатов не может быть ослаблен.
4. **Ноль секретов в логах и ответах API.** Пароли, ключи и токены хранятся только зашифрованными в `Vault`, обёрнуты в `SecretString` и никогда не отдаются обратно в браузер.
5. **Этичная модель поддержки.** Все функции бесплатны. Никаких paywall, блокирующих модалок или скрытой аналитики кликов.

### Команды проверки перед Pull Request
```bash
# Форматирование и базовый анализ
gofmt -l .
CGO_ENABLED=0 go vet ./...

# Полный прогон всех тестов
CGO_ENABLED=0 go test -count=1 ./...

# Проверка синтаксиса JS встроенного WebUI
for f in internal/web/static/js/*.js internal/web/static/js/views/*.js; do node --check "$f"; done

# Статический анализ и аудит безопасности
staticcheck ./...
gosec -severity=medium -confidence=medium ./...
govulncheck ./...

# Сборка статического бинарника
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o clouddock ./cmd/clouddock
```

### Стиль коммитов и PR
- Один PR — одна понятная задача (исправление бага, новый провайдер, улучшение UI или документации).
- Для исправлений багов и новой логики добавляйте регрессионный тест (`_test.go`).
- Используйте понятные заголовки коммитов (`feat: ...`, `fix: ...`, `docs: ...`, `test: ...`, `security: ...`).
