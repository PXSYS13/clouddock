package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/oauth"
)

const (
	// MaxRequestBodyBytes bounds all JSON request bodies to 4 MiB.
	MaxRequestBodyBytes int64 = 4 << 20

	// ContentSecurityPolicy enforces strict zero-inline, zero-CDN browser isolation.
	ContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

	headerBootToken = "X-CloudDock-Token"
	headerUI        = "X-CloudDock-UI"
)

// ServerConfig configures security middleware and streaming behavior for the HTTP handler.
type ServerConfig struct {
	AllowedHosts      []string
	BootToken         string
	LANMode           bool
	APIToken          string
	HeartbeatInterval time.Duration
}

// Config aliases ServerConfig for callers importing api.Config.
type Config = ServerConfig

// DefaultAllowedHosts constructs strict Host allowlist entries for a listen address.
// When port is empty or "0", port-wildcard loopback hosts are returned.
func DefaultAllowedHosts(bindAddr string, lanMode bool) []string {
	host, port, err := net.SplitHostPort(strings.TrimSpace(bindAddr))
	if err != nil || port == "" || port == "0" {
		hosts := []string{"127.0.0.1", "localhost", "[::1]"}
		if lanMode && host != "" && host != "0.0.0.0" && host != "::" {
			hosts = append(hosts, host)
		}
		return hosts
	}

	hosts := []string{
		net.JoinHostPort("127.0.0.1", port),
		net.JoinHostPort("localhost", port),
		net.JoinHostPort("::1", port),
	}
	if lanMode && host != "" && host != "0.0.0.0" && host != "::" &&
		host != "127.0.0.1" && !strings.EqualFold(host, "localhost") && host != "::1" {
		hosts = append(hosts, net.JoinHostPort(host, port))
	}
	return hosts
}

// PanicRecoveryMiddleware catches handler panics and returns a sanitized 500 JSON error.
func PanicRecoveryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				slog.Error("api handler panic", "method", r.Method, "path", r.URL.Path, "panic", rec, "stack", string(debug.Stack()))
				writeJSONError(w, http.StatusInternalServerError, "internal_error", "Внутренняя ошибка сервера")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// SecurityHeadersMiddleware attaches strict CSP and browser isolation headers to every response.
func SecurityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", ContentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if isAPIPath(r.URL.Path) || r.URL.Path == "/oauth/callback" {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

type allowedHostPattern struct {
	host    string
	port    string
	anyPort bool
}

// HostAllowlistMiddleware validates r.Host against an allowlist on ALL HTTP methods
// and paths (including GET /) to defeat DNS rebinding attacks.
// Bare hosts without a port (e.g. "localhost", "127.0.0.1", "[::1]") match any valid port;
// explicit host:port entries require an exact host and port match.
func HostAllowlistMiddleware(allowedHosts []string) func(http.Handler) http.Handler {
	patterns := make([]allowedHostPattern, 0, len(allowedHosts))
	for _, raw := range allowedHosts {
		if p, ok := parseAllowedHost(raw); ok {
			patterns = append(patterns, p)
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqHost, reqPort, ok := parseRequestHost(r.Host)
			if !ok || !hostAllowed(patterns, reqHost, reqPort) {
				writeJSONError(w, http.StatusForbidden, "forbidden_host", "Недопустимый заголовок Host")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func hostAllowed(patterns []allowedHostPattern, reqHost, reqPort string) bool {
	for _, p := range patterns {
		if p.host != reqHost {
			continue
		}
		if p.anyPort || p.port == reqPort {
			return true
		}
	}
	return false
}

func parseAllowedHost(raw string) (allowedHostPattern, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\r\n/\\@#?") {
		return allowedHostPattern{}, false
	}

	// Bare IPv6 address such as "::1".
	if !strings.HasPrefix(s, "[") && strings.Count(s, ":") > 1 {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return allowedHostPattern{}, false
		}
		return allowedHostPattern{
			host:    addr.Unmap().String(),
			anyPort: true,
		}, true
	}

	// Bracketed IPv6 without port: "[::1]".
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		addr, err := netip.ParseAddr(s[1 : len(s)-1])
		if err != nil {
			return allowedHostPattern{}, false
		}
		return allowedHostPattern{
			host:    addr.Unmap().String(),
			anyPort: true,
		}, true
	}

	// host:port or host:* form.
	if strings.Contains(s, ":") {
		h, p, err := net.SplitHostPort(s)
		if err != nil || h == "" {
			return allowedHostPattern{}, false
		}
		normHost, ok := normalizeHostName(h)
		if !ok {
			return allowedHostPattern{}, false
		}
		if p == "*" || p == "0" {
			return allowedHostPattern{host: normHost, anyPort: true}, true
		}
		if !isValidPortString(p) {
			return allowedHostPattern{}, false
		}
		return allowedHostPattern{host: normHost, port: p}, true
	}

	// Bare hostname or IPv4 without port: matches any port.
	normHost, ok := normalizeHostName(s)
	if !ok {
		return allowedHostPattern{}, false
	}
	return allowedHostPattern{host: normHost, anyPort: true}, true
}

func parseRequestHost(raw string) (host, port string, ok bool) {
	if raw == "" || strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, " \t\r\n/\\@#?") {
		return "", "", false
	}

	if strings.HasPrefix(raw, "[") {
		if strings.HasSuffix(raw, "]") {
			addr, err := netip.ParseAddr(raw[1 : len(raw)-1])
			if err != nil {
				return "", "", false
			}
			return addr.Unmap().String(), "", true
		}
		h, p, err := net.SplitHostPort(raw)
		if err != nil || !isValidPortString(p) {
			return "", "", false
		}
		addr, err := netip.ParseAddr(h)
		if err != nil {
			return "", "", false
		}
		return addr.Unmap().String(), p, true
	}

	if strings.Contains(raw, ":") {
		if strings.Count(raw, ":") > 1 {
			return "", "", false
		}
		h, p, err := net.SplitHostPort(raw)
		if err != nil || !isValidPortString(p) {
			return "", "", false
		}
		normHost, valid := normalizeHostName(h)
		if !valid {
			return "", "", false
		}
		return normHost, p, true
	}

	normHost, valid := normalizeHostName(raw)
	if !valid {
		return "", "", false
	}
	return normHost, "", true
}

func normalizeHostName(h string) (string, bool) {
	h = strings.TrimSpace(h)
	if h == "" || strings.ContainsAny(h, " \t\r\n/\\@#?[]") {
		return "", false
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Unmap().String(), true
	}
	return strings.ToLower(h), true
}

func isValidPortString(p string) bool {
	if p == "" {
		return false
	}
	n, err := strconv.Atoi(p)
	return err == nil && n > 0 && n <= 65535
}

// NewCrossOriginMiddleware builds Go 1.27's stdlib http.CrossOriginProtection
// configured with a sanitized JSON 403 deny handler.
func NewCrossOriginMiddleware() func(http.Handler) http.Handler {
	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSONError(w, http.StatusForbidden, "csrf_blocked", "Межсайтовый запрос заблокирован")
	}))
	return cop.Handler
}

// APIGuardMiddleware enforces per-boot token or LAN bearer auth, X-CloudDock-UI header,
// JSON content-type checks on mutating requests with bodies, and the 4 MiB body cap.
// Apply ONLY to /api/* routes.
func APIGuardMiddleware(cfg ServerConfig) func(http.Handler) http.Handler {
	bootToken := []byte(cfg.BootToken)
	apiToken := []byte(cfg.APIToken)
	lanMode := cfg.LANMode

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authBoot := false
			authBearer := false

			if lanMode {
				if len(apiToken) > 0 {
					if bearer, ok := extractBearerToken(r.Header.Get("Authorization")); ok {
						if subtle.ConstantTimeCompare([]byte(bearer), apiToken) == 1 {
							authBearer = true
						}
					}
				}
			} else if len(bootToken) > 0 {
				reqTok := []byte(r.Header.Get(headerBootToken))
				if subtle.ConstantTimeCompare(reqTok, bootToken) == 1 {
					authBoot = true
				}
			}

			if !authBoot && !authBearer {
				writeJSONError(w, http.StatusForbidden, "unauthorized", "Неверный или отсутствующий токен CloudDock")
				return
			}

			if isMutatingMethod(r.Method) {
				if authBoot && r.Header.Get(headerUI) != "1" {
					writeJSONError(w, http.StatusForbidden, "missing_ui_header", "Требуется заголовок X-CloudDock-UI")
					return
				}

				if hasRequestBody(r) {
					mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
					if err != nil || !strings.EqualFold(mediaType, "application/json") {
						writeJSONError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Ожидается Content-Type: application/json")
						return
					}
				}

				if r.Body != nil {
					r.Body = http.MaxBytesReader(w, r.Body, MaxRequestBodyBytes)
				}
			}

			next.ServeHTTP(w, r)
		})
	}
}

func extractBearerToken(header string) (string, bool) {
	if len(header) < 8 {
		return "", false
	}
	if !strings.EqualFold(header[:7], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(header[7:])
	if tok == "" {
		return "", false
	}
	return tok, true
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func hasRequestBody(r *http.Request) bool {
	if r.Body == nil || r.Body == http.NoBody {
		return false
	}
	return r.ContentLength > 0 || r.ContentLength < 0
}

func isAPIPath(p string) bool {
	return p == "/api" || strings.HasPrefix(p, "/api/")
}

type apiErrorBody struct {
	Code  string `json:"code"`
	Error string `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, apiErrorBody{
		Code:  code,
		Error: msg,
	})
}

// writeError translates domain sentinel errors to sanitized HTTP status codes and JSON payloads
// without leaking internal OS paths, SQL errors, or stack traces.
func writeError(w http.ResponseWriter, err error) {
	if err == nil {
		return
	}

	var maxBytesErr *http.MaxBytesError
	if errors.As(err, &maxBytesErr) {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "Размер тела запроса превышает допустимый предел (4 МБ)")
		return
	}

	status, code, msg := mapDomainError(err)
	writeJSONError(w, status, code, msg)
}

func mapDomainError(err error) (status int, code string, msg string) {
	switch {
	case errors.Is(err, domain.ErrNotFound):
		return http.StatusNotFound, "not_found", "Ресурс не найден"
	case errors.Is(err, domain.ErrPathTraversal):
		return http.StatusBadRequest, "path_traversal", "Обнаружен недопустимый выход за пределы пути"
	case errors.Is(err, domain.ErrInvalidInput):
		return http.StatusBadRequest, "invalid_input", "Некорректные входные данные"
	case errors.Is(err, domain.ErrAlreadyExists):
		return http.StatusConflict, "already_exists", "Ресурс уже существует"
	case errors.Is(err, domain.ErrConflict):
		return http.StatusConflict, "conflict", "Обнаружен конфликт синхронизации"
	case errors.Is(err, domain.ErrSafetyValveTriggered):
		return http.StatusConflict, "safety_valve_triggered", "Сработал предохранитель массового удаления при зеркалировании"
	case errors.Is(err, domain.ErrHostKeyMismatch):
		return http.StatusConflict, "host_key_mismatch", "Отпечаток ключа хоста SFTP не совпадает с закреплённым"
	case errors.Is(err, domain.ErrHostKeyUntrusted):
		return http.StatusConflict, "host_key_untrusted", "Ключ хоста SFTP ещё не подтверждён (TOFU)"
	case errors.Is(err, domain.ErrSurvivingCopyGone):
		return http.StatusConflict, "surviving_copy_gone", "Выживающая копия файла не найдена перед удалением"
	case errors.Is(err, domain.ErrLastCopyProtected):
		return http.StatusUnprocessableEntity, "last_copy_protected", "Защита последней копии: нельзя удалить единственную оставшуюся копию"
	case errors.Is(err, domain.ErrConfirmTokenInvalid):
		return http.StatusUnprocessableEntity, "confirm_token_invalid", "Токен подтверждения удаления недействителен или истёк"
	case errors.Is(err, domain.ErrNetGuardBlocked):
		return http.StatusForbidden, "netguard_blocked", "Исходящее соединение заблокировано NetGuard"
	case errors.Is(err, domain.ErrVaultLocked):
		return http.StatusLocked, "vault_locked", "Хранилище секретов Vault заблокировано"
	case errors.Is(err, domain.ErrUnsupported):
		return http.StatusNotImplemented, "unsupported", "Операция не поддерживается провайдером"
	case errors.Is(err, oauth.ErrUnsupportedProvider):
		return http.StatusBadRequest, "oauth_unsupported", "Провайдер не поддерживает OAuth2"
	case errors.Is(err, oauth.ErrInvalidState):
		return http.StatusBadRequest, "oauth_invalid_state", "Параметр state OAuth2 недействителен или уже использован"
	case errors.Is(err, oauth.ErrStateExpired):
		return http.StatusBadRequest, "oauth_state_expired", "Сессия авторизации OAuth2 истекла"
	case errors.Is(err, oauth.ErrTokenExchange):
		return http.StatusBadGateway, "oauth_token_exchange_failed", "Не удалось обменять код авторизации OAuth2 на токен"
	case errors.Is(err, context.DeadlineExceeded):
		return http.StatusGatewayTimeout, "timeout", "Превышено время ожидания операции"
	default:
		return http.StatusInternalServerError, "internal_error", "Внутренняя ошибка сервера"
	}
}

func decodeJSON(r *http.Request, dst any) error {
	if r.Body == nil || r.Body == http.NoBody {
		return domain.ErrInvalidInput
	}
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return err
		}
		return domain.ErrInvalidInput
	}
	// Reject trailing data after the first JSON value.
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return domain.ErrInvalidInput
	}
	return nil
}
