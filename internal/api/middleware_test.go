package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/PXSYS13/clouddock/internal/events"
)

func TestHostAllowlist_DNSRebindingBlockedEvenOnGetRoot(t *testing.T) {
	t.Parallel()

	staticHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html>ok</html>"))
	})

	cfg := ServerConfig{
		AllowedHosts: []string{"127.0.0.1:8090", "localhost:8090", "[::1]:8090"},
		BootToken:    "boot-secret-token",
	}
	h := NewHandler(&fakeService{}, events.NewBus(16), staticHandler, cfg)

	tests := []struct {
		name       string
		method     string
		path       string
		host       string
		withAuth   bool
		wantStatus int
	}{
		{
			name:       "DNS rebinding evil host on GET /",
			method:     http.MethodGet,
			path:       "/",
			host:       "evil.com:8090",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "DNS rebinding subdomain suffix spoofing on GET /",
			method:     http.MethodGet,
			path:       "/",
			host:       "localhost.evil.com:8090",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "Wrong port on exact allowlist",
			method:     http.MethodGet,
			path:       "/",
			host:       "127.0.0.1:9999",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "Empty host rejected",
			method:     http.MethodGet,
			path:       "/",
			host:       "",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "Malformed host with path rejected",
			method:     http.MethodGet,
			path:       "/",
			host:       "127.0.0.1:8090/evil",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "Malformed IPv6 host rejected",
			method:     http.MethodGet,
			path:       "/",
			host:       "[::bad]:8090",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "Unbracketed IPv6 host rejected",
			method:     http.MethodGet,
			path:       "/",
			host:       "::1:8090",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "Valid 127.0.0.1:8090 on GET /",
			method:     http.MethodGet,
			path:       "/",
			host:       "127.0.0.1:8090",
			wantStatus: http.StatusOK,
		},
		{
			name:       "Case-insensitive LOCALHOST:8090 on GET /",
			method:     http.MethodGet,
			path:       "/",
			host:       "LOCALHOST:8090",
			wantStatus: http.StatusOK,
		},
		{
			name:       "Valid IPv6 [::1]:8090 on GET /api/v1/health",
			method:     http.MethodGet,
			path:       "/api/v1/health",
			host:       "[::1]:8090",
			withAuth:   true,
			wantStatus: http.StatusOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(tt.method, tt.path, nil)
			req.Host = tt.host
			if tt.withAuth {
				req.Header.Set("X-CloudDock-Token", cfg.BootToken)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body = %s", rec.Code, tt.wantStatus, rec.Body.String())
			}
		})
	}
}

func TestHostAllowlist_PortWildcardForDynamicTests(t *testing.T) {
	t.Parallel()

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	h := HostAllowlistMiddleware([]string{"127.0.0.1", "localhost", "[::1]", "nas.local:*"})(okHandler)

	cases := []struct {
		host       string
		wantStatus int
	}{
		{"127.0.0.1:54321", http.StatusOK},
		{"127.0.0.1", http.StatusOK},
		{"LOCALHOST:12345", http.StatusOK},
		{"[::1]:55555", http.StatusOK},
		{"[::1]", http.StatusOK},
		{"nas.local:8090", http.StatusOK},
		{"evil.com:54321", http.StatusForbidden},
		{"127.0.0.1:99999", http.StatusForbidden},
		{"127.0.0.1:abc", http.StatusForbidden},
	}

	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Host = tc.host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.wantStatus {
			t.Errorf("Host %q: status = %d, want %d", tc.host, rec.Code, tc.wantStatus)
		}
	}
}

func TestDefaultAllowedHosts(t *testing.T) {
	t.Parallel()

	local := DefaultAllowedHosts("127.0.0.1:8090", false)
	if len(local) != 3 {
		t.Fatalf("expected 3 local hosts, got %v", local)
	}

	lan := DefaultAllowedHosts("192.168.1.25:8090", true)
	if len(lan) != 4 || lan[3] != "192.168.1.25:8090" {
		t.Fatalf("expected LAN host included, got %v", lan)
	}

	dyn := DefaultAllowedHosts("127.0.0.1:0", false)
	if len(dyn) != 3 || dyn[0] != "127.0.0.1" {
		t.Fatalf("expected wildcard loopback hosts for :0, got %v", dyn)
	}

	lanDyn := DefaultAllowedHosts("192.168.1.25:0", true)
	if len(lanDyn) != 4 || lanDyn[3] != "192.168.1.25" {
		t.Fatalf("expected LAN wildcard host for :0, got %v", lanDyn)
	}
}

func TestCrossOriginProtection_BlocksCrossSitePost(t *testing.T) {
	t.Parallel()

	cfg := ServerConfig{
		AllowedHosts: []string{"127.0.0.1:8090", "localhost:8090"},
		BootToken:    "valid-token",
	}
	h := NewHandler(&fakeService{}, events.NewBus(16), nil, cfg)

	t.Run("Sec-Fetch-Site cross-site POST blocked with 403", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/endpoints", strings.NewReader(`{"name":"x","kind":"local"}`))
		req.Host = "127.0.0.1:8090"
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		req.Header.Set("X-CloudDock-Token", cfg.BootToken)
		req.Header.Set("X-CloudDock-UI", "1")
		req.Header.Set("Content-Type", "application/json")

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403; body = %s", rec.Code, rec.Body.String())
		}
		var body apiErrorBody
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode error body: %v", err)
		}
		if body.Code != "csrf_blocked" {
			t.Fatalf("code = %q, want csrf_blocked", body.Code)
		}
	})

	t.Run("Cross-origin Origin header POST blocked with 403", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/endpoints", strings.NewReader(`{"name":"x","kind":"local"}`))
		req.Host = "127.0.0.1:8090"
		req.Header.Set("Origin", "https://attacker.example")
		req.Header.Set("X-CloudDock-Token", cfg.BootToken)
		req.Header.Set("X-CloudDock-UI", "1")
		req.Header.Set("Content-Type", "application/json")

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403; body = %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("Same-origin POST allowed", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/endpoints", strings.NewReader(`{"name":"x","kind":"local"}`))
		req.Host = "127.0.0.1:8090"
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", "http://127.0.0.1:8090")
		req.Header.Set("X-CloudDock-Token", cfg.BootToken)
		req.Header.Set("X-CloudDock-UI", "1")
		req.Header.Set("Content-Type", "application/json")

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusCreated {
			t.Fatalf("status = %d, want 201; body = %s", rec.Code, rec.Body.String())
		}
	})
}

func TestAPIGuard_AuthUIHeaderContentTypeAndBodyCap(t *testing.T) {
	t.Parallel()

	localCfg := ServerConfig{
		AllowedHosts: []string{"127.0.0.1:8090"},
		BootToken:    "boot-token-123",
		LANMode:      false,
	}
	h := NewHandler(&fakeService{}, events.NewBus(16), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), localCfg)

	tests := []struct {
		name       string
		method     string
		path       string
		body       []byte
		headers    map[string]string
		wantStatus int
		wantCode   string
	}{
		{
			name:       "Static GET / does not require API token",
			method:     http.MethodGet,
			path:       "/",
			wantStatus: http.StatusOK,
		},
		{
			name:       "Missing X-CloudDock-Token on API returns 403",
			method:     http.MethodGet,
			path:       "/api/v1/health",
			wantStatus: http.StatusForbidden,
			wantCode:   "unauthorized",
		},
		{
			name:       "Wrong X-CloudDock-Token returns 403",
			method:     http.MethodGet,
			path:       "/api/v1/health",
			headers:    map[string]string{"X-CloudDock-Token": "wrong-token"},
			wantStatus: http.StatusForbidden,
			wantCode:   "unauthorized",
		},
		{
			name:       "Valid boot token on GET succeeds without X-CloudDock-UI",
			method:     http.MethodGet,
			path:       "/api/v1/health",
			headers:    map[string]string{"X-CloudDock-Token": "boot-token-123"},
			wantStatus: http.StatusOK,
		},
		{
			name:       "Mutating request with boot token missing X-CloudDock-UI returns 403",
			method:     http.MethodPost,
			path:       "/api/v1/endpoints",
			body:       []byte(`{"name":"a","kind":"local"}`),
			headers:    map[string]string{"X-CloudDock-Token": "boot-token-123", "Content-Type": "application/json"},
			wantStatus: http.StatusForbidden,
			wantCode:   "missing_ui_header",
		},
		{
			name:       "Mutating request with wrong Content-Type returns 415",
			method:     http.MethodPost,
			path:       "/api/v1/endpoints",
			body:       []byte(`{"name":"a","kind":"local"}`),
			headers:    map[string]string{"X-CloudDock-Token": "boot-token-123", "X-CloudDock-UI": "1", "Content-Type": "text/plain"},
			wantStatus: http.StatusUnsupportedMediaType,
			wantCode:   "unsupported_media_type",
		},
		{
			name:       "Mutating request with application/json; charset=utf-8 succeeds",
			method:     http.MethodPost,
			path:       "/api/v1/endpoints",
			body:       []byte(`{"name":"a","kind":"local"}`),
			headers:    map[string]string{"X-CloudDock-Token": "boot-token-123", "X-CloudDock-UI": "1", "Content-Type": "application/json; charset=utf-8"},
			wantStatus: http.StatusCreated,
		},
		{
			name:       "DELETE with empty body succeeds without Content-Type",
			method:     http.MethodDelete,
			path:       "/api/v1/endpoints/ep-1",
			headers:    map[string]string{"X-CloudDock-Token": "boot-token-123", "X-CloudDock-UI": "1"},
			wantStatus: http.StatusNoContent,
		},
		{
			name:       "Body exceeding 4 MiB rejected with 413",
			method:     http.MethodPost,
			path:       "/api/v1/endpoints",
			body:       append([]byte(`{"name":"`), append(bytes.Repeat([]byte("a"), int(MaxRequestBodyBytes)+64), []byte(`"}`)...)...),
			headers:    map[string]string{"X-CloudDock-Token": "boot-token-123", "X-CloudDock-UI": "1", "Content-Type": "application/json"},
			wantStatus: http.StatusRequestEntityTooLarge,
			wantCode:   "payload_too_large",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var bodyReader *bytes.Reader
			var req *http.Request
			if tt.body != nil {
				bodyReader = bytes.NewReader(tt.body)
				req = httptest.NewRequest(tt.method, tt.path, bodyReader)
			} else {
				req = httptest.NewRequest(tt.method, tt.path, nil)
			}
			req.Host = "127.0.0.1:8090"
			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body = %s", rec.Code, tt.wantStatus, rec.Body.String())
			}
			if tt.wantCode != "" {
				var errBody apiErrorBody
				if err := json.Unmarshal(rec.Body.Bytes(), &errBody); err != nil {
					t.Fatalf("decode error JSON: %v", err)
				}
				if errBody.Code != tt.wantCode {
					t.Fatalf("code = %q, want %q", errBody.Code, tt.wantCode)
				}
			}
		})
	}
}

func TestAPIGuard_LANModeRequiresBearerAndRejectsBootToken(t *testing.T) {
	t.Parallel()

	lanCfg := ServerConfig{
		AllowedHosts: []string{"127.0.0.1:8090"},
		BootToken:    "boot-token-123",
		LANMode:      true,
		APIToken:     "lan-bearer-xyz",
	}
	h := NewHandler(&fakeService{}, events.NewBus(16), nil, lanCfg)

	// Boot token MUST be rejected in LAN mode to prevent unauthenticated HTML scraping bypass.
	reqBoot := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	reqBoot.Host = "127.0.0.1:8090"
	reqBoot.Header.Set("X-CloudDock-Token", "boot-token-123")
	recBoot := httptest.NewRecorder()
	h.ServeHTTP(recBoot, reqBoot)
	if recBoot.Code != http.StatusForbidden {
		t.Fatalf("LAN mode with boot token status = %d; want 403", recBoot.Code)
	}

	// Wrong Bearer token rejected.
	reqBad := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	reqBad.Host = "127.0.0.1:8090"
	reqBad.Header.Set("Authorization", "Bearer wrong")
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusForbidden {
		t.Fatalf("LAN mode wrong bearer status = %d; want 403", recBad.Code)
	}

	// Valid Bearer token succeeds on mutating request without X-CloudDock-UI.
	reqOK := httptest.NewRequest(http.MethodPost, "/api/v1/endpoints", bytes.NewReader([]byte(`{"name":"lan","kind":"local"}`)))
	reqOK.Host = "127.0.0.1:8090"
	reqOK.Header.Set("Authorization", "Bearer lan-bearer-xyz")
	reqOK.Header.Set("Content-Type", "application/json")
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusCreated {
		t.Fatalf("LAN mode valid bearer status = %d; want 201; body=%s", recOK.Code, recOK.Body.String())
	}
}

func TestAPIGuard_BearerRejectedWhenLANModeDisabled(t *testing.T) {
	t.Parallel()

	cfg := ServerConfig{
		AllowedHosts: []string{"127.0.0.1:8090"},
		BootToken:    "boot-only",
		LANMode:      false,
		APIToken:     "lan-secret",
	}
	h := NewHandler(&fakeService{}, events.NewBus(16), nil, cfg)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	req.Host = "127.0.0.1:8090"
	req.Header.Set("Authorization", "Bearer lan-secret")

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when LANMode=false, got %d", rec.Code)
	}
}

func TestSecurityHeaders_StrictCSPAndNoUnsafeInline(t *testing.T) {
	t.Parallel()

	cfg := ServerConfig{
		AllowedHosts: []string{"127.0.0.1:8090"},
		BootToken:    "boot-tok",
	}
	static := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := NewHandler(&fakeService{}, events.NewBus(16), static, cfg)

	for _, tc := range []struct {
		path           string
		wantCacheStore bool
	}{
		{path: "/", wantCacheStore: false},
		{path: "/api/v1/health", wantCacheStore: true},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.Host = "127.0.0.1:8090"
		req.Header.Set("X-CloudDock-Token", cfg.BootToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status = %d, want 200", tc.path, rec.Code)
		}

		csp := rec.Header().Get("Content-Security-Policy")
		if csp != ContentSecurityPolicy {
			t.Fatalf("%s: CSP = %q, want %q", tc.path, csp, ContentSecurityPolicy)
		}
		if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
			t.Fatalf("%s: CSP must not contain unsafe-inline or unsafe-eval: %q", tc.path, csp)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%s: X-Content-Type-Options = %q", tc.path, got)
		}
		if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
			t.Errorf("%s: X-Frame-Options = %q", tc.path, got)
		}
		if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
			t.Errorf("%s: Referrer-Policy = %q", tc.path, got)
		}
		if got := rec.Header().Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
			t.Errorf("%s: CORP = %q", tc.path, got)
		}
		if got := rec.Header().Get("Cross-Origin-Opener-Policy"); got != "same-origin" {
			t.Errorf("%s: COOP = %q", tc.path, got)
		}
		if tc.wantCacheStore && rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: Cache-Control = %q, want no-store", tc.path, rec.Header().Get("Cache-Control"))
		}
	}
}

func TestPanicRecovery_ReturnsSanitized500(t *testing.T) {
	t.Parallel()

	panicking := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		panic("sensitive crash at C:\\secret\\vault.key")
	})

	h := PanicRecoveryMiddleware(SecurityHeadersMiddleware(panicking))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	raw := rec.Body.String()
	if strings.Contains(raw, "vault.key") || strings.Contains(raw, "sensitive crash") {
		t.Fatalf("panic details leaked in response: %s", raw)
	}
	var body apiErrorBody
	if err := json.Unmarshal([]byte(raw), &body); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	if body.Code != "internal_error" || body.Error != "Внутренняя ошибка сервера" {
		t.Fatalf("unexpected panic error body: %+v", body)
	}
}
