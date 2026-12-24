package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/security"
)

// Compile-time check that *security.Vault satisfies StateSigner.
var _ StateSigner = (*security.Vault)(nil)

func newTestVault(t *testing.T) *security.Vault {
	t.Helper()
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	v, err := security.NewVault(dek)
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	return v
}

func TestPKCES256Math(t *testing.T) {
	t.Parallel()

	// RFC 7636 Appendix B test vector.
	const (
		rfcVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
		rfcChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	)
	if got := ComputePKCEChallenge(rfcVerifier); got != rfcChallenge {
		t.Fatalf("ComputePKCEChallenge(RFC vector) = %q, want %q", got, rfcChallenge)
	}

	// Generated verifier must be 32-byte base64url (43 chars, no '=' padding) and match SHA-256 S256 math.
	seen := make(map[string]bool, 8)
	for i := 0; i < 8; i++ {
		verifier, challenge, err := GeneratePKCE()
		if err != nil {
			t.Fatalf("GeneratePKCE: %v", err)
		}
		if len(verifier) != 43 {
			t.Errorf("len(verifier) = %d, want 43", len(verifier))
		}
		if strings.ContainsAny(verifier, "+/=") {
			t.Errorf("verifier %q contains non-base64url/padding characters", verifier)
		}
		if seen[verifier] {
			t.Errorf("duplicate verifier generated: %q", verifier)
		}
		seen[verifier] = true

		sum := sha256.Sum256([]byte(verifier))
		wantChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
		if challenge != wantChallenge {
			t.Errorf("challenge = %q, want %q", challenge, wantChallenge)
		}
		if strings.ContainsAny(challenge, "+/=") {
			t.Errorf("challenge %q contains non-base64url/padding characters", challenge)
		}
	}
}

func TestSupportedKindsAndDefaultSpecs(t *testing.T) {
	t.Parallel()

	mgr := NewManager(nil)
	kinds := mgr.SupportedKinds()
	want := []domain.ProviderKind{
		domain.ProviderBox,
		domain.ProviderDropbox,
		domain.ProviderGDrive,
		domain.ProviderHiDrive,
		domain.ProviderOneDrive,
		domain.ProviderPCloud,
		domain.ProviderYaDisk,
	}
	if !slices.Equal(kinds, want) {
		t.Fatalf("SupportedKinds() = %v, want %v", kinds, want)
	}

	for _, k := range want {
		spec, ok := DefaultSpec(k)
		if !ok {
			t.Errorf("DefaultSpec(%q) = false, want true", k)
		}
		if spec.Kind != k || spec.AuthURL == "" || spec.TokenURL == "" {
			t.Errorf("DefaultSpec(%q) incomplete: %+v", k, spec)
		}
		if got, ok := mgr.GetProviderSpec(k); !ok || got.AuthURL != spec.AuthURL {
			t.Errorf("GetProviderSpec(%q) = %+v, %v", k, got, ok)
		}
	}

	if _, ok := DefaultSpec(domain.ProviderLocal); ok {
		t.Error("DefaultSpec(ProviderLocal) = true, want false")
	}
	if _, ok := mgr.GetProviderSpec(domain.ProviderLocal); ok {
		t.Error("GetProviderSpec(ProviderLocal) = true, want false")
	}
}

func TestStartAuthAllProviders(t *testing.T) {
	t.Parallel()

	vault := newTestVault(t)
	mgr := NewManager(vault)

	tests := []struct {
		name           string
		kind           domain.ProviderKind
		region         string
		wantBase       string
		wantTokenURL   string
		wantScope      string
		wantExtraKey   string
		wantExtraValue string
	}{
		{
			name:         "yandex disk",
			kind:         domain.ProviderYaDisk,
			wantBase:     "https://oauth.yandex.ru/authorize",
			wantTokenURL: "https://oauth.yandex.ru/token",
		},
		{
			name:           "google drive",
			kind:           domain.ProviderGDrive,
			wantBase:       "https://accounts.google.com/o/oauth2/v2/auth",
			wantTokenURL:   "https://oauth2.googleapis.com/token",
			wantScope:      "https://www.googleapis.com/auth/drive",
			wantExtraKey:   "access_type",
			wantExtraValue: "offline",
		},
		{
			name:           "dropbox",
			kind:           domain.ProviderDropbox,
			wantBase:       "https://www.dropbox.com/oauth2/authorize",
			wantTokenURL:   "https://api.dropboxapi.com/oauth2/token",
			wantExtraKey:   "token_access_type",
			wantExtraValue: "offline",
		},
		{
			name:         "onedrive",
			kind:         domain.ProviderOneDrive,
			wantBase:     "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
			wantTokenURL: "https://login.microsoftonline.com/common/oauth2/v2.0/token",
			wantScope:    "Files.ReadWrite.All offline_access User.Read",
		},
		{
			name:         "box",
			kind:         domain.ProviderBox,
			wantBase:     "https://account.box.com/api/oauth2/authorize",
			wantTokenURL: "https://api.box.com/oauth2/token",
		},
		{
			name:         "pcloud EU default",
			kind:         domain.ProviderPCloud,
			region:       "eu",
			wantBase:     "https://my.pcloud.com/oauth2/authorize",
			wantTokenURL: "https://eapi.pcloud.com/oauth2_token",
		},
		{
			name:         "pcloud US region",
			kind:         domain.ProviderPCloud,
			region:       "us",
			wantBase:     "https://my.pcloud.com/oauth2/authorize",
			wantTokenURL: "https://api.pcloud.com/oauth2_token",
		},
		{
			name:         "hidrive",
			kind:         domain.ProviderHiDrive,
			wantBase:     "https://my.hidrive.com/client/authorize",
			wantTokenURL: "https://my.hidrive.com/oauth2/token",
			wantScope:    "rw",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, err := mgr.StartAuth(StartRequest{
				EndpointID:  "ep-" + string(tt.kind),
				Kind:        tt.kind,
				ClientID:    "cid-123",
				RedirectURI: "http://127.0.0.1:8787/api/v1/oauth/callback",
				Region:      tt.region,
			})
			if err != nil {
				t.Fatalf("StartAuth(%s): %v", tt.kind, err)
			}
			if resp.State == "" {
				t.Fatal("expected non-empty state")
			}
			if !strings.Contains(resp.State, ".") {
				t.Errorf("expected signed state with '.' separator, got %q", resp.State)
			}
			if resp.ExpiresAt.Before(time.Now().UTC().Add(4 * time.Minute)) {
				t.Errorf("unexpected short expiry: %v", resp.ExpiresAt)
			}

			u, err := url.Parse(resp.AuthURL)
			if err != nil {
				t.Fatalf("parse AuthURL %q: %v", resp.AuthURL, err)
			}
			base := u.Scheme + "://" + u.Host + u.Path
			if base != tt.wantBase {
				t.Errorf("base auth URL = %q, want %q", base, tt.wantBase)
			}

			q := u.Query()
			if got := q.Get("response_type"); got != "code" {
				t.Errorf("response_type = %q, want code", got)
			}
			if got := q.Get("client_id"); got != "cid-123" {
				t.Errorf("client_id = %q, want cid-123", got)
			}
			if got := q.Get("redirect_uri"); got != "http://127.0.0.1:8787/api/v1/oauth/callback" {
				t.Errorf("redirect_uri = %q", got)
			}
			if got := q.Get("state"); got != resp.State {
				t.Errorf("query state = %q, want %q", got, resp.State)
			}
			if got := q.Get("code_challenge_method"); got != "S256" {
				t.Errorf("code_challenge_method = %q, want S256", got)
			}
			if got := q.Get("code_challenge"); len(got) != 43 {
				t.Errorf("code_challenge len = %d (%q), want 43", len(got), got)
			}
			if got := q.Get("scope"); got != tt.wantScope {
				t.Errorf("scope = %q, want %q", got, tt.wantScope)
			}
			if tt.wantExtraKey != "" {
				if got := q.Get(tt.wantExtraKey); got != tt.wantExtraValue {
					t.Errorf("param %s = %q, want %q", tt.wantExtraKey, got, tt.wantExtraValue)
				}
			}

			// Verify internal pending session stored the expected token URL and matching verifier.
			nonce, _, _ := strings.Cut(resp.State, ".")
			mgr.mu.Lock()
			sess := mgr.sessions[nonce]
			mgr.mu.Unlock()
			if sess == nil {
				t.Fatal("pending session missing")
			}
			if sess.tokenURL != tt.wantTokenURL {
				t.Errorf("session tokenURL = %q, want %q", sess.tokenURL, tt.wantTokenURL)
			}
			if ComputePKCEChallenge(sess.codeVerifier) != q.Get("code_challenge") {
				t.Error("stored codeVerifier does not match emitted code_challenge")
			}
		})
	}
}

func TestExchangeCodeSuccessAndAntiReplay(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 11, 26, 21, 0, 0, 0, time.UTC)
	var receivedForm url.Values
	var hitCount atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitCount.Add(1)
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
			t.Errorf("Content-Type = %q", ct)
		}
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
		}
		receivedForm = r.PostForm

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "tok-access-xyz",
			"refresh_token": "tok-refresh-abc",
			"expires_in":    3600,
			"token_type":    "Bearer",
			"scope":         "https://www.googleapis.com/auth/drive",
		})
	}))
	defer srv.Close()

	vault := newTestVault(t)
	mgr := NewManager(vault)
	mgr.now = func() time.Time { return fixedNow }

	if err := mgr.SetProviderSpec(ProviderSpec{
		Kind:     domain.ProviderGDrive,
		AuthURL:  srv.URL + "/authorize",
		TokenURL: srv.URL + "/token",
		Scopes:   []string{"https://www.googleapis.com/auth/drive"},
	}); err != nil {
		t.Fatalf("SetProviderSpec: %v", err)
	}

	startResp, err := mgr.StartAuth(StartRequest{
		EndpointID:   "ep-gdrive-1",
		Kind:         domain.ProviderGDrive,
		ClientID:     "client-id-1",
		ClientSecret: "client-secret-1",
		Region:       "us",
		RedirectURI:  "http://127.0.0.1:8787/callback",
	})
	if err != nil {
		t.Fatalf("StartAuth: %v", err)
	}

	parsedAuth, err := url.Parse(startResp.AuthURL)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}
	emittedChallenge := parsedAuth.Query().Get("code_challenge")

	// Route through NetGuard HTTP client to verify full end-to-end compatibility.
	ng, err := security.NewNetGuard("", nil)
	if err != nil {
		t.Fatalf("NewNetGuard: %v", err)
	}
	defer ng.Close()
	ng.SyncEndpointRules("ep-gdrive-1", []string{srv.Listener.Addr().String()}, true)
	httpClient := ng.HTTPClient("ep-gdrive-1", 5*time.Second, nil)

	res, err := mgr.ExchangeCode(context.Background(), startResp.State, "auth-code-999", httpClient)
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}

	if res.EndpointID != "ep-gdrive-1" {
		t.Errorf("EndpointID = %q, want ep-gdrive-1", res.EndpointID)
	}
	if res.Kind != domain.ProviderGDrive {
		t.Errorf("Kind = %q, want gdrive", res.Kind)
	}
	if res.ClientID != "client-id-1" {
		t.Errorf("ClientID = %q, want client-id-1", res.ClientID)
	}
	if res.Region != "us" {
		t.Errorf("Region = %q, want us", res.Region)
	}
	if res.Credentials.AccessToken != "tok-access-xyz" {
		t.Errorf("AccessToken = %q, want tok-access-xyz", res.Credentials.AccessToken)
	}
	if res.Credentials.RefreshToken != "tok-refresh-abc" {
		t.Errorf("RefreshToken = %q, want tok-refresh-abc", res.Credentials.RefreshToken)
	}
	if res.Credentials.ClientSecret != "client-secret-1" {
		t.Errorf("ClientSecret = %q, want client-secret-1", res.Credentials.ClientSecret)
	}
	wantExpiry := fixedNow.Add(3600 * time.Second).Unix()
	if res.Credentials.TokenExpiry != wantExpiry {
		t.Errorf("TokenExpiry = %d, want %d", res.Credentials.TokenExpiry, wantExpiry)
	}
	if res.TokenType != "Bearer" {
		t.Errorf("TokenType = %q, want Bearer", res.TokenType)
	}

	// Verify form fields posted to token endpoint, including PKCE S256 proof.
	if got := receivedForm.Get("grant_type"); got != "authorization_code" {
		t.Errorf("grant_type = %q, want authorization_code", got)
	}
	if got := receivedForm.Get("code"); got != "auth-code-999" {
		t.Errorf("code = %q, want auth-code-999", got)
	}
	if got := receivedForm.Get("redirect_uri"); got != "http://127.0.0.1:8787/callback" {
		t.Errorf("redirect_uri = %q", got)
	}
	if got := receivedForm.Get("client_id"); got != "client-id-1" {
		t.Errorf("client_id = %q", got)
	}
	if got := receivedForm.Get("client_secret"); got != "client-secret-1" {
		t.Errorf("client_secret = %q", got)
	}
	verifier := receivedForm.Get("code_verifier")
	if ComputePKCEChallenge(verifier) != emittedChallenge {
		t.Errorf("posted code_verifier does not hash to emitted code_challenge")
	}

	// Anti-replay: second call with the exact same state must fail without hitting token endpoint.
	if _, err := mgr.ExchangeCode(context.Background(), startResp.State, "auth-code-999", httpClient); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("second ExchangeCode err = %v, want ErrInvalidState", err)
	}
	if got := hitCount.Load(); got != 1 {
		t.Errorf("token endpoint hit count = %d, want 1", got)
	}
}

func TestExchangeCodeConcurrentAntiReplay(t *testing.T) {
	t.Parallel()

	var hitCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"tok-once"}`))
	}))
	defer srv.Close()

	mgr := NewManager(nil)
	startResp, err := mgr.StartAuth(StartRequest{
		EndpointID:  "ep-race",
		Kind:        domain.ProviderBox,
		ClientID:    "cid",
		RedirectURI: "http://127.0.0.1:8787/callback",
		Spec: &ProviderSpec{
			AuthURL:  srv.URL + "/auth",
			TokenURL: srv.URL + "/token",
		},
	})
	if err != nil {
		t.Fatalf("StartAuth: %v", err)
	}

	const workers = 16
	var successes atomic.Int32
	var wg sync.WaitGroup
	startGate := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startGate
			if _, err := mgr.ExchangeCode(context.Background(), startResp.State, "code-1", srv.Client()); err == nil {
				successes.Add(1)
			}
		}()
	}
	close(startGate)
	wg.Wait()

	if successes.Load() != 1 || hitCount.Load() != 1 {
		t.Fatalf("concurrent replay: successes=%d hitCount=%d, want 1 and 1", successes.Load(), hitCount.Load())
	}
}

func TestExchangeCodeTamperedStateRejected(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("token endpoint must not be called for tampered state")
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	vault := newTestVault(t)
	mgr := NewManager(vault)
	startResp, err := mgr.StartAuth(StartRequest{
		EndpointID:  "ep-1",
		Kind:        domain.ProviderDropbox,
		ClientID:    "cid",
		RedirectURI: "http://127.0.0.1:8787/callback",
		Spec: &ProviderSpec{
			AuthURL:  srv.URL + "/auth",
			TokenURL: srv.URL + "/token",
		},
	})
	if err != nil {
		t.Fatalf("StartAuth: %v", err)
	}

	nonce, sig, _ := strings.Cut(startResp.State, ".")
	badSig := strings.Repeat("0", len(sig))
	if badSig == sig {
		badSig = strings.Repeat("f", len(sig))
	}
	badFirst := "X"
	if nonce[:1] == badFirst { // one random nonce in 64 already starts with it
		badFirst = "Y"
	}

	cases := []struct {
		name  string
		state string
	}{
		{name: "empty state", state: ""},
		{name: "missing signature separator", state: nonce},
		{name: "empty signature", state: nonce + "."},
		{name: "tampered signature", state: nonce + "." + badSig},
		{name: "tampered nonce with original signature", state: badFirst + nonce[1:] + "." + sig},
		{name: "validly signed unknown nonce", state: "unknown-nonce." + vault.SignPlan(stateSignPayload("unknown-nonce"))},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := mgr.ExchangeCode(context.Background(), tc.state, "code-1", srv.Client())
			if !errors.Is(err, ErrInvalidState) {
				t.Errorf("state %q: err = %v, want ErrInvalidState", tc.state, err)
			}
		})
	}

	// Ensure tampered attempts did NOT consume the legitimate pending session.
	mgr.mu.Lock()
	_, stillPresent := mgr.sessions[nonce]
	mgr.mu.Unlock()
	if !stillPresent {
		t.Fatal("tampered attempts should not delete legitimate pending session")
	}
}

func TestExchangeCodeExpiredStateRejectedAndAutoEvicted(t *testing.T) {
	t.Parallel()

	current := time.Date(2026, 11, 26, 21, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("token endpoint must not be called for expired state")
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	mgr := NewManager(newTestVault(t))
	mgr.now = func() time.Time { return current }

	first, err := mgr.StartAuth(StartRequest{
		EndpointID:  "ep-exp-1",
		Kind:        domain.ProviderYaDisk,
		ClientID:    "cid",
		RedirectURI: "http://127.0.0.1:8787/callback",
		Spec: &ProviderSpec{
			AuthURL:  srv.URL + "/auth",
			TokenURL: srv.URL + "/token",
		},
	})
	if err != nil {
		t.Fatalf("StartAuth first: %v", err)
	}

	// Advance past the 5-minute TTL.
	current = current.Add(DefaultSessionTTL + time.Second)

	// Direct ExchangeCode on expired state returns ErrStateExpired and removes the session.
	if _, err := mgr.ExchangeCode(context.Background(), first.State, "code-1", srv.Client()); !errors.Is(err, ErrStateExpired) {
		t.Fatalf("expired ExchangeCode err = %v, want ErrStateExpired", err)
	}

	// Second attempt after expiration was consumed returns ErrInvalidState.
	if _, err := mgr.ExchangeCode(context.Background(), first.State, "code-1", srv.Client()); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("post-expiry replay err = %v, want ErrInvalidState", err)
	}

	// Auto-eviction on subsequent StartAuth cleans up expired sessions.
	_, err = mgr.StartAuth(StartRequest{
		EndpointID:  "ep-exp-2",
		Kind:        domain.ProviderYaDisk,
		ClientID:    "cid",
		RedirectURI: "http://127.0.0.1:8787/callback",
	})
	if err != nil {
		t.Fatalf("StartAuth second: %v", err)
	}
	current = current.Add(DefaultSessionTTL + time.Second)
	_, err = mgr.StartAuth(StartRequest{
		EndpointID:  "ep-fresh",
		Kind:        domain.ProviderYaDisk,
		ClientID:    "cid",
		RedirectURI: "http://127.0.0.1:8787/callback",
	})
	if err != nil {
		t.Fatalf("StartAuth fresh: %v", err)
	}

	mgr.mu.Lock()
	remaining := len(mgr.sessions)
	mgr.mu.Unlock()
	if remaining != 1 {
		t.Errorf("sessions count after eviction = %d, want 1", remaining)
	}
}

func TestExchangeCodeTokenEndpointErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		statusCode int
		body       string
		wantSubstr string
	}{
		{
			name:       "400 json oauth error",
			statusCode: http.StatusBadRequest,
			body:       `{"error":"invalid_grant","error_description":"code has expired"}`,
			wantSubstr: "invalid_grant: code has expired",
		},
		{
			name:       "401 json error without description",
			statusCode: http.StatusUnauthorized,
			body:       `{"error":"invalid_client"}`,
			wantSubstr: "invalid_client",
		},
		{
			name:       "502 non-json gateway error",
			statusCode: http.StatusBadGateway,
			body:       `<html>Bad Gateway</html>`,
			wantSubstr: "HTTP 502",
		},
		{
			name:       "200 invalid json",
			statusCode: http.StatusOK,
			body:       `not-json`,
			wantSubstr: "decode token response",
		},
		{
			name:       "200 embedded oauth error (pCloud style)",
			statusCode: http.StatusOK,
			body:       `{"error":"Log in failed."}`,
			wantSubstr: "Log in failed.",
		},
		{
			name:       "200 missing access_token",
			statusCode: http.StatusOK,
			body:       `{"token_type":"Bearer"}`,
			wantSubstr: "missing access_token",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.statusCode)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer srv.Close()

			mgr := NewManager(nil)
			startResp, err := mgr.StartAuth(StartRequest{
				EndpointID:  "ep-err",
				Kind:        domain.ProviderOneDrive,
				ClientID:    "cid",
				RedirectURI: "http://127.0.0.1:8787/callback",
				Spec: &ProviderSpec{
					AuthURL:  srv.URL + "/auth",
					TokenURL: srv.URL + "/token",
				},
			})
			if err != nil {
				t.Fatalf("StartAuth: %v", err)
			}

			_, err = mgr.ExchangeCode(context.Background(), startResp.State, "code-1", srv.Client())
			if !errors.Is(err, ErrTokenExchange) {
				t.Fatalf("err = %v, want ErrTokenExchange", err)
			}
			if !strings.Contains(err.Error(), tt.wantSubstr) {
				t.Errorf("err = %q, want substring %q", err.Error(), tt.wantSubstr)
			}
		})
	}
}

func TestValidationAndEdgeCases(t *testing.T) {
	t.Parallel()

	mgr := NewManager(nil)

	// Unsupported provider.
	if _, err := mgr.StartAuth(StartRequest{
		Kind:        domain.ProviderLocal,
		ClientID:    "cid",
		RedirectURI: "http://127.0.0.1:8787/cb",
	}); !errors.Is(err, ErrUnsupportedProvider) {
		t.Errorf("unsupported provider err = %v, want ErrUnsupportedProvider", err)
	}

	// Missing client_id.
	if _, err := mgr.StartAuth(StartRequest{
		Kind:        domain.ProviderGDrive,
		RedirectURI: "http://127.0.0.1:8787/cb",
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("missing client_id err = %v, want ErrInvalidInput", err)
	}

	// Invalid redirect_uri schemes.
	for _, badURI := range []string{"", "javascript:alert(1)", "ftp://127.0.0.1/cb", "http://"} {
		if _, err := mgr.StartAuth(StartRequest{
			Kind:        domain.ProviderGDrive,
			ClientID:    "cid",
			RedirectURI: badURI,
		}); !errors.Is(err, domain.ErrInvalidInput) {
			t.Errorf("bad redirect_uri %q err = %v, want ErrInvalidInput", badURI, err)
		}
	}

	// Locked vault signer rejects StartAuth cleanly.
	lockedVault := newTestVault(t)
	lockedVault.Lock()
	lockedMgr := NewManager(lockedVault)
	if _, err := lockedMgr.StartAuth(StartRequest{
		Kind:        domain.ProviderGDrive,
		ClientID:    "cid",
		RedirectURI: "http://127.0.0.1:8787/cb",
	}); !errors.Is(err, domain.ErrVaultLocked) {
		t.Errorf("locked vault StartAuth err = %v, want ErrVaultLocked", err)
	}

	// SetProviderSpec validation errors.
	if err := mgr.SetProviderSpec(ProviderSpec{AuthURL: "https://a.test", TokenURL: "https://t.test"}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("empty kind err = %v, want ErrInvalidInput", err)
	}
	if err := mgr.SetProviderSpec(ProviderSpec{Kind: domain.ProviderGDrive, AuthURL: "ftp://bad", TokenURL: "https://t.test"}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("bad auth_url err = %v, want ErrInvalidInput", err)
	}
	if err := mgr.SetProviderSpec(ProviderSpec{Kind: domain.ProviderGDrive, AuthURL: "https://a.test", TokenURL: "://bad"}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("bad token_url err = %v, want ErrInvalidInput", err)
	}

	// ExchangeCode validation errors (nil ctx, nil httpClient, empty code).
	var nilCtx context.Context
	if _, err := mgr.ExchangeCode(nilCtx, "st", "cd", &http.Client{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("nil ctx err = %v, want ErrInvalidInput", err)
	}
	if _, err := mgr.ExchangeCode(context.Background(), "st", "cd", nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("nil httpClient err = %v, want ErrInvalidInput", err)
	}
	if _, err := mgr.ExchangeCode(context.Background(), "st", "", &http.Client{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("empty code err = %v, want ErrInvalidInput", err)
	}

	// Custom scopes override default scopes.
	resp, err := mgr.StartAuth(StartRequest{
		Kind:        domain.ProviderGDrive,
		ClientID:    "cid",
		RedirectURI: "http://127.0.0.1:8787/cb",
		Scopes:      []string{"https://www.googleapis.com/auth/drive.file", "  "},
	})
	if err != nil {
		t.Fatalf("StartAuth custom scopes: %v", err)
	}
	u, _ := url.Parse(resp.AuthURL)
	if got := u.Query().Get("scope"); got != "https://www.googleapis.com/auth/drive.file" {
		t.Errorf("custom scope = %q", got)
	}

	// NetGuard block propagates both ErrTokenExchange and domain.ErrNetGuardBlocked.
	ng, err := security.NewNetGuard("", nil)
	if err != nil {
		t.Fatalf("NewNetGuard: %v", err)
	}
	defer ng.Close()
	blockedStart, err := mgr.StartAuth(StartRequest{
		EndpointID:  "ep-blocked",
		Kind:        domain.ProviderPCloud,
		ClientID:    "cid",
		RedirectURI: "http://127.0.0.1:8787/cb",
	})
	if err != nil {
		t.Fatalf("StartAuth blocked: %v", err)
	}
	_, err = mgr.ExchangeCode(context.Background(), blockedStart.State, "code-1", ng.HTTPClient("ep-blocked", 2*time.Second, nil))
	if !errors.Is(err, ErrTokenExchange) || !errors.Is(err, domain.ErrNetGuardBlocked) {
		t.Errorf("NetGuard blocked err = %v, want both ErrTokenExchange and ErrNetGuardBlocked", err)
	}

	// Zero-value Manager works safely without panic.
	var zeroMgr Manager
	if len(zeroMgr.SupportedKinds()) != 7 {
		t.Errorf("zero-value Manager SupportedKinds len = %d, want 7", len(zeroMgr.SupportedKinds()))
	}
}

func TestPeekSessionValidExpiredAndInvalid(t *testing.T) {
	t.Parallel()

	current := time.Date(2026, 11, 26, 21, 0, 0, 0, time.UTC)
	vault := newTestVault(t)
	mgr := NewManager(vault)
	mgr.now = func() time.Time { return current }

	resp, err := mgr.StartAuth(StartRequest{
		EndpointID:  "ep-pcloud-us",
		Kind:        domain.ProviderPCloud,
		ClientID:    "cid-pcloud",
		Region:      "us",
		RedirectURI: "http://127.0.0.1:8787/oauth/callback",
	})
	if err != nil {
		t.Fatalf("StartAuth: %v", err)
	}

	epID, kind, tokenURL, err := mgr.PeekSession(resp.State)
	if err != nil {
		t.Fatalf("PeekSession valid err = %v", err)
	}
	if epID != "ep-pcloud-us" || kind != domain.ProviderPCloud || tokenURL != pCloudUSTokenURL {
		t.Fatalf("PeekSession = (%q, %q, %q), want (ep-pcloud-us, pcloud, %s)", epID, kind, tokenURL, pCloudUSTokenURL)
	}

	// PeekSession must not consume the session.
	if _, _, _, err := mgr.PeekSession(resp.State); err != nil {
		t.Fatalf("second PeekSession err = %v", err)
	}

	// Empty, malformed, tampered, and unknown signed states return ErrInvalidState.
	nonce, sig, _ := strings.Cut(resp.State, ".")
	for _, bad := range []string{
		"",
		nonce,
		nonce + ".",
		nonce + "." + strings.Repeat("0", len(sig)),
		"unknown." + vault.SignPlan(stateSignPayload("unknown")),
	} {
		if _, _, _, err := mgr.PeekSession(bad); !errors.Is(err, ErrInvalidState) {
			t.Errorf("PeekSession(%q) err = %v, want ErrInvalidState", bad, err)
		}
	}

	// Expired state distinguishes ErrStateExpired from ErrInvalidState.
	current = current.Add(DefaultSessionTTL + time.Second)
	if _, _, _, err := mgr.PeekSession(resp.State); !errors.Is(err, ErrStateExpired) {
		t.Fatalf("PeekSession(expired) err = %v, want ErrStateExpired", err)
	}
}

func TestExchangeCodeCapsHugeExpiresIn(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 11, 26, 21, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "tok-huge-exp",
			"expires_in":   math.MaxInt64,
		})
	}))
	defer srv.Close()

	mgr := NewManager(nil)
	mgr.now = func() time.Time { return fixedNow }

	startResp, err := mgr.StartAuth(StartRequest{
		Kind:        domain.ProviderPCloud,
		ClientID:    "cid-huge",
		Region:      "eu",
		RedirectURI: "http://127.0.0.1:8787/oauth/callback",
		Spec: &ProviderSpec{
			AuthURL:  srv.URL + "/auth",
			TokenURL: srv.URL + "/token",
		},
	})
	if err != nil {
		t.Fatalf("StartAuth: %v", err)
	}

	res, err := mgr.ExchangeCode(context.Background(), startResp.State, "code-1", srv.Client())
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	wantExpiry := fixedNow.Add(time.Duration(maxExpiresInSec) * time.Second).Unix()
	if res.Credentials.TokenExpiry != wantExpiry {
		t.Fatalf("TokenExpiry = %d, want capped %d", res.Credentials.TokenExpiry, wantExpiry)
	}
	if res.ClientID != "cid-huge" || res.Region != "eu" {
		t.Fatalf("ClientID=%q Region=%q, want cid-huge / eu", res.ClientID, res.Region)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestExchangeCodeSanitizesTransportErrorURL(t *testing.T) {
	t.Parallel()

	sentinelErr := errors.New("dial tcp timeout")
	mgr := NewManager(nil)

	t.Run("direct query token on tokenURL scrubbed", func(t *testing.T) {
		startResp, err := mgr.StartAuth(StartRequest{
			Kind:        domain.ProviderGDrive,
			ClientID:    "cid-scrub",
			RedirectURI: "http://127.0.0.1:8787/oauth/callback",
			Spec: &ProviderSpec{
				AuthURL:  "https://auth.example.com/authorize",
				TokenURL: "https://token.example.com/oauth2/token?client_secret=SUPER_SECRET_QS&code=LEAKED_CODE",
			},
		})
		if err != nil {
			t.Fatalf("StartAuth: %v", err)
		}

		client := &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return nil, sentinelErr
			}),
		}

		_, err = mgr.ExchangeCode(context.Background(), startResp.State, "auth-code-1", client)
		if !errors.Is(err, ErrTokenExchange) || !errors.Is(err, sentinelErr) {
			t.Fatalf("err = %v, want ErrTokenExchange wrapping sentinelErr", err)
		}
		if strings.Contains(err.Error(), "SUPER_SECRET_QS") || strings.Contains(err.Error(), "LEAKED_CODE") {
			t.Fatalf("ExchangeCode transport error leaked query secrets: %q", err.Error())
		}
	})

	t.Run("nested url.Error query token scrubbed when outer URL clean", func(t *testing.T) {
		startResp, err := mgr.StartAuth(StartRequest{
			Kind:        domain.ProviderGDrive,
			ClientID:    "cid-scrub-nested",
			RedirectURI: "http://127.0.0.1:8787/oauth/callback",
			Spec: &ProviderSpec{
				AuthURL:  "https://auth.example.com/authorize",
				TokenURL: "https://token.example.com/oauth2/token",
			},
		})
		if err != nil {
			t.Fatalf("StartAuth: %v", err)
		}

		client := &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return nil, &url.Error{
					Op:  "Get",
					URL: "https://idp.example.com/bounce?access_token=NESTED_OAUTH_SECRET",
					Err: sentinelErr,
				}
			}),
		}

		_, err = mgr.ExchangeCode(context.Background(), startResp.State, "auth-code-2", client)
		if !errors.Is(err, ErrTokenExchange) || !errors.Is(err, sentinelErr) {
			t.Fatalf("err = %v, want ErrTokenExchange wrapping sentinelErr", err)
		}
		if strings.Contains(err.Error(), "NESTED_OAUTH_SECRET") || strings.Contains(err.Error(), "access_token=") {
			t.Fatalf("ExchangeCode nested transport error leaked secret: %q", err.Error())
		}
	})
}
