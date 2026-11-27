package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
)

const (
	// DefaultSessionTTL is the lifetime of a pending OAuth authorization state.
	DefaultSessionTTL = 5 * time.Minute

	pkceVerifierBytes     = 32
	stateNonceBytes       = 32
	maxPendingSessions    = 256
	maxTokenResponseBytes = 64 << 10 // 64 KiB
	maxExpiresInSec       = 10 * 365 * 24 * 3600

	pCloudEUTokenURL = "https://eapi.pcloud.com/oauth2_token"
	pCloudUSTokenURL = "https://api.pcloud.com/oauth2_token"
)

var (
	ErrUnsupportedProvider = errors.New("oauth: unsupported provider")
	ErrInvalidState        = errors.New("oauth: state is invalid or already used")
	ErrStateExpired        = errors.New("oauth: state has expired")
	ErrTokenExchange       = errors.New("oauth: token exchange failed")
)

// StateSigner signs and verifies OAuth anti-CSRF state tokens.
// *security.Vault satisfies this interface directly.
type StateSigner interface {
	SignPlan(payload []byte) string
	VerifyPlan(payload []byte, sigHex string) bool
}

// ProviderSpec defines OAuth2 authorization/token endpoints and default parameters.
type ProviderSpec struct {
	Kind        domain.ProviderKind `json:"kind"`
	AuthURL     string              `json:"auth_url"`
	TokenURL    string              `json:"token_url"`
	Scopes      []string            `json:"scopes,omitempty"`
	ExtraParams map[string]string   `json:"extra_params,omitempty"`
}

// StartRequest configures a new OAuth2 Authorization Code + PKCE S256 flow.
type StartRequest struct {
	EndpointID   string              `json:"endpoint_id,omitempty"`
	Kind         domain.ProviderKind `json:"kind"`
	ClientID     string              `json:"client_id"`
	ClientSecret string              `json:"client_secret,omitempty"`
	RedirectURI  string              `json:"redirect_uri"`
	Scopes       []string            `json:"scopes,omitempty"`
	Region       string              `json:"region,omitempty"`
	Spec         *ProviderSpec       `json:"-"`
}

// StartResponse contains the generated browser authorization URL and state token.
type StartResponse struct {
	AuthURL   string    `json:"auth_url"`
	State     string    `json:"state"`
	ExpiresAt time.Time `json:"expires_at"`
}

// ExchangeResult contains the credentials and endpoint metadata produced by ExchangeCode.
type ExchangeResult struct {
	EndpointID  string                     `json:"endpoint_id,omitempty"`
	Kind        domain.ProviderKind        `json:"kind"`
	ClientID    string                     `json:"client_id,omitempty"`
	Region      string                     `json:"region,omitempty"`
	Credentials domain.EndpointCredentials `json:"credentials"`
	TokenType   string                     `json:"token_type,omitempty"`
	Scope       string                     `json:"scope,omitempty"`
}

type pendingSession struct {
	state        string
	nonce        string
	endpointID   string
	kind         domain.ProviderKind
	clientID     string
	clientSecret string
	region       string
	redirectURI  string
	tokenURL     string
	codeVerifier string
	createdAt    time.Time
	expiresAt    time.Time
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
	TokenType    string `json:"token_type"`
	Scope        string `json:"scope"`
	Error        string `json:"error"`
	ErrorDesc    string `json:"error_description"`
}

// Manager coordinates OAuth2 Authorization Code + PKCE S256 loopback flows,
// enforcing single-use state tokens, TTL expiration, and optional HMAC signing.
type Manager struct {
	mu       sync.Mutex
	signer   StateSigner
	specs    map[domain.ProviderKind]ProviderSpec
	sessions map[string]*pendingSession
	ttl      time.Duration
	now      func() time.Time
}

// NewManager creates an OAuth Manager preloaded with all built-in cloud provider specs.
// If signer is non-nil, state tokens are HMAC-signed and verified via signer.
func NewManager(signer StateSigner) *Manager {
	return &Manager{
		signer:   signer,
		specs:    defaultProviderSpecs(),
		sessions: make(map[string]*pendingSession),
		ttl:      DefaultSessionTTL,
		now:      time.Now,
	}
}

// DefaultSpec returns a defensive copy of the built-in OAuth2 spec for kind.
func DefaultSpec(kind domain.ProviderKind) (ProviderSpec, bool) {
	specs := defaultProviderSpecs()
	spec, ok := specs[kind]
	if !ok {
		return ProviderSpec{}, false
	}
	return cloneSpec(spec), true
}

// SetProviderSpec registers or overrides the OAuth2 ProviderSpec for spec.Kind.
func (m *Manager) SetProviderSpec(spec ProviderSpec) error {
	if strings.TrimSpace(string(spec.Kind)) == "" {
		return fmt.Errorf("%w: provider kind must not be empty", domain.ErrInvalidInput)
	}
	if err := validateHTTPURL(spec.AuthURL); err != nil {
		return fmt.Errorf("%w: invalid auth_url: %v", domain.ErrInvalidInput, err)
	}
	if err := validateHTTPURL(spec.TokenURL); err != nil {
		return fmt.Errorf("%w: invalid token_url: %v", domain.ErrInvalidInput, err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureInitLocked()
	m.specs[spec.Kind] = cloneSpec(spec)
	return nil
}

// GetProviderSpec returns a defensive copy of the active ProviderSpec for kind.
func (m *Manager) GetProviderSpec(kind domain.ProviderKind) (ProviderSpec, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureInitLocked()
	spec, ok := m.specs[kind]
	if !ok {
		return ProviderSpec{}, false
	}
	return cloneSpec(spec), true
}

// SupportedKinds returns a sorted slice of all provider kinds configured on this manager.
func (m *Manager) SupportedKinds() []domain.ProviderKind {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureInitLocked()

	kinds := make([]domain.ProviderKind, 0, len(m.specs))
	for k := range m.specs {
		kinds = append(kinds, k)
	}
	slices.Sort(kinds)
	return kinds
}

// StartAuth initiates an Authorization Code + PKCE S256 session, stores pending state
// with a 5-minute TTL, and returns the browser authorization URL.
func (m *Manager) StartAuth(req StartRequest) (StartResponse, error) {
	clientID := strings.TrimSpace(req.ClientID)
	if clientID == "" {
		return StartResponse{}, fmt.Errorf("%w: client_id is required", domain.ErrInvalidInput)
	}
	redirectURI := strings.TrimSpace(req.RedirectURI)
	if err := validateHTTPURL(redirectURI); err != nil {
		return StartResponse{}, fmt.Errorf("%w: invalid redirect_uri: %v", domain.ErrInvalidInput, err)
	}

	m.mu.Lock()
	m.ensureInitLocked()
	baseSpec, hasBase := m.specs[req.Kind]
	if hasBase {
		baseSpec = cloneSpec(baseSpec)
	}
	m.mu.Unlock()

	spec, err := resolveSpec(req, baseSpec, hasBase)
	if err != nil {
		return StartResponse{}, err
	}

	codeVerifier, codeChallenge, err := GeneratePKCE()
	if err != nil {
		return StartResponse{}, fmt.Errorf("oauth: generate PKCE: %w", err)
	}

	nonce, err := randomBase64URL(stateNonceBytes)
	if err != nil {
		return StartResponse{}, fmt.Errorf("oauth: generate state nonce: %w", err)
	}

	state := nonce
	if m.signer != nil {
		sig := m.signer.SignPlan(stateSignPayload(nonce))
		if sig == "" {
			return StartResponse{}, fmt.Errorf("oauth: sign state: %w", domain.ErrVaultLocked)
		}
		state = nonce + "." + sig
	}

	authURL, err := buildAuthURL(spec, clientID, redirectURI, state, codeChallenge, req.Scopes)
	if err != nil {
		return StartResponse{}, err
	}

	now := m.nowTime().UTC()
	expiresAt := now.Add(m.sessionTTL())

	sess := &pendingSession{
		state:        state,
		nonce:        nonce,
		endpointID:   strings.TrimSpace(req.EndpointID),
		kind:         req.Kind,
		clientID:     clientID,
		clientSecret: strings.TrimSpace(req.ClientSecret),
		region:       strings.TrimSpace(req.Region),
		redirectURI:  redirectURI,
		tokenURL:     spec.TokenURL,
		codeVerifier: codeVerifier,
		createdAt:    now,
		expiresAt:    expiresAt,
	}

	m.mu.Lock()
	m.ensureInitLocked()
	m.evictExpiredLocked(now)
	if len(m.sessions) >= maxPendingSessions {
		m.mu.Unlock()
		return StartResponse{}, fmt.Errorf("%w: too many pending OAuth sessions", domain.ErrInvalidInput)
	}
	m.sessions[nonce] = sess
	m.mu.Unlock()

	return StartResponse{
		AuthURL:   authURL,
		State:     state,
		ExpiresAt: expiresAt,
	}, nil
}

func (m *Manager) verifyStateSignature(state string) error {
	if m.signer == nil {
		return nil
	}
	nonce, sigHex, ok := strings.Cut(state, ".")
	if !ok || nonce == "" || sigHex == "" {
		return fmt.Errorf("%w: malformed signed state", ErrInvalidState)
	}
	if !m.signer.VerifyPlan(stateSignPayload(nonce), sigHex) {
		return fmt.Errorf("%w: state signature mismatch", ErrInvalidState)
	}
	return nil
}

// PeekSession inspects a pending OAuth session by state in constant time without consuming it.
// Used by callers to select the matching NetGuard endpoint/scope before calling ExchangeCode.
func (m *Manager) PeekSession(state string) (endpointID string, kind domain.ProviderKind, tokenURL string, err error) {
	state = strings.TrimSpace(state)
	if state == "" {
		return "", "", "", fmt.Errorf("%w: missing state", ErrInvalidState)
	}
	if err := m.verifyStateSignature(state); err != nil {
		return "", "", "", err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureInitLocked()

	now := m.nowTime().UTC()
	stateBytes := []byte(state)
	var matched *pendingSession
	for _, sess := range m.sessions {
		if subtle.ConstantTimeCompare([]byte(sess.state), stateBytes) == 1 {
			matched = sess
		}
	}
	if matched == nil {
		return "", "", "", ErrInvalidState
	}
	if !now.Before(matched.expiresAt) {
		return "", "", "", fmt.Errorf("%w: expired at %s", ErrStateExpired, matched.expiresAt.Format(time.RFC3339))
	}
	return matched.endpointID, matched.kind, matched.tokenURL, nil
}

// ExchangeCode validates state in constant time, atomically consumes the pending session
// (single-use anti-replay), checks TTL expiry, and exchanges the authorization code for
// tokens strictly via the caller-supplied httpClient (which must come from NetGuard).
func (m *Manager) ExchangeCode(ctx context.Context, state, code string, httpClient *http.Client) (ExchangeResult, error) {
	if ctx == nil {
		return ExchangeResult{}, fmt.Errorf("%w: context is required", domain.ErrInvalidInput)
	}
	if httpClient == nil {
		return ExchangeResult{}, fmt.Errorf("%w: http client is required", domain.ErrInvalidInput)
	}
	state = strings.TrimSpace(state)
	if state == "" {
		return ExchangeResult{}, fmt.Errorf("%w: missing state", ErrInvalidState)
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return ExchangeResult{}, fmt.Errorf("%w: missing authorization code", domain.ErrInvalidInput)
	}

	if err := m.verifyStateSignature(state); err != nil {
		return ExchangeResult{}, err
	}

	now := m.nowTime().UTC()
	sess, err := m.consumeSession(state, now)
	if err != nil {
		return ExchangeResult{}, err
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", sess.redirectURI)
	form.Set("client_id", sess.clientID)
	if sess.clientSecret != "" {
		form.Set("client_secret", sess.clientSecret)
	}
	form.Set("code_verifier", sess.codeVerifier)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sess.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return ExchangeResult{}, fmt.Errorf("%w: build token request: %w", ErrTokenExchange, provider.SanitizeURLError(err))
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return ExchangeResult{}, fmt.Errorf("%w: request failed: %w", ErrTokenExchange, provider.SanitizeURLError(err))
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponseBytes))
	if err != nil {
		return ExchangeResult{}, fmt.Errorf("%w: read token response: %w", ErrTokenExchange, err)
	}

	var tr tokenResponse
	jsonErr := json.Unmarshal(body, &tr)

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		msg := resp.Status
		if jsonErr == nil {
			if formatted := formatOAuthError(tr.Error, tr.ErrorDesc); formatted != "" {
				msg = formatted
			}
		}
		return ExchangeResult{}, fmt.Errorf("%w: HTTP %d: %s", ErrTokenExchange, resp.StatusCode, msg)
	}
	if jsonErr != nil {
		return ExchangeResult{}, fmt.Errorf("%w: decode token response: %w", ErrTokenExchange, jsonErr)
	}
	if tr.Error != "" {
		return ExchangeResult{}, fmt.Errorf("%w: %s", ErrTokenExchange, formatOAuthError(tr.Error, tr.ErrorDesc))
	}
	if strings.TrimSpace(tr.AccessToken) == "" {
		return ExchangeResult{}, fmt.Errorf("%w: response missing access_token", ErrTokenExchange)
	}

	creds := domain.EndpointCredentials{
		AccessToken:  tr.AccessToken,
		RefreshToken: tr.RefreshToken,
		ClientSecret: sess.clientSecret,
	}
	if tr.ExpiresIn > 0 {
		expSec := min(tr.ExpiresIn, maxExpiresInSec)
		creds.TokenExpiry = m.nowTime().UTC().Add(time.Duration(expSec) * time.Second).Unix()
	}

	return ExchangeResult{
		EndpointID:  sess.endpointID,
		Kind:        sess.kind,
		ClientID:    sess.clientID,
		Region:      sess.region,
		Credentials: creds,
		TokenType:   tr.TokenType,
		Scope:       tr.Scope,
	}, nil
}

// GeneratePKCE generates a 32-byte CSPRNG RFC 7636 code_verifier (base64url without padding)
// and its corresponding S256 code_challenge = BASE64URL(SHA256(code_verifier)).
func GeneratePKCE() (verifier, challenge string, err error) {
	verifier, err = randomBase64URL(pkceVerifierBytes)
	if err != nil {
		return "", "", err
	}
	return verifier, ComputePKCEChallenge(verifier), nil
}

// ComputePKCEChallenge computes RFC 7636 S256 code_challenge = BASE64URL(SHA256(verifier)).
func ComputePKCEChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (m *Manager) consumeSession(state string, now time.Time) (*pendingSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureInitLocked()

	stateBytes := []byte(state)
	var matchedKey string
	var matched *pendingSession
	for k, sess := range m.sessions {
		if subtle.ConstantTimeCompare([]byte(sess.state), stateBytes) == 1 {
			matchedKey = k
			matched = sess
		}
	}
	if matched != nil {
		delete(m.sessions, matchedKey)
	}
	m.evictExpiredLocked(now)

	if matched == nil {
		return nil, ErrInvalidState
	}
	if !now.Before(matched.expiresAt) {
		return nil, fmt.Errorf("%w: expired at %s", ErrStateExpired, matched.expiresAt.Format(time.RFC3339))
	}
	return matched, nil
}

func (m *Manager) evictExpiredLocked(now time.Time) {
	for k, sess := range m.sessions {
		if !now.Before(sess.expiresAt) {
			delete(m.sessions, k)
		}
	}
}

func (m *Manager) ensureInitLocked() {
	if m.specs == nil {
		m.specs = defaultProviderSpecs()
	}
	if m.sessions == nil {
		m.sessions = make(map[string]*pendingSession)
	}
}

func (m *Manager) sessionTTL() time.Duration {
	if m.ttl > 0 {
		return m.ttl
	}
	return DefaultSessionTTL
}

func (m *Manager) nowTime() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

func defaultProviderSpecs() map[domain.ProviderKind]ProviderSpec {
	return map[domain.ProviderKind]ProviderSpec{
		domain.ProviderYaDisk: {
			Kind:     domain.ProviderYaDisk,
			AuthURL:  "https://oauth.yandex.ru/authorize",
			TokenURL: "https://oauth.yandex.ru/token",
		},
		domain.ProviderGDrive: {
			Kind:     domain.ProviderGDrive,
			AuthURL:  "https://accounts.google.com/o/oauth2/v2/auth",
			TokenURL: "https://oauth2.googleapis.com/token",
			Scopes:   []string{"https://www.googleapis.com/auth/drive"},
			ExtraParams: map[string]string{
				"access_type": "offline",
				"prompt":      "consent",
			},
		},
		domain.ProviderDropbox: {
			Kind:     domain.ProviderDropbox,
			AuthURL:  "https://www.dropbox.com/oauth2/authorize",
			TokenURL: "https://api.dropboxapi.com/oauth2/token",
			ExtraParams: map[string]string{
				"token_access_type": "offline",
			},
		},
		domain.ProviderOneDrive: {
			Kind:     domain.ProviderOneDrive,
			AuthURL:  "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
			TokenURL: "https://login.microsoftonline.com/common/oauth2/v2.0/token",
			Scopes:   []string{"Files.ReadWrite.All", "offline_access", "User.Read"},
		},
		domain.ProviderBox: {
			Kind:     domain.ProviderBox,
			AuthURL:  "https://account.box.com/api/oauth2/authorize",
			TokenURL: "https://api.box.com/oauth2/token",
		},
		domain.ProviderPCloud: {
			Kind:     domain.ProviderPCloud,
			AuthURL:  "https://my.pcloud.com/oauth2/authorize",
			TokenURL: pCloudEUTokenURL,
		},
		domain.ProviderHiDrive: {
			Kind:     domain.ProviderHiDrive,
			AuthURL:  "https://my.hidrive.com/client/authorize",
			TokenURL: "https://my.hidrive.com/oauth2/token",
			Scopes:   []string{"rw"},
		},
	}
}

func resolveSpec(req StartRequest, base ProviderSpec, hasBase bool) (ProviderSpec, error) {
	if !hasBase && req.Spec == nil {
		return ProviderSpec{}, fmt.Errorf("%w: %q", ErrUnsupportedProvider, req.Kind)
	}

	spec := base
	if req.Spec != nil {
		if strings.TrimSpace(req.Spec.AuthURL) != "" {
			spec.AuthURL = strings.TrimSpace(req.Spec.AuthURL)
		}
		if strings.TrimSpace(req.Spec.TokenURL) != "" {
			spec.TokenURL = strings.TrimSpace(req.Spec.TokenURL)
		}
		if len(req.Spec.Scopes) > 0 {
			spec.Scopes = slices.Clone(req.Spec.Scopes)
		}
		if req.Spec.ExtraParams != nil {
			spec.ExtraParams = cloneStringMap(req.Spec.ExtraParams)
		}
	}
	spec.Kind = req.Kind

	if req.Kind == domain.ProviderPCloud &&
		strings.EqualFold(strings.TrimSpace(req.Region), "us") &&
		spec.TokenURL == pCloudEUTokenURL {
		spec.TokenURL = pCloudUSTokenURL
	}

	if err := validateHTTPURL(spec.AuthURL); err != nil {
		return ProviderSpec{}, fmt.Errorf("%w: invalid auth_url: %v", domain.ErrInvalidInput, err)
	}
	if err := validateHTTPURL(spec.TokenURL); err != nil {
		return ProviderSpec{}, fmt.Errorf("%w: invalid token_url: %v", domain.ErrInvalidInput, err)
	}
	return spec, nil
}

func buildAuthURL(spec ProviderSpec, clientID, redirectURI, state, codeChallenge string, reqScopes []string) (string, error) {
	u, err := url.Parse(spec.AuthURL)
	if err != nil {
		return "", fmt.Errorf("%w: parse auth_url: %v", domain.ErrInvalidInput, err)
	}

	q := u.Query()
	for k, v := range spec.ExtraParams {
		if k != "" {
			q.Set(k, v)
		}
	}

	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("state", state)
	q.Set("code_challenge", codeChallenge)
	q.Set("code_challenge_method", "S256")

	scopes := spec.Scopes
	if len(reqScopes) > 0 {
		scopes = reqScopes
	}
	cleanedScopes := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			cleanedScopes = append(cleanedScopes, trimmed)
		}
	}
	if len(cleanedScopes) > 0 {
		q.Set("scope", strings.Join(cleanedScopes, " "))
	}

	u.RawQuery = q.Encode()
	return u.String(), nil
}

func randomBase64URL(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	defer clear(buf)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func stateSignPayload(nonce string) []byte {
	return []byte("clouddock:oauth:state:v1:" + nonce)
}

func validateHTTPURL(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return errors.New("empty URL")
	}
	u, err := url.Parse(s)
	if err != nil {
		return err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	if strings.TrimSpace(u.Host) == "" {
		return errors.New("missing host")
	}
	return nil
}

func formatOAuthError(errCode, errDesc string) string {
	errCode = strings.TrimSpace(errCode)
	errDesc = strings.TrimSpace(errDesc)
	switch {
	case errCode != "" && errDesc != "":
		return errCode + ": " + errDesc
	case errCode != "":
		return errCode
	default:
		return errDesc
	}
}

func cloneSpec(s ProviderSpec) ProviderSpec {
	cp := s
	if len(s.Scopes) > 0 {
		cp.Scopes = slices.Clone(s.Scopes)
	} else {
		cp.Scopes = nil
	}
	cp.ExtraParams = cloneStringMap(s.ExtraParams)
	return cp
}

func cloneStringMap(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}
