package gcs

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
)

const (
	gcsScope           = "https://www.googleapis.com/auth/devstorage.full_control"
	jwtBearerGrantType = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	jwtAssertionTTL    = time.Hour
	tokenRefreshSkew   = 60 * time.Second
	maxTokenRespBytes  = 64 << 10
)

type serviceAccountJSON struct {
	Type         string `json:"type"`
	ClientEmail  string `json:"client_email"`
	PrivateKey   string `json:"private_key"`
	PrivateKeyID string `json:"private_key_id"`
	TokenURI     string `json:"token_uri"`
}

type serviceAccountConfig struct {
	clientEmail  string
	privateKeyID string
	privateKey   *rsa.PrivateKey
	tokenURI     string
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
	TokenType    string `json:"token_type"`
	Error        string `json:"error"`
	ErrorDesc    string `json:"error_description"`
}

type tokenManager struct {
	mu           sync.Mutex
	client       *http.Client
	tokenURL     string
	clientID     string
	clientSecret string
	accessToken  string
	refreshToken string
	expiry       time.Time
	sa           *serviceAccountConfig
	now          func() time.Time
}

func parseServiceAccount(raw string) (*serviceAccountConfig, error) {
	var sa serviceAccountJSON
	if err := json.Unmarshal([]byte(raw), &sa); err != nil {
		return nil, fmt.Errorf("%w: invalid service account JSON: %v", domain.ErrInvalidInput, err)
	}
	sa.ClientEmail = strings.TrimSpace(sa.ClientEmail)
	sa.PrivateKey = strings.TrimSpace(sa.PrivateKey)
	sa.PrivateKeyID = strings.TrimSpace(sa.PrivateKeyID)
	sa.TokenURI = strings.TrimSpace(sa.TokenURI)

	if sa.ClientEmail == "" {
		return nil, fmt.Errorf("%w: service account client_email is required", domain.ErrInvalidInput)
	}
	if sa.PrivateKey == "" {
		return nil, fmt.Errorf("%w: service account private_key is required", domain.ErrInvalidInput)
	}

	rsaKey, err := parseRSAPrivateKeyPEM([]byte(sa.PrivateKey))
	if err != nil {
		return nil, fmt.Errorf("%w: parse service account private_key: %v", domain.ErrInvalidInput, err)
	}

	return &serviceAccountConfig{
		clientEmail:  sa.ClientEmail,
		privateKeyID: sa.PrivateKeyID,
		privateKey:   rsaKey,
		tokenURI:     sa.TokenURI,
	}, nil
}

func parseRSAPrivateKeyPEM(pemBytes []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}

	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rsaKey, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("PKCS#8 key is %T, want *rsa.PrivateKey", parsed)
		}
		return rsaKey, nil
	}

	if rsaKey, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return rsaKey, nil
	}

	return nil, errors.New("unsupported private key format (expected PKCS#8 or PKCS#1 RSA key)")
}

// SignServiceAccountJWT builds and signs a Google OAuth2 Service Account JWT assertion
// using pure-Go RS256 (RSASSA-PKCS1-v1_5 with SHA-256).
func SignServiceAccountJWT(clientEmail, privateKeyID string, key *rsa.PrivateKey, audience, scope string, now time.Time) (string, error) {
	if clientEmail == "" || key == nil || audience == "" || scope == "" {
		return "", fmt.Errorf("%w: incomplete JWT signing parameters", domain.ErrInvalidInput)
	}

	header := map[string]string{
		"alg": "RS256",
		"typ": "JWT",
	}
	if privateKeyID != "" {
		header["kid"] = privateKeyID
	}

	iat := now.UTC().Unix()
	exp := now.UTC().Add(jwtAssertionTTL).Unix()
	claims := map[string]any{
		"iss":   clientEmail,
		"scope": scope,
		"aud":   audience,
		"iat":   iat,
		"exp":   exp,
	}

	hdrJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("gcs jwt marshal header: %w", err)
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("gcs jwt marshal claims: %w", err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	digest := sha256.Sum256([]byte(signingInput))

	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("gcs jwt sign RS256: %w", err)
	}

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func newTokenManager(client *http.Client, tokenURL, clientID string, creds domain.EndpointCredentials, sa *serviceAccountConfig) *tokenManager {
	var exp time.Time
	if creds.TokenExpiry > 0 {
		exp = time.Unix(creds.TokenExpiry, 0).UTC()
	}
	return &tokenManager{
		client:       client,
		tokenURL:     tokenURL,
		clientID:     clientID,
		clientSecret: creds.ClientSecret,
		accessToken:  creds.AccessToken,
		refreshToken: creds.RefreshToken,
		expiry:       exp,
		sa:           sa,
		now:          time.Now,
	}
}

func (m *tokenManager) Token(ctx context.Context) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.accessToken != "" && !m.isExpiredLocked() {
		return m.accessToken, nil
	}
	if m.sa != nil {
		return m.exchangeServiceAccountLocked(ctx)
	}
	if m.refreshToken != "" {
		return m.refreshOAuthLocked(ctx)
	}
	if m.accessToken != "" {
		return m.accessToken, nil
	}
	return "", errors.New("gcs auth: missing credentials")
}

func (m *tokenManager) ForceRefresh(ctx context.Context, failedToken string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.accessToken != "" && m.accessToken != failedToken && !m.isExpiredLocked() {
		return m.accessToken, nil
	}
	if m.sa != nil {
		return m.exchangeServiceAccountLocked(ctx)
	}
	if m.refreshToken != "" {
		return m.refreshOAuthLocked(ctx)
	}
	return "", errors.New("gcs auth: cannot refresh token without service account or refresh_token")
}

func (m *tokenManager) isExpiredLocked() bool {
	if m.expiry.IsZero() {
		return false
	}
	return !m.now().UTC().Add(tokenRefreshSkew).Before(m.expiry)
}

func (m *tokenManager) exchangeServiceAccountLocked(ctx context.Context) (string, error) {
	assertion, err := SignServiceAccountJWT(
		m.sa.clientEmail,
		m.sa.privateKeyID,
		m.sa.privateKey,
		m.tokenURL,
		gcsScope,
		m.now(),
	)
	if err != nil {
		return "", err
	}

	form := url.Values{}
	form.Set("grant_type", jwtBearerGrantType)
	form.Set("assertion", assertion)
	return m.postTokenFormLocked(ctx, form)
}

func (m *tokenManager) refreshOAuthLocked(ctx context.Context) (string, error) {
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", m.refreshToken)
	if m.clientID != "" {
		form.Set("client_id", m.clientID)
	}
	if m.clientSecret != "" {
		form.Set("client_secret", m.clientSecret)
	}
	return m.postTokenFormLocked(ctx, form)
}

func (m *tokenManager) postTokenFormLocked(ctx context.Context, form url.Values) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("gcs auth: build token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := m.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("gcs auth: token request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenRespBytes))
	if err != nil {
		return "", fmt.Errorf("gcs auth: read token response: %w", err)
	}

	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return "", fmt.Errorf("gcs auth: decode token response (HTTP %d): %w", resp.StatusCode, err)
	}
	if resp.StatusCode != http.StatusOK {
		msg := tr.Error
		if tr.ErrorDesc != "" {
			msg = msg + ": " + tr.ErrorDesc
		}
		if msg == "" {
			msg = resp.Status
		}
		return "", fmt.Errorf("gcs auth: token exchange failed (HTTP %d): %s", resp.StatusCode, msg)
	}
	if tr.AccessToken == "" {
		return "", errors.New("gcs auth: token response contained empty access_token")
	}

	m.accessToken = tr.AccessToken
	if tr.RefreshToken != "" {
		m.refreshToken = tr.RefreshToken
	}
	if tr.ExpiresIn > 0 {
		m.expiry = m.now().UTC().Add(time.Duration(tr.ExpiresIn) * time.Second)
	} else {
		m.expiry = time.Time{}
	}
	return m.accessToken, nil
}
