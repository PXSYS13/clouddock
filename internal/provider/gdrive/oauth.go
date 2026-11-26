package gdrive

import (
	"context"
	"encoding/json"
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

const tokenRefreshSkew = 30 * time.Second

type tokenManager struct {
	mu           sync.Mutex
	client       *http.Client
	tokenURL     string
	clientID     string
	clientSecret string
	accessToken  string
	refreshToken string
	expiry       time.Time
	now          func() time.Time
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
	TokenType    string `json:"token_type"`
	Error        string `json:"error"`
	ErrorDesc    string `json:"error_description"`
}

func newTokenManager(client *http.Client, tokenURL, clientID string, creds domain.EndpointCredentials) *tokenManager {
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
		now:          time.Now,
	}
}

func (m *tokenManager) Token(ctx context.Context) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.accessToken != "" && !m.isExpiredLocked() {
		return m.accessToken, nil
	}
	if m.refreshToken == "" {
		if m.accessToken != "" {
			return m.accessToken, nil
		}
		return "", errors.New("gdrive oauth: missing access token and refresh token")
	}
	return m.refreshLocked(ctx)
}

func (m *tokenManager) ForceRefresh(ctx context.Context, failedToken string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	// If another goroutine already refreshed the token, reuse the new one.
	if m.accessToken != "" && m.accessToken != failedToken && !m.isExpiredLocked() {
		return m.accessToken, nil
	}
	if m.refreshToken == "" {
		return "", errors.New("gdrive oauth: cannot refresh token without refresh_token")
	}
	return m.refreshLocked(ctx)
}

func (m *tokenManager) isExpiredLocked() bool {
	if m.expiry.IsZero() {
		return false
	}
	return !m.now().Add(tokenRefreshSkew).Before(m.expiry)
}

func (m *tokenManager) refreshLocked(ctx context.Context) (string, error) {
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", m.refreshToken)
	if m.clientID != "" {
		form.Set("client_id", m.clientID)
	}
	if m.clientSecret != "" {
		form.Set("client_secret", m.clientSecret)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("gdrive oauth: build refresh request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := m.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("gdrive oauth: refresh request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", fmt.Errorf("gdrive oauth: read refresh response: %w", err)
	}

	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return "", fmt.Errorf("gdrive oauth: decode refresh response (status %d): %w", resp.StatusCode, err)
	}
	if resp.StatusCode != http.StatusOK {
		msg := tr.Error
		if tr.ErrorDesc != "" {
			msg = msg + ": " + tr.ErrorDesc
		}
		if msg == "" {
			msg = resp.Status
		}
		return "", fmt.Errorf("gdrive oauth: refresh failed (%d): %s", resp.StatusCode, msg)
	}
	if tr.AccessToken == "" {
		return "", errors.New("gdrive oauth: refresh response contained empty access_token")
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
