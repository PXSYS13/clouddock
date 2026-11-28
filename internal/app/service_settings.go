package app

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/PXSYS13/clouddock/internal/api"
	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/oauth"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/google/uuid"
)

// --- Presets, Settings & OAuth2 PKCE ---

func (a *App) ListPresets(_ context.Context) []provider.Preset {
	return provider.BuiltinPresets()
}

func (a *App) GetSettings(_ context.Context) (api.AppSettingsResponse, error) {
	bwLimit := 0
	if a.bwLimiter != nil {
		bwLimit = a.bwLimiter.LimitKBps()
	}
	return api.AppSettingsResponse{
		BandwidthLimitKBps:      bwLimit,
		PreserveVersionsDefault: a.getPreserveVersionsDefault(),
	}, nil
}

func (a *App) UpdateSettings(ctx context.Context, req api.AppSettingsUpdateRequest) (api.AppSettingsResponse, error) {
	if req.BandwidthLimitKBps != nil && *req.BandwidthLimitKBps < 0 {
		return api.AppSettingsResponse{}, fmt.Errorf("%w: bandwidth_limit_kbps must be >= 0", domain.ErrInvalidInput)
	}

	if req.BandwidthLimitKBps != nil {
		if err := a.store.SetSetting(ctx, settingBandwidthLimitKBps, strconv.Itoa(*req.BandwidthLimitKBps)); err != nil {
			return api.AppSettingsResponse{}, err
		}
	}
	if req.PreserveVersionsDefault != nil {
		val := "false"
		if *req.PreserveVersionsDefault {
			val = "true"
		}
		if err := a.store.SetSetting(ctx, settingPreserveVersions, val); err != nil {
			return api.AppSettingsResponse{}, err
		}
	}

	if req.BandwidthLimitKBps != nil && a.bwLimiter != nil {
		a.bwLimiter.SetLimitKBps(*req.BandwidthLimitKBps)
	}
	if req.PreserveVersionsDefault != nil {
		a.settingsMu.Lock()
		a.preserveVersionsDefault = *req.PreserveVersionsDefault
		a.settingsMu.Unlock()
	}
	return a.GetSettings(ctx)
}

func (a *App) StartOAuth(ctx context.Context, kind domain.ProviderKind, req api.OAuthStartAPIRequest) (api.OAuthStartAPIResponse, error) {
	clientID := strings.TrimSpace(req.ClientID)
	clientSecret := strings.TrimSpace(req.ClientSecret)
	endpointID := strings.TrimSpace(req.EndpointID)
	region := strings.TrimSpace(req.Region)

	if endpointID != "" {
		ep, credsEnc, err := a.store.GetEndpoint(ctx, endpointID)
		if err != nil {
			return api.OAuthStartAPIResponse{}, err
		}
		if ep.Kind != kind {
			return api.OAuthStartAPIResponse{}, fmt.Errorf("%w: endpoint %s has kind %q, want %q", domain.ErrInvalidInput, endpointID, ep.Kind, kind)
		}
		if clientID == "" {
			clientID = strings.TrimSpace(ep.Config["client_id"])
		}
		if region == "" {
			region = strings.TrimSpace(ep.Config["region"])
		}
		if clientSecret == "" && len(credsEnc) > 0 {
			prev, decErr := a.vault.DecryptCredentials(ep.ID, credsEnc)
			if decErr != nil {
				return api.OAuthStartAPIResponse{}, fmt.Errorf("decrypt existing endpoint credentials: %w", decErr)
			}
			clientSecret = prev.ClientSecret
		}
	}

	redirectURI := strings.TrimSpace(req.RedirectURI)
	if redirectURI == "" {
		redirectURI = a.URL() + "/oauth/callback"
	} else if err := a.validateOAuthRedirectURI(redirectURI); err != nil {
		return api.OAuthStartAPIResponse{}, err
	}

	resp, err := a.oauthMgr.StartAuth(oauth.StartRequest{
		EndpointID:   endpointID,
		Kind:         kind,
		ClientID:     clientID,
		ClientSecret: clientSecret,
		RedirectURI:  redirectURI,
		Scopes:       req.Scopes,
		Region:       region,
	})
	if err != nil {
		return api.OAuthStartAPIResponse{}, err
	}

	return api.OAuthStartAPIResponse{
		AuthURL:     resp.AuthURL,
		State:       resp.State,
		RedirectURI: redirectURI,
		ExpiresAt:   resp.ExpiresAt,
	}, nil
}

func (a *App) CompleteOAuthCallback(ctx context.Context, state, code string) (api.OAuthCallbackResult, error) {
	epID, kind, tokenURL, err := a.oauthMgr.PeekSession(state)
	if err != nil {
		return api.OAuthCallbackResult{}, err
	}

	scopeID := epID
	ephemeralScope := ""
	if scopeID == "" {
		hp, allowLAN, err := parseTokenURLHostPort(tokenURL)
		if err != nil {
			return api.OAuthCallbackResult{}, err
		}
		ephemeralScope = "oauth-flow:" + uuid.NewString()
		scopeID = ephemeralScope
		a.netguard.SyncEndpointRules(ephemeralScope, []string{hp}, allowLAN)
		defer a.netguard.SyncEndpointRules(ephemeralScope, nil, false)
	}

	httpClient := a.netguard.HTTPClient(scopeID, 30*time.Second, nil)
	res, err := a.oauthMgr.ExchangeCode(ctx, state, code, httpClient)
	if err != nil {
		return api.OAuthCallbackResult{}, err
	}

	if res.EndpointID != "" {
		existing, existingCredsEnc, err := a.store.GetEndpoint(ctx, res.EndpointID)
		if err != nil {
			return api.OAuthCallbackResult{}, err
		}
		if existing.Kind != res.Kind {
			return api.OAuthCallbackResult{}, fmt.Errorf("%w: endpoint %s has kind %q, want %q", domain.ErrInvalidInput, existing.ID, existing.Kind, res.Kind)
		}
		var merged domain.EndpointCredentials
		if len(existingCredsEnc) > 0 {
			prev, decErr := a.vault.DecryptCredentials(existing.ID, existingCredsEnc)
			if decErr != nil {
				return api.OAuthCallbackResult{}, fmt.Errorf("decrypt existing endpoint credentials: %w", decErr)
			}
			merged = prev
		}
		mergeEndpointCredentials(&merged, res.Credentials)
		credsEnc, err := a.vault.EncryptCredentials(existing.ID, merged)
		if err != nil {
			return api.OAuthCallbackResult{}, err
		}
		existing.Config = cloneStringMap(existing.Config)
		if res.ClientID != "" {
			existing.Config["client_id"] = res.ClientID
		}
		if res.Region != "" {
			existing.Config["region"] = res.Region
		}
		existing.HasCredentials = true
		existing.Status = "ready"
		existing.LastError = ""
		existing.UpdatedAt = time.Now().UTC()
		if err := a.store.SaveEndpoint(ctx, existing, credsEnc); err != nil {
			return api.OAuthCallbackResult{}, err
		}
		return api.OAuthCallbackResult{
			EndpointID:      existing.ID,
			Kind:            res.Kind,
			HasRefreshToken: res.Credentials.RefreshToken != "",
		}, nil
	}

	cfg := map[string]string{}
	if res.ClientID != "" {
		cfg["client_id"] = res.ClientID
	}
	if res.Region != "" {
		cfg["region"] = res.Region
	}
	credsCopy := res.Credentials
	created, err := a.CreateEndpoint(ctx, api.EndpointUpsertRequest{
		Name:        fmt.Sprintf("%s (OAuth2)", kind),
		Kind:        res.Kind,
		Config:      cfg,
		Credentials: &credsCopy,
	})
	if err != nil {
		return api.OAuthCallbackResult{}, err
	}
	return api.OAuthCallbackResult{
		EndpointID:      created.ID,
		Kind:            res.Kind,
		HasRefreshToken: res.Credentials.RefreshToken != "",
	}, nil
}

func (a *App) getPreserveVersionsDefault() bool {
	a.settingsMu.RLock()
	defer a.settingsMu.RUnlock()
	return a.preserveVersionsDefault
}

func (a *App) validateOAuthRedirectURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: invalid redirect_uri", domain.ErrInvalidInput)
	}
	wantScheme := "http"
	if a.cfg.TLSCert != "" && a.cfg.TLSKey != "" {
		wantScheme = "https"
	}
	if !strings.EqualFold(u.Scheme, wantScheme) {
		return fmt.Errorf("%w: redirect_uri must use %s", domain.ErrInvalidInput, wantScheme)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%w: redirect_uri must not contain userinfo, query, or fragment", domain.ErrInvalidInput)
	}
	if u.RawPath != "" || u.Path != "/oauth/callback" {
		return fmt.Errorf("%w: redirect_uri path must be /oauth/callback", domain.ErrInvalidInput)
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return fmt.Errorf("%w: redirect_uri missing host", domain.ErrInvalidInput)
	}
	if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
		host = addr.Unmap().String()
	}

	_, boundPort, err := net.SplitHostPort(a.Addr())
	if err != nil || boundPort == "" || boundPort == "0" {
		return fmt.Errorf("%w: server listen port is not bound", domain.ErrInvalidInput)
	}
	reqPort := u.Port()
	if reqPort == "" {
		if wantScheme == "https" {
			reqPort = "443"
		} else {
			reqPort = "80"
		}
	}
	if reqPort != boundPort {
		return fmt.Errorf("%w: redirect_uri port %q must match bound port %q", domain.ErrInvalidInput, reqPort, boundPort)
	}

	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return nil
	}
	if a.cfg.LANMode {
		for _, allowed := range buildAllowedHosts(a.Addr(), true) {
			ah := allowed
			if h, _, splitErr := net.SplitHostPort(allowed); splitErr == nil {
				ah = h
			}
			ah = strings.ToLower(strings.Trim(strings.TrimSpace(ah), "[]"))
			if ah == "" || ah == "0.0.0.0" || ah == "::" {
				continue
			}
			if addr, parseErr := netip.ParseAddr(ah); parseErr == nil {
				ah = addr.Unmap().String()
			}
			if ah == host {
				return nil
			}
		}
	}
	return fmt.Errorf("%w: redirect_uri host must point to local CloudDock callback", domain.ErrInvalidInput)
}

func parseTokenURLHostPort(raw string) (hostPort string, allowLAN bool, err error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return "", false, fmt.Errorf("%w: invalid token URL", domain.ErrInvalidInput)
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	if host == "127.0.0.1" || host == "localhost" || host == "::1" {
		allowLAN = true
	}
	return net.JoinHostPort(host, port), allowLAN, nil
}
