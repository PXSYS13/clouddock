package swift

import (
	"bytes"
	"context"
	"crypto/md5" // #nosec G501 -- OpenStack Swift requires MD5 for ETag integrity validation
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
)

const (
	defaultMetaTimeout    = 60 * time.Second
	defaultChunkThreshold = 64 << 20         // 64 MiB
	maxChunkThreshold     = int64(256 << 20) // 256 MiB
	defaultChunkSize      = 16 << 20         // 16 MiB
	maxChunkSize          = int64(128 << 20) // 128 MiB
	defaultListLimit      = 1000
	maxErrorBodyBytes     = 64 << 10
	maxJSONBodyBytes      = 16 << 20
	cleanupTimeout        = 15 * time.Second
	dirMarkerContentType  = "application/directory"
	hiddenSegmentPrefix   = ".clouddock_segments"
)

var (
	_ provider.StorageProvider = (*Provider)(nil)
	_ provider.Factory         = New
)

// Provider implements provider.StorageProvider backed by the OpenStack Swift Object Storage API.
type Provider struct {
	id                 string
	authURL            string
	authScheme         string
	authVersion        string // "1", "3", or "token"
	container          string
	username           string
	password           string
	userDomain         string
	project            string
	region             string
	overrideStorageURL string
	rootPrefix         string
	chunkThreshold     int64
	chunkSize          int64
	listLimit          int
	allowedHosts       []string

	metaClient *http.Client
	ioClient   *http.Client
	nowFunc    func() time.Time

	authMu     sync.Mutex
	token      string
	storageURL string
}

type swiftListItem struct {
	Name         string `json:"name"`
	Subdir       string `json:"subdir"`
	Bytes        int64  `json:"bytes"`
	Hash         string `json:"hash"`
	ContentType  string `json:"content_type"`
	LastModified string `json:"last_modified"`
}

type sloManifestEntry struct {
	Path      string `json:"path"`
	ETag      string `json:"etag"`
	SizeBytes int64  `json:"size_bytes"`
}

type keystoneAuthRequest struct {
	Auth keystoneAuthBody `json:"auth"`
}

type keystoneAuthBody struct {
	Identity keystoneIdentity `json:"identity"`
	Scope    *keystoneScope   `json:"scope,omitempty"`
}

type keystoneIdentity struct {
	Methods  []string         `json:"methods"`
	Password keystonePassword `json:"password"`
}

type keystonePassword struct {
	User keystoneUser `json:"user"`
}

type keystoneUser struct {
	Name     string         `json:"name"`
	Domain   keystoneDomain `json:"domain"`
	Password string         `json:"password"`
}

type keystoneScope struct {
	Project keystoneProject `json:"project"`
}

type keystoneProject struct {
	Name   string         `json:"name"`
	Domain keystoneDomain `json:"domain"`
}

type keystoneDomain struct {
	Name string `json:"name"`
}

type keystoneTokenResponse struct {
	Token struct {
		Catalog []struct {
			Type      string `json:"type"`
			Name      string `json:"name"`
			Endpoints []struct {
				Interface string `json:"interface"`
				Region    string `json:"region"`
				RegionID  string `json:"region_id"`
				URL       string `json:"url"`
			} `json:"endpoints"`
		} `json:"catalog"`
	} `json:"token"`
}

// New constructs a pure-Go OpenStack Swift StorageProvider routed strictly through NetTransport.
func New(cfg provider.EndpointConfig, creds domain.EndpointCredentials, transport provider.NetTransport) (provider.StorageProvider, error) {
	if transport == nil {
		return nil, fmt.Errorf("%w: net transport is required", domain.ErrInvalidInput)
	}

	container := strings.TrimSpace(cfgVal(cfg.Config, "container"))
	if err := validateContainerName(container); err != nil {
		return nil, err
	}

	rawAuthURL := strings.TrimSpace(cfgVal(cfg.Config, "auth_url"))
	rawStorageURL := strings.TrimSpace(cfgVal(cfg.Config, "storage_url"))
	authVersion, err := normalizeAuthVersion(cfgVal(cfg.Config, "auth_version"), rawAuthURL, rawStorageURL, creds.AccessToken)
	if err != nil {
		return nil, err
	}

	var parsedAuth *url.URL
	var authScheme string
	if rawAuthURL != "" {
		parsedAuth, err = validateServiceURL(rawAuthURL, "")
		if err != nil {
			return nil, fmt.Errorf("%w: invalid auth_url: %v", domain.ErrInvalidInput, err)
		}
		authScheme = parsedAuth.Scheme
	} else if authVersion != "token" {
		return nil, fmt.Errorf("%w: auth_url is required for auth_version %q", domain.ErrInvalidInput, authVersion)
	}

	var parsedStorage *url.URL
	if rawStorageURL != "" {
		parsedStorage, err = validateServiceURL(rawStorageURL, authScheme)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid storage_url: %v", domain.ErrInvalidInput, err)
		}
	} else if authVersion == "token" {
		return nil, fmt.Errorf("%w: storage_url is required for static token auth", domain.ErrInvalidInput)
	}

	username := strings.TrimSpace(cfgVal(cfg.Config, "username"))
	password := creds.Password
	if password == "" {
		password = creds.SecretKey
	}
	staticToken := strings.TrimSpace(creds.AccessToken)

	switch authVersion {
	case "1", "3":
		if username == "" || password == "" {
			return nil, fmt.Errorf("%w: username and password/secret_key are required for auth_version %s", domain.ErrInvalidInput, authVersion)
		}
	case "token":
		if staticToken == "" {
			return nil, fmt.Errorf("%w: access_token is required for static token auth", domain.ErrInvalidInput)
		}
	}

	userDomain := strings.TrimSpace(cfgVal(cfg.Config, "domain"))
	if userDomain == "" {
		userDomain = "Default"
	}
	project := strings.TrimSpace(cfgVal(cfg.Config, "project"))
	if project == "" {
		project = strings.TrimSpace(cfgVal(cfg.Config, "tenant"))
	}
	region := strings.TrimSpace(cfgVal(cfg.Config, "region"))

	rawRoot := cfgVal(cfg.Config, "root_prefix")
	if rawRoot == "" {
		rawRoot = cfg.RootPath
	}
	rootPrefix, err := provider.ValidateRelPath(rawRoot)
	if err != nil {
		return nil, fmt.Errorf("swift: invalid root_prefix: %w", err)
	}

	chunkThreshold := int64(defaultChunkThreshold)
	if raw := strings.TrimSpace(cfgVal(cfg.Config, "chunk_threshold")); raw != "" {
		v, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil || v <= 0 || v > maxChunkThreshold {
			return nil, fmt.Errorf("%w: invalid chunk_threshold %q", domain.ErrInvalidInput, raw)
		}
		chunkThreshold = v
	}

	chunkSize := int64(defaultChunkSize)
	if raw := strings.TrimSpace(cfgVal(cfg.Config, "chunk_size")); raw != "" {
		v, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil || v <= 0 || v > maxChunkSize {
			return nil, fmt.Errorf("%w: invalid chunk_size %q", domain.ErrInvalidInput, raw)
		}
		chunkSize = v
	} else if chunkThreshold < chunkSize {
		chunkSize = chunkThreshold
	}

	listLimit := defaultListLimit
	if raw := strings.TrimSpace(cfgVal(cfg.Config, "list_limit")); raw != "" {
		v, parseErr := strconv.Atoi(raw)
		if parseErr != nil || v <= 0 || v > 10000 {
			return nil, fmt.Errorf("%w: invalid list_limit %q", domain.ErrInvalidInput, raw)
		}
		listLimit = v
	}

	metaClient := transport.HTTPClient(cfg.ID, defaultMetaTimeout, nil)
	ioClient := transport.HTTPClient(cfg.ID, 0, nil)
	if metaClient == nil || ioClient == nil {
		return nil, fmt.Errorf("%w: net transport returned nil HTTP client", domain.ErrInvalidInput)
	}

	var authURLStr string
	if parsedAuth != nil {
		authURLStr = parsedAuth.String()
	}
	var storageURLStr string
	if parsedStorage != nil {
		storageURLStr = parsedStorage.String()
	}

	p := &Provider{
		id:                 cfg.ID,
		authURL:            authURLStr,
		authScheme:         authScheme,
		authVersion:        authVersion,
		container:          container,
		username:           username,
		password:           password,
		userDomain:         userDomain,
		project:            project,
		region:             region,
		overrideStorageURL: storageURLStr,
		rootPrefix:         rootPrefix,
		chunkThreshold:     chunkThreshold,
		chunkSize:          chunkSize,
		listLimit:          listLimit,
		allowedHosts:       computeAllowedHosts(parsedAuth, parsedStorage),
		metaClient:         metaClient,
		ioClient:           ioClient,
		nowFunc:            time.Now,
	}
	if authVersion == "token" {
		p.token = staticToken
		p.storageURL = storageURLStr
	}
	return p, nil
}

func cfgVal(m map[string]string, key string) string {
	if m == nil {
		return ""
	}
	return m[key]
}

func normalizeAuthVersion(raw, authURL, storageURL, accessToken string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "":
		if authURL == "" && storageURL != "" && strings.TrimSpace(accessToken) != "" {
			return "token", nil
		}
		return "1", nil
	case "1", "v1", "1.0", "tempauth":
		return "1", nil
	case "3", "v3", "3.0", "keystone", "keystone3":
		return "3", nil
	case "token", "static":
		return "token", nil
	default:
		return "", fmt.Errorf("%w: unsupported auth_version %q", domain.ErrInvalidInput, raw)
	}
}

func validateContainerName(name string) error {
	if name == "" {
		return fmt.Errorf("%w: container is required", domain.ErrInvalidInput)
	}
	if strings.ContainsAny(name, "/\\ \t\r\n?#") || strings.Contains(name, "..") {
		return fmt.Errorf("%w: invalid container name %q", domain.ErrInvalidInput, name)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: control character in container name", domain.ErrInvalidInput)
		}
	}
	return nil
}

func validateServiceURL(raw, requiredMinScheme string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("empty URL")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("parse URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, errors.New("missing hostname")
	}
	if u.User != nil {
		return nil, errors.New("userinfo not allowed in URL")
	}
	if requiredMinScheme == "https" && scheme != "https" {
		return nil, errors.New("insecure http downgrade from https auth_url is forbidden")
	}
	u.Scheme = scheme
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery = ""
	u.Fragment = ""
	return u, nil
}

func computeAllowedHosts(urls ...*url.URL) []string {
	seen := make(map[string]struct{}, len(urls))
	out := make([]string, 0, len(urls))
	for _, u := range urls {
		if u == nil || u.Hostname() == "" {
			continue
		}
		port := u.Port()
		if port == "" {
			if u.Scheme == "https" {
				port = "443"
			} else {
				port = "80"
			}
		}
		hp := net.JoinHostPort(u.Hostname(), port)
		if _, dup := seen[hp]; !dup {
			seen[hp] = struct{}{}
			out = append(out, hp)
		}
	}
	return out
}

func (p *Provider) ID() string                { return p.id }
func (p *Provider) Kind() domain.ProviderKind { return domain.ProviderSwift }

func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsQuota:      true,
		SupportsServerMove: true,
		SupportsRangeRead:  true,
		SupportsSetModTime: false,
		SupportsVolumes:    false,
		ModTimeGranularity: time.Second,
		CaseSensitive:      true,
		NativeHashes:       []domain.HashAlgo{domain.HashMD5},
		ChunkSize:          p.chunkSize,
	}
}

func (p *Provider) AllowedHosts() []string {
	out := make([]string, len(p.allowedHosts))
	copy(out, p.allowedHosts)
	return out
}

func (p *Provider) Close() error {
	p.metaClient.CloseIdleConnections()
	p.ioClient.CloseIdleConnections()
	return nil
}

func (p *Provider) doHTTP(client *http.Client, req *http.Request) (*http.Response, error) {
	resp, err := client.Do(req)
	if err != nil {
		return nil, provider.SanitizeURLError(err)
	}
	return resp, nil
}

func (p *Provider) ensureAuth(ctx context.Context) (string, string, error) {
	p.authMu.Lock()
	defer p.authMu.Unlock()

	if p.token != "" && p.storageURL != "" {
		return p.token, p.storageURL, nil
	}
	return p.authenticateLocked(ctx)
}

func (p *Provider) reauth(ctx context.Context, failedToken string) (string, string, error) {
	p.authMu.Lock()
	defer p.authMu.Unlock()

	if p.authVersion == "token" {
		return "", "", errors.New("swift auth: static token rejected (401)")
	}
	if p.token != "" && p.token != failedToken && p.storageURL != "" {
		return p.token, p.storageURL, nil
	}
	return p.authenticateLocked(ctx)
}

func (p *Provider) authenticateLocked(ctx context.Context) (string, string, error) {
	switch p.authVersion {
	case "1":
		return p.authTempAuthLocked(ctx)
	case "3":
		return p.authKeystoneV3Locked(ctx)
	case "token":
		if p.token == "" || p.storageURL == "" {
			return "", "", fmt.Errorf("%w: static token and storage_url required", domain.ErrInvalidInput)
		}
		return p.token, p.storageURL, nil
	default:
		return "", "", fmt.Errorf("%w: unsupported auth_version %q", domain.ErrInvalidInput, p.authVersion)
	}
}

func (p *Provider) authTempAuthLocked(ctx context.Context) (string, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.authURL, nil)
	if err != nil {
		return "", "", fmt.Errorf("swift tempauth create request: %w", err)
	}
	req.Header.Set("X-Auth-User", p.username)
	req.Header.Set("X-Auth-Key", p.password)

	resp, err := p.doHTTP(p.metaClient, req)
	if err != nil {
		return "", "", fmt.Errorf("swift tempauth: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", mapSwiftError("tempauth", resp)
	}

	tok := strings.TrimSpace(resp.Header.Get("X-Auth-Token"))
	if tok == "" {
		tok = strings.TrimSpace(resp.Header.Get("X-Storage-Token"))
	}
	if tok == "" {
		return "", "", errors.New("swift tempauth: response missing X-Auth-Token header")
	}

	rawStorage := p.overrideStorageURL
	if rawStorage == "" {
		rawStorage = strings.TrimSpace(resp.Header.Get("X-Storage-Url"))
	}
	parsedStorage, valErr := validateServiceURL(rawStorage, p.authScheme)
	if valErr != nil {
		return "", "", fmt.Errorf("swift tempauth invalid X-Storage-Url: %w", valErr)
	}

	p.token = tok
	p.storageURL = parsedStorage.String()
	return p.token, p.storageURL, nil
}

func (p *Provider) authKeystoneV3Locked(ctx context.Context) (string, string, error) {
	keystoneEndpoint := p.authURL
	if !strings.HasSuffix(strings.ToLower(keystoneEndpoint), "/auth/tokens") {
		keystoneEndpoint += "/auth/tokens"
	}

	authReq := keystoneAuthRequest{
		Auth: keystoneAuthBody{
			Identity: keystoneIdentity{
				Methods: []string{"password"},
				Password: keystonePassword{
					User: keystoneUser{
						Name:     p.username,
						Domain:   keystoneDomain{Name: p.userDomain},
						Password: p.password,
					},
				},
			},
		},
	}
	if p.project != "" {
		authReq.Auth.Scope = &keystoneScope{
			Project: keystoneProject{
				Name:   p.project,
				Domain: keystoneDomain{Name: p.userDomain},
			},
		}
	}

	payload, err := json.Marshal(authReq)
	if err != nil {
		return "", "", fmt.Errorf("swift keystone v3 marshal: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, keystoneEndpoint, bytes.NewReader(payload))
	if err != nil {
		return "", "", fmt.Errorf("swift keystone v3 create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := p.doHTTP(p.metaClient, req)
	if err != nil {
		return "", "", fmt.Errorf("swift keystone v3 auth: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", mapSwiftError("keystone v3 auth", resp)
	}

	tok := strings.TrimSpace(resp.Header.Get("X-Subject-Token"))
	if tok == "" {
		return "", "", errors.New("swift keystone v3: response missing X-Subject-Token header")
	}

	rawStorage := p.overrideStorageURL
	if rawStorage == "" {
		var kr keystoneTokenResponse
		if decErr := json.NewDecoder(io.LimitReader(resp.Body, maxJSONBodyBytes)).Decode(&kr); decErr != nil {
			return "", "", fmt.Errorf("swift keystone v3 decode catalog: %w", decErr)
		}
		selected, selErr := selectKeystoneEndpoint(&kr, p.region)
		if selErr != nil {
			return "", "", selErr
		}
		rawStorage = selected
	}

	parsedStorage, valErr := validateServiceURL(rawStorage, p.authScheme)
	if valErr != nil {
		return "", "", fmt.Errorf("swift keystone v3 invalid storage_url: %w", valErr)
	}

	p.token = tok
	p.storageURL = parsedStorage.String()
	return p.token, p.storageURL, nil
}

func selectKeystoneEndpoint(kr *keystoneTokenResponse, region string) (string, error) {
	if kr == nil {
		return "", errors.New("swift keystone v3: empty token catalog")
	}
	for _, svc := range kr.Token.Catalog {
		if !strings.EqualFold(strings.TrimSpace(svc.Type), "object-store") {
			continue
		}
		for _, ep := range svc.Endpoints {
			if !strings.EqualFold(strings.TrimSpace(ep.Interface), "public") {
				continue
			}
			if region != "" {
				epRegion := strings.TrimSpace(ep.Region)
				epRegionID := strings.TrimSpace(ep.RegionID)
				if !strings.EqualFold(epRegion, region) && !strings.EqualFold(epRegionID, region) {
					continue
				}
			}
			if u := strings.TrimSpace(ep.URL); u != "" {
				return u, nil
			}
		}
	}
	if region != "" {
		return "", fmt.Errorf("swift keystone v3: no public object-store endpoint found for region %q", region)
	}
	return "", errors.New("swift keystone v3: no public object-store endpoint found in catalog")
}

func (p *Provider) doWithAuth(ctx context.Context, client *http.Client, makeReq func(storageURL string) (*http.Request, error)) (*http.Response, error) {
	tok, storageURL, err := p.ensureAuth(ctx)
	if err != nil {
		return nil, err
	}

	req, err := makeReq(storageURL)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Auth-Token", tok)

	resp, err := p.doHTTP(client, req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusUnauthorized || p.authVersion == "token" {
		return resp, nil
	}

	drainAndClose(resp.Body)

	newTok, newStorageURL, reErr := p.reauth(ctx, tok)
	if reErr != nil {
		return nil, reErr
	}

	retryReq, err := makeReq(newStorageURL)
	if err != nil {
		return nil, err
	}
	retryReq.Header.Set("X-Auth-Token", newTok)
	return p.doHTTP(client, retryReq)
}

// Ping verifies Swift authentication and container accessibility via HEAD.
func (p *Provider) Ping(ctx context.Context) error {
	resp, err := p.doWithAuth(ctx, p.metaClient, func(storageURL string) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodHead, containerURL(storageURL, p.container), nil)
	})
	if err != nil {
		return fmt.Errorf("swift ping: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return mapSwiftError("ping", resp)
}

// Quota queries container usage and optional X-Container-Meta-Quota-Bytes via HEAD.
func (p *Provider) Quota(ctx context.Context) (domain.Quota, error) {
	resp, err := p.doWithAuth(ctx, p.metaClient, func(storageURL string) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodHead, containerURL(storageURL, p.container), nil)
	})
	if err != nil {
		return domain.Quota{}, fmt.Errorf("swift quota: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return domain.Quota{}, mapSwiftError("quota", resp)
	}

	var used int64
	if rawUsed := strings.TrimSpace(resp.Header.Get("X-Container-Bytes-Used")); rawUsed != "" {
		if v, parseErr := strconv.ParseInt(rawUsed, 10, 64); parseErr == nil && v >= 0 {
			used = v
		}
	}

	total := int64(-1)
	free := int64(-1)
	if rawQuota := strings.TrimSpace(resp.Header.Get("X-Container-Meta-Quota-Bytes")); rawQuota != "" {
		if v, parseErr := strconv.ParseInt(rawQuota, 10, 64); parseErr == nil && v >= 0 {
			total = v
			free = max(total-used, 0)
		}
	}

	return domain.Quota{
		TotalBytes: total,
		UsedBytes:  used,
		FreeBytes:  free,
		UpdatedAt:  p.nowFunc().UTC(),
	}, nil
}

// Stat inspects an object via HEAD or probes a virtual directory prefix.
func (p *Provider) Stat(ctx context.Context, relPath string) (domain.Entry, error) {
	rel, key, err := p.fullKey(relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	if rel == "" {
		return domain.Entry{
			Path:    "",
			Name:    "",
			IsDir:   true,
			ModTime: p.nowFunc().UTC(),
		}, nil
	}

	resp, err := p.doWithAuth(ctx, p.metaClient, func(storageURL string) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodHead, objectURL(storageURL, p.container, key), nil)
	})
	if err != nil {
		return domain.Entry{}, fmt.Errorf("swift stat %q: %w", rel, err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return entryFromHeaders(rel, resp.Header, p.nowFunc()), nil
	}
	if resp.StatusCode != http.StatusNotFound {
		return domain.Entry{}, mapSwiftError("stat", resp)
	}

	dirEntry, found, checkErr := p.statDirPrefix(ctx, rel, key)
	if checkErr != nil {
		return domain.Entry{}, checkErr
	}
	if found {
		return dirEntry, nil
	}
	return domain.Entry{}, fmt.Errorf("swift stat %q: %w", rel, domain.ErrNotFound)
}

func (p *Provider) statDirPrefix(ctx context.Context, rel, key string) (domain.Entry, bool, error) {
	items, err := p.listPage(ctx, p.container, key+"/", "", "", 1)
	if err != nil {
		return domain.Entry{}, false, err
	}
	if len(items) == 0 {
		return domain.Entry{}, false, nil
	}
	modTime := p.nowFunc().UTC()
	if t, ok := parseSwiftTime(items[0].LastModified); ok {
		modTime = t
	}
	return domain.Entry{
		Path:    rel,
		Name:    path.Base(rel),
		IsDir:   true,
		ModTime: modTime,
	}, true, nil
}

// List enumerates container objects and virtual subdirectories with marker pagination.
func (p *Provider) List(ctx context.Context, dirPath string, opts provider.ListOptions) ([]domain.Entry, error) {
	relDir, keyPrefix, err := p.fullKey(dirPath)
	if err != nil {
		return nil, err
	}
	listPrefix := ""
	if keyPrefix != "" {
		listPrefix = keyPrefix + "/"
	}
	delimiter := ""
	if !opts.Recursive {
		delimiter = "/"
	}

	entries := make([]domain.Entry, 0)
	seenDirs := make(map[string]struct{})
	seenFiles := make(map[string]struct{})
	seenMarkers := make(map[string]struct{})
	marker := ""

	for {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}

		items, listErr := p.listPage(ctx, p.container, listPrefix, delimiter, marker, p.listLimit)
		if listErr != nil {
			return nil, fmt.Errorf("swift list %q: %w", relDir, listErr)
		}
		if len(items) == 0 {
			break
		}

		for _, item := range items {
			if item.Subdir != "" {
				if isInternalSegmentKey(item.Subdir) {
					continue
				}
				relRaw, ok := p.stripRootPrefix(strings.TrimSuffix(item.Subdir, "/"))
				if !ok || relRaw == "" || relRaw == relDir {
					continue
				}
				rel, valErr := provider.ValidateRelPath(relRaw)
				if valErr != nil || rel == "" || rel == relDir {
					continue
				}
				depth := relativeDepth(relDir, rel)
				if !opts.Recursive && depth > 1 {
					continue
				}
				if opts.Recursive && opts.MaxDepth > 0 && depth > opts.MaxDepth {
					continue
				}
				if _, dup := seenDirs[rel]; dup {
					continue
				}
				seenDirs[rel] = struct{}{}
				entries = append(entries, domain.Entry{
					Path:  rel,
					Name:  path.Base(rel),
					IsDir: true,
				})
				continue
			}

			if item.Name == "" || isInternalSegmentKey(item.Name) {
				continue
			}
			isDir := isDirContentType(item.ContentType) || strings.HasSuffix(item.Name, "/")
			rawName := item.Name
			if isDir {
				rawName = strings.TrimSuffix(rawName, "/")
			}
			relRaw, ok := p.stripRootPrefix(rawName)
			if !ok || relRaw == "" || relRaw == relDir {
				continue
			}
			rel, valErr := provider.ValidateRelPath(relRaw)
			if valErr != nil || rel == "" || rel == relDir {
				continue
			}
			depth := relativeDepth(relDir, rel)
			if !opts.Recursive && depth > 1 {
				continue
			}
			if opts.Recursive && opts.MaxDepth > 0 && depth > opts.MaxDepth {
				continue
			}

			modTime, _ := parseSwiftTime(item.LastModified)
			if isDir {
				if _, dup := seenDirs[rel]; dup {
					continue
				}
				seenDirs[rel] = struct{}{}
				entries = append(entries, domain.Entry{
					Path:    rel,
					Name:    path.Base(rel),
					IsDir:   true,
					ModTime: modTime,
				})
				continue
			}

			if _, dup := seenFiles[rel]; dup {
				continue
			}
			seenFiles[rel] = struct{}{}

			rawHash := strings.TrimSpace(item.Hash)
			isSLOHash := (strings.HasPrefix(rawHash, `"`) && strings.HasSuffix(rawHash, `"`)) ||
				strings.HasSuffix(strings.ToLower(strings.Trim(rawHash, `"`)), "-slo")
			etag := cleanETag(rawHash)
			var hashes domain.FileHashes
			if !isSLOHash && isHexMD5(etag) {
				hashes.MD5 = etag
				hashes.NativeAlgo = domain.HashMD5
				hashes.NativeHash = etag
			}
			entries = append(entries, domain.Entry{
				Path:     rel,
				Name:     path.Base(rel),
				IsDir:    false,
				Size:     item.Bytes,
				ModTime:  modTime,
				ETag:     etag,
				Hashes:   hashes,
				MimeType: item.ContentType,
			})
		}

		last := items[len(items)-1]
		nextMarker := last.Name
		if nextMarker == "" {
			nextMarker = last.Subdir
		}
		if nextMarker == "" || nextMarker == marker {
			return nil, errors.New("swift list: server returned stalled pagination cursor")
		}
		if _, looped := seenMarkers[nextMarker]; looped {
			return nil, errors.New("swift list: server returned stalled pagination cursor")
		}
		seenMarkers[nextMarker] = struct{}{}
		marker = nextMarker
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	return entries, nil
}

func (p *Provider) listPage(ctx context.Context, container, prefix, delimiter, marker string, limit int) ([]swiftListItem, error) {
	q := url.Values{}
	q.Set("format", "json")
	if prefix != "" {
		q.Set("prefix", prefix)
	}
	if delimiter != "" {
		q.Set("delimiter", delimiter)
	}
	if marker != "" {
		q.Set("marker", marker)
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}

	resp, err := p.doWithAuth(ctx, p.metaClient, func(storageURL string) (*http.Request, error) {
		endpoint := containerURL(storageURL, container) + "?" + q.Encode()
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if reqErr != nil {
			return nil, reqErr
		}
		req.Header.Set("Accept", "application/json")
		return req, nil
	})
	if err != nil {
		return nil, err
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, mapSwiftError("list", resp)
	}

	var items []swiftListItem
	if decErr := json.NewDecoder(io.LimitReader(resp.Body, maxJSONBodyBytes)).Decode(&items); decErr != nil {
		if errors.Is(decErr, io.EOF) {
			return nil, nil
		}
		return nil, fmt.Errorf("swift decode list response: %w", decErr)
	}
	return items, nil
}

// Open downloads an object starting at offset, handling 206, 200 fallback skip, and 416 past-EOF.
func (p *Provider) Open(ctx context.Context, relPath string, offset int64) (io.ReadCloser, domain.Entry, error) {
	rel, key, err := p.fullKey(relPath)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if rel == "" {
		return nil, domain.Entry{}, fmt.Errorf("%w: cannot open container root", domain.ErrInvalidInput)
	}
	if offset < 0 {
		return nil, domain.Entry{}, fmt.Errorf("%w: negative offset %d", domain.ErrInvalidInput, offset)
	}

	resp, err := p.doWithAuth(ctx, p.ioClient, func(storageURL string) (*http.Request, error) {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, objectURL(storageURL, p.container, key), nil)
		if reqErr != nil {
			return nil, reqErr
		}
		if offset > 0 {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
		}
		return req, nil
	})
	if err != nil {
		return nil, domain.Entry{}, fmt.Errorf("swift open %q: %w", rel, err)
	}

	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusPartialContent {
		entry := entryFromHeaders(rel, resp.Header, p.nowFunc())
		if entry.IsDir {
			drainAndClose(resp.Body)
			return nil, domain.Entry{}, fmt.Errorf("swift open %q: %w: is a directory", rel, domain.ErrInvalidInput)
		}
		if total, ok := parseContentRangeTotal(resp.Header.Get("Content-Range")); ok {
			entry.Size = total
		}
		if resp.StatusCode == http.StatusOK && offset > 0 {
			skipped, skipErr := io.CopyN(io.Discard, resp.Body, offset)
			if skipErr != nil {
				if errors.Is(skipErr, io.EOF) {
					if entry.Size > 0 && offset < entry.Size && skipped < offset {
						_ = resp.Body.Close()
						return nil, domain.Entry{}, fmt.Errorf("swift open %q skip offset %d (skipped %d of %d): %w", rel, offset, skipped, entry.Size, io.ErrUnexpectedEOF)
					}
				} else {
					_ = resp.Body.Close()
					return nil, domain.Entry{}, fmt.Errorf("swift open %q skip offset %d: %w", rel, offset, skipErr)
				}
			}
		}
		return resp.Body, entry, nil
	}

	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable && offset > 0 {
		drainAndClose(resp.Body)
		st, statErr := p.Stat(ctx, rel)
		if statErr != nil {
			return nil, domain.Entry{}, statErr
		}
		if st.IsDir {
			return nil, domain.Entry{}, fmt.Errorf("swift open %q: %w: is a directory", rel, domain.ErrInvalidInput)
		}
		if offset >= st.Size {
			return io.NopCloser(bytes.NewReader(nil)), st, nil
		}
		return nil, domain.Entry{}, fmt.Errorf("swift open %q: range not satisfiable for offset %d (size %d)", rel, offset, st.Size)
	}

	apiErr := mapSwiftError("open", resp)
	drainAndClose(resp.Body)
	return nil, domain.Entry{}, apiErr
}

// Put uploads an object using single PUT or Static Large Object (SLO) chunking when size exceeds chunkThreshold.
func (p *Provider) Put(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
	rel, key, err := p.fullKey(relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	if rel == "" {
		return domain.Entry{}, fmt.Errorf("%w: empty target path", domain.ErrInvalidInput)
	}
	if r == nil {
		return domain.Entry{}, fmt.Errorf("%w: nil reader", domain.ErrInvalidInput)
	}

	if !opts.Overwrite {
		_, statErr := p.Stat(ctx, rel)
		if statErr == nil {
			return domain.Entry{}, fmt.Errorf("swift put %q: %w", rel, domain.ErrAlreadyExists)
		}
		if !errors.Is(statErr, domain.ErrNotFound) {
			return domain.Entry{}, statErr
		}
	}

	if size > p.chunkThreshold {
		return p.putSLO(ctx, rel, key, r, opts)
	}

	probeBuf, reachedEOF, err := readUpTo(r, p.chunkThreshold+1)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("swift put read %q: %w", rel, err)
	}
	if !reachedEOF || int64(len(probeBuf)) > p.chunkThreshold {
		return p.putSLO(ctx, rel, key, io.MultiReader(bytes.NewReader(probeBuf), r), opts)
	}
	return p.putSingle(ctx, rel, key, probeBuf, opts)
}

func (p *Provider) putSingle(ctx context.Context, rel, key string, data []byte, opts provider.PutOptions) (domain.Entry, error) {
	shaSum := sha256.Sum256(data)
	shaHex := hex.EncodeToString(shaSum[:])
	if opts.ExpectedSHA256 != "" && !strings.EqualFold(strings.TrimSpace(opts.ExpectedSHA256), shaHex) {
		return domain.Entry{}, fmt.Errorf("%w: swift put %q sha256 mismatch: got %s want %s", domain.ErrInvalidInput, rel, shaHex, opts.ExpectedSHA256)
	}

	md5Sum := md5.Sum(data) // #nosec G401 -- MD5 required by OpenStack Swift ETag header
	md5Hex := hex.EncodeToString(md5Sum[:])
	contentType := sanitizeContentType(opts.ContentType)

	resp, err := p.doWithAuth(ctx, p.ioClient, func(storageURL string) (*http.Request, error) {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPut, objectURL(storageURL, p.container, key), bytes.NewReader(data))
		if reqErr != nil {
			return nil, reqErr
		}
		req.ContentLength = int64(len(data))
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("ETag", md5Hex)
		req.Header.Set("X-Object-Meta-Sha256", shaHex)
		return req, nil
	})
	if err != nil {
		return domain.Entry{}, fmt.Errorf("swift put %q: %w", rel, err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return domain.Entry{}, mapSwiftError("put", resp)
	}

	serverETag := cleanETag(resp.Header.Get("ETag"))
	if serverETag != "" && !strings.EqualFold(serverETag, md5Hex) {
		return domain.Entry{}, fmt.Errorf("%w: swift put %q server ETag mismatch: server=%s client=%s", domain.ErrInvalidInput, rel, serverETag, md5Hex)
	}
	if serverETag == "" {
		serverETag = md5Hex
	}

	modTime := p.nowFunc().UTC()
	if lm, ok := parseSwiftTime(resp.Header.Get("Last-Modified")); ok {
		modTime = lm
	}

	return domain.Entry{
		Path:    rel,
		Name:    path.Base(rel),
		IsDir:   false,
		Size:    int64(len(data)),
		ModTime: modTime,
		ETag:    serverETag,
		Hashes: domain.FileHashes{
			SHA256:     shaHex,
			MD5:        md5Hex,
			NativeAlgo: domain.HashMD5,
			NativeHash: md5Hex,
		},
		MimeType: contentType,
	}, nil
}

func (p *Provider) ensureSegmentTarget(ctx context.Context) (segContainer string, segPrefix string, err error) {
	segContainer = p.container + "_segments"
	resp, err := p.doWithAuth(ctx, p.metaClient, func(storageURL string) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodPut, containerURL(storageURL, segContainer), nil)
	})
	if err != nil {
		return "", "", fmt.Errorf("swift create segment container: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return segContainer, "", nil
	}
	if resp.StatusCode == http.StatusForbidden {
		// Container-scoped credentials cannot create a sibling container; stage segments inside the container.
		return p.container, hiddenSegmentPrefix + "/", nil
	}
	return "", "", mapSwiftError("create segment container", resp)
}

func (p *Provider) putSLO(ctx context.Context, rel, key string, r io.Reader, opts provider.PutOptions) (domain.Entry, error) {
	segContainer, segPrefix, err := p.ensureSegmentTarget(ctx)
	if err != nil {
		return domain.Entry{}, err
	}

	uploadID, err := randomHexID(12)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("swift slo upload id: %w", err)
	}

	buf := make([]byte, p.chunkSize)
	shaHasher := sha256.New()
	md5Hasher := md5.New() // #nosec G401 -- MD5 used for object hash metadata alongside SHA-256
	var totalBytes int64
	manifest := make([]sloManifestEntry, 0, 8)
	uploadedSegKeys := make([]string, 0, 8)

	cleanupSegments := func() error {
		if len(uploadedSegKeys) == 0 {
			return nil
		}
		cleanCtx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
		defer cancel()
		var errs []error
		for _, segKey := range uploadedSegKeys {
			if delErr := p.deleteObjectInContainer(cleanCtx, segContainer, segKey, false); delErr != nil && !errors.Is(delErr, domain.ErrNotFound) {
				errs = append(errs, fmt.Errorf("cleanup segment %q: %w", segKey, delErr))
			}
		}
		return errors.Join(errs...)
	}
	failSLO := func(cause error) (domain.Entry, error) {
		if cleanErr := cleanupSegments(); cleanErr != nil {
			return domain.Entry{}, errors.Join(cause, cleanErr)
		}
		return domain.Entry{}, cause
	}

	for segIdx := 1; ; segIdx++ {
		n, readErr := readFullChunk(r, buf)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return failSLO(fmt.Errorf("swift slo read segment %d of %q: %w", segIdx, rel, readErr))
		}
		if n == 0 {
			break
		}

		chunk := buf[:n]
		_, _ = shaHasher.Write(chunk)
		_, _ = md5Hasher.Write(chunk)
		totalBytes += int64(n)

		chunkMD5Raw := md5.Sum(chunk) // #nosec G401 -- MD5 required by Swift SLO segment ETag
		chunkMD5 := hex.EncodeToString(chunkMD5Raw[:])
		segKey := fmt.Sprintf("%s%s/%s/%08d", segPrefix, key, uploadID, segIdx)

		if segErr := p.uploadSegment(ctx, segContainer, segKey, chunk, chunkMD5); segErr != nil {
			return failSLO(segErr)
		}
		uploadedSegKeys = append(uploadedSegKeys, segKey)
		manifest = append(manifest, sloManifestEntry{
			Path:      "/" + segContainer + "/" + segKey,
			ETag:      chunkMD5,
			SizeBytes: int64(n),
		})

		if errors.Is(readErr, io.EOF) {
			break
		}
	}

	shaHex := hex.EncodeToString(shaHasher.Sum(nil))
	if opts.ExpectedSHA256 != "" && !strings.EqualFold(strings.TrimSpace(opts.ExpectedSHA256), shaHex) {
		return failSLO(fmt.Errorf("%w: swift slo put %q sha256 mismatch: got %s want %s", domain.ErrInvalidInput, rel, shaHex, opts.ExpectedSHA256))
	}

	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		return failSLO(fmt.Errorf("swift slo marshal manifest: %w", err))
	}

	contentType := sanitizeContentType(opts.ContentType)
	resp, err := p.doWithAuth(ctx, p.ioClient, func(storageURL string) (*http.Request, error) {
		endpoint := objectURL(storageURL, p.container, key) + "?multipart-manifest=put"
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, bytes.NewReader(manifestJSON))
		if reqErr != nil {
			return nil, reqErr
		}
		req.ContentLength = int64(len(manifestJSON))
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("X-Object-Meta-Sha256", shaHex)
		return req, nil
	})
	if err != nil {
		return failSLO(fmt.Errorf("swift slo commit %q: %w", rel, err))
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return failSLO(mapSwiftError("slo commit", resp))
	}

	md5Hex := hex.EncodeToString(md5Hasher.Sum(nil))
	modTime := p.nowFunc().UTC()
	if lm, ok := parseSwiftTime(resp.Header.Get("Last-Modified")); ok {
		modTime = lm
	}
	etag := cleanETag(resp.Header.Get("ETag"))
	if etag == "" {
		etag = md5Hex
	}

	return domain.Entry{
		Path:    rel,
		Name:    path.Base(rel),
		IsDir:   false,
		Size:    totalBytes,
		ModTime: modTime,
		ETag:    etag,
		Hashes: domain.FileHashes{
			SHA256:     shaHex,
			MD5:        md5Hex,
			NativeAlgo: domain.HashMD5,
			NativeHash: md5Hex,
		},
		MimeType: contentType,
	}, nil
}

func (p *Provider) uploadSegment(ctx context.Context, segContainer, segKey string, data []byte, expectedMD5 string) error {
	resp, err := p.doWithAuth(ctx, p.ioClient, func(storageURL string) (*http.Request, error) {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPut, objectURL(storageURL, segContainer, segKey), bytes.NewReader(data))
		if reqErr != nil {
			return nil, reqErr
		}
		req.ContentLength = int64(len(data))
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("ETag", expectedMD5)
		return req, nil
	})
	if err != nil {
		return fmt.Errorf("swift slo upload segment %q: %w", segKey, err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return mapSwiftError("slo upload segment", resp)
	}
	serverETag := cleanETag(resp.Header.Get("ETag"))
	if serverETag != "" && !strings.EqualFold(serverETag, expectedMD5) {
		return fmt.Errorf("%w: swift slo segment %q ETag mismatch: server=%s client=%s", domain.ErrInvalidInput, segKey, serverETag, expectedMD5)
	}
	return nil
}

// MkdirAll creates zero-byte application/directory marker objects for each path segment.
func (p *Provider) MkdirAll(ctx context.Context, dirPath string) error {
	_, fullKey, err := p.fullKey(dirPath)
	if err != nil {
		return err
	}
	if fullKey == "" {
		return nil
	}

	parts := strings.Split(fullKey, "/")
	for i := range parts {
		segKey := strings.Join(parts[:i+1], "/")
		if err := p.putDirMarker(ctx, segKey); err != nil {
			return err
		}
	}
	return nil
}

func (p *Provider) putDirMarker(ctx context.Context, key string) error {
	headResp, err := p.doWithAuth(ctx, p.metaClient, func(storageURL string) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodHead, objectURL(storageURL, p.container, key), nil)
	})
	if err != nil {
		return fmt.Errorf("swift mkdir head %q: %w", key, err)
	}
	headStatus := headResp.StatusCode
	headCT := headResp.Header.Get("Content-Type")
	drainAndClose(headResp.Body)

	if headStatus >= 200 && headStatus < 300 {
		if isDirContentType(headCT) {
			return nil
		}
		return fmt.Errorf("%w: swift mkdir %q exists and is not a directory", domain.ErrAlreadyExists, key)
	}
	if headStatus != http.StatusNotFound {
		return fmt.Errorf("swift mkdir head %q: HTTP %d", key, headStatus)
	}

	resp, err := p.doWithAuth(ctx, p.metaClient, func(storageURL string) (*http.Request, error) {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPut, objectURL(storageURL, p.container, key), bytes.NewReader(nil))
		if reqErr != nil {
			return nil, reqErr
		}
		req.ContentLength = 0
		req.Header.Set("Content-Type", dirMarkerContentType)
		return req, nil
	})
	if err != nil {
		return fmt.Errorf("swift mkdir %q: %w", key, err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return mapSwiftError("mkdir", resp)
	}
	return nil
}

// Delete removes an object or directory tree, enforcing root refusal, non-empty check, and prefix containment.
func (p *Provider) Delete(ctx context.Context, relPath string, recursive bool) error {
	rel, key, err := p.fullKey(relPath)
	if err != nil {
		return err
	}
	if rel == "" {
		return fmt.Errorf("%w: cannot delete container root", domain.ErrInvalidInput)
	}

	if !recursive {
		children, listErr := p.listPage(ctx, p.container, key+"/", "", "", 2)
		if listErr != nil {
			return fmt.Errorf("swift delete check %q: %w", rel, listErr)
		}
		for _, child := range children {
			if child.Name == key+"/" {
				continue
			}
			return fmt.Errorf("%w: directory %q is not empty", domain.ErrInvalidInput, rel)
		}

		exists, isSLO, headErr := p.headObjectExists(ctx, key)
		if headErr != nil {
			return headErr
		}
		if exists {
			return p.deleteObjectInContainer(ctx, p.container, key, isSLO)
		}

		slashExists, slashSLO, slashErr := p.headObjectExists(ctx, key+"/")
		if slashErr != nil {
			return slashErr
		}
		if slashExists {
			return p.deleteObjectInContainer(ctx, p.container, key+"/", slashSLO)
		}
		return fmt.Errorf("swift delete %q: %w", rel, domain.ErrNotFound)
	}

	childPrefix := key + "/"
	keysToDelete, err := p.listAllKeysWithPrefix(ctx, childPrefix)
	if err != nil {
		return fmt.Errorf("swift recursive delete list %q: %w", rel, err)
	}

	exactExists, exactSLO, headErr := p.headObjectExists(ctx, key)
	if headErr != nil {
		return headErr
	}
	if !exactExists && len(keysToDelete) == 0 {
		return fmt.Errorf("swift delete %q: %w", rel, domain.ErrNotFound)
	}

	for _, childKey := range keysToDelete {
		if !strings.HasPrefix(childKey, childPrefix) {
			return fmt.Errorf("%w: refusing to delete key %q outside prefix %q", domain.ErrPathTraversal, childKey, childPrefix)
		}
		childExists, childSLO, childHeadErr := p.headObjectExists(ctx, childKey)
		if childHeadErr != nil {
			return fmt.Errorf("swift recursive delete head %q: %w", childKey, childHeadErr)
		}
		if !childExists {
			continue
		}
		if delErr := p.deleteObjectInContainer(ctx, p.container, childKey, childSLO); delErr != nil && !errors.Is(delErr, domain.ErrNotFound) {
			return delErr
		}
	}
	if exactExists {
		if delErr := p.deleteObjectInContainer(ctx, p.container, key, exactSLO); delErr != nil && !errors.Is(delErr, domain.ErrNotFound) {
			return delErr
		}
	}
	return nil
}

// Move server-side copies an object or directory prefix via X-Copy-From and removes the source.
func (p *Provider) Move(ctx context.Context, srcPath, dstPath string) error {
	srcRel, srcKey, err := p.fullKey(srcPath)
	if err != nil {
		return err
	}
	dstRel, dstKey, err := p.fullKey(dstPath)
	if err != nil {
		return err
	}
	if srcRel == "" || dstRel == "" {
		return fmt.Errorf("%w: source and destination paths must be non-empty", domain.ErrInvalidInput)
	}
	if srcKey == dstKey {
		_, statErr := p.Stat(ctx, srcRel)
		return statErr
	}
	if strings.HasPrefix(dstKey, srcKey+"/") {
		return fmt.Errorf("%w: cannot move directory %q into itself %q", domain.ErrInvalidInput, srcRel, dstRel)
	}

	srcEntry, err := p.Stat(ctx, srcRel)
	if err != nil {
		return err
	}

	if !srcEntry.IsDir {
		_, srcSLO, headErr := p.headObjectExists(ctx, srcKey)
		if headErr != nil {
			return fmt.Errorf("swift move head %q: %w", srcRel, headErr)
		}
		if copyErr := p.copyObject(ctx, srcKey, dstKey); copyErr != nil {
			return fmt.Errorf("swift move copy %q -> %q: %w", srcRel, dstRel, copyErr)
		}
		if delErr := p.deleteObjectInContainer(ctx, p.container, srcKey, srcSLO); delErr != nil && !errors.Is(delErr, domain.ErrNotFound) {
			return fmt.Errorf("swift move delete %q: %w", srcRel, delErr)
		}
		return nil
	}

	srcPrefix := srcKey + "/"
	children, err := p.listAllKeysWithPrefix(ctx, srcPrefix)
	if err != nil {
		return fmt.Errorf("swift move list %q: %w", srcRel, err)
	}

	exactExists, exactSLO, headErr := p.headObjectExists(ctx, srcKey)
	if headErr != nil {
		return headErr
	}

	if exactExists {
		if copyErr := p.copyObject(ctx, srcKey, dstKey); copyErr != nil {
			return fmt.Errorf("swift move dir marker %q -> %q: %w", srcRel, dstRel, copyErr)
		}
	}

	for _, childKey := range children {
		if !strings.HasPrefix(childKey, srcPrefix) {
			return fmt.Errorf("%w: refusing to move key %q outside prefix %q", domain.ErrPathTraversal, childKey, srcPrefix)
		}
		suffix := strings.TrimPrefix(childKey, srcPrefix)
		targetKey := dstKey + "/" + suffix
		if copyErr := p.copyObject(ctx, childKey, targetKey); copyErr != nil {
			return fmt.Errorf("swift move copy child %q -> %q: %w", childKey, targetKey, copyErr)
		}
	}

	for _, childKey := range children {
		if !strings.HasPrefix(childKey, srcPrefix) {
			return fmt.Errorf("%w: refusing to delete key %q outside prefix %q", domain.ErrPathTraversal, childKey, srcPrefix)
		}
		childExists, childSLO, childHeadErr := p.headObjectExists(ctx, childKey)
		if childHeadErr != nil {
			return fmt.Errorf("swift move head child %q: %w", childKey, childHeadErr)
		}
		if !childExists {
			continue
		}
		if delErr := p.deleteObjectInContainer(ctx, p.container, childKey, childSLO); delErr != nil && !errors.Is(delErr, domain.ErrNotFound) {
			return delErr
		}
	}
	if exactExists {
		if delErr := p.deleteObjectInContainer(ctx, p.container, srcKey, exactSLO); delErr != nil && !errors.Is(delErr, domain.ErrNotFound) {
			return delErr
		}
	}
	return nil
}

func (p *Provider) copyObject(ctx context.Context, srcKey, dstKey string) error {
	copyFrom := "/" + url.PathEscape(p.container) + "/" + encodeObjectPath(srcKey)
	resp, err := p.doWithAuth(ctx, p.metaClient, func(storageURL string) (*http.Request, error) {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPut, objectURL(storageURL, p.container, dstKey), bytes.NewReader(nil))
		if reqErr != nil {
			return nil, reqErr
		}
		req.ContentLength = 0
		req.Header.Set("X-Copy-From", copyFrom)
		return req, nil
	})
	if err != nil {
		return err
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return mapSwiftError("copy", resp)
	}
	return nil
}

func (p *Provider) headObjectExists(ctx context.Context, key string) (exists bool, isSLO bool, err error) {
	resp, err := p.doWithAuth(ctx, p.metaClient, func(storageURL string) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodHead, objectURL(storageURL, p.container, key), nil)
	})
	if err != nil {
		return false, false, err
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		slo := strings.EqualFold(strings.TrimSpace(resp.Header.Get("X-Static-Large-Object")), "true")
		return true, slo, nil
	}
	if resp.StatusCode == http.StatusNotFound {
		return false, false, nil
	}
	return false, false, mapSwiftError("head", resp)
}

func (p *Provider) deleteObjectInContainer(ctx context.Context, container, key string, isSLO bool) error {
	resp, err := p.doWithAuth(ctx, p.metaClient, func(storageURL string) (*http.Request, error) {
		endpoint := objectURL(storageURL, container, key)
		if isSLO {
			endpoint += "?multipart-manifest=delete"
		}
		return http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	})
	if err != nil {
		return fmt.Errorf("swift delete %q: %w", key, err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if isSLO && resp.StatusCode == http.StatusOK {
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
			if readErr != nil {
				return fmt.Errorf("swift slo bulk-delete %q read response: %w", key, readErr)
			}
			if bulkErr := verifySLOBulkDeleteResponse(body); bulkErr != nil {
				return fmt.Errorf("swift slo bulk-delete %q: %w", key, bulkErr)
			}
		}
		return nil
	}
	return mapSwiftError("delete", resp)
}

func verifySLOBulkDeleteResponse(body []byte) error {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil
	}

	if trimmed[0] == '{' {
		var bulk struct {
			ResponseStatus string            `json:"Response Status"`
			ResponseBody   string            `json:"Response Body"`
			Errors         []json.RawMessage `json:"Errors"`
		}
		if err := json.Unmarshal(trimmed, &bulk); err != nil {
			return fmt.Errorf("malformed JSON bulk-delete response: %w", err)
		}
		if status := strings.TrimSpace(bulk.ResponseStatus); status != "" {
			code, ok := parseBulkStatusCode(status)
			if !ok || code < 200 || code >= 300 {
				detail := provider.ScrubErrorMessage(strings.TrimSpace(bulk.ResponseBody))
				if detail != "" {
					return fmt.Errorf("bulk-delete status %s: %s", provider.ScrubErrorMessage(status), detail)
				}
				return fmt.Errorf("bulk-delete status %s", provider.ScrubErrorMessage(status))
			}
		}
		if len(bulk.Errors) > 0 {
			first := provider.ScrubErrorMessage(strings.TrimSpace(string(bulk.Errors[0])))
			return fmt.Errorf("bulk-delete reported %d error(s): %s", len(bulk.Errors), first)
		}
		return nil
	}

	var respStatus string
	var errLines []string
	inErrors := false
	for _, rawLine := range strings.Split(strings.ReplaceAll(string(trimmed), "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		lower := strings.ToLower(line)
		switch {
		case strings.HasPrefix(lower, "response status:"):
			inErrors = false
			respStatus = strings.TrimSpace(line[len("response status:"):])
		case strings.HasPrefix(lower, "response body:"),
			strings.HasPrefix(lower, "number deleted:"),
			strings.HasPrefix(lower, "number not found:"):
			inErrors = false
		case strings.HasPrefix(lower, "errors:"):
			inErrors = true
			if rest := strings.TrimSpace(line[len("errors:"):]); rest != "" {
				errLines = append(errLines, rest)
			}
		case inErrors && line != "":
			errLines = append(errLines, line)
		}
	}

	if respStatus != "" {
		code, ok := parseBulkStatusCode(respStatus)
		if !ok || code < 200 || code >= 300 {
			return fmt.Errorf("bulk-delete status %s", provider.ScrubErrorMessage(respStatus))
		}
	}
	if len(errLines) > 0 {
		return fmt.Errorf("bulk-delete reported %d error(s): %s", len(errLines), provider.ScrubErrorMessage(errLines[0]))
	}
	return nil
}

func parseBulkStatusCode(statusLine string) (int, bool) {
	fields := strings.Fields(strings.TrimSpace(statusLine))
	if len(fields) == 0 {
		return 0, false
	}
	code, err := strconv.Atoi(fields[0])
	if err != nil {
		return 0, false
	}
	return code, true
}

func (p *Provider) listAllKeysWithPrefix(ctx context.Context, prefix string) ([]string, error) {
	var keys []string
	seenMarkers := make(map[string]struct{})
	marker := ""

	for {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		items, err := p.listPage(ctx, p.container, prefix, "", marker, p.listLimit)
		if err != nil {
			return nil, err
		}
		if len(items) == 0 {
			break
		}
		for _, item := range items {
			if item.Name != "" {
				keys = append(keys, item.Name)
			}
		}
		nextMarker := items[len(items)-1].Name
		if nextMarker == "" {
			nextMarker = items[len(items)-1].Subdir
		}
		if nextMarker == "" || nextMarker == marker {
			return nil, errors.New("swift list: server returned stalled pagination cursor")
		}
		if _, dup := seenMarkers[nextMarker]; dup {
			return nil, errors.New("swift list: server returned stalled pagination cursor")
		}
		seenMarkers[nextMarker] = struct{}{}
		marker = nextMarker
	}
	return keys, nil
}

func (p *Provider) fullKey(relPath string) (cleanRel string, key string, err error) {
	cleanRel, err = provider.ValidateRelPath(relPath)
	if err != nil {
		return "", "", err
	}
	if p.rootPrefix == "" {
		return cleanRel, cleanRel, nil
	}
	if cleanRel == "" {
		return "", p.rootPrefix, nil
	}
	return cleanRel, p.rootPrefix + "/" + cleanRel, nil
}

func (p *Provider) stripRootPrefix(key string) (string, bool) {
	if p.rootPrefix == "" {
		return key, true
	}
	if key == p.rootPrefix {
		return "", true
	}
	prefix := p.rootPrefix + "/"
	if !strings.HasPrefix(key, prefix) {
		return "", false
	}
	return strings.TrimPrefix(key, prefix), true
}

func containerURL(storageURL, container string) string {
	return storageURL + "/" + url.PathEscape(container)
}

func objectURL(storageURL, container, key string) string {
	return storageURL + "/" + url.PathEscape(container) + "/" + encodeObjectPath(key)
}

func encodeObjectPath(key string) string {
	parts := strings.Split(key, "/")
	for i, seg := range parts {
		parts[i] = url.PathEscape(seg)
	}
	return strings.Join(parts, "/")
}

func isInternalSegmentKey(key string) bool {
	return key == hiddenSegmentPrefix || strings.HasPrefix(key, hiddenSegmentPrefix+"/")
}

func isDirContentType(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	return ct == dirMarkerContentType || strings.HasPrefix(ct, dirMarkerContentType+";")
}

func entryFromHeaders(rel string, h http.Header, fallbackNow time.Time) domain.Entry {
	ct := strings.TrimSpace(h.Get("Content-Type"))
	isDir := isDirContentType(ct)

	var size int64
	if !isDir {
		if rawLen := strings.TrimSpace(h.Get("Content-Length")); rawLen != "" {
			if v, err := strconv.ParseInt(rawLen, 10, 64); err == nil && v >= 0 {
				size = v
			}
		}
	}

	modTime := fallbackNow.UTC()
	if parsed, ok := parseSwiftTime(h.Get("Last-Modified")); ok {
		modTime = parsed
	} else if rawTS := strings.TrimSpace(h.Get("X-Timestamp")); rawTS != "" {
		if f, err := strconv.ParseFloat(rawTS, 64); err == nil && f > 0 {
			sec := int64(f)
			nsec := int64((f - float64(sec)) * 1e9)
			modTime = time.Unix(sec, nsec).UTC()
		}
	}

	etag := cleanETag(h.Get("ETag"))
	var hashes domain.FileHashes
	if !isDir {
		isSLO := strings.EqualFold(strings.TrimSpace(h.Get("X-Static-Large-Object")), "true")
		if isHexMD5(etag) && !isSLO {
			hashes.MD5 = etag
			hashes.NativeAlgo = domain.HashMD5
			hashes.NativeHash = etag
		}
		if sha := strings.ToLower(strings.TrimSpace(h.Get("X-Object-Meta-Sha256"))); sha != "" {
			hashes.SHA256 = sha
		}
	}

	return domain.Entry{
		Path:     rel,
		Name:     path.Base(rel),
		IsDir:    isDir,
		Size:     size,
		ModTime:  modTime,
		ETag:     etag,
		Hashes:   hashes,
		MimeType: ct,
	}
}

func cleanETag(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "W/")
	s = strings.Trim(s, `"`)
	return strings.ToLower(s)
}

func isHexMD5(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func parseSwiftTime(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	layouts := []string{
		http.TimeFormat,
		time.RFC1123,
		time.RFC1123Z,
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999",
		"2006-01-02T15:04:05",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func parseContentRangeTotal(raw string) (int64, bool) {
	slash := strings.LastIndexByte(raw, '/')
	if slash < 0 || slash+1 >= len(raw) {
		return 0, false
	}
	totalStr := strings.TrimSpace(raw[slash+1:])
	if totalStr == "*" || totalStr == "" {
		return 0, false
	}
	v, err := strconv.ParseInt(totalStr, 10, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

func relativeDepth(baseDir, rel string) int {
	sub := rel
	if baseDir != "" {
		sub = strings.TrimPrefix(rel, baseDir+"/")
	}
	if sub == "" {
		return 0
	}
	return strings.Count(sub, "/") + 1
}

func readUpTo(r io.Reader, limit int64) ([]byte, bool, error) {
	var buf bytes.Buffer
	n, err := io.Copy(&buf, io.LimitReader(r, limit))
	if err != nil {
		return nil, false, err
	}
	if n < limit {
		return buf.Bytes(), true, nil
	}
	return buf.Bytes(), false, nil
}

func readFullChunk(r io.Reader, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := r.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func randomHexID(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func sanitizeContentType(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, "\r\n") {
		return "application/octet-stream"
	}
	mediaType, params, err := mime.ParseMediaType(s)
	if err != nil || mediaType == "" {
		return "application/octet-stream"
	}
	formatted := mime.FormatMediaType(mediaType, params)
	if formatted == "" || strings.ContainsAny(formatted, "\r\n") {
		return "application/octet-stream"
	}
	return formatted
}

func drainAndClose(body io.ReadCloser) {
	if body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(body, maxErrorBodyBytes))
	_ = body.Close()
}

func mapSwiftError(op string, resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
	msg := strings.TrimSpace(string(body))
	if msg == "" {
		msg = resp.Status
	}
	msg = provider.ScrubErrorMessage(msg)
	switch resp.StatusCode {
	case http.StatusNotFound:
		return fmt.Errorf("swift %s: %w: %s", op, domain.ErrNotFound, msg)
	case http.StatusConflict:
		return fmt.Errorf("swift %s: %w: %s", op, domain.ErrAlreadyExists, msg)
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return fmt.Errorf("swift %s: %w: %s", op, domain.ErrInvalidInput, msg)
	default:
		return fmt.Errorf("swift %s: HTTP %d: %s", op, resp.StatusCode, msg)
	}
}
