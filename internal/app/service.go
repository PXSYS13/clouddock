package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PXSYS13/clouddock/internal/api"
	"github.com/PXSYS13/clouddock/internal/config"
	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/compress"
	"github.com/PXSYS13/clouddock/internal/provider/crypt"
	"github.com/PXSYS13/clouddock/internal/provider/union"
)

// providerPool tracks dynamically resolved StorageProviders so all OS/network handles
// (especially Windows os.Root directory handles) are deterministically closed on return.
type providerPool struct {
	app   *App
	mu    sync.Mutex
	provs []provider.StorageProvider
}

func (pp *providerPool) resolve(ctx context.Context, endpointID string) (provider.StorageProvider, error) {
	p, _, err := pp.app.buildProvider(ctx, endpointID)
	if err != nil {
		return nil, err
	}
	pp.add(p)
	return p, nil
}

func (pp *providerPool) resolveWithEndpoint(ctx context.Context, endpointID string) (provider.StorageProvider, domain.Endpoint, error) {
	p, ep, err := pp.app.buildProvider(ctx, endpointID)
	if err != nil {
		return nil, domain.Endpoint{}, err
	}
	pp.add(p)
	return p, ep, nil
}

func (pp *providerPool) add(p provider.StorageProvider) {
	if p == nil {
		return
	}
	pp.mu.Lock()
	pp.provs = append(pp.provs, p)
	pp.mu.Unlock()
}

func (pp *providerPool) closeAll() {
	pp.mu.Lock()
	provs := pp.provs
	pp.provs = nil
	pp.mu.Unlock()
	for _, p := range provs {
		_ = p.Close()
	}
}

const (
	settingBandwidthLimitKBps = "bandwidth_limit_kbps"
	settingPreserveVersions   = "preserve_versions_default"
	maxMetaNestingDepth       = 4
	maxTotalMetaNodes         = 32
	maxUnionUpstreams         = 16
)

func (a *App) buildProvider(ctx context.Context, endpointID string) (provider.StorageProvider, domain.Endpoint, error) {
	budget := maxTotalMetaNodes
	return a.buildProviderRecursive(ctx, endpointID, make(map[string]bool), 0, &budget)
}

func (a *App) buildProviderRecursive(ctx context.Context, endpointID string, visited map[string]bool, depth int, budget *int) (provider.StorageProvider, domain.Endpoint, error) {
	if depth > maxMetaNestingDepth {
		return nil, domain.Endpoint{}, fmt.Errorf("%w: virtual wrapper nesting depth exceeds %d", domain.ErrInvalidInput, maxMetaNestingDepth)
	}
	if visited[endpointID] {
		return nil, domain.Endpoint{}, fmt.Errorf("%w: cyclic virtual endpoint reference detected for %q", domain.ErrInvalidInput, endpointID)
	}
	if *budget <= 0 {
		return nil, domain.Endpoint{}, fmt.Errorf("%w: virtual endpoint graph exceeds maximum %d nodes", domain.ErrInvalidInput, maxTotalMetaNodes)
	}
	*budget--

	branchVisited := cloneBoolMap(visited)
	branchVisited[endpointID] = true

	ep, credsEnc, err := a.store.GetEndpoint(ctx, endpointID)
	if err != nil {
		return nil, domain.Endpoint{}, err
	}

	var creds domain.EndpointCredentials
	if len(credsEnc) > 0 {
		creds, err = a.vault.DecryptCredentials(ep.ID, credsEnc)
		if err != nil {
			return nil, domain.Endpoint{}, err
		}
	}

	cfgCopy := cloneStringMap(ep.Config)
	switch ep.Kind {
	case domain.ProviderCrypt:
		baseID := strings.TrimSpace(cfgCopy["base_endpoint_id"])
		if baseID == "" {
			return nil, domain.Endpoint{}, fmt.Errorf("%w: crypt endpoint requires config.base_endpoint_id", domain.ErrInvalidInput)
		}
		baseProv, _, err := a.buildProviderRecursive(ctx, baseID, branchVisited, depth+1, budget)
		if err != nil {
			return nil, domain.Endpoint{}, err
		}
		rootPrefix := cfgCopy["root_prefix"]
		if rootPrefix == "" {
			rootPrefix = cfgCopy["root_path"]
		}
		wrapped, err := crypt.Wrap(ep.ID, baseProv, crypt.Config{
			Passphrase:         creds.Passphrase,
			Salt:               cfgCopy["salt"],
			FilenameEncryption: cfgCopy["filename_encryption"],
			RootPrefix:         rootPrefix,
		})
		if err != nil {
			_ = baseProv.Close()
			return nil, domain.Endpoint{}, err
		}
		return wrapped, ep, nil

	case domain.ProviderCompress:
		baseID := strings.TrimSpace(cfgCopy["base_endpoint_id"])
		if baseID == "" {
			return nil, domain.Endpoint{}, fmt.Errorf("%w: compress endpoint requires config.base_endpoint_id", domain.ErrInvalidInput)
		}
		var skipPtr *bool
		if rawSkip := strings.TrimSpace(cfgCopy["skip_incompressible"]); rawSkip != "" {
			v, parseErr := strconv.ParseBool(rawSkip)
			if parseErr != nil {
				return nil, domain.Endpoint{}, fmt.Errorf("%w: invalid compress skip_incompressible %q", domain.ErrInvalidInput, cfgCopy["skip_incompressible"])
			}
			skipPtr = &v
		}
		baseProv, _, err := a.buildProviderRecursive(ctx, baseID, branchVisited, depth+1, budget)
		if err != nil {
			return nil, domain.Endpoint{}, err
		}
		rootPrefix := cfgCopy["root_prefix"]
		if rootPrefix == "" {
			rootPrefix = cfgCopy["root_path"]
		}
		wrapped, err := compress.Wrap(ep.ID, baseProv, compress.Config{
			Level:              cfgCopy["level"],
			RootPrefix:         rootPrefix,
			SkipIncompressible: skipPtr,
			TempDir:            a.cfg.TempDir(),
		})
		if err != nil {
			_ = baseProv.Close()
			return nil, domain.Endpoint{}, err
		}
		return wrapped, ep, nil

	case domain.ProviderUnion:
		upstreamIDs, err := parseUnionUpstreamIDs(cfgCopy["upstream_ids"])
		if err != nil {
			return nil, domain.Endpoint{}, err
		}
		upstreams := make([]provider.StorageProvider, 0, len(upstreamIDs))
		closeUpstreams := func() {
			for _, u := range upstreams {
				_ = u.Close()
			}
		}
		for _, uid := range upstreamIDs {
			uProv, _, uErr := a.buildProviderRecursive(ctx, uid, branchVisited, depth+1, budget)
			if uErr != nil {
				closeUpstreams()
				return nil, domain.Endpoint{}, uErr
			}
			upstreams = append(upstreams, uProv)
		}
		rootPrefix := cfgCopy["root_prefix"]
		if rootPrefix == "" {
			rootPrefix = cfgCopy["root_path"]
		}
		wrapped, err := union.Wrap(ep.ID, upstreams, union.Config{
			CreatePolicy: cfgCopy["create_policy"],
			RootPrefix:   rootPrefix,
			TempDir:      a.cfg.TempDir(),
		})
		if err != nil {
			closeUpstreams()
			return nil, domain.Endpoint{}, err
		}
		return wrapped, ep, nil
	}

	if ep.Kind == domain.ProviderLocal {
		delete(cfgCopy, "allow_unc")
		cfgCopy["exclude_data_dir"] = a.cfg.DataDir
	}

	p, err := a.registry.Build(provider.EndpointConfig{
		ID:       ep.ID,
		Name:     ep.Name,
		Kind:     ep.Kind,
		Config:   cfgCopy,
		RootPath: cfgCopy["root_path"],
	}, creds, a.netguard)
	if err != nil {
		return nil, domain.Endpoint{}, err
	}
	if ep.Kind != domain.ProviderLocal && a.bwLimiter != nil {
		p = provider.WrapWithBandwidthLimit(p, a.bwLimiter)
	}
	return p, ep, nil
}

func (a *App) buildLocalPathProvider(id, name, localPath string) (provider.StorageProvider, error) {
	return a.registry.Build(provider.EndpointConfig{
		ID:   id,
		Name: name,
		Kind: domain.ProviderLocal,
		Config: map[string]string{
			"root_path":        localPath,
			"exclude_data_dir": a.cfg.DataDir,
		},
		RootPath: localPath,
	}, domain.EndpointCredentials{}, a.netguard)
}

// --- Health & Status ---

func (a *App) Health(_ context.Context) api.HealthResponse {
	uptime := int64(time.Since(a.startedAt).Seconds())
	if uptime < 0 {
		uptime = 0
	}
	return api.HealthResponse{
		Status:    "ok",
		Version:   config.Version,
		UptimeSec: uptime,
		Time:      time.Now().UTC(),
	}
}

func (a *App) Status(ctx context.Context) (api.DashboardStatus, error) {
	endpoints, err := a.store.ListEndpoints(ctx)
	if err != nil {
		return api.DashboardStatus{}, err
	}
	pinned, err := a.store.ListPinnedFolders(ctx)
	if err != nil {
		return api.DashboardStatus{}, err
	}
	jobs, err := a.store.ListJobs(ctx)
	if err != nil {
		return api.DashboardStatus{}, err
	}
	indexedFiles, indexedBytes, err := a.store.CountIndexStats(ctx)
	if err != nil {
		return api.DashboardStatus{}, err
	}
	allowedCount, blockedCount := a.netguard.Stats()

	bwLimit := 0
	if a.bwLimiter != nil {
		bwLimit = a.bwLimiter.LimitKBps()
	}

	return api.DashboardStatus{
		Version:            config.Version,
		ProvidersCount:     len(a.SupportedProviders()),
		PresetsCount:       len(provider.BuiltinPresets()),
		BandwidthLimitKBps: bwLimit,
		EndpointsCount:     len(endpoints),
		PinnedCount:        len(pinned),
		JobsCount:          len(jobs),
		ActiveTasks:        len(a.taskMgr.ListActive()),
		IndexedFiles:       indexedFiles,
		IndexedBytes:       indexedBytes,
		VaultUnlocked:      a.vault.IsUnlocked(),
		NetAllowedCount:    allowedCount,
		NetBlockedCount:    blockedCount,
		LANMode:            a.cfg.LANMode,
	}, nil
}

func cloneBoolMap(in map[string]bool) map[string]bool {
	out := make(map[string]bool, len(in)+1)
	for k, v := range in {
		out[k] = v
	}
	return out
}

// --- Internal helpers ---

func (a *App) reloadAutomation(ctx context.Context) {
	if err := a.reloadAutomationErr(ctx); err != nil {
		slog.Error("reload automation failed", "err", err)
	}
}

func (a *App) reloadAutomationErr(ctx context.Context) error {
	var errs []error
	if a.watcher != nil {
		if err := a.watcher.Reload(ctx); err != nil {
			errs = append(errs, fmt.Errorf("reload folder watcher: %w", err))
		}
	}
	if a.scheduler != nil {
		if err := a.scheduler.Reload(ctx); err != nil {
			errs = append(errs, fmt.Errorf("reload scheduler: %w", err))
		}
	}
	return errors.Join(errs...)
}

func resolvePathBestEffort(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	abs = filepath.Clean(abs)
	if resolved, rErr := filepath.EvalSymlinks(abs); rErr == nil {
		return filepath.Clean(resolved), nil
	}
	// Walk up to the nearest existing ancestor so symlinked prefixes are resolved
	// even when target leaf directories do not exist yet.
	cur := abs
	var tail []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs, nil
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
		if resolved, rErr := filepath.EvalSymlinks(cur); rErr == nil {
			parts := append([]string{resolved}, tail...)
			return filepath.Clean(filepath.Join(parts...)), nil
		}
	}
}

func rejectInsideDataDir(targetPath, dataDir string) error {
	if strings.TrimSpace(dataDir) == "" {
		return nil
	}
	resolvedTarget, err := resolvePathBestEffort(targetPath)
	if err != nil {
		return fmt.Errorf("%w: invalid local_path: %v", domain.ErrInvalidInput, err)
	}
	resolvedData, err := resolvePathBestEffort(dataDir)
	if err != nil {
		return nil
	}
	cmpTarget, cmpData := resolvedTarget, resolvedData
	if runtime.GOOS == "windows" {
		cmpTarget = strings.ToLower(cmpTarget)
		cmpData = strings.ToLower(cmpData)
	}
	rel, err := filepath.Rel(cmpData, cmpTarget)
	if err == nil && (rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..")) {
		return fmt.Errorf("%w: local_path cannot target CloudDock data directory", domain.ErrPathTraversal)
	}
	return nil
}

func mergeEndpointCredentials(dst *domain.EndpointCredentials, src domain.EndpointCredentials) {
	if src.Password != "" {
		dst.Password = src.Password
	}
	if src.AccessKey != "" {
		dst.AccessKey = src.AccessKey
	}
	if src.SecretKey != "" {
		dst.SecretKey = src.SecretKey
	}
	if src.AccessToken != "" {
		dst.AccessToken = src.AccessToken
	}
	if src.RefreshToken != "" {
		dst.RefreshToken = src.RefreshToken
	}
	if src.PrivateKey != "" {
		dst.PrivateKey = src.PrivateKey
	}
	if src.Passphrase != "" {
		dst.Passphrase = src.Passphrase
	}
	if src.ClientSecret != "" {
		dst.ClientSecret = src.ClientSecret
	}
	if src.TokenExpiry != 0 {
		dst.TokenExpiry = src.TokenExpiry
	}
}

func cleanHostList(raw []string) []string {
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, item := range raw {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func cloneStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func hasAnyCredentials(c domain.EndpointCredentials) bool {
	return c.Password != "" ||
		c.AccessKey != "" ||
		c.SecretKey != "" ||
		c.AccessToken != "" ||
		c.RefreshToken != "" ||
		c.PrivateKey != "" ||
		c.Passphrase != "" ||
		c.ClientSecret != "" ||
		c.TokenExpiry != 0
}
