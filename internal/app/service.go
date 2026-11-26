package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/PXSYS13/clouddock/internal/api"
	"github.com/PXSYS13/clouddock/internal/config"
	"github.com/PXSYS13/clouddock/internal/dedup"
	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/filter"
	"github.com/PXSYS13/clouddock/internal/indexer"
	"github.com/PXSYS13/clouddock/internal/oauth"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/crypt"
	"github.com/PXSYS13/clouddock/internal/provider/local"
	"github.com/PXSYS13/clouddock/internal/provider/sftp"
	"github.com/PXSYS13/clouddock/internal/replicator"
	"github.com/PXSYS13/clouddock/internal/scheduler"
	"github.com/PXSYS13/clouddock/internal/security"
	"github.com/PXSYS13/clouddock/internal/syncer"
	"github.com/google/uuid"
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
	maxCryptNestingDepth      = 4
)

func (a *App) buildProvider(ctx context.Context, endpointID string) (provider.StorageProvider, domain.Endpoint, error) {
	return a.buildProviderRecursive(ctx, endpointID, make(map[string]bool), 0)
}

func (a *App) buildProviderRecursive(ctx context.Context, endpointID string, visited map[string]bool, depth int) (provider.StorageProvider, domain.Endpoint, error) {
	if depth > maxCryptNestingDepth {
		return nil, domain.Endpoint{}, fmt.Errorf("%w: crypt wrapper nesting depth exceeds %d", domain.ErrInvalidInput, maxCryptNestingDepth)
	}
	if visited[endpointID] {
		return nil, domain.Endpoint{}, fmt.Errorf("%w: cyclic crypt endpoint reference detected for %q", domain.ErrInvalidInput, endpointID)
	}
	visited[endpointID] = true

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
	if ep.Kind == domain.ProviderCrypt {
		baseID := strings.TrimSpace(cfgCopy["base_endpoint_id"])
		if baseID == "" {
			return nil, domain.Endpoint{}, fmt.Errorf("%w: crypt endpoint requires config.base_endpoint_id", domain.ErrInvalidInput)
		}
		baseProv, _, err := a.buildProviderRecursive(ctx, baseID, visited, depth+1)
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

// --- Endpoints (Clouds & NAS) ---

func (a *App) ListEndpoints(ctx context.Context) ([]domain.Endpoint, error) {
	return a.store.ListEndpoints(ctx)
}

func (a *App) CreateEndpoint(ctx context.Context, req api.EndpointUpsertRequest) (domain.Endpoint, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return domain.Endpoint{}, fmt.Errorf("%w: endpoint name is required", domain.ErrInvalidInput)
	}
	if !req.Kind.Valid() {
		return domain.Endpoint{}, fmt.Errorf("%w: invalid provider kind %q", domain.ErrInvalidInput, req.Kind)
	}

	cfgMap := cloneStringMap(req.Config)
	if req.Kind == domain.ProviderLocal {
		if strings.EqualFold(strings.TrimSpace(cfgMap["allow_unc"]), "true") {
			return domain.Endpoint{}, fmt.Errorf("%w: allow_unc is not permitted on local endpoints", domain.ErrPathTraversal)
		}
		delete(cfgMap, "allow_unc")
		if strings.TrimSpace(cfgMap["root_path"]) == "" {
			return domain.Endpoint{}, fmt.Errorf("%w: local endpoint requires config.root_path", domain.ErrInvalidInput)
		}
		if err := local.ValidateLocalOSPath(cfgMap["root_path"]); err != nil {
			return domain.Endpoint{}, err
		}
	}

	id := "ep-" + uuid.NewString()
	if req.Kind == domain.ProviderCrypt {
		if err := a.validateCryptEndpoint(ctx, id, cfgMap, req.Credentials, true); err != nil {
			return domain.Endpoint{}, err
		}
	}
	defaultHosts, allowLAN := security.ProviderDefaultHosts(req.Kind, cfgMap)
	hosts := cleanHostList(req.AllowedHosts)
	if len(hosts) == 0 {
		hosts = defaultHosts
	}
	for _, h := range hosts {
		if err := validateNetGuardPattern(h); err != nil {
			return domain.Endpoint{}, err
		}
	}

	var credsEnc []byte
	hasCreds := false
	if req.Credentials != nil && hasAnyCredentials(*req.Credentials) {
		var err error
		credsEnc, err = a.vault.EncryptCredentials(id, *req.Credentials)
		if err != nil {
			return domain.Endpoint{}, err
		}
		hasCreds = true
	}

	now := time.Now().UTC()
	ep := domain.Endpoint{
		ID:             id,
		Name:           name,
		Kind:           req.Kind,
		Config:         cfgMap,
		AllowedHosts:   hosts,
		HasCredentials: hasCreds,
		Quota:          domain.Quota{TotalBytes: -1},
		Status:         "ready",
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	if err := a.store.SaveEndpoint(ctx, ep, credsEnc); err != nil {
		return domain.Endpoint{}, err
	}

	ngRules := buildEndpointNetGuardRules(id, hosts, allowLAN, now)
	if err := a.store.ReplaceEndpointNetGuardRules(ctx, id, ngRules); err != nil {
		return domain.Endpoint{}, err
	}
	a.netguard.SyncEndpointRules(id, hosts, allowLAN)

	saved, _, err := a.store.GetEndpoint(ctx, id)
	if err != nil {
		return ep, nil
	}
	return saved, nil
}

func (a *App) UpdateEndpoint(ctx context.Context, id string, req api.EndpointUpsertRequest) (domain.Endpoint, error) {
	existing, existingCredsEnc, err := a.store.GetEndpoint(ctx, id)
	if err != nil {
		return domain.Endpoint{}, err
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		return domain.Endpoint{}, fmt.Errorf("%w: endpoint name is required", domain.ErrInvalidInput)
	}

	kind := req.Kind
	if kind == "" {
		kind = existing.Kind
	}
	if !kind.Valid() {
		return domain.Endpoint{}, fmt.Errorf("%w: invalid provider kind %q", domain.ErrInvalidInput, kind)
	}

	cfgMap := existing.Config
	if req.Config != nil {
		cfgMap = cloneStringMap(req.Config)
	}
	if kind == domain.ProviderLocal {
		if strings.EqualFold(strings.TrimSpace(cfgMap["allow_unc"]), "true") {
			return domain.Endpoint{}, fmt.Errorf("%w: allow_unc is not permitted on local endpoints", domain.ErrPathTraversal)
		}
		delete(cfgMap, "allow_unc")
		if strings.TrimSpace(cfgMap["root_path"]) == "" {
			return domain.Endpoint{}, fmt.Errorf("%w: local endpoint requires config.root_path", domain.ErrInvalidInput)
		}
		if err := local.ValidateLocalOSPath(cfgMap["root_path"]); err != nil {
			return domain.Endpoint{}, err
		}
	}
	var existingCreds domain.EndpointCredentials
	if len(existingCredsEnc) > 0 {
		var decErr error
		existingCreds, decErr = a.vault.DecryptCredentials(id, existingCredsEnc)
		if decErr != nil {
			return domain.Endpoint{}, fmt.Errorf("decrypt existing endpoint credentials: %w", decErr)
		}
	}

	if kind == domain.ProviderCrypt {
		requirePassphrase := existing.Kind != domain.ProviderCrypt || existingCreds.Passphrase == ""
		if err := a.validateCryptEndpoint(ctx, id, cfgMap, req.Credentials, requirePassphrase); err != nil {
			return domain.Endpoint{}, err
		}
	}

	defaultHosts, allowLAN := security.ProviderDefaultHosts(kind, cfgMap)
	hosts := cleanHostList(req.AllowedHosts)
	if len(hosts) == 0 {
		hosts = defaultHosts
	}
	for _, h := range hosts {
		if err := validateNetGuardPattern(h); err != nil {
			return domain.Endpoint{}, err
		}
	}

	var credsEnc []byte
	hasCreds := existing.HasCredentials
	if req.Credentials != nil && hasAnyCredentials(*req.Credentials) {
		merged := existingCreds
		mergeEndpointCredentials(&merged, *req.Credentials)
		credsEnc, err = a.vault.EncryptCredentials(id, merged)
		if err != nil {
			return domain.Endpoint{}, err
		}
		hasCreds = true
	}

	now := time.Now().UTC()
	ep := existing
	ep.Name = name
	ep.Kind = kind
	ep.Config = cfgMap
	ep.AllowedHosts = hosts
	ep.HasCredentials = hasCreds
	ep.UpdatedAt = now

	if err := a.store.SaveEndpoint(ctx, ep, credsEnc); err != nil {
		return domain.Endpoint{}, err
	}

	ngRules := buildEndpointNetGuardRules(id, hosts, allowLAN, now)
	if err := a.store.ReplaceEndpointNetGuardRules(ctx, id, ngRules); err != nil {
		return domain.Endpoint{}, err
	}
	a.netguard.SyncEndpointRules(id, hosts, allowLAN)

	saved, _, err := a.store.GetEndpoint(ctx, id)
	if err != nil {
		return ep, nil
	}
	return saved, nil
}

func (a *App) DeleteEndpoint(ctx context.Context, id string) error {
	if err := a.store.DeleteEndpoint(ctx, id); err != nil {
		return err
	}
	a.netguard.SyncEndpointRules(id, nil, false)
	return nil
}

func (a *App) TestEndpoint(ctx context.Context, id string) (api.TestEndpointResponse, error) {
	p, _, err := a.buildProvider(ctx, id)
	if err != nil {
		if !errors.Is(err, domain.ErrNotFound) {
			_ = a.store.UpdateEndpointStatus(ctx, id, "error", provider.ScrubErrorMessage(err.Error()), nil)
		}
		return api.TestEndpointResponse{}, err
	}
	defer func() { _ = p.Close() }()

	start := time.Now()
	pingErr := p.Ping(ctx)
	latencyMs := time.Since(start).Milliseconds()
	if pingErr != nil {
		scrubbedMsg := provider.ScrubErrorMessage(pingErr.Error())
		_ = a.store.UpdateEndpointStatus(ctx, id, "error", scrubbedMsg, nil)
		if isSecurityOrDomainError(pingErr) {
			return api.TestEndpointResponse{}, pingErr
		}
		return api.TestEndpointResponse{
			OK:        false,
			LatencyMs: latencyMs,
			Message:   scrubbedMsg,
		}, nil
	}

	var quota domain.Quota
	var quotaPtr *domain.Quota
	if p.Capabilities().SupportsQuota {
		q, qErr := p.Quota(ctx)
		if qErr == nil {
			quota = q
			quotaPtr = &q
		}
	}

	if err := a.store.UpdateEndpointStatus(ctx, id, "ok", "", quotaPtr); err != nil {
		return api.TestEndpointResponse{}, err
	}

	return api.TestEndpointResponse{
		OK:        true,
		LatencyMs: latencyMs,
		Quota:     quota,
		Message:   "ok",
	}, nil
}

func (a *App) IndexEndpoint(ctx context.Context, id string) (api.TaskStartResponse, error) {
	ep, _, err := a.store.GetEndpoint(ctx, id)
	if err != nil {
		return api.TaskStartResponse{}, err
	}

	taskID := a.taskMgr.Start(a.bgCtx, "index", "", "", func(taskCtx context.Context, update func(domain.TaskProgress)) error {
		update(domain.TaskProgress{
			State:       domain.TaskScanning,
			Phase:       "indexing",
			CurrentItem: ep.Name,
		})

		p, _, err := a.buildProvider(taskCtx, ep.ID)
		if err != nil {
			return err
		}
		defer func() { _ = p.Close() }()

		stats, err := a.indexer.IndexEndpoint(taskCtx, ep.ID, p, "", indexer.Options{
			ComputeMissingHash: ep.Kind == domain.ProviderLocal,
		})
		if err != nil {
			return err
		}

		update(domain.TaskProgress{
			State:       domain.TaskRunning,
			Phase:       "completed",
			FilesDone:   stats.FilesSeen,
			FilesTotal:  stats.FilesSeen,
			BytesDone:   stats.BytesTotal,
			BytesTotal:  stats.BytesTotal,
			CurrentItem: ep.Name,
		})
		return nil
	})

	return api.TaskStartResponse{
		TaskID: taskID,
		Status: string(domain.TaskQueued),
	}, nil
}

func (a *App) BrowseEndpoint(ctx context.Context, id, relPath string) (api.BrowseResponse, error) {
	cleanPath, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return api.BrowseResponse{}, err
	}

	p, _, err := a.buildProvider(ctx, id)
	if err != nil {
		return api.BrowseResponse{}, err
	}
	defer func() { _ = p.Close() }()

	entries, err := p.List(ctx, cleanPath, provider.ListOptions{Recursive: false})
	if err != nil {
		return api.BrowseResponse{}, err
	}

	return api.BrowseResponse{
		EndpointID: id,
		Path:       cleanPath,
		Entries:    entries,
	}, nil
}

func (a *App) ProbeSFTPHostKey(ctx context.Context, host string, port int, allowLAN bool) (api.ProbeHostKeyResponse, error) {
	cleanHost := strings.TrimSpace(host)
	if cleanHost == "" {
		return api.ProbeHostKeyResponse{}, fmt.Errorf("%w: host is required", domain.ErrInvalidInput)
	}
	if port == 0 {
		port = 22
	}
	if port < 1 || port > 65535 {
		return api.ProbeHostKeyResponse{}, fmt.Errorf("%w: invalid port %d", domain.ErrInvalidInput, port)
	}

	probeID := "probe:" + uuid.NewString()
	a.netguard.AddRule(domain.NetGuardRule{
		ID:          probeID,
		EndpointID:  probeID,
		HostPattern: cleanHost,
		Ports:       []int{port},
		AllowLANIP:  allowLAN,
		Enabled:     true,
		Reason:      "sftp-hostkey-probe",
		CreatedAt:   time.Now().UTC(),
	})
	defer a.netguard.RemoveRule(probeID)

	addr := net.JoinHostPort(cleanHost, strconv.Itoa(port))
	keyType, fingerprint, err := sftp.ProbeHostKey(ctx, func(dialCtx context.Context, network, dialAddr string) (net.Conn, error) {
		return a.netguard.DialContext(dialCtx, probeID, network, dialAddr)
	}, addr)
	if err != nil {
		return api.ProbeHostKeyResponse{}, err
	}

	return api.ProbeHostKeyResponse{
		Host:        cleanHost,
		Port:        port,
		KeyType:     keyType,
		Fingerprint: fingerprint,
	}, nil
}

// --- Local Filesystem (SugarSync drive & folder tree) ---

func (a *App) ListFSRoots(ctx context.Context) ([]provider.LocalRoot, error) {
	return local.ListSystemRoots(ctx)
}

func (a *App) BrowseFS(_ context.Context, osPath string) (api.FSBrowseResponse, error) {
	sysEntries, parent, err := local.BrowseSystemDir(osPath)
	if err != nil {
		return api.FSBrowseResponse{}, err
	}

	entries := make([]domain.Entry, 0, len(sysEntries))
	for _, se := range sysEntries {
		entries = append(entries, domain.Entry{
			Path:    se.Path,
			Name:    se.Name,
			IsDir:   se.IsDir,
			Size:    se.Size,
			ModTime: se.ModTime,
		})
	}

	return api.FSBrowseResponse{
		Path:    filepath.Clean(strings.TrimSpace(osPath)),
		Parent:  parent,
		Entries: entries,
	}, nil
}

// --- Pinned Folders (SugarSync) ---

func (a *App) ListPinned(ctx context.Context) ([]domain.PinnedFolder, error) {
	return a.store.ListPinnedFolders(ctx)
}

func (a *App) CreatePinned(ctx context.Context, pf domain.PinnedFolder) (domain.PinnedFolder, error) {
	pf.ID = "pin-" + uuid.NewString()
	now := time.Now().UTC()
	pf.CreatedAt = now
	pf.UpdatedAt = now

	if err := normalizeAndValidatePinned(&pf); err != nil {
		return domain.PinnedFolder{}, err
	}

	if err := a.store.SavePinnedFolder(ctx, pf); err != nil {
		return domain.PinnedFolder{}, err
	}
	a.reloadAutomation(ctx)

	return a.store.GetPinnedFolder(ctx, pf.ID)
}

func (a *App) UpdatePinned(ctx context.Context, id string, pf domain.PinnedFolder) (domain.PinnedFolder, error) {
	existing, err := a.store.GetPinnedFolder(ctx, id)
	if err != nil {
		return domain.PinnedFolder{}, err
	}

	pf.ID = id
	pf.CreatedAt = existing.CreatedAt
	pf.UpdatedAt = time.Now().UTC()

	if err := normalizeAndValidatePinned(&pf); err != nil {
		return domain.PinnedFolder{}, err
	}

	if err := a.store.SavePinnedFolder(ctx, pf); err != nil {
		return domain.PinnedFolder{}, err
	}
	a.reloadAutomation(ctx)

	return a.store.GetPinnedFolder(ctx, id)
}

func (a *App) DeletePinned(ctx context.Context, id string) error {
	if err := a.store.DeletePinnedFolder(ctx, id); err != nil {
		return err
	}
	a.reloadAutomation(ctx)
	return nil
}

func (a *App) PlanPinned(ctx context.Context, id string) (api.PinnedPlanResponse, error) {
	pf, err := a.store.GetPinnedFolder(ctx, id)
	if err != nil {
		return api.PinnedPlanResponse{}, err
	}

	localProv, err := a.buildLocalPathProvider("pinned:"+pf.ID, pf.Label, pf.LocalPath)
	if err != nil {
		return api.PinnedPlanResponse{}, err
	}
	defer func() { _ = localProv.Close() }()

	plans := make([]domain.SyncPlan, 0, len(pf.Targets))
	for _, tgt := range pf.Targets {
		if !tgt.Enabled {
			continue
		}
		plan, err := a.planSinglePinnedTarget(ctx, pf, tgt, localProv)
		if err != nil {
			return api.PinnedPlanResponse{}, err
		}
		plans = append(plans, plan)
	}

	return api.PinnedPlanResponse{
		PinnedFolderID: pf.ID,
		Plans:          plans,
	}, nil
}

func (a *App) planSinglePinnedTarget(
	ctx context.Context,
	pf domain.PinnedFolder,
	tgt domain.FolderTarget,
	localProv provider.StorageProvider,
) (domain.SyncPlan, error) {
	dstProv, _, err := a.buildProvider(ctx, tgt.EndpointID)
	if err != nil {
		return domain.SyncPlan{}, err
	}
	defer func() { _ = dstProv.Close() }()

	req := buildPinnedPlanRequest(pf, tgt)
	res, err := a.syncer.Plan(ctx, req, localProv, dstProv)
	if err != nil {
		return domain.SyncPlan{}, err
	}
	return res.Plan, nil
}

func (a *App) SyncPinned(ctx context.Context, id string) (api.TaskStartResponse, error) {
	pf, err := a.store.GetPinnedFolder(ctx, id)
	if err != nil {
		return api.TaskStartResponse{}, err
	}

	taskID, _ := a.startPinnedSyncTask(a.bgCtx, pf, "", "manual")
	return api.TaskStartResponse{
		TaskID: taskID,
		Status: string(domain.TaskQueued),
	}, nil
}

func (a *App) startPinnedSyncTask(parent context.Context, pf domain.PinnedFolder, jobID, triggerSource string) (string, <-chan error) {
	if parent == nil {
		parent = a.bgCtx
	}
	done := make(chan error, 1)
	primaryRunID := "run-" + uuid.NewString()

	taskID := a.taskMgr.Start(parent, string(domain.JobPinnedSync), jobID, primaryRunID, func(taskCtx context.Context, update func(domain.TaskProgress)) error {
		err := a.executePinnedSync(taskCtx, pf, jobID, primaryRunID, triggerSource, update)
		done <- err
		close(done)
		return err
	})
	return taskID, done
}

func (a *App) executePinnedSync(
	ctx context.Context,
	pf domain.PinnedFolder,
	jobID, primaryRunID, triggerSource string,
	update func(domain.TaskProgress),
) error {
	localProv, err := a.buildLocalPathProvider("pinned:"+pf.ID, pf.Label, pf.LocalPath)
	if err != nil {
		return err
	}
	defer func() { _ = localProv.Close() }()

	enabledTargets := make([]domain.FolderTarget, 0, len(pf.Targets))
	for _, tgt := range pf.Targets {
		if tgt.Enabled {
			enabledTargets = append(enabledTargets, tgt)
		}
	}
	if len(enabledTargets) == 0 {
		return nil
	}

	var errs []error
	for i, tgt := range enabledTargets {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		runID := primaryRunID
		if i > 0 || runID == "" {
			runID = "run-" + uuid.NewString()
		}
		if err := a.executeSinglePinnedTarget(ctx, pf, tgt, localProv, jobID, runID, triggerSource, update); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (a *App) executeSinglePinnedTarget(
	ctx context.Context,
	pf domain.PinnedFolder,
	tgt domain.FolderTarget,
	localProv provider.StorageProvider,
	jobID, runID, triggerSource string,
	update func(domain.TaskProgress),
) error {
	dstProv, _, err := a.buildProvider(ctx, tgt.EndpointID)
	if err != nil {
		return err
	}
	defer func() { _ = dstProv.Close() }()

	planReq := buildPinnedPlanRequest(pf, tgt)
	planRes, err := a.syncer.Plan(ctx, planReq, localProv, dstProv)
	if err != nil {
		return err
	}

	_ = a.store.CreateRun(ctx, domain.JobRun{
		ID:            runID,
		JobID:         jobID,
		TaskType:      string(domain.JobPinnedSync),
		Status:        string(domain.TaskRunning),
		TriggerSource: triggerSource,
		FilesTotal:    int64(len(planRes.Plan.Actions)),
		BytesTotal:    planRes.Plan.Summary.TransferBytes,
		StartedAt:     time.Now().UTC(),
	})

	_, execErr := a.syncer.Execute(ctx, planRes, localProv, dstProv, syncer.ExecuteOptions{
		RunID:            runID,
		JobID:            jobID,
		Concurrency:      a.cfg.MaxWorkers,
		VerifySHA256:     true,
		PreserveVersions: a.getPreserveVersionsDefault(),
		TempDir:          a.cfg.TempDir(),
		ProgressFn:       update,
	})
	return execErr
}

// --- Jobs, Runs & Tasks ---

func (a *App) ListJobs(ctx context.Context) ([]domain.SyncJob, error) {
	return a.store.ListJobs(ctx)
}

func (a *App) CreateJob(ctx context.Context, job domain.SyncJob) (domain.SyncJob, error) {
	job.ID = "job-" + uuid.NewString()
	now := time.Now().UTC()
	job.CreatedAt = now
	job.UpdatedAt = now

	if err := a.normalizeAndValidateJob(&job); err != nil {
		return domain.SyncJob{}, err
	}

	if err := a.store.SaveJob(ctx, job); err != nil {
		return domain.SyncJob{}, err
	}
	if err := a.scheduler.Reload(ctx); err != nil {
		slog.Error("reload scheduler failed", "err", err)
	}

	return a.store.GetJob(ctx, job.ID)
}

func (a *App) UpdateJob(ctx context.Context, id string, job domain.SyncJob) (domain.SyncJob, error) {
	existing, err := a.store.GetJob(ctx, id)
	if err != nil {
		return domain.SyncJob{}, err
	}

	job.ID = id
	job.CreatedAt = existing.CreatedAt
	job.UpdatedAt = time.Now().UTC()

	if err := a.normalizeAndValidateJob(&job); err != nil {
		return domain.SyncJob{}, err
	}

	if err := a.store.SaveJob(ctx, job); err != nil {
		return domain.SyncJob{}, err
	}
	if err := a.scheduler.Reload(ctx); err != nil {
		slog.Error("reload scheduler failed", "err", err)
	}

	return a.store.GetJob(ctx, id)
}

func (a *App) DeleteJob(ctx context.Context, id string) error {
	if err := a.store.DeleteJob(ctx, id); err != nil {
		return err
	}
	if err := a.scheduler.Reload(ctx); err != nil {
		slog.Error("reload scheduler failed", "err", err)
	}
	return nil
}

func (a *App) PlanJob(ctx context.Context, id string) (api.JobPlanResponse, error) {
	job, err := a.store.GetJob(ctx, id)
	if err != nil {
		return api.JobPlanResponse{}, err
	}

	switch job.Type {
	case domain.JobPinnedSync:
		if strings.TrimSpace(job.PinnedFolderID) == "" {
			return api.JobPlanResponse{}, fmt.Errorf("%w: pinned_sync job requires pinned_folder_id", domain.ErrInvalidInput)
		}
		pResp, err := a.PlanPinned(ctx, job.PinnedFolderID)
		if err != nil {
			return api.JobPlanResponse{}, err
		}
		return api.JobPlanResponse{JobID: job.ID, Plans: pResp.Plans}, nil

	case domain.JobCloudSync, domain.JobFanoutReplicate, domain.JobArchivePull:
		if strings.TrimSpace(job.Source.EndpointID) == "" || len(job.Targets) == 0 {
			return api.JobPlanResponse{}, fmt.Errorf("%w: job requires source and at least one target", domain.ErrInvalidInput)
		}
		srcProv, _, err := a.buildProvider(ctx, job.Source.EndpointID)
		if err != nil {
			return api.JobPlanResponse{}, err
		}
		defer func() { _ = srcProv.Close() }()

		mode := job.SyncMode
		if job.Type == domain.JobFanoutReplicate || job.Type == domain.JobArchivePull || mode == "" {
			mode = domain.SyncBackupAppend
		}
		policy := job.ConflictPolicy
		if policy == "" {
			policy = domain.ConflictKeepBoth
		}

		plans := make([]domain.SyncPlan, 0, len(job.Targets))
		for _, tgt := range job.Targets {
			plan, err := a.planJobTarget(ctx, job, srcProv, tgt, mode, policy)
			if err != nil {
				return api.JobPlanResponse{}, err
			}
			plans = append(plans, plan)
		}
		return api.JobPlanResponse{JobID: job.ID, Plans: plans}, nil

	default:
		return api.JobPlanResponse{}, fmt.Errorf("%w: unsupported job type %q", domain.ErrInvalidInput, job.Type)
	}
}

func (a *App) planJobTarget(
	ctx context.Context,
	job domain.SyncJob,
	srcProv provider.StorageProvider,
	tgt domain.EndpointRef,
	mode domain.SyncMode,
	policy domain.ConflictPolicy,
) (domain.SyncPlan, error) {
	dstProv, _, err := a.buildProvider(ctx, tgt.EndpointID)
	if err != nil {
		return domain.SyncPlan{}, err
	}
	defer func() { _ = dstProv.Close() }()

	req := syncer.DefaultPlanRequest()
	req.PairKey = fmt.Sprintf("job:%s:%s:%s->%s:%s", job.ID, job.Source.EndpointID, job.Source.Prefix, tgt.EndpointID, tgt.Prefix)
	req.Source = job.Source
	req.Target = tgt
	req.Mode = mode
	req.ConflictPolicy = policy
	req.IgnoreRules = job.IgnoreRules
	req.PreserveDeletes = job.PreserveDeletes

	res, err := a.syncer.Plan(ctx, req, srcProv, dstProv)
	if err != nil {
		return domain.SyncPlan{}, err
	}
	return res.Plan, nil
}

func (a *App) RunJob(ctx context.Context, id string) (api.TaskStartResponse, error) {
	job, err := a.store.GetJob(ctx, id)
	if err != nil {
		return api.TaskStartResponse{}, err
	}

	taskID, _ := a.startJobTask(a.bgCtx, job, "manual")
	return api.TaskStartResponse{
		TaskID: taskID,
		Status: string(domain.TaskQueued),
	}, nil
}

func (a *App) startJobTask(parent context.Context, job domain.SyncJob, triggerSource string) (string, <-chan error) {
	if parent == nil {
		parent = a.bgCtx
	}
	done := make(chan error, 1)
	primaryRunID := "run-" + uuid.NewString()

	taskID := a.taskMgr.Start(parent, string(job.Type), job.ID, primaryRunID, func(taskCtx context.Context, update func(domain.TaskProgress)) error {
		err := a.executeJob(taskCtx, job, primaryRunID, triggerSource, update)
		done <- err
		close(done)
		return err
	})
	return taskID, done
}

func (a *App) executeJob(
	ctx context.Context,
	job domain.SyncJob,
	primaryRunID, triggerSource string,
	update func(domain.TaskProgress),
) error {
	concurrency := job.Concurrency
	if concurrency <= 0 {
		concurrency = a.cfg.MaxWorkers
	}

	switch job.Type {
	case domain.JobPinnedSync:
		pf, err := a.store.GetPinnedFolder(ctx, job.PinnedFolderID)
		if err != nil {
			return err
		}
		return a.executePinnedSync(ctx, pf, job.ID, primaryRunID, triggerSource, update)

	case domain.JobCloudSync:
		if strings.TrimSpace(job.Source.EndpointID) == "" || len(job.Targets) == 0 {
			return fmt.Errorf("%w: cloud_sync job requires source and targets", domain.ErrInvalidInput)
		}
		srcProv, _, err := a.buildProvider(ctx, job.Source.EndpointID)
		if err != nil {
			return err
		}
		defer func() { _ = srcProv.Close() }()

		mode := job.SyncMode
		if mode == "" {
			mode = domain.SyncMirrorUp
		}
		policy := job.ConflictPolicy
		if policy == "" {
			policy = domain.ConflictKeepBoth
		}

		var errs []error
		for i, tgt := range job.Targets {
			if err := ctx.Err(); err != nil {
				errs = append(errs, err)
				break
			}
			runID := primaryRunID
			if i > 0 {
				runID = "run-" + uuid.NewString()
			}
			if err := a.executeSingleCloudSyncTarget(ctx, job, srcProv, tgt, mode, policy, concurrency, runID, triggerSource, update); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)

	case domain.JobFanoutReplicate:
		if strings.TrimSpace(job.Source.EndpointID) == "" || len(job.Targets) == 0 {
			return fmt.Errorf("%w: fanout_replicate job requires source and targets", domain.ErrInvalidInput)
		}
		pool := &providerPool{app: a}
		defer pool.closeAll()

		srcProv, _, err := pool.resolveWithEndpoint(ctx, job.Source.EndpointID)
		if err != nil {
			return err
		}

		targets := make([]replicator.Target, 0, len(job.Targets))
		for _, tgt := range job.Targets {
			dstProv, dstEp, err := pool.resolveWithEndpoint(ctx, tgt.EndpointID)
			if err != nil {
				return err
			}
			targets = append(targets, replicator.Target{
				EndpointID:   dstEp.ID,
				EndpointName: dstEp.Name,
				Prefix:       tgt.Prefix,
				Provider:     dstProv,
			})
		}

		res, err := a.replicator.FanOut(ctx, replicator.FanOutRequest{
			RunID: primaryRunID,
			JobID: job.ID,
			Sources: []replicator.SourceItem{{
				Prefix:      job.Source.Prefix,
				Provider:    srcProv,
				IgnoreRules: job.IgnoreRules,
			}},
			Targets:      targets,
			VerifySHA256: job.VerifySHA256,
			Concurrency:  concurrency,
			TempDir:      a.cfg.TempDir(),
			ProgressFn:   update,
		})
		if err != nil {
			return err
		}
		if res.ErrorsCount > 0 && res.Run.Status == "failed" {
			return fmt.Errorf("fanout job %s failed: %s", job.ID, res.Run.ErrorMessage)
		}
		return nil

	case domain.JobArchivePull:
		if strings.TrimSpace(job.Source.EndpointID) == "" || len(job.Targets) == 0 {
			return fmt.Errorf("%w: archive_pull job requires source and destination target", domain.ErrInvalidInput)
		}
		pool := &providerPool{app: a}
		defer pool.closeAll()

		srcProv, srcEp, err := pool.resolveWithEndpoint(ctx, job.Source.EndpointID)
		if err != nil {
			return err
		}
		dstRef := job.Targets[0]
		dstProv, _, err := pool.resolveWithEndpoint(ctx, dstRef.EndpointID)
		if err != nil {
			return err
		}

		res, err := a.replicator.ArchivePull(ctx, replicator.ArchivePullRequest{
			RunID: primaryRunID,
			Sources: []replicator.ArchivePullSource{{
				EndpointID: srcEp.ID,
				Slug:       sanitizeArchiveSlug(srcEp.Name, srcEp.ID),
				Prefix:     job.Source.Prefix,
				Provider:   srcProv,
			}},
			Dest:         dstProv,
			DestPrefix:   dstRef.Prefix,
			VerifySHA256: job.VerifySHA256,
			ProgressFn:   update,
		})
		if err != nil {
			return err
		}
		if res.ErrorsCount > 0 && res.Run.Status == "failed" {
			return fmt.Errorf("archive_pull job %s failed: %s", job.ID, res.Run.ErrorMessage)
		}
		return nil

	default:
		return fmt.Errorf("%w: unsupported job type %q", domain.ErrInvalidInput, job.Type)
	}
}

func (a *App) executeSingleCloudSyncTarget(
	ctx context.Context,
	job domain.SyncJob,
	srcProv provider.StorageProvider,
	tgt domain.EndpointRef,
	mode domain.SyncMode,
	policy domain.ConflictPolicy,
	concurrency int,
	runID, triggerSource string,
	update func(domain.TaskProgress),
) error {
	dstProv, _, err := a.buildProvider(ctx, tgt.EndpointID)
	if err != nil {
		return err
	}
	defer func() { _ = dstProv.Close() }()

	planReq := syncer.DefaultPlanRequest()
	planReq.PairKey = fmt.Sprintf("job:%s:%s:%s->%s:%s", job.ID, job.Source.EndpointID, job.Source.Prefix, tgt.EndpointID, tgt.Prefix)
	planReq.Source = job.Source
	planReq.Target = tgt
	planReq.Mode = mode
	planReq.ConflictPolicy = policy
	planReq.IgnoreRules = job.IgnoreRules
	planReq.PreserveDeletes = job.PreserveDeletes

	planRes, err := a.syncer.Plan(ctx, planReq, srcProv, dstProv)
	if err != nil {
		return err
	}

	_ = a.store.CreateRun(ctx, domain.JobRun{
		ID:            runID,
		JobID:         job.ID,
		TaskType:      string(domain.JobCloudSync),
		Status:        string(domain.TaskRunning),
		TriggerSource: triggerSource,
		FilesTotal:    int64(len(planRes.Plan.Actions)),
		BytesTotal:    planRes.Plan.Summary.TransferBytes,
		StartedAt:     time.Now().UTC(),
	})

	_, execErr := a.syncer.Execute(ctx, planRes, srcProv, dstProv, syncer.ExecuteOptions{
		RunID:            runID,
		JobID:            job.ID,
		Concurrency:      concurrency,
		VerifySHA256:     job.VerifySHA256,
		PreserveVersions: a.getPreserveVersionsDefault(),
		TempDir:          a.cfg.TempDir(),
		ProgressFn:       update,
	})
	return execErr
}

func (a *App) ListRuns(ctx context.Context, limit int) ([]domain.JobRun, error) {
	return a.store.ListRuns(ctx, "", limit)
}

func (a *App) GetRun(ctx context.Context, id string) (api.RunDetailResponse, error) {
	run, err := a.store.GetRun(ctx, id)
	if err != nil {
		return api.RunDetailResponse{}, err
	}
	items, err := a.store.ListRunItems(ctx, id, "")
	if err != nil {
		return api.RunDetailResponse{}, err
	}
	return api.RunDetailResponse{
		Run:   run,
		Items: items,
	}, nil
}

func (a *App) ListTasks(_ context.Context) ([]domain.TaskProgress, error) {
	active := a.taskMgr.ListActive()
	recent := a.taskMgr.ListRecent(50)

	// Deduplicate by TaskID, preferring recent terminal snapshots over stale active ones.
	recentByID := make(map[string]struct{}, len(recent))
	for _, r := range recent {
		recentByID[r.TaskID] = struct{}{}
	}

	out := make([]domain.TaskProgress, 0, len(active)+len(recent))
	for _, t := range active {
		if _, done := recentByID[t.TaskID]; !done {
			out = append(out, t)
		}
	}
	out = append(out, recent...)
	return out, nil
}

func (a *App) CancelTask(_ context.Context, id string) bool {
	return a.taskMgr.Cancel(id)
}

// --- 1-Click Backup Operations ---

func (a *App) ArchivePull(ctx context.Context, req api.ArchivePullAPIRequest) (api.TaskStartResponse, error) {
	if len(req.Sources) == 0 {
		return api.TaskStartResponse{}, fmt.Errorf("%w: archive pull requires at least one source", domain.ErrInvalidInput)
	}

	targetEndpointID := strings.TrimSpace(req.Target.EndpointID)
	localPath := strings.TrimSpace(req.LocalPath)
	if targetEndpointID == "" && localPath == "" {
		return api.TaskStartResponse{}, fmt.Errorf("%w: archive pull requires target.endpoint_id or local_path", domain.ErrInvalidInput)
	}

	destPrefix, err := provider.ValidateRelPath(req.Target.Prefix)
	if err != nil {
		return api.TaskStartResponse{}, err
	}

	for i, src := range req.Sources {
		if strings.TrimSpace(src.EndpointID) == "" {
			return api.TaskStartResponse{}, fmt.Errorf("%w: source %d endpoint_id is required", domain.ErrInvalidInput, i)
		}
		if _, err := provider.ValidateRelPath(src.Prefix); err != nil {
			return api.TaskStartResponse{}, err
		}
		if _, _, err := a.store.GetEndpoint(ctx, src.EndpointID); err != nil {
			return api.TaskStartResponse{}, err
		}
	}

	if targetEndpointID != "" {
		if _, _, err := a.store.GetEndpoint(ctx, targetEndpointID); err != nil {
			return api.TaskStartResponse{}, err
		}
	} else {
		if err := local.ValidateLocalOSPath(localPath); err != nil {
			return api.TaskStartResponse{}, err
		}
		if err := rejectInsideDataDir(localPath, a.cfg.DataDir); err != nil {
			return api.TaskStartResponse{}, err
		}
		if err := os.MkdirAll(localPath, 0o755); err != nil {
			return api.TaskStartResponse{}, fmt.Errorf("prepare archive local_path: %w", err)
		}
	}

	runID := "run-" + uuid.NewString()
	taskID := a.taskMgr.Start(a.bgCtx, string(domain.JobArchivePull), "", runID, func(taskCtx context.Context, update func(domain.TaskProgress)) error {
		pool := &providerPool{app: a}
		defer pool.closeAll()

		usedSlugs := make(map[string]int, len(req.Sources))
		pullSources := make([]replicator.ArchivePullSource, 0, len(req.Sources))
		for _, src := range req.Sources {
			srcProv, srcEp, err := pool.resolveWithEndpoint(taskCtx, src.EndpointID)
			if err != nil {
				return err
			}
			baseSlug := sanitizeArchiveSlug(srcEp.Name, srcEp.ID)
			slug := baseSlug
			if count := usedSlugs[baseSlug]; count > 0 {
				slug = fmt.Sprintf("%s-%d", baseSlug, count+1)
			}
			usedSlugs[baseSlug]++

			pullSources = append(pullSources, replicator.ArchivePullSource{
				EndpointID: srcEp.ID,
				Slug:       slug,
				Prefix:     src.Prefix,
				Provider:   srcProv,
			})
		}

		var dstProv provider.StorageProvider
		if targetEndpointID != "" {
			dstProv, err = pool.resolve(taskCtx, targetEndpointID)
			if err != nil {
				return err
			}
		} else {
			dstProv, err = a.buildLocalPathProvider("archive-local", "Local Archive", localPath)
			if err != nil {
				return err
			}
			pool.add(dstProv)
		}

		res, err := a.replicator.ArchivePull(taskCtx, replicator.ArchivePullRequest{
			RunID:        runID,
			Sources:      pullSources,
			Dest:         dstProv,
			DestPrefix:   destPrefix,
			VerifySHA256: req.VerifySHA256,
			ProgressFn:   update,
		})
		if err != nil {
			return err
		}
		if res.ErrorsCount > 0 {
			return fmt.Errorf("archive pull completed with %d error(s) (%s): %s", res.ErrorsCount, res.Run.Status, res.Run.ErrorMessage)
		}
		return nil
	})

	return api.TaskStartResponse{
		TaskID: taskID,
		Status: string(domain.TaskQueued),
	}, nil
}

func (a *App) FanOut(ctx context.Context, req api.FanOutAPIRequest) (api.TaskStartResponse, error) {
	if strings.TrimSpace(req.Source.EndpointID) == "" {
		return api.TaskStartResponse{}, fmt.Errorf("%w: fanout source.endpoint_id is required", domain.ErrInvalidInput)
	}
	if len(req.Targets) == 0 {
		return api.TaskStartResponse{}, fmt.Errorf("%w: fanout requires at least one target", domain.ErrInvalidInput)
	}

	srcPrefix, err := provider.ValidateRelPath(req.Source.Prefix)
	if err != nil {
		return api.TaskStartResponse{}, err
	}
	if _, _, err := a.store.GetEndpoint(ctx, req.Source.EndpointID); err != nil {
		return api.TaskStartResponse{}, err
	}

	for i, tgt := range req.Targets {
		if strings.TrimSpace(tgt.EndpointID) == "" {
			return api.TaskStartResponse{}, fmt.Errorf("%w: target %d endpoint_id is required", domain.ErrInvalidInput, i)
		}
		if _, err := provider.ValidateRelPath(tgt.Prefix); err != nil {
			return api.TaskStartResponse{}, err
		}
		if _, _, err := a.store.GetEndpoint(ctx, tgt.EndpointID); err != nil {
			return api.TaskStartResponse{}, err
		}
	}

	concurrency := req.Concurrency
	if concurrency <= 0 {
		concurrency = a.cfg.MaxWorkers
	}

	runID := "run-" + uuid.NewString()
	taskID := a.taskMgr.Start(a.bgCtx, string(domain.JobFanoutReplicate), "", runID, func(taskCtx context.Context, update func(domain.TaskProgress)) error {
		pool := &providerPool{app: a}
		defer pool.closeAll()

		srcProv, _, err := pool.resolveWithEndpoint(taskCtx, req.Source.EndpointID)
		if err != nil {
			return err
		}

		targets := make([]replicator.Target, 0, len(req.Targets))
		for _, tgt := range req.Targets {
			dstProv, dstEp, err := pool.resolveWithEndpoint(taskCtx, tgt.EndpointID)
			if err != nil {
				return err
			}
			targets = append(targets, replicator.Target{
				EndpointID:   dstEp.ID,
				EndpointName: dstEp.Name,
				Prefix:       tgt.Prefix,
				Provider:     dstProv,
			})
		}

		res, err := a.replicator.FanOut(taskCtx, replicator.FanOutRequest{
			RunID: runID,
			Sources: []replicator.SourceItem{{
				Prefix:      srcPrefix,
				Provider:    srcProv,
				IgnoreRules: req.IgnoreRules,
			}},
			Targets:      targets,
			VerifySHA256: req.VerifySHA256,
			Concurrency:  concurrency,
			TempDir:      a.cfg.TempDir(),
			ProgressFn:   update,
		})
		if err != nil {
			return err
		}
		if res.ErrorsCount > 0 {
			return fmt.Errorf("fanout completed with %d error(s) (%s): %s", res.ErrorsCount, res.Run.Status, res.Run.ErrorMessage)
		}
		return nil
	})

	return api.TaskStartResponse{
		TaskID: taskID,
		Status: string(domain.TaskQueued),
	}, nil
}

// --- Multi-Storage Diff ---

func (a *App) ComputeDiff(ctx context.Context, req api.DiffComputeRequest) (api.DiffComputeResponse, error) {
	if len(req.Refs) < 2 {
		return api.DiffComputeResponse{}, fmt.Errorf("%w: diff requires at least 2 refs", domain.ErrInvalidInput)
	}

	sides := make([]dedup.CompareSide, 0, len(req.Refs))
	for i, ref := range req.Refs {
		if strings.TrimSpace(ref.EndpointID) == "" {
			return api.DiffComputeResponse{}, fmt.Errorf("%w: ref %d endpoint_id is required", domain.ErrInvalidInput, i)
		}
		cleanPrefix, err := provider.ValidateRelPath(ref.Prefix)
		if err != nil {
			return api.DiffComputeResponse{}, err
		}
		ep, _, err := a.store.GetEndpoint(ctx, ref.EndpointID)
		if err != nil {
			return api.DiffComputeResponse{}, err
		}

		if !req.UseIndex {
			if err := a.indexEndpointPrefix(ctx, ep, cleanPrefix, req.IgnoreRules, req.VerifyHash || ep.Kind == domain.ProviderLocal); err != nil {
				return api.DiffComputeResponse{}, err
			}
		}

		sides = append(sides, dedup.CompareSide{
			EndpointID: ep.ID,
			Prefix:     cleanPrefix,
		})
	}

	res, err := a.dedup.Compare(ctx, sides)
	if err != nil {
		return api.DiffComputeResponse{}, err
	}

	items := res.Items
	if len(req.IgnoreRules) > 0 {
		matcher := filter.New(req.IgnoreRules, false)
		filtered := make([]domain.DiffItem, 0, len(items))
		for _, it := range items {
			if !matcher.Ignored(it.RelPath, it.IsDir) {
				filtered = append(filtered, it)
			}
		}
		items = filtered
	}

	return api.DiffComputeResponse{
		Refs:        req.Refs,
		Items:       items,
		GeneratedAt: time.Now().UTC(),
	}, nil
}

func (a *App) indexEndpointPrefix(ctx context.Context, ep domain.Endpoint, prefix string, ignoreRules []string, computeMissingHash bool) error {
	p, _, err := a.buildProvider(ctx, ep.ID)
	if err != nil {
		return err
	}
	defer func() { _ = p.Close() }()

	_, err = a.indexer.IndexEndpoint(ctx, ep.ID, p, prefix, indexer.Options{
		IgnoreRules:        ignoreRules,
		ComputeMissingHash: computeMissingHash,
	})
	return err
}

func (a *App) ApplyDiff(ctx context.Context, req api.DiffApplyRequest) (api.TaskStartResponse, error) {
	if len(req.Operations) == 0 {
		return api.TaskStartResponse{}, fmt.Errorf("%w: at least one diff operation is required", domain.ErrInvalidInput)
	}

	actions := make([]dedup.DiffApplyAction, 0, len(req.Operations))
	for i, op := range req.Operations {
		kind := strings.ToLower(strings.TrimSpace(op.Action))
		if kind != "copy" && kind != "delete" {
			return api.TaskStartResponse{}, fmt.Errorf("%w: unsupported diff operation %d action %q", domain.ErrInvalidInput, i, op.Action)
		}
		relPath, err := provider.ValidateRelPath(op.RelPath)
		if err != nil || relPath == "" {
			return api.TaskStartResponse{}, fmt.Errorf("%w: invalid rel_path %q", domain.ErrInvalidInput, op.RelPath)
		}
		if strings.TrimSpace(op.TargetEndpointID) == "" {
			return api.TaskStartResponse{}, fmt.Errorf("%w: operation %d target_endpoint_id is required", domain.ErrInvalidInput, i)
		}
		dstPath, err := provider.JoinRel(op.TargetPrefix, relPath)
		if err != nil || dstPath == "" {
			return api.TaskStartResponse{}, fmt.Errorf("%w: invalid target path", domain.ErrInvalidInput)
		}

		act := dedup.DiffApplyAction{
			Action:        kind,
			DstEndpointID: op.TargetEndpointID,
			DstPath:       dstPath,
		}
		if kind == "copy" {
			if strings.TrimSpace(op.SourceEndpointID) == "" {
				return api.TaskStartResponse{}, fmt.Errorf("%w: copy operation %d requires source_endpoint_id", domain.ErrInvalidInput, i)
			}
			srcPath, err := provider.JoinRel(op.SourcePrefix, relPath)
			if err != nil || srcPath == "" {
				return api.TaskStartResponse{}, fmt.Errorf("%w: invalid source path", domain.ErrInvalidInput)
			}
			act.SrcEndpointID = op.SourceEndpointID
			act.SrcPath = srcPath
		}
		actions = append(actions, act)
	}

	taskID := a.taskMgr.Start(a.bgCtx, "diff_apply", "", "", func(taskCtx context.Context, update func(domain.TaskProgress)) error {
		pool := &providerPool{app: a}
		defer pool.closeAll()

		total := int64(len(actions))
		update(domain.TaskProgress{
			State:      domain.TaskRunning,
			Phase:      "applying_diff",
			FilesTotal: total,
		})

		applied, errs := a.dedup.ApplyDiffActions(taskCtx, actions, pool.resolve)
		update(domain.TaskProgress{
			State:       domain.TaskRunning,
			Phase:       "applied",
			FilesDone:   int64(applied),
			FilesTotal:  total,
			ErrorsCount: len(errs),
		})
		if len(errs) > 0 {
			return errors.New(strings.Join(errs, "; "))
		}
		return nil
	})

	return api.TaskStartResponse{
		TaskID: taskID,
		Status: string(domain.TaskQueued),
	}, nil
}

// --- Cross-Cloud Deduplication ---

func (a *App) ScanDedup(ctx context.Context, req api.DedupScanRequest) (api.DedupScanResponse, error) {
	pool := &providerPool{app: a}
	defer pool.closeAll()

	res, err := a.dedup.Scan(ctx, dedup.ScanRequest{
		EndpointIDs: req.EndpointIDs,
		Mode:        req.Mode,
		MinSize:     req.MinSize,
		LazyHash:    req.LazyHash,
	}, pool.resolve)
	if err != nil {
		return api.DedupScanResponse{}, err
	}

	return api.DedupScanResponse{
		Groups:           res.Groups,
		TotalWastedBytes: res.TotalWastedBytes,
		GroupsCount:      res.TotalGroups,
		ScannedAt:        time.Now().UTC(),
	}, nil
}

func (a *App) PlanDedupDelete(ctx context.Context, req api.DedupDeletePlanRequest) (api.DedupDeletePlanResponse, error) {
	if len(req.CopyIDs) == 0 && len(req.FileIndexIDs) == 0 {
		return api.DedupDeletePlanResponse{}, fmt.Errorf("%w: copy_ids or file_index_ids required", domain.ErrInvalidInput)
	}

	minKeep := req.MinKeep
	if !req.AllowZeroRemaining && minKeep < 1 {
		minKeep = 1
	}

	scanRes, err := a.dedup.Scan(ctx, dedup.ScanRequest{
		Mode:     "both",
		MinSize:  1,
		LazyHash: false,
	}, nil)
	if err != nil {
		return api.DedupDeletePlanResponse{}, err
	}

	type copyLookup struct {
		groupID string
		copy    domain.DuplicateCopy
	}
	byCopyID := make(map[string]copyLookup)
	byFileID := make(map[int64]copyLookup)
	groupTotalCopies := make(map[string]int, len(scanRes.Groups))
	for _, g := range scanRes.Groups {
		groupTotalCopies[g.GroupID] = len(g.Copies)
		for _, c := range g.Copies {
			entry := copyLookup{groupID: g.GroupID, copy: c}
			if c.CopyID != "" {
				byCopyID[c.CopyID] = entry
			}
			byFileID[c.FileIndexID] = entry
		}
	}

	seenFileIDs := make(map[int64]struct{})
	selectedByGroup := make(map[string][]copyLookup)
	metaByKey := make(map[string]domain.DuplicateCopy)

	addMatch := func(m copyLookup) {
		if _, dup := seenFileIDs[m.copy.FileIndexID]; dup {
			return
		}
		seenFileIDs[m.copy.FileIndexID] = struct{}{}
		selectedByGroup[m.groupID] = append(selectedByGroup[m.groupID], m)
		metaByKey[m.copy.EndpointID+"\x00"+m.copy.Path] = m.copy
	}

	for _, rawID := range req.CopyIDs {
		cid := strings.TrimSpace(rawID)
		if cid == "" {
			continue
		}
		if m, ok := byCopyID[cid]; ok {
			addMatch(m)
			continue
		}
		if numStr, ok := strings.CutPrefix(cid, "copy:"); ok {
			if fid, parseErr := strconv.ParseInt(numStr, 10, 64); parseErr == nil {
				if m, found := byFileID[fid]; found {
					addMatch(m)
					continue
				}
			}
		}
		return api.DedupDeletePlanResponse{}, fmt.Errorf("duplicate copy %q not found: %w", cid, domain.ErrNotFound)
	}

	for _, fid := range req.FileIndexIDs {
		if fid <= 0 {
			continue
		}
		m, ok := byFileID[fid]
		if !ok {
			return api.DedupDeletePlanResponse{}, fmt.Errorf("duplicate file_index_id %d not found: %w", fid, domain.ErrNotFound)
		}
		addMatch(m)
	}

	if len(seenFileIDs) == 0 {
		return api.DedupDeletePlanResponse{}, fmt.Errorf("%w: no valid duplicate copies selected", domain.ErrInvalidInput)
	}

	candidates := make([]dedup.DeleteCandidate, 0, len(seenFileIDs))
	blockedByMinKeep := make([]string, 0)
	for gid, chosen := range selectedByGroup {
		if !req.AllowZeroRemaining && minKeep > 1 && groupTotalCopies[gid]-len(chosen) < minKeep {
			blockedByMinKeep = append(blockedByMinKeep, gid)
			continue
		}
		for _, m := range chosen {
			candidates = append(candidates, dedup.DeleteCandidate{
				GroupID:    gid,
				EndpointID: m.copy.EndpointID,
				Path:       m.copy.Path,
				Size:       m.copy.Size,
			})
		}
	}

	if len(candidates) == 0 {
		return api.DedupDeletePlanResponse{
			Items:              []api.DedupDeletePlanItem{},
			BlockedGroups:      blockedByMinKeep,
			AllowZeroRemaining: req.AllowZeroRemaining,
		}, domain.ErrLastCopyProtected
	}

	planRes, err := a.dedup.CreateDeletePlan(ctx, dedup.DeletePlanRequest{
		Copies:             candidates,
		AllowZeroRemaining: req.AllowZeroRemaining,
		MinSize:            1,
	})
	if err != nil {
		return api.DedupDeletePlanResponse{}, err
	}

	items := make([]api.DedupDeletePlanItem, 0, len(planRes.Items))
	for _, it := range planRes.Items {
		meta := metaByKey[it.EndpointID+"\x00"+it.Path]
		items = append(items, api.DedupDeletePlanItem{
			CopyID:       meta.CopyID,
			FileIndexID:  meta.FileIndexID,
			EndpointID:   it.EndpointID,
			EndpointName: meta.EndpointName,
			Path:         it.Path,
			Size:         it.Size,
		})
	}

	blocked := make([]string, 0, len(blockedByMinKeep)+len(planRes.BlockedGroups))
	blocked = append(blocked, blockedByMinKeep...)
	for _, bg := range planRes.BlockedGroups {
		blocked = append(blocked, bg.GroupID)
	}

	return api.DedupDeletePlanResponse{
		PlanID:             planRes.PlanID,
		PlanHash:           planRes.PlanHash,
		ConfirmToken:       planRes.PlanHash,
		DeleteCount:        planRes.DeleteCount,
		ReclaimBytes:       planRes.ReclaimableBytes,
		Items:              items,
		BlockedGroups:      blocked,
		AllowZeroRemaining: planRes.AllowZeroRemaining,
		ExpiresAt:          planRes.ExpiresAt,
	}, nil
}

func (a *App) ExecuteDedupDelete(ctx context.Context, req api.DedupDeleteExecuteRequest) (api.DedupDeleteExecuteResponse, error) {
	planHash := strings.TrimSpace(req.PlanHash)
	confirmToken := strings.TrimSpace(req.ConfirmToken)
	explicitConfirm := strings.TrimSpace(req.ExplicitConfirmation)

	if planHash == "" && confirmToken != "" {
		planHash = confirmToken
	} else if explicitConfirm == "" && confirmToken != "" && confirmToken != planHash {
		explicitConfirm = confirmToken
	}

	pool := &providerPool{app: a}
	defer pool.closeAll()

	res, err := a.dedup.ExecuteDeletePlan(ctx, dedup.ExecuteDeleteRequest{
		PlanID:               strings.TrimSpace(req.PlanID),
		PlanHash:             planHash,
		ConfirmDeleteCount:   req.ConfirmDeleteCount,
		ExplicitConfirmation: explicitConfirm,
		VerifyLive:           true,
	}, pool.resolve)
	if err != nil {
		return api.DedupDeleteExecuteResponse{}, err
	}

	apiErrs := make([]api.DedupDeleteError, 0, len(res.Errors))
	for _, raw := range res.Errors {
		apiErrs = append(apiErrs, parseDedupDeleteError(raw))
	}

	return api.DedupDeleteExecuteResponse{
		PlanID:       strings.TrimSpace(req.PlanID),
		DeletedCount: res.Deleted,
		FreedBytes:   res.ReclaimedBytes,
		Errors:       apiErrs,
	}, nil
}

// --- Security & NetGuard ---

func (a *App) GetSecurityStatus(_ context.Context) (api.SecurityStatusResponse, error) {
	allowed, blocked := a.netguard.Stats()
	rules := a.netguard.ListRules()

	return api.SecurityStatusResponse{
		VaultCipher:   "AES-256-GCM",
		VaultLocked:   !a.vault.IsUnlocked(),
		VaultKeyPath:  a.vault.KeyPath(),
		NetGuardMode:  "Default-Deny",
		RulesCount:    len(rules),
		AllowedCount:  allowed,
		BlockedCount:  blocked,
		TelemetryZero: true,
		LANMode:       a.cfg.LANMode,
		BindAddr:      a.Addr(),
	}, nil
}

func (a *App) ListSecurityRules(ctx context.Context) ([]domain.NetGuardRule, error) {
	return a.store.ListNetGuardRules(ctx)
}

func (a *App) CreateSecurityRule(ctx context.Context, rule domain.NetGuardRule) (domain.NetGuardRule, error) {
	pattern := strings.TrimSpace(rule.HostPattern)
	if pattern == "" || pattern == "*" || pattern == "*." {
		return domain.NetGuardRule{}, fmt.Errorf("%w: invalid host_pattern %q", domain.ErrInvalidInput, rule.HostPattern)
	}

	if len(rule.Ports) == 0 {
		if h, pStr, err := net.SplitHostPort(pattern); err == nil {
			p, pErr := strconv.Atoi(pStr)
			if pErr != nil || p < 1 || p > 65535 {
				return domain.NetGuardRule{}, fmt.Errorf("%w: invalid port in host_pattern %q", domain.ErrInvalidInput, rule.HostPattern)
			}
			pattern = h
			rule.Ports = []int{p}
		}
	}

	for _, p := range rule.Ports {
		if p < 1 || p > 65535 {
			return domain.NetGuardRule{}, fmt.Errorf("%w: invalid port %d", domain.ErrInvalidInput, p)
		}
	}

	rule.HostPattern = strings.ToLower(strings.TrimSuffix(strings.Trim(pattern, "[]"), "."))
	if err := validateNetGuardPattern(rule.HostPattern); err != nil {
		return domain.NetGuardRule{}, err
	}
	if strings.TrimSpace(rule.ID) == "" {
		rule.ID = "rule-" + uuid.NewString()
	}
	if rule.CreatedAt.IsZero() {
		rule.CreatedAt = time.Now().UTC()
	}

	if err := a.store.SaveNetGuardRule(ctx, rule); err != nil {
		return domain.NetGuardRule{}, err
	}
	a.netguard.AddRule(rule)
	return rule, nil
}

func (a *App) DeleteSecurityRule(ctx context.Context, id string) error {
	if err := a.store.DeleteNetGuardRule(ctx, id); err != nil {
		return err
	}
	a.netguard.RemoveRule(id)
	return nil
}

func (a *App) ListSecurityLogs(_ context.Context, decision string, limit int) ([]domain.NetAuditEntry, error) {
	return a.netguard.RecentLogs(limit, decision), nil
}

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

func (a *App) validateCryptEndpoint(ctx context.Context, selfID string, cfgMap map[string]string, creds *domain.EndpointCredentials, requirePassphrase bool) error {
	baseID := strings.TrimSpace(cfgMap["base_endpoint_id"])
	if baseID == "" {
		return fmt.Errorf("%w: crypt endpoint requires config.base_endpoint_id", domain.ErrInvalidInput)
	}
	if baseID == selfID {
		return fmt.Errorf("%w: crypt endpoint cannot reference itself", domain.ErrInvalidInput)
	}
	if mode := strings.TrimSpace(cfgMap["filename_encryption"]); mode != "" &&
		mode != crypt.FilenameEncryptionStandard && mode != crypt.FilenameEncryptionOff {
		return fmt.Errorf("%w: invalid filename_encryption %q", domain.ErrInvalidInput, mode)
	}
	rootPrefix := cfgMap["root_prefix"]
	if rootPrefix == "" {
		rootPrefix = cfgMap["root_path"]
	}
	if rootPrefix != "" {
		if _, err := provider.ValidateRelPath(rootPrefix); err != nil {
			return err
		}
	}
	if requirePassphrase && (creds == nil || creds.Passphrase == "") {
		return fmt.Errorf("%w: crypt endpoint requires credentials.passphrase", domain.ErrInvalidInput)
	}

	// Verify base endpoint exists and has no cyclic chain back to selfID.
	visited := map[string]bool{selfID: true}
	curID := baseID
	for depth := 0; depth < maxCryptNestingDepth; depth++ {
		if visited[curID] {
			return fmt.Errorf("%w: cyclic crypt endpoint reference detected", domain.ErrInvalidInput)
		}
		visited[curID] = true
		baseEp, _, err := a.store.GetEndpoint(ctx, curID)
		if err != nil {
			return fmt.Errorf("resolve crypt base endpoint %q: %w", curID, err)
		}
		if baseEp.Kind != domain.ProviderCrypt {
			return nil
		}
		curID = strings.TrimSpace(baseEp.Config["base_endpoint_id"])
		if curID == "" {
			return fmt.Errorf("%w: nested crypt endpoint %q missing base_endpoint_id", domain.ErrInvalidInput, baseEp.ID)
		}
	}
	return fmt.Errorf("%w: crypt wrapper nesting depth exceeds %d", domain.ErrInvalidInput, maxCryptNestingDepth)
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

// --- Internal helpers ---

func (a *App) reloadAutomation(ctx context.Context) {
	if a.watcher != nil {
		if err := a.watcher.Reload(ctx); err != nil {
			slog.Error("reload folder watcher failed", "err", err)
		}
	}
	if a.scheduler != nil {
		if err := a.scheduler.Reload(ctx); err != nil {
			slog.Error("reload scheduler failed", "err", err)
		}
	}
}

func validateNetGuardPattern(raw string) error {
	p := strings.TrimSpace(raw)
	if p == "" || p == "*" || p == "*." {
		return fmt.Errorf("%w: invalid host_pattern %q", domain.ErrInvalidInput, raw)
	}
	host := p
	if h, _, err := net.SplitHostPort(p); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if host == "" || host == "*" || host == "*." {
		return fmt.Errorf("%w: invalid host_pattern %q", domain.ErrInvalidInput, raw)
	}
	if strings.HasPrefix(host, "*.") {
		rest := strings.TrimPrefix(host, "*.")
		if rest == "" || !strings.Contains(rest, ".") || strings.Contains(rest, "*") {
			return fmt.Errorf("%w: overly broad wildcard host_pattern %q", domain.ErrInvalidInput, raw)
		}
		return nil
	}
	if strings.Contains(host, "*") {
		return fmt.Errorf("%w: invalid wildcard host_pattern %q", domain.ErrInvalidInput, raw)
	}
	if strings.Contains(host, "/") {
		pfx, err := netip.ParsePrefix(host)
		if err != nil {
			return fmt.Errorf("%w: invalid CIDR host_pattern %q", domain.ErrInvalidInput, raw)
		}
		minBits := 8
		if pfx.Addr().Is6() {
			minBits = 32
		}
		if pfx.Bits() < minBits {
			return fmt.Errorf("%w: overly broad CIDR host_pattern %q (minimum /%d)", domain.ErrInvalidInput, raw, minBits)
		}
	}
	return nil
}

func rejectInsideDataDir(targetPath, dataDir string) error {
	if strings.TrimSpace(dataDir) == "" {
		return nil
	}
	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return fmt.Errorf("%w: invalid local_path: %v", domain.ErrInvalidInput, err)
	}
	absData, err := filepath.Abs(dataDir)
	if err != nil {
		return nil
	}
	if resolved, rErr := filepath.EvalSymlinks(absTarget); rErr == nil {
		absTarget = resolved
	}
	if resolved, rErr := filepath.EvalSymlinks(absData); rErr == nil {
		absData = resolved
	}
	rel, err := filepath.Rel(absData, absTarget)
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

func normalizeAndValidatePinned(pf *domain.PinnedFolder) error {
	rawPath := strings.TrimSpace(pf.LocalPath)
	if rawPath == "" {
		return fmt.Errorf("%w: local_path is required", domain.ErrInvalidInput)
	}
	if err := local.ValidateLocalOSPath(rawPath); err != nil {
		return err
	}
	pf.LocalPath = filepath.Clean(rawPath)
	if strings.TrimSpace(pf.Label) == "" {
		pf.Label = filepath.Base(pf.LocalPath)
	}
	if cronSpec := strings.TrimSpace(pf.ScheduleCron); cronSpec != "" {
		if _, err := scheduler.ParseSchedule(cronSpec); err != nil {
			return fmt.Errorf("%w: invalid schedule_cron: %v", domain.ErrInvalidInput, err)
		}
		pf.ScheduleCron = cronSpec
	}

	for i := range pf.Targets {
		t := &pf.Targets[i]
		if strings.TrimSpace(t.ID) == "" {
			t.ID = "tgt-" + uuid.NewString()
		}
		t.PinnedFolderID = pf.ID
		if strings.TrimSpace(t.EndpointID) == "" {
			return fmt.Errorf("%w: target %d endpoint_id is required", domain.ErrInvalidInput, i)
		}
		cleanPrefix, err := provider.ValidateRelPath(t.RemotePrefix)
		if err != nil {
			return err
		}
		t.RemotePrefix = cleanPrefix
		if t.SyncMode == "" {
			t.SyncMode = domain.SyncTwoWay
		}
		if !t.SyncMode.Valid() {
			return fmt.Errorf("%w: invalid target sync_mode %q", domain.ErrInvalidInput, t.SyncMode)
		}
		if t.ConflictPolicy == "" {
			t.ConflictPolicy = domain.ConflictKeepBoth
		}
		if !t.ConflictPolicy.Valid() {
			return fmt.Errorf("%w: invalid target conflict_policy %q", domain.ErrInvalidInput, t.ConflictPolicy)
		}
	}
	return nil
}

func (a *App) normalizeAndValidateJob(job *domain.SyncJob) error {
	job.Name = strings.TrimSpace(job.Name)
	if job.Name == "" {
		return fmt.Errorf("%w: job name is required", domain.ErrInvalidInput)
	}
	switch job.Type {
	case domain.JobPinnedSync, domain.JobCloudSync, domain.JobArchivePull, domain.JobFanoutReplicate:
	default:
		return fmt.Errorf("%w: invalid job type %q", domain.ErrInvalidInput, job.Type)
	}

	srcPrefix, err := provider.ValidateRelPath(job.Source.Prefix)
	if err != nil {
		return err
	}
	job.Source.Prefix = srcPrefix

	for i := range job.Targets {
		p, err := provider.ValidateRelPath(job.Targets[i].Prefix)
		if err != nil {
			return err
		}
		job.Targets[i].Prefix = p
	}

	if job.SyncMode != "" && !job.SyncMode.Valid() {
		return fmt.Errorf("%w: invalid sync_mode %q", domain.ErrInvalidInput, job.SyncMode)
	}
	if job.ConflictPolicy != "" && !job.ConflictPolicy.Valid() {
		return fmt.Errorf("%w: invalid conflict_policy %q", domain.ErrInvalidInput, job.ConflictPolicy)
	}
	if cronSpec := strings.TrimSpace(job.ScheduleCron); cronSpec != "" {
		if _, err := scheduler.ParseSchedule(cronSpec); err != nil {
			return fmt.Errorf("%w: invalid schedule_cron: %v", domain.ErrInvalidInput, err)
		}
		job.ScheduleCron = cronSpec
	}
	if job.Concurrency <= 0 {
		job.Concurrency = a.cfg.MaxWorkers
	}
	return nil
}

func buildPinnedPlanRequest(pf domain.PinnedFolder, tgt domain.FolderTarget) syncer.PlanRequest {
	req := syncer.DefaultPlanRequest()
	req.PairKey = fmt.Sprintf("pinned:%s:%s:%s", pf.ID, tgt.EndpointID, tgt.RemotePrefix)
	req.Source = domain.EndpointRef{EndpointID: "pinned:" + pf.ID, Prefix: ""}
	req.Target = domain.EndpointRef{EndpointID: tgt.EndpointID, Prefix: tgt.RemotePrefix}
	req.Mode = tgt.SyncMode
	if req.Mode == "" {
		req.Mode = domain.SyncTwoWay
	}
	req.ConflictPolicy = tgt.ConflictPolicy
	if req.ConflictPolicy == "" {
		req.ConflictPolicy = domain.ConflictKeepBoth
	}
	req.IgnoreRules = pf.IgnoreRules
	return req
}

func buildEndpointNetGuardRules(endpointID string, hosts []string, allowLAN bool, now time.Time) []domain.NetGuardRule {
	if len(hosts) == 0 {
		return nil
	}
	rules := make([]domain.NetGuardRule, 0, len(hosts))
	for i, raw := range hosts {
		pattern, ports, ok := parseEndpointHostSpec(raw)
		if !ok {
			continue
		}
		rules = append(rules, domain.NetGuardRule{
			ID:          fmt.Sprintf("ep:%s:%d", endpointID, i),
			EndpointID:  endpointID,
			HostPattern: pattern,
			Ports:       ports,
			AllowLANIP:  allowLAN,
			Enabled:     true,
			Reason:      "endpoint",
			CreatedAt:   now,
		})
	}
	return rules
}

func parseEndpointHostSpec(raw string) (pattern string, ports []int, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil, false
	}
	if h, pStr, err := net.SplitHostPort(s); err == nil {
		port, pErr := strconv.Atoi(pStr)
		if pErr != nil || port <= 0 || port > 65535 {
			return "", nil, false
		}
		h = strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(h), "[]"), "."))
		if h == "" {
			return "", nil, false
		}
		return h, []int{port}, true
	}
	h := strings.ToLower(strings.TrimSuffix(strings.Trim(s, "[]"), "."))
	if h == "" {
		return "", nil, false
	}
	return h, nil, true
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

func isSecurityOrDomainError(err error) bool {
	return errors.Is(err, domain.ErrNotFound) ||
		errors.Is(err, domain.ErrInvalidInput) ||
		errors.Is(err, domain.ErrPathTraversal) ||
		errors.Is(err, domain.ErrNetGuardBlocked) ||
		errors.Is(err, domain.ErrVaultLocked) ||
		errors.Is(err, domain.ErrHostKeyMismatch) ||
		errors.Is(err, domain.ErrHostKeyUntrusted) ||
		errors.Is(err, domain.ErrUnsupported)
}

func sanitizeArchiveSlug(name, fallbackID string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(name) {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_':
			b.WriteRune(r)
		case unicode.IsSpace(r) || r == '.' || r == '/' || r == '\\' || r == ':':
			b.WriteByte('-')
		}
	}
	slug := strings.Trim(b.String(), "-. ")
	if slug != "" {
		if clean, err := provider.ValidateRelPath(slug); err == nil && clean != "" {
			return clean
		}
	}
	if clean, err := provider.ValidateRelPath(fallbackID); err == nil && clean != "" {
		return clean
	}
	return "source"
}

func parseDedupDeleteError(raw string) api.DedupDeleteError {
	// Format from dedup.ExecuteDeletePlan: "<endpointID>:<path>: <action>: <err>"
	ep, rest, ok := strings.Cut(raw, ":")
	if ok && !strings.HasPrefix(raw, "group ") {
		if p, msg, ok2 := strings.Cut(rest, ":"); ok2 {
			return api.DedupDeleteError{
				EndpointID: strings.TrimSpace(ep),
				Path:       strings.TrimSpace(p),
				Error:      strings.TrimSpace(msg),
			}
		}
	}
	return api.DedupDeleteError{Error: raw}
}
