package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/PXSYS13/clouddock/internal/api"
	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/indexer"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/crypt"
	"github.com/PXSYS13/clouddock/internal/provider/local"
	"github.com/PXSYS13/clouddock/internal/provider/sftp"
	"github.com/PXSYS13/clouddock/internal/provider/union"
	"github.com/PXSYS13/clouddock/internal/security"
	"github.com/google/uuid"
)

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
	switch req.Kind {
	case domain.ProviderCrypt:
		if err := a.validateCryptEndpoint(ctx, id, cfgMap, req.Credentials, true); err != nil {
			return domain.Endpoint{}, err
		}
	case domain.ProviderCompress:
		if err := a.validateCompressEndpoint(ctx, id, cfgMap); err != nil {
			return domain.Endpoint{}, err
		}
	case domain.ProviderUnion:
		if err := a.validateUnionEndpoint(ctx, id, cfgMap); err != nil {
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

	ngRules := buildEndpointNetGuardRules(id, hosts, allowLAN, parseExplicitAllowLAN(cfgMap), now)
	if err := a.store.ReplaceEndpointNetGuardRules(ctx, id, ngRules); err != nil {
		return domain.Endpoint{}, err
	}
	syncEndpointNetGuardRules(a.netguard, id, ngRules)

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

	switch kind {
	case domain.ProviderCrypt:
		requirePassphrase := existing.Kind != domain.ProviderCrypt || existingCreds.Passphrase == ""
		if err := a.validateCryptEndpoint(ctx, id, cfgMap, req.Credentials, requirePassphrase); err != nil {
			return domain.Endpoint{}, err
		}
	case domain.ProviderCompress:
		if err := a.validateCompressEndpoint(ctx, id, cfgMap); err != nil {
			return domain.Endpoint{}, err
		}
	case domain.ProviderUnion:
		if err := a.validateUnionEndpoint(ctx, id, cfgMap); err != nil {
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

	ngRules := buildEndpointNetGuardRules(id, hosts, allowLAN, parseExplicitAllowLAN(cfgMap), now)
	if err := a.store.ReplaceEndpointNetGuardRules(ctx, id, ngRules); err != nil {
		return domain.Endpoint{}, err
	}
	syncEndpointNetGuardRules(a.netguard, id, ngRules)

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

type endpointLookupFn func(id string) (domain.Endpoint, error)

func (a *App) storeEndpointLookup(ctx context.Context) endpointLookupFn {
	return func(id string) (domain.Endpoint, error) {
		ep, _, err := a.store.GetEndpoint(ctx, id)
		return ep, err
	}
}

func (a *App) validateCryptEndpoint(ctx context.Context, selfID string, cfgMap map[string]string, creds *domain.EndpointCredentials, requirePassphrase bool) error {
	return validateCryptEndpointWithLookup(a.storeEndpointLookup(ctx), selfID, cfgMap, creds, requirePassphrase)
}

func validateCryptEndpointWithLookup(lookup endpointLookupFn, selfID string, cfgMap map[string]string, creds *domain.EndpointCredentials, requirePassphrase bool) error {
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
	if err := validateMetaRootPrefix(cfgMap); err != nil {
		return err
	}
	if requirePassphrase && (creds == nil || creds.Passphrase == "") {
		return fmt.Errorf("%w: crypt endpoint requires credentials.passphrase", domain.ErrInvalidInput)
	}
	budget := maxTotalMetaNodes - 1
	return validateMetaDescendant(lookup, baseID, map[string]bool{selfID: true}, 1, &budget)
}

func (a *App) validateCompressEndpoint(ctx context.Context, selfID string, cfgMap map[string]string) error {
	return validateCompressEndpointWithLookup(a.storeEndpointLookup(ctx), selfID, cfgMap)
}

func validateCompressEndpointWithLookup(lookup endpointLookupFn, selfID string, cfgMap map[string]string) error {
	baseID := strings.TrimSpace(cfgMap["base_endpoint_id"])
	if baseID == "" {
		return fmt.Errorf("%w: compress endpoint requires config.base_endpoint_id", domain.ErrInvalidInput)
	}
	if baseID == selfID {
		return fmt.Errorf("%w: compress endpoint cannot reference itself", domain.ErrInvalidInput)
	}
	switch strings.ToLower(strings.TrimSpace(cfgMap["level"])) {
	case "", "default", "fastest", "better", "best":
	default:
		return fmt.Errorf("%w: invalid compress level %q", domain.ErrInvalidInput, cfgMap["level"])
	}
	if rawSkip := strings.TrimSpace(cfgMap["skip_incompressible"]); rawSkip != "" {
		if _, err := strconv.ParseBool(rawSkip); err != nil {
			return fmt.Errorf("%w: invalid compress skip_incompressible %q", domain.ErrInvalidInput, cfgMap["skip_incompressible"])
		}
	}
	if err := validateMetaRootPrefix(cfgMap); err != nil {
		return err
	}
	budget := maxTotalMetaNodes - 1
	return validateMetaDescendant(lookup, baseID, map[string]bool{selfID: true}, 1, &budget)
}

func (a *App) validateUnionEndpoint(ctx context.Context, selfID string, cfgMap map[string]string) error {
	return validateUnionEndpointWithLookup(a.storeEndpointLookup(ctx), selfID, cfgMap)
}

func validateUnionEndpointWithLookup(lookup endpointLookupFn, selfID string, cfgMap map[string]string) error {
	upstreamIDs, err := parseUnionUpstreamIDs(cfgMap["upstream_ids"])
	if err != nil {
		return err
	}
	switch strings.TrimSpace(cfgMap["create_policy"]) {
	case "", union.PolicyMFS, union.PolicyFirst, union.PolicyRoundRobin, union.PolicyAll:
	default:
		return fmt.Errorf("%w: invalid union create_policy %q", domain.ErrInvalidInput, cfgMap["create_policy"])
	}
	if err := validateMetaRootPrefix(cfgMap); err != nil {
		return err
	}
	visited := map[string]bool{selfID: true}
	budget := maxTotalMetaNodes - 1
	for _, uid := range upstreamIDs {
		if uid == selfID {
			return fmt.Errorf("%w: union endpoint cannot reference itself", domain.ErrInvalidInput)
		}
		if err := validateMetaDescendant(lookup, uid, visited, 1, &budget); err != nil {
			return err
		}
	}
	return nil
}

func validateMetaDescendant(lookup endpointLookupFn, targetID string, visited map[string]bool, depth int, budget *int) error {
	if visited[targetID] {
		return fmt.Errorf("%w: cyclic virtual endpoint reference detected for %q", domain.ErrInvalidInput, targetID)
	}
	if depth > maxMetaNestingDepth {
		return fmt.Errorf("%w: virtual wrapper nesting depth exceeds %d", domain.ErrInvalidInput, maxMetaNestingDepth)
	}
	if *budget <= 0 {
		return fmt.Errorf("%w: virtual endpoint graph exceeds maximum %d nodes", domain.ErrInvalidInput, maxTotalMetaNodes)
	}
	*budget--

	baseEp, err := lookup(targetID)
	if err != nil {
		return fmt.Errorf("resolve base endpoint %q: %w", targetID, err)
	}
	branchVisited := cloneBoolMap(visited)
	branchVisited[targetID] = true

	switch baseEp.Kind {
	case domain.ProviderCrypt, domain.ProviderCompress:
		nextID := strings.TrimSpace(baseEp.Config["base_endpoint_id"])
		if nextID == "" {
			return fmt.Errorf("%w: nested %s endpoint %q missing base_endpoint_id", domain.ErrInvalidInput, baseEp.Kind, baseEp.ID)
		}
		return validateMetaDescendant(lookup, nextID, branchVisited, depth+1, budget)
	case domain.ProviderUnion:
		uids, err := parseUnionUpstreamIDs(baseEp.Config["upstream_ids"])
		if err != nil {
			return err
		}
		for _, uid := range uids {
			if err := validateMetaDescendant(lookup, uid, branchVisited, depth+1, budget); err != nil {
				return err
			}
		}
		return nil
	default:
		return nil
	}
}

func isValidEndpointID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, r := range id {
		if r == '|' || unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validateMetaRootPrefix(cfgMap map[string]string) error {
	rootPrefix := cfgMap["root_prefix"]
	if rootPrefix == "" {
		rootPrefix = cfgMap["root_path"]
	}
	if rootPrefix != "" {
		if _, err := provider.ValidateRelPath(rootPrefix); err != nil {
			return err
		}
	}
	return nil
}

func parseUnionUpstreamIDs(raw string) ([]string, error) {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	seen := make(map[string]bool, len(parts))
	for _, p := range parts {
		id := strings.TrimSpace(p)
		if id == "" {
			continue
		}
		if seen[id] {
			return nil, fmt.Errorf("%w: duplicate union upstream_id %q", domain.ErrInvalidInput, id)
		}
		seen[id] = true
		out = append(out, id)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: union endpoint requires at least one upstream_id in config.upstream_ids", domain.ErrInvalidInput)
	}
	if len(out) > maxUnionUpstreams {
		return nil, fmt.Errorf("%w: union upstream_ids exceeds maximum %d", domain.ErrInvalidInput, maxUnionUpstreams)
	}
	return out, nil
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
