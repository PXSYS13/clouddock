package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/PXSYS13/clouddock/internal/api"
	"github.com/PXSYS13/clouddock/internal/config"
	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider/local"
	"github.com/PXSYS13/clouddock/internal/security"
	"github.com/google/uuid"
)

func (a *App) ExportConfig(ctx context.Context, passphrase string) (api.ConfigExportResponse, error) {
	endpoints, err := a.store.ListEndpoints(ctx)
	if err != nil {
		return api.ConfigExportResponse{}, err
	}

	exportedEndpoints := make([]security.ExportedEndpoint, 0, len(endpoints))
	for _, ep := range endpoints {
		fullEP, credsEnc, err := a.store.GetEndpoint(ctx, ep.ID)
		if err != nil {
			return api.ConfigExportResponse{}, err
		}
		item := security.ExportedEndpoint{Endpoint: fullEP}
		if len(credsEnc) > 0 {
			creds, decErr := a.vault.DecryptCredentials(fullEP.ID, credsEnc)
			if decErr != nil {
				return api.ConfigExportResponse{}, fmt.Errorf("decrypt credentials for endpoint %s: %w", fullEP.ID, decErr)
			}
			item.Credentials = &creds
		}
		exportedEndpoints = append(exportedEndpoints, item)
	}

	pinned, err := a.store.ListPinnedFolders(ctx)
	if err != nil {
		return api.ConfigExportResponse{}, err
	}
	jobs, err := a.store.ListJobs(ctx)
	if err != nil {
		return api.ConfigExportResponse{}, err
	}
	rules, err := a.store.ListNetGuardRules(ctx)
	if err != nil {
		return api.ConfigExportResponse{}, err
	}
	settingsResp, err := a.GetSettings(ctx)
	if err != nil {
		return api.ConfigExportResponse{}, err
	}

	settingsMap := map[string]string{
		settingBandwidthLimitKBps: strconv.Itoa(settingsResp.BandwidthLimitKBps),
		settingPreserveVersions:   strconv.FormatBool(settingsResp.PreserveVersionsDefault),
	}

	now := time.Now().UTC()
	bundle := security.ConfigBundle{
		FormatVersion:    security.BackupFormatVer,
		CloudDockVersion: config.Version,
		ExportedAt:       now,
		Endpoints:        exportedEndpoints,
		PinnedFolders:    pinned,
		Jobs:             jobs,
		NetGuardRules:    rules,
		Settings:         settingsMap,
	}

	encrypted, err := security.EncryptConfigBundle(bundle, passphrase)
	if err != nil {
		return api.ConfigExportResponse{}, err
	}

	return api.ConfigExportResponse{
		Filename: fmt.Sprintf("clouddock-backup-%s.cdbackup", now.Format("20060102-150405")),
		Bundle:   json.RawMessage(encrypted),
	}, nil
}

func (a *App) ImportConfig(ctx context.Context, req api.ConfigImportRequest) (api.ConfigImportResponse, error) {
	bundle, err := security.DecryptConfigBundle(req.Bundle, req.Passphrase)
	if err != nil {
		return api.ConfigImportResponse{}, err
	}

	// Load existing state first and fail closed on any store read error.
	existingEPList, err := a.store.ListEndpoints(ctx)
	if err != nil {
		return api.ConfigImportResponse{}, fmt.Errorf("list existing endpoints: %w", err)
	}
	existingEPs := make(map[string]domain.Endpoint, len(existingEPList))
	for _, ep := range existingEPList {
		existingEPs[ep.ID] = ep
	}

	existingPinnedList, err := a.store.ListPinnedFolders(ctx)
	if err != nil {
		return api.ConfigImportResponse{}, fmt.Errorf("list existing pinned folders: %w", err)
	}
	existingPinned := make(map[string]bool, len(existingPinnedList))
	for _, pf := range existingPinnedList {
		existingPinned[pf.ID] = true
	}

	existingJobList, err := a.store.ListJobs(ctx)
	if err != nil {
		return api.ConfigImportResponse{}, fmt.Errorf("list existing jobs: %w", err)
	}
	existingJobs := make(map[string]bool, len(existingJobList))
	for _, j := range existingJobList {
		existingJobs[j.ID] = true
	}

	existingRuleList, err := a.store.ListNetGuardRules(ctx)
	if err != nil {
		return api.ConfigImportResponse{}, fmt.Errorf("list existing netguard rules: %w", err)
	}
	existingRules := make(map[string]bool, len(existingRuleList))
	for _, r := range existingRuleList {
		existingRules[r.ID] = true
	}

	// Pre-validate every item in the decrypted bundle before mutating state.
	validatedEndpoints := make([]security.ExportedEndpoint, 0, len(bundle.Endpoints))
	seenBundleEPIDs := make(map[string]bool, len(bundle.Endpoints))
	mergedEPs := make(map[string]domain.Endpoint, len(existingEPs)+len(bundle.Endpoints))
	for id, ep := range existingEPs {
		mergedEPs[id] = ep
	}

	for i, item := range bundle.Endpoints {
		ep := item.Endpoint
		ep.ID = strings.TrimSpace(ep.ID)
		ep.Name = strings.TrimSpace(ep.Name)
		if !isValidEndpointID(ep.ID) || ep.Name == "" || !ep.Kind.Valid() {
			return api.ConfigImportResponse{}, fmt.Errorf("%w: invalid endpoint at index %d", domain.ErrInvalidInput, i)
		}
		if seenBundleEPIDs[ep.ID] {
			return api.ConfigImportResponse{}, fmt.Errorf("%w: duplicate endpoint id %q in backup bundle", domain.ErrInvalidInput, ep.ID)
		}
		seenBundleEPIDs[ep.ID] = true

		cfgMap := cloneStringMap(ep.Config)
		if ep.Kind == domain.ProviderLocal {
			if strings.EqualFold(strings.TrimSpace(cfgMap["allow_unc"]), "true") {
				return api.ConfigImportResponse{}, fmt.Errorf("%w: allow_unc is not permitted on local endpoints", domain.ErrPathTraversal)
			}
			delete(cfgMap, "allow_unc")
			if strings.TrimSpace(cfgMap["root_path"]) == "" {
				return api.ConfigImportResponse{}, fmt.Errorf("%w: local endpoint %s requires config.root_path", domain.ErrInvalidInput, ep.ID)
			}
			if err := local.ValidateLocalOSPath(cfgMap["root_path"]); err != nil {
				return api.ConfigImportResponse{}, err
			}
			if err := rejectInsideDataDir(cfgMap["root_path"], a.cfg.DataDir); err != nil {
				return api.ConfigImportResponse{}, err
			}
		}
		hosts := cleanHostList(ep.AllowedHosts)
		for _, h := range hosts {
			if err := validateNetGuardPattern(h); err != nil {
				return api.ConfigImportResponse{}, err
			}
		}
		ep.Config = cfgMap
		ep.AllowedHosts = hosts

		existingEP, existsInExisting := existingEPs[ep.ID]
		willWrite := req.Overwrite || !existsInExisting
		if willWrite {
			epMerged := ep
			if item.Credentials != nil && hasAnyCredentials(*item.Credentials) {
				epMerged.HasCredentials = true
			} else if req.Overwrite && existsInExisting && existingEP.HasCredentials {
				epMerged.HasCredentials = true
			} else {
				epMerged.HasCredentials = false
			}
			mergedEPs[ep.ID] = epMerged
		}

		validatedEndpoints = append(validatedEndpoints, security.ExportedEndpoint{
			Endpoint:    ep,
			Credentials: item.Credentials,
		})
	}

	mergedLookup := func(id string) (domain.Endpoint, error) {
		ep, ok := mergedEPs[id]
		if !ok {
			return domain.Endpoint{}, fmt.Errorf("%w: endpoint %q not found", domain.ErrNotFound, id)
		}
		return ep, nil
	}

	// Pre-validate virtual/meta endpoints (configs, passphrases, acyclicity, nesting depth & node budget)
	// against the merged post-import endpoint graph.
	for _, item := range validatedEndpoints {
		ep := item.Endpoint
		existingEP, existsInExisting := existingEPs[ep.ID]
		if !req.Overwrite && existsInExisting {
			continue
		}
		switch ep.Kind {
		case domain.ProviderCrypt:
			requirePassphrase := true
			if existsInExisting && existingEP.Kind == domain.ProviderCrypt && existingEP.HasCredentials &&
				(item.Credentials == nil || !hasAnyCredentials(*item.Credentials)) {
				requirePassphrase = false
			}
			if err := validateCryptEndpointWithLookup(mergedLookup, ep.ID, ep.Config, item.Credentials, requirePassphrase); err != nil {
				return api.ConfigImportResponse{}, err
			}
		case domain.ProviderCompress:
			if err := validateCompressEndpointWithLookup(mergedLookup, ep.ID, ep.Config); err != nil {
				return api.ConfigImportResponse{}, err
			}
		case domain.ProviderUnion:
			if err := validateUnionEndpointWithLookup(mergedLookup, ep.ID, ep.Config); err != nil {
				return api.ConfigImportResponse{}, err
			}
		}
	}
	// Verify untouched existing meta endpoints remain acyclic and within depth/node limits after overwrites.
	for id, ep := range mergedEPs {
		if seenBundleEPIDs[id] {
			continue
		}
		switch ep.Kind {
		case domain.ProviderCrypt:
			if err := validateCryptEndpointWithLookup(mergedLookup, ep.ID, ep.Config, nil, false); err != nil {
				return api.ConfigImportResponse{}, err
			}
		case domain.ProviderCompress:
			if err := validateCompressEndpointWithLookup(mergedLookup, ep.ID, ep.Config); err != nil {
				return api.ConfigImportResponse{}, err
			}
		case domain.ProviderUnion:
			if err := validateUnionEndpointWithLookup(mergedLookup, ep.ID, ep.Config); err != nil {
				return api.ConfigImportResponse{}, err
			}
		}
	}

	validatedRules := make([]domain.NetGuardRule, 0, len(bundle.NetGuardRules))
	explicitRulesByEP := make(map[string]int)
	for i, rule := range bundle.NetGuardRules {
		pattern := strings.TrimSpace(rule.HostPattern)
		if pattern == "" || pattern == "*" || pattern == "*." {
			return api.ConfigImportResponse{}, fmt.Errorf("%w: empty netguard rule at index %d", domain.ErrInvalidInput, i)
		}
		if len(rule.Ports) == 0 {
			if h, pStr, splitErr := net.SplitHostPort(pattern); splitErr == nil {
				p, pErr := strconv.Atoi(pStr)
				if pErr != nil || p < 1 || p > 65535 {
					return api.ConfigImportResponse{}, fmt.Errorf("%w: invalid port in netguard rule %d", domain.ErrInvalidInput, i)
				}
				pattern = h
				rule.Ports = []int{p}
			}
		}
		for _, p := range rule.Ports {
			if p < 1 || p > 65535 {
				return api.ConfigImportResponse{}, fmt.Errorf("%w: invalid port %d in netguard rule %d", domain.ErrInvalidInput, p, i)
			}
		}
		rule.HostPattern = strings.ToLower(strings.TrimSuffix(strings.Trim(pattern, "[]"), "."))
		if err := validateNetGuardPattern(rule.HostPattern); err != nil {
			return api.ConfigImportResponse{}, err
		}
		if rule.AllowLANIP && strings.HasPrefix(rule.HostPattern, "*.") && !isLANHostPattern(rule.HostPattern) {
			rule.AllowLANIP = false
		}
		if strings.TrimSpace(rule.ID) == "" {
			rule.ID = "rule-" + uuid.NewString()
		}
		if rule.CreatedAt.IsZero() {
			rule.CreatedAt = time.Now().UTC()
		}
		if rule.EndpointID != "" {
			explicitRulesByEP[rule.EndpointID]++
		}
		validatedRules = append(validatedRules, rule)
	}

	mergedPinnedIDs := make(map[string]bool, len(existingPinned)+len(bundle.PinnedFolders))
	for id := range existingPinned {
		mergedPinnedIDs[id] = true
	}
	validatedPinned := make([]domain.PinnedFolder, 0, len(bundle.PinnedFolders))
	for _, pf := range bundle.PinnedFolders {
		if strings.TrimSpace(pf.ID) == "" {
			pf.ID = "pin-" + uuid.NewString()
		}
		if err := normalizeAndValidatePinned(&pf); err != nil {
			return api.ConfigImportResponse{}, err
		}
		if err := rejectInsideDataDir(pf.LocalPath, a.cfg.DataDir); err != nil {
			return api.ConfigImportResponse{}, err
		}
		if req.Overwrite || !existingPinned[pf.ID] {
			for _, tgt := range pf.Targets {
				if _, ok := mergedEPs[tgt.EndpointID]; !ok {
					return api.ConfigImportResponse{}, fmt.Errorf("%w: pinned folder %q references unknown endpoint %q", domain.ErrInvalidInput, pf.ID, tgt.EndpointID)
				}
			}
			mergedPinnedIDs[pf.ID] = true
		}
		validatedPinned = append(validatedPinned, pf)
	}

	validatedJobs := make([]domain.SyncJob, 0, len(bundle.Jobs))
	for _, job := range bundle.Jobs {
		if strings.TrimSpace(job.ID) == "" {
			job.ID = "job-" + uuid.NewString()
		}
		if err := a.normalizeAndValidateJob(&job); err != nil {
			return api.ConfigImportResponse{}, err
		}
		if req.Overwrite || !existingJobs[job.ID] {
			if job.Type == domain.JobPinnedSync && strings.TrimSpace(job.PinnedFolderID) != "" {
				if !mergedPinnedIDs[job.PinnedFolderID] {
					return api.ConfigImportResponse{}, fmt.Errorf("%w: job %q references unknown pinned_folder_id %q", domain.ErrInvalidInput, job.ID, job.PinnedFolderID)
				}
			}
			if srcEP := strings.TrimSpace(job.Source.EndpointID); srcEP != "" {
				if _, ok := mergedEPs[srcEP]; !ok {
					return api.ConfigImportResponse{}, fmt.Errorf("%w: job %q references unknown source endpoint %q", domain.ErrInvalidInput, job.ID, srcEP)
				}
			}
			for _, tgt := range job.Targets {
				if tgtEP := strings.TrimSpace(tgt.EndpointID); tgtEP != "" {
					if _, ok := mergedEPs[tgtEP]; !ok {
						return api.ConfigImportResponse{}, fmt.Errorf("%w: job %q references unknown target endpoint %q", domain.ErrInvalidInput, job.ID, tgtEP)
					}
				}
			}
		}
		validatedJobs = append(validatedJobs, job)
	}

	var settingsUpdate api.AppSettingsUpdateRequest
	settingsCount := 0
	if rawBW, ok := bundle.Settings[settingBandwidthLimitKBps]; ok {
		parsedBW, pErr := strconv.Atoi(strings.TrimSpace(rawBW))
		if pErr != nil || parsedBW < 0 {
			return api.ConfigImportResponse{}, fmt.Errorf("%w: invalid %s setting %q", domain.ErrInvalidInput, settingBandwidthLimitKBps, rawBW)
		}
		applySetting := req.Overwrite
		if !applySetting {
			_, getErr := a.store.GetSetting(ctx, settingBandwidthLimitKBps)
			if errors.Is(getErr, domain.ErrNotFound) {
				applySetting = true
			} else if getErr != nil {
				return api.ConfigImportResponse{}, fmt.Errorf("check setting %s: %w", settingBandwidthLimitKBps, getErr)
			}
		}
		if applySetting {
			settingsUpdate.BandwidthLimitKBps = &parsedBW
			settingsCount++
		}
	}
	if rawPV, ok := bundle.Settings[settingPreserveVersions]; ok {
		pv, pErr := strconv.ParseBool(strings.TrimSpace(rawPV))
		if pErr != nil {
			return api.ConfigImportResponse{}, fmt.Errorf("%w: invalid %s setting %q", domain.ErrInvalidInput, settingPreserveVersions, rawPV)
		}
		applySetting := req.Overwrite
		if !applySetting {
			_, getErr := a.store.GetSetting(ctx, settingPreserveVersions)
			if errors.Is(getErr, domain.ErrNotFound) {
				applySetting = true
			} else if getErr != nil {
				return api.ConfigImportResponse{}, fmt.Errorf("check setting %s: %w", settingPreserveVersions, getErr)
			}
		}
		if applySetting {
			settingsUpdate.PreserveVersionsDefault = &pv
			settingsCount++
		}
	}

	var resp api.ConfigImportResponse
	now := time.Now().UTC()
	writtenEPs := make(map[string]domain.Endpoint, len(validatedEndpoints))

	for _, item := range validatedEndpoints {
		ep := item.Endpoint
		existingEP, existsInExisting := existingEPs[ep.ID]
		if !req.Overwrite && existsInExisting {
			continue
		}
		var credsEnc []byte
		if item.Credentials != nil && hasAnyCredentials(*item.Credentials) {
			var encErr error
			credsEnc, encErr = a.vault.EncryptCredentials(ep.ID, *item.Credentials)
			if encErr != nil {
				return api.ConfigImportResponse{}, fmt.Errorf("re-encrypt credentials for %s: %w", ep.ID, encErr)
			}
			ep.HasCredentials = true
		} else if req.Overwrite && existsInExisting && existingEP.HasCredentials {
			ep.HasCredentials = true
		} else {
			ep.HasCredentials = false
		}
		if ep.CreatedAt.IsZero() {
			ep.CreatedAt = now
		}
		ep.UpdatedAt = now
		if err := a.store.SaveEndpoint(ctx, ep, credsEnc); err != nil {
			return api.ConfigImportResponse{}, err
		}
		writtenEPs[ep.ID] = ep
		resp.EndpointsImported++
	}

	// Reconcile endpoint-scoped NetGuard rules in SQLite so overwritten/imported endpoints never retain stale rules
	// or rely solely on in-memory defaults without DB persistence.
	for epID, ep := range writtenEPs {
		if ep.Kind == domain.ProviderLocal || ep.Kind == domain.ProviderCrypt || ep.Kind == domain.ProviderCompress || ep.Kind == domain.ProviderUnion {
			if err := a.store.ReplaceEndpointNetGuardRules(ctx, epID, nil); err != nil {
				return api.ConfigImportResponse{}, err
			}
			continue
		}
		if explicitRulesByEP[epID] > 0 {
			if req.Overwrite {
				if err := a.store.ReplaceEndpointNetGuardRules(ctx, epID, nil); err != nil {
					return api.ConfigImportResponse{}, err
				}
			}
			continue
		}
		defaultHosts, allowLAN := security.ProviderDefaultHosts(ep.Kind, ep.Config)
		hosts := cleanHostList(ep.AllowedHosts)
		if len(hosts) == 0 {
			hosts = defaultHosts
		}
		ngRules := buildEndpointNetGuardRules(ep.ID, hosts, allowLAN, parseExplicitAllowLAN(ep.Config), now)
		if err := a.store.ReplaceEndpointNetGuardRules(ctx, ep.ID, ngRules); err != nil {
			return api.ConfigImportResponse{}, err
		}
	}

	for _, rule := range validatedRules {
		if !req.Overwrite && existingRules[rule.ID] {
			continue
		}
		if err := a.store.SaveNetGuardRule(ctx, rule); err != nil {
			return api.ConfigImportResponse{}, err
		}
		resp.RulesImported++
	}

	for _, pf := range validatedPinned {
		if !req.Overwrite && existingPinned[pf.ID] {
			continue
		}
		if pf.CreatedAt.IsZero() {
			pf.CreatedAt = now
		}
		pf.UpdatedAt = now
		if err := a.store.SavePinnedFolder(ctx, pf); err != nil {
			return api.ConfigImportResponse{}, err
		}
		resp.PinnedImported++
	}

	for _, job := range validatedJobs {
		if !req.Overwrite && existingJobs[job.ID] {
			continue
		}
		if job.CreatedAt.IsZero() {
			job.CreatedAt = now
		}
		job.UpdatedAt = now
		if err := a.store.SaveJob(ctx, job); err != nil {
			return api.ConfigImportResponse{}, err
		}
		resp.JobsImported++
	}

	if settingsCount > 0 {
		if _, err := a.UpdateSettings(ctx, settingsUpdate); err != nil {
			return api.ConfigImportResponse{}, err
		}
		resp.SettingsImported = settingsCount
	}

	if err := loadNetGuardRulesOnStartup(ctx, a.store, a.netguard); err != nil {
		return api.ConfigImportResponse{}, fmt.Errorf("reload netguard rules after import: %w", err)
	}
	if err := a.reloadAutomationErr(ctx); err != nil {
		return api.ConfigImportResponse{}, fmt.Errorf("reload automation after import: %w", err)
	}
	return resp, nil
}
