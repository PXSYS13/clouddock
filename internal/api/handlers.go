package api

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/store"
	"github.com/PXSYS13/clouddock/internal/versions"
)

func nonNilSlice[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func parseLimitParam(r *http.Request, defaultVal, maxVal int) (int, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("limit"))
	if raw == "" {
		return defaultVal, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0, domain.ErrInvalidInput
	}
	if n > maxVal {
		n = maxVal
	}
	return n, nil
}

func requirePathID(r *http.Request) (string, error) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		return "", domain.ErrInvalidInput
	}
	return id, nil
}

// Health & Status

func (s *server) handleHealth(w http.ResponseWriter, r *http.Request) {
	resp := s.svc.Health(r.Context())
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleStatus(w http.ResponseWriter, r *http.Request) {
	resp, err := s.svc.Status(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// Endpoints (Clouds & NAS)

func (s *server) handleListEndpoints(w http.ResponseWriter, r *http.Request) {
	items, err := s.svc.ListEndpoints(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Endpoints []domain.Endpoint `json:"endpoints"`
	}{
		Endpoints: nonNilSlice(items),
	})
}

func (s *server) handleCreateEndpoint(w http.ResponseWriter, r *http.Request) {
	var req EndpointUpsertRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	ep, err := s.svc.CreateEndpoint(r.Context(), req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, ep)
}

func (s *server) handleUpdateEndpoint(w http.ResponseWriter, r *http.Request) {
	id, err := requirePathID(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var req EndpointUpsertRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	ep, err := s.svc.UpdateEndpoint(r.Context(), id, req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ep)
}

func (s *server) handleDeleteEndpoint(w http.ResponseWriter, r *http.Request) {
	id, err := requirePathID(r)
	if err != nil {
		writeError(w, err)
		return
	}
	if err := s.svc.DeleteEndpoint(r.Context(), id); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) handleTestEndpoint(w http.ResponseWriter, r *http.Request) {
	id, err := requirePathID(r)
	if err != nil {
		writeError(w, err)
		return
	}
	resp, err := s.svc.TestEndpoint(r.Context(), id)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleIndexEndpoint(w http.ResponseWriter, r *http.Request) {
	id, err := requirePathID(r)
	if err != nil {
		writeError(w, err)
		return
	}
	resp, err := s.svc.IndexEndpoint(r.Context(), id)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, resp)
}

func (s *server) handleBrowseEndpoint(w http.ResponseWriter, r *http.Request) {
	id, err := requirePathID(r)
	if err != nil {
		writeError(w, err)
		return
	}
	resp, err := s.svc.BrowseEndpoint(r.Context(), id, r.URL.Query().Get("path"))
	if err != nil {
		writeError(w, err)
		return
	}
	resp.Entries = nonNilSlice(resp.Entries)
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleProbeSFTPHostKey(w http.ResponseWriter, r *http.Request) {
	var req ProbeHostKeyRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	host := strings.TrimSpace(req.Host)
	if host == "" {
		writeError(w, domain.ErrInvalidInput)
		return
	}
	port := req.Port
	if port == 0 {
		port = 22
	}
	if port < 1 || port > 65535 {
		writeError(w, domain.ErrInvalidInput)
		return
	}
	resp, err := s.svc.ProbeSFTPHostKey(r.Context(), host, port, req.AllowLAN)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// Local Filesystem (SugarSync drive & folder tree)

func (s *server) handleListFSRoots(w http.ResponseWriter, r *http.Request) {
	roots, err := s.svc.ListFSRoots(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Roots []provider.LocalRoot `json:"roots"`
	}{
		Roots: nonNilSlice(roots),
	})
}

func (s *server) handleBrowseFS(w http.ResponseWriter, r *http.Request) {
	resp, err := s.svc.BrowseFS(r.Context(), r.URL.Query().Get("path"))
	if err != nil {
		writeError(w, err)
		return
	}
	resp.Entries = nonNilSlice(resp.Entries)
	writeJSON(w, http.StatusOK, resp)
}

// Pinned Folders (SugarSync)

func (s *server) handleListPinned(w http.ResponseWriter, r *http.Request) {
	items, err := s.svc.ListPinned(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Pinned []domain.PinnedFolder `json:"pinned"`
	}{
		Pinned: nonNilSlice(items),
	})
}

func (s *server) handleCreatePinned(w http.ResponseWriter, r *http.Request) {
	var req domain.PinnedFolder
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	pf, err := s.svc.CreatePinned(r.Context(), req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, pf)
}

func (s *server) handleUpdatePinned(w http.ResponseWriter, r *http.Request) {
	id, err := requirePathID(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var req domain.PinnedFolder
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	pf, err := s.svc.UpdatePinned(r.Context(), id, req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, pf)
}

func (s *server) handleDeletePinned(w http.ResponseWriter, r *http.Request) {
	id, err := requirePathID(r)
	if err != nil {
		writeError(w, err)
		return
	}
	if err := s.svc.DeletePinned(r.Context(), id); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) handlePlanPinned(w http.ResponseWriter, r *http.Request) {
	id, err := requirePathID(r)
	if err != nil {
		writeError(w, err)
		return
	}
	resp, err := s.svc.PlanPinned(r.Context(), id)
	if err != nil {
		writeError(w, err)
		return
	}
	resp.Plans = nonNilSlice(resp.Plans)
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleSyncPinned(w http.ResponseWriter, r *http.Request) {
	id, err := requirePathID(r)
	if err != nil {
		writeError(w, err)
		return
	}
	resp, err := s.svc.SyncPinned(r.Context(), id)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, resp)
}

// Jobs, Runs & Tasks

func (s *server) handleListJobs(w http.ResponseWriter, r *http.Request) {
	items, err := s.svc.ListJobs(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Jobs []domain.SyncJob `json:"jobs"`
	}{
		Jobs: nonNilSlice(items),
	})
}

func (s *server) handleCreateJob(w http.ResponseWriter, r *http.Request) {
	var req domain.SyncJob
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	job, err := s.svc.CreateJob(r.Context(), req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, job)
}

func (s *server) handleUpdateJob(w http.ResponseWriter, r *http.Request) {
	id, err := requirePathID(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var req domain.SyncJob
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	job, err := s.svc.UpdateJob(r.Context(), id, req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func (s *server) handleDeleteJob(w http.ResponseWriter, r *http.Request) {
	id, err := requirePathID(r)
	if err != nil {
		writeError(w, err)
		return
	}
	if err := s.svc.DeleteJob(r.Context(), id); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) handlePlanJob(w http.ResponseWriter, r *http.Request) {
	id, err := requirePathID(r)
	if err != nil {
		writeError(w, err)
		return
	}
	resp, err := s.svc.PlanJob(r.Context(), id)
	if err != nil {
		writeError(w, err)
		return
	}
	resp.Plans = nonNilSlice(resp.Plans)
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleRunJob(w http.ResponseWriter, r *http.Request) {
	id, err := requirePathID(r)
	if err != nil {
		writeError(w, err)
		return
	}
	resp, err := s.svc.RunJob(r.Context(), id)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, resp)
}

func (s *server) handleListRuns(w http.ResponseWriter, r *http.Request) {
	limit, err := parseLimitParam(r, 50, 500)
	if err != nil {
		writeError(w, err)
		return
	}
	items, err := s.svc.ListRuns(r.Context(), limit)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Runs []domain.JobRun `json:"runs"`
	}{
		Runs: nonNilSlice(items),
	})
}

func (s *server) handleGetRun(w http.ResponseWriter, r *http.Request) {
	id, err := requirePathID(r)
	if err != nil {
		writeError(w, err)
		return
	}
	resp, err := s.svc.GetRun(r.Context(), id)
	if err != nil {
		writeError(w, err)
		return
	}
	resp.Items = nonNilSlice(resp.Items)
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleListTasks(w http.ResponseWriter, r *http.Request) {
	items, err := s.svc.ListTasks(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Tasks []domain.TaskProgress `json:"tasks"`
	}{
		Tasks: nonNilSlice(items),
	})
}

func (s *server) handleCancelTask(w http.ResponseWriter, r *http.Request) {
	id, err := requirePathID(r)
	if err != nil {
		writeError(w, err)
		return
	}
	if !s.svc.CancelTask(r.Context(), id) {
		writeError(w, domain.ErrNotFound)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		TaskID   string `json:"task_id"`
		Canceled bool   `json:"canceled"`
	}{
		TaskID:   id,
		Canceled: true,
	})
}

// 1-Click Backup Operations

func (s *server) handleArchivePull(w http.ResponseWriter, r *http.Request) {
	var req ArchivePullAPIRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	resp, err := s.svc.ArchivePull(r.Context(), req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, resp)
}

func (s *server) handleFanOut(w http.ResponseWriter, r *http.Request) {
	var req FanOutAPIRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	resp, err := s.svc.FanOut(r.Context(), req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, resp)
}

// Multi-Storage Diff

func (s *server) handleComputeDiff(w http.ResponseWriter, r *http.Request) {
	var req DiffComputeRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	resp, err := s.svc.ComputeDiff(r.Context(), req)
	if err != nil {
		writeError(w, err)
		return
	}
	resp.Refs = nonNilSlice(resp.Refs)
	resp.Items = nonNilSlice(resp.Items)
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleApplyDiff(w http.ResponseWriter, r *http.Request) {
	var req DiffApplyRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	resp, err := s.svc.ApplyDiff(r.Context(), req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, resp)
}

// Cross-Cloud Deduplication

func (s *server) handleScanDedup(w http.ResponseWriter, r *http.Request) {
	var req DedupScanRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	resp, err := s.svc.ScanDedup(r.Context(), req)
	if err != nil {
		writeError(w, err)
		return
	}
	resp.Groups = nonNilSlice(resp.Groups)
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handlePlanDedupDelete(w http.ResponseWriter, r *http.Request) {
	var req DedupDeletePlanRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	resp, err := s.svc.PlanDedupDelete(r.Context(), req)
	if err != nil {
		writeError(w, err)
		return
	}
	resp.Items = nonNilSlice(resp.Items)
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleExecuteDedupDelete(w http.ResponseWriter, r *http.Request) {
	var req DedupDeleteExecuteRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	resp, err := s.svc.ExecuteDedupDelete(r.Context(), req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// Security & NetGuard

func (s *server) handleGetSecurityStatus(w http.ResponseWriter, r *http.Request) {
	resp, err := s.svc.GetSecurityStatus(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleListSecurityRules(w http.ResponseWriter, r *http.Request) {
	items, err := s.svc.ListSecurityRules(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Rules []domain.NetGuardRule `json:"rules"`
	}{
		Rules: nonNilSlice(items),
	})
}

func (s *server) handleCreateSecurityRule(w http.ResponseWriter, r *http.Request) {
	var req domain.NetGuardRule
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	rule, err := s.svc.CreateSecurityRule(r.Context(), req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, rule)
}

func (s *server) handleDeleteSecurityRule(w http.ResponseWriter, r *http.Request) {
	id, err := requirePathID(r)
	if err != nil {
		writeError(w, err)
		return
	}
	if err := s.svc.DeleteSecurityRule(r.Context(), id); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) handleListSecurityLogs(w http.ResponseWriter, r *http.Request) {
	limit, err := parseLimitParam(r, 200, 1000)
	if err != nil {
		writeError(w, err)
		return
	}
	decision := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("decision")))
	switch decision {
	case "", "ALL":
		decision = ""
	case "ALLOW", "BLOCK":
	default:
		writeError(w, domain.ErrInvalidInput)
		return
	}

	entries, err := s.svc.ListSecurityLogs(r.Context(), decision, limit)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Entries []domain.NetAuditEntry `json:"entries"`
	}{
		Entries: nonNilSlice(entries),
	})
}

// Presets, Settings & OAuth2 PKCE

func (s *server) handleListPresets(w http.ResponseWriter, r *http.Request) {
	presets := s.svc.ListPresets(r.Context())
	writeJSON(w, http.StatusOK, struct {
		Presets []provider.Preset `json:"presets"`
	}{
		Presets: nonNilSlice(presets),
	})
}

func (s *server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	resp, err := s.svc.GetSettings(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var req AppSettingsUpdateRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	if req.BandwidthLimitKBps != nil && *req.BandwidthLimitKBps < 0 {
		writeError(w, domain.ErrInvalidInput)
		return
	}
	resp, err := s.svc.UpdateSettings(r.Context(), req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleOAuthStart(w http.ResponseWriter, r *http.Request) {
	kind := domain.ProviderKind(strings.TrimSpace(r.PathValue("kind")))
	if kind == "" {
		writeError(w, domain.ErrInvalidInput)
		return
	}
	var req OAuthStartAPIRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	resp, err := s.svc.StartOAuth(r.Context(), kind, req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleOAuthCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	if strings.TrimSpace(q.Get("error")) != "" {
		http.Redirect(w, r, "/#/storages?oauth=error&reason=denied", http.StatusFound)
		return
	}
	state := strings.TrimSpace(q.Get("state"))
	code := strings.TrimSpace(q.Get("code"))
	if state == "" || code == "" {
		http.Redirect(w, r, "/#/storages?oauth=error&reason=missing_params", http.StatusFound)
		return
	}

	res, err := s.svc.CompleteOAuthCallback(r.Context(), state, code)
	if err != nil {
		http.Redirect(w, r, "/#/storages?oauth=error&reason=exchange_failed", http.StatusFound)
		return
	}

	params := url.Values{}
	params.Set("oauth", "ok")
	if res.Kind != "" {
		params.Set("kind", string(res.Kind))
	}
	if res.EndpointID != "" {
		params.Set("endpoint_id", res.EndpointID)
	}
	http.Redirect(w, r, "/#/storages?"+params.Encode(), http.StatusFound)
}

// Cross-Cloud Search, Version Manager & Portable Config Backup

func (s *server) handleSearchFiles(w http.ResponseWriter, r *http.Request) {
	qVals := r.URL.Query()
	limit, err := parseLimitParam(r, 50, 500)
	if err != nil {
		writeError(w, err)
		return
	}

	offset := 0
	if rawOffset := strings.TrimSpace(qVals.Get("offset")); rawOffset != "" {
		v, pErr := strconv.Atoi(rawOffset)
		if pErr != nil || v < 0 {
			writeError(w, domain.ErrInvalidInput)
			return
		}
		offset = v
	}

	var minSize, maxSize int64
	if rawMin := strings.TrimSpace(qVals.Get("min_size")); rawMin != "" {
		v, pErr := strconv.ParseInt(rawMin, 10, 64)
		if pErr != nil || v < 0 {
			writeError(w, domain.ErrInvalidInput)
			return
		}
		minSize = v
	}
	if rawMax := strings.TrimSpace(qVals.Get("max_size")); rawMax != "" {
		v, pErr := strconv.ParseInt(rawMax, 10, 64)
		if pErr != nil || v < 0 {
			writeError(w, domain.ErrInvalidInput)
			return
		}
		maxSize = v
	}

	onlyFiles, err := parseOptionalBoolParam(qVals.Get("only_files"))
	if err != nil {
		writeError(w, err)
		return
	}
	onlyDirs, err := parseOptionalBoolParam(qVals.Get("only_dirs"))
	if err != nil {
		writeError(w, err)
		return
	}

	sortBy := strings.ToLower(strings.TrimSpace(qVals.Get("sort")))
	if sortBy == "" {
		sortBy = "mod_time"
	}
	sortDesc := sortBy != "name"
	if rawOrder := strings.ToLower(strings.TrimSpace(qVals.Get("order"))); rawOrder != "" {
		switch rawOrder {
		case "desc":
			sortDesc = true
		case "asc":
			sortDesc = false
		default:
			writeError(w, domain.ErrInvalidInput)
			return
		}
	}

	var endpointIDs []string
	seenEP := make(map[string]struct{})
	for _, rawEPs := range qVals["endpoint_id"] {
		for _, part := range strings.Split(rawEPs, ",") {
			id := strings.TrimSpace(part)
			if id == "" {
				continue
			}
			if _, dup := seenEP[id]; dup {
				continue
			}
			if len(endpointIDs) >= 200 {
				writeError(w, domain.ErrInvalidInput)
				return
			}
			seenEP[id] = struct{}{}
			endpointIDs = append(endpointIDs, id)
		}
	}

	res, err := s.svc.SearchFiles(r.Context(), store.SearchQuery{
		Query:       qVals.Get("q"),
		EndpointIDs: endpointIDs,
		Ext:         qVals.Get("ext"),
		MinSize:     minSize,
		MaxSize:     maxSize,
		OnlyFiles:   onlyFiles,
		OnlyDirs:    onlyDirs,
		SortBy:      sortBy,
		SortDesc:    sortDesc,
		Limit:       limit,
		Offset:      offset,
	})
	if err != nil {
		writeError(w, err)
		return
	}
	res.Hits = nonNilSlice(res.Hits)
	writeJSON(w, http.StatusOK, res)
}

func parseOptionalBoolParam(raw string) (bool, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", "false", "0":
		return false, nil
	case "true", "1":
		return true, nil
	default:
		return false, domain.ErrInvalidInput
	}
}

func (s *server) handleListEndpointVersions(w http.ResponseWriter, r *http.Request) {
	id, err := requirePathID(r)
	if err != nil {
		writeError(w, err)
		return
	}
	prefix := r.URL.Query().Get("prefix")
	groups, err := s.svc.ListEndpointVersions(r.Context(), id, prefix)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		EndpointID string                  `json:"endpoint_id"`
		Prefix     string                  `json:"prefix,omitempty"`
		Groups     []versions.VersionGroup `json:"groups"`
	}{
		EndpointID: id,
		Prefix:     prefix,
		Groups:     nonNilSlice(groups),
	})
}

func (s *server) handleRestoreEndpointVersion(w http.ResponseWriter, r *http.Request) {
	id, err := requirePathID(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var req VersionRestoreRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	if strings.TrimSpace(req.VersionPath) == "" {
		writeError(w, domain.ErrInvalidInput)
		return
	}
	ent, err := s.svc.RestoreEndpointVersion(r.Context(), id, req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ent)
}

func (s *server) handlePruneEndpointVersions(w http.ResponseWriter, r *http.Request) {
	id, err := requirePathID(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var req VersionPruneRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	res, err := s.svc.PruneEndpointVersions(r.Context(), id, req)
	if err != nil {
		writeError(w, err)
		return
	}
	res.DeletedPaths = nonNilSlice(res.DeletedPaths)
	writeJSON(w, http.StatusOK, res)
}

func (s *server) handleExportConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req ConfigExportRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	if req.Passphrase == "" {
		writeError(w, domain.ErrInvalidInput)
		return
	}
	resp, err := s.svc.ExportConfig(r.Context(), req.Passphrase)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleImportConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req ConfigImportRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	if req.Passphrase == "" || len(req.Bundle) == 0 {
		writeError(w, domain.ErrInvalidInput)
		return
	}
	resp, err := s.svc.ImportConfig(r.Context(), req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}
