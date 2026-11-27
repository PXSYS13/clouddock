package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/events"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/store"
	"github.com/PXSYS13/clouddock/internal/versions"
)

type fakeService struct {
	err              error
	cancelTaskResult bool

	lastLimit      int
	lastDecision   string
	lastProbeHost  string
	lastProbePort  int
	lastProbeLAN   bool
	lastBrowsePath string
	lastFSPath     string
	lastSearch     store.SearchQuery
}

func (f *fakeService) Health(context.Context) HealthResponse {
	return HealthResponse{Status: "ok", Version: "0.1.0", Time: time.Now().UTC()}
}

func (f *fakeService) Status(context.Context) (DashboardStatus, error) {
	if f.err != nil {
		return DashboardStatus{}, f.err
	}
	return DashboardStatus{Version: "0.1.0", EndpointsCount: 2, IndexedFiles: 42, VaultUnlocked: true}, nil
}

func (f *fakeService) ListEndpoints(context.Context) ([]domain.Endpoint, error) {
	if f.err != nil {
		return nil, f.err
	}
	return []domain.Endpoint{{ID: "ep-1", Name: "NAS", Kind: domain.ProviderSFTP, HasCredentials: true}}, nil
}

func (f *fakeService) CreateEndpoint(_ context.Context, req EndpointUpsertRequest) (domain.Endpoint, error) {
	if f.err != nil {
		return domain.Endpoint{}, f.err
	}
	return domain.Endpoint{ID: "ep-new", Name: req.Name, Kind: req.Kind, HasCredentials: req.Credentials != nil}, nil
}

func (f *fakeService) UpdateEndpoint(_ context.Context, id string, req EndpointUpsertRequest) (domain.Endpoint, error) {
	if f.err != nil {
		return domain.Endpoint{}, f.err
	}
	return domain.Endpoint{ID: id, Name: req.Name, Kind: req.Kind}, nil
}

func (f *fakeService) DeleteEndpoint(context.Context, string) error { return f.err }

func (f *fakeService) TestEndpoint(context.Context, string) (TestEndpointResponse, error) {
	if f.err != nil {
		return TestEndpointResponse{}, f.err
	}
	return TestEndpointResponse{OK: true, LatencyMs: 12}, nil
}

func (f *fakeService) IndexEndpoint(context.Context, string) (TaskStartResponse, error) {
	if f.err != nil {
		return TaskStartResponse{}, f.err
	}
	return TaskStartResponse{TaskID: "task-idx-1", Status: "queued"}, nil
}

func (f *fakeService) BrowseEndpoint(_ context.Context, id, p string) (BrowseResponse, error) {
	f.lastBrowsePath = p
	if f.err != nil {
		return BrowseResponse{}, f.err
	}
	return BrowseResponse{EndpointID: id, Path: p, Entries: []domain.Entry{{Path: "doc.txt", Name: "doc.txt", Size: 10}}}, nil
}

func (f *fakeService) ProbeSFTPHostKey(_ context.Context, host string, port int, allowLAN bool) (ProbeHostKeyResponse, error) {
	f.lastProbeHost = host
	f.lastProbePort = port
	f.lastProbeLAN = allowLAN
	if f.err != nil {
		return ProbeHostKeyResponse{}, f.err
	}
	return ProbeHostKeyResponse{Host: host, Port: port, KeyType: "ssh-ed25519", Fingerprint: "SHA256:abc"}, nil
}

func (f *fakeService) ListFSRoots(context.Context) ([]provider.LocalRoot, error) {
	if f.err != nil {
		return nil, f.err
	}
	return []provider.LocalRoot{{ID: "C:", Path: "C:\\", Label: "System"}}, nil
}

func (f *fakeService) BrowseFS(_ context.Context, osPath string) (FSBrowseResponse, error) {
	f.lastFSPath = osPath
	if f.err != nil {
		return FSBrowseResponse{}, f.err
	}
	return FSBrowseResponse{Path: osPath, Entries: []domain.Entry{{Path: osPath + "/Docs", Name: "Docs", IsDir: true}}}, nil
}

func (f *fakeService) ListPinned(context.Context) ([]domain.PinnedFolder, error) {
	if f.err != nil {
		return nil, f.err
	}
	return []domain.PinnedFolder{{ID: "pin-1", Label: "Docs", LocalPath: "C:\\Docs", Enabled: true}}, nil
}

func (f *fakeService) CreatePinned(_ context.Context, pf domain.PinnedFolder) (domain.PinnedFolder, error) {
	if f.err != nil {
		return domain.PinnedFolder{}, f.err
	}
	pf.ID = "pin-new"
	return pf, nil
}

func (f *fakeService) UpdatePinned(_ context.Context, id string, pf domain.PinnedFolder) (domain.PinnedFolder, error) {
	if f.err != nil {
		return domain.PinnedFolder{}, f.err
	}
	pf.ID = id
	return pf, nil
}

func (f *fakeService) DeletePinned(context.Context, string) error { return f.err }

func (f *fakeService) PlanPinned(_ context.Context, id string) (PinnedPlanResponse, error) {
	if f.err != nil {
		return PinnedPlanResponse{}, f.err
	}
	return PinnedPlanResponse{PinnedFolderID: id, Plans: []domain.SyncPlan{{PlanID: "plan-1"}}}, nil
}

func (f *fakeService) SyncPinned(context.Context, string) (TaskStartResponse, error) {
	if f.err != nil {
		return TaskStartResponse{}, f.err
	}
	return TaskStartResponse{TaskID: "task-pin-1", Status: "queued"}, nil
}

func (f *fakeService) ListJobs(context.Context) ([]domain.SyncJob, error) {
	if f.err != nil {
		return nil, f.err
	}
	return []domain.SyncJob{{ID: "job-1", Name: "Nightly", Type: domain.JobFanoutReplicate}}, nil
}

func (f *fakeService) CreateJob(_ context.Context, job domain.SyncJob) (domain.SyncJob, error) {
	if f.err != nil {
		return domain.SyncJob{}, f.err
	}
	job.ID = "job-new"
	return job, nil
}

func (f *fakeService) UpdateJob(_ context.Context, id string, job domain.SyncJob) (domain.SyncJob, error) {
	if f.err != nil {
		return domain.SyncJob{}, f.err
	}
	job.ID = id
	return job, nil
}

func (f *fakeService) DeleteJob(context.Context, string) error { return f.err }

func (f *fakeService) PlanJob(_ context.Context, id string) (JobPlanResponse, error) {
	if f.err != nil {
		return JobPlanResponse{}, f.err
	}
	return JobPlanResponse{JobID: id, Plans: []domain.SyncPlan{{PlanID: "plan-job-1"}}}, nil
}

func (f *fakeService) RunJob(context.Context, string) (TaskStartResponse, error) {
	if f.err != nil {
		return TaskStartResponse{}, f.err
	}
	return TaskStartResponse{TaskID: "task-job-1", Status: "queued"}, nil
}

func (f *fakeService) ListRuns(_ context.Context, limit int) ([]domain.JobRun, error) {
	f.lastLimit = limit
	if f.err != nil {
		return nil, f.err
	}
	return []domain.JobRun{{ID: "run-1", Status: "completed"}}, nil
}

func (f *fakeService) GetRun(_ context.Context, id string) (RunDetailResponse, error) {
	if f.err != nil {
		return RunDetailResponse{}, f.err
	}
	return RunDetailResponse{Run: domain.JobRun{ID: id}, Items: []domain.JobRunItem{{ID: 1, RunID: id, RelPath: "a.txt"}}}, nil
}

func (f *fakeService) ListTasks(context.Context) ([]domain.TaskProgress, error) {
	if f.err != nil {
		return nil, f.err
	}
	return []domain.TaskProgress{{TaskID: "task-1", State: domain.TaskRunning}}, nil
}

func (f *fakeService) CancelTask(context.Context, string) bool {
	return f.cancelTaskResult
}

func (f *fakeService) ArchivePull(context.Context, ArchivePullAPIRequest) (TaskStartResponse, error) {
	if f.err != nil {
		return TaskStartResponse{}, f.err
	}
	return TaskStartResponse{TaskID: "task-arch-1", Status: "queued"}, nil
}

func (f *fakeService) FanOut(context.Context, FanOutAPIRequest) (TaskStartResponse, error) {
	if f.err != nil {
		return TaskStartResponse{}, f.err
	}
	return TaskStartResponse{TaskID: "task-fan-1", Status: "queued"}, nil
}

func (f *fakeService) ComputeDiff(_ context.Context, req DiffComputeRequest) (DiffComputeResponse, error) {
	if f.err != nil {
		return DiffComputeResponse{}, f.err
	}
	return DiffComputeResponse{Refs: req.Refs, Items: []domain.DiffItem{{RelPath: "a.txt", Status: domain.DiffModified}}}, nil
}

func (f *fakeService) ApplyDiff(context.Context, DiffApplyRequest) (TaskStartResponse, error) {
	if f.err != nil {
		return TaskStartResponse{}, f.err
	}
	return TaskStartResponse{TaskID: "task-diff-1", Status: "queued"}, nil
}

func (f *fakeService) ScanDedup(context.Context, DedupScanRequest) (DedupScanResponse, error) {
	if f.err != nil {
		return DedupScanResponse{}, f.err
	}
	return DedupScanResponse{Groups: []domain.DuplicateGroup{{GroupID: "g1", WastedBytes: 100}}, TotalWastedBytes: 100, GroupsCount: 1}, nil
}

func (f *fakeService) PlanDedupDelete(context.Context, DedupDeletePlanRequest) (DedupDeletePlanResponse, error) {
	if f.err != nil {
		return DedupDeletePlanResponse{}, f.err
	}
	return DedupDeletePlanResponse{PlanID: "dp-1", PlanHash: "hash-1", DeleteCount: 1, Items: []DedupDeletePlanItem{{EndpointID: "ep-1", Path: "dup.bin"}}}, nil
}

func (f *fakeService) ExecuteDedupDelete(_ context.Context, req DedupDeleteExecuteRequest) (DedupDeleteExecuteResponse, error) {
	if f.err != nil {
		return DedupDeleteExecuteResponse{}, f.err
	}
	return DedupDeleteExecuteResponse{PlanID: req.PlanID, DeletedCount: req.ConfirmDeleteCount, FreedBytes: 100}, nil
}

func (f *fakeService) GetSecurityStatus(context.Context) (SecurityStatusResponse, error) {
	if f.err != nil {
		return SecurityStatusResponse{}, f.err
	}
	return SecurityStatusResponse{VaultCipher: "AES-256-GCM", NetGuardMode: "Default-Deny", TelemetryZero: true}, nil
}

func (f *fakeService) ListSecurityRules(context.Context) ([]domain.NetGuardRule, error) {
	if f.err != nil {
		return nil, f.err
	}
	return []domain.NetGuardRule{{ID: "rule-1", HostPattern: "webdav.yandex.ru", Ports: []int{443}, Enabled: true}}, nil
}

func (f *fakeService) CreateSecurityRule(_ context.Context, rule domain.NetGuardRule) (domain.NetGuardRule, error) {
	if f.err != nil {
		return domain.NetGuardRule{}, f.err
	}
	rule.ID = "rule-new"
	return rule, nil
}

func (f *fakeService) DeleteSecurityRule(context.Context, string) error { return f.err }

func (f *fakeService) ListSecurityLogs(_ context.Context, decision string, limit int) ([]domain.NetAuditEntry, error) {
	f.lastDecision = decision
	f.lastLimit = limit
	if f.err != nil {
		return nil, f.err
	}
	return []domain.NetAuditEntry{{Host: "webdav.yandex.ru", Port: 443, Decision: "ALLOW"}}, nil
}

func (f *fakeService) ListPresets(context.Context) []provider.Preset {
	return provider.BuiltinPresets()
}

func (f *fakeService) GetSettings(context.Context) (AppSettingsResponse, error) {
	if f.err != nil {
		return AppSettingsResponse{}, f.err
	}
	return AppSettingsResponse{BandwidthLimitKBps: 1024, PreserveVersionsDefault: true}, nil
}

func (f *fakeService) UpdateSettings(_ context.Context, req AppSettingsUpdateRequest) (AppSettingsResponse, error) {
	if f.err != nil {
		return AppSettingsResponse{}, f.err
	}
	resp := AppSettingsResponse{BandwidthLimitKBps: 1024, PreserveVersionsDefault: true}
	if req.BandwidthLimitKBps != nil {
		resp.BandwidthLimitKBps = *req.BandwidthLimitKBps
	}
	if req.PreserveVersionsDefault != nil {
		resp.PreserveVersionsDefault = *req.PreserveVersionsDefault
	}
	return resp, nil
}

func (f *fakeService) StartOAuth(_ context.Context, kind domain.ProviderKind, req OAuthStartAPIRequest) (OAuthStartAPIResponse, error) {
	if f.err != nil {
		return OAuthStartAPIResponse{}, f.err
	}
	return OAuthStartAPIResponse{
		AuthURL:     "https://auth.example.test/authorize?kind=" + string(kind),
		State:       "signed-state-1",
		RedirectURI: req.RedirectURI,
		ExpiresAt:   time.Now().UTC().Add(5 * time.Minute),
	}, nil
}

func (f *fakeService) CompleteOAuthCallback(_ context.Context, state, code string) (OAuthCallbackResult, error) {
	if f.err != nil {
		return OAuthCallbackResult{}, f.err
	}
	if state == "" || code == "" {
		return OAuthCallbackResult{}, domain.ErrInvalidInput
	}
	return OAuthCallbackResult{EndpointID: "ep-oauth-1", Kind: domain.ProviderOneDrive, HasRefreshToken: true}, nil
}

func (f *fakeService) SearchFiles(_ context.Context, q store.SearchQuery) (store.SearchResult, error) {
	f.lastSearch = q
	if f.err != nil {
		return store.SearchResult{}, f.err
	}
	return store.SearchResult{
		Hits: []store.SearchHit{{
			FileIndexID:  1,
			EndpointID:   "ep-1",
			EndpointName: "NAS",
			ProviderKind: domain.ProviderSFTP,
			Path:         "docs/report.pdf",
			Name:         "report.pdf",
			Size:         1024,
		}},
		TotalCount: 1,
		Limit:      q.Limit,
		Offset:     q.Offset,
	}, nil
}

func (f *fakeService) ListEndpointVersions(_ context.Context, _, _ string) ([]versions.VersionGroup, error) {
	if f.err != nil {
		return nil, f.err
	}
	return []versions.VersionGroup{{
		OriginalPath: "docs/report.pdf",
		Versions: []versions.VersionEntry{{
			VersionPath:  ".clouddock_versions/20261127-100000.000/docs/report.pdf",
			OriginalPath: "docs/report.pdf",
			Stamp:        "20261127-100000.000",
			Size:         512,
		}},
	}}, nil
}

func (f *fakeService) RestoreEndpointVersion(_ context.Context, _ string, req VersionRestoreRequest) (domain.Entry, error) {
	if f.err != nil {
		return domain.Entry{}, f.err
	}
	target := req.TargetPath
	if target == "" {
		target = "docs/report.pdf"
	}
	return domain.Entry{Path: target, Name: "report.pdf", Size: 512}, nil
}

func (f *fakeService) PruneEndpointVersions(_ context.Context, _ string, req VersionPruneRequest) (versions.PruneResult, error) {
	if f.err != nil {
		return versions.PruneResult{}, f.err
	}
	return versions.PruneResult{
		DryRun:       req.DryRun,
		Inspected:    3,
		Kept:         2,
		Deleted:      1,
		FreedBytes:   512,
		DeletedPaths: []string{".clouddock_versions/20261101-100000.000/docs/report.pdf"},
	}, nil
}

func (f *fakeService) ExportConfig(_ context.Context, _ string) (ConfigExportResponse, error) {
	if f.err != nil {
		return ConfigExportResponse{}, f.err
	}
	return ConfigExportResponse{
		Filename: "clouddock-backup-test.cdbackup",
		Bundle:   json.RawMessage(`{"magic":"clouddock-backup-v1"}`),
	}, nil
}

func (f *fakeService) ImportConfig(_ context.Context, _ ConfigImportRequest) (ConfigImportResponse, error) {
	if f.err != nil {
		return ConfigImportResponse{}, f.err
	}
	return ConfigImportResponse{
		EndpointsImported: 2,
		PinnedImported:    1,
		JobsImported:      1,
		RulesImported:     3,
		SettingsImported:  2,
	}, nil
}

func newTestAPIRequest(method, path string, body string) *http.Request {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	req.Host = "127.0.0.1:8090"
	req.Header.Set("X-CloudDock-Token", "test-boot-token")
	req.Header.Set("X-CloudDock-UI", "1")
	return req
}

func TestAPI_AllRoutesHappyPath(t *testing.T) {
	t.Parallel()

	svc := &fakeService{cancelTaskResult: true}
	cfg := ServerConfig{
		AllowedHosts: []string{"127.0.0.1:8090"},
		BootToken:    "test-boot-token",
	}
	h := NewHandler(svc, events.NewBus(16), nil, cfg)

	tests := []struct {
		name         string
		method       string
		path         string
		body         string
		wantStatus   int
		wantContains string
	}{
		{"GET health", http.MethodGet, "/api/v1/health", "", http.StatusOK, `"status":"ok"`},
		{"GET status", http.MethodGet, "/api/v1/status", "", http.StatusOK, `"indexed_files":42`},
		{"GET dashboard alias", http.MethodGet, "/api/v1/dashboard", "", http.StatusOK, `"endpoints_count":2`},

		{"GET endpoints", http.MethodGet, "/api/v1/endpoints", "", http.StatusOK, `"endpoints":[`},
		{"POST endpoints", http.MethodPost, "/api/v1/endpoints", `{"name":"Disk","kind":"local","config":{"root_path":"C:\\Data"}}`, http.StatusCreated, `"id":"ep-new"`},
		{"PUT endpoints/{id}", http.MethodPut, "/api/v1/endpoints/ep-1", `{"name":"Disk2","kind":"local"}`, http.StatusOK, `"id":"ep-1"`},
		{"DELETE endpoints/{id}", http.MethodDelete, "/api/v1/endpoints/ep-1", "", http.StatusNoContent, ""},
		{"POST endpoints/{id}/test", http.MethodPost, "/api/v1/endpoints/ep-1/test", `{}`, http.StatusOK, `"latency_ms":12`},
		{"POST endpoints/{id}/index", http.MethodPost, "/api/v1/endpoints/ep-1/index", `{}`, http.StatusAccepted, `"task_id":"task-idx-1"`},
		{"GET endpoints/{id}/browse", http.MethodGet, "/api/v1/endpoints/ep-1/browse?path=photos", "", http.StatusOK, `"entries":[`},
		{"POST endpoints/sftp/probe-hostkey", http.MethodPost, "/api/v1/endpoints/sftp/probe-hostkey", `{"host":"192.168.1.10","port":0,"allow_lan":true}`, http.StatusOK, `"fingerprint":"SHA256:abc"`},

		{"GET fs/roots", http.MethodGet, "/api/v1/fs/roots", "", http.StatusOK, `"roots":[`},
		{"GET fs/browse", http.MethodGet, "/api/v1/fs/browse?path=C:/Users", "", http.StatusOK, `"entries":[`},

		{"GET pinned", http.MethodGet, "/api/v1/pinned", "", http.StatusOK, `"pinned":[`},
		{"POST pinned", http.MethodPost, "/api/v1/pinned", `{"label":"Docs","local_path":"C:\\Docs"}`, http.StatusCreated, `"id":"pin-new"`},
		{"PUT pinned/{id}", http.MethodPut, "/api/v1/pinned/pin-1", `{"label":"Docs2","local_path":"C:\\Docs"}`, http.StatusOK, `"id":"pin-1"`},
		{"DELETE pinned/{id}", http.MethodDelete, "/api/v1/pinned/pin-1", "", http.StatusNoContent, ""},
		{"POST pinned/{id}/plan", http.MethodPost, "/api/v1/pinned/pin-1/plan", `{}`, http.StatusOK, `"plans":[`},
		{"POST pinned/{id}/sync", http.MethodPost, "/api/v1/pinned/pin-1/sync", `{}`, http.StatusAccepted, `"task_id":"task-pin-1"`},

		{"GET jobs", http.MethodGet, "/api/v1/jobs", "", http.StatusOK, `"jobs":[`},
		{"POST jobs", http.MethodPost, "/api/v1/jobs", `{"name":"Daily","type":"cloud_sync"}`, http.StatusCreated, `"id":"job-new"`},
		{"PUT jobs/{id}", http.MethodPut, "/api/v1/jobs/job-1", `{"name":"Daily2","type":"cloud_sync"}`, http.StatusOK, `"id":"job-1"`},
		{"DELETE jobs/{id}", http.MethodDelete, "/api/v1/jobs/job-1", "", http.StatusNoContent, ""},
		{"POST jobs/{id}/plan", http.MethodPost, "/api/v1/jobs/job-1/plan", `{}`, http.StatusOK, `"plans":[`},
		{"POST jobs/{id}/run", http.MethodPost, "/api/v1/jobs/job-1/run", `{}`, http.StatusAccepted, `"task_id":"task-job-1"`},

		{"GET runs default limit", http.MethodGet, "/api/v1/runs", "", http.StatusOK, `"runs":[`},
		{"GET runs custom limit", http.MethodGet, "/api/v1/runs?limit=25", "", http.StatusOK, `"runs":[`},
		{"GET runs/{id}", http.MethodGet, "/api/v1/runs/run-1", "", http.StatusOK, `"items":[`},
		{"GET tasks", http.MethodGet, "/api/v1/tasks", "", http.StatusOK, `"tasks":[`},
		{"POST tasks/{id}/cancel", http.MethodPost, "/api/v1/tasks/task-1/cancel", `{}`, http.StatusOK, `"canceled":true`},

		{"POST backup/archive-pull", http.MethodPost, "/api/v1/backup/archive-pull", `{"sources":[{"endpoint_id":"ep-1"}],"local_path":"D:\\Archive"}`, http.StatusAccepted, `"task_id":"task-arch-1"`},
		{"POST backup/fanout", http.MethodPost, "/api/v1/backup/fanout", `{"source":{"endpoint_id":"ep-1"},"targets":[{"endpoint_id":"ep-2"}]}`, http.StatusAccepted, `"task_id":"task-fan-1"`},

		{"POST diff/compute", http.MethodPost, "/api/v1/diff/compute", `{"refs":[{"endpoint_id":"ep-1"},{"endpoint_id":"ep-2"}],"use_index":true}`, http.StatusOK, `"items":[`},
		{"POST diff/apply", http.MethodPost, "/api/v1/diff/apply", `{"operations":[{"action":"copy","rel_path":"a.txt","source_endpoint_id":"ep-1","target_endpoint_id":"ep-2"}]}`, http.StatusAccepted, `"task_id":"task-diff-1"`},

		{"POST dedup/scan", http.MethodPost, "/api/v1/dedup/scan", `{"endpoint_ids":["ep-1"],"mode":"both","min_size":1024}`, http.StatusOK, `"groups":[`},
		{"POST dedup/delete-plan", http.MethodPost, "/api/v1/dedup/delete-plan", `{"copy_ids":["copy:1"],"min_keep":1}`, http.StatusOK, `"plan_id":"dp-1"`},
		{"POST dedup/delete-execute", http.MethodPost, "/api/v1/dedup/delete-execute", `{"plan_id":"dp-1","plan_hash":"hash-1","confirm_delete_count":1}`, http.StatusOK, `"deleted_count":1`},

		{"GET security/status", http.MethodGet, "/api/v1/security/status", "", http.StatusOK, `"vault_cipher":"AES-256-GCM"`},
		{"GET security/rules", http.MethodGet, "/api/v1/security/rules", "", http.StatusOK, `"rules":[`},
		{"POST security/rules", http.MethodPost, "/api/v1/security/rules", `{"host_pattern":"nas.local","ports":[22],"allow_lan_ip":true,"enabled":true}`, http.StatusCreated, `"id":"rule-new"`},
		{"DELETE security/rules/{id}", http.MethodDelete, "/api/v1/security/rules/rule-1", "", http.StatusNoContent, ""},
		{"GET security/logs all", http.MethodGet, "/api/v1/security/logs?decision=ALL&limit=100", "", http.StatusOK, `"entries":[`},
		{"GET security/logs block", http.MethodGet, "/api/v1/security/logs?decision=block&limit=5000", "", http.StatusOK, `"entries":[`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, newTestAPIRequest(tt.method, tt.path, tt.body))
			if rec.Code != tt.wantStatus {
				t.Fatalf("%s %s: status = %d, want %d; body = %s", tt.method, tt.path, rec.Code, tt.wantStatus, rec.Body.String())
			}
			if tt.wantContains != "" && !strings.Contains(rec.Body.String(), tt.wantContains) {
				t.Fatalf("%s %s: body %s does not contain %s", tt.method, tt.path, rec.Body.String(), tt.wantContains)
			}
		})
	}

	if svc.lastProbeHost != "192.168.1.10" || svc.lastProbePort != 22 || !svc.lastProbeLAN {
		t.Errorf("probe args mismatch: host=%q port=%d lan=%v", svc.lastProbeHost, svc.lastProbePort, svc.lastProbeLAN)
	}
	if svc.lastDecision != "BLOCK" || svc.lastLimit != 1000 {
		t.Errorf("security logs clamping mismatch: decision=%q limit=%d", svc.lastDecision, svc.lastLimit)
	}
}

func TestAPI_SentinelErrorMappingAndNoLeak(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{"ErrNotFound -> 404", fmt.Errorf("wrap /secret/path: %w", domain.ErrNotFound), http.StatusNotFound, "not_found"},
		{"ErrInvalidInput -> 400", fmt.Errorf("bad field: %w", domain.ErrInvalidInput), http.StatusBadRequest, "invalid_input"},
		{"ErrPathTraversal -> 400", fmt.Errorf("../../etc/passwd: %w", domain.ErrPathTraversal), http.StatusBadRequest, "path_traversal"},
		{"ErrAlreadyExists -> 409", domain.ErrAlreadyExists, http.StatusConflict, "already_exists"},
		{"ErrConflict -> 409", domain.ErrConflict, http.StatusConflict, "conflict"},
		{"ErrHostKeyMismatch -> 409", domain.ErrHostKeyMismatch, http.StatusConflict, "host_key_mismatch"},
		{"ErrHostKeyUntrusted -> 409", domain.ErrHostKeyUntrusted, http.StatusConflict, "host_key_untrusted"},
		{"ErrSurvivingCopyGone -> 409", domain.ErrSurvivingCopyGone, http.StatusConflict, "surviving_copy_gone"},
		{"ErrLastCopyProtected -> 422", domain.ErrLastCopyProtected, http.StatusUnprocessableEntity, "last_copy_protected"},
		{"ErrConfirmTokenInvalid -> 422", domain.ErrConfirmTokenInvalid, http.StatusUnprocessableEntity, "confirm_token_invalid"},
		{"ErrNetGuardBlocked -> 403", fmt.Errorf("169.254.169.254: %w", domain.ErrNetGuardBlocked), http.StatusForbidden, "netguard_blocked"},
		{"ErrVaultLocked -> 423", domain.ErrVaultLocked, http.StatusLocked, "vault_locked"},
		{"ErrUnsupported -> 501", domain.ErrUnsupported, http.StatusNotImplemented, "unsupported"},
		{"DeadlineExceeded -> 504", context.DeadlineExceeded, http.StatusGatewayTimeout, "timeout"},
		{"Unknown internal error -> 500 sanitized", errors.New("sqlite error at C:\\Users\\admin\\clouddock.db"), http.StatusInternalServerError, "internal_error"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			svc := &fakeService{err: tt.err}
			h := NewHandler(svc, events.NewBus(16), nil, ServerConfig{
				AllowedHosts: []string{"127.0.0.1:8090"},
				BootToken:    "test-boot-token",
			})
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, newTestAPIRequest(http.MethodGet, "/api/v1/status", ""))

			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body = %s", rec.Code, tt.wantStatus, rec.Body.String())
			}
			raw := rec.Body.String()
			if strings.Contains(raw, "clouddock.db") || strings.Contains(raw, "/secret/path") || strings.Contains(raw, "/etc/passwd") {
				t.Fatalf("internal detail leaked in error response: %s", raw)
			}
			var body apiErrorBody
			if err := json.Unmarshal([]byte(raw), &body); err != nil {
				t.Fatalf("decode error JSON: %v", err)
			}
			if body.Code != tt.wantCode {
				t.Fatalf("code = %q, want %q", body.Code, tt.wantCode)
			}
		})
	}
}

func TestAPI_ValidationAndErrorEdges(t *testing.T) {
	t.Parallel()

	svc := &fakeService{cancelTaskResult: false}
	h := NewHandler(svc, events.NewBus(16), nil, ServerConfig{
		AllowedHosts: []string{"127.0.0.1:8090"},
		BootToken:    "test-boot-token",
	})

	cases := []struct {
		name       string
		method     string
		path       string
		body       string
		wantStatus int
	}{
		{"Cancel unknown task -> 404", http.MethodPost, "/api/v1/tasks/missing/cancel", `{}`, http.StatusNotFound},
		{"Malformed JSON -> 400", http.MethodPost, "/api/v1/endpoints", `{invalid`, http.StatusBadRequest},
		{"Trailing JSON tokens -> 400", http.MethodPost, "/api/v1/endpoints", `{"name":"a"}{"extra":1}`, http.StatusBadRequest},
		{"Empty body on POST JSON -> 400", http.MethodPost, "/api/v1/endpoints", "", http.StatusBadRequest},
		{"Probe SFTP missing host -> 400", http.MethodPost, "/api/v1/endpoints/sftp/probe-hostkey", `{"host":"  ","port":22}`, http.StatusBadRequest},
		{"Probe SFTP invalid port -> 400", http.MethodPost, "/api/v1/endpoints/sftp/probe-hostkey", `{"host":"nas.local","port":70000}`, http.StatusBadRequest},
		{"Runs invalid limit -> 400", http.MethodGet, "/api/v1/runs?limit=abc", "", http.StatusBadRequest},
		{"Runs zero limit -> 400", http.MethodGet, "/api/v1/runs?limit=0", "", http.StatusBadRequest},
		{"Security logs invalid decision -> 400", http.MethodGet, "/api/v1/security/logs?decision=DROP", "", http.StatusBadRequest},
		{"Security logs invalid limit -> 400", http.MethodGet, "/api/v1/security/logs?limit=-5", "", http.StatusBadRequest},
		{"Wrong HTTP method on health -> 405", http.MethodPost, "/api/v1/health", `{}`, http.StatusMethodNotAllowed},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, newTestAPIRequest(tc.method, tc.path, tc.body))
			if rec.Code != tc.wantStatus {
				t.Fatalf("%s: status = %d, want %d; body = %s", tc.name, rec.Code, tc.wantStatus, rec.Body.String())
			}
		})
	}
}

func TestAPI_ServiceErrorsPropagatedAcrossAllHandlers(t *testing.T) {
	t.Parallel()

	svc := &fakeService{err: domain.ErrNetGuardBlocked}
	h := NewHandler(svc, events.NewBus(16), nil, ServerConfig{
		AllowedHosts: []string{"127.0.0.1:8090"},
		BootToken:    "test-boot-token",
	})

	requests := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/v1/endpoints", ""},
		{http.MethodPost, "/api/v1/endpoints", `{"name":"x","kind":"local"}`},
		{http.MethodPut, "/api/v1/endpoints/1", `{"name":"x","kind":"local"}`},
		{http.MethodDelete, "/api/v1/endpoints/1", ""},
		{http.MethodPost, "/api/v1/endpoints/1/test", `{}`},
		{http.MethodPost, "/api/v1/endpoints/1/index", `{}`},
		{http.MethodGet, "/api/v1/endpoints/1/browse", ""},
		{http.MethodPost, "/api/v1/endpoints/sftp/probe-hostkey", `{"host":"nas.local","port":22}`},
		{http.MethodGet, "/api/v1/fs/roots", ""},
		{http.MethodGet, "/api/v1/fs/browse?path=C:/", ""},
		{http.MethodGet, "/api/v1/pinned", ""},
		{http.MethodPost, "/api/v1/pinned", `{"local_path":"C:/a"}`},
		{http.MethodPut, "/api/v1/pinned/1", `{"local_path":"C:/a"}`},
		{http.MethodDelete, "/api/v1/pinned/1", ""},
		{http.MethodPost, "/api/v1/pinned/1/plan", `{}`},
		{http.MethodPost, "/api/v1/pinned/1/sync", `{}`},
		{http.MethodGet, "/api/v1/jobs", ""},
		{http.MethodPost, "/api/v1/jobs", `{"name":"j"}`},
		{http.MethodPut, "/api/v1/jobs/1", `{"name":"j"}`},
		{http.MethodDelete, "/api/v1/jobs/1", ""},
		{http.MethodPost, "/api/v1/jobs/1/plan", `{}`},
		{http.MethodPost, "/api/v1/jobs/1/run", `{}`},
		{http.MethodGet, "/api/v1/runs", ""},
		{http.MethodGet, "/api/v1/runs/1", ""},
		{http.MethodGet, "/api/v1/tasks", ""},
		{http.MethodPost, "/api/v1/backup/archive-pull", `{"sources":[{"endpoint_id":"1"}]}`},
		{http.MethodPost, "/api/v1/backup/fanout", `{"source":{"endpoint_id":"1"}}`},
		{http.MethodPost, "/api/v1/diff/compute", `{"refs":[]}`},
		{http.MethodPost, "/api/v1/diff/apply", `{"operations":[]}`},
		{http.MethodPost, "/api/v1/dedup/scan", `{"endpoint_ids":[]}`},
		{http.MethodPost, "/api/v1/dedup/delete-plan", `{"copy_ids":[]}`},
		{http.MethodPost, "/api/v1/dedup/delete-execute", `{"plan_id":"p"}`},
		{http.MethodGet, "/api/v1/security/status", ""},
		{http.MethodGet, "/api/v1/security/rules", ""},
		{http.MethodPost, "/api/v1/security/rules", `{"host_pattern":"a.com"}`},
		{http.MethodDelete, "/api/v1/security/rules/1", ""},
		{http.MethodGet, "/api/v1/security/logs", ""},
		{http.MethodGet, "/api/v1/settings", ""},
		{http.MethodPatch, "/api/v1/settings", `{"bandwidth_limit_kbps":512}`},
		{http.MethodPost, "/api/v1/oauth/onedrive/start", `{"client_id":"cid"}`},
	}

	for _, r := range requests {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, newTestAPIRequest(r.method, r.path, r.body))
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s %s: status = %d, want 403", r.method, r.path, rec.Code)
		}
	}
}

func TestAPI_DecodeErrorsOnMutatingEndpoints(t *testing.T) {
	t.Parallel()

	h := NewHandler(&fakeService{}, events.NewBus(16), nil, ServerConfig{
		AllowedHosts: []string{"127.0.0.1:8090"},
		BootToken:    "test-boot-token",
	})

	routes := []struct {
		method string
		path   string
	}{
		{http.MethodPut, "/api/v1/endpoints/1"},
		{http.MethodPost, "/api/v1/endpoints/sftp/probe-hostkey"},
		{http.MethodPost, "/api/v1/pinned"},
		{http.MethodPut, "/api/v1/pinned/1"},
		{http.MethodPost, "/api/v1/jobs"},
		{http.MethodPut, "/api/v1/jobs/1"},
		{http.MethodPost, "/api/v1/backup/archive-pull"},
		{http.MethodPost, "/api/v1/backup/fanout"},
		{http.MethodPost, "/api/v1/diff/compute"},
		{http.MethodPost, "/api/v1/diff/apply"},
		{http.MethodPost, "/api/v1/dedup/scan"},
		{http.MethodPost, "/api/v1/dedup/delete-plan"},
		{http.MethodPost, "/api/v1/dedup/delete-execute"},
		{http.MethodPost, "/api/v1/security/rules"},
		{http.MethodPatch, "/api/v1/settings"},
		{http.MethodPost, "/api/v1/oauth/onedrive/start"},
	}

	for _, rt := range routes {
		req := httptest.NewRequest(rt.method, rt.path, bytes.NewBufferString("{bad-json"))
		req.Host = "127.0.0.1:8090"
		req.Header.Set("X-CloudDock-Token", "test-boot-token")
		req.Header.Set("X-CloudDock-UI", "1")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s %s: malformed JSON status = %d, want 400", rt.method, rt.path, rec.Code)
		}
	}
}

func TestAPI_PresetsSettingsAndOAuthRoutes(t *testing.T) {
	t.Parallel()

	svc := &fakeService{}
	h := NewHandler(svc, events.NewBus(16), nil, ServerConfig{
		AllowedHosts: []string{"127.0.0.1:8090"},
		BootToken:    "test-boot-token",
	})

	// GET /api/v1/presets
	req := httptest.NewRequest(http.MethodGet, "/api/v1/presets", nil)
	req.Host = "127.0.0.1:8090"
	req.Header.Set("X-CloudDock-Token", "test-boot-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/presets status = %d, want 200", rec.Code)
	}
	var presetsBody struct {
		Presets []provider.Preset `json:"presets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &presetsBody); err != nil {
		t.Fatalf("unmarshal presets: %v", err)
	}
	if len(presetsBody.Presets) < 20 {
		t.Fatalf("expected >= 20 presets, got %d", len(presetsBody.Presets))
	}

	// GET & PATCH /api/v1/settings
	req = httptest.NewRequest(http.MethodGet, "/api/v1/settings", nil)
	req.Host = "127.0.0.1:8090"
	req.Header.Set("X-CloudDock-Token", "test-boot-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/settings status = %d, want 200", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPatch, "/api/v1/settings", bytes.NewBufferString(`{"bandwidth_limit_kbps":2048,"preserve_versions_default":false}`))
	req.Host = "127.0.0.1:8090"
	req.Header.Set("X-CloudDock-Token", "test-boot-token")
	req.Header.Set("X-CloudDock-UI", "1")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH /api/v1/settings status = %d, want 200", rec.Code)
	}
	var settingsResp AppSettingsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &settingsResp); err != nil {
		t.Fatalf("unmarshal settings: %v", err)
	}
	if settingsResp.BandwidthLimitKBps != 2048 || settingsResp.PreserveVersionsDefault {
		t.Fatalf("unexpected settings response: %+v", settingsResp)
	}

	// Negative bandwidth rejected
	req = httptest.NewRequest(http.MethodPatch, "/api/v1/settings", bytes.NewBufferString(`{"bandwidth_limit_kbps":-1}`))
	req.Host = "127.0.0.1:8090"
	req.Header.Set("X-CloudDock-Token", "test-boot-token")
	req.Header.Set("X-CloudDock-UI", "1")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("negative bandwidth status = %d, want 400", rec.Code)
	}

	// POST /api/v1/oauth/onedrive/start
	req = httptest.NewRequest(http.MethodPost, "/api/v1/oauth/onedrive/start", bytes.NewBufferString(`{"client_id":"cid-1","endpoint_id":"ep-1"}`))
	req.Host = "127.0.0.1:8090"
	req.Header.Set("X-CloudDock-Token", "test-boot-token")
	req.Header.Set("X-CloudDock-UI", "1")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/oauth/onedrive/start status = %d, want 200", rec.Code)
	}

	// GET /oauth/callback (unauthenticated loopback redirect, still protected by HostAllowlist)
	req = httptest.NewRequest(http.MethodGet, "/oauth/callback?state=signed-state-1&code=auth-code-123", nil)
	req.Host = "127.0.0.1:8090"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("GET /oauth/callback status = %d, want 302", rec.Code)
	}
	loc := rec.Header().Get("Location")
	if !strings.HasPrefix(loc, "/#/storages?") || !strings.Contains(loc, "oauth=ok") || !strings.Contains(loc, "endpoint_id=ep-oauth-1") {
		t.Fatalf("unexpected OAuth callback redirect location: %q", loc)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on /oauth/callback, got %q", rec.Header().Get("Cache-Control"))
	}

	// Evil Host header on /oauth/callback MUST still be rejected by HostAllowlistMiddleware
	req = httptest.NewRequest(http.MethodGet, "/oauth/callback?state=s&code=c", nil)
	req.Host = "evil.example.com"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("evil host /oauth/callback status = %d, want 403", rec.Code)
	}

	// Provider error query parameter redirects safely without open redirect
	req = httptest.NewRequest(http.MethodGet, "/oauth/callback?error=access_denied&error_description=https://evil.test", nil)
	req.Host = "127.0.0.1:8090"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/#/storages?oauth=error&reason=denied" {
		t.Fatalf("unexpected error redirect: code=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestV03Endpoints_SearchVersionsAndConfigBackup(t *testing.T) {
	t.Parallel()

	svc := &fakeService{}
	bus := events.NewBus(8)
	h := NewHandler(svc, bus, nil, ServerConfig{
		AllowedHosts: []string{"127.0.0.1:8090"},
		BootToken:    "test-boot-token",
	})

	doReq := func(method, target, body string) *httptest.ResponseRecorder {
		var r *http.Request
		if body != "" {
			r = httptest.NewRequest(method, target, strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-CloudDock-UI", "1")
		} else {
			r = httptest.NewRequest(method, target, nil)
		}
		r.Host = "127.0.0.1:8090"
		r.Header.Set("X-CloudDock-Token", "test-boot-token")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}

	// 1. GET /api/v1/search (both comma-separated and repeated endpoint_id params, deduplicated)
	rec := doReq(http.MethodGet, "/api/v1/search?q=report&endpoint_id=ep-1,ep-2&endpoint_id=ep-3&endpoint_id=ep-1&ext=.pdf&min_size=100&only_files=true&sort=size&order=desc&limit=25&offset=5", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/search status = %d body=%s", rec.Code, rec.Body.String())
	}
	if svc.lastSearch.Query != "report" || len(svc.lastSearch.EndpointIDs) != 3 ||
		svc.lastSearch.EndpointIDs[0] != "ep-1" || svc.lastSearch.EndpointIDs[1] != "ep-2" || svc.lastSearch.EndpointIDs[2] != "ep-3" ||
		svc.lastSearch.Ext != ".pdf" ||
		svc.lastSearch.MinSize != 100 || !svc.lastSearch.OnlyFiles || svc.lastSearch.SortBy != "size" ||
		!svc.lastSearch.SortDesc || svc.lastSearch.Limit != 25 || svc.lastSearch.Offset != 5 {
		t.Fatalf("unexpected parsed SearchQuery: %+v", svc.lastSearch)
	}

	// Exceeding 200 endpoint_id filters -> 400
	manyEPs := make([]string, 201)
	for i := range manyEPs {
		manyEPs[i] = fmt.Sprintf("ep-%d", i)
	}
	if rec := doReq(http.MethodGet, "/api/v1/search?endpoint_id="+strings.Join(manyEPs, ","), ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("201 endpoint_ids status = %d, want 400", rec.Code)
	}

	// Invalid search query params -> 400
	if rec := doReq(http.MethodGet, "/api/v1/search?order=sideways", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid order status = %d, want 400", rec.Code)
	}
	if rec := doReq(http.MethodGet, "/api/v1/search?min_size=-5", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("negative min_size status = %d, want 400", rec.Code)
	}

	// 2. GET /api/v1/endpoints/{id}/versions
	rec = doReq(http.MethodGet, "/api/v1/endpoints/ep-1/versions?prefix=docs", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "20261127-100000.000") {
		t.Fatalf("GET versions status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 3. POST /api/v1/endpoints/{id}/versions/restore
	rec = doReq(http.MethodPost, "/api/v1/endpoints/ep-1/versions/restore", `{"version_path":".clouddock_versions/20261127-100000.000/docs/report.pdf"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "report.pdf") {
		t.Fatalf("POST restore status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/api/v1/endpoints/ep-1/versions/restore", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("POST restore empty version_path status=%d, want 400", rec.Code)
	}

	// 4. POST /api/v1/endpoints/{id}/versions/prune
	rec = doReq(http.MethodPost, "/api/v1/endpoints/ep-1/versions/prune", `{"keep_last":5,"keep_days":30,"dry_run":true}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"dry_run":true`) {
		t.Fatalf("POST prune status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 5. POST /api/v1/config/export & import
	rec = doReq(http.MethodPost, "/api/v1/config/export", `{"passphrase":"super-strong-passphrase"}`)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" || !strings.Contains(rec.Body.String(), "clouddock-backup-test.cdbackup") {
		t.Fatalf("POST export status=%d cc=%q body=%s", rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/api/v1/config/export", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("POST export empty passphrase status=%d, want 400", rec.Code)
	}

	rec = doReq(http.MethodPost, "/api/v1/config/import", `{"passphrase":"super-strong-passphrase","bundle":{"magic":"clouddock-backup-v1"},"overwrite":true}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"endpoints_imported":2`) {
		t.Fatalf("POST import status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/api/v1/config/import", `{"passphrase":"abc"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("POST import empty bundle status=%d, want 400", rec.Code)
	}
}
