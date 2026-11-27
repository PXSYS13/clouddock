package app_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/PXSYS13/clouddock/internal/api"
	"github.com/PXSYS13/clouddock/internal/app"
	"github.com/PXSYS13/clouddock/internal/config"
	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/oauth"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/security"
	"github.com/PXSYS13/clouddock/internal/store"
)

var metaTokenRE = regexp.MustCompile(`<meta\s+name="clouddock-token"\s+content="([^"]+)"`)

type testClient struct {
	t         *testing.T
	baseURL   string
	bootToken string
	http      *http.Client
}

func (c *testClient) doRaw(method, path string, body any, headers map[string]string, overrideHost string) (*http.Response, []byte) {
	c.t.Helper()

	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			c.t.Fatalf("marshal request body for %s %s: %v", method, path, err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequest(method, c.baseURL+path, bodyReader)
	if err != nil {
		c.t.Fatalf("new request %s %s: %v", method, path, err)
	}
	if overrideHost != "" {
		req.Host = overrideHost
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s failed: %v", method, path, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		c.t.Fatalf("read response body %s %s: %v", method, path, err)
	}
	return resp, respBytes
}

func (c *testClient) apiJSON(method, path string, body any, wantStatus int, out any) []byte {
	c.t.Helper()
	hdrs := map[string]string{
		"X-CloudDock-Token": c.bootToken,
		"X-CloudDock-UI":    "1",
	}
	resp, raw := c.doRaw(method, path, body, hdrs, "")
	if resp.StatusCode != wantStatus {
		c.t.Fatalf("%s %s: status = %d, want %d; body = %s", method, path, resp.StatusCode, wantStatus, string(raw))
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			c.t.Fatalf("%s %s: decode response JSON: %v; body = %s", method, path, err, string(raw))
		}
	}
	return raw
}

func (c *testClient) waitTaskCompleted(taskID string) domain.TaskProgress {
	c.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		var listResp struct {
			Tasks []domain.TaskProgress `json:"tasks"`
		}
		c.apiJSON(http.MethodGet, "/api/v1/tasks", nil, http.StatusOK, &listResp)
		for _, task := range listResp.Tasks {
			if task.TaskID != taskID {
				continue
			}
			switch task.State {
			case domain.TaskCompleted:
				return task
			case domain.TaskFailed, domain.TaskCanceled:
				c.t.Fatalf("task %s ended in state %q (last_error=%q)", taskID, task.State, task.LastError)
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	c.t.Fatalf("timed out waiting for task %s completion", taskID)
	return domain.TaskProgress{}
}

func mustWriteFile(t *testing.T, fullPath string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err != nil {
		t.Fatalf("mkdir parent for %s: %v", fullPath, err)
	}
	if err := os.WriteFile(fullPath, data, 0o644); err != nil {
		t.Fatalf("write file %s: %v", fullPath, err)
	}
}

func sha256File(t *testing.T, fullPath string) (string, []byte) {
	t.Helper()
	b, err := os.ReadFile(fullPath)
	if err != nil {
		t.Fatalf("read file %s: %v", fullPath, err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), b
}

func TestApp_FullStackE2E(t *testing.T) {
	tmpRoot := t.TempDir()
	dataDir := filepath.Join(tmpRoot, "data")
	logDir := filepath.Join(tmpRoot, "logs")

	cloudADir := filepath.Join(tmpRoot, "cloudA")
	cloudBDir := filepath.Join(tmpRoot, "cloudB")
	archiveDir := filepath.Join(tmpRoot, "archiveLocal")
	rawArchiveDir := filepath.Join(tmpRoot, "archiveRawPath")
	pinnedSrcDir := filepath.Join(tmpRoot, "pinnedSrc")

	for _, dir := range []string{cloudADir, cloudBDir, archiveDir, pinnedSrcDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	cfg := config.Config{
		Addr:       "127.0.0.1:0",
		DataDir:    dataDir,
		LogDir:     logDir,
		NoBrowser:  true,
		LANMode:    false,
		MaxWorkers: 4,
	}

	a, err := app.New(cfg)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}

	startCtx, startCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer startCancel()
	if err := a.Start(startCtx); err != nil {
		t.Fatalf("app.Start: %v", err)
	}

	shutdownDone := false
	defer func() {
		if !shutdownDone {
			sCtx, sCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer sCancel()
			_ = a.Shutdown(sCtx)
		}
	}()

	if !strings.HasPrefix(a.URL(), "http://127.0.0.1:") {
		t.Fatalf("unexpected URL: %q", a.URL())
	}
	if len(a.BootToken()) != 64 {
		t.Fatalf("expected 64-hex boot token, got len=%d (%q)", len(a.BootToken()), a.BootToken())
	}

	cli := &testClient{
		t:       t,
		baseURL: a.URL(),
		http:    &http.Client{Timeout: 15 * time.Second},
	}

	// 1. GET / -> verify strict CSP, Cache-Control: no-store, and extract bootToken from <meta name="clouddock-token">.
	indexResp, indexBody := cli.doRaw(http.MethodGet, "/", nil, nil, "")
	if indexResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /: status = %d, want 200", indexResp.StatusCode)
	}
	if csp := indexResp.Header.Get("Content-Security-Policy"); csp != api.ContentSecurityPolicy {
		t.Fatalf("GET /: CSP = %q, want %q", csp, api.ContentSecurityPolicy)
	}
	if cc := indexResp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("GET /: Cache-Control = %q, want no-store", cc)
	}
	match := metaTokenRE.FindSubmatch(indexBody)
	if len(match) != 2 {
		t.Fatalf("GET /: failed to extract clouddock-token meta tag")
	}
	extractedToken := string(match[1])
	if extractedToken != a.BootToken() {
		t.Fatalf("extracted bootToken %q != a.BootToken() %q", extractedToken, a.BootToken())
	}
	cli.bootToken = extractedToken

	// 2. Security barriers: bad Host -> 403, missing X-CloudDock-Token -> 403, missing X-CloudDock-UI on POST -> 403.
	badHostResp, _ := cli.doRaw(http.MethodGet, "/", nil, nil, "evil.example:8090")
	if badHostResp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad Host on GET /: status = %d, want 403", badHostResp.StatusCode)
	}
	badHostAPI, _ := cli.doRaw(http.MethodGet, "/api/v1/health", nil, map[string]string{"X-CloudDock-Token": cli.bootToken}, "evil.example:8090")
	if badHostAPI.StatusCode != http.StatusForbidden {
		t.Fatalf("bad Host on GET /api/v1/health: status = %d, want 403", badHostAPI.StatusCode)
	}
	noTokenResp, _ := cli.doRaw(http.MethodGet, "/api/v1/endpoints", nil, nil, "")
	if noTokenResp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing X-CloudDock-Token: status = %d, want 403", noTokenResp.StatusCode)
	}
	noUIResp, _ := cli.doRaw(http.MethodPost, "/api/v1/endpoints", map[string]any{"name": "x", "kind": "local"}, map[string]string{
		"X-CloudDock-Token": cli.bootToken,
	}, "")
	if noUIResp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing X-CloudDock-UI on POST: status = %d, want 403", noUIResp.StatusCode)
	}

	// Verify health & status endpoints work with extracted boot token.
	var health api.HealthResponse
	cli.apiJSON(http.MethodGet, "/api/v1/health", nil, http.StatusOK, &health)
	if health.Status != "ok" {
		t.Fatalf("health.Status = %q, want ok", health.Status)
	}

	// 3. Create 3 local endpoints (cloudA, cloudB, archiveLocal) + temporary secret endpoint to verify zero secret leak.
	createLocalEP := func(name, dir string) domain.Endpoint {
		var ep domain.Endpoint
		cli.apiJSON(http.MethodPost, "/api/v1/endpoints", api.EndpointUpsertRequest{
			Name:   name,
			Kind:   domain.ProviderLocal,
			Config: map[string]string{"root_path": dir},
		}, http.StatusCreated, &ep)
		if ep.ID == "" {
			t.Fatalf("created endpoint %s has empty ID", name)
		}
		return ep
	}

	cloudA := createLocalEP("cloudA", cloudADir)
	cloudB := createLocalEP("cloudB", cloudBDir)
	archiveLocal := createLocalEP("archiveLocal", archiveDir)

	const secretPassword = "SUPER_SECRET_WEBDAV_PASSWORD_98765"
	var secretEP domain.Endpoint
	cli.apiJSON(http.MethodPost, "/api/v1/endpoints", api.EndpointUpsertRequest{
		Name:   "SecretDAV",
		Kind:   domain.ProviderWebDAV,
		Config: map[string]string{"url": "https://webdav.example.test/dav", "username": "alice"},
		Credentials: &domain.EndpointCredentials{
			Password: secretPassword,
		},
	}, http.StatusCreated, &secretEP)
	if !secretEP.HasCredentials {
		t.Fatalf("expected secretEP.HasCredentials = true")
	}

	// Update SecretDAV without credentials -> existing credentials must be preserved.
	var updatedSecretEP domain.Endpoint
	cli.apiJSON(http.MethodPut, "/api/v1/endpoints/"+secretEP.ID, api.EndpointUpsertRequest{
		Name:   "SecretDAV-Renamed",
		Kind:   domain.ProviderWebDAV,
		Config: map[string]string{"url": "https://webdav.example.test/dav", "username": "alice"},
	}, http.StatusOK, &updatedSecretEP)
	if !updatedSecretEP.HasCredentials || updatedSecretEP.Name != "SecretDAV-Renamed" {
		t.Fatalf("UpdateEndpoint did not preserve credentials or rename: %+v", updatedSecretEP)
	}

	// GET /api/v1/endpoints must never leak secrets.
	rawEndpoints := cli.apiJSON(http.MethodGet, "/api/v1/endpoints", nil, http.StatusOK, nil)
	if strings.Contains(string(rawEndpoints), secretPassword) {
		t.Fatalf("GET /api/v1/endpoints leaked secret password!")
	}

	// Verify NetGuard rule auto-created for SecretDAV, then delete SecretDAV and confirm rule removed.
	var rulesResp struct {
		Rules []domain.NetGuardRule `json:"rules"`
	}
	cli.apiJSON(http.MethodGet, "/api/v1/security/rules", nil, http.StatusOK, &rulesResp)
	foundSecretRule := false
	for _, r := range rulesResp.Rules {
		if r.EndpointID == secretEP.ID && r.HostPattern == "webdav.example.test" {
			foundSecretRule = true
		}
	}
	if !foundSecretRule {
		t.Fatalf("expected auto-created NetGuard rule for SecretDAV, got %+v", rulesResp.Rules)
	}

	cli.apiJSON(http.MethodDelete, "/api/v1/endpoints/"+secretEP.ID, nil, http.StatusNoContent, nil)

	rulesResp.Rules = nil
	cli.apiJSON(http.MethodGet, "/api/v1/security/rules", nil, http.StatusOK, &rulesResp)
	for _, r := range rulesResp.Rules {
		if r.EndpointID == secretEP.ID {
			t.Fatalf("expected NetGuard rule for deleted endpoint %s to be removed", secretEP.ID)
		}
	}

	// TestEndpoint on cloudA -> OK + quota populated.
	var testResp api.TestEndpointResponse
	cli.apiJSON(http.MethodPost, "/api/v1/endpoints/"+cloudA.ID+"/test", map[string]any{}, http.StatusOK, &testResp)
	if !testResp.OK {
		t.Fatalf("TestEndpoint(cloudA) failed: %+v", testResp)
	}

	// 4. SugarSync flow: create 2 files in pinnedSrcDir, pin to cloudA, plan, sync, verify bytes in cloudA!
	file1Content := []byte("CloudDock SugarSync E2E document alpha — deterministic payload 0123456789")
	file2Content := bytes.Repeat([]byte("NestedReportPayload-XYZ-"), 200)
	mustWriteFile(t, filepath.Join(pinnedSrcDir, "notes.txt"), file1Content)
	mustWriteFile(t, filepath.Join(pinnedSrcDir, "nested", "report.bin"), file2Content)

	// Also verify FS browse & roots work on real OS filesystem.
	var rootsResp struct {
		Roots []provider.LocalRoot `json:"roots"`
	}
	cli.apiJSON(http.MethodGet, "/api/v1/fs/roots", nil, http.StatusOK, &rootsResp)
	if len(rootsResp.Roots) == 0 {
		t.Fatalf("expected at least 1 local filesystem root")
	}
	var fsBrowse api.FSBrowseResponse
	cli.apiJSON(http.MethodGet, "/api/v1/fs/browse?path="+filepath.ToSlash(pinnedSrcDir), nil, http.StatusOK, &fsBrowse)
	if len(fsBrowse.Entries) != 2 {
		t.Fatalf("BrowseFS(pinnedSrcDir) entries = %d, want 2", len(fsBrowse.Entries))
	}

	var pinned domain.PinnedFolder
	cli.apiJSON(http.MethodPost, "/api/v1/pinned", domain.PinnedFolder{
		Label:     "WorkDocs",
		LocalPath: pinnedSrcDir,
		WatchFS:   false,
		Enabled:   true,
		Targets: []domain.FolderTarget{
			{
				EndpointID:     cloudA.ID,
				RemotePrefix:   "",
				SyncMode:       domain.SyncTwoWay,
				ConflictPolicy: domain.ConflictKeepBoth,
				Enabled:        true,
			},
		},
	}, http.StatusCreated, &pinned)
	if pinned.ID == "" || len(pinned.Targets) != 1 {
		t.Fatalf("unexpected created pinned folder: %+v", pinned)
	}

	var planResp api.PinnedPlanResponse
	cli.apiJSON(http.MethodPost, "/api/v1/pinned/"+pinned.ID+"/plan", map[string]any{}, http.StatusOK, &planResp)
	if len(planResp.Plans) != 1 || planResp.Plans[0].Summary.Uploads != 2 {
		t.Fatalf("PlanPinned unexpected summary: %+v", planResp)
	}

	var syncStart api.TaskStartResponse
	cli.apiJSON(http.MethodPost, "/api/v1/pinned/"+pinned.ID+"/sync", map[string]any{}, http.StatusAccepted, &syncStart)
	if syncStart.TaskID == "" {
		t.Fatalf("SyncPinned returned empty TaskID")
	}
	syncDone := cli.waitTaskCompleted(syncStart.TaskID)

	// Verify run recorded in GET /api/v1/runs and GET /api/v1/runs/{id}.
	var runsResp struct {
		Runs []domain.JobRun `json:"runs"`
	}
	cli.apiJSON(http.MethodGet, "/api/v1/runs?limit=10", nil, http.StatusOK, &runsResp)
	if len(runsResp.Runs) == 0 {
		t.Fatalf("expected at least 1 recorded run after SyncPinned")
	}
	if syncDone.RunID != "" {
		var runDetail api.RunDetailResponse
		cli.apiJSON(http.MethodGet, "/api/v1/runs/"+syncDone.RunID, nil, http.StatusOK, &runDetail)
		if runDetail.Run.Status != "completed" || len(runDetail.Items) < 2 {
			t.Fatalf("unexpected run detail: %+v", runDetail)
		}
	}

	// Verify files physically exist in cloudA with exact matching bytes!
	hA1, gotA1 := sha256File(t, filepath.Join(cloudADir, "notes.txt"))
	if !bytes.Equal(gotA1, file1Content) {
		t.Fatalf("cloudA/notes.txt content mismatch")
	}
	hA2, gotA2 := sha256File(t, filepath.Join(cloudADir, "nested", "report.bin"))
	if !bytes.Equal(gotA2, file2Content) {
		t.Fatalf("cloudA/nested/report.bin content mismatch")
	}

	// Verify BrowseEndpoint on cloudA.
	var browseA api.BrowseResponse
	cli.apiJSON(http.MethodGet, "/api/v1/endpoints/"+cloudA.ID+"/browse", nil, http.StatusOK, &browseA)
	if len(browseA.Entries) != 2 {
		t.Fatalf("BrowseEndpoint(cloudA) entries = %d, want 2", len(browseA.Entries))
	}

	// 5. 3-2-1 Fan-Out flow: cloudA -> [cloudB] with VerifySHA256=true.
	var fanoutStart api.TaskStartResponse
	cli.apiJSON(http.MethodPost, "/api/v1/backup/fanout", api.FanOutAPIRequest{
		Source:       domain.EndpointRef{EndpointID: cloudA.ID, Prefix: ""},
		Targets:      []domain.EndpointRef{{EndpointID: cloudB.ID, Prefix: ""}},
		VerifySHA256: true,
		Concurrency:  2,
	}, http.StatusAccepted, &fanoutStart)
	cli.waitTaskCompleted(fanoutStart.TaskID)

	hB1, gotB1 := sha256File(t, filepath.Join(cloudBDir, "notes.txt"))
	if hB1 != hA1 || !bytes.Equal(gotB1, file1Content) {
		t.Fatalf("cloudB/notes.txt hash/content mismatch: %s vs %s", hB1, hA1)
	}
	hB2, gotB2 := sha256File(t, filepath.Join(cloudBDir, "nested", "report.bin"))
	if hB2 != hA2 || !bytes.Equal(gotB2, file2Content) {
		t.Fatalf("cloudB/nested/report.bin hash/content mismatch: %s vs %s", hB2, hA2)
	}

	// 5b. Archive Pull flow (both target endpoint and direct LocalPath).
	var archStart1 api.TaskStartResponse
	cli.apiJSON(http.MethodPost, "/api/v1/backup/archive-pull", api.ArchivePullAPIRequest{
		Sources:      []domain.EndpointRef{{EndpointID: cloudA.ID}},
		Target:       domain.EndpointRef{EndpointID: archiveLocal.ID, Prefix: "snap1"},
		VerifySHA256: true,
	}, http.StatusAccepted, &archStart1)
	cli.waitTaskCompleted(archStart1.TaskID)
	if _, gotArch1 := sha256File(t, filepath.Join(archiveDir, "snap1", "cloudA", "notes.txt")); !bytes.Equal(gotArch1, file1Content) {
		t.Fatalf("archiveLocal snap1/cloudA/notes.txt mismatch")
	}

	var archStart2 api.TaskStartResponse
	cli.apiJSON(http.MethodPost, "/api/v1/backup/archive-pull", api.ArchivePullAPIRequest{
		Sources:      []domain.EndpointRef{{EndpointID: cloudA.ID}},
		LocalPath:    rawArchiveDir,
		VerifySHA256: true,
	}, http.StatusAccepted, &archStart2)
	cli.waitTaskCompleted(archStart2.TaskID)
	if _, gotArch2 := sha256File(t, filepath.Join(rawArchiveDir, "cloudA", "nested", "report.bin")); !bytes.Equal(gotArch2, file2Content) {
		t.Fatalf("rawArchiveDir/cloudA/nested/report.bin mismatch")
	}

	// 6. Index -> Diff -> Dedup Safe Delete flow!
	var idxA, idxB api.TaskStartResponse
	cli.apiJSON(http.MethodPost, "/api/v1/endpoints/"+cloudA.ID+"/index", map[string]any{}, http.StatusAccepted, &idxA)
	cli.apiJSON(http.MethodPost, "/api/v1/endpoints/"+cloudB.ID+"/index", map[string]any{}, http.StatusAccepted, &idxB)
	cli.waitTaskCompleted(idxA.TaskID)
	cli.waitTaskCompleted(idxB.TaskID)

	// Verify Dashboard Status reflects indexed files.
	var dashStatus api.DashboardStatus
	cli.apiJSON(http.MethodGet, "/api/v1/status", nil, http.StatusOK, &dashStatus)
	if dashStatus.EndpointsCount != 3 || dashStatus.PinnedCount != 1 || dashStatus.IndexedFiles < 4 || !dashStatus.VaultUnlocked {
		t.Fatalf("unexpected DashboardStatus: %+v", dashStatus)
	}

	// ComputeDiff between cloudA and cloudB using index -> verify identical!
	var diffResp api.DiffComputeResponse
	cli.apiJSON(http.MethodPost, "/api/v1/diff/compute", api.DiffComputeRequest{
		Refs: []domain.EndpointRef{
			{EndpointID: cloudA.ID},
			{EndpointID: cloudB.ID},
		},
		UseIndex: true,
	}, http.StatusOK, &diffResp)

	fileItems := 0
	for _, it := range diffResp.Items {
		if it.Status != domain.DiffIdentical {
			t.Fatalf("diff item %q status = %q, want %q", it.RelPath, it.Status, domain.DiffIdentical)
		}
		if !it.IsDir {
			fileItems++
			if !it.HashVerified {
				t.Fatalf("expected file diff item %q to be hash_verified=true", it.RelPath)
			}
		}
	}
	if fileItems != 2 {
		t.Fatalf("expected 2 identical file diff items, got %d (all items: %+v)", fileItems, diffResp.Items)
	}

	// ScanDedup across cloudA and cloudB -> must find 2 exact duplicate groups!
	var dedupScan api.DedupScanResponse
	cli.apiJSON(http.MethodPost, "/api/v1/dedup/scan", api.DedupScanRequest{
		EndpointIDs: []string{cloudA.ID, cloudB.ID},
		Mode:        "exact",
		MinSize:     1,
		LazyHash:    false,
	}, http.StatusOK, &dedupScan)

	if dedupScan.GroupsCount != 2 || len(dedupScan.Groups) != 2 {
		t.Fatalf("expected 2 exact duplicate groups, got count=%d len=%d", dedupScan.GroupsCount, len(dedupScan.Groups))
	}

	// Pick the group for notes.txt (or first group with 2 copies).
	var targetGroup domain.DuplicateGroup
	for _, g := range dedupScan.Groups {
		if g.MatchType == domain.DupExactHash && len(g.Copies) == 2 {
			for _, c := range g.Copies {
				if c.Path == "notes.txt" {
					targetGroup = g
					break
				}
			}
		}
	}
	if targetGroup.GroupID == "" {
		t.Fatalf("could not locate exact duplicate group for notes.txt: %+v", dedupScan.Groups)
	}

	// Attempt to delete ALL copies of targetGroup -> MUST be blocked with HTTP 422 (ErrLastCopyProtected)!
	allCopyIDs := []string{targetGroup.Copies[0].CopyID, targetGroup.Copies[1].CopyID}
	cli.apiJSON(http.MethodPost, "/api/v1/dedup/delete-plan", api.DedupDeletePlanRequest{
		CopyIDs: allCopyIDs,
		MinKeep: 1,
	}, http.StatusUnprocessableEntity, nil)

	// Select ONLY the cloudB copy for deletion -> plan succeeds, then execute deletes only cloudB copy!
	var cloudBCopy domain.DuplicateCopy
	for _, c := range targetGroup.Copies {
		if c.EndpointID == cloudB.ID {
			cloudBCopy = c
			break
		}
	}
	if cloudBCopy.CopyID == "" {
		t.Fatalf("missing cloudB copy in group: %+v", targetGroup.Copies)
	}

	var delPlan api.DedupDeletePlanResponse
	cli.apiJSON(http.MethodPost, "/api/v1/dedup/delete-plan", api.DedupDeletePlanRequest{
		CopyIDs: []string{cloudBCopy.CopyID},
		MinKeep: 1,
	}, http.StatusOK, &delPlan)
	if delPlan.PlanID == "" || delPlan.PlanHash == "" || delPlan.DeleteCount != 1 || len(delPlan.Items) != 1 {
		t.Fatalf("unexpected dedup delete plan: %+v", delPlan)
	}

	var delExec api.DedupDeleteExecuteResponse
	cli.apiJSON(http.MethodPost, "/api/v1/dedup/delete-execute", api.DedupDeleteExecuteRequest{
		PlanID:             delPlan.PlanID,
		PlanHash:           delPlan.PlanHash,
		ConfirmDeleteCount: delPlan.DeleteCount,
	}, http.StatusOK, &delExec)
	if delExec.DeletedCount != 1 || delExec.FreedBytes != int64(len(file1Content)) || len(delExec.Errors) != 0 {
		t.Fatalf("unexpected dedup delete execute response: %+v", delExec)
	}

	// Replay of the same single-use plan must fail with HTTP 422!
	cli.apiJSON(http.MethodPost, "/api/v1/dedup/delete-execute", api.DedupDeleteExecuteRequest{
		PlanID:             delPlan.PlanID,
		PlanHash:           delPlan.PlanHash,
		ConfirmDeleteCount: delPlan.DeleteCount,
	}, http.StatusUnprocessableEntity, nil)

	// Verify file removed from cloudB while surviving copy in cloudA remains intact!
	if _, err := os.Stat(filepath.Join(cloudBDir, "notes.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected cloudB/notes.txt to be deleted, stat err = %v", err)
	}
	if _, gotSurviving := sha256File(t, filepath.Join(cloudADir, "notes.txt")); !bytes.Equal(gotSurviving, file1Content) {
		t.Fatalf("surviving cloudA/notes.txt was altered or lost!")
	}

	// 7. ApplyDiff cherry-pick copy restores cloudB/notes.txt from cloudA!
	var applyStart api.TaskStartResponse
	cli.apiJSON(http.MethodPost, "/api/v1/diff/apply", api.DiffApplyRequest{
		Operations: []api.DiffApplyOperation{{
			Action:           "copy",
			RelPath:          "notes.txt",
			SourceEndpointID: cloudA.ID,
			TargetEndpointID: cloudB.ID,
		}},
	}, http.StatusAccepted, &applyStart)
	cli.waitTaskCompleted(applyStart.TaskID)
	if _, restored := sha256File(t, filepath.Join(cloudBDir, "notes.txt")); !bytes.Equal(restored, file1Content) {
		t.Fatalf("ApplyDiff copy did not restore cloudB/notes.txt")
	}

	// 8. Jobs CRUD + PlanJob + RunJob (cloud_sync).
	var job domain.SyncJob
	cli.apiJSON(http.MethodPost, "/api/v1/jobs", domain.SyncJob{
		Name:           "CloudA-To-Archive",
		Type:           domain.JobCloudSync,
		Source:         domain.EndpointRef{EndpointID: cloudA.ID},
		Targets:        []domain.EndpointRef{{EndpointID: archiveLocal.ID, Prefix: "job-mirror"}},
		SyncMode:       domain.SyncMirrorUp,
		ConflictPolicy: domain.ConflictLocalWins,
		VerifySHA256:   true,
		Enabled:        true,
	}, http.StatusCreated, &job)

	var jobPlan api.JobPlanResponse
	cli.apiJSON(http.MethodPost, "/api/v1/jobs/"+job.ID+"/plan", map[string]any{}, http.StatusOK, &jobPlan)
	if len(jobPlan.Plans) != 1 || jobPlan.Plans[0].Summary.Uploads != 2 {
		t.Fatalf("PlanJob unexpected summary: %+v", jobPlan)
	}

	var jobRunStart api.TaskStartResponse
	cli.apiJSON(http.MethodPost, "/api/v1/jobs/"+job.ID+"/run", map[string]any{}, http.StatusAccepted, &jobRunStart)
	cli.waitTaskCompleted(jobRunStart.TaskID)
	if _, gotJobFile := sha256File(t, filepath.Join(archiveDir, "job-mirror", "notes.txt")); !bytes.Equal(gotJobFile, file1Content) {
		t.Fatalf("RunJob did not sync notes.txt to archiveLocal/job-mirror")
	}

	cli.apiJSON(http.MethodDelete, "/api/v1/jobs/"+job.ID, nil, http.StatusNoContent, nil)

	// 9. Security Status, Rules CRUD, and Logs endpoints.
	var secStatus api.SecurityStatusResponse
	cli.apiJSON(http.MethodGet, "/api/v1/security/status", nil, http.StatusOK, &secStatus)
	if secStatus.VaultCipher != "AES-256-GCM" || secStatus.VaultLocked || !secStatus.TelemetryZero || secStatus.NetGuardMode != "Default-Deny" {
		t.Fatalf("unexpected SecurityStatusResponse: %+v", secStatus)
	}

	var createdRule domain.NetGuardRule
	cli.apiJSON(http.MethodPost, "/api/v1/security/rules", domain.NetGuardRule{
		HostPattern: "nas.local",
		Ports:       []int{22},
		AllowLANIP:  true,
		Enabled:     true,
		Reason:      "e2e test rule",
	}, http.StatusCreated, &createdRule)
	if createdRule.ID == "" {
		t.Fatalf("CreateSecurityRule returned empty ID")
	}
	cli.apiJSON(http.MethodDelete, "/api/v1/security/rules/"+createdRule.ID, nil, http.StatusNoContent, nil)

	// 10. ProbeSFTPHostKey against ephemeral local SSH server + verify temporary rule removed afterward.
	sshHost, sshPort, wantFP, stopSSH := startEphemeralSSHServer(t)
	defer stopSSH()

	// Without allow_lan=true, loopback probe must be blocked by NetGuard (403).
	cli.apiJSON(http.MethodPost, "/api/v1/endpoints/sftp/probe-hostkey", api.ProbeHostKeyRequest{
		Host:     sshHost,
		Port:     sshPort,
		AllowLAN: false,
	}, http.StatusForbidden, nil)

	// With allow_lan=true, probe succeeds and captures exact SSH host key fingerprint.
	var probeResp api.ProbeHostKeyResponse
	cli.apiJSON(http.MethodPost, "/api/v1/endpoints/sftp/probe-hostkey", api.ProbeHostKeyRequest{
		Host:     sshHost,
		Port:     sshPort,
		AllowLAN: true,
	}, http.StatusOK, &probeResp)
	if probeResp.Fingerprint != wantFP || probeResp.KeyType != ssh.KeyAlgoED25519 {
		t.Fatalf("ProbeSFTPHostKey got (%q, %q), want (%q, %q)", probeResp.KeyType, probeResp.Fingerprint, ssh.KeyAlgoED25519, wantFP)
	}

	// Verify NetGuard logs recorded both BLOCK and ALLOW entries.
	var secLogs struct {
		Entries []domain.NetAuditEntry `json:"entries"`
	}
	cli.apiJSON(http.MethodGet, "/api/v1/security/logs?decision=ALL&limit=50", nil, http.StatusOK, &secLogs)
	hasBlock, hasAllow := false, false
	for _, entry := range secLogs.Entries {
		if entry.Decision == "BLOCK" {
			hasBlock = true
		}
		if entry.Decision == "ALLOW" {
			hasAllow = true
		}
	}
	if !hasBlock || !hasAllow {
		t.Fatalf("expected both BLOCK and ALLOW entries in NetGuard logs, got %+v", secLogs.Entries)
	}

	// Clean Shutdown and verify zero file-lock errors on Windows cleanup!
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutCancel()
	if err := a.Shutdown(shutCtx); err != nil {
		t.Fatalf("app.Shutdown: %v", err)
	}
	shutdownDone = true

	// Explicitly verify all data/log files can be removed cleanly (catches any lingering Windows handles immediately).
	if err := os.RemoveAll(dataDir); err != nil {
		t.Fatalf("Windows file-lock leak on dataDir after Shutdown: %v", err)
	}
	if err := os.RemoveAll(logDir); err != nil {
		t.Fatalf("Windows file-lock leak on logDir after Shutdown: %v", err)
	}
}

func TestApp_BindPolicyAndRunLifecycle(t *testing.T) {
	tmpRoot := t.TempDir()

	// Non-loopback bind without LANMode must be rejected.
	_, err := app.New(config.Config{
		Addr:    "0.0.0.0:0",
		DataDir: filepath.Join(tmpRoot, "d1"),
		LogDir:  filepath.Join(tmpRoot, "l1"),
		LANMode: false,
	})
	if err == nil || !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for 0.0.0.0 without LANMode, got %v", err)
	}

	// LANMode without APIToken generates ephemeral token and runs cleanly with Run(ctx).
	a, err := app.New(config.Config{
		Addr:    "127.0.0.1:0",
		DataDir: filepath.Join(tmpRoot, "d2"),
		LogDir:  filepath.Join(tmpRoot, "l2"),
		LANMode: true,
	})
	if err != nil {
		t.Fatalf("app.New LANMode: %v", err)
	}

	runCtx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- a.Run(runCtx)
	}()

	// Wait until listener is bound.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !strings.HasSuffix(a.Addr(), ":0") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if strings.HasSuffix(a.Addr(), ":0") {
		cancel()
		t.Fatalf("app.Run did not bind ephemeral port in time")
	}

	req, err := http.NewRequest(http.MethodGet, a.URL()+"/", nil)
	if err != nil {
		cancel()
		t.Fatalf("new index request: %v", err)
	}
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		cancel()
		t.Fatalf("GET / during Run: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("GET / status = %d, want 200", resp.StatusCode)
	}

	reqAPI, _ := http.NewRequest(http.MethodGet, a.URL()+"/api/v1/health", nil)
	reqAPI.Header.Set("X-CloudDock-Token", a.BootToken())
	respAPI, err := (&http.Client{Timeout: 5 * time.Second}).Do(reqAPI)
	if err != nil {
		cancel()
		t.Fatalf("GET /api/v1/health during LAN Run: %v", err)
	}
	_ = respAPI.Body.Close()
	if respAPI.StatusCode != http.StatusForbidden {
		cancel()
		t.Fatalf("LAN mode GET /api/v1/health with bootToken status = %d, want 403", respAPI.StatusCode)
	}

	cancel()
	select {
	case runErr := <-runDone:
		if runErr != nil {
			t.Fatalf("app.Run returned unexpected error: %v", runErr)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for app.Run to exit after cancel")
	}
}

func startEphemeralSSHServer(t *testing.T) (host string, port int, fingerprint string, stop func()) {
	t.Helper()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("new ssh signer: %v", err)
	}
	fp := ssh.FingerprintSHA256(signer.PublicKey())

	srvCfg := &ssh.ServerConfig{
		NoClientAuth: true,
	}
	srvCfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ephemeral ssh: %v", err)
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sshConn, _, _, hsErr := ssh.NewServerConn(c, srvCfg)
				if hsErr == nil && sshConn != nil {
					_ = sshConn.Close()
				}
			}(conn)
		}
	}()

	h, pStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		t.Fatalf("split ssh addr: %v", err)
	}
	p, err := strconv.Atoi(pStr)
	if err != nil {
		_ = ln.Close()
		t.Fatalf("parse ssh port %s: %v", pStr, err)
	}
	return h, p, fp, func() { _ = ln.Close() }
}

func TestApp_StartupReloadsSavedNetGuardRules(t *testing.T) {
	tmpRoot := t.TempDir()
	cfg := config.Config{
		Addr:    "127.0.0.1:0",
		DataDir: filepath.Join(tmpRoot, "data"),
		LogDir:  filepath.Join(tmpRoot, "logs"),
	}

	a1, err := app.New(cfg)
	if err != nil {
		t.Fatalf("first app.New: %v", err)
	}
	ctx := context.Background()
	ep, err := a1.CreateEndpoint(ctx, api.EndpointUpsertRequest{
		Name:   "PersistedDAV",
		Kind:   domain.ProviderWebDAV,
		Config: map[string]string{"url": "https://dav.persisted.test/root"},
	})
	if err != nil {
		t.Fatalf("CreateEndpoint: %v", err)
	}
	if err := a1.Shutdown(ctx); err != nil {
		t.Fatalf("first Shutdown: %v", err)
	}

	// Re-open app on the same DataDir and verify saved endpoint & NetGuard rules are loaded.
	a2, err := app.New(cfg)
	if err != nil {
		t.Fatalf("second app.New: %v", err)
	}
	defer func() {
		if err := a2.Shutdown(ctx); err != nil {
			t.Errorf("second Shutdown: %v", err)
		}
	}()

	rules, err := a2.ListSecurityRules(ctx)
	if err != nil {
		t.Fatalf("ListSecurityRules: %v", err)
	}
	found := false
	for _, r := range rules {
		if r.EndpointID == ep.ID && r.HostPattern == "dav.persisted.test" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected persisted NetGuard rule for %s on restart, got %+v", ep.ID, rules)
	}

	secStatus, err := a2.GetSecurityStatus(ctx)
	if err != nil {
		t.Fatalf("GetSecurityStatus: %v", err)
	}
	if secStatus.RulesCount < 1 {
		t.Fatalf("expected live NetGuard rules count >= 1 after restart, got %d", secStatus.RulesCount)
	}
}

func TestApp_JobsTaskRunnerDiffLiveAndValidationEdges(t *testing.T) {
	tmpRoot := t.TempDir()
	srcDir := filepath.Join(tmpRoot, "src")
	dstDir := filepath.Join(tmpRoot, "dst")
	archDir := filepath.Join(tmpRoot, "arch")
	pinDir := filepath.Join(tmpRoot, "pin")
	for _, d := range []string{srcDir, dstDir, archDir, pinDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	mustWriteFile(t, filepath.Join(srcDir, "alpha.txt"), []byte("alpha-data-12345"))
	mustWriteFile(t, filepath.Join(srcDir, "ignored.tmp"), []byte("temp-ignore-me"))
	mustWriteFile(t, filepath.Join(pinDir, "pinned.txt"), []byte("pinned-payload-999"))

	a, err := app.New(config.Config{
		Addr:    "127.0.0.1:0",
		DataDir: filepath.Join(tmpRoot, "data"),
		LogDir:  filepath.Join(tmpRoot, "logs"),
	})
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	ctx := context.Background()
	if err := a.Start(ctx); err != nil {
		t.Fatalf("app.Start: %v", err)
	}
	defer func() {
		if err := a.Shutdown(context.Background()); err != nil {
			t.Errorf("app.Shutdown: %v", err)
		}
	}()

	cli := &testClient{
		t:         t,
		baseURL:   a.URL(),
		bootToken: a.BootToken(),
		http:      &http.Client{Timeout: 15 * time.Second},
	}

	var srcEP, dstEP, archEP domain.Endpoint
	cli.apiJSON(http.MethodPost, "/api/v1/endpoints", api.EndpointUpsertRequest{
		Name:   "SrcEP",
		Kind:   domain.ProviderLocal,
		Config: map[string]string{"root_path": srcDir},
	}, http.StatusCreated, &srcEP)
	cli.apiJSON(http.MethodPost, "/api/v1/endpoints", api.EndpointUpsertRequest{
		Name:   "DstEP",
		Kind:   domain.ProviderLocal,
		Config: map[string]string{"root_path": dstDir},
	}, http.StatusCreated, &dstEP)
	cli.apiJSON(http.MethodPost, "/api/v1/endpoints", api.EndpointUpsertRequest{
		Name:   "ArchEP",
		Kind:   domain.ProviderLocal,
		Config: map[string]string{"root_path": archDir},
	}, http.StatusCreated, &archEP)

	// Validation edges across API routes.
	cli.apiJSON(http.MethodPost, "/api/v1/endpoints", api.EndpointUpsertRequest{
		Name: "BadKind", Kind: "invalid_kind",
	}, http.StatusBadRequest, nil)
	cli.apiJSON(http.MethodGet, "/api/v1/endpoints/"+srcEP.ID+"/browse?path=../secret", nil, http.StatusBadRequest, nil)
	cli.apiJSON(http.MethodPost, "/api/v1/security/rules", domain.NetGuardRule{
		HostPattern: "*",
	}, http.StatusBadRequest, nil)
	cli.apiJSON(http.MethodPost, "/api/v1/tasks/nonexistent/cancel", map[string]any{}, http.StatusNotFound, nil)

	// Create, update, plan, trigger via scheduler.TaskRunner, and delete a PinnedFolder.
	var pf domain.PinnedFolder
	cli.apiJSON(http.MethodPost, "/api/v1/pinned", domain.PinnedFolder{
		Label:     "PinDocs",
		LocalPath: pinDir,
		Enabled:   true,
		Targets: []domain.FolderTarget{{
			EndpointID:     dstEP.ID,
			RemotePrefix:   "from-pin",
			SyncMode:       domain.SyncMirrorUp,
			ConflictPolicy: domain.ConflictLocalWins,
			Enabled:        true,
		}},
	}, http.StatusCreated, &pf)

	pf.Label = "PinDocsRenamed"
	var pfUpdated domain.PinnedFolder
	cli.apiJSON(http.MethodPut, "/api/v1/pinned/"+pf.ID, pf, http.StatusOK, &pfUpdated)
	if pfUpdated.Label != "PinDocsRenamed" {
		t.Fatalf("UpdatePinned label = %q, want PinDocsRenamed", pfUpdated.Label)
	}

	if err := a.TriggerPinnedFolder(ctx, pf.ID, []string{"pinned.txt"}); err != nil {
		t.Fatalf("TriggerPinnedFolder: %v", err)
	}
	if _, got := sha256File(t, filepath.Join(dstDir, "from-pin", "pinned.txt")); string(got) != "pinned-payload-999" {
		t.Fatalf("TriggerPinnedFolder did not sync pinned.txt, got %q", string(got))
	}

	// Create & TriggerJob for JobFanoutReplicate, JobArchivePull, and JobPinnedSync.
	var fanJob domain.SyncJob
	cli.apiJSON(http.MethodPost, "/api/v1/jobs", domain.SyncJob{
		Name:         "FanoutJob",
		Type:         domain.JobFanoutReplicate,
		Source:       domain.EndpointRef{EndpointID: srcEP.ID},
		Targets:      []domain.EndpointRef{{EndpointID: dstEP.ID, Prefix: "fan"}},
		IgnoreRules:  []string{"*.tmp"},
		VerifySHA256: true,
		ScheduleCron: "@hourly",
		Enabled:      true,
	}, http.StatusCreated, &fanJob)

	fanJob.Name = "FanoutJobV2"
	cli.apiJSON(http.MethodPut, "/api/v1/jobs/"+fanJob.ID, fanJob, http.StatusOK, &fanJob)
	if fanJob.Name != "FanoutJobV2" {
		t.Fatalf("UpdateJob name = %q, want FanoutJobV2", fanJob.Name)
	}

	var fanPlan api.JobPlanResponse
	cli.apiJSON(http.MethodPost, "/api/v1/jobs/"+fanJob.ID+"/plan", map[string]any{}, http.StatusOK, &fanPlan)
	if len(fanPlan.Plans) != 1 || fanPlan.Plans[0].Summary.Uploads != 1 {
		t.Fatalf("unexpected fanout job plan: %+v", fanPlan)
	}

	if err := a.TriggerJob(ctx, fanJob.ID, "schedule"); err != nil {
		t.Fatalf("TriggerJob(fanout): %v", err)
	}
	if _, got := sha256File(t, filepath.Join(dstDir, "fan", "alpha.txt")); string(got) != "alpha-data-12345" {
		t.Fatalf("fanout job did not write alpha.txt")
	}
	if _, err := os.Stat(filepath.Join(dstDir, "fan", "ignored.tmp")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ignored.tmp to be skipped by fanout job")
	}

	var archJob domain.SyncJob
	cli.apiJSON(http.MethodPost, "/api/v1/jobs", domain.SyncJob{
		Name:         "ArchJob",
		Type:         domain.JobArchivePull,
		Source:       domain.EndpointRef{EndpointID: srcEP.ID},
		Targets:      []domain.EndpointRef{{EndpointID: archEP.ID, Prefix: "pulled"}},
		VerifySHA256: true,
		Enabled:      true,
	}, http.StatusCreated, &archJob)
	if err := a.TriggerJob(ctx, archJob.ID, "schedule"); err != nil {
		t.Fatalf("TriggerJob(archive_pull): %v", err)
	}
	if _, got := sha256File(t, filepath.Join(archDir, "pulled", "SrcEP", "alpha.txt")); string(got) != "alpha-data-12345" {
		t.Fatalf("archive_pull job did not pull alpha.txt")
	}

	var pinJob domain.SyncJob
	cli.apiJSON(http.MethodPost, "/api/v1/jobs", domain.SyncJob{
		Name:           "PinnedJob",
		Type:           domain.JobPinnedSync,
		PinnedFolderID: pf.ID,
		Enabled:        true,
	}, http.StatusCreated, &pinJob)
	var pinJobPlan api.JobPlanResponse
	cli.apiJSON(http.MethodPost, "/api/v1/jobs/"+pinJob.ID+"/plan", map[string]any{}, http.StatusOK, &pinJobPlan)
	if len(pinJobPlan.Plans) != 1 {
		t.Fatalf("expected 1 plan for JobPinnedSync, got %d", len(pinJobPlan.Plans))
	}
	if err := a.TriggerJob(ctx, pinJob.ID, "schedule"); err != nil {
		t.Fatalf("TriggerJob(pinned_sync): %v", err)
	}

	// Live ComputeDiff (UseIndex: false) with IgnoreRules comparing srcEP and dstEP/fan -> identical for alpha.txt!
	var liveDiff api.DiffComputeResponse
	cli.apiJSON(http.MethodPost, "/api/v1/diff/compute", api.DiffComputeRequest{
		Refs: []domain.EndpointRef{
			{EndpointID: srcEP.ID, Prefix: ""},
			{EndpointID: dstEP.ID, Prefix: "fan"},
		},
		UseIndex:    false,
		IgnoreRules: []string{"*.tmp"},
		VerifyHash:  true,
	}, http.StatusOK, &liveDiff)
	if len(liveDiff.Items) != 1 || liveDiff.Items[0].RelPath != "alpha.txt" || liveDiff.Items[0].Status != domain.DiffIdentical {
		t.Fatalf("unexpected live diff response: %+v", liveDiff.Items)
	}

	// Dedup scan & MinKeep=2 enforcement using FileIndexIDs (2 copies exist, deleting 1 leaves 1 < minKeep=2 -> 422!).
	var scan api.DedupScanResponse
	cli.apiJSON(http.MethodPost, "/api/v1/dedup/scan", api.DedupScanRequest{
		EndpointIDs: []string{srcEP.ID, dstEP.ID},
		Mode:        "exact",
		MinSize:     1,
	}, http.StatusOK, &scan)
	if scan.GroupsCount != 1 || len(scan.Groups[0].Copies) != 2 {
		t.Fatalf("expected 1 duplicate group with 2 copies, got %+v", scan)
	}
	cli.apiJSON(http.MethodPost, "/api/v1/dedup/delete-plan", api.DedupDeletePlanRequest{
		FileIndexIDs: []int64{scan.Groups[0].Copies[0].FileIndexID},
		MinKeep:      2,
	}, http.StatusUnprocessableEntity, nil)

	// Verify ListPinned, ListJobs, DeletePinned.
	var listPinnedResp struct {
		Pinned []domain.PinnedFolder `json:"pinned"`
	}
	cli.apiJSON(http.MethodGet, "/api/v1/pinned", nil, http.StatusOK, &listPinnedResp)
	if len(listPinnedResp.Pinned) != 1 {
		t.Fatalf("expected 1 pinned folder, got %d", len(listPinnedResp.Pinned))
	}

	var listJobsResp struct {
		Jobs []domain.SyncJob `json:"jobs"`
	}
	cli.apiJSON(http.MethodGet, "/api/v1/jobs", nil, http.StatusOK, &listJobsResp)
	if len(listJobsResp.Jobs) != 3 {
		t.Fatalf("expected 3 jobs, got %d", len(listJobsResp.Jobs))
	}

	cli.apiJSON(http.MethodDelete, "/api/v1/pinned/"+pf.ID, nil, http.StatusNoContent, nil)
}

func TestApp_SecurityAuditRegressions(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	cfg := config.Config{
		Addr:       "127.0.0.1:0",
		DataDir:    filepath.Join(tmp, "data"),
		LogDir:     filepath.Join(tmp, "logs"),
		LANMode:    true,
		APIToken:   "super-secret-lan-token-2026",
		MaxWorkers: 2,
	}

	a, err := app.New(cfg)
	if err != nil {
		t.Fatalf("app.New(LAN): %v", err)
	}
	if err := a.Start(context.Background()); err != nil {
		t.Fatalf("Start(LAN): %v", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = a.Shutdown(shutCtx)
	}()

	httpClient := &http.Client{Timeout: 5 * time.Second}

	// 1. LAN mode MUST NOT leak bootToken in index.html and MUST reject X-CloudDock-Token.
	resp, err := httpClient.Get(a.URL() + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	htmlBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if strings.Contains(string(htmlBytes), a.BootToken()) {
		t.Fatal("LAN mode leaked bootToken into unauthenticated index.html")
	}

	reqBoot, _ := http.NewRequest(http.MethodGet, a.URL()+"/api/v1/health", nil)
	reqBoot.Header.Set("X-CloudDock-Token", a.BootToken())
	respBoot, err := httpClient.Do(reqBoot)
	if err != nil {
		t.Fatalf("GET /api/v1/health with bootToken: %v", err)
	}
	_ = respBoot.Body.Close()
	if respBoot.StatusCode != http.StatusForbidden {
		t.Fatalf("LAN mode accepted bootToken: status=%d, want 403", respBoot.StatusCode)
	}

	reqBearer, _ := http.NewRequest(http.MethodGet, a.URL()+"/api/v1/health", nil)
	reqBearer.Header.Set("Authorization", "Bearer "+cfg.APIToken)
	respBearer, err := httpClient.Do(reqBearer)
	if err != nil {
		t.Fatalf("GET /api/v1/health with bearer: %v", err)
	}
	_ = respBearer.Body.Close()
	if respBearer.StatusCode != http.StatusOK {
		t.Fatalf("LAN mode rejected valid Bearer token: status=%d, want 200", respBearer.StatusCode)
	}

	// 2. Mixed-slash UNC / NT device paths, allow_unc, and ArchivePull into DataDir MUST be rejected.
	ctx := context.Background()
	for _, badPath := range []string{`\\attacker.example\share`, `\/attacker.example\share`, `/\attacker.example\share`, `\??\C:\Windows`} {
		if _, err := a.CreatePinned(ctx, domain.PinnedFolder{LocalPath: badPath}); err == nil {
			t.Fatalf("CreatePinned(%q) unexpectedly succeeded", badPath)
		}
		if _, err := a.CreateEndpoint(ctx, api.EndpointUpsertRequest{
			Name:   "bad-local",
			Kind:   domain.ProviderLocal,
			Config: map[string]string{"root_path": badPath},
		}); err == nil {
			t.Fatalf("CreateEndpoint(local, %q) unexpectedly succeeded", badPath)
		}
	}
	if _, err := a.CreateEndpoint(ctx, api.EndpointUpsertRequest{
		Name:   "bad-unc-flag",
		Kind:   domain.ProviderLocal,
		Config: map[string]string{"root_path": tmp, "allow_unc": "true"},
	}); err == nil {
		t.Fatal("CreateEndpoint(local, allow_unc=true) unexpectedly succeeded")
	}

	srcDir := filepath.Join(tmp, "src")
	_ = os.MkdirAll(srcDir, 0o755)
	srcEP, err := a.CreateEndpoint(ctx, api.EndpointUpsertRequest{
		Name:   "src",
		Kind:   domain.ProviderLocal,
		Config: map[string]string{"root_path": srcDir},
	})
	if err != nil {
		t.Fatalf("CreateEndpoint(src): %v", err)
	}
	if _, err := a.ArchivePull(ctx, api.ArchivePullAPIRequest{
		Sources:   []domain.EndpointRef{{EndpointID: srcEP.ID}},
		LocalPath: filepath.Join(cfg.DataDir, "sneaky"),
	}); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("ArchivePull into DataDir err = %v; want ErrPathTraversal", err)
	}
	if _, err := os.Stat(filepath.Join(cfg.DataDir, "sneaky")); !os.IsNotExist(err) {
		t.Fatal("ArchivePull created directory inside DataDir before rejecting")
	}

	// 3. Match-all CIDR (0.0.0.0/0, ::/0) rejected in both CreateSecurityRule and CreateEndpoint.AllowedHosts.
	for _, badCIDR := range []string{"0.0.0.0/0", "::/0", "10.0.0.0/4", "*.com"} {
		if _, err := a.CreateSecurityRule(ctx, domain.NetGuardRule{HostPattern: badCIDR, Enabled: true}); err == nil {
			t.Fatalf("CreateSecurityRule(%q) unexpectedly succeeded", badCIDR)
		}
		if _, err := a.CreateEndpoint(ctx, api.EndpointUpsertRequest{
			Name:         "bad-cidr-ep",
			Kind:         domain.ProviderWebDAV,
			Config:       map[string]string{"url": "https://dav.example.com"},
			AllowedHosts: []string{badCIDR},
		}); err == nil {
			t.Fatalf("CreateEndpoint(AllowedHosts=%q) unexpectedly succeeded", badCIDR)
		}
	}
}

func TestApp_V02_PresetsSettingsCryptE2EEVersioningAndOAuthPKCE(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	logDir := filepath.Join(tmp, "logs")
	baseDir := filepath.Join(tmp, "encrypted-backing")
	srcDir := filepath.Join(tmp, "plain-source")
	_ = os.MkdirAll(baseDir, 0o755)
	_ = os.MkdirAll(srcDir, 0o755)

	a, err := app.New(config.Config{
		Addr:      "127.0.0.1:0",
		DataDir:   dataDir,
		LogDir:    logDir,
		NoBrowser: true,
	})
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	if err := a.Start(context.Background()); err != nil {
		t.Fatalf("app.Start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = a.Shutdown(ctx)
	}()

	cli := &testClient{
		t:         t,
		baseURL:   a.URL(),
		bootToken: a.BootToken(),
		http:      &http.Client{Timeout: 15 * time.Second},
	}

	// 1. Presets & Status
	var presetsResp struct {
		Presets []provider.Preset `json:"presets"`
	}
	cli.apiJSON(http.MethodGet, "/api/v1/presets", nil, http.StatusOK, &presetsResp)
	if len(presetsResp.Presets) != 44 {
		t.Fatalf("expected 44 presets, got %d", len(presetsResp.Presets))
	}

	var status api.DashboardStatus
	cli.apiJSON(http.MethodGet, "/api/v1/status", nil, http.StatusOK, &status)
	if status.ProvidersCount != 26 {
		t.Fatalf("status.ProvidersCount = %d, want 26", status.ProvidersCount)
	}

	// 2. Settings (bandwidth limit + preserve versions)
	bw := 4096
	pv := true
	var setResp api.AppSettingsResponse
	cli.apiJSON(http.MethodPatch, "/api/v1/settings", api.AppSettingsUpdateRequest{
		BandwidthLimitKBps:      &bw,
		PreserveVersionsDefault: &pv,
	}, http.StatusOK, &setResp)
	if setResp.BandwidthLimitKBps != 4096 || !setResp.PreserveVersionsDefault {
		t.Fatalf("unexpected settings response: %+v", setResp)
	}
	if a.BandwidthLimiter().LimitKBps() != 4096 {
		t.Fatalf("live BandwidthLimiter = %d, want 4096", a.BandwidthLimiter().LimitKBps())
	}

	// 3. E2EE Crypt Container wrapping a local endpoint + sync + versioning
	var baseEP domain.Endpoint
	cli.apiJSON(http.MethodPost, "/api/v1/endpoints", api.EndpointUpsertRequest{
		Name:   "Base Local Disk",
		Kind:   domain.ProviderLocal,
		Config: map[string]string{"root_path": baseDir},
	}, http.StatusCreated, &baseEP)

	// Missing passphrase must fail with 400
	cli.apiJSON(http.MethodPost, "/api/v1/endpoints", api.EndpointUpsertRequest{
		Name:   "Bad Crypt",
		Kind:   domain.ProviderCrypt,
		Config: map[string]string{"base_endpoint_id": baseEP.ID},
	}, http.StatusBadRequest, nil)

	var cryptEP domain.Endpoint
	cli.apiJSON(http.MethodPost, "/api/v1/endpoints", api.EndpointUpsertRequest{
		Name: "Zero-Knowledge Vault",
		Kind: domain.ProviderCrypt,
		Config: map[string]string{
			"base_endpoint_id":    baseEP.ID,
			"filename_encryption": "standard",
			"salt":                "clouddock-test-salt",
		},
		Credentials: &domain.EndpointCredentials{
			Passphrase: "correct-horse-battery-staple",
		},
	}, http.StatusCreated, &cryptEP)

	// Sync a plaintext file into the E2EE crypt container
	secretText := "TOP-SECRET-TAX-RETURN-2026-V1"
	mustWriteFile(t, filepath.Join(srcDir, "finance", "secret-tax.txt"), []byte(secretText))

	var pf domain.PinnedFolder
	cli.apiJSON(http.MethodPost, "/api/v1/pinned", domain.PinnedFolder{
		Label:     "Finance",
		LocalPath: srcDir,
		Enabled:   true,
		Targets: []domain.FolderTarget{{
			EndpointID:     cryptEP.ID,
			SyncMode:       domain.SyncMirrorUp,
			ConflictPolicy: domain.ConflictKeepBoth,
			Enabled:        true,
		}},
	}, http.StatusCreated, &pf)

	var syncStart api.TaskStartResponse
	cli.apiJSON(http.MethodPost, "/api/v1/pinned/"+pf.ID+"/sync", map[string]any{}, http.StatusAccepted, &syncStart)
	cli.waitTaskCompleted(syncStart.TaskID)

	// Verify underlying disk NEVER exposes plaintext filename OR plaintext bytes!
	foundEncryptedFile := false
	_ = filepath.WalkDir(baseDir, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(baseDir, p)
		if strings.Contains(strings.ToLower(rel), "secret-tax") || strings.Contains(strings.ToLower(rel), "finance") {
			t.Fatalf("E2EE LEAK: plaintext filename visible on backing disk: %q", rel)
		}
		raw, rErr := os.ReadFile(p)
		if rErr != nil {
			t.Fatalf("read backing file: %v", rErr)
		}
		if bytes.Contains(raw, []byte("TOP-SECRET")) {
			t.Fatalf("E2EE LEAK: plaintext bytes visible on backing disk in %q", rel)
		}
		if bytes.HasPrefix(raw, []byte("CDCRYPT1")) {
			foundEncryptedFile = true
		}
		return nil
	})
	if !foundEncryptedFile {
		t.Fatal("expected at least one CDCRYPT1 encrypted file on backing disk")
	}

	// Browse crypt endpoint through API -> decrypted names & sizes!
	var browseResp api.BrowseResponse
	cli.apiJSON(http.MethodGet, "/api/v1/endpoints/"+cryptEP.ID+"/browse?path=finance", nil, http.StatusOK, &browseResp)
	if len(browseResp.Entries) != 1 || browseResp.Entries[0].Name != "secret-tax.txt" || browseResp.Entries[0].Size != int64(len(secretText)) {
		t.Fatalf("unexpected decrypted browse entries: %+v", browseResp.Entries)
	}

	// Modify file locally and sync again with preserve_versions_default=true -> verify .clouddock_versions created!
	mustWriteFile(t, filepath.Join(srcDir, "finance", "secret-tax.txt"), []byte("TOP-SECRET-TAX-RETURN-2026-V2-UPDATED"))
	cli.apiJSON(http.MethodPost, "/api/v1/pinned/"+pf.ID+"/sync", map[string]any{}, http.StatusAccepted, &syncStart)
	cli.waitTaskCompleted(syncStart.TaskID)

	var rootBrowse api.BrowseResponse
	cli.apiJSON(http.MethodGet, "/api/v1/endpoints/"+cryptEP.ID+"/browse", nil, http.StatusOK, &rootBrowse)
	hasVersionsDir := false
	for _, ent := range rootBrowse.Entries {
		if ent.IsDir && ent.Name == ".clouddock_versions" {
			hasVersionsDir = true
		}
	}
	if !hasVersionsDir {
		t.Fatalf("expected .clouddock_versions directory inside crypt endpoint after overwrite, got: %+v", rootBrowse.Entries)
	}

	// 4. OAuth2 PKCE S256 Loopback E2E
	var capturedChallenge string
	mockOAuth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		verifier := r.FormValue("code_verifier")
		if oauth.ComputePKCEChallenge(verifier) != capturedChallenge {
			http.Error(w, "pkce mismatch", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "live-oauth-access-token",
			"refresh_token": "live-oauth-refresh-token",
			"expires_in":    3600,
			"token_type":    "Bearer",
		})
	}))
	defer mockOAuth.Close()

	if err := a.OAuthManager().SetProviderSpec(oauth.ProviderSpec{
		Kind:     domain.ProviderOneDrive,
		AuthURL:  mockOAuth.URL + "/authorize",
		TokenURL: mockOAuth.URL + "/token",
		Scopes:   []string{"Files.ReadWrite.All"},
	}); err != nil {
		t.Fatalf("SetProviderSpec: %v", err)
	}

	var startOAuthResp api.OAuthStartAPIResponse
	cli.apiJSON(http.MethodPost, "/api/v1/oauth/onedrive/start", api.OAuthStartAPIRequest{
		ClientID: "test-onedrive-client",
	}, http.StatusOK, &startOAuthResp)

	parsedAuthURL, err := url.Parse(startOAuthResp.AuthURL)
	if err != nil {
		t.Fatalf("parse auth_url: %v", err)
	}
	capturedChallenge = parsedAuthURL.Query().Get("code_challenge")
	if capturedChallenge == "" || parsedAuthURL.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("missing PKCE S256 params in auth_url: %q", startOAuthResp.AuthURL)
	}

	// Simulate browser loopback callback (no redirects followed so we inspect 302 Location)
	noRedirectClient := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	cbURL := a.URL() + "/oauth/callback?state=" + url.QueryEscape(startOAuthResp.State) + "&code=mock-code-xyz"
	cbResp, err := noRedirectClient.Get(cbURL)
	if err != nil {
		t.Fatalf("GET /oauth/callback: %v", err)
	}
	_ = cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusFound {
		t.Fatalf("/oauth/callback status = %d, want 302", cbResp.StatusCode)
	}
	loc := cbResp.Header.Get("Location")
	if !strings.HasPrefix(loc, "/#/storages?") || !strings.Contains(loc, "oauth=ok") || !strings.Contains(loc, "kind=onedrive") {
		t.Fatalf("unexpected OAuth callback redirect: %q", loc)
	}

	// Replaying the same state MUST fail with oauth=error!
	replayResp, err := noRedirectClient.Get(cbURL)
	if err != nil {
		t.Fatalf("replay GET /oauth/callback: %v", err)
	}
	_ = replayResp.Body.Close()
	if !strings.Contains(replayResp.Header.Get("Location"), "oauth=error") {
		t.Fatalf("replayed OAuth state did not redirect to oauth=error: %q", replayResp.Header.Get("Location"))
	}
}

func TestApp_AuditFixesRegressions(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	// 1. Fail closed on corrupted Vault ciphertext in UpdateEndpoint, StartOAuth, and CompleteOAuthCallback.
	t.Run("fail_closed_on_corrupted_vault_ciphertext", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		cfg := config.Config{
			Addr:      "127.0.0.1:0",
			DataDir:   filepath.Join(tmp, "data"),
			LogDir:    filepath.Join(tmp, "logs"),
			NoBrowser: true,
		}

		a1, err := app.New(cfg)
		if err != nil {
			t.Fatalf("app.New(1): %v", err)
		}
		davEP, err := a1.CreateEndpoint(ctx, api.EndpointUpsertRequest{
			Name:        "CorruptDAV",
			Kind:        domain.ProviderWebDAV,
			Config:      map[string]string{"url": "https://dav.example.test"},
			Credentials: &domain.EndpointCredentials{Password: "original-secret"},
		})
		if err != nil {
			t.Fatalf("CreateEndpoint(dav): %v", err)
		}
		oauthEP, err := a1.CreateEndpoint(ctx, api.EndpointUpsertRequest{
			Name:        "CorruptOAuth",
			Kind:        domain.ProviderOneDrive,
			Config:      map[string]string{"client_id": "cid-corrupt"},
			Credentials: &domain.EndpointCredentials{ClientSecret: "secret-1", RefreshToken: "rt-1"},
		})
		if err != nil {
			t.Fatalf("CreateEndpoint(oauth): %v", err)
		}
		if err := a1.Shutdown(ctx); err != nil {
			t.Fatalf("Shutdown(1): %v", err)
		}

		// Corrupt encrypted credentials blobs directly in SQLite.
		st, err := store.Open(cfg.DBPath())
		if err != nil {
			t.Fatalf("store.Open: %v", err)
		}
		corruptBlob := []byte("corrupted-vault-ciphertext")
		if err := st.SaveEndpoint(ctx, davEP, corruptBlob); err != nil {
			t.Fatalf("corrupt davEP: %v", err)
		}
		if err := st.SaveEndpoint(ctx, oauthEP, corruptBlob); err != nil {
			t.Fatalf("corrupt oauthEP: %v", err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("store.Close: %v", err)
		}

		a2, err := app.New(cfg)
		if err != nil {
			t.Fatalf("app.New(2): %v", err)
		}
		if err := a2.Start(ctx); err != nil {
			t.Fatalf("Start(2): %v", err)
		}
		defer func() { _ = a2.Shutdown(context.Background()) }()

		// UpdateEndpoint with partial credentials MUST fail closed and not overwrite existing ciphertext.
		if _, err := a2.UpdateEndpoint(ctx, davEP.ID, api.EndpointUpsertRequest{
			Name:        "CorruptDAV-Updated",
			Kind:        domain.ProviderWebDAV,
			Config:      map[string]string{"url": "https://dav.example.test"},
			Credentials: &domain.EndpointCredentials{AccessToken: "partial-update"},
		}); err == nil || !strings.Contains(err.Error(), "decrypt existing endpoint credentials") {
			t.Fatalf("UpdateEndpoint on corrupted ciphertext err = %v, want decrypt error", err)
		}

		// StartOAuth on endpoint with corrupted credentials MUST fail closed.
		if _, err := a2.StartOAuth(ctx, domain.ProviderOneDrive, api.OAuthStartAPIRequest{
			EndpointID: oauthEP.ID,
		}); err == nil || !strings.Contains(err.Error(), "decrypt existing endpoint credentials") {
			t.Fatalf("StartOAuth on corrupted ciphertext err = %v, want decrypt error", err)
		}

		// CompleteOAuthCallback on existing endpoint with corrupted ciphertext MUST fail closed.
		mockTok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "new-tok", "expires_in": 3600})
		}))
		defer mockTok.Close()
		if err := a2.OAuthManager().SetProviderSpec(oauth.ProviderSpec{
			Kind:     domain.ProviderOneDrive,
			AuthURL:  mockTok.URL + "/auth",
			TokenURL: mockTok.URL + "/token",
		}); err != nil {
			t.Fatalf("SetProviderSpec: %v", err)
		}
		host, portStr, _ := net.SplitHostPort(mockTok.Listener.Addr().String())
		port, _ := strconv.Atoi(portStr)
		if _, err := a2.CreateSecurityRule(ctx, domain.NetGuardRule{
			EndpointID:  oauthEP.ID,
			HostPattern: host,
			Ports:       []int{port},
			AllowLANIP:  true,
			Enabled:     true,
		}); err != nil {
			t.Fatalf("CreateSecurityRule: %v", err)
		}
		startResp, err := a2.StartOAuth(ctx, domain.ProviderOneDrive, api.OAuthStartAPIRequest{
			EndpointID:   oauthEP.ID,
			ClientSecret: "supplied-secret",
		})
		if err != nil {
			t.Fatalf("StartOAuth with explicit secret: %v", err)
		}
		if _, err := a2.CompleteOAuthCallback(ctx, startResp.State, "code-1"); err == nil || !strings.Contains(err.Error(), "decrypt existing endpoint credentials") {
			t.Fatalf("CompleteOAuthCallback on corrupted ciphertext err = %v, want decrypt error", err)
		}
	})

	// 2. CompleteOAuthCallback preserves client_id & region (new & existing) and rejects kind mismatch.
	t.Run("oauth_callback_preserves_client_id_region_and_checks_kind", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		cfg := config.Config{
			Addr:      "127.0.0.1:0",
			DataDir:   filepath.Join(tmp, "data"),
			LogDir:    filepath.Join(tmp, "logs"),
			NoBrowser: true,
		}
		a, err := app.New(cfg)
		if err != nil {
			t.Fatalf("app.New: %v", err)
		}
		if err := a.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = a.Shutdown(context.Background()) }()

		mockTok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "pcloud-access",
				"refresh_token": "pcloud-refresh",
				"expires_in":    3600,
			})
		}))
		defer mockTok.Close()

		if err := a.OAuthManager().SetProviderSpec(oauth.ProviderSpec{
			Kind:     domain.ProviderPCloud,
			AuthURL:  mockTok.URL + "/auth",
			TokenURL: mockTok.URL + "/token",
		}); err != nil {
			t.Fatalf("SetProviderSpec: %v", err)
		}

		// 2a. New endpoint creation preserves client_id and region.
		startNew, err := a.StartOAuth(ctx, domain.ProviderPCloud, api.OAuthStartAPIRequest{
			ClientID: "pcloud-new-cid",
			Region:   "us",
		})
		if err != nil {
			t.Fatalf("StartOAuth(new): %v", err)
		}
		cbNew, err := a.CompleteOAuthCallback(ctx, startNew.State, "code-new")
		if err != nil {
			t.Fatalf("CompleteOAuthCallback(new): %v", err)
		}
		eps, err := a.ListEndpoints(ctx)
		if err != nil {
			t.Fatalf("ListEndpoints: %v", err)
		}
		var createdEP *domain.Endpoint
		for i := range eps {
			if eps[i].ID == cbNew.EndpointID {
				createdEP = &eps[i]
				break
			}
		}
		if createdEP == nil {
			t.Fatalf("created OAuth endpoint %s not found", cbNew.EndpointID)
		}
		if createdEP.Config["client_id"] != "pcloud-new-cid" || createdEP.Config["region"] != "us" {
			t.Fatalf("new OAuth endpoint config = %+v, want client_id=pcloud-new-cid region=us", createdEP.Config)
		}

		// 2b. Existing endpoint update preserves/populates client_id and region.
		existingEP, err := a.CreateEndpoint(ctx, api.EndpointUpsertRequest{
			Name:   "Existing pCloud",
			Kind:   domain.ProviderPCloud,
			Config: map[string]string{},
		})
		if err != nil {
			t.Fatalf("CreateEndpoint(existing): %v", err)
		}
		host, portStr, _ := net.SplitHostPort(mockTok.Listener.Addr().String())
		port, _ := strconv.Atoi(portStr)
		if _, err := a.CreateSecurityRule(ctx, domain.NetGuardRule{
			EndpointID:  existingEP.ID,
			HostPattern: host,
			Ports:       []int{port},
			AllowLANIP:  true,
			Enabled:     true,
		}); err != nil {
			t.Fatalf("CreateSecurityRule: %v", err)
		}
		startUpd, err := a.StartOAuth(ctx, domain.ProviderPCloud, api.OAuthStartAPIRequest{
			EndpointID: existingEP.ID,
			ClientID:   "pcloud-upd-cid",
			Region:     "eu",
		})
		if err != nil {
			t.Fatalf("StartOAuth(existing): %v", err)
		}
		if _, err := a.CompleteOAuthCallback(ctx, startUpd.State, "code-upd"); err != nil {
			t.Fatalf("CompleteOAuthCallback(existing): %v", err)
		}
		eps, _ = a.ListEndpoints(ctx)
		var updatedEP *domain.Endpoint
		for i := range eps {
			if eps[i].ID == existingEP.ID {
				updatedEP = &eps[i]
				break
			}
		}
		if updatedEP == nil || updatedEP.Config["client_id"] != "pcloud-upd-cid" || updatedEP.Config["region"] != "eu" {
			t.Fatalf("updated OAuth endpoint config = %+v, want client_id=pcloud-upd-cid region=eu", updatedEP)
		}

		// 2c. Kind mismatch before callback completion is rejected.
		startMismatch, err := a.StartOAuth(ctx, domain.ProviderPCloud, api.OAuthStartAPIRequest{
			EndpointID: existingEP.ID,
			ClientID:   "pcloud-upd-cid",
		})
		if err != nil {
			t.Fatalf("StartOAuth(mismatch): %v", err)
		}
		if _, err := a.UpdateEndpoint(ctx, existingEP.ID, api.EndpointUpsertRequest{
			Name:   existingEP.Name,
			Kind:   domain.ProviderDropbox,
			Config: map[string]string{},
		}); err != nil {
			t.Fatalf("UpdateEndpoint kind switch: %v", err)
		}
		if _, err := a.CreateSecurityRule(ctx, domain.NetGuardRule{
			EndpointID:  existingEP.ID,
			HostPattern: host,
			Ports:       []int{port},
			AllowLANIP:  true,
			Enabled:     true,
		}); err != nil {
			t.Fatalf("CreateSecurityRule after kind switch: %v", err)
		}
		if _, err := a.CompleteOAuthCallback(ctx, startMismatch.State, "code-mismatch"); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("CompleteOAuthCallback kind mismatch err = %v, want ErrInvalidInput", err)
		}
	})

	// 3. validateCryptEndpoint depth (4 allowed, 5 rejected), root_path validation, and kind-switch passphrase check.
	t.Run("crypt_depth_root_path_and_kind_switch_passphrase", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		baseDir := filepath.Join(tmp, "base")
		_ = os.MkdirAll(baseDir, 0o755)

		a, err := app.New(config.Config{
			Addr:      "127.0.0.1:0",
			DataDir:   filepath.Join(tmp, "data"),
			LogDir:    filepath.Join(tmp, "logs"),
			NoBrowser: true,
		})
		if err != nil {
			t.Fatalf("app.New: %v", err)
		}
		defer func() { _ = a.Shutdown(context.Background()) }()

		baseEP, err := a.CreateEndpoint(ctx, api.EndpointUpsertRequest{
			Name:   "base",
			Kind:   domain.ProviderLocal,
			Config: map[string]string{"root_path": baseDir},
		})
		if err != nil {
			t.Fatalf("CreateEndpoint(base): %v", err)
		}

		// root_path traversal rejected when root_prefix is empty.
		if _, err := a.CreateEndpoint(ctx, api.EndpointUpsertRequest{
			Name:        "bad-root-path-crypt",
			Kind:        domain.ProviderCrypt,
			Config:      map[string]string{"base_endpoint_id": baseEP.ID, "root_path": "../escape"},
			Credentials: &domain.EndpointCredentials{Passphrase: "secret-pass"},
		}); !errors.Is(err, domain.ErrPathTraversal) {
			t.Fatalf("crypt with traversal root_path err = %v, want ErrPathTraversal", err)
		}

		// Nesting depth 4 succeeds and builds cleanly; depth 5 is rejected!
		parentID := baseEP.ID
		var level4 domain.Endpoint
		for lvl := 1; lvl <= 4; lvl++ {
			ep, err := a.CreateEndpoint(ctx, api.EndpointUpsertRequest{
				Name:        "crypt-" + strconv.Itoa(lvl),
				Kind:        domain.ProviderCrypt,
				Config:      map[string]string{"base_endpoint_id": parentID},
				Credentials: &domain.EndpointCredentials{Passphrase: "pass-" + strconv.Itoa(lvl)},
			})
			if err != nil {
				t.Fatalf("CreateEndpoint(crypt level %d): %v", lvl, err)
			}
			parentID = ep.ID
			level4 = ep
		}
		p4, _, err := a.BuildProvider(ctx, level4.ID)
		if err != nil {
			t.Fatalf("BuildProvider(depth 4) unexpectedly failed: %v", err)
		}
		_ = p4.Close()

		if _, err := a.CreateEndpoint(ctx, api.EndpointUpsertRequest{
			Name:        "crypt-5",
			Kind:        domain.ProviderCrypt,
			Config:      map[string]string{"base_endpoint_id": level4.ID},
			Credentials: &domain.EndpointCredentials{Passphrase: "pass-5"},
		}); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("CreateEndpoint(depth 5) err = %v, want ErrInvalidInput", err)
		}

		// Updating an existing crypt endpoint without re-sending passphrase succeeds.
		if _, err := a.UpdateEndpoint(ctx, level4.ID, api.EndpointUpsertRequest{
			Name:   "crypt-4-renamed",
			Kind:   domain.ProviderCrypt,
			Config: map[string]string{"base_endpoint_id": level4.Config["base_endpoint_id"]},
		}); err != nil {
			t.Fatalf("UpdateEndpoint(existing crypt without new passphrase): %v", err)
		}

		// Switching a non-crypt endpoint (even one that already has credentials!) to crypt without passphrase MUST fail.
		davEP, err := a.CreateEndpoint(ctx, api.EndpointUpsertRequest{
			Name:        "dav-to-crypt",
			Kind:        domain.ProviderWebDAV,
			Config:      map[string]string{"url": "https://dav.example.test"},
			Credentials: &domain.EndpointCredentials{Password: "dav-pass", Passphrase: "old-non-crypt-pass"},
		})
		if err != nil {
			t.Fatalf("CreateEndpoint(dav): %v", err)
		}
		if _, err := a.UpdateEndpoint(ctx, davEP.ID, api.EndpointUpsertRequest{
			Name:   "dav-to-crypt",
			Kind:   domain.ProviderCrypt,
			Config: map[string]string{"base_endpoint_id": baseEP.ID},
		}); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("UpdateEndpoint kind-switch to crypt without passphrase err = %v, want ErrInvalidInput", err)
		}
		if _, err := a.UpdateEndpoint(ctx, davEP.ID, api.EndpointUpsertRequest{
			Name:        "dav-to-crypt",
			Kind:        domain.ProviderCrypt,
			Config:      map[string]string{"base_endpoint_id": baseEP.ID},
			Credentials: &domain.EndpointCredentials{Passphrase: "fresh-crypt-pass"},
		}); err != nil {
			t.Fatalf("UpdateEndpoint kind-switch to crypt with passphrase failed: %v", err)
		}
	})

	// 4. validateOAuthRedirectURI strictness and URL() wildcard normalization.
	t.Run("oauth_redirect_uri_hardening_and_wildcard_url", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		a, err := app.New(config.Config{
			Addr:      "0.0.0.0:0",
			DataDir:   filepath.Join(tmp, "data"),
			LogDir:    filepath.Join(tmp, "logs"),
			LANMode:   true,
			APIToken:  "tok-redirect-test",
			NoBrowser: true,
		})
		if err != nil {
			t.Fatalf("app.New: %v", err)
		}
		if err := a.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = a.Shutdown(context.Background()) }()

		// Wildcard bind 0.0.0.0 must produce a usable http://127.0.0.1:<port> URL.
		if !strings.HasPrefix(a.URL(), "http://127.0.0.1:") {
			t.Fatalf("URL() for 0.0.0.0 bind = %q, want http://127.0.0.1:<port>", a.URL())
		}
		_, boundPort, err := net.SplitHostPort(a.Addr())
		if err != nil {
			t.Fatalf("SplitHostPort(%q): %v", a.Addr(), err)
		}

		// Valid loopback redirect URIs succeed.
		for _, good := range []string{
			"http://127.0.0.1:" + boundPort + "/oauth/callback",
			"http://localhost:" + boundPort + "/oauth/callback",
			"http://[::1]:" + boundPort + "/oauth/callback",
		} {
			if _, err := a.StartOAuth(ctx, domain.ProviderOneDrive, api.OAuthStartAPIRequest{
				ClientID:    "cid-ok",
				RedirectURI: good,
			}); err != nil {
				t.Errorf("StartOAuth(good redirect_uri=%q) err = %v", good, err)
			}
		}

		// Wrong port, path, scheme, query, fragment, userinfo, wildcard host, and remote host are rejected.
		badURIs := []string{
			"http://127.0.0.1:1/oauth/callback",
			"http://127.0.0.1:" + boundPort + "/wrong/path",
			"https://127.0.0.1:" + boundPort + "/oauth/callback",
			"http://127.0.0.1:" + boundPort + "/oauth/callback?extra=1",
			"http://127.0.0.1:" + boundPort + "/oauth/callback#frag",
			"http://user@127.0.0.1:" + boundPort + "/oauth/callback",
			"http://0.0.0.0:" + boundPort + "/oauth/callback",
			"http://evil.example:" + boundPort + "/oauth/callback",
		}
		for _, bad := range badURIs {
			if _, err := a.StartOAuth(ctx, domain.ProviderOneDrive, api.OAuthStartAPIRequest{
				ClientID:    "cid-bad",
				RedirectURI: bad,
			}); !errors.Is(err, domain.ErrInvalidInput) {
				t.Errorf("StartOAuth(bad redirect_uri=%q) err = %v, want ErrInvalidInput", bad, err)
			}
		}
	})
}

func TestApp_V03_UnionCompressSearchVersionsAndPortableBackup(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	diskA := filepath.Join(tmp, "disk-a")
	diskB := filepath.Join(tmp, "disk-b")
	srcDir := filepath.Join(tmp, "src-work")
	for _, d := range []string{diskA, diskB, srcDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	a, err := app.New(config.Config{
		Addr:      "127.0.0.1:0",
		DataDir:   filepath.Join(tmp, "data-primary"),
		LogDir:    filepath.Join(tmp, "logs-primary"),
		NoBrowser: true,
	})
	if err != nil {
		t.Fatalf("app.New(primary): %v", err)
	}
	ctx := context.Background()
	if err := a.Start(ctx); err != nil {
		t.Fatalf("app.Start(primary): %v", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = a.Shutdown(shutCtx)
	}()

	cli := &testClient{
		t:         t,
		baseURL:   a.URL(),
		bootToken: a.BootToken(),
		http:      &http.Client{Timeout: 15 * time.Second},
	}

	// 1. Create 2 backing local endpoints, wrap in Union Pool ("all"), wrap in Crypt (E2EE), wrap in Compress (Zstd)!
	var epA, epB, epSrc domain.Endpoint
	cli.apiJSON(http.MethodPost, "/api/v1/endpoints", api.EndpointUpsertRequest{
		Name:   "Disk A",
		Kind:   domain.ProviderLocal,
		Config: map[string]string{"root_path": diskA},
	}, http.StatusCreated, &epA)
	cli.apiJSON(http.MethodPost, "/api/v1/endpoints", api.EndpointUpsertRequest{
		Name:   "Disk B",
		Kind:   domain.ProviderLocal,
		Config: map[string]string{"root_path": diskB},
	}, http.StatusCreated, &epB)
	cli.apiJSON(http.MethodPost, "/api/v1/endpoints", api.EndpointUpsertRequest{
		Name:   "Work Source",
		Kind:   domain.ProviderLocal,
		Config: map[string]string{"root_path": srcDir},
	}, http.StatusCreated, &epSrc)

	// Invalid union policy / empty upstreams rejected
	cli.apiJSON(http.MethodPost, "/api/v1/endpoints", api.EndpointUpsertRequest{
		Name:   "Bad Union",
		Kind:   domain.ProviderUnion,
		Config: map[string]string{"upstream_ids": epA.ID, "create_policy": "invalid"},
	}, http.StatusBadRequest, nil)

	var unionEP domain.Endpoint
	cli.apiJSON(http.MethodPost, "/api/v1/endpoints", api.EndpointUpsertRequest{
		Name: "Dual-Disk Union",
		Kind: domain.ProviderUnion,
		Config: map[string]string{
			"upstream_ids":  epA.ID + "," + epB.ID,
			"create_policy": "all",
		},
	}, http.StatusCreated, &unionEP)

	var cryptEP domain.Endpoint
	cli.apiJSON(http.MethodPost, "/api/v1/endpoints", api.EndpointUpsertRequest{
		Name: "E2EE over Union",
		Kind: domain.ProviderCrypt,
		Config: map[string]string{
			"base_endpoint_id":    unionEP.ID,
			"filename_encryption": "standard",
			"salt":                "v03-stacked-salt",
		},
		Credentials: &domain.EndpointCredentials{Passphrase: "stacked-secret-passphrase-2026"},
	}, http.StatusCreated, &cryptEP)

	// Invalid compress level rejected
	cli.apiJSON(http.MethodPost, "/api/v1/endpoints", api.EndpointUpsertRequest{
		Name:   "Bad Compress",
		Kind:   domain.ProviderCompress,
		Config: map[string]string{"base_endpoint_id": cryptEP.ID, "level": "ultra-fake"},
	}, http.StatusBadRequest, nil)

	var compressEP domain.Endpoint
	cli.apiJSON(http.MethodPost, "/api/v1/endpoints", api.EndpointUpsertRequest{
		Name: "Zstd over E2EE over Union",
		Kind: domain.ProviderCompress,
		Config: map[string]string{
			"base_endpoint_id":    cryptEP.ID,
			"level":               "default",
			"skip_incompressible": "true",
		},
	}, http.StatusCreated, &compressEP)

	// Enable version preservation globally so overwrites populate .clouddock_versions
	pv := true
	cli.apiJSON(http.MethodPatch, "/api/v1/settings", api.AppSettingsUpdateRequest{
		PreserveVersionsDefault: &pv,
	}, http.StatusOK, nil)

	// Write a highly compressible Russian document + a PDF file, sync into stacked Compress->Crypt->Union!
	docV1 := strings.Repeat("Секретный финансовый отчёт CloudDock v0.3.0 — строка данных.\n", 120)
	mustWriteFile(t, filepath.Join(srcDir, "документы", "Отчёт-2026.txt"), []byte(docV1))
	mustWriteFile(t, filepath.Join(srcDir, "документы", "Скан.pdf"), []byte("%PDF-1.7 sample pdf payload"))

	var pf domain.PinnedFolder
	cli.apiJSON(http.MethodPost, "/api/v1/pinned", domain.PinnedFolder{
		Label:     "Документы",
		LocalPath: srcDir,
		Enabled:   true,
		Targets: []domain.FolderTarget{{
			EndpointID:     compressEP.ID,
			SyncMode:       domain.SyncMirrorUp,
			ConflictPolicy: domain.ConflictKeepBoth,
			Enabled:        true,
		}},
	}, http.StatusCreated, &pf)

	var syncStart api.TaskStartResponse
	cli.apiJSON(http.MethodPost, "/api/v1/pinned/"+pf.ID+"/sync", map[string]any{}, http.StatusAccepted, &syncStart)
	cli.waitTaskCompleted(syncStart.TaskID)

	// Verify BOTH backing disks received encrypted CDCRYPT1 files and ZERO plaintext leaked!
	for label, dir := range map[string]string{"diskA": diskA, "diskB": diskB} {
		foundCrypt := false
		_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, walkErr error) error {
			if walkErr != nil || d.IsDir() {
				return nil
			}
			raw, rErr := os.ReadFile(p)
			if rErr != nil {
				t.Fatalf("read %s: %v", p, rErr)
			}
			if bytes.Contains(raw, []byte("CloudDock v0.3.0")) {
				t.Fatalf("%s leaked plaintext bytes in %s", label, p)
			}
			if bytes.HasPrefix(raw, []byte("CDCRYPT1")) {
				foundCrypt = true
			}
			return nil
		})
		if !foundCrypt {
			t.Fatalf("%s did not receive replicated CDCRYPT1 file from union(all)", label)
		}
	}

	// Read back through stacked Compress->Crypt->Union provider and verify exact plaintext!
	stackedProv, _, err := a.BuildProvider(ctx, compressEP.ID)
	if err != nil {
		t.Fatalf("BuildProvider(compressEP): %v", err)
	}
	rc, _, err := stackedProv.Open(ctx, "документы/Отчёт-2026.txt", 0)
	if err != nil {
		_ = stackedProv.Close()
		t.Fatalf("Open stacked file: %v", err)
	}
	gotBytes, _ := io.ReadAll(rc)
	_ = rc.Close()
	_ = stackedProv.Close()
	if string(gotBytes) != docV1 {
		t.Fatalf("stacked readback mismatch: got %d bytes, want %d bytes", len(gotBytes), len(docV1))
	}

	// 2. Index epSrc and test GET /api/v1/search (Cyrillic case-insensitive + ext filter)
	var idxStart api.TaskStartResponse
	cli.apiJSON(http.MethodPost, "/api/v1/endpoints/"+epSrc.ID+"/index", map[string]any{}, http.StatusAccepted, &idxStart)
	cli.waitTaskCompleted(idxStart.TaskID)

	var searchRes store.SearchResult
	cli.apiJSON(http.MethodGet, "/api/v1/search?q="+url.QueryEscape("отчёт")+"&ext=txt&only_files=true&sort=size&order=desc", nil, http.StatusOK, &searchRes)
	if searchRes.TotalCount != 1 || len(searchRes.Hits) != 1 || searchRes.Hits[0].Name != "Отчёт-2026.txt" {
		t.Fatalf("unexpected Cyrillic search result: %+v", searchRes)
	}

	// 3. Overwrite file twice and test Version Manager API (list -> restore -> prune dry_run & real)
	docV2 := "Обновлённый документ V2 — краткое содержание"
	mustWriteFile(t, filepath.Join(srcDir, "документы", "Отчёт-2026.txt"), []byte(docV2))
	cli.apiJSON(http.MethodPost, "/api/v1/pinned/"+pf.ID+"/sync", map[string]any{}, http.StatusAccepted, &syncStart)
	cli.waitTaskCompleted(syncStart.TaskID)

	time.Sleep(15 * time.Millisecond)
	docV3 := "Финальная редакция V3"
	mustWriteFile(t, filepath.Join(srcDir, "документы", "Отчёт-2026.txt"), []byte(docV3))
	cli.apiJSON(http.MethodPost, "/api/v1/pinned/"+pf.ID+"/sync", map[string]any{}, http.StatusAccepted, &syncStart)
	cli.waitTaskCompleted(syncStart.TaskID)

	var verList struct {
		Groups []struct {
			OriginalPath string `json:"original_path"`
			Versions     []struct {
				VersionPath string `json:"version_path"`
				Stamp       string `json:"stamp"`
				Size        int64  `json:"size"`
			} `json:"versions"`
		} `json:"groups"`
	}
	cli.apiJSON(http.MethodGet, "/api/v1/endpoints/"+compressEP.ID+"/versions", nil, http.StatusOK, &verList)
	if len(verList.Groups) != 1 || len(verList.Groups[0].Versions) != 2 {
		t.Fatalf("expected 1 version group with 2 snapshots, got %+v", verList)
	}

	// Restore oldest snapshot (docV1) with preserve_current=true (archives docV3!)
	oldestVerPath := verList.Groups[0].Versions[1].VersionPath
	var restored domain.Entry
	cli.apiJSON(http.MethodPost, "/api/v1/endpoints/"+compressEP.ID+"/versions/restore", api.VersionRestoreRequest{
		VersionPath: oldestVerPath,
	}, http.StatusOK, &restored)

	stackedProv2, _, err := a.BuildProvider(ctx, compressEP.ID)
	if err != nil {
		t.Fatalf("BuildProvider(compressEP after restore): %v", err)
	}
	rc2, _, err := stackedProv2.Open(ctx, "документы/Отчёт-2026.txt", 0)
	if err != nil {
		_ = stackedProv2.Close()
		t.Fatalf("Open restored file: %v", err)
	}
	restoredBytes, _ := io.ReadAll(rc2)
	_ = rc2.Close()
	_ = stackedProv2.Close()
	if string(restoredBytes) != docV1 {
		t.Fatalf("restored file mismatch: got %d bytes, want %d bytes", len(restoredBytes), len(docV1))
	}

	// Now 3 snapshots exist (V1, V2, preserved V3). Prune dry_run keeping newest 1 -> 2 to delete, 0 actually deleted.
	var pruneDry struct {
		DryRun  bool `json:"dry_run"`
		Kept    int  `json:"kept"`
		Deleted int  `json:"deleted"`
	}
	cli.apiJSON(http.MethodPost, "/api/v1/endpoints/"+compressEP.ID+"/versions/prune", api.VersionPruneRequest{
		KeepLast: 1,
		KeepDays: 0,
		DryRun:   true,
	}, http.StatusOK, &pruneDry)
	if !pruneDry.DryRun || pruneDry.Kept != 1 || pruneDry.Deleted != 2 {
		t.Fatalf("unexpected dry-run prune result: %+v", pruneDry)
	}

	var pruneReal struct {
		DryRun  bool `json:"dry_run"`
		Kept    int  `json:"kept"`
		Deleted int  `json:"deleted"`
	}
	cli.apiJSON(http.MethodPost, "/api/v1/endpoints/"+compressEP.ID+"/versions/prune", api.VersionPruneRequest{
		KeepLast: 1,
		KeepDays: 0,
		DryRun:   false,
	}, http.StatusOK, &pruneReal)
	if pruneReal.DryRun || pruneReal.Kept != 1 || pruneReal.Deleted != 2 {
		t.Fatalf("unexpected real prune result: %+v", pruneReal)
	}

	// 4. Portable Encrypted Config Backup (.cdbackup) -> Import into a BRAND-NEW App with a DIFFERENT vault.key!
	const backupPass = "migrate-clouddock-2026-strong-pass"
	var exported api.ConfigExportResponse
	cli.apiJSON(http.MethodPost, "/api/v1/config/export", api.ConfigExportRequest{
		Passphrase: backupPass,
	}, http.StatusOK, &exported)
	if !strings.HasSuffix(exported.Filename, ".cdbackup") || len(exported.Bundle) == 0 {
		t.Fatalf("unexpected export response: filename=%q len=%d", exported.Filename, len(exported.Bundle))
	}
	if bytes.Contains(exported.Bundle, []byte("stacked-secret-passphrase-2026")) {
		t.Fatal("exported .cdbackup bundle leaked plaintext E2EE passphrase")
	}

	a2, err := app.New(config.Config{
		Addr:      "127.0.0.1:0",
		DataDir:   filepath.Join(tmp, "data-migrated-machine"),
		LogDir:    filepath.Join(tmp, "logs-migrated-machine"),
		NoBrowser: true,
	})
	if err != nil {
		t.Fatalf("app.New(migrated): %v", err)
	}
	if err := a2.Start(ctx); err != nil {
		t.Fatalf("app.Start(migrated): %v", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = a2.Shutdown(shutCtx)
	}()

	cli2 := &testClient{
		t:         t,
		baseURL:   a2.URL(),
		bootToken: a2.BootToken(),
		http:      &http.Client{Timeout: 15 * time.Second},
	}

	// Wrong passphrase fails with 400 (ErrInvalidInput)
	cli2.apiJSON(http.MethodPost, "/api/v1/config/import", api.ConfigImportRequest{
		Passphrase: "wrong-passphrase-value",
		Bundle:     exported.Bundle,
		Overwrite:  true,
	}, http.StatusBadRequest, nil)

	// Correct passphrase restores all 6 endpoints (including re-encrypted E2EE passphrase!), pinned folder & settings!
	var impResp api.ConfigImportResponse
	cli2.apiJSON(http.MethodPost, "/api/v1/config/import", api.ConfigImportRequest{
		Passphrase: backupPass,
		Bundle:     exported.Bundle,
		Overwrite:  true,
	}, http.StatusOK, &impResp)
	if impResp.EndpointsImported != 6 || impResp.PinnedImported != 1 || impResp.SettingsImported != 2 {
		t.Fatalf("unexpected import response: %+v", impResp)
	}

	// Prove the migrated machine (with a brand-new vault.key!) can open and decrypt the stacked Compress->Crypt->Union file!
	migratedProv, _, err := a2.BuildProvider(ctx, compressEP.ID)
	if err != nil {
		t.Fatalf("migrated BuildProvider(compressEP): %v", err)
	}
	rcMig, _, err := migratedProv.Open(ctx, "документы/Отчёт-2026.txt", 0)
	if err != nil {
		_ = migratedProv.Close()
		t.Fatalf("migrated Open stacked file: %v", err)
	}
	migBytes, _ := io.ReadAll(rcMig)
	_ = rcMig.Close()
	_ = migratedProv.Close()
	if string(migBytes) != docV1 {
		t.Fatalf("migrated decrypted+decompressed readback mismatch: got %d bytes, want %d bytes", len(migBytes), len(docV1))
	}
}

func TestApp_V03_AuditFixesRegressions(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	tmp := t.TempDir()
	localDir := filepath.Join(tmp, "local-root")
	if err := os.MkdirAll(localDir, 0o755); err != nil {
		t.Fatalf("mkdir localDir: %v", err)
	}

	a, err := app.New(config.Config{
		Addr:      "127.0.0.1:0",
		DataDir:   filepath.Join(tmp, "data"),
		LogDir:    filepath.Join(tmp, "logs"),
		NoBrowser: true,
	})
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	defer func() { _ = a.Shutdown(context.Background()) }()

	// 1. NetGuard pattern hardening & per-host LAN eligibility + wildcard AllowLAN downgrade.
	badPatterns := []string{
		"*..com",
		"*.a..b.com",
		"fe80::1%eth0",
		"::ffff:10.0.0.0/96",
		"example.com:99999",
		"example.com:abc",
		"bad host.com",
	}
	for _, pat := range badPatterns {
		if _, err := a.CreateSecurityRule(ctx, domain.NetGuardRule{
			HostPattern: pat,
			Enabled:     true,
		}); !errors.Is(err, domain.ErrInvalidInput) {
			t.Errorf("CreateSecurityRule(%q) err = %v, want ErrInvalidInput", pat, err)
		}
	}

	wcRule, err := a.CreateSecurityRule(ctx, domain.NetGuardRule{
		HostPattern: "*.example.com",
		AllowLANIP:  true,
		Enabled:     true,
	})
	if err != nil {
		t.Fatalf("CreateSecurityRule(*.example.com): %v", err)
	}
	if wcRule.AllowLANIP {
		t.Fatalf("expected non-LAN wildcard rule to force AllowLANIP=false, got true")
	}

	swiftEP, err := a.CreateEndpoint(ctx, api.EndpointUpsertRequest{
		Name: "MixedSwift",
		Kind: domain.ProviderSwift,
		Config: map[string]string{
			"auth_version": "3",
			"auth_url":     "http://192.168.1.50:5000/v3",
			"storage_url":  "https://storage.public.example/v1/acc",
			"username":     "u",
		},
		AllowedHosts: []string{"192.168.1.50:5000", "storage.public.example:443"},
	})
	if err != nil {
		t.Fatalf("CreateEndpoint(MixedSwift): %v", err)
	}
	rules, err := a.ListSecurityRules(ctx)
	if err != nil {
		t.Fatalf("ListSecurityRules: %v", err)
	}
	lanRuleOK, pubRuleOK := false, false
	for _, r := range rules {
		if r.EndpointID != swiftEP.ID {
			continue
		}
		if r.HostPattern == "192.168.1.50" && r.AllowLANIP {
			lanRuleOK = true
		}
		if r.HostPattern == "storage.public.example" && !r.AllowLANIP {
			pubRuleOK = true
		}
	}
	if !lanRuleOK || !pubRuleOK {
		t.Fatalf("per-host LAN eligibility mismatch for Swift endpoint: lanRuleOK=%v pubRuleOK=%v rules=%+v", lanRuleOK, pubRuleOK, rules)
	}

	// 2. Meta-endpoint hardening: skip_incompressible strict bool, union >16 cap, exponential diamond-DAG node budget.
	baseEP, err := a.CreateEndpoint(ctx, api.EndpointUpsertRequest{
		Name:   "BaseLocal",
		Kind:   domain.ProviderLocal,
		Config: map[string]string{"root_path": localDir},
	})
	if err != nil {
		t.Fatalf("CreateEndpoint(base): %v", err)
	}

	if _, err := a.CreateEndpoint(ctx, api.EndpointUpsertRequest{
		Name:   "BadSkipCompress",
		Kind:   domain.ProviderCompress,
		Config: map[string]string{"base_endpoint_id": baseEP.ID, "skip_incompressible": "maybe"},
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("invalid skip_incompressible err = %v, want ErrInvalidInput", err)
	}

	// Build 17 local endpoints -> union with 17 upstreams rejected (> 16).
	seventeen := make([]string, 0, 17)
	for i := 0; i < 17; i++ {
		ep, cErr := a.CreateEndpoint(ctx, api.EndpointUpsertRequest{
			Name:   "Leaf-" + strconv.Itoa(i),
			Kind:   domain.ProviderLocal,
			Config: map[string]string{"root_path": localDir},
		})
		if cErr != nil {
			t.Fatalf("create leaf %d: %v", i, cErr)
		}
		seventeen = append(seventeen, ep.ID)
	}
	if _, err := a.CreateEndpoint(ctx, api.EndpointUpsertRequest{
		Name:   "TooWideUnion",
		Kind:   domain.ProviderUnion,
		Config: map[string]string{"upstream_ids": strings.Join(seventeen, ",")},
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("union with 17 upstreams err = %v, want ErrInvalidInput", err)
	}

	// Diamond DAG within depth <= 4 whose expanded node count exceeds 32 (4 layers of fan-out 3 = 1+3+9+27 = 40 > 32).
	makeUnion := func(name string, ids []string) domain.Endpoint {
		ep, cErr := a.CreateEndpoint(ctx, api.EndpointUpsertRequest{
			Name:   name,
			Kind:   domain.ProviderUnion,
			Config: map[string]string{"upstream_ids": strings.Join(ids, ",")},
		})
		if cErr != nil {
			t.Fatalf("create union %s: %v", name, cErr)
		}
		return ep
	}
	l1 := make([]string, 3)
	for i := 0; i < 3; i++ {
		l1[i] = makeUnion("L1-"+strconv.Itoa(i), seventeen[:3]).ID // 1 + 3 = 4 nodes each
	}
	l2 := make([]string, 3)
	for i := 0; i < 3; i++ {
		l2[i] = makeUnion("L2-"+strconv.Itoa(i), l1).ID // 1 + 3*4 = 13 nodes each
	}
	if _, err := a.CreateEndpoint(ctx, api.EndpointUpsertRequest{
		Name:   "DiamondBomb",
		Kind:   domain.ProviderUnion,
		Config: map[string]string{"upstream_ids": strings.Join(l2, ",")}, // 1 + 3*13 = 40 > 32!
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("diamond DAG exceeding node budget err = %v, want ErrInvalidInput", err)
	}

	// 3. ImportConfig hardening: cyclic meta rejected, invalid preserve_versions_default rejected,
	// dangling FK rejected before writing, overwrite:false preserves settings, overwrite:true with nil creds preserves Vault creds,
	// and stale NetGuard rules are replaced cleanly.
	const pass = "audit-backup-passphrase-2026"
	encryptBundle := func(b security.ConfigBundle) json.RawMessage {
		b.FormatVersion = security.BackupFormatVer
		b.CloudDockVersion = config.Version
		b.ExportedAt = time.Now().UTC()
		raw, encErr := security.EncryptConfigBundle(b, pass)
		if encErr != nil {
			t.Fatalf("EncryptConfigBundle: %v", encErr)
		}
		return json.RawMessage(raw)
	}

	// 3a. Cyclic meta endpoints in bundle rejected.
	cyclicBundle := encryptBundle(security.ConfigBundle{
		Endpoints: []security.ExportedEndpoint{
			{Endpoint: domain.Endpoint{ID: "cyc-a", Name: "CycA", Kind: domain.ProviderCompress, Config: map[string]string{"base_endpoint_id": "cyc-b"}}},
			{Endpoint: domain.Endpoint{ID: "cyc-b", Name: "CycB", Kind: domain.ProviderCompress, Config: map[string]string{"base_endpoint_id": "cyc-a"}}},
		},
	})
	if _, err := a.ImportConfig(ctx, api.ConfigImportRequest{Passphrase: pass, Bundle: cyclicBundle, Overwrite: true}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("cyclic meta import err = %v, want ErrInvalidInput", err)
	}

	// 3b. Invalid preserve_versions_default rejected.
	badSettingBundle := encryptBundle(security.ConfigBundle{
		Settings: map[string]string{"preserve_versions_default": "maybe"},
	})
	if _, err := a.ImportConfig(ctx, api.ConfigImportRequest{Passphrase: pass, Bundle: badSettingBundle, Overwrite: true}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("invalid preserve_versions_default import err = %v, want ErrInvalidInput", err)
	}

	// 3c. Dangling PinnedFolder target rejected BEFORE writing new endpoints.
	danglingFKBundle := encryptBundle(security.ConfigBundle{
		Endpoints: []security.ExportedEndpoint{
			{Endpoint: domain.Endpoint{ID: "ep-should-not-commit", Name: "NoCommit", Kind: domain.ProviderLocal, Config: map[string]string{"root_path": localDir}}},
		},
		PinnedFolders: []domain.PinnedFolder{{
			ID:        "pin-bad-fk",
			Label:     "BadFK",
			LocalPath: localDir,
			Targets:   []domain.FolderTarget{{EndpointID: "ep-missing-fk"}},
		}},
	})
	if _, err := a.ImportConfig(ctx, api.ConfigImportRequest{Passphrase: pass, Bundle: danglingFKBundle, Overwrite: true}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("dangling FK import err = %v, want ErrInvalidInput", err)
	}
	epsAfterBadFK, _ := a.ListEndpoints(ctx)
	for _, ep := range epsAfterBadFK {
		if ep.ID == "ep-should-not-commit" {
			t.Fatalf("endpoint was written despite pre-validation failure on dangling FK")
		}
	}

	// 3d. overwrite:false preserves existing app_settings.
	bwInit := 1024
	pvInit := true
	if _, err := a.UpdateSettings(ctx, api.AppSettingsUpdateRequest{
		BandwidthLimitKBps:      &bwInit,
		PreserveVersionsDefault: &pvInit,
	}); err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}
	settingsOnlyBundle := encryptBundle(security.ConfigBundle{
		Settings: map[string]string{
			"bandwidth_limit_kbps":      "9999",
			"preserve_versions_default": "false",
		},
	})
	impSkipSet, err := a.ImportConfig(ctx, api.ConfigImportRequest{Passphrase: pass, Bundle: settingsOnlyBundle, Overwrite: false})
	if err != nil {
		t.Fatalf("ImportConfig(overwrite=false settings): %v", err)
	}
	if impSkipSet.SettingsImported != 0 {
		t.Fatalf("expected 0 settings imported when overwrite=false, got %d", impSkipSet.SettingsImported)
	}
	gotSettings, _ := a.GetSettings(ctx)
	if gotSettings.BandwidthLimitKBps != 1024 || !gotSettings.PreserveVersionsDefault {
		t.Fatalf("overwrite=false clobbered existing settings: %+v", gotSettings)
	}

	// 3e. overwrite:true with nil Credentials preserves existing Vault credentials AND replaces stale NetGuard rules!
	davEP, err := a.CreateEndpoint(ctx, api.EndpointUpsertRequest{
		Name:         "KeepCredsDAV",
		Kind:         domain.ProviderWebDAV,
		Config:       map[string]string{"url": "https://old-dav.example.test/dav"},
		AllowedHosts: []string{"old-dav.example.test:443"},
		Credentials:  &domain.EndpointCredentials{Password: "keep-me-secret"},
	})
	if err != nil {
		t.Fatalf("CreateEndpoint(KeepCredsDAV): %v", err)
	}
	overwriteNoCredsBundle := encryptBundle(security.ConfigBundle{
		Endpoints: []security.ExportedEndpoint{{
			Endpoint: domain.Endpoint{
				ID:           davEP.ID,
				Name:         "KeepCredsDAV-Renamed",
				Kind:         domain.ProviderWebDAV,
				Config:       map[string]string{"url": "https://new-dav.example.test/dav"},
				AllowedHosts: []string{"new-dav.example.test:443"},
			},
			Credentials: nil, // intentionally omitted
		}},
	})
	if _, err := a.ImportConfig(ctx, api.ConfigImportRequest{Passphrase: pass, Bundle: overwriteNoCredsBundle, Overwrite: true}); err != nil {
		t.Fatalf("ImportConfig(overwrite nil creds): %v", err)
	}
	epsAfterOW, _ := a.ListEndpoints(ctx)
	foundDAV := false
	for _, ep := range epsAfterOW {
		if ep.ID == davEP.ID {
			foundDAV = true
			if !ep.HasCredentials || ep.Name != "KeepCredsDAV-Renamed" {
				t.Fatalf("overwrite with nil credentials wiped credentials or failed rename: %+v", ep)
			}
		}
	}
	if !foundDAV {
		t.Fatalf("endpoint %s missing after overwrite", davEP.ID)
	}
	rulesAfterOW, _ := a.ListSecurityRules(ctx)
	hasOldRule, hasNewRule := false, false
	for _, r := range rulesAfterOW {
		if r.EndpointID != davEP.ID {
			continue
		}
		if r.HostPattern == "old-dav.example.test" {
			hasOldRule = true
		}
		if r.HostPattern == "new-dav.example.test" {
			hasNewRule = true
		}
	}
	if hasOldRule || !hasNewRule {
		t.Fatalf("stale NetGuard rule not replaced on overwrite: hasOld=%v hasNew=%v rules=%+v", hasOldRule, hasNewRule, rulesAfterOW)
	}
}
