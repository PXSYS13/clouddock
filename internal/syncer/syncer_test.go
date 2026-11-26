package syncer_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/events"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/providertest"
	"github.com/PXSYS13/clouddock/internal/store"
	"github.com/PXSYS13/clouddock/internal/syncer"
)

func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "syncer.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func putFile(t *testing.T, p provider.StorageProvider, relPath, content string, modTime time.Time) domain.Entry {
	t.Helper()
	e, err := p.Put(context.Background(), relPath, bytes.NewBufferString(content), int64(len(content)), provider.PutOptions{
		ModTime:   modTime,
		Overwrite: true,
	})
	if err != nil {
		t.Fatalf("put %q: %v", relPath, err)
	}
	return e
}

func readFile(t *testing.T, p provider.StorageProvider, relPath string) string {
	t.Helper()
	rc, _, err := p.Open(context.Background(), relPath, 0)
	if err != nil {
		t.Fatalf("open %q: %v", relPath, err)
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read %q: %v", relPath, err)
	}
	return string(b)
}

func assertExists(t *testing.T, p provider.StorageProvider, relPath, wantContent string) {
	t.Helper()
	got := readFile(t, p, relPath)
	if got != wantContent {
		t.Fatalf("file %q on %s: want %q, got %q", relPath, p.ID(), wantContent, got)
	}
}

func assertNotExists(t *testing.T, p provider.StorageProvider, relPath string) {
	t.Helper()
	_, err := p.Stat(context.Background(), relPath)
	if !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected %q to be absent on %s, got err=%v", relPath, p.ID(), err)
	}
}

// mtimeRewriteProvider simulates clouds (e.g. WebDAV/S3/Drive) that overwrite mtime on upload
// and do not return native SHA-256 hashes in List/Stat/Put.
type mtimeRewriteProvider struct {
	*providertest.MemoryProvider
	shift              time.Duration
	granularity        time.Duration
	supportsServerMove bool
	stripHashes        bool
}

func (m *mtimeRewriteProvider) Capabilities() provider.Capabilities {
	c := m.MemoryProvider.Capabilities()
	c.SupportsSetModTime = false
	c.SupportsServerMove = m.supportsServerMove
	if m.granularity > 0 {
		c.ModTimeGranularity = m.granularity
	}
	if m.stripHashes {
		c.NativeHashes = nil
	}
	return c
}

func (m *mtimeRewriteProvider) Put(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
	if !opts.ModTime.IsZero() {
		opts.ModTime = opts.ModTime.Add(m.shift)
	}
	e, err := m.MemoryProvider.Put(ctx, relPath, r, size, opts)
	if err != nil {
		return domain.Entry{}, err
	}
	if m.stripHashes {
		e.Hashes = domain.FileHashes{}
	}
	return e, nil
}

func (m *mtimeRewriteProvider) Stat(ctx context.Context, relPath string) (domain.Entry, error) {
	e, err := m.MemoryProvider.Stat(ctx, relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	if m.stripHashes {
		e.Hashes = domain.FileHashes{}
	}
	return e, nil
}

func (m *mtimeRewriteProvider) List(ctx context.Context, dirPath string, opts provider.ListOptions) ([]domain.Entry, error) {
	entries, err := m.MemoryProvider.List(ctx, dirPath, opts)
	if err != nil {
		return nil, err
	}
	if m.stripHashes {
		for i := range entries {
			entries[i].Hashes = domain.FileHashes{}
		}
	}
	return entries, nil
}

func TestSyncer_AllFourModesTable(t *testing.T) {
	t0 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)

	tests := []struct {
		name            string
		mode            domain.SyncMode
		preserveDeletes bool
		wantSrc         map[string]string
		wantDst         map[string]string
		wantSrcAbsent   []string
		wantDstAbsent   []string
		forbidDeletes   bool
	}{
		{
			name: "two_way_initial_merge",
			mode: domain.SyncTwoWay,
			wantSrc: map[string]string{
				"only-local.txt":  "local-val",
				"only-remote.txt": "remote-val",
				"same.txt":        "identical",
			},
			wantDst: map[string]string{
				"only-local.txt":  "local-val",
				"only-remote.txt": "remote-val",
				"same.txt":        "identical",
			},
		},
		{
			name: "mirror_up_deletes_remote_only",
			mode: domain.SyncMirrorUp,
			wantSrc: map[string]string{
				"only-local.txt": "local-val",
				"same.txt":       "identical",
			},
			wantDst: map[string]string{
				"only-local.txt": "local-val",
				"same.txt":       "identical",
			},
			wantSrcAbsent: []string{"only-remote.txt"},
			wantDstAbsent: []string{"only-remote.txt"},
		},
		{
			name:            "mirror_up_preserve_deletes",
			mode:            domain.SyncMirrorUp,
			preserveDeletes: true,
			wantSrc: map[string]string{
				"only-local.txt": "local-val",
				"same.txt":       "identical",
			},
			wantDst: map[string]string{
				"only-local.txt":  "local-val",
				"only-remote.txt": "remote-val",
				"same.txt":        "identical",
			},
			forbidDeletes: true,
		},
		{
			name: "mirror_down_deletes_local_only",
			mode: domain.SyncMirrorDown,
			wantSrc: map[string]string{
				"only-remote.txt": "remote-val",
				"same.txt":        "identical",
			},
			wantDst: map[string]string{
				"only-remote.txt": "remote-val",
				"same.txt":        "identical",
			},
			wantSrcAbsent: []string{"only-local.txt"},
			wantDstAbsent: []string{"only-local.txt"},
		},
		{
			name:            "mirror_down_preserve_deletes",
			mode:            domain.SyncMirrorDown,
			preserveDeletes: true,
			wantSrc: map[string]string{
				"only-local.txt":  "local-val",
				"only-remote.txt": "remote-val",
				"same.txt":        "identical",
			},
			wantDst: map[string]string{
				"only-remote.txt": "remote-val",
				"same.txt":        "identical",
			},
			forbidDeletes: true,
		},
		{
			name: "backup_append_never_deletes",
			mode: domain.SyncBackupAppend,
			wantSrc: map[string]string{
				"only-local.txt": "local-val",
				"same.txt":       "identical",
			},
			wantDst: map[string]string{
				"only-local.txt":  "local-val",
				"only-remote.txt": "remote-val",
				"same.txt":        "identical",
			},
			forbidDeletes: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			st := newTestStore(t)
			eng := syncer.New(st, events.NewBus(32))

			src := providertest.NewMemoryProvider("src", domain.ProviderLocal)
			dst := providertest.NewMemoryProvider("dst", domain.ProviderS3)

			putFile(t, src, "only-local.txt", "local-val", t0)
			putFile(t, src, "same.txt", "identical", t0)
			putFile(t, dst, "only-remote.txt", "remote-val", t0)
			putFile(t, dst, "same.txt", "identical", t0)

			req := syncer.DefaultPlanRequest()
			req.PairKey = "pair-" + tc.name
			req.Source = domain.EndpointRef{EndpointID: "src"}
			req.Target = domain.EndpointRef{EndpointID: "dst"}
			req.Mode = tc.mode
			req.PreserveDeletes = tc.preserveDeletes

			planRes, err := eng.Plan(ctx, req, src, dst)
			if err != nil {
				t.Fatalf("Plan: %v", err)
			}
			// Verify Plan is pure read-only!
			if src.PutCalls.Load() != 2 || dst.PutCalls.Load() != 2 || src.DeleteCalls.Load() != 0 || dst.DeleteCalls.Load() != 0 {
				t.Fatalf("Plan mutated providers!")
			}
			if tc.forbidDeletes {
				for _, a := range planRes.Plan.Actions {
					if a.Kind == domain.ActionDeleteLocal || a.Kind == domain.ActionDeleteRemote {
						t.Fatalf("unexpected delete action %+v in mode %s", a, tc.mode)
					}
				}
			}

			execRes, err := eng.Execute(ctx, planRes, src, dst, syncer.ExecuteOptions{
				VerifySHA256: true,
				Concurrency:  2,
			})
			if err != nil {
				t.Fatalf("Execute: %v", err)
			}
			if execRes.Failed != 0 || execRes.Run.Status != string(domain.TaskCompleted) {
				t.Fatalf("unexpected execRes: %+v", execRes)
			}

			for p, want := range tc.wantSrc {
				assertExists(t, src, p, want)
			}
			for p, want := range tc.wantDst {
				assertExists(t, dst, p, want)
			}
			for _, p := range tc.wantSrcAbsent {
				assertNotExists(t, src, p)
			}
			for _, p := range tc.wantDstAbsent {
				assertNotExists(t, dst, p)
			}
		})
	}
}

func TestSyncer_BackupAppendNeverDeletesEvenAfterBaseline(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	eng := syncer.New(st, nil)
	src := providertest.NewMemoryProvider("src", domain.ProviderLocal)
	dst := providertest.NewMemoryProvider("dst", domain.ProviderS3)
	t0 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)

	putFile(t, src, "a.txt", "v1", t0)
	putFile(t, src, "b.txt", "v1", t0)

	req := syncer.DefaultPlanRequest()
	req.PairKey = "backup-pair"
	req.Source = domain.EndpointRef{EndpointID: "src"}
	req.Target = domain.EndpointRef{EndpointID: "dst"}
	req.Mode = domain.SyncBackupAppend
	req.PreserveDeletes = false

	p1, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("Plan 1: %v", err)
	}
	if _, err := eng.Execute(ctx, p1, src, dst, syncer.ExecuteOptions{}); err != nil {
		t.Fatalf("Execute 1: %v", err)
	}

	// Delete a.txt locally and modify b.txt locally; add remote-only c.txt.
	_ = src.Delete(ctx, "a.txt", false)
	putFile(t, src, "b.txt", "v2", t0.Add(time.Minute))
	putFile(t, dst, "c.txt", "remote-extra", t0)

	p2, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("Plan 2: %v", err)
	}
	for _, act := range p2.Plan.Actions {
		if act.Kind == domain.ActionDeleteRemote || act.Kind == domain.ActionDeleteLocal {
			t.Fatalf("backup_append MUST NEVER emit delete action, got %+v", act)
		}
	}
	if p2.Plan.Summary.Uploads != 1 || p2.Plan.Summary.Deletes != 0 {
		t.Fatalf("expected 1 upload and 0 deletes, got %+v", p2.Plan.Summary)
	}

	if _, err := eng.Execute(ctx, p2, src, dst, syncer.ExecuteOptions{}); err != nil {
		t.Fatalf("Execute 2: %v", err)
	}
	assertExists(t, dst, "a.txt", "v1")
	assertExists(t, dst, "b.txt", "v2")
	assertExists(t, dst, "c.txt", "remote-extra")
}

func TestSyncer_ThreeWayBaselineOperations(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	eng := syncer.New(st, nil)
	src := providertest.NewMemoryProvider("local", domain.ProviderLocal)
	dst := providertest.NewMemoryProvider("remote", domain.ProviderYaDisk)
	t0 := time.Date(2026, 6, 2, 10, 0, 0, 0, time.UTC)

	// Initial sync populates baseline for 4 files.
	putFile(t, src, "mod-local.txt", "v1", t0)
	putFile(t, src, "mod-remote.txt", "v1", t0)
	putFile(t, src, "del-local.txt", "v1", t0)
	putFile(t, src, "del-remote.txt", "v1", t0)

	req := syncer.DefaultPlanRequest()
	req.PairKey = "twoway-base"
	req.Source = domain.EndpointRef{EndpointID: "local"}
	req.Target = domain.EndpointRef{EndpointID: "remote"}
	req.Mode = domain.SyncTwoWay

	p1, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("Plan 1: %v", err)
	}
	if _, err := eng.Execute(ctx, p1, src, dst, syncer.ExecuteOptions{VerifySHA256: true}); err != nil {
		t.Fatalf("Execute 1: %v", err)
	}

	// Mutate each file according to the 4 single-sided 3-way transitions.
	t1 := t0.Add(time.Minute)
	putFile(t, src, "mod-local.txt", "local-v2", t1)
	putFile(t, dst, "mod-remote.txt", "remote-v2", t1)
	_ = src.Delete(ctx, "del-local.txt", false)
	_ = dst.Delete(ctx, "del-remote.txt", false)

	p2, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("Plan 2: %v", err)
	}

	actionByPath := make(map[string]domain.ActionKind)
	for _, a := range p2.Plan.Actions {
		actionByPath[a.RelPath] = a.Kind
	}
	wantActions := map[string]domain.ActionKind{
		"mod-local.txt":  domain.ActionUpload,
		"mod-remote.txt": domain.ActionDownload,
		"del-local.txt":  domain.ActionDeleteRemote,
		"del-remote.txt": domain.ActionDeleteLocal,
	}
	for k, want := range wantActions {
		if actionByPath[k] != want {
			t.Fatalf("path %q: want action %s, got %s", k, want, actionByPath[k])
		}
	}

	res2, err := eng.Execute(ctx, p2, src, dst, syncer.ExecuteOptions{VerifySHA256: true})
	if err != nil {
		t.Fatalf("Execute 2: %v", err)
	}
	if res2.Applied != 4 || res2.Failed != 0 {
		t.Fatalf("unexpected res2: %+v", res2)
	}

	assertExists(t, src, "mod-local.txt", "local-v2")
	assertExists(t, dst, "mod-local.txt", "local-v2")
	assertExists(t, src, "mod-remote.txt", "remote-v2")
	assertExists(t, dst, "mod-remote.txt", "remote-v2")
	assertNotExists(t, src, "del-local.txt")
	assertNotExists(t, dst, "del-local.txt")
	assertNotExists(t, src, "del-remote.txt")
	assertNotExists(t, dst, "del-remote.txt")

	// Next plan must be completely converged (0 actions).
	p3, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("Plan 3: %v", err)
	}
	if len(p3.Plan.Actions) != 0 {
		t.Fatalf("expected 0 actions after convergence, got %+v", p3.Plan.Actions)
	}
}

func TestSyncer_AllFiveConflictPolicies(t *testing.T) {
	t0 := time.Date(2026, 6, 3, 10, 0, 0, 0, time.UTC)

	tests := []struct {
		name               string
		policy             domain.ConflictPolicy
		localModTime       time.Time
		remoteModTime      time.Time
		wantMainContent    string
		wantConflictCopy   string
		wantManualConflict bool
	}{
		{
			name:             "keep_both_local_newer",
			policy:           domain.ConflictKeepBoth,
			localModTime:     t0.Add(2 * time.Minute),
			remoteModTime:    t0.Add(1 * time.Minute),
			wantMainContent:  "local-edit",
			wantConflictCopy: "remote-edit",
		},
		{
			name:             "keep_both_remote_newer",
			policy:           domain.ConflictKeepBoth,
			localModTime:     t0.Add(1 * time.Minute),
			remoteModTime:    t0.Add(2 * time.Minute),
			wantMainContent:  "remote-edit",
			wantConflictCopy: "local-edit",
		},
		{
			name:            "newest_wins_remote_newer",
			policy:          domain.ConflictNewestWins,
			localModTime:    t0.Add(1 * time.Minute),
			remoteModTime:   t0.Add(2 * time.Minute),
			wantMainContent: "remote-edit",
		},
		{
			name:            "newest_wins_local_newer",
			policy:          domain.ConflictNewestWins,
			localModTime:    t0.Add(3 * time.Minute),
			remoteModTime:   t0.Add(1 * time.Minute),
			wantMainContent: "local-edit",
		},
		{
			name:            "local_wins",
			policy:          domain.ConflictLocalWins,
			localModTime:    t0.Add(1 * time.Minute),
			remoteModTime:   t0.Add(5 * time.Minute),
			wantMainContent: "local-edit",
		},
		{
			name:            "remote_wins",
			policy:          domain.ConflictRemoteWins,
			localModTime:    t0.Add(5 * time.Minute),
			remoteModTime:   t0.Add(1 * time.Minute),
			wantMainContent: "remote-edit",
		},
		{
			name:               "manual_conflict",
			policy:             domain.ConflictManual,
			localModTime:       t0.Add(1 * time.Minute),
			remoteModTime:      t0.Add(2 * time.Minute),
			wantManualConflict: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			st := newTestStore(t)
			eng := syncer.New(st, nil)
			src := providertest.NewMemoryProvider("src", domain.ProviderLocal)
			dst := providertest.NewMemoryProvider("dst", domain.ProviderDropbox)

			// Sync v1 to establish baseline.
			putFile(t, src, "notes/report.txt", "base-v1", t0)
			req := syncer.DefaultPlanRequest()
			req.PairKey = "conflict-" + tc.name
			req.Source = domain.EndpointRef{EndpointID: "src"}
			req.Target = domain.EndpointRef{EndpointID: "dst"}
			req.Mode = domain.SyncTwoWay
			req.ConflictPolicy = tc.policy

			pBase, err := eng.Plan(ctx, req, src, dst)
			if err != nil {
				t.Fatalf("base Plan: %v", err)
			}
			if _, err := eng.Execute(ctx, pBase, src, dst, syncer.ExecuteOptions{}); err != nil {
				t.Fatalf("base Execute: %v", err)
			}

			// Modify BOTH sides independently.
			putFile(t, src, "notes/report.txt", "local-edit", tc.localModTime)
			putFile(t, dst, "notes/report.txt", "remote-edit", tc.remoteModTime)

			pConf, err := eng.Plan(ctx, req, src, dst)
			if err != nil {
				t.Fatalf("conflict Plan: %v", err)
			}
			if len(pConf.Plan.Actions) != 1 {
				t.Fatalf("expected 1 conflict action, got %+v", pConf.Plan.Actions)
			}

			runID := "run-" + tc.name
			execRes, err := eng.Execute(ctx, pConf, src, dst, syncer.ExecuteOptions{
				RunID:        runID,
				VerifySHA256: true,
			})
			if err != nil {
				t.Fatalf("conflict Execute: %v", err)
			}

			if tc.wantManualConflict {
				if pConf.Plan.Actions[0].Kind != domain.ActionConflict || execRes.Conflicts != 1 || execRes.Applied != 0 {
					t.Fatalf("expected manual conflict: plan=%+v exec=%+v", pConf.Plan.Actions[0], execRes)
				}
				assertExists(t, src, "notes/report.txt", "local-edit")
				assertExists(t, dst, "notes/report.txt", "remote-edit")
				items, err := st.ListRunItems(ctx, runID, "unresolved_conflict")
				if err != nil || len(items) != 1 {
					t.Fatalf("expected 1 unresolved_conflict run item, got len=%d err=%v", len(items), err)
				}
				return
			}

			assertExists(t, src, "notes/report.txt", tc.wantMainContent)
			assertExists(t, dst, "notes/report.txt", tc.wantMainContent)

			if tc.wantConflictCopy != "" {
				// Find conflict sibling matching notes/report.conflict-<YYYYMMDD-HHMMSS>.txt on BOTH sides.
				entries, err := src.List(ctx, "notes", provider.ListOptions{Recursive: true})
				if err != nil {
					t.Fatalf("list notes: %v", err)
				}
				found := ""
				for _, e := range entries {
					if strings.HasPrefix(e.Path, "notes/report.conflict-") && strings.HasSuffix(e.Path, ".txt") {
						found = e.Path
						break
					}
				}
				if found == "" {
					t.Fatalf("expected conflict sibling file in notes/, got %+v", entries)
				}
				assertExists(t, src, found, tc.wantConflictCopy)
				assertExists(t, dst, found, tc.wantConflictCopy)
			}

			// Verify full convergence after conflict resolution.
			pAfter, err := eng.Plan(ctx, req, src, dst)
			if err != nil {
				t.Fatalf("post-conflict Plan: %v", err)
			}
			if len(pAfter.Plan.Actions) != 0 {
				t.Fatalf("expected 0 actions after resolution, got %+v", pAfter.Plan.Actions)
			}
		})
	}
}

func TestSyncer_MtimeRewritingCloudNoFalseConflict(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	eng := syncer.New(st, nil)

	src := &mtimeRewriteProvider{
		MemoryProvider:     providertest.NewMemoryProvider("local", domain.ProviderLocal),
		shift:              0,
		granularity:        time.Second,
		supportsServerMove: true,
		stripHashes:        true,
	}
	dst := &mtimeRewriteProvider{
		MemoryProvider:     providertest.NewMemoryProvider("cloud", domain.ProviderWebDAV),
		shift:              45 * time.Second, // cloud shifts mtime forward on Put!
		granularity:        2 * time.Second,
		supportsServerMove: true,
		stripHashes:        true,
	}

	t0 := time.Date(2026, 6, 4, 12, 0, 0, 0, time.UTC)
	putFile(t, src.MemoryProvider, "doc.txt", "important content", t0)

	req := syncer.DefaultPlanRequest()
	req.PairKey = "cloud-mtime"
	req.Source = domain.EndpointRef{EndpointID: "local"}
	req.Target = domain.EndpointRef{EndpointID: "cloud"}
	req.Mode = domain.SyncTwoWay
	req.ConflictPolicy = domain.ConflictManual

	p1, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("Plan 1: %v", err)
	}
	if _, err := eng.Execute(ctx, p1, src, dst, syncer.ExecuteOptions{VerifySHA256: true}); err != nil {
		t.Fatalf("Execute 1: %v", err)
	}

	// Verify mtimes actually differ by 45s between src and dst.
	se, _ := src.Stat(ctx, "doc.txt")
	de, _ := dst.Stat(ctx, "doc.txt")
	if de.ModTime.Sub(se.ModTime) != 45*time.Second {
		t.Fatalf("expected 45s mtime difference, got %v", de.ModTime.Sub(se.ModTime))
	}

	// Second Plan must see ZERO conflicts and ZERO transfers!
	p2, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("Plan 2: %v", err)
	}
	if len(p2.Plan.Actions) != 0 {
		t.Fatalf("mtime-rewriting cloud caused false actions/conflicts: %+v", p2.Plan.Actions)
	}
}

func TestSyncer_RenameCollapseMoveRemoteAndLocal(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	eng := syncer.New(st, nil)
	src := providertest.NewMemoryProvider("src", domain.ProviderLocal)
	dst := providertest.NewMemoryProvider("dst", domain.ProviderGDrive)
	t0 := time.Date(2026, 6, 5, 10, 0, 0, 0, time.UTC)

	putFile(t, src, "old/video.mp4", "large-binary-payload-0123456789", t0)

	req := syncer.DefaultPlanRequest()
	req.PairKey = "rename-pair"
	req.Source = domain.EndpointRef{EndpointID: "src"}
	req.Target = domain.EndpointRef{EndpointID: "dst"}
	req.Mode = domain.SyncTwoWay

	// Initial sync.
	p1, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("Plan 1: %v", err)
	}
	if _, err := eng.Execute(ctx, p1, src, dst, syncer.ExecuteOptions{}); err != nil {
		t.Fatalf("Execute 1: %v", err)
	}

	// Rename locally: old/video.mp4 -> archive/clip.mp4.
	if err := src.Move(ctx, "old/video.mp4", "archive/clip.mp4"); err != nil {
		t.Fatalf("local move: %v", err)
	}
	dstPutBefore := dst.PutCalls.Load()

	p2, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("Plan 2: %v", err)
	}

	sawMoveRemote := false
	for _, a := range p2.Plan.Actions {
		if a.Kind == domain.ActionMoveRemote {
			sawMoveRemote = true
			if a.SrcRelPath != "old/video.mp4" || a.RelPath != "archive/clip.mp4" {
				t.Fatalf("unexpected move paths: src=%q dst=%q", a.SrcRelPath, a.RelPath)
			}
		}
		if a.Kind == domain.ActionUpload {
			t.Fatalf("upload should have collapsed into ActionMoveRemote: %+v", a)
		}
	}
	if !sawMoveRemote || p2.Plan.Summary.Moves != 1 || p2.Plan.Summary.TransferBytes != 0 {
		t.Fatalf("expected ActionMoveRemote with 0 transfer bytes: summary=%+v actions=%+v", p2.Plan.Summary, p2.Plan.Actions)
	}

	if _, err := eng.Execute(ctx, p2, src, dst, syncer.ExecuteOptions{}); err != nil {
		t.Fatalf("Execute 2: %v", err)
	}
	if dst.PutCalls.Load() != dstPutBefore {
		t.Fatalf("MoveRemote should not call dst.Put; puts before=%d after=%d", dstPutBefore, dst.PutCalls.Load())
	}
	assertExists(t, dst, "archive/clip.mp4", "large-binary-payload-0123456789")
	assertNotExists(t, dst, "old/video.mp4")

	// Now rename remotely: archive/clip.mp4 -> final/movie.mp4 (tests ActionMoveLocal!).
	if err := dst.Move(ctx, "archive/clip.mp4", "final/movie.mp4"); err != nil {
		t.Fatalf("remote move: %v", err)
	}
	p3, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("Plan 3: %v", err)
	}
	sawMoveLocal := false
	for _, a := range p3.Plan.Actions {
		if a.Kind == domain.ActionMoveLocal && a.SrcRelPath == "archive/clip.mp4" && a.RelPath == "final/movie.mp4" {
			sawMoveLocal = true
		}
	}
	if !sawMoveLocal {
		t.Fatalf("expected ActionMoveLocal, got %+v", p3.Plan.Actions)
	}
	if _, err := eng.Execute(ctx, p3, src, dst, syncer.ExecuteOptions{}); err != nil {
		t.Fatalf("Execute 3: %v", err)
	}
	assertExists(t, src, "final/movie.mp4", "large-binary-payload-0123456789")
	assertNotExists(t, src, "archive/clip.mp4")
}

func TestSyncer_MirrorSafetyValve(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 6, 6, 10, 0, 0, 0, time.UTC)

	t.Run("empty_source_with_5_remote_files", func(t *testing.T) {
		st := newTestStore(t)
		eng := syncer.New(st, nil)
		src := providertest.NewMemoryProvider("src", domain.ProviderLocal)
		dst := providertest.NewMemoryProvider("dst", domain.ProviderS3)

		for i := 0; i < 5; i++ {
			putFile(t, dst, fmt.Sprintf("f%d.txt", i), "data", t0)
		}

		req := syncer.DefaultPlanRequest()
		req.PairKey = "valve-empty"
		req.Source = domain.EndpointRef{EndpointID: "src"}
		req.Target = domain.EndpointRef{EndpointID: "dst"}
		req.Mode = domain.SyncMirrorUp

		planRes, err := eng.Plan(ctx, req, src, dst)
		if err != nil {
			t.Fatalf("Plan: %v", err)
		}
		if !planRes.SafetyValveTriggered || planRes.SafetyValveReason == "" {
			t.Fatalf("expected safety valve triggered for empty source & 5 remote files, got %+v", planRes)
		}

		// Execute must refuse without override!
		if _, err := eng.Execute(ctx, planRes, src, dst, syncer.ExecuteOptions{}); !errors.Is(err, syncer.ErrSafetyValveTriggered) {
			t.Fatalf("expected ErrSafetyValveTriggered, got %v", err)
		}
		if dst.DeleteCalls.Load() != 0 {
			t.Fatalf("expected 0 deletes when blocked by safety valve, got %d", dst.DeleteCalls.Load())
		}

		// Explicit override in ExecuteOptions allows execution.
		execRes, err := eng.Execute(ctx, planRes, src, dst, syncer.ExecuteOptions{OverrideSafetyValve: true})
		if err != nil {
			t.Fatalf("Execute with override: %v", err)
		}
		if execRes.Applied != 5 {
			t.Fatalf("expected 5 deletes applied with override, got %d", execRes.Applied)
		}
	})

	t.Run("over_25_percent_delete_with_10_plus_remote_files", func(t *testing.T) {
		st := newTestStore(t)
		eng := syncer.New(st, nil)
		src := providertest.NewMemoryProvider("src", domain.ProviderLocal)
		dst := providertest.NewMemoryProvider("dst", domain.ProviderS3)

		// 10 files on remote; 7 on source -> 3 deletes = 30% > 25% -> triggers!
		for i := 0; i < 10; i++ {
			name := fmt.Sprintf("file-%02d.txt", i)
			putFile(t, dst, name, "payload", t0)
			if i < 7 {
				putFile(t, src, name, "payload", t0)
			}
		}

		req := syncer.DefaultPlanRequest()
		req.PairKey = "valve-pct"
		req.Source = domain.EndpointRef{EndpointID: "src"}
		req.Target = domain.EndpointRef{EndpointID: "dst"}
		req.Mode = domain.SyncMirrorUp

		planRes, err := eng.Plan(ctx, req, src, dst)
		if err != nil {
			t.Fatalf("Plan: %v", err)
		}
		if !planRes.SafetyValveTriggered {
			t.Fatalf("expected safety valve triggered at 30%% deletes (3/10)")
		}
		if _, err := eng.Execute(ctx, planRes, src, dst, syncer.ExecuteOptions{}); !errors.Is(err, syncer.ErrSafetyValveTriggered) {
			t.Fatalf("expected ErrSafetyValveTriggered, got %v", err)
		}

		// Add 1 more file to source -> 2 deletes = 20% <= 25% -> does NOT trigger!
		putFile(t, src, "file-07.txt", "payload", t0)
		planOK, err := eng.Plan(ctx, req, src, dst)
		if err != nil {
			t.Fatalf("Plan OK: %v", err)
		}
		if planOK.SafetyValveTriggered {
			t.Fatalf("expected safety valve NOT triggered at 20%% deletes (2/10), reason=%q", planOK.SafetyValveReason)
		}

		// Also verify OverrideSafetyValve on PlanRequest clears trigger.
		_ = src.Delete(ctx, "file-07.txt", false)
		req.OverrideSafetyValve = true
		planOverride, err := eng.Plan(ctx, req, src, dst)
		if err != nil {
			t.Fatalf("Plan override: %v", err)
		}
		if planOverride.SafetyValveTriggered {
			t.Fatalf("expected SafetyValveTriggered=false when req.OverrideSafetyValve=true")
		}
	})

	t.Run("mirror_down_empty_remote_and_percent_threshold", func(t *testing.T) {
		st := newTestStore(t)
		eng := syncer.New(st, nil)
		src := providertest.NewMemoryProvider("local", domain.ProviderLocal)
		dst := providertest.NewMemoryProvider("remote", domain.ProviderS3)

		// 5 local files, 0 remote files -> mirror_down empty-source safety valve triggers.
		for i := 0; i < 5; i++ {
			putFile(t, src, fmt.Sprintf("local-%d.txt", i), "data", t0)
		}

		// Also verify zero-value PlanRequest (without DefaultPlanRequest) stays safe by default.
		rawReq := syncer.PlanRequest{
			PairKey: "valve-md-empty",
			Source:  domain.EndpointRef{EndpointID: "local"},
			Target:  domain.EndpointRef{EndpointID: "remote"},
			Mode:    domain.SyncMirrorDown,
		}
		planRes, err := eng.Plan(ctx, rawReq, src, dst)
		if err != nil {
			t.Fatalf("Plan mirror_down empty remote: %v", err)
		}
		if !planRes.SafetyValveTriggered || !strings.Contains(planRes.SafetyValveReason, "mirror_down") {
			t.Fatalf("expected mirror_down safety valve triggered, got %+v", planRes)
		}
		if _, err := eng.Execute(ctx, planRes, src, dst, syncer.ExecuteOptions{}); !errors.Is(err, syncer.ErrSafetyValveTriggered) {
			t.Fatalf("expected ErrSafetyValveTriggered, got %v", err)
		}
		if src.DeleteCalls.Load() != 0 {
			t.Fatalf("expected 0 local deletes when blocked by safety valve, got %d", src.DeleteCalls.Load())
		}

		// 10 local files, 7 remote files -> 3 local deletes = 30% > 25% -> triggers!
		for i := 5; i < 10; i++ {
			putFile(t, src, fmt.Sprintf("local-%d.txt", i), "data", t0)
		}
		for i := 0; i < 7; i++ {
			putFile(t, dst, fmt.Sprintf("local-%d.txt", i), "data", t0)
		}
		req := syncer.DefaultPlanRequest()
		req.PairKey = "valve-md-pct"
		req.Source = domain.EndpointRef{EndpointID: "local"}
		req.Target = domain.EndpointRef{EndpointID: "remote"}
		req.Mode = domain.SyncMirrorDown

		planPct, err := eng.Plan(ctx, req, src, dst)
		if err != nil {
			t.Fatalf("Plan mirror_down pct: %v", err)
		}
		if !planPct.SafetyValveTriggered {
			t.Fatalf("expected mirror_down safety valve at 30%% local deletes (3/10)")
		}

		// Override allows execution to delete the 3 local-only files.
		execRes, err := eng.Execute(ctx, planPct, src, dst, syncer.ExecuteOptions{OverrideSafetyValve: true})
		if err != nil {
			t.Fatalf("Execute mirror_down with override: %v", err)
		}
		if execRes.Applied != 3 {
			t.Fatalf("expected 3 local deletes applied, got %d", execRes.Applied)
		}

		// Add another file so only 2/10 = 20% <= 25% would delete -> does NOT trigger.
		for i := 7; i < 10; i++ {
			putFile(t, src, fmt.Sprintf("local-%d.txt", i), "data", t0)
		}
		putFile(t, dst, "local-7.txt", "data", t0)
		planOK, err := eng.Plan(ctx, req, src, dst)
		if err != nil {
			t.Fatalf("Plan mirror_down ok: %v", err)
		}
		if planOK.SafetyValveTriggered {
			t.Fatalf("expected mirror_down safety valve NOT triggered at 20%% (2/10), reason=%q", planOK.SafetyValveReason)
		}
	})
}

func TestSyncer_RetryTransientAndStopOnPermanentErrors(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	eng := syncer.New(st, nil)
	src := providertest.NewMemoryProvider("src", domain.ProviderLocal)
	dst := providertest.NewMemoryProvider("dst", domain.ProviderS3)
	t0 := time.Date(2026, 6, 7, 10, 0, 0, 0, time.UTC)

	putFile(t, src, "flaky.txt", "must-succeed-after-retries", t0)

	// Inject 2 transient failures on Put; 3rd attempt succeeds.
	var putAttempts atomic.Int32
	dst.FailOnPut = func(relPath string) error {
		if putAttempts.Add(1) <= 2 {
			return errors.New("temporary 503 service unavailable")
		}
		return nil
	}

	req := syncer.DefaultPlanRequest()
	req.PairKey = "retry-pair"
	req.Source = domain.EndpointRef{EndpointID: "src"}
	req.Target = domain.EndpointRef{EndpointID: "dst"}
	req.Mode = domain.SyncMirrorUp

	planRes, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	execRes, err := eng.Execute(ctx, planRes, src, dst, syncer.ExecuteOptions{
		MaxRetries:   3,
		VerifySHA256: true,
	})
	if err != nil {
		t.Fatalf("Execute should recover after 2 transient failures, got err=%v", err)
	}
	if execRes.Applied != 1 || execRes.Failed != 0 || putAttempts.Load() != 3 {
		t.Fatalf("unexpected retry outcome: res=%+v attempts=%d", execRes, putAttempts.Load())
	}
	assertExists(t, dst, "flaky.txt", "must-succeed-after-retries")

	// Permanent errors MUST NOT retry (attempts == 1).
	for _, permErr := range []error{domain.ErrPathTraversal, domain.ErrNetGuardBlocked, context.Canceled} {
		t.Run("no_retry_"+permErr.Error(), func(t *testing.T) {
			src2 := providertest.NewMemoryProvider("src2", domain.ProviderLocal)
			dst2 := providertest.NewMemoryProvider("dst2", domain.ProviderS3)
			putFile(t, src2, "perm.txt", "data", t0)

			var attempts atomic.Int32
			dst2.FailOnPut = func(string) error {
				attempts.Add(1)
				return permErr
			}

			req2 := syncer.DefaultPlanRequest()
			req2.PairKey = "perm-" + permErr.Error()
			req2.Source = domain.EndpointRef{EndpointID: "src2"}
			req2.Target = domain.EndpointRef{EndpointID: "dst2"}
			req2.Mode = domain.SyncMirrorUp

			p, err := eng.Plan(ctx, req2, src2, dst2)
			if err != nil {
				t.Fatalf("Plan: %v", err)
			}
			res, err := eng.Execute(ctx, p, src2, dst2, syncer.ExecuteOptions{MaxRetries: 4})
			if !errors.Is(err, permErr) {
				t.Fatalf("expected %v, got %v", permErr, err)
			}
			if attempts.Load() != 1 {
				t.Fatalf("permanent error %v must stop immediately (1 attempt), got %d attempts", permErr, attempts.Load())
			}
			if res.Failed != 1 {
				t.Fatalf("expected Failed=1, got %d", res.Failed)
			}
		})
	}
}

func TestSyncer_VerifySHA256DetectsCorruption(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	eng := syncer.New(st, nil)
	src := providertest.NewMemoryProvider("src", domain.ProviderLocal)
	dstMem := providertest.NewMemoryProvider("dst", domain.ProviderFTP)
	dstMem.CorruptOnRead = true
	dst := &mtimeRewriteProvider{
		MemoryProvider: dstMem,
		stripHashes:    true, // forces readback SHA-256 verification!
	}

	putFile(t, src, "integrity.bin", "authentic-bytes", time.Now().UTC())

	req := syncer.DefaultPlanRequest()
	req.PairKey = "verify-corrupt"
	req.Source = domain.EndpointRef{EndpointID: "src"}
	req.Target = domain.EndpointRef{EndpointID: "dst"}
	req.Mode = domain.SyncMirrorUp

	planRes, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	res, err := eng.Execute(ctx, planRes, src, dst, syncer.ExecuteOptions{
		VerifySHA256: true,
		MaxRetries:   -1, // no retries for fast test
	})
	if err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("expected sha256 verification error, got err=%v", err)
	}
	if res.Failed != 1 || res.Run.Status != string(domain.TaskFailed) {
		t.Fatalf("expected Failed=1 & TaskFailed, got %+v", res)
	}
}

func TestSyncer_CancellationAndResume(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	bus := events.NewBus(64)
	eng := syncer.New(st, bus)
	src := providertest.NewMemoryProvider("src", domain.ProviderLocal)
	dst := providertest.NewMemoryProvider("dst", domain.ProviderS3)
	t0 := time.Date(2026, 6, 8, 10, 0, 0, 0, time.UTC)

	for i := 1; i <= 6; i++ {
		putFile(t, src, fmt.Sprintf("batch/file-%02d.txt", i), fmt.Sprintf("payload-%02d", i), t0)
	}

	req := syncer.DefaultPlanRequest()
	req.PairKey = "resume-pair"
	req.Source = domain.EndpointRef{EndpointID: "src"}
	req.Target = domain.EndpointRef{EndpointID: "dst"}
	req.Mode = domain.SyncTwoWay

	plan1, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("Plan 1: %v", err)
	}

	cancelCtx, cancel := context.WithCancel(ctx)
	var puts atomic.Int32
	dst.FailOnPut = func(relPath string) error {
		if puts.Add(1) == 4 {
			cancel()
			return context.Canceled
		}
		return nil
	}

	var (
		progMu sync.Mutex
		progs  []domain.TaskProgress
	)
	res1, err := eng.Execute(cancelCtx, plan1, src, dst, syncer.ExecuteOptions{
		RunID:        "run-cancel-1",
		Concurrency:  1,
		VerifySHA256: true,
		ProgressFn: func(tp domain.TaskProgress) {
			progMu.Lock()
			progs = append(progs, tp)
			progMu.Unlock()
		},
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if res1.Run.Status != string(domain.TaskCanceled) {
		t.Fatalf("expected canceled status, got %q", res1.Run.Status)
	}
	// 1 mkdir + 3 file uploads completed before cancel on file 4.
	if res1.Applied != 4 {
		t.Fatalf("expected 4 applied (1 mkdir + 3 files) before cancel, got %d", res1.Applied)
	}
	// Verify run status persisted in SQLite despite canceled ctx.
	savedRun, err := st.GetRun(ctx, "run-cancel-1")
	if err != nil || savedRun.Status != string(domain.TaskCanceled) {
		t.Fatalf("expected persisted canceled run, got run=%+v err=%v", savedRun, err)
	}

	// Resume: clear injected failure, re-plan -> only remaining 3 files should upload!
	dst.FailOnPut = nil
	plan2, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("Plan 2 (resume): %v", err)
	}
	if plan2.Plan.Summary.Uploads != 3 || plan2.Plan.Summary.Mkdirs != 0 {
		t.Fatalf("expected resume plan with 3 uploads & 0 mkdirs, got %+v", plan2.Plan.Summary)
	}

	res2, err := eng.Execute(ctx, plan2, src, dst, syncer.ExecuteOptions{
		RunID:        "run-resume-2",
		Concurrency:  2,
		VerifySHA256: true,
	})
	if err != nil {
		t.Fatalf("Execute 2 (resume): %v", err)
	}
	if res2.Applied != 3 || res2.Failed != 0 || res2.Run.Status != string(domain.TaskCompleted) {
		t.Fatalf("unexpected resume result: %+v", res2)
	}

	for i := 1; i <= 6; i++ {
		assertExists(t, dst, fmt.Sprintf("batch/file-%02d.txt", i), fmt.Sprintf("payload-%02d", i))
	}

	// Verify progress callback & bus received task.progress events.
	progMu.Lock()
	progCount := len(progs)
	progMu.Unlock()
	if progCount == 0 || len(bus.Recent(10)) == 0 {
		t.Fatalf("expected progress notifications, fn=%d bus=%d", progCount, len(bus.Recent(10)))
	}
}

func TestSyncer_NestedDirsTopDownMkdirAndBottomUpDeleteAndPrefix(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	eng := syncer.New(st, nil)
	src := providertest.NewMemoryProvider("src", domain.ProviderLocal)
	dst := providertest.NewMemoryProvider("dst", domain.ProviderSFTP)
	t0 := time.Date(2026, 6, 9, 10, 0, 0, 0, time.UTC)

	// Test prefix scoping + nested dir creation & deletion.
	putFile(t, src, "rootA/a/b/c/deep.txt", "deep-value", t0)
	putFile(t, src, "rootA/ignored.tmp", "skip-me", t0)
	putFile(t, dst, "outside.txt", "keep-outside", t0)

	req := syncer.DefaultPlanRequest()
	req.PairKey = "prefix-nested"
	req.Source = domain.EndpointRef{EndpointID: "src", Prefix: "rootA"}
	req.Target = domain.EndpointRef{EndpointID: "dst", Prefix: "remoteB"}
	req.Mode = domain.SyncMirrorUp

	p1, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("Plan 1: %v", err)
	}
	if _, err := eng.Execute(ctx, p1, src, dst, syncer.ExecuteOptions{}); err != nil {
		t.Fatalf("Execute 1: %v", err)
	}
	assertExists(t, dst, "remoteB/a/b/c/deep.txt", "deep-value")
	assertNotExists(t, dst, "remoteB/ignored.tmp")
	assertExists(t, dst, "outside.txt", "keep-outside")

	// Delete entire nested subtree on src (leave 1 root file so empty-source safety valve doesn't fire).
	putFile(t, src, "rootA/keep.txt", "stay", t0)
	_ = src.Delete(ctx, "rootA/a", true)

	p2, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("Plan 2: %v", err)
	}
	// Execute deletes bottom-up: deep.txt -> c -> b -> a (non-recursive Delete must succeed!).
	res2, err := eng.Execute(ctx, p2, src, dst, syncer.ExecuteOptions{})
	if err != nil {
		t.Fatalf("Execute 2 bottom-up delete failed: %v", err)
	}
	if res2.Failed != 0 {
		t.Fatalf("expected 0 failures on bottom-up delete, got %d", res2.Failed)
	}
	assertNotExists(t, dst, "remoteB/a/b/c/deep.txt")
	assertNotExists(t, dst, "remoteB/a")
	assertExists(t, dst, "remoteB/keep.txt", "stay")
	assertExists(t, dst, "outside.txt", "keep-outside")
}

func TestSyncer_ModifyDeleteConflictsAndValidationErrors(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	eng := syncer.New(st, nil)
	src := providertest.NewMemoryProvider("src", domain.ProviderLocal)
	dst := providertest.NewMemoryProvider("dst", domain.ProviderS3)
	t0 := time.Date(2026, 6, 10, 10, 0, 0, 0, time.UTC)

	// Input validation checks.
	if _, err := eng.Plan(ctx, syncer.PlanRequest{Mode: "bogus"}, src, dst); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for bad mode, got %v", err)
	}
	if _, err := eng.Plan(ctx, syncer.PlanRequest{Mode: domain.SyncTwoWay, ConflictPolicy: "bogus"}, src, dst); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for bad conflict policy, got %v", err)
	}
	if _, err := eng.Plan(ctx, syncer.PlanRequest{Mode: domain.SyncTwoWay, Source: domain.EndpointRef{Prefix: "../bad"}}, src, dst); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("expected ErrPathTraversal for bad source prefix, got %v", err)
	}
	if _, err := eng.Execute(ctx, syncer.PlanResult{}, nil, dst, syncer.ExecuteOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for nil src in Execute, got %v", err)
	}

	// Setup modify-vs-delete and delete-vs-modify conflicts + file-vs-dir type mismatch.
	putFile(t, src, "mvd.txt", "v1", t0)
	putFile(t, src, "dvm.txt", "v1", t0)
	req := syncer.DefaultPlanRequest()
	req.PairKey = "edge-conflicts"
	req.Source = domain.EndpointRef{EndpointID: "src"}
	req.Target = domain.EndpointRef{EndpointID: "dst"}
	req.Mode = domain.SyncTwoWay

	pBase, _ := eng.Plan(ctx, req, src, dst)
	if _, err := eng.Execute(ctx, pBase, src, dst, syncer.ExecuteOptions{}); err != nil {
		t.Fatalf("base sync: %v", err)
	}

	// Local modifies mvd.txt while remote deletes it.
	putFile(t, src, "mvd.txt", "local-v2", t0.Add(time.Minute))
	_ = dst.Delete(ctx, "mvd.txt", false)
	// Local deletes dvm.txt while remote modifies it.
	_ = src.Delete(ctx, "dvm.txt", false)
	putFile(t, dst, "dvm.txt", "remote-v2", t0.Add(time.Minute))
	// Type mismatch: file on local vs dir on remote.
	putFile(t, src, "clash", "i-am-a-file", t0)
	_ = dst.MkdirAll(ctx, "clash")

	// With ConflictKeepBoth: preserves modifications on both mvd.txt and dvm.txt, flags clash as ActionConflict.
	p1, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("Plan keep_both edge: %v", err)
	}
	kinds := map[string]domain.ActionKind{}
	for _, a := range p1.Plan.Actions {
		kinds[a.RelPath] = a.Kind
	}
	if kinds["mvd.txt"] != domain.ActionUpload || kinds["dvm.txt"] != domain.ActionDownload || kinds["clash"] != domain.ActionConflict {
		t.Fatalf("unexpected keep_both edge actions: %+v", kinds)
	}

	// With ConflictManual: all 3 become ActionConflict.
	req.ConflictPolicy = domain.ConflictManual
	pManual, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("Plan manual edge: %v", err)
	}
	if pManual.Plan.Summary.Conflicts != 3 {
		t.Fatalf("expected 3 manual conflicts, got %+v", pManual.Plan.Summary)
	}

	// With ConflictRemoteWins: mvd.txt deleted locally, dvm.txt downloaded.
	req.ConflictPolicy = domain.ConflictRemoteWins
	pRW, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("Plan remote_wins edge: %v", err)
	}
	kindsRW := map[string]domain.ActionKind{}
	for _, a := range pRW.Plan.Actions {
		kindsRW[a.RelPath] = a.Kind
	}
	if kindsRW["mvd.txt"] != domain.ActionDeleteLocal || kindsRW["dvm.txt"] != domain.ActionDownload {
		t.Fatalf("unexpected remote_wins edge actions: %+v", kindsRW)
	}

	// With ConflictLocalWins: mvd.txt uploaded, dvm.txt deleted remotely.
	req.ConflictPolicy = domain.ConflictLocalWins
	pLW, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("Plan local_wins edge: %v", err)
	}
	kindsLW := map[string]domain.ActionKind{}
	for _, a := range pLW.Plan.Actions {
		kindsLW[a.RelPath] = a.Kind
	}
	if kindsLW["mvd.txt"] != domain.ActionUpload || kindsLW["dvm.txt"] != domain.ActionDeleteRemote {
		t.Fatalf("unexpected local_wins edge actions: %+v", kindsLW)
	}
}

// nonNativeFakeHashProvider simulates a cloud provider (e.g. WebDAV/S3/FTP) that does NOT
// advertise native SHA-256 in Capabilities().NativeHashes, yet returns a client-computed
// SHA-256 on Put/Stat while serving corrupted bytes on Open.
type nonNativeFakeHashProvider struct {
	*providertest.MemoryProvider
}

func (p *nonNativeFakeHashProvider) Capabilities() provider.Capabilities {
	c := p.MemoryProvider.Capabilities()
	c.NativeHashes = nil
	return c
}

func TestSyncer_KeepBothOneSidedModifyDeleteExecutesCleanly(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	eng := syncer.New(st, nil)
	src := providertest.NewMemoryProvider("src", domain.ProviderLocal)
	dst := providertest.NewMemoryProvider("dst", domain.ProviderS3)
	t0 := time.Date(2026, 6, 11, 10, 0, 0, 0, time.UTC)

	putFile(t, src, "mvd.txt", "base-v1", t0)
	putFile(t, src, "dvm.txt", "base-v1", t0)

	req := syncer.DefaultPlanRequest()
	req.PairKey = "keepboth-onesided"
	req.Source = domain.EndpointRef{EndpointID: "src"}
	req.Target = domain.EndpointRef{EndpointID: "dst"}
	req.Mode = domain.SyncTwoWay
	req.ConflictPolicy = domain.ConflictKeepBoth

	pBase, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("base Plan: %v", err)
	}
	if _, err := eng.Execute(ctx, pBase, src, dst, syncer.ExecuteOptions{}); err != nil {
		t.Fatalf("base Execute: %v", err)
	}

	// Modify-vs-delete: local modified mvd.txt, remote deleted it.
	putFile(t, src, "mvd.txt", "local-modified-v2", t0.Add(time.Minute))
	_ = dst.Delete(ctx, "mvd.txt", false)
	// Delete-vs-modify: local deleted dvm.txt, remote modified it.
	_ = src.Delete(ctx, "dvm.txt", false)
	putFile(t, dst, "dvm.txt", "remote-modified-v2", t0.Add(time.Minute))

	pConf, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("conflict Plan: %v", err)
	}
	for _, a := range pConf.Plan.Actions {
		if a.Resolution == domain.ConflictKeepBoth {
			t.Fatalf("one-sided conflict action %+v must NOT be tagged ConflictKeepBoth", a)
		}
	}

	execRes, err := eng.Execute(ctx, pConf, src, dst, syncer.ExecuteOptions{VerifySHA256: true})
	if err != nil {
		t.Fatalf("Execute one-sided keep_both failed (expected no ErrNotFound): %v", err)
	}
	if execRes.Applied != 2 || execRes.Failed != 0 {
		t.Fatalf("unexpected execRes: %+v", execRes)
	}
	assertExists(t, src, "mvd.txt", "local-modified-v2")
	assertExists(t, dst, "mvd.txt", "local-modified-v2")
	assertExists(t, src, "dvm.txt", "remote-modified-v2")
	assertExists(t, dst, "dvm.txt", "remote-modified-v2")

	// Also verify executor guard directly even if a hand-crafted plan carries ConflictKeepBoth with nil opposite entry.
	putFile(t, src, "manual-up.txt", "up-bytes", t0)
	putFile(t, dst, "manual-dn.txt", "dn-bytes", t0)
	upEnt, _ := src.Stat(ctx, "manual-up.txt")
	dnEnt, _ := dst.Stat(ctx, "manual-dn.txt")
	crafted := syncer.PlanResult{
		Plan: domain.SyncPlan{
			PlanID:  "crafted-onesided",
			PairKey: "keepboth-onesided",
			Source:  domain.EndpointRef{EndpointID: "src"},
			Target:  domain.EndpointRef{EndpointID: "dst"},
			Mode:    domain.SyncTwoWay,
			Actions: []domain.SyncAction{
				{ID: "a1", RelPath: "manual-up.txt", Kind: domain.ActionUpload, Size: upEnt.Size, LocalEntry: &upEnt, RemoteEntry: nil, Resolution: domain.ConflictKeepBoth},
				{ID: "a2", RelPath: "manual-dn.txt", Kind: domain.ActionDownload, Size: dnEnt.Size, LocalEntry: nil, RemoteEntry: &dnEnt, Resolution: domain.ConflictKeepBoth},
			},
		},
	}
	craftedRes, err := eng.Execute(ctx, crafted, src, dst, syncer.ExecuteOptions{VerifySHA256: true})
	if err != nil || craftedRes.Applied != 2 || craftedRes.Failed != 0 {
		t.Fatalf("crafted guard Execute: res=%+v err=%v", craftedRes, err)
	}
}

func TestSyncer_VerifySHA256CatchesCorruptNonNativeProviderDespiteFakePutHash(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	eng := syncer.New(st, nil)
	src := providertest.NewMemoryProvider("src", domain.ProviderLocal)
	dstMem := providertest.NewMemoryProvider("dst", domain.ProviderWebDAV)
	dstMem.CorruptOnRead = true
	// MemoryProvider.Put populates entry.Hashes.SHA256 with the uploaded bytes' hash,
	// simulating a provider returning a client-side SHA-256 even though NativeHashes is empty.
	dst := &nonNativeFakeHashProvider{MemoryProvider: dstMem}

	putFile(t, src, "payload.bin", "authentic-data-12345", time.Now().UTC())

	req := syncer.DefaultPlanRequest()
	req.PairKey = "verify-nonnative"
	req.Source = domain.EndpointRef{EndpointID: "src"}
	req.Target = domain.EndpointRef{EndpointID: "dst"}
	req.Mode = domain.SyncMirrorUp

	planRes, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	res, err := eng.Execute(ctx, planRes, src, dst, syncer.ExecuteOptions{
		VerifySHA256: true,
		MaxRetries:   -1,
	})
	if err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("expected sha256 readback mismatch error on non-native provider, got err=%v", err)
	}
	if res.Failed != 1 || dstMem.OpenCalls.Load() == 0 {
		t.Fatalf("expected Failed=1 and readback OpenCalls>0, got failed=%d openCalls=%d", res.Failed, dstMem.OpenCalls.Load())
	}
}

func TestSyncer_PrunesStaleBaselineWhenDeletedOnBothSides(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	eng := syncer.New(st, nil)
	src := providertest.NewMemoryProvider("src", domain.ProviderLocal)
	dst := providertest.NewMemoryProvider("dst", domain.ProviderS3)
	t0 := time.Date(2026, 6, 12, 10, 0, 0, 0, time.UTC)

	putFile(t, src, "ephemeral/note.txt", "temp-content", t0)

	req := syncer.DefaultPlanRequest()
	req.PairKey = "prune-baseline-pair"
	req.Source = domain.EndpointRef{EndpointID: "src"}
	req.Target = domain.EndpointRef{EndpointID: "dst"}
	req.Mode = domain.SyncTwoWay

	p1, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("Plan 1: %v", err)
	}
	if _, err := eng.Execute(ctx, p1, src, dst, syncer.ExecuteOptions{}); err != nil {
		t.Fatalf("Execute 1: %v", err)
	}

	baseBefore, err := st.ListSyncState(ctx, req.PairKey)
	if err != nil || len(baseBefore) != 2 {
		t.Fatalf("expected 2 baseline entries (dir + file), got %d (err=%v)", len(baseBefore), err)
	}

	// Delete dir and file on BOTH sides.
	_ = src.Delete(ctx, "ephemeral", true)
	_ = dst.Delete(ctx, "ephemeral", true)

	p2, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("Plan 2: %v", err)
	}
	if _, err := eng.Execute(ctx, p2, src, dst, syncer.ExecuteOptions{}); err != nil {
		t.Fatalf("Execute 2: %v", err)
	}

	baseAfter, err := st.ListSyncState(ctx, req.PairKey)
	if err != nil {
		t.Fatalf("ListSyncState after prune: %v", err)
	}
	if len(baseAfter) != 0 {
		t.Fatalf("expected 0 stale baseline rows after both-sided delete, got %+v", baseAfter)
	}
}
