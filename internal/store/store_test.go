package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
)

func openTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "sub dir with spaces", "clouddock.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open(%q): %v", dbPath, err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return s, dbPath
}

func seedEndpoint(t *testing.T, s *Store, id, name string, kind domain.ProviderKind) {
	t.Helper()
	err := s.SaveEndpoint(context.Background(), domain.Endpoint{
		ID:     id,
		Name:   name,
		Kind:   kind,
		Status: "ok",
	}, nil)
	if err != nil {
		t.Fatalf("seedEndpoint(%s): %v", id, err)
	}
}

func TestOpenPragmasAndIdempotentMigrations(t *testing.T) {
	ctx := context.Background()

	if _, err := Open(""); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open empty path = %v; want ErrInvalidInput", err)
	}
	var nilStore *Store
	if err := nilStore.Close(); err != nil {
		t.Fatalf("nil Close = %v; want nil", err)
	}

	dbPath := filepath.Join(t.TempDir(), "folder with spaces", "clouddock.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// Verify WAL mode on write pool.
	var journalMode string
	if err := s.writeDB.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&journalMode); err != nil {
		t.Fatalf("PRAGMA journal_mode: %v", err)
	}
	if journalMode != "wal" {
		t.Errorf("journal_mode = %q; want %q", journalMode, "wal")
	}

	// Verify foreign_keys and secure_delete on write pool.
	var fk, sd int
	if err := s.writeDB.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk); err != nil {
		t.Fatalf("PRAGMA foreign_keys: %v", err)
	}
	if fk != 1 {
		t.Errorf("foreign_keys = %d; want 1", fk)
	}
	if err := s.writeDB.QueryRowContext(ctx, `PRAGMA secure_delete`).Scan(&sd); err != nil {
		t.Fatalf("PRAGMA secure_delete: %v", err)
	}
	if sd != 1 {
		t.Errorf("secure_delete = %d; want 1", sd)
	}

	// Verify read pool enforces query_only=ON.
	var queryOnly int
	if err := s.readDB.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&queryOnly); err != nil {
		t.Fatalf("PRAGMA query_only: %v", err)
	}
	if queryOnly != 1 {
		t.Errorf("readDB query_only = %d; want 1", queryOnly)
	}
	if _, err := s.readDB.ExecContext(ctx, `INSERT INTO app_settings(key, value, updated_at) VALUES ('k', 'v', 1)`); err == nil {
		t.Errorf("expected write on readDB to fail under query_only=ON")
	}

	// Verify required partial indexes exist.
	wantIndexes := []string{
		"idx_fi_parent",
		"idx_fi_size",
		"idx_fi_sha256",
		"idx_fi_md5",
		"idx_fi_name_size",
		"idx_fi_scangen",
	}
	for _, idxName := range wantIndexes {
		var name string
		err := s.readDB.QueryRowContext(ctx,
			`SELECT name FROM sqlite_master WHERE type = 'index' AND name = ?`, idxName,
		).Scan(&name)
		if err != nil {
			t.Errorf("missing expected index %q: %v", idxName, err)
		}
	}

	// Verify sync_state is WITHOUT ROWID.
	var syncStateSQL string
	if err := s.readDB.QueryRowContext(ctx,
		`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'sync_state'`,
	).Scan(&syncStateSQL); err != nil {
		t.Fatalf("query sync_state DDL: %v", err)
	}
	if !bytes.Contains([]byte(syncStateSQL), []byte("WITHOUT ROWID")) {
		t.Errorf("sync_state DDL missing WITHOUT ROWID: %s", syncStateSQL)
	}

	if err := s.SetSetting(ctx, "theme", "dark"); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close first handle: %v", err)
	}

	// Re-open same database to verify migrations are idempotent and data persists.
	s2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	defer func() {
		if err := s2.Close(); err != nil {
			t.Errorf("Close second handle: %v", err)
		}
	}()

	var migCount int
	if err := s2.readDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&migCount); err != nil {
		t.Fatalf("count schema_migrations: %v", err)
	}
	if migCount != 1 {
		t.Errorf("schema_migrations count = %d; want 1", migCount)
	}

	gotTheme, err := s2.GetSetting(ctx, "theme")
	if err != nil || gotTheme != "dark" {
		t.Errorf("GetSetting after reopen = (%q, %v); want (\"dark\", nil)", gotTheme, err)
	}
}

func TestEndpointsCRUD(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)

	if err := s.SaveEndpoint(ctx, domain.Endpoint{}, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("SaveEndpoint empty id = %v; want ErrInvalidInput", err)
	}
	if _, _, err := s.GetEndpoint(ctx, "missing"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("GetEndpoint missing = %v; want ErrNotFound", err)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	ep1 := domain.Endpoint{
		ID:           "ep-s3",
		Name:         "My S3",
		Kind:         domain.ProviderS3,
		Config:       map[string]string{"bucket": "backups", "region": "us-east-1"},
		AllowedHosts: []string{"s3.us-east-1.amazonaws.com"},
		Quota: domain.Quota{
			TotalBytes: 1000,
			UsedBytes:  250,
			FreeBytes:  750,
			TrashBytes: 10,
			UpdatedAt:  now,
		},
		Status:    "ok",
		CreatedAt: now,
		UpdatedAt: now,
	}
	secret1 := []byte("encrypted-s3-creds")
	if err := s.SaveEndpoint(ctx, ep1, secret1); err != nil {
		t.Fatalf("SaveEndpoint ep1: %v", err)
	}

	gotEp, gotCreds, err := s.GetEndpoint(ctx, ep1.ID)
	if err != nil {
		t.Fatalf("GetEndpoint ep1: %v", err)
	}
	if gotEp.Name != "My S3" || gotEp.Kind != domain.ProviderS3 || !gotEp.HasCredentials {
		t.Errorf("unexpected endpoint: %+v", gotEp)
	}
	if !bytes.Equal(gotCreds, secret1) {
		t.Errorf("creds = %q; want %q", gotCreds, secret1)
	}
	if gotEp.Config["bucket"] != "backups" || len(gotEp.AllowedHosts) != 1 || gotEp.Quota.UsedBytes != 250 {
		t.Errorf("unexpected config/hosts/quota: %+v", gotEp)
	}

	// Metadata update with HasCredentials=true and credsEnc=nil preserves existing creds.
	gotEp.Name = "My S3 Renamed"
	if err := s.SaveEndpoint(ctx, gotEp, nil); err != nil {
		t.Fatalf("SaveEndpoint preserve creds: %v", err)
	}
	gotEp2, gotCreds2, err := s.GetEndpoint(ctx, ep1.ID)
	if err != nil {
		t.Fatalf("GetEndpoint after preserve: %v", err)
	}
	if gotEp2.Name != "My S3 Renamed" || !gotEp2.HasCredentials || !bytes.Equal(gotCreds2, secret1) {
		t.Errorf("expected preserved creds and renamed endpoint, got ep=%+v creds=%q", gotEp2, gotCreds2)
	}

	// Clearing credentials when HasCredentials=false and credsEnc=nil.
	gotEp2.HasCredentials = false
	if err := s.SaveEndpoint(ctx, gotEp2, nil); err != nil {
		t.Fatalf("SaveEndpoint clear creds: %v", err)
	}
	gotEp3, gotCreds3, err := s.GetEndpoint(ctx, ep1.ID)
	if err != nil {
		t.Fatalf("GetEndpoint after clear: %v", err)
	}
	if gotEp3.HasCredentials || len(gotCreds3) != 0 {
		t.Errorf("expected cleared creds, got has=%v creds=%q", gotEp3.HasCredentials, gotCreds3)
	}

	// Second endpoint without creds.
	ep2 := domain.Endpoint{
		ID:     "ep-local",
		Name:   "Local Disk",
		Kind:   domain.ProviderLocal,
		Status: "ok",
	}
	if err := s.SaveEndpoint(ctx, ep2, nil); err != nil {
		t.Fatalf("SaveEndpoint ep2: %v", err)
	}

	list, err := s.ListEndpoints(ctx)
	if err != nil {
		t.Fatalf("ListEndpoints: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("ListEndpoints len = %d; want 2", len(list))
	}

	// UpdateEndpointStatus with and without quota.
	if err := s.UpdateEndpointStatus(ctx, "missing", "error", "boom", nil); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("UpdateEndpointStatus missing = %v; want ErrNotFound", err)
	}
	if err := s.UpdateEndpointStatus(ctx, ep1.ID, "degraded", "timeout", nil); err != nil {
		t.Fatalf("UpdateEndpointStatus without quota: %v", err)
	}
	newQuota := &domain.Quota{TotalBytes: 2000, UsedBytes: 500, FreeBytes: 1500, TrashBytes: 25}
	if err := s.UpdateEndpointStatus(ctx, ep1.ID, "ok", "", newQuota); err != nil {
		t.Fatalf("UpdateEndpointStatus with quota: %v", err)
	}
	afterStatus, _, err := s.GetEndpoint(ctx, ep1.ID)
	if err != nil {
		t.Fatalf("GetEndpoint after status: %v", err)
	}
	if afterStatus.Status != "ok" || afterStatus.LastError != "" || afterStatus.Quota.TotalBytes != 2000 || afterStatus.Quota.UpdatedAt.IsZero() {
		t.Errorf("unexpected endpoint after status update: %+v", afterStatus)
	}

	// IncrementScanGen.
	if _, err := s.IncrementScanGen(ctx, "missing"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("IncrementScanGen missing = %v; want ErrNotFound", err)
	}
	g1, err := s.IncrementScanGen(ctx, ep1.ID)
	if err != nil || g1 != 1 {
		t.Fatalf("IncrementScanGen #1 = (%d, %v); want (1, nil)", g1, err)
	}
	g2, err := s.IncrementScanGen(ctx, ep1.ID)
	if err != nil || g2 != 2 {
		t.Fatalf("IncrementScanGen #2 = (%d, %v); want (2, nil)", g2, err)
	}
	afterScan, _, _ := s.GetEndpoint(ctx, ep1.ID)
	if afterScan.LastScanGen != 2 || afterScan.LastIndexedAt.IsZero() {
		t.Errorf("expected LastScanGen=2 and non-zero LastIndexedAt, got %+v", afterScan)
	}

	// Add endpoint-scoped and global netguard rules, then delete endpoint and check cleanup.
	if err := s.SaveNetGuardRule(ctx, domain.NetGuardRule{
		ID: "ng-ep1", EndpointID: ep1.ID, HostPattern: "*.amazonaws.com", Ports: []int{443}, Enabled: true,
	}); err != nil {
		t.Fatalf("SaveNetGuardRule ep1: %v", err)
	}
	if err := s.SaveNetGuardRule(ctx, domain.NetGuardRule{
		ID: "ng-global", HostPattern: "api.dropboxapi.com", Ports: []int{443}, Enabled: true,
	}); err != nil {
		t.Fatalf("SaveNetGuardRule global: %v", err)
	}

	if err := s.DeleteEndpoint(ctx, ep1.ID); err != nil {
		t.Fatalf("DeleteEndpoint ep1: %v", err)
	}
	if err := s.DeleteEndpoint(ctx, ep1.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("DeleteEndpoint second call = %v; want ErrNotFound", err)
	}
	rules, err := s.ListNetGuardRules(ctx)
	if err != nil {
		t.Fatalf("ListNetGuardRules: %v", err)
	}
	if len(rules) != 1 || rules[0].ID != "ng-global" {
		t.Errorf("expected only global netguard rule after endpoint delete, got %+v", rules)
	}
}

func TestPinnedFoldersAndTargetsCRUD(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)

	seedEndpoint(t, s, "ep-1", "Yandex Disk", domain.ProviderYaDisk)
	seedEndpoint(t, s, "ep-2", "Home NAS", domain.ProviderSFTP)

	if err := s.SavePinnedFolder(ctx, domain.PinnedFolder{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("SavePinnedFolder empty id = %v; want ErrInvalidInput", err)
	}
	if _, err := s.GetPinnedFolder(ctx, "missing"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("GetPinnedFolder missing = %v; want ErrNotFound", err)
	}

	emptyList, err := s.ListPinnedFolders(ctx)
	if err != nil || len(emptyList) != 0 {
		t.Fatalf("ListPinnedFolders empty = (%v, %v)", emptyList, err)
	}

	pf := domain.PinnedFolder{
		ID:           "pf-docs",
		Label:        "Documents",
		LocalPath:    `D:\Documents`,
		DriveRoot:    `D:\`,
		IgnoreRules:  []string{"*.tmp", "Thumbs.db"},
		WatchFS:      true,
		ScheduleCron: "*/15 * * * *",
		Enabled:      true,
		Targets: []domain.FolderTarget{
			{
				ID:             "t-1",
				EndpointID:     "ep-1",
				RemotePrefix:   "Backups/Docs",
				SyncMode:       domain.SyncTwoWay,
				ConflictPolicy: domain.ConflictKeepBoth,
				DeleteToTrash:  true,
				Enabled:        true,
			},
			{
				ID:             "t-2",
				EndpointID:     "ep-2",
				RemotePrefix:   "nas/docs",
				SyncMode:       domain.SyncMirrorUp,
				ConflictPolicy: domain.ConflictLocalWins,
				DeleteToTrash:  false,
				Enabled:        true,
			},
		},
	}
	if err := s.SavePinnedFolder(ctx, pf); err != nil {
		t.Fatalf("SavePinnedFolder: %v", err)
	}

	got, err := s.GetPinnedFolder(ctx, pf.ID)
	if err != nil {
		t.Fatalf("GetPinnedFolder: %v", err)
	}
	if got.Label != "Documents" || !got.WatchFS || len(got.IgnoreRules) != 2 || len(got.Targets) != 2 {
		t.Fatalf("unexpected pinned folder: %+v", got)
	}
	if got.Targets[0].EndpointName != "Yandex Disk" || got.Targets[1].EndpointName != "Home NAS" {
		t.Errorf("targets not hydrated with endpoint names: %+v", got.Targets)
	}

	// Updating folder metadata with Targets=nil preserves existing targets.
	pfMetaOnly := got
	pfMetaOnly.Label = "Work Documents"
	pfMetaOnly.Targets = nil
	if err := s.SavePinnedFolder(ctx, pfMetaOnly); err != nil {
		t.Fatalf("SavePinnedFolder meta-only: %v", err)
	}
	all, err := s.ListPinnedFolders(ctx)
	if err != nil {
		t.Fatalf("ListPinnedFolders: %v", err)
	}
	if len(all) != 1 || all[0].Label != "Work Documents" || len(all[0].Targets) != 2 {
		t.Fatalf("unexpected ListPinnedFolders result: %+v", all)
	}

	// SaveFolderTarget & DeleteFolderTarget.
	if err := s.SaveFolderTarget(ctx, domain.FolderTarget{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("SaveFolderTarget invalid = %v; want ErrInvalidInput", err)
	}
	if err := s.SaveFolderTarget(ctx, domain.FolderTarget{
		ID:             "t-1",
		PinnedFolderID: pf.ID,
		EndpointID:     "ep-1",
		RemotePrefix:   "Backups/DocsV2",
		SyncMode:       domain.SyncBackupAppend,
		ConflictPolicy: domain.ConflictNewestWins,
		DeleteToTrash:  true,
		Enabled:        false,
	}); err != nil {
		t.Fatalf("SaveFolderTarget update: %v", err)
	}
	if err := s.DeleteFolderTarget(ctx, "t-2"); err != nil {
		t.Fatalf("DeleteFolderTarget t-2: %v", err)
	}
	if err := s.DeleteFolderTarget(ctx, "t-2"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("DeleteFolderTarget second call = %v; want ErrNotFound", err)
	}

	gotAfterTarget, err := s.GetPinnedFolder(ctx, pf.ID)
	if err != nil {
		t.Fatalf("GetPinnedFolder after target ops: %v", err)
	}
	if len(gotAfterTarget.Targets) != 1 || gotAfterTarget.Targets[0].RemotePrefix != "Backups/DocsV2" || gotAfterTarget.Targets[0].Enabled {
		t.Errorf("unexpected targets after update/delete: %+v", gotAfterTarget.Targets)
	}

	// DeletePinnedFolder cascades targets.
	if err := s.DeletePinnedFolder(ctx, pf.ID); err != nil {
		t.Fatalf("DeletePinnedFolder: %v", err)
	}
	if err := s.DeletePinnedFolder(ctx, pf.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("DeletePinnedFolder second call = %v; want ErrNotFound", err)
	}
}

func TestFileIndexBatchPruneAndHashes(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)
	seedEndpoint(t, s, "ep-1", "Local", domain.ProviderLocal)

	// Empty batch is a no-op; invalid item fails cleanly.
	if err := s.UpsertFileIndexBatch(ctx, nil); err != nil {
		t.Fatalf("empty UpsertFileIndexBatch: %v", err)
	}
	if err := s.UpsertFileIndexBatch(ctx, []domain.IndexedFile{{EndpointID: "ep-1"}}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("invalid UpsertFileIndexBatch = %v; want ErrInvalidInput", err)
	}

	t1 := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Hour)

	batch1 := []domain.IndexedFile{
		{
			EndpointID: "ep-1", Path: "photos", IsDir: true, ModTime: t1, ScanGen: 1,
		},
		{
			EndpointID: "ep-1", Path: "photos/keep.jpg", Size: 500, ModTime: t1, ETag: "e1",
			SHA256: "sha-keep", MD5: "md5-keep", NativeHashAlgo: domain.HashDropbox, NativeHash: "dbx-keep",
			ScanGen: 1,
		},
		{
			EndpointID: "ep-1", Path: "photos/change.jpg", Size: 600, ModTime: t1, ETag: "e2",
			SHA256: "sha-old", MD5: "md5-old",
			ScanGen: 1,
		},
		{
			EndpointID: "ep-1", Path: "photos/stale.jpg", Size: 700, ModTime: t1, ETag: "e3",
			ScanGen: 1,
		},
		{
			EndpointID: "ep-1", Path: "photos2/other.jpg", Size: 800, ModTime: t1, ETag: "e4",
			ScanGen: 1,
		},
		{
			EndpointID: "ep-1", Path: "docs/note.txt", Size: 100, ModTime: t1, ETag: "e5",
			ScanGen: 1,
		},
	}
	if err := s.UpsertFileIndexBatch(ctx, batch1); err != nil {
		t.Fatalf("UpsertFileIndexBatch #1: %v", err)
	}

	// Verify auto-derived ParentPath and Name.
	keep, err := s.GetIndexedFile(ctx, "ep-1", "photos/keep.jpg")
	if err != nil {
		t.Fatalf("GetIndexedFile keep: %v", err)
	}
	if keep.ParentPath != "photos" || keep.Name != "keep.jpg" || keep.SHA256 != "sha-keep" || keep.MD5 != "md5-keep" || keep.NativeHash != "dbx-keep" {
		t.Errorf("unexpected keep entry: %+v", keep)
	}

	// Re-scan gen 2:
	// - photos/keep.jpg unchanged metadata & empty incoming hashes -> hashes MUST be preserved!
	// - photos/change.jpg changed size & empty incoming hashes -> hashes MUST be invalidated!
	batch2 := []domain.IndexedFile{
		{
			EndpointID: "ep-1", Path: "photos", IsDir: true, ModTime: t1, ScanGen: 2,
		},
		{
			EndpointID: "ep-1", Path: "photos/keep.jpg", Size: 500, ModTime: t1, ETag: "e1",
			ScanGen: 2,
		},
		{
			EndpointID: "ep-1", Path: "photos/change.jpg", Size: 650, ModTime: t2, ETag: "e2-v2",
			ScanGen: 2,
		},
	}
	if err := s.UpsertFileIndexBatch(ctx, batch2); err != nil {
		t.Fatalf("UpsertFileIndexBatch #2: %v", err)
	}

	keepAfter, err := s.GetIndexedFile(ctx, "ep-1", "photos/keep.jpg")
	if err != nil {
		t.Fatalf("GetIndexedFile keepAfter: %v", err)
	}
	if keepAfter.ScanGen != 2 || keepAfter.SHA256 != "sha-keep" || keepAfter.MD5 != "md5-keep" || keepAfter.NativeHash != "dbx-keep" {
		t.Errorf("expected preserved hashes on unchanged file, got %+v", keepAfter)
	}

	changeAfter, err := s.GetIndexedFile(ctx, "ep-1", "photos/change.jpg")
	if err != nil {
		t.Fatalf("GetIndexedFile changeAfter: %v", err)
	}
	if changeAfter.ScanGen != 2 || changeAfter.Size != 650 || changeAfter.SHA256 != "" || changeAfter.MD5 != "" {
		t.Errorf("expected invalidated hashes on changed file, got %+v", changeAfter)
	}

	// UpdateFileHashes: update MD5, then add SHA256 with same mtime/etag (MD5 preserved), then missing file.
	if err := s.UpdateFileHashes(ctx, "ep-1", "photos/change.jpg", "", "md5-new", t2, "e2-v2"); err != nil {
		t.Fatalf("UpdateFileHashes md5: %v", err)
	}
	if err := s.UpdateFileHashes(ctx, "ep-1", "photos/change.jpg", "sha-new", "", t2, "e2-v2"); err != nil {
		t.Fatalf("UpdateFileHashes sha256: %v", err)
	}
	hashed, err := s.GetIndexedFile(ctx, "ep-1", "photos/change.jpg")
	if err != nil {
		t.Fatalf("GetIndexedFile hashed: %v", err)
	}
	if hashed.SHA256 != "sha-new" || hashed.MD5 != "md5-new" || hashed.HashETag != "e2-v2" {
		t.Errorf("expected both sha256 and md5 set, got %+v", hashed)
	}
	if err := s.UpdateFileHashes(ctx, "ep-1", "missing.jpg", "x", "y", t2, ""); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("UpdateFileHashes missing = %v; want ErrNotFound", err)
	}

	// Prefix-scoped PruneStaleFiles: only photos/stale.jpg should be pruned; photos2/other.jpg and docs/note.txt remain!
	pruned, err := s.PruneStaleFiles(ctx, "ep-1", "photos/", 2)
	if err != nil {
		t.Fatalf("PruneStaleFiles photos: %v", err)
	}
	if pruned != 1 {
		t.Errorf("pruned count = %d; want 1", pruned)
	}
	if _, err := s.GetIndexedFile(ctx, "ep-1", "photos/stale.jpg"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("expected photos/stale.jpg pruned, got %v", err)
	}
	if _, err := s.GetIndexedFile(ctx, "ep-1", "photos2/other.jpg"); err != nil {
		t.Errorf("expected photos2/other.jpg untouched, got %v", err)
	}

	// ListIndexedFiles with and without prefix.
	photoFiles, err := s.ListIndexedFiles(ctx, "ep-1", "photos")
	if err != nil {
		t.Fatalf("ListIndexedFiles photos: %v", err)
	}
	if len(photoFiles) != 3 { // photos dir + keep.jpg + change.jpg
		t.Errorf("ListIndexedFiles photos len = %d; want 3 (%+v)", len(photoFiles), photoFiles)
	}
	allFiles, err := s.ListIndexedFiles(ctx, "ep-1", "")
	if err != nil {
		t.Fatalf("ListIndexedFiles all: %v", err)
	}
	if len(allFiles) != 5 {
		t.Errorf("ListIndexedFiles all len = %d; want 5", len(allFiles))
	}

	// CountIndexStats excludes dirs: keep(500) + change(650) + other(800) + note(100) = 2050 across 4 files.
	totalFiles, totalBytes, err := s.CountIndexStats(ctx)
	if err != nil {
		t.Fatalf("CountIndexStats: %v", err)
	}
	if totalFiles != 4 || totalBytes != 2050 {
		t.Errorf("CountIndexStats = (%d, %d); want (4, 2050)", totalFiles, totalBytes)
	}

	// Full endpoint prune for scan_gen < 2 removes photos2/other.jpg and docs/note.txt.
	prunedAll, err := s.PruneStaleFiles(ctx, "ep-1", "", 2)
	if err != nil || prunedAll != 2 {
		t.Errorf("PruneStaleFiles all = (%d, %v); want (2, nil)", prunedAll, err)
	}

	// DeleteIndexedFile + idempotent repeat.
	if err := s.DeleteIndexedFile(ctx, "ep-1", "photos/keep.jpg"); err != nil {
		t.Fatalf("DeleteIndexedFile: %v", err)
	}
	if err := s.DeleteIndexedFile(ctx, "ep-1", "photos/keep.jpg"); err != nil {
		t.Fatalf("DeleteIndexedFile idempotent: %v", err)
	}
	if _, err := s.GetIndexedFile(ctx, "ep-1", "photos/keep.jpg"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("expected deleted file ErrNotFound, got %v", err)
	}
}

func TestDuplicateQueries(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)

	seedEndpoint(t, s, "ep-local", "Local PC", domain.ProviderLocal)
	seedEndpoint(t, s, "ep-s3", "S3 Bucket", domain.ProviderS3)
	seedEndpoint(t, s, "ep-dbx", "Dropbox", domain.ProviderDropbox)

	now := time.Now().UTC().Truncate(time.Second)
	files := []domain.IndexedFile{
		// Exact SHA256 dup across local + s3, plus 3rd copy on dropbox with matching MD5 only (merged!).
		{EndpointID: "ep-local", Path: "archive/video.mp4", Size: 10000, ModTime: now, SHA256: "sha-vid", MD5: "md5-vid", ScanGen: 1},
		{EndpointID: "ep-s3", Path: "backups/video_copy.mp4", Size: 10000, ModTime: now, SHA256: "sha-vid", MD5: "md5-vid", ScanGen: 1},
		{EndpointID: "ep-dbx", Path: "media/video.mp4", Size: 10000, ModTime: now, MD5: "md5-vid", ScanGen: 1},

		// Exact MD5-only dup across s3 + dropbox.
		{EndpointID: "ep-s3", Path: "music/track.flac", Size: 4000, ModTime: now, MD5: "md5-track", ScanGen: 1},
		{EndpointID: "ep-dbx", Path: "audio/track.flac", Size: 4000, ModTime: now, MD5: "md5-track", ScanGen: 1},

		// Exact native hash dup (Dropbox content hash).
		{EndpointID: "ep-dbx", Path: "raw/a.bin", Size: 3000, ModTime: now, NativeHashAlgo: domain.HashDropbox, NativeHash: "dbx-hash-1", ScanGen: 1},
		{EndpointID: "ep-dbx", Path: "raw/b.bin", Size: 3000, ModTime: now, NativeHashAlgo: domain.HashDropbox, NativeHash: "dbx-hash-1", ScanGen: 1},

		// Probable dup: same case-insensitive name & size, unhashed.
		{EndpointID: "ep-local", Path: "docs/Report.PDF", Size: 2000, ModTime: now, ScanGen: 1},
		{EndpointID: "ep-s3", Path: "cloud/report.pdf", Size: 2000, ModTime: now, ScanGen: 1},

		// Same name & size, but DIFFERENT SHA256 -> NOT exact, NOT probable.
		{EndpointID: "ep-local", Path: "diff/data.bin", Size: 2500, ModTime: now, SHA256: "sha-diff-1", ScanGen: 1},
		{EndpointID: "ep-s3", Path: "diff/data.bin", Size: 2500, ModTime: now, SHA256: "sha-diff-2", ScanGen: 1},

		// Small files below minSize=1000, empty files, and directories -> ignored.
		{EndpointID: "ep-local", Path: "tiny/a.txt", Size: 50, ModTime: now, SHA256: "sha-tiny", ScanGen: 1},
		{EndpointID: "ep-s3", Path: "tiny/a.txt", Size: 50, ModTime: now, SHA256: "sha-tiny", ScanGen: 1},
		{EndpointID: "ep-local", Path: "empty/a.txt", Size: 0, ModTime: now, ScanGen: 1},
		{EndpointID: "ep-s3", Path: "empty/a.txt", Size: 0, ModTime: now, ScanGen: 1},
		{EndpointID: "ep-local", Path: "dir", IsDir: true, Size: 0, ModTime: now, ScanGen: 1},
	}
	if err := s.UpsertFileIndexBatch(ctx, files); err != nil {
		t.Fatalf("UpsertFileIndexBatch: %v", err)
	}

	// FindDuplicateSizeBuckets with minSize=1000.
	buckets, err := s.FindDuplicateSizeBuckets(ctx, nil, 1000)
	if err != nil {
		t.Fatalf("FindDuplicateSizeBuckets: %v", err)
	}
	wantBuckets := []int64{10000, 4000, 3000, 2500, 2000}
	if len(buckets) != len(wantBuckets) {
		t.Fatalf("buckets = %v; want %v", buckets, wantBuckets)
	}
	for i := range wantBuckets {
		if buckets[i] != wantBuckets[i] {
			t.Errorf("buckets[%d] = %d; want %d", i, buckets[i], wantBuckets[i])
		}
	}

	// ListFilesBySize filtered by endpoints.
	szFiles, err := s.ListFilesBySize(ctx, []string{"ep-local", "ep-s3"}, 10000)
	if err != nil {
		t.Fatalf("ListFilesBySize: %v", err)
	}
	if len(szFiles) != 2 {
		t.Errorf("ListFilesBySize len = %d; want 2", len(szFiles))
	}

	// FindExactDuplicateGroups across all endpoints.
	exact, err := s.FindExactDuplicateGroups(ctx, nil, 1000)
	if err != nil {
		t.Fatalf("FindExactDuplicateGroups: %v", err)
	}
	if len(exact) != 3 {
		t.Fatalf("exact groups count = %d; want 3 (%+v)", len(exact), exact)
	}

	// Group 0: video.mp4 (size 10000, 3 copies merged, wasted 20000, local recommended keep).
	g0 := exact[0]
	if g0.FileSize != 10000 || len(g0.Copies) != 3 || g0.WastedBytes != 20000 || g0.HashAlgo != domain.HashSHA256 {
		t.Errorf("unexpected top exact group: %+v", g0)
	}
	keepLocal := false
	keepCount := 0
	for _, c := range g0.Copies {
		if c.RecommendedKeep {
			keepCount++
			if c.ProviderKind == domain.ProviderLocal && c.EndpointName == "Local PC" {
				keepLocal = true
			}
		}
	}
	if keepCount != 1 || !keepLocal {
		t.Errorf("expected exactly 1 recommended keep on Local PC, got count=%d keepLocal=%v copies=%+v", keepCount, keepLocal, g0.Copies)
	}

	// Group 1: track.flac (size 4000, MD5).
	if exact[1].FileSize != 4000 || exact[1].HashAlgo != domain.HashMD5 || exact[1].WastedBytes != 4000 {
		t.Errorf("unexpected MD5 group: %+v", exact[1])
	}
	// Group 2: dropbox native hash (size 3000).
	if exact[2].FileSize != 3000 || exact[2].HashAlgo != domain.HashDropbox || exact[2].WastedBytes != 3000 {
		t.Errorf("unexpected native hash group: %+v", exact[2])
	}

	// Endpoint-filtered exact query (only ep-local & ep-s3 -> 1 group with 2 copies).
	exactFiltered, err := s.FindExactDuplicateGroups(ctx, []string{"ep-local", "ep-s3"}, 1000)
	if err != nil {
		t.Fatalf("FindExactDuplicateGroups filtered: %v", err)
	}
	if len(exactFiltered) != 1 || len(exactFiltered[0].Copies) != 2 {
		t.Errorf("unexpected filtered exact groups: %+v", exactFiltered)
	}

	// FindProbableDuplicateGroups: only report.pdf (size 2000); diff/data.bin and exact video.mp4 excluded!
	probable, err := s.FindProbableDuplicateGroups(ctx, nil, 1000)
	if err != nil {
		t.Fatalf("FindProbableDuplicateGroups: %v", err)
	}
	if len(probable) != 1 {
		t.Fatalf("probable groups count = %d; want 1 (%+v)", len(probable), probable)
	}
	if probable[0].MatchType != domain.DupProbableNameSize || probable[0].FileSize != 2000 || probable[0].WastedBytes != 2000 || len(probable[0].Copies) != 2 {
		t.Errorf("unexpected probable group: %+v", probable[0])
	}

	// Filtered probable query on single endpoint returns 0 groups.
	probableSingle, err := s.FindProbableDuplicateGroups(ctx, []string{"ep-local"}, 1000)
	if err != nil || len(probableSingle) != 0 {
		t.Errorf("probable single endpoint = (%v, %v); want empty", probableSingle, err)
	}
}

func TestJobsRunsAndItemsCRUD(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)

	if err := s.SaveJob(ctx, domain.SyncJob{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("SaveJob empty id = %v; want ErrInvalidInput", err)
	}
	if _, err := s.GetJob(ctx, "missing"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("GetJob missing = %v; want ErrNotFound", err)
	}

	job := domain.SyncJob{
		ID:                 "job-1",
		Name:               "3-2-1 Nightly",
		Type:               domain.JobFanoutReplicate,
		Source:             domain.EndpointRef{EndpointID: "ep-local", Prefix: "photos"},
		Targets:            []domain.EndpointRef{{EndpointID: "ep-s3", Prefix: "bkp/photos"}, {EndpointID: "ep-nas", Prefix: "photos"}},
		SyncMode:           domain.SyncMirrorUp,
		ConflictPolicy:     domain.ConflictLocalWins,
		IgnoreRules:        []string{".DS_Store"},
		VerifySHA256:       true,
		PreserveDeletes:    true,
		ScheduleCron:       "0 2 * * *",
		BandwidthLimitKBps: 10240,
		Concurrency:        4,
		Enabled:            true,
	}
	if err := s.SaveJob(ctx, job); err != nil {
		t.Fatalf("SaveJob: %v", err)
	}

	gotJob, err := s.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatalf("GetJob: %v", err)
	}
	if gotJob.Name != job.Name || gotJob.Type != domain.JobFanoutReplicate || len(gotJob.Targets) != 2 || !gotJob.VerifySHA256 || !gotJob.PreserveDeletes {
		t.Errorf("unexpected job: %+v", gotJob)
	}

	job.Name = "3-2-1 Updated"
	if err := s.SaveJob(ctx, job); err != nil {
		t.Fatalf("SaveJob update: %v", err)
	}
	jobs, err := s.ListJobs(ctx)
	if err != nil || len(jobs) != 1 || jobs[0].Name != "3-2-1 Updated" {
		t.Fatalf("ListJobs = (%+v, %v)", jobs, err)
	}

	// Runs CRUD.
	if err := s.CreateRun(ctx, domain.JobRun{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("CreateRun empty id = %v; want ErrInvalidInput", err)
	}
	if _, err := s.GetRun(ctx, "missing"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("GetRun missing = %v; want ErrNotFound", err)
	}
	if err := s.UpdateRun(ctx, domain.JobRun{ID: "missing"}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("UpdateRun missing = %v; want ErrNotFound", err)
	}

	t0 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	r1 := domain.JobRun{
		ID: "run-1", JobID: job.ID, TaskType: "fanout_replicate", Status: "running",
		TriggerSource: "manual", DryRun: false, FilesTotal: 10, BytesTotal: 1000, StartedAt: t0,
	}
	r2 := domain.JobRun{
		ID: "run-2", JobID: job.ID, TaskType: "fanout_replicate", Status: "completed",
		TriggerSource: "schedule", DryRun: true, StartedAt: t0.Add(time.Minute), FinishedAt: t0.Add(2 * time.Minute),
	}
	r3 := domain.JobRun{
		ID: "run-3", JobID: "", TaskType: "index_scan", Status: "completed",
		TriggerSource: "manual", StartedAt: t0.Add(3 * time.Minute),
	}
	for _, r := range []domain.JobRun{r1, r2, r3} {
		if err := s.CreateRun(ctx, r); err != nil {
			t.Fatalf("CreateRun %s: %v", r.ID, err)
		}
	}

	r1.Status = "completed"
	r1.FilesDone = 10
	r1.BytesDone = 1000
	r1.SummaryJSON = `{"uploads":10}`
	r1.FinishedAt = t0.Add(30 * time.Second)
	if err := s.UpdateRun(ctx, r1); err != nil {
		t.Fatalf("UpdateRun: %v", err)
	}
	gotRun, err := s.GetRun(ctx, "run-1")
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if gotRun.Status != "completed" || gotRun.FilesDone != 10 || gotRun.SummaryJSON != `{"uploads":10}` {
		t.Errorf("unexpected run: %+v", gotRun)
	}

	// ListRuns newest-first with filter and limit.
	allRuns, err := s.ListRuns(ctx, "", 0)
	if err != nil || len(allRuns) != 3 || allRuns[0].ID != "run-3" {
		t.Fatalf("ListRuns all = (%+v, %v)", allRuns, err)
	}
	jobRuns, err := s.ListRuns(ctx, job.ID, 1)
	if err != nil || len(jobRuns) != 1 || jobRuns[0].ID != "run-2" {
		t.Fatalf("ListRuns filtered+limit = (%+v, %v)", jobRuns, err)
	}

	// Run items.
	if err := s.AddRunItem(ctx, domain.JobRunItem{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("AddRunItem empty run_id = %v; want ErrInvalidInput", err)
	}
	if err := s.AddRunItem(ctx, domain.JobRunItem{
		RunID: "run-1", RelPath: "a.jpg", Action: "upload", TargetEndpointID: "ep-s3", Status: "ok", Bytes: 500, SHA256: "abc",
	}); err != nil {
		t.Fatalf("AddRunItem ok: %v", err)
	}
	if err := s.AddRunItem(ctx, domain.JobRunItem{
		RunID: "run-1", RelPath: "b.jpg", Action: "upload", TargetEndpointID: "ep-nas", Status: "error", ErrorText: "timeout",
	}); err != nil {
		t.Fatalf("AddRunItem err: %v", err)
	}

	itemsAll, err := s.ListRunItems(ctx, "run-1", "")
	if err != nil || len(itemsAll) != 2 {
		t.Fatalf("ListRunItems all = (%+v, %v)", itemsAll, err)
	}
	itemsErr, err := s.ListRunItems(ctx, "run-1", "error")
	if err != nil || len(itemsErr) != 1 || itemsErr[0].RelPath != "b.jpg" {
		t.Fatalf("ListRunItems error = (%+v, %v)", itemsErr, err)
	}

	// DeleteJob.
	if err := s.DeleteJob(ctx, job.ID); err != nil {
		t.Fatalf("DeleteJob: %v", err)
	}
	if err := s.DeleteJob(ctx, job.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("DeleteJob second call = %v; want ErrNotFound", err)
	}
}

func TestSyncStateCRUD(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)

	if err := s.UpsertSyncState(ctx, domain.SyncStateEntry{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("UpsertSyncState invalid = %v; want ErrInvalidInput", err)
	}

	t1 := time.Date(2026, 7, 1, 8, 0, 0, 0, time.UTC)
	e1 := domain.SyncStateEntry{
		PairKey:        "pf-1->ep-1",
		RelPath:        "notes/todo.md",
		LocalSize:      120,
		LocalModTime:   t1,
		LocalSHA256:    "sha-local",
		RemoteSize:     120,
		RemoteModTime:  t1.Add(time.Second),
		RemoteETag:     "etag-1",
		RemoteNativeID: "nid-1",
		RemoteSHA256:   "sha-local",
		RemoteMD5:      "md5-1",
		LastSyncedAt:   t1,
	}
	if err := s.UpsertSyncState(ctx, e1); err != nil {
		t.Fatalf("UpsertSyncState #1: %v", err)
	}
	if err := s.UpsertSyncState(ctx, domain.SyncStateEntry{
		PairKey: "other-pair", RelPath: "x.txt", LocalSize: 10,
	}); err != nil {
		t.Fatalf("UpsertSyncState other pair: %v", err)
	}

	// Update existing entry.
	e1.LocalSize = 150
	e1.RemoteETag = "etag-2"
	if err := s.UpsertSyncState(ctx, e1); err != nil {
		t.Fatalf("UpsertSyncState update: %v", err)
	}

	state, err := s.ListSyncState(ctx, "pf-1->ep-1")
	if err != nil {
		t.Fatalf("ListSyncState: %v", err)
	}
	if len(state) != 1 {
		t.Fatalf("ListSyncState len = %d; want 1", len(state))
	}
	got := state["notes/todo.md"]
	if got.LocalSize != 150 || got.RemoteETag != "etag-2" || got.RemoteMD5 != "md5-1" || !got.LocalModTime.Equal(t1) {
		t.Errorf("unexpected sync_state entry: %+v", got)
	}

	if err := s.DeleteSyncState(ctx, "pf-1->ep-1", "notes/todo.md"); err != nil {
		t.Fatalf("DeleteSyncState: %v", err)
	}
	if err := s.DeleteSyncState(ctx, "pf-1->ep-1", "notes/todo.md"); err != nil {
		t.Fatalf("DeleteSyncState idempotent: %v", err)
	}
	stateAfter, err := s.ListSyncState(ctx, "pf-1->ep-1")
	if err != nil || len(stateAfter) != 0 {
		t.Errorf("expected empty sync_state after delete, got %+v err=%v", stateAfter, err)
	}
}

func TestActionPlansSingleUseAndExpiry(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)

	if err := s.CreateActionPlan(ctx, ActionPlanRecord{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("CreateActionPlan invalid = %v; want ErrInvalidInput", err)
	}
	if _, err := s.GetActionPlan(ctx, "missing"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("GetActionPlan missing = %v; want ErrNotFound", err)
	}

	baseNow := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	rec := ActionPlanRecord{
		ID:                 "plan-1",
		Kind:               "dedup_delete",
		PlanHash:           "hash-abc",
		PayloadJSON:        `{"delete_ids":[1,2]}`,
		DeleteCount:        2,
		AllowZeroRemaining: false,
		ExpiresAt:          baseNow.Add(5 * time.Minute),
		CreatedAt:          baseNow,
	}
	if err := s.CreateActionPlan(ctx, rec); err != nil {
		t.Fatalf("CreateActionPlan: %v", err)
	}

	loaded, err := s.GetActionPlan(ctx, rec.ID)
	if err != nil {
		t.Fatalf("GetActionPlan: %v", err)
	}
	if loaded.PlanHash != rec.PlanHash || loaded.DeleteCount != 2 || loaded.Consumed {
		t.Errorf("unexpected loaded plan: %+v", loaded)
	}

	// Wrong hash fails without consuming.
	if _, err := s.ConsumeActionPlan(ctx, rec.ID, "wrong-hash", baseNow.Add(time.Minute)); !errors.Is(err, domain.ErrConfirmTokenInvalid) {
		t.Errorf("wrong hash consume = %v; want ErrConfirmTokenInvalid", err)
	}

	// Expired fails without consuming.
	if _, err := s.ConsumeActionPlan(ctx, rec.ID, rec.PlanHash, baseNow.Add(5*time.Minute)); !errors.Is(err, domain.ErrConfirmTokenInvalid) {
		t.Errorf("expired consume = %v; want ErrConfirmTokenInvalid", err)
	}

	// Unknown ID fails.
	if _, err := s.ConsumeActionPlan(ctx, "unknown", rec.PlanHash, baseNow.Add(time.Minute)); !errors.Is(err, domain.ErrConfirmTokenInvalid) {
		t.Errorf("unknown id consume = %v; want ErrConfirmTokenInvalid", err)
	}

	// Valid consume succeeds.
	consumed, err := s.ConsumeActionPlan(ctx, rec.ID, rec.PlanHash, baseNow.Add(time.Minute))
	if err != nil {
		t.Fatalf("valid ConsumeActionPlan: %v", err)
	}
	if !consumed.Consumed || consumed.PayloadJSON != rec.PayloadJSON {
		t.Errorf("unexpected consumed plan: %+v", consumed)
	}

	// Replay MUST fail with ErrConfirmTokenInvalid.
	if _, err := s.ConsumeActionPlan(ctx, rec.ID, rec.PlanHash, baseNow.Add(time.Minute)); !errors.Is(err, domain.ErrConfirmTokenInvalid) {
		t.Errorf("second ConsumeActionPlan = %v; want ErrConfirmTokenInvalid", err)
	}

	// Concurrent atomic single-use race test: 16 callers race to consume one plan.
	racePlan := ActionPlanRecord{
		ID:          "plan-race",
		Kind:        "dedup_delete",
		PlanHash:    "hash-race",
		PayloadJSON: `{"delete_ids":[9]}`,
		DeleteCount: 1,
		ExpiresAt:   time.Now().UTC().Add(10 * time.Minute),
	}
	if err := s.CreateActionPlan(ctx, racePlan); err != nil {
		t.Fatalf("CreateActionPlan race: %v", err)
	}

	const racers = 16
	var (
		wg        sync.WaitGroup
		succeeded atomic.Int32
		rejected  atomic.Int32
	)
	start := make(chan struct{})
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := s.ConsumeActionPlan(ctx, racePlan.ID, racePlan.PlanHash, time.Time{})
			switch {
			case err == nil:
				succeeded.Add(1)
			case errors.Is(err, domain.ErrConfirmTokenInvalid):
				rejected.Add(1)
			default:
				t.Errorf("unexpected race error: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()

	if succeeded.Load() != 1 || rejected.Load() != racers-1 {
		t.Errorf("race result: succeeded=%d rejected=%d; want 1 and %d", succeeded.Load(), rejected.Load(), racers-1)
	}
}

func TestSecurityStoreCRUD(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)

	if err := s.SaveNetGuardRule(ctx, domain.NetGuardRule{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("SaveNetGuardRule invalid = %v; want ErrInvalidInput", err)
	}
	if err := s.ReplaceEndpointNetGuardRules(ctx, "", nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("ReplaceEndpointNetGuardRules empty ep = %v; want ErrInvalidInput", err)
	}

	// Global rule + endpoint-scoped rules.
	if err := s.SaveNetGuardRule(ctx, domain.NetGuardRule{
		ID: "r-global", HostPattern: "webdav.yandex.ru", Ports: []int{443}, Enabled: true, Reason: "manual",
	}); err != nil {
		t.Fatalf("SaveNetGuardRule global: %v", err)
	}
	if err := s.SaveNetGuardRule(ctx, domain.NetGuardRule{
		ID: "r-ep1-old", EndpointID: "ep-1", HostPattern: "192.168.1.50", Ports: []int{22}, AllowLANIP: true, Enabled: true,
	}); err != nil {
		t.Fatalf("SaveNetGuardRule ep1 old: %v", err)
	}

	// Replace endpoint rules for ep-1 -> removes r-ep1-old, inserts new ones, keeps r-global!
	err := s.ReplaceEndpointNetGuardRules(ctx, "ep-1", []domain.NetGuardRule{
		{ID: "r-ep1-new1", HostPattern: "192.168.1.60", Ports: []int{22, 2222}, AllowLANIP: true, Enabled: true},
		{ID: "r-ep1-new2", HostPattern: "nas.local", Ports: []int{443}, AllowLANIP: true, Enabled: true},
	})
	if err != nil {
		t.Fatalf("ReplaceEndpointNetGuardRules: %v", err)
	}

	rules, err := s.ListNetGuardRules(ctx)
	if err != nil {
		t.Fatalf("ListNetGuardRules: %v", err)
	}
	if len(rules) != 3 {
		t.Fatalf("ListNetGuardRules len = %d; want 3 (%+v)", len(rules), rules)
	}

	if err := s.DeleteNetGuardRule(ctx, "r-ep1-new2"); err != nil {
		t.Fatalf("DeleteNetGuardRule: %v", err)
	}
	if err := s.DeleteNetGuardRule(ctx, "r-ep1-new2"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("DeleteNetGuardRule second call = %v; want ErrNotFound", err)
	}

	// Settings.
	if _, err := s.GetSetting(ctx, "missing"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("GetSetting missing = %v; want ErrNotFound", err)
	}
	if err := s.SetSetting(ctx, "", "x"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("SetSetting empty key = %v; want ErrInvalidInput", err)
	}
	if err := s.SetSetting(ctx, "lang", "ru"); err != nil {
		t.Fatalf("SetSetting insert: %v", err)
	}
	if err := s.SetSetting(ctx, "lang", "en"); err != nil {
		t.Fatalf("SetSetting upsert: %v", err)
	}
	val, err := s.GetSetting(ctx, "lang")
	if err != nil || val != "en" {
		t.Errorf("GetSetting = (%q, %v); want (\"en\", nil)", val, err)
	}

	// Audit log.
	if err := s.AppendAuditLog(ctx, "", "x", "{}"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("AppendAuditLog invalid = %v; want ErrInvalidInput", err)
	}
	if err := s.AppendAuditLog(ctx, "dedup", "delete_executed", ""); err != nil {
		t.Fatalf("AppendAuditLog: %v", err)
	}
	var auditCount int
	var detail string
	if err := s.readDB.QueryRowContext(ctx, `SELECT COUNT(*), MAX(detail_json) FROM audit_log WHERE category = 'dedup'`).Scan(&auditCount, &detail); err != nil {
		t.Fatalf("verify audit_log: %v", err)
	}
	if auditCount != 1 || detail != "{}" {
		t.Errorf("audit_log = (%d, %q); want (1, \"{}\")", auditCount, detail)
	}
}

func TestConcurrentReadWriteStress(t *testing.T) {
	ctx := context.Background()
	s, _ := openTestStore(t)

	seedEndpoint(t, s, "ep-a", "Local", domain.ProviderLocal)
	seedEndpoint(t, s, "ep-b", "Cloud", domain.ProviderS3)

	const (
		writers    = 4
		readers    = 6
		iterations = 25
	)

	var wg sync.WaitGroup
	errCh := make(chan error, (writers+readers)*iterations)

	// Writers performing batched upserts, sync_state writes, settings updates, and audit appends.
	for w := 0; w < writers; w++ {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				epID := "ep-a"
				if (w+i)%2 == 1 {
					epID = "ep-b"
				}
				batch := []domain.IndexedFile{
					{
						EndpointID: epID,
						Path:       fmt.Sprintf("w%d/file_%d.bin", w, i),
						Size:       int64(1024 + (i%5)*100),
						ModTime:    time.Now().UTC(),
						SHA256:     fmt.Sprintf("sha-%d", i%5),
						ScanGen:    int64(i + 1),
					},
				}
				if err := s.UpsertFileIndexBatch(ctx, batch); err != nil {
					errCh <- fmt.Errorf("writer %d upsert %d: %w", w, i, err)
					return
				}
				if err := s.UpsertSyncState(ctx, domain.SyncStateEntry{
					PairKey:    fmt.Sprintf("pair-%d", w),
					RelPath:    fmt.Sprintf("f_%d.bin", i),
					LocalSize:  int64(i),
					RemoteSize: int64(i),
				}); err != nil {
					errCh <- fmt.Errorf("writer %d sync_state %d: %w", w, i, err)
					return
				}
				if err := s.SetSetting(ctx, fmt.Sprintf("stress_w%d", w), fmt.Sprintf("%d", i)); err != nil {
					errCh <- fmt.Errorf("writer %d setting %d: %w", w, i, err)
					return
				}
			}
		}()
	}

	// Readers hammering readDB concurrently while writers write via writeDB.
	for r := 0; r < readers; r++ {
		r := r
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				if _, _, err := s.CountIndexStats(ctx); err != nil {
					errCh <- fmt.Errorf("reader %d stats %d: %w", r, i, err)
					return
				}
				if _, err := s.FindExactDuplicateGroups(ctx, nil, 100); err != nil {
					errCh <- fmt.Errorf("reader %d exact dups %d: %w", r, i, err)
					return
				}
				if _, err := s.ListEndpoints(ctx); err != nil {
					errCh <- fmt.Errorf("reader %d list endpoints %d: %w", r, i, err)
					return
				}
				if _, err := s.ListSyncState(ctx, fmt.Sprintf("pair-%d", r%writers)); err != nil {
					errCh <- fmt.Errorf("reader %d sync_state %d: %w", r, i, err)
					return
				}
			}
		}()
	}

	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Errorf("concurrent stress failure: %v", err)
	}

	totalFiles, _, err := s.CountIndexStats(ctx)
	if err != nil {
		t.Fatalf("final CountIndexStats: %v", err)
	}
	if totalFiles != writers*iterations {
		t.Errorf("final indexed file count = %d; want %d", totalFiles, writers*iterations)
	}
}
