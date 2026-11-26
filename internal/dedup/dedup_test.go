package dedup

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/events"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/providertest"
	"github.com/PXSYS13/clouddock/internal/store"
)

type testSigner struct {
	key    []byte
	locked bool
}

func newTestSigner() *testSigner {
	return &testSigner{key: []byte("clouddock-test-hmac-plan-signing-key-32b")}
}

func (s *testSigner) SignPlan(payload []byte) string {
	if s.locked {
		return ""
	}
	mac := hmac.New(sha256.New, s.key)
	_, _ = mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *testSigner) VerifyPlan(payload []byte, sigHex string) bool {
	if s.locked || sigHex == "" {
		return false
	}
	got, err := hex.DecodeString(sigHex)
	if err != nil || len(got) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, s.key)
	_, _ = mac.Write(payload)
	return subtle.ConstantTimeCompare(mac.Sum(nil), got) == 1
}

func openTestEnv(t *testing.T) (*store.Store, string, *testSigner, *events.Bus, *Engine) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "dedup.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	signer := newTestSigner()
	bus := events.NewBus(64)
	return st, dbPath, signer, bus, New(st, signer, bus)
}

func seedEndpoint(t *testing.T, st *store.Store, id, name string, kind domain.ProviderKind) {
	t.Helper()
	if err := st.SaveEndpoint(context.Background(), domain.Endpoint{
		ID:     id,
		Name:   name,
		Kind:   kind,
		Status: "ok",
	}, nil); err != nil {
		t.Fatalf("SaveEndpoint %s: %v", id, err)
	}
}

func putAndIndex(
	t *testing.T,
	st *store.Store,
	prov *providertest.MemoryProvider,
	endpointID, relPath string,
	content []byte,
	modTime time.Time,
	withHashes bool,
) domain.IndexedFile {
	t.Helper()
	ctx := context.Background()
	entry, err := prov.Put(ctx, relPath, bytes.NewReader(content), int64(len(content)), provider.PutOptions{
		ModTime:   modTime,
		Overwrite: true,
	})
	if err != nil {
		t.Fatalf("put %s:%s: %v", endpointID, relPath, err)
	}
	f := domain.IndexedFile{
		EndpointID: endpointID,
		Path:       entry.Path,
		Name:       entry.Name,
		IsDir:      false,
		Size:       entry.Size,
		ModTime:    entry.ModTime,
		ETag:       entry.ETag,
		ScanGen:    1,
	}
	if withHashes {
		f.SHA256 = entry.Hashes.SHA256
		f.MD5 = entry.Hashes.MD5
		f.NativeHashAlgo = entry.Hashes.NativeAlgo
		f.NativeHash = entry.Hashes.NativeHash
	}
	if err := st.UpsertFileIndexBatch(ctx, []domain.IndexedFile{f}); err != nil {
		t.Fatalf("UpsertFileIndexBatch %s:%s: %v", endpointID, relPath, err)
	}
	return f
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func md5Hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func countAuditRows(t *testing.T, dbPath, category, action string) int {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = db.Close() }()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE category = ? AND action = ?`, category, action).Scan(&n); err != nil {
		t.Fatalf("query audit_log: %v", err)
	}
	return n
}

func TestCompareThreeWay(t *testing.T) {
	ctx := context.Background()
	st, _, _, _, eng := openTestEnv(t)

	seedEndpoint(t, st, "ep1", "Local", domain.ProviderLocal)
	seedEndpoint(t, st, "ep2", "S3", domain.ProviderS3)
	seedEndpoint(t, st, "ep3", "YaDisk", domain.ProviderYaDisk)

	t0 := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	batch := []domain.IndexedFile{
		// Root prefix directories (must be stripped and excluded from diff items).
		{EndpointID: "ep1", Path: "left", IsDir: true, ModTime: t0},
		{EndpointID: "ep2", Path: "mid", IsDir: true, ModTime: t0},

		// 1. Identical by SHA-256.
		{EndpointID: "ep1", Path: "left/same.txt", Size: 5, ModTime: t0, SHA256: sha256Hex("hello")},
		{EndpointID: "ep2", Path: "mid/same.txt", Size: 5, ModTime: t0.Add(time.Hour), SHA256: sha256Hex("hello")},
		{EndpointID: "ep3", Path: "same.txt", Size: 5, ModTime: t0.Add(2 * time.Hour), SHA256: sha256Hex("hello")},

		// 2. Identical by mtime within 2s (no hashes).
		{EndpointID: "ep1", Path: "left/nohash_same.txt", Size: 10, ModTime: t0},
		{EndpointID: "ep2", Path: "mid/nohash_same.txt", Size: 10, ModTime: t0.Add(time.Second)},
		{EndpointID: "ep3", Path: "nohash_same.txt", Size: 10, ModTime: t0.Add(1500 * time.Millisecond)},

		// 3. Identical by MD5.
		{EndpointID: "ep1", Path: "left/md5_same.txt", Size: 4, ModTime: t0, MD5: md5Hex("test")},
		{EndpointID: "ep2", Path: "mid/md5_same.txt", Size: 4, ModTime: t0, MD5: md5Hex("test")},
		{EndpointID: "ep3", Path: "md5_same.txt", Size: 4, ModTime: t0, MD5: md5Hex("test")},

		// 4. Modified (2 distinct versions across 3 sides).
		{EndpointID: "ep1", Path: "left/mod.txt", Size: 4, ModTime: t0, SHA256: sha256Hex("v111")},
		{EndpointID: "ep2", Path: "mid/mod.txt", Size: 4, ModTime: t0, SHA256: sha256Hex("v111")},
		{EndpointID: "ep3", Path: "mod.txt", Size: 5, ModTime: t0.Add(time.Minute), SHA256: sha256Hex("v2222")},

		// 5. Conflict (3 distinct versions across 3 sides).
		{EndpointID: "ep1", Path: "left/conflict.txt", Size: 2, ModTime: t0, SHA256: sha256Hex("v1")},
		{EndpointID: "ep2", Path: "mid/conflict.txt", Size: 2, ModTime: t0, SHA256: sha256Hex("v2")},
		{EndpointID: "ep3", Path: "conflict.txt", Size: 2, ModTime: t0, SHA256: sha256Hex("v3")},

		// 6. Missing on one side.
		{EndpointID: "ep1", Path: "left/only_two.txt", Size: 7, ModTime: t0, SHA256: sha256Hex("partial")},
		{EndpointID: "ep2", Path: "mid/only_two.txt", Size: 7, ModTime: t0, SHA256: sha256Hex("partial")},

		// 7. Type mismatch (file vs dir).
		{EndpointID: "ep1", Path: "left/item_x", IsDir: false, Size: 12, ModTime: t0},
		{EndpointID: "ep2", Path: "mid/item_x", IsDir: true, ModTime: t0},
		{EndpointID: "ep3", Path: "item_x", IsDir: false, Size: 12, ModTime: t0},

		// 8. Identical directory on all 3 sides.
		{EndpointID: "ep1", Path: "left/shared_dir", IsDir: true, ModTime: t0},
		{EndpointID: "ep2", Path: "mid/shared_dir", IsDir: true, ModTime: t0},
		{EndpointID: "ep3", Path: "shared_dir", IsDir: true, ModTime: t0},
	}
	if err := st.UpsertFileIndexBatch(ctx, batch); err != nil {
		t.Fatalf("UpsertFileIndexBatch: %v", err)
	}

	res, err := eng.Compare(ctx, []CompareSide{
		{SideID: "s1", EndpointID: "ep1", Prefix: "left"},
		{SideID: "s2", EndpointID: "ep2", Prefix: "mid"},
		{SideID: "s3", EndpointID: "ep3", Prefix: ""},
	})
	if err != nil {
		t.Fatalf("Compare failed: %v", err)
	}

	gotByPath := make(map[string]domain.DiffItem, len(res.Items))
	for _, it := range res.Items {
		gotByPath[it.RelPath] = it
	}

	if gotByPath["same.txt"].Status != domain.DiffIdentical || !gotByPath["same.txt"].HashVerified {
		t.Errorf("same.txt = %+v, want identical + hash_verified", gotByPath["same.txt"])
	}
	if gotByPath["nohash_same.txt"].Status != domain.DiffIdentical || gotByPath["nohash_same.txt"].HashVerified {
		t.Errorf("nohash_same.txt = %+v, want identical + !hash_verified", gotByPath["nohash_same.txt"])
	}
	if gotByPath["md5_same.txt"].Status != domain.DiffIdentical || !gotByPath["md5_same.txt"].HashVerified {
		t.Errorf("md5_same.txt = %+v, want identical + hash_verified", gotByPath["md5_same.txt"])
	}
	if gotByPath["shared_dir"].Status != domain.DiffIdentical || !gotByPath["shared_dir"].IsDir {
		t.Errorf("shared_dir = %+v, want identical dir", gotByPath["shared_dir"])
	}
	if gotByPath["mod.txt"].Status != domain.DiffModified {
		t.Errorf("mod.txt status = %q, want modified", gotByPath["mod.txt"].Status)
	}
	if gotByPath["conflict.txt"].Status != domain.DiffConflict {
		t.Errorf("conflict.txt status = %q, want conflict", gotByPath["conflict.txt"].Status)
	}
	if gotByPath["only_two.txt"].Status != domain.DiffMissingSome || gotByPath["only_two.txt"].Sides["s3"].Exists {
		t.Errorf("only_two.txt = %+v, want missing_some with s3.Exists=false", gotByPath["only_two.txt"])
	}
	if gotByPath["item_x"].Status != domain.DiffTypeMismatch {
		t.Errorf("item_x status = %q, want type_mismatch", gotByPath["item_x"].Status)
	}

	wantSummary := CompareSummary{
		Total:        8,
		Identical:    4,
		Modified:     1,
		MissingSome:  1,
		Conflict:     1,
		TypeMismatch: 1,
	}
	if res.Summary != wantSummary {
		t.Fatalf("Summary = %+v, want %+v", res.Summary, wantSummary)
	}

	// Validation checks.
	if _, err := eng.Compare(ctx, []CompareSide{{EndpointID: "ep1"}}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("1-side Compare = %v, want ErrInvalidInput", err)
	}
	if _, err := eng.Compare(ctx, []CompareSide{
		{SideID: "dup", EndpointID: "ep1"},
		{SideID: "dup", EndpointID: "ep2"},
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("duplicate side_id = %v, want ErrInvalidInput", err)
	}
}

func TestApplyDiffActionsCopyAndDelete(t *testing.T) {
	ctx := context.Background()
	st, _, _, _, eng := openTestEnv(t)

	seedEndpoint(t, st, "ep1", "Local", domain.ProviderLocal)
	seedEndpoint(t, st, "ep2", "S3", domain.ProviderS3)
	seedEndpoint(t, st, "ep3", "YaDisk", domain.ProviderYaDisk)

	p1 := providertest.NewMemoryProvider("ep1", domain.ProviderLocal)
	p2 := providertest.NewMemoryProvider("ep2", domain.ProviderS3)
	p3 := providertest.NewMemoryProvider("ep3", domain.ProviderYaDisk)

	now := time.Now().UTC()
	putAndIndex(t, st, p1, "ep1", "docs/readme.md", []byte("cherry-picked-content"), now, true)
	putAndIndex(t, st, p2, "ep2", "stale/old.txt", []byte("delete-me"), now, true)

	providers := map[string]provider.StorageProvider{"ep1": p1, "ep2": p2, "ep3": p3}
	resolve := func(_ context.Context, id string) (provider.StorageProvider, error) {
		p, ok := providers[id]
		if !ok {
			return nil, domain.ErrNotFound
		}
		return p, nil
	}

	applied, errs := eng.ApplyDiffActions(ctx, []DiffApplyAction{
		{Action: "copy", SrcEndpointID: "ep1", SrcPath: "docs/readme.md", DstEndpointID: "ep3", DstPath: "synced/readme.md"},
		{Action: "delete", DstEndpointID: "ep2", DstPath: "stale/old.txt"},
		{Action: "unknown_op", DstEndpointID: "ep2", DstPath: "stale/old.txt"},
	}, resolve)

	if applied != 2 {
		t.Fatalf("applied = %d, want 2 (errs=%v)", applied, errs)
	}
	if len(errs) != 1 {
		t.Fatalf("len(errs) = %d, want 1 (%v)", len(errs), errs)
	}

	// Verify copied file exists on ep3 and is indexed.
	rc, _, err := p3.Open(ctx, "synced/readme.md", 0)
	if err != nil {
		t.Fatalf("ep3 open copied file: %v", err)
	}
	gotBytes, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(gotBytes) != "cherry-picked-content" {
		t.Fatalf("copied content = %q", gotBytes)
	}
	if _, err := st.GetIndexedFile(ctx, "ep3", "synced/readme.md"); err != nil {
		t.Fatalf("copied file not indexed: %v", err)
	}

	// Verify deleted file removed from ep2 and file_index.
	if _, err := p2.Stat(ctx, "stale/old.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("deleted file still exists on ep2: err=%v", err)
	}
	if _, err := st.GetIndexedFile(ctx, "ep2", "stale/old.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("deleted file still in file_index: err=%v", err)
	}
}

func TestScanLazyHashAcrossTwoProviders(t *testing.T) {
	ctx := context.Background()
	st, _, _, _, eng := openTestEnv(t)

	seedEndpoint(t, st, "ep1", "Cloud A", domain.ProviderS3)
	seedEndpoint(t, st, "ep2", "Cloud B", domain.ProviderYaDisk)

	p1 := providertest.NewMemoryProvider("ep1", domain.ProviderS3)
	p2 := providertest.NewMemoryProvider("ep2", domain.ProviderYaDisk)
	now := time.Now().UTC()

	// Same size, identical content, indexed WITHOUT hashes (must be lazy-hashed and grouped).
	putAndIndex(t, st, p1, "ep1", "a/report.pdf", []byte("identical-bytes-0001"), now, false)
	putAndIndex(t, st, p2, "ep2", "b/report_copy.pdf", []byte("identical-bytes-0001"), now, false)

	// Same size (20 bytes), DIFFERENT content, indexed WITHOUT hashes (lazy-hashed, NOT grouped).
	putAndIndex(t, st, p1, "ep1", "c/diff_one.bin", []byte("different-bytes-AAAA"), now, false)
	putAndIndex(t, st, p2, "ep2", "d/diff_two.bin", []byte("different-bytes-BBBB"), now, false)

	// Unique size (must NOT be opened by lazy hash).
	putAndIndex(t, st, p1, "ep1", "unique.txt", []byte("unique-length"), now, false)

	// Probable duplicate (same name & size, unhashed before lazy hash).
	putAndIndex(t, st, p1, "ep1", "notes.txt", []byte("same-name-size-123"), now, false)
	putAndIndex(t, st, p2, "ep2", "backup/notes.txt", []byte("same-name-size-123"), now, false)

	p1.OpenCalls.Store(0)
	p2.OpenCalls.Store(0)

	resolve := func(_ context.Context, id string) (provider.StorageProvider, error) {
		if id == "ep1" {
			return p1, nil
		}
		if id == "ep2" {
			return p2, nil
		}
		return nil, domain.ErrNotFound
	}

	// Probable mode before lazy hash sees notes.txt.
	probRes, err := eng.Scan(ctx, ScanRequest{Mode: "probable", MinSize: 1, LazyHash: false}, nil)
	if err != nil {
		t.Fatalf("probable Scan: %v", err)
	}
	if probRes.TotalGroups != 1 || probRes.Groups[0].MatchType != domain.DupProbableNameSize {
		t.Fatalf("probable groups = %+v, want 1 probable group", probRes.Groups)
	}

	// Exact mode WITH LazyHash fills missing hashes for same-size buckets (6 files, skipping unique.txt).
	exactRes, err := eng.Scan(ctx, ScanRequest{
		EndpointIDs: []string{"ep1", "ep2"},
		Mode:        "exact",
		MinSize:     1,
		LazyHash:    true,
	}, resolve)
	if err != nil {
		t.Fatalf("exact Scan with LazyHash: %v", err)
	}
	if exactRes.LazyHashedCount != 6 {
		t.Fatalf("LazyHashedCount = %d, want 6 (unique.txt must be skipped)", exactRes.LazyHashedCount)
	}
	if exactRes.TotalGroups != 2 {
		t.Fatalf("TotalGroups = %d, want 2 (report + notes), got %+v", exactRes.TotalGroups, exactRes.Groups)
	}
	if exactRes.TotalWastedBytes != 20+18 {
		t.Fatalf("TotalWastedBytes = %d, want %d", exactRes.TotalWastedBytes, 20+18)
	}

	// Verify hashes persisted in file_index.
	idxReport, err := st.GetIndexedFile(ctx, "ep1", "a/report.pdf")
	if err != nil || idxReport.SHA256 == "" || idxReport.MD5 == "" {
		t.Fatalf("expected persisted SHA256+MD5 for report.pdf, got %+v (err=%v)", idxReport, err)
	}

	// Second scan with Mode="both" + LazyHash=true must hash 0 files and not duplicate groups.
	bothRes, err := eng.Scan(ctx, ScanRequest{Mode: "both", MinSize: 1, LazyHash: true}, resolve)
	if err != nil {
		t.Fatalf("both Scan: %v", err)
	}
	if bothRes.LazyHashedCount != 0 {
		t.Fatalf("2nd scan LazyHashedCount = %d, want 0", bothRes.LazyHashedCount)
	}
	if bothRes.TotalGroups != 2 {
		t.Fatalf("both mode TotalGroups = %d, want 2 (no double-counting)", bothRes.TotalGroups)
	}
}

func TestDeleteSafety_AllCopiesBlockedAndMixedBlocking(t *testing.T) {
	ctx := context.Background()
	st, _, _, _, eng := openTestEnv(t)

	seedEndpoint(t, st, "ep1", "Local", domain.ProviderLocal)
	seedEndpoint(t, st, "ep2", "S3", domain.ProviderS3)
	seedEndpoint(t, st, "ep3", "YaDisk", domain.ProviderYaDisk)

	p1 := providertest.NewMemoryProvider("ep1", domain.ProviderLocal)
	p2 := providertest.NewMemoryProvider("ep2", domain.ProviderS3)
	p3 := providertest.NewMemoryProvider("ep3", domain.ProviderYaDisk)
	now := time.Now().UTC()

	// Group A: 3 identical copies.
	putAndIndex(t, st, p1, "ep1", "a1.bin", []byte("group-A-payload"), now, true)
	putAndIndex(t, st, p2, "ep2", "a2.bin", []byte("group-A-payload"), now, true)
	putAndIndex(t, st, p3, "ep3", "a3.bin", []byte("group-A-payload"), now, true)

	// Group B: 2 identical copies.
	putAndIndex(t, st, p1, "ep1", "b1.bin", []byte("group-B-content"), now, true)
	putAndIndex(t, st, p2, "ep2", "b2.bin", []byte("group-B-content"), now, true)

	scanRes, err := eng.Scan(ctx, ScanRequest{Mode: "exact"}, nil)
	if err != nil || len(scanRes.Groups) != 2 {
		t.Fatalf("Scan got %d groups (err=%v)", len(scanRes.Groups), err)
	}

	var grpA, grpB domain.DuplicateGroup
	for _, g := range scanRes.Groups {
		if len(g.Copies) == 3 {
			grpA = g
		} else {
			grpB = g
		}
	}

	// Attempt to delete ALL 3 copies of Group A without AllowZeroRemaining -> MUST fail with ErrLastCopyProtected!
	allA := make([]DeleteCandidate, 0, len(grpA.Copies))
	for _, c := range grpA.Copies {
		allA = append(allA, DeleteCandidate{GroupID: grpA.GroupID, EndpointID: c.EndpointID, Path: c.Path, Size: c.Size})
	}
	resp, err := eng.CreateDeletePlan(ctx, DeletePlanRequest{
		Copies:             allA,
		AllowZeroRemaining: false,
	})
	if !errors.Is(err, domain.ErrLastCopyProtected) {
		t.Fatalf("CreateDeletePlan all copies err = %v, want ErrLastCopyProtected", err)
	}
	if len(resp.BlockedGroups) != 1 || resp.BlockedGroups[0].GroupID != grpA.GroupID {
		t.Fatalf("BlockedGroups = %+v, want Group A blocked", resp.BlockedGroups)
	}
	if p1.DeleteCalls.Load()+p2.DeleteCalls.Load()+p3.DeleteCalls.Load() != 0 {
		t.Fatalf("expected 0 provider deletes")
	}

	// Mixed request: ALL of Group A + 1 of 2 in Group B -> Group A blocked, Group B approved!
	mixed := append(allA, DeleteCandidate{
		GroupID:    grpB.GroupID,
		EndpointID: grpB.Copies[1].EndpointID,
		Path:       grpB.Copies[1].Path,
	})
	mixedResp, err := eng.CreateDeletePlan(ctx, DeletePlanRequest{
		Copies:             mixed,
		AllowZeroRemaining: false,
	})
	if err != nil {
		t.Fatalf("mixed CreateDeletePlan failed: %v", err)
	}
	if len(mixedResp.BlockedGroups) != 1 || mixedResp.BlockedGroups[0].GroupID != grpA.GroupID {
		t.Fatalf("mixed BlockedGroups = %+v, want Group A", mixedResp.BlockedGroups)
	}
	if mixedResp.DeleteCount != 1 || len(mixedResp.Items) != 1 || mixedResp.Items[0].GroupID != grpB.GroupID {
		t.Fatalf("mixed approved items = %+v, want 1 item from Group B", mixedResp.Items)
	}
}

func TestDeleteSafety_TamperReplayConfirmCountAndSuccess(t *testing.T) {
	ctx := context.Background()
	st, dbPath, signer, _, eng := openTestEnv(t)

	seedEndpoint(t, st, "ep1", "Local", domain.ProviderLocal)
	seedEndpoint(t, st, "ep2", "S3", domain.ProviderS3)
	seedEndpoint(t, st, "ep3", "YaDisk", domain.ProviderYaDisk)

	p1 := providertest.NewMemoryProvider("ep1", domain.ProviderLocal)
	p2 := providertest.NewMemoryProvider("ep2", domain.ProviderS3)
	p3 := providertest.NewMemoryProvider("ep3", domain.ProviderYaDisk)
	now := time.Now().UTC()

	payload := []byte("three-copies-dedup-payload")
	putAndIndex(t, st, p1, "ep1", "keep/master.dat", payload, now, true)
	putAndIndex(t, st, p2, "ep2", "dup/copy1.dat", payload, now, true)
	putAndIndex(t, st, p3, "ep3", "dup/copy2.dat", payload, now, true)

	providers := map[string]provider.StorageProvider{"ep1": p1, "ep2": p2, "ep3": p3}
	resolve := func(_ context.Context, id string) (provider.StorageProvider, error) {
		p, ok := providers[id]
		if !ok {
			return nil, domain.ErrNotFound
		}
		return p, nil
	}

	scanRes, err := eng.Scan(ctx, ScanRequest{Mode: "exact"}, nil)
	if err != nil || len(scanRes.Groups) != 1 {
		t.Fatalf("Scan = %+v, err=%v", scanRes, err)
	}
	gid := scanRes.Groups[0].GroupID

	// Locked signer must fail cleanly.
	signer.locked = true
	if _, err := eng.CreateDeletePlan(ctx, DeletePlanRequest{
		Copies: []DeleteCandidate{
			{GroupID: gid, EndpointID: "ep2", Path: "dup/copy1.dat"},
		},
	}); !errors.Is(err, domain.ErrVaultLocked) {
		t.Fatalf("locked signer err = %v, want ErrVaultLocked", err)
	}
	signer.locked = false

	// Create valid plan to delete 2 of 3 copies (leaving ep1:keep/master.dat).
	plan, err := eng.CreateDeletePlan(ctx, DeletePlanRequest{
		Copies: []DeleteCandidate{
			{GroupID: gid, EndpointID: "ep2", Path: "dup/copy1.dat"},
			{GroupID: gid, EndpointID: "ep3", Path: "dup/copy2.dat"},
		},
	})
	if err != nil {
		t.Fatalf("CreateDeletePlan: %v", err)
	}
	if plan.DeleteCount != 2 || plan.ReclaimableBytes != int64(len(payload)*2) {
		t.Fatalf("unexpected plan: %+v", plan)
	}

	// 1. Tampered PlanHash rejected.
	tamperedHash := strings.Repeat("a", len(plan.PlanHash))
	if tamperedHash == plan.PlanHash {
		tamperedHash = strings.Repeat("b", len(plan.PlanHash))
	}
	if _, err := eng.ExecuteDeletePlan(ctx, ExecuteDeleteRequest{
		PlanID:             plan.PlanID,
		PlanHash:           tamperedHash,
		ConfirmDeleteCount: 2,
		VerifyLive:         true,
	}, resolve); !errors.Is(err, domain.ErrConfirmTokenInvalid) {
		t.Fatalf("tampered PlanHash err = %v, want ErrConfirmTokenInvalid", err)
	}

	// 2. Wrong ConfirmDeleteCount rejected.
	if _, err := eng.ExecuteDeletePlan(ctx, ExecuteDeleteRequest{
		PlanID:             plan.PlanID,
		PlanHash:           plan.PlanHash,
		ConfirmDeleteCount: 1,
		VerifyLive:         true,
	}, resolve); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("wrong ConfirmDeleteCount err = %v, want ErrInvalidInput", err)
	}

	// Verify zero files deleted after rejected attempts.
	if p2.DeleteCalls.Load() != 0 || p3.DeleteCalls.Load() != 0 {
		t.Fatalf("files deleted on rejected attempts!")
	}

	// 3. Valid execute succeeds: deletes 2 of 3, cleans file_index, writes audit_log.
	execRes, err := eng.ExecuteDeletePlan(ctx, ExecuteDeleteRequest{
		PlanID:             plan.PlanID,
		PlanHash:           plan.PlanHash,
		ConfirmDeleteCount: 2,
		VerifyLive:         true,
	}, resolve)
	if err != nil {
		t.Fatalf("ExecuteDeletePlan failed: %v", err)
	}
	if execRes.Deleted != 2 || execRes.Skipped != 0 || execRes.ReclaimedBytes != int64(len(payload)*2) || len(execRes.Errors) != 0 {
		t.Fatalf("execRes = %+v", execRes)
	}

	// Surviving copy untouched.
	if _, err := p1.Stat(ctx, "keep/master.dat"); err != nil {
		t.Fatalf("surviving copy missing: %v", err)
	}
	if _, err := st.GetIndexedFile(ctx, "ep1", "keep/master.dat"); err != nil {
		t.Fatalf("surviving index row missing: %v", err)
	}
	// Deleted copies gone from providers and file_index.
	if _, err := p2.Stat(ctx, "dup/copy1.dat"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("ep2 copy1 still exists: %v", err)
	}
	if _, err := p3.Stat(ctx, "dup/copy2.dat"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("ep3 copy2 still exists: %v", err)
	}
	if _, err := st.GetIndexedFile(ctx, "ep2", "dup/copy1.dat"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("ep2 copy1 still in file_index: %v", err)
	}
	if _, err := st.GetIndexedFile(ctx, "ep3", "dup/copy2.dat"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("ep3 copy2 still in file_index: %v", err)
	}

	// Verify audit_log rows written.
	if n := countAuditRows(t, dbPath, "dedup", "delete_copy"); n != 2 {
		t.Fatalf("audit_log delete_copy rows = %d, want 2", n)
	}
	if n := countAuditRows(t, dbPath, "dedup", "execute_delete_plan"); n != 1 {
		t.Fatalf("audit_log execute_delete_plan rows = %d, want 1", n)
	}

	// 4. Replayed PlanID MUST be rejected!
	if _, err := eng.ExecuteDeletePlan(ctx, ExecuteDeleteRequest{
		PlanID:             plan.PlanID,
		PlanHash:           plan.PlanHash,
		ConfirmDeleteCount: 2,
		VerifyLive:         true,
	}, resolve); !errors.Is(err, domain.ErrConfirmTokenInvalid) {
		t.Fatalf("replayed PlanID err = %v, want ErrConfirmTokenInvalid", err)
	}
}

func TestDeleteSafety_AllowZeroRemainingExplicitConfirmation(t *testing.T) {
	ctx := context.Background()
	st, dbPath, _, _, eng := openTestEnv(t)

	seedEndpoint(t, st, "ep1", "Cloud 1", domain.ProviderS3)
	seedEndpoint(t, st, "ep2", "Cloud 2", domain.ProviderYaDisk)
	p1 := providertest.NewMemoryProvider("ep1", domain.ProviderS3)
	p2 := providertest.NewMemoryProvider("ep2", domain.ProviderYaDisk)
	now := time.Now().UTC()

	putAndIndex(t, st, p1, "ep1", "x1.bin", []byte("delete-all-test"), now, true)
	putAndIndex(t, st, p2, "ep2", "x2.bin", []byte("delete-all-test"), now, true)

	resolve := func(_ context.Context, id string) (provider.StorageProvider, error) {
		if id == "ep1" {
			return p1, nil
		}
		if id == "ep2" {
			return p2, nil
		}
		return nil, domain.ErrNotFound
	}

	plan, err := eng.CreateDeletePlan(ctx, DeletePlanRequest{
		Copies: []DeleteCandidate{
			{EndpointID: "ep1", Path: "x1.bin"},
			{EndpointID: "ep2", Path: "x2.bin"},
		},
		AllowZeroRemaining: true,
	})
	if err != nil {
		t.Fatalf("CreateDeletePlan AllowZeroRemaining: %v", err)
	}
	if !plan.AllowZeroRemaining || plan.DeleteCount != 2 {
		t.Fatalf("unexpected plan: %+v", plan)
	}

	// Missing explicit confirmation phrase -> rejected!
	if _, err := eng.ExecuteDeletePlan(ctx, ExecuteDeleteRequest{
		PlanID:               plan.PlanID,
		PlanHash:             plan.PlanHash,
		ConfirmDeleteCount:   2,
		ExplicitConfirmation: "YES",
	}, resolve); !errors.Is(err, domain.ErrLastCopyProtected) {
		t.Fatalf("missing DELETE-ALL-COPIES err = %v, want ErrLastCopyProtected", err)
	}
	if p1.DeleteCalls.Load() != 0 || p2.DeleteCalls.Load() != 0 {
		t.Fatalf("files deleted without explicit DELETE-ALL-COPIES phrase")
	}

	// Exact phrase DELETE-ALL-COPIES -> succeeds!
	res, err := eng.ExecuteDeletePlan(ctx, ExecuteDeleteRequest{
		PlanID:               plan.PlanID,
		PlanHash:             plan.PlanHash,
		ConfirmDeleteCount:   2,
		ExplicitConfirmation: "DELETE-ALL-COPIES",
	}, resolve)
	if err != nil {
		t.Fatalf("ExecuteDeletePlan with DELETE-ALL-COPIES failed: %v", err)
	}
	if res.Deleted != 2 || res.Skipped != 0 {
		t.Fatalf("res = %+v, want 2 deleted", res)
	}
	if _, err := p1.Stat(ctx, "x1.bin"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("x1.bin not deleted")
	}
	if _, err := p2.Stat(ctx, "x2.bin"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("x2.bin not deleted")
	}
	if n := countAuditRows(t, dbPath, "dedup", "delete_copy"); n != 2 {
		t.Errorf("audit_log delete_copy rows = %d, want 2", n)
	}
}

func TestDeleteSafety_PreDeleteLivenessCheckAbortsWhenSurvivingVanished(t *testing.T) {
	ctx := context.Background()
	st, _, _, _, eng := openTestEnv(t)

	seedEndpoint(t, st, "ep1", "Local", domain.ProviderLocal)
	seedEndpoint(t, st, "ep2", "S3", domain.ProviderS3)
	seedEndpoint(t, st, "ep3", "YaDisk", domain.ProviderYaDisk)

	p1 := providertest.NewMemoryProvider("ep1", domain.ProviderLocal)
	p2 := providertest.NewMemoryProvider("ep2", domain.ProviderS3)
	p3 := providertest.NewMemoryProvider("ep3", domain.ProviderYaDisk)
	now := time.Now().UTC()

	data := []byte("critical-backup-content")
	putAndIndex(t, st, p1, "ep1", "surviving.bin", data, now, true)
	putAndIndex(t, st, p2, "ep2", "dup2.bin", data, now, true)
	putAndIndex(t, st, p3, "ep3", "dup3.bin", data, now, true)

	providers := map[string]provider.StorageProvider{"ep1": p1, "ep2": p2, "ep3": p3}
	resolve := func(_ context.Context, id string) (provider.StorageProvider, error) {
		p, ok := providers[id]
		if !ok {
			return nil, fmt.Errorf("missing endpoint %s", id)
		}
		return p, nil
	}

	// Case 1: Surviving copy disappears before execution.
	plan, err := eng.CreateDeletePlan(ctx, DeletePlanRequest{
		Copies: []DeleteCandidate{
			{EndpointID: "ep2", Path: "dup2.bin"},
			{EndpointID: "ep3", Path: "dup3.bin"},
		},
	})
	if err != nil {
		t.Fatalf("CreateDeletePlan: %v", err)
	}

	// Simulate external deletion of surviving copy on ep1!
	if err := p1.Delete(ctx, "surviving.bin", false); err != nil {
		t.Fatalf("delete surviving copy: %v", err)
	}

	// Execute (even with VerifyLive omitted, default is true when !AllowZeroRemaining).
	res, err := eng.ExecuteDeletePlan(ctx, ExecuteDeleteRequest{
		PlanID:             plan.PlanID,
		PlanHash:           plan.PlanHash,
		ConfirmDeleteCount: 2,
	}, resolve)
	if err != nil {
		t.Fatalf("ExecuteDeletePlan returned unexpected err: %v", err)
	}
	if res.Deleted != 0 || res.Skipped != 2 {
		t.Fatalf("res = %+v, want Deleted=0 Skipped=2", res)
	}
	if len(res.Errors) == 0 || !strings.Contains(res.Errors[0], domain.ErrSurvivingCopyGone.Error()) {
		t.Fatalf("res.Errors = %v, want ErrSurvivingCopyGone", res.Errors)
	}
	// Both targeted copies MUST remain untouched!
	if _, err := p2.Stat(ctx, "dup2.bin"); err != nil {
		t.Fatalf("dup2.bin should NOT have been deleted: %v", err)
	}
	if _, err := p3.Stat(ctx, "dup3.bin"); err != nil {
		t.Fatalf("dup3.bin should NOT have been deleted: %v", err)
	}

	// Case 2: Surviving copy exists, but its size changed (mutated/truncated) before execution.
	if _, err := p1.Put(ctx, "surviving.bin", bytes.NewReader([]byte("truncated")), 9, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("re-put truncated surviving copy: %v", err)
	}
	plan2, err := eng.CreateDeletePlan(ctx, DeletePlanRequest{
		Copies: []DeleteCandidate{
			{EndpointID: "ep2", Path: "dup2.bin"},
		},
	})
	if err != nil {
		t.Fatalf("CreateDeletePlan 2: %v", err)
	}
	// Also mutate dup3 (which is a second surviving copy in plan2) so neither surviving copy matches original size.
	if err := p3.Delete(ctx, "dup3.bin", false); err != nil {
		t.Fatalf("delete dup3: %v", err)
	}
	res2, err := eng.ExecuteDeletePlan(ctx, ExecuteDeleteRequest{
		PlanID:             plan2.PlanID,
		PlanHash:           plan2.PlanHash,
		ConfirmDeleteCount: 1,
		VerifyLive:         true,
	}, resolve)
	if err != nil {
		t.Fatalf("ExecuteDeletePlan 2 err: %v", err)
	}
	if res2.Deleted != 0 || res2.Skipped != 1 {
		t.Fatalf("res2 = %+v, want Deleted=0 Skipped=1", res2)
	}
	if len(res2.Errors) == 0 || !strings.Contains(res2.Errors[0], domain.ErrSurvivingCopyGone.Error()) {
		t.Fatalf("res2.Errors = %v, want ErrSurvivingCopyGone", res2.Errors)
	}
	if _, err := p2.Stat(ctx, "dup2.bin"); err != nil {
		t.Fatalf("dup2.bin should still exist after size-mismatch abort: %v", err)
	}
}

func TestCompareEdgeCasesAndApplyErrors(t *testing.T) {
	ctx := context.Background()
	st, _, _, _, eng := openTestEnv(t)

	seedEndpoint(t, st, "ep1", "Local", domain.ProviderLocal)
	seedEndpoint(t, st, "ep2", "Dropbox1", domain.ProviderDropbox)
	seedEndpoint(t, st, "ep3", "Dropbox2", domain.ProviderDropbox)

	t0 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	batch := []domain.IndexedFile{
		// Identical via NativeHash (same NativeAlgo).
		{EndpointID: "ep1", Path: "native_ok.bin", Size: 8, ModTime: t0, NativeHashAlgo: domain.HashDropbox, NativeHash: "abc123"},
		{EndpointID: "ep2", Path: "native_ok.bin", Size: 8, ModTime: t0, NativeHashAlgo: domain.HashDropbox, NativeHash: "abc123"},
		{EndpointID: "ep3", Path: "native_ok.bin", Size: 8, ModTime: t0, NativeHashAlgo: domain.HashDropbox, NativeHash: "abc123"},

		// Same size, no common hash, partial SHA-256 disagreement between ep1 & ep2.
		{EndpointID: "ep1", Path: "partial_sha.bin", Size: 8, ModTime: t0, SHA256: sha256Hex("aaaaaaaa")},
		{EndpointID: "ep2", Path: "partial_sha.bin", Size: 8, ModTime: t0, SHA256: sha256Hex("bbbbbbbb")},
		{EndpointID: "ep3", Path: "partial_sha.bin", Size: 8, ModTime: t0},

		// Same size, no common hash, partial MD5 disagreement.
		{EndpointID: "ep1", Path: "partial_md5.bin", Size: 8, ModTime: t0, MD5: md5Hex("11111111")},
		{EndpointID: "ep2", Path: "partial_md5.bin", Size: 8, ModTime: t0, MD5: md5Hex("22222222")},
		{EndpointID: "ep3", Path: "partial_md5.bin", Size: 8, ModTime: t0},

		// Different sizes without hashes (3 distinct sizes -> conflict).
		{EndpointID: "ep1", Path: "size_conflict.bin", Size: 10, ModTime: t0},
		{EndpointID: "ep2", Path: "size_conflict.bin", Size: 20, ModTime: t0},
		{EndpointID: "ep3", Path: "size_conflict.bin", Size: 30, ModTime: t0},

		// Same size, no hashes, mtime clusters >2s apart (2 clusters -> modified, 3 clusters -> conflict).
		{EndpointID: "ep1", Path: "mtime_mod.bin", Size: 15, ModTime: t0},
		{EndpointID: "ep2", Path: "mtime_mod.bin", Size: 15, ModTime: t0.Add(time.Second)},
		{EndpointID: "ep3", Path: "mtime_mod.bin", Size: 15, ModTime: t0.Add(30 * time.Second)},

		{EndpointID: "ep1", Path: "mtime_conflict.bin", Size: 15, ModTime: t0},
		{EndpointID: "ep2", Path: "mtime_conflict.bin", Size: 15, ModTime: t0.Add(10 * time.Second)},
		{EndpointID: "ep3", Path: "mtime_conflict.bin", Size: 15, ModTime: t0.Add(20 * time.Second)},
	}
	if err := st.UpsertFileIndexBatch(ctx, batch); err != nil {
		t.Fatalf("UpsertFileIndexBatch: %v", err)
	}

	// Also test auto-assigned SideIDs (empty SideID).
	res, err := eng.Compare(ctx, []CompareSide{
		{EndpointID: "ep1"},
		{EndpointID: "ep2"},
		{EndpointID: "ep3"},
	})
	if err != nil {
		t.Fatalf("Compare: %v", err)
	}
	byPath := make(map[string]domain.DiffItem, len(res.Items))
	for _, it := range res.Items {
		byPath[it.RelPath] = it
	}
	if byPath["native_ok.bin"].Status != domain.DiffIdentical || !byPath["native_ok.bin"].HashVerified {
		t.Errorf("native_ok.bin = %+v, want identical + hash_verified", byPath["native_ok.bin"])
	}
	if byPath["partial_sha.bin"].Status != domain.DiffModified {
		t.Errorf("partial_sha.bin = %q, want modified", byPath["partial_sha.bin"].Status)
	}
	if byPath["partial_md5.bin"].Status != domain.DiffModified {
		t.Errorf("partial_md5.bin = %q, want modified", byPath["partial_md5.bin"].Status)
	}
	if byPath["size_conflict.bin"].Status != domain.DiffConflict {
		t.Errorf("size_conflict.bin = %q, want conflict", byPath["size_conflict.bin"].Status)
	}
	if byPath["mtime_mod.bin"].Status != domain.DiffModified {
		t.Errorf("mtime_mod.bin = %q, want modified", byPath["mtime_mod.bin"].Status)
	}
	if byPath["mtime_conflict.bin"].Status != domain.DiffConflict {
		t.Errorf("mtime_conflict.bin = %q, want conflict", byPath["mtime_conflict.bin"].Status)
	}

	// ApplyDiffActions edge/error paths.
	if applied, errs := eng.ApplyDiffActions(ctx, nil, nil); applied != 0 || len(errs) != 0 {
		t.Errorf("empty ApplyDiffActions = (%d, %v)", applied, errs)
	}
	if applied, errs := eng.ApplyDiffActions(ctx, []DiffApplyAction{{Action: "delete", DstEndpointID: "ep1", DstPath: "a"}}, nil); applied != 0 || len(errs) != 1 {
		t.Errorf("nil resolver ApplyDiffActions = (%d, %v)", applied, errs)
	}

	p1 := providertest.NewMemoryProvider("ep1", domain.ProviderLocal)
	resolve := func(_ context.Context, id string) (provider.StorageProvider, error) {
		if id == "ep1" {
			return p1, nil
		}
		return nil, domain.ErrNotFound
	}
	applied, errs := eng.ApplyDiffActions(ctx, []DiffApplyAction{
		{Action: "copy", SrcEndpointID: "", DstEndpointID: "ep1", SrcPath: "a", DstPath: "b"},
		{Action: "copy", SrcEndpointID: "ep1", DstEndpointID: "ep1", SrcPath: "../bad", DstPath: "b"},
		{Action: "copy", SrcEndpointID: "ep1", DstEndpointID: "ep1", SrcPath: "missing.txt", DstPath: "b"},
		{Action: "copy", SrcEndpointID: "missing-ep", DstEndpointID: "ep1", SrcPath: "a", DstPath: "b"},
		{Action: "delete", DstEndpointID: "", DstPath: "a"},
		{Action: "delete", DstEndpointID: "ep1", DstPath: "../bad"},
		{Action: "delete", DstEndpointID: "ep1", DstPath: "missing.txt"},
		{Action: "delete", DstEndpointID: "missing-ep", DstPath: "a"},
	}, resolve)
	if applied != 0 || len(errs) != 8 {
		t.Errorf("ApplyDiffActions error batch = (%d, %d errs: %v), want 0 applied & 8 errs", applied, len(errs), errs)
	}
}

func TestScanBothModeProbableAndValidationErrors(t *testing.T) {
	ctx := context.Background()
	st, _, _, _, eng := openTestEnv(t)

	seedEndpoint(t, st, "ep1", "Local", domain.ProviderLocal)
	seedEndpoint(t, st, "ep2", "S3", domain.ProviderS3)
	seedEndpoint(t, st, "ep3", "YaDisk", domain.ProviderYaDisk)

	p1 := providertest.NewMemoryProvider("ep1", domain.ProviderLocal)
	p2 := providertest.NewMemoryProvider("ep2", domain.ProviderS3)
	p3 := providertest.NewMemoryProvider("ep3", domain.ProviderYaDisk)
	now := time.Now().UTC()

	// Exact group (2 hashed copies) + 2 unhashed probable copies sharing same name/size -> exercises both-mode filtering & markRecommendedKeep!
	putAndIndex(t, st, p1, "ep1", "mix/same.dat", []byte("1234567890"), now, true)
	putAndIndex(t, st, p2, "ep2", "mix/same.dat", []byte("1234567890"), now, true)
	putAndIndex(t, st, p3, "ep3", "other/same.dat", []byte("1234567890"), now, false)
	putAndIndex(t, st, p1, "ep1", "extra/same.dat", []byte("1234567890"), now, false)

	res, err := eng.Scan(ctx, ScanRequest{Mode: "both", MinSize: 1, LazyHash: false}, nil)
	if err != nil {
		t.Fatalf("Scan both: %v", err)
	}
	if res.TotalGroups != 2 {
		t.Fatalf("TotalGroups = %d, want 2 (1 exact + 1 filtered probable), got %+v", res.TotalGroups, res.Groups)
	}

	// Invalid mode rejected.
	if _, err := eng.Scan(ctx, ScanRequest{Mode: "bogus"}, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("invalid mode err = %v, want ErrInvalidInput", err)
	}

	// Probable group deletion plan + validation error paths + provider FailOnDelete handling.
	var probGroup domain.DuplicateGroup
	for _, g := range res.Groups {
		if g.MatchType == domain.DupProbableNameSize {
			probGroup = g
		}
	}
	if probGroup.GroupID == "" {
		t.Fatalf("expected probable group in scan result")
	}

	// Reject unknown GroupID, non-member candidate, and non-duplicate file.
	if _, err := eng.CreateDeletePlan(ctx, DeletePlanRequest{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("empty Copies err = %v, want ErrInvalidInput", err)
	}
	if _, err := eng.CreateDeletePlan(ctx, DeletePlanRequest{
		Copies: []DeleteCandidate{{GroupID: "nope", EndpointID: "ep1", Path: "extra/same.dat"}},
	}); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("unknown GroupID err = %v, want ErrNotFound", err)
	}
	if _, err := eng.CreateDeletePlan(ctx, DeletePlanRequest{
		Copies: []DeleteCandidate{{GroupID: probGroup.GroupID, EndpointID: "ep2", Path: "mix/same.dat"}},
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("non-member candidate err = %v, want ErrInvalidInput", err)
	}
	if _, err := eng.CreateDeletePlan(ctx, DeletePlanRequest{
		Copies: []DeleteCandidate{{EndpointID: "ep1", Path: "not-a-dup.txt"}},
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("non-duplicate file err = %v, want ErrInvalidInput", err)
	}

	// Deduplicate repeated candidate in CreateDeletePlan and exercise FailOnDelete in ExecuteDeletePlan.
	p3.FailOnDelete = func(string) error { return errors.New("simulated remote delete failure") }
	plan, err := eng.CreateDeletePlan(ctx, DeletePlanRequest{
		Copies: []DeleteCandidate{
			{GroupID: probGroup.GroupID, EndpointID: "ep3", Path: "other/same.dat"},
			{GroupID: probGroup.GroupID, EndpointID: "ep3", Path: "other/same.dat"}, // duplicate entry
		},
	})
	if err != nil {
		t.Fatalf("CreateDeletePlan probable: %v", err)
	}
	if plan.DeleteCount != 1 {
		t.Fatalf("expected deduplicated DeleteCount=1, got %d", plan.DeleteCount)
	}

	resolve := func(_ context.Context, id string) (provider.StorageProvider, error) {
		switch id {
		case "ep1":
			return p1, nil
		case "ep2":
			return p2, nil
		case "ep3":
			return p3, nil
		default:
			return nil, domain.ErrNotFound
		}
	}

	execRes, err := eng.ExecuteDeletePlan(ctx, ExecuteDeleteRequest{
		PlanID:             plan.PlanID,
		PlanHash:           plan.PlanHash,
		ConfirmDeleteCount: 1,
		VerifyLive:         true,
	}, resolve)
	if err != nil {
		t.Fatalf("ExecuteDeletePlan FailOnDelete err: %v", err)
	}
	if execRes.Deleted != 0 || execRes.Skipped != 1 || len(execRes.Errors) != 1 {
		t.Fatalf("FailOnDelete execRes = %+v, want Deleted=0 Skipped=1 Errors=1", execRes)
	}

	// Unknown / empty PlanID rejected.
	if _, err := eng.ExecuteDeletePlan(ctx, ExecuteDeleteRequest{PlanID: "", PlanHash: "abc"}, resolve); !errors.Is(err, domain.ErrConfirmTokenInvalid) {
		t.Errorf("empty PlanID err = %v, want ErrConfirmTokenInvalid", err)
	}
	if _, err := eng.ExecuteDeletePlan(ctx, ExecuteDeleteRequest{PlanID: "missing-plan", PlanHash: "abc"}, resolve); !errors.Is(err, domain.ErrConfirmTokenInvalid) {
		t.Errorf("unknown PlanID err = %v, want ErrConfirmTokenInvalid", err)
	}

	// Expired plan rejected.
	expiredRec := store.ActionPlanRecord{
		ID:          "expired-plan-1",
		Kind:        deletePlanKind,
		PlanHash:    "deadbeef",
		PayloadJSON: "{}",
		DeleteCount: 1,
		ExpiresAt:   time.Now().UTC().Add(-time.Minute),
	}
	if err := st.CreateActionPlan(ctx, expiredRec); err != nil {
		t.Fatalf("CreateActionPlan expired: %v", err)
	}
	if _, err := eng.ExecuteDeletePlan(ctx, ExecuteDeleteRequest{
		PlanID:             expiredRec.ID,
		PlanHash:           expiredRec.PlanHash,
		ConfirmDeleteCount: 1,
	}, resolve); !errors.Is(err, domain.ErrConfirmTokenInvalid) {
		t.Errorf("expired plan err = %v, want ErrConfirmTokenInvalid", err)
	}
}

type slowStatProvider struct {
	*providertest.MemoryProvider
	delay time.Duration
}

func (p *slowStatProvider) Stat(ctx context.Context, relPath string) (domain.Entry, error) {
	time.Sleep(p.delay)
	return p.MemoryProvider.Stat(ctx, relPath)
}

func TestExecuteDeletePlanConcurrentOverlappingProtectsLastCopy(t *testing.T) {
	ctx := context.Background()
	st, _, _, _, eng := openTestEnv(t)

	seedEndpoint(t, st, "ep1", "Cloud 1", domain.ProviderS3)
	seedEndpoint(t, st, "ep2", "Cloud 2", domain.ProviderYaDisk)
	raw1 := providertest.NewMemoryProvider("ep1", domain.ProviderS3)
	raw2 := providertest.NewMemoryProvider("ep2", domain.ProviderYaDisk)
	now := time.Now().UTC()

	putAndIndex(t, st, raw1, "ep1", "copy1.bin", []byte("two-copy-payload"), now, true)
	putAndIndex(t, st, raw2, "ep2", "copy2.bin", []byte("two-copy-payload"), now, true)

	// Plan 1 deletes copy1 (expecting copy2 to survive); Plan 2 deletes copy2 (expecting copy1 to survive).
	plan1, err := eng.CreateDeletePlan(ctx, DeletePlanRequest{
		Copies: []DeleteCandidate{{EndpointID: "ep1", Path: "copy1.bin"}},
	})
	if err != nil {
		t.Fatalf("CreateDeletePlan 1: %v", err)
	}
	plan2, err := eng.CreateDeletePlan(ctx, DeletePlanRequest{
		Copies: []DeleteCandidate{{EndpointID: "ep2", Path: "copy2.bin"}},
	})
	if err != nil {
		t.Fatalf("CreateDeletePlan 2: %v", err)
	}

	p1 := &slowStatProvider{MemoryProvider: raw1, delay: 25 * time.Millisecond}
	p2 := &slowStatProvider{MemoryProvider: raw2, delay: 25 * time.Millisecond}
	resolve := func(_ context.Context, id string) (provider.StorageProvider, error) {
		if id == "ep1" {
			return p1, nil
		}
		if id == "ep2" {
			return p2, nil
		}
		return nil, domain.ErrNotFound
	}

	var (
		wg      sync.WaitGroup
		res1    ExecuteDeleteResult
		res2    ExecuteDeleteResult
		err1    error
		err2    error
		startCh = make(chan struct{})
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-startCh
		res1, err1 = eng.ExecuteDeletePlan(ctx, ExecuteDeleteRequest{
			PlanID: plan1.PlanID, PlanHash: plan1.PlanHash, ConfirmDeleteCount: 1, VerifyLive: true,
		}, resolve)
	}()
	go func() {
		defer wg.Done()
		<-startCh
		res2, err2 = eng.ExecuteDeletePlan(ctx, ExecuteDeleteRequest{
			PlanID: plan2.PlanID, PlanHash: plan2.PlanHash, ConfirmDeleteCount: 1, VerifyLive: true,
		}, resolve)
	}()
	close(startCh)
	wg.Wait()

	if err1 != nil || err2 != nil {
		t.Fatalf("unexpected errors: err1=%v err2=%v", err1, err2)
	}
	if res1.Deleted+res2.Deleted != 1 || res1.Skipped+res2.Skipped != 1 {
		t.Fatalf("expected exactly 1 deleted and 1 skipped across concurrent plans: res1=%+v res2=%+v", res1, res2)
	}

	_, stat1 := raw1.Stat(ctx, "copy1.bin")
	_, stat2 := raw2.Stat(ctx, "copy2.bin")
	alive := 0
	if stat1 == nil {
		alive++
	}
	if stat2 == nil {
		alive++
	}
	if alive != 1 {
		t.Fatalf("expected exactly 1 surviving copy, got alive=%d (stat1=%v stat2=%v)", alive, stat1, stat2)
	}
}

func TestExecuteDeletePlanCanceledAndLazyHashErrors(t *testing.T) {
	ctx := context.Background()
	st, _, _, _, eng := openTestEnv(t)

	seedEndpoint(t, st, "ep1", "Local", domain.ProviderLocal)
	seedEndpoint(t, st, "ep2", "S3", domain.ProviderS3)
	p1 := providertest.NewMemoryProvider("ep1", domain.ProviderLocal)
	p2 := providertest.NewMemoryProvider("ep2", domain.ProviderS3)
	now := time.Now().UTC()

	// Unhashed same-size pair to test lazyHashSizeBuckets warnings & fail-fast errors.
	putAndIndex(t, st, p1, "ep1", "a.bin", []byte("same-size-1234"), now, false)
	putAndIndex(t, st, p2, "ep2", "b.bin", []byte("same-size-1234"), now, false)

	// Non-fatal error on ep2 -> recorded in HashErrors & Warnings.
	p2.FailOnOpen = func(string) error { return errors.New("temporary read error") }
	resolve := func(_ context.Context, id string) (provider.StorageProvider, error) {
		if id == "ep1" {
			return p1, nil
		}
		if id == "ep2" {
			return p2, nil
		}
		return nil, domain.ErrNotFound
	}
	scanRes, err := eng.Scan(ctx, ScanRequest{Mode: "exact", LazyHash: true}, resolve)
	if err != nil {
		t.Fatalf("non-fatal lazy hash error should not fail Scan: %v", err)
	}
	if scanRes.HashErrors != 1 || len(scanRes.Warnings) != 1 {
		t.Fatalf("expected HashErrors=1 Warnings=1, got HashErrors=%d Warnings=%v", scanRes.HashErrors, scanRes.Warnings)
	}

	// Fatal errors must fail fast!
	for _, fatalErr := range []error{domain.ErrVaultLocked, domain.ErrNetGuardBlocked, context.Canceled, context.DeadlineExceeded} {
		p2.FailOnOpen = func(string) error { return fatalErr }
		if _, err := eng.Scan(ctx, ScanRequest{Mode: "exact", LazyHash: true}, resolve); !errors.Is(err, fatalErr) {
			t.Fatalf("expected fail-fast error %v, got %v", fatalErr, err)
		}
	}
	p2.FailOnOpen = nil

	// Hash remaining file and verify canceled ExecuteDeletePlan returns ctx.Err().
	if _, err := eng.Scan(ctx, ScanRequest{Mode: "exact", LazyHash: true}, resolve); err != nil {
		t.Fatalf("Scan after clearing error: %v", err)
	}
	plan, err := eng.CreateDeletePlan(ctx, DeletePlanRequest{
		Copies: []DeleteCandidate{{EndpointID: "ep2", Path: "b.bin"}},
	})
	if err != nil {
		t.Fatalf("CreateDeletePlan: %v", err)
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	p2.FailOnDelete = func(string) error {
		cancel()
		return context.Canceled
	}
	_, execErr := eng.ExecuteDeletePlan(cancelCtx, ExecuteDeleteRequest{
		PlanID: plan.PlanID, PlanHash: plan.PlanHash, ConfirmDeleteCount: 1, VerifyLive: true,
	}, resolve)
	if !errors.Is(execErr, context.Canceled) {
		t.Fatalf("expected context.Canceled from ExecuteDeletePlan, got %v", execErr)
	}
}
