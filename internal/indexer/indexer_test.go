package indexer_test

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/events"
	"github.com/PXSYS13/clouddock/internal/indexer"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/providertest"
	"github.com/PXSYS13/clouddock/internal/store"
)

// noHashProvider wraps MemoryProvider and strips native hashes from List/Stat
// to simulate providers like local FS/SFTP/WebDAV that do not return SHA-256 during listing.
type noHashProvider struct {
	*providertest.MemoryProvider
	supportsQuota bool
	failList      error
	failQuota     error
}

func (p *noHashProvider) Capabilities() provider.Capabilities {
	caps := p.MemoryProvider.Capabilities()
	caps.SupportsQuota = p.supportsQuota
	caps.NativeHashes = nil
	return caps
}

func (p *noHashProvider) Quota(ctx context.Context) (domain.Quota, error) {
	if p.failQuota != nil {
		return domain.Quota{}, p.failQuota
	}
	return p.MemoryProvider.Quota(ctx)
}

func (p *noHashProvider) List(ctx context.Context, dirPath string, opts provider.ListOptions) ([]domain.Entry, error) {
	if p.failList != nil {
		return nil, p.failList
	}
	entries, err := p.MemoryProvider.List(ctx, dirPath, opts)
	if err != nil {
		return nil, err
	}
	for i := range entries {
		entries[i].Hashes = domain.FileHashes{}
	}
	return entries, nil
}

func setupStoreAndEndpoint(t *testing.T, epID string) *store.Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "clouddock.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if err := st.SaveEndpoint(context.Background(), domain.Endpoint{
		ID:     epID,
		Name:   "Test Endpoint",
		Kind:   domain.ProviderLocal,
		Status: "pending",
	}, nil); err != nil {
		t.Fatalf("save endpoint: %v", err)
	}
	return st
}

func putMemFile(t *testing.T, mem *providertest.MemoryProvider, relPath, content string, modTime time.Time) {
	t.Helper()
	_, err := mem.Put(context.Background(), relPath, bytes.NewBufferString(content), int64(len(content)), provider.PutOptions{
		ModTime:   modTime,
		Overwrite: true,
	})
	if err != nil {
		t.Fatalf("put %q: %v", relPath, err)
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func md5Hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestIndexer_NativeHashesAvoidOpenCalls(t *testing.T) {
	ctx := context.Background()
	st := setupStoreAndEndpoint(t, "ep-native")
	bus := events.NewBus(32)
	subCh, unsub := bus.Subscribe(32, 0)
	defer unsub()

	mem := providertest.NewMemoryProvider("ep-native", domain.ProviderYaDisk)
	t0 := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	putMemFile(t, mem, "docs/a.txt", "alpha-data", t0)
	putMemFile(t, mem, "docs/b.txt", "beta-data-123", t0)

	idx := indexer.New(st, bus)
	stats, err := idx.IndexEndpoint(ctx, "ep-native", mem, "", indexer.Options{
		ComputeMissingHash: true,
		BatchSize:          2,
	})
	if err != nil {
		t.Fatalf("IndexEndpoint: %v", err)
	}

	if stats.ScanGen != 1 {
		t.Fatalf("want scan_gen=1, got %d", stats.ScanGen)
	}
	if stats.FilesSeen != 2 || stats.DirsSeen != 1 {
		t.Fatalf("unexpected counts: files=%d dirs=%d", stats.FilesSeen, stats.DirsSeen)
	}
	if stats.BytesTotal != int64(len("alpha-data")+len("beta-data-123")) {
		t.Fatalf("unexpected bytes_total: %d", stats.BytesTotal)
	}
	if stats.HashedFiles != 0 {
		t.Fatalf("expected 0 hashed files when provider gives native SHA256, got %d", stats.HashedFiles)
	}
	if mem.OpenCalls.Load() != 0 {
		t.Fatalf("expected 0 OpenCalls for native-hash provider, got %d", mem.OpenCalls.Load())
	}

	gotA, err := st.GetIndexedFile(ctx, "ep-native", "docs/a.txt")
	if err != nil {
		t.Fatalf("GetIndexedFile: %v", err)
	}
	if gotA.SHA256 != sha256Hex("alpha-data") || gotA.MD5 != md5Hex("alpha-data") {
		t.Fatalf("unexpected native hashes: sha=%s md5=%s", gotA.SHA256, gotA.MD5)
	}

	ep, _, err := st.GetEndpoint(ctx, "ep-native")
	if err != nil {
		t.Fatalf("GetEndpoint: %v", err)
	}
	if ep.Status != "online" {
		t.Fatalf("expected endpoint status online, got %q", ep.Status)
	}
	if ep.Quota.UsedBytes != stats.BytesTotal {
		t.Fatalf("expected quota used_bytes=%d, got %d", stats.BytesTotal, ep.Quota.UsedBytes)
	}

	// Verify index.update events were published.
	eventCount := 0
	sawCompleted := false
	for {
		select {
		case ev := <-subCh:
			if ev.Type == "index.update" {
				eventCount++
				if ue, ok := ev.Payload.(indexer.UpdateEvent); ok && ue.Done && ue.Phase == "completed" {
					sawCompleted = true
				}
			}
		default:
			goto doneDrain
		}
	}
doneDrain:
	if eventCount < 2 || !sawCompleted {
		t.Fatalf("expected index.update events including completed, count=%d completed=%v", eventCount, sawCompleted)
	}
}

func TestIndexer_IncrementalCacheModifyAndPrune(t *testing.T) {
	ctx := context.Background()
	st := setupStoreAndEndpoint(t, "ep-inc")
	mem := providertest.NewMemoryProvider("ep-inc", domain.ProviderSFTP)
	p := &noHashProvider{MemoryProvider: mem, supportsQuota: true}

	t0 := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	putMemFile(t, mem, "dir/file1.txt", "content-one", t0)
	putMemFile(t, mem, "dir/file2.txt", "content-two", t0)
	putMemFile(t, mem, "file3.txt", "content-three", t0)

	idx := indexer.New(st, nil)
	opts := indexer.Options{ComputeMissingHash: true, BatchSize: 2}

	// 1. Initial full index: hashes all 3 files via Open.
	st1, err := idx.IndexEndpoint(ctx, "ep-inc", p, "", opts)
	if err != nil {
		t.Fatalf("initial IndexEndpoint: %v", err)
	}
	if st1.FilesSeen != 3 || st1.DirsSeen != 1 || st1.HashedFiles != 3 || st1.PrunedFiles != 0 {
		t.Fatalf("unexpected initial stats: %+v", st1)
	}
	if mem.OpenCalls.Load() != 3 {
		t.Fatalf("expected 3 OpenCalls after initial index, got %d", mem.OpenCalls.Load())
	}

	f1, err := st.GetIndexedFile(ctx, "ep-inc", "dir/file1.txt")
	if err != nil {
		t.Fatalf("get file1: %v", err)
	}
	if f1.SHA256 != sha256Hex("content-one") || f1.MD5 != md5Hex("content-one") {
		t.Fatalf("file1 hash mismatch: sha=%s md5=%s", f1.SHA256, f1.MD5)
	}

	// 2. Incremental re-index with zero changes: OpenCalls must NOT increase!
	st2, err := idx.IndexEndpoint(ctx, "ep-inc", p, "", opts)
	if err != nil {
		t.Fatalf("second IndexEndpoint: %v", err)
	}
	if st2.ScanGen != 2 || st2.HashedFiles != 0 || st2.PrunedFiles != 0 {
		t.Fatalf("unexpected incremental stats: %+v", st2)
	}
	if mem.OpenCalls.Load() != 3 {
		t.Fatalf("OpenCalls must NOT increase for unchanged files: want 3, got %d", mem.OpenCalls.Load())
	}

	f1After, err := st.GetIndexedFile(ctx, "ep-inc", "dir/file1.txt")
	if err != nil {
		t.Fatalf("get file1 after reindex: %v", err)
	}
	if f1After.SHA256 != f1.SHA256 || f1After.MD5 != f1.MD5 || f1After.ScanGen != 2 {
		t.Fatalf("cached hashes lost on reindex: %+v", f1After)
	}

	// 3. Modify 1 file and delete 1 file: only modified file re-hashed, deleted file pruned.
	putMemFile(t, mem, "dir/file2.txt", "content-two-MODIFIED", t0.Add(10*time.Second))
	if err := mem.Delete(ctx, "file3.txt", false); err != nil {
		t.Fatalf("delete file3: %v", err)
	}

	st3, err := idx.IndexEndpoint(ctx, "ep-inc", p, "", opts)
	if err != nil {
		t.Fatalf("third IndexEndpoint: %v", err)
	}
	if st3.FilesSeen != 2 || st3.HashedFiles != 1 || st3.PrunedFiles != 1 {
		t.Fatalf("unexpected modify+prune stats: %+v", st3)
	}
	if mem.OpenCalls.Load() != 4 {
		t.Fatalf("expected exactly 1 additional OpenCall (total 4), got %d", mem.OpenCalls.Load())
	}

	f2, err := st.GetIndexedFile(ctx, "ep-inc", "dir/file2.txt")
	if err != nil {
		t.Fatalf("get file2: %v", err)
	}
	if f2.SHA256 != sha256Hex("content-two-MODIFIED") || f2.MD5 != md5Hex("content-two-MODIFIED") {
		t.Fatalf("file2 re-hash mismatch: sha=%s md5=%s", f2.SHA256, f2.MD5)
	}

	if _, err := st.GetIndexedFile(ctx, "ep-inc", "file3.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected deleted file3.txt to be pruned, got err=%v", err)
	}
}

func TestIndexer_IgnoreRulesAndPrefixScoping(t *testing.T) {
	ctx := context.Background()
	st := setupStoreAndEndpoint(t, "ep-ignore")
	mem := providertest.NewMemoryProvider("ep-ignore", domain.ProviderLocal)
	t0 := time.Date(2026, 5, 2, 8, 0, 0, 0, time.UTC)

	putMemFile(t, mem, "root.txt", "outside prefix", t0)
	putMemFile(t, mem, "work/keep.txt", "keep me", t0)
	putMemFile(t, mem, "work/.DS_Store", "junk", t0)
	putMemFile(t, mem, "work/draft.tmp", "temp", t0)
	putMemFile(t, mem, "work/cache/nested.bin", "cached", t0)
	putMemFile(t, mem, "work/old.bak", "backup", t0)
	putMemFile(t, mem, "work/important.bak", "negated keep", t0)
	putMemFile(t, mem, "work/.clouddock_trash/deleted.txt", "trash", t0)

	idx := indexer.New(st, nil)
	// First index entire endpoint so root.txt is in DB.
	if _, err := idx.IndexEndpoint(ctx, "ep-ignore", mem, "", indexer.Options{}); err != nil {
		t.Fatalf("full index: %v", err)
	}

	// Now index only under prefix "work" with custom ignore rules.
	stats, err := idx.IndexEndpoint(ctx, "ep-ignore", mem, "work", indexer.Options{
		IgnoreRules: []string{"cache/", "*.bak", "!important.bak"},
	})
	if err != nil {
		t.Fatalf("prefix index: %v", err)
	}
	if stats.FilesSeen != 2 {
		t.Fatalf("expected 2 non-ignored files under work (keep.txt, important.bak), got %d", stats.FilesSeen)
	}

	// root.txt outside "work" must NOT be pruned.
	if _, err := st.GetIndexedFile(ctx, "ep-ignore", "root.txt"); err != nil {
		t.Fatalf("root.txt outside prefix should remain indexed: %v", err)
	}
	// Ignored files must not exist under "work" after pruning.
	for _, ignored := range []string{"work/.DS_Store", "work/draft.tmp", "work/cache/nested.bin", "work/old.bak", "work/.clouddock_trash/deleted.txt"} {
		if _, err := st.GetIndexedFile(ctx, "ep-ignore", ignored); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("ignored path %q should not be in index, err=%v", ignored, err)
		}
	}
	for _, kept := range []string{"work/keep.txt", "work/important.bak"} {
		if _, err := st.GetIndexedFile(ctx, "ep-ignore", kept); err != nil {
			t.Fatalf("kept path %q missing from index: %v", kept, err)
		}
	}
}

func TestIndexer_CancellationLeavesDBConsistentWithoutPruning(t *testing.T) {
	ctx := context.Background()
	st := setupStoreAndEndpoint(t, "ep-cancel")
	mem := providertest.NewMemoryProvider("ep-cancel", domain.ProviderWebDAV)
	p := &noHashProvider{MemoryProvider: mem, supportsQuota: false}

	t0 := time.Date(2026, 5, 3, 9, 0, 0, 0, time.UTC)
	putMemFile(t, mem, "f1.txt", "one", t0)
	putMemFile(t, mem, "f2.txt", "two", t0)
	putMemFile(t, mem, "f3.txt", "three", t0)
	putMemFile(t, mem, "f4.txt", "four", t0)
	putMemFile(t, mem, "stale.txt", "will-be-deleted-on-remote", t0)

	idx := indexer.New(st, events.NewBus(16))
	if _, err := idx.IndexEndpoint(ctx, "ep-cancel", p, "", indexer.Options{ComputeMissingHash: true}); err != nil {
		t.Fatalf("initial index: %v", err)
	}

	// Delete stale.txt on provider and modify f1..f4 so they require Open during scan 2.
	_ = mem.Delete(ctx, "stale.txt", false)
	for _, name := range []string{"f1.txt", "f2.txt", "f3.txt", "f4.txt"} {
		putMemFile(t, mem, name, "updated-"+name, t0.Add(time.Minute))
	}

	cancelCtx, cancel := context.WithCancel(ctx)
	var opens atomic.Int32
	mem.FailOnOpen = func(relPath string) error {
		if opens.Add(1) >= 3 {
			cancel()
			return context.Canceled
		}
		return nil
	}

	stats, err := idx.IndexEndpoint(cancelCtx, "ep-cancel", p, "", indexer.Options{
		ComputeMissingHash: true,
		BatchSize:          2,
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if stats.PrunedFiles != 0 {
		t.Fatalf("expected 0 pruned files on cancellation, got %d", stats.PrunedFiles)
	}

	// Stale file MUST still be in DB because pruning is forbidden on incomplete/canceled walk!
	if _, err := st.GetIndexedFile(ctx, "ep-cancel", "stale.txt"); err != nil {
		t.Fatalf("stale.txt should NOT have been pruned on canceled walk: %v", err)
	}
	// Batch 1 (f1.txt, f2.txt) was flushed cleanly and updated to scan_gen=2.
	f1, err := st.GetIndexedFile(ctx, "ep-cancel", "f1.txt")
	if err != nil {
		t.Fatalf("get f1.txt: %v", err)
	}
	if f1.ScanGen != 2 || f1.SHA256 != sha256Hex("updated-f1.txt") {
		t.Fatalf("f1.txt not consistently flushed before cancel: %+v", f1)
	}
}

func TestIndexer_ErrorPathsAndComputeMissingHashFalse(t *testing.T) {
	ctx := context.Background()
	st := setupStoreAndEndpoint(t, "ep-err")
	mem := providertest.NewMemoryProvider("ep-err", domain.ProviderFTP)
	p := &noHashProvider{MemoryProvider: mem, supportsQuota: true, failQuota: errors.New("quota unavailable")}
	putMemFile(t, mem, "a.txt", "hello", time.Now().UTC())

	idx := indexer.New(st, events.NewBus(8))

	// Invalid inputs.
	if _, err := idx.IndexEndpoint(ctx, "", p, "", indexer.Options{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for empty endpointID, got %v", err)
	}
	if _, err := idx.IndexEndpoint(ctx, "ep-err", nil, "", indexer.Options{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for nil provider, got %v", err)
	}
	if _, err := idx.IndexEndpoint(ctx, "ep-err", p, "../escape", indexer.Options{}); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("expected ErrPathTraversal for bad prefix, got %v", err)
	}
	if _, err := idx.IndexEndpoint(ctx, "unknown-ep", p, "", indexer.Options{}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for unknown endpoint, got %v", err)
	}

	// Already canceled context.
	cCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := idx.IndexEndpoint(cCtx, "ep-err", p, "", indexer.Options{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// List failure returns error without pruning.
	p.failList = io.ErrUnexpectedEOF
	if _, err := idx.IndexEndpoint(ctx, "ep-err", p, "", indexer.Options{}); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected list error, got %v", err)
	}
	p.failList = nil

	// ComputeMissingHash=false indexes metadata without OpenCalls, and handles non-fatal quota error.
	stRes, err := idx.IndexEndpoint(ctx, "ep-err", p, "", indexer.Options{ComputeMissingHash: false})
	if err != nil {
		t.Fatalf("IndexEndpoint with ComputeMissingHash=false: %v", err)
	}
	if stRes.FilesSeen != 1 || stRes.HashedFiles != 0 || mem.OpenCalls.Load() != 0 {
		t.Fatalf("unexpected stats/opens: stats=%+v opens=%d", stRes, mem.OpenCalls.Load())
	}
}
