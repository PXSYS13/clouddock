package replicator

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/events"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/providertest"
	"github.com/PXSYS13/clouddock/internal/store"
)

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "clouddock.db"))
	if err != nil {
		t.Fatalf("open test store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func putMemFile(t *testing.T, p *providertest.MemoryProvider, relPath string, content []byte, modTime time.Time) domain.Entry {
	t.Helper()
	entry, err := p.Put(context.Background(), relPath, bytes.NewReader(content), int64(len(content)), provider.PutOptions{
		ModTime:   modTime,
		Overwrite: true,
	})
	if err != nil {
		t.Fatalf("put %s: %v", relPath, err)
	}
	return entry
}

func readMemFile(t *testing.T, p provider.StorageProvider, relPath string) []byte {
	t.Helper()
	rc, _, err := p.Open(context.Background(), relPath, 0)
	if err != nil {
		t.Fatalf("open %s: %v", relPath, err)
	}
	defer func() { _ = rc.Close() }()
	data, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read %s: %v", relPath, err)
	}
	return data
}

func sha256Of(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// noHashPutProvider wraps MemoryProvider and clears returned Put hashes so verification
// exercises the read-back Open() path (e.g. WebDAV/FTP/SFTP targets).
type noHashPutProvider struct {
	*providertest.MemoryProvider
}

func (p *noHashPutProvider) Put(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
	entry, err := p.MemoryProvider.Put(ctx, relPath, r, size, opts)
	if err != nil {
		return entry, err
	}
	entry.Hashes = domain.FileHashes{}
	return entry, nil
}

// badHashPutProvider wraps MemoryProvider and returns a forged SHA-256 in the Put response.
type badHashPutProvider struct {
	*providertest.MemoryProvider
}

func (p *badHashPutProvider) Put(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
	entry, err := p.MemoryProvider.Put(ctx, relPath, r, size, opts)
	if err != nil {
		return entry, err
	}
	entry.Hashes.SHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
	return entry, nil
}

// noHashListProvider wraps MemoryProvider and clears hashes in List() results so
// skip logic is forced to spool and re-check after computing hashes (like local/FTP).
type noHashListProvider struct {
	*providertest.MemoryProvider
}

func (p *noHashListProvider) List(ctx context.Context, dirPath string, opts provider.ListOptions) ([]domain.Entry, error) {
	entries, err := p.MemoryProvider.List(ctx, dirPath, opts)
	if err != nil {
		return nil, err
	}
	for i := range entries {
		entries[i].Hashes = domain.FileHashes{}
	}
	return entries, nil
}

func TestFanOutSingleSourceToThreeTargets(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	bus := events.NewBus(128)
	eng := New(st, bus)

	src := providertest.NewMemoryProvider("src-1", domain.ProviderLocal)
	t1 := providertest.NewMemoryProvider("t-1", domain.ProviderS3)
	t2 := providertest.NewMemoryProvider("t-2", domain.ProviderYaDisk)
	t3 := providertest.NewMemoryProvider("t-3", domain.ProviderWebDAV)

	files := map[string][]byte{
		"alpha.txt":          []byte("alpha-payload-12345"),
		"nested/beta.bin":    []byte("beta-binary-content-999"),
		"nested/deep/c.json": []byte(`{"ok":true,"count":3}`),
		"empty.txt":          []byte(""),
	}
	now := time.Now().UTC().Truncate(time.Second)
	for p, data := range files {
		putMemFile(t, src, "root/"+p, data, now)
	}
	// Reset OpenCalls after seeding.
	src.OpenCalls.Store(0)

	spoolDir := filepath.Join(t.TempDir(), "spool")
	var progMu sync.Mutex
	progressUpdates := 0

	res, err := eng.FanOut(ctx, FanOutRequest{
		RunID: "run-fanout-3way",
		JobID: "job-321",
		Sources: []SourceItem{
			{Prefix: "root", Provider: src},
		},
		Targets: []Target{
			{EndpointID: "t-1", EndpointName: "S3 Vault", Prefix: "bkp/s3", Provider: t1},
			{EndpointID: "t-2", EndpointName: "YaDisk", Prefix: "", Provider: t2},
			{EndpointID: "t-3", EndpointName: "NAS WebDAV", Prefix: "mirror", Provider: t3},
		},
		VerifySHA256: true,
		Concurrency:  4,
		TempDir:      spoolDir,
		ProgressFn: func(p domain.TaskProgress) {
			progMu.Lock()
			progressUpdates++
			progMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("FanOut failed: %v", err)
	}

	if res.Run.Status != "completed" {
		t.Fatalf("Run.Status = %q, want completed", res.Run.Status)
	}
	if res.ErrorsCount != 0 {
		t.Fatalf("ErrorsCount = %d, want 0", res.ErrorsCount)
	}
	if res.TotalFiles != int64(len(files)) {
		t.Fatalf("TotalFiles = %d, want %d", res.TotalFiles, len(files))
	}

	// Single-read spool invariant: source must be opened ONCE per file despite 3 targets!
	if got := src.OpenCalls.Load(); got != int64(len(files)) {
		t.Fatalf("src.OpenCalls = %d, want %d (single-read spool violated)", got, len(files))
	}

	// Verify identical files on all 3 targets.
	targetChecks := []struct {
		id     string
		prefix string
		prov   *providertest.MemoryProvider
	}{
		{"t-1", "bkp/s3", t1},
		{"t-2", "", t2},
		{"t-3", "mirror", t3},
	}
	for _, tc := range targetChecks {
		stTarget := res.TargetStates[tc.id]
		if stTarget.State != domain.TaskCompleted || !stTarget.Verified || stTarget.FilesDone != int64(len(files)) {
			t.Errorf("TargetStates[%s] = %+v, want completed & verified & FilesDone=%d", tc.id, stTarget, len(files))
		}
		if tc.prov.OpenCalls.Load() != 0 {
			t.Errorf("target %s OpenCalls = %d, want 0 when Put returns SHA256", tc.id, tc.prov.OpenCalls.Load())
		}
		for rel, wantData := range files {
			dstPath, _ := provider.JoinRel(tc.prefix, rel)
			gotData := readMemFile(t, tc.prov, dstPath)
			if !bytes.Equal(gotData, wantData) {
				t.Errorf("target %s file %s content mismatch: got %q want %q", tc.id, dstPath, gotData, wantData)
			}
		}
	}

	// Verify spool dir has zero leftover temp files.
	leftover, err := os.ReadDir(spoolDir)
	if err != nil {
		t.Fatalf("read spool dir: %v", err)
	}
	if len(leftover) != 0 {
		t.Fatalf("expected 0 leftover spool files, got %d", len(leftover))
	}

	// Verify store persistence and bus events.
	storedRun, err := st.GetRun(ctx, "run-fanout-3way")
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if storedRun.Status != "completed" || storedRun.ErrorsCount != 0 {
		t.Fatalf("stored run = %+v, want completed", storedRun)
	}
	items, err := st.ListRunItems(ctx, "run-fanout-3way", "ok")
	if err != nil {
		t.Fatalf("ListRunItems: %v", err)
	}
	if len(items) != len(files)*3 {
		t.Fatalf("ok run items = %d, want %d", len(items), len(files)*3)
	}
	if progressUpdates == 0 || len(bus.Recent(10)) == 0 {
		t.Fatalf("expected progress callbacks (%d) and bus events (%d)", progressUpdates, len(bus.Recent(10)))
	}

	// Second run: all 3 targets already have identical Size + SHA256 -> skip all without opening source or putting.
	t1PutBefore := t1.PutCalls.Load()
	srcOpenBefore := src.OpenCalls.Load()
	res2, err := eng.FanOut(ctx, FanOutRequest{
		Sources: []SourceItem{{Prefix: "root", Provider: src}},
		Targets: []Target{
			{EndpointID: "t-1", Prefix: "bkp/s3", Provider: t1},
			{EndpointID: "t-2", Prefix: "", Provider: t2},
			{EndpointID: "t-3", Prefix: "mirror", Provider: t3},
		},
		VerifySHA256: true,
	})
	if err != nil {
		t.Fatalf("2nd FanOut failed: %v", err)
	}
	if res2.Run.Status != "completed" {
		t.Fatalf("2nd Run.Status = %q, want completed", res2.Run.Status)
	}
	if t1.PutCalls.Load() != t1PutBefore {
		t.Fatalf("expected 0 new puts on identical target, got %d", t1.PutCalls.Load()-t1PutBefore)
	}
	if src.OpenCalls.Load() != srcOpenBefore {
		t.Fatalf("expected 0 new source opens when all targets skipped, got %d", src.OpenCalls.Load()-srcOpenBefore)
	}
}

func TestFanOutRecheckSkipWhenSourceListHasNoHash(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	eng := New(st, nil)

	rawSrc := providertest.NewMemoryProvider("src-nohash", domain.ProviderLocal)
	tgt := providertest.NewMemoryProvider("tgt-1", domain.ProviderS3)

	data := []byte("already-uploaded-data")
	now := time.Now().UTC()
	putMemFile(t, rawSrc, "file.txt", data, now)
	putMemFile(t, tgt, "file.txt", data, now)
	tgt.PutCalls.Store(0)

	res, err := eng.FanOut(ctx, FanOutRequest{
		Sources:      []SourceItem{{Provider: &noHashListProvider{MemoryProvider: rawSrc}}},
		Targets:      []Target{{EndpointID: "tgt-1", Provider: tgt}},
		VerifySHA256: true,
	})
	if err != nil {
		t.Fatalf("FanOut failed: %v", err)
	}
	if res.Run.Status != "completed" {
		t.Fatalf("Run.Status = %q, want completed", res.Run.Status)
	}
	if tgt.PutCalls.Load() != 0 {
		t.Fatalf("tgt.PutCalls = %d, want 0 (should skip after spool hash match)", tgt.PutCalls.Load())
	}
	skipped, err := st.ListRunItems(ctx, res.Run.ID, "skipped")
	if err != nil || len(skipped) != 1 {
		t.Fatalf("expected 1 skipped run item, got %d (err=%v)", len(skipped), err)
	}
}

func TestFanOutPartialFailureIsolation(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	eng := New(st, events.NewBus(32))

	src := providertest.NewMemoryProvider("src", domain.ProviderLocal)
	t1 := providertest.NewMemoryProvider("t1", domain.ProviderS3)
	t2 := providertest.NewMemoryProvider("t2", domain.ProviderYaDisk)
	t3 := providertest.NewMemoryProvider("t3", domain.ProviderDropbox)

	t2.FailOnPut = func(relPath string) error {
		return errors.New("injected disk quota exceeded on target 2")
	}

	now := time.Now().UTC()
	putMemFile(t, src, "doc1.txt", []byte("one"), now)
	putMemFile(t, src, "doc2.txt", []byte("two"), now)
	putMemFile(t, src, "sub/doc3.txt", []byte("three"), now)

	res, err := eng.FanOut(ctx, FanOutRequest{
		RunID: "run-partial",
		Sources: []SourceItem{
			{Provider: src},
		},
		Targets: []Target{
			{EndpointID: "t1", EndpointName: "Target 1", Provider: t1},
			{EndpointID: "t2", EndpointName: "Target 2", Provider: t2},
			{EndpointID: "t3", EndpointName: "Target 3", Provider: t3},
		},
		VerifySHA256: true,
	})
	if err != nil {
		t.Fatalf("FanOut returned unexpected error: %v", err)
	}

	if res.Run.Status != "partial" {
		t.Fatalf("Run.Status = %q, want partial", res.Run.Status)
	}
	if res.ErrorsCount != 3 {
		t.Fatalf("ErrorsCount = %d, want 3", res.ErrorsCount)
	}
	if res.TargetStates["t1"].State != domain.TaskCompleted || res.TargetStates["t1"].FilesDone != 3 {
		t.Fatalf("Target 1 state = %+v, want completed with 3 files", res.TargetStates["t1"])
	}
	if res.TargetStates["t3"].State != domain.TaskCompleted || res.TargetStates["t3"].FilesDone != 3 {
		t.Fatalf("Target 3 state = %+v, want completed with 3 files", res.TargetStates["t3"])
	}
	if res.TargetStates["t2"].State != domain.TaskFailed || res.TargetStates["t2"].Error == "" {
		t.Fatalf("Target 2 state = %+v, want failed with error", res.TargetStates["t2"])
	}

	// Verify Targets 1 & 3 actually received all files.
	for _, rel := range []string{"doc1.txt", "doc2.txt", "sub/doc3.txt"} {
		if _, err := t1.Stat(ctx, rel); err != nil {
			t.Errorf("t1 missing %s: %v", rel, err)
		}
		if _, err := t3.Stat(ctx, rel); err != nil {
			t.Errorf("t3 missing %s: %v", rel, err)
		}
		if _, err := t2.Stat(ctx, rel); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("t2 should not have %s, got err=%v", rel, err)
		}
	}

	errItems, err := st.ListRunItems(ctx, "run-partial", "error")
	if err != nil {
		t.Fatalf("ListRunItems error: %v", err)
	}
	if len(errItems) != 3 {
		t.Fatalf("expected 3 error run items for Target 2, got %d", len(errItems))
	}
	for _, it := range errItems {
		if it.TargetEndpointID != "t2" || it.ErrorText == "" {
			t.Errorf("unexpected error item: %+v", it)
		}
	}

	// All targets failing must produce status == "failed".
	t1Fail := providertest.NewMemoryProvider("tf1", domain.ProviderS3)
	t1Fail.FailOnPut = func(string) error { return errors.New("boom") }
	resAllFail, err := eng.FanOut(ctx, FanOutRequest{
		Sources: []SourceItem{{Provider: src}},
		Targets: []Target{{EndpointID: "tf1", Provider: t1Fail}},
	})
	if err != nil {
		t.Fatalf("FanOut all-fail returned err: %v", err)
	}
	if resAllFail.Run.Status != "failed" {
		t.Fatalf("all-fail Run.Status = %q, want failed", resAllFail.Run.Status)
	}
}

func TestFanOutVerifySHA256DetectsCorruptTarget(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	eng := New(st, nil)

	src := providertest.NewMemoryProvider("src", domain.ProviderLocal)
	putMemFile(t, src, "secret.dat", []byte("integrity-sensitive-bytes"), time.Now().UTC())

	// Case 1: Target without Put response hash + CorruptOnRead=true -> read-back detects corruption and deletes remote copy.
	rawCorrupt := providertest.NewMemoryProvider("t-corrupt", domain.ProviderWebDAV)
	rawCorrupt.CorruptOnRead = true
	corruptTarget := &noHashPutProvider{MemoryProvider: rawCorrupt}

	goodTarget := providertest.NewMemoryProvider("t-good", domain.ProviderS3)

	res, err := eng.FanOut(ctx, FanOutRequest{
		RunID: "run-verify-corrupt",
		Sources: []SourceItem{
			{Provider: src},
		},
		Targets: []Target{
			{EndpointID: "t-corrupt", Provider: corruptTarget},
			{EndpointID: "t-good", Provider: goodTarget},
		},
		VerifySHA256: true,
	})
	if err != nil {
		t.Fatalf("FanOut failed: %v", err)
	}
	if res.Run.Status != "partial" {
		t.Fatalf("Run.Status = %q, want partial", res.Run.Status)
	}
	if res.TargetStates["t-corrupt"].State != domain.TaskFailed || res.TargetStates["t-corrupt"].Verified {
		t.Fatalf("t-corrupt state = %+v, want failed & unverified", res.TargetStates["t-corrupt"])
	}
	if res.TargetStates["t-good"].State != domain.TaskCompleted || !res.TargetStates["t-good"].Verified {
		t.Fatalf("t-good state = %+v, want completed & verified", res.TargetStates["t-good"])
	}
	// Corrupt remote copy MUST have been deleted!
	if _, err := rawCorrupt.Stat(ctx, "secret.dat"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("corrupt copy on t-corrupt was not deleted: err=%v", err)
	}
	if rawCorrupt.DeleteCalls.Load() != 1 {
		t.Fatalf("expected 1 delete call on corrupt target, got %d", rawCorrupt.DeleteCalls.Load())
	}

	verifyFailItems, err := st.ListRunItems(ctx, "run-verify-corrupt", "verify_fail")
	if err != nil {
		t.Fatalf("ListRunItems verify_fail: %v", err)
	}
	if len(verifyFailItems) != 1 || verifyFailItems[0].TargetEndpointID != "t-corrupt" {
		t.Fatalf("expected 1 verify_fail item for t-corrupt, got %+v", verifyFailItems)
	}

	// Case 2: Target returns wrong SHA256 directly in Put response -> caught without Open and deleted.
	rawBadPut := providertest.NewMemoryProvider("t-badput", domain.ProviderS3)
	res2, err := eng.FanOut(ctx, FanOutRequest{
		RunID:        "run-verify-badput",
		Sources:      []SourceItem{{Provider: src}},
		Targets:      []Target{{EndpointID: "t-badput", Provider: &badHashPutProvider{MemoryProvider: rawBadPut}}},
		VerifySHA256: true,
	})
	if err != nil {
		t.Fatalf("FanOut badput failed: %v", err)
	}
	if res2.Run.Status != "failed" {
		t.Fatalf("badput Run.Status = %q, want failed", res2.Run.Status)
	}
	if _, err := rawBadPut.Stat(ctx, "secret.dat"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("badput corrupt copy not deleted: err=%v", err)
	}

	// Case 3: Source itself corrupts on read -> caught during spool before any target write.
	corruptSrc := providertest.NewMemoryProvider("src-corrupt", domain.ProviderLocal)
	putMemFile(t, corruptSrc, "bad.bin", []byte("original-content"), time.Now().UTC())
	corruptSrc.CorruptOnRead = true
	cleanTgt := providertest.NewMemoryProvider("t-clean", domain.ProviderS3)
	res3, err := eng.FanOut(ctx, FanOutRequest{
		Sources:      []SourceItem{{Provider: corruptSrc}},
		Targets:      []Target{{EndpointID: "t-clean", Provider: cleanTgt}},
		VerifySHA256: true,
	})
	if err != nil {
		t.Fatalf("FanOut corrupt source returned err: %v", err)
	}
	if res3.Run.Status != "failed" || cleanTgt.PutCalls.Load() != 0 {
		t.Fatalf("expected failed run with 0 puts on target, got status=%q puts=%d", res3.Run.Status, cleanTgt.PutCalls.Load())
	}
}

func TestFanOutMultiSourcePinnedFolders(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	eng := New(st, nil)

	docs := providertest.NewMemoryProvider("pin-docs", domain.ProviderLocal)
	photos := providertest.NewMemoryProvider("pin-photos", domain.ProviderLocal)
	tgt1 := providertest.NewMemoryProvider("cloud-1", domain.ProviderS3)
	tgt2 := providertest.NewMemoryProvider("cloud-2", domain.ProviderYaDisk)

	now := time.Now().UTC()
	putMemFile(t, docs, "taxes/2026.pdf", []byte("pdf-bytes"), now)
	putMemFile(t, docs, "debug.log", []byte("ignored-log"), now)
	putMemFile(t, docs, "cache/temp.dat", []byte("ignored-dir"), now)
	putMemFile(t, docs, ".DS_Store", []byte("ignored-default"), now)
	putMemFile(t, photos, "trip/img1.jpg", []byte("jpeg-bytes"), now)

	res, err := eng.FanOut(ctx, FanOutRequest{
		Sources: []SourceItem{
			{Label: "Documents", Provider: docs, IgnoreRules: []string{"*.log", "cache/"}},
			{Label: "Photos", Provider: photos},
		},
		Targets: []Target{
			{EndpointID: "cloud-1", Prefix: "pinned", Provider: tgt1},
			{EndpointID: "cloud-2", Prefix: "", Provider: tgt2},
		},
		VerifySHA256: true,
	})
	if err != nil {
		t.Fatalf("multi-source FanOut failed: %v", err)
	}
	if res.Run.Status != "completed" || res.TotalFiles != 2 {
		t.Fatalf("got status=%q TotalFiles=%d, want completed & 2", res.Run.Status, res.TotalFiles)
	}

	if got := readMemFile(t, tgt1, "pinned/Documents/taxes/2026.pdf"); string(got) != "pdf-bytes" {
		t.Errorf("tgt1 Documents content = %q", got)
	}
	if got := readMemFile(t, tgt1, "pinned/Photos/trip/img1.jpg"); string(got) != "jpeg-bytes" {
		t.Errorf("tgt1 Photos content = %q", got)
	}
	if got := readMemFile(t, tgt2, "Documents/taxes/2026.pdf"); string(got) != "pdf-bytes" {
		t.Errorf("tgt2 Documents content = %q", got)
	}
	if _, err := tgt1.Stat(ctx, "pinned/Documents/debug.log"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("ignored file debug.log should not exist on tgt1")
	}
	if _, err := tgt1.Stat(ctx, "pinned/Documents/cache/temp.dat"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("ignored dir cache/temp.dat should not exist on tgt1")
	}
}

func TestArchivePullTwoCloudsAndSkipIdentical(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	bus := events.NewBus(64)
	eng := New(st, bus)

	cloudA := providertest.NewMemoryProvider("ep-yadisk", domain.ProviderYaDisk)
	cloudB := providertest.NewMemoryProvider("ep-gdrive", domain.ProviderGDrive)
	dest := providertest.NewMemoryProvider("ep-local-archive", domain.ProviderLocal)

	now := time.Now().UTC().Truncate(time.Second)
	putMemFile(t, cloudA, "work/report.docx", []byte("report-v1"), now)
	putMemFile(t, cloudA, "work/budget.xlsx", []byte("budget-v1"), now)
	putMemFile(t, cloudB, "photos/sunset.png", []byte("png-data"), now)
	cloudA.OpenCalls.Store(0)
	cloudB.OpenCalls.Store(0)

	// 1st run: pull all 3 files from 2 clouds.
	res1, err := eng.ArchivePull(ctx, ArchivePullRequest{
		RunID: "pull-run-1",
		Sources: []ArchivePullSource{
			{EndpointID: "ep-yadisk", Slug: "yandex-disk", Prefix: "work", Provider: cloudA},
			{EndpointID: "ep-gdrive", Slug: "google-drive", Prefix: "", Provider: cloudB},
		},
		Dest:         dest,
		DestPrefix:   "archive/2026",
		VerifySHA256: true,
	})
	if err != nil {
		t.Fatalf("1st ArchivePull failed: %v", err)
	}
	if res1.Run.Status != "completed" || res1.TotalFiles != 3 || res1.ErrorsCount != 0 {
		t.Fatalf("1st pull result = %+v", res1)
	}
	if got := readMemFile(t, dest, "archive/2026/yandex-disk/report.docx"); string(got) != "report-v1" {
		t.Errorf("unexpected report.docx content: %q", got)
	}
	if got := readMemFile(t, dest, "archive/2026/google-drive/photos/sunset.png"); string(got) != "png-data" {
		t.Errorf("unexpected sunset.png content: %q", got)
	}

	openABefore := cloudA.OpenCalls.Load()
	openBBefore := cloudB.OpenCalls.Load()
	destPutBefore := dest.PutCalls.Load()

	// 2nd run: identical files MUST be skipped (0 new Open calls, 0 new Put calls).
	res2, err := eng.ArchivePull(ctx, ArchivePullRequest{
		RunID: "pull-run-2",
		Sources: []ArchivePullSource{
			{EndpointID: "ep-yadisk", Slug: "yandex-disk", Prefix: "work", Provider: cloudA},
			{EndpointID: "ep-gdrive", Slug: "google-drive", Prefix: "", Provider: cloudB},
		},
		Dest:         dest,
		DestPrefix:   "archive/2026",
		VerifySHA256: true,
	})
	if err != nil {
		t.Fatalf("2nd ArchivePull failed: %v", err)
	}
	if res2.Run.Status != "completed" || res2.TotalFiles != 3 {
		t.Fatalf("2nd pull result = %+v", res2)
	}
	if cloudA.OpenCalls.Load() != openABefore || cloudB.OpenCalls.Load() != openBBefore {
		t.Fatalf("expected 0 source opens on 2nd run, got deltaA=%d deltaB=%d",
			cloudA.OpenCalls.Load()-openABefore, cloudB.OpenCalls.Load()-openBBefore)
	}
	if dest.PutCalls.Load() != destPutBefore {
		t.Fatalf("expected 0 dest puts on 2nd run, got %d", dest.PutCalls.Load()-destPutBefore)
	}
	skippedItems, err := st.ListRunItems(ctx, "pull-run-2", "skipped")
	if err != nil || len(skippedItems) != 3 {
		t.Fatalf("expected 3 skipped items in pull-run-2, got %d (err=%v)", len(skippedItems), err)
	}

	// Modify one file on cloudA -> 3rd run pulls ONLY the modified file.
	putMemFile(t, cloudA, "work/report.docx", []byte("report-v2-updated"), now.Add(time.Minute))
	res3, err := eng.ArchivePull(ctx, ArchivePullRequest{
		RunID: "pull-run-3",
		Sources: []ArchivePullSource{
			{EndpointID: "ep-yadisk", Slug: "yandex-disk", Prefix: "work", Provider: cloudA},
			{EndpointID: "ep-gdrive", Slug: "google-drive", Prefix: "", Provider: cloudB},
		},
		Dest:         dest,
		DestPrefix:   "archive/2026",
		VerifySHA256: true,
	})
	if err != nil {
		t.Fatalf("3rd ArchivePull failed: %v", err)
	}
	if res3.Run.Status != "completed" {
		t.Fatalf("3rd pull status = %q", res3.Run.Status)
	}
	if dest.PutCalls.Load() != destPutBefore+1 {
		t.Fatalf("expected exactly 1 put on 3rd run, got %d", dest.PutCalls.Load()-destPutBefore)
	}
	if got := readMemFile(t, dest, "archive/2026/yandex-disk/report.docx"); string(got) != "report-v2-updated" {
		t.Fatalf("updated report content = %q", got)
	}

	// Partial failure isolation in ArchivePull: cloudB corrupts on read, cloudA still succeeds.
	cloudB.CorruptOnRead = true
	putMemFile(t, cloudB, "photos/new.png", []byte("corrupt-me"), now)
	res4, err := eng.ArchivePull(ctx, ArchivePullRequest{
		RunID: "pull-run-partial",
		Sources: []ArchivePullSource{
			{EndpointID: "ep-yadisk", Slug: "yandex-disk", Prefix: "work", Provider: cloudA},
			{EndpointID: "ep-gdrive", Slug: "google-drive", Prefix: "", Provider: cloudB},
		},
		Dest:         dest,
		DestPrefix:   "archive/2026",
		VerifySHA256: true,
	})
	if err != nil {
		t.Fatalf("4th ArchivePull returned err: %v", err)
	}
	if res4.Run.Status != "partial" {
		t.Fatalf("4th pull status = %q, want partial", res4.Run.Status)
	}
	if _, err := dest.Stat(ctx, "archive/2026/google-drive/photos/new.png"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("corrupted archive download should not be written to dest: err=%v", err)
	}
}

func TestArchiveEntriesMatchAndValidationErrors(t *testing.T) {
	now := time.Now().UTC()
	h := sha256Of([]byte("abc"))
	if !archiveEntriesMatch(
		domain.Entry{Size: 3, Hashes: domain.FileHashes{SHA256: h}},
		domain.Entry{Size: 3, Hashes: domain.FileHashes{SHA256: h}},
	) {
		t.Error("expected SHA256 match")
	}
	if !archiveEntriesMatch(
		domain.Entry{Size: 3, Hashes: domain.FileHashes{MD5: "aaa"}},
		domain.Entry{Size: 3, Hashes: domain.FileHashes{MD5: "AAA"}},
	) {
		t.Error("expected MD5 match")
	}
	if !archiveEntriesMatch(
		domain.Entry{Size: 3, ModTime: now},
		domain.Entry{Size: 3, ModTime: now.Add(time.Second)},
	) {
		t.Error("expected mtime tolerance match")
	}
	if archiveEntriesMatch(
		domain.Entry{Size: 3, ModTime: now},
		domain.Entry{Size: 3, ModTime: now.Add(10 * time.Second)},
	) {
		t.Error("expected mtime mismatch outside 2s")
	}

	eng := New(nil, nil)
	ctx := context.Background()
	p := providertest.NewMemoryProvider("p1", domain.ProviderLocal)

	if _, err := eng.FanOut(ctx, FanOutRequest{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("empty FanOut = %v, want ErrInvalidInput", err)
	}
	if _, err := eng.FanOut(ctx, FanOutRequest{
		Sources: []SourceItem{{Provider: p, Prefix: "../escape"}},
		Targets: []Target{{Provider: p}},
	}); !errors.Is(err, domain.ErrPathTraversal) {
		t.Errorf("traversal source prefix = %v, want ErrPathTraversal", err)
	}
	if _, err := eng.FanOut(ctx, FanOutRequest{
		Sources: []SourceItem{{Provider: p}},
		Targets: []Target{
			{EndpointID: "dup", Provider: p},
			{EndpointID: "dup", Provider: p},
		},
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("duplicate target = %v, want ErrInvalidInput", err)
	}
	if _, err := eng.ArchivePull(ctx, ArchivePullRequest{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("empty ArchivePull = %v, want ErrInvalidInput", err)
	}
	if _, err := eng.ArchivePull(ctx, ArchivePullRequest{
		Sources:    []ArchivePullSource{{Provider: p}},
		Dest:       p,
		DestPrefix: "../bad",
	}); !errors.Is(err, domain.ErrPathTraversal) {
		t.Errorf("traversal DestPrefix = %v, want ErrPathTraversal", err)
	}
}

// nonNativeFakeHashProvider has no SHA-256 in Capabilities().NativeHashes, yet Put() returns
// a client-side SHA-256 while Open() serves corrupted bytes (when CorruptOnRead=true).
type nonNativeFakeHashProvider struct {
	*providertest.MemoryProvider
}

func (p *nonNativeFakeHashProvider) Capabilities() provider.Capabilities {
	c := p.MemoryProvider.Capabilities()
	c.NativeHashes = nil
	return c
}

// badListEntryProvider returns an invalid traversal entry alongside a valid entry from List.
type badListEntryProvider struct {
	*providertest.MemoryProvider
}

func (p *badListEntryProvider) List(ctx context.Context, dirPath string, opts provider.ListOptions) ([]domain.Entry, error) {
	entries, err := p.MemoryProvider.List(ctx, dirPath, opts)
	if err != nil {
		return nil, err
	}
	entries = append(entries, domain.Entry{
		Path: "../escape.txt",
		Name: "escape.txt",
		Size: 10,
	})
	return entries, nil
}

func TestFanOutAndArchivePullVerifySHA256NonNativeReadback(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	eng := New(st, nil)

	src := providertest.NewMemoryProvider("src", domain.ProviderLocal)
	putMemFile(t, src, "doc.bin", []byte("must-verify-bytes"), time.Now().UTC())

	rawTarget := providertest.NewMemoryProvider("tgt-webdav", domain.ProviderWebDAV)
	rawTarget.CorruptOnRead = true
	fakeHashTarget := &nonNativeFakeHashProvider{MemoryProvider: rawTarget}

	res, err := eng.FanOut(ctx, FanOutRequest{
		RunID:        "run-nonnative-verify",
		Sources:      []SourceItem{{Provider: src}},
		Targets:      []Target{{EndpointID: "tgt-webdav", Provider: fakeHashTarget}},
		VerifySHA256: true,
	})
	if err != nil {
		t.Fatalf("FanOut unexpected err: %v", err)
	}
	if res.Run.Status != "failed" || res.ErrorsCount != 1 {
		t.Fatalf("expected failed run catching corruption via readback, got status=%q errors=%d", res.Run.Status, res.ErrorsCount)
	}
	if rawTarget.OpenCalls.Load() == 0 {
		t.Fatalf("expected readback Open() on non-native SHA256 provider, got 0 OpenCalls")
	}
	if _, err := rawTarget.Stat(ctx, "doc.bin"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("corrupt target file was not deleted: err=%v", err)
	}
}

func TestFanOutAndArchivePullCanceledMidTransferMarkedCanceled(t *testing.T) {
	st := openTestStore(t)
	eng := New(st, nil)

	src := providertest.NewMemoryProvider("src", domain.ProviderLocal)
	now := time.Now().UTC()
	putMemFile(t, src, "a.bin", []byte("payload-a"), now)
	putMemFile(t, src, "b.bin", []byte("payload-b"), now)

	t.Run("fanout_cancel_mid_put", func(t *testing.T) {
		cancelCtx, cancel := context.WithCancel(context.Background())
		tgt := providertest.NewMemoryProvider("tgt", domain.ProviderS3)
		tgt.FailOnPut = func(relPath string) error {
			cancel()
			return context.Canceled
		}
		spoolDir := filepath.Join(t.TempDir(), "spool")

		res, err := eng.FanOut(cancelCtx, FanOutRequest{
			RunID:       "run-fanout-cancel",
			Sources:     []SourceItem{{Provider: src}},
			Targets:     []Target{{EndpointID: "tgt", Provider: tgt}},
			Concurrency: 1,
			TempDir:     spoolDir,
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if res.Run.Status != "canceled" {
			t.Fatalf("Run.Status = %q, want canceled", res.Run.Status)
		}
		if res.TargetStates["tgt"].State != domain.TaskCanceled {
			t.Fatalf("target state = %q, want canceled", res.TargetStates["tgt"].State)
		}
		stored, getErr := st.GetRun(context.Background(), "run-fanout-cancel")
		if getErr != nil || stored.Status != "canceled" {
			t.Fatalf("stored run = %+v (err=%v), want canceled", stored, getErr)
		}
		leftover, _ := os.ReadDir(spoolDir)
		if len(leftover) != 0 {
			t.Fatalf("expected 0 leftover spool files, got %d", len(leftover))
		}
	})

	t.Run("archive_pull_cancel_mid_put", func(t *testing.T) {
		cancelCtx, cancel := context.WithCancel(context.Background())
		dest := providertest.NewMemoryProvider("dest", domain.ProviderLocal)
		dest.FailOnPut = func(relPath string) error {
			cancel()
			return context.Canceled
		}

		res, err := eng.ArchivePull(cancelCtx, ArchivePullRequest{
			RunID:   "run-pull-cancel",
			Sources: []ArchivePullSource{{EndpointID: "src", Slug: "src", Provider: src}},
			Dest:    dest,
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if res.Run.Status != "canceled" {
			t.Fatalf("Run.Status = %q, want canceled", res.Run.Status)
		}
		stored, getErr := st.GetRun(context.Background(), "run-pull-cancel")
		if getErr != nil || stored.Status != "canceled" {
			t.Fatalf("stored run = %+v (err=%v), want canceled", stored, getErr)
		}
	})
}

func TestArchivePullRecordsPathNormalizationFailures(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	eng := New(st, nil)

	rawSrc := providertest.NewMemoryProvider("src-bad", domain.ProviderS3)
	putMemFile(t, rawSrc, "good.txt", []byte("good-data"), time.Now().UTC())
	dest := providertest.NewMemoryProvider("dest", domain.ProviderLocal)

	res, err := eng.ArchivePull(ctx, ArchivePullRequest{
		RunID: "run-pull-badpath",
		Sources: []ArchivePullSource{
			{EndpointID: "src-bad", Slug: "cloud", Provider: &badListEntryProvider{MemoryProvider: rawSrc}},
		},
		Dest: dest,
	})
	if err != nil {
		t.Fatalf("ArchivePull unexpected err: %v", err)
	}
	if res.ErrorsCount != 1 {
		t.Fatalf("ErrorsCount = %d, want 1 for traversal list entry", res.ErrorsCount)
	}
	errItems, err := st.ListRunItems(ctx, "run-pull-badpath", "error")
	if err != nil || len(errItems) != 1 {
		t.Fatalf("expected 1 recorded error run item, got %d (err=%v)", len(errItems), err)
	}
}
