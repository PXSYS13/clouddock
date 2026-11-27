package versions

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/providertest"
)

func putMemFile(t *testing.T, p *providertest.MemoryProvider, relPath, body string, mod time.Time) {
	t.Helper()
	if _, err := p.Put(context.Background(), relPath, bytes.NewReader([]byte(body)), int64(len(body)), provider.PutOptions{
		ModTime:   mod,
		Overwrite: true,
	}); err != nil {
		t.Fatalf("putMemFile(%q): %v", relPath, err)
	}
}

func readMemFile(t *testing.T, p *providertest.MemoryProvider, relPath string) string {
	t.Helper()
	rc, _, err := p.Open(context.Background(), relPath, 0)
	if err != nil {
		t.Fatalf("readMemFile(%q): %v", relPath, err)
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("readMemFile read %q: %v", relPath, err)
	}
	return string(b)
}

func TestListVersions_EmptyAndMultiVersionSorting(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Empty provider (no .clouddock_versions dir) returns non-nil empty slice.
	emptyProv := providertest.NewMemoryProvider("empty", domain.ProviderS3)
	groups, err := ListVersions(ctx, emptyProv, "team/backup")
	if err != nil {
		t.Fatalf("ListVersions empty: %v", err)
	}
	if groups == nil || len(groups) != 0 {
		t.Fatalf("expected non-nil empty slice, got %#v", groups)
	}

	// Nil provider & traversal prefix rejected.
	if _, err := ListVersions(ctx, nil, ""); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("nil provider err = %v; want ErrInvalidInput", err)
	}
	if _, err := ListVersions(ctx, emptyProv, "../escape"); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("traversal prefix err = %v; want ErrPathTraversal", err)
	}

	// Populate multiple files, collision stamps (-2, -10), legacy stamp, and invalid stray files.
	p := providertest.NewMemoryProvider("ver", domain.ProviderWebDAV)
	mod := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)

	putMemFile(t, p, "proj/.clouddock_versions/20261120-090000/docs/a.txt", "legacy", mod)
	putMemFile(t, p, "proj/.clouddock_versions/20261120-090000-2/docs/a.txt", "legacy-col2", mod)
	putMemFile(t, p, "proj/.clouddock_versions/20261125-100000.000/docs/a.txt", "v2", mod)
	putMemFile(t, p, "proj/.clouddock_versions/20261125-100000.000-2/docs/a.txt", "v3-col2", mod)
	putMemFile(t, p, "proj/.clouddock_versions/20261125-100000.000-10/docs/a.txt", "v4-col10", mod)
	putMemFile(t, p, "proj/.clouddock_versions/20261126-120000.500/alpha.txt", "alpha-v1", mod)
	// Stray / malformed entries under .clouddock_versions must be safely skipped.
	putMemFile(t, p, "proj/.clouddock_versions/stray.txt", "ignore", mod)
	putMemFile(t, p, "proj/.clouddock_versions/not-a-stamp/docs/a.txt", "ignore", mod)
	putMemFile(t, p, "proj/.clouddock_versions/not-a-stamp-2/docs/a.txt", "ignore-badbase", mod)
	putMemFile(t, p, "proj/.clouddock_versions/20261125-100000.000-1/docs/a.txt", "ignore-seq1", mod)
	putMemFile(t, p, "proj/docs/a.txt", "live-file", mod)

	groups, err = ListVersions(ctx, p, "proj")
	if err != nil {
		t.Fatalf("ListVersions populated: %v", err)
	}
	if len(groups) != 2 {
		t.Fatalf("got %d groups; want 2 (%+v)", len(groups), groups)
	}

	// Groups sorted by OriginalPath ASC: alpha.txt before docs/a.txt.
	if groups[0].OriginalPath != "alpha.txt" || len(groups[0].Versions) != 1 {
		t.Fatalf("unexpected group[0]: %+v", groups[0])
	}
	if groups[0].Versions[0].VersionPath != ".clouddock_versions/20261126-120000.500/alpha.txt" {
		t.Errorf("group[0] VersionPath = %q; want relative to prefix", groups[0].Versions[0].VersionPath)
	}

	gDocs := groups[1]
	if gDocs.OriginalPath != "docs/a.txt" || len(gDocs.Versions) != 5 {
		t.Fatalf("unexpected group[1]: %+v", gDocs)
	}

	wantStamps := []string{
		"20261125-100000.000-10",
		"20261125-100000.000-2",
		"20261125-100000.000",
		"20261120-090000-2",
		"20261120-090000",
	}
	for i, want := range wantStamps {
		if gDocs.Versions[i].Stamp != want {
			t.Errorf("docs/a.txt version[%d].Stamp = %q; want %q", i, gDocs.Versions[i].Stamp, want)
		}
	}
	if gDocs.Versions[4].Timestamp != time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC) {
		t.Errorf("legacy timestamp = %v; want 2026-11-20 09:00:00 UTC", gDocs.Versions[4].Timestamp)
	}
}

func TestRestoreVersion_PreserveCurrentAndCollision(t *testing.T) {
	ctx := context.Background()
	p := providertest.NewMemoryProvider("restore", domain.ProviderS3)
	tempDir := t.TempDir()

	fixedNow := time.Date(2026, 11, 27, 4, 0, 0, 500_000_000, time.UTC)
	prevNow := nowUTC
	nowUTC = func() time.Time { return fixedNow }
	t.Cleanup(func() { nowUTC = prevNow })

	v1Time := time.Date(2026, 11, 10, 10, 0, 0, 0, time.UTC)
	liveTime := time.Date(2026, 11, 26, 15, 0, 0, 0, time.UTC)

	putMemFile(t, p, "ws/.clouddock_versions/20261110-100000.000/docs/contract.txt", "version-one-body", v1Time)
	putMemFile(t, p, "ws/docs/contract.txt", "current-live-body", liveTime)
	// Pre-occupy the exact fixedNow stamp to verify collision handling creates -2.
	putMemFile(t, p, "ws/.clouddock_versions/20261127-040000.500/docs/contract.txt", "already-taken", v1Time)

	ent, err := RestoreVersion(
		ctx, p, "ws",
		".clouddock_versions/20261110-100000.000/docs/contract.txt",
		"", // infer original path "docs/contract.txt"
		true,
		tempDir,
	)
	if err != nil {
		t.Fatalf("RestoreVersion: %v", err)
	}
	if ent.Size != int64(len("version-one-body")) {
		t.Errorf("restored entry size = %d; want %d", ent.Size, len("version-one-body"))
	}

	// Live file now matches restored version.
	if got := readMemFile(t, p, "ws/docs/contract.txt"); got != "version-one-body" {
		t.Fatalf("live file = %q; want version-one-body", got)
	}

	// Prior live file was archived into collision-resolved -2 snapshot.
	archivedPath := "ws/.clouddock_versions/20261127-040000.500-2/docs/contract.txt"
	if got := readMemFile(t, p, archivedPath); got != "current-live-body" {
		t.Fatalf("archived live file = %q; want current-live-body", got)
	}

	// Restore to an explicit alternate target when target does not yet exist.
	_, err = RestoreVersion(
		ctx, p, "ws",
		".clouddock_versions/20261110-100000.000/docs/contract.txt",
		"restored/copy.txt",
		true, // live target absent -> no error, no extra archive
		tempDir,
	)
	if err != nil {
		t.Fatalf("RestoreVersion alternate target: %v", err)
	}
	if got := readMemFile(t, p, "ws/restored/copy.txt"); got != "version-one-body" {
		t.Fatalf("alternate target = %q; want version-one-body", got)
	}
}

func TestRestoreVersion_SecurityAndValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := providertest.NewMemoryProvider("sec", domain.ProviderS3)
	putMemFile(t, p, "docs/secret.txt", "top-secret", time.Now().UTC())
	putMemFile(t, p, ".clouddock_versions/20261120-100000.000/docs/ok.txt", "safe-data", time.Now().UTC())
	if err := p.MkdirAll(ctx, "existing_dir"); err != nil {
		t.Fatal(err)
	}
	tempDir := t.TempDir()

	// Nil provider.
	if _, err := RestoreVersion(ctx, nil, "", ".clouddock_versions/20261120-100000.000/docs/ok.txt", "", false, tempDir); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("nil provider err = %v; want ErrInvalidInput", err)
	}

	// Arbitrary file outside .clouddock_versions/ must be rejected.
	if _, err := RestoreVersion(ctx, p, "", "docs/secret.txt", "stolen.txt", false, tempDir); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("non-version path err = %v; want ErrInvalidInput", err)
	}

	// Path traversal in versionPath, targetRelPath, and prefix must be rejected.
	for _, tc := range []struct {
		name   string
		prefix string
		ver    string
		target string
		want   error
	}{
		{name: "traversal in versionPath", ver: ".clouddock_versions/../../docs/secret.txt", want: domain.ErrPathTraversal},
		{name: "traversal in targetRelPath", ver: ".clouddock_versions/20261120-100000.000/docs/ok.txt", target: "../outside.txt", want: domain.ErrPathTraversal},
		{name: "traversal in prefix", prefix: "../bad", ver: ".clouddock_versions/20261120-100000.000/docs/ok.txt", want: domain.ErrPathTraversal},
		{name: "restore into versions dir", ver: ".clouddock_versions/20261120-100000.000/docs/ok.txt", target: ".clouddock_versions/20261127-000000.000/x.txt", want: domain.ErrInvalidInput},
		{name: "restore into versions root", ver: ".clouddock_versions/20261120-100000.000/docs/ok.txt", target: ".clouddock_versions", want: domain.ErrInvalidInput},
		{name: "restore into uppercase versions dir", ver: ".clouddock_versions/20261120-100000.000/docs/ok.txt", target: ".CLOUDDOCK_VERSIONS/20261127-000000.000/x.txt", want: domain.ErrInvalidInput},
		{name: "restore into nested uppercase versions dir", ver: ".clouddock_versions/20261120-100000.000/docs/ok.txt", target: "docs/.CloudDock_Versions/x.txt", want: domain.ErrInvalidInput},
		{name: "prefix inside versions dir", prefix: ".clouddock_versions", ver: ".clouddock_versions/20261120-100000.000/docs/ok.txt", want: domain.ErrInvalidInput},
		{name: "prefix inside uppercase versions dir", prefix: "ws/.CLOUDDOCK_VERSIONS/sub", ver: ".clouddock_versions/20261120-100000.000/docs/ok.txt", want: domain.ErrInvalidInput},
		{name: "malformed versionPath no orig", ver: ".clouddock_versions/20261120-100000.000", want: domain.ErrInvalidInput},
		{name: "invalid non-timestamp stamp in versionPath", ver: ".clouddock_versions/not-a-stamp/docs/ok.txt", want: domain.ErrInvalidInput},
		{name: "invalid collision suffix -1 stamp in versionPath", ver: ".clouddock_versions/20261120-100000.000-1/docs/ok.txt", want: domain.ErrInvalidInput},
		{name: "nested versions dir in versionPath", ver: ".clouddock_versions/20261120-100000.000/.clouddock_versions/a.txt", want: domain.ErrInvalidInput},
		{name: "nested uppercase versions dir in versionPath", ver: ".clouddock_versions/20261120-100000.000/sub/.CLOUDDOCK_VERSIONS/a.txt", want: domain.ErrInvalidInput},
		{name: "missing version file", ver: ".clouddock_versions/20261120-100000.000/docs/missing.txt", want: domain.ErrNotFound},
		{name: "live target is directory with preserveCurrent", ver: ".clouddock_versions/20261120-100000.000/docs/ok.txt", target: "existing_dir", want: domain.ErrInvalidInput},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			preserve := tc.name == "live target is directory with preserveCurrent"
			_, err := RestoreVersion(ctx, p, tc.prefix, tc.ver, tc.target, preserve, tempDir)
			if !errors.Is(err, tc.want) {
				t.Fatalf("%s: err = %v; want %v", tc.name, err, tc.want)
			}
		})
	}

	// ListVersions and PruneVersions also reject prefixes referencing .clouddock_versions (any case or segment).
	for _, badPrefix := range []string{
		".clouddock_versions",
		".CLOUDDOCK_VERSIONS",
		"ws/.clouddock_versions/20261120-100000.000",
		"ws/.CloudDock_Versions/nested",
	} {
		if _, err := ListVersions(ctx, p, badPrefix); !errors.Is(err, domain.ErrInvalidInput) {
			t.Errorf("ListVersions(prefix=%q) err = %v; want ErrInvalidInput", badPrefix, err)
		}
		if _, err := PruneVersions(ctx, p, badPrefix, PrunePolicy{KeepLast: 1}, time.Now().UTC()); !errors.Is(err, domain.ErrInvalidInput) {
			t.Errorf("PruneVersions(prefix=%q) err = %v; want ErrInvalidInput", badPrefix, err)
		}
	}
}

type shaMismatchProvider struct {
	provider.StorageProvider
	tamperPutHash   bool
	noNativeSHA     bool
	corruptReadback bool
}

func (s *shaMismatchProvider) Capabilities() provider.Capabilities {
	caps := s.StorageProvider.Capabilities()
	if s.noNativeSHA {
		caps.NativeHashes = nil
	}
	return caps
}

func (s *shaMismatchProvider) Put(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
	ent, err := s.StorageProvider.Put(ctx, relPath, r, size, opts)
	if err != nil {
		return ent, err
	}
	if s.tamperPutHash {
		ent.Hashes.SHA256 = strings.Repeat("0", 64)
	}
	return ent, nil
}

func (s *shaMismatchProvider) Open(ctx context.Context, relPath string, offset int64) (io.ReadCloser, domain.Entry, error) {
	rc, ent, err := s.StorageProvider.Open(ctx, relPath, offset)
	if err != nil {
		return nil, ent, err
	}
	if s.corruptReadback && !strings.HasPrefix(relPath, VersionsDirName+"/") {
		_ = rc.Close()
		return io.NopCloser(strings.NewReader("corrupted-bytes")), ent, nil
	}
	return rc, ent, nil
}

func TestRestoreVersion_SHA256VerificationPaths(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Trusted native SHA-256 mismatch fails loudly.
	base1 := providertest.NewMemoryProvider("sha1", domain.ProviderS3)
	putMemFile(t, base1, ".clouddock_versions/20261120-100000.000/a.txt", "hello", time.Now().UTC())
	badTrusted := &shaMismatchProvider{StorageProvider: base1, tamperPutHash: true}
	if _, err := RestoreVersion(ctx, badTrusted, "", ".clouddock_versions/20261120-100000.000/a.txt", "", false, t.TempDir()); err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("expected sha256 verification error, got %v", err)
	}

	// 2. Non-native SHA-256 provider uses readback verification and catches corruption.
	base2 := providertest.NewMemoryProvider("sha2", domain.ProviderWebDAV)
	putMemFile(t, base2, ".clouddock_versions/20261120-100000.000/a.txt", "hello", time.Now().UTC())
	badReadback := &shaMismatchProvider{StorageProvider: base2, noNativeSHA: true, corruptReadback: true}
	if _, err := RestoreVersion(ctx, badReadback, "", ".clouddock_versions/20261120-100000.000/a.txt", "", false, t.TempDir()); err == nil || !strings.Contains(err.Error(), "sha256 readback mismatch") {
		t.Fatalf("expected sha256 readback mismatch error, got %v", err)
	}

	// 3. Non-native SHA-256 provider succeeds when readback matches.
	goodReadback := &shaMismatchProvider{StorageProvider: base2, noNativeSHA: true, corruptReadback: false}
	if _, err := RestoreVersion(ctx, goodReadback, "", ".clouddock_versions/20261120-100000.000/a.txt", "", false, t.TempDir()); err != nil {
		t.Fatalf("expected clean readback restore to succeed, got %v", err)
	}
}

func TestPruneVersions_PoliciesDryRunAndLiveSafety(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)

	seed := func(t *testing.T) *providertest.MemoryProvider {
		t.Helper()
		p := providertest.NewMemoryProvider("prune", domain.ProviderS3)
		// Live files that MUST NEVER be touched.
		putMemFile(t, p, "p/docs/report.txt", "live-report-bytes", now)
		putMemFile(t, p, "p/docs/keepme.txt", "live-keepme", now)

		// 4 versions of docs/report.txt: 1d, 5d, 20d, 60d old.
		putMemFile(t, p, "p/.clouddock_versions/20261126-120000.000/docs/report.txt", "11111", now)                // 1 day old (5B)
		putMemFile(t, p, "p/.clouddock_versions/20261122-120000.000/docs/report.txt", "2222222222", now)           // 5 days old (10B)
		putMemFile(t, p, "p/.clouddock_versions/20261107-120000.000/docs/report.txt", "333333333333333", now)      // 20 days old (15B)
		putMemFile(t, p, "p/.clouddock_versions/20260928-120000.000/docs/report.txt", "44444444444444444444", now) // 60 days old (20B)

		// 2 versions of docs/keepme.txt: 2d and 40d old.
		putMemFile(t, p, "p/.clouddock_versions/20261125-120000.000/docs/keepme.txt", "aaaaaa", now)       // 2 days old (6B)
		putMemFile(t, p, "p/.clouddock_versions/20261018-120000.000/docs/keepme.txt", "bbbbbbbbbbbb", now) // 40 days old (12B)
		return p
	}

	// 1. Validation rejects invalid policies.
	pVal := seed(t)
	for _, pol := range []PrunePolicy{
		{KeepLast: 0, KeepDays: 0},
		{KeepLast: -1, KeepDays: 7},
		{KeepLast: 2, KeepDays: -1},
	} {
		if _, err := PruneVersions(ctx, pVal, "p", pol, now); !errors.Is(err, domain.ErrInvalidInput) {
			t.Errorf("policy %+v: err = %v; want ErrInvalidInput", pol, err)
		}
	}
	if _, err := PruneVersions(ctx, nil, "p", PrunePolicy{KeepLast: 1}, now); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("nil provider err = %v; want ErrInvalidInput", err)
	}

	// 2. DryRun with KeepLast=2: reports deletions without deleting anything.
	pDry := seed(t)
	dryRes, err := PruneVersions(ctx, pDry, "p", PrunePolicy{KeepLast: 2, DryRun: true}, now)
	if err != nil {
		t.Fatalf("PruneVersions dry run: %v", err)
	}
	if !dryRes.DryRun || dryRes.Inspected != 6 || dryRes.Kept != 4 || dryRes.Deleted != 2 || dryRes.FreedBytes != 35 {
		t.Fatalf("unexpected dry run result: %+v", dryRes)
	}
	if pDry.DeleteCalls.Load() != 0 {
		t.Fatalf("DryRun called Delete %d times; want 0", pDry.DeleteCalls.Load())
	}

	// 3. KeepLast=1 real delete: removes 3 old report versions (45B) + 1 old keepme version (12B) = 57B.
	pLast := seed(t)
	lastRes, err := PruneVersions(ctx, pLast, "p", PrunePolicy{KeepLast: 1, DryRun: false}, now)
	if err != nil {
		t.Fatalf("PruneVersions KeepLast: %v", err)
	}
	if lastRes.Inspected != 6 || lastRes.Kept != 2 || lastRes.Deleted != 4 || lastRes.FreedBytes != 57 || len(lastRes.DeletedPaths) != 4 {
		t.Fatalf("unexpected KeepLast result: %+v", lastRes)
	}
	// Live files MUST remain untouched!
	if got := readMemFile(t, pLast, "p/docs/report.txt"); got != "live-report-bytes" {
		t.Fatalf("live report altered: %q", got)
	}
	if got := readMemFile(t, pLast, "p/docs/keepme.txt"); got != "live-keepme" {
		t.Fatalf("live keepme altered: %q", got)
	}
	// Remaining versions == 2.
	remGroups, err := ListVersions(ctx, pLast, "p")
	if err != nil {
		t.Fatalf("ListVersions after KeepLast: %v", err)
	}
	if len(remGroups) != 2 || len(remGroups[0].Versions) != 1 || len(remGroups[1].Versions) != 1 {
		t.Fatalf("unexpected remaining versions: %+v", remGroups)
	}

	// 4. KeepDays=30 real delete: keeps versions <= 30 days (report: 1d, 5d, 20d; keepme: 2d), deletes 60d (20B) & 40d (12B) = 32B.
	pDays := seed(t)
	daysRes, err := PruneVersions(ctx, pDays, "p", PrunePolicy{KeepDays: 30, DryRun: false}, now)
	if err != nil {
		t.Fatalf("PruneVersions KeepDays: %v", err)
	}
	if daysRes.Inspected != 6 || daysRes.Kept != 4 || daysRes.Deleted != 2 || daysRes.FreedBytes != 32 {
		t.Fatalf("unexpected KeepDays result: %+v", daysRes)
	}

	// 5. Combined KeepLast=1 + KeepDays=10:
	// report: 1d (kept by both), 5d (kept by KeepDays<=10), 20d & 60d deleted (35B).
	// keepme: 2d (kept by both), 40d deleted (12B).
	// Total deleted: 3 versions, 47B.
	pComb := seed(t)
	combRes, err := PruneVersions(ctx, pComb, "p", PrunePolicy{KeepLast: 1, KeepDays: 10, DryRun: false}, now)
	if err != nil {
		t.Fatalf("PruneVersions combined: %v", err)
	}
	if combRes.Inspected != 6 || combRes.Kept != 3 || combRes.Deleted != 3 || combRes.FreedBytes != 47 {
		t.Fatalf("unexpected combined result: %+v", combRes)
	}
	for _, dp := range combRes.DeletedPaths {
		if !strings.HasPrefix(dp, VersionsDirName+"/") {
			t.Errorf("deleted path outside versions dir: %q", dp)
		}
	}

	// 6. Partial delete error is recorded without aborting other deletions.
	pErr := seed(t)
	pErr.FailOnDelete = func(relPath string) error {
		if strings.Contains(relPath, "20260928-120000.000") {
			return errors.New("storage backend throttled")
		}
		return nil
	}
	errRes, err := PruneVersions(ctx, pErr, "p", PrunePolicy{KeepLast: 2, DryRun: false}, now)
	if err != nil {
		t.Fatalf("PruneVersions partial error returned fatal err: %v", err)
	}
	if errRes.Deleted != 1 || len(errRes.Errors) != 1 || !strings.Contains(errRes.Errors[0], "throttled") {
		t.Fatalf("expected 1 deleted and 1 error recorded, got %+v", errRes)
	}

	// 7. Empty provider (no .clouddock_versions dir), zero now, huge KeepDays, and ErrNotFound delete race.
	emptyP := providertest.NewMemoryProvider("empty-prune", domain.ProviderS3)
	emptyRes, err := PruneVersions(ctx, emptyP, "", PrunePolicy{KeepDays: maxSafeDurationDays + 50}, time.Time{})
	if err != nil {
		t.Fatalf("PruneVersions empty: %v", err)
	}
	if emptyRes.Inspected != 0 || emptyRes.Deleted != 0 || emptyRes.DeletedPaths == nil {
		t.Fatalf("unexpected empty prune result: %+v", emptyRes)
	}

	pHuge := seed(t)
	hugeRes, err := PruneVersions(ctx, pHuge, "p", PrunePolicy{KeepDays: maxSafeDurationDays + 50}, now)
	if err != nil || hugeRes.Kept != 6 || hugeRes.Deleted != 0 {
		t.Fatalf("huge KeepDays expected all 6 kept, got res=%+v err=%v", hugeRes, err)
	}

	pRace := seed(t)
	pRace.FailOnDelete = func(string) error { return domain.ErrNotFound }
	raceRes, err := PruneVersions(ctx, pRace, "p", PrunePolicy{KeepLast: 2}, now)
	if err != nil || raceRes.Deleted != 0 || len(raceRes.Errors) != 0 {
		t.Fatalf("ErrNotFound race should not record error, got res=%+v err=%v", raceRes, err)
	}

	// Exact KeepDays boundary: exactly 5d old is kept, 5d+1ms old is pruned.
	pBound := providertest.NewMemoryProvider("bound", domain.ProviderS3)
	putMemFile(t, pBound, ".clouddock_versions/20261122-120000.000/b.txt", "exact-5d", now)
	putMemFile(t, pBound, ".clouddock_versions/20261122-115959.999/b.txt", "over-5d", now)
	boundRes, err := PruneVersions(ctx, pBound, "", PrunePolicy{KeepDays: 5}, now)
	if err != nil || boundRes.Kept != 1 || boundRes.Deleted != 1 {
		t.Fatalf("KeepDays boundary unexpected: res=%+v err=%v", boundRes, err)
	}
}

type faultProvider struct {
	provider.StorageProvider
	listErr           error
	statErrFn         func(relPath string) error
	mkdirErrFn        func(dirPath string) error
	clearPutSHA       bool
	tamperStatSHA     bool
	openReadbackError bool
}

func (f *faultProvider) List(ctx context.Context, dirPath string, opts provider.ListOptions) ([]domain.Entry, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.StorageProvider.List(ctx, dirPath, opts)
}

func (f *faultProvider) Stat(ctx context.Context, relPath string) (domain.Entry, error) {
	if f.statErrFn != nil {
		if err := f.statErrFn(relPath); err != nil {
			return domain.Entry{}, err
		}
	}
	ent, err := f.StorageProvider.Stat(ctx, relPath)
	if err == nil && f.tamperStatSHA {
		ent.Hashes.SHA256 = strings.Repeat("f", 64)
	}
	return ent, err
}

func (f *faultProvider) MkdirAll(ctx context.Context, dirPath string) error {
	if f.mkdirErrFn != nil {
		if err := f.mkdirErrFn(dirPath); err != nil {
			return err
		}
	}
	return f.StorageProvider.MkdirAll(ctx, dirPath)
}

func (f *faultProvider) Put(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
	ent, err := f.StorageProvider.Put(ctx, relPath, r, size, opts)
	if err == nil && f.clearPutSHA {
		ent.Hashes.SHA256 = ""
	}
	return ent, err
}

func (f *faultProvider) Open(ctx context.Context, relPath string, offset int64) (io.ReadCloser, domain.Entry, error) {
	if f.openReadbackError && !strings.HasPrefix(relPath, VersionsDirName+"/") {
		return nil, domain.Entry{}, errors.New("readback open io error")
	}
	return f.StorageProvider.Open(ctx, relPath, offset)
}

func TestVersions_FaultsStatFallbackAndCancellation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tempDir := t.TempDir()

	// 1. Canceled contexts fail cleanly across all entrypoints.
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	base := providertest.NewMemoryProvider("cancel", domain.ProviderLocal)
	if _, err := ListVersions(cancelCtx, base, ""); !errors.Is(err, context.Canceled) {
		t.Errorf("ListVersions canceled err = %v", err)
	}
	if _, err := RestoreVersion(cancelCtx, base, "", ".clouddock_versions/20261120-100000.000/a.txt", "", false, tempDir); !errors.Is(err, context.Canceled) {
		t.Errorf("RestoreVersion canceled err = %v", err)
	}
	if _, err := PruneVersions(cancelCtx, base, "", PrunePolicy{KeepLast: 1}, time.Now().UTC()); !errors.Is(err, context.Canceled) {
		t.Errorf("PruneVersions canceled err = %v", err)
	}
	if _, err := PruneVersions(ctx, base, "../bad", PrunePolicy{KeepLast: 1}, time.Now().UTC()); !errors.Is(err, domain.ErrPathTraversal) {
		t.Errorf("PruneVersions bad prefix err = %v", err)
	}

	// 2. ProviderLocal trusted SHA fallback via Stat (match + mismatch).
	localBase := providertest.NewMemoryProvider("local-sha", domain.ProviderLocal)
	putMemFile(t, localBase, ".clouddock_versions/20261120-100000.000/sub/doc.txt", "local-body", time.Now().UTC())
	fpMatch := &faultProvider{StorageProvider: localBase, clearPutSHA: true}
	if _, err := RestoreVersion(ctx, fpMatch, "", ".clouddock_versions/20261120-100000.000/sub/doc.txt", "", false, tempDir); err != nil {
		t.Fatalf("RestoreVersion local Stat SHA match failed: %v", err)
	}
	fpMismatch := &faultProvider{StorageProvider: localBase, clearPutSHA: true, tamperStatSHA: true}
	if _, err := RestoreVersion(ctx, fpMismatch, "", ".clouddock_versions/20261120-100000.000/sub/doc.txt", "", false, tempDir); err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("expected Stat SHA mismatch error, got %v", err)
	}

	// 3. List backend error propagates in ListVersions & PruneVersions.
	fpListErr := &faultProvider{StorageProvider: localBase, listErr: errors.New("network timeout")}
	if _, err := ListVersions(ctx, fpListErr, ""); err == nil || !strings.Contains(err.Error(), "network timeout") {
		t.Fatalf("ListVersions backend err = %v", err)
	}
	if _, err := PruneVersions(ctx, fpListErr, "", PrunePolicy{KeepLast: 1}, time.Now().UTC()); err == nil {
		t.Fatalf("PruneVersions expected list error")
	}

	// 4. archiveLiveTargetIfPresent handles Stat ErrUnsupported (still preserves live file) and Stat error (aborts safely).
	unsupBase := providertest.NewMemoryProvider("unsup", domain.ProviderS3)
	putMemFile(t, unsupBase, ".clouddock_versions/20261120-100000.000/doc.txt", "old-v", time.Now().UTC())
	putMemFile(t, unsupBase, "doc.txt", "live-v", time.Now().UTC())
	fpUnsup := &faultProvider{
		StorageProvider: unsupBase,
		statErrFn:       func(string) error { return domain.ErrUnsupported },
	}
	if _, err := RestoreVersion(ctx, fpUnsup, "", ".clouddock_versions/20261120-100000.000/doc.txt", "", true, tempDir); err != nil {
		t.Fatalf("RestoreVersion with Stat ErrUnsupported: %v", err)
	}
	groups, err := ListVersions(ctx, unsupBase, "")
	if err != nil || len(groups) != 1 || len(groups[0].Versions) != 2 {
		t.Fatalf("expected live file preserved when Stat unsupported, got %+v err=%v", groups, err)
	}

	statFailBase := providertest.NewMemoryProvider("statfail", domain.ProviderS3)
	putMemFile(t, statFailBase, ".clouddock_versions/20261120-100000.000/doc.txt", "old-v", time.Now().UTC())
	putMemFile(t, statFailBase, "doc.txt", "precious-live", time.Now().UTC())
	fpStatFail := &faultProvider{
		StorageProvider: statFailBase,
		statErrFn:       func(string) error { return errors.New("permission denied") },
	}
	if _, err := RestoreVersion(ctx, fpStatFail, "", ".clouddock_versions/20261120-100000.000/doc.txt", "", true, tempDir); err == nil {
		t.Fatalf("expected Stat failure to abort preserveCurrent")
	}
	if got := readMemFile(t, statFailBase, "doc.txt"); got != "precious-live" {
		t.Fatalf("live file overwritten after preserve failure: %q", got)
	}

	// 5. MkdirAll error, Put error, and readback Open error.
	fpMkdirErr := &faultProvider{
		StorageProvider: statFailBase,
		mkdirErrFn:      func(string) error { return errors.New("mkdir denied") },
	}
	if _, err := RestoreVersion(ctx, fpMkdirErr, "", ".clouddock_versions/20261120-100000.000/doc.txt", "nested/doc.txt", false, tempDir); err == nil {
		t.Fatalf("expected MkdirAll error")
	}

	statFailBase.FailOnPut = func(string) error { return errors.New("quota exceeded") }
	if _, err := RestoreVersion(ctx, statFailBase, "", ".clouddock_versions/20261120-100000.000/doc.txt", "doc2.txt", false, tempDir); err == nil {
		t.Fatalf("expected Put error")
	}
	statFailBase.FailOnPut = nil

	rbBase := providertest.NewMemoryProvider("rb-open-err", domain.ProviderWebDAV)
	putMemFile(t, rbBase, ".clouddock_versions/20261120-100000.000/doc.txt", "old-v", time.Now().UTC())
	fpRB := &shaMismatchProvider{
		StorageProvider: &faultProvider{StorageProvider: rbBase, openReadbackError: true},
		noNativeSHA:     true,
	}
	if _, err := RestoreVersion(ctx, fpRB, "", ".clouddock_versions/20261120-100000.000/doc.txt", "", false, tempDir); err == nil || !strings.Contains(err.Error(), "readback open") {
		t.Fatalf("expected readback open error, got %v", err)
	}
}

type toctouArchiveProvider struct {
	*providertest.MemoryProvider
	racedPaths map[string]bool
}

func (r *toctouArchiveProvider) Stat(ctx context.Context, relPath string) (domain.Entry, error) {
	if r.racedPaths[relPath] {
		// Simulate TOCTOU window: Stat observes ErrNotFound right before another writer lands the file.
		return domain.Entry{}, domain.ErrNotFound
	}
	return r.MemoryProvider.Stat(ctx, relPath)
}

func (r *toctouArchiveProvider) Put(ctx context.Context, relPath string, rd io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
	if r.racedPaths[relPath] && !opts.Overwrite {
		return domain.Entry{}, domain.ErrAlreadyExists
	}
	return r.MemoryProvider.Put(ctx, relPath, rd, size, opts)
}

func TestRestoreVersion_TOCTOUArchiveCollisionRetry(t *testing.T) {
	ctx := context.Background()
	base := providertest.NewMemoryProvider("toctou", domain.ProviderS3)
	tempDir := t.TempDir()

	fixedNow := time.Date(2026, 11, 27, 4, 30, 0, 250_000_000, time.UTC)
	prevNow := nowUTC
	nowUTC = func() time.Time { return fixedNow }
	t.Cleanup(func() { nowUTC = prevNow })

	v1Time := time.Date(2026, 11, 10, 10, 0, 0, 0, time.UTC)
	putMemFile(t, base, "ws/.clouddock_versions/20261110-100000.000/docs/plan.txt", "restored-v1", v1Time)
	putMemFile(t, base, "ws/docs/plan.txt", "live-before-restore", fixedNow)

	raced := &toctouArchiveProvider{
		MemoryProvider: base,
		racedPaths: map[string]bool{
			"ws/.clouddock_versions/20261127-043000.250/docs/plan.txt":   true,
			"ws/.clouddock_versions/20261127-043000.250-2/docs/plan.txt": true,
		},
	}

	if _, err := RestoreVersion(
		ctx, raced, "ws",
		".clouddock_versions/20261110-100000.000/docs/plan.txt",
		"",
		true,
		tempDir,
	); err != nil {
		t.Fatalf("RestoreVersion TOCTOU retry failed: %v", err)
	}

	if got := readMemFile(t, base, "ws/docs/plan.txt"); got != "restored-v1" {
		t.Fatalf("live file = %q; want restored-v1", got)
	}
	archivedPath := "ws/.clouddock_versions/20261127-043000.250-3/docs/plan.txt"
	if got := readMemFile(t, base, archivedPath); got != "live-before-restore" {
		t.Fatalf("archived live file at %q = %q; want live-before-restore", archivedPath, got)
	}
}

type deleteRecord struct {
	path      string
	recursive bool
}

type trackingDeleteProvider struct {
	*providertest.MemoryProvider
	deletes []deleteRecord
}

func (td *trackingDeleteProvider) Delete(ctx context.Context, relPath string, recursive bool) error {
	td.deletes = append(td.deletes, deleteRecord{path: relPath, recursive: recursive})
	return td.MemoryProvider.Delete(ctx, relPath, recursive)
}

func TestPruneVersions_PrunesEmptiedParentDirsBottomUpAndPreservesRoot(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)

	base := providertest.NewMemoryProvider("prune-dirs", domain.ProviderLocal)
	// Old stamp whose nested dirs become completely empty after pruning.
	putMemFile(t, base, "p/.clouddock_versions/20260928-120000.000/docs/deep/report.txt", "old-report", now)
	// Newer stamp that keeps report.txt (so its parent dirs stay non-empty),
	// plus another older file that gets pruned from the SAME stamp? Put two files in same stamp:
	// keepme.txt has only 1 version (kept by KeepLast=1), other.txt has a newer version so this older one is pruned.
	putMemFile(t, base, "p/.clouddock_versions/20261120-120000.000/shared/sub/keepme.txt", "keep-only-ver", now)
	putMemFile(t, base, "p/.clouddock_versions/20261120-120000.000/shared/sub/other.txt", "old-other", now)
	putMemFile(t, base, "p/.clouddock_versions/20261126-120000.000/shared/sub/other.txt", "new-other", now)
	putMemFile(t, base, "p/.clouddock_versions/20261126-120000.000/docs/deep/report.txt", "new-report", now)

	tp := &trackingDeleteProvider{MemoryProvider: base}
	res, err := PruneVersions(ctx, tp, "p", PrunePolicy{KeepLast: 1, DryRun: false}, now)
	if err != nil {
		t.Fatalf("PruneVersions: %v", err)
	}
	if res.Deleted != 2 || len(res.Errors) != 0 {
		t.Fatalf("unexpected prune result: %+v", res)
	}

	// Emptied nested directories under old stamp 20260928-120000.000 must be removed bottom-up.
	for _, removedDir := range []string{
		"p/.clouddock_versions/20260928-120000.000/docs/deep",
		"p/.clouddock_versions/20260928-120000.000/docs",
		"p/.clouddock_versions/20260928-120000.000",
	} {
		if _, err := base.Stat(ctx, removedDir); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("expected emptied dir %q to be pruned, Stat err = %v", removedDir, err)
		}
	}

	// Non-empty sibling directory under 20261120-120000.000 must remain intact with keepme.txt.
	if got := readMemFile(t, base, "p/.clouddock_versions/20261120-120000.000/shared/sub/keepme.txt"); got != "keep-only-ver" {
		t.Fatalf("kept file altered: %q", got)
	}

	// versionsRoot itself must NEVER be deleted.
	if _, err := base.Stat(ctx, "p/.clouddock_versions"); err != nil {
		t.Fatalf("versionsRoot p/.clouddock_versions should still exist: %v", err)
	}
	for _, d := range tp.deletes {
		if d.recursive {
			t.Errorf("PruneVersions called recursive Delete on %q", d.path)
		}
		if d.path == "p/.clouddock_versions" || d.path == "p" || !strings.HasPrefix(d.path, "p/.clouddock_versions/") {
			t.Errorf("PruneVersions attempted Delete outside versionsRoot subtree: %q", d.path)
		}
	}
}
