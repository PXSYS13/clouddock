package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
)

func seedSearchFixture(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()

	seedEndpoint(t, s, "ep-local", "Local SSD", domain.ProviderLocal)
	seedEndpoint(t, s, "ep-s3", "AWS S3 Archive", domain.ProviderS3)
	seedEndpoint(t, s, "ep-yadisk", "Yandex Disk", domain.ProviderYaDisk)

	t1 := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 11, 20, 14, 0, 0, 0, time.UTC)
	t4 := time.Date(2026, 11, 25, 16, 0, 0, 0, time.UTC)

	files := []domain.IndexedFile{
		{
			EndpointID: "ep-local", Path: "docs", IsDir: true,
			Size: 0, ModTime: t1, ScanGen: 1,
		},
		{
			EndpointID: "ep-local", Path: "docs/Quarterly_Report.PDF",
			Size: 4096, ModTime: t3, SHA256: "sha-qrep", MD5: "md5-qrep", ScanGen: 1,
		},
		{
			EndpointID: "ep-s3", Path: "backups/report_2026.pdf",
			Size: 8192, ModTime: t4, SHA256: "sha-rep26", MD5: "md5-rep26", ScanGen: 1,
		},
		{
			EndpointID: "ep-s3", Path: "backups/notes.txt",
			Size: 256, ModTime: t2, SHA256: "sha-notes", ScanGen: 1,
		},
		{
			EndpointID: "ep-yadisk", Path: "Документы/Годовой_Отчёт.PDF",
			Size: 2048, ModTime: t2, SHA256: "sha-cyr", ScanGen: 1,
		},
		{
			EndpointID: "ep-yadisk", Path: "Фотографии/Отпуск_2026.jpg",
			Size: 16384, ModTime: t1, ScanGen: 1,
		},
		{
			EndpointID: "ep-local", Path: "special/100%_test.txt",
			Size: 512, ModTime: t3, ScanGen: 1,
		},
		{
			EndpointID: "ep-local", Path: "special/1000Xtest.txt",
			Size: 512, ModTime: t3, ScanGen: 1,
		},
		{
			EndpointID: "ep-s3", Path: "special/dir_with.pdf", IsDir: true,
			Size: 0, ModTime: t4, ScanGen: 1,
		},
	}

	if err := s.UpsertFileIndexBatch(ctx, files); err != nil {
		t.Fatalf("seedSearchFixture UpsertFileIndexBatch: %v", err)
	}
}

func TestSearchFiles_MultiEndpointAndMetadata(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, _ := openTestStore(t)
	seedSearchFixture(t, s)

	res, err := s.SearchFiles(ctx, SearchQuery{
		Query:    "REPORT",
		SortBy:   "mod_time",
		SortDesc: true,
	})
	if err != nil {
		t.Fatalf("SearchFiles: %v", err)
	}
	if res.TotalCount != 2 || len(res.Hits) != 2 {
		t.Fatalf("got total=%d len=%d; want 2 (%+v)", res.TotalCount, len(res.Hits), res.Hits)
	}
	if res.Limit != defaultSearchLimit || res.Offset != 0 {
		t.Errorf("got limit=%d offset=%d; want %d/0", res.Limit, res.Offset, defaultSearchLimit)
	}

	first := res.Hits[0]
	if first.EndpointID != "ep-s3" || first.EndpointName != "AWS S3 Archive" || first.ProviderKind != domain.ProviderS3 {
		t.Errorf("unexpected first hit endpoint metadata: %+v", first)
	}
	if first.Path != "backups/report_2026.pdf" || first.Name != "report_2026.pdf" || first.SHA256 != "sha-rep26" || first.MD5 != "md5-rep26" {
		t.Errorf("unexpected first hit file fields: %+v", first)
	}
	if res.Hits[1].EndpointID != "ep-local" || res.Hits[1].Path != "docs/Quarterly_Report.PDF" {
		t.Errorf("unexpected second hit: %+v", res.Hits[1])
	}
}

func TestSearchFiles_CyrillicCaseInsensitive(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, _ := openTestStore(t)
	seedSearchFixture(t, s)

	// Match Cyrillic filename regardless of case.
	resName, err := s.SearchFiles(ctx, SearchQuery{Query: "ОТЧЁТ"})
	if err != nil {
		t.Fatalf("SearchFiles Cyrillic name: %v", err)
	}
	if resName.TotalCount != 1 || len(resName.Hits) != 1 || resName.Hits[0].Path != "Документы/Годовой_Отчёт.PDF" {
		t.Fatalf("unexpected Cyrillic name search result: %+v", resName)
	}

	// Match Cyrillic parent path segment regardless of case.
	resPath, err := s.SearchFiles(ctx, SearchQuery{Query: "ДОКУМЕНТЫ"})
	if err != nil {
		t.Fatalf("SearchFiles Cyrillic path: %v", err)
	}
	if resPath.TotalCount != 1 || len(resPath.Hits) != 1 || resPath.Hits[0].Path != "Документы/Годовой_Отчёт.PDF" {
		t.Fatalf("unexpected Cyrillic path search result: %+v", resPath)
	}

	// Match Cyrillic mixed path+filename.
	resFull, err := s.SearchFiles(ctx, SearchQuery{Query: "фотографии/отпуск"})
	if err != nil {
		t.Fatalf("SearchFiles Cyrillic full path: %v", err)
	}
	if resFull.TotalCount != 1 || len(resFull.Hits) != 1 || resFull.Hits[0].Path != "Фотографии/Отпуск_2026.jpg" {
		t.Fatalf("unexpected Cyrillic full path search result: %+v", resFull)
	}
}

func TestSearchFiles_SQLWildcardAndInjectionSafety(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, _ := openTestStore(t)
	seedSearchFixture(t, s)

	// Literal % and _ must be escaped so 100%_test.txt does NOT match 1000Xtest.txt.
	res, err := s.SearchFiles(ctx, SearchQuery{Query: "100%_test.txt"})
	if err != nil {
		t.Fatalf("SearchFiles wildcard query: %v", err)
	}
	if res.TotalCount != 1 || len(res.Hits) != 1 || res.Hits[0].Path != "special/100%_test.txt" {
		t.Fatalf("wildcard escaping failed: got %+v", res)
	}

	// SQL injection payload in Query is treated strictly as literal parameter.
	inj, err := s.SearchFiles(ctx, SearchQuery{Query: `' OR '1'='1`})
	if err != nil {
		t.Fatalf("SearchFiles injection payload: %v", err)
	}
	if inj.TotalCount != 0 || len(inj.Hits) != 0 || inj.Hits == nil {
		t.Fatalf("expected 0 hits with non-nil slice, got %+v", inj)
	}

	// Wildcard in Ext must also be escaped.
	extWild, err := s.SearchFiles(ctx, SearchQuery{Ext: "p_f"})
	if err != nil {
		t.Fatalf("SearchFiles wildcard ext: %v", err)
	}
	if extWild.TotalCount != 0 || len(extWild.Hits) != 0 {
		t.Fatalf("expected wildcard ext p_f not to match .pdf, got %+v", extWild)
	}

	// Backslash in query is escaped and does not corrupt ESCAPE '\'.
	bsRes, err := s.SearchFiles(ctx, SearchQuery{Query: `100\`})
	if err != nil {
		t.Fatalf("SearchFiles backslash query: %v", err)
	}
	if bsRes.TotalCount != 0 || len(bsRes.Hits) != 0 {
		t.Fatalf("expected 0 hits for literal backslash, got %+v", bsRes)
	}

	// Canceled context fails cleanly.
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.SearchFiles(cancelCtx, SearchQuery{Query: "report"}); err == nil {
		t.Fatalf("expected canceled context error")
	}
}

func TestSearchFiles_FiltersSortingAndPagination(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, _ := openTestStore(t)
	seedSearchFixture(t, s)

	// Extension filter with and without leading dot, case-insensitive, excludes directories.
	for _, ext := range []string{"pdf", ".PDF", "  .Pdf "} {
		res, err := s.SearchFiles(ctx, SearchQuery{Ext: ext})
		if err != nil {
			t.Fatalf("SearchFiles ext=%q: %v", ext, err)
		}
		if res.TotalCount != 3 || len(res.Hits) != 3 {
			t.Fatalf("ext=%q: got total=%d len=%d; want 3 (%+v)", ext, res.TotalCount, len(res.Hits), res.Hits)
		}
		for _, h := range res.Hits {
			if h.IsDir {
				t.Errorf("ext=%q returned directory %q", ext, h.Path)
			}
		}
	}

	// Size range filter.
	sized, err := s.SearchFiles(ctx, SearchQuery{
		MinSize:  1000,
		MaxSize:  5000,
		SortBy:   "size",
		SortDesc: false,
	})
	if err != nil {
		t.Fatalf("SearchFiles size range: %v", err)
	}
	if sized.TotalCount != 2 || len(sized.Hits) != 2 {
		t.Fatalf("size range got %+v; want 2 hits", sized)
	}
	if sized.Hits[0].Size != 2048 || sized.Hits[1].Size != 4096 {
		t.Errorf("size ASC order wrong: got %d, %d", sized.Hits[0].Size, sized.Hits[1].Size)
	}

	// Endpoint filter + OnlyDirs / OnlyFiles.
	dirs, err := s.SearchFiles(ctx, SearchQuery{OnlyDirs: true})
	if err != nil {
		t.Fatalf("SearchFiles OnlyDirs: %v", err)
	}
	if dirs.TotalCount != 2 || len(dirs.Hits) != 2 {
		t.Fatalf("OnlyDirs got %d; want 2", dirs.TotalCount)
	}
	for _, h := range dirs.Hits {
		if !h.IsDir {
			t.Errorf("OnlyDirs returned file %q", h.Path)
		}
	}

	epFiltered, err := s.SearchFiles(ctx, SearchQuery{
		EndpointIDs: []string{"ep-s3", "ep-yadisk"},
		OnlyFiles:   true,
		SortBy:      "size",
		SortDesc:    true,
	})
	if err != nil {
		t.Fatalf("SearchFiles endpoint filter: %v", err)
	}
	if epFiltered.TotalCount != 4 || len(epFiltered.Hits) != 4 {
		t.Fatalf("endpoint filter got %d; want 4", epFiltered.TotalCount)
	}
	if epFiltered.Hits[0].Size != 16384 || epFiltered.Hits[3].Size != 256 {
		t.Errorf("size DESC order wrong: %+v", epFiltered.Hits)
	}

	// Name sorting ASC vs DESC and mod_time ASC.
	nameAsc, err := s.SearchFiles(ctx, SearchQuery{
		EndpointIDs: []string{"ep-s3"},
		OnlyFiles:   true,
		SortBy:      "name",
		SortDesc:    false,
	})
	if err != nil {
		t.Fatalf("SearchFiles name ASC: %v", err)
	}
	if len(nameAsc.Hits) != 2 || nameAsc.Hits[0].Name != "notes.txt" || nameAsc.Hits[1].Name != "report_2026.pdf" {
		t.Errorf("name ASC unexpected: %+v", nameAsc.Hits)
	}

	nameDesc, err := s.SearchFiles(ctx, SearchQuery{
		EndpointIDs: []string{"ep-s3"},
		OnlyFiles:   true,
		SortBy:      "name",
		SortDesc:    true,
	})
	if err != nil {
		t.Fatalf("SearchFiles name DESC: %v", err)
	}
	if len(nameDesc.Hits) != 2 || nameDesc.Hits[0].Name != "report_2026.pdf" || nameDesc.Hits[1].Name != "notes.txt" {
		t.Errorf("name DESC unexpected: %+v", nameDesc.Hits)
	}

	modAsc, err := s.SearchFiles(ctx, SearchQuery{
		EndpointIDs: []string{"ep-s3"},
		OnlyFiles:   true,
		SortBy:      "mod_time",
		SortDesc:    false,
	})
	if err != nil {
		t.Fatalf("SearchFiles mod_time ASC: %v", err)
	}
	if len(modAsc.Hits) != 2 || modAsc.Hits[0].Name != "notes.txt" {
		t.Errorf("mod_time ASC unexpected: %+v", modAsc.Hits)
	}

	// Pagination: Limit, Offset, TotalCount, limit capping at 500, and offset beyond total.
	page1, err := s.SearchFiles(ctx, SearchQuery{OnlyFiles: true, SortBy: "size", SortDesc: true, Limit: 2, Offset: 0})
	if err != nil {
		t.Fatalf("page1: %v", err)
	}
	page2, err := s.SearchFiles(ctx, SearchQuery{OnlyFiles: true, SortBy: "size", SortDesc: true, Limit: 2, Offset: 2})
	if err != nil {
		t.Fatalf("page2: %v", err)
	}
	if page1.TotalCount != 7 || page2.TotalCount != 7 {
		t.Fatalf("TotalCount mismatch: page1=%d page2=%d want 7", page1.TotalCount, page2.TotalCount)
	}
	if len(page1.Hits) != 2 || len(page2.Hits) != 2 {
		t.Fatalf("page lengths wrong: %d, %d", len(page1.Hits), len(page2.Hits))
	}
	if page1.Hits[0].FileIndexID == page2.Hits[0].FileIndexID || page1.Hits[1].Size < page2.Hits[0].Size {
		t.Errorf("pagination overlap or order broken: p1=%+v p2=%+v", page1.Hits, page2.Hits)
	}

	capped, err := s.SearchFiles(ctx, SearchQuery{Limit: 9999})
	if err != nil {
		t.Fatalf("capped limit: %v", err)
	}
	if capped.Limit != maxSearchLimit {
		t.Errorf("limit = %d; want %d", capped.Limit, maxSearchLimit)
	}

	beyond, err := s.SearchFiles(ctx, SearchQuery{Limit: 10, Offset: 100})
	if err != nil {
		t.Fatalf("beyond offset: %v", err)
	}
	if beyond.TotalCount != 9 || beyond.Hits == nil || len(beyond.Hits) != 0 {
		t.Errorf("expected empty non-nil hits when offset >= total, got %+v", beyond)
	}
}

func TestSearchFiles_ValidationErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, _ := openTestStore(t)

	var nilStore *Store
	if _, err := nilStore.SearchFiles(ctx, SearchQuery{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("nil store err = %v; want ErrInvalidInput", err)
	}

	cases := []struct {
		name string
		q    SearchQuery
	}{
		{name: "negative min size", q: SearchQuery{MinSize: -1}},
		{name: "negative max size", q: SearchQuery{MaxSize: -5}},
		{name: "min greater than max", q: SearchQuery{MinSize: 500, MaxSize: 100}},
		{name: "only files and only dirs", q: SearchQuery{OnlyFiles: true, OnlyDirs: true}},
		{name: "invalid sort_by SQL injection", q: SearchQuery{SortBy: "size; DROP TABLE file_index;--"}},
		{name: "unknown sort_by", q: SearchQuery{SortBy: "path"}},
		{name: "negative limit", q: SearchQuery{Limit: -1}},
		{name: "negative offset", q: SearchQuery{Offset: -1}},
		{name: "dot-only extension", q: SearchQuery{Ext: "."}},
		{name: "slash in extension", q: SearchQuery{Ext: "a/pdf"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := s.SearchFiles(ctx, tc.q)
			if !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("%s: err = %v; want domain.ErrInvalidInput", tc.name, err)
			}
		})
	}
}
