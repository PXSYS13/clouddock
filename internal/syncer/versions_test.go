package syncer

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

func TestSyncer_PreserveVersionsArchivesOverwrittenAndDeletedFiles(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	src := providertest.NewMemoryProvider("src", domain.ProviderLocal)
	dst := providertest.NewMemoryProvider("dst", domain.ProviderWebDAV)

	t1 := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Hour)

	if _, err := src.Put(ctx, "docs/contract.txt", bytes.NewReader([]byte("v2-new")), 6, provider.PutOptions{ModTime: t2, Overwrite: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := dst.Put(ctx, "docs/contract.txt", bytes.NewReader([]byte("v1-old")), 6, provider.PutOptions{ModTime: t1, Overwrite: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := dst.Put(ctx, "docs/obsolete.txt", bytes.NewReader([]byte("gone-soon")), 9, provider.PutOptions{ModTime: t1, Overwrite: true}); err != nil {
		t.Fatal(err)
	}

	eng := New(nil, nil)
	eng.nowFn = func() time.Time { return time.Date(2026, 11, 27, 3, 4, 5, 0, time.UTC) }

	req := DefaultPlanRequest()
	req.Mode = domain.SyncMirrorUp
	req.OverrideSafetyValve = true
	req.Source = domain.EndpointRef{EndpointID: "src"}
	req.Target = domain.EndpointRef{EndpointID: "dst"}

	planRes, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	execRes, err := eng.Execute(ctx, planRes, src, dst, ExecuteOptions{
		VerifySHA256:     true,
		PreserveVersions: true,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if execRes.Failed != 0 {
		t.Fatalf("unexpected failures: %+v", execRes)
	}

	// Verify active contract.txt has v2-new.
	rc, _, err := dst.Open(ctx, "docs/contract.txt", 0)
	if err != nil {
		t.Fatalf("Open contract.txt: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "v2-new" {
		t.Fatalf("contract.txt = %q; want v2-new", got)
	}

	// Verify old contract.txt AND deleted obsolete.txt were both preserved in .clouddock_versions/20261127-030405.000/.
	for rel, wantBody := range map[string]string{
		".clouddock_versions/20261127-030405.000/docs/contract.txt": "v1-old",
		".clouddock_versions/20261127-030405.000/docs/obsolete.txt": "gone-soon",
	} {
		vrc, _, err := dst.Open(ctx, rel, 0)
		if err != nil {
			t.Fatalf("expected archived version %q: %v", rel, err)
		}
		vData, _ := io.ReadAll(vrc)
		_ = vrc.Close()
		if string(vData) != wantBody {
			t.Fatalf("archived %q = %q; want %q", rel, vData, wantBody)
		}
	}

	// Verify a second Plan ignores .clouddock_versions/** and schedules zero actions.
	plan2, err := eng.Plan(ctx, req, src, dst)
	if err != nil {
		t.Fatalf("Plan 2: %v", err)
	}
	for _, act := range plan2.Plan.Actions {
		if strings.Contains(act.RelPath, ".clouddock_versions") {
			t.Fatalf("unexpected sync action touching .clouddock_versions: %+v", act)
		}
	}
}

func TestSyncer_PreserveVersionsSubSecondCollision(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	src := providertest.NewMemoryProvider("src-col", domain.ProviderLocal)
	dst := providertest.NewMemoryProvider("dst-col", domain.ProviderWebDAV)
	spoolDir := t.TempDir()

	baseTime := time.Date(2026, 11, 27, 3, 4, 5, 123_000_000, time.UTC)
	if _, err := dst.Put(ctx, "docs/report.txt", bytes.NewReader([]byte("v1")), 2, provider.PutOptions{ModTime: baseTime, Overwrite: true}); err != nil {
		t.Fatal(err)
	}

	eng := New(nil, nil)
	eng.nowFn = func() time.Time { return baseTime }

	req := DefaultPlanRequest()
	req.Mode = domain.SyncMirrorUp
	req.OverrideSafetyValve = true
	req.Source = domain.EndpointRef{EndpointID: "src-col"}
	req.Target = domain.EndpointRef{EndpointID: "dst-col"}

	// Perform 3 consecutive overwrites at the EXACT same millisecond timestamp.
	for i, body := range []string{"v2", "v3", "v4"} {
		mod := baseTime.Add(time.Duration(i+1) * time.Minute)
		if _, err := src.Put(ctx, "docs/report.txt", bytes.NewReader([]byte(body)), int64(len(body)), provider.PutOptions{ModTime: mod, Overwrite: true}); err != nil {
			t.Fatal(err)
		}
		planRes, err := eng.Plan(ctx, req, src, dst)
		if err != nil {
			t.Fatalf("Plan %d: %v", i, err)
		}
		execRes, err := eng.Execute(ctx, planRes, src, dst, ExecuteOptions{
			VerifySHA256:     true,
			PreserveVersions: true,
			TempDir:          spoolDir,
		})
		if err != nil || execRes.Failed != 0 {
			t.Fatalf("Execute %d failed: res=%+v err=%v", i, execRes, err)
		}
	}

	// Live file must be v4, and v1, v2, v3 must ALL be preserved without clobbering.
	for rel, want := range map[string]string{
		"docs/report.txt": "v4",
		".clouddock_versions/20261127-030405.123/docs/report.txt":   "v1",
		".clouddock_versions/20261127-030405.123-2/docs/report.txt": "v2",
		".clouddock_versions/20261127-030405.123-3/docs/report.txt": "v3",
	} {
		rc, _, err := dst.Open(ctx, rel, 0)
		if err != nil {
			t.Fatalf("Open %q: %v", rel, err)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if string(got) != want {
			t.Fatalf("%q = %q, want %q", rel, string(got), want)
		}
	}
}

type failArchiveDestNotFoundProvider struct {
	provider.StorageProvider
	failOnMkdir bool
	failOnPut   bool
}

func (f *failArchiveDestNotFoundProvider) Capabilities() provider.Capabilities {
	caps := f.StorageProvider.Capabilities()
	caps.SupportsServerMove = false
	return caps
}

func (f *failArchiveDestNotFoundProvider) MkdirAll(ctx context.Context, dirPath string) error {
	if f.failOnMkdir && strings.Contains(dirPath, ".clouddock_versions") {
		return domain.ErrNotFound
	}
	return f.StorageProvider.MkdirAll(ctx, dirPath)
}

func (f *failArchiveDestNotFoundProvider) Put(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
	if f.failOnPut && strings.Contains(relPath, ".clouddock_versions") {
		return domain.Entry{}, domain.ErrNotFound
	}
	return f.StorageProvider.Put(ctx, relPath, r, size, opts)
}

func TestSyncer_PreserveVersionsDestinationNotFoundAbortsWithoutDeletingLiveFile(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		failOnMkdir bool
		failOnPut   bool
	}{
		{name: "archive mkdir ErrNotFound", failOnMkdir: true},
		{name: "archive put ErrNotFound", failOnPut: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			src := providertest.NewMemoryProvider("src-fail", domain.ProviderLocal)
			baseDst := providertest.NewMemoryProvider("dst-fail", domain.ProviderWebDAV)
			dst := &failArchiveDestNotFoundProvider{
				StorageProvider: baseDst,
				failOnMkdir:     tc.failOnMkdir,
				failOnPut:       tc.failOnPut,
			}

			t1 := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
			if _, err := baseDst.Put(ctx, "docs/important.txt", bytes.NewReader([]byte("critical-live-data")), 18, provider.PutOptions{ModTime: t1, Overwrite: true}); err != nil {
				t.Fatal(err)
			}

			eng := New(nil, nil)
			req := DefaultPlanRequest()
			req.Mode = domain.SyncMirrorUp
			req.OverrideSafetyValve = true
			req.Source = domain.EndpointRef{EndpointID: "src-fail"}
			req.Target = domain.EndpointRef{EndpointID: "dst-fail"}

			planRes, err := eng.Plan(ctx, req, src, dst)
			if err != nil {
				t.Fatalf("Plan: %v", err)
			}
			execRes, err := eng.Execute(ctx, planRes, src, dst, ExecuteOptions{
				VerifySHA256:     true,
				PreserveVersions: true,
				MaxRetries:       -1,
				TempDir:          t.TempDir(),
			})
			if err == nil || execRes.Failed == 0 {
				t.Fatalf("expected archive destination ErrNotFound to fail loudly, got res=%+v err=%v", execRes, err)
			}
			if !errors.Is(err, domain.ErrNotFound) {
				t.Fatalf("expected wrapped domain.ErrNotFound, got %v", err)
			}

			// CRITICAL: live file MUST NOT have been deleted!
			rc, _, err := baseDst.Open(ctx, "docs/important.txt", 0)
			if err != nil {
				t.Fatalf("live file docs/important.txt was unexpectedly deleted: %v", err)
			}
			got, _ := io.ReadAll(rc)
			_ = rc.Close()
			if string(got) != "critical-live-data" {
				t.Fatalf("live file corrupted: got %q", string(got))
			}
		})
	}
}
