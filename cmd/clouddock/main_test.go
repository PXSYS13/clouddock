package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/api"
	"github.com/PXSYS13/clouddock/internal/app"
	"github.com/PXSYS13/clouddock/internal/config"
	"github.com/PXSYS13/clouddock/internal/domain"
)

func TestCLI_VersionAndProvidersAndHelp(t *testing.T) {
	t.Parallel()

	var out, errBuf bytes.Buffer
	if code := run([]string{"--version"}, &out, &errBuf); code != 0 {
		t.Fatalf("--version exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), config.Version) {
		t.Fatalf("--version output %q missing version %q", out.String(), config.Version)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"providers"}, &out, &errBuf); code != 0 {
		t.Fatalf("providers exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "20 backends") || !strings.Contains(out.String(), "crypt") || !strings.Contains(out.String(), "smb") {
		t.Fatalf("unexpected providers output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"help"}, &out, &errBuf); code != 0 {
		t.Fatalf("help exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "clouddock doctor") {
		t.Fatalf("unexpected help output: %s", out.String())
	}
}

func TestCLI_DoctorLsSyncAndDedup(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	logDir := filepath.Join(tmp, "logs")
	srcDir := filepath.Join(tmp, "src")
	dstDir := filepath.Join(tmp, "dst")
	_ = os.MkdirAll(srcDir, 0o755)
	_ = os.MkdirAll(dstDir, 0o755)
	if err := os.WriteFile(filepath.Join(srcDir, "hello.txt"), []byte("hello clouddock v0.2"), 0o644); err != nil {
		t.Fatalf("write seed file: %v", err)
	}

	// Pre-populate store with 2 local endpoints + 1 cloud_sync job.
	a, err := app.New(config.Config{
		Addr:      "127.0.0.1:0",
		DataDir:   dataDir,
		LogDir:    logDir,
		NoBrowser: true,
	})
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	ctx := context.Background()
	epSrc, err := a.CreateEndpoint(ctx, api.EndpointUpsertRequest{
		Name:   "src",
		Kind:   domain.ProviderLocal,
		Config: map[string]string{"root_path": srcDir},
	})
	if err != nil {
		t.Fatalf("create src endpoint: %v", err)
	}
	epDst, err := a.CreateEndpoint(ctx, api.EndpointUpsertRequest{
		Name:   "dst",
		Kind:   domain.ProviderLocal,
		Config: map[string]string{"root_path": dstDir},
	})
	if err != nil {
		t.Fatalf("create dst endpoint: %v", err)
	}
	job, err := a.CreateJob(ctx, domain.SyncJob{
		Name:         "cli-sync",
		Type:         domain.JobCloudSync,
		Source:       domain.EndpointRef{EndpointID: epSrc.ID},
		Targets:      []domain.EndpointRef{{EndpointID: epDst.ID}},
		SyncMode:     domain.SyncMirrorUp,
		VerifySHA256: true,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create job: %v", err)
	}
	shutCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_ = a.Shutdown(shutCtx)

	// 1. doctor
	var out, errBuf bytes.Buffer
	if code := run([]string{"doctor", "--data-dir", dataDir, "--log-dir", logDir}, &out, &errBuf); code != 0 {
		t.Fatalf("doctor exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "[OK] Vault:") || !strings.Contains(out.String(), "20 providers") {
		t.Fatalf("unexpected doctor output: %s", out.String())
	}

	// 2. ls
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"ls", "--data-dir", dataDir, "--log-dir", logDir, epSrc.ID}, &out, &errBuf); code != 0 {
		t.Fatalf("ls exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "hello.txt") {
		t.Fatalf("ls output missing hello.txt: %s", out.String())
	}

	// 3. sync --dry-run, then real sync
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sync", "--data-dir", dataDir, "--log-dir", logDir, "--dry-run", job.ID}, &out, &errBuf); code != 0 {
		t.Fatalf("sync --dry-run exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "uploads=1") {
		t.Fatalf("sync --dry-run output missing uploads=1: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sync", "--data-dir", dataDir, "--log-dir", logDir, job.ID}, &out, &errBuf); code != 0 {
		t.Fatalf("sync exit=%d stderr=%s", code, errBuf.String())
	}
	got, err := os.ReadFile(filepath.Join(dstDir, "hello.txt"))
	if err != nil || string(got) != "hello clouddock v0.2" {
		t.Fatalf("synced file mismatch: got=%q err=%v", string(got), err)
	}

	// 4. dedup
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"dedup", "--data-dir", dataDir, "--log-dir", logDir, "--mode", "exact"}, &out, &errBuf); code != 0 {
		t.Fatalf("dedup exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Dedup scan (mode=exact):") {
		t.Fatalf("unexpected dedup output: %s", out.String())
	}
}

func TestCLI_RejectsExtraArgsAndNegativeBWLimit(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		args []string
	}{
		{name: "providers extra arg", args: []string{"providers", "extra"}},
		{name: "doctor extra arg", args: []string{"doctor", "extra"}},
		{name: "dedup extra arg", args: []string{"dedup", "extra"}},
		{name: "sync negative bwlimit", args: []string{"sync", "--bwlimit", "-10", "job-1"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out, errBuf bytes.Buffer
			if code := run(tc.args, &out, &errBuf); code != 2 {
				t.Fatalf("run(%v) exit=%d, want 2 (stderr=%q)", tc.args, code, errBuf.String())
			}
		})
	}
}
