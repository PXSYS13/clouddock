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
	if !strings.Contains(out.String(), "26 backends") || !strings.Contains(out.String(), "44 presets") ||
		!strings.Contains(out.String(), "crypt") || !strings.Contains(out.String(), "union") ||
		!strings.Contains(out.String(), "compress") || !strings.Contains(out.String(), "swift") {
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
	if !strings.Contains(out.String(), "[OK] Vault:") || !strings.Contains(out.String(), "26 providers") {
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

func TestCLI_V03_SearchVersionsAndConfigBackup(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	logDir := filepath.Join(tmp, "logs")
	migratedData := filepath.Join(tmp, "data-migrated")
	migratedLogs := filepath.Join(tmp, "logs-migrated")
	srcDir := filepath.Join(tmp, "src")
	_ = os.MkdirAll(srcDir, 0o755)

	// Seed a live file and two archived snapshots under .clouddock_versions
	_ = os.WriteFile(filepath.Join(srcDir, "notes.txt"), []byte("live-v3"), 0o644)
	ver1Dir := filepath.Join(srcDir, ".clouddock_versions", "20261101-100000.000")
	ver2Dir := filepath.Join(srcDir, ".clouddock_versions", "20261120-100000.000")
	_ = os.MkdirAll(ver1Dir, 0o755)
	_ = os.MkdirAll(ver2Dir, 0o755)
	_ = os.WriteFile(filepath.Join(ver1Dir, "notes.txt"), []byte("archive-v1"), 0o644)
	_ = os.WriteFile(filepath.Join(ver2Dir, "notes.txt"), []byte("archive-v2"), 0o644)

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
	ep, err := a.CreateEndpoint(ctx, api.EndpointUpsertRequest{
		Name:   "LocalNotes",
		Kind:   domain.ProviderLocal,
		Config: map[string]string{"root_path": srcDir},
	})
	if err != nil {
		t.Fatalf("CreateEndpoint: %v", err)
	}
	// Index the endpoint so `clouddock search` returns results
	idxResp, err := a.IndexEndpoint(ctx, ep.ID)
	if err != nil {
		t.Fatalf("IndexEndpoint: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		tasks, _ := a.ListTasks(ctx)
		active := false
		for _, tk := range tasks {
			if tk.TaskID == idxResp.TaskID {
				active = true
			}
		}
		if !active {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	_ = a.Shutdown(ctx)

	// 1. clouddock search
	var out, errBuf bytes.Buffer
	if code := run([]string{"search", "--data-dir", dataDir, "--log-dir", logDir, "--ext", "txt", "notes"}, &out, &errBuf); code != 0 {
		t.Fatalf("search exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "notes.txt") {
		t.Fatalf("search output missing notes.txt: %s", out.String())
	}

	// 2. clouddock versions list / restore / prune
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"versions", "list", "--data-dir", dataDir, "--log-dir", logDir, ep.ID}, &out, &errBuf); code != 0 {
		t.Fatalf("versions list exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "20261101-100000.000") || !strings.Contains(out.String(), "20261120-100000.000") {
		t.Fatalf("versions list output unexpected: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"versions", "restore", "--data-dir", dataDir, "--log-dir", logDir, "--version", ".clouddock_versions/20261101-100000.000/notes.txt", ep.ID}, &out, &errBuf); code != 0 {
		t.Fatalf("versions restore exit=%d stderr=%s", code, errBuf.String())
	}
	got, _ := os.ReadFile(filepath.Join(srcDir, "notes.txt"))
	if string(got) != "archive-v1" {
		t.Fatalf("restored notes.txt = %q, want archive-v1", string(got))
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"versions", "prune", "--data-dir", dataDir, "--log-dir", logDir, "--keep-last", "1", "--keep-days", "0", "--dry-run", ep.ID}, &out, &errBuf); code != 0 {
		t.Fatalf("versions prune dry-run exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "dry_run=true") || !strings.Contains(out.String(), "kept=1") || !strings.Contains(out.String(), "errors=0") {
		t.Fatalf("versions prune output unexpected: %s", out.String())
	}

	// 3. clouddock config export -> import into fresh data dir
	backupFile := filepath.Join(tmp, "portable.cdbackup")
	t.Setenv("CLOUDDOCK_BACKUP_PASS", "cli-test-backup-passphrase-2026")

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"config", "export", "--data-dir", dataDir, "--log-dir", logDir, "--out", backupFile}, &out, &errBuf); code != 0 {
		t.Fatalf("config export exit=%d stderr=%s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"config", "import", "--data-dir", migratedData, "--log-dir", migratedLogs, "--in", backupFile, "--overwrite"}, &out, &errBuf); code != 0 {
		t.Fatalf("config import exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "endpoints=1") {
		t.Fatalf("config import output unexpected: %s", out.String())
	}
}
