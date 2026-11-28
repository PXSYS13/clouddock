package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultValues(t *testing.T) {
	t.Parallel()

	cfg := Default()
	if cfg.Addr != DefaultAddr {
		t.Errorf("Addr = %q, want %q", cfg.Addr, DefaultAddr)
	}
	if cfg.MaxWorkers != 4 {
		t.Errorf("MaxWorkers = %d, want 4", cfg.MaxWorkers)
	}
	if cfg.NoBrowser || cfg.LANMode {
		t.Errorf("NoBrowser/LANMode must default to false, got %v/%v", cfg.NoBrowser, cfg.LANMode)
	}
	if filepath.Base(cfg.DataDir) != "data" || filepath.Base(cfg.LogDir) != "logs" {
		t.Errorf("unexpected default dirs: %q, %q", cfg.DataDir, cfg.LogDir)
	}
	if filepath.Dir(cfg.DataDir) != filepath.Dir(cfg.LogDir) {
		t.Errorf("data and log dirs must share a base: %q vs %q", cfg.DataDir, cfg.LogDir)
	}
}

func TestEnsureDirsReportsMkdirFailures(t *testing.T) {
	t.Parallel()

	// writeFile places a regular file where EnsureDirs expects a directory,
	// which makes os.MkdirAll fail on every OS.
	writeFile := func(t *testing.T, p string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	tests := []struct {
		name    string
		block   func(dataDir, logDir string) string
		wantMsg string
	}{
		{name: "data dir is a file", block: func(d, _ string) string { return d }, wantMsg: "create data dir"},
		{name: "tmp dir is a file", block: func(d, _ string) string { return filepath.Join(d, "tmp") }, wantMsg: "create tmp dir"},
		{name: "log dir is a file", block: func(_, l string) string { return l }, wantMsg: "create log dir"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			cfg := Config{DataDir: filepath.Join(root, "data"), LogDir: filepath.Join(root, "logs")}
			writeFile(t, tc.block(cfg.DataDir, cfg.LogDir))

			err := cfg.EnsureDirs()
			if err == nil {
				t.Fatalf("EnsureDirs() = nil, want error containing %q", tc.wantMsg)
			}
			if !strings.Contains(err.Error(), tc.wantMsg) {
				t.Fatalf("EnsureDirs() err = %v, want it to contain %q", err, tc.wantMsg)
			}
		})
	}
}

func TestEnsureDirsRejectsPartiallyEmpty(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	for _, cfg := range []Config{{DataDir: dir}, {LogDir: dir}} {
		if err := cfg.EnsureDirs(); err == nil {
			t.Fatalf("EnsureDirs(%+v) = nil, want error", cfg)
		}
	}
}
