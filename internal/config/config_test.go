package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultAndEnsureDirs(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	cfg := Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.LogDir = filepath.Join(tmp, "logs")

	if err := cfg.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs() error = %v", err)
	}

	for _, dir := range []string{cfg.DataDir, cfg.LogDir, cfg.TempDir()} {
		st, err := os.Stat(dir)
		if err != nil || !st.IsDir() {
			t.Fatalf("expected dir %s to exist, err=%v", dir, err)
		}
	}

	if cfg.DBPath() != filepath.Join(cfg.DataDir, "clouddock.db") {
		t.Errorf("unexpected DBPath: %s", cfg.DBPath())
	}
	if cfg.VaultKeyPath() != filepath.Join(cfg.DataDir, "vault.key") {
		t.Errorf("unexpected VaultKeyPath: %s", cfg.VaultKeyPath())
	}
	if cfg.NetLogPath() != filepath.Join(cfg.LogDir, "network.log") {
		t.Errorf("unexpected NetLogPath: %s", cfg.NetLogPath())
	}
}

func TestEnsureDirsRejectsEmpty(t *testing.T) {
	t.Parallel()
	cfg := Config{}
	if err := cfg.EnsureDirs(); err == nil {
		t.Fatal("expected error for empty dirs")
	}
}
