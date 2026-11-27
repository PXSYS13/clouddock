package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Version is overridden at build time via -ldflags "-X github.com/PXSYS13/clouddock/internal/config.Version=...".
var Version = "0.3.0"

const (
	DefaultAddr = "127.0.0.1:8090"
)

type Config struct {
	Addr               string
	DataDir            string
	LogDir             string
	NoBrowser          bool
	LANMode            bool
	APIToken           string
	TLSCert            string
	TLSKey             string
	MaxWorkers         int
	BandwidthLimitKBps int
	VaultPassEnv       string
}

func Default() Config {
	base := defaultBaseDir()
	return Config{
		Addr:       DefaultAddr,
		DataDir:    filepath.Join(base, "data"),
		LogDir:     filepath.Join(base, "logs"),
		NoBrowser:  false,
		LANMode:    false,
		MaxWorkers: 4,
	}
}

func defaultBaseDir() string {
	exe, err := os.Executable()
	if err == nil {
		dir := filepath.Dir(exe)
		if !strings.Contains(strings.ToLower(dir), "go-build") && !strings.Contains(strings.ToLower(dir), "temp") {
			return dir
		}
	}
	cwd, err := os.Getwd()
	if err == nil {
		return cwd
	}
	return "."
}

func (c *Config) EnsureDirs() error {
	if c.DataDir == "" || c.LogDir == "" {
		return fmt.Errorf("data dir and log dir must not be empty")
	}
	if err := os.MkdirAll(c.DataDir, 0o700); err != nil {
		return fmt.Errorf("create data dir %s: %w", c.DataDir, err)
	}
	if err := os.MkdirAll(filepath.Join(c.DataDir, "tmp"), 0o700); err != nil {
		return fmt.Errorf("create tmp dir: %w", err)
	}
	if err := os.MkdirAll(c.LogDir, 0o700); err != nil {
		return fmt.Errorf("create log dir %s: %w", c.LogDir, err)
	}
	return nil
}

func (c Config) DBPath() string {
	return filepath.Join(c.DataDir, "clouddock.db")
}

func (c Config) VaultKeyPath() string {
	return filepath.Join(c.DataDir, "vault.key")
}

func (c Config) NetLogPath() string {
	return filepath.Join(c.LogDir, "network.log")
}

func (c Config) TempDir() string {
	return filepath.Join(c.DataDir, "tmp")
}
