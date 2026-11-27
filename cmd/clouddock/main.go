package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/PXSYS13/clouddock/internal/app"
	"github.com/PXSYS13/clouddock/internal/config"
)

const shutdownTimeout = 15 * time.Second

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "serve":
			return runServe(args[1:], stdout, stderr)
		case "providers":
			return runProvidersCmd(args[1:], stdout, stderr)
		case "doctor":
			return runDoctorCmd(args[1:], stdout, stderr)
		case "ls":
			return runListCmd(args[1:], stdout, stderr)
		case "sync":
			return runSyncCmd(args[1:], stdout, stderr)
		case "dedup":
			return runDedupCmd(args[1:], stdout, stderr)
		case "search":
			return runSearchCmd(args[1:], stdout, stderr)
		case "versions":
			return runVersionsCmd(args[1:], stdout, stderr)
		case "config":
			return runConfigCmd(args[1:], stdout, stderr)
		case "version":
			_, _ = fmt.Fprintf(stdout, "CloudDock v%s\n", config.Version)
			return 0
		case "help":
			printUsage(stdout)
			return 0
		}
	}
	return runServe(args, stdout, stderr)
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintf(w, "CloudDock v%s — Multi-Cloud Backup Control Center\n\n", config.Version)
	_, _ = fmt.Fprintln(w, "Usage:")
	_, _ = fmt.Fprintln(w, "  clouddock [serve] [flags]            Start local WebUI and sync engine (default)")
	_, _ = fmt.Fprintln(w, "  clouddock providers                  List all 26 supported backends and 44 presets")
	_, _ = fmt.Fprintln(w, "  clouddock doctor [flags]             Verify Vault, SQLite WAL, NetGuard, and local drives")
	_, _ = fmt.Fprintln(w, "  clouddock ls [flags] <ep> [prefix]   Browse files in any cloud, NAS, union, compress, or crypt endpoint")
	_, _ = fmt.Fprintln(w, "  clouddock sync [flags] <job_id>      Plan (--dry-run) or run a sync job from CLI")
	_, _ = fmt.Fprintln(w, "  clouddock dedup [flags]              Scan cross-cloud duplicates from the local index")
	_, _ = fmt.Fprintln(w, "  clouddock search [flags] [query]     Search indexed files across all connected clouds and NAS")
	_, _ = fmt.Fprintln(w, "  clouddock versions list|restore|prune Manage .clouddock_versions snapshots on an endpoint")
	_, _ = fmt.Fprintln(w, "  clouddock config export|import       Export or restore an encrypted .cdbackup configuration bundle")
	_, _ = fmt.Fprintln(w, "  clouddock version                    Print CloudDock version")
	_, _ = fmt.Fprintln(w, "")
	_, _ = fmt.Fprintln(w, "Free & open source (MIT), zero telemetry, supported by voluntary donations:")
	_, _ = fmt.Fprintln(w, "  GitHub:  https://github.com/PXSYS13/clouddock")
	_, _ = fmt.Fprintln(w, "  Donate:  https://dalink.to/davronsvv | Telegram: https://t.me/davronsv")
}

func runServe(args []string, stdout, stderr io.Writer) int {
	defaults := config.Default()
	cfg := defaults
	var showVersion bool

	fs := flag.NewFlagSet("clouddock", flag.ContinueOnError)
	fs.SetOutput(stderr)

	fs.StringVar(&cfg.Addr, "addr", config.DefaultAddr, "HTTP listen address (default loopback only)")
	fs.StringVar(&cfg.DataDir, "data-dir", defaults.DataDir, "Directory for SQLite database and encrypted Vault key")
	fs.StringVar(&cfg.LogDir, "log-dir", defaults.LogDir, "Directory for NetGuard audit log (network.log)")
	fs.BoolVar(&cfg.NoBrowser, "no-browser", false, "Do not open the WebUI automatically in a browser")
	fs.BoolVar(&cfg.LANMode, "lan", false, "Enable non-loopback LAN binding (requires API token)")
	fs.StringVar(&cfg.APIToken, "api-token", "", "Bearer API token for LAN mode (fallback: CLOUDDOCK_API_TOKEN)")
	fs.StringVar(&cfg.TLSCert, "tls-cert", "", "Path to TLS certificate PEM file for HTTPS (LAN/NAS)")
	fs.StringVar(&cfg.TLSKey, "tls-key", "", "Path to TLS private key PEM file for HTTPS (LAN/NAS)")
	fs.IntVar(&cfg.MaxWorkers, "workers", defaults.MaxWorkers, "Maximum concurrent sync/transfer workers")
	fs.IntVar(&cfg.BandwidthLimitKBps, "bwlimit", defaults.BandwidthLimitKBps, "Global network transfer bandwidth limit in KiB/s (0 = unlimited)")
	fs.BoolVar(&showVersion, "version", false, "Print CloudDock version and exit")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if showVersion {
		_, _ = fmt.Fprintf(stdout, "CloudDock v%s\n", config.Version)
		return 0
	}

	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "error: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	cfg.Addr = strings.TrimSpace(cfg.Addr)
	cfg.DataDir = strings.TrimSpace(cfg.DataDir)
	cfg.LogDir = strings.TrimSpace(cfg.LogDir)
	cfg.TLSCert = strings.TrimSpace(cfg.TLSCert)
	cfg.TLSKey = strings.TrimSpace(cfg.TLSKey)
	cfg.APIToken = strings.TrimSpace(cfg.APIToken)
	if cfg.APIToken == "" {
		cfg.APIToken = strings.TrimSpace(os.Getenv("CLOUDDOCK_API_TOKEN"))
	}

	if cfg.MaxWorkers < 1 {
		_, _ = fmt.Fprintln(stderr, "error: --workers must be >= 1")
		return 2
	}
	if cfg.BandwidthLimitKBps < 0 {
		_, _ = fmt.Fprintln(stderr, "error: --bwlimit must be >= 0")
		return 2
	}
	if (cfg.TLSCert != "") != (cfg.TLSKey != "") {
		_, _ = fmt.Fprintln(stderr, "error: --tls-cert and --tls-key must be specified together")
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	a, err := app.New(cfg)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: initialize CloudDock: %v\n", err)
		return 1
	}

	if err := a.Start(ctx); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: start CloudDock: %v\n", err)
		shutCtx, shutCancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer shutCancel()
		if shutErr := a.Shutdown(shutCtx); shutErr != nil {
			_, _ = fmt.Fprintf(stderr, "error: cleanup after failed start: %v\n", shutErr)
		}
		return 1
	}

	effectiveBW := cfg.BandwidthLimitKBps
	if lim := a.BandwidthLimiter(); lim != nil {
		effectiveBW = lim.LimitKBps()
	}
	printBanner(stdout, cfg, a.URL(), a.Addr(), effectiveBW)

	if !cfg.NoBrowser {
		if err := openBrowser(a.URL()); err != nil {
			_, _ = fmt.Fprintf(stderr, "warning: could not open browser automatically: %v\nOpen %s manually.\n", err, a.URL())
		}
	}

	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-a.ErrCh():
		_, _ = fmt.Fprintf(stderr, "error: server exited unexpectedly: %v\n", serveErr)
	}
	stop()

	_, _ = fmt.Fprintln(stdout, "\nShutting down CloudDock...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()

	if err := a.Shutdown(shutdownCtx); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: shutdown CloudDock: %v\n", err)
		return 1
	}
	if serveErr != nil {
		return 1
	}

	_, _ = fmt.Fprintln(stdout, "CloudDock stopped.")
	return 0
}

func printBanner(w io.Writer, cfg config.Config, urlStr, listenAddr string, bwLimitKBps int) {
	modeStatus := "Loopback-only (127.0.0.1)"
	if cfg.LANMode {
		tlsState := "HTTP"
		if cfg.TLSCert != "" && cfg.TLSKey != "" {
			tlsState = "HTTPS (TLS)"
		}
		tokenState := "token missing"
		if cfg.APIToken != "" {
			tokenState = "Bearer token set"
		}
		modeStatus = fmt.Sprintf("LAN mode (%s, %s)", tlsState, tokenState)
	}

	_, _ = fmt.Fprintf(w, "CloudDock v%s — Backup Control Center\n", config.Version)
	_, _ = fmt.Fprintf(w, "  WebUI:       %s\n", urlStr)
	if listenAddr != "" {
		_, _ = fmt.Fprintf(w, "  Listen:      %s\n", listenAddr)
	}
	_, _ = fmt.Fprintf(w, "  Data dir:    %s\n", cfg.DataDir)
	_, _ = fmt.Fprintf(w, "  Network log: %s\n", cfg.NetLogPath())
	_, _ = fmt.Fprintf(w, "  Workers:     %d\n", cfg.MaxWorkers)
	if bwLimitKBps > 0 {
		_, _ = fmt.Fprintf(w, "  Bandwidth:   %d KiB/s\n", bwLimitKBps)
	}
	_, _ = fmt.Fprintf(w, "  Security:    %s | NetGuard: default-deny | Vault: AES-256-GCM | Telemetry: 0\n", modeStatus)
	_, _ = fmt.Fprintln(w, "  Support:     Free & open source, funded by donations (https://dalink.to/davronsvv)")
	_, _ = fmt.Fprintln(w, "Press Ctrl+C to stop.")
}
