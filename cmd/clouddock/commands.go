package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/PXSYS13/clouddock/internal/api"
	"github.com/PXSYS13/clouddock/internal/app"
	"github.com/PXSYS13/clouddock/internal/config"
	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/all"
)

func openCLIApp(dataDir, logDir string, bwLimitKBps int) (*app.App, error) {
	cfg := config.Default()
	cfg.Addr = "127.0.0.1:0"
	cfg.NoBrowser = true
	if strings.TrimSpace(dataDir) != "" {
		cfg.DataDir = strings.TrimSpace(dataDir)
	}
	if strings.TrimSpace(logDir) != "" {
		cfg.LogDir = strings.TrimSpace(logDir)
	}
	if bwLimitKBps > 0 {
		cfg.BandwidthLimitKBps = bwLimitKBps
	}
	return app.New(cfg)
}

func shutdownCLIApp(a *app.App, stderr io.Writer) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := a.Shutdown(ctx); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: shutdown CloudDock: %v\n", err)
		return err
	}
	return nil
}

func runProvidersCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("clouddock providers", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "error: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	reg := all.NewRegistry()
	kinds := reg.SupportedKinds()
	if !slices.Contains(kinds, domain.ProviderCrypt) {
		kinds = append(kinds, domain.ProviderCrypt)
	}
	slices.Sort(kinds)

	presets := provider.BuiltinPresets()
	_, _ = fmt.Fprintf(stdout, "CloudDock v%s — Supported Providers (%d backends, %d presets)\n\n", config.Version, len(kinds), len(presets))
	_, _ = fmt.Fprintln(stdout, "Backends:")
	for _, k := range kinds {
		_, _ = fmt.Fprintf(stdout, "  - %s\n", k)
	}

	_, _ = fmt.Fprintln(stdout, "\nCurated Presets:")
	for _, p := range presets {
		oauthTag := ""
		if p.SupportsOAuth {
			oauthTag = " [OAuth2 PKCE]"
		}
		_, _ = fmt.Fprintf(stdout, "  - %-18s %-10s %-10s %s%s\n", p.ID, p.Kind, p.Category, p.Name, oauthTag)
	}
	return 0
}

func runDoctorCmd(args []string, stdout, stderr io.Writer) (exitCode int) {
	defaults := config.Default()
	var dataDir, logDir string

	fs := flag.NewFlagSet("clouddock doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&dataDir, "data-dir", defaults.DataDir, "Directory for SQLite database and Vault key")
	fs.StringVar(&logDir, "log-dir", defaults.LogDir, "Directory for NetGuard audit log")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "error: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	a, err := openCLIApp(dataDir, logDir, 0)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "FAIL: initialize CloudDock: %v\n", err)
		return 1
	}
	defer func() {
		if shutErr := shutdownCLIApp(a, stderr); shutErr != nil && exitCode == 0 {
			exitCode = 1
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	status, err := a.Status(ctx)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "FAIL: status check: %v\n", err)
		return 1
	}
	sec, err := a.GetSecurityStatus(ctx)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "FAIL: security check: %v\n", err)
		return 1
	}
	if sec.VaultLocked {
		_, _ = fmt.Fprintf(stderr, "FAIL: vault is locked (%s)\n", sec.VaultKeyPath)
		return 1
	}
	roots, err := a.ListFSRoots(ctx)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "FAIL: filesystem roots check: %v\n", err)
		return 1
	}
	settings, err := a.GetSettings(ctx)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "FAIL: settings check: %v\n", err)
		return 1
	}

	_, _ = fmt.Fprintf(stdout, "CloudDock Doctor v%s (%s %s/%s)\n", config.Version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	_, _ = fmt.Fprintf(stdout, "  [OK] Vault:     %s (unlocked=%v)\n", sec.VaultCipher, !sec.VaultLocked)
	_, _ = fmt.Fprintf(stdout, "  [OK] NetGuard:  %s (rules=%d, telemetry_zero=%v)\n", sec.NetGuardMode, sec.RulesCount, sec.TelemetryZero)
	_, _ = fmt.Fprintf(stdout, "  [OK] SQLite:    endpoints=%d pinned=%d jobs=%d indexed_files=%d indexed_bytes=%d\n",
		status.EndpointsCount, status.PinnedCount, status.JobsCount, status.IndexedFiles, status.IndexedBytes)
	_, _ = fmt.Fprintf(stdout, "  [OK] Backends:  %d providers, %d presets\n", status.ProvidersCount, status.PresetsCount)
	_, _ = fmt.Fprintf(stdout, "  [OK] Settings:  bwlimit=%d KiB/s, preserve_versions=%v\n",
		settings.BandwidthLimitKBps, settings.PreserveVersionsDefault)
	_, _ = fmt.Fprintf(stdout, "  [OK] OS Roots:  %d drives/mounts detected\n", len(roots))
	return 0
}

func runListCmd(args []string, stdout, stderr io.Writer) (exitCode int) {
	defaults := config.Default()
	var dataDir, logDir string

	fs := flag.NewFlagSet("clouddock ls", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&dataDir, "data-dir", defaults.DataDir, "Directory for SQLite database and Vault key")
	fs.StringVar(&logDir, "log-dir", defaults.LogDir, "Directory for NetGuard audit log")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() < 1 || fs.NArg() > 2 {
		_, _ = fmt.Fprintln(stderr, "usage: clouddock ls [--data-dir DIR] <endpoint_id> [prefix]")
		return 2
	}
	endpointID := strings.TrimSpace(fs.Arg(0))
	prefix := ""
	if fs.NArg() == 2 {
		prefix = fs.Arg(1)
	}

	a, err := openCLIApp(dataDir, logDir, 0)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	defer func() {
		if shutErr := shutdownCLIApp(a, stderr); shutErr != nil && exitCode == 0 {
			exitCode = 1
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	res, err := a.BrowseEndpoint(ctx, endpointID, prefix)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: browse %s: %v\n", endpointID, err)
		return 1
	}
	for _, ent := range res.Entries {
		kind := "FILE"
		if ent.IsDir {
			kind = "DIR "
		}
		_, _ = fmt.Fprintf(stdout, "%s %12d  %s  %s\n", kind, ent.Size, ent.ModTime.UTC().Format(time.RFC3339), ent.Path)
	}
	return 0
}

func runSyncCmd(args []string, stdout, stderr io.Writer) (exitCode int) {
	defaults := config.Default()
	var dataDir, logDir string
	var dryRun bool
	var bwLimit int

	fs := flag.NewFlagSet("clouddock sync", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&dataDir, "data-dir", defaults.DataDir, "Directory for SQLite database and Vault key")
	fs.StringVar(&logDir, "log-dir", defaults.LogDir, "Directory for NetGuard audit log")
	fs.BoolVar(&dryRun, "dry-run", false, "Compute and print sync plan without executing")
	fs.IntVar(&bwLimit, "bwlimit", 0, "Transfer bandwidth limit in KiB/s (0 = default/unlimited)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if bwLimit < 0 {
		_, _ = fmt.Fprintln(stderr, "error: --bwlimit must be >= 0")
		return 2
	}
	if fs.NArg() != 1 {
		_, _ = fmt.Fprintln(stderr, "usage: clouddock sync [--data-dir DIR] [--dry-run] [--bwlimit KBPS] <job_id>")
		return 2
	}
	jobID := strings.TrimSpace(fs.Arg(0))

	a, err := openCLIApp(dataDir, logDir, bwLimit)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	defer func() {
		if shutErr := shutdownCLIApp(a, stderr); shutErr != nil && exitCode == 0 {
			exitCode = 1
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if dryRun {
		planResp, err := a.PlanJob(ctx, jobID)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: plan job %s: %v\n", jobID, err)
			return 1
		}
		for _, p := range planResp.Plans {
			_, _ = fmt.Fprintf(stdout, "Plan %s (mode=%s): uploads=%d downloads=%d deletes=%d conflicts=%d transfer_bytes=%d\n",
				p.PlanID, p.Mode, p.Summary.Uploads, p.Summary.Downloads, p.Summary.Deletes, p.Summary.Conflicts, p.Summary.TransferBytes)
		}
		return 0
	}

	if err := a.TriggerJob(ctx, jobID, "cli"); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: sync job %s: %v\n", jobID, err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "Sync job %s completed.\n", jobID)
	return 0
}

func runDedupCmd(args []string, stdout, stderr io.Writer) (exitCode int) {
	defaults := config.Default()
	var dataDir, logDir, mode string
	var minSize int64

	fs := flag.NewFlagSet("clouddock dedup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&dataDir, "data-dir", defaults.DataDir, "Directory for SQLite database and Vault key")
	fs.StringVar(&logDir, "log-dir", defaults.LogDir, "Directory for NetGuard audit log")
	fs.StringVar(&mode, "mode", "exact", "Dedup scan mode: exact, probable, or both")
	fs.Int64Var(&minSize, "min-size", 1, "Minimum file size in bytes")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "error: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	a, err := openCLIApp(dataDir, logDir, 0)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	defer func() {
		if shutErr := shutdownCLIApp(a, stderr); shutErr != nil && exitCode == 0 {
			exitCode = 1
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	res, err := a.ScanDedup(ctx, api.DedupScanRequest{
		Mode:    mode,
		MinSize: minSize,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: dedup scan: %v\n", err)
		return 1
	}

	_, _ = fmt.Fprintf(stdout, "Dedup scan (mode=%s): groups=%d wasted_bytes=%d\n", mode, res.GroupsCount, res.TotalWastedBytes)
	for _, g := range res.Groups {
		_, _ = fmt.Fprintf(stdout, "  group=%s match=%s size=%d copies=%d wasted=%d\n",
			g.GroupID, g.MatchType, g.FileSize, len(g.Copies), g.WastedBytes)
	}
	return 0
}
