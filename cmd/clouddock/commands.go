package main

import (
	"context"
	"encoding/json"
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
	"github.com/PXSYS13/clouddock/internal/security"
	"github.com/PXSYS13/clouddock/internal/store"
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
	for _, meta := range []domain.ProviderKind{domain.ProviderCrypt, domain.ProviderCompress, domain.ProviderUnion} {
		if !slices.Contains(kinds, meta) {
			kinds = append(kinds, meta)
		}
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

func runSearchCmd(args []string, stdout, stderr io.Writer) (exitCode int) {
	defaults := config.Default()
	var dataDir, logDir, ext, endpointCSV, sortBy, order string
	var minSize, maxSize int64
	var limit, offset int
	var onlyFiles, onlyDirs bool

	fs := flag.NewFlagSet("clouddock search", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&dataDir, "data-dir", defaults.DataDir, "Directory for SQLite database and Vault key")
	fs.StringVar(&logDir, "log-dir", defaults.LogDir, "Directory for NetGuard audit log")
	fs.StringVar(&ext, "ext", "", "Filter by file extension (e.g. pdf or .pdf)")
	fs.StringVar(&endpointCSV, "endpoint", "", "Comma-separated endpoint IDs to search")
	fs.Int64Var(&minSize, "min-size", 0, "Minimum file size in bytes")
	fs.Int64Var(&maxSize, "max-size", 0, "Maximum file size in bytes (0 = no upper bound)")
	fs.BoolVar(&onlyFiles, "only-files", false, "Return files only")
	fs.BoolVar(&onlyDirs, "only-dirs", false, "Return directories only")
	fs.StringVar(&sortBy, "sort", "mod_time", "Sort field: mod_time, size, or name")
	fs.StringVar(&order, "order", "", "Sort order: asc or desc")
	fs.IntVar(&limit, "limit", 50, "Maximum results to display (1..500)")
	fs.IntVar(&offset, "offset", 0, "Pagination offset")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 1 {
		_, _ = fmt.Fprintln(stderr, "usage: clouddock search [flags] [query]")
		return 2
	}
	query := ""
	if fs.NArg() == 1 {
		query = fs.Arg(0)
	}

	sortDesc := !strings.EqualFold(strings.TrimSpace(sortBy), "name")
	switch strings.ToLower(strings.TrimSpace(order)) {
	case "":
	case "desc":
		sortDesc = true
	case "asc":
		sortDesc = false
	default:
		_, _ = fmt.Fprintf(stderr, "error: invalid --order %q (want asc or desc)\n", order)
		return 2
	}

	var epIDs []string
	if strings.TrimSpace(endpointCSV) != "" {
		for _, part := range strings.Split(endpointCSV, ",") {
			if id := strings.TrimSpace(part); id != "" {
				epIDs = append(epIDs, id)
			}
		}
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

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	res, err := a.SearchFiles(ctx, store.SearchQuery{
		Query:       query,
		EndpointIDs: epIDs,
		Ext:         ext,
		MinSize:     minSize,
		MaxSize:     maxSize,
		OnlyFiles:   onlyFiles,
		OnlyDirs:    onlyDirs,
		SortBy:      sortBy,
		SortDesc:    sortDesc,
		Limit:       limit,
		Offset:      offset,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: search: %v\n", err)
		return 1
	}

	_, _ = fmt.Fprintf(stdout, "Search hits: %d (total=%d, limit=%d, offset=%d)\n", len(res.Hits), res.TotalCount, res.Limit, res.Offset)
	for _, h := range res.Hits {
		kind := "FILE"
		if h.IsDir {
			kind = "DIR "
		}
		_, _ = fmt.Fprintf(stdout, "%s  %-16s  %12d  %s  %s\n", kind, h.EndpointName, h.Size, h.ModTime.UTC().Format(time.RFC3339), h.Path)
	}
	return 0
}

func runVersionsCmd(args []string, stdout, stderr io.Writer) (exitCode int) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		_, _ = fmt.Fprintln(stderr, "usage: clouddock versions <list|restore|prune> [flags] <endpoint_id>")
		return 2
	}
	sub := args[0]
	subArgs := args[1:]
	defaults := config.Default()

	switch sub {
	case "list":
		var dataDir, logDir, prefix string
		fs := flag.NewFlagSet("clouddock versions list", flag.ContinueOnError)
		fs.SetOutput(stderr)
		fs.StringVar(&dataDir, "data-dir", defaults.DataDir, "Directory for SQLite database and Vault key")
		fs.StringVar(&logDir, "log-dir", defaults.LogDir, "Directory for NetGuard audit log")
		fs.StringVar(&prefix, "prefix", "", "Optional relative prefix inside endpoint")
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if fs.NArg() != 1 {
			_, _ = fmt.Fprintln(stderr, "usage: clouddock versions list [flags] <endpoint_id>")
			return 2
		}
		epID := strings.TrimSpace(fs.Arg(0))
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
		groups, err := a.ListEndpointVersions(ctx, epID, prefix)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: list versions: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "Version groups on %s: %d\n", epID, len(groups))
		for _, g := range groups {
			_, _ = fmt.Fprintf(stdout, "  %s (%d snapshots)\n", g.OriginalPath, len(g.Versions))
			for _, v := range g.Versions {
				_, _ = fmt.Fprintf(stdout, "    - %s  %12d  %s\n", v.Stamp, v.Size, v.VersionPath)
			}
		}
		return 0

	case "restore":
		var dataDir, logDir, prefix, versionPath, targetPath string
		var noPreserve bool
		fs := flag.NewFlagSet("clouddock versions restore", flag.ContinueOnError)
		fs.SetOutput(stderr)
		fs.StringVar(&dataDir, "data-dir", defaults.DataDir, "Directory for SQLite database and Vault key")
		fs.StringVar(&logDir, "log-dir", defaults.LogDir, "Directory for NetGuard audit log")
		fs.StringVar(&prefix, "prefix", "", "Optional relative prefix inside endpoint")
		fs.StringVar(&versionPath, "version", "", "Version path under .clouddock_versions/ to restore")
		fs.StringVar(&targetPath, "target", "", "Optional override target relative path")
		fs.BoolVar(&noPreserve, "no-preserve", false, "Do not archive the current live file before overwriting")
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if fs.NArg() != 1 || strings.TrimSpace(versionPath) == "" {
			_, _ = fmt.Fprintln(stderr, "usage: clouddock versions restore [flags] --version <version_path> <endpoint_id>")
			return 2
		}
		epID := strings.TrimSpace(fs.Arg(0))
		preserve := !noPreserve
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
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		ent, err := a.RestoreEndpointVersion(ctx, epID, api.VersionRestoreRequest{
			Prefix:          prefix,
			VersionPath:     versionPath,
			TargetPath:      targetPath,
			PreserveCurrent: &preserve,
		})
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: restore version: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "Restored %s (%d bytes)\n", ent.Path, ent.Size)
		return 0

	case "prune":
		var dataDir, logDir, prefix string
		var keepLast, keepDays int
		var dryRun bool
		fs := flag.NewFlagSet("clouddock versions prune", flag.ContinueOnError)
		fs.SetOutput(stderr)
		fs.StringVar(&dataDir, "data-dir", defaults.DataDir, "Directory for SQLite database and Vault key")
		fs.StringVar(&logDir, "log-dir", defaults.LogDir, "Directory for NetGuard audit log")
		fs.StringVar(&prefix, "prefix", "", "Optional relative prefix inside endpoint")
		fs.IntVar(&keepLast, "keep-last", 5, "Keep newest N versions per file")
		fs.IntVar(&keepDays, "keep-days", 30, "Keep versions newer than N days")
		fs.BoolVar(&dryRun, "dry-run", false, "Preview versions to delete without removing anything")
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if fs.NArg() != 1 {
			_, _ = fmt.Fprintln(stderr, "usage: clouddock versions prune [flags] <endpoint_id>")
			return 2
		}
		epID := strings.TrimSpace(fs.Arg(0))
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
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		res, err := a.PruneEndpointVersions(ctx, epID, api.VersionPruneRequest{
			Prefix:   prefix,
			KeepLast: keepLast,
			KeepDays: keepDays,
			DryRun:   dryRun,
		})
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: prune versions: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "Prune versions (dry_run=%v): inspected=%d kept=%d deleted=%d freed_bytes=%d errors=%d\n",
			res.DryRun, res.Inspected, res.Kept, res.Deleted, res.FreedBytes, len(res.Errors))
		if len(res.Errors) > 0 {
			for _, e := range res.Errors {
				_, _ = fmt.Fprintf(stderr, "error: prune version: %s\n", e)
			}
			return 1
		}
		return 0

	default:
		_, _ = fmt.Fprintf(stderr, "error: unknown versions subcommand %q (want list, restore, or prune)\n", sub)
		return 2
	}
}

func runConfigCmd(args []string, stdout, stderr io.Writer) (exitCode int) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		_, _ = fmt.Fprintln(stderr, "usage: clouddock config <export|import> [flags]")
		return 2
	}
	sub := args[0]
	subArgs := args[1:]
	defaults := config.Default()

	switch sub {
	case "export":
		var dataDir, logDir, outPath, passEnv string
		fs := flag.NewFlagSet("clouddock config export", flag.ContinueOnError)
		fs.SetOutput(stderr)
		fs.StringVar(&dataDir, "data-dir", defaults.DataDir, "Directory for SQLite database and Vault key")
		fs.StringVar(&logDir, "log-dir", defaults.LogDir, "Directory for NetGuard audit log")
		fs.StringVar(&outPath, "out", "", "Destination .cdbackup file path")
		fs.StringVar(&passEnv, "passphrase-env", "CLOUDDOCK_BACKUP_PASS", "Environment variable containing the encryption passphrase")
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if fs.NArg() > 0 || strings.TrimSpace(outPath) == "" {
			_, _ = fmt.Fprintln(stderr, "usage: clouddock config export [--data-dir DIR] --out <file.cdbackup> [--passphrase-env ENV]")
			return 2
		}
		passphrase := os.Getenv(strings.TrimSpace(passEnv))
		if passphrase == "" {
			_, _ = fmt.Fprintf(stderr, "error: passphrase environment variable %s is empty\n", passEnv)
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

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		resp, err := a.ExportConfig(ctx, passphrase)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: export config: %v\n", err)
			return 1
		}
		if err := security.WriteOwnerOnlyFile(strings.TrimSpace(outPath), []byte(resp.Bundle)); err != nil {
			_, _ = fmt.Fprintf(stderr, "error: write backup file: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "Exported encrypted CloudDock config backup to %s (%d bytes)\n", strings.TrimSpace(outPath), len(resp.Bundle))
		return 0

	case "import":
		var dataDir, logDir, inPath, passEnv string
		var overwrite bool
		fs := flag.NewFlagSet("clouddock config import", flag.ContinueOnError)
		fs.SetOutput(stderr)
		fs.StringVar(&dataDir, "data-dir", defaults.DataDir, "Directory for SQLite database and Vault key")
		fs.StringVar(&logDir, "log-dir", defaults.LogDir, "Directory for NetGuard audit log")
		fs.StringVar(&inPath, "in", "", "Source .cdbackup file path")
		fs.BoolVar(&overwrite, "overwrite", false, "Overwrite existing endpoints, pinned folders, jobs, and rules")
		fs.StringVar(&passEnv, "passphrase-env", "CLOUDDOCK_BACKUP_PASS", "Environment variable containing the decryption passphrase")
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if fs.NArg() > 0 || strings.TrimSpace(inPath) == "" {
			_, _ = fmt.Fprintln(stderr, "usage: clouddock config import [--data-dir DIR] --in <file.cdbackup> [--overwrite] [--passphrase-env ENV]")
			return 2
		}
		passphrase := os.Getenv(strings.TrimSpace(passEnv))
		if passphrase == "" {
			_, _ = fmt.Fprintf(stderr, "error: passphrase environment variable %s is empty\n", passEnv)
			return 2
		}
		// #nosec G304 -- user-specified CLI --in backup file path
		raw, err := os.ReadFile(strings.TrimSpace(inPath))
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: read backup file: %v\n", err)
			return 1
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

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		resp, err := a.ImportConfig(ctx, api.ConfigImportRequest{
			Passphrase: passphrase,
			Bundle:     json.RawMessage(raw),
			Overwrite:  overwrite,
		})
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: import config: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "Imported CloudDock config: endpoints=%d pinned=%d jobs=%d rules=%d settings=%d\n",
			resp.EndpointsImported, resp.PinnedImported, resp.JobsImported, resp.RulesImported, resp.SettingsImported)
		return 0

	default:
		_, _ = fmt.Fprintf(stderr, "error: unknown config subcommand %q (want export or import)\n", sub)
		return 2
	}
}
