package versions

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/security"
)

// VersionsDirName is the reserved archive root directory created by syncer
// when PreserveVersions is enabled.
const VersionsDirName = ".clouddock_versions"

const (
	stampLayoutMillis    = "20060102-150405.000"
	stampLayoutLegacy    = "20060102-150405"
	maxArchiveCollisions = 1000
	maxSafeDurationDays  = 100000
)

var nowUTC = func() time.Time { return time.Now().UTC() }

// VersionEntry describes a single archived snapshot of a file under .clouddock_versions.
type VersionEntry struct {
	VersionPath  string    `json:"version_path"`  // relative to prefix, e.g. ".clouddock_versions/20261127-100000.000/docs/a.txt"
	OriginalPath string    `json:"original_path"` // e.g. "docs/a.txt"
	Stamp        string    `json:"stamp"`
	Timestamp    time.Time `json:"timestamp"`
	Size         int64     `json:"size"`
	ModTime      time.Time `json:"mod_time"`
}

// VersionGroup aggregates all archived snapshots for a single OriginalPath, sorted newest first.
type VersionGroup struct {
	OriginalPath string         `json:"original_path"`
	Versions     []VersionEntry `json:"versions"` // newest first
}

// PrunePolicy configures version retention criteria.
// At least one of KeepLast or KeepDays must be > 0 to prevent accidental full wipe.
type PrunePolicy struct {
	KeepLast int  `json:"keep_last"` // >= 0 (if both KeepLast==0 && KeepDays==0 -> ErrInvalidInput to prevent accidental wipe-all!)
	KeepDays int  `json:"keep_days"` // >= 0
	DryRun   bool `json:"dry_run"`
}

// PruneResult summarizes a version pruning or dry-run pass.
type PruneResult struct {
	DryRun       bool     `json:"dry_run"`
	Inspected    int      `json:"inspected"`
	Kept         int      `json:"kept"`
	Deleted      int      `json:"deleted"`
	FreedBytes   int64    `json:"freed_bytes"`
	DeletedPaths []string `json:"deleted_paths"`
	Errors       []string `json:"errors,omitempty"`
}

type versionRecord struct {
	entry VersionEntry
	seq   int
}

// ListVersions scans <prefix>/.clouddock_versions recursively, parses snapshot
// timestamps and original relative paths, and returns grouped versions sorted
// by OriginalPath ascending with each group's versions ordered newest-first.
func ListVersions(ctx context.Context, p provider.StorageProvider, prefix string) ([]VersionGroup, error) {
	if p == nil {
		return nil, fmt.Errorf("list versions: %w: provider is nil", domain.ErrInvalidInput)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	cleanPrefix, err := provider.ValidateRelPath(prefix)
	if err != nil {
		return nil, fmt.Errorf("list versions prefix: %w", err)
	}
	if isVersionsPath(cleanPrefix) {
		return nil, fmt.Errorf("list versions prefix: %w: prefix must not reference %s", domain.ErrInvalidInput, VersionsDirName)
	}
	versionsRoot, err := provider.JoinRel(cleanPrefix, VersionsDirName)
	if err != nil {
		return nil, fmt.Errorf("list versions root: %w", err)
	}

	entries, err := p.List(ctx, versionsRoot, provider.ListOptions{Recursive: true})
	if errors.Is(err, domain.ErrNotFound) {
		return []VersionGroup{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list versions %q: %w", versionsRoot, err)
	}

	rootPrefix := versionsRoot + "/"
	byOrig := make(map[string][]versionRecord)

	for _, ent := range entries {
		if ent.IsDir {
			continue
		}
		cleanEntPath, valErr := provider.ValidateRelPath(ent.Path)
		if valErr != nil || !strings.HasPrefix(cleanEntPath, rootPrefix) {
			continue
		}

		afterVersions := strings.TrimPrefix(cleanEntPath, rootPrefix)
		stamp, rawOrig, hasSlash := strings.Cut(afterVersions, "/")
		if !hasSlash || stamp == "" || rawOrig == "" {
			continue
		}

		origRel, origErr := provider.ValidateRelPath(rawOrig)
		if origErr != nil || origRel == "" || isVersionsPath(origRel) {
			continue
		}

		ts, seq, ok := parseVersionStamp(stamp)
		if !ok {
			continue
		}

		verRel := VersionsDirName + "/" + stamp + "/" + origRel
		byOrig[origRel] = append(byOrig[origRel], versionRecord{
			entry: VersionEntry{
				VersionPath:  verRel,
				OriginalPath: origRel,
				Stamp:        stamp,
				Timestamp:    ts,
				Size:         ent.Size,
				ModTime:      ent.ModTime.UTC(),
			},
			seq: seq,
		})
	}

	groups := make([]VersionGroup, 0, len(byOrig))
	for origPath, recs := range byOrig {
		sort.Slice(recs, func(i, j int) bool {
			if !recs[i].entry.Timestamp.Equal(recs[j].entry.Timestamp) {
				return recs[i].entry.Timestamp.After(recs[j].entry.Timestamp)
			}
			if recs[i].seq != recs[j].seq {
				return recs[i].seq > recs[j].seq
			}
			if recs[i].entry.Stamp != recs[j].entry.Stamp {
				return recs[i].entry.Stamp > recs[j].entry.Stamp
			}
			return recs[i].entry.VersionPath < recs[j].entry.VersionPath
		})

		vers := make([]VersionEntry, len(recs))
		for i, r := range recs {
			vers[i] = r.entry
		}
		groups = append(groups, VersionGroup{
			OriginalPath: origPath,
			Versions:     vers,
		})
	}

	sort.Slice(groups, func(i, j int) bool {
		return groups[i].OriginalPath < groups[j].OriginalPath
	})
	return groups, nil
}

// RestoreVersion restores an archived snapshot from versionPath (relative to prefix)
// to targetRelPath (or the inferred original path if empty). When preserveCurrent is
// true and a live file exists at targetRelPath, the live file is first archived into a
// new .clouddock_versions/<UTC_TS>/ snapshot with collision protection and SHA-256 verification.
func RestoreVersion(
	ctx context.Context,
	p provider.StorageProvider,
	prefix, versionPath, targetRelPath string,
	preserveCurrent bool,
	tempDir string,
) (domain.Entry, error) {
	if p == nil {
		return domain.Entry{}, fmt.Errorf("restore version: %w: provider is nil", domain.ErrInvalidInput)
	}
	if err := ctx.Err(); err != nil {
		return domain.Entry{}, err
	}

	cleanPrefix, err := provider.ValidateRelPath(prefix)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("restore version prefix: %w", err)
	}
	if isVersionsPath(cleanPrefix) {
		return domain.Entry{}, fmt.Errorf("restore version prefix: %w: prefix must not reference %s", domain.ErrInvalidInput, VersionsDirName)
	}

	cleanVerRel, inferredOrig, err := validateVersionRelPath(versionPath)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("restore version path: %w", err)
	}

	var cleanTarget string
	if strings.TrimSpace(targetRelPath) == "" {
		cleanTarget = inferredOrig
	} else {
		cleanTarget, err = provider.ValidateRelPath(targetRelPath)
		if err != nil {
			return domain.Entry{}, fmt.Errorf("restore target path: %w", err)
		}
	}
	if cleanTarget == "" {
		return domain.Entry{}, fmt.Errorf("restore version: %w: target path must not be empty", domain.ErrInvalidInput)
	}
	if isVersionsPath(cleanTarget) {
		return domain.Entry{}, fmt.Errorf("restore version: %w: cannot restore into %s", domain.ErrInvalidInput, VersionsDirName)
	}

	fullVerPath, err := provider.JoinRel(cleanPrefix, cleanVerRel)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("join version path: %w", err)
	}
	fullTargetPath, err := provider.JoinRel(cleanPrefix, cleanTarget)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("join target path: %w", err)
	}

	// Spool the requested archived version first before mutating any live state.
	spoolPath, size, shaHex, verEnt, err := spoolProviderFile(ctx, p, fullVerPath, tempDir)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("spool version %q: %w", cleanVerRel, err)
	}
	defer func() { _ = os.Remove(spoolPath) }()

	if preserveCurrent {
		if err := archiveLiveTargetIfPresent(ctx, p, cleanPrefix, cleanTarget, fullTargetPath, tempDir); err != nil {
			return domain.Entry{}, fmt.Errorf("preserve current target %q: %w", cleanTarget, err)
		}
	}

	if parent := provider.ParentRel(fullTargetPath); parent != "" {
		if err := p.MkdirAll(ctx, parent); err != nil {
			return domain.Entry{}, fmt.Errorf("mkdir restore parent %q: %w", parent, err)
		}
	}

	restoredEnt, err := putSpooledFile(ctx, p, fullTargetPath, spoolPath, size, provider.PutOptions{
		ModTime:        verEnt.ModTime.UTC(),
		ContentType:    verEnt.MimeType,
		ExpectedSHA256: shaHex,
		Overwrite:      true,
	})
	if err != nil {
		return domain.Entry{}, fmt.Errorf("put restored version %q: %w", cleanTarget, err)
	}

	if err := verifyDestinationSHA256(ctx, p, fullTargetPath, restoredEnt, shaHex); err != nil {
		return domain.Entry{}, fmt.Errorf("verify restored version %q: %w", cleanTarget, err)
	}

	return restoredEnt, nil
}

// PruneVersions applies retention rules (KeepLast and/or KeepDays) independently to
// each OriginalPath version group. Live files outside .clouddock_versions/ are never touched.
func PruneVersions(
	ctx context.Context,
	p provider.StorageProvider,
	prefix string,
	policy PrunePolicy,
	now time.Time,
) (PruneResult, error) {
	if p == nil {
		return PruneResult{}, fmt.Errorf("prune versions: %w: provider is nil", domain.ErrInvalidInput)
	}
	if policy.KeepLast < 0 || policy.KeepDays < 0 {
		return PruneResult{}, fmt.Errorf("prune versions: %w: keep_last and keep_days must be >= 0", domain.ErrInvalidInput)
	}
	if policy.KeepLast == 0 && policy.KeepDays == 0 {
		return PruneResult{}, fmt.Errorf("prune versions: %w: at least one of keep_last or keep_days must be > 0", domain.ErrInvalidInput)
	}
	if err := ctx.Err(); err != nil {
		return PruneResult{}, err
	}

	if now.IsZero() {
		now = nowUTC()
	} else {
		now = now.UTC()
	}

	cleanPrefix, err := provider.ValidateRelPath(prefix)
	if err != nil {
		return PruneResult{}, fmt.Errorf("prune versions prefix: %w", err)
	}
	if isVersionsPath(cleanPrefix) {
		return PruneResult{}, fmt.Errorf("prune versions prefix: %w: prefix must not reference %s", domain.ErrInvalidInput, VersionsDirName)
	}
	versionsRoot, err := provider.JoinRel(cleanPrefix, VersionsDirName)
	if err != nil {
		return PruneResult{}, fmt.Errorf("prune versions root: %w", err)
	}

	groups, err := ListVersions(ctx, p, cleanPrefix)
	if err != nil {
		return PruneResult{}, err
	}

	res := PruneResult{
		DryRun:       policy.DryRun,
		DeletedPaths: make([]string, 0),
	}
	candidateDirs := make(map[string]struct{})
	rootPrefix := versionsRoot + "/"

	for _, g := range groups {
		for i, v := range g.Versions {
			if err := ctx.Err(); err != nil {
				return res, err
			}
			res.Inspected++

			keepByCount := policy.KeepLast > 0 && i < policy.KeepLast
			keepByAge := policy.KeepDays > 0 && withinKeepDays(now, v.Timestamp, policy.KeepDays)
			if keepByCount || keepByAge {
				res.Kept++
				continue
			}

			// Defense-in-depth: refuse to ever delete outside .clouddock_versions/.
			if !strings.HasPrefix(v.VersionPath, VersionsDirName+"/") {
				res.Errors = append(res.Errors, fmt.Sprintf("refused to prune path outside %s: %s", VersionsDirName, v.VersionPath))
				continue
			}

			fullPath, joinErr := provider.JoinRel(cleanPrefix, v.VersionPath)
			if joinErr != nil {
				res.Errors = append(res.Errors, fmt.Sprintf("%s: %s", v.VersionPath, provider.ScrubErrorMessage(joinErr.Error())))
				continue
			}

			if policy.DryRun {
				res.Deleted++
				res.FreedBytes += v.Size
				res.DeletedPaths = append(res.DeletedPaths, v.VersionPath)
				continue
			}

			delErr := p.Delete(ctx, fullPath, false)
			if delErr != nil {
				if errors.Is(delErr, domain.ErrNotFound) {
					continue
				}
				res.Errors = append(res.Errors, fmt.Sprintf("%s: %s", v.VersionPath, provider.ScrubErrorMessage(delErr.Error())))
				continue
			}
			res.Deleted++
			res.FreedBytes += v.Size
			res.DeletedPaths = append(res.DeletedPaths, v.VersionPath)

			for parent := provider.ParentRel(fullPath); parent != "" && parent != versionsRoot && strings.HasPrefix(parent, rootPrefix); parent = provider.ParentRel(parent) {
				candidateDirs[parent] = struct{}{}
			}
		}
	}

	if !policy.DryRun && len(candidateDirs) > 0 {
		pruneEmptyVersionDirs(ctx, p, versionsRoot, candidateDirs)
	}

	return res, nil
}

func pruneEmptyVersionDirs(ctx context.Context, p provider.StorageProvider, versionsRoot string, candidateDirs map[string]struct{}) {
	if len(candidateDirs) == 0 || versionsRoot == "" {
		return
	}
	rootPrefix := versionsRoot + "/"
	dirs := make([]string, 0, len(candidateDirs))
	for dir := range candidateDirs {
		if dir != versionsRoot && strings.HasPrefix(dir, rootPrefix) {
			dirs = append(dirs, dir)
		}
	}
	sort.Slice(dirs, func(i, j int) bool {
		di := strings.Count(dirs[i], "/")
		dj := strings.Count(dirs[j], "/")
		if di != dj {
			return di > dj
		}
		return dirs[i] > dirs[j]
	})

	for _, dir := range dirs {
		if ctx.Err() != nil {
			return
		}
		// Best-effort non-recursive directory cleanup strictly below versionsRoot.
		_ = p.Delete(ctx, dir, false)
	}
}

func validateVersionRelPath(versionPath string) (cleanVerRel string, inferredOrig string, err error) {
	cleanVerRel, err = provider.ValidateRelPath(versionPath)
	if err != nil {
		return "", "", err
	}
	if !strings.HasPrefix(cleanVerRel, VersionsDirName+"/") {
		return "", "", fmt.Errorf("%w: version path %q must start with %s/", domain.ErrInvalidInput, versionPath, VersionsDirName)
	}

	afterRoot := strings.TrimPrefix(cleanVerRel, VersionsDirName+"/")
	stamp, rawOrig, hasSlash := strings.Cut(afterRoot, "/")
	if !hasSlash || stamp == "" || rawOrig == "" {
		return "", "", fmt.Errorf("%w: version path %q missing stamp or original path", domain.ErrInvalidInput, versionPath)
	}
	if _, _, ok := parseVersionStamp(stamp); !ok {
		return "", "", fmt.Errorf("%w: invalid version stamp %q in version path", domain.ErrInvalidInput, stamp)
	}

	inferredOrig, err = provider.ValidateRelPath(rawOrig)
	if err != nil {
		return "", "", err
	}
	if inferredOrig == "" || isVersionsPath(inferredOrig) {
		return "", "", fmt.Errorf("%w: invalid original path %q in version path", domain.ErrInvalidInput, rawOrig)
	}
	return cleanVerRel, inferredOrig, nil
}

func isVersionsPath(rel string) bool {
	if rel == "" {
		return false
	}
	for _, seg := range strings.Split(rel, "/") {
		if strings.EqualFold(seg, VersionsDirName) {
			return true
		}
	}
	return false
}

func parseVersionStamp(stamp string) (time.Time, int, bool) {
	if ts, err := time.Parse(stampLayoutMillis, stamp); err == nil {
		return ts.UTC(), 1, true
	}
	if ts, err := time.Parse(stampLayoutLegacy, stamp); err == nil {
		return ts.UTC(), 1, true
	}

	// Collision suffix format: <baseStamp>-<N> where N >= 2 (e.g. 20060102-150405.000-2).
	lastDash := strings.LastIndexByte(stamp, '-')
	if lastDash <= 8 || lastDash == len(stamp)-1 {
		return time.Time{}, 0, false
	}
	base := stamp[:lastDash]
	suffixStr := stamp[lastDash+1:]
	seq, err := strconv.Atoi(suffixStr)
	if err != nil || seq < 2 || strconv.Itoa(seq) != suffixStr {
		return time.Time{}, 0, false
	}
	if ts, err := time.Parse(stampLayoutMillis, base); err == nil {
		return ts.UTC(), seq, true
	}
	if ts, err := time.Parse(stampLayoutLegacy, base); err == nil {
		return ts.UTC(), seq, true
	}
	return time.Time{}, 0, false
}

func withinKeepDays(now, ts time.Time, keepDays int) bool {
	if keepDays <= maxSafeDurationDays {
		return now.Sub(ts) <= time.Duration(keepDays)*24*time.Hour
	}
	cutoff := now.AddDate(0, 0, -keepDays)
	return !ts.Before(cutoff)
}

func archiveLiveTargetIfPresent(
	ctx context.Context,
	p provider.StorageProvider,
	cleanPrefix, cleanTarget, fullTargetPath, tempDir string,
) error {
	st, statErr := p.Stat(ctx, fullTargetPath)
	if errors.Is(statErr, domain.ErrNotFound) {
		return nil
	}
	if statErr != nil && !errors.Is(statErr, domain.ErrUnsupported) {
		return fmt.Errorf("stat live target %q: %w", fullTargetPath, statErr)
	}
	if statErr == nil && st.IsDir {
		return fmt.Errorf("%w: live target %q is a directory", domain.ErrInvalidInput, cleanTarget)
	}

	liveSpool, liveSize, liveSHA, liveEnt, spoolErr := spoolProviderFile(ctx, p, fullTargetPath, tempDir)
	if errors.Is(spoolErr, domain.ErrNotFound) {
		return nil
	}
	if spoolErr != nil {
		return fmt.Errorf("spool live target %q: %w", fullTargetPath, spoolErr)
	}
	defer func() { _ = os.Remove(liveSpool) }()

	baseStamp := nowUTC().UTC().Format(stampLayoutMillis)
	putOpts := provider.PutOptions{
		ModTime:        liveEnt.ModTime.UTC(),
		ContentType:    liveEnt.MimeType,
		ExpectedSHA256: liveSHA,
		Overwrite:      false,
	}

	for attempt := 1; attempt <= maxArchiveCollisions; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		archivePath, err := archivePathForAttempt(cleanPrefix, cleanTarget, baseStamp, attempt)
		if err != nil {
			return err
		}

		_, probeErr := p.Stat(ctx, archivePath)
		if probeErr == nil {
			continue
		}
		if !errors.Is(probeErr, domain.ErrNotFound) && !errors.Is(probeErr, domain.ErrUnsupported) {
			return fmt.Errorf("probe archive path %q: %w", archivePath, probeErr)
		}

		if parent := provider.ParentRel(archivePath); parent != "" {
			if err := p.MkdirAll(ctx, parent); err != nil {
				return fmt.Errorf("mkdir archive dir %q: %w", parent, err)
			}
		}

		putEnt, putErr := putSpooledFile(ctx, p, archivePath, liveSpool, liveSize, putOpts)
		if errors.Is(putErr, domain.ErrAlreadyExists) {
			continue
		}
		if putErr != nil {
			return fmt.Errorf("put archived live target %q: %w", archivePath, putErr)
		}
		if err := verifyDestinationSHA256(ctx, p, archivePath, putEnt, liveSHA); err != nil {
			return fmt.Errorf("verify archived live target %q: %w", archivePath, err)
		}
		return nil
	}

	return fmt.Errorf("archive version path collision exhausted for %q", cleanTarget)
}

func archivePathForAttempt(prefix, relPath, baseStamp string, attempt int) (string, error) {
	stamp := baseStamp
	if attempt > 1 {
		stamp = fmt.Sprintf("%s-%d", baseStamp, attempt)
	}
	verRel := VersionsDirName + "/" + stamp + "/" + relPath
	return provider.JoinRel(prefix, verRel)
}

func spoolProviderFile(
	ctx context.Context,
	p provider.StorageProvider,
	srcPath, tempDir string,
) (spoolPath string, size int64, shaHex string, entry domain.Entry, err error) {
	rc, ent, openErr := p.Open(ctx, srcPath, 0)
	if openErr != nil {
		return "", 0, "", domain.Entry{}, openErr
	}
	defer rc.Close()

	if ent.IsDir {
		return "", 0, "", domain.Entry{}, fmt.Errorf("%w: %q is a directory", domain.ErrInvalidInput, srcPath)
	}

	if tempDir != "" {
		if mkErr := os.MkdirAll(tempDir, 0o700); mkErr != nil {
			return "", 0, "", domain.Entry{}, fmt.Errorf("create temp spool dir %q: %w", tempDir, mkErr)
		}
	}

	tmp, createErr := os.CreateTemp(tempDir, "clouddock-version-spool-*")
	if createErr != nil {
		return "", 0, "", domain.Entry{}, fmt.Errorf("create spool file: %w", createErr)
	}
	spoolPath = tmp.Name()

	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(spoolPath)
		}
	}()

	if permErr := security.EnforceOwnerOnlyPerms(spoolPath); permErr != nil {
		_ = tmp.Close()
		return "", 0, "", domain.Entry{}, fmt.Errorf("restrict spool file permissions: %w", permErr)
	}

	h := sha256.New()
	var n int64
	var copyErr error
	func() {
		defer func() {
			if closeErr := tmp.Close(); closeErr != nil && copyErr == nil {
				copyErr = fmt.Errorf("close spool file: %w", closeErr)
			}
		}()
		n, copyErr = io.Copy(io.MultiWriter(tmp, h), &ctxReader{ctx: ctx, r: rc})
	}()
	if copyErr != nil {
		return "", 0, "", domain.Entry{}, copyErr
	}

	keep = true
	return spoolPath, n, hex.EncodeToString(h.Sum(nil)), ent, nil
}

func putSpooledFile(
	ctx context.Context,
	p provider.StorageProvider,
	dstPath, spoolPath string,
	spoolSize int64,
	opts provider.PutOptions,
) (domain.Entry, error) {
	// #nosec G304 -- spoolPath created internally via os.CreateTemp
	f, err := os.Open(spoolPath)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("open spool file: %w", err)
	}
	defer func() { _ = f.Close() }()
	return p.Put(ctx, dstPath, &ctxReader{ctx: ctx, r: f}, spoolSize, opts)
}

func supportsTrustedSHA256(p provider.StorageProvider) bool {
	if p.Kind() == domain.ProviderLocal {
		return true
	}
	return slices.Contains(p.Capabilities().NativeHashes, domain.HashSHA256)
}

func verifyDestinationSHA256(
	ctx context.Context,
	p provider.StorageProvider,
	fullPath string,
	putEntry domain.Entry,
	expectedSHA string,
) error {
	if supportsTrustedSHA256(p) {
		if putEntry.Hashes.SHA256 != "" {
			if !strings.EqualFold(putEntry.Hashes.SHA256, expectedSHA) {
				return fmt.Errorf("sha256 verification failed for %q: expected %s, got %s", fullPath, expectedSHA, putEntry.Hashes.SHA256)
			}
			return nil
		}
		if st, err := p.Stat(ctx, fullPath); err == nil && st.Hashes.SHA256 != "" {
			if !strings.EqualFold(st.Hashes.SHA256, expectedSHA) {
				return fmt.Errorf("sha256 verification failed for %q: expected %s, got %s", fullPath, expectedSHA, st.Hashes.SHA256)
			}
			return nil
		}
	}

	rc, _, err := p.Open(ctx, fullPath, 0)
	if err != nil {
		return fmt.Errorf("readback open for sha256 verification %q: %w", fullPath, err)
	}
	defer rc.Close()

	h := sha256.New()
	if _, err := io.Copy(h, &ctxReader{ctx: ctx, r: rc}); err != nil {
		return fmt.Errorf("readback hash %q: %w", fullPath, err)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, expectedSHA) {
		return fmt.Errorf("sha256 readback mismatch for %q: expected %s, got %s", fullPath, expectedSHA, got)
	}
	return nil
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (cr *ctxReader) Read(p []byte) (int, error) {
	if err := cr.ctx.Err(); err != nil {
		return 0, err
	}
	return cr.r.Read(p)
}
