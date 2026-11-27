package dedup

import (
	"context"
	"crypto/md5" // #nosec G501 -- secondary non-cryptographic ETag compatibility checksum; SHA-256 enforces integrity
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
)

// CompareSide identifies one endpoint/prefix root participating in an N-way comparison.
type CompareSide struct {
	SideID     string `json:"side_id"`
	EndpointID string `json:"endpoint_id"`
	Prefix     string `json:"prefix"`
}

// CompareSummary aggregates item counts across diff classifications.
type CompareSummary struct {
	Total        int `json:"total"`
	Identical    int `json:"identical"`
	Modified     int `json:"modified"`
	MissingSome  int `json:"missing_some"`
	Conflict     int `json:"conflict"`
	TypeMismatch int `json:"type_mismatch"`
}

// CompareResult contains the aligned N-way diff matrix and summary counters.
type CompareResult struct {
	Sides   []CompareSide     `json:"sides"`
	Items   []domain.DiffItem `json:"items"`
	Summary CompareSummary    `json:"summary"`
}

// DiffApplyAction represents a single cherry-picked copy or delete operation from a diff result.
type DiffApplyAction struct {
	Action        string `json:"action"` // "copy" or "delete"
	SrcEndpointID string `json:"src_endpoint_id,omitempty"`
	SrcPath       string `json:"src_path,omitempty"`
	DstEndpointID string `json:"dst_endpoint_id"`
	DstPath       string `json:"dst_path"`
}

// Compare loads indexed entries for 2..N storage sides, strips prefixes cleanly, aligns
// relative paths in deterministic order, and classifies differences across all sides.
func (e *Engine) Compare(ctx context.Context, sides []CompareSide) (CompareResult, error) {
	if e.store == nil {
		return CompareResult{}, fmt.Errorf("compare requires store: %w", domain.ErrInvalidInput)
	}
	if len(sides) < 2 {
		return CompareResult{}, fmt.Errorf("compare requires at least 2 sides: %w", domain.ErrInvalidInput)
	}

	normSides := make([]CompareSide, len(sides))
	seenSideIDs := make(map[string]struct{}, len(sides))
	for i, s := range sides {
		if strings.TrimSpace(s.EndpointID) == "" {
			return CompareResult{}, fmt.Errorf("side %d endpoint_id is required: %w", i, domain.ErrInvalidInput)
		}
		cleanPrefix, err := provider.ValidateRelPath(s.Prefix)
		if err != nil {
			return CompareResult{}, fmt.Errorf("side %d invalid prefix %q: %w", i, s.Prefix, err)
		}
		sideID := strings.TrimSpace(s.SideID)
		if sideID == "" {
			sideID = s.EndpointID
			if _, dup := seenSideIDs[sideID]; dup {
				sideID = fmt.Sprintf("%s#%d", s.EndpointID, i+1)
			}
		}
		if _, dup := seenSideIDs[sideID]; dup {
			return CompareResult{}, fmt.Errorf("duplicate side_id %q: %w", sideID, domain.ErrInvalidInput)
		}
		seenSideIDs[sideID] = struct{}{}
		normSides[i] = CompareSide{
			SideID:     sideID,
			EndpointID: s.EndpointID,
			Prefix:     cleanPrefix,
		}
	}

	byRelPath := make(map[string]map[string]domain.DiffSide)
	for _, s := range normSides {
		files, err := e.store.ListIndexedFiles(ctx, s.EndpointID, s.Prefix)
		if err != nil {
			return CompareResult{}, fmt.Errorf("list indexed files for side %s (%s): %w", s.SideID, s.EndpointID, err)
		}
		for _, f := range files {
			rel, ok := stripComparePrefix(f.Path, s.Prefix)
			if !ok {
				continue
			}
			sideEntries, exists := byRelPath[rel]
			if !exists {
				sideEntries = make(map[string]domain.DiffSide, len(normSides))
				byRelPath[rel] = sideEntries
			}
			sideEntries[s.SideID] = domain.DiffSide{
				Exists:  true,
				IsDir:   f.IsDir,
				Size:    f.Size,
				ModTime: f.ModTime,
				ETag:    f.ETag,
				Hashes: domain.FileHashes{
					SHA256:     f.SHA256,
					MD5:        f.MD5,
					NativeAlgo: f.NativeHashAlgo,
					NativeHash: f.NativeHash,
				},
			}
		}
	}

	relPaths := make([]string, 0, len(byRelPath))
	for rel := range byRelPath {
		relPaths = append(relPaths, rel)
	}
	sort.Strings(relPaths)

	items := make([]domain.DiffItem, 0, len(relPaths))
	summary := CompareSummary{Total: len(relPaths)}

	for _, rel := range relPaths {
		rawSides := byRelPath[rel]
		fullSides := make(map[string]domain.DiffSide, len(normSides))
		present := make([]domain.DiffSide, 0, len(normSides))

		for _, s := range normSides {
			if ds, ok := rawSides[s.SideID]; ok {
				fullSides[s.SideID] = ds
				present = append(present, ds)
			} else {
				fullSides[s.SideID] = domain.DiffSide{Exists: false}
			}
		}

		status, isDir, hashVerified := classifyDiffItem(present, len(normSides))
		switch status {
		case domain.DiffIdentical:
			summary.Identical++
		case domain.DiffModified:
			summary.Modified++
		case domain.DiffMissingSome:
			summary.MissingSome++
		case domain.DiffConflict:
			summary.Conflict++
		case domain.DiffTypeMismatch:
			summary.TypeMismatch++
		}

		items = append(items, domain.DiffItem{
			RelPath:      rel,
			IsDir:        isDir,
			Status:       status,
			HashVerified: hashVerified,
			Sides:        fullSides,
		})
	}

	return CompareResult{
		Sides:   normSides,
		Items:   items,
		Summary: summary,
	}, nil
}

func stripComparePrefix(fullPath, cleanPrefix string) (string, bool) {
	norm := strings.Trim(strings.ReplaceAll(fullPath, "\\", "/"), "/")
	if norm == "" {
		return "", false
	}
	if cleanPrefix == "" {
		return norm, true
	}
	if norm == cleanPrefix {
		return "", false
	}
	prefixSlash := cleanPrefix + "/"
	if !strings.HasPrefix(norm, prefixSlash) {
		return "", false
	}
	rel := strings.TrimPrefix(norm, prefixSlash)
	if rel == "" {
		return "", false
	}
	return rel, true
}

func classifyDiffItem(present []domain.DiffSide, totalSides int) (domain.DiffStatus, bool, bool) {
	dirCount := 0
	fileCount := 0
	for _, s := range present {
		if s.IsDir {
			dirCount++
		} else {
			fileCount++
		}
	}

	if dirCount > 0 && fileCount > 0 {
		return domain.DiffTypeMismatch, false, false
	}
	isDir := dirCount > 0

	if len(present) < totalSides {
		return domain.DiffMissingSome, isDir, false
	}
	if isDir {
		return domain.DiffIdentical, true, false
	}

	// All sides exist and are files. Check common hashes first (SHA-256 -> MD5 -> NativeHash).
	if sigs, ok := collectHashSignatures(present, domain.HashSHA256); ok {
		return statusFromSignatureCount(len(sigs)), false, true
	}
	if sigs, ok := collectHashSignatures(present, domain.HashMD5); ok {
		return statusFromSignatureCount(len(sigs)), false, true
	}
	if sigs, ok := collectNativeSignatures(present); ok {
		return statusFromSignatureCount(len(sigs)), false, true
	}

	// No single hash covers every side. First check if any pair sharing a hash disagrees, or sizes differ.
	sizeSet := make(map[int64]struct{}, len(present))
	for _, s := range present {
		sizeSet[s.Size] = struct{}{}
	}
	if len(sizeSet) > 1 {
		return statusFromSignatureCount(len(sizeSet)), false, false
	}

	if pairDisagrees, distinctCount := checkPartialHashDisagreement(present); pairDisagrees {
		return statusFromSignatureCount(distinctCount), false, false
	}

	// Same size and no conflicting hashes: compare mtime within 2 seconds tolerance.
	var minMT, maxMT time.Time
	hasMT := false
	for _, s := range present {
		if s.ModTime.IsZero() {
			continue
		}
		if !hasMT {
			minMT, maxMT = s.ModTime, s.ModTime
			hasMT = true
			continue
		}
		if s.ModTime.Before(minMT) {
			minMT = s.ModTime
		}
		if s.ModTime.After(maxMT) {
			maxMT = s.ModTime
		}
	}
	if !hasMT || maxMT.Sub(minMT) <= 2*time.Second {
		return domain.DiffIdentical, false, false
	}

	// Cluster mtimes separated by >2s to distinguish 2-version modified vs 3+-version conflict.
	mtimes := make([]time.Time, 0, len(present))
	for _, s := range present {
		if !s.ModTime.IsZero() {
			mtimes = append(mtimes, s.ModTime)
		}
	}
	sort.Slice(mtimes, func(i, j int) bool { return mtimes[i].Before(mtimes[j]) })
	clusters := 1
	anchor := mtimes[0]
	for _, mt := range mtimes[1:] {
		if mt.Sub(anchor) > 2*time.Second {
			clusters++
			anchor = mt
		}
	}
	return statusFromSignatureCount(clusters), false, false
}

func collectHashSignatures(present []domain.DiffSide, algo domain.HashAlgo) (map[string]struct{}, bool) {
	sigs := make(map[string]struct{}, len(present))
	for _, s := range present {
		var h string
		switch algo {
		case domain.HashSHA256:
			h = strings.ToLower(strings.TrimSpace(s.Hashes.SHA256))
		case domain.HashMD5:
			h = strings.ToLower(strings.TrimSpace(s.Hashes.MD5))
		}
		if h == "" {
			return nil, false
		}
		sigs[fmt.Sprintf("%d:%s", s.Size, h)] = struct{}{}
	}
	return sigs, true
}

func collectNativeSignatures(present []domain.DiffSide) (map[string]struct{}, bool) {
	var algo domain.HashAlgo
	sigs := make(map[string]struct{}, len(present))
	for i, s := range present {
		h := strings.ToLower(strings.TrimSpace(s.Hashes.NativeHash))
		if s.Hashes.NativeAlgo == "" || h == "" {
			return nil, false
		}
		if i == 0 {
			algo = s.Hashes.NativeAlgo
		} else if s.Hashes.NativeAlgo != algo {
			return nil, false
		}
		sigs[fmt.Sprintf("%d:%s", s.Size, h)] = struct{}{}
	}
	return sigs, true
}

func checkPartialHashDisagreement(present []domain.DiffSide) (bool, int) {
	shaSet := make(map[string]struct{})
	md5Set := make(map[string]struct{})
	for _, s := range present {
		if h := strings.ToLower(strings.TrimSpace(s.Hashes.SHA256)); h != "" {
			shaSet[h] = struct{}{}
		}
		if h := strings.ToLower(strings.TrimSpace(s.Hashes.MD5)); h != "" {
			md5Set[h] = struct{}{}
		}
	}
	if len(shaSet) > 1 {
		return true, len(shaSet)
	}
	if len(md5Set) > 1 {
		return true, len(md5Set)
	}
	return false, 1
}

func statusFromSignatureCount(distinct int) domain.DiffStatus {
	if distinct <= 1 {
		return domain.DiffIdentical
	}
	if distinct >= 3 {
		return domain.DiffConflict
	}
	return domain.DiffModified
}

// ApplyDiffActions executes a batch of cherry-picked copy/delete actions resolved from an N-way diff.
func (e *Engine) ApplyDiffActions(ctx context.Context, actions []DiffApplyAction, resolve ProviderResolver) (applied int, errs []string) {
	if len(actions) == 0 {
		return 0, nil
	}
	if resolve == nil {
		return 0, []string{"provider resolver is nil"}
	}

	cache := make(map[string]provider.StorageProvider)
	getProvider := func(endpointID string) (provider.StorageProvider, error) {
		if p, ok := cache[endpointID]; ok {
			return p, nil
		}
		p, err := resolve(ctx, endpointID)
		if err != nil {
			return nil, err
		}
		if p == nil {
			return nil, fmt.Errorf("resolved nil provider for endpoint %q", endpointID)
		}
		cache[endpointID] = p
		return p, nil
	}

	for i, act := range actions {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err.Error())
			break
		}

		kind := strings.ToLower(strings.TrimSpace(act.Action))
		switch kind {
		case "copy":
			if err := e.applyCopyAction(ctx, act, getProvider); err != nil {
				errs = append(errs, fmt.Sprintf("action %d (copy %s:%s -> %s:%s): %v", i, act.SrcEndpointID, act.SrcPath, act.DstEndpointID, act.DstPath, err))
				continue
			}
			applied++
		case "delete":
			if err := e.applyDeleteAction(ctx, act, getProvider); err != nil {
				errs = append(errs, fmt.Sprintf("action %d (delete %s:%s): %v", i, act.DstEndpointID, act.DstPath, err))
				continue
			}
			applied++
		default:
			errs = append(errs, fmt.Sprintf("action %d: unsupported diff action %q", i, act.Action))
		}
	}

	return applied, errs
}

func (e *Engine) applyCopyAction(
	ctx context.Context,
	act DiffApplyAction,
	getProvider func(string) (provider.StorageProvider, error),
) error {
	if act.SrcEndpointID == "" || act.DstEndpointID == "" {
		return fmt.Errorf("source and destination endpoint IDs required: %w", domain.ErrInvalidInput)
	}
	srcPath, err := provider.ValidateRelPath(act.SrcPath)
	if err != nil || srcPath == "" {
		return fmt.Errorf("invalid source path %q: %w", act.SrcPath, domain.ErrInvalidInput)
	}
	dstPath, err := provider.ValidateRelPath(act.DstPath)
	if err != nil || dstPath == "" {
		return fmt.Errorf("invalid destination path %q: %w", act.DstPath, domain.ErrInvalidInput)
	}

	srcProv, err := getProvider(act.SrcEndpointID)
	if err != nil {
		return fmt.Errorf("resolve source %q: %w", act.SrcEndpointID, err)
	}
	dstProv, err := getProvider(act.DstEndpointID)
	if err != nil {
		return fmt.Errorf("resolve destination %q: %w", act.DstEndpointID, err)
	}

	rc, srcEntry, err := srcProv.Open(ctx, srcPath, 0)
	if err != nil {
		return fmt.Errorf("open source %q: %w", srcPath, err)
	}
	defer func() { _ = rc.Close() }()

	if parent := provider.ParentRel(dstPath); parent != "" {
		if mkErr := dstProv.MkdirAll(ctx, parent); mkErr != nil &&
			!errors.Is(mkErr, domain.ErrAlreadyExists) &&
			!errors.Is(mkErr, domain.ErrUnsupported) {
			return fmt.Errorf("mkdir %q: %w", parent, mkErr)
		}
	}

	h256 := sha256.New()
	hmd5 := md5.New() // #nosec G401 -- secondary cloud ETag checksum alongside SHA-256
	tee := io.TeeReader(rc, io.MultiWriter(h256, hmd5))

	putEntry, err := dstProv.Put(ctx, dstPath, tee, srcEntry.Size, provider.PutOptions{
		ModTime:        srcEntry.ModTime,
		ExpectedSHA256: srcEntry.Hashes.SHA256,
		Overwrite:      true,
	})
	if err != nil {
		return fmt.Errorf("put destination %q: %w", dstPath, err)
	}

	if e.store != nil {
		shaHex := putEntry.Hashes.SHA256
		if shaHex == "" {
			shaHex = hex.EncodeToString(h256.Sum(nil))
		}
		md5Hex := putEntry.Hashes.MD5
		if md5Hex == "" {
			md5Hex = hex.EncodeToString(hmd5.Sum(nil))
		}
		modTime := putEntry.ModTime
		if modTime.IsZero() {
			modTime = srcEntry.ModTime
		}
		size := putEntry.Size
		if size == 0 {
			size = srcEntry.Size
		}
		if err := e.store.UpsertFileIndexBatch(ctx, []domain.IndexedFile{{
			EndpointID:     act.DstEndpointID,
			Path:           dstPath,
			ParentPath:     provider.ParentRel(dstPath),
			Name:           path.Base(dstPath),
			IsDir:          false,
			Size:           size,
			ModTime:        modTime,
			ETag:           putEntry.ETag,
			NativeID:       putEntry.NativeID,
			SHA256:         shaHex,
			MD5:            md5Hex,
			NativeHashAlgo: putEntry.Hashes.NativeAlgo,
			NativeHash:     putEntry.Hashes.NativeHash,
		}}); err != nil {
			return fmt.Errorf("update file index %q: %w", dstPath, err)
		}
	}

	return nil
}

func (e *Engine) applyDeleteAction(
	ctx context.Context,
	act DiffApplyAction,
	getProvider func(string) (provider.StorageProvider, error),
) error {
	if act.DstEndpointID == "" {
		return fmt.Errorf("destination endpoint_id required: %w", domain.ErrInvalidInput)
	}
	dstPath, err := provider.ValidateRelPath(act.DstPath)
	if err != nil || dstPath == "" {
		return fmt.Errorf("invalid destination path %q: %w", act.DstPath, domain.ErrInvalidInput)
	}

	dstProv, err := getProvider(act.DstEndpointID)
	if err != nil {
		return fmt.Errorf("resolve destination %q: %w", act.DstEndpointID, err)
	}
	if err := dstProv.Delete(ctx, dstPath, false); err != nil {
		return fmt.Errorf("delete %q: %w", dstPath, err)
	}
	if e.store != nil {
		if err := e.store.DeleteIndexedFile(ctx, act.DstEndpointID, dstPath); err != nil {
			return fmt.Errorf("delete file index %q: %w", dstPath, err)
		}
	}
	return nil
}
