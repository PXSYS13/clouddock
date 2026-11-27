package indexer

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
	"github.com/PXSYS13/clouddock/internal/events"
	"github.com/PXSYS13/clouddock/internal/filter"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/store"
)

const defaultBatchSize = 500

// Indexer scans StorageProviders and maintains the SQLite file_index cache.
type Indexer struct {
	store *store.Store
	bus   *events.Bus
}

// New creates a new Indexer backed by st and an optional event bus.
func New(st *store.Store, bus *events.Bus) *Indexer {
	return &Indexer{
		store: st,
		bus:   bus,
	}
}

// Options controls endpoint indexing behavior.
type Options struct {
	IgnoreRules        []string
	ComputeMissingHash bool
	BatchSize          int
}

// Stats summarizes a single IndexEndpoint run.
type Stats struct {
	EndpointID  string        `json:"endpoint_id"`
	ScanGen     int64         `json:"scan_gen"`
	FilesSeen   int64         `json:"files_seen"`
	DirsSeen    int64         `json:"dirs_seen"`
	BytesTotal  int64         `json:"bytes_total"`
	HashedFiles int64         `json:"hashed_files"`
	PrunedFiles int64         `json:"pruned_files"`
	Duration    time.Duration `json:"duration"`
}

// UpdateEvent is published to the event bus under type "index.update".
type UpdateEvent struct {
	EndpointID  string `json:"endpoint_id"`
	Prefix      string `json:"prefix,omitempty"`
	ScanGen     int64  `json:"scan_gen"`
	Phase       string `json:"phase"`
	FilesSeen   int64  `json:"files_seen"`
	DirsSeen    int64  `json:"dirs_seen"`
	BytesTotal  int64  `json:"bytes_total"`
	HashedFiles int64  `json:"hashed_files"`
	PrunedFiles int64  `json:"pruned_files"`
	Done        bool   `json:"done"`
	Error       string `json:"error,omitempty"`
}

// IndexEndpoint walks p under prefix, caches metadata and hashes in SQLite,
// and prunes stale entries only when the full walk succeeds without error or cancellation.
func (idx *Indexer) IndexEndpoint(
	ctx context.Context,
	endpointID string,
	p provider.StorageProvider,
	prefix string,
	opts Options,
) (stats Stats, err error) {
	start := time.Now()
	defer func() {
		stats.Duration = time.Since(start)
	}()

	if idx == nil || idx.store == nil || p == nil || strings.TrimSpace(endpointID) == "" {
		return Stats{}, fmt.Errorf("index endpoint: %w: store, provider, and endpoint_id are required", domain.ErrInvalidInput)
	}
	if err := ctx.Err(); err != nil {
		return Stats{EndpointID: endpointID}, err
	}

	cleanPrefix, err := provider.ValidateRelPath(prefix)
	if err != nil {
		return Stats{EndpointID: endpointID}, fmt.Errorf("index endpoint %s: %w", endpointID, err)
	}

	batchSize := opts.BatchSize
	if batchSize <= 0 {
		batchSize = defaultBatchSize
	}

	scanGen, err := idx.store.IncrementScanGen(ctx, endpointID)
	if err != nil {
		return Stats{EndpointID: endpointID}, fmt.Errorf("index endpoint %s: %w", endpointID, err)
	}
	stats = Stats{
		EndpointID: endpointID,
		ScanGen:    scanGen,
	}

	idx.publish(UpdateEvent{
		EndpointID: endpointID,
		Prefix:     cleanPrefix,
		ScanGen:    scanGen,
		Phase:      "scanning",
	})

	existingList, err := idx.store.ListIndexedFiles(ctx, endpointID, cleanPrefix)
	if err != nil {
		return stats, fmt.Errorf("load existing index %s: %w", endpointID, err)
	}
	existing := make(map[string]domain.IndexedFile, len(existingList))
	for _, f := range existingList {
		existing[f.Path] = f
	}

	entries, err := p.List(ctx, cleanPrefix, provider.ListOptions{Recursive: true})
	if err != nil {
		idx.publishError(endpointID, cleanPrefix, scanGen, stats, err)
		return stats, fmt.Errorf("list provider %s (%q): %w", endpointID, cleanPrefix, err)
	}

	// Sort entries so parent directories are processed before their descendants.
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})

	matcher := filter.New(opts.IgnoreRules, true)
	ignoredDirs := make(map[string]struct{})
	batch := make([]domain.IndexedFile, 0, batchSize)

	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			idx.publishError(endpointID, cleanPrefix, scanGen, stats, err)
			return stats, err
		}

		cleanPath, err := provider.ValidateRelPath(entry.Path)
		if err != nil {
			idx.publishError(endpointID, cleanPrefix, scanGen, stats, err)
			return stats, fmt.Errorf("validate entry path %q: %w", entry.Path, err)
		}
		if cleanPath == "" {
			continue
		}

		relForFilter := cleanPath
		if cleanPrefix != "" && strings.HasPrefix(cleanPath, cleanPrefix+"/") {
			relForFilter = strings.TrimPrefix(cleanPath, cleanPrefix+"/")
		}
		if isUnderIgnoredDir(relForFilter, ignoredDirs) {
			continue
		}
		if matcher.Ignored(relForFilter, entry.IsDir) {
			if entry.IsDir {
				ignoredDirs[relForFilter] = struct{}{}
			}
			continue
		}

		rec, hashed, err := idx.buildIndexedFile(ctx, endpointID, cleanPath, scanGen, entry, existing, p, opts.ComputeMissingHash)
		if err != nil {
			idx.publishError(endpointID, cleanPrefix, scanGen, stats, err)
			return stats, err
		}

		if entry.IsDir {
			stats.DirsSeen++
		} else {
			stats.FilesSeen++
			stats.BytesTotal += entry.Size
			if hashed {
				stats.HashedFiles++
			}
		}

		batch = append(batch, rec)
		if len(batch) >= batchSize {
			if err := ctx.Err(); err != nil {
				idx.publishError(endpointID, cleanPrefix, scanGen, stats, err)
				return stats, err
			}
			if err := idx.store.UpsertFileIndexBatch(ctx, batch); err != nil {
				idx.publishError(endpointID, cleanPrefix, scanGen, stats, err)
				return stats, fmt.Errorf("upsert index batch: %w", err)
			}
			batch = batch[:0]
			idx.publish(UpdateEvent{
				EndpointID:  endpointID,
				Prefix:      cleanPrefix,
				ScanGen:     scanGen,
				Phase:       "indexing",
				FilesSeen:   stats.FilesSeen,
				DirsSeen:    stats.DirsSeen,
				BytesTotal:  stats.BytesTotal,
				HashedFiles: stats.HashedFiles,
			})
		}
	}

	if len(batch) > 0 {
		if err := ctx.Err(); err != nil {
			idx.publishError(endpointID, cleanPrefix, scanGen, stats, err)
			return stats, err
		}
		if err := idx.store.UpsertFileIndexBatch(ctx, batch); err != nil {
			idx.publishError(endpointID, cleanPrefix, scanGen, stats, err)
			return stats, fmt.Errorf("upsert final index batch: %w", err)
		}
	}

	// Only prune stale entries once the walk finished completely without cancellation or error.
	if err := ctx.Err(); err != nil {
		idx.publishError(endpointID, cleanPrefix, scanGen, stats, err)
		return stats, err
	}

	pruned, err := idx.store.PruneStaleFiles(ctx, endpointID, cleanPrefix, scanGen)
	if err != nil {
		idx.publishError(endpointID, cleanPrefix, scanGen, stats, err)
		return stats, fmt.Errorf("prune stale files: %w", err)
	}
	stats.PrunedFiles = pruned

	if err := idx.updateEndpointAfterIndex(ctx, endpointID, p); err != nil {
		idx.publishError(endpointID, cleanPrefix, scanGen, stats, err)
		return stats, err
	}

	idx.publish(UpdateEvent{
		EndpointID:  endpointID,
		Prefix:      cleanPrefix,
		ScanGen:     scanGen,
		Phase:       "completed",
		FilesSeen:   stats.FilesSeen,
		DirsSeen:    stats.DirsSeen,
		BytesTotal:  stats.BytesTotal,
		HashedFiles: stats.HashedFiles,
		PrunedFiles: stats.PrunedFiles,
		Done:        true,
	})

	return stats, nil
}

func (idx *Indexer) buildIndexedFile(
	ctx context.Context,
	endpointID, cleanPath string,
	scanGen int64,
	entry domain.Entry,
	existing map[string]domain.IndexedFile,
	p provider.StorageProvider,
	computeMissingHash bool,
) (domain.IndexedFile, bool, error) {
	name := entry.Name
	if name == "" {
		name = path.Base(cleanPath)
	}

	size := entry.Size
	if entry.IsDir {
		size = 0
	}

	rec := domain.IndexedFile{
		EndpointID:     endpointID,
		Path:           cleanPath,
		ParentPath:     provider.ParentRel(cleanPath),
		Name:           name,
		IsDir:          entry.IsDir,
		Size:           size,
		ModTime:        entry.ModTime.UTC(),
		ETag:           entry.ETag,
		NativeID:       entry.NativeID,
		SHA256:         entry.Hashes.SHA256,
		MD5:            entry.Hashes.MD5,
		NativeHashAlgo: entry.Hashes.NativeAlgo,
		NativeHash:     entry.Hashes.NativeHash,
		ScanGen:        scanGen,
		UpdatedAt:      time.Now().UTC(),
	}

	if entry.IsDir {
		return rec, false, nil
	}

	prev, hasPrev := existing[cleanPath]
	unchanged := hasPrev &&
		!prev.IsDir &&
		prev.Size == entry.Size &&
		sameTimestamp(prev.ModTime, entry.ModTime) &&
		prev.ETag == entry.ETag

	if rec.SHA256 != "" {
		rec.HashModTime = entry.ModTime.UTC()
		rec.HashETag = entry.ETag
		if rec.MD5 == "" && unchanged && prev.MD5 != "" {
			rec.MD5 = prev.MD5
		}
		return rec, false, nil
	}

	if unchanged && prev.SHA256 != "" {
		rec.SHA256 = prev.SHA256
		if rec.MD5 == "" {
			rec.MD5 = prev.MD5
		}
		if rec.NativeHash == "" {
			rec.NativeHashAlgo = prev.NativeHashAlgo
			rec.NativeHash = prev.NativeHash
		}
		rec.HashModTime = prev.HashModTime
		rec.HashETag = prev.HashETag
		return rec, false, nil
	}

	if !computeMissingHash {
		return rec, false, nil
	}

	shaHex, md5Hex, err := computeDualHash(ctx, p, cleanPath)
	if err != nil {
		return domain.IndexedFile{}, false, err
	}
	rec.SHA256 = shaHex
	rec.MD5 = md5Hex
	rec.HashModTime = entry.ModTime.UTC()
	rec.HashETag = entry.ETag
	return rec, true, nil
}

func (idx *Indexer) updateEndpointAfterIndex(ctx context.Context, endpointID string, p provider.StorageProvider) error {
	var quotaPtr *domain.Quota
	if p.Capabilities().SupportsQuota {
		q, err := p.Quota(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
		} else {
			quotaPtr = &q
		}
	}
	if err := idx.store.UpdateEndpointStatus(ctx, endpointID, "online", "", quotaPtr); err != nil {
		return fmt.Errorf("update endpoint status %s: %w", endpointID, err)
	}
	return nil
}

func (idx *Indexer) publish(ev UpdateEvent) {
	if idx.bus != nil {
		idx.bus.Publish("index.update", ev)
	}
}

func (idx *Indexer) publishError(endpointID, prefix string, scanGen int64, stats Stats, err error) {
	if idx.bus == nil {
		return
	}
	phase := "failed"
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		phase = "canceled"
	}
	idx.bus.Publish("index.update", UpdateEvent{
		EndpointID:  endpointID,
		Prefix:      prefix,
		ScanGen:     scanGen,
		Phase:       phase,
		FilesSeen:   stats.FilesSeen,
		DirsSeen:    stats.DirsSeen,
		BytesTotal:  stats.BytesTotal,
		HashedFiles: stats.HashedFiles,
		PrunedFiles: stats.PrunedFiles,
		Done:        true,
		Error:       err.Error(),
	})
}

func computeDualHash(ctx context.Context, p provider.StorageProvider, relPath string) (string, string, error) {
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	rc, _, err := p.Open(ctx, relPath, 0)
	if err != nil {
		return "", "", fmt.Errorf("open %q for hashing: %w", relPath, err)
	}
	defer rc.Close()

	shaHasher := sha256.New()
	md5Hasher := md5.New() // #nosec G401 -- secondary cloud ETag checksum alongside SHA-256
	if _, err := io.Copy(io.MultiWriter(shaHasher, md5Hasher), &ctxReader{ctx: ctx, r: rc}); err != nil {
		return "", "", fmt.Errorf("hash %q: %w", relPath, err)
	}

	return hex.EncodeToString(shaHasher.Sum(nil)), hex.EncodeToString(md5Hasher.Sum(nil)), nil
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

func sameTimestamp(a, b time.Time) bool {
	if a.IsZero() && b.IsZero() {
		return true
	}
	if a.IsZero() || b.IsZero() {
		return false
	}
	return a.UTC().UnixNano() == b.UTC().UnixNano()
}

func isUnderIgnoredDir(relPath string, ignoredDirs map[string]struct{}) bool {
	if len(ignoredDirs) == 0 {
		return false
	}
	cur := relPath
	for {
		idx := strings.LastIndexByte(cur, '/')
		if idx < 0 {
			return false
		}
		cur = cur[:idx]
		if _, ok := ignoredDirs[cur]; ok {
			return true
		}
	}
}
