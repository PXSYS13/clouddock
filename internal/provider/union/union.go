package union

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/security"
)

const (
	// PolicyMFS routes new files to the upstream with the most free space.
	PolicyMFS = "mfs"
	// PolicyFirst routes new files to the first configured upstream.
	PolicyFirst = "first"
	// PolicyRoundRobin distributes new files across upstreams in round-robin order.
	PolicyRoundRobin = "round_robin"
	// PolicyAll replicates every Put to all upstreams.
	PolicyAll = "all"

	spoolMemoryLimit int64 = 2 << 20 // 2 MiB
)

var _ provider.StorageProvider = (*Provider)(nil)

// Config configures a multi-cloud Union Pool provider.
type Config struct {
	CreatePolicy string
	RootPrefix   string
	TempDir      string // optional directory for spilled fan-out spool files (defaults to os.TempDir())
}

// Provider aggregates 1..N upstream StorageProviders into a single unified namespace.
type Provider struct {
	id         string
	upstreams  []provider.StorageProvider
	policy     string
	rootPrefix string
	tempDir    string
	rrCounter  atomic.Uint64

	mu     sync.RWMutex
	closed bool
}

// Wrap creates a multi-cloud Union Pool over one or more upstream providers.
func Wrap(id string, upstreams []provider.StorageProvider, cfg Config) (*Provider, error) {
	if len(upstreams) == 0 {
		return nil, fmt.Errorf("%w: union requires at least one upstream provider", domain.ErrInvalidInput)
	}
	copied := make([]provider.StorageProvider, len(upstreams))
	for i, u := range upstreams {
		if u == nil {
			return nil, fmt.Errorf("%w: union upstream at index %d is nil", domain.ErrInvalidInput, i)
		}
		copied[i] = u
	}

	policy := strings.TrimSpace(cfg.CreatePolicy)
	if policy == "" {
		policy = PolicyMFS
	}
	switch policy {
	case PolicyMFS, PolicyFirst, PolicyRoundRobin, PolicyAll:
	default:
		return nil, fmt.Errorf("%w: invalid union create_policy %q", domain.ErrInvalidInput, policy)
	}

	rootPrefix, err := provider.ValidateRelPath(cfg.RootPrefix)
	if err != nil {
		return nil, fmt.Errorf("union: invalid root_prefix: %w", err)
	}

	return &Provider{
		id:         id,
		upstreams:  copied,
		policy:     policy,
		rootPrefix: rootPrefix,
		tempDir:    strings.TrimSpace(cfg.TempDir),
	}, nil
}

func (p *Provider) ID() string                { return p.id }
func (p *Provider) Kind() domain.ProviderKind { return domain.ProviderUnion }

func (p *Provider) AllowedHosts() []string {
	seen := make(map[string]struct{})
	var out []string
	for _, u := range p.upstreams {
		for _, host := range u.AllowedHosts() {
			if host == "" {
				continue
			}
			if _, ok := seen[host]; ok {
				continue
			}
			seen[host] = struct{}{}
			out = append(out, host)
		}
	}
	return out
}

func (p *Provider) Capabilities() provider.Capabilities {
	supportsQuota := false
	supportsRangeRead := true
	supportsServerMove := true
	supportsSetModTime := true
	caseSensitive := true
	var maxGranularity time.Duration
	var minChunk int64

	for _, u := range p.upstreams {
		c := u.Capabilities()
		if c.SupportsQuota {
			supportsQuota = true
		}
		if !c.SupportsRangeRead {
			supportsRangeRead = false
		}
		if !c.SupportsServerMove {
			supportsServerMove = false
		}
		if !c.SupportsSetModTime {
			supportsSetModTime = false
		}
		if !c.CaseSensitive {
			caseSensitive = false
		}
		if c.ModTimeGranularity > maxGranularity {
			maxGranularity = c.ModTimeGranularity
		}
		if c.ChunkSize > 0 && (minChunk == 0 || c.ChunkSize < minChunk) {
			minChunk = c.ChunkSize
		}
	}

	return provider.Capabilities{
		SupportsQuota:      supportsQuota,
		SupportsServerMove: supportsServerMove,
		SupportsRangeRead:  supportsRangeRead,
		SupportsSetModTime: supportsSetModTime,
		SupportsVolumes:    false,
		ModTimeGranularity: maxGranularity,
		CaseSensitive:      caseSensitive,
		NativeHashes:       nil,
		ChunkSize:          minChunk,
	}
}

func (p *Provider) ensureOpen() error {
	p.mu.RLock()
	closed := p.closed
	p.mu.RUnlock()
	if closed {
		return fmt.Errorf("%w: union provider is closed", domain.ErrInvalidInput)
	}
	return nil
}

func (p *Provider) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	p.mu.Unlock()

	var errs []error
	for i, u := range p.upstreams {
		if err := u.Close(); err != nil {
			errs = append(errs, fmt.Errorf("union close upstream[%d] (%s): %w", i, u.ID(), err))
		}
	}
	return errors.Join(errs...)
}

func (p *Provider) Ping(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := p.ensureOpen(); err != nil {
		return err
	}
	var errs []error
	for i, u := range p.upstreams {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := u.Ping(ctx); err != nil {
			errs = append(errs, fmt.Errorf("union ping upstream[%d] (%s): %w", i, u.ID(), err))
		}
	}
	return errors.Join(errs...)
}

func (p *Provider) Quota(ctx context.Context) (domain.Quota, error) {
	if err := ctx.Err(); err != nil {
		return domain.Quota{}, err
	}
	if err := p.ensureOpen(); err != nil {
		return domain.Quota{}, err
	}

	var totalBytes int64
	var usedBytes int64
	var freeBytes int64
	var trashBytes int64
	var unknownUsedBytes int64
	hasFinite := false
	var errs []error

	for i, u := range p.upstreams {
		if err := ctx.Err(); err != nil {
			return domain.Quota{}, err
		}
		q, err := u.Quota(ctx)
		if err != nil {
			if errors.Is(err, domain.ErrUnsupported) {
				continue
			}
			errs = append(errs, fmt.Errorf("union quota upstream[%d] (%s): %w", i, u.ID(), err))
			continue
		}
		if q.TotalBytes >= 0 {
			hasFinite = true
			totalBytes += q.TotalBytes
			if q.UsedBytes > 0 {
				usedBytes += q.UsedBytes
			}
			if q.FreeBytes > 0 {
				freeBytes += q.FreeBytes
			}
			if q.TrashBytes > 0 {
				trashBytes += q.TrashBytes
			}
		} else {
			if q.UsedBytes > 0 {
				unknownUsedBytes += q.UsedBytes
			}
			if q.TrashBytes > 0 {
				trashBytes += q.TrashBytes
			}
		}
	}

	if len(errs) > 0 {
		return domain.Quota{}, errors.Join(errs...)
	}

	now := time.Now().UTC()
	if !hasFinite {
		return domain.Quota{
			TotalBytes: -1,
			UsedBytes:  unknownUsedBytes,
			FreeBytes:  -1,
			TrashBytes: trashBytes,
			UpdatedAt:  now,
		}, nil
	}

	return domain.Quota{
		TotalBytes: totalBytes,
		UsedBytes:  usedBytes + unknownUsedBytes,
		FreeBytes:  freeBytes,
		TrashBytes: trashBytes,
		UpdatedAt:  now,
	}, nil
}

func (p *Provider) Stat(ctx context.Context, relPath string) (domain.Entry, error) {
	if err := ctx.Err(); err != nil {
		return domain.Entry{}, err
	}
	if err := p.ensureOpen(); err != nil {
		return domain.Entry{}, err
	}
	rel, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	if rel == "" {
		return domain.Entry{
			Path:    "",
			Name:    "",
			IsDir:   true,
			ModTime: time.Now().UTC(),
		}, nil
	}

	upPath := p.toUpstreamPath(rel)
	for _, u := range p.upstreams {
		if err := ctx.Err(); err != nil {
			return domain.Entry{}, err
		}
		st, err := u.Stat(ctx, upPath)
		if err == nil {
			st.Path = rel
			st.Name = path.Base(rel)
			return st, nil
		}
		if errors.Is(err, domain.ErrNotFound) {
			continue
		}
		return domain.Entry{}, err
	}
	return domain.Entry{}, fmt.Errorf("%w: %s", domain.ErrNotFound, rel)
}

func (p *Provider) List(ctx context.Context, dirPath string, opts provider.ListOptions) ([]domain.Entry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := p.ensureOpen(); err != nil {
		return nil, err
	}
	dirRel, err := provider.ValidateRelPath(dirPath)
	if err != nil {
		return nil, err
	}

	upOpts := opts
	if upOpts.MaxDepth < 0 {
		upOpts.MaxDepth = 0
	}
	upDir := p.toUpstreamPath(dirRel)

	merged := make(map[string]domain.Entry)
	foundCount := 0
	notFoundCount := 0

	for _, u := range p.upstreams {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entries, listErr := u.List(ctx, upDir, upOpts)
		if listErr != nil {
			if errors.Is(listErr, domain.ErrNotFound) {
				notFoundCount++
				continue
			}
			return nil, listErr
		}
		foundCount++

		for _, raw := range entries {
			rel, ok := p.fromUpstreamPath(raw.Path)
			if !ok || rel == "" {
				continue
			}
			if !withinListScope(dirRel, rel, upOpts) {
				continue
			}
			if existing, exists := merged[rel]; exists {
				// First upstream wins on conflict; merge directories by keeping the first entry
				// and letting children from all upstreams merge naturally.
				if existing.IsDir && raw.IsDir && raw.ModTime.After(existing.ModTime) {
					existing.ModTime = raw.ModTime
					merged[rel] = existing
				}
				continue
			}
			entry := raw
			entry.Path = rel
			entry.Name = path.Base(rel)
			if entry.IsDir {
				entry.Size = 0
			}
			merged[rel] = entry
		}
	}

	if dirRel != "" && foundCount == 0 && notFoundCount == len(p.upstreams) {
		return nil, fmt.Errorf("%w: %s", domain.ErrNotFound, dirRel)
	}

	out := make([]domain.Entry, 0, len(merged))
	for _, entry := range merged {
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func (p *Provider) Open(ctx context.Context, relPath string, offset int64) (io.ReadCloser, domain.Entry, error) {
	if err := ctx.Err(); err != nil {
		return nil, domain.Entry{}, err
	}
	if err := p.ensureOpen(); err != nil {
		return nil, domain.Entry{}, err
	}
	if offset < 0 {
		return nil, domain.Entry{}, fmt.Errorf("%w: negative offset %d", domain.ErrInvalidInput, offset)
	}
	rel, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if rel == "" {
		return nil, domain.Entry{}, fmt.Errorf("%w: cannot open root directory", domain.ErrInvalidInput)
	}

	upPath := p.toUpstreamPath(rel)
	for _, u := range p.upstreams {
		if err := ctx.Err(); err != nil {
			return nil, domain.Entry{}, err
		}
		rc, st, err := u.Open(ctx, upPath, offset)
		if err == nil {
			st.Path = rel
			st.Name = path.Base(rel)
			return rc, st, nil
		}
		if errors.Is(err, domain.ErrNotFound) {
			continue
		}
		return nil, domain.Entry{}, err
	}
	return nil, domain.Entry{}, fmt.Errorf("%w: %s", domain.ErrNotFound, rel)
}

func (p *Provider) Put(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
	if err := ctx.Err(); err != nil {
		return domain.Entry{}, err
	}
	if err := p.ensureOpen(); err != nil {
		return domain.Entry{}, err
	}
	rel, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	if rel == "" {
		return domain.Entry{}, fmt.Errorf("%w: empty target path", domain.ErrInvalidInput)
	}
	if r == nil {
		return domain.Entry{}, fmt.Errorf("%w: nil reader", domain.ErrInvalidInput)
	}

	upPath := p.toUpstreamPath(rel)
	existingIdx := -1
	existedBefore := make([]bool, len(p.upstreams))
	for i, u := range p.upstreams {
		if err := ctx.Err(); err != nil {
			return domain.Entry{}, err
		}
		st, statErr := u.Stat(ctx, upPath)
		if statErr == nil {
			if st.IsDir {
				return domain.Entry{}, fmt.Errorf("%w: target %q is a directory", domain.ErrInvalidInput, rel)
			}
			if !opts.Overwrite {
				return domain.Entry{}, fmt.Errorf("%w: %s", domain.ErrAlreadyExists, rel)
			}
			existedBefore[i] = true
			if existingIdx < 0 {
				existingIdx = i
			}
			continue
		}
		if !errors.Is(statErr, domain.ErrNotFound) {
			return domain.Entry{}, statErr
		}
	}

	if p.policy == PolicyAll {
		return p.putAll(ctx, rel, upPath, r, opts, existedBefore)
	}

	target, err := p.selectTargetUpstream(ctx, existingIdx)
	if err != nil {
		return domain.Entry{}, err
	}
	if err := ensureParentDir(ctx, target, upPath); err != nil {
		return domain.Entry{}, err
	}

	src := r
	var verifier *verifySHA256Reader
	expectedSHA := strings.TrimSpace(opts.ExpectedSHA256)
	if expectedSHA != "" {
		verifier = newVerifySHA256Reader(r, expectedSHA)
		src = verifier
	}
	entry, err := target.Put(ctx, upPath, src, size, opts)
	if err != nil {
		return domain.Entry{}, err
	}
	if verifier != nil {
		if verifyErr := verifier.Finalize(); verifyErr != nil {
			if existingIdx < 0 {
				if delErr := target.Delete(ctx, upPath, false); delErr != nil && !errors.Is(delErr, domain.ErrNotFound) {
					return domain.Entry{}, errors.Join(verifyErr, fmt.Errorf("union put %q cleanup corrupt upload: %w", rel, delErr))
				}
			}
			return domain.Entry{}, verifyErr
		}
	}
	entry.Path = rel
	entry.Name = path.Base(rel)
	return entry, nil
}

func (p *Provider) putAll(ctx context.Context, rel, upPath string, r io.Reader, opts provider.PutOptions, existedBefore []bool) (domain.Entry, error) {
	spooled, err := spoolForFanout(ctx, r, p.tempDir, spoolMemoryLimit)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("union put %q: spool payload: %w", rel, err)
	}
	defer spooled.Close()

	expectedSHA := strings.TrimSpace(opts.ExpectedSHA256)
	if expectedSHA != "" && !strings.EqualFold(expectedSHA, spooled.sha256Hex) {
		return domain.Entry{}, fmt.Errorf("%w: union put %q sha256 mismatch: got %s, expected %s",
			domain.ErrInvalidInput, rel, spooled.sha256Hex, expectedSHA)
	}

	var firstEntry domain.Entry
	hasEntry := false
	var createdIdxs []int
	var errs []error

	for i, u := range p.upstreams {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		if err := ensureParentDir(ctx, u, upPath); err != nil {
			errs = append(errs, fmt.Errorf("union put upstream[%d] (%s): %w", i, u.ID(), err))
			continue
		}
		reader, openErr := spooled.OpenReader()
		if openErr != nil {
			errs = append(errs, fmt.Errorf("union put upstream[%d] (%s): rewind spool: %w", i, u.ID(), openErr))
			continue
		}
		entry, putErr := u.Put(ctx, upPath, reader, spooled.size, opts)
		if putErr != nil {
			errs = append(errs, fmt.Errorf("union put upstream[%d] (%s): %w", i, u.ID(), putErr))
			continue
		}
		if !existedBefore[i] {
			createdIdxs = append(createdIdxs, i)
		}
		if !hasEntry {
			firstEntry = entry
			hasEntry = true
		}
	}

	if len(errs) > 0 {
		cleanupCtx := ctx
		if cleanupCtx.Err() != nil {
			cleanupCtx = context.WithoutCancel(ctx)
		}
		for _, idx := range createdIdxs {
			u := p.upstreams[idx]
			if delErr := u.Delete(cleanupCtx, upPath, false); delErr != nil && !errors.Is(delErr, domain.ErrNotFound) {
				errs = append(errs, fmt.Errorf("union put rollback upstream[%d] (%s): %w", idx, u.ID(), delErr))
			}
		}
		return domain.Entry{}, errors.Join(errs...)
	}

	firstEntry.Path = rel
	firstEntry.Name = path.Base(rel)
	if firstEntry.Hashes.SHA256 == "" {
		firstEntry.Hashes.SHA256 = spooled.sha256Hex
	}
	return firstEntry, nil
}

func (p *Provider) selectTargetUpstream(ctx context.Context, existingIdx int) (provider.StorageProvider, error) {
	if existingIdx >= 0 {
		return p.upstreams[existingIdx], nil
	}
	switch p.policy {
	case PolicyFirst:
		return p.upstreams[0], nil
	case PolicyRoundRobin:
		idx := p.rrCounter.Add(1) - 1
		count := uint64(len(p.upstreams))
		return p.upstreams[idx%count], nil
	case PolicyMFS:
		bestIdx := -1
		var bestFree int64 = -1
		for i, u := range p.upstreams {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			q, err := u.Quota(ctx)
			if err != nil || q.TotalBytes < 0 || q.FreeBytes < 0 {
				continue
			}
			if bestIdx < 0 || q.FreeBytes > bestFree {
				bestIdx = i
				bestFree = q.FreeBytes
			}
		}
		if bestIdx >= 0 {
			return p.upstreams[bestIdx], nil
		}
		return p.upstreams[0], nil
	default:
		return p.upstreams[0], nil
	}
}

func (p *Provider) MkdirAll(ctx context.Context, dirPath string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := p.ensureOpen(); err != nil {
		return err
	}
	rel, err := provider.ValidateRelPath(dirPath)
	if err != nil {
		return err
	}
	upPath := p.toUpstreamPath(rel)
	if upPath == "" {
		return nil
	}

	succeeded := 0
	unsupported := 0
	var errs []error
	for i, u := range p.upstreams {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := u.MkdirAll(ctx, upPath); err != nil {
			if errors.Is(err, domain.ErrUnsupported) {
				unsupported++
				continue
			}
			errs = append(errs, fmt.Errorf("union mkdir upstream[%d] (%s): %w", i, u.ID(), err))
			continue
		}
		succeeded++
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	if succeeded == 0 && unsupported > 0 {
		return fmt.Errorf("union mkdir %q: %w", rel, domain.ErrUnsupported)
	}
	return nil
}

func (p *Provider) Delete(ctx context.Context, relPath string, recursive bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := p.ensureOpen(); err != nil {
		return err
	}
	rel, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return err
	}
	if rel == "" {
		return fmt.Errorf("%w: cannot delete root directory", domain.ErrInvalidInput)
	}

	upPath := p.toUpstreamPath(rel)
	var present []int
	var dirUpstreams []provider.StorageProvider

	for i, u := range p.upstreams {
		if err := ctx.Err(); err != nil {
			return err
		}
		st, statErr := u.Stat(ctx, upPath)
		if statErr == nil {
			present = append(present, i)
			if st.IsDir {
				dirUpstreams = append(dirUpstreams, u)
			}
			continue
		}
		if errors.Is(statErr, domain.ErrNotFound) {
			continue
		}
		return statErr
	}

	if len(present) == 0 {
		return fmt.Errorf("%w: %s", domain.ErrNotFound, rel)
	}

	if !recursive && len(dirUpstreams) > 0 {
		for _, u := range dirUpstreams {
			children, listErr := u.List(ctx, upPath, provider.ListOptions{Recursive: false})
			if listErr != nil {
				if errors.Is(listErr, domain.ErrNotFound) {
					continue
				}
				return listErr
			}
			if len(children) > 0 {
				return fmt.Errorf("%w: directory %q is not empty", domain.ErrInvalidInput, rel)
			}
		}
	}

	var errs []error
	for _, idx := range present {
		if err := ctx.Err(); err != nil {
			return err
		}
		if delErr := p.upstreams[idx].Delete(ctx, upPath, recursive); delErr != nil && !errors.Is(delErr, domain.ErrNotFound) {
			errs = append(errs, fmt.Errorf("union delete upstream[%d] (%s): %w", idx, p.upstreams[idx].ID(), delErr))
		}
	}
	return errors.Join(errs...)
}

func (p *Provider) Move(ctx context.Context, srcPath, dstPath string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := p.ensureOpen(); err != nil {
		return err
	}
	srcRel, err := provider.ValidateRelPath(srcPath)
	if err != nil {
		return err
	}
	dstRel, err := provider.ValidateRelPath(dstPath)
	if err != nil {
		return err
	}
	if srcRel == "" || dstRel == "" {
		return fmt.Errorf("%w: move requires non-empty source and destination", domain.ErrInvalidInput)
	}
	if strings.HasPrefix(dstRel, srcRel+"/") {
		return fmt.Errorf("%w: cannot move %q into its own subdirectory %q", domain.ErrInvalidInput, srcRel, dstRel)
	}

	upSrc := p.toUpstreamPath(srcRel)
	upDst := p.toUpstreamPath(dstRel)

	var owners []int
	isOwner := make(map[int]bool, len(p.upstreams))
	srcHasDir := false
	srcHasFile := false
	for i, u := range p.upstreams {
		if err := ctx.Err(); err != nil {
			return err
		}
		st, statErr := u.Stat(ctx, upSrc)
		if statErr == nil {
			owners = append(owners, i)
			isOwner[i] = true
			if st.IsDir {
				srcHasDir = true
			} else {
				srcHasFile = true
			}
			continue
		}
		if !errors.Is(statErr, domain.ErrNotFound) {
			return statErr
		}
	}

	if len(owners) == 0 {
		return fmt.Errorf("%w: %s", domain.ErrNotFound, srcRel)
	}
	if srcRel == dstRel {
		return nil
	}

	minOwnerIdx := owners[0]
	var shadowIdxs []int
	for i, u := range p.upstreams {
		if isOwner[i] {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		dstSt, statErr := u.Stat(ctx, upDst)
		if statErr != nil {
			if errors.Is(statErr, domain.ErrNotFound) {
				continue
			}
			return statErr
		}
		if srcHasFile && dstSt.IsDir {
			return fmt.Errorf("%w: cannot move file %q onto existing directory %q on upstream[%d] (%s)",
				domain.ErrInvalidInput, srcRel, dstRel, i, u.ID())
		}
		if srcHasDir && !dstSt.IsDir {
			return fmt.Errorf("%w: cannot move directory %q onto existing file %q on upstream[%d] (%s)",
				domain.ErrInvalidInput, srcRel, dstRel, i, u.ID())
		}
		if !srcHasDir && !dstSt.IsDir && i < minOwnerIdx {
			shadowIdxs = append(shadowIdxs, i)
		}
	}

	var errs []error
	for _, idx := range owners {
		if err := ctx.Err(); err != nil {
			return err
		}
		u := p.upstreams[idx]
		if err := ensureParentDir(ctx, u, upDst); err != nil {
			errs = append(errs, fmt.Errorf("union move upstream[%d] (%s): %w", idx, u.ID(), err))
			continue
		}
		if err := u.Move(ctx, upSrc, upDst); err != nil {
			errs = append(errs, fmt.Errorf("union move upstream[%d] (%s): %w", idx, u.ID(), err))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}

	for _, idx := range shadowIdxs {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		u := p.upstreams[idx]
		if delErr := u.Delete(ctx, upDst, false); delErr != nil && !errors.Is(delErr, domain.ErrNotFound) {
			errs = append(errs, fmt.Errorf("union move remove shadowed dst on upstream[%d] (%s): %w", idx, u.ID(), delErr))
		}
	}
	return errors.Join(errs...)
}

func (p *Provider) toUpstreamPath(rel string) string {
	switch {
	case p.rootPrefix == "":
		return rel
	case rel == "":
		return p.rootPrefix
	default:
		return p.rootPrefix + "/" + rel
	}
}

func (p *Provider) fromUpstreamPath(upPath string) (string, bool) {
	validated, err := provider.ValidateRelPath(upPath)
	if err != nil {
		return "", false
	}
	if p.rootPrefix == "" {
		return validated, true
	}
	if validated == p.rootPrefix {
		return "", false
	}
	prefix := p.rootPrefix + "/"
	if !strings.HasPrefix(validated, prefix) {
		return "", false
	}
	rel := strings.TrimPrefix(validated, prefix)
	if _, err := provider.ValidateRelPath(rel); err != nil {
		return "", false
	}
	return rel, true
}

func withinListScope(dirRel, rel string, opts provider.ListOptions) bool {
	rest := rel
	if dirRel != "" {
		prefix := dirRel + "/"
		if !strings.HasPrefix(rel, prefix) {
			return false
		}
		rest = strings.TrimPrefix(rel, prefix)
	}
	if rest == "" {
		return false
	}
	depth := strings.Count(rest, "/") + 1
	if !opts.Recursive && depth > 1 {
		return false
	}
	if opts.Recursive && opts.MaxDepth > 0 && depth > opts.MaxDepth {
		return false
	}
	return true
}

func ensureParentDir(ctx context.Context, u provider.StorageProvider, upPath string) error {
	parent := provider.ParentRel(upPath)
	if parent == "" {
		return nil
	}
	if err := u.MkdirAll(ctx, parent); err != nil && !errors.Is(err, domain.ErrUnsupported) {
		return err
	}
	return nil
}

type fanoutSpool struct {
	mem       []byte
	file      *os.File
	filePath  string
	size      int64
	sha256Hex string
}

func spoolForFanout(ctx context.Context, r io.Reader, tempDir string, memLimit int64) (*fanoutSpool, error) {
	h := sha256.New()
	var buf bytes.Buffer
	var tmpFile *os.File
	var tmpPath string
	var total int64

	chunk := make([]byte, 32*1024)
	for {
		if err := ctx.Err(); err != nil {
			cleanupTempFile(tmpFile, tmpPath)
			return nil, err
		}
		n, readErr := r.Read(chunk)
		if n > 0 {
			data := chunk[:n]
			_, _ = h.Write(data)
			total += int64(n)

			if tmpFile == nil && total <= memLimit {
				_, _ = buf.Write(data)
			} else {
				if tmpFile == nil {
					if tempDir != "" {
						if mkErr := os.MkdirAll(tempDir, 0o700); mkErr != nil {
							return nil, fmt.Errorf("create spool temp dir: %w", mkErr)
						}
					}
					f, err := os.CreateTemp(tempDir, "clouddock-union-spool-*")
					if err != nil {
						return nil, err
					}
					tmpFile = f
					tmpPath = f.Name()
					if permErr := security.EnforceOwnerOnlyPerms(tmpPath); permErr != nil {
						cleanupTempFile(tmpFile, tmpPath)
						return nil, fmt.Errorf("lock spool temp file permissions: %w", permErr)
					}
					if buf.Len() > 0 {
						if _, wErr := tmpFile.Write(buf.Bytes()); wErr != nil {
							cleanupTempFile(tmpFile, tmpPath)
							return nil, wErr
						}
						buf.Reset()
					}
				}
				if _, wErr := tmpFile.Write(data); wErr != nil {
					cleanupTempFile(tmpFile, tmpPath)
					return nil, wErr
				}
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			cleanupTempFile(tmpFile, tmpPath)
			return nil, readErr
		}
	}

	return &fanoutSpool{
		mem:       buf.Bytes(),
		file:      tmpFile,
		filePath:  tmpPath,
		size:      total,
		sha256Hex: hex.EncodeToString(h.Sum(nil)),
	}, nil
}

func (s *fanoutSpool) OpenReader() (io.Reader, error) {
	if s.file != nil {
		// Wrap as io.SectionReader so upstream Put implementations cannot type-assert
		// io.Closer and close the shared spool file before subsequent upstreams read it.
		return io.NewSectionReader(s.file, 0, s.size), nil
	}
	return bytes.NewReader(s.mem), nil
}

func (s *fanoutSpool) Close() {
	cleanupTempFile(s.file, s.filePath)
	s.file = nil
	s.filePath = ""
	s.mem = nil
}

func cleanupTempFile(f *os.File, filePath string) {
	if f != nil {
		_ = f.Close()
	}
	if filePath != "" {
		_ = os.Remove(filePath)
	}
}

type verifySHA256Reader struct {
	r         io.Reader
	h         hash.Hash
	expected  string
	verified  bool
	verifyErr error
}

func newVerifySHA256Reader(r io.Reader, expected string) *verifySHA256Reader {
	return &verifySHA256Reader{
		r:        r,
		h:        sha256.New(),
		expected: expected,
	}
}

func (v *verifySHA256Reader) Read(p []byte) (int, error) {
	if v.verifyErr != nil {
		return 0, v.verifyErr
	}
	n, err := v.r.Read(p)
	if n > 0 {
		_, _ = v.h.Write(p[:n])
	}
	if errors.Is(err, io.EOF) {
		if verifyErr := v.Finalize(); verifyErr != nil {
			return 0, verifyErr
		}
	}
	return n, err
}

func (v *verifySHA256Reader) Finalize() error {
	if v.verified {
		return v.verifyErr
	}
	v.verified = true
	got := hex.EncodeToString(v.h.Sum(nil))
	if !strings.EqualFold(v.expected, got) {
		v.verifyErr = fmt.Errorf("%w: sha256 mismatch: got %s, expected %s", domain.ErrInvalidInput, got, v.expected)
	}
	return v.verifyErr
}
