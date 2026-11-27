package compress

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/security"
)

const (
	// Magic identifies CloudDock Zstd compressed containers (version 1).
	Magic = "CDZSTD1\x00"
	// HeaderSize is the exact byte length of the CDZSTD1 header:
	// 8B magic + 1B flags + 7B reserved + 8B big-endian origSize + 32B raw origSHA256.
	HeaderSize = 56

	// FlagRaw indicates payload bytes after the header are stored uncompressed.
	FlagRaw byte = 0x00
	// FlagZstd indicates payload bytes after the header are Zstd-compressed.
	FlagZstd byte = 0x01

	magicSize                  = 8
	flagsOffset                = 8
	reservedOffset             = 9
	origSizeOffset             = 16
	origSHA256Offset           = 24
	spoolMemLimit              = 2 << 20 // 2 MiB in-memory threshold before spilling to owner-only temp file
	maxStatCacheItems          = 16384
	decoderMaxWindow           = 8 << 20  // 8 MiB max Zstd back-reference window
	decoderMaxMemory           = 64 << 20 // 64 MiB max Zstd decoder memory
	minAllowedDecompressedSize = 64 << 20 // 64 MiB floor for highly compressible small payloads
	maxDecompressionRatio      = 1024     // 1024x max expansion above floor
)

var (
	// ErrInvalidHeader indicates a truncated or malformed CDZSTD1 container header.
	ErrInvalidHeader = errors.New("compress: invalid CDZSTD1 header")
	// ErrCorruptData indicates decompressed size or SHA-256 verification failure.
	ErrCorruptData = errors.New("compress: data corruption detected")
)

var _ provider.StorageProvider = (*Provider)(nil)

var incompressibleExts = map[string]struct{}{
	".jpg": {}, ".jpeg": {}, ".png": {}, ".webp": {}, ".gif": {},
	".mp4": {}, ".mkv": {}, ".avi": {}, ".mov": {},
	".mp3": {}, ".flac": {}, ".aac": {}, ".ogg": {},
	".zip": {}, ".7z": {}, ".rar": {}, ".gz": {}, ".bz2": {}, ".xz": {}, ".zst": {}, ".br": {},
	".pdf": {}, ".docx": {}, ".xlsx": {}, ".pptx": {},
}

// Config configures the transparent Zstd compression wrapper.
type Config struct {
	Level              string // "", "default", "fastest", "better", "best"
	RootPrefix         string
	SkipIncompressible *bool  // defaults to true
	TempDir            string // optional directory for spilled spool temp files (defaults to os.TempDir())
}

type containerHeader struct {
	flags      byte
	origSize   int64
	origSHA256 [sha256.Size]byte
}

type statCacheEntry struct {
	baseSize     int64
	baseModNanos int64
	baseETag     string
	isContainer  bool
	origSize     int64
	origSHA256   string
}

// Provider wraps any StorageProvider with transparent Zstd compression,
// incompressible-extension skipping, non-bloating fallback, and SHA-256 verification.
type Provider struct {
	id                 string
	base               provider.StorageProvider
	rootPrefix         string
	tempDir            string
	encoderLevel       zstd.EncoderLevel
	skipIncompressible bool

	encPool sync.Pool
	decPool sync.Pool

	mu        sync.RWMutex
	closed    bool
	statCache map[string]statCacheEntry
}

// Wrap creates a transparent Zstd compression StorageProvider over any base StorageProvider.
func Wrap(id string, base provider.StorageProvider, cfg Config) (*Provider, error) {
	if base == nil {
		return nil, fmt.Errorf("%w: base storage provider is required", domain.ErrInvalidInput)
	}

	rootPrefix, err := provider.ValidateRelPath(cfg.RootPrefix)
	if err != nil {
		return nil, fmt.Errorf("compress: invalid root_prefix: %w", err)
	}

	level, err := parseEncoderLevel(cfg.Level)
	if err != nil {
		return nil, err
	}

	skipIncompressible := true
	if cfg.SkipIncompressible != nil {
		skipIncompressible = *cfg.SkipIncompressible
	}

	return &Provider{
		id:                 id,
		base:               base,
		rootPrefix:         rootPrefix,
		tempDir:            strings.TrimSpace(cfg.TempDir),
		encoderLevel:       level,
		skipIncompressible: skipIncompressible,
		statCache:          make(map[string]statCacheEntry),
	}, nil
}

func parseEncoderLevel(raw string) (zstd.EncoderLevel, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "default":
		return zstd.SpeedDefault, nil
	case "fastest":
		return zstd.SpeedFastest, nil
	case "better":
		return zstd.SpeedBetterCompression, nil
	case "best":
		return zstd.SpeedBestCompression, nil
	default:
		return zstd.SpeedDefault, fmt.Errorf("%w: invalid compression level %q", domain.ErrInvalidInput, raw)
	}
}

func (p *Provider) ID() string                { return p.id }
func (p *Provider) Kind() domain.ProviderKind { return domain.ProviderCompress }
func (p *Provider) AllowedHosts() []string    { return p.base.AllowedHosts() }

func (p *Provider) Capabilities() provider.Capabilities {
	baseCaps := p.base.Capabilities()
	return provider.Capabilities{
		SupportsQuota:      baseCaps.SupportsQuota,
		SupportsServerMove: baseCaps.SupportsServerMove,
		SupportsRangeRead:  true,
		SupportsSetModTime: baseCaps.SupportsSetModTime,
		SupportsVolumes:    false,
		ModTimeGranularity: baseCaps.ModTimeGranularity,
		CaseSensitive:      baseCaps.CaseSensitive,
		NativeHashes:       nil,
		ChunkSize:          baseCaps.ChunkSize,
	}
}

func (p *Provider) ensureOpen() error {
	p.mu.RLock()
	closed := p.closed
	p.mu.RUnlock()
	if closed {
		return fmt.Errorf("%w: compress provider is closed", domain.ErrInvalidInput)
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
	clear(p.statCache)
	p.mu.Unlock()
	return p.base.Close()
}

func (p *Provider) Ping(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := p.ensureOpen(); err != nil {
		return err
	}
	return p.base.Ping(ctx)
}

func (p *Provider) Quota(ctx context.Context) (domain.Quota, error) {
	if err := ctx.Err(); err != nil {
		return domain.Quota{}, err
	}
	if err := p.ensureOpen(); err != nil {
		return domain.Quota{}, err
	}
	return p.base.Quota(ctx)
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

	basePath := joinRoot(p.rootPrefix, rel)
	baseEntry, err := p.base.Stat(ctx, basePath)
	if err != nil {
		return domain.Entry{}, err
	}
	if baseEntry.IsDir {
		return normalizeDirEntry(rel, baseEntry), nil
	}
	return p.resolveFileEntry(ctx, rel, basePath, baseEntry)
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
	baseDir := joinRoot(p.rootPrefix, dirRel)
	rawEntries, err := p.base.List(ctx, baseDir, upOpts)
	if err != nil {
		if dirRel == "" && p.rootPrefix != "" && errors.Is(err, domain.ErrNotFound) {
			return []domain.Entry{}, nil
		}
		return nil, err
	}

	out := make([]domain.Entry, 0, len(rawEntries))
	for _, raw := range rawEntries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rel, ok := p.fromBasePath(raw.Path)
		if !ok || rel == "" {
			continue
		}
		if !withinListScope(dirRel, rel, upOpts) {
			continue
		}
		if raw.IsDir {
			out = append(out, normalizeDirEntry(rel, raw))
			continue
		}
		entry, resErr := p.resolveFileEntry(ctx, rel, joinRoot(p.rootPrefix, rel), raw)
		if resErr != nil {
			return nil, resErr
		}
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

	basePath := joinRoot(p.rootPrefix, rel)
	rc, baseEntry, err := p.base.Open(ctx, basePath, 0)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if baseEntry.IsDir {
		_ = rc.Close()
		return nil, domain.Entry{}, fmt.Errorf("%w: %s is a directory", domain.ErrInvalidInput, rel)
	}

	var hdrBuf [HeaderSize]byte
	n, readErr := io.ReadFull(rc, hdrBuf[:])
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		_ = rc.Close()
		return nil, domain.Entry{}, readErr
	}

	if n < magicSize || !bytes.Equal(hdrBuf[:magicSize], []byte(Magic)) {
		// Transparent backwards-compatible passthrough for raw uncompressed base files.
		entry := baseEntry
		entry.Path = rel
		entry.Name = path.Base(rel)

		if offset >= int64(n) && p.base.Capabilities().SupportsRangeRead {
			_ = rc.Close()
			rcRange, _, rangeErr := p.base.Open(ctx, basePath, offset)
			if rangeErr != nil {
				return nil, domain.Entry{}, rangeErr
			}
			return rcRange, entry, nil
		}

		stream := &combinedReadCloser{
			r: io.MultiReader(bytes.NewReader(hdrBuf[:n]), rc),
			c: rc,
		}
		if offset > 0 {
			skipped, skipErr := io.CopyN(io.Discard, stream, offset)
			if skipErr != nil {
				if errors.Is(skipErr, io.EOF) {
					if skipped < offset && baseEntry.Size > 0 && offset < baseEntry.Size {
						_ = stream.Close()
						return nil, domain.Entry{}, io.ErrUnexpectedEOF
					}
				} else {
					_ = stream.Close()
					return nil, domain.Entry{}, skipErr
				}
			}
		}
		return stream, entry, nil
	}

	if n < HeaderSize {
		_ = rc.Close()
		return nil, domain.Entry{}, fmt.Errorf("%w: truncated header (%d bytes)", ErrInvalidHeader, n)
	}

	hdr, err := parseHeader(hdrBuf)
	if err != nil {
		_ = rc.Close()
		return nil, domain.Entry{}, err
	}
	if err := validateHeaderAgainstBaseSize(hdr, baseEntry.Size); err != nil {
		_ = rc.Close()
		return nil, domain.Entry{}, err
	}

	entry := entryFromHeader(rel, baseEntry, hdr)
	if offset > 0 && offset >= hdr.origSize {
		_ = rc.Close()
		return io.NopCloser(bytes.NewReader(nil)), entry, nil
	}

	switch hdr.flags {
	case FlagRaw:
		if offset == 0 {
			return newVerifyingReadCloser(rc, rc.Close, nil, sha256.New(), 0, hdr.origSize, hdr.origSHA256), entry, nil
		}
		if p.base.Capabilities().SupportsRangeRead {
			_ = rc.Close()
			rcRange, _, rangeErr := p.base.Open(ctx, basePath, int64(HeaderSize)+offset)
			if rangeErr != nil {
				return nil, domain.Entry{}, rangeErr
			}
			return newExactLengthReadCloser(rcRange, rcRange.Close, hdr.origSize-offset), entry, nil
		}
		skipped, skipErr := io.CopyN(io.Discard, rc, offset)
		if skipErr != nil {
			_ = rc.Close()
			if isContextErr(skipErr) {
				return nil, domain.Entry{}, skipErr
			}
			if errors.Is(skipErr, io.EOF) {
				return nil, domain.Entry{}, fmt.Errorf("%w: unexpected EOF while seeking raw stream (skipped %d of %d)", ErrCorruptData, skipped, offset)
			}
			return nil, domain.Entry{}, skipErr
		}
		return newExactLengthReadCloser(rc, rc.Close, hdr.origSize-offset), entry, nil

	case FlagZstd:
		tracker := &errTrackerReader{r: rc}
		dec, decErr := p.acquireDecoder(tracker)
		if decErr != nil {
			_ = rc.Close()
			return nil, domain.Entry{}, fmt.Errorf("compress open %q: init zstd decoder: %w", rel, decErr)
		}
		var closeOnce sync.Once
		closeBoth := func() error {
			var err error
			closeOnce.Do(func() {
				p.releaseDecoder(dec)
				err = rc.Close()
			})
			return err
		}
		if offset > 0 {
			h := sha256.New()
			skipped, skipErr := io.CopyN(h, dec, offset)
			if skipErr != nil {
				_ = closeBoth()
				if errors.Is(skipErr, io.EOF) {
					return nil, domain.Entry{}, fmt.Errorf("%w: unexpected EOF while skipping %d bytes (got %d)", ErrCorruptData, offset, skipped)
				}
				return nil, domain.Entry{}, classifyDecodeErr(skipErr, tracker)
			}
			if skipped < offset {
				_ = closeBoth()
				return nil, domain.Entry{}, fmt.Errorf("%w: short skip while seeking zstd stream: got %d, want %d", ErrCorruptData, skipped, offset)
			}
			return newVerifyingReadCloser(dec, closeBoth, tracker, h, offset, hdr.origSize, hdr.origSHA256), entry, nil
		}
		return newVerifyingReadCloser(dec, closeBoth, tracker, sha256.New(), 0, hdr.origSize, hdr.origSHA256), entry, nil

	default:
		_ = rc.Close()
		return nil, domain.Entry{}, fmt.Errorf("%w: unsupported flag 0x%02x", ErrInvalidHeader, hdr.flags)
	}
}

func (p *Provider) Put(ctx context.Context, relPath string, r io.Reader, _ int64, opts provider.PutOptions) (domain.Entry, error) {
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

	basePath := joinRoot(p.rootPrefix, rel)
	if !opts.Overwrite {
		if existing, statErr := p.base.Stat(ctx, basePath); statErr == nil {
			if existing.IsDir {
				return domain.Entry{}, fmt.Errorf("%w: target %q is a directory", domain.ErrInvalidInput, rel)
			}
			return domain.Entry{}, fmt.Errorf("%w: %s", domain.ErrAlreadyExists, rel)
		} else if !errors.Is(statErr, domain.ErrNotFound) {
			return domain.Entry{}, statErr
		}
	}

	wantCompress := p.shouldCompress(rel)
	prepared, err := p.preparePayload(ctx, r, wantCompress)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("compress put %q: %w", rel, err)
	}
	defer prepared.Close()

	gotSHA := hex.EncodeToString(prepared.origSHA256[:])
	expectedSHA := strings.TrimSpace(opts.ExpectedSHA256)
	if expectedSHA != "" && !strings.EqualFold(expectedSHA, gotSHA) {
		return domain.Entry{}, fmt.Errorf("%w: compress put %q sha256 mismatch: got %s, expected %s",
			domain.ErrInvalidInput, rel, gotSHA, expectedSHA)
	}

	hdrBytes := encodeHeader(containerHeader{
		flags:      prepared.flags,
		origSize:   prepared.origSize,
		origSHA256: prepared.origSHA256,
	})
	containerSHA, err := prepared.containerSHA256(ctx, hdrBytes)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("compress put %q: hash encoded container: %w", rel, err)
	}
	payloadReader, err := prepared.OpenPayloadReader()
	if err != nil {
		return domain.Entry{}, fmt.Errorf("compress put %q: open spooled payload: %w", rel, err)
	}

	totalStoredSize := int64(HeaderSize) + prepared.payloadSize
	baseOpts := provider.PutOptions{
		ModTime:        opts.ModTime,
		ContentType:    "application/octet-stream",
		ExpectedSHA256: containerSHA,
		Overwrite:      opts.Overwrite,
	}

	baseEntry, err := p.base.Put(ctx, basePath, io.MultiReader(bytes.NewReader(hdrBytes[:]), payloadReader), totalStoredSize, baseOpts)
	if err != nil {
		return domain.Entry{}, err
	}

	if baseEntry.Size > 0 && baseEntry.Size != totalStoredSize {
		p.invalidateCachePrefix(basePath)
		sizeErr := fmt.Errorf("%w: compress put %q stored size mismatch: base stored %d bytes, expected %d",
			ErrCorruptData, rel, baseEntry.Size, totalStoredSize)
		if delErr := p.base.Delete(ctx, basePath, false); delErr != nil && !errors.Is(delErr, domain.ErrNotFound) {
			return domain.Entry{}, errors.Join(sizeErr, fmt.Errorf("compress put %q cleanup partial object: %w", rel, delErr))
		}
		return domain.Entry{}, sizeErr
	}

	if baseEntry.Size == totalStoredSize && (!baseEntry.ModTime.IsZero() || baseEntry.ETag != "") {
		p.putStatCache(basePath, statCacheEntry{
			baseSize:     baseEntry.Size,
			baseModNanos: baseEntry.ModTime.UTC().UnixNano(),
			baseETag:     baseEntry.ETag,
			isContainer:  true,
			origSize:     prepared.origSize,
			origSHA256:   gotSHA,
		})
	} else {
		p.invalidateCachePrefix(basePath)
	}

	return domain.Entry{
		Path:     rel,
		Name:     path.Base(rel),
		IsDir:    false,
		Size:     prepared.origSize,
		ModTime:  baseEntry.ModTime,
		NativeID: baseEntry.NativeID,
		ETag:     baseEntry.ETag,
		Hashes: domain.FileHashes{
			SHA256:     gotSHA,
			NativeAlgo: domain.HashSHA256,
			NativeHash: gotSHA,
		},
	}, nil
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
	basePath := joinRoot(p.rootPrefix, rel)
	if basePath == "" {
		return nil
	}
	return p.base.MkdirAll(ctx, basePath)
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

	basePath := joinRoot(p.rootPrefix, rel)
	if !recursive {
		st, statErr := p.base.Stat(ctx, basePath)
		if statErr != nil {
			return statErr
		}
		if st.IsDir {
			children, listErr := p.base.List(ctx, basePath, provider.ListOptions{Recursive: false})
			if listErr != nil {
				return listErr
			}
			if len(children) > 0 {
				return fmt.Errorf("%w: directory %q is not empty", domain.ErrInvalidInput, rel)
			}
		}
	}

	p.invalidateCachePrefix(basePath)
	err = p.base.Delete(ctx, basePath, recursive)
	p.invalidateCachePrefix(basePath)
	return err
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

	baseSrc := joinRoot(p.rootPrefix, srcRel)
	baseDst := joinRoot(p.rootPrefix, dstRel)
	p.invalidateCachePrefix(baseSrc)
	p.invalidateCachePrefix(baseDst)
	err = p.base.Move(ctx, baseSrc, baseDst)
	p.invalidateCachePrefix(baseSrc)
	p.invalidateCachePrefix(baseDst)
	return err
}

func (p *Provider) shouldCompress(rel string) bool {
	if !p.skipIncompressible {
		return true
	}
	ext := strings.ToLower(path.Ext(rel))
	if ext == "" {
		return true
	}
	_, skip := incompressibleExts[ext]
	return !skip
}

func (p *Provider) resolveFileEntry(ctx context.Context, rel, basePath string, baseEntry domain.Entry) (domain.Entry, error) {
	modNanos := baseEntry.ModTime.UTC().UnixNano()
	cacheable := !baseEntry.ModTime.IsZero() || baseEntry.ETag != ""
	if cacheable {
		if cached, ok := p.getStatCache(basePath, baseEntry.Size, modNanos, baseEntry.ETag); ok {
			return entryFromCache(rel, baseEntry, cached), nil
		}
	}

	rc, _, err := p.base.Open(ctx, basePath, 0)
	if err != nil {
		return domain.Entry{}, err
	}
	var hdrBuf [HeaderSize]byte
	n, readErr := io.ReadFull(rc, hdrBuf[:])
	_ = rc.Close()

	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		return domain.Entry{}, readErr
	}

	if n < magicSize || !bytes.Equal(hdrBuf[:magicSize], []byte(Magic)) {
		ce := statCacheEntry{
			baseSize:     baseEntry.Size,
			baseModNanos: modNanos,
			baseETag:     baseEntry.ETag,
			isContainer:  false,
			origSize:     baseEntry.Size,
			origSHA256:   baseEntry.Hashes.SHA256,
		}
		if cacheable {
			p.putStatCache(basePath, ce)
		}
		return entryFromCache(rel, baseEntry, ce), nil
	}

	if n < HeaderSize {
		return domain.Entry{}, fmt.Errorf("%w: truncated header for %q (%d bytes)", ErrInvalidHeader, rel, n)
	}

	hdr, err := parseHeader(hdrBuf)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("compress stat %q: %w", rel, err)
	}
	if err := validateHeaderAgainstBaseSize(hdr, baseEntry.Size); err != nil {
		return domain.Entry{}, fmt.Errorf("compress stat %q: %w", rel, err)
	}

	if cacheable {
		shaHex := hex.EncodeToString(hdr.origSHA256[:])
		p.putStatCache(basePath, statCacheEntry{
			baseSize:     baseEntry.Size,
			baseModNanos: modNanos,
			baseETag:     baseEntry.ETag,
			isContainer:  true,
			origSize:     hdr.origSize,
			origSHA256:   shaHex,
		})
	}
	return entryFromHeader(rel, baseEntry, hdr), nil
}

func (p *Provider) cacheKey(basePath string) string {
	if !p.base.Capabilities().CaseSensitive {
		return strings.ToLower(basePath)
	}
	return basePath
}

func (p *Provider) getStatCache(basePath string, baseSize, baseModNanos int64, baseETag string) (statCacheEntry, bool) {
	key := p.cacheKey(basePath)
	p.mu.RLock()
	ce, ok := p.statCache[key]
	p.mu.RUnlock()
	if !ok || ce.baseSize != baseSize || ce.baseModNanos != baseModNanos || ce.baseETag != baseETag {
		return statCacheEntry{}, false
	}
	return ce, true
}

func (p *Provider) putStatCache(basePath string, ce statCacheEntry) {
	key := p.cacheKey(basePath)
	p.mu.Lock()
	if !p.closed {
		if len(p.statCache) >= maxStatCacheItems {
			clear(p.statCache)
		}
		p.statCache[key] = ce
	}
	p.mu.Unlock()
}

func (p *Provider) invalidateCachePrefix(basePath string) {
	key := p.cacheKey(basePath)
	p.mu.Lock()
	delete(p.statCache, key)
	prefix := key + "/"
	for k := range p.statCache {
		if strings.HasPrefix(k, prefix) {
			delete(p.statCache, k)
		}
	}
	p.mu.Unlock()
}

func (p *Provider) fromBasePath(basePath string) (string, bool) {
	validated, err := provider.ValidateRelPath(basePath)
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

func encodeHeader(h containerHeader) [HeaderSize]byte {
	var raw [HeaderSize]byte
	copy(raw[0:magicSize], Magic)
	raw[flagsOffset] = h.flags
	// raw[9:16] remain zero (reserved)
	var sizeU64 uint64
	if h.origSize > 0 {
		sizeU64 = uint64(h.origSize)
	}
	binary.BigEndian.PutUint64(raw[origSizeOffset:origSHA256Offset], sizeU64)
	copy(raw[origSHA256Offset:HeaderSize], h.origSHA256[:])
	return raw
}

func parseHeader(raw [HeaderSize]byte) (containerHeader, error) {
	if !bytes.Equal(raw[0:magicSize], []byte(Magic)) {
		return containerHeader{}, fmt.Errorf("%w: bad magic", ErrInvalidHeader)
	}
	flags := raw[flagsOffset]
	if flags != FlagRaw && flags != FlagZstd {
		return containerHeader{}, fmt.Errorf("%w: unknown flags 0x%02x", ErrInvalidHeader, flags)
	}
	for _, b := range raw[reservedOffset:origSizeOffset] {
		if b != 0 {
			return containerHeader{}, fmt.Errorf("%w: non-zero reserved header bytes", ErrInvalidHeader)
		}
	}
	rawSize := binary.BigEndian.Uint64(raw[origSizeOffset:origSHA256Offset])
	if rawSize > math.MaxInt64 {
		return containerHeader{}, fmt.Errorf("%w: origSize overflows int64", ErrInvalidHeader)
	}
	var hdr containerHeader
	hdr.flags = flags
	hdr.origSize = int64(rawSize)
	copy(hdr.origSHA256[:], raw[origSHA256Offset:HeaderSize])
	return hdr, nil
}

func validateHeaderAgainstBaseSize(hdr containerHeader, baseSize int64) error {
	if baseSize <= 0 {
		return nil
	}
	if baseSize < int64(HeaderSize) {
		return fmt.Errorf("%w: stored size %d is smaller than container header (%d bytes)", ErrCorruptData, baseSize, HeaderSize)
	}
	basePayloadSize := baseSize - int64(HeaderSize)
	switch hdr.flags {
	case FlagRaw:
		if hdr.origSize != basePayloadSize {
			return fmt.Errorf("%w: raw payload size mismatch: header claims %d bytes, stored payload is %d bytes",
				ErrCorruptData, hdr.origSize, basePayloadSize)
		}
	case FlagZstd:
		var maxOrigSize int64
		if basePayloadSize > math.MaxInt64/maxDecompressionRatio {
			maxOrigSize = math.MaxInt64
		} else {
			maxOrigSize = basePayloadSize * maxDecompressionRatio
		}
		if maxOrigSize < minAllowedDecompressedSize {
			maxOrigSize = minAllowedDecompressedSize
		}
		if hdr.origSize > maxOrigSize {
			return fmt.Errorf("%w: header origSize %d exceeds safe decompression limit %d for %d-byte compressed payload",
				ErrCorruptData, hdr.origSize, maxOrigSize, basePayloadSize)
		}
	}
	return nil
}

func normalizeDirEntry(rel string, raw domain.Entry) domain.Entry {
	return domain.Entry{
		Path:     rel,
		Name:     path.Base(rel),
		IsDir:    true,
		Size:     0,
		ModTime:  raw.ModTime,
		NativeID: raw.NativeID,
		ETag:     raw.ETag,
	}
}

func entryFromHeader(rel string, baseEntry domain.Entry, hdr containerHeader) domain.Entry {
	shaHex := hex.EncodeToString(hdr.origSHA256[:])
	return domain.Entry{
		Path:     rel,
		Name:     path.Base(rel),
		IsDir:    false,
		Size:     hdr.origSize,
		ModTime:  baseEntry.ModTime,
		NativeID: baseEntry.NativeID,
		ETag:     baseEntry.ETag,
		Hashes: domain.FileHashes{
			SHA256:     shaHex,
			NativeAlgo: domain.HashSHA256,
			NativeHash: shaHex,
		},
	}
}

func entryFromCache(rel string, baseEntry domain.Entry, ce statCacheEntry) domain.Entry {
	if !ce.isContainer {
		entry := baseEntry
		entry.Path = rel
		entry.Name = path.Base(rel)
		return entry
	}
	return domain.Entry{
		Path:     rel,
		Name:     path.Base(rel),
		IsDir:    false,
		Size:     ce.origSize,
		ModTime:  baseEntry.ModTime,
		NativeID: baseEntry.NativeID,
		ETag:     baseEntry.ETag,
		Hashes: domain.FileHashes{
			SHA256:     ce.origSHA256,
			NativeAlgo: domain.HashSHA256,
			NativeHash: ce.origSHA256,
		},
	}
}

func joinRoot(rootPrefix, rel string) string {
	switch {
	case rootPrefix == "":
		return rel
	case rel == "":
		return rootPrefix
	default:
		return rootPrefix + "/" + rel
	}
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

// hybridSpool stores up to memLimit bytes in memory and seamlessly spills to an owner-only temp file beyond that.
type hybridSpool struct {
	tempDir  string
	prefix   string
	memLimit int64
	buf      bytes.Buffer
	file     *os.File
	filePath string
	size     int64
}

func newHybridSpool(tempDir, prefix string, memLimit int64) *hybridSpool {
	return &hybridSpool{
		tempDir:  tempDir,
		prefix:   prefix,
		memLimit: memLimit,
	}
}

func (s *hybridSpool) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if s.file == nil && s.size+int64(len(p)) <= s.memLimit {
		n, _ := s.buf.Write(p)
		s.size += int64(n)
		return n, nil
	}
	if s.file == nil {
		if s.tempDir != "" {
			if err := os.MkdirAll(s.tempDir, 0o700); err != nil {
				return 0, fmt.Errorf("create spool temp dir: %w", err)
			}
		}
		f, err := os.CreateTemp(s.tempDir, s.prefix)
		if err != nil {
			return 0, err
		}
		s.file = f
		s.filePath = f.Name()
		if err := security.EnforceOwnerOnlyPerms(s.filePath); err != nil {
			s.Close()
			return 0, fmt.Errorf("lock spool temp file permissions: %w", err)
		}
		if s.buf.Len() > 0 {
			if _, err := s.file.Write(s.buf.Bytes()); err != nil {
				s.Close()
				return 0, err
			}
			s.buf.Reset()
		}
	}
	n, err := s.file.Write(p)
	s.size += int64(n)
	return n, err
}

func (s *hybridSpool) OpenReader() (io.Reader, error) {
	if s.file != nil {
		if _, err := s.file.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		return io.NewSectionReader(s.file, 0, s.size), nil
	}
	return bytes.NewReader(s.buf.Bytes()), nil
}

func (s *hybridSpool) Close() {
	if s.file != nil {
		_ = s.file.Close()
		s.file = nil
	}
	if s.filePath != "" {
		_ = os.Remove(s.filePath)
		s.filePath = ""
	}
	s.buf.Reset()
}

type preparedPayload struct {
	flags       byte
	origSize    int64
	origSHA256  [sha256.Size]byte
	payloadSize int64
	spool       *hybridSpool
}

func (pp *preparedPayload) OpenPayloadReader() (io.Reader, error) {
	return pp.spool.OpenReader()
}

func (pp *preparedPayload) containerSHA256(ctx context.Context, hdrBytes [HeaderSize]byte) (string, error) {
	h := sha256.New()
	_, _ = h.Write(hdrBytes[:])
	if pp.spool.file == nil {
		_, _ = h.Write(pp.spool.buf.Bytes())
		return hex.EncodeToString(h.Sum(nil)), nil
	}
	r, err := pp.spool.OpenReader()
	if err != nil {
		return "", err
	}
	buf := make([]byte, 32*1024)
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, readErr := r.Read(buf)
		if n > 0 {
			_, _ = h.Write(buf[:n])
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return "", readErr
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (pp *preparedPayload) Close() {
	if pp.spool != nil {
		pp.spool.Close()
		pp.spool = nil
	}
}

func (p *Provider) acquireEncoder(dst io.Writer) (*zstd.Encoder, error) {
	if v := p.encPool.Get(); v != nil {
		if enc, ok := v.(*zstd.Encoder); ok && enc != nil {
			enc.Reset(dst)
			return enc, nil
		}
	}
	return zstd.NewWriter(dst, zstd.WithEncoderLevel(p.encoderLevel), zstd.WithEncoderConcurrency(1))
}

func (p *Provider) releaseEncoder(enc *zstd.Encoder) {
	if enc == nil {
		return
	}
	enc.Reset(nil)
	p.encPool.Put(enc)
}

func (p *Provider) acquireDecoder(src io.Reader) (*zstd.Decoder, error) {
	if v := p.decPool.Get(); v != nil {
		if dec, ok := v.(*zstd.Decoder); ok && dec != nil {
			if err := dec.Reset(src); err == nil {
				return dec, nil
			}
			dec.Close()
		}
	}
	return zstd.NewReader(
		src,
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxWindow(decoderMaxWindow),
		zstd.WithDecoderMaxMemory(decoderMaxMemory),
	)
}

func (p *Provider) releaseDecoder(dec *zstd.Decoder) {
	if dec == nil {
		return
	}
	if err := dec.Reset(nil); err != nil {
		dec.Close()
		return
	}
	p.decPool.Put(dec)
}

func (p *Provider) preparePayload(ctx context.Context, r io.Reader, wantCompress bool) (*preparedPayload, error) {
	hasher := sha256.New()
	rawSpool := newHybridSpool(p.tempDir, "clouddock-compress-raw-*", spoolMemLimit)
	var compSpool *hybridSpool
	var zw *zstd.Encoder

	cleanupAll := func() {
		if zw != nil {
			_ = zw.Close()
			p.releaseEncoder(zw)
			zw = nil
		}
		rawSpool.Close()
		if compSpool != nil {
			compSpool.Close()
		}
	}

	if wantCompress {
		compSpool = newHybridSpool(p.tempDir, "clouddock-compress-zst-*", spoolMemLimit)
		enc, err := p.acquireEncoder(compSpool)
		if err != nil {
			cleanupAll()
			return nil, fmt.Errorf("init zstd encoder: %w", err)
		}
		zw = enc
	}

	buf := make([]byte, 32*1024)
	var origSize int64
	for {
		if err := ctx.Err(); err != nil {
			cleanupAll()
			return nil, err
		}
		n, readErr := r.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			origSize += int64(n)
			_, _ = hasher.Write(chunk)
			if _, err := rawSpool.Write(chunk); err != nil {
				cleanupAll()
				return nil, fmt.Errorf("spool raw payload: %w", err)
			}
			if zw != nil {
				if _, err := zw.Write(chunk); err != nil {
					cleanupAll()
					return nil, fmt.Errorf("compress payload: %w", err)
				}
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			cleanupAll()
			return nil, readErr
		}
	}

	var sum [sha256.Size]byte
	copy(sum[:], hasher.Sum(nil))

	if zw != nil {
		closeErr := zw.Close()
		p.releaseEncoder(zw)
		zw = nil
		if closeErr != nil {
			cleanupAll()
			return nil, fmt.Errorf("finalize zstd stream: %w", closeErr)
		}

		// Fall back to FlagRaw whenever compression does not strictly shrink the payload.
		if compSpool.size < origSize {
			rawSpool.Close()
			return &preparedPayload{
				flags:       FlagZstd,
				origSize:    origSize,
				origSHA256:  sum,
				payloadSize: compSpool.size,
				spool:       compSpool,
			}, nil
		}
		compSpool.Close()
	}

	return &preparedPayload{
		flags:       FlagRaw,
		origSize:    origSize,
		origSHA256:  sum,
		payloadSize: rawSpool.size,
		spool:       rawSpool,
	}, nil
}

type combinedReadCloser struct {
	r       io.Reader
	c       io.Closer
	closeFn func() error
	closed  bool
}

func (c *combinedReadCloser) Read(p []byte) (int, error) {
	if c.closed {
		return 0, io.ErrClosedPipe
	}
	return c.r.Read(p)
}

func (c *combinedReadCloser) Close() error {
	if c.closed {
		return nil
	}
	c.closed = true
	if c.closeFn != nil {
		return c.closeFn()
	}
	if c.c != nil {
		return c.c.Close()
	}
	return nil
}

type errTrackerReader struct {
	r   io.Reader
	err error
}

func (t *errTrackerReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		t.err = err
	}
	return n, err
}

func isContextErr(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func classifyDecodeErr(err error, tracker *errTrackerReader) error {
	if err == nil {
		return nil
	}
	if isContextErr(err) {
		return err
	}
	if tracker != nil && tracker.err != nil {
		if isContextErr(tracker.err) {
			return tracker.err
		}
		if errors.Is(err, tracker.err) {
			return err
		}
		return tracker.err
	}
	return fmt.Errorf("%w: %w", ErrCorruptData, err)
}

type verifyingReadCloser struct {
	r           io.Reader
	closeFn     func() error
	srcTracker  *errTrackerReader
	hasher      hash.Hash
	expectedLen int64
	expectedSHA [sha256.Size]byte
	bytesRead   int64
	verified    bool
	verifyErr   error
	closed      bool
}

func newVerifyingReadCloser(r io.Reader, closeFn func() error, srcTracker *errTrackerReader, hasher hash.Hash, bytesRead, expectedLen int64, expectedSHA [sha256.Size]byte) *verifyingReadCloser {
	return &verifyingReadCloser{
		r:           r,
		closeFn:     closeFn,
		srcTracker:  srcTracker,
		hasher:      hasher,
		expectedLen: expectedLen,
		expectedSHA: expectedSHA,
		bytesRead:   bytesRead,
	}
}

func (v *verifyingReadCloser) Read(p []byte) (int, error) {
	if v.closed {
		return 0, io.ErrClosedPipe
	}
	if v.verifyErr != nil {
		return 0, v.verifyErr
	}
	n, err := v.r.Read(p)
	if n > 0 {
		_, _ = v.hasher.Write(p[:n])
		v.bytesRead += int64(n)
		if v.bytesRead > v.expectedLen {
			v.verifyErr = fmt.Errorf("%w: decoded stream exceeds expected size %d", ErrCorruptData, v.expectedLen)
			return 0, v.verifyErr
		}
	}
	if errors.Is(err, io.EOF) {
		if !v.verified {
			v.verified = true
			if v.bytesRead != v.expectedLen {
				v.verifyErr = fmt.Errorf("%w: decoded size mismatch: got %d, want %d", ErrCorruptData, v.bytesRead, v.expectedLen)
				return 0, v.verifyErr
			}
			gotSum := v.hasher.Sum(nil)
			if subtle.ConstantTimeCompare(gotSum, v.expectedSHA[:]) != 1 {
				v.verifyErr = fmt.Errorf("%w: sha256 mismatch on EOF", ErrCorruptData)
				return 0, v.verifyErr
			}
		}
		if v.verifyErr != nil {
			return 0, v.verifyErr
		}
		return n, io.EOF
	}
	if err != nil {
		if v.srcTracker != nil {
			v.verifyErr = classifyDecodeErr(err, v.srcTracker)
		} else {
			v.verifyErr = err
		}
		return n, v.verifyErr
	}
	return n, nil
}

func (v *verifyingReadCloser) Close() error {
	if v.closed {
		return nil
	}
	v.closed = true
	if v.closeFn != nil {
		return v.closeFn()
	}
	return nil
}

type exactLengthReadCloser struct {
	r           io.Reader
	closeFn     func() error
	expectedLen int64
	bytesRead   int64
	eofChecked  bool
	verifyErr   error
	closed      bool
}

func newExactLengthReadCloser(r io.Reader, closeFn func() error, expectedLen int64) *exactLengthReadCloser {
	return &exactLengthReadCloser{
		r:           r,
		closeFn:     closeFn,
		expectedLen: expectedLen,
	}
}

func (e *exactLengthReadCloser) Read(p []byte) (int, error) {
	if e.closed {
		return 0, io.ErrClosedPipe
	}
	if e.verifyErr != nil {
		return 0, e.verifyErr
	}
	if e.eofChecked {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}

	rem := e.expectedLen - e.bytesRead
	if rem == 0 {
		const maxEmptyReads = 100
		var probe [1]byte
		for range maxEmptyReads {
			m, err := e.r.Read(probe[:])
			if m > 0 {
				e.verifyErr = fmt.Errorf("%w: raw stream exceeds expected length %d", ErrCorruptData, e.expectedLen)
				return 0, e.verifyErr
			}
			if errors.Is(err, io.EOF) {
				e.eofChecked = true
				return 0, io.EOF
			}
			if err != nil {
				e.verifyErr = err
				return 0, e.verifyErr
			}
		}
		e.verifyErr = io.ErrNoProgress
		return 0, e.verifyErr
	}

	target := p
	if int64(len(target)) > rem {
		target = p[:rem]
	}
	n, err := e.r.Read(target)
	if n > 0 {
		e.bytesRead += int64(n)
	}
	if errors.Is(err, io.EOF) {
		if e.bytesRead != e.expectedLen {
			e.verifyErr = fmt.Errorf("%w: raw stream premature EOF: got %d, want %d", ErrCorruptData, e.bytesRead, e.expectedLen)
			return 0, e.verifyErr
		}
		e.eofChecked = true
		return n, io.EOF
	}
	if err != nil {
		e.verifyErr = err
		return n, e.verifyErr
	}
	return n, nil
}

func (e *exactLengthReadCloser) Close() error {
	if e.closed {
		return nil
	}
	e.closed = true
	if e.closeFn != nil {
		return e.closeFn()
	}
	return nil
}
