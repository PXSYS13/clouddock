package crypt

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
)

const (
	// RFC 9106 Section 4 recommended Argon2id parameters for constrained memory environments.
	argonTime    uint32 = 3
	argonMemory  uint32 = 64 * 1024 // 64 MiB
	argonThreads uint8  = 4
	masterKeyLen uint32 = 32

	hkdfDataInfo    = "clouddock/crypt/data/v1"
	hkdfNameInfo    = "clouddock/crypt/name/v1"
	defaultSaltText = "clouddock/crypt/default-salt/v1"
	userSaltPrefix  = "clouddock/crypt/salt/v1:"
)

var _ provider.StorageProvider = (*Provider)(nil)

// Config configures the Zero-Knowledge E2EE container wrapper.
type Config struct {
	Passphrase         string
	Salt               string
	FilenameEncryption string // "standard" (default) or "off"
	RootPrefix         string
}

// BaseResolver resolves a base endpoint ID into its underlying StorageProvider.
type BaseResolver func(ctx context.Context, endpointID string) (provider.StorageProvider, error)

type kdfParams struct {
	time    uint32
	memory  uint32
	threads uint8
}

var productionKDF = kdfParams{
	time:    argonTime,
	memory:  argonMemory,
	threads: argonThreads,
}

// Provider wraps any StorageProvider with transparent client-side AES-256-GCM encryption
// (64 KiB authenticated chunks + deterministic encrypted filenames).
type Provider struct {
	id         string
	base       provider.StorageProvider
	rootPrefix string
	nameMode   string

	mu          sync.RWMutex
	closed      bool
	dataRootKey []byte
	nameKey     []byte
	names       *nameCipher
}

// Wrap creates a Zero-Knowledge E2EE StorageProvider over any base StorageProvider
// using RFC 9106 Argon2id (time=3, memory=64MiB, threads=4) and HKDF-SHA256 key separation.
func Wrap(id string, base provider.StorageProvider, cfg Config) (*Provider, error) {
	return wrapWithKDF(id, base, cfg, productionKDF)
}

func wrapWithKDF(id string, base provider.StorageProvider, cfg Config, kdf kdfParams) (*Provider, error) {
	if base == nil {
		return nil, fmt.Errorf("%w: base storage provider is required", domain.ErrInvalidInput)
	}
	if cfg.Passphrase == "" {
		return nil, fmt.Errorf("%w: passphrase is required", domain.ErrInvalidInput)
	}

	rootPrefix, err := provider.ValidateRelPath(cfg.RootPrefix)
	if err != nil {
		return nil, fmt.Errorf("crypt: invalid root_prefix: %w", err)
	}

	nameMode := strings.TrimSpace(cfg.FilenameEncryption)
	if nameMode == "" {
		nameMode = FilenameEncryptionStandard
	}
	if nameMode != FilenameEncryptionStandard && nameMode != FilenameEncryptionOff {
		return nil, fmt.Errorf("%w: invalid filename_encryption %q", domain.ErrInvalidInput, nameMode)
	}

	saltBytes := deriveSaltBytes(cfg.Salt)
	masterKey := argon2.IDKey([]byte(cfg.Passphrase), saltBytes, kdf.time, kdf.memory, kdf.threads, masterKeyLen)
	defer clear(masterKey)

	dataRootKey, err := hkdf.Key(sha256.New, masterKey, nil, hkdfDataInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("crypt: derive data root key: %w", err)
	}
	nameKey, err := hkdf.Key(sha256.New, masterKey, nil, hkdfNameInfo, 32)
	if err != nil {
		clear(dataRootKey)
		return nil, fmt.Errorf("crypt: derive name key: %w", err)
	}

	nc, err := newNameCipher(nameMode, nameKey)
	if err != nil {
		clear(dataRootKey)
		clear(nameKey)
		return nil, err
	}

	return &Provider{
		id:          id,
		base:        base,
		rootPrefix:  rootPrefix,
		nameMode:    nameMode,
		dataRootKey: dataRootKey,
		nameKey:     nameKey,
		names:       nc,
	}, nil
}

// NewStandaloneFactory builds a provider.Factory suitable for registration in provider.Registry.
// It resolves config["base_endpoint_id"] via resolve and wraps it with creds.Passphrase.
func NewStandaloneFactory(resolve BaseResolver) provider.Factory {
	return func(cfg provider.EndpointConfig, creds domain.EndpointCredentials, _ provider.NetTransport) (provider.StorageProvider, error) {
		if resolve == nil {
			return nil, fmt.Errorf("%w: crypt base resolver is required", domain.ErrInvalidInput)
		}
		baseID := strings.TrimSpace(cfg.Config["base_endpoint_id"])
		if baseID == "" {
			return nil, fmt.Errorf("%w: config.base_endpoint_id is required", domain.ErrInvalidInput)
		}
		base, err := resolve(context.Background(), baseID)
		if err != nil {
			return nil, fmt.Errorf("crypt: resolve base endpoint %q: %w", baseID, err)
		}
		rootPrefix := cfg.Config["root_prefix"]
		if rootPrefix == "" {
			rootPrefix = cfg.RootPath
		}
		wrapped, err := Wrap(cfg.ID, base, Config{
			Passphrase:         creds.Passphrase,
			Salt:               cfg.Config["salt"],
			FilenameEncryption: cfg.Config["filename_encryption"],
			RootPrefix:         rootPrefix,
		})
		if err != nil {
			_ = base.Close()
			return nil, err
		}
		return wrapped, nil
	}
}

func deriveSaltBytes(userSalt string) []byte {
	if userSalt == "" {
		return []byte(defaultSaltText)
	}
	sum := sha256.Sum256([]byte(userSaltPrefix + userSalt))
	return sum[:]
}

func (p *Provider) ID() string                { return p.id }
func (p *Provider) Kind() domain.ProviderKind { return domain.ProviderCrypt }

func (p *Provider) Capabilities() provider.Capabilities {
	baseCaps := p.base.Capabilities()
	caseSensitive := baseCaps.CaseSensitive
	if p.nameMode == FilenameEncryptionStandard {
		caseSensitive = true
	}
	return provider.Capabilities{
		SupportsQuota:      baseCaps.SupportsQuota,
		SupportsServerMove: baseCaps.SupportsServerMove,
		SupportsRangeRead:  true,
		SupportsSetModTime: baseCaps.SupportsSetModTime,
		SupportsVolumes:    false,
		ModTimeGranularity: baseCaps.ModTimeGranularity,
		CaseSensitive:      caseSensitive,
		NativeHashes:       nil,
		ChunkSize:          ChunkPlainSize,
	}
}

func (p *Provider) AllowedHosts() []string {
	return p.base.AllowedHosts()
}

func (p *Provider) Ping(ctx context.Context) error {
	return p.base.Ping(ctx)
}

func (p *Provider) Quota(ctx context.Context) (domain.Quota, error) {
	return p.base.Quota(ctx)
}

func (p *Provider) Close() error {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		clear(p.dataRootKey)
		clear(p.nameKey)
		if p.names != nil {
			p.names.zeroize()
		}
	}
	p.mu.Unlock()
	return p.base.Close()
}

func (p *Provider) snapshotDataKey() ([]byte, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.closed {
		return nil, fmt.Errorf("%w: crypt provider is closed", domain.ErrInvalidInput)
	}
	cp := make([]byte, len(p.dataRootKey))
	copy(cp, p.dataRootKey)
	return cp, nil
}

func (p *Provider) encryptToBasePath(relPath string) (rel, basePath string, err error) {
	rel, err = provider.ValidateRelPath(relPath)
	if err != nil {
		return "", "", err
	}
	p.mu.RLock()
	if p.closed {
		p.mu.RUnlock()
		return "", "", fmt.Errorf("%w: crypt provider is closed", domain.ErrInvalidInput)
	}
	encRel, err := p.names.EncryptRelPath(rel)
	p.mu.RUnlock()
	if err != nil {
		return "", "", err
	}
	return rel, joinRoot(p.rootPrefix, encRel), nil
}

func (p *Provider) decryptFromBasePath(basePath string) (string, error) {
	p.mu.RLock()
	if p.closed {
		p.mu.RUnlock()
		return "", fmt.Errorf("%w: crypt provider is closed", domain.ErrInvalidInput)
	}
	trimmed := strings.TrimPrefix(basePath, "/")
	trimmed = strings.TrimSuffix(trimmed, "/")
	if p.rootPrefix != "" {
		if trimmed == p.rootPrefix {
			p.mu.RUnlock()
			return "", nil
		}
		prefix := p.rootPrefix + "/"
		if !strings.HasPrefix(trimmed, prefix) {
			p.mu.RUnlock()
			return "", fmt.Errorf("%w: base path %q outside root_prefix", ErrInvalidName, basePath)
		}
		trimmed = strings.TrimPrefix(trimmed, prefix)
	}
	plainRel, err := p.names.DecryptRelPath(trimmed)
	p.mu.RUnlock()
	if err != nil {
		return "", err
	}
	validated, err := provider.ValidateRelPath(plainRel)
	if err != nil {
		return "", err
	}
	return validated, nil
}

func (p *Provider) Stat(ctx context.Context, relPath string) (domain.Entry, error) {
	rel, basePath, err := p.encryptToBasePath(relPath)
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
	st, err := p.base.Stat(ctx, basePath)
	if err != nil {
		return domain.Entry{}, err
	}
	return toPlainEntry(rel, st)
}

func (p *Provider) List(ctx context.Context, dirPath string, opts provider.ListOptions) ([]domain.Entry, error) {
	_, baseDirPath, err := p.encryptToBasePath(dirPath)
	if err != nil {
		return nil, err
	}
	rawEntries, err := p.base.List(ctx, baseDirPath, opts)
	if err != nil {
		return nil, err
	}

	out := make([]domain.Entry, 0, len(rawEntries))
	for _, raw := range rawEntries {
		plainRel, decErr := p.decryptFromBasePath(raw.Path)
		if decErr != nil {
			if errors.Is(decErr, ErrInvalidName) {
				// Cleanly skip foreign/unencrypted entries in the underlying storage.
				continue
			}
			return nil, decErr
		}
		if plainRel == "" {
			continue
		}
		entry, convErr := toPlainEntry(plainRel, raw)
		if convErr != nil {
			if p.nameMode == FilenameEncryptionStandard {
				return nil, fmt.Errorf("crypt list %q: %w", plainRel, convErr)
			}
			// In filename_encryption="off" mode, skip foreign files whose sizes cannot belong to a valid CDCRYPT1 container.
			continue
		}
		out = append(out, entry)
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func (p *Provider) Open(ctx context.Context, relPath string, offset int64) (io.ReadCloser, domain.Entry, error) {
	rel, basePath, err := p.encryptToBasePath(relPath)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if rel == "" {
		return nil, domain.Entry{}, fmt.Errorf("%w: cannot open root directory", domain.ErrInvalidInput)
	}
	if offset < 0 {
		return nil, domain.Entry{}, fmt.Errorf("%w: negative offset %d", domain.ErrInvalidInput, offset)
	}

	dataKey, err := p.snapshotDataKey()
	if err != nil {
		return nil, domain.Entry{}, err
	}
	defer clear(dataKey)

	baseStat, err := p.base.Stat(ctx, basePath)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if baseStat.IsDir {
		return nil, domain.Entry{}, fmt.Errorf("crypt open %q: %w: is a directory", rel, domain.ErrInvalidInput)
	}
	entry, err := toPlainEntry(rel, baseStat)
	if err != nil {
		return nil, domain.Entry{}, err
	}

	if offset > 0 && offset >= entry.Size {
		return io.NopCloser(bytes.NewReader(nil)), entry, nil
	}

	chunkIdx := uint64(offset / ChunkPlainSize)
	intraOffset := offset % ChunkPlainSize

	var dec *decryptReader
	if chunkIdx == 0 {
		rc, _, openErr := p.base.Open(ctx, basePath, 0)
		if openErr != nil {
			return nil, domain.Entry{}, openErr
		}
		dec, err = newDecryptReader(rc, dataKey)
		if err != nil {
			return nil, domain.Entry{}, err
		}
	} else {
		// Read the 36-byte header first, then seek directly to the encrypted target chunk.
		hdrRC, _, openErr := p.base.Open(ctx, basePath, 0)
		if openErr != nil {
			return nil, domain.Entry{}, openErr
		}
		hdr, hdrErr := readHeader(hdrRC)
		_ = hdrRC.Close()
		if hdrErr != nil {
			return nil, domain.Entry{}, hdrErr
		}

		const maxChunkIdx = uint64((math.MaxInt64 - HeaderSize) / ChunkEncSize)
		if chunkIdx > maxChunkIdx {
			return nil, domain.Entry{}, fmt.Errorf("%w: offset exceeds maximum encrypted file size", domain.ErrInvalidInput)
		}
		// #nosec G115 -- chunkIdx explicitly bounded by maxChunkIdx above.
		encOffset := int64(HeaderSize) + int64(chunkIdx)*int64(ChunkEncSize)
		bodyRC, _, bodyErr := p.base.Open(ctx, basePath, encOffset)
		if bodyErr != nil {
			return nil, domain.Entry{}, bodyErr
		}
		dec, err = newDecryptReaderFromHeader(bodyRC, dataKey, hdr, chunkIdx)
		if err != nil {
			return nil, domain.Entry{}, err
		}
	}

	if intraOffset > 0 {
		if _, skipErr := io.CopyN(io.Discard, dec, intraOffset); skipErr != nil && !errors.Is(skipErr, io.EOF) {
			_ = dec.Close()
			return nil, domain.Entry{}, skipErr
		}
	}
	return dec, entry, nil
}

func (p *Provider) Put(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
	rel, basePath, err := p.encryptToBasePath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	if rel == "" {
		return domain.Entry{}, fmt.Errorf("%w: empty target path", domain.ErrInvalidInput)
	}
	if r == nil {
		return domain.Entry{}, fmt.Errorf("%w: nil reader", domain.ErrInvalidInput)
	}

	dataKey, err := p.snapshotDataKey()
	if err != nil {
		return domain.Entry{}, err
	}
	defer clear(dataKey)

	encReader, err := newEncryptReader(r, dataKey, opts.ExpectedSHA256)
	if err != nil {
		return domain.Entry{}, err
	}
	defer encReader.zeroize()

	encSize := int64(-1)
	if size >= 0 {
		encSize = EncryptedSize(size)
	}

	baseOpts := provider.PutOptions{
		ModTime:     opts.ModTime,
		ContentType: "application/octet-stream",
		Overwrite:   opts.Overwrite,
	}
	baseEntry, err := p.base.Put(ctx, basePath, encReader, encSize, baseOpts)
	if err != nil {
		return domain.Entry{}, err
	}

	cleanupPut := func(putErr error) error {
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		if delErr := p.base.Delete(cleanCtx, basePath, false); delErr != nil && !errors.Is(delErr, domain.ErrNotFound) {
			return errors.Join(putErr, fmt.Errorf("crypt put %q cleanup failed: %w", rel, delErr))
		}
		return putErr
	}

	if !encReader.done || len(encReader.outBuf) != 0 || (size >= 0 && encReader.plainBytes != size) {
		putErr := fmt.Errorf("%w: crypt put %q incomplete or size-mismatched stream (done=%t, buffered=%d, plainBytes=%d, declaredSize=%d)",
			domain.ErrInvalidInput, rel, encReader.done, len(encReader.outBuf), encReader.plainBytes, size)
		return domain.Entry{}, cleanupPut(putErr)
	}

	plainSHA := encReader.plainSHA256()
	if opts.ExpectedSHA256 != "" && !strings.EqualFold(strings.TrimSpace(opts.ExpectedSHA256), plainSHA) {
		putErr := fmt.Errorf("%w: crypt put %q sha256 mismatch: got %s, expected %s",
			domain.ErrInvalidInput, rel, plainSHA, opts.ExpectedSHA256)
		return domain.Entry{}, cleanupPut(putErr)
	}

	return domain.Entry{
		Path:     rel,
		Name:     path.Base(rel),
		IsDir:    false,
		Size:     encReader.plainBytes,
		ModTime:  baseEntry.ModTime,
		NativeID: baseEntry.NativeID,
		ETag:     baseEntry.ETag,
		Hashes: domain.FileHashes{
			SHA256:     plainSHA,
			NativeAlgo: domain.HashSHA256,
			NativeHash: plainSHA,
		},
	}, nil
}

func (p *Provider) MkdirAll(ctx context.Context, dirPath string) error {
	_, basePath, err := p.encryptToBasePath(dirPath)
	if err != nil {
		return err
	}
	if basePath == "" {
		return nil
	}
	return p.base.MkdirAll(ctx, basePath)
}

func (p *Provider) Delete(ctx context.Context, relPath string, recursive bool) error {
	rel, basePath, err := p.encryptToBasePath(relPath)
	if err != nil {
		return err
	}
	if rel == "" {
		return fmt.Errorf("%w: cannot delete root directory", domain.ErrInvalidInput)
	}

	if !recursive {
		st, stErr := p.base.Stat(ctx, basePath)
		if stErr != nil {
			return stErr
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

	return p.base.Delete(ctx, basePath, recursive)
}

func (p *Provider) Move(ctx context.Context, srcPath, dstPath string) error {
	srcRel, baseSrc, err := p.encryptToBasePath(srcPath)
	if err != nil {
		return err
	}
	dstRel, baseDst, err := p.encryptToBasePath(dstPath)
	if err != nil {
		return err
	}
	if srcRel == "" || dstRel == "" {
		return fmt.Errorf("%w: source and destination paths must be non-empty", domain.ErrInvalidInput)
	}
	return p.base.Move(ctx, baseSrc, baseDst)
}

func toPlainEntry(plainRel string, raw domain.Entry) (domain.Entry, error) {
	if raw.IsDir {
		return domain.Entry{
			Path:     plainRel,
			Name:     path.Base(plainRel),
			IsDir:    true,
			Size:     0,
			ModTime:  raw.ModTime,
			NativeID: raw.NativeID,
			ETag:     raw.ETag,
		}, nil
	}
	plainSize, err := DecryptedSize(raw.Size)
	if err != nil {
		return domain.Entry{}, err
	}
	return domain.Entry{
		Path:     plainRel,
		Name:     path.Base(plainRel),
		IsDir:    false,
		Size:     plainSize,
		ModTime:  raw.ModTime,
		NativeID: raw.NativeID,
		ETag:     raw.ETag,
	}, nil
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
