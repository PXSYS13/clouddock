package providertest

import (
	"bytes"
	"context"
	"crypto/md5" // #nosec G501 -- in-memory test provider mock ETag checksum alongside SHA-256
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"path"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
)

type memNode struct {
	entry domain.Entry
	data  []byte
}

// MemoryProvider is a thread-safe in-memory StorageProvider with fault injection and counters.
type MemoryProvider struct {
	mu       sync.RWMutex
	id       string
	kind     domain.ProviderKind
	nodes    map[string]*memNode
	quotaCap int64

	OpenCalls   atomic.Int64
	PutCalls    atomic.Int64
	DeleteCalls atomic.Int64

	FailOnPut     func(relPath string) error
	FailOnOpen    func(relPath string) error
	FailOnDelete  func(relPath string) error
	CorruptOnRead bool
}

func NewMemoryProvider(id string, kind domain.ProviderKind) *MemoryProvider {
	if kind == "" {
		kind = domain.ProviderLocal
	}
	return &MemoryProvider{
		id:       id,
		kind:     kind,
		nodes:    make(map[string]*memNode),
		quotaCap: 10 << 30, // 10 GiB default
	}
}

func (m *MemoryProvider) SetQuotaCap(bytes int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.quotaCap = bytes
}

func (m *MemoryProvider) ID() string                 { return m.id }
func (m *MemoryProvider) Kind() domain.ProviderKind  { return m.kind }
func (m *MemoryProvider) AllowedHosts() []string     { return nil }
func (m *MemoryProvider) Ping(context.Context) error { return nil }
func (m *MemoryProvider) Close() error               { return nil }

func (m *MemoryProvider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsQuota:      true,
		SupportsServerMove: true,
		SupportsRangeRead:  true,
		SupportsSetModTime: true,
		ModTimeGranularity: time.Millisecond,
		CaseSensitive:      true,
		NativeHashes:       []domain.HashAlgo{domain.HashSHA256, domain.HashMD5},
		ChunkSize:          4 << 20,
	}
}

func (m *MemoryProvider) Quota(context.Context) (domain.Quota, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var used int64
	for _, n := range m.nodes {
		if !n.entry.IsDir {
			used += n.entry.Size
		}
	}
	free := m.quotaCap - used
	if free < 0 {
		free = 0
	}
	return domain.Quota{
		TotalBytes: m.quotaCap,
		UsedBytes:  used,
		FreeBytes:  free,
		UpdatedAt:  time.Now().UTC(),
	}, nil
}

func (m *MemoryProvider) Stat(_ context.Context, relPath string) (domain.Entry, error) {
	p, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	if p == "" {
		return domain.Entry{Path: "", Name: "", IsDir: true, ModTime: time.Now().UTC()}, nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	n, ok := m.nodes[p]
	if !ok {
		return domain.Entry{}, domain.ErrNotFound
	}
	return n.entry, nil
}

func (m *MemoryProvider) List(_ context.Context, dirPath string, opts provider.ListOptions) ([]domain.Entry, error) {
	p, err := provider.ValidateRelPath(dirPath)
	if err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if p != "" {
		n, ok := m.nodes[p]
		if !ok {
			return nil, domain.ErrNotFound
		}
		if !n.entry.IsDir {
			return nil, domain.ErrInvalidInput
		}
	}
	prefix := ""
	if p != "" {
		prefix = p + "/"
	}
	out := make([]domain.Entry, 0)
	for k, n := range m.nodes {
		if prefix != "" && !strings.HasPrefix(k, prefix) {
			continue
		}
		rest := strings.TrimPrefix(k, prefix)
		if rest == "" {
			continue
		}
		depth := strings.Count(rest, "/") + 1
		if !opts.Recursive && depth > 1 {
			continue
		}
		if opts.Recursive && opts.MaxDepth > 0 && depth > opts.MaxDepth {
			continue
		}
		out = append(out, n.entry)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func (m *MemoryProvider) Open(_ context.Context, relPath string, offset int64) (io.ReadCloser, domain.Entry, error) {
	m.OpenCalls.Add(1)
	p, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if m.FailOnOpen != nil {
		if err := m.FailOnOpen(p); err != nil {
			return nil, domain.Entry{}, err
		}
	}
	m.mu.RLock()
	n, ok := m.nodes[p]
	if !ok || n.entry.IsDir {
		m.mu.RUnlock()
		return nil, domain.Entry{}, domain.ErrNotFound
	}
	cp := bytes.Clone(n.data)
	entry := n.entry
	corrupt := m.CorruptOnRead
	m.mu.RUnlock()

	if corrupt && len(cp) > 0 {
		cp[0] ^= 0xFF
	}
	if offset > int64(len(cp)) {
		offset = int64(len(cp))
	}
	if offset < 0 {
		offset = 0
	}
	return io.NopCloser(bytes.NewReader(cp[offset:])), entry, nil
}

func (m *MemoryProvider) Put(_ context.Context, relPath string, r io.Reader, _ int64, opts provider.PutOptions) (domain.Entry, error) {
	m.PutCalls.Add(1)
	p, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	if p == "" {
		return domain.Entry{}, domain.ErrInvalidInput
	}
	if m.FailOnPut != nil {
		if err := m.FailOnPut(p); err != nil {
			return domain.Entry{}, err
		}
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return domain.Entry{}, err
	}
	sum256 := sha256.Sum256(data)
	sumMD5 := md5.Sum(data) // #nosec G401 -- in-memory test provider mock ETag checksum alongside SHA-256
	modTime := opts.ModTime.UTC()
	if modTime.IsZero() {
		modTime = time.Now().UTC()
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureParentsLocked(p)
	if existing, ok := m.nodes[p]; ok && !opts.Overwrite && !existing.entry.IsDir {
		return domain.Entry{}, domain.ErrAlreadyExists
	}
	entry := domain.Entry{
		Path:    p,
		Name:    path.Base(p),
		IsDir:   false,
		Size:    int64(len(data)),
		ModTime: modTime,
		ETag:    hex.EncodeToString(sumMD5[:]),
		Hashes: domain.FileHashes{
			SHA256:     hex.EncodeToString(sum256[:]),
			MD5:        hex.EncodeToString(sumMD5[:]),
			NativeAlgo: domain.HashSHA256,
			NativeHash: hex.EncodeToString(sum256[:]),
		},
	}
	m.nodes[p] = &memNode{entry: entry, data: data}
	return entry, nil
}

func (m *MemoryProvider) MkdirAll(_ context.Context, dirPath string) error {
	p, err := provider.ValidateRelPath(dirPath)
	if err != nil {
		return err
	}
	if p == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureParentsLocked(p)
	if _, ok := m.nodes[p]; !ok {
		m.nodes[p] = &memNode{
			entry: domain.Entry{
				Path:    p,
				Name:    path.Base(p),
				IsDir:   true,
				ModTime: time.Now().UTC(),
			},
		}
	}
	return nil
}

func (m *MemoryProvider) ensureParentsLocked(relPath string) {
	parts := strings.Split(relPath, "/")
	for i := 1; i < len(parts); i++ {
		dir := strings.Join(parts[:i], "/")
		if _, ok := m.nodes[dir]; !ok {
			m.nodes[dir] = &memNode{
				entry: domain.Entry{
					Path:    dir,
					Name:    parts[i-1],
					IsDir:   true,
					ModTime: time.Now().UTC(),
				},
			}
		}
	}
}

func (m *MemoryProvider) Delete(_ context.Context, relPath string, recursive bool) error {
	m.DeleteCalls.Add(1)
	p, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return err
	}
	if m.FailOnDelete != nil {
		if err := m.FailOnDelete(p); err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nodes[p]
	if !ok {
		return domain.ErrNotFound
	}
	if n.entry.IsDir {
		prefix := p + "/"
		for k := range m.nodes {
			if strings.HasPrefix(k, prefix) {
				if !recursive {
					return errors.New("directory not empty")
				}
				delete(m.nodes, k)
			}
		}
	}
	delete(m.nodes, p)
	return nil
}

func (m *MemoryProvider) Move(_ context.Context, srcPath, dstPath string) error {
	src, err := provider.ValidateRelPath(srcPath)
	if err != nil {
		return err
	}
	dst, err := provider.ValidateRelPath(dstPath)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nodes[src]
	if !ok {
		return domain.ErrNotFound
	}
	m.ensureParentsLocked(dst)
	cp := *n
	cp.entry.Path = dst
	cp.entry.Name = path.Base(dst)
	m.nodes[dst] = &cp
	delete(m.nodes, src)
	return nil
}
