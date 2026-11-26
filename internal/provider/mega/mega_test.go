package mega

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gomega "github.com/t3rm1n4l/go-mega"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/providertest"
)

type testTransport struct {
	rt        http.RoundTripper
	returnNil bool
}

func (t *testTransport) HTTPClient(_ string, timeout time.Duration, _ *tls.Config) *http.Client {
	if t.returnNil {
		return nil
	}
	return &http.Client{
		Transport: t.rt,
		Timeout:   timeout,
	}
}

func (t *testTransport) DialContext(ctx context.Context, _, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

type mockNode struct {
	hash     string
	name     string
	ntype    int
	size     int64
	ts       time.Time
	parent   *mockNode
	children []*mockNode
	data     []byte
}

func (n *mockNode) GetHash() string         { return n.hash }
func (n *mockNode) GetName() string         { return n.name }
func (n *mockNode) GetSize() int64          { return n.size }
func (n *mockNode) GetTimeStamp() time.Time { return n.ts }
func (n *mockNode) GetType() int            { return n.ntype }

type chunkSpan struct {
	pos  int64
	size int
}

func splitMockChunks(total int64, chunkSize int) []chunkSpan {
	if total == 0 {
		return nil
	}
	var out []chunkSpan
	var pos int64
	for pos < total {
		rem := total - pos
		sz := chunkSize
		if int64(sz) > rem {
			sz = int(rem)
		}
		out = append(out, chunkSpan{pos: pos, size: sz})
		pos += int64(sz)
	}
	return out
}

type mockDownload struct {
	data         []byte
	spans        []chunkSpan
	failFinish   error
	failChunkIdx int
	failChunkErr error
}

func (d *mockDownload) Chunks() int { return len(d.spans) }

func (d *mockDownload) ChunkLocation(id int) (int64, int, error) {
	if id < 0 || id >= len(d.spans) {
		return 0, 0, gomega.EARGS
	}
	return d.spans[id].pos, d.spans[id].size, nil
}

func (d *mockDownload) DownloadChunk(id int) ([]byte, error) {
	if id < 0 || id >= len(d.spans) {
		return nil, gomega.EARGS
	}
	if d.failChunkErr != nil && id == d.failChunkIdx {
		return nil, d.failChunkErr
	}
	sp := d.spans[id]
	cp := make([]byte, sp.size)
	copy(cp, d.data[sp.pos:sp.pos+int64(sp.size)])
	return cp, nil
}

func (d *mockDownload) Finish() error {
	return d.failFinish
}

type mockUpload struct {
	client *mockMegaClient
	parent *mockNode
	name   string
	size   int64
	spans  []chunkSpan
	buf    []byte
}

func (u *mockUpload) Chunks() int { return len(u.spans) }

func (u *mockUpload) ChunkLocation(id int) (int64, int, error) {
	if id < 0 || id >= len(u.spans) {
		return 0, 0, gomega.EARGS
	}
	return u.spans[id].pos, u.spans[id].size, nil
}

func (u *mockUpload) UploadChunk(id int, chunk []byte) error {
	if id < 0 || id >= len(u.spans) {
		return gomega.EARGS
	}
	sp := u.spans[id]
	if len(chunk) != sp.size {
		return gomega.EARGS
	}
	copy(u.buf[sp.pos:sp.pos+int64(sp.size)], chunk)
	// Simulate go-mega in-place XOR mutation to ensure Provider doesn't rely on post-call chunk contents.
	for i := range chunk {
		chunk[i] ^= 0xAA
	}
	return nil
}

func (u *mockUpload) Finish() (megaNode, error) {
	u.client.mu.Lock()
	defer u.client.mu.Unlock()
	u.client.nextID++
	node := &mockNode{
		hash:   fmt.Sprintf("f-%d", u.client.nextID),
		name:   u.name,
		ntype:  gomega.FILE,
		size:   u.size,
		ts:     time.Now().UTC().Truncate(time.Second),
		parent: u.parent,
		data:   bytes.Clone(u.buf),
	}
	u.parent.children = append(u.parent.children, node)
	return node, nil
}

type mockMegaClient struct {
	mu           sync.Mutex
	root         *mockNode
	nextID       int
	chunkSize    int
	quotaTotal   uint64
	require2FA   string
	loginCalls   int
	mfaCalls     int
	lastEmail    string
	lastPassword string
	last2FA      string
	loginErr     error
	quotaErr     error
	failFinish   error
}

func newMockMegaClient() *mockMegaClient {
	return &mockMegaClient{
		root: &mockNode{
			hash:  "root-hash",
			name:  "Cloud Drive",
			ntype: gomega.ROOT,
			ts:    time.Now().UTC().Truncate(time.Second),
		},
		chunkSize:  16, // Small chunk size to exercise multi-chunk upload & range download in tests
		quotaTotal: 20 << 30,
	}
}

func (c *mockMegaClient) Login(email, password string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.loginCalls++
	c.lastEmail = email
	c.lastPassword = password
	if c.loginErr != nil {
		return c.loginErr
	}
	if c.require2FA != "" {
		return gomega.EMFAREQUIRED
	}
	return nil
}

func (c *mockMegaClient) MultiFactorLogin(email, password, twoFactorCode string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.mfaCalls++
	c.lastEmail = email
	c.lastPassword = password
	c.last2FA = twoFactorCode
	if c.loginErr != nil {
		return c.loginErr
	}
	if c.require2FA != "" && twoFactorCode != c.require2FA {
		return gomega.EACCESS
	}
	return nil
}

func (c *mockMegaClient) GetQuota() (gomega.QuotaResp, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.quotaErr != nil {
		return gomega.QuotaResp{}, c.quotaErr
	}
	var used uint64
	var walk func(n *mockNode)
	walk = func(n *mockNode) {
		for _, ch := range n.children {
			if ch.ntype == gomega.FILE {
				used += uint64(ch.size)
			} else {
				walk(ch)
			}
		}
	}
	walk(c.root)
	return gomega.QuotaResp{
		Mstrg: c.quotaTotal,
		Cstrg: used,
	}, nil
}

func (c *mockMegaClient) Root() megaNode {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.root == nil {
		return nil
	}
	return c.root
}

func (c *mockMegaClient) Children(node megaNode) ([]megaNode, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	mn, ok := node.(*mockNode)
	if !ok || mn == nil {
		return nil, gomega.EARGS
	}
	out := make([]megaNode, len(mn.children))
	for i, ch := range mn.children {
		out[i] = ch
	}
	return out, nil
}

func (c *mockMegaClient) CreateDir(name string, parent megaNode) (megaNode, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := parent.(*mockNode)
	if !ok || p == nil {
		return nil, gomega.EARGS
	}
	c.nextID++
	dir := &mockNode{
		hash:   fmt.Sprintf("d-%d", c.nextID),
		name:   name,
		ntype:  gomega.FOLDER,
		ts:     time.Now().UTC().Truncate(time.Second),
		parent: p,
	}
	p.children = append(p.children, dir)
	return dir, nil
}

func (c *mockMegaClient) NewDownload(src megaNode) (megaDownload, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	mn, ok := src.(*mockNode)
	if !ok || mn == nil {
		return nil, gomega.EARGS
	}
	return &mockDownload{
		data:       bytes.Clone(mn.data),
		spans:      splitMockChunks(int64(len(mn.data)), c.chunkSize),
		failFinish: c.failFinish,
	}, nil
}

func (c *mockMegaClient) NewUpload(parent megaNode, name string, fileSize int64) (megaUpload, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := parent.(*mockNode)
	if !ok || p == nil {
		return nil, gomega.EARGS
	}
	spans := splitMockChunks(fileSize, c.chunkSize)
	if len(spans) == 0 {
		// Mirror go-mega's 0-byte upload behavior (single 0-length chunk).
		spans = []chunkSpan{{pos: 0, size: 0}}
	}
	return &mockUpload{
		client: c,
		parent: p,
		name:   name,
		size:   fileSize,
		spans:  spans,
		buf:    make([]byte, fileSize),
	}, nil
}

func (c *mockMegaClient) Delete(node megaNode, _ bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	mn, ok := node.(*mockNode)
	if !ok || mn == nil {
		return gomega.EARGS
	}
	if mn.parent != nil {
		filtered := mn.parent.children[:0]
		for _, ch := range mn.parent.children {
			if ch.hash != mn.hash {
				filtered = append(filtered, ch)
			}
		}
		mn.parent.children = filtered
		mn.parent = nil
	}
	return nil
}

func (c *mockMegaClient) Move(src megaNode, parent megaNode) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, okS := src.(*mockNode)
	p, okP := parent.(*mockNode)
	if !okS || !okP || s == nil || p == nil {
		return gomega.EARGS
	}
	if s.parent != nil {
		filtered := s.parent.children[:0]
		for _, ch := range s.parent.children {
			if ch.hash != s.hash {
				filtered = append(filtered, ch)
			}
		}
		s.parent.children = filtered
	}
	s.parent = p
	p.children = append(p.children, s)
	return nil
}

func (c *mockMegaClient) Rename(src megaNode, name string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := src.(*mockNode)
	if !ok || s == nil {
		return gomega.EARGS
	}
	s.name = name
	return nil
}

func newTestMegaProvider(t *testing.T, extraCfg map[string]string, client megaClient) *Provider {
	t.Helper()
	cfgMap := map[string]string{
		"username": "user@example.com",
	}
	for k, v := range extraCfg {
		cfgMap[k] = v
	}
	p, err := newWithClient(
		provider.EndpointConfig{
			ID:     "mega-1",
			Name:   "MEGA Test",
			Kind:   domain.ProviderMega,
			Config: cfgMap,
		},
		domain.EndpointCredentials{Password: "s3cr3t-pass"},
		&testTransport{rt: &http.Transport{}},
		client,
	)
	if err != nil {
		t.Fatalf("newWithClient() error = %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func TestMegaContractSuite(t *testing.T) {
	mock := newMockMegaClient()
	p := newTestMegaProvider(t, nil, mock)
	providertest.RunContractSuite(t, p)

	if mock.loginCalls != 1 {
		t.Fatalf("loginCalls = %d; want 1 (cached session)", mock.loginCalls)
	}
}

func TestMegaMultiFactorLogin(t *testing.T) {
	ctx := context.Background()

	mock := newMockMegaClient()
	mock.require2FA = "123456"

	// Without 2FA code -> fails.
	pNo2FA := newTestMegaProvider(t, nil, mock)
	if err := pNo2FA.Ping(ctx); err == nil {
		t.Fatal("expected Ping without 2FA to fail")
	}

	// Wrong 2FA code -> fails and does not mark loggedIn.
	pWrong2FA := newTestMegaProvider(t, map[string]string{"two_factor_code": "000000"}, mock)
	if err := pWrong2FA.Ping(ctx); err == nil {
		t.Fatal("expected Ping with wrong 2FA to fail")
	}

	// Correct 2FA code -> succeeds via MultiFactorLogin.
	p2FA := newTestMegaProvider(t, map[string]string{"two_factor_code": "123456"}, mock)
	if err := p2FA.Ping(ctx); err != nil {
		t.Fatalf("Ping with valid 2FA error = %v", err)
	}
	if mock.last2FA != "123456" || mock.mfaCalls != 2 {
		t.Fatalf("unexpected MFA calls=%d last2FA=%q", mock.mfaCalls, mock.last2FA)
	}
}

func TestMegaQuota(t *testing.T) {
	ctx := context.Background()
	mock := newMockMegaClient()
	mock.quotaTotal = 5000
	p := newTestMegaProvider(t, nil, mock)

	payload := bytes.Repeat([]byte("A"), 1234)
	if _, err := p.Put(ctx, "file.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	q, err := p.Quota(ctx)
	if err != nil {
		t.Fatalf("Quota error = %v", err)
	}
	if q.TotalBytes != 5000 || q.UsedBytes != 1234 || q.FreeBytes != 3766 {
		t.Fatalf("Quota = %+v; want total=5000 used=1234 free=3766", q)
	}

	// Zero total capacity maps to -1 unknown.
	mock.quotaTotal = 0
	q2, err := p.Quota(ctx)
	if err != nil {
		t.Fatalf("Quota(unknown) error = %v", err)
	}
	if q2.TotalBytes != -1 || q2.FreeBytes != -1 {
		t.Fatalf("Quota(unknown) = %+v; want TotalBytes=-1 FreeBytes=-1", q2)
	}
}

func TestMegaDeleteNonEmptyDirRefused(t *testing.T) {
	ctx := context.Background()
	mock := newMockMegaClient()
	p := newTestMegaProvider(t, nil, mock)

	if _, err := p.Put(ctx, "dir/sub/a.txt", bytes.NewReader([]byte("hello")), 5, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	if err := p.Delete(ctx, "", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete(root) err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "dir", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete(non-empty dir, false) err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "dir", true); err != nil {
		t.Fatalf("Delete(non-empty dir, true) err = %v", err)
	}
	if _, err := p.Stat(ctx, "dir"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat after recursive delete = %v; want ErrNotFound", err)
	}

	// Empty directory delete with recursive=false succeeds.
	if err := p.MkdirAll(ctx, "empty"); err != nil {
		t.Fatalf("MkdirAll error = %v", err)
	}
	if err := p.Delete(ctx, "empty", false); err != nil {
		t.Fatalf("Delete(empty dir, false) error = %v", err)
	}
}

func TestMegaRangeReadMultiChunk(t *testing.T) {
	ctx := context.Background()
	mock := newMockMegaClient()
	mock.chunkSize = 17
	p := newTestMegaProvider(t, nil, mock)

	payload := make([]byte, 100)
	for i := range payload {
		payload[i] = byte(i)
	}
	if _, err := p.Put(ctx, "multi.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	for _, offset := range []int64{0, 1, 16, 17, 18, 50, 99, 100, 150} {
		rc, entry, err := p.Open(ctx, "multi.bin", offset)
		if err != nil {
			t.Fatalf("Open(offset=%d) error = %v", offset, err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("ReadAll(offset=%d) error = %v", offset, err)
		}
		if entry.Size != int64(len(payload)) {
			t.Fatalf("entry.Size = %d; want %d", entry.Size, len(payload))
		}
		want := []byte{}
		if offset < int64(len(payload)) {
			want = payload[offset:]
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("offset=%d: got len=%d want len=%d", offset, len(got), len(want))
		}
	}

	// Negative offset, root open, dir open, empty file open.
	if _, _, err := p.Open(ctx, "multi.bin", -1); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open(negative) err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := p.Open(ctx, "", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open(root) err = %v; want ErrInvalidInput", err)
	}
	if err := p.MkdirAll(ctx, "folder"); err != nil {
		t.Fatalf("MkdirAll error = %v", err)
	}
	if _, _, err := p.Open(ctx, "folder", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open(dir) err = %v; want ErrInvalidInput", err)
	}

	// Empty file round-trip.
	if _, err := p.Put(ctx, "zero.bin", bytes.NewReader(nil), 0, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put(empty) error = %v", err)
	}
	rc, st, err := p.Open(ctx, "zero.bin", 0)
	if err != nil {
		t.Fatalf("Open(empty) error = %v", err)
	}
	gotEmpty, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || len(gotEmpty) != 0 || st.Size != 0 {
		t.Fatalf("empty file read: len=%d size=%d err=%v", len(gotEmpty), st.Size, err)
	}
}

func TestMegaMovePutEdgeCasesAndRootPrefix(t *testing.T) {
	ctx := context.Background()
	mock := newMockMegaClient()
	p := newTestMegaProvider(t, map[string]string{"root_prefix": "backup/vault"}, mock)

	// Put with unknown size (-1) and verify SHA256.
	data := []byte("streaming payload without declared length")
	sum := sha256.Sum256(data)
	entry, err := p.Put(ctx, "a/file.txt", bytes.NewReader(data), -1, provider.PutOptions{
		Overwrite:      false,
		ExpectedSHA256: hex.EncodeToString(sum[:]),
	})
	if err != nil {
		t.Fatalf("Put(size=-1) error = %v", err)
	}
	if entry.Size != int64(len(data)) || entry.Hashes.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("Put entry mismatch: %+v", entry)
	}

	// Overwrite=false refuses existing file.
	if _, err := p.Put(ctx, "a/file.txt", bytes.NewReader([]byte("x")), 1, provider.PutOptions{Overwrite: false}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("Put(Overwrite=false) err = %v; want ErrAlreadyExists", err)
	}

	// ExpectedSHA256 mismatch aborts before overwriting existing file.
	if _, err := p.Put(ctx, "a/file.txt", bytes.NewReader([]byte("bad")), 3, provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: "0000000000000000000000000000000000000000000000000000000000000000",
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(bad sha256) err = %v; want ErrInvalidInput", err)
	}
	// Original content must remain intact.
	rc, _, err := p.Open(ctx, "a/file.txt", 0)
	if err != nil {
		t.Fatalf("Open after failed sha256 error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, data) {
		t.Fatalf("original file corrupted after failed put: got %q", got)
	}

	// Move + rename across directories.
	if err := p.Move(ctx, "a/file.txt", "b/renamed.txt"); err != nil {
		t.Fatalf("Move error = %v", err)
	}
	if _, err := p.Stat(ctx, "a/file.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("old path should not exist; err = %v", err)
	}
	if _, err := p.Stat(ctx, "b/renamed.txt"); err != nil {
		t.Fatalf("new path Stat error = %v", err)
	}

	// Same-path move is a no-op.
	if err := p.Move(ctx, "b/renamed.txt", "b/renamed.txt"); err != nil {
		t.Fatalf("Move same path error = %v", err)
	}

	// Move replacing an existing file.
	if _, err := p.Put(ctx, "b/other.txt", bytes.NewReader([]byte("other")), 5, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put other error = %v", err)
	}
	if err := p.Move(ctx, "b/renamed.txt", "b/other.txt"); err != nil {
		t.Fatalf("Move overwrite error = %v", err)
	}

	// List with MaxDepth and List on file.
	if err := p.MkdirAll(ctx, "d1/d2/d3"); err != nil {
		t.Fatalf("MkdirAll error = %v", err)
	}
	if err := p.MkdirAll(ctx, ""); err != nil {
		t.Fatalf("MkdirAll(root) error = %v", err)
	}
	shallow, err := p.List(ctx, "", provider.ListOptions{Recursive: true, MaxDepth: 1})
	if err != nil {
		t.Fatalf("List MaxDepth=1 error = %v", err)
	}
	for _, e := range shallow {
		if e.Path == "d1/d2" || e.Path == "d1/d2/d3" {
			t.Fatalf("MaxDepth=1 returned deep entry %q", e.Path)
		}
	}
	if _, err := p.List(ctx, "b/other.txt", provider.ListOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("List(file) err = %v; want ErrInvalidInput", err)
	}

	// Put / MkdirAll / Move / Delete / Stat edge cases.
	if _, err := p.Put(ctx, "", bytes.NewReader(nil), 0, provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(empty path) err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Put(ctx, "x.txt", nil, 0, provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(nil reader) err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Put(ctx, "d1", bytes.NewReader([]byte("x")), 1, provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(onto dir) err = %v; want ErrInvalidInput", err)
	}
	if err := p.MkdirAll(ctx, "b/other.txt/child"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("MkdirAll(through file) err = %v; want ErrInvalidInput", err)
	}
	if err := p.Move(ctx, "", "x"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Move(empty src) err = %v; want ErrInvalidInput", err)
	}
	if err := p.Move(ctx, "../bad", "x"); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Move(traversal src) err = %v; want ErrPathTraversal", err)
	}
	if err := p.Move(ctx, "b/other.txt", "../bad"); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Move(traversal dst) err = %v; want ErrPathTraversal", err)
	}
	if err := p.Move(ctx, "missing.txt", "b/y.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Move(missing) err = %v; want ErrNotFound", err)
	}
	if err := p.Move(ctx, "b/other.txt", "d1"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Move(onto dir) err = %v; want ErrInvalidInput", err)
	}
	if err := p.Move(ctx, "b/other.txt", "b/same-dir-rename.txt"); err != nil {
		t.Fatalf("Move(same-dir rename) err = %v", err)
	}
	if err := p.Delete(ctx, "missing.txt", false); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Delete(missing) err = %v; want ErrNotFound", err)
	}
	if err := p.Delete(ctx, "../bad", false); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Delete(traversal) err = %v; want ErrPathTraversal", err)
	}
}

func TestMegaRootStatReaderErrorsAndErrorMapping(t *testing.T) {
	ctx := context.Background()
	mock := newMockMegaClient()
	p := newTestMegaProvider(t, nil, mock)

	// Root Stat.
	rootEntry, err := p.Stat(ctx, "")
	if err != nil {
		t.Fatalf("Stat(root) error = %v", err)
	}
	if !rootEntry.IsDir || rootEntry.Path != "" || rootEntry.NativeID != "root-hash" {
		t.Fatalf("Stat(root) unexpected: %+v", rootEntry)
	}

	// Reader Close() followed by Read() returns io.ErrClosedPipe; Finish() MAC failure propagates.
	payload := bytes.Repeat([]byte("M"), 40)
	if _, err := p.Put(ctx, "mac.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}
	rc, _, err := p.Open(ctx, "mac.bin", 0)
	if err != nil {
		t.Fatalf("Open error = %v", err)
	}
	_ = rc.Close()
	buf := make([]byte, 4)
	if _, err := rc.Read(buf); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Read after Close err = %v; want io.ErrClosedPipe", err)
	}

	mock.failFinish = gomega.EMACMISMATCH
	rcMac, _, err := p.Open(ctx, "mac.bin", 0)
	if err != nil {
		t.Fatalf("Open(mac fail) error = %v", err)
	}
	_, readErr := io.ReadAll(rcMac)
	_ = rcMac.Close()
	if !errors.Is(readErr, gomega.EMACMISMATCH) {
		t.Fatalf("ReadAll(mac fail) err = %v; want EMACMISMATCH", readErr)
	}
	mock.failFinish = nil

	// Canceled context rejected before network/client calls.
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := p.Quota(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Quota(canceled) err = %v; want context.Canceled", err)
	}

	// Error mapping coverage.
	if mapMegaError("op", nil) != nil {
		t.Fatal("mapMegaError(nil) should return nil")
	}
	if !errors.Is(mapMegaError("op", gomega.EEXIST), domain.ErrAlreadyExists) {
		t.Fatal("EEXIST should map to ErrAlreadyExists")
	}
	if !errors.Is(mapMegaError("op", gomega.EARGS), domain.ErrInvalidInput) {
		t.Fatal("EARGS should map to ErrInvalidInput")
	}
	if isDirNode(nil) {
		t.Fatal("isDirNode(nil) should be false")
	}
}

func TestMegaConstructorAndAllowedHosts(t *testing.T) {
	tr := &testTransport{rt: &http.Transport{}}
	validCreds := domain.EndpointCredentials{Password: "secret"}
	validCfg := provider.EndpointConfig{
		ID:     "mega-id",
		Kind:   domain.ProviderMega,
		Config: map[string]string{"username": "user@example.com"},
	}

	// Missing transport, nil client, missing username, missing password, bad api_url, bad root_prefix.
	if _, err := New(validCfg, validCreds, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("New(nil transport) err = %v; want ErrInvalidInput", err)
	}
	if _, err := New(validCfg, validCreds, &testTransport{returnNil: true}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("New(nil client) err = %v; want ErrInvalidInput", err)
	}
	if _, err := New(provider.EndpointConfig{ID: "x", Config: map[string]string{}}, validCreds, tr); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("New(no username) err = %v; want ErrInvalidInput", err)
	}
	if _, err := New(validCfg, domain.EndpointCredentials{}, tr); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("New(no password) err = %v; want ErrInvalidInput", err)
	}
	badURLCfg := provider.EndpointConfig{ID: "x", Config: map[string]string{"username": "u@e.com", "api_url": "ftp://bad"}}
	if _, err := New(badURLCfg, validCreds, tr); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("New(bad api_url) err = %v; want ErrInvalidInput", err)
	}
	badRootCfg := provider.EndpointConfig{ID: "x", Config: map[string]string{"username": "u@e.com", "root_prefix": "../evil"}}
	if _, err := New(badRootCfg, validCreds, tr); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("New(bad root_prefix) err = %v; want ErrPathTraversal", err)
	}

	// Default AllowedHosts.
	p, err := New(validCfg, validCreds, tr)
	if err != nil {
		t.Fatalf("New(valid) error = %v", err)
	}
	defer p.Close()
	if p.ID() != "mega-id" || p.Kind() != domain.ProviderMega {
		t.Fatalf("ID/Kind mismatch: %q %q", p.ID(), p.Kind())
	}
	caps := p.Capabilities()
	if !caps.SupportsQuota || !caps.SupportsServerMove || !caps.SupportsRangeRead {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}
	wantHosts := []string{
		"g.api.mega.co.nz:443",
		"*.mega.co.nz:443",
		"*.mega.nz:443",
		"*.userstorage.mega.co.nz:443",
	}
	if !reflect.DeepEqual(p.AllowedHosts(), wantHosts) {
		t.Fatalf("AllowedHosts() = %v; want %v", p.AllowedHosts(), wantHosts)
	}

	// Custom api_url AllowedHosts (explicit port + default HTTP port 80 + default HTTPS port 443).
	customCases := []struct {
		rawURL string
		want   []string
	}{
		{"https://mega-proxy.internal:8443", []string{"mega-proxy.internal:8443"}},
		{"http://mega-proxy.local", []string{"mega-proxy.local:80"}},
		{"https://mega-proxy.example.com", []string{"mega-proxy.example.com:443"}},
	}
	for _, tc := range customCases {
		pCustom, err := New(
			provider.EndpointConfig{
				ID:     "mega-custom",
				Kind:   domain.ProviderMega,
				Config: map[string]string{"username": "user@example.com", "api_url": tc.rawURL},
			},
			validCreds,
			tr,
		)
		if err != nil {
			t.Fatalf("New(%s) error = %v", tc.rawURL, err)
		}
		if !reflect.DeepEqual(pCustom.AllowedHosts(), tc.want) {
			t.Fatalf("AllowedHosts(%s) = %v; want %v", tc.rawURL, pCustom.AllowedHosts(), tc.want)
		}
		_ = pCustom.Close()
	}
}

func TestMegaRealClientUsesNetTransport(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		// MEGA error code -9 (ENOENT): causes go-mega to return immediately with zero retries.
		_, _ = w.Write([]byte("[-9]"))
	}))
	defer srv.Close()

	p, err := New(
		provider.EndpointConfig{
			ID:   "mega-net",
			Kind: domain.ProviderMega,
			Config: map[string]string{
				"username": "user@example.com",
				"api_url":  srv.URL,
			},
		},
		domain.EndpointCredentials{Password: "pass"},
		&testTransport{rt: srv.Client().Transport},
	)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer p.Close()

	err = p.Ping(context.Background())
	if !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Ping via real go-mega client err = %v; want ErrNotFound", err)
	}
	if hits.Load() == 0 {
		t.Fatal("expected real go-mega client to hit httptest.Server via NetTransport")
	}

	// Verify realMegaClient MultiFactorLogin, GetQuota, and defensive argument checks.
	rc := newRealMegaClient(srv.Client(), srv.URL, false)
	if err := rc.MultiFactorLogin("user@example.com", "pass", "654321"); !errors.Is(err, gomega.ENOENT) {
		t.Fatalf("MultiFactorLogin = %v; want ENOENT", err)
	}
	if _, err := rc.GetQuota(); !errors.Is(err, gomega.ENOENT) {
		t.Fatalf("GetQuota = %v; want ENOENT", err)
	}
	if rc.Root() != nil {
		t.Fatal("expected nil Root before login")
	}
	if _, err := rc.Children(nil); !errors.Is(err, gomega.EARGS) {
		t.Fatalf("Children(nil) = %v; want EARGS", err)
	}
	if _, err := rc.CreateDir("x", nil); !errors.Is(err, gomega.EARGS) {
		t.Fatalf("CreateDir(nil) = %v; want EARGS", err)
	}
	if _, err := rc.NewDownload(nil); !errors.Is(err, gomega.EARGS) {
		t.Fatalf("NewDownload(nil) = %v; want EARGS", err)
	}
	if _, err := rc.NewUpload(nil, "a", 0); !errors.Is(err, gomega.EARGS) {
		t.Fatalf("NewUpload(nil) = %v; want EARGS", err)
	}
	if err := rc.Delete(nil, true); !errors.Is(err, gomega.EARGS) {
		t.Fatalf("Delete(nil) = %v; want EARGS", err)
	}
	if err := rc.Move(nil, nil); !errors.Is(err, gomega.EARGS) {
		t.Fatalf("Move(nil) = %v; want EARGS", err)
	}
	if err := rc.Rename(nil, "b"); !errors.Is(err, gomega.EARGS) {
		t.Fatalf("Rename(nil) = %v; want EARGS", err)
	}
}

// --- Audit Regression Tests ---

type blockingRoundTripper struct {
	started chan struct{}
	calls   atomic.Int32
}

func (b *blockingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if b.calls.Add(1) == 1 && b.started != nil {
		close(b.started)
	}
	<-req.Context().Done()
	return nil, &url.Error{Op: req.Method, URL: req.URL.String(), Err: req.Context().Err()}
}

func TestMegaCloseCancelsInFlightAndBlocksTransport(t *testing.T) {
	started := make(chan struct{})
	brt := &blockingRoundTripper{started: started}

	raw, err := New(
		provider.EndpointConfig{
			ID:     "mega-close-rt",
			Kind:   domain.ProviderMega,
			Config: map[string]string{"username": "user@example.com"},
		},
		domain.EndpointCredentials{Password: "pw"},
		&testTransport{rt: brt},
	)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	p := raw.(*Provider)

	// Simulate go-mega's pollEvents issuing a long-poll request with no caller deadline and &sid=.
	reqDone := make(chan error, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodPost, "https://g.api.mega.co.nz/sc?sn=abc&sid=TOP_SECRET_SID", nil)
		resp, doErr := p.httpClient.Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		reqDone <- doErr
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight request did not reach transport")
	}

	if err := p.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	select {
	case err := <-reqDone:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("in-flight request err after Close() = %v; want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight request hung after Provider.Close()")
	}

	// Subsequent request must fail immediately with net.ErrClosed without touching underlying transport.
	callsBefore := brt.calls.Load()
	req2, _ := http.NewRequest(http.MethodPost, "https://g.api.mega.co.nz/sc?sn=abc&sid=TOP_SECRET_SID", nil)
	_, err2 := p.httpClient.Do(req2)
	if !errors.Is(err2, net.ErrClosed) {
		t.Fatalf("post-Close request err = %v; want net.ErrClosed", err2)
	}
	if brt.calls.Load() != callsBefore {
		t.Fatalf("underlying transport invoked after Close(): calls %d -> %d", callsBefore, brt.calls.Load())
	}

	// Bounded request deadline applies when req.Context() has no deadline.
	rtShort := newClosableRoundTripper(&blockingRoundTripper{}, 40*time.Millisecond)
	defer rtShort.Close()
	req3, _ := http.NewRequest(http.MethodGet, "https://g.api.mega.co.nz/cs?id=1&sid=SECRET_TIMEOUT_SID", nil)
	_, err3 := rtShort.RoundTrip(req3)
	if !errors.Is(err3, context.DeadlineExceeded) {
		t.Fatalf("bounded timeout err = %v; want context.DeadlineExceeded", err3)
	}
	if strings.Contains(err3.Error(), "SECRET_TIMEOUT_SID") || strings.Contains(err3.Error(), "sid=") {
		t.Fatalf("transport error leaked sid: %v", err3)
	}
}

func TestMegaSanitizeURLErrorStripsSID(t *testing.T) {
	urlErr := &url.Error{
		Op:  "Post",
		URL: "https://g.api.mega.co.nz/cs?id=42&sid=SUPER_SECRET_SESSION_TOKEN",
		Err: context.DeadlineExceeded,
	}
	mapped := mapMegaError("quota", urlErr)
	if strings.Contains(mapped.Error(), "SUPER_SECRET_SESSION_TOKEN") || strings.Contains(mapped.Error(), "sid=") {
		t.Fatalf("mapMegaError leaked sid in *url.Error: %v", mapped)
	}
	if !errors.Is(mapped, context.DeadlineExceeded) {
		t.Fatalf("mapMegaError did not preserve wrapped DeadlineExceeded: %v", mapped)
	}

	plainErr := errors.New(`request failed: Post "https://g.api.mega.co.nz/sc?sn=1&sid=INLINE_SECRET_SID": EOF`)
	mappedPlain := mapMegaError("poll", plainErr)
	if strings.Contains(mappedPlain.Error(), "INLINE_SECRET_SID") || strings.Contains(mappedPlain.Error(), "sid=") {
		t.Fatalf("mapMegaError leaked inline sid: %v", mappedPlain)
	}
}

func TestMegaPutOversizedAbortAndConcurrentMkdir(t *testing.T) {
	ctx := context.Background()
	mock := newMockMegaClient()
	p := newTestMegaProvider(t, nil, mock)

	// Declared size=5, reader supplies 12 bytes -> must abort BEFORE up.Finish().
	_, err := p.Put(ctx, "oversized.bin", bytes.NewReader([]byte("0123456789ab")), 5, provider.PutOptions{Overwrite: true})
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(oversized) err = %v; want ErrInvalidInput", err)
	}
	if _, stErr := p.Stat(ctx, "oversized.bin"); !errors.Is(stErr, domain.ErrNotFound) {
		t.Fatalf("oversized upload must not commit file; Stat err = %v", stErr)
	}

	// Declared size=0, reader supplies 1 byte -> must abort BEFORE up.Finish().
	_, err = p.Put(ctx, "oversized-zero.bin", bytes.NewReader([]byte("x")), 0, provider.PutOptions{Overwrite: true})
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(oversized zero) err = %v; want ErrInvalidInput", err)
	}
	if _, stErr := p.Stat(ctx, "oversized-zero.bin"); !errors.Is(stErr, domain.ErrNotFound) {
		t.Fatalf("oversized zero upload must not commit file; Stat err = %v", stErr)
	}

	// Concurrent MkdirAll on the same path must not create duplicate folders.
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- p.MkdirAll(ctx, "shared/nested/dir")
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatalf("concurrent MkdirAll error = %v", e)
		}
	}
	children, _ := mock.Children(mock.Root())
	sharedCount := 0
	for _, ch := range children {
		if ch.GetName() == "shared" {
			sharedCount++
		}
	}
	if sharedCount != 1 {
		t.Fatalf("expected 1 'shared' folder after concurrent MkdirAll, got %d", sharedCount)
	}
}

func TestMegaListRejectsHostileNamesAndCycles(t *testing.T) {
	ctx := context.Background()
	mock := newMockMegaClient()
	p := newTestMegaProvider(t, nil, mock)

	if err := p.MkdirAll(ctx, "safe"); err != nil {
		t.Fatalf("MkdirAll error = %v", err)
	}
	if _, err := p.Put(ctx, "safe/ok.txt", bytes.NewReader([]byte("ok")), 2, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	// Inject hostile child names and a directory cycle directly into mock tree.
	mock.mu.Lock()
	var safeDir *mockNode
	for _, ch := range mock.root.children {
		if ch.name == "safe" {
			safeDir = ch
		}
	}
	safeDir.children = append(safeDir.children,
		&mockNode{hash: "bad-1", name: "nested/slash.txt", ntype: gomega.FILE, size: 1},
		&mockNode{hash: "bad-2", name: `back\slash.txt`, ntype: gomega.FILE, size: 1},
		&mockNode{hash: "bad-3", name: "..", ntype: gomega.FOLDER},
		&mockNode{hash: "bad-4", name: ".", ntype: gomega.FOLDER},
		&mockNode{hash: "bad-5", name: "CON.txt", ntype: gomega.FILE, size: 1},
		safeDir, // Self-cycle with same hash!
	)
	mock.mu.Unlock()

	entries, err := p.List(ctx, "", provider.ListOptions{Recursive: true, MaxDepth: -1})
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	for _, e := range entries {
		if e.Path != "safe" && e.Path != "safe/ok.txt" && e.Path != "safe/safe" {
			t.Fatalf("unexpected/hostile entry returned from List: %+v", e)
		}
		if strings.Contains(e.Path, "..") || strings.Contains(e.Path, `\`) || strings.Contains(e.Path, "CON") {
			t.Fatalf("hostile entry leaked from List: %+v", e)
		}
	}
}
