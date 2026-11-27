package union

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/providertest"
)

type customUpstream struct {
	*providertest.MemoryProvider
	hosts         []string
	capsOverride  *provider.Capabilities
	pingErr       error
	quotaOverride func(ctx context.Context) (domain.Quota, error)
	mkdirErr      error
	mkdirCalls    atomic.Int32
	putOverride   func(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error)
	closeErr      error
	closeCalls    atomic.Int32
}

func newCustomUpstream(id string) *customUpstream {
	return &customUpstream{
		MemoryProvider: providertest.NewMemoryProvider(id, domain.ProviderS3),
	}
}

func (c *customUpstream) AllowedHosts() []string { return c.hosts }

func (c *customUpstream) Capabilities() provider.Capabilities {
	if c.capsOverride != nil {
		return *c.capsOverride
	}
	return c.MemoryProvider.Capabilities()
}

func (c *customUpstream) Ping(ctx context.Context) error {
	if c.pingErr != nil {
		return c.pingErr
	}
	return c.MemoryProvider.Ping(ctx)
}

func (c *customUpstream) Quota(ctx context.Context) (domain.Quota, error) {
	if c.quotaOverride != nil {
		return c.quotaOverride(ctx)
	}
	return c.MemoryProvider.Quota(ctx)
}

func (c *customUpstream) MkdirAll(ctx context.Context, dirPath string) error {
	c.mkdirCalls.Add(1)
	if c.mkdirErr != nil {
		return c.mkdirErr
	}
	return c.MemoryProvider.MkdirAll(ctx, dirPath)
}

func (c *customUpstream) Put(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
	if c.putOverride != nil {
		return c.putOverride(ctx, relPath, r, size, opts)
	}
	return c.MemoryProvider.Put(ctx, relPath, r, size, opts)
}

func (c *customUpstream) Close() error {
	c.closeCalls.Add(1)
	if c.closeErr != nil {
		return c.closeErr
	}
	return c.MemoryProvider.Close()
}

func TestUnionContractSuite_AllPolicies(t *testing.T) {
	policies := []string{PolicyMFS, PolicyFirst, PolicyRoundRobin, PolicyAll}
	for _, policy := range policies {
		t.Run(policy, func(t *testing.T) {
			u1 := providertest.NewMemoryProvider("mem-1", domain.ProviderLocal)
			u2 := providertest.NewMemoryProvider("mem-2", domain.ProviderS3)
			u3 := providertest.NewMemoryProvider("mem-3", domain.ProviderWebDAV)
			u1.SetQuotaCap(100 << 20)
			u2.SetQuotaCap(300 << 20)
			u3.SetQuotaCap(200 << 20)

			p, err := Wrap("union-"+policy, []provider.StorageProvider{u1, u2, u3}, Config{
				CreatePolicy: policy,
			})
			if err != nil {
				t.Fatalf("Wrap(%s) error = %v", policy, err)
			}
			defer p.Close()

			providertest.RunContractSuite(t, p)
		})
	}
}

func TestUnionContractSuite_WithRootPrefix(t *testing.T) {
	u1 := providertest.NewMemoryProvider("mem-1", domain.ProviderLocal)
	u2 := providertest.NewMemoryProvider("mem-2", domain.ProviderLocal)
	p, err := Wrap("union-prefix", []provider.StorageProvider{u1, u2}, Config{
		CreatePolicy: PolicyRoundRobin,
		RootPrefix:   "pool/v1",
	})
	if err != nil {
		t.Fatalf("Wrap error = %v", err)
	}
	defer p.Close()

	providertest.RunContractSuite(t, p)
}

func TestUnionWrapValidation(t *testing.T) {
	u1 := providertest.NewMemoryProvider("mem-1", domain.ProviderLocal)

	if _, err := Wrap("u", nil, Config{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Wrap(empty) err = %v; want ErrInvalidInput", err)
	}
	if _, err := Wrap("u", []provider.StorageProvider{u1, nil}, Config{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Wrap(nil upstream) err = %v; want ErrInvalidInput", err)
	}
	if _, err := Wrap("u", []provider.StorageProvider{u1}, Config{CreatePolicy: "bogus"}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Wrap(bad policy) err = %v; want ErrInvalidInput", err)
	}
	if _, err := Wrap("u", []provider.StorageProvider{u1}, Config{RootPrefix: "../escape"}); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Wrap(bad root_prefix) err = %v; want ErrPathTraversal", err)
	}

	// Default policy is MFS when omitted.
	p, err := Wrap("u-default", []provider.StorageProvider{u1}, Config{})
	if err != nil {
		t.Fatalf("Wrap(default) error = %v", err)
	}
	defer p.Close()
	if p.ID() != "u-default" || p.Kind() != domain.ProviderUnion || p.policy != PolicyMFS {
		t.Fatalf("unexpected defaults: id=%q kind=%q policy=%q", p.ID(), p.Kind(), p.policy)
	}
}

func TestUnionMFSRoutingAndFallback(t *testing.T) {
	ctx := context.Background()

	t.Run("RoutesToMostFreeSpace", func(t *testing.T) {
		uSmall := providertest.NewMemoryProvider("small", domain.ProviderS3)
		uLarge := providertest.NewMemoryProvider("large", domain.ProviderS3)
		uSmall.SetQuotaCap(100 << 20) // 100 MiB
		uLarge.SetQuotaCap(500 << 20) // 500 MiB

		p, err := Wrap("union-mfs", []provider.StorageProvider{uSmall, uLarge}, Config{CreatePolicy: PolicyMFS})
		if err != nil {
			t.Fatalf("Wrap error = %v", err)
		}
		defer p.Close()

		data := []byte("routed by mfs")
		if _, err := p.Put(ctx, "reports/q1.txt", bytes.NewReader(data), int64(len(data)), provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put error = %v", err)
		}

		if _, err := uLarge.Stat(ctx, "reports/q1.txt"); err != nil {
			t.Fatalf("expected file on uLarge (500 MiB), got err = %v", err)
		}
		if _, err := uSmall.Stat(ctx, "reports/q1.txt"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("expected file absent on uSmall (100 MiB), got err = %v", err)
		}
	})

	t.Run("FallbackToFirstWhenNoFiniteQuota", func(t *testing.T) {
		u1 := newCustomUpstream("u1")
		u2 := newCustomUpstream("u2")
		unlimited := func(context.Context) (domain.Quota, error) {
			return domain.Quota{TotalBytes: -1, UsedBytes: 10, FreeBytes: -1}, nil
		}
		u1.quotaOverride = unlimited
		u2.quotaOverride = func(context.Context) (domain.Quota, error) {
			return domain.Quota{}, domain.ErrUnsupported
		}

		p, err := Wrap("union-mfs-fallback", []provider.StorageProvider{u1, u2}, Config{CreatePolicy: PolicyMFS})
		if err != nil {
			t.Fatalf("Wrap error = %v", err)
		}
		defer p.Close()

		if _, err := p.Put(ctx, "fallback.txt", strings.NewReader("ok"), 2, provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put error = %v", err)
		}
		if _, err := u1.Stat(ctx, "fallback.txt"); err != nil {
			t.Fatalf("expected fallback file on u1, err = %v", err)
		}
		if _, err := u2.Stat(ctx, "fallback.txt"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("expected file absent on u2, err = %v", err)
		}
	})
}

func TestUnionPolicyAllReplicationAndSpool(t *testing.T) {
	ctx := context.Background()
	u1 := providertest.NewMemoryProvider("u1", domain.ProviderLocal)
	u2 := providertest.NewMemoryProvider("u2", domain.ProviderS3)
	u3 := providertest.NewMemoryProvider("u3", domain.ProviderWebDAV)

	p, err := Wrap("union-all", []provider.StorageProvider{u1, u2, u3}, Config{CreatePolicy: PolicyAll})
	if err != nil {
		t.Fatalf("Wrap error = %v", err)
	}
	defer p.Close()

	// Small file (in-memory spool <= 2 MiB)
	small := []byte("replicated across all three clouds")
	smallSum := sha256.Sum256(small)
	ent, err := p.Put(ctx, "sync/small.txt", bytes.NewReader(small), int64(len(small)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: hex.EncodeToString(smallSum[:]),
	})
	if err != nil {
		t.Fatalf("Put small error = %v", err)
	}
	if ent.Hashes.SHA256 != hex.EncodeToString(smallSum[:]) {
		t.Fatalf("unexpected SHA256: %+v", ent.Hashes)
	}
	for _, u := range []*providertest.MemoryProvider{u1, u2, u3} {
		rc, _, err := u.Open(ctx, "sync/small.txt", 0)
		if err != nil {
			t.Fatalf("upstream %s missing replicated file: %v", u.ID(), err)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if !bytes.Equal(got, small) {
			t.Fatalf("upstream %s content mismatch", u.ID())
		}
	}

	// Bad ExpectedSHA256 MUST fail up front without writing to ANY upstream.
	before1, before2, before3 := u1.PutCalls.Load(), u2.PutCalls.Load(), u3.PutCalls.Load()
	_, err = p.Put(ctx, "sync/corrupt.txt", bytes.NewReader(small), int64(len(small)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: strings.Repeat("0", 64),
	})
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(bad sha256) err = %v; want ErrInvalidInput", err)
	}
	if u1.PutCalls.Load() != before1 || u2.PutCalls.Load() != before2 || u3.PutCalls.Load() != before3 {
		t.Fatal("expected zero upstream Put calls when ExpectedSHA256 fails up front")
	}

	// Large payload (> 2 MiB) triggers 0600 temp-file spooling and still replicates identically to all upstreams.
	large := make([]byte, spoolMemoryLimit+64*1024)
	if _, err := rand.Read(large); err != nil {
		t.Fatalf("rand.Read error = %v", err)
	}
	largeSum := sha256.Sum256(large)
	if _, err := p.Put(ctx, "sync/large.bin", bytes.NewReader(large), int64(len(large)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: hex.EncodeToString(largeSum[:]),
	}); err != nil {
		t.Fatalf("Put large error = %v", err)
	}
	for _, u := range []*providertest.MemoryProvider{u1, u2, u3} {
		rc, st, err := u.Open(ctx, "sync/large.bin", 0)
		if err != nil {
			t.Fatalf("upstream %s missing large file: %v", u.ID(), err)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if st.Size != int64(len(large)) || !bytes.Equal(got, large) {
			t.Fatalf("upstream %s large file mismatch (size=%d)", u.ID(), st.Size)
		}
	}
}

func TestUnionRoundRobinDistribution(t *testing.T) {
	ctx := context.Background()
	u1 := providertest.NewMemoryProvider("rr-1", domain.ProviderLocal)
	u2 := providertest.NewMemoryProvider("rr-2", domain.ProviderLocal)
	u3 := providertest.NewMemoryProvider("rr-3", domain.ProviderLocal)

	p, err := Wrap("union-rr", []provider.StorageProvider{u1, u2, u3}, Config{CreatePolicy: PolicyRoundRobin})
	if err != nil {
		t.Fatalf("Wrap error = %v", err)
	}
	defer p.Close()

	for i := 0; i < 9; i++ {
		name := fmt.Sprintf("item-%02d.txt", i)
		if _, err := p.Put(ctx, name, strings.NewReader("payload"), 7, provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put(%s) error = %v", name, err)
		}
	}

	for _, u := range []*providertest.MemoryProvider{u1, u2, u3} {
		entries, err := u.List(ctx, "", provider.ListOptions{Recursive: false})
		if err != nil {
			t.Fatalf("List(%s) error = %v", u.ID(), err)
		}
		if len(entries) != 3 {
			t.Fatalf("upstream %s got %d files; want 3", u.ID(), len(entries))
		}
	}
}

func TestUnionMergedListQuotaAndConflictPriority(t *testing.T) {
	ctx := context.Background()
	u1 := newCustomUpstream("u1")
	u2 := newCustomUpstream("u2")
	u3 := newCustomUpstream("u3")
	u1.SetQuotaCap(100 << 20)
	u2.SetQuotaCap(250 << 20)
	u3.quotaOverride = func(context.Context) (domain.Quota, error) {
		return domain.Quota{TotalBytes: -1, UsedBytes: 999, FreeBytes: -1}, nil
	}

	// Pre-populate distinct and conflicting files across upstreams.
	_, _ = u1.Put(ctx, "shared/conflict.txt", strings.NewReader("from-u1"), 7, provider.PutOptions{Overwrite: true})
	_, _ = u2.Put(ctx, "shared/conflict.txt", strings.NewReader("from-u2-shadow"), 14, provider.PutOptions{Overwrite: true})
	_, _ = u2.Put(ctx, "shared/only-u2.txt", strings.NewReader("u2"), 2, provider.PutOptions{Overwrite: true})
	_, _ = u2.Put(ctx, "only-u2-dir/sub/deep.txt", strings.NewReader("deep"), 4, provider.PutOptions{Overwrite: true})

	p, err := Wrap("union-merged", []provider.StorageProvider{u1, u2, u3}, Config{CreatePolicy: PolicyFirst})
	if err != nil {
		t.Fatalf("Wrap error = %v", err)
	}
	defer p.Close()

	// Merged Quota sums finite quotas (u1 + u2) and includes unlimited u3's UsedBytes.
	q, err := p.Quota(ctx)
	if err != nil {
		t.Fatalf("Quota error = %v", err)
	}
	wantTotal := int64(350 << 20)
	wantFiniteUsed := int64(7 + 14 + 2 + 4)
	wantUsed := wantFiniteUsed + 999
	wantFree := wantTotal - wantFiniteUsed
	if q.TotalBytes != wantTotal || q.UsedBytes != wantUsed || q.FreeBytes != wantFree {
		t.Fatalf("merged Quota = %+v; want total=%d used=%d free=%d", q, wantTotal, wantUsed, wantFree)
	}

	// First upstream wins on Stat, Open, and List conflict.
	st, err := p.Stat(ctx, "shared/conflict.txt")
	if err != nil || st.Size != 7 {
		t.Fatalf("Stat conflict = %+v, err=%v; want size 7 from u1", st, err)
	}
	rc, _, err := p.Open(ctx, "shared/conflict.txt", 0)
	if err != nil {
		t.Fatalf("Open conflict error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "from-u1" {
		t.Fatalf("Open conflict = %q; want from-u1", got)
	}

	// Listing subdir that only exists on u2 succeeds (skips u1/u3 ErrNotFound).
	subEntries, err := p.List(ctx, "only-u2-dir", provider.ListOptions{Recursive: true, MaxDepth: -1})
	if err != nil {
		t.Fatalf("List(only-u2-dir) error = %v", err)
	}
	if len(subEntries) != 2 || subEntries[0].Path != "only-u2-dir/sub" || subEntries[1].Path != "only-u2-dir/sub/deep.txt" {
		t.Fatalf("unexpected only-u2-dir entries: %+v", subEntries)
	}

	// Listing non-root dir missing on ALL upstreams returns ErrNotFound.
	if _, err := p.List(ctx, "does-not-exist", provider.ListOptions{Recursive: false}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("List(missing) err = %v; want ErrNotFound", err)
	}

	// Merged recursive List deduplicates shared directory and conflict, sorted by Path.
	allEntries, err := p.List(ctx, "", provider.ListOptions{Recursive: true, MaxDepth: 0})
	if err != nil {
		t.Fatalf("List(root, recursive) error = %v", err)
	}
	wantPaths := []string{
		"only-u2-dir",
		"only-u2-dir/sub",
		"only-u2-dir/sub/deep.txt",
		"shared",
		"shared/conflict.txt",
		"shared/only-u2.txt",
	}
	if len(allEntries) != len(wantPaths) {
		t.Fatalf("got %d entries (%+v); want %d", len(allEntries), allEntries, len(wantPaths))
	}
	for i, want := range wantPaths {
		if allEntries[i].Path != want {
			t.Fatalf("entry[%d].Path = %q; want %q", i, allEntries[i].Path, want)
		}
		if want == "shared/conflict.txt" && allEntries[i].Size != 7 {
			t.Fatalf("conflict entry size = %d; want 7 (u1 wins)", allEntries[i].Size)
		}
	}

	// MaxDepth = 1 limits depth even when Recursive = true.
	depth1, err := p.List(ctx, "", provider.ListOptions{Recursive: true, MaxDepth: 1})
	if err != nil {
		t.Fatalf("List(MaxDepth=1) error = %v", err)
	}
	if len(depth1) != 2 || depth1[0].Path != "only-u2-dir" || depth1[1].Path != "shared" {
		t.Fatalf("List(MaxDepth=1) = %+v; want [only-u2-dir, shared]", depth1)
	}

	// Quota when NONE report finite quota returns TotalBytes = -1.
	pInf, err := Wrap("union-inf", []provider.StorageProvider{u3}, Config{})
	if err != nil {
		t.Fatalf("Wrap error = %v", err)
	}
	defer pInf.Close()
	qInf, err := pInf.Quota(ctx)
	if err != nil {
		t.Fatalf("Quota(inf) error = %v", err)
	}
	if qInf.TotalBytes != -1 || qInf.FreeBytes != -1 || qInf.UsedBytes < 0 {
		t.Fatalf("Quota(inf) = %+v; want TotalBytes=-1 FreeBytes=-1 UsedBytes>=0", qInf)
	}
}

func TestUnionOverwriteUpdatesOwningCloudAndNoOverwriteCheck(t *testing.T) {
	ctx := context.Background()
	u1 := providertest.NewMemoryProvider("u1", domain.ProviderS3)
	u2 := providertest.NewMemoryProvider("u2", domain.ProviderS3)
	u1.SetQuotaCap(500 << 20) // u1 has MORE free space!
	u2.SetQuotaCap(100 << 20)

	// File originally lives ONLY on u2.
	if _, err := u2.Put(ctx, "docs/owned.txt", strings.NewReader("v1-on-u2"), 8, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("seed u2 error = %v", err)
	}

	p, err := Wrap("union-ow", []provider.StorageProvider{u1, u2}, Config{CreatePolicy: PolicyMFS})
	if err != nil {
		t.Fatalf("Wrap error = %v", err)
	}
	defer p.Close()

	// Overwrite=false MUST fail with ErrAlreadyExists even though file is only on u2.
	if _, err := p.Put(ctx, "docs/owned.txt", strings.NewReader("dup"), 3, provider.PutOptions{Overwrite: false}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("Put(Overwrite=false) err = %v; want ErrAlreadyExists", err)
	}

	// Overwrite=true MUST update u2 (the existing owner), NOT create a shadow copy on u1!
	if _, err := p.Put(ctx, "docs/owned.txt", strings.NewReader("v2-updated"), 10, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put(Overwrite=true) error = %v", err)
	}
	if _, err := u1.Stat(ctx, "docs/owned.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected NO shadow copy on u1; got err = %v", err)
	}
	rc, _, err := p.Open(ctx, "docs/owned.txt", 0)
	if err != nil {
		t.Fatalf("Open error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "v2-updated" {
		t.Fatalf("content = %q; want v2-updated", got)
	}
}

func TestUnionDeleteAndMoveAcrossUpstreams(t *testing.T) {
	ctx := context.Background()
	u1 := providertest.NewMemoryProvider("u1", domain.ProviderLocal)
	u2 := providertest.NewMemoryProvider("u2", domain.ProviderLocal)

	p, err := Wrap("union-del", []provider.StorageProvider{u1, u2}, Config{CreatePolicy: PolicyAll})
	if err != nil {
		t.Fatalf("Wrap error = %v", err)
	}
	defer p.Close()

	// Root delete rejected with ErrInvalidInput.
	if err := p.Delete(ctx, "", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete(root) err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "missing.txt", false); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Delete(missing) err = %v; want ErrNotFound", err)
	}

	// Create empty dir on u1, non-empty dir on u2.
	if err := u1.MkdirAll(ctx, "merged-dir"); err != nil {
		t.Fatalf("u1.MkdirAll error = %v", err)
	}
	if _, err := u2.Put(ctx, "merged-dir/child.txt", strings.NewReader("x"), 1, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("u2.Put error = %v", err)
	}

	// Non-recursive delete of non-empty merged dir MUST fail with ErrInvalidInput and preserve both upstreams.
	if err := p.Delete(ctx, "merged-dir", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete(non-empty merged dir, false) err = %v; want ErrInvalidInput", err)
	}
	if _, err := u1.Stat(ctx, "merged-dir"); err != nil {
		t.Fatalf("expected merged-dir still present on u1 after rejected non-recursive delete: %v", err)
	}

	// Recursive delete removes from ALL upstreams.
	if err := p.Delete(ctx, "merged-dir", true); err != nil {
		t.Fatalf("Delete(recursive=true) error = %v", err)
	}
	for _, u := range []*providertest.MemoryProvider{u1, u2} {
		if _, err := u.Stat(ctx, "merged-dir"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("expected merged-dir gone from %s; err = %v", u.ID(), err)
		}
	}

	// Put replicated file (exists on both u1 and u2), Move it, then Delete it from both.
	if _, err := p.Put(ctx, "src/file.txt", strings.NewReader("hello"), 5, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}
	if err := p.Move(ctx, "src/file.txt", "dst/nested/moved.txt"); err != nil {
		t.Fatalf("Move error = %v", err)
	}
	for _, u := range []*providertest.MemoryProvider{u1, u2} {
		if _, err := u.Stat(ctx, "src/file.txt"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("expected src gone from %s; err = %v", u.ID(), err)
		}
		if _, err := u.Stat(ctx, "dst/nested/moved.txt"); err != nil {
			t.Fatalf("expected dst present on %s; err = %v", u.ID(), err)
		}
	}
	if err := p.Delete(ctx, "dst/nested/moved.txt", false); err != nil {
		t.Fatalf("Delete replicated file error = %v", err)
	}
	for _, u := range []*providertest.MemoryProvider{u1, u2} {
		if _, err := u.Stat(ctx, "dst/nested/moved.txt"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("expected deleted file gone from %s; err = %v", u.ID(), err)
		}
	}

	// Move error cases.
	if err := p.Move(ctx, "", "a.txt"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Move(empty src) err = %v; want ErrInvalidInput", err)
	}
	if err := p.Move(ctx, "nope.txt", "b.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Move(missing) err = %v; want ErrNotFound", err)
	}
}

func TestUnionMetadataPingMkdirOpenErrorsAndClose(t *testing.T) {
	ctx := context.Background()
	u1 := newCustomUpstream("u1")
	u2 := newCustomUpstream("u2")
	u1.hosts = []string{"s3.example.com", "cdn.example.com"}
	u2.hosts = []string{"cdn.example.com", "webdav.example.com", ""}
	u1.capsOverride = &provider.Capabilities{
		SupportsQuota:      true,
		SupportsRangeRead:  true,
		SupportsServerMove: true,
		SupportsSetModTime: true,
		CaseSensitive:      true,
		ModTimeGranularity: time.Millisecond,
		NativeHashes:       []domain.HashAlgo{domain.HashSHA256},
		ChunkSize:          8 << 20,
	}
	u2.capsOverride = &provider.Capabilities{
		SupportsQuota:      false,
		SupportsRangeRead:  false,
		SupportsServerMove: true,
		SupportsSetModTime: false,
		CaseSensitive:      false,
		ModTimeGranularity: time.Second,
		NativeHashes:       []domain.HashAlgo{domain.HashMD5},
		ChunkSize:          4 << 20,
	}

	p, err := Wrap("union-meta", []provider.StorageProvider{u1, u2}, Config{CreatePolicy: PolicyFirst})
	if err != nil {
		t.Fatalf("Wrap error = %v", err)
	}

	hosts := p.AllowedHosts()
	if len(hosts) != 3 || hosts[0] != "s3.example.com" || hosts[1] != "cdn.example.com" || hosts[2] != "webdav.example.com" {
		t.Fatalf("AllowedHosts() = %v; want deduplicated 3 hosts", hosts)
	}

	caps := p.Capabilities()
	if !caps.SupportsQuota || caps.SupportsRangeRead || !caps.SupportsServerMove || caps.SupportsSetModTime || caps.CaseSensitive {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}
	if caps.NativeHashes != nil || caps.ModTimeGranularity != time.Second || caps.ChunkSize != 4<<20 {
		t.Fatalf("unexpected caps details: %+v", caps)
	}

	// Open error guards.
	if _, _, err := p.Open(ctx, "a.txt", -1); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open(negative offset) err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := p.Open(ctx, "", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open(root) err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := p.Open(ctx, "missing.txt", 0); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Open(missing) err = %v; want ErrNotFound", err)
	}

	// Ping joins errors from failing upstreams.
	pingBoom := errors.New("u2 offline")
	u2.pingErr = pingBoom
	if err := p.Ping(ctx); !errors.Is(err, pingBoom) {
		t.Fatalf("Ping err = %v; want wrapped %v", err, pingBoom)
	}

	// MkdirAll ignores ErrUnsupported when another upstream succeeds, but surfaces real errors.
	u2.mkdirErr = domain.ErrUnsupported
	if err := p.MkdirAll(ctx, "newdir"); err != nil {
		t.Fatalf("MkdirAll with ErrUnsupported upstream err = %v; want nil", err)
	}
	u2Readonly := errors.New("u2 readonly")
	u2.mkdirErr = u2Readonly
	if err := p.MkdirAll(ctx, "newdir-ro"); !errors.Is(err, u2Readonly) {
		t.Fatalf("MkdirAll partial failure err = %v; want wrapped %v", err, u2Readonly)
	}
	u1Readonly := errors.New("u1 readonly")
	u1.mkdirErr = u1Readonly
	if err := p.MkdirAll(ctx, "newdir2"); !errors.Is(err, u1Readonly) || !errors.Is(err, u2Readonly) {
		t.Fatalf("MkdirAll all-fail err = %v; want joined errors", err)
	}

	// Close closes all upstreams and is idempotent.
	closeBoom := errors.New("close err")
	u2.closeErr = closeBoom
	if err := p.Close(); !errors.Is(err, closeBoom) {
		t.Fatalf("Close err = %v; want %v", err, closeBoom)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("second Close err = %v; want nil", err)
	}
	if u1.closeCalls.Load() != 1 || u2.closeCalls.Load() != 1 {
		t.Fatalf("expected each upstream closed once; got u1=%d u2=%d", u1.closeCalls.Load(), u2.closeCalls.Load())
	}
	if _, err := p.Stat(ctx, "a.txt"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Stat after Close err = %v; want ErrInvalidInput", err)
	}
}

func TestUnionEdgeCasesAndErrorPaths(t *testing.T) {
	ctx := context.Background()
	u1 := newCustomUpstream("u1")
	u2 := newCustomUpstream("u2")
	p, err := Wrap("union-edge", []provider.StorageProvider{u1, u2}, Config{CreatePolicy: PolicyFirst})
	if err != nil {
		t.Fatalf("Wrap error = %v", err)
	}
	defer p.Close()

	// Single-upstream ExpectedSHA256 mismatch rejected via verifySHA256Reader.
	if _, err := p.Put(ctx, "bad-sha.txt", strings.NewReader("abc"), 3, provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: strings.Repeat("f", 64),
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(bad sha256) err = %v; want ErrInvalidInput", err)
	}

	// Put input validation: empty path, nil reader, target is directory.
	if _, err := p.Put(ctx, "", strings.NewReader("x"), 1, provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(root) err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Put(ctx, "x.txt", nil, 0, provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(nil reader) err = %v; want ErrInvalidInput", err)
	}
	if err := p.MkdirAll(ctx, "empty-dir"); err != nil {
		t.Fatalf("MkdirAll error = %v", err)
	}
	if _, err := p.Put(ctx, "empty-dir", strings.NewReader("x"), 1, provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(on dir) err = %v; want ErrInvalidInput", err)
	}
	// Empty dir non-recursive delete succeeds across all upstreams.
	if err := p.Delete(ctx, "empty-dir", false); err != nil {
		t.Fatalf("Delete(empty-dir, false) error = %v", err)
	}

	// Move same-path is a no-op when source exists.
	if _, err := p.Put(ctx, "same.txt", strings.NewReader("ok"), 2, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}
	if err := p.Move(ctx, "same.txt", "same.txt"); err != nil {
		t.Fatalf("Move(same, same) error = %v", err)
	}

	// Quota error joined when all upstreams fail.
	qErr := errors.New("quota failed")
	u1.quotaOverride = func(context.Context) (domain.Quota, error) { return domain.Quota{}, qErr }
	u2.quotaOverride = func(context.Context) (domain.Quota, error) { return domain.Quota{}, qErr }
	if _, err := p.Quota(ctx); !errors.Is(err, qErr) {
		t.Fatalf("Quota(all fail) err = %v; want %v", err, qErr)
	}

	// Canceled context rejected promptly.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := p.Ping(cctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Ping(canceled) err = %v; want context.Canceled", err)
	}
	if _, err := p.List(cctx, "", provider.ListOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("List(canceled) err = %v; want context.Canceled", err)
	}
}

func TestUnionTempDirOwnerOnlySpoolAndNonCloserReader(t *testing.T) {
	ctx := context.Background()
	customTempDir := filepath.Join(t.TempDir(), "nested", "union-spool")

	u1 := newCustomUpstream("u1")
	u2 := newCustomUpstream("u2")
	sawSpoolFile := false
	u1.putOverride = func(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
		// Upstream MUST NOT be able to type-assert io.Closer and close the shared spool file.
		if _, isCloser := r.(io.Closer); isCloser {
			return domain.Entry{}, errors.New("fanoutSpool reader unexpectedly implements io.Closer")
		}
		entries, err := os.ReadDir(customTempDir)
		if err != nil {
			return domain.Entry{}, fmt.Errorf("expected custom TempDir to exist: %w", err)
		}
		for _, de := range entries {
			if strings.HasPrefix(de.Name(), "clouddock-union-spool-") {
				sawSpoolFile = true
			}
		}
		return u1.MemoryProvider.Put(ctx, relPath, r, size, opts)
	}

	p, err := Wrap("union-spool-perm", []provider.StorageProvider{u1, u2}, Config{
		CreatePolicy: PolicyAll,
		TempDir:      customTempDir,
	})
	if err != nil {
		t.Fatalf("Wrap error = %v", err)
	}
	defer p.Close()

	large := make([]byte, spoolMemoryLimit+64*1024)
	if _, err := rand.Read(large); err != nil {
		t.Fatalf("rand.Read error = %v", err)
	}
	if _, err := p.Put(ctx, "fanout/big.bin", bytes.NewReader(large), int64(len(large)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put large error = %v", err)
	}
	if !sawSpoolFile {
		t.Fatal("expected spilled spool file inside custom TempDir during fan-out Put")
	}
	leftovers, err := os.ReadDir(customTempDir)
	if err != nil {
		t.Fatalf("ReadDir after Put error = %v", err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("expected custom TempDir empty after Put, found %d files", len(leftovers))
	}
	for _, u := range []*customUpstream{u1, u2} {
		rc, _, err := u.Open(ctx, "fanout/big.bin", 0)
		if err != nil {
			t.Fatalf("upstream %s missing replicated file: %v", u.ID(), err)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if !bytes.Equal(got, large) {
			t.Fatalf("upstream %s payload mismatch", u.ID())
		}
	}
}

func TestUnionMkdirAllAndQuotaErrorSemantics(t *testing.T) {
	ctx := context.Background()

	t.Run("MkdirAllPolicyAllAndUnsupported", func(t *testing.T) {
		u1 := newCustomUpstream("u1")
		u2 := newCustomUpstream("u2")
		p, _ := Wrap("u-mkdir", []provider.StorageProvider{u1, u2}, Config{CreatePolicy: PolicyAll})
		defer p.Close()

		u1.mkdirErr = domain.ErrUnsupported
		u2.mkdirErr = domain.ErrUnsupported
		if err := p.MkdirAll(ctx, "all-unsup"); !errors.Is(err, domain.ErrUnsupported) {
			t.Fatalf("MkdirAll(all unsupported) err = %v; want ErrUnsupported", err)
		}

		u1.mkdirErr = nil
		u2.mkdirErr = domain.ErrUnsupported
		if err := p.MkdirAll(ctx, "one-unsup"); err != nil {
			t.Fatalf("MkdirAll(one unsupported) err = %v; want nil", err)
		}

		permErr := errors.New("permission denied")
		u2.mkdirErr = permErr
		if err := p.MkdirAll(ctx, "real-fail"); !errors.Is(err, permErr) {
			t.Fatalf("MkdirAll(real error) err = %v; want %v", err, permErr)
		}
	})

	t.Run("QuotaMergesUnknownUsedAndPropagatesFatalError", func(t *testing.T) {
		u1 := newCustomUpstream("u1")
		u2 := newCustomUpstream("u2")
		u3 := newCustomUpstream("u3")
		u1.quotaOverride = func(context.Context) (domain.Quota, error) {
			return domain.Quota{TotalBytes: 1000, UsedBytes: 200, FreeBytes: 800}, nil
		}
		u2.quotaOverride = func(context.Context) (domain.Quota, error) {
			return domain.Quota{TotalBytes: -1, UsedBytes: 350, FreeBytes: -1}, nil
		}
		u3.quotaOverride = func(context.Context) (domain.Quota, error) {
			return domain.Quota{}, domain.ErrUnsupported
		}

		p, _ := Wrap("u-quota", []provider.StorageProvider{u1, u2, u3}, Config{})
		defer p.Close()

		q, err := p.Quota(ctx)
		if err != nil {
			t.Fatalf("Quota error = %v", err)
		}
		if q.TotalBytes != 1000 || q.UsedBytes != 550 || q.FreeBytes != 800 {
			t.Fatalf("Quota = %+v; want total=1000 used=550 free=800", q)
		}

		quotaBoom := errors.New("upstream quota timeout")
		u3.quotaOverride = func(context.Context) (domain.Quota, error) {
			return domain.Quota{}, quotaBoom
		}
		if _, err := p.Quota(ctx); !errors.Is(err, quotaBoom) {
			t.Fatalf("Quota(one fatal fail) err = %v; want %v", err, quotaBoom)
		}
	})
}

type singleShotEOFReader struct {
	data []byte
	done bool
}

func (s *singleShotEOFReader) Read(p []byte) (int, error) {
	if s.done {
		return 0, io.EOF
	}
	s.done = true
	n := copy(p, s.data)
	return n, io.EOF
}

func TestUnionSingleUpstreamPutFinalizeSHA256AndReadMismatchZeroBytes(t *testing.T) {
	ctx := context.Background()

	// Verify verifySHA256Reader returns (0, err) on (n > 0, io.EOF) digest mismatch.
	v := newVerifySHA256Reader(&singleShotEOFReader{data: []byte("corrupt")}, strings.Repeat("0", 64))
	buf := make([]byte, 32)
	n, err := v.Read(buf)
	if n != 0 || !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("verifySHA256Reader.Read on (n>0, EOF) mismatch = (%d, %v); want (0, ErrInvalidInput)", n, err)
	}
	// Sticky error on retry.
	n2, err2 := v.Read(buf)
	if n2 != 0 || !errors.Is(err2, domain.ErrInvalidInput) {
		t.Fatalf("verifySHA256Reader retry = (%d, %v); want (0, ErrInvalidInput)", n2, err2)
	}

	// Single-upstream Put where target reads exact `size` bytes without issuing an extra trailing EOF read.
	u1 := newCustomUpstream("u1")
	u1.putOverride = func(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
		exact := make([]byte, size)
		if _, err := io.ReadFull(r, exact); err != nil {
			return domain.Entry{}, err
		}
		return u1.MemoryProvider.Put(ctx, relPath, bytes.NewReader(exact), size, opts)
	}
	p, _ := Wrap("u-exact", []provider.StorageProvider{u1}, Config{CreatePolicy: PolicyFirst})
	defer p.Close()

	payload := []byte("exact-length-payload")
	goodSum := sha256.Sum256(payload)
	if _, err := p.Put(ctx, "ok.txt", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: hex.EncodeToString(goodSum[:]),
	}); err != nil {
		t.Fatalf("Put(good sha, exact read) error = %v", err)
	}

	// Bad ExpectedSHA256 MUST fail via Finalize() even without trailing EOF read, and clean up new file.
	if _, err := p.Put(ctx, "bad.txt", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: strings.Repeat("a", 64),
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(bad sha, exact read) err = %v; want ErrInvalidInput", err)
	}
	if _, err := u1.Stat(ctx, "bad.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected corrupt new upload cleaned up on u1; got err = %v", err)
	}
}

func TestUnionPutAllRollbackOnPartialFailure(t *testing.T) {
	ctx := context.Background()

	t.Run("RollsBackNewlyCreatedReplicas", func(t *testing.T) {
		u1 := providertest.NewMemoryProvider("u1", domain.ProviderLocal)
		u2 := providertest.NewMemoryProvider("u2", domain.ProviderS3)
		u3 := providertest.NewMemoryProvider("u3", domain.ProviderWebDAV)
		putBoom := errors.New("u3 unavailable")
		u3.FailOnPut = func(string) error { return putBoom }

		p, _ := Wrap("u-rb", []provider.StorageProvider{u1, u2, u3}, Config{CreatePolicy: PolicyAll})
		defer p.Close()

		if _, err := p.Put(ctx, "phantom.txt", strings.NewReader("data"), 4, provider.PutOptions{Overwrite: true}); !errors.Is(err, putBoom) {
			t.Fatalf("Put err = %v; want %v", err, putBoom)
		}
		for _, u := range []*providertest.MemoryProvider{u1, u2, u3} {
			if _, err := u.Stat(ctx, "phantom.txt"); !errors.Is(err, domain.ErrNotFound) {
				t.Fatalf("expected rollback on %s; got err = %v", u.ID(), err)
			}
		}

		// Cleanup failure is joined with original put error.
		delBoom := errors.New("u1 delete denied")
		u1.FailOnDelete = func(string) error { return delBoom }
		_, err := p.Put(ctx, "phantom2.txt", strings.NewReader("data"), 4, provider.PutOptions{Overwrite: true})
		if !errors.Is(err, putBoom) || !errors.Is(err, delBoom) {
			t.Fatalf("Put with rollback delete failure err = %v; want joined putBoom + delBoom", err)
		}
	})

	t.Run("PreservesPreExistingFilesWhileRollingBackNewReplicas", func(t *testing.T) {
		u1 := providertest.NewMemoryProvider("u1", domain.ProviderLocal)
		u2 := providertest.NewMemoryProvider("u2", domain.ProviderS3)
		_, _ = u1.Put(ctx, "existing.txt", strings.NewReader("old-u1"), 6, provider.PutOptions{Overwrite: true})
		putBoom := errors.New("u2 write failed")
		u2.FailOnPut = func(string) error { return putBoom }

		p, _ := Wrap("u-rb-ow", []provider.StorageProvider{u1, u2}, Config{CreatePolicy: PolicyAll})
		defer p.Close()

		if _, err := p.Put(ctx, "existing.txt", strings.NewReader("new-v2"), 6, provider.PutOptions{Overwrite: true}); !errors.Is(err, putBoom) {
			t.Fatalf("Put overwrite err = %v; want %v", err, putBoom)
		}
		// u1 pre-existed, so rollback must NOT delete it!
		if _, err := u1.Stat(ctx, "existing.txt"); err != nil {
			t.Fatalf("expected pre-existing file on u1 preserved; err = %v", err)
		}

		// Reverse case: file pre-existed on u2 only, u1 creates new copy, u2 fails -> rollback removes u1's new copy.
		u2.FailOnPut = nil
		if _, err := u2.Put(ctx, "u2only.txt", strings.NewReader("old-u2"), 6, provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("seed u2only.txt error = %v", err)
		}
		u2.FailOnPut = func(string) error { return putBoom }
		if _, err := p.Put(ctx, "u2only.txt", strings.NewReader("new-v2"), 6, provider.PutOptions{Overwrite: true}); !errors.Is(err, putBoom) {
			t.Fatalf("Put u2only err = %v; want %v", err, putBoom)
		}
		if _, err := u1.Stat(ctx, "u2only.txt"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("expected newly created replica on u1 rolled back; err = %v", err)
		}
		if _, err := u2.Stat(ctx, "u2only.txt"); err != nil {
			t.Fatalf("expected pre-existing file on u2 preserved; err = %v", err)
		}
	})
}

func TestUnionMoveHardeningSelfNestTypeConflictAndShadowCleanup(t *testing.T) {
	ctx := context.Background()

	t.Run("RejectsSelfNestedMoveBeforeEnsureParentDir", func(t *testing.T) {
		u1 := newCustomUpstream("u1")
		_ = u1.MkdirAll(ctx, "dir")
		u1.mkdirCalls.Store(0)

		p, _ := Wrap("u-nest", []provider.StorageProvider{u1}, Config{CreatePolicy: PolicyFirst})
		defer p.Close()

		if err := p.Move(ctx, "dir", "dir/sub/moved"); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("Move(self-nested) err = %v; want ErrInvalidInput", err)
		}
		if u1.mkdirCalls.Load() != 0 {
			t.Fatalf("expected 0 MkdirAll calls on rejected self-nested move; got %d", u1.mkdirCalls.Load())
		}
		if _, err := u1.Stat(ctx, "dir/sub"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("expected no stray dir/sub created; err = %v", err)
		}
	})

	t.Run("RejectsFileVsDirConflictsOnNonOwnerUpstreams", func(t *testing.T) {
		u1 := providertest.NewMemoryProvider("u1", domain.ProviderLocal)
		u2 := providertest.NewMemoryProvider("u2", domain.ProviderLocal)
		_ = u1.MkdirAll(ctx, "existing-dir")
		_, _ = u2.Put(ctx, "src.txt", strings.NewReader("payload"), 7, provider.PutOptions{Overwrite: true})

		p, _ := Wrap("u-type", []provider.StorageProvider{u1, u2}, Config{CreatePolicy: PolicyFirst})
		defer p.Close()

		// Moving file (on u2) onto existing directory (on u1) must fail before mutating u2.
		if err := p.Move(ctx, "src.txt", "existing-dir"); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("Move(file onto dir) err = %v; want ErrInvalidInput", err)
		}
		if _, err := u2.Stat(ctx, "src.txt"); err != nil {
			t.Fatalf("expected src.txt preserved on u2 after rejected move; err = %v", err)
		}

		// Moving directory (on u2) onto existing file (on u1) must also fail before mutating u2.
		_, _ = u1.Put(ctx, "existing-file", strings.NewReader("f"), 1, provider.PutOptions{Overwrite: true})
		_ = u2.MkdirAll(ctx, "src-dir")
		if err := p.Move(ctx, "src-dir", "existing-file"); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("Move(dir onto file) err = %v; want ErrInvalidInput", err)
		}
		if _, err := u2.Stat(ctx, "src-dir"); err != nil {
			t.Fatalf("expected src-dir preserved on u2 after rejected move; err = %v", err)
		}
	})

	t.Run("RemovesHigherPriorityShadowingFileAtDestination", func(t *testing.T) {
		u1 := providertest.NewMemoryProvider("u1", domain.ProviderLocal)
		u2 := providertest.NewMemoryProvider("u2", domain.ProviderLocal)

		// u1 (higher priority) has stale file at dst.txt; u2 (owner) has src.txt.
		_, _ = u1.Put(ctx, "dst.txt", strings.NewReader("stale-u1"), 8, provider.PutOptions{Overwrite: true})
		_, _ = u2.Put(ctx, "src.txt", strings.NewReader("fresh-u2"), 8, provider.PutOptions{Overwrite: true})

		p, _ := Wrap("u-shadow", []provider.StorageProvider{u1, u2}, Config{CreatePolicy: PolicyFirst})
		defer p.Close()

		if err := p.Move(ctx, "src.txt", "dst.txt"); err != nil {
			t.Fatalf("Move error = %v", err)
		}
		if _, err := u1.Stat(ctx, "dst.txt"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("expected shadowing dst.txt deleted from u1; err = %v", err)
		}
		rc, _, err := p.Open(ctx, "dst.txt", 0)
		if err != nil {
			t.Fatalf("Open(dst.txt) error = %v", err)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if string(got) != "fresh-u2" {
			t.Fatalf("Open(dst.txt) = %q; want fresh-u2", got)
		}

		// If deleting the higher-priority shadowing file fails, Move must return that error.
		_, _ = u1.Put(ctx, "dst2.txt", strings.NewReader("stale2"), 6, provider.PutOptions{Overwrite: true})
		_, _ = u2.Put(ctx, "src2.txt", strings.NewReader("fresh2"), 6, provider.PutOptions{Overwrite: true})
		delBoom := errors.New("u1 readonly")
		u1.FailOnDelete = func(string) error { return delBoom }
		if err := p.Move(ctx, "src2.txt", "dst2.txt"); !errors.Is(err, delBoom) {
			t.Fatalf("Move with shadow delete error = %v; want %v", err, delBoom)
		}
	})
}
