package provider_test

import (
	"bytes"
	"context"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/providertest"
)

func TestBuiltinPresetsAllValidKinds(t *testing.T) {
	t.Parallel()

	presets := provider.BuiltinPresets()
	if len(presets) < 20 {
		t.Fatalf("expected >= 20 builtin presets, got %d", len(presets))
	}
	seen := make(map[string]bool)
	for _, p := range presets {
		if p.ID == "" || p.Name == "" {
			t.Fatalf("invalid preset with empty id/name: %+v", p)
		}
		if seen[p.ID] {
			t.Fatalf("duplicate preset id: %s", p.ID)
		}
		seen[p.ID] = true
		if !p.Kind.Valid() {
			t.Fatalf("preset %s has invalid kind %q", p.ID, p.Kind)
		}
	}
}

func TestBandwidthLimiterWrapsProviderAndRespectsCancel(t *testing.T) {
	t.Parallel()

	mem := providertest.NewMemoryProvider("rl-mem", domain.ProviderLocal)
	if provider.WrapWithBandwidthLimit(mem, nil) != mem {
		t.Fatal("nil limiter should return inner provider unchanged")
	}

	lim := provider.NewBandwidthLimiter(256) // 256 KiB/s
	wrapped := provider.WrapWithBandwidthLimit(mem, lim)

	payload := bytes.Repeat([]byte("A"), 48*1024)
	entry, err := wrapped.Put(context.Background(), "big.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true})
	if err != nil {
		t.Fatalf("Put throttled error = %v", err)
	}
	if entry.Size != int64(len(payload)) {
		t.Fatalf("size = %d; want %d", entry.Size, len(payload))
	}

	rc, _, err := wrapped.Open(context.Background(), "big.bin", 0)
	if err != nil {
		t.Fatalf("Open throttled error = %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("ReadAll throttled error = %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("payload mismatch through throttled provider")
	}

	// Verify canceled context interrupts WaitN immediately.
	slow := provider.NewBandwidthLimiter(1) // 1 KiB/s
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_ = slow.WaitN(context.Background(), 32*1024) // exhaust burst
	if err := slow.WaitN(ctx, 10*1024); err == nil {
		t.Fatal("expected WaitN to fail on canceled context")
	}
}

type readSeekerSpyProvider struct {
	provider.StorageProvider
	sawReadSeeker bool
	replayed      []byte
}

func (s *readSeekerSpyProvider) Put(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
	rs, ok := r.(io.ReadSeeker)
	s.sawReadSeeker = ok
	if ok {
		firstHalf := make([]byte, 16)
		if _, err := io.ReadFull(rs, firstHalf); err != nil {
			return domain.Entry{}, err
		}
		if _, err := rs.Seek(0, io.SeekStart); err != nil {
			return domain.Entry{}, err
		}
		all, err := io.ReadAll(rs)
		if err != nil {
			return domain.Entry{}, err
		}
		s.replayed = all
		return domain.Entry{Path: relPath, Size: int64(len(all))}, nil
	}
	all, err := io.ReadAll(r)
	if err != nil {
		return domain.Entry{}, err
	}
	s.replayed = all
	return domain.Entry{Path: relPath, Size: int64(len(all))}, nil
}

type plainReader struct {
	r io.Reader
}

func (p plainReader) Read(b []byte) (int, error) {
	return p.r.Read(b)
}

func TestBandwidthLimiterConcurrentReductionBypassAndReadSeeker(t *testing.T) {
	t.Parallel()

	// 1. Live SetLimitKBps reduction during concurrent WaitN must never error with burst exceeded.
	lim := provider.NewDynamicBandwidthLimiter(65536) // 64 MiB/s
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var stopToggling atomic.Bool
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		rates := []int{65536, 512, 0, 16384, 256, 0, 65536}
		for i := 0; !stopToggling.Load(); i++ {
			lim.SetLimitKBps(rates[i%len(rates)])
			time.Sleep(100 * time.Microsecond)
		}
	}()

	errCh := make(chan error, 8)
	var waiters sync.WaitGroup
	for w := 0; w < 4; w++ {
		waiters.Add(1)
		go func() {
			defer waiters.Done()
			for i := 0; i < 8; i++ {
				if err := lim.WaitN(ctx, 600*1024); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}
	waiters.Wait()
	stopToggling.Store(true)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("WaitN failed during concurrent SetLimitKBps reduction: %v", err)
	}

	// 2. Unlimited dynamic limiter (0 KiB/s) bypasses 32 KiB slicing on Read.
	mem := providertest.NewMemoryProvider("rl-bypass", domain.ProviderLocal)
	bigPayload := bytes.Repeat([]byte("Z"), 128*1024)
	if _, err := mem.Put(ctx, "big.bin", bytes.NewReader(bigPayload), int64(len(bigPayload)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("seed big.bin: %v", err)
	}
	unlim := provider.NewDynamicBandwidthLimiter(0)
	wrappedMem := provider.WrapWithBandwidthLimit(mem, unlim)
	rc, _, err := wrappedMem.Open(ctx, "big.bin", 0)
	if err != nil {
		t.Fatalf("Open big.bin: %v", err)
	}
	buf := make([]byte, 128*1024)
	n, err := rc.Read(buf)
	_ = rc.Close()
	if err != nil && err != io.EOF {
		t.Fatalf("Read big.bin: %v", err)
	}
	if n != len(bigPayload) {
		t.Fatalf("unlimited Read returned %d bytes, want full %d bytes without 32 KiB slicing", n, len(bigPayload))
	}

	// 3. throttledProvider.Put preserves io.ReadSeeker for seekable readers and omits it for non-seekable readers.
	spy := &readSeekerSpyProvider{StorageProvider: mem}
	throttledSpy := provider.WrapWithBandwidthLimit(spy, provider.NewDynamicBandwidthLimiter(10240))
	payload := bytes.Repeat([]byte("BOX-REPLAY-"), 4096)

	if _, err := throttledSpy.Put(ctx, "seekable.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put seekable: %v", err)
	}
	if !spy.sawReadSeeker {
		t.Fatal("expected throttledProvider.Put to preserve io.ReadSeeker")
	}
	if !bytes.Equal(spy.replayed, payload) {
		t.Fatal("replayed payload mismatch after Seek(0, io.SeekStart)")
	}

	spy.sawReadSeeker = false
	spy.replayed = nil
	if _, err := throttledSpy.Put(ctx, "stream.bin", plainReader{r: bytes.NewReader(payload)}, int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put non-seekable: %v", err)
	}
	if spy.sawReadSeeker {
		t.Fatal("expected throttledProvider.Put not to expose io.ReadSeeker for plain io.Reader")
	}
	if !bytes.Equal(spy.replayed, payload) {
		t.Fatal("non-seekable payload mismatch")
	}
}
