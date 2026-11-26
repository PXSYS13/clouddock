package provider

import (
	"context"
	"io"
	"sync/atomic"

	"golang.org/x/time/rate"

	"github.com/PXSYS13/clouddock/internal/domain"
)

const rateLimitChunkBytes = 32 * 1024

// BandwidthLimiter enforces a shared token-bucket bytes/sec cap across uploads and downloads
// (similar to rclone --bwlimit). A nil limiter or rate <= 0 disables throttling.
type BandwidthLimiter struct {
	limiter *rate.Limiter
	kbps    atomic.Int64
}

// NewBandwidthLimiter creates a limiter capped at kbps kilobytes/sec (1 KiB = 1024 B).
// Values <= 0 return nil (unlimited).
func NewBandwidthLimiter(kbps int) *BandwidthLimiter {
	if kbps <= 0 {
		return nil
	}
	return NewDynamicBandwidthLimiter(kbps)
}

// NewDynamicBandwidthLimiter always returns a non-nil limiter whose cap can be updated live
// via SetLimitKBps (including toggling between 0 unlimited and >0 throttled).
func NewDynamicBandwidthLimiter(kbps int) *BandwidthLimiter {
	b := &BandwidthLimiter{
		limiter: rate.NewLimiter(rate.Inf, rateLimitChunkBytes),
	}
	b.SetLimitKBps(kbps)
	return b
}

// LimitKBps returns the currently configured cap in KiB/s (0 = unlimited).
func (b *BandwidthLimiter) LimitKBps() int {
	if b == nil {
		return 0
	}
	return int(b.kbps.Load())
}

// SetLimitKBps updates the bandwidth limit dynamically (kbps <= 0 disables throttling).
func (b *BandwidthLimiter) SetLimitKBps(kbps int) {
	b.SetKBps(kbps)
}

func (b *BandwidthLimiter) WaitN(ctx context.Context, n int) error {
	if b == nil || b.limiter == nil || n <= 0 || b.kbps.Load() <= 0 {
		return nil
	}
	for n > 0 {
		if b.kbps.Load() <= 0 {
			return nil
		}
		step := min(n, rateLimitChunkBytes)
		if err := b.limiter.WaitN(ctx, step); err != nil {
			return err
		}
		n -= step
	}
	return nil
}

type throttledReader struct {
	ctx     context.Context
	r       io.Reader
	limiter *BandwidthLimiter
}

func (t *throttledReader) Read(p []byte) (int, error) {
	if t.limiter == nil || t.limiter.LimitKBps() <= 0 {
		return t.r.Read(p)
	}
	if len(p) > rateLimitChunkBytes {
		p = p[:rateLimitChunkBytes]
	}
	n, err := t.r.Read(p)
	if n > 0 {
		if waitErr := t.limiter.WaitN(t.ctx, n); waitErr != nil {
			return n, waitErr
		}
	}
	return n, err
}

type throttledReadCloser struct {
	throttledReader
	closer io.Closer
}

func (t *throttledReadCloser) Close() error {
	return t.closer.Close()
}

type throttledReadSeeker struct {
	throttledReader
	seeker io.Seeker
}

func (t *throttledReadSeeker) Seek(offset int64, whence int) (int64, error) {
	return t.seeker.Seek(offset, whence)
}

// WrapWithBandwidthLimit decorates a StorageProvider so Open and Put respect limiter.
// If limiter is nil, p is returned unchanged.
func WrapWithBandwidthLimit(p StorageProvider, limiter *BandwidthLimiter) StorageProvider {
	if p == nil || limiter == nil || limiter.limiter == nil {
		return p
	}
	return &throttledProvider{inner: p, limiter: limiter}
}

type throttledProvider struct {
	inner   StorageProvider
	limiter *BandwidthLimiter
}

func (t *throttledProvider) ID() string                     { return t.inner.ID() }
func (t *throttledProvider) Kind() domain.ProviderKind      { return t.inner.Kind() }
func (t *throttledProvider) Capabilities() Capabilities     { return t.inner.Capabilities() }
func (t *throttledProvider) AllowedHosts() []string         { return t.inner.AllowedHosts() }
func (t *throttledProvider) Ping(ctx context.Context) error { return t.inner.Ping(ctx) }
func (t *throttledProvider) Quota(ctx context.Context) (domain.Quota, error) {
	return t.inner.Quota(ctx)
}
func (t *throttledProvider) Stat(ctx context.Context, relPath string) (domain.Entry, error) {
	return t.inner.Stat(ctx, relPath)
}
func (t *throttledProvider) List(ctx context.Context, dirPath string, opts ListOptions) ([]domain.Entry, error) {
	return t.inner.List(ctx, dirPath, opts)
}
func (t *throttledProvider) MkdirAll(ctx context.Context, dirPath string) error {
	return t.inner.MkdirAll(ctx, dirPath)
}
func (t *throttledProvider) Delete(ctx context.Context, relPath string, recursive bool) error {
	return t.inner.Delete(ctx, relPath, recursive)
}
func (t *throttledProvider) Move(ctx context.Context, srcPath, dstPath string) error {
	return t.inner.Move(ctx, srcPath, dstPath)
}
func (t *throttledProvider) Close() error { return t.inner.Close() }

func (t *throttledProvider) Open(ctx context.Context, relPath string, offset int64) (io.ReadCloser, domain.Entry, error) {
	rc, entry, err := t.inner.Open(ctx, relPath, offset)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	return &throttledReadCloser{
		throttledReader: throttledReader{ctx: ctx, r: rc, limiter: t.limiter},
		closer:          rc,
	}, entry, nil
}

func (t *throttledProvider) Put(ctx context.Context, relPath string, r io.Reader, size int64, opts PutOptions) (domain.Entry, error) {
	if r == nil {
		return t.inner.Put(ctx, relPath, nil, size, opts)
	}
	tr := throttledReader{ctx: ctx, r: r, limiter: t.limiter}
	if rs, ok := r.(io.ReadSeeker); ok {
		return t.inner.Put(ctx, relPath, &throttledReadSeeker{throttledReader: tr, seeker: rs}, size, opts)
	}
	return t.inner.Put(ctx, relPath, &tr, size, opts)
}

// SetKBps updates the bandwidth limit dynamically (kbps <= 0 disables throttling).
func (b *BandwidthLimiter) SetKBps(kbps int) {
	if b == nil || b.limiter == nil {
		return
	}
	if kbps <= 0 {
		b.kbps.Store(0)
		b.limiter.SetLimit(rate.Inf)
		b.limiter.SetBurst(rateLimitChunkBytes)
		return
	}
	b.kbps.Store(int64(kbps))
	bps := float64(kbps) * 1024.0
	b.limiter.SetLimit(rate.Limit(bps))
	b.limiter.SetBurst(max(int(bps), rateLimitChunkBytes))
}
