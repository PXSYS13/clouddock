package provider_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/providertest"
)

func TestNewBandwidthLimiterDisabledValues(t *testing.T) {
	t.Parallel()

	for _, kbps := range []int{0, -5} {
		if l := provider.NewBandwidthLimiter(kbps); l != nil {
			t.Fatalf("NewBandwidthLimiter(%d) = %v, want nil", kbps, l)
		}
	}
	var nilLimiter *provider.BandwidthLimiter
	if got := nilLimiter.LimitKBps(); got != 0 {
		t.Fatalf("nil LimitKBps() = %d, want 0", got)
	}
	// Setting a limit on a nil limiter must be a no-op, not a panic.
	nilLimiter.SetLimitKBps(10)
	if err := nilLimiter.WaitN(context.Background(), 1<<20); err != nil {
		t.Fatalf("nil WaitN err = %v", err)
	}

	l := provider.NewBandwidthLimiter(64)
	if got := l.LimitKBps(); got != 64 {
		t.Fatalf("LimitKBps() = %d, want 64", got)
	}
	l.SetLimitKBps(0)
	if got := l.LimitKBps(); got != 0 {
		t.Fatalf("LimitKBps() after disable = %d, want 0", got)
	}
}

func TestWrapWithBandwidthLimitPassThrough(t *testing.T) {
	t.Parallel()

	mem := providertest.NewMemoryProvider("mem", domain.ProviderLocal)
	if got := provider.WrapWithBandwidthLimit(mem, nil); got != provider.StorageProvider(mem) {
		t.Fatalf("nil limiter must return the provider unchanged")
	}
	if got := provider.WrapWithBandwidthLimit(nil, provider.NewDynamicBandwidthLimiter(1)); got != nil {
		t.Fatalf("nil provider must stay nil, got %v", got)
	}
	if got := provider.WrapWithBandwidthLimit(mem, &provider.BandwidthLimiter{}); got != provider.StorageProvider(mem) {
		t.Fatalf("zero-value limiter must return the provider unchanged")
	}
}

func TestThrottledProviderDelegatesMetadataCalls(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	mem := providertest.NewMemoryProvider("mem-1", domain.ProviderSFTP)
	// Unlimited dynamic limiter: wrapping happens but reads are not throttled.
	wrapped := provider.WrapWithBandwidthLimit(mem, provider.NewDynamicBandwidthLimiter(0))
	if wrapped == provider.StorageProvider(mem) {
		t.Fatalf("dynamic limiter should produce a wrapper")
	}

	if wrapped.ID() != "mem-1" || wrapped.Kind() != domain.ProviderSFTP {
		t.Fatalf("ID/Kind = %q/%q", wrapped.ID(), wrapped.Kind())
	}
	if !reflect.DeepEqual(wrapped.Capabilities(), mem.Capabilities()) {
		t.Fatalf("Capabilities not delegated")
	}
	if len(wrapped.AllowedHosts()) != len(mem.AllowedHosts()) {
		t.Fatalf("AllowedHosts not delegated")
	}
	if err := wrapped.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if _, err := wrapped.Quota(ctx); err != nil {
		t.Fatalf("Quota: %v", err)
	}
	if err := wrapped.MkdirAll(ctx, "dir/sub"); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if _, err := wrapped.Put(ctx, "dir/sub/a.txt", strings.NewReader("hello"), 5, provider.PutOptions{}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	entry, err := wrapped.Stat(ctx, "dir/sub/a.txt")
	if err != nil || entry.Size != 5 {
		t.Fatalf("Stat = %+v, %v", entry, err)
	}
	entries, err := wrapped.List(ctx, "dir/sub", provider.ListOptions{})
	if err != nil || len(entries) != 1 {
		t.Fatalf("List = %+v, %v", entries, err)
	}
	if err := wrapped.Move(ctx, "dir/sub/a.txt", "dir/b.txt"); err != nil {
		t.Fatalf("Move: %v", err)
	}
	if _, err := mem.Stat(ctx, "dir/b.txt"); err != nil {
		t.Fatalf("Move not delegated to inner provider: %v", err)
	}
	if err := wrapped.Delete(ctx, "dir", true); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := mem.Stat(ctx, "dir/b.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Delete not delegated, Stat err = %v", err)
	}
	if err := wrapped.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestThrottledProviderOpenAndPutEdgeCases(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	mem := providertest.NewMemoryProvider("mem", domain.ProviderLocal)
	wrapped := provider.WrapWithBandwidthLimit(mem, provider.NewDynamicBandwidthLimiter(0))

	if _, _, err := wrapped.Open(ctx, "missing.txt", 0); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Open missing err = %v, want ErrNotFound", err)
	}

	// A plain io.Reader (not a ReadSeeker) takes the non-seeker wrapper path.
	payload := []byte("plain reader payload")
	if _, err := wrapped.Put(ctx, "plain.bin", io.MultiReader(bytes.NewReader(payload)), int64(len(payload)), provider.PutOptions{}); err != nil {
		t.Fatalf("Put plain reader: %v", err)
	}
	rc, _, err := wrapped.Open(ctx, "plain.bin", 0)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	got, err := io.ReadAll(rc)
	if closeErr := rc.Close(); closeErr != nil {
		t.Fatalf("Close: %v", closeErr)
	}
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("read back %q, %v", got, err)
	}
}

func TestScrubErrorMessage(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "empty", in: "", want: ""},
		{name: "no url", in: "disk full", want: "disk full"},
		{name: "url without query", in: "GET https://api.example.com/v1/files failed", want: "GET https://api.example.com/v1/files failed"},
		{
			name: "query stripped",
			in:   `Get "https://bucket.s3.amazonaws.com/key?X-Amz-Signature=secret&X-Amz-Credential=abc": EOF`,
			want: `Get "https://bucket.s3.amazonaws.com/key": EOF`,
		},
		{
			name: "multiple urls",
			in:   "http://a.test/x?token=1 then https://b.test/y?sig=2",
			want: "http://a.test/x then https://b.test/y",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := provider.ScrubErrorMessage(tc.in); got != tc.want {
				t.Fatalf("ScrubErrorMessage(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
