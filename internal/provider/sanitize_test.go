package provider_test

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
)

type nonComparableError struct {
	tags []string
}

func (e nonComparableError) Error() string { return "non-comparable error" }

func TestSanitizeURLErrorStripsSecretsAndPreservesUnwrap(t *testing.T) {
	t.Parallel()

	orig := &url.Error{
		Op:  "Get",
		URL: "https://user:pass@acct.blob.core.windows.net/c/obj?sv=2023&sig=TOPSECRET#frag",
		Err: domain.ErrNetGuardBlocked,
	}
	clean := provider.SanitizeURLError(orig)
	if !errors.Is(clean, domain.ErrNetGuardBlocked) {
		t.Fatalf("SanitizeURLError lost wrapped sentinel: %v", clean)
	}
	msg := clean.Error()
	if strings.Contains(msg, "TOPSECRET") || strings.Contains(msg, "user:pass") || strings.Contains(msg, "sig=") {
		t.Fatalf("SanitizeURLError leaked secret: %q", msg)
	}
	if !strings.Contains(msg, "https://acct.blob.core.windows.net/c/obj") {
		t.Fatalf("SanitizeURLError dropped base path: %q", msg)
	}

	// Nested *url.Error must be scrubbed even when outer URL has no query/userinfo.
	nested := &url.Error{
		Op:  "Post",
		URL: "https://api.example.com/v1/upload",
		Err: fmt.Errorf("redirect failed: %w", &url.Error{
			Op:  "Get",
			URL: "https://alice:pw@cdn.example.com/dl?access_token=INNER_SECRET_TOKEN#sec",
			Err: domain.ErrNetGuardBlocked,
		}),
	}
	cleanNested := provider.SanitizeURLError(nested)
	if !errors.Is(cleanNested, domain.ErrNetGuardBlocked) {
		t.Fatalf("SanitizeURLError lost nested sentinel: %v", cleanNested)
	}
	nestedMsg := cleanNested.Error()
	if strings.Contains(nestedMsg, "INNER_SECRET_TOKEN") || strings.Contains(nestedMsg, "alice:pw") || strings.Contains(nestedMsg, "access_token=") {
		t.Fatalf("SanitizeURLError leaked nested secret: %q", nestedMsg)
	}
	if !strings.Contains(nestedMsg, "https://cdn.example.com/dl") {
		t.Fatalf("SanitizeURLError dropped nested base path: %q", nestedMsg)
	}

	// Non-comparable concrete inner error must not panic.
	cleanNC := provider.SanitizeURLError(&url.Error{
		Op:  "Get",
		URL: "https://api.example.com/clean",
		Err: nonComparableError{tags: []string{"a"}},
	})
	if cleanNC == nil {
		t.Fatal("expected non-nil error for nonComparableError")
	}

	scrubbed := provider.ScrubErrorMessage(`Get "https://g.api.mega.co.nz/cs?id=1&sid=MEGASECRET": EOF`)
	if strings.Contains(scrubbed, "MEGASECRET") || strings.Contains(scrubbed, "sid=") {
		t.Fatalf("ScrubErrorMessage leaked secret: %q", scrubbed)
	}
}
