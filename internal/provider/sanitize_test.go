package provider_test

import (
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
)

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

	scrubbed := provider.ScrubErrorMessage(`Get "https://g.api.mega.co.nz/cs?id=1&sid=MEGASECRET": EOF`)
	if strings.Contains(scrubbed, "MEGASECRET") || strings.Contains(scrubbed, "sid=") {
		t.Fatalf("ScrubErrorMessage leaked secret: %q", scrubbed)
	}
}
