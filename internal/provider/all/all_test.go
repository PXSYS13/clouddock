package all

import (
	"testing"

	"github.com/PXSYS13/clouddock/internal/domain"
)

func TestNewRegistryRegistersAllProviders(t *testing.T) {
	t.Parallel()

	reg := NewRegistry()
	kinds := reg.SupportedKinds()
	want := []domain.ProviderKind{
		domain.ProviderDropbox,
		domain.ProviderFTP,
		domain.ProviderFTPS,
		domain.ProviderGDrive,
		domain.ProviderLocal,
		domain.ProviderS3,
		domain.ProviderSFTP,
		domain.ProviderWebDAV,
		domain.ProviderYaDisk,
	}
	if len(kinds) != len(want) {
		t.Fatalf("SupportedKinds len = %d (%v); want %d (%v)", len(kinds), kinds, len(want), want)
	}
	for i := range want {
		if kinds[i] != want[i] {
			t.Errorf("kinds[%d] = %q; want %q", i, kinds[i], want[i])
		}
	}
}
