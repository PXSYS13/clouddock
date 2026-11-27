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
		domain.ProviderAzureBlob,
		domain.ProviderB2,
		domain.ProviderBox,
		domain.ProviderDropbox,
		domain.ProviderFTP,
		domain.ProviderFTPS,
		domain.ProviderGCS,
		domain.ProviderGDrive,
		domain.ProviderHiDrive,
		domain.ProviderHTTP,
		domain.ProviderKoofr,
		domain.ProviderLocal,
		domain.ProviderMega,
		domain.ProviderOneDrive,
		domain.ProviderOpenDrive,
		domain.ProviderPCloud,
		domain.ProviderS3,
		domain.ProviderSeafile,
		domain.ProviderSFTP,
		domain.ProviderSMB,
		domain.ProviderSwift,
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
