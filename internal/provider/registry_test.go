package provider_test

import (
	"errors"
	"testing"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/providertest"
)

func TestRegistryBuildAndSupportedKinds(t *testing.T) {
	t.Parallel()

	reg := provider.NewRegistry()
	reg.Register(domain.ProviderLocal, func(cfg provider.EndpointConfig, _ domain.EndpointCredentials, _ provider.NetTransport) (provider.StorageProvider, error) {
		return providertest.NewMemoryProvider(cfg.ID, cfg.Kind), nil
	})

	p, err := reg.Build(provider.EndpointConfig{ID: "ep1", Kind: domain.ProviderLocal}, domain.EndpointCredentials{}, nil)
	if err != nil {
		t.Fatalf("Build error = %v", err)
	}
	if p.ID() != "ep1" || p.Kind() != domain.ProviderLocal {
		t.Fatalf("unexpected provider: %s %s", p.ID(), p.Kind())
	}

	_, err = reg.Build(provider.EndpointConfig{ID: "ep2", Kind: domain.ProviderS3}, domain.EndpointCredentials{}, nil)
	if !errors.Is(err, domain.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported, got %v", err)
	}

	kinds := reg.SupportedKinds()
	if len(kinds) != 1 || kinds[0] != domain.ProviderLocal {
		t.Fatalf("SupportedKinds = %v; want [local]", kinds)
	}
}
