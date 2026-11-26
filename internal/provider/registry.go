package provider

import (
	"fmt"
	"sort"
	"sync"

	"github.com/PXSYS13/clouddock/internal/domain"
)

type Registry struct {
	mu        sync.RWMutex
	factories map[domain.ProviderKind]Factory
}

func NewRegistry() *Registry {
	return &Registry{
		factories: make(map[domain.ProviderKind]Factory),
	}
}

func (r *Registry) Register(kind domain.ProviderKind, fn Factory) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.factories[kind] = fn
}

func (r *Registry) Build(cfg EndpointConfig, creds domain.EndpointCredentials, transport NetTransport) (StorageProvider, error) {
	r.mu.RLock()
	fn, ok := r.factories[cfg.Kind]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: unsupported provider kind %q", domain.ErrUnsupported, cfg.Kind)
	}
	return fn(cfg, creds, transport)
}

func (r *Registry) SupportedKinds() []domain.ProviderKind {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]domain.ProviderKind, 0, len(r.factories))
	for k := range r.factories {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
