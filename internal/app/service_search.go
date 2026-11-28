package app

import (
	"context"
	"path/filepath"
	"time"

	"github.com/PXSYS13/clouddock/internal/api"
	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/store"
	"github.com/PXSYS13/clouddock/internal/versions"
)

// --- Cross-Cloud Search, Version Manager & Portable Config Backup ---

func (a *App) SearchFiles(ctx context.Context, q store.SearchQuery) (store.SearchResult, error) {
	return a.store.SearchFiles(ctx, q)
}

func (a *App) ListEndpointVersions(ctx context.Context, id, prefix string) ([]versions.VersionGroup, error) {
	p, _, err := a.buildProvider(ctx, id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = p.Close() }()

	return versions.ListVersions(ctx, p, prefix)
}

func (a *App) RestoreEndpointVersion(ctx context.Context, id string, req api.VersionRestoreRequest) (domain.Entry, error) {
	p, _, err := a.buildProvider(ctx, id)
	if err != nil {
		return domain.Entry{}, err
	}
	defer func() { _ = p.Close() }()

	preserveCurrent := true
	if req.PreserveCurrent != nil {
		preserveCurrent = *req.PreserveCurrent
	}
	tempDir := filepath.Join(a.cfg.DataDir, "tmp")
	return versions.RestoreVersion(ctx, p, req.Prefix, req.VersionPath, req.TargetPath, preserveCurrent, tempDir)
}

func (a *App) PruneEndpointVersions(ctx context.Context, id string, req api.VersionPruneRequest) (versions.PruneResult, error) {
	p, _, err := a.buildProvider(ctx, id)
	if err != nil {
		return versions.PruneResult{}, err
	}
	defer func() { _ = p.Close() }()

	return versions.PruneVersions(ctx, p, req.Prefix, versions.PrunePolicy{
		KeepLast: req.KeepLast,
		KeepDays: req.KeepDays,
		DryRun:   req.DryRun,
	}, time.Now().UTC())
}
