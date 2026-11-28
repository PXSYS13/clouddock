package app

import (
	"context"
	"path/filepath"
	"strings"

	"github.com/PXSYS13/clouddock/internal/api"
	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/local"
)

// --- Local Filesystem (SugarSync drive & folder tree) ---

func (a *App) ListFSRoots(ctx context.Context) ([]provider.LocalRoot, error) {
	return local.ListSystemRoots(ctx)
}

func (a *App) BrowseFS(_ context.Context, osPath string) (api.FSBrowseResponse, error) {
	sysEntries, parent, err := local.BrowseSystemDir(osPath)
	if err != nil {
		return api.FSBrowseResponse{}, err
	}

	entries := make([]domain.Entry, 0, len(sysEntries))
	for _, se := range sysEntries {
		entries = append(entries, domain.Entry{
			Path:    se.Path,
			Name:    se.Name,
			IsDir:   se.IsDir,
			Size:    se.Size,
			ModTime: se.ModTime,
		})
	}

	return api.FSBrowseResponse{
		Path:    filepath.Clean(strings.TrimSpace(osPath)),
		Parent:  parent,
		Entries: entries,
	}, nil
}
