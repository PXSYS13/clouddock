package app

import (
	"context"
	"fmt"
	"os"
	"strings"
	"unicode"

	"github.com/PXSYS13/clouddock/internal/api"
	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/local"
	"github.com/PXSYS13/clouddock/internal/replicator"
	"github.com/google/uuid"
)

// --- 1-Click Backup Operations ---

func (a *App) ArchivePull(ctx context.Context, req api.ArchivePullAPIRequest) (api.TaskStartResponse, error) {
	if len(req.Sources) == 0 {
		return api.TaskStartResponse{}, fmt.Errorf("%w: archive pull requires at least one source", domain.ErrInvalidInput)
	}

	targetEndpointID := strings.TrimSpace(req.Target.EndpointID)
	localPath := strings.TrimSpace(req.LocalPath)
	if targetEndpointID == "" && localPath == "" {
		return api.TaskStartResponse{}, fmt.Errorf("%w: archive pull requires target.endpoint_id or local_path", domain.ErrInvalidInput)
	}

	destPrefix, err := provider.ValidateRelPath(req.Target.Prefix)
	if err != nil {
		return api.TaskStartResponse{}, err
	}

	for i, src := range req.Sources {
		if strings.TrimSpace(src.EndpointID) == "" {
			return api.TaskStartResponse{}, fmt.Errorf("%w: source %d endpoint_id is required", domain.ErrInvalidInput, i)
		}
		if _, err := provider.ValidateRelPath(src.Prefix); err != nil {
			return api.TaskStartResponse{}, err
		}
		if _, _, err := a.store.GetEndpoint(ctx, src.EndpointID); err != nil {
			return api.TaskStartResponse{}, err
		}
	}

	if targetEndpointID != "" {
		if _, _, err := a.store.GetEndpoint(ctx, targetEndpointID); err != nil {
			return api.TaskStartResponse{}, err
		}
	} else {
		if err := local.ValidateLocalOSPath(localPath); err != nil {
			return api.TaskStartResponse{}, err
		}
		if err := rejectInsideDataDir(localPath, a.cfg.DataDir); err != nil {
			return api.TaskStartResponse{}, err
		}
		if err := os.MkdirAll(localPath, 0o750); err != nil {
			return api.TaskStartResponse{}, fmt.Errorf("prepare archive local_path: %w", err)
		}
	}

	runID := "run-" + uuid.NewString()
	taskID := a.taskMgr.Start(a.bgCtx, string(domain.JobArchivePull), "", runID, func(taskCtx context.Context, update func(domain.TaskProgress)) error {
		pool := &providerPool{app: a}
		defer pool.closeAll()

		usedSlugs := make(map[string]int, len(req.Sources))
		pullSources := make([]replicator.ArchivePullSource, 0, len(req.Sources))
		for _, src := range req.Sources {
			srcProv, srcEp, err := pool.resolveWithEndpoint(taskCtx, src.EndpointID)
			if err != nil {
				return err
			}
			baseSlug := sanitizeArchiveSlug(srcEp.Name, srcEp.ID)
			slug := baseSlug
			if count := usedSlugs[baseSlug]; count > 0 {
				slug = fmt.Sprintf("%s-%d", baseSlug, count+1)
			}
			usedSlugs[baseSlug]++

			pullSources = append(pullSources, replicator.ArchivePullSource{
				EndpointID: srcEp.ID,
				Slug:       slug,
				Prefix:     src.Prefix,
				Provider:   srcProv,
			})
		}

		var dstProv provider.StorageProvider
		if targetEndpointID != "" {
			dstProv, err = pool.resolve(taskCtx, targetEndpointID)
			if err != nil {
				return err
			}
		} else {
			dstProv, err = a.buildLocalPathProvider("archive-local", "Local Archive", localPath)
			if err != nil {
				return err
			}
			pool.add(dstProv)
		}

		res, err := a.replicator.ArchivePull(taskCtx, replicator.ArchivePullRequest{
			RunID:        runID,
			Sources:      pullSources,
			Dest:         dstProv,
			DestPrefix:   destPrefix,
			VerifySHA256: req.VerifySHA256,
			ProgressFn:   update,
		})
		if err != nil {
			return err
		}
		if res.ErrorsCount > 0 {
			return fmt.Errorf("archive pull completed with %d error(s) (%s): %s", res.ErrorsCount, res.Run.Status, res.Run.ErrorMessage)
		}
		return nil
	})

	return api.TaskStartResponse{
		TaskID: taskID,
		Status: string(domain.TaskQueued),
	}, nil
}

func (a *App) FanOut(ctx context.Context, req api.FanOutAPIRequest) (api.TaskStartResponse, error) {
	if strings.TrimSpace(req.Source.EndpointID) == "" {
		return api.TaskStartResponse{}, fmt.Errorf("%w: fanout source.endpoint_id is required", domain.ErrInvalidInput)
	}
	if len(req.Targets) == 0 {
		return api.TaskStartResponse{}, fmt.Errorf("%w: fanout requires at least one target", domain.ErrInvalidInput)
	}

	srcPrefix, err := provider.ValidateRelPath(req.Source.Prefix)
	if err != nil {
		return api.TaskStartResponse{}, err
	}
	if _, _, err := a.store.GetEndpoint(ctx, req.Source.EndpointID); err != nil {
		return api.TaskStartResponse{}, err
	}

	for i, tgt := range req.Targets {
		if strings.TrimSpace(tgt.EndpointID) == "" {
			return api.TaskStartResponse{}, fmt.Errorf("%w: target %d endpoint_id is required", domain.ErrInvalidInput, i)
		}
		if _, err := provider.ValidateRelPath(tgt.Prefix); err != nil {
			return api.TaskStartResponse{}, err
		}
		if _, _, err := a.store.GetEndpoint(ctx, tgt.EndpointID); err != nil {
			return api.TaskStartResponse{}, err
		}
	}

	concurrency := req.Concurrency
	if concurrency <= 0 {
		concurrency = a.cfg.MaxWorkers
	}

	runID := "run-" + uuid.NewString()
	taskID := a.taskMgr.Start(a.bgCtx, string(domain.JobFanoutReplicate), "", runID, func(taskCtx context.Context, update func(domain.TaskProgress)) error {
		pool := &providerPool{app: a}
		defer pool.closeAll()

		srcProv, _, err := pool.resolveWithEndpoint(taskCtx, req.Source.EndpointID)
		if err != nil {
			return err
		}

		targets := make([]replicator.Target, 0, len(req.Targets))
		for _, tgt := range req.Targets {
			dstProv, dstEp, err := pool.resolveWithEndpoint(taskCtx, tgt.EndpointID)
			if err != nil {
				return err
			}
			targets = append(targets, replicator.Target{
				EndpointID:   dstEp.ID,
				EndpointName: dstEp.Name,
				Prefix:       tgt.Prefix,
				Provider:     dstProv,
			})
		}

		res, err := a.replicator.FanOut(taskCtx, replicator.FanOutRequest{
			RunID: runID,
			Sources: []replicator.SourceItem{{
				Prefix:      srcPrefix,
				Provider:    srcProv,
				IgnoreRules: req.IgnoreRules,
			}},
			Targets:      targets,
			VerifySHA256: req.VerifySHA256,
			Concurrency:  concurrency,
			TempDir:      a.cfg.TempDir(),
			ProgressFn:   update,
		})
		if err != nil {
			return err
		}
		if res.ErrorsCount > 0 {
			return fmt.Errorf("fanout completed with %d error(s) (%s): %s", res.ErrorsCount, res.Run.Status, res.Run.ErrorMessage)
		}
		return nil
	})

	return api.TaskStartResponse{
		TaskID: taskID,
		Status: string(domain.TaskQueued),
	}, nil
}

func sanitizeArchiveSlug(name, fallbackID string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(name) {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_':
			b.WriteRune(r)
		case unicode.IsSpace(r) || r == '.' || r == '/' || r == '\\' || r == ':':
			b.WriteByte('-')
		}
	}
	slug := strings.Trim(b.String(), "-. ")
	if slug != "" {
		if clean, err := provider.ValidateRelPath(slug); err == nil && clean != "" {
			return clean
		}
	}
	if clean, err := provider.ValidateRelPath(fallbackID); err == nil && clean != "" {
		return clean
	}
	return "source"
}
