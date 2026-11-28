package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/PXSYS13/clouddock/internal/api"
	"github.com/PXSYS13/clouddock/internal/dedup"
	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/filter"
	"github.com/PXSYS13/clouddock/internal/indexer"
	"github.com/PXSYS13/clouddock/internal/provider"
)

// --- Multi-Storage Diff ---

func (a *App) ComputeDiff(ctx context.Context, req api.DiffComputeRequest) (api.DiffComputeResponse, error) {
	if len(req.Refs) < 2 {
		return api.DiffComputeResponse{}, fmt.Errorf("%w: diff requires at least 2 refs", domain.ErrInvalidInput)
	}

	sides := make([]dedup.CompareSide, 0, len(req.Refs))
	for i, ref := range req.Refs {
		if strings.TrimSpace(ref.EndpointID) == "" {
			return api.DiffComputeResponse{}, fmt.Errorf("%w: ref %d endpoint_id is required", domain.ErrInvalidInput, i)
		}
		cleanPrefix, err := provider.ValidateRelPath(ref.Prefix)
		if err != nil {
			return api.DiffComputeResponse{}, err
		}
		ep, _, err := a.store.GetEndpoint(ctx, ref.EndpointID)
		if err != nil {
			return api.DiffComputeResponse{}, err
		}

		if !req.UseIndex {
			if err := a.indexEndpointPrefix(ctx, ep, cleanPrefix, req.IgnoreRules, req.VerifyHash || ep.Kind == domain.ProviderLocal); err != nil {
				return api.DiffComputeResponse{}, err
			}
		}

		sides = append(sides, dedup.CompareSide{
			EndpointID: ep.ID,
			Prefix:     cleanPrefix,
		})
	}

	res, err := a.dedup.Compare(ctx, sides)
	if err != nil {
		return api.DiffComputeResponse{}, err
	}

	items := res.Items
	if len(req.IgnoreRules) > 0 {
		matcher := filter.New(req.IgnoreRules, false)
		filtered := make([]domain.DiffItem, 0, len(items))
		for _, it := range items {
			if !matcher.Ignored(it.RelPath, it.IsDir) {
				filtered = append(filtered, it)
			}
		}
		items = filtered
	}

	return api.DiffComputeResponse{
		Refs:        req.Refs,
		Items:       items,
		GeneratedAt: time.Now().UTC(),
	}, nil
}

func (a *App) indexEndpointPrefix(ctx context.Context, ep domain.Endpoint, prefix string, ignoreRules []string, computeMissingHash bool) error {
	p, _, err := a.buildProvider(ctx, ep.ID)
	if err != nil {
		return err
	}
	defer func() { _ = p.Close() }()

	_, err = a.indexer.IndexEndpoint(ctx, ep.ID, p, prefix, indexer.Options{
		IgnoreRules:        ignoreRules,
		ComputeMissingHash: computeMissingHash,
	})
	return err
}

func (a *App) ApplyDiff(ctx context.Context, req api.DiffApplyRequest) (api.TaskStartResponse, error) {
	if len(req.Operations) == 0 {
		return api.TaskStartResponse{}, fmt.Errorf("%w: at least one diff operation is required", domain.ErrInvalidInput)
	}

	actions := make([]dedup.DiffApplyAction, 0, len(req.Operations))
	for i, op := range req.Operations {
		kind := strings.ToLower(strings.TrimSpace(op.Action))
		if kind != "copy" && kind != "delete" {
			return api.TaskStartResponse{}, fmt.Errorf("%w: unsupported diff operation %d action %q", domain.ErrInvalidInput, i, op.Action)
		}
		relPath, err := provider.ValidateRelPath(op.RelPath)
		if err != nil || relPath == "" {
			return api.TaskStartResponse{}, fmt.Errorf("%w: invalid rel_path %q", domain.ErrInvalidInput, op.RelPath)
		}
		if strings.TrimSpace(op.TargetEndpointID) == "" {
			return api.TaskStartResponse{}, fmt.Errorf("%w: operation %d target_endpoint_id is required", domain.ErrInvalidInput, i)
		}
		dstPath, err := provider.JoinRel(op.TargetPrefix, relPath)
		if err != nil || dstPath == "" {
			return api.TaskStartResponse{}, fmt.Errorf("%w: invalid target path", domain.ErrInvalidInput)
		}

		act := dedup.DiffApplyAction{
			Action:        kind,
			DstEndpointID: op.TargetEndpointID,
			DstPath:       dstPath,
		}
		if kind == "copy" {
			if strings.TrimSpace(op.SourceEndpointID) == "" {
				return api.TaskStartResponse{}, fmt.Errorf("%w: copy operation %d requires source_endpoint_id", domain.ErrInvalidInput, i)
			}
			srcPath, err := provider.JoinRel(op.SourcePrefix, relPath)
			if err != nil || srcPath == "" {
				return api.TaskStartResponse{}, fmt.Errorf("%w: invalid source path", domain.ErrInvalidInput)
			}
			act.SrcEndpointID = op.SourceEndpointID
			act.SrcPath = srcPath
		}
		actions = append(actions, act)
	}

	taskID := a.taskMgr.Start(a.bgCtx, "diff_apply", "", "", func(taskCtx context.Context, update func(domain.TaskProgress)) error {
		pool := &providerPool{app: a}
		defer pool.closeAll()

		total := int64(len(actions))
		update(domain.TaskProgress{
			State:      domain.TaskRunning,
			Phase:      "applying_diff",
			FilesTotal: total,
		})

		applied, errs := a.dedup.ApplyDiffActions(taskCtx, actions, pool.resolve)
		update(domain.TaskProgress{
			State:       domain.TaskRunning,
			Phase:       "applied",
			FilesDone:   int64(applied),
			FilesTotal:  total,
			ErrorsCount: len(errs),
		})
		if len(errs) > 0 {
			return errors.New(strings.Join(errs, "; "))
		}
		return nil
	})

	return api.TaskStartResponse{
		TaskID: taskID,
		Status: string(domain.TaskQueued),
	}, nil
}
