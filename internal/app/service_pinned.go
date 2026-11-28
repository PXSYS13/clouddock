package app

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/PXSYS13/clouddock/internal/api"
	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/local"
	"github.com/PXSYS13/clouddock/internal/scheduler"
	"github.com/PXSYS13/clouddock/internal/syncer"
	"github.com/google/uuid"
)

// --- Pinned Folders (SugarSync) ---

func (a *App) ListPinned(ctx context.Context) ([]domain.PinnedFolder, error) {
	return a.store.ListPinnedFolders(ctx)
}

func (a *App) CreatePinned(ctx context.Context, pf domain.PinnedFolder) (domain.PinnedFolder, error) {
	pf.ID = "pin-" + uuid.NewString()
	now := time.Now().UTC()
	pf.CreatedAt = now
	pf.UpdatedAt = now

	if err := normalizeAndValidatePinned(&pf); err != nil {
		return domain.PinnedFolder{}, err
	}

	if err := a.store.SavePinnedFolder(ctx, pf); err != nil {
		return domain.PinnedFolder{}, err
	}
	a.reloadAutomation(ctx)

	return a.store.GetPinnedFolder(ctx, pf.ID)
}

func (a *App) UpdatePinned(ctx context.Context, id string, pf domain.PinnedFolder) (domain.PinnedFolder, error) {
	existing, err := a.store.GetPinnedFolder(ctx, id)
	if err != nil {
		return domain.PinnedFolder{}, err
	}

	pf.ID = id
	pf.CreatedAt = existing.CreatedAt
	pf.UpdatedAt = time.Now().UTC()

	if err := normalizeAndValidatePinned(&pf); err != nil {
		return domain.PinnedFolder{}, err
	}

	if err := a.store.SavePinnedFolder(ctx, pf); err != nil {
		return domain.PinnedFolder{}, err
	}
	a.reloadAutomation(ctx)

	return a.store.GetPinnedFolder(ctx, id)
}

func (a *App) DeletePinned(ctx context.Context, id string) error {
	if err := a.store.DeletePinnedFolder(ctx, id); err != nil {
		return err
	}
	a.reloadAutomation(ctx)
	return nil
}

func (a *App) PlanPinned(ctx context.Context, id string) (api.PinnedPlanResponse, error) {
	pf, err := a.store.GetPinnedFolder(ctx, id)
	if err != nil {
		return api.PinnedPlanResponse{}, err
	}

	localProv, err := a.buildLocalPathProvider("pinned:"+pf.ID, pf.Label, pf.LocalPath)
	if err != nil {
		return api.PinnedPlanResponse{}, err
	}
	defer func() { _ = localProv.Close() }()

	plans := make([]domain.SyncPlan, 0, len(pf.Targets))
	for _, tgt := range pf.Targets {
		if !tgt.Enabled {
			continue
		}
		plan, err := a.planSinglePinnedTarget(ctx, pf, tgt, localProv)
		if err != nil {
			return api.PinnedPlanResponse{}, err
		}
		plans = append(plans, plan)
	}

	return api.PinnedPlanResponse{
		PinnedFolderID: pf.ID,
		Plans:          plans,
	}, nil
}

func (a *App) planSinglePinnedTarget(
	ctx context.Context,
	pf domain.PinnedFolder,
	tgt domain.FolderTarget,
	localProv provider.StorageProvider,
) (domain.SyncPlan, error) {
	dstProv, _, err := a.buildProvider(ctx, tgt.EndpointID)
	if err != nil {
		return domain.SyncPlan{}, err
	}
	defer func() { _ = dstProv.Close() }()

	req := buildPinnedPlanRequest(pf, tgt)
	res, err := a.syncer.Plan(ctx, req, localProv, dstProv)
	if err != nil {
		return domain.SyncPlan{}, err
	}
	return res.Plan, nil
}

func (a *App) SyncPinned(ctx context.Context, id string) (api.TaskStartResponse, error) {
	pf, err := a.store.GetPinnedFolder(ctx, id)
	if err != nil {
		return api.TaskStartResponse{}, err
	}

	taskID, _ := a.startPinnedSyncTask(a.bgCtx, pf, "", "manual")
	return api.TaskStartResponse{
		TaskID: taskID,
		Status: string(domain.TaskQueued),
	}, nil
}

func (a *App) startPinnedSyncTask(parent context.Context, pf domain.PinnedFolder, jobID, triggerSource string) (string, <-chan error) {
	if parent == nil {
		parent = a.bgCtx
	}
	done := make(chan error, 1)
	primaryRunID := "run-" + uuid.NewString()

	taskID := a.taskMgr.Start(parent, string(domain.JobPinnedSync), jobID, primaryRunID, func(taskCtx context.Context, update func(domain.TaskProgress)) error {
		err := a.executePinnedSync(taskCtx, pf, jobID, primaryRunID, triggerSource, update)
		done <- err
		close(done)
		return err
	})
	return taskID, done
}

func (a *App) executePinnedSync(
	ctx context.Context,
	pf domain.PinnedFolder,
	jobID, primaryRunID, triggerSource string,
	update func(domain.TaskProgress),
) error {
	localProv, err := a.buildLocalPathProvider("pinned:"+pf.ID, pf.Label, pf.LocalPath)
	if err != nil {
		return err
	}
	defer func() { _ = localProv.Close() }()

	enabledTargets := make([]domain.FolderTarget, 0, len(pf.Targets))
	for _, tgt := range pf.Targets {
		if tgt.Enabled {
			enabledTargets = append(enabledTargets, tgt)
		}
	}
	if len(enabledTargets) == 0 {
		return nil
	}

	var errs []error
	for i, tgt := range enabledTargets {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		runID := primaryRunID
		if i > 0 || runID == "" {
			runID = "run-" + uuid.NewString()
		}
		if err := a.executeSinglePinnedTarget(ctx, pf, tgt, localProv, jobID, runID, triggerSource, update); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (a *App) executeSinglePinnedTarget(
	ctx context.Context,
	pf domain.PinnedFolder,
	tgt domain.FolderTarget,
	localProv provider.StorageProvider,
	jobID, runID, triggerSource string,
	update func(domain.TaskProgress),
) error {
	dstProv, _, err := a.buildProvider(ctx, tgt.EndpointID)
	if err != nil {
		return err
	}
	defer func() { _ = dstProv.Close() }()

	planReq := buildPinnedPlanRequest(pf, tgt)
	planRes, err := a.syncer.Plan(ctx, planReq, localProv, dstProv)
	if err != nil {
		return err
	}

	_ = a.store.CreateRun(ctx, domain.JobRun{
		ID:            runID,
		JobID:         jobID,
		TaskType:      string(domain.JobPinnedSync),
		Status:        string(domain.TaskRunning),
		TriggerSource: triggerSource,
		FilesTotal:    int64(len(planRes.Plan.Actions)),
		BytesTotal:    planRes.Plan.Summary.TransferBytes,
		StartedAt:     time.Now().UTC(),
	})

	_, execErr := a.syncer.Execute(ctx, planRes, localProv, dstProv, syncer.ExecuteOptions{
		RunID:            runID,
		JobID:            jobID,
		Concurrency:      a.cfg.MaxWorkers,
		VerifySHA256:     true,
		PreserveVersions: a.getPreserveVersionsDefault(),
		TempDir:          a.cfg.TempDir(),
		ProgressFn:       update,
	})
	return execErr
}

func normalizeAndValidatePinned(pf *domain.PinnedFolder) error {
	rawPath := strings.TrimSpace(pf.LocalPath)
	if rawPath == "" {
		return fmt.Errorf("%w: local_path is required", domain.ErrInvalidInput)
	}
	if err := local.ValidateLocalOSPath(rawPath); err != nil {
		return err
	}
	pf.LocalPath = filepath.Clean(rawPath)
	if strings.TrimSpace(pf.Label) == "" {
		pf.Label = filepath.Base(pf.LocalPath)
	}
	if cronSpec := strings.TrimSpace(pf.ScheduleCron); cronSpec != "" {
		if _, err := scheduler.ParseSchedule(cronSpec); err != nil {
			return fmt.Errorf("%w: invalid schedule_cron: %v", domain.ErrInvalidInput, err)
		}
		pf.ScheduleCron = cronSpec
	}

	for i := range pf.Targets {
		t := &pf.Targets[i]
		if strings.TrimSpace(t.ID) == "" {
			t.ID = "tgt-" + uuid.NewString()
		}
		t.PinnedFolderID = pf.ID
		if strings.TrimSpace(t.EndpointID) == "" {
			return fmt.Errorf("%w: target %d endpoint_id is required", domain.ErrInvalidInput, i)
		}
		cleanPrefix, err := provider.ValidateRelPath(t.RemotePrefix)
		if err != nil {
			return err
		}
		t.RemotePrefix = cleanPrefix
		if t.SyncMode == "" {
			t.SyncMode = domain.SyncTwoWay
		}
		if !t.SyncMode.Valid() {
			return fmt.Errorf("%w: invalid target sync_mode %q", domain.ErrInvalidInput, t.SyncMode)
		}
		if t.ConflictPolicy == "" {
			t.ConflictPolicy = domain.ConflictKeepBoth
		}
		if !t.ConflictPolicy.Valid() {
			return fmt.Errorf("%w: invalid target conflict_policy %q", domain.ErrInvalidInput, t.ConflictPolicy)
		}
	}
	return nil
}

func buildPinnedPlanRequest(pf domain.PinnedFolder, tgt domain.FolderTarget) syncer.PlanRequest {
	req := syncer.DefaultPlanRequest()
	req.PairKey = fmt.Sprintf("pinned:%s:%s:%s", pf.ID, tgt.EndpointID, tgt.RemotePrefix)
	req.Source = domain.EndpointRef{EndpointID: "pinned:" + pf.ID, Prefix: ""}
	req.Target = domain.EndpointRef{EndpointID: tgt.EndpointID, Prefix: tgt.RemotePrefix}
	req.Mode = tgt.SyncMode
	if req.Mode == "" {
		req.Mode = domain.SyncTwoWay
	}
	req.ConflictPolicy = tgt.ConflictPolicy
	if req.ConflictPolicy == "" {
		req.ConflictPolicy = domain.ConflictKeepBoth
	}
	req.IgnoreRules = pf.IgnoreRules
	return req
}
