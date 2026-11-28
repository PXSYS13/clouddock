package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/PXSYS13/clouddock/internal/api"
	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/replicator"
	"github.com/PXSYS13/clouddock/internal/scheduler"
	"github.com/PXSYS13/clouddock/internal/syncer"
	"github.com/google/uuid"
)

// --- Jobs, Runs & Tasks ---

func (a *App) ListJobs(ctx context.Context) ([]domain.SyncJob, error) {
	return a.store.ListJobs(ctx)
}

func (a *App) CreateJob(ctx context.Context, job domain.SyncJob) (domain.SyncJob, error) {
	job.ID = "job-" + uuid.NewString()
	now := time.Now().UTC()
	job.CreatedAt = now
	job.UpdatedAt = now

	if err := a.normalizeAndValidateJob(&job); err != nil {
		return domain.SyncJob{}, err
	}

	if err := a.store.SaveJob(ctx, job); err != nil {
		return domain.SyncJob{}, err
	}
	if err := a.scheduler.Reload(ctx); err != nil {
		slog.Error("reload scheduler failed", "err", err)
	}

	return a.store.GetJob(ctx, job.ID)
}

func (a *App) UpdateJob(ctx context.Context, id string, job domain.SyncJob) (domain.SyncJob, error) {
	existing, err := a.store.GetJob(ctx, id)
	if err != nil {
		return domain.SyncJob{}, err
	}

	job.ID = id
	job.CreatedAt = existing.CreatedAt
	job.UpdatedAt = time.Now().UTC()

	if err := a.normalizeAndValidateJob(&job); err != nil {
		return domain.SyncJob{}, err
	}

	if err := a.store.SaveJob(ctx, job); err != nil {
		return domain.SyncJob{}, err
	}
	if err := a.scheduler.Reload(ctx); err != nil {
		slog.Error("reload scheduler failed", "err", err)
	}

	return a.store.GetJob(ctx, id)
}

func (a *App) DeleteJob(ctx context.Context, id string) error {
	if err := a.store.DeleteJob(ctx, id); err != nil {
		return err
	}
	if err := a.scheduler.Reload(ctx); err != nil {
		slog.Error("reload scheduler failed", "err", err)
	}
	return nil
}

func (a *App) PlanJob(ctx context.Context, id string) (api.JobPlanResponse, error) {
	job, err := a.store.GetJob(ctx, id)
	if err != nil {
		return api.JobPlanResponse{}, err
	}

	switch job.Type {
	case domain.JobPinnedSync:
		if strings.TrimSpace(job.PinnedFolderID) == "" {
			return api.JobPlanResponse{}, fmt.Errorf("%w: pinned_sync job requires pinned_folder_id", domain.ErrInvalidInput)
		}
		pResp, err := a.PlanPinned(ctx, job.PinnedFolderID)
		if err != nil {
			return api.JobPlanResponse{}, err
		}
		return api.JobPlanResponse{JobID: job.ID, Plans: pResp.Plans}, nil

	case domain.JobCloudSync, domain.JobFanoutReplicate, domain.JobArchivePull:
		if strings.TrimSpace(job.Source.EndpointID) == "" || len(job.Targets) == 0 {
			return api.JobPlanResponse{}, fmt.Errorf("%w: job requires source and at least one target", domain.ErrInvalidInput)
		}
		srcProv, _, err := a.buildProvider(ctx, job.Source.EndpointID)
		if err != nil {
			return api.JobPlanResponse{}, err
		}
		defer func() { _ = srcProv.Close() }()

		mode := job.SyncMode
		if job.Type == domain.JobFanoutReplicate || job.Type == domain.JobArchivePull || mode == "" {
			mode = domain.SyncBackupAppend
		}
		policy := job.ConflictPolicy
		if policy == "" {
			policy = domain.ConflictKeepBoth
		}

		plans := make([]domain.SyncPlan, 0, len(job.Targets))
		for _, tgt := range job.Targets {
			plan, err := a.planJobTarget(ctx, job, srcProv, tgt, mode, policy)
			if err != nil {
				return api.JobPlanResponse{}, err
			}
			plans = append(plans, plan)
		}
		return api.JobPlanResponse{JobID: job.ID, Plans: plans}, nil

	default:
		return api.JobPlanResponse{}, fmt.Errorf("%w: unsupported job type %q", domain.ErrInvalidInput, job.Type)
	}
}

func (a *App) planJobTarget(
	ctx context.Context,
	job domain.SyncJob,
	srcProv provider.StorageProvider,
	tgt domain.EndpointRef,
	mode domain.SyncMode,
	policy domain.ConflictPolicy,
) (domain.SyncPlan, error) {
	dstProv, _, err := a.buildProvider(ctx, tgt.EndpointID)
	if err != nil {
		return domain.SyncPlan{}, err
	}
	defer func() { _ = dstProv.Close() }()

	req := syncer.DefaultPlanRequest()
	req.PairKey = fmt.Sprintf("job:%s:%s:%s->%s:%s", job.ID, job.Source.EndpointID, job.Source.Prefix, tgt.EndpointID, tgt.Prefix)
	req.Source = job.Source
	req.Target = tgt
	req.Mode = mode
	req.ConflictPolicy = policy
	req.IgnoreRules = job.IgnoreRules
	req.PreserveDeletes = job.PreserveDeletes

	res, err := a.syncer.Plan(ctx, req, srcProv, dstProv)
	if err != nil {
		return domain.SyncPlan{}, err
	}
	return res.Plan, nil
}

func (a *App) RunJob(ctx context.Context, id string) (api.TaskStartResponse, error) {
	job, err := a.store.GetJob(ctx, id)
	if err != nil {
		return api.TaskStartResponse{}, err
	}

	taskID, _ := a.startJobTask(a.bgCtx, job, "manual")
	return api.TaskStartResponse{
		TaskID: taskID,
		Status: string(domain.TaskQueued),
	}, nil
}

func (a *App) startJobTask(parent context.Context, job domain.SyncJob, triggerSource string) (string, <-chan error) {
	if parent == nil {
		parent = a.bgCtx
	}
	done := make(chan error, 1)
	primaryRunID := "run-" + uuid.NewString()

	taskID := a.taskMgr.Start(parent, string(job.Type), job.ID, primaryRunID, func(taskCtx context.Context, update func(domain.TaskProgress)) error {
		err := a.executeJob(taskCtx, job, primaryRunID, triggerSource, update)
		done <- err
		close(done)
		return err
	})
	return taskID, done
}

func (a *App) executeJob(
	ctx context.Context,
	job domain.SyncJob,
	primaryRunID, triggerSource string,
	update func(domain.TaskProgress),
) error {
	concurrency := job.Concurrency
	if concurrency <= 0 {
		concurrency = a.cfg.MaxWorkers
	}

	switch job.Type {
	case domain.JobPinnedSync:
		pf, err := a.store.GetPinnedFolder(ctx, job.PinnedFolderID)
		if err != nil {
			return err
		}
		return a.executePinnedSync(ctx, pf, job.ID, primaryRunID, triggerSource, update)

	case domain.JobCloudSync:
		if strings.TrimSpace(job.Source.EndpointID) == "" || len(job.Targets) == 0 {
			return fmt.Errorf("%w: cloud_sync job requires source and targets", domain.ErrInvalidInput)
		}
		srcProv, _, err := a.buildProvider(ctx, job.Source.EndpointID)
		if err != nil {
			return err
		}
		defer func() { _ = srcProv.Close() }()

		mode := job.SyncMode
		if mode == "" {
			mode = domain.SyncMirrorUp
		}
		policy := job.ConflictPolicy
		if policy == "" {
			policy = domain.ConflictKeepBoth
		}

		var errs []error
		for i, tgt := range job.Targets {
			if err := ctx.Err(); err != nil {
				errs = append(errs, err)
				break
			}
			runID := primaryRunID
			if i > 0 {
				runID = "run-" + uuid.NewString()
			}
			if err := a.executeSingleCloudSyncTarget(ctx, job, srcProv, tgt, mode, policy, concurrency, runID, triggerSource, update); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)

	case domain.JobFanoutReplicate:
		if strings.TrimSpace(job.Source.EndpointID) == "" || len(job.Targets) == 0 {
			return fmt.Errorf("%w: fanout_replicate job requires source and targets", domain.ErrInvalidInput)
		}
		pool := &providerPool{app: a}
		defer pool.closeAll()

		srcProv, _, err := pool.resolveWithEndpoint(ctx, job.Source.EndpointID)
		if err != nil {
			return err
		}

		targets := make([]replicator.Target, 0, len(job.Targets))
		for _, tgt := range job.Targets {
			dstProv, dstEp, err := pool.resolveWithEndpoint(ctx, tgt.EndpointID)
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

		res, err := a.replicator.FanOut(ctx, replicator.FanOutRequest{
			RunID: primaryRunID,
			JobID: job.ID,
			Sources: []replicator.SourceItem{{
				Prefix:      job.Source.Prefix,
				Provider:    srcProv,
				IgnoreRules: job.IgnoreRules,
			}},
			Targets:      targets,
			VerifySHA256: job.VerifySHA256,
			Concurrency:  concurrency,
			TempDir:      a.cfg.TempDir(),
			ProgressFn:   update,
		})
		if err != nil {
			return err
		}
		if res.ErrorsCount > 0 && res.Run.Status == "failed" {
			return fmt.Errorf("fanout job %s failed: %s", job.ID, res.Run.ErrorMessage)
		}
		return nil

	case domain.JobArchivePull:
		if strings.TrimSpace(job.Source.EndpointID) == "" || len(job.Targets) == 0 {
			return fmt.Errorf("%w: archive_pull job requires source and destination target", domain.ErrInvalidInput)
		}
		pool := &providerPool{app: a}
		defer pool.closeAll()

		srcProv, srcEp, err := pool.resolveWithEndpoint(ctx, job.Source.EndpointID)
		if err != nil {
			return err
		}
		dstRef := job.Targets[0]
		dstProv, _, err := pool.resolveWithEndpoint(ctx, dstRef.EndpointID)
		if err != nil {
			return err
		}

		res, err := a.replicator.ArchivePull(ctx, replicator.ArchivePullRequest{
			RunID: primaryRunID,
			Sources: []replicator.ArchivePullSource{{
				EndpointID: srcEp.ID,
				Slug:       sanitizeArchiveSlug(srcEp.Name, srcEp.ID),
				Prefix:     job.Source.Prefix,
				Provider:   srcProv,
			}},
			Dest:         dstProv,
			DestPrefix:   dstRef.Prefix,
			VerifySHA256: job.VerifySHA256,
			ProgressFn:   update,
		})
		if err != nil {
			return err
		}
		if res.ErrorsCount > 0 && res.Run.Status == "failed" {
			return fmt.Errorf("archive_pull job %s failed: %s", job.ID, res.Run.ErrorMessage)
		}
		return nil

	default:
		return fmt.Errorf("%w: unsupported job type %q", domain.ErrInvalidInput, job.Type)
	}
}

func (a *App) executeSingleCloudSyncTarget(
	ctx context.Context,
	job domain.SyncJob,
	srcProv provider.StorageProvider,
	tgt domain.EndpointRef,
	mode domain.SyncMode,
	policy domain.ConflictPolicy,
	concurrency int,
	runID, triggerSource string,
	update func(domain.TaskProgress),
) error {
	dstProv, _, err := a.buildProvider(ctx, tgt.EndpointID)
	if err != nil {
		return err
	}
	defer func() { _ = dstProv.Close() }()

	planReq := syncer.DefaultPlanRequest()
	planReq.PairKey = fmt.Sprintf("job:%s:%s:%s->%s:%s", job.ID, job.Source.EndpointID, job.Source.Prefix, tgt.EndpointID, tgt.Prefix)
	planReq.Source = job.Source
	planReq.Target = tgt
	planReq.Mode = mode
	planReq.ConflictPolicy = policy
	planReq.IgnoreRules = job.IgnoreRules
	planReq.PreserveDeletes = job.PreserveDeletes

	planRes, err := a.syncer.Plan(ctx, planReq, srcProv, dstProv)
	if err != nil {
		return err
	}

	_ = a.store.CreateRun(ctx, domain.JobRun{
		ID:            runID,
		JobID:         job.ID,
		TaskType:      string(domain.JobCloudSync),
		Status:        string(domain.TaskRunning),
		TriggerSource: triggerSource,
		FilesTotal:    int64(len(planRes.Plan.Actions)),
		BytesTotal:    planRes.Plan.Summary.TransferBytes,
		StartedAt:     time.Now().UTC(),
	})

	_, execErr := a.syncer.Execute(ctx, planRes, srcProv, dstProv, syncer.ExecuteOptions{
		RunID:            runID,
		JobID:            job.ID,
		Concurrency:      concurrency,
		VerifySHA256:     job.VerifySHA256,
		PreserveVersions: a.getPreserveVersionsDefault(),
		TempDir:          a.cfg.TempDir(),
		ProgressFn:       update,
	})
	return execErr
}

func (a *App) ListRuns(ctx context.Context, limit int) ([]domain.JobRun, error) {
	return a.store.ListRuns(ctx, "", limit)
}

func (a *App) GetRun(ctx context.Context, id string) (api.RunDetailResponse, error) {
	run, err := a.store.GetRun(ctx, id)
	if err != nil {
		return api.RunDetailResponse{}, err
	}
	items, err := a.store.ListRunItems(ctx, id, "")
	if err != nil {
		return api.RunDetailResponse{}, err
	}
	return api.RunDetailResponse{
		Run:   run,
		Items: items,
	}, nil
}

func (a *App) ListTasks(_ context.Context) ([]domain.TaskProgress, error) {
	active := a.taskMgr.ListActive()
	recent := a.taskMgr.ListRecent(50)

	// Deduplicate by TaskID, preferring recent terminal snapshots over stale active ones.
	recentByID := make(map[string]struct{}, len(recent))
	for _, r := range recent {
		recentByID[r.TaskID] = struct{}{}
	}

	out := make([]domain.TaskProgress, 0, len(active)+len(recent))
	for _, t := range active {
		if _, done := recentByID[t.TaskID]; !done {
			out = append(out, t)
		}
	}
	out = append(out, recent...)
	return out, nil
}

func (a *App) CancelTask(_ context.Context, id string) bool {
	return a.taskMgr.Cancel(id)
}

func (a *App) normalizeAndValidateJob(job *domain.SyncJob) error {
	job.Name = strings.TrimSpace(job.Name)
	if job.Name == "" {
		return fmt.Errorf("%w: job name is required", domain.ErrInvalidInput)
	}
	switch job.Type {
	case domain.JobPinnedSync, domain.JobCloudSync, domain.JobArchivePull, domain.JobFanoutReplicate:
	default:
		return fmt.Errorf("%w: invalid job type %q", domain.ErrInvalidInput, job.Type)
	}

	srcPrefix, err := provider.ValidateRelPath(job.Source.Prefix)
	if err != nil {
		return err
	}
	job.Source.Prefix = srcPrefix

	for i := range job.Targets {
		p, err := provider.ValidateRelPath(job.Targets[i].Prefix)
		if err != nil {
			return err
		}
		job.Targets[i].Prefix = p
	}

	if job.SyncMode != "" && !job.SyncMode.Valid() {
		return fmt.Errorf("%w: invalid sync_mode %q", domain.ErrInvalidInput, job.SyncMode)
	}
	if job.ConflictPolicy != "" && !job.ConflictPolicy.Valid() {
		return fmt.Errorf("%w: invalid conflict_policy %q", domain.ErrInvalidInput, job.ConflictPolicy)
	}
	if cronSpec := strings.TrimSpace(job.ScheduleCron); cronSpec != "" {
		if _, err := scheduler.ParseSchedule(cronSpec); err != nil {
			return fmt.Errorf("%w: invalid schedule_cron: %v", domain.ErrInvalidInput, err)
		}
		job.ScheduleCron = cronSpec
	}
	if job.Concurrency <= 0 {
		job.Concurrency = a.cfg.MaxWorkers
	}
	return nil
}
