package syncer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/security"
	"github.com/google/uuid"
	"golang.org/x/sync/errgroup"
)

var errArchiveSourceNotFound = errors.New("archive source not found")

// Execute applies a previously computed PlanResult across src and dst in safe phases:
// conflicts recorded -> mkdir top-down -> transfers/moves via bounded errgroup -> deletes bottom-up.
func (e *Engine) Execute(
	ctx context.Context,
	planRes PlanResult,
	src, dst provider.StorageProvider,
	opts ExecuteOptions,
) (ExecuteResult, error) {
	if e == nil || src == nil || dst == nil {
		return ExecuteResult{}, fmt.Errorf("execute sync: %w: engine, source, and target providers are required", domain.ErrInvalidInput)
	}
	if planRes.SafetyValveTriggered && !opts.OverrideSafetyValve {
		return ExecuteResult{}, fmt.Errorf("%w: %s", ErrSafetyValveTriggered, planRes.SafetyValveReason)
	}

	srcPrefix, err := provider.ValidateRelPath(planRes.Plan.Source.Prefix)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("execute sync source prefix: %w", err)
	}
	dstPrefix, err := provider.ValidateRelPath(planRes.Plan.Target.Prefix)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("execute sync target prefix: %w", err)
	}

	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = DefaultConcurrency
	}
	maxRetries := opts.MaxRetries
	if maxRetries == 0 {
		maxRetries = DefaultMaxRetries
	} else if maxRetries < 0 {
		maxRetries = 0
	}

	runID := opts.RunID
	if runID == "" {
		runID = uuid.NewString()
	}

	plan := planRes.Plan
	startedAt := e.nowFn()
	run := domain.JobRun{
		ID:            runID,
		JobID:         opts.JobID,
		TaskType:      "sync",
		Status:        string(domain.TaskRunning),
		TriggerSource: "syncer",
		DryRun:        false,
		FilesTotal:    int64(len(plan.Actions)),
		BytesTotal:    plan.Summary.TransferBytes,
		StartedAt:     startedAt,
	}

	if err := e.ensureRunRecord(ctx, run); err != nil {
		return ExecuteResult{}, err
	}

	tracker := &execTracker{
		engine:     e,
		runID:      runID,
		jobID:      opts.JobID,
		filesTotal: int64(len(plan.Actions)),
		bytesTotal: plan.Summary.TransferBytes,
		startedAt:  startedAt,
		progressFn: opts.ProgressFn,
	}
	tracker.emit(domain.TaskRunning, "starting", "")

	// Seed 3-way baseline for pre-existing identical entries discovered during Plan.
	if e.store != nil && len(planRes.seedBaseline) > 0 {
		for _, seed := range planRes.seedBaseline {
			if ctx.Err() != nil {
				break
			}
			if err := e.store.UpsertSyncState(ctx, seed); err != nil {
				if ctx.Err() != nil {
					break
				}
				tracker.recordFailure(fmt.Errorf("seed baseline sync state %q: %w", seed.RelPath, err))
			}
		}
	}

	// Prune stale baseline rows for entries absent on both sides.
	if e.store != nil && len(planRes.pruneBaseline) > 0 {
		for _, relPath := range planRes.pruneBaseline {
			if ctx.Err() != nil {
				break
			}
			if err := e.store.DeleteSyncState(ctx, plan.PairKey, relPath); err != nil {
				if ctx.Err() != nil {
					break
				}
				tracker.recordFailure(fmt.Errorf("prune baseline sync state %q: %w", relPath, err))
			}
		}
	}

	var (
		mkdirs    []domain.SyncAction
		transfers []domain.SyncAction
		deletes   []domain.SyncAction
		conflicts []domain.SyncAction
	)
	for _, a := range plan.Actions {
		switch a.Kind {
		case domain.ActionMkdirLocal, domain.ActionMkdirRemote:
			mkdirs = append(mkdirs, a)
		case domain.ActionUpload, domain.ActionDownload, domain.ActionMoveRemote, domain.ActionMoveLocal:
			transfers = append(transfers, a)
		case domain.ActionDeleteLocal, domain.ActionDeleteRemote:
			deletes = append(deletes, a)
		case domain.ActionConflict:
			conflicts = append(conflicts, a)
		}
	}
	sortActions(mkdirs)
	sortActions(deletes)

	// Phase 0: Record unresolved manual conflicts.
	for _, act := range conflicts {
		tracker.conflicts.Add(1)
		tracker.filesDone.Add(1)
		e.recordRunItem(ctx, domain.JobRunItem{
			RunID:            runID,
			RelPath:          act.RelPath,
			Action:           string(act.Kind),
			TargetEndpointID: plan.Target.EndpointID,
			Status:           "unresolved_conflict",
			Bytes:            act.Size,
			ErrorText:        act.Reason,
		})
		tracker.emit(domain.TaskRunning, "conflicts", act.RelPath)
	}

	// Phase 1: Create directories top-down.
	for _, act := range mkdirs {
		if ctx.Err() != nil {
			break
		}
		if err := e.execMkdir(ctx, plan, act, src, dst, srcPrefix, dstPrefix, maxRetries); err != nil {
			if ctx.Err() != nil {
				break
			}
			tracker.recordFailure(err)
			e.recordRunItem(ctx, domain.JobRunItem{
				RunID:            runID,
				RelPath:          act.RelPath,
				Action:           string(act.Kind),
				TargetEndpointID: actionTargetEndpoint(plan, act.Kind),
				Status:           "failed",
				ErrorText:        err.Error(),
			})
		} else {
			tracker.applied.Add(1)
			e.recordRunItem(ctx, domain.JobRunItem{
				RunID:            runID,
				RelPath:          act.RelPath,
				Action:           string(act.Kind),
				TargetEndpointID: actionTargetEndpoint(plan, act.Kind),
				Status:           "ok",
			})
		}
		tracker.filesDone.Add(1)
		tracker.emit(domain.TaskRunning, "mkdir", act.RelPath)
	}

	// Phase 2: Execute uploads, downloads, and server-side moves via bounded worker pool.
	if ctx.Err() == nil && len(transfers) > 0 {
		var eg errgroup.Group
		eg.SetLimit(concurrency)

		for _, act := range transfers {
			if ctx.Err() != nil {
				break
			}
			act := act
			eg.Go(func() error {
				if ctx.Err() != nil {
					return nil
				}
				shaHex, transferredBytes, execErr := e.execTransferOrMove(
					ctx, runID, plan, act, src, dst, srcPrefix, dstPrefix, opts.VerifySHA256, opts.PreserveVersions, maxRetries, opts.TempDir, tracker,
				)
				if execErr != nil {
					if ctx.Err() != nil {
						return nil
					}
					tracker.recordFailure(execErr)
					e.recordRunItem(ctx, domain.JobRunItem{
						RunID:            runID,
						RelPath:          act.RelPath,
						Action:           string(act.Kind),
						TargetEndpointID: actionTargetEndpoint(plan, act.Kind),
						Status:           "failed",
						Bytes:            transferredBytes,
						SHA256:           shaHex,
						ErrorText:        execErr.Error(),
					})
				} else {
					tracker.applied.Add(1)
					e.recordRunItem(ctx, domain.JobRunItem{
						RunID:            runID,
						RelPath:          act.RelPath,
						Action:           string(act.Kind),
						TargetEndpointID: actionTargetEndpoint(plan, act.Kind),
						Status:           "ok",
						Bytes:            transferredBytes,
						SHA256:           shaHex,
					})
				}
				tracker.filesDone.Add(1)
				tracker.emit(domain.TaskRunning, "transfer", act.RelPath)
				return nil
			})
		}
		_ = eg.Wait()
	}

	// Phase 3: Execute deletes bottom-up.
	if ctx.Err() == nil {
		for _, act := range deletes {
			if ctx.Err() != nil {
				break
			}
			if err := e.execDelete(ctx, plan, act, src, dst, srcPrefix, dstPrefix, opts.PreserveVersions, maxRetries, opts.TempDir); err != nil {
				if ctx.Err() != nil {
					break
				}
				tracker.recordFailure(err)
				e.recordRunItem(ctx, domain.JobRunItem{
					RunID:            runID,
					RelPath:          act.RelPath,
					Action:           string(act.Kind),
					TargetEndpointID: actionTargetEndpoint(plan, act.Kind),
					Status:           "failed",
					ErrorText:        err.Error(),
				})
			} else {
				tracker.applied.Add(1)
				e.recordRunItem(ctx, domain.JobRunItem{
					RunID:            runID,
					RelPath:          act.RelPath,
					Action:           string(act.Kind),
					TargetEndpointID: actionTargetEndpoint(plan, act.Kind),
					Status:           "ok",
				})
			}
			tracker.filesDone.Add(1)
			tracker.emit(domain.TaskRunning, "delete", act.RelPath)
		}
	}

	applied := int(tracker.applied.Load())
	failed := int(tracker.failed.Load())
	conflictCount := int(tracker.conflicts.Load())
	firstErr := tracker.firstError()

	var (
		finalState domain.TaskState
		retErr     error
	)
	switch {
	case ctx.Err() != nil:
		finalState = domain.TaskCanceled
		retErr = ctx.Err()
	case failed > 0:
		finalState = domain.TaskFailed
		retErr = firstErr
	default:
		finalState = domain.TaskCompleted
	}

	summaryPayload := map[string]any{
		"pair_key":  plan.PairKey,
		"mode":      plan.Mode,
		"applied":   applied,
		"failed":    failed,
		"conflicts": conflictCount,
		"skipped":   plan.Summary.Skipped,
	}
	summaryBytes, _ := json.Marshal(summaryPayload)

	run.Status = string(finalState)
	run.FilesDone = tracker.filesDone.Load()
	run.BytesDone = tracker.bytesDone.Load()
	run.ErrorsCount = failed
	run.SummaryJSON = string(summaryBytes)
	run.FinishedAt = e.nowFn()
	if retErr != nil {
		run.ErrorMessage = provider.ScrubErrorMessage(retErr.Error())
	}

	if e.store != nil {
		// Use a non-canceled context so final run status persists even after cancellation.
		persistCtx := context.WithoutCancel(ctx)
		if err := e.store.UpdateRun(persistCtx, run); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("update sync run %s: %w", run.ID, err))
		}
	}

	tracker.emit(finalState, string(finalState), "")

	return ExecuteResult{
		Run:       run,
		Applied:   applied,
		Failed:    failed,
		Conflicts: conflictCount,
	}, retErr
}

func (e *Engine) ensureRunRecord(ctx context.Context, run domain.JobRun) error {
	if e.store == nil {
		return nil
	}
	_, err := e.store.GetRun(ctx, run.ID)
	if err == nil {
		return nil
	}
	if !errors.Is(err, domain.ErrNotFound) {
		return fmt.Errorf("check run %s: %w", run.ID, err)
	}
	if err := e.store.CreateRun(ctx, run); err != nil {
		return fmt.Errorf("create run %s: %w", run.ID, err)
	}
	return nil
}

func (e *Engine) recordRunItem(ctx context.Context, item domain.JobRunItem) {
	if e.store == nil {
		return
	}
	item.ErrorText = provider.ScrubErrorMessage(item.ErrorText)
	if err := e.store.AddRunItem(context.WithoutCancel(ctx), item); err != nil {
		slog.Warn("record sync run item failed", "run_id", item.RunID, "rel_path", item.RelPath, "action", item.Action, "err", err)
	}
}

func (e *Engine) execMkdir(
	ctx context.Context,
	plan domain.SyncPlan,
	act domain.SyncAction,
	src, dst provider.StorageProvider,
	srcPrefix, dstPrefix string,
	maxRetries int,
) error {
	srcPath, err := provider.JoinRel(srcPrefix, act.RelPath)
	if err != nil {
		return err
	}
	dstPath, err := provider.JoinRel(dstPrefix, act.RelPath)
	if err != nil {
		return err
	}

	if act.Kind == domain.ActionMkdirRemote {
		if err := withRetry(ctx, maxRetries, e.retryBase, e.retryMax, func() error {
			return dst.MkdirAll(ctx, dstPath)
		}); err != nil {
			return fmt.Errorf("mkdir remote %q: %w", act.RelPath, err)
		}
	} else {
		if err := withRetry(ctx, maxRetries, e.retryBase, e.retryMax, func() error {
			return src.MkdirAll(ctx, srcPath)
		}); err != nil {
			return fmt.Errorf("mkdir local %q: %w", act.RelPath, err)
		}
	}

	if e.store != nil {
		now := e.nowFn()
		var localMod, remoteMod time.Time
		if act.LocalEntry != nil {
			localMod = act.LocalEntry.ModTime.UTC()
		} else {
			localMod = now
		}
		if act.RemoteEntry != nil {
			remoteMod = act.RemoteEntry.ModTime.UTC()
		} else {
			remoteMod = now
		}
		if err := e.store.UpsertSyncState(ctx, domain.SyncStateEntry{
			PairKey:       plan.PairKey,
			RelPath:       act.RelPath,
			IsDir:         true,
			LocalModTime:  localMod,
			RemoteModTime: remoteMod,
			LastSyncedAt:  now,
		}); err != nil {
			return fmt.Errorf("checkpoint mkdir sync state %q: %w", act.RelPath, err)
		}
	}
	return nil
}

func (e *Engine) execTransferOrMove(
	ctx context.Context,
	runID string,
	plan domain.SyncPlan,
	act domain.SyncAction,
	src, dst provider.StorageProvider,
	srcPrefix, dstPrefix string,
	verifySHA256 bool,
	preserveVersions bool,
	maxRetries int,
	tempDir string,
	tracker *execTracker,
) (string, int64, error) {
	switch act.Kind {
	case domain.ActionUpload:
		if act.Resolution == domain.ConflictKeepBoth && act.RemoteEntry != nil {
			// Remote is losing side; preserve it into a conflict sibling BEFORE overwriting remote.
			if err := e.preserveConflictSibling(ctx, runID, plan, act.RelPath, false, dst, dstPrefix, src, srcPrefix, verifySHA256, maxRetries, tempDir); err != nil {
				return "", 0, fmt.Errorf("preserve remote conflict copy for %q: %w", act.RelPath, err)
			}
		} else if preserveVersions && act.RemoteEntry != nil && !act.RemoteEntry.IsDir {
			if archErr := e.archiveExistingVersion(ctx, dst, dstPrefix, act.RelPath, false, maxRetries, tempDir); archErr != nil && !errors.Is(archErr, errArchiveSourceNotFound) {
				return "", 0, fmt.Errorf("archive previous remote version for %q: %w", act.RelPath, archErr)
			}
		}
		return e.transferFile(ctx, plan, act.RelPath, true, src, srcPrefix, dst, dstPrefix, verifySHA256, maxRetries, tracker)

	case domain.ActionDownload:
		if act.Resolution == domain.ConflictKeepBoth && act.LocalEntry != nil {
			// Local is losing side; preserve it into a conflict sibling BEFORE overwriting local.
			if err := e.preserveConflictSibling(ctx, runID, plan, act.RelPath, true, src, srcPrefix, dst, dstPrefix, verifySHA256, maxRetries, tempDir); err != nil {
				return "", 0, fmt.Errorf("preserve local conflict copy for %q: %w", act.RelPath, err)
			}
		} else if preserveVersions && act.LocalEntry != nil && !act.LocalEntry.IsDir {
			if archErr := e.archiveExistingVersion(ctx, src, srcPrefix, act.RelPath, false, maxRetries, tempDir); archErr != nil && !errors.Is(archErr, errArchiveSourceNotFound) {
				return "", 0, fmt.Errorf("archive previous local version for %q: %w", act.RelPath, archErr)
			}
		}
		return e.transferFile(ctx, plan, act.RelPath, false, dst, dstPrefix, src, srcPrefix, verifySHA256, maxRetries, tracker)

	case domain.ActionMoveRemote:
		return e.execMove(ctx, plan, act, src, dst, srcPrefix, dstPrefix, true, maxRetries)

	case domain.ActionMoveLocal:
		return e.execMove(ctx, plan, act, src, dst, srcPrefix, dstPrefix, false, maxRetries)

	default:
		return "", 0, fmt.Errorf("unsupported transfer action %q", act.Kind)
	}
}

// transferFile streams a single file from fromProv to toProv with retry, streaming SHA-256,
// optional post-write verification, and per-file SyncState checkpointing.
func (e *Engine) transferFile(
	ctx context.Context,
	plan domain.SyncPlan,
	relPath string,
	isUpload bool,
	fromProv provider.StorageProvider,
	fromPrefix string,
	toProv provider.StorageProvider,
	toPrefix string,
	verifySHA256 bool,
	maxRetries int,
	tracker *execTracker,
) (string, int64, error) {
	fromPath, err := provider.JoinRel(fromPrefix, relPath)
	if err != nil {
		return "", 0, err
	}
	toPath, err := provider.JoinRel(toPrefix, relPath)
	if err != nil {
		return "", 0, err
	}

	var (
		srcEntry    domain.Entry
		dstEntry    domain.Entry
		streamSHA   string
		bytesCopied int64
	)

	err = withRetry(ctx, maxRetries, e.retryBase, e.retryMax, func() error {
		rc, entry, openErr := fromProv.Open(ctx, fromPath, 0)
		if openErr != nil {
			return fmt.Errorf("open %q: %w", relPath, openErr)
		}
		defer rc.Close()

		h := sha256.New()
		hr := &hashingReader{ctx: ctx, r: rc, h: h}

		putOpts := provider.PutOptions{
			ModTime:        entry.ModTime.UTC(),
			ContentType:    entry.MimeType,
			ExpectedSHA256: entry.Hashes.SHA256,
			Overwrite:      true,
		}
		writtenEntry, putErr := toProv.Put(ctx, toPath, hr, entry.Size, putOpts)
		if putErr != nil {
			return fmt.Errorf("put %q: %w", relPath, putErr)
		}

		computedSHA := hex.EncodeToString(h.Sum(nil))
		if verifySHA256 {
			if vErr := verifyDestinationSHA256(ctx, toProv, toPath, writtenEntry, computedSHA); vErr != nil {
				return vErr
			}
		}

		srcEntry = entry
		dstEntry = writtenEntry
		streamSHA = computedSHA
		bytesCopied = hr.n
		return nil
	})
	if err != nil {
		return "", 0, err
	}

	if tracker != nil {
		tracker.bytesDone.Add(bytesCopied)
	}

	if e.store != nil {
		var localEntry, remoteEntry domain.Entry
		if isUpload {
			localEntry = srcEntry
			remoteEntry = dstEntry
		} else {
			localEntry = dstEntry
			remoteEntry = srcEntry
		}
		if err := e.store.UpsertSyncState(ctx, buildSyncedState(plan.PairKey, relPath, localEntry, remoteEntry, streamSHA, e.nowFn())); err != nil {
			return streamSHA, bytesCopied, fmt.Errorf("checkpoint sync state %q: %w", relPath, err)
		}
	}

	return streamSHA, bytesCopied, nil
}

// preserveConflictSibling copies the losing side's file to <stem>.conflict-<YYYYMMDD-HHMMSS><ext>
// on BOTH sides before the winner overwrites relPath, ensuring zero bytes are lost and both sides converge.
func (e *Engine) preserveConflictSibling(
	ctx context.Context,
	runID string,
	plan domain.SyncPlan,
	relPath string,
	loserIsLocal bool,
	loserProv provider.StorageProvider,
	loserPrefix string,
	winnerProv provider.StorageProvider,
	winnerPrefix string,
	verifySHA256 bool,
	maxRetries int,
	tempDir string,
) error {
	loserSrcPath, err := provider.JoinRel(loserPrefix, relPath)
	if err != nil {
		return err
	}

	var (
		spoolPath  string
		spoolSize  int64
		loserEntry domain.Entry
		shaHex     string
	)
	if err := withRetry(ctx, maxRetries, e.retryBase, e.retryMax, func() error {
		p, n, sha, entry, spoolErr := spoolProviderFile(ctx, loserProv, loserSrcPath, tempDir)
		if spoolErr != nil {
			return spoolErr
		}
		spoolPath = p
		spoolSize = n
		shaHex = sha
		loserEntry = entry
		return nil
	}); err != nil {
		return err
	}
	defer func() { _ = os.Remove(spoolPath) }()

	conflictRel := nextUniqueConflictPath(ctx, loserProv, loserPrefix, winnerProv, winnerPrefix, relPath, e.nowFn())
	loserDstPath, err := provider.JoinRel(loserPrefix, conflictRel)
	if err != nil {
		return err
	}
	winnerDstPath, err := provider.JoinRel(winnerPrefix, conflictRel)
	if err != nil {
		return err
	}

	putOpts := provider.PutOptions{
		ModTime:        loserEntry.ModTime.UTC(),
		ContentType:    loserEntry.MimeType,
		ExpectedSHA256: shaHex,
		Overwrite:      false,
	}

	var loserCopyEntry, winnerCopyEntry domain.Entry
	if err := withRetry(ctx, maxRetries, e.retryBase, e.retryMax, func() error {
		ent, putErr := putSpooledFile(ctx, loserProv, loserDstPath, spoolPath, spoolSize, putOpts)
		if putErr != nil {
			return putErr
		}
		if verifySHA256 {
			if vErr := verifyDestinationSHA256(ctx, loserProv, loserDstPath, ent, shaHex); vErr != nil {
				return vErr
			}
		}
		loserCopyEntry = ent
		return nil
	}); err != nil {
		return err
	}

	if err := withRetry(ctx, maxRetries, e.retryBase, e.retryMax, func() error {
		ent, putErr := putSpooledFile(ctx, winnerProv, winnerDstPath, spoolPath, spoolSize, putOpts)
		if putErr != nil {
			return putErr
		}
		if verifySHA256 {
			if vErr := verifyDestinationSHA256(ctx, winnerProv, winnerDstPath, ent, shaHex); vErr != nil {
				return vErr
			}
		}
		winnerCopyEntry = ent
		return nil
	}); err != nil {
		return err
	}

	if e.store != nil {
		var localCopy, remoteCopy domain.Entry
		if loserIsLocal {
			localCopy = loserCopyEntry
			remoteCopy = winnerCopyEntry
		} else {
			localCopy = winnerCopyEntry
			remoteCopy = loserCopyEntry
		}
		if err := e.store.UpsertSyncState(ctx, buildSyncedState(plan.PairKey, conflictRel, localCopy, remoteCopy, shaHex, e.nowFn())); err != nil {
			return fmt.Errorf("checkpoint conflict copy sync state %q: %w", conflictRel, err)
		}
	}

	targetEndpointID := plan.Target.EndpointID
	if loserIsLocal {
		targetEndpointID = plan.Source.EndpointID
	}
	e.recordRunItem(ctx, domain.JobRunItem{
		RunID:            runID,
		RelPath:          conflictRel,
		Action:           "conflict_copy",
		TargetEndpointID: targetEndpointID,
		Status:           "ok",
		Bytes:            spoolSize,
		SHA256:           shaHex,
	})
	return nil
}

// spoolProviderFile streams srcPath from p into an owner-only temp file while computing SHA-256.
// The temp file handle is always closed before returning; on error the file is removed.
func spoolProviderFile(
	ctx context.Context,
	p provider.StorageProvider,
	srcPath, tempDir string,
) (spoolPath string, size int64, shaHex string, entry domain.Entry, err error) {
	rc, ent, openErr := p.Open(ctx, srcPath, 0)
	if openErr != nil {
		return "", 0, "", domain.Entry{}, openErr
	}
	defer rc.Close()

	if tempDir != "" {
		if mkErr := os.MkdirAll(tempDir, 0o700); mkErr != nil {
			return "", 0, "", domain.Entry{}, fmt.Errorf("create temp spool dir %q: %w", tempDir, mkErr)
		}
	}

	tmp, createErr := os.CreateTemp(tempDir, "clouddock-spool-*")
	if createErr != nil {
		return "", 0, "", domain.Entry{}, fmt.Errorf("create spool file: %w", createErr)
	}
	spoolPath = tmp.Name()

	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(spoolPath)
		}
	}()

	if permErr := security.EnforceOwnerOnlyPerms(spoolPath); permErr != nil {
		_ = tmp.Close()
		return "", 0, "", domain.Entry{}, fmt.Errorf("restrict spool file permissions: %w", permErr)
	}

	h := sha256.New()
	var n int64
	var copyErr error
	func() {
		defer func() {
			if closeErr := tmp.Close(); closeErr != nil && copyErr == nil {
				copyErr = fmt.Errorf("close spool file: %w", closeErr)
			}
		}()
		n, copyErr = io.Copy(io.MultiWriter(tmp, h), &ctxReadWrapper{ctx: ctx, r: rc})
	}()
	if copyErr != nil {
		return "", 0, "", domain.Entry{}, copyErr
	}

	keep = true
	return spoolPath, n, hex.EncodeToString(h.Sum(nil)), ent, nil
}

// putSpooledFile uploads a spooled temp file to p, guaranteeing the file handle closes
// before returning (preventing Windows file lock failures when removing the spool file).
func putSpooledFile(
	ctx context.Context,
	p provider.StorageProvider,
	dstPath, spoolPath string,
	spoolSize int64,
	opts provider.PutOptions,
) (domain.Entry, error) {
	// #nosec G304 -- spoolPath created internally via os.CreateTemp
	f, err := os.Open(spoolPath)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("open conflict spool file: %w", err)
	}
	defer func() { _ = f.Close() }()
	return p.Put(ctx, dstPath, &ctxReadWrapper{ctx: ctx, r: f}, spoolSize, opts)
}

func (e *Engine) execMove(
	ctx context.Context,
	plan domain.SyncPlan,
	act domain.SyncAction,
	src, dst provider.StorageProvider,
	srcPrefix, dstPrefix string,
	isRemoteMove bool,
	maxRetries int,
) (string, int64, error) {
	var (
		moveProv   provider.StorageProvider
		movePrefix string
	)
	if isRemoteMove {
		moveProv = dst
		movePrefix = dstPrefix
	} else {
		moveProv = src
		movePrefix = srcPrefix
	}

	oldPath, err := provider.JoinRel(movePrefix, act.SrcRelPath)
	if err != nil {
		return "", 0, err
	}
	newPath, err := provider.JoinRel(movePrefix, act.RelPath)
	if err != nil {
		return "", 0, err
	}

	var movedEntry domain.Entry
	err = withRetry(ctx, maxRetries, e.retryBase, e.retryMax, func() error {
		if moveErr := moveProv.Move(ctx, oldPath, newPath); moveErr != nil {
			return fmt.Errorf("move %q -> %q: %w", act.SrcRelPath, act.RelPath, moveErr)
		}
		st, statErr := moveProv.Stat(ctx, newPath)
		if statErr == nil {
			movedEntry = st
		}
		return nil
	})
	if err != nil {
		return "", 0, err
	}

	var sha string
	if movedEntry.Hashes.SHA256 != "" {
		sha = movedEntry.Hashes.SHA256
	} else if act.LocalEntry != nil && act.LocalEntry.Hashes.SHA256 != "" {
		sha = act.LocalEntry.Hashes.SHA256
	} else if act.RemoteEntry != nil && act.RemoteEntry.Hashes.SHA256 != "" {
		sha = act.RemoteEntry.Hashes.SHA256
	}

	if e.store != nil {
		if err := e.store.DeleteSyncState(ctx, plan.PairKey, act.SrcRelPath); err != nil {
			return sha, 0, fmt.Errorf("delete old move sync state %q: %w", act.SrcRelPath, err)
		}
		var localEntry, remoteEntry domain.Entry
		if isRemoteMove {
			if act.LocalEntry != nil {
				localEntry = *act.LocalEntry
			}
			remoteEntry = movedEntry
			if remoteEntry.Path == "" && act.RemoteEntry != nil {
				remoteEntry = *act.RemoteEntry
				remoteEntry.Path = newPath
			}
		} else {
			localEntry = movedEntry
			if localEntry.Path == "" && act.LocalEntry != nil {
				localEntry = *act.LocalEntry
				localEntry.Path = newPath
			}
			if act.RemoteEntry != nil {
				remoteEntry = *act.RemoteEntry
			}
		}
		if err := e.store.UpsertSyncState(ctx, buildSyncedState(plan.PairKey, act.RelPath, localEntry, remoteEntry, sha, e.nowFn())); err != nil {
			return sha, 0, fmt.Errorf("checkpoint move sync state %q: %w", act.RelPath, err)
		}
	}
	return sha, 0, nil
}

func (e *Engine) execDelete(
	ctx context.Context,
	plan domain.SyncPlan,
	act domain.SyncAction,
	src, dst provider.StorageProvider,
	srcPrefix, dstPrefix string,
	preserveVersions bool,
	maxRetries int,
	tempDir string,
) error {
	var (
		delProv   provider.StorageProvider
		delPrefix string
		isFile    bool
	)
	if act.Kind == domain.ActionDeleteRemote {
		delProv = dst
		delPrefix = dstPrefix
		isFile = act.RemoteEntry != nil && !act.RemoteEntry.IsDir
	} else {
		delProv = src
		delPrefix = srcPrefix
		isFile = act.LocalEntry != nil && !act.LocalEntry.IsDir
	}

	fullPath, err := provider.JoinRel(delPrefix, act.RelPath)
	if err != nil {
		return err
	}

	if preserveVersions && isFile {
		if archErr := e.archiveExistingVersion(ctx, delProv, delPrefix, act.RelPath, true, maxRetries, tempDir); archErr != nil {
			if !errors.Is(archErr, errArchiveSourceNotFound) {
				return fmt.Errorf("archive deleted version %q: %w", act.RelPath, archErr)
			}
		} else {
			if e.store != nil {
				if err := e.store.DeleteSyncState(ctx, plan.PairKey, act.RelPath); err != nil {
					return fmt.Errorf("delete sync state %q: %w", act.RelPath, err)
				}
			}
			return nil
		}
	}

	err = withRetry(ctx, maxRetries, e.retryBase, e.retryMax, func() error {
		delErr := delProv.Delete(ctx, fullPath, false)
		if errors.Is(delErr, domain.ErrNotFound) {
			return nil
		}
		return delErr
	})
	if err != nil {
		return fmt.Errorf("delete %q: %w", act.RelPath, err)
	}

	if e.store != nil {
		if err := e.store.DeleteSyncState(ctx, plan.PairKey, act.RelPath); err != nil {
			return fmt.Errorf("delete sync state %q: %w", act.RelPath, err)
		}
	}
	return nil
}

// archiveExistingVersion copies or moves an existing file into .clouddock_versions/<UTC_TS>/<relPath>
// before overwriting or deleting it, protecting users against accidental overwrites and ransomware.
func (e *Engine) archiveExistingVersion(
	ctx context.Context,
	p provider.StorageProvider,
	prefix, relPath string,
	moveOriginal bool,
	maxRetries int,
	tempDir string,
) error {
	srcPath, err := provider.JoinRel(prefix, relPath)
	if err != nil {
		return err
	}

	// Confirm the live source exists before touching archive paths so destination ErrNotFound
	// can never be mistaken for a missing source.
	var srcNotFoundErr error
	if err := withRetry(ctx, maxRetries, e.retryBase, e.retryMax, func() error {
		_, statErr := p.Stat(ctx, srcPath)
		if errors.Is(statErr, domain.ErrNotFound) {
			srcNotFoundErr = fmt.Errorf("%w: %w", errArchiveSourceNotFound, statErr)
			return nil
		}
		if errors.Is(statErr, domain.ErrUnsupported) {
			return nil
		}
		return statErr
	}); err != nil {
		return fmt.Errorf("stat archive source %q: %w", srcPath, err)
	}
	if srcNotFoundErr != nil {
		return srcNotFoundErr
	}

	verPath, err := nextUniqueArchivePath(ctx, p, prefix, relPath, e.nowFn())
	if err != nil {
		return err
	}
	if parent := provider.ParentRel(verPath); parent != "" {
		if err := withRetry(ctx, maxRetries, e.retryBase, e.retryMax, func() error {
			return p.MkdirAll(ctx, parent)
		}); err != nil {
			return fmt.Errorf("mkdir archive dir %q: %w", parent, err)
		}
	}

	if moveOriginal && p.Capabilities().SupportsServerMove {
		moveErr := withRetry(ctx, maxRetries, e.retryBase, e.retryMax, func() error {
			return p.Move(ctx, srcPath, verPath)
		})
		if moveErr == nil {
			return nil
		}
		if errors.Is(moveErr, domain.ErrNotFound) {
			if _, statErr := p.Stat(ctx, srcPath); errors.Is(statErr, domain.ErrNotFound) {
				return fmt.Errorf("%w: %w", errArchiveSourceNotFound, statErr)
			}
		}
		// Fall through to spool copy + verify + delete if server move failed.
	}

	var (
		spoolPath string
		size      int64
		shaHex    string
		ent       domain.Entry
	)
	if err := withRetry(ctx, maxRetries, e.retryBase, e.retryMax, func() error {
		sp, n, sha, entry, spoolErr := spoolProviderFile(ctx, p, srcPath, tempDir)
		if spoolErr != nil {
			if errors.Is(spoolErr, domain.ErrNotFound) {
				srcNotFoundErr = fmt.Errorf("%w: %w", errArchiveSourceNotFound, spoolErr)
				return nil
			}
			return spoolErr
		}
		spoolPath = sp
		size = n
		shaHex = sha
		ent = entry
		return nil
	}); err != nil {
		return err
	}
	if srcNotFoundErr != nil {
		return srcNotFoundErr
	}
	defer func() { _ = os.Remove(spoolPath) }()

	var putEnt domain.Entry
	err = withRetry(ctx, maxRetries, e.retryBase, e.retryMax, func() error {
		uploaded, putErr := putSpooledFile(ctx, p, verPath, spoolPath, size, provider.PutOptions{
			ModTime:        ent.ModTime.UTC(),
			ContentType:    ent.MimeType,
			ExpectedSHA256: shaHex,
			Overwrite:      false,
		})
		if putErr != nil {
			return putErr
		}
		putEnt = uploaded
		return nil
	})
	if err != nil {
		return fmt.Errorf("put archived version %q: %w", verPath, err)
	}

	if err := withRetry(ctx, maxRetries, e.retryBase, e.retryMax, func() error {
		return verifyDestinationSHA256(ctx, p, verPath, putEnt, shaHex)
	}); err != nil {
		return fmt.Errorf("verify archived version %q: %w", verPath, err)
	}

	if moveOriginal {
		return withRetry(ctx, maxRetries, e.retryBase, e.retryMax, func() error {
			delErr := p.Delete(ctx, srcPath, false)
			if errors.Is(delErr, domain.ErrNotFound) {
				return nil
			}
			return delErr
		})
	}
	return nil
}

func nextUniqueArchivePath(
	ctx context.Context,
	p provider.StorageProvider,
	prefix, relPath string,
	ts time.Time,
) (string, error) {
	baseStamp := ts.UTC().Format("20060102-150405.000")
	for attempt := 1; attempt <= 1000; attempt++ {
		stamp := baseStamp
		if attempt > 1 {
			stamp = fmt.Sprintf("%s-%d", baseStamp, attempt)
		}
		verRel := ".clouddock_versions/" + stamp + "/" + relPath
		verPath, err := provider.JoinRel(prefix, verRel)
		if err != nil {
			return "", err
		}
		_, statErr := p.Stat(ctx, verPath)
		if errors.Is(statErr, domain.ErrNotFound) || errors.Is(statErr, domain.ErrUnsupported) {
			return verPath, nil
		}
		if statErr == nil {
			continue
		}
		return "", fmt.Errorf("probe archive path %q: %w", verPath, statErr)
	}
	return "", fmt.Errorf("archive version path collision exhausted for %q", relPath)
}

func supportsTrustedSHA256(p provider.StorageProvider) bool {
	if p.Kind() == domain.ProviderLocal {
		return true
	}
	return slices.Contains(p.Capabilities().NativeHashes, domain.HashSHA256)
}

func verifyDestinationSHA256(
	ctx context.Context,
	p provider.StorageProvider,
	fullPath string,
	putEntry domain.Entry,
	expectedSHA string,
) error {
	if supportsTrustedSHA256(p) {
		if putEntry.Hashes.SHA256 != "" {
			if !strings.EqualFold(putEntry.Hashes.SHA256, expectedSHA) {
				return fmt.Errorf("sha256 verification failed for %q: expected %s, got %s", fullPath, expectedSHA, putEntry.Hashes.SHA256)
			}
			return nil
		}

		if st, err := p.Stat(ctx, fullPath); err == nil && st.Hashes.SHA256 != "" {
			if !strings.EqualFold(st.Hashes.SHA256, expectedSHA) {
				return fmt.Errorf("sha256 verification failed for %q: expected %s, got %s", fullPath, expectedSHA, st.Hashes.SHA256)
			}
			return nil
		}
	}

	rc, _, err := p.Open(ctx, fullPath, 0)
	if err != nil {
		return fmt.Errorf("readback open for sha256 verification %q: %w", fullPath, err)
	}
	defer rc.Close()

	h := sha256.New()
	if _, err := io.Copy(h, &ctxReadWrapper{ctx: ctx, r: rc}); err != nil {
		return fmt.Errorf("readback hash %q: %w", fullPath, err)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, expectedSHA) {
		return fmt.Errorf("sha256 readback mismatch for %q: expected %s, got %s", fullPath, expectedSHA, got)
	}
	return nil
}

func buildSyncedState(
	pairKey, relPath string,
	localEntry, remoteEntry domain.Entry,
	shaHex string,
	now time.Time,
) domain.SyncStateEntry {
	localSHA := shaHex
	if localSHA == "" {
		localSHA = localEntry.Hashes.SHA256
	}
	remoteSHA := shaHex
	if remoteSHA == "" {
		remoteSHA = remoteEntry.Hashes.SHA256
	}
	return domain.SyncStateEntry{
		PairKey:        pairKey,
		RelPath:        relPath,
		IsDir:          localEntry.IsDir || remoteEntry.IsDir,
		LocalSize:      localEntry.Size,
		LocalModTime:   localEntry.ModTime.UTC(),
		LocalSHA256:    localSHA,
		RemoteSize:     remoteEntry.Size,
		RemoteModTime:  remoteEntry.ModTime.UTC(),
		RemoteETag:     remoteEntry.ETag,
		RemoteNativeID: remoteEntry.NativeID,
		RemoteSHA256:   remoteSHA,
		RemoteMD5:      remoteEntry.Hashes.MD5,
		LastSyncedAt:   now,
	}
}

func conflictSiblingPath(relPath string, ts time.Time, suffix int) string {
	dir := path.Dir(relPath)
	base := path.Base(relPath)
	ext := path.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	if stem == "" {
		stem = base
		ext = ""
	}
	stamp := ts.UTC().Format("20060102-150405")
	var name string
	if suffix <= 0 {
		name = fmt.Sprintf("%s.conflict-%s%s", stem, stamp, ext)
	} else {
		name = fmt.Sprintf("%s.conflict-%s-%d%s", stem, stamp, suffix, ext)
	}
	if dir == "." || dir == "/" || dir == "" {
		return name
	}
	return path.Join(dir, name)
}

func nextUniqueConflictPath(
	ctx context.Context,
	p1 provider.StorageProvider, prefix1 string,
	p2 provider.StorageProvider, prefix2 string,
	relPath string,
	ts time.Time,
) string {
	for i := 0; i < 100; i++ {
		cand := conflictSiblingPath(relPath, ts, i)
		full1, err1 := provider.JoinRel(prefix1, cand)
		full2, err2 := provider.JoinRel(prefix2, cand)
		if err1 != nil || err2 != nil {
			continue
		}
		_, s1 := p1.Stat(ctx, full1)
		_, s2 := p2.Stat(ctx, full2)
		if errors.Is(s1, domain.ErrNotFound) && errors.Is(s2, domain.ErrNotFound) {
			return cand
		}
	}
	return conflictSiblingPath(relPath, ts, int(time.Now().UnixNano()%100000))
}

func actionTargetEndpoint(plan domain.SyncPlan, kind domain.ActionKind) string {
	switch kind {
	case domain.ActionDownload, domain.ActionDeleteLocal, domain.ActionMkdirLocal, domain.ActionMoveLocal:
		return plan.Source.EndpointID
	default:
		return plan.Target.EndpointID
	}
}

type hashingReader struct {
	ctx context.Context
	r   io.Reader
	h   hash.Hash
	n   int64
}

func (hr *hashingReader) Read(p []byte) (int, error) {
	if err := hr.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := hr.r.Read(p)
	if n > 0 {
		hr.n += int64(n)
		_, _ = hr.h.Write(p[:n])
	}
	return n, err
}

type ctxReadWrapper struct {
	ctx context.Context
	r   io.Reader
}

func (cr *ctxReadWrapper) Read(p []byte) (int, error) {
	if err := cr.ctx.Err(); err != nil {
		return 0, err
	}
	return cr.r.Read(p)
}

type execTracker struct {
	engine     *Engine
	runID      string
	jobID      string
	filesTotal int64
	bytesTotal int64
	startedAt  time.Time
	progressFn func(domain.TaskProgress)

	applied   atomic.Int64
	failed    atomic.Int64
	conflicts atomic.Int64
	filesDone atomic.Int64
	bytesDone atomic.Int64

	errMu    sync.Mutex
	firstErr error
	lastErr  string
}

func (t *execTracker) recordFailure(err error) {
	t.failed.Add(1)
	t.errMu.Lock()
	if t.firstErr == nil {
		t.firstErr = err
	}
	t.lastErr = provider.ScrubErrorMessage(err.Error())
	t.errMu.Unlock()
}

func (t *execTracker) firstError() error {
	t.errMu.Lock()
	defer t.errMu.Unlock()
	return t.firstErr
}

func (t *execTracker) emit(state domain.TaskState, phase, currentItem string) {
	if t.progressFn == nil && (t.engine == nil || t.engine.bus == nil) {
		return
	}

	now := t.engine.nowFn()
	bytesDone := t.bytesDone.Load()
	elapsed := now.Sub(t.startedAt).Seconds()
	var speedBps, etaSec int64
	if elapsed > 0 && bytesDone > 0 {
		speedBps = int64(float64(bytesDone) / elapsed)
		if speedBps > 0 && t.bytesTotal > bytesDone {
			etaSec = (t.bytesTotal - bytesDone) / speedBps
		}
	}

	t.errMu.Lock()
	lastErr := t.lastErr
	t.errMu.Unlock()

	tp := domain.TaskProgress{
		TaskID:      t.runID,
		RunID:       t.runID,
		JobID:       t.jobID,
		Kind:        "sync",
		State:       state,
		Phase:       phase,
		FilesDone:   t.filesDone.Load(),
		FilesTotal:  t.filesTotal,
		BytesDone:   bytesDone,
		BytesTotal:  t.bytesTotal,
		SpeedBps:    speedBps,
		ETASeconds:  etaSec,
		CurrentItem: currentItem,
		ErrorsCount: int(t.failed.Load()),
		LastError:   lastErr,
		StartedAt:   t.startedAt,
		UpdatedAt:   now,
	}

	if t.progressFn != nil {
		t.progressFn(tp)
	}
	if t.engine != nil && t.engine.bus != nil {
		t.engine.bus.Publish("task.progress", tp)
	}
}
