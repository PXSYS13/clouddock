package replicator

import (
	"context"
	"crypto/md5" // #nosec G501 -- secondary non-cryptographic ETag compatibility checksum; SHA-256 enforces integrity
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/events"
	"github.com/PXSYS13/clouddock/internal/filter"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/store"
)

// Target represents a single destination endpoint and prefix for fan-out replication.
type Target struct {
	EndpointID   string
	EndpointName string
	Prefix       string
	Provider     provider.StorageProvider
}

// SourceItem represents a source cloud prefix or SugarSync-style pinned local folder.
type SourceItem struct {
	Label       string
	Prefix      string
	Provider    provider.StorageProvider
	IgnoreRules []string
}

// FanOutRequest configures a 1..M source to 1..N target replication run.
type FanOutRequest struct {
	RunID        string
	JobID        string
	Sources      []SourceItem
	Targets      []Target
	VerifySHA256 bool
	Concurrency  int
	TempDir      string
	ProgressFn   func(domain.TaskProgress)
}

// FanOutResult reports run-level and per-target outcomes for FanOut and ArchivePull.
type FanOutResult struct {
	Run          domain.JobRun
	TargetStates map[string]domain.TargetTransferState
	TotalFiles   int64
	TotalBytes   int64
	ErrorsCount  int
}

// Engine executes 3-2-1 fan-out replication and one-click cloud archive pulls.
type Engine struct {
	store *store.Store
	bus   *events.Bus
}

// New constructs a replication engine backed by an optional store and event bus.
func New(st *store.Store, bus *events.Bus) *Engine {
	return &Engine{
		store: st,
		bus:   bus,
	}
}

type validatedSource struct {
	SourceItem
	cleanPrefix string
	cleanLabel  string
}

type validatedTarget struct {
	Target
	cleanPrefix string
}

type sourceFile struct {
	sourceIdx  int
	source     provider.StorageProvider
	srcPath    string
	logicalRel string
	entry      domain.Entry
}

type fanOutState struct {
	mu           sync.Mutex
	runID        string
	jobID        string
	kind         string
	startedAt    time.Time
	filesTotal   int64
	bytesTotal   int64
	filesDone    int64
	bytesDone    int64
	errorsCount  int
	lastError    string
	targetStates map[string]domain.TargetTransferState
	targetErrors map[string]int
}

func newFanOutState(runID, jobID, kind string, startedAt time.Time, targets []validatedTarget) *fanOutState {
	ts := make(map[string]domain.TargetTransferState, len(targets))
	te := make(map[string]int, len(targets))
	for _, t := range targets {
		ts[t.EndpointID] = domain.TargetTransferState{
			EndpointID:   t.EndpointID,
			EndpointName: t.EndpointName,
			State:        domain.TaskScanning,
		}
		te[t.EndpointID] = 0
	}
	return &fanOutState{
		runID:        runID,
		jobID:        jobID,
		kind:         kind,
		startedAt:    startedAt,
		targetStates: ts,
		targetErrors: te,
	}
}

func (s *fanOutState) setTotals(fileCount, byteCount int64, targetCount int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.filesTotal = fileCount * int64(targetCount)
	s.bytesTotal = byteCount * int64(targetCount)
	for id, st := range s.targetStates {
		st.FilesTotal = fileCount
		st.BytesTotal = byteCount
		st.State = domain.TaskRunning
		s.targetStates[id] = st
	}
}

func (s *fanOutState) recordTargetSuccess(endpointID string, size int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.targetStates[endpointID]
	st.FilesDone++
	st.BytesDone += size
	s.targetStates[endpointID] = st
	s.filesDone++
	s.bytesDone += size
}

func (s *fanOutState) recordTargetError(endpointID, errMsg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.targetStates[endpointID]
	st.Error = errMsg
	s.targetStates[endpointID] = st
	s.targetErrors[endpointID]++
	s.errorsCount++
	s.lastError = errMsg
}

func (s *fanOutState) snapshotProgress(state domain.TaskState, phase, currentItem string) domain.TaskProgress {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshotProgressLocked(state, phase, currentItem)
}

func (s *fanOutState) snapshotProgressLocked(state domain.TaskState, phase, currentItem string) domain.TaskProgress {
	now := time.Now().UTC()
	tsCopy := make(map[string]domain.TargetTransferState, len(s.targetStates))
	for k, v := range s.targetStates {
		tsCopy[k] = v
	}

	var speedBps int64
	var etaSec int64
	if elapsed := now.Sub(s.startedAt).Seconds(); elapsed > 0 && s.bytesDone > 0 {
		speedBps = int64(float64(s.bytesDone) / elapsed)
		if speedBps > 0 && s.bytesTotal > s.bytesDone {
			etaSec = (s.bytesTotal - s.bytesDone) / speedBps
		}
	}

	return domain.TaskProgress{
		TaskID:       s.runID,
		RunID:        s.runID,
		JobID:        s.jobID,
		Kind:         s.kind,
		State:        state,
		Phase:        phase,
		FilesDone:    s.filesDone,
		FilesTotal:   s.filesTotal,
		BytesDone:    s.bytesDone,
		BytesTotal:   s.bytesTotal,
		SpeedBps:     speedBps,
		ETASeconds:   etaSec,
		CurrentItem:  currentItem,
		TargetStates: tsCopy,
		ErrorsCount:  s.errorsCount,
		LastError:    s.lastError,
		StartedAt:    s.startedAt,
		UpdatedAt:    now,
	}
}

func (s *fanOutState) finalize(verifySHA256 bool, canceled bool) (runStatus string, taskState domain.TaskState, targetCopy map[string]domain.TargetTransferState) {
	s.mu.Lock()
	defer s.mu.Unlock()

	succeededTargets := 0
	failedTargets := 0
	for id, st := range s.targetStates {
		if s.targetErrors[id] > 0 {
			st.State = domain.TaskFailed
			st.Verified = false
			failedTargets++
		} else if canceled && (st.FilesDone < st.FilesTotal || st.State == domain.TaskScanning) {
			st.State = domain.TaskCanceled
			st.Verified = false
		} else {
			st.State = domain.TaskCompleted
			st.Verified = verifySHA256
			succeededTargets++
		}
		s.targetStates[id] = st
	}

	switch {
	case canceled:
		runStatus = "canceled"
		taskState = domain.TaskCanceled
	case s.errorsCount == 0:
		runStatus = "completed"
		taskState = domain.TaskCompleted
	case succeededTargets > 0 && failedTargets > 0:
		runStatus = "partial"
		taskState = domain.TaskCompleted
	default:
		runStatus = "failed"
		taskState = domain.TaskFailed
	}

	targetCopy = make(map[string]domain.TargetTransferState, len(s.targetStates))
	for k, v := range s.targetStates {
		targetCopy[k] = v
	}
	return runStatus, taskState, targetCopy
}

// FanOut replicates all non-ignored files from req.Sources concurrently to all req.Targets.
// Each source file is read and hashed once into a 0600 temp spool file, then fanned out in
// parallel with partial-failure isolation across targets.
func (e *Engine) FanOut(ctx context.Context, req FanOutRequest) (FanOutResult, error) {
	sources, targets, err := validateFanOutRequest(req)
	if err != nil {
		return FanOutResult{}, err
	}

	runID := req.RunID
	if runID == "" {
		runID = generateRunID("fanout")
	}

	tempDir := req.TempDir
	if tempDir == "" {
		tempDir = os.TempDir()
	}
	if err := os.MkdirAll(tempDir, 0o700); err != nil {
		return FanOutResult{}, fmt.Errorf("create temp spool dir %q: %w", tempDir, err)
	}

	startedAt := time.Now().UTC()
	run := domain.JobRun{
		ID:            runID,
		JobID:         req.JobID,
		TaskType:      string(domain.JobFanoutReplicate),
		Status:        "running",
		TriggerSource: "manual",
		StartedAt:     startedAt,
	}
	if e.store != nil {
		if err := e.store.CreateRun(ctx, run); err != nil {
			return FanOutResult{}, fmt.Errorf("create fanout run: %w", err)
		}
	}

	st := newFanOutState(runID, req.JobID, string(domain.JobFanoutReplicate), startedAt, targets)
	e.emitProgress(req.ProgressFn, st.snapshotProgress(domain.TaskScanning, "scanning", ""))

	files, totalBytes, err := collectFanOutFiles(ctx, sources)
	if err != nil {
		isCanceled := ctx.Err() != nil
		status := "failed"
		taskState := domain.TaskFailed
		errsCount := 1
		if isCanceled {
			status = "canceled"
			taskState = domain.TaskCanceled
			errsCount = 0
			st.mu.Lock()
			for id, ts := range st.targetStates {
				ts.State = domain.TaskCanceled
				st.targetStates[id] = ts
			}
			st.mu.Unlock()
		}
		run.Status = status
		run.ErrorsCount = errsCount
		run.ErrorMessage = err.Error()
		run.FinishedAt = time.Now().UTC()
		retErr := err
		if e.store != nil {
			if updateErr := e.store.UpdateRun(context.WithoutCancel(ctx), run); updateErr != nil {
				retErr = errors.Join(retErr, fmt.Errorf("update fanout run: %w", updateErr))
			}
		}
		e.emitProgress(req.ProgressFn, st.snapshotProgress(taskState, status, ""))
		return FanOutResult{
			Run:          run,
			TargetStates: copyTargetStates(st.targetStates),
			ErrorsCount:  errsCount,
		}, retErr
	}

	totalFiles := int64(len(files))
	st.setTotals(totalFiles, totalBytes, len(targets))
	e.emitProgress(req.ProgressFn, st.snapshotProgress(domain.TaskRunning, "replicating", ""))

	concurrency := req.Concurrency
	if concurrency <= 0 {
		concurrency = 4
	}
	fileWorkers := max(1, concurrency/len(targets))
	if fileWorkers > len(files) && len(files) > 0 {
		fileWorkers = len(files)
	}

	fileCh := make(chan sourceFile)
	var fileWG sync.WaitGroup
	for range fileWorkers {
		fileWG.Add(1)
		go func() {
			defer fileWG.Done()
			for sf := range fileCh {
				if ctx.Err() != nil {
					continue
				}
				e.replicateSingleFile(ctx, runID, tempDir, sf, targets, req.VerifySHA256, st, req.ProgressFn)
			}
		}()
	}

feedLoop:
	for _, sf := range files {
		select {
		case <-ctx.Done():
			break feedLoop
		case fileCh <- sf:
		}
	}
	close(fileCh)
	fileWG.Wait()

	canceled := ctx.Err() != nil
	runStatus, taskState, finalTargets := st.finalize(req.VerifySHA256, canceled)

	summaryBytes, _ := json.Marshal(finalTargets)
	run.Status = runStatus
	run.FilesDone = st.filesDone
	run.FilesTotal = st.filesTotal
	run.BytesDone = st.bytesDone
	run.BytesTotal = st.bytesTotal
	run.ErrorsCount = st.errorsCount
	run.SummaryJSON = string(summaryBytes)
	run.FinishedAt = time.Now().UTC()
	if canceled && run.ErrorMessage == "" {
		run.ErrorMessage = ctx.Err().Error()
	} else if st.lastError != "" {
		run.ErrorMessage = st.lastError
	}

	if e.store != nil {
		if err := e.store.UpdateRun(context.WithoutCancel(ctx), run); err != nil {
			retErr := fmt.Errorf("update fanout run: %w", err)
			if canceled {
				retErr = errors.Join(ctx.Err(), retErr)
			}
			return FanOutResult{
				Run:          run,
				TargetStates: finalTargets,
				TotalFiles:   totalFiles,
				TotalBytes:   totalBytes,
				ErrorsCount:  st.errorsCount,
			}, retErr
		}
	}

	e.emitProgress(req.ProgressFn, st.snapshotProgress(taskState, runStatus, ""))

	res := FanOutResult{
		Run:          run,
		TargetStates: finalTargets,
		TotalFiles:   totalFiles,
		TotalBytes:   totalBytes,
		ErrorsCount:  st.errorsCount,
	}
	if canceled {
		return res, ctx.Err()
	}
	return res, nil
}

func validateFanOutRequest(req FanOutRequest) ([]validatedSource, []validatedTarget, error) {
	if len(req.Sources) == 0 {
		return nil, nil, fmt.Errorf("fanout requires at least one source: %w", domain.ErrInvalidInput)
	}
	if len(req.Targets) == 0 {
		return nil, nil, fmt.Errorf("fanout requires at least one target: %w", domain.ErrInvalidInput)
	}

	sources := make([]validatedSource, 0, len(req.Sources))
	for i, s := range req.Sources {
		if s.Provider == nil {
			return nil, nil, fmt.Errorf("source %d provider is nil: %w", i, domain.ErrInvalidInput)
		}
		cleanPrefix, err := provider.ValidateRelPath(s.Prefix)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid source %d prefix %q: %w", i, s.Prefix, err)
		}
		cleanLabel, err := provider.ValidateRelPath(s.Label)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid source %d label %q: %w", i, s.Label, err)
		}
		sources = append(sources, validatedSource{
			SourceItem:  s,
			cleanPrefix: cleanPrefix,
			cleanLabel:  cleanLabel,
		})
	}

	seenTargets := make(map[string]struct{}, len(req.Targets))
	targets := make([]validatedTarget, 0, len(req.Targets))
	for i, t := range req.Targets {
		if t.Provider == nil {
			return nil, nil, fmt.Errorf("target %d provider is nil: %w", i, domain.ErrInvalidInput)
		}
		cleanPrefix, err := provider.ValidateRelPath(t.Prefix)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid target %d prefix %q: %w", i, t.Prefix, err)
		}
		if t.EndpointID == "" {
			t.EndpointID = t.Provider.ID()
		}
		if t.EndpointID == "" {
			t.EndpointID = fmt.Sprintf("target-%d", i+1)
		}
		if _, dup := seenTargets[t.EndpointID]; dup {
			return nil, nil, fmt.Errorf("duplicate target endpoint_id %q: %w", t.EndpointID, domain.ErrInvalidInput)
		}
		seenTargets[t.EndpointID] = struct{}{}
		if t.EndpointName == "" {
			t.EndpointName = t.EndpointID
		}
		targets = append(targets, validatedTarget{
			Target:      t,
			cleanPrefix: cleanPrefix,
		})
	}
	return sources, targets, nil
}

func collectFanOutFiles(ctx context.Context, sources []validatedSource) ([]sourceFile, int64, error) {
	files := make([]sourceFile, 0)
	var totalBytes int64

	for idx, src := range sources {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		matcher := filter.New(src.IgnoreRules, true)
		entries, err := src.Provider.List(ctx, src.cleanPrefix, provider.ListOptions{Recursive: true})
		if err != nil {
			return nil, 0, fmt.Errorf("list source %d (%q): %w", idx, src.cleanPrefix, err)
		}

		for _, entry := range entries {
			if entry.IsDir {
				continue
			}
			rel, err := stripRelPrefix(entry.Path, src.cleanPrefix)
			if err != nil {
				return nil, 0, fmt.Errorf("normalize source entry %q: %w", entry.Path, err)
			}
			if rel == "" || matcher.Ignored(rel, false) {
				continue
			}

			logicalRel := rel
			if src.cleanLabel != "" {
				logicalRel, err = provider.JoinRel(src.cleanLabel, rel)
				if err != nil {
					return nil, 0, fmt.Errorf("join source label %q and %q: %w", src.cleanLabel, rel, err)
				}
			}

			files = append(files, sourceFile{
				sourceIdx:  idx,
				source:     src.Provider,
				srcPath:    entry.Path,
				logicalRel: logicalRel,
				entry:      entry,
			})
			totalBytes += entry.Size
		}
	}

	sort.Slice(files, func(i, j int) bool {
		if files[i].logicalRel != files[j].logicalRel {
			return files[i].logicalRel < files[j].logicalRel
		}
		return files[i].sourceIdx < files[j].sourceIdx
	})
	return files, totalBytes, nil
}

func (e *Engine) replicateSingleFile(
	ctx context.Context,
	runID, tempDir string,
	sf sourceFile,
	targets []validatedTarget,
	verifySHA256 bool,
	st *fanOutState,
	progressFn func(domain.TaskProgress),
) {
	dstPaths := make([]string, len(targets))
	skipTarget := make([]bool, len(targets))
	needUpload := 0

	for i, tgt := range targets {
		dstPath, err := provider.JoinRel(tgt.cleanPrefix, sf.logicalRel)
		if err != nil {
			e.recordItem(ctx, domain.JobRunItem{
				RunID:            runID,
				RelPath:          sf.logicalRel,
				Action:           "upload",
				TargetEndpointID: tgt.EndpointID,
				Status:           "error",
				Bytes:            sf.entry.Size,
				ErrorText:        err.Error(),
			})
			st.recordTargetError(tgt.EndpointID, err.Error())
			skipTarget[i] = true
			continue
		}
		dstPaths[i] = dstPath

		// If source listing already provides SHA-256, check if target already has identical copy.
		if sf.entry.Hashes.SHA256 != "" {
			if existing, statErr := tgt.Provider.Stat(ctx, dstPath); statErr == nil &&
				!existing.IsDir &&
				existing.Size == sf.entry.Size &&
				existing.Hashes.SHA256 != "" &&
				strings.EqualFold(existing.Hashes.SHA256, sf.entry.Hashes.SHA256) {
				e.recordItem(ctx, domain.JobRunItem{
					RunID:            runID,
					RelPath:          dstPath,
					Action:           "skip",
					TargetEndpointID: tgt.EndpointID,
					Status:           "skipped",
					Bytes:            sf.entry.Size,
					SHA256:           sf.entry.Hashes.SHA256,
				})
				st.recordTargetSuccess(tgt.EndpointID, sf.entry.Size)
				skipTarget[i] = true
				continue
			}
		}
		needUpload++
	}

	if needUpload == 0 {
		e.emitProgress(progressFn, st.snapshotProgress(domain.TaskRunning, "replicating", sf.logicalRel))
		return
	}

	// Single-read / single-hash spool into a 0600 temp file.
	spoolPath, spoolSize, srcSHA256, _, openEntry, err := spoolSourceFile(ctx, tempDir, sf.source, sf.srcPath, verifySHA256)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		for i, tgt := range targets {
			if skipTarget[i] {
				continue
			}
			e.recordItem(ctx, domain.JobRunItem{
				RunID:            runID,
				RelPath:          dstPaths[i],
				Action:           "upload",
				TargetEndpointID: tgt.EndpointID,
				Status:           "error",
				Bytes:            sf.entry.Size,
				ErrorText:        err.Error(),
			})
			st.recordTargetError(tgt.EndpointID, err.Error())
		}
		e.emitProgress(progressFn, st.snapshotProgress(domain.TaskRunning, "replicating", sf.logicalRel))
		return
	}
	defer func() { _ = os.Remove(spoolPath) }()

	modTime := sf.entry.ModTime
	if modTime.IsZero() {
		modTime = openEntry.ModTime
	}

	var wg sync.WaitGroup
	for i, tgt := range targets {
		if skipTarget[i] {
			continue
		}
		wg.Add(1)
		go func(tgt validatedTarget, dstPath string) {
			defer wg.Done()
			e.uploadSpooledToTarget(ctx, runID, spoolPath, spoolSize, srcSHA256, modTime, dstPath, tgt, verifySHA256, sf.entry.Hashes.SHA256 == "", st, progressFn)
		}(tgt, dstPaths[i])
	}
	wg.Wait()
}

func (e *Engine) uploadSpooledToTarget(
	ctx context.Context,
	runID, spoolPath string,
	spoolSize int64,
	srcSHA256 string,
	modTime time.Time,
	dstPath string,
	tgt validatedTarget,
	verifySHA256 bool,
	recheckExisting bool,
	st *fanOutState,
	progressFn func(domain.TaskProgress),
) {
	if recheckExisting {
		if existing, statErr := tgt.Provider.Stat(ctx, dstPath); statErr == nil &&
			!existing.IsDir &&
			existing.Size == spoolSize &&
			existing.Hashes.SHA256 != "" &&
			strings.EqualFold(existing.Hashes.SHA256, srcSHA256) {
			e.recordItem(ctx, domain.JobRunItem{
				RunID:            runID,
				RelPath:          dstPath,
				Action:           "skip",
				TargetEndpointID: tgt.EndpointID,
				Status:           "skipped",
				Bytes:            spoolSize,
				SHA256:           srcSHA256,
			})
			st.recordTargetSuccess(tgt.EndpointID, spoolSize)
			e.emitProgress(progressFn, st.snapshotProgress(domain.TaskRunning, "replicating", dstPath))
			return
		}
	}

	if parent := provider.ParentRel(dstPath); parent != "" {
		if mkErr := tgt.Provider.MkdirAll(ctx, parent); mkErr != nil &&
			!errors.Is(mkErr, domain.ErrAlreadyExists) &&
			!errors.Is(mkErr, domain.ErrUnsupported) {
			if ctx.Err() != nil {
				return
			}
			e.recordItem(ctx, domain.JobRunItem{
				RunID:            runID,
				RelPath:          dstPath,
				Action:           "upload",
				TargetEndpointID: tgt.EndpointID,
				Status:           "error",
				Bytes:            spoolSize,
				SHA256:           srcSHA256,
				ErrorText:        mkErr.Error(),
			})
			st.recordTargetError(tgt.EndpointID, mkErr.Error())
			e.emitProgress(progressFn, st.snapshotProgress(domain.TaskRunning, "replicating", dstPath))
			return
		}
	}

	putEntry, putErr := func() (domain.Entry, error) {
		// #nosec G304 -- spoolPath created internally via os.CreateTemp
		f, err := os.Open(spoolPath)
		if err != nil {
			return domain.Entry{}, fmt.Errorf("open spool file: %w", err)
		}
		defer func() { _ = f.Close() }()
		return tgt.Provider.Put(ctx, dstPath, &ctxReader{ctx: ctx, r: f}, spoolSize, provider.PutOptions{
			ModTime:        modTime,
			ExpectedSHA256: srcSHA256,
			Overwrite:      true,
		})
	}()

	if putErr != nil {
		if ctx.Err() != nil {
			return
		}
		e.recordItem(ctx, domain.JobRunItem{
			RunID:            runID,
			RelPath:          dstPath,
			Action:           "upload",
			TargetEndpointID: tgt.EndpointID,
			Status:           "error",
			Bytes:            spoolSize,
			SHA256:           srcSHA256,
			ErrorText:        putErr.Error(),
		})
		st.recordTargetError(tgt.EndpointID, putErr.Error())
		e.emitProgress(progressFn, st.snapshotProgress(domain.TaskRunning, "replicating", dstPath))
		return
	}

	if verifySHA256 {
		if err := verifyTargetSHA256(ctx, tgt.Provider, dstPath, putEntry, srcSHA256); err != nil {
			if ctx.Err() != nil {
				return
			}
			_ = tgt.Provider.Delete(ctx, dstPath, false)
			e.recordItem(ctx, domain.JobRunItem{
				RunID:            runID,
				RelPath:          dstPath,
				Action:           "upload",
				TargetEndpointID: tgt.EndpointID,
				Status:           "verify_fail",
				Bytes:            spoolSize,
				SHA256:           srcSHA256,
				ErrorText:        err.Error(),
			})
			st.recordTargetError(tgt.EndpointID, err.Error())
			e.emitProgress(progressFn, st.snapshotProgress(domain.TaskVerifying, "verifying", dstPath))
			return
		}
	}

	e.recordItem(ctx, domain.JobRunItem{
		RunID:            runID,
		RelPath:          dstPath,
		Action:           "upload",
		TargetEndpointID: tgt.EndpointID,
		Status:           "ok",
		Bytes:            spoolSize,
		SHA256:           srcSHA256,
	})
	st.recordTargetSuccess(tgt.EndpointID, spoolSize)
	e.emitProgress(progressFn, st.snapshotProgress(domain.TaskRunning, "replicating", dstPath))
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (cr *ctxReader) Read(p []byte) (int, error) {
	if err := cr.ctx.Err(); err != nil {
		return 0, err
	}
	return cr.r.Read(p)
}

func supportsTrustedSHA256(p provider.StorageProvider) bool {
	if p.Kind() == domain.ProviderLocal {
		return true
	}
	return slices.Contains(p.Capabilities().NativeHashes, domain.HashSHA256)
}

func spoolSourceFile(
	ctx context.Context,
	tempDir string,
	src provider.StorageProvider,
	srcPath string,
	verifySourceHash bool,
) (spoolPath string, size int64, sha256Hex, md5Hex string, openEntry domain.Entry, err error) {
	if err := ctx.Err(); err != nil {
		return "", 0, "", "", domain.Entry{}, err
	}
	rc, entry, err := src.Open(ctx, srcPath, 0)
	if err != nil {
		return "", 0, "", "", domain.Entry{}, fmt.Errorf("open source %q: %w", srcPath, err)
	}
	defer func() { _ = rc.Close() }()

	tmp, err := os.CreateTemp(tempDir, "clouddock-spool-*")
	if err != nil {
		return "", 0, "", "", domain.Entry{}, fmt.Errorf("create temp spool file: %w", err)
	}
	spoolPath = tmp.Name()
	_ = tmp.Chmod(0o600)

	keepSpool := false
	defer func() {
		if !keepSpool {
			_ = os.Remove(spoolPath)
		}
	}()

	h256 := sha256.New()
	hmd5 := md5.New() // #nosec G401 -- secondary cloud ETag checksum alongside SHA-256
	var n int64
	var copyErr error
	func() {
		defer func() {
			if closeErr := tmp.Close(); closeErr != nil && copyErr == nil {
				copyErr = fmt.Errorf("close temp spool file: %w", closeErr)
			}
		}()
		n, copyErr = io.Copy(io.MultiWriter(tmp, h256, hmd5), &ctxReader{ctx: ctx, r: rc})
	}()
	if copyErr != nil {
		return "", 0, "", "", domain.Entry{}, fmt.Errorf("spool source %q: %w", srcPath, copyErr)
	}

	sha256Hex = hex.EncodeToString(h256.Sum(nil))
	md5Hex = hex.EncodeToString(hmd5.Sum(nil))

	if verifySourceHash && entry.Hashes.SHA256 != "" && !strings.EqualFold(entry.Hashes.SHA256, sha256Hex) {
		return "", 0, "", "", domain.Entry{}, fmt.Errorf("source sha256 mismatch for %q: expected %s got %s", srcPath, entry.Hashes.SHA256, sha256Hex)
	}

	keepSpool = true
	return spoolPath, n, sha256Hex, md5Hex, entry, nil
}

func verifyTargetSHA256(
	ctx context.Context,
	tgt provider.StorageProvider,
	dstPath string,
	putEntry domain.Entry,
	expectedSHA256 string,
) error {
	if supportsTrustedSHA256(tgt) && putEntry.Hashes.SHA256 != "" {
		if strings.EqualFold(putEntry.Hashes.SHA256, expectedSHA256) {
			return nil
		}
		return fmt.Errorf("target sha256 mismatch on put response for %q: expected %s got %s", dstPath, expectedSHA256, putEntry.Hashes.SHA256)
	}

	rc, _, err := tgt.Open(ctx, dstPath, 0)
	if err != nil {
		return fmt.Errorf("open target %q for verification: %w", dstPath, err)
	}
	defer func() { _ = rc.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, &ctxReader{ctx: ctx, r: rc}); err != nil {
		return fmt.Errorf("read target %q for verification: %w", dstPath, err)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, expectedSHA256) {
		return fmt.Errorf("target sha256 mismatch on readback for %q: expected %s got %s", dstPath, expectedSHA256, got)
	}
	return nil
}

func (e *Engine) recordItem(ctx context.Context, item domain.JobRunItem) {
	if e.store == nil {
		return
	}
	_ = e.store.AddRunItem(context.WithoutCancel(ctx), item)
}

func (e *Engine) emitProgress(fn func(domain.TaskProgress), prog domain.TaskProgress) {
	if fn != nil {
		fn(prog)
	}
	if e.bus != nil {
		e.bus.Publish("task.progress", prog)
	}
}

func stripRelPrefix(fullPath, cleanPrefix string) (string, error) {
	norm, err := provider.ValidateRelPath(fullPath)
	if err != nil {
		return "", err
	}
	if cleanPrefix == "" {
		return norm, nil
	}
	if norm == cleanPrefix {
		return "", nil
	}
	withSlash := cleanPrefix + "/"
	if !strings.HasPrefix(norm, withSlash) {
		return norm, nil
	}
	return strings.TrimPrefix(norm, withSlash), nil
}

func generateRunID(prefix string) string {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return fmt.Sprintf("%s-%d", prefix, time.Now().UTC().UnixNano())
	}
	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(buf[:]))
}

func copyTargetStates(src map[string]domain.TargetTransferState) map[string]domain.TargetTransferState {
	out := make(map[string]domain.TargetTransferState, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}
