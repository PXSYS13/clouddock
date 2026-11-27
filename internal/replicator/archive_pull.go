package replicator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
)

// ArchivePullSource identifies one remote cloud source to archive into a local/target destination.
type ArchivePullSource struct {
	EndpointID string
	Slug       string
	Prefix     string
	Provider   provider.StorageProvider
}

// ArchivePullRequest configures a one-click pull from 1..N clouds into <DestPrefix>/<Slug>/<relPath>.
type ArchivePullRequest struct {
	RunID        string
	Sources      []ArchivePullSource
	Dest         provider.StorageProvider
	DestPrefix   string
	VerifySHA256 bool
	ProgressFn   func(domain.TaskProgress)
}

type validatedPullSource struct {
	ArchivePullSource
	cleanPrefix string
	cleanSlug   string
}

type pullFileItem struct {
	source  validatedPullSource
	srcPath string
	dstPath string
	entry   domain.Entry
}

// ArchivePull downloads all files from 1..N cloud sources into <DestPrefix>/<source.Slug>/<relPath>
// on req.Dest, skipping already-present identical files and optionally verifying SHA-256 checksums.
func (e *Engine) ArchivePull(ctx context.Context, req ArchivePullRequest) (FanOutResult, error) {
	sources, cleanDestPrefix, err := validateArchivePullRequest(req)
	if err != nil {
		return FanOutResult{}, err
	}

	runID := req.RunID
	if runID == "" {
		runID = generateRunID("archive-pull")
	}

	tempDir := os.TempDir()
	startedAt := time.Now().UTC()
	run := domain.JobRun{
		ID:            runID,
		TaskType:      string(domain.JobArchivePull),
		Status:        "running",
		TriggerSource: "manual",
		StartedAt:     startedAt,
	}
	if e.store != nil {
		if err := e.store.CreateRun(ctx, run); err != nil {
			return FanOutResult{}, fmt.Errorf("create archive pull run: %w", err)
		}
	}

	targetStates := make(map[string]domain.TargetTransferState, len(sources))
	sourceErrors := make(map[string]int, len(sources))
	for _, src := range sources {
		targetStates[src.EndpointID] = domain.TargetTransferState{
			EndpointID:   src.EndpointID,
			EndpointName: src.cleanSlug,
			State:        domain.TaskScanning,
		}
	}

	emit := func(state domain.TaskState, phase, current string, filesDone, filesTotal, bytesDone, bytesTotal int64, errsCount int, lastErr string) {
		now := time.Now().UTC()
		var speedBps, etaSec int64
		if elapsed := now.Sub(startedAt).Seconds(); elapsed > 0 && bytesDone > 0 {
			speedBps = int64(float64(bytesDone) / elapsed)
			if speedBps > 0 && bytesTotal > bytesDone {
				etaSec = (bytesTotal - bytesDone) / speedBps
			}
		}
		e.emitProgress(req.ProgressFn, domain.TaskProgress{
			TaskID:       runID,
			RunID:        runID,
			Kind:         string(domain.JobArchivePull),
			State:        state,
			Phase:        phase,
			FilesDone:    filesDone,
			FilesTotal:   filesTotal,
			BytesDone:    bytesDone,
			BytesTotal:   bytesTotal,
			SpeedBps:     speedBps,
			ETASeconds:   etaSec,
			CurrentItem:  current,
			TargetStates: copyTargetStates(targetStates),
			ErrorsCount:  errsCount,
			LastError:    lastErr,
			StartedAt:    startedAt,
			UpdatedAt:    now,
		})
	}

	emit(domain.TaskScanning, "scanning", "", 0, 0, 0, 0, 0, "")

	items := make([]pullFileItem, 0)
	var totalFiles, totalBytes int64
	var errorsCount int
	var lastError string

	for _, src := range sources {
		if err := ctx.Err(); err != nil {
			break
		}
		entries, listErr := src.Provider.List(ctx, src.cleanPrefix, provider.ListOptions{Recursive: true})
		if listErr != nil {
			if ctx.Err() != nil {
				break
			}
			sourceErrors[src.EndpointID]++
			errorsCount++
			lastError = listErr.Error()
			st := targetStates[src.EndpointID]
			st.State = domain.TaskFailed
			st.Error = listErr.Error()
			targetStates[src.EndpointID] = st
			e.recordItem(ctx, domain.JobRunItem{
				RunID:            runID,
				RelPath:          src.cleanPrefix,
				Action:           "list",
				TargetEndpointID: src.EndpointID,
				Status:           "error",
				ErrorText:        listErr.Error(),
			})
			continue
		}

		st := targetStates[src.EndpointID]
		st.State = domain.TaskRunning
		recordPathErr := func(relPath string, pathErr error) {
			sourceErrors[src.EndpointID]++
			errorsCount++
			lastError = pathErr.Error()
			st.Error = pathErr.Error()
			e.recordItem(ctx, domain.JobRunItem{
				RunID:            runID,
				RelPath:          relPath,
				Action:           "list",
				TargetEndpointID: src.EndpointID,
				Status:           "error",
				ErrorText:        pathErr.Error(),
			})
		}
		for _, entry := range entries {
			if entry.IsDir {
				continue
			}
			rel, relErr := stripRelPrefix(entry.Path, src.cleanPrefix)
			if relErr != nil {
				recordPathErr(entry.Path, fmt.Errorf("strip prefix %q from %q: %w", src.cleanPrefix, entry.Path, relErr))
				continue
			}
			if rel == "" {
				continue
			}
			slugPath, joinErr := provider.JoinRel(cleanDestPrefix, src.cleanSlug)
			if joinErr != nil {
				recordPathErr(entry.Path, fmt.Errorf("join dest prefix %q and slug %q: %w", cleanDestPrefix, src.cleanSlug, joinErr))
				continue
			}
			dstPath, joinErr := provider.JoinRel(slugPath, rel)
			if joinErr != nil {
				recordPathErr(entry.Path, fmt.Errorf("join archive path %q and %q: %w", slugPath, rel, joinErr))
				continue
			}
			items = append(items, pullFileItem{
				source:  src,
				srcPath: entry.Path,
				dstPath: dstPath,
				entry:   entry,
			})
			st.FilesTotal++
			st.BytesTotal += entry.Size
			totalFiles++
			totalBytes += entry.Size
		}
		targetStates[src.EndpointID] = st
	}

	var filesDone, bytesDone int64
	emit(domain.TaskRunning, "pulling", "", filesDone, totalFiles, bytesDone, totalBytes, errorsCount, lastError)

	for _, item := range items {
		if ctx.Err() != nil {
			break
		}

		if existing, statErr := req.Dest.Stat(ctx, item.dstPath); statErr == nil &&
			!existing.IsDir &&
			archiveEntriesMatch(item.entry, existing) {
			e.recordItem(ctx, domain.JobRunItem{
				RunID:            runID,
				RelPath:          item.dstPath,
				Action:           "skip",
				TargetEndpointID: item.source.EndpointID,
				Status:           "skipped",
				Bytes:            item.entry.Size,
				SHA256:           item.entry.Hashes.SHA256,
			})
			filesDone++
			bytesDone += item.entry.Size
			st := targetStates[item.source.EndpointID]
			st.FilesDone++
			st.BytesDone += item.entry.Size
			targetStates[item.source.EndpointID] = st
			emit(domain.TaskRunning, "pulling", item.dstPath, filesDone, totalFiles, bytesDone, totalBytes, errorsCount, lastError)
			continue
		}

		status, gotSHA, transferBytes, itemErr := pullSingleFile(ctx, tempDir, item, req.Dest, req.VerifySHA256)
		if itemErr != nil {
			if ctx.Err() != nil {
				break
			}
			sourceErrors[item.source.EndpointID]++
			errorsCount++
			lastError = itemErr.Error()
			st := targetStates[item.source.EndpointID]
			st.Error = itemErr.Error()
			targetStates[item.source.EndpointID] = st
			e.recordItem(ctx, domain.JobRunItem{
				RunID:            runID,
				RelPath:          item.dstPath,
				Action:           "download",
				TargetEndpointID: item.source.EndpointID,
				Status:           status,
				Bytes:            transferBytes,
				SHA256:           gotSHA,
				ErrorText:        itemErr.Error(),
			})
			emit(domain.TaskRunning, "pulling", item.dstPath, filesDone, totalFiles, bytesDone, totalBytes, errorsCount, lastError)
			continue
		}

		e.recordItem(ctx, domain.JobRunItem{
			RunID:            runID,
			RelPath:          item.dstPath,
			Action:           "download",
			TargetEndpointID: item.source.EndpointID,
			Status:           "ok",
			Bytes:            transferBytes,
			SHA256:           gotSHA,
		})
		filesDone++
		bytesDone += transferBytes
		st := targetStates[item.source.EndpointID]
		st.FilesDone++
		st.BytesDone += transferBytes
		targetStates[item.source.EndpointID] = st
		emit(domain.TaskRunning, "pulling", item.dstPath, filesDone, totalFiles, bytesDone, totalBytes, errorsCount, lastError)
	}

	canceled := ctx.Err() != nil
	succeededSources := 0
	failedSources := 0
	for id, st := range targetStates {
		if sourceErrors[id] > 0 {
			st.State = domain.TaskFailed
			st.Verified = false
			failedSources++
		} else if canceled && (st.FilesDone < st.FilesTotal || st.State == domain.TaskScanning) {
			st.State = domain.TaskCanceled
			st.Verified = false
		} else {
			st.State = domain.TaskCompleted
			st.Verified = req.VerifySHA256
			succeededSources++
		}
		targetStates[id] = st
	}

	var runStatus string
	var taskState domain.TaskState
	switch {
	case canceled:
		runStatus = "canceled"
		taskState = domain.TaskCanceled
	case errorsCount == 0:
		runStatus = "completed"
		taskState = domain.TaskCompleted
	case succeededSources > 0 && failedSources > 0:
		runStatus = "partial"
		taskState = domain.TaskCompleted
	default:
		runStatus = "failed"
		taskState = domain.TaskFailed
	}

	summaryBytes, _ := json.Marshal(targetStates)
	run.Status = runStatus
	run.FilesDone = filesDone
	run.FilesTotal = totalFiles
	run.BytesDone = bytesDone
	run.BytesTotal = totalBytes
	run.ErrorsCount = errorsCount
	run.SummaryJSON = string(summaryBytes)
	run.FinishedAt = time.Now().UTC()
	if canceled && lastError == "" {
		run.ErrorMessage = ctx.Err().Error()
	} else {
		run.ErrorMessage = lastError
	}

	if e.store != nil {
		if err := e.store.UpdateRun(context.WithoutCancel(ctx), run); err != nil {
			retErr := fmt.Errorf("update archive pull run: %w", err)
			if canceled {
				retErr = errors.Join(ctx.Err(), retErr)
			}
			return FanOutResult{
				Run:          run,
				TargetStates: targetStates,
				TotalFiles:   totalFiles,
				TotalBytes:   totalBytes,
				ErrorsCount:  errorsCount,
			}, retErr
		}
	}

	emit(taskState, runStatus, "", filesDone, totalFiles, bytesDone, totalBytes, errorsCount, lastError)

	res := FanOutResult{
		Run:          run,
		TargetStates: targetStates,
		TotalFiles:   totalFiles,
		TotalBytes:   totalBytes,
		ErrorsCount:  errorsCount,
	}
	if canceled {
		return res, ctx.Err()
	}
	return res, nil
}

func validateArchivePullRequest(req ArchivePullRequest) ([]validatedPullSource, string, error) {
	if len(req.Sources) == 0 {
		return nil, "", fmt.Errorf("archive pull requires at least one source: %w", domain.ErrInvalidInput)
	}
	if req.Dest == nil {
		return nil, "", fmt.Errorf("archive pull destination provider is nil: %w", domain.ErrInvalidInput)
	}
	cleanDestPrefix, err := provider.ValidateRelPath(req.DestPrefix)
	if err != nil {
		return nil, "", fmt.Errorf("invalid destination prefix %q: %w", req.DestPrefix, err)
	}

	seenEndpoints := make(map[string]struct{}, len(req.Sources))
	sources := make([]validatedPullSource, 0, len(req.Sources))
	for i, s := range req.Sources {
		if s.Provider == nil {
			return nil, "", fmt.Errorf("archive source %d provider is nil: %w", i, domain.ErrInvalidInput)
		}
		cleanPrefix, err := provider.ValidateRelPath(s.Prefix)
		if err != nil {
			return nil, "", fmt.Errorf("invalid archive source %d prefix %q: %w", i, s.Prefix, err)
		}
		if s.EndpointID == "" {
			s.EndpointID = s.Provider.ID()
		}
		if s.EndpointID == "" {
			s.EndpointID = fmt.Sprintf("source-%d", i+1)
		}
		if _, dup := seenEndpoints[s.EndpointID]; dup {
			return nil, "", fmt.Errorf("duplicate archive source endpoint_id %q: %w", s.EndpointID, domain.ErrInvalidInput)
		}
		seenEndpoints[s.EndpointID] = struct{}{}

		slug := s.Slug
		if slug == "" {
			slug = s.EndpointID
		}
		cleanSlug, err := provider.ValidateRelPath(slug)
		if err != nil || cleanSlug == "" {
			return nil, "", fmt.Errorf("invalid archive source %d slug %q: %w", i, slug, domain.ErrInvalidInput)
		}

		sources = append(sources, validatedPullSource{
			ArchivePullSource: s,
			cleanPrefix:       cleanPrefix,
			cleanSlug:         cleanSlug,
		})
	}
	return sources, cleanDestPrefix, nil
}

func archiveEntriesMatch(src, dst domain.Entry) bool {
	if src.Size != dst.Size {
		return false
	}
	if src.Hashes.SHA256 != "" && dst.Hashes.SHA256 != "" {
		return strings.EqualFold(src.Hashes.SHA256, dst.Hashes.SHA256)
	}
	if src.Hashes.MD5 != "" && dst.Hashes.MD5 != "" {
		return strings.EqualFold(src.Hashes.MD5, dst.Hashes.MD5)
	}
	if !src.ModTime.IsZero() && !dst.ModTime.IsZero() {
		diff := src.ModTime.Sub(dst.ModTime)
		if diff < 0 {
			diff = -diff
		}
		return diff <= 2*time.Second
	}
	return false
}

func pullSingleFile(
	ctx context.Context,
	tempDir string,
	item pullFileItem,
	dest provider.StorageProvider,
	verifySHA256 bool,
) (status string, sha256Hex string, size int64, err error) {
	spoolPath, spoolSize, gotSHA, _, openEntry, err := spoolSourceFile(ctx, tempDir, item.source.Provider, item.srcPath, verifySHA256)
	if err != nil {
		if strings.Contains(err.Error(), "sha256 mismatch") {
			return "verify_fail", "", item.entry.Size, err
		}
		return "error", "", item.entry.Size, err
	}
	defer func() { _ = os.Remove(spoolPath) }()

	if verifySHA256 && item.entry.Hashes.SHA256 != "" && !strings.EqualFold(item.entry.Hashes.SHA256, gotSHA) {
		return "verify_fail", gotSHA, spoolSize, fmt.Errorf("downloaded sha256 mismatch for %q: expected %s got %s", item.srcPath, item.entry.Hashes.SHA256, gotSHA)
	}

	if parent := provider.ParentRel(item.dstPath); parent != "" {
		if mkErr := dest.MkdirAll(ctx, parent); mkErr != nil &&
			!errors.Is(mkErr, domain.ErrAlreadyExists) &&
			!errors.Is(mkErr, domain.ErrUnsupported) {
			return "error", gotSHA, spoolSize, fmt.Errorf("mkdir %q on destination: %w", parent, mkErr)
		}
	}

	modTime := item.entry.ModTime
	if modTime.IsZero() {
		modTime = openEntry.ModTime
	}

	putEntry, putErr := func() (domain.Entry, error) {
		// #nosec G304 -- spoolPath created internally via os.CreateTemp
		f, err := os.Open(spoolPath)
		if err != nil {
			return domain.Entry{}, fmt.Errorf("open spool file: %w", err)
		}
		defer func() { _ = f.Close() }()
		return dest.Put(ctx, item.dstPath, &ctxReader{ctx: ctx, r: f}, spoolSize, provider.PutOptions{
			ModTime:        modTime,
			ExpectedSHA256: gotSHA,
			Overwrite:      true,
		})
	}()
	if putErr != nil {
		return "error", gotSHA, spoolSize, fmt.Errorf("write %q to archive destination: %w", item.dstPath, putErr)
	}

	if verifySHA256 {
		if err := verifyTargetSHA256(ctx, dest, item.dstPath, putEntry, gotSHA); err != nil {
			if ctx.Err() != nil {
				return "canceled", gotSHA, spoolSize, ctx.Err()
			}
			_ = dest.Delete(ctx, item.dstPath, false)
			return "verify_fail", gotSHA, spoolSize, err
		}
	}

	return "ok", gotSHA, spoolSize, nil
}
