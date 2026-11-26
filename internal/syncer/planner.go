package syncer

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/filter"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/google/uuid"
)

// Plan performs a pure read-only dry-run comparison between src and dst and computes
// the ordered list of sync actions, rename collapses, and mirror safety valve checks.
func (e *Engine) Plan(
	ctx context.Context,
	req PlanRequest,
	src, dst provider.StorageProvider,
) (PlanResult, error) {
	if e == nil || src == nil || dst == nil {
		return PlanResult{}, fmt.Errorf("plan sync: %w: engine, source, and target providers are required", domain.ErrInvalidInput)
	}
	if !req.Mode.Valid() {
		return PlanResult{}, fmt.Errorf("plan sync: %w: invalid sync mode %q", domain.ErrInvalidInput, req.Mode)
	}
	if req.ConflictPolicy == "" {
		req.ConflictPolicy = domain.ConflictKeepBoth
	}
	if !req.ConflictPolicy.Valid() {
		return PlanResult{}, fmt.Errorf("plan sync: %w: invalid conflict policy %q", domain.ErrInvalidInput, req.ConflictPolicy)
	}

	srcPrefix, err := provider.ValidateRelPath(req.Source.Prefix)
	if err != nil {
		return PlanResult{}, fmt.Errorf("plan sync source prefix: %w", err)
	}
	dstPrefix, err := provider.ValidateRelPath(req.Target.Prefix)
	if err != nil {
		return PlanResult{}, fmt.Errorf("plan sync target prefix: %w", err)
	}

	req.Source.Prefix = srcPrefix
	req.Target.Prefix = dstPrefix
	if req.Source.EndpointID == "" {
		req.Source.EndpointID = src.ID()
	}
	if req.Target.EndpointID == "" {
		req.Target.EndpointID = dst.ID()
	}
	if req.PairKey == "" {
		req.PairKey = fmt.Sprintf("%s:%s->%s:%s", req.Source.EndpointID, srcPrefix, req.Target.EndpointID, dstPrefix)
	}

	abortOnEmptySource := req.AbortOnEmptySource
	maxDeletePct := req.MaxDeletePercent
	if maxDeletePct <= 0 {
		if maxDeletePct == 0 && !req.AbortOnEmptySource {
			abortOnEmptySource = true
		}
		maxDeletePct = DefaultMaxDeletePercent
	}

	matcher := filter.New(req.IgnoreRules, true)

	allowMissingSrc := req.Mode == domain.SyncMirrorDown
	localMap, err := listRelativeEntries(ctx, src, srcPrefix, matcher, allowMissingSrc)
	if err != nil {
		return PlanResult{}, fmt.Errorf("list source %s: %w", req.Source.EndpointID, err)
	}

	baseline := make(map[string]domain.SyncStateEntry)
	if e.store != nil {
		baseline, err = e.store.ListSyncState(ctx, req.PairKey)
		if err != nil {
			return PlanResult{}, fmt.Errorf("load baseline state %s: %w", req.PairKey, err)
		}
	}

	allowMissingDst := req.Mode == domain.SyncMirrorUp || req.Mode == domain.SyncBackupAppend ||
		(req.Mode == domain.SyncTwoWay && len(baseline) == 0)
	remoteMap, err := listRelativeEntries(ctx, dst, dstPrefix, matcher, allowMissingDst)
	if err != nil {
		return PlanResult{}, fmt.Errorf("list target %s: %w", req.Target.EndpointID, err)
	}

	allPathsSet := make(map[string]struct{}, len(localMap)+len(remoteMap)+len(baseline))
	for p := range localMap {
		allPathsSet[p] = struct{}{}
	}
	for p := range remoteMap {
		allPathsSet[p] = struct{}{}
	}
	for p, b := range baseline {
		if matcher.Ignored(p, b.IsDir) {
			continue
		}
		allPathsSet[p] = struct{}{}
	}

	allPaths := make([]string, 0, len(allPathsSet))
	for p := range allPathsSet {
		allPaths = append(allPaths, p)
	}
	sort.Strings(allPaths)

	srcCaps := src.Capabilities()
	dstCaps := dst.Capabilities()

	actions := make([]domain.SyncAction, 0)
	seedBaseline := make([]domain.SyncStateEntry, 0)
	pruneBaseline := make([]string, 0)
	skipped := 0

	for _, relPath := range allPaths {
		if err := ctx.Err(); err != nil {
			return PlanResult{}, err
		}
		lEntry, hasL := localMap[relPath]
		rEntry, hasR := remoteMap[relPath]
		bEntry, hasB := baseline[relPath]

		var lp, rp *domain.Entry
		var bp *domain.SyncStateEntry
		if hasL {
			cp := lEntry
			lp = &cp
		}
		if hasR {
			cp := rEntry
			rp = &cp
		}
		if hasB {
			cp := bEntry
			bp = &cp
		}

		act, didAction := decideAction(relPath, lp, rp, bp, req, srcCaps, dstCaps)
		if didAction {
			actions = append(actions, act)
		} else {
			skipped++
			if lp != nil && rp != nil && bp == nil && lp.IsDir == rp.IsDir {
				seedBaseline = append(seedBaseline, buildBaselineSeed(req.PairKey, relPath, *lp, *rp, e.nowFn()))
			} else if bp != nil && lp == nil && rp == nil {
				pruneBaseline = append(pruneBaseline, relPath)
			}
		}
	}

	if dstCaps.SupportsServerMove {
		actions = collapseRemoteRenames(actions, dstCaps)
	}
	if srcCaps.SupportsServerMove {
		actions = collapseLocalRenames(actions, srcCaps)
	}

	sortActions(actions)
	for i := range actions {
		actions[i].ID = fmt.Sprintf("act-%04d", i+1)
	}

	summary := buildPlanSummary(actions, skipped)
	plan := domain.SyncPlan{
		PlanID:      uuid.NewString(),
		PairKey:     req.PairKey,
		Source:      req.Source,
		Target:      req.Target,
		Mode:        req.Mode,
		GeneratedAt: e.nowFn(),
		Actions:     actions,
		Summary:     summary,
	}

	res := PlanResult{
		Plan:          plan,
		seedBaseline:  seedBaseline,
		pruneBaseline: pruneBaseline,
	}

	if (req.Mode == domain.SyncMirrorUp || req.Mode == domain.SyncMirrorDown) && !req.OverrideSafetyValve {
		triggered, reason := evaluateSafetyValve(req.Mode, localMap, remoteMap, actions, abortOnEmptySource, maxDeletePct)
		res.SafetyValveTriggered = triggered
		res.SafetyValveReason = reason
	}

	return res, nil
}

func decideAction(
	relPath string,
	lp, rp *domain.Entry,
	bp *domain.SyncStateEntry,
	req PlanRequest,
	srcCaps, dstCaps provider.Capabilities,
) (domain.SyncAction, bool) {
	switch req.Mode {
	case domain.SyncTwoWay:
		return decideTwoWay(relPath, lp, rp, bp, req, srcCaps, dstCaps)
	case domain.SyncMirrorUp:
		return decideMirrorUp(relPath, lp, rp, bp, req, srcCaps, dstCaps)
	case domain.SyncMirrorDown:
		return decideMirrorDown(relPath, lp, rp, bp, req, srcCaps, dstCaps)
	case domain.SyncBackupAppend:
		return decideBackupAppend(relPath, lp, rp, bp, srcCaps, dstCaps)
	default:
		return domain.SyncAction{}, false
	}
}

func decideTwoWay(
	relPath string,
	lp, rp *domain.Entry,
	bp *domain.SyncStateEntry,
	req PlanRequest,
	srcCaps, dstCaps provider.Capabilities,
) (domain.SyncAction, bool) {
	// Neither side exists (both deleted since baseline).
	if lp == nil && rp == nil {
		return domain.SyncAction{}, false
	}

	// Present on local only.
	if lp != nil && rp == nil {
		if bp == nil {
			if lp.IsDir {
				return makeAction(relPath, domain.ActionMkdirRemote, "created on local", 0, lp, nil, nil, ""), true
			}
			return makeAction(relPath, domain.ActionUpload, "created on local", lp.Size, lp, nil, nil, ""), true
		}

		// Existed in baseline and now absent on remote -> deleted on remote.
		lChanged := localChangedSinceBase(*lp, *bp, srcCaps)
		if !lChanged {
			if req.PreserveDeletes {
				return domain.SyncAction{}, false
			}
			return makeAction(relPath, domain.ActionDeleteLocal, "deleted on remote", 0, lp, nil, bp, ""), true
		}

		// Modify-vs-delete conflict: local modified while remote deleted.
		switch req.ConflictPolicy {
		case domain.ConflictRemoteWins:
			if req.PreserveDeletes {
				return domain.SyncAction{}, false
			}
			return makeAction(relPath, domain.ActionDeleteLocal, "modify/delete conflict: remote_wins", 0, lp, nil, bp, domain.ConflictRemoteWins), true
		case domain.ConflictManual:
			return makeAction(relPath, domain.ActionConflict, "conflict: modified on local, deleted on remote", lp.Size, lp, nil, bp, domain.ConflictManual), true
		default:
			// local_wins, newest_wins, keep_both: preserve local modification to prevent data loss.
			// Remote side is absent, so never tag ConflictKeepBoth (no remote file exists to preserve as sibling).
			res := req.ConflictPolicy
			if res == domain.ConflictKeepBoth {
				res = domain.ConflictLocalWins
			}
			if lp.IsDir {
				return makeAction(relPath, domain.ActionMkdirRemote, "modify/delete conflict: preserving local directory", 0, lp, nil, bp, res), true
			}
			return makeAction(relPath, domain.ActionUpload, "modify/delete conflict: preserving local modification", lp.Size, lp, nil, bp, res), true
		}
	}

	// Present on remote only.
	if lp == nil && rp != nil {
		if bp == nil {
			if rp.IsDir {
				return makeAction(relPath, domain.ActionMkdirLocal, "created on remote", 0, nil, rp, nil, ""), true
			}
			return makeAction(relPath, domain.ActionDownload, "created on remote", rp.Size, nil, rp, nil, ""), true
		}

		// Existed in baseline and now absent on local -> deleted on local.
		rChanged := remoteChangedSinceBase(*rp, *bp, dstCaps)
		if !rChanged {
			if req.PreserveDeletes {
				return domain.SyncAction{}, false
			}
			return makeAction(relPath, domain.ActionDeleteRemote, "deleted on local", 0, nil, rp, bp, ""), true
		}

		// Delete-vs-modify conflict: local deleted while remote modified.
		switch req.ConflictPolicy {
		case domain.ConflictLocalWins:
			if req.PreserveDeletes {
				return domain.SyncAction{}, false
			}
			return makeAction(relPath, domain.ActionDeleteRemote, "delete/modify conflict: local_wins", 0, nil, rp, bp, domain.ConflictLocalWins), true
		case domain.ConflictManual:
			return makeAction(relPath, domain.ActionConflict, "conflict: deleted on local, modified on remote", rp.Size, nil, rp, bp, domain.ConflictManual), true
		default:
			// remote_wins, newest_wins, keep_both: preserve remote modification to prevent data loss.
			// Local side is absent, so never tag ConflictKeepBoth (no local file exists to preserve as sibling).
			res := req.ConflictPolicy
			if res == domain.ConflictKeepBoth {
				res = domain.ConflictRemoteWins
			}
			if rp.IsDir {
				return makeAction(relPath, domain.ActionMkdirLocal, "delete/modify conflict: preserving remote directory", 0, nil, rp, bp, res), true
			}
			return makeAction(relPath, domain.ActionDownload, "delete/modify conflict: preserving remote modification", rp.Size, nil, rp, bp, res), true
		}
	}

	// Both local and remote exist.
	if lp.IsDir != rp.IsDir {
		return makeAction(relPath, domain.ActionConflict, "type mismatch: file vs directory", 0, lp, rp, bp, domain.ConflictManual), true
	}
	if lp.IsDir {
		return domain.SyncAction{}, false
	}

	if entriesEquivalent(*lp, *rp, srcCaps, dstCaps) {
		return domain.SyncAction{}, false
	}

	if bp != nil {
		lChanged := localChangedSinceBase(*lp, *bp, srcCaps)
		rChanged := remoteChangedSinceBase(*rp, *bp, dstCaps)
		switch {
		case !lChanged && !rChanged:
			// Neither side changed relative to its own recorded baseline snapshot (prevents false conflicts on mtime-rewriting clouds).
			return domain.SyncAction{}, false
		case lChanged && !rChanged:
			return makeAction(relPath, domain.ActionUpload, "modified on local", lp.Size, lp, rp, bp, ""), true
		case !lChanged && rChanged:
			return makeAction(relPath, domain.ActionDownload, "modified on remote", rp.Size, lp, rp, bp, ""), true
		}
	}

	return resolveBothModifiedConflict(relPath, lp, rp, bp, req.ConflictPolicy), true
}

func resolveBothModifiedConflict(
	relPath string,
	lp, rp *domain.Entry,
	bp *domain.SyncStateEntry,
	policy domain.ConflictPolicy,
) domain.SyncAction {
	switch policy {
	case domain.ConflictLocalWins:
		return makeAction(relPath, domain.ActionUpload, "conflict resolved: local_wins", lp.Size, lp, rp, bp, domain.ConflictLocalWins)
	case domain.ConflictRemoteWins:
		return makeAction(relPath, domain.ActionDownload, "conflict resolved: remote_wins", rp.Size, lp, rp, bp, domain.ConflictRemoteWins)
	case domain.ConflictNewestWins:
		if rp.ModTime.After(lp.ModTime) {
			return makeAction(relPath, domain.ActionDownload, "conflict resolved: newest_wins (remote newer)", rp.Size, lp, rp, bp, domain.ConflictNewestWins)
		}
		return makeAction(relPath, domain.ActionUpload, "conflict resolved: newest_wins (local newer)", lp.Size, lp, rp, bp, domain.ConflictNewestWins)
	case domain.ConflictManual:
		return makeAction(relPath, domain.ActionConflict, "conflict: modified on both sides (manual resolution required)", maxInt64(lp.Size, rp.Size), lp, rp, bp, domain.ConflictManual)
	default: // domain.ConflictKeepBoth
		if rp.ModTime.After(lp.ModTime) {
			return makeAction(relPath, domain.ActionDownload, "conflict resolved: keep_both (preserve local copy, download newer remote)", rp.Size, lp, rp, bp, domain.ConflictKeepBoth)
		}
		return makeAction(relPath, domain.ActionUpload, "conflict resolved: keep_both (preserve remote copy, upload newer local)", lp.Size, lp, rp, bp, domain.ConflictKeepBoth)
	}
}

func decideMirrorUp(
	relPath string,
	lp, rp *domain.Entry,
	bp *domain.SyncStateEntry,
	req PlanRequest,
	srcCaps, dstCaps provider.Capabilities,
) (domain.SyncAction, bool) {
	if lp == nil && rp == nil {
		return domain.SyncAction{}, false
	}
	if lp != nil && rp == nil {
		if lp.IsDir {
			return makeAction(relPath, domain.ActionMkdirRemote, "mirror_up: create remote directory", 0, lp, nil, bp, ""), true
		}
		return makeAction(relPath, domain.ActionUpload, "mirror_up: missing on target", lp.Size, lp, nil, bp, ""), true
	}
	if lp == nil && rp != nil {
		if req.PreserveDeletes {
			return domain.SyncAction{}, false
		}
		return makeAction(relPath, domain.ActionDeleteRemote, "mirror_up: absent on source", 0, nil, rp, bp, ""), true
	}

	if lp.IsDir != rp.IsDir {
		return makeAction(relPath, domain.ActionConflict, "type mismatch: file vs directory", 0, lp, rp, bp, domain.ConflictManual), true
	}
	if lp.IsDir {
		return domain.SyncAction{}, false
	}
	if entriesEquivalent(*lp, *rp, srcCaps, dstCaps) {
		return domain.SyncAction{}, false
	}
	if bp != nil && !localChangedSinceBase(*lp, *bp, srcCaps) && !remoteChangedSinceBase(*rp, *bp, dstCaps) {
		return domain.SyncAction{}, false
	}
	return makeAction(relPath, domain.ActionUpload, "mirror_up: source differs from target", lp.Size, lp, rp, bp, ""), true
}

func decideMirrorDown(
	relPath string,
	lp, rp *domain.Entry,
	bp *domain.SyncStateEntry,
	req PlanRequest,
	srcCaps, dstCaps provider.Capabilities,
) (domain.SyncAction, bool) {
	if lp == nil && rp == nil {
		return domain.SyncAction{}, false
	}
	if lp == nil && rp != nil {
		if rp.IsDir {
			return makeAction(relPath, domain.ActionMkdirLocal, "mirror_down: create local directory", 0, nil, rp, bp, ""), true
		}
		return makeAction(relPath, domain.ActionDownload, "mirror_down: missing on local", rp.Size, nil, rp, bp, ""), true
	}
	if lp != nil && rp == nil {
		if req.PreserveDeletes {
			return domain.SyncAction{}, false
		}
		return makeAction(relPath, domain.ActionDeleteLocal, "mirror_down: absent on remote", 0, lp, nil, bp, ""), true
	}

	if lp.IsDir != rp.IsDir {
		return makeAction(relPath, domain.ActionConflict, "type mismatch: file vs directory", 0, lp, rp, bp, domain.ConflictManual), true
	}
	if lp.IsDir {
		return domain.SyncAction{}, false
	}
	if entriesEquivalent(*lp, *rp, srcCaps, dstCaps) {
		return domain.SyncAction{}, false
	}
	if bp != nil && !localChangedSinceBase(*lp, *bp, srcCaps) && !remoteChangedSinceBase(*rp, *bp, dstCaps) {
		return domain.SyncAction{}, false
	}
	return makeAction(relPath, domain.ActionDownload, "mirror_down: remote differs from local", rp.Size, lp, rp, bp, ""), true
}

func decideBackupAppend(
	relPath string,
	lp, rp *domain.Entry,
	bp *domain.SyncStateEntry,
	srcCaps, dstCaps provider.Capabilities,
) (domain.SyncAction, bool) {
	// backup_append is strictly additive from source to target and NEVER deletes anything.
	if lp == nil {
		return domain.SyncAction{}, false
	}
	if rp == nil {
		if lp.IsDir {
			return makeAction(relPath, domain.ActionMkdirRemote, "backup_append: create remote directory", 0, lp, nil, bp, ""), true
		}
		return makeAction(relPath, domain.ActionUpload, "backup_append: new file on source", lp.Size, lp, nil, bp, ""), true
	}
	if lp.IsDir != rp.IsDir {
		return makeAction(relPath, domain.ActionConflict, "type mismatch: file vs directory", 0, lp, rp, bp, domain.ConflictManual), true
	}
	if lp.IsDir {
		return domain.SyncAction{}, false
	}
	if entriesEquivalent(*lp, *rp, srcCaps, dstCaps) {
		return domain.SyncAction{}, false
	}
	if bp != nil && !localChangedSinceBase(*lp, *bp, srcCaps) && !remoteChangedSinceBase(*rp, *bp, dstCaps) {
		return domain.SyncAction{}, false
	}
	return makeAction(relPath, domain.ActionUpload, "backup_append: source updated", lp.Size, lp, rp, bp, ""), true
}

func localChangedSinceBase(l domain.Entry, b domain.SyncStateEntry, caps provider.Capabilities) bool {
	if l.IsDir != b.IsDir {
		return true
	}
	if l.IsDir {
		return false
	}
	if l.Size != b.LocalSize {
		return true
	}
	if l.Hashes.SHA256 != "" && b.LocalSHA256 != "" {
		return !strings.EqualFold(l.Hashes.SHA256, b.LocalSHA256)
	}
	return !timesEqualWithGranularity(l.ModTime, b.LocalModTime, caps.ModTimeGranularity)
}

func remoteChangedSinceBase(r domain.Entry, b domain.SyncStateEntry, caps provider.Capabilities) bool {
	if r.IsDir != b.IsDir {
		return true
	}
	if r.IsDir {
		return false
	}
	if r.Size != b.RemoteSize {
		return true
	}
	if r.Hashes.SHA256 != "" && b.RemoteSHA256 != "" {
		return !strings.EqualFold(r.Hashes.SHA256, b.RemoteSHA256)
	}
	if r.Hashes.MD5 != "" && b.RemoteMD5 != "" {
		return !strings.EqualFold(r.Hashes.MD5, b.RemoteMD5)
	}
	if r.ETag != "" && b.RemoteETag != "" {
		return r.ETag != b.RemoteETag
	}
	return !timesEqualWithGranularity(r.ModTime, b.RemoteModTime, caps.ModTimeGranularity)
}

func entriesEquivalent(l, r domain.Entry, srcCaps, dstCaps provider.Capabilities) bool {
	if l.IsDir != r.IsDir {
		return false
	}
	if l.IsDir {
		return true
	}
	if l.Size != r.Size {
		return false
	}
	if l.Hashes.SHA256 != "" && r.Hashes.SHA256 != "" {
		return strings.EqualFold(l.Hashes.SHA256, r.Hashes.SHA256)
	}
	if l.Hashes.MD5 != "" && r.Hashes.MD5 != "" {
		return strings.EqualFold(l.Hashes.MD5, r.Hashes.MD5)
	}
	if l.ETag != "" && r.ETag != "" && l.ETag == r.ETag {
		return true
	}
	gran := maxDuration(srcCaps.ModTimeGranularity, dstCaps.ModTimeGranularity)
	return timesEqualWithGranularity(l.ModTime, r.ModTime, gran)
}

func timesEqualWithGranularity(a, b time.Time, gran time.Duration) bool {
	if a.IsZero() && b.IsZero() {
		return true
	}
	if a.IsZero() || b.IsZero() {
		return false
	}
	if gran <= 0 {
		gran = time.Millisecond
	}
	diff := a.Sub(b)
	if diff < 0 {
		diff = -diff
	}
	return diff <= gran
}

type contentKey struct {
	size   int64
	sha256 string
}

// collapseRemoteRenames merges matching (ActionDeleteRemote P1 + ActionUpload P2) pairs
// with identical Size > 0 and non-empty SHA-256 into server-side ActionMoveRemote actions.
func collapseRemoteRenames(actions []domain.SyncAction, dstCaps provider.Capabilities) []domain.SyncAction {
	deleteByKey := make(map[contentKey][]int)
	for i, a := range actions {
		if a.Kind != domain.ActionDeleteRemote || a.RemoteEntry == nil || a.RemoteEntry.IsDir || a.RemoteEntry.Size <= 0 {
			continue
		}
		sha := effectiveRemoteSHA256(a, dstCaps)
		if sha == "" {
			continue
		}
		k := contentKey{size: a.RemoteEntry.Size, sha256: strings.ToLower(sha)}
		deleteByKey[k] = append(deleteByKey[k], i)
	}
	if len(deleteByKey) == 0 {
		return actions
	}

	consumed := make(map[int]bool)
	moves := make([]domain.SyncAction, 0)

	for i, up := range actions {
		if up.Kind != domain.ActionUpload || up.LocalEntry == nil || up.LocalEntry.IsDir || up.RemoteEntry != nil || up.LocalEntry.Size <= 0 {
			continue
		}
		sha := strings.ToLower(up.LocalEntry.Hashes.SHA256)
		if sha == "" {
			continue
		}
		k := contentKey{size: up.LocalEntry.Size, sha256: sha}
		candidates := deleteByKey[k]
		if len(candidates) == 0 {
			continue
		}
		delIdx := candidates[0]
		deleteByKey[k] = candidates[1:]
		del := actions[delIdx]

		consumed[delIdx] = true
		consumed[i] = true
		moves = append(moves, domain.SyncAction{
			RelPath:     up.RelPath,
			SrcRelPath:  del.RelPath,
			Kind:        domain.ActionMoveRemote,
			Reason:      fmt.Sprintf("rename detected: %s -> %s", del.RelPath, up.RelPath),
			Size:        up.LocalEntry.Size,
			LocalEntry:  up.LocalEntry,
			RemoteEntry: del.RemoteEntry,
			BaseState:   del.BaseState,
		})
	}

	if len(moves) == 0 {
		return actions
	}
	out := make([]domain.SyncAction, 0, len(actions)-len(moves))
	for i, a := range actions {
		if consumed[i] {
			continue
		}
		out = append(out, a)
	}
	out = append(out, moves...)
	return out
}

// collapseLocalRenames merges matching (ActionDeleteLocal P1 + ActionDownload P2) pairs
// with identical Size > 0 and non-empty SHA-256 into local ActionMoveLocal actions.
func collapseLocalRenames(actions []domain.SyncAction, srcCaps provider.Capabilities) []domain.SyncAction {
	deleteByKey := make(map[contentKey][]int)
	for i, a := range actions {
		if a.Kind != domain.ActionDeleteLocal || a.LocalEntry == nil || a.LocalEntry.IsDir || a.LocalEntry.Size <= 0 {
			continue
		}
		sha := effectiveLocalSHA256(a, srcCaps)
		if sha == "" {
			continue
		}
		k := contentKey{size: a.LocalEntry.Size, sha256: strings.ToLower(sha)}
		deleteByKey[k] = append(deleteByKey[k], i)
	}
	if len(deleteByKey) == 0 {
		return actions
	}

	consumed := make(map[int]bool)
	moves := make([]domain.SyncAction, 0)

	for i, dn := range actions {
		if dn.Kind != domain.ActionDownload || dn.RemoteEntry == nil || dn.RemoteEntry.IsDir || dn.LocalEntry != nil || dn.RemoteEntry.Size <= 0 {
			continue
		}
		sha := strings.ToLower(dn.RemoteEntry.Hashes.SHA256)
		if sha == "" {
			continue
		}
		k := contentKey{size: dn.RemoteEntry.Size, sha256: sha}
		candidates := deleteByKey[k]
		if len(candidates) == 0 {
			continue
		}
		delIdx := candidates[0]
		deleteByKey[k] = candidates[1:]
		del := actions[delIdx]

		consumed[delIdx] = true
		consumed[i] = true
		moves = append(moves, domain.SyncAction{
			RelPath:     dn.RelPath,
			SrcRelPath:  del.RelPath,
			Kind:        domain.ActionMoveLocal,
			Reason:      fmt.Sprintf("local rename detected: %s -> %s", del.RelPath, dn.RelPath),
			Size:        dn.RemoteEntry.Size,
			LocalEntry:  del.LocalEntry,
			RemoteEntry: dn.RemoteEntry,
			BaseState:   del.BaseState,
		})
	}

	if len(moves) == 0 {
		return actions
	}
	out := make([]domain.SyncAction, 0, len(actions)-len(moves))
	for i, a := range actions {
		if consumed[i] {
			continue
		}
		out = append(out, a)
	}
	out = append(out, moves...)
	return out
}

func effectiveRemoteSHA256(a domain.SyncAction, dstCaps provider.Capabilities) string {
	if a.RemoteEntry != nil && a.RemoteEntry.Hashes.SHA256 != "" {
		return a.RemoteEntry.Hashes.SHA256
	}
	if a.RemoteEntry != nil && a.BaseState != nil && a.BaseState.RemoteSHA256 != "" && !remoteChangedSinceBase(*a.RemoteEntry, *a.BaseState, dstCaps) {
		return a.BaseState.RemoteSHA256
	}
	return ""
}

func effectiveLocalSHA256(a domain.SyncAction, srcCaps provider.Capabilities) string {
	if a.LocalEntry != nil && a.LocalEntry.Hashes.SHA256 != "" {
		return a.LocalEntry.Hashes.SHA256
	}
	if a.LocalEntry != nil && a.BaseState != nil && a.BaseState.LocalSHA256 != "" && !localChangedSinceBase(*a.LocalEntry, *a.BaseState, srcCaps) {
		return a.BaseState.LocalSHA256
	}
	return ""
}

func evaluateSafetyValve(
	mode domain.SyncMode,
	localMap, remoteMap map[string]domain.Entry,
	actions []domain.SyncAction,
	abortOnEmptySource bool,
	maxDeletePct int,
) (bool, string) {
	var (
		authoritativeFiles int
		victimFiles        int
		deleteFiles        int
		modeLabel          string
		authoritativeLabel string
		victimLabel        string
	)
	switch mode {
	case domain.SyncMirrorUp:
		authoritativeFiles = countFiles(localMap)
		victimFiles = countFiles(remoteMap)
		modeLabel = "mirror_up"
		authoritativeLabel = "source"
		victimLabel = "target"
		for _, a := range actions {
			if a.Kind == domain.ActionDeleteRemote && a.RemoteEntry != nil && !a.RemoteEntry.IsDir {
				deleteFiles++
			}
		}
	case domain.SyncMirrorDown:
		authoritativeFiles = countFiles(remoteMap)
		victimFiles = countFiles(localMap)
		modeLabel = "mirror_down"
		authoritativeLabel = "remote"
		victimLabel = "local"
		for _, a := range actions {
			if a.Kind == domain.ActionDeleteLocal && a.LocalEntry != nil && !a.LocalEntry.IsDir {
				deleteFiles++
			}
		}
	default:
		return false, ""
	}
	if deleteFiles == 0 {
		return false, ""
	}

	if abortOnEmptySource && authoritativeFiles == 0 && victimFiles >= emptySourceMinRemoteFiles {
		return true, fmt.Sprintf(
			"%s safety valve / предохранитель: %s is empty (0 files) while %s has %d files; would delete %d %s files (override required)",
			modeLabel, authoritativeLabel, victimLabel, victimFiles, deleteFiles, victimLabel,
		)
	}

	if victimFiles >= percentRuleMinRemoteFiles && deleteFiles*100 > maxDeletePct*victimFiles {
		pct := float64(deleteFiles) * 100.0 / float64(victimFiles)
		return true, fmt.Sprintf(
			"%s safety valve / предохранитель: would delete %d of %d %s files (%.1f%% exceeds %d%% limit; override required)",
			modeLabel, deleteFiles, victimFiles, victimLabel, pct, maxDeletePct,
		)
	}

	return false, ""
}

func countFiles(entries map[string]domain.Entry) int {
	n := 0
	for _, e := range entries {
		if !e.IsDir {
			n++
		}
	}
	return n
}

func listRelativeEntries(
	ctx context.Context,
	p provider.StorageProvider,
	prefix string,
	matcher *filter.Matcher,
	allowNotFound bool,
) (map[string]domain.Entry, error) {
	entries, err := p.List(ctx, prefix, provider.ListOptions{Recursive: true})
	if err != nil {
		if allowNotFound && prefix != "" && errors.Is(err, domain.ErrNotFound) {
			return make(map[string]domain.Entry), nil
		}
		return nil, err
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})

	out := make(map[string]domain.Entry, len(entries))
	ignoredDirs := make(map[string]struct{})

	for _, entry := range entries {
		cleanPath, err := provider.ValidateRelPath(entry.Path)
		if err != nil {
			return nil, err
		}
		if cleanPath == "" {
			continue
		}

		relPath := cleanPath
		if prefix != "" {
			if cleanPath == prefix {
				continue
			}
			if !strings.HasPrefix(cleanPath, prefix+"/") {
				continue
			}
			relPath = strings.TrimPrefix(cleanPath, prefix+"/")
		}
		if relPath == "" {
			continue
		}

		if isUnderIgnoredDir(relPath, ignoredDirs) {
			continue
		}
		if matcher.Ignored(relPath, entry.IsDir) {
			if entry.IsDir {
				ignoredDirs[relPath] = struct{}{}
			}
			continue
		}

		entry.Path = cleanPath
		out[relPath] = entry
	}
	return out, nil
}

func isUnderIgnoredDir(relPath string, ignoredDirs map[string]struct{}) bool {
	if len(ignoredDirs) == 0 {
		return false
	}
	cur := relPath
	for {
		idx := strings.LastIndexByte(cur, '/')
		if idx < 0 {
			return false
		}
		cur = cur[:idx]
		if _, ok := ignoredDirs[cur]; ok {
			return true
		}
	}
}

func makeAction(
	relPath string,
	kind domain.ActionKind,
	reason string,
	size int64,
	lp, rp *domain.Entry,
	bp *domain.SyncStateEntry,
	resolution domain.ConflictPolicy,
) domain.SyncAction {
	return domain.SyncAction{
		RelPath:     relPath,
		Kind:        kind,
		Reason:      reason,
		Size:        size,
		LocalEntry:  lp,
		RemoteEntry: rp,
		BaseState:   bp,
		Resolution:  resolution,
	}
}

func buildBaselineSeed(pairKey, relPath string, l, r domain.Entry, now time.Time) domain.SyncStateEntry {
	sha := l.Hashes.SHA256
	if sha == "" {
		sha = r.Hashes.SHA256
	}
	return domain.SyncStateEntry{
		PairKey:        pairKey,
		RelPath:        relPath,
		IsDir:          l.IsDir,
		LocalSize:      l.Size,
		LocalModTime:   l.ModTime.UTC(),
		LocalSHA256:    sha,
		RemoteSize:     r.Size,
		RemoteModTime:  r.ModTime.UTC(),
		RemoteETag:     r.ETag,
		RemoteNativeID: r.NativeID,
		RemoteSHA256:   r.Hashes.SHA256,
		RemoteMD5:      r.Hashes.MD5,
		LastSyncedAt:   now,
	}
}

func actionPhaseOrder(k domain.ActionKind) int {
	switch k {
	case domain.ActionMkdirLocal, domain.ActionMkdirRemote:
		return 0
	case domain.ActionMoveRemote, domain.ActionMoveLocal, domain.ActionUpload, domain.ActionDownload:
		return 1
	case domain.ActionConflict:
		return 2
	case domain.ActionDeleteLocal, domain.ActionDeleteRemote:
		return 3
	default:
		return 4
	}
}

func sortActions(actions []domain.SyncAction) {
	sort.SliceStable(actions, func(i, j int) bool {
		pi, pj := actionPhaseOrder(actions[i].Kind), actionPhaseOrder(actions[j].Kind)
		if pi != pj {
			return pi < pj
		}
		di := strings.Count(actions[i].RelPath, "/")
		dj := strings.Count(actions[j].RelPath, "/")
		if pi == 0 { // mkdir: top-down (shallowest first)
			if di != dj {
				return di < dj
			}
		} else if pi == 3 { // delete: bottom-up (deepest first, files before dirs)
			if di != dj {
				return di > dj
			}
			iDir := actionIsDir(actions[i])
			jDir := actionIsDir(actions[j])
			if iDir != jDir {
				return !iDir
			}
		}
		if actions[i].RelPath != actions[j].RelPath {
			return actions[i].RelPath < actions[j].RelPath
		}
		return actions[i].Kind < actions[j].Kind
	})
}

func actionIsDir(a domain.SyncAction) bool {
	if a.RemoteEntry != nil && a.Kind == domain.ActionDeleteRemote {
		return a.RemoteEntry.IsDir
	}
	if a.LocalEntry != nil && a.Kind == domain.ActionDeleteLocal {
		return a.LocalEntry.IsDir
	}
	return false
}

func buildPlanSummary(actions []domain.SyncAction, skipped int) domain.PlanSummary {
	s := domain.PlanSummary{Skipped: skipped}
	for _, a := range actions {
		switch a.Kind {
		case domain.ActionUpload:
			s.Uploads++
			s.TransferBytes += a.Size
		case domain.ActionDownload:
			s.Downloads++
			s.TransferBytes += a.Size
		case domain.ActionDeleteLocal, domain.ActionDeleteRemote:
			s.Deletes++
		case domain.ActionMoveLocal, domain.ActionMoveRemote:
			s.Moves++
		case domain.ActionMkdirLocal, domain.ActionMkdirRemote:
			s.Mkdirs++
		case domain.ActionConflict:
			s.Conflicts++
		}
	}
	return s
}

func maxDuration(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
