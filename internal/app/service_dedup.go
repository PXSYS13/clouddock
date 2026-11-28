package app

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/PXSYS13/clouddock/internal/api"
	"github.com/PXSYS13/clouddock/internal/dedup"
	"github.com/PXSYS13/clouddock/internal/domain"
)

// --- Cross-Cloud Deduplication ---

func (a *App) ScanDedup(ctx context.Context, req api.DedupScanRequest) (api.DedupScanResponse, error) {
	pool := &providerPool{app: a}
	defer pool.closeAll()

	res, err := a.dedup.Scan(ctx, dedup.ScanRequest{
		EndpointIDs: req.EndpointIDs,
		Mode:        req.Mode,
		MinSize:     req.MinSize,
		LazyHash:    req.LazyHash,
	}, pool.resolve)
	if err != nil {
		return api.DedupScanResponse{}, err
	}

	return api.DedupScanResponse{
		Groups:           res.Groups,
		TotalWastedBytes: res.TotalWastedBytes,
		GroupsCount:      res.TotalGroups,
		ScannedAt:        time.Now().UTC(),
	}, nil
}

func (a *App) PlanDedupDelete(ctx context.Context, req api.DedupDeletePlanRequest) (api.DedupDeletePlanResponse, error) {
	if len(req.CopyIDs) == 0 && len(req.FileIndexIDs) == 0 {
		return api.DedupDeletePlanResponse{}, fmt.Errorf("%w: copy_ids or file_index_ids required", domain.ErrInvalidInput)
	}

	minKeep := req.MinKeep
	if !req.AllowZeroRemaining && minKeep < 1 {
		minKeep = 1
	}

	scanRes, err := a.dedup.Scan(ctx, dedup.ScanRequest{
		Mode:     "both",
		MinSize:  1,
		LazyHash: false,
	}, nil)
	if err != nil {
		return api.DedupDeletePlanResponse{}, err
	}

	type copyLookup struct {
		groupID string
		copy    domain.DuplicateCopy
	}
	byCopyID := make(map[string]copyLookup)
	byFileID := make(map[int64]copyLookup)
	groupTotalCopies := make(map[string]int, len(scanRes.Groups))
	for _, g := range scanRes.Groups {
		groupTotalCopies[g.GroupID] = len(g.Copies)
		for _, c := range g.Copies {
			entry := copyLookup{groupID: g.GroupID, copy: c}
			if c.CopyID != "" {
				byCopyID[c.CopyID] = entry
			}
			byFileID[c.FileIndexID] = entry
		}
	}

	seenFileIDs := make(map[int64]struct{})
	selectedByGroup := make(map[string][]copyLookup)
	metaByKey := make(map[string]domain.DuplicateCopy)

	addMatch := func(m copyLookup) {
		if _, dup := seenFileIDs[m.copy.FileIndexID]; dup {
			return
		}
		seenFileIDs[m.copy.FileIndexID] = struct{}{}
		selectedByGroup[m.groupID] = append(selectedByGroup[m.groupID], m)
		metaByKey[m.copy.EndpointID+"\x00"+m.copy.Path] = m.copy
	}

	for _, rawID := range req.CopyIDs {
		cid := strings.TrimSpace(rawID)
		if cid == "" {
			continue
		}
		if m, ok := byCopyID[cid]; ok {
			addMatch(m)
			continue
		}
		if numStr, ok := strings.CutPrefix(cid, "copy:"); ok {
			if fid, parseErr := strconv.ParseInt(numStr, 10, 64); parseErr == nil {
				if m, found := byFileID[fid]; found {
					addMatch(m)
					continue
				}
			}
		}
		return api.DedupDeletePlanResponse{}, fmt.Errorf("duplicate copy %q not found: %w", cid, domain.ErrNotFound)
	}

	for _, fid := range req.FileIndexIDs {
		if fid <= 0 {
			continue
		}
		m, ok := byFileID[fid]
		if !ok {
			return api.DedupDeletePlanResponse{}, fmt.Errorf("duplicate file_index_id %d not found: %w", fid, domain.ErrNotFound)
		}
		addMatch(m)
	}

	if len(seenFileIDs) == 0 {
		return api.DedupDeletePlanResponse{}, fmt.Errorf("%w: no valid duplicate copies selected", domain.ErrInvalidInput)
	}

	candidates := make([]dedup.DeleteCandidate, 0, len(seenFileIDs))
	blockedByMinKeep := make([]string, 0)
	for gid, chosen := range selectedByGroup {
		if !req.AllowZeroRemaining && minKeep > 1 && groupTotalCopies[gid]-len(chosen) < minKeep {
			blockedByMinKeep = append(blockedByMinKeep, gid)
			continue
		}
		for _, m := range chosen {
			candidates = append(candidates, dedup.DeleteCandidate{
				GroupID:    gid,
				EndpointID: m.copy.EndpointID,
				Path:       m.copy.Path,
				Size:       m.copy.Size,
			})
		}
	}

	if len(candidates) == 0 {
		return api.DedupDeletePlanResponse{
			Items:              []api.DedupDeletePlanItem{},
			BlockedGroups:      blockedByMinKeep,
			AllowZeroRemaining: req.AllowZeroRemaining,
		}, domain.ErrLastCopyProtected
	}

	planRes, err := a.dedup.CreateDeletePlan(ctx, dedup.DeletePlanRequest{
		Copies:             candidates,
		AllowZeroRemaining: req.AllowZeroRemaining,
		MinSize:            1,
	})
	if err != nil {
		return api.DedupDeletePlanResponse{}, err
	}

	items := make([]api.DedupDeletePlanItem, 0, len(planRes.Items))
	for _, it := range planRes.Items {
		meta := metaByKey[it.EndpointID+"\x00"+it.Path]
		items = append(items, api.DedupDeletePlanItem{
			CopyID:       meta.CopyID,
			FileIndexID:  meta.FileIndexID,
			EndpointID:   it.EndpointID,
			EndpointName: meta.EndpointName,
			Path:         it.Path,
			Size:         it.Size,
		})
	}

	blocked := make([]string, 0, len(blockedByMinKeep)+len(planRes.BlockedGroups))
	blocked = append(blocked, blockedByMinKeep...)
	for _, bg := range planRes.BlockedGroups {
		blocked = append(blocked, bg.GroupID)
	}

	return api.DedupDeletePlanResponse{
		PlanID:             planRes.PlanID,
		PlanHash:           planRes.PlanHash,
		ConfirmToken:       planRes.PlanHash,
		DeleteCount:        planRes.DeleteCount,
		ReclaimBytes:       planRes.ReclaimableBytes,
		Items:              items,
		BlockedGroups:      blocked,
		AllowZeroRemaining: planRes.AllowZeroRemaining,
		ExpiresAt:          planRes.ExpiresAt,
	}, nil
}

func (a *App) ExecuteDedupDelete(ctx context.Context, req api.DedupDeleteExecuteRequest) (api.DedupDeleteExecuteResponse, error) {
	planHash := strings.TrimSpace(req.PlanHash)
	confirmToken := strings.TrimSpace(req.ConfirmToken)
	explicitConfirm := strings.TrimSpace(req.ExplicitConfirmation)

	if planHash == "" && confirmToken != "" {
		planHash = confirmToken
	} else if explicitConfirm == "" && confirmToken != "" && confirmToken != planHash {
		explicitConfirm = confirmToken
	}

	pool := &providerPool{app: a}
	defer pool.closeAll()

	res, err := a.dedup.ExecuteDeletePlan(ctx, dedup.ExecuteDeleteRequest{
		PlanID:               strings.TrimSpace(req.PlanID),
		PlanHash:             planHash,
		ConfirmDeleteCount:   req.ConfirmDeleteCount,
		ExplicitConfirmation: explicitConfirm,
		VerifyLive:           true,
	}, pool.resolve)
	if err != nil {
		return api.DedupDeleteExecuteResponse{}, err
	}

	apiErrs := make([]api.DedupDeleteError, 0, len(res.Errors))
	for _, raw := range res.Errors {
		apiErrs = append(apiErrs, parseDedupDeleteError(raw))
	}

	return api.DedupDeleteExecuteResponse{
		PlanID:       strings.TrimSpace(req.PlanID),
		DeletedCount: res.Deleted,
		FreedBytes:   res.ReclaimedBytes,
		Errors:       apiErrs,
	}, nil
}

func parseDedupDeleteError(raw string) api.DedupDeleteError {
	// Format from dedup.ExecuteDeletePlan: "<endpointID>:<path>: <action>: <err>"
	ep, rest, ok := strings.Cut(raw, ":")
	if ok && !strings.HasPrefix(raw, "group ") {
		if p, msg, ok2 := strings.Cut(rest, ":"); ok2 {
			return api.DedupDeleteError{
				EndpointID: strings.TrimSpace(ep),
				Path:       strings.TrimSpace(p),
				Error:      strings.TrimSpace(msg),
			}
		}
	}
	return api.DedupDeleteError{Error: raw}
}
