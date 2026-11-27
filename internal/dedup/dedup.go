package dedup

import (
	"context"
	"crypto/md5" // #nosec G501 -- secondary non-cryptographic ETag compatibility checksum; SHA-256 enforces integrity
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/events"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/store"
)

const (
	deletePlanTTL          = 10 * time.Minute
	deletePlanKind         = "dedup_delete"
	zeroRemainingPhrase    = "DELETE-ALL-COPIES"
	deletePlanPayloadVerV1 = 1
)

// PlanSigner signs and verifies canonical dry-run deletion plan payloads.
type PlanSigner interface {
	SignPlan(payload []byte) string
	VerifyPlan(payload []byte, sigHex string) bool
}

// ProviderResolver dynamically resolves a StorageProvider for an endpoint ID.
type ProviderResolver func(ctx context.Context, endpointID string) (provider.StorageProvider, error)

// Engine orchestrates N-way storage diffing, cross-cloud deduplication, and safe 2-phase batch deletion.
type Engine struct {
	store  *store.Store
	signer PlanSigner
	bus    *events.Bus
	execMu sync.Mutex
}

// New constructs a dedup and diff engine.
func New(st *store.Store, signer PlanSigner, bus *events.Bus) *Engine {
	return &Engine{
		store:  st,
		signer: signer,
		bus:    bus,
	}
}

// ScanRequest configures cross-cloud duplicate detection and optional lazy hashing.
type ScanRequest struct {
	EndpointIDs []string `json:"endpoint_ids,omitempty"`
	Mode        string   `json:"mode"` // "exact", "probable", "both"
	MinSize     int64    `json:"min_size"`
	LazyHash    bool     `json:"lazy_hash"`
}

// ScanResult holds detected duplicate groups and aggregate waste metrics.
type ScanResult struct {
	Groups           []domain.DuplicateGroup `json:"groups"`
	TotalGroups      int                     `json:"total_groups"`
	TotalWastedBytes int64                   `json:"total_wasted_bytes"`
	LazyHashedCount  int                     `json:"lazy_hashed_count"`
	HashErrors       int                     `json:"hash_errors,omitempty"`
	Warnings         []string                `json:"warnings,omitempty"`
}

// DeleteCandidate identifies one file copy selected for deletion inside a duplicate group.
type DeleteCandidate struct {
	GroupID    string `json:"group_id"`
	EndpointID string `json:"endpoint_id"`
	Path       string `json:"path"`
	Size       int64  `json:"size"`
}

// DeletePlanRequest requests a signed, single-use 2-phase deletion plan.
type DeletePlanRequest struct {
	Copies             []DeleteCandidate `json:"copies"`
	AllowZeroRemaining bool              `json:"allow_zero_remaining"`
	EndpointIDs        []string          `json:"endpoint_ids,omitempty"`
	MinSize            int64             `json:"min_size,omitempty"`
}

// BlockedGroup records a duplicate group whose deletion was rejected by safety invariants.
type BlockedGroup struct {
	GroupID string `json:"group_id"`
	Reason  string `json:"reason"`
}

// DeletePlanResponse returns the signed dry-run plan and any blocked groups.
type DeletePlanResponse struct {
	PlanID             string            `json:"plan_id"`
	PlanHash           string            `json:"plan_hash"`
	DeleteCount        int               `json:"delete_count"`
	ReclaimableBytes   int64             `json:"reclaimable_bytes"`
	Items              []DeleteCandidate `json:"items"`
	BlockedGroups      []BlockedGroup    `json:"blocked_groups"`
	AllowZeroRemaining bool              `json:"allow_zero_remaining"`
	ExpiresAt          time.Time         `json:"expires_at"`
}

// ExecuteDeleteRequest confirms and executes a previously created signed deletion plan.
type ExecuteDeleteRequest struct {
	PlanID               string `json:"plan_id"`
	PlanHash             string `json:"plan_hash"`
	ConfirmDeleteCount   int    `json:"confirm_delete_count"`
	ExplicitConfirmation string `json:"explicit_confirmation,omitempty"`
	VerifyLive           bool   `json:"verify_live"`
}

// ExecuteDeleteResult reports execution counts, reclaimed space, and isolated per-group/file errors.
type ExecuteDeleteResult struct {
	Deleted        int      `json:"deleted"`
	Skipped        int      `json:"skipped"`
	ReclaimedBytes int64    `json:"reclaimed_bytes"`
	Errors         []string `json:"errors,omitempty"`
}

type fileKey struct {
	endpointID string
	path       string
}

type survivingCopyRef struct {
	EndpointID string `json:"endpoint_id"`
	Path       string `json:"path"`
	Size       int64  `json:"size"`
}

type deletePlanPayload struct {
	Version            int                           `json:"version"`
	PlanID             string                        `json:"plan_id"`
	DeleteCount        int                           `json:"delete_count"`
	ReclaimableBytes   int64                         `json:"reclaimable_bytes"`
	AllowZeroRemaining bool                          `json:"allow_zero_remaining"`
	Items              []DeleteCandidate             `json:"items"`
	SurvivingByGroup   map[string][]survivingCopyRef `json:"surviving_by_group"`
	ExpiresAtUnix      int64                         `json:"expires_at_unix"`
}

// Scan detects cross-cloud duplicates across indexed endpoints, optionally streaming missing
// SHA-256/MD5 hashes for same-size candidate buckets before grouping.
func (e *Engine) Scan(ctx context.Context, req ScanRequest, resolve ProviderResolver) (ScanResult, error) {
	if e.store == nil {
		return ScanResult{}, fmt.Errorf("dedup scan requires store: %w", domain.ErrInvalidInput)
	}

	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "both"
	}
	if mode != "exact" && mode != "probable" && mode != "both" {
		return ScanResult{}, fmt.Errorf("invalid scan mode %q: %w", req.Mode, domain.ErrInvalidInput)
	}

	minSize := req.MinSize
	if minSize < 1 {
		minSize = 1
	}

	lazyHashedCount := 0
	hashErrors := 0
	var warnings []string
	if req.LazyHash && resolve != nil {
		hashed, hErrs, warns, err := e.lazyHashSizeBuckets(ctx, req.EndpointIDs, minSize, resolve)
		if err != nil {
			return ScanResult{}, err
		}
		lazyHashedCount = hashed
		hashErrors = hErrs
		warnings = warns
	}

	groups := make([]domain.DuplicateGroup, 0)
	seenFileIDs := make(map[int64]struct{})
	seenGroupIDs := make(map[string]struct{})

	if mode == "exact" || mode == "both" {
		exact, err := e.store.FindExactDuplicateGroups(ctx, req.EndpointIDs, minSize)
		if err != nil {
			return ScanResult{}, fmt.Errorf("find exact duplicate groups: %w", err)
		}
		for _, g := range exact {
			if _, dup := seenGroupIDs[g.GroupID]; dup {
				continue
			}
			seenGroupIDs[g.GroupID] = struct{}{}
			for _, c := range g.Copies {
				seenFileIDs[c.FileIndexID] = struct{}{}
			}
			groups = append(groups, g)
		}
	}

	if mode == "probable" || mode == "both" {
		probable, err := e.store.FindProbableDuplicateGroups(ctx, req.EndpointIDs, minSize)
		if err != nil {
			return ScanResult{}, fmt.Errorf("find probable duplicate groups: %w", err)
		}
		for _, pg := range probable {
			if _, dup := seenGroupIDs[pg.GroupID]; dup {
				continue
			}
			if mode == "both" {
				filtered := make([]domain.DuplicateCopy, 0, len(pg.Copies))
				for _, c := range pg.Copies {
					if _, covered := seenFileIDs[c.FileIndexID]; !covered {
						filtered = append(filtered, c)
					}
				}
				if len(filtered) < 2 {
					continue
				}
				pg.Copies = filtered
				pg.WastedBytes = pg.FileSize * int64(len(filtered)-1)
				markRecommendedKeep(pg.Copies)
			}
			seenGroupIDs[pg.GroupID] = struct{}{}
			groups = append(groups, pg)
		}
	}

	sort.Slice(groups, func(i, j int) bool {
		if groups[i].WastedBytes != groups[j].WastedBytes {
			return groups[i].WastedBytes > groups[j].WastedBytes
		}
		if groups[i].FileSize != groups[j].FileSize {
			return groups[i].FileSize > groups[j].FileSize
		}
		return groups[i].GroupID < groups[j].GroupID
	})

	var totalWasted int64
	for _, g := range groups {
		totalWasted += g.WastedBytes
	}

	res := ScanResult{
		Groups:           groups,
		TotalGroups:      len(groups),
		TotalWastedBytes: totalWasted,
		LazyHashedCount:  lazyHashedCount,
		HashErrors:       hashErrors,
		Warnings:         warnings,
	}
	if e.bus != nil {
		e.bus.Publish("dedup.scan", map[string]any{
			"mode":               mode,
			"total_groups":       res.TotalGroups,
			"total_wasted_bytes": res.TotalWastedBytes,
			"lazy_hashed_count":  res.LazyHashedCount,
			"hash_errors":        res.HashErrors,
		})
	}
	return res, nil
}

func isFatalLazyHashError(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, domain.ErrVaultLocked) ||
		errors.Is(err, domain.ErrNetGuardBlocked)
}

func (e *Engine) lazyHashSizeBuckets(
	ctx context.Context,
	endpointIDs []string,
	minSize int64,
	resolve ProviderResolver,
) (int, int, []string, error) {
	sizes, err := e.store.FindDuplicateSizeBuckets(ctx, endpointIDs, minSize)
	if err != nil {
		return 0, 0, nil, fmt.Errorf("find duplicate size buckets: %w", err)
	}

	cache := make(map[string]provider.StorageProvider)
	getProvider := func(endpointID string) (provider.StorageProvider, error) {
		if p, ok := cache[endpointID]; ok {
			return p, nil
		}
		p, err := resolve(ctx, endpointID)
		if err != nil {
			return nil, err
		}
		if p == nil {
			return nil, fmt.Errorf("resolved nil provider for %q", endpointID)
		}
		cache[endpointID] = p
		return p, nil
	}

	hashedCount := 0
	hashErrors := 0
	var warnings []string
	for _, sz := range sizes {
		if err := ctx.Err(); err != nil {
			return hashedCount, hashErrors, warnings, err
		}
		files, err := e.store.ListFilesBySize(ctx, endpointIDs, sz)
		if err != nil {
			return hashedCount, hashErrors, warnings, fmt.Errorf("list files by size %d: %w", sz, err)
		}
		for _, f := range files {
			if err := ctx.Err(); err != nil {
				return hashedCount, hashErrors, warnings, err
			}
			if f.SHA256 != "" {
				continue
			}
			prov, err := getProvider(f.EndpointID)
			if err != nil {
				if isFatalLazyHashError(err) {
					return hashedCount, hashErrors, warnings, fmt.Errorf("resolve provider %s: %w", f.EndpointID, err)
				}
				hashErrors++
				warnings = append(warnings, fmt.Sprintf("%s:%s: resolve provider: %v", f.EndpointID, f.Path, err))
				continue
			}
			shaHex, md5Hex, mtime, etag, err := streamComputeHashes(ctx, prov, f.Path, f.ModTime, f.ETag)
			if err != nil {
				if isFatalLazyHashError(err) {
					return hashedCount, hashErrors, warnings, fmt.Errorf("hash %s:%s: %w", f.EndpointID, f.Path, err)
				}
				hashErrors++
				warnings = append(warnings, fmt.Sprintf("%s:%s: hash failed: %v", f.EndpointID, f.Path, err))
				continue
			}
			if err := e.store.UpdateFileHashes(ctx, f.EndpointID, f.Path, shaHex, md5Hex, mtime, etag); err != nil {
				return hashedCount, hashErrors, warnings, fmt.Errorf("persist hashes for %s:%s: %w", f.EndpointID, f.Path, err)
			}
			hashedCount++
		}
	}
	return hashedCount, hashErrors, warnings, nil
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

func streamComputeHashes(
	ctx context.Context,
	prov provider.StorageProvider,
	relPath string,
	fallbackMTime time.Time,
	fallbackETag string,
) (sha256Hex, md5Hex string, mtime time.Time, etag string, err error) {
	rc, entry, err := prov.Open(ctx, relPath, 0)
	if err != nil {
		return "", "", time.Time{}, "", err
	}
	defer func() { _ = rc.Close() }()

	h256 := sha256.New()
	hmd5 := md5.New() // #nosec G401 -- secondary cloud ETag checksum alongside SHA-256
	if _, err := io.Copy(io.MultiWriter(h256, hmd5), &ctxReader{ctx: ctx, r: rc}); err != nil {
		return "", "", time.Time{}, "", err
	}

	mtime = entry.ModTime
	if mtime.IsZero() {
		mtime = fallbackMTime
	}
	etag = entry.ETag
	if etag == "" {
		etag = fallbackETag
	}
	return hex.EncodeToString(h256.Sum(nil)), hex.EncodeToString(hmd5.Sum(nil)), mtime, etag, nil
}

// CreateDeletePlan validates candidate deletions against current duplicate groups, enforces the
// hard minKeep >= 1 invariant (unless AllowZeroRemaining is true), signs the canonical payload,
// and stores a single-use action plan with a 10-minute TTL.
func (e *Engine) CreateDeletePlan(ctx context.Context, req DeletePlanRequest) (DeletePlanResponse, error) {
	if e.store == nil || e.signer == nil {
		return DeletePlanResponse{}, fmt.Errorf("create delete plan requires store and signer: %w", domain.ErrInvalidInput)
	}
	if len(req.Copies) == 0 {
		return DeletePlanResponse{}, fmt.Errorf("no copies selected for deletion: %w", domain.ErrInvalidInput)
	}

	minSize := req.MinSize
	if minSize < 1 {
		minSize = 1
	}

	groupsByID, groupByFile, err := e.loadCurrentDuplicateGroups(ctx, req.EndpointIDs, minSize)
	if err != nil {
		return DeletePlanResponse{}, err
	}

	candidatesByGroup := make(map[string][]DeleteCandidate)
	seenCandidates := make(map[fileKey]struct{}, len(req.Copies))

	for _, raw := range req.Copies {
		if strings.TrimSpace(raw.EndpointID) == "" {
			return DeletePlanResponse{}, fmt.Errorf("delete candidate missing endpoint_id: %w", domain.ErrInvalidInput)
		}
		cleanPath, err := provider.ValidateRelPath(raw.Path)
		if err != nil || cleanPath == "" {
			return DeletePlanResponse{}, fmt.Errorf("invalid delete candidate path %q: %w", raw.Path, domain.ErrInvalidInput)
		}

		fk := fileKey{endpointID: raw.EndpointID, path: cleanPath}
		if _, dup := seenCandidates[fk]; dup {
			continue
		}
		seenCandidates[fk] = struct{}{}

		groupID := strings.TrimSpace(raw.GroupID)
		if groupID == "" {
			var ok bool
			groupID, ok = groupByFile[fk]
			if !ok {
				return DeletePlanResponse{}, fmt.Errorf("file %s:%s does not belong to any duplicate group: %w", raw.EndpointID, cleanPath, domain.ErrInvalidInput)
			}
		}

		grp, ok := groupsByID[groupID]
		if !ok {
			return DeletePlanResponse{}, fmt.Errorf("duplicate group %q not found: %w", groupID, domain.ErrNotFound)
		}

		copyEntry, found := findCopyInGroup(grp, raw.EndpointID, cleanPath)
		if !found {
			return DeletePlanResponse{}, fmt.Errorf("file %s:%s is not a member of group %q: %w", raw.EndpointID, cleanPath, groupID, domain.ErrInvalidInput)
		}

		candidatesByGroup[groupID] = append(candidatesByGroup[groupID], DeleteCandidate{
			GroupID:    groupID,
			EndpointID: copyEntry.EndpointID,
			Path:       copyEntry.Path,
			Size:       copyEntry.Size,
		})
	}

	targetedGroupIDs := make([]string, 0, len(candidatesByGroup))
	for gid := range candidatesByGroup {
		targetedGroupIDs = append(targetedGroupIDs, gid)
	}
	sort.Strings(targetedGroupIDs)

	approvedItems := make([]DeleteCandidate, 0, len(seenCandidates))
	blockedGroups := make([]BlockedGroup, 0)
	survivingByGroup := make(map[string][]survivingCopyRef, len(targetedGroupIDs))

	for _, gid := range targetedGroupIDs {
		grp := groupsByID[gid]
		deleting := candidatesByGroup[gid]
		deletingSet := make(map[fileKey]struct{}, len(deleting))
		for _, d := range deleting {
			deletingSet[fileKey{endpointID: d.EndpointID, path: d.Path}] = struct{}{}
		}

		surviving := make([]survivingCopyRef, 0, len(grp.Copies))
		for _, c := range grp.Copies {
			if _, isDel := deletingSet[fileKey{endpointID: c.EndpointID, path: c.Path}]; !isDel {
				surviving = append(surviving, survivingCopyRef{
					EndpointID: c.EndpointID,
					Path:       c.Path,
					Size:       c.Size,
				})
			}
		}

		if len(surviving) < 1 && !req.AllowZeroRemaining {
			blockedGroups = append(blockedGroups, BlockedGroup{
				GroupID: gid,
				Reason:  domain.ErrLastCopyProtected.Error(),
			})
			continue
		}

		sort.Slice(surviving, func(i, j int) bool {
			if surviving[i].EndpointID != surviving[j].EndpointID {
				return surviving[i].EndpointID < surviving[j].EndpointID
			}
			return surviving[i].Path < surviving[j].Path
		})
		survivingByGroup[gid] = surviving
		approvedItems = append(approvedItems, deleting...)
	}

	if len(approvedItems) == 0 {
		resp := DeletePlanResponse{
			Items:              []DeleteCandidate{},
			BlockedGroups:      blockedGroups,
			AllowZeroRemaining: req.AllowZeroRemaining,
		}
		if len(blockedGroups) > 0 {
			return resp, domain.ErrLastCopyProtected
		}
		return resp, fmt.Errorf("no valid copies to delete: %w", domain.ErrInvalidInput)
	}

	sort.Slice(approvedItems, func(i, j int) bool {
		if approvedItems[i].GroupID != approvedItems[j].GroupID {
			return approvedItems[i].GroupID < approvedItems[j].GroupID
		}
		if approvedItems[i].EndpointID != approvedItems[j].EndpointID {
			return approvedItems[i].EndpointID < approvedItems[j].EndpointID
		}
		return approvedItems[i].Path < approvedItems[j].Path
	})

	var reclaimable int64
	for _, it := range approvedItems {
		reclaimable += it.Size
	}

	now := time.Now().UTC()
	expiresAt := now.Add(deletePlanTTL)
	planID := generatePlanID()

	payload := deletePlanPayload{
		Version:            deletePlanPayloadVerV1,
		PlanID:             planID,
		DeleteCount:        len(approvedItems),
		ReclaimableBytes:   reclaimable,
		AllowZeroRemaining: req.AllowZeroRemaining,
		Items:              approvedItems,
		SurvivingByGroup:   survivingByGroup,
		ExpiresAtUnix:      expiresAt.UnixNano(),
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return DeletePlanResponse{}, fmt.Errorf("marshal delete plan payload: %w", err)
	}

	planHash := e.signer.SignPlan(payloadBytes)
	if planHash == "" {
		return DeletePlanResponse{}, domain.ErrVaultLocked
	}

	rec := store.ActionPlanRecord{
		ID:                 planID,
		Kind:               deletePlanKind,
		PlanHash:           planHash,
		PayloadJSON:        string(payloadBytes),
		DeleteCount:        len(approvedItems),
		AllowZeroRemaining: req.AllowZeroRemaining,
		ExpiresAt:          expiresAt,
		Consumed:           false,
		CreatedAt:          now,
	}
	if err := e.store.CreateActionPlan(ctx, rec); err != nil {
		return DeletePlanResponse{}, fmt.Errorf("persist delete plan: %w", err)
	}

	return DeletePlanResponse{
		PlanID:             planID,
		PlanHash:           planHash,
		DeleteCount:        len(approvedItems),
		ReclaimableBytes:   reclaimable,
		Items:              approvedItems,
		BlockedGroups:      blockedGroups,
		AllowZeroRemaining: req.AllowZeroRemaining,
		ExpiresAt:          expiresAt,
	}, nil
}

// ExecuteDeletePlan verifies the signed plan, confirmation count, explicit zero-remaining override,
// atomically consumes the single-use plan, performs pre-delete liveness verification on surviving
// copies, deletes approved files, cleans file_index rows, and writes audit log entries.
func (e *Engine) ExecuteDeletePlan(ctx context.Context, req ExecuteDeleteRequest, resolve ProviderResolver) (ExecuteDeleteResult, error) {
	if e.store == nil || e.signer == nil || resolve == nil {
		return ExecuteDeleteResult{}, fmt.Errorf("execute delete plan requires store, signer, and resolver: %w", domain.ErrInvalidInput)
	}
	if strings.TrimSpace(req.PlanID) == "" || strings.TrimSpace(req.PlanHash) == "" {
		return ExecuteDeleteResult{}, domain.ErrConfirmTokenInvalid
	}

	// Serialize consume + liveness verification + delete across concurrent ExecuteDeletePlan calls
	// so overlapping plans cannot both pass verifyAnySurvivingLive and wipe all copies of a group.
	e.execMu.Lock()
	defer e.execMu.Unlock()

	if err := ctx.Err(); err != nil {
		return ExecuteDeleteResult{}, err
	}

	rec, err := e.store.GetActionPlan(ctx, req.PlanID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return ExecuteDeleteResult{}, domain.ErrConfirmTokenInvalid
		}
		return ExecuteDeleteResult{}, fmt.Errorf("load action plan %s: %w", req.PlanID, err)
	}
	if rec.Kind != deletePlanKind {
		return ExecuteDeleteResult{}, domain.ErrConfirmTokenInvalid
	}

	now := time.Now().UTC()
	if rec.Consumed || !rec.ExpiresAt.After(now) {
		return ExecuteDeleteResult{}, domain.ErrConfirmTokenInvalid
	}
	if subtle.ConstantTimeCompare([]byte(rec.PlanHash), []byte(req.PlanHash)) != 1 {
		return ExecuteDeleteResult{}, domain.ErrConfirmTokenInvalid
	}
	if !e.signer.VerifyPlan([]byte(rec.PayloadJSON), req.PlanHash) {
		return ExecuteDeleteResult{}, domain.ErrConfirmTokenInvalid
	}
	if req.ConfirmDeleteCount != rec.DeleteCount {
		return ExecuteDeleteResult{}, fmt.Errorf("confirm_delete_count mismatch: got %d, want %d: %w", req.ConfirmDeleteCount, rec.DeleteCount, domain.ErrInvalidInput)
	}
	if rec.AllowZeroRemaining && req.ExplicitConfirmation != zeroRemainingPhrase {
		return ExecuteDeleteResult{}, fmt.Errorf("explicit confirmation %q required for zero-remaining delete: %w", zeroRemainingPhrase, domain.ErrLastCopyProtected)
	}

	var payload deletePlanPayload
	if err := json.Unmarshal([]byte(rec.PayloadJSON), &payload); err != nil {
		return ExecuteDeleteResult{}, fmt.Errorf("decode action plan payload: %w", err)
	}
	if payload.PlanID != rec.ID ||
		payload.DeleteCount != rec.DeleteCount ||
		len(payload.Items) != rec.DeleteCount ||
		payload.AllowZeroRemaining != rec.AllowZeroRemaining {
		return ExecuteDeleteResult{}, domain.ErrConfirmTokenInvalid
	}

	// Atomically consume the single-use plan before touching any storage provider.
	if _, err := e.store.ConsumeActionPlan(ctx, req.PlanID, req.PlanHash, now); err != nil {
		return ExecuteDeleteResult{}, err
	}

	// Group items deterministically by GroupID.
	itemsByGroup := make(map[string][]DeleteCandidate)
	groupOrder := make([]string, 0)
	for _, it := range payload.Items {
		if _, exists := itemsByGroup[it.GroupID]; !exists {
			groupOrder = append(groupOrder, it.GroupID)
		}
		itemsByGroup[it.GroupID] = append(itemsByGroup[it.GroupID], it)
	}
	sort.Strings(groupOrder)

	cache := make(map[string]provider.StorageProvider)
	getProvider := func(endpointID string) (provider.StorageProvider, error) {
		if p, ok := cache[endpointID]; ok {
			return p, nil
		}
		p, err := resolve(ctx, endpointID)
		if err != nil {
			return nil, err
		}
		if p == nil {
			return nil, fmt.Errorf("resolved nil provider for %q", endpointID)
		}
		cache[endpointID] = p
		return p, nil
	}

	// VerifyLive defaults to true unless AllowZeroRemaining was explicitly granted.
	verifyLive := req.VerifyLive || !rec.AllowZeroRemaining

	var res ExecuteDeleteResult
	for _, gid := range groupOrder {
		items := itemsByGroup[gid]
		if err := ctx.Err(); err != nil {
			res.Skipped += len(items)
			res.Errors = append(res.Errors, err.Error())
			continue
		}

		if verifyLive {
			surviving := payload.SurvivingByGroup[gid]
			if len(surviving) == 0 && !rec.AllowZeroRemaining {
				res.Skipped += len(items)
				res.Errors = append(res.Errors, fmt.Sprintf("group %s: %v", gid, domain.ErrSurvivingCopyGone))
				continue
			}
			if len(surviving) > 0 && !verifyAnySurvivingLive(ctx, surviving, getProvider) {
				res.Skipped += len(items)
				res.Errors = append(res.Errors, fmt.Sprintf("group %s: %v", gid, domain.ErrSurvivingCopyGone))
				continue
			}
		}

		for _, it := range items {
			if err := ctx.Err(); err != nil {
				res.Skipped++
				res.Errors = append(res.Errors, err.Error())
				continue
			}
			prov, err := getProvider(it.EndpointID)
			if err != nil {
				res.Skipped++
				res.Errors = append(res.Errors, fmt.Sprintf("%s:%s: resolve provider: %v", it.EndpointID, it.Path, err))
				continue
			}
			if err := prov.Delete(ctx, it.Path, false); err != nil {
				res.Skipped++
				res.Errors = append(res.Errors, fmt.Sprintf("%s:%s: delete: %v", it.EndpointID, it.Path, err))
				continue
			}
			persistCtx := context.WithoutCancel(ctx)
			if err := e.store.DeleteIndexedFile(persistCtx, it.EndpointID, it.Path); err != nil {
				res.Errors = append(res.Errors, fmt.Sprintf("%s:%s: remove index row: %v", it.EndpointID, it.Path, err))
			}

			res.Deleted++
			res.ReclaimedBytes += it.Size

			detail, _ := json.Marshal(map[string]any{
				"plan_id":     req.PlanID,
				"group_id":    it.GroupID,
				"endpoint_id": it.EndpointID,
				"path":        it.Path,
				"size":        it.Size,
			})
			if err := e.store.AppendAuditLog(persistCtx, "dedup", "delete_copy", string(detail)); err != nil {
				res.Errors = append(res.Errors, fmt.Sprintf("%s:%s: append audit log: %v", it.EndpointID, it.Path, err))
			}
		}
	}

	summaryDetail, _ := json.Marshal(map[string]any{
		"plan_id":              req.PlanID,
		"deleted":              res.Deleted,
		"skipped":              res.Skipped,
		"reclaimed_bytes":      res.ReclaimedBytes,
		"errors_count":         len(res.Errors),
		"allow_zero_remaining": rec.AllowZeroRemaining,
	})
	var auditErr error
	if err := e.store.AppendAuditLog(context.WithoutCancel(ctx), "dedup", "execute_delete_plan", string(summaryDetail)); err != nil {
		auditErr = fmt.Errorf("append execute_delete_plan audit log: %w", err)
		res.Errors = append(res.Errors, auditErr.Error())
	}

	if e.bus != nil {
		e.bus.Publish("dedup.delete_executed", map[string]any{
			"plan_id":         req.PlanID,
			"deleted":         res.Deleted,
			"skipped":         res.Skipped,
			"reclaimed_bytes": res.ReclaimedBytes,
			"errors_count":    len(res.Errors),
		})
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		return res, errors.Join(ctxErr, auditErr)
	}
	if auditErr != nil {
		return res, auditErr
	}
	return res, nil
}

func (e *Engine) loadCurrentDuplicateGroups(
	ctx context.Context,
	endpointIDs []string,
	minSize int64,
) (map[string]domain.DuplicateGroup, map[fileKey]string, error) {
	exact, err := e.store.FindExactDuplicateGroups(ctx, endpointIDs, minSize)
	if err != nil {
		return nil, nil, fmt.Errorf("load exact duplicate groups: %w", err)
	}
	probable, err := e.store.FindProbableDuplicateGroups(ctx, endpointIDs, minSize)
	if err != nil {
		return nil, nil, fmt.Errorf("load probable duplicate groups: %w", err)
	}

	groupsByID := make(map[string]domain.DuplicateGroup, len(exact)+len(probable))
	groupByFile := make(map[fileKey]string)
	seenFileIDs := make(map[int64]struct{})

	for _, g := range exact {
		groupsByID[g.GroupID] = g
		for _, c := range g.Copies {
			seenFileIDs[c.FileIndexID] = struct{}{}
			groupByFile[fileKey{endpointID: c.EndpointID, path: c.Path}] = g.GroupID
		}
	}
	for _, g := range probable {
		if _, exists := groupsByID[g.GroupID]; exists {
			continue
		}
		filtered := make([]domain.DuplicateCopy, 0, len(g.Copies))
		for _, c := range g.Copies {
			if _, covered := seenFileIDs[c.FileIndexID]; !covered {
				filtered = append(filtered, c)
			}
		}
		if len(filtered) < 2 {
			continue
		}
		g.Copies = filtered
		g.WastedBytes = g.FileSize * int64(len(filtered)-1)
		markRecommendedKeep(g.Copies)
		groupsByID[g.GroupID] = g
		for _, c := range g.Copies {
			fk := fileKey{endpointID: c.EndpointID, path: c.Path}
			if _, exists := groupByFile[fk]; !exists {
				groupByFile[fk] = g.GroupID
			}
		}
	}
	return groupsByID, groupByFile, nil
}

func findCopyInGroup(g domain.DuplicateGroup, endpointID, cleanPath string) (domain.DuplicateCopy, bool) {
	for _, c := range g.Copies {
		if c.EndpointID == endpointID && c.Path == cleanPath {
			return c, true
		}
	}
	return domain.DuplicateCopy{}, false
}

func verifyAnySurvivingLive(
	ctx context.Context,
	surviving []survivingCopyRef,
	getProvider func(string) (provider.StorageProvider, error),
) bool {
	for _, sc := range surviving {
		prov, err := getProvider(sc.EndpointID)
		if err != nil {
			continue
		}
		entry, err := prov.Stat(ctx, sc.Path)
		if err != nil {
			continue
		}
		if !entry.IsDir && entry.Size == sc.Size {
			return true
		}
	}
	return false
}

func markRecommendedKeep(copies []domain.DuplicateCopy) {
	if len(copies) == 0 {
		return
	}
	bestIdx := 0
	for i := range copies {
		copies[i].RecommendedKeep = false
		if copies[i].ProviderKind == domain.ProviderLocal && copies[bestIdx].ProviderKind != domain.ProviderLocal {
			bestIdx = i
		}
	}
	copies[bestIdx].RecommendedKeep = true
}

func generatePlanID() string {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return fmt.Sprintf("plan-%d", time.Now().UTC().UnixNano())
	}
	return fmt.Sprintf("plan-%s", hex.EncodeToString(buf[:]))
}
