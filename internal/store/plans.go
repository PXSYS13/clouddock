package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
)

// ActionPlanRecord persists a two-phase signed dry-run plan awaiting single-use confirmation.
type ActionPlanRecord struct {
	ID                 string
	Kind               string
	PlanHash           string
	PayloadJSON        string
	DeleteCount        int
	AllowZeroRemaining bool
	ExpiresAt          time.Time
	Consumed           bool
	CreatedAt          time.Time
}

// CreateActionPlan stores a newly generated action plan.
func (s *Store) CreateActionPlan(ctx context.Context, rec ActionPlanRecord) error {
	if rec.ID == "" || rec.PlanHash == "" {
		return fmt.Errorf("create action plan: %w: id and plan_hash required", domain.ErrInvalidInput)
	}
	createdAt := rec.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}

	const q = `
INSERT INTO action_plans (
	id, kind, plan_hash, payload_json, delete_count,
	allow_zero_remaining, expires_at, consumed, created_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`

	_, err := s.writeDB.ExecContext(ctx, q,
		rec.ID, rec.Kind, rec.PlanHash, rec.PayloadJSON, rec.DeleteCount,
		boolToInt(rec.AllowZeroRemaining), timeToUnixNano(rec.ExpiresAt),
		boolToInt(rec.Consumed), timeToUnixNano(createdAt),
	)
	if err != nil {
		return fmt.Errorf("create action plan %s: %w", rec.ID, err)
	}
	return nil
}

// GetActionPlan retrieves an action plan record by ID.
func (s *Store) GetActionPlan(ctx context.Context, id string) (ActionPlanRecord, error) {
	const q = `
SELECT id, kind, plan_hash, payload_json, delete_count,
       allow_zero_remaining, expires_at, consumed, created_at
FROM action_plans
WHERE id = ?`

	rec, err := scanActionPlan(s.readDB.QueryRowContext(ctx, q, id))
	if errors.Is(err, sql.ErrNoRows) {
		return ActionPlanRecord{}, domain.ErrNotFound
	}
	if err != nil {
		return ActionPlanRecord{}, fmt.Errorf("get action plan %s: %w", id, err)
	}
	return rec, nil
}

// ConsumeActionPlan atomically marks a matching, unconsumed, unexpired action plan
// as consumed. Returns domain.ErrConfirmTokenInvalid if no row matched.
func (s *Store) ConsumeActionPlan(ctx context.Context, id, expectedHash string, now time.Time) (ActionPlanRecord, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}

	const q = `
UPDATE action_plans
SET consumed = 1
WHERE id = ? AND plan_hash = ? AND consumed = 0 AND expires_at > ?
RETURNING id, kind, plan_hash, payload_json, delete_count,
          allow_zero_remaining, expires_at, consumed, created_at`

	rec, err := scanActionPlan(s.writeDB.QueryRowContext(ctx, q, id, expectedHash, timeToUnixNano(now)))
	if errors.Is(err, sql.ErrNoRows) {
		return ActionPlanRecord{}, domain.ErrConfirmTokenInvalid
	}
	if err != nil {
		return ActionPlanRecord{}, fmt.Errorf("consume action plan %s: %w", id, err)
	}
	return rec, nil
}

func scanActionPlan(s rowScanner) (ActionPlanRecord, error) {
	var (
		rec       ActionPlanRecord
		allowZero int
		expiresNs int64
		consumed  int
		createdNs int64
	)
	if err := s.Scan(
		&rec.ID, &rec.Kind, &rec.PlanHash, &rec.PayloadJSON, &rec.DeleteCount,
		&allowZero, &expiresNs, &consumed, &createdNs,
	); err != nil {
		return ActionPlanRecord{}, err
	}
	rec.AllowZeroRemaining = intToBool(allowZero)
	rec.ExpiresAt = unixNanoToTime(expiresNs)
	rec.Consumed = intToBool(consumed)
	rec.CreatedAt = unixNanoToTime(createdNs)
	return rec, nil
}
