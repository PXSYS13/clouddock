package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
)

// SaveNetGuardRule inserts or updates a NetGuard outbound allowlist rule.
func (s *Store) SaveNetGuardRule(ctx context.Context, r domain.NetGuardRule) error {
	return upsertNetGuardRuleExec(ctx, s.writeDB, r)
}

// ListNetGuardRules returns all NetGuard allowlist rules ordered by creation time.
func (s *Store) ListNetGuardRules(ctx context.Context) ([]domain.NetGuardRule, error) {
	const q = `
SELECT id, endpoint_id, host_pattern, ports_json, allow_lan_ip, enabled, reason, created_at
FROM netguard_rules
ORDER BY created_at ASC, id ASC`

	rows, err := s.readDB.QueryContext(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("list netguard rules: %w", err)
	}
	defer rows.Close()

	rules := make([]domain.NetGuardRule, 0)
	for rows.Next() {
		var (
			r          domain.NetGuardRule
			portsJSON  string
			allowLANIP int
			enabled    int
			createdNs  int64
		)
		if err := rows.Scan(
			&r.ID, &r.EndpointID, &r.HostPattern, &portsJSON,
			&allowLANIP, &enabled, &r.Reason, &createdNs,
		); err != nil {
			return nil, fmt.Errorf("scan netguard rule: %w", err)
		}
		r.Ports = []int{}
		if err := unmarshalJSON(portsJSON, &r.Ports); err != nil {
			return nil, fmt.Errorf("unmarshal netguard rule ports %s: %w", r.ID, err)
		}
		r.AllowLANIP = intToBool(allowLANIP)
		r.Enabled = intToBool(enabled)
		r.CreatedAt = unixNanoToTime(createdNs)
		rules = append(rules, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate netguard rules: %w", err)
	}
	return rules, nil
}

// DeleteNetGuardRule removes a NetGuard rule by ID.
func (s *Store) DeleteNetGuardRule(ctx context.Context, id string) error {
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM netguard_rules WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete netguard rule %s: %w", id, err)
	}
	return checkRowsAffected(res)
}

// ReplaceEndpointNetGuardRules atomically replaces all rules bound to endpointID.
func (s *Store) ReplaceEndpointNetGuardRules(ctx context.Context, endpointID string, rules []domain.NetGuardRule) error {
	if endpointID == "" {
		return fmt.Errorf("replace endpoint netguard rules: %w: empty endpoint_id", domain.ErrInvalidInput)
	}

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin replace endpoint netguard rules: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM netguard_rules WHERE endpoint_id = ?`, endpointID); err != nil {
		return fmt.Errorf("clear endpoint netguard rules %s: %w", endpointID, err)
	}
	for _, r := range rules {
		r.EndpointID = endpointID
		if err := upsertNetGuardRuleExec(ctx, tx, r); err != nil {
			return err
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit replace endpoint netguard rules %s: %w", endpointID, err)
	}
	return nil
}

// GetSetting retrieves an application setting value by key.
func (s *Store) GetSetting(ctx context.Context, key string) (string, error) {
	var val string
	err := s.readDB.QueryRowContext(ctx, `SELECT value FROM app_settings WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", domain.ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("get setting %q: %w", key, err)
	}
	return val, nil
}

// SetSetting inserts or updates an application setting key/value pair.
func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	if key == "" {
		return fmt.Errorf("set setting: %w: empty key", domain.ErrInvalidInput)
	}
	now := time.Now().UTC().UnixNano()
	_, err := s.writeDB.ExecContext(ctx, `
INSERT INTO app_settings (key, value, updated_at) VALUES (?, ?, ?)
ON CONFLICT(key) DO UPDATE SET
	value = excluded.value,
	updated_at = excluded.updated_at`,
		key, value, now,
	)
	if err != nil {
		return fmt.Errorf("set setting %q: %w", key, err)
	}
	return nil
}

// AppendAuditLog writes an immutable audit log record.
func (s *Store) AppendAuditLog(ctx context.Context, category, action, detailJSON string) error {
	if category == "" || action == "" {
		return fmt.Errorf("append audit log: %w: category and action required", domain.ErrInvalidInput)
	}
	if detailJSON == "" {
		detailJSON = "{}"
	}
	_, err := s.writeDB.ExecContext(ctx, `
INSERT INTO audit_log (category, action, detail_json, created_at)
VALUES (?, ?, ?, ?)`,
		category, action, detailJSON, time.Now().UTC().UnixNano(),
	)
	if err != nil {
		return fmt.Errorf("append audit log: %w", err)
	}
	return nil
}

func upsertNetGuardRuleExec(ctx context.Context, ex sqlExecer, r domain.NetGuardRule) error {
	if r.ID == "" || r.HostPattern == "" {
		return fmt.Errorf("save netguard rule: %w: id and host_pattern required", domain.ErrInvalidInput)
	}
	createdAt := r.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	ports := r.Ports
	if ports == nil {
		ports = []int{}
	}
	portsJSON, err := marshalJSON(ports)
	if err != nil {
		return fmt.Errorf("marshal netguard ports: %w", err)
	}

	const q = `
INSERT INTO netguard_rules (
	id, endpoint_id, host_pattern, ports_json, allow_lan_ip, enabled, reason, created_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	endpoint_id = excluded.endpoint_id,
	host_pattern = excluded.host_pattern,
	ports_json = excluded.ports_json,
	allow_lan_ip = excluded.allow_lan_ip,
	enabled = excluded.enabled,
	reason = excluded.reason`

	_, err = ex.ExecContext(ctx, q,
		r.ID, r.EndpointID, r.HostPattern, portsJSON,
		boolToInt(r.AllowLANIP), boolToInt(r.Enabled), r.Reason,
		timeToUnixNano(createdAt),
	)
	if err != nil {
		return fmt.Errorf("upsert netguard rule %s: %w", r.ID, err)
	}
	return nil
}
