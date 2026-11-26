package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
)

// SaveEndpoint inserts or updates an endpoint and its optional encrypted credentials.
func (s *Store) SaveEndpoint(ctx context.Context, ep domain.Endpoint, credsEnc []byte) error {
	if ep.ID == "" {
		return fmt.Errorf("save endpoint: %w: empty id", domain.ErrInvalidInput)
	}

	now := time.Now().UTC()
	createdAt := ep.CreatedAt
	if createdAt.IsZero() {
		createdAt = now
	}
	updatedAt := ep.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = now
	}

	cfg := ep.Config
	if cfg == nil {
		cfg = map[string]string{}
	}
	cfgJSON, err := marshalJSON(cfg)
	if err != nil {
		return fmt.Errorf("marshal endpoint config: %w", err)
	}

	hosts := ep.AllowedHosts
	if hosts == nil {
		hosts = []string{}
	}
	hostsJSON, err := marshalJSON(hosts)
	if err != nil {
		return fmt.Errorf("marshal endpoint allowed_hosts: %w", err)
	}

	var credsArg any
	preserveCreds := 0
	if len(credsEnc) > 0 {
		credsArg = credsEnc
	} else if ep.HasCredentials {
		preserveCreds = 1
	}

	const q = `
INSERT INTO endpoints (
	id, name, kind, config_json, allowed_hosts_json, creds_enc,
	quota_total_bytes, quota_used_bytes, quota_free_bytes, quota_trash_bytes, quota_updated_at,
	last_scan_gen, last_indexed_at, status, last_error, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	name = excluded.name,
	kind = excluded.kind,
	config_json = excluded.config_json,
	allowed_hosts_json = excluded.allowed_hosts_json,
	creds_enc = CASE
		WHEN excluded.creds_enc IS NOT NULL THEN excluded.creds_enc
		WHEN ? = 1 THEN endpoints.creds_enc
		ELSE NULL
	END,
	quota_total_bytes = CASE
		WHEN excluded.quota_updated_at > 0 OR excluded.quota_total_bytes != 0 OR excluded.quota_used_bytes != 0 OR excluded.quota_free_bytes != 0 OR excluded.quota_trash_bytes != 0
		THEN excluded.quota_total_bytes ELSE endpoints.quota_total_bytes
	END,
	quota_used_bytes = CASE
		WHEN excluded.quota_updated_at > 0 OR excluded.quota_total_bytes != 0 OR excluded.quota_used_bytes != 0 OR excluded.quota_free_bytes != 0 OR excluded.quota_trash_bytes != 0
		THEN excluded.quota_used_bytes ELSE endpoints.quota_used_bytes
	END,
	quota_free_bytes = CASE
		WHEN excluded.quota_updated_at > 0 OR excluded.quota_total_bytes != 0 OR excluded.quota_used_bytes != 0 OR excluded.quota_free_bytes != 0 OR excluded.quota_trash_bytes != 0
		THEN excluded.quota_free_bytes ELSE endpoints.quota_free_bytes
	END,
	quota_trash_bytes = CASE
		WHEN excluded.quota_updated_at > 0 OR excluded.quota_total_bytes != 0 OR excluded.quota_used_bytes != 0 OR excluded.quota_free_bytes != 0 OR excluded.quota_trash_bytes != 0
		THEN excluded.quota_trash_bytes ELSE endpoints.quota_trash_bytes
	END,
	quota_updated_at = CASE
		WHEN excluded.quota_updated_at > 0 OR excluded.quota_total_bytes != 0 OR excluded.quota_used_bytes != 0 OR excluded.quota_free_bytes != 0 OR excluded.quota_trash_bytes != 0
		THEN excluded.quota_updated_at ELSE endpoints.quota_updated_at
	END,
	last_scan_gen = MAX(endpoints.last_scan_gen, excluded.last_scan_gen),
	last_indexed_at = CASE
		WHEN excluded.last_indexed_at > 0 THEN excluded.last_indexed_at
		ELSE endpoints.last_indexed_at
	END,
	status = excluded.status,
	last_error = excluded.last_error,
	updated_at = excluded.updated_at`

	_, err = s.writeDB.ExecContext(ctx, q,
		ep.ID, ep.Name, string(ep.Kind), cfgJSON, hostsJSON, credsArg,
		ep.Quota.TotalBytes, ep.Quota.UsedBytes, ep.Quota.FreeBytes, ep.Quota.TrashBytes, timeToUnixNano(ep.Quota.UpdatedAt),
		ep.LastScanGen, timeToUnixNano(ep.LastIndexedAt), ep.Status, ep.LastError,
		timeToUnixNano(createdAt), timeToUnixNano(updatedAt),
		preserveCreds,
	)
	if err != nil {
		return fmt.Errorf("save endpoint %s: %w", ep.ID, err)
	}
	return nil
}

// GetEndpoint retrieves an endpoint and its encrypted credentials blob.
func (s *Store) GetEndpoint(ctx context.Context, id string) (domain.Endpoint, []byte, error) {
	const q = `
SELECT id, name, kind, config_json, allowed_hosts_json, creds_enc,
       quota_total_bytes, quota_used_bytes, quota_free_bytes, quota_trash_bytes, quota_updated_at,
       last_scan_gen, last_indexed_at, status, last_error, created_at, updated_at
FROM endpoints
WHERE id = ?`

	var (
		ep             domain.Endpoint
		kind           string
		cfgJSON        string
		hostsJSON      string
		credsEnc       []byte
		quotaUpdatedAt int64
		lastIndexedAt  int64
		createdAt      int64
		updatedAt      int64
	)

	err := s.readDB.QueryRowContext(ctx, q, id).Scan(
		&ep.ID, &ep.Name, &kind, &cfgJSON, &hostsJSON, &credsEnc,
		&ep.Quota.TotalBytes, &ep.Quota.UsedBytes, &ep.Quota.FreeBytes, &ep.Quota.TrashBytes, &quotaUpdatedAt,
		&ep.LastScanGen, &lastIndexedAt, &ep.Status, &ep.LastError, &createdAt, &updatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Endpoint{}, nil, domain.ErrNotFound
	}
	if err != nil {
		return domain.Endpoint{}, nil, fmt.Errorf("get endpoint %s: %w", id, err)
	}

	if err := hydrateEndpoint(&ep, kind, cfgJSON, hostsJSON, len(credsEnc) > 0, quotaUpdatedAt, lastIndexedAt, createdAt, updatedAt); err != nil {
		return domain.Endpoint{}, nil, fmt.Errorf("decode endpoint %s: %w", id, err)
	}
	return ep, credsEnc, nil
}

// ListEndpoints returns all endpoints without loading encrypted credential blobs.
func (s *Store) ListEndpoints(ctx context.Context) ([]domain.Endpoint, error) {
	const q = `
SELECT id, name, kind, config_json, allowed_hosts_json,
       CASE WHEN creds_enc IS NOT NULL AND length(creds_enc) > 0 THEN 1 ELSE 0 END,
       quota_total_bytes, quota_used_bytes, quota_free_bytes, quota_trash_bytes, quota_updated_at,
       last_scan_gen, last_indexed_at, status, last_error, created_at, updated_at
FROM endpoints
ORDER BY created_at ASC, id ASC`

	rows, err := s.readDB.QueryContext(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("list endpoints: %w", err)
	}
	defer rows.Close()

	endpoints := make([]domain.Endpoint, 0)
	for rows.Next() {
		var (
			ep             domain.Endpoint
			kind           string
			cfgJSON        string
			hostsJSON      string
			hasCreds       int
			quotaUpdatedAt int64
			lastIndexedAt  int64
			createdAt      int64
			updatedAt      int64
		)
		if err := rows.Scan(
			&ep.ID, &ep.Name, &kind, &cfgJSON, &hostsJSON, &hasCreds,
			&ep.Quota.TotalBytes, &ep.Quota.UsedBytes, &ep.Quota.FreeBytes, &ep.Quota.TrashBytes, &quotaUpdatedAt,
			&ep.LastScanGen, &lastIndexedAt, &ep.Status, &ep.LastError, &createdAt, &updatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan endpoint: %w", err)
		}
		if err := hydrateEndpoint(&ep, kind, cfgJSON, hostsJSON, intToBool(hasCreds), quotaUpdatedAt, lastIndexedAt, createdAt, updatedAt); err != nil {
			return nil, fmt.Errorf("decode endpoint %s: %w", ep.ID, err)
		}
		endpoints = append(endpoints, ep)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate endpoints: %w", err)
	}
	return endpoints, nil
}

// DeleteEndpoint removes an endpoint along with its endpoint-scoped NetGuard rules.
func (s *Store) DeleteEndpoint(ctx context.Context, id string) error {
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete endpoint: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `DELETE FROM endpoints WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete endpoint %s: %w", id, err)
	}
	if err := checkRowsAffected(res); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM netguard_rules WHERE endpoint_id = ?`, id); err != nil {
		return fmt.Errorf("delete endpoint netguard rules %s: %w", id, err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete endpoint %s: %w", id, err)
	}
	return nil
}

// UpdateEndpointStatus updates endpoint health/error state and optionally quota metrics.
func (s *Store) UpdateEndpointStatus(ctx context.Context, id, status, lastErr string, quota *domain.Quota) error {
	now := time.Now().UTC()
	var (
		res sql.Result
		err error
	)
	if quota != nil {
		qUpdated := quota.UpdatedAt
		if qUpdated.IsZero() {
			qUpdated = now
		}
		res, err = s.writeDB.ExecContext(ctx, `
UPDATE endpoints
SET status = ?, last_error = ?,
    quota_total_bytes = ?, quota_used_bytes = ?, quota_free_bytes = ?, quota_trash_bytes = ?, quota_updated_at = ?,
    updated_at = ?
WHERE id = ?`,
			status, lastErr,
			quota.TotalBytes, quota.UsedBytes, quota.FreeBytes, quota.TrashBytes, timeToUnixNano(qUpdated),
			timeToUnixNano(now), id,
		)
	} else {
		res, err = s.writeDB.ExecContext(ctx, `
UPDATE endpoints
SET status = ?, last_error = ?, updated_at = ?
WHERE id = ?`,
			status, lastErr, timeToUnixNano(now), id,
		)
	}
	if err != nil {
		return fmt.Errorf("update endpoint status %s: %w", id, err)
	}
	return checkRowsAffected(res)
}

// IncrementScanGen atomically increments last_scan_gen and updates last_indexed_at.
func (s *Store) IncrementScanGen(ctx context.Context, endpointID string) (int64, error) {
	now := time.Now().UTC().UnixNano()
	var gen int64
	err := s.writeDB.QueryRowContext(ctx, `
UPDATE endpoints
SET last_scan_gen = last_scan_gen + 1,
    last_indexed_at = ?,
    updated_at = ?
WHERE id = ?
RETURNING last_scan_gen`,
		now, now, endpointID,
	).Scan(&gen)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, domain.ErrNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("increment scan gen %s: %w", endpointID, err)
	}
	return gen, nil
}

func hydrateEndpoint(
	ep *domain.Endpoint,
	kind, cfgJSON, hostsJSON string,
	hasCreds bool,
	quotaUpdatedAt, lastIndexedAt, createdAt, updatedAt int64,
) error {
	ep.Kind = domain.ProviderKind(kind)
	ep.HasCredentials = hasCreds
	ep.Config = map[string]string{}
	if err := unmarshalJSON(cfgJSON, &ep.Config); err != nil {
		return fmt.Errorf("unmarshal config: %w", err)
	}
	ep.AllowedHosts = []string{}
	if err := unmarshalJSON(hostsJSON, &ep.AllowedHosts); err != nil {
		return fmt.Errorf("unmarshal allowed_hosts: %w", err)
	}
	ep.Quota.UpdatedAt = unixNanoToTime(quotaUpdatedAt)
	ep.LastIndexedAt = unixNanoToTime(lastIndexedAt)
	ep.CreatedAt = unixNanoToTime(createdAt)
	ep.UpdatedAt = unixNanoToTime(updatedAt)
	return nil
}
