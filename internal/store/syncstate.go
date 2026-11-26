package store

import (
	"context"
	"fmt"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
)

// UpsertSyncState inserts or updates a 3-way baseline sync snapshot entry.
func (s *Store) UpsertSyncState(ctx context.Context, entry domain.SyncStateEntry) error {
	if entry.PairKey == "" || entry.RelPath == "" {
		return fmt.Errorf("upsert sync_state: %w: pair_key and rel_path required", domain.ErrInvalidInput)
	}
	lastSynced := entry.LastSyncedAt
	if lastSynced.IsZero() {
		lastSynced = time.Now().UTC()
	}

	const q = `
INSERT INTO sync_state (
	pair_key, rel_path, is_dir,
	local_size, local_mod_time, local_sha256,
	remote_size, remote_mod_time, remote_etag, remote_native_id, remote_sha256, remote_md5,
	last_synced_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(pair_key, rel_path) DO UPDATE SET
	is_dir = excluded.is_dir,
	local_size = excluded.local_size,
	local_mod_time = excluded.local_mod_time,
	local_sha256 = excluded.local_sha256,
	remote_size = excluded.remote_size,
	remote_mod_time = excluded.remote_mod_time,
	remote_etag = excluded.remote_etag,
	remote_native_id = excluded.remote_native_id,
	remote_sha256 = excluded.remote_sha256,
	remote_md5 = excluded.remote_md5,
	last_synced_at = excluded.last_synced_at`

	_, err := s.writeDB.ExecContext(ctx, q,
		entry.PairKey, entry.RelPath, boolToInt(entry.IsDir),
		entry.LocalSize, timeToUnixNano(entry.LocalModTime), entry.LocalSHA256,
		entry.RemoteSize, timeToUnixNano(entry.RemoteModTime), entry.RemoteETag,
		entry.RemoteNativeID, entry.RemoteSHA256, entry.RemoteMD5,
		timeToUnixNano(lastSynced),
	)
	if err != nil {
		return fmt.Errorf("upsert sync_state %s/%s: %w", entry.PairKey, entry.RelPath, err)
	}
	return nil
}

// ListSyncState loads all baseline sync entries for pairKey keyed by relative path.
func (s *Store) ListSyncState(ctx context.Context, pairKey string) (map[string]domain.SyncStateEntry, error) {
	const q = `
SELECT pair_key, rel_path, is_dir,
       local_size, local_mod_time, local_sha256,
       remote_size, remote_mod_time, remote_etag, remote_native_id, remote_sha256, remote_md5,
       last_synced_at
FROM sync_state
WHERE pair_key = ?`

	rows, err := s.readDB.QueryContext(ctx, q, pairKey)
	if err != nil {
		return nil, fmt.Errorf("list sync_state %s: %w", pairKey, err)
	}
	defer rows.Close()

	state := make(map[string]domain.SyncStateEntry)
	for rows.Next() {
		var (
			e        domain.SyncStateEntry
			isDir    int
			localNs  int64
			remoteNs int64
			syncedNs int64
		)
		if err := rows.Scan(
			&e.PairKey, &e.RelPath, &isDir,
			&e.LocalSize, &localNs, &e.LocalSHA256,
			&e.RemoteSize, &remoteNs, &e.RemoteETag, &e.RemoteNativeID, &e.RemoteSHA256, &e.RemoteMD5,
			&syncedNs,
		); err != nil {
			return nil, fmt.Errorf("scan sync_state: %w", err)
		}
		e.IsDir = intToBool(isDir)
		e.LocalModTime = unixNanoToTime(localNs)
		e.RemoteModTime = unixNanoToTime(remoteNs)
		e.LastSyncedAt = unixNanoToTime(syncedNs)
		state[e.RelPath] = e
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate sync_state: %w", err)
	}
	return state, nil
}

// DeleteSyncState deletes a baseline sync state entry if present.
func (s *Store) DeleteSyncState(ctx context.Context, pairKey, relPath string) error {
	if _, err := s.writeDB.ExecContext(ctx,
		`DELETE FROM sync_state WHERE pair_key = ? AND rel_path = ?`,
		pairKey, relPath,
	); err != nil {
		return fmt.Errorf("delete sync_state %s/%s: %w", pairKey, relPath, err)
	}
	return nil
}
