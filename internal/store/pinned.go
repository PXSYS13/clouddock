package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
)

// SavePinnedFolder upserts a pinned folder and, when pf.Targets is non-nil,
// replaces its target mappings atomically within a single transaction.
func (s *Store) SavePinnedFolder(ctx context.Context, pf domain.PinnedFolder) error {
	if pf.ID == "" {
		return fmt.Errorf("save pinned folder: %w: empty id", domain.ErrInvalidInput)
	}

	now := time.Now().UTC()
	createdAt := pf.CreatedAt
	if createdAt.IsZero() {
		createdAt = now
	}
	updatedAt := pf.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = now
	}

	rules := pf.IgnoreRules
	if rules == nil {
		rules = []string{}
	}
	rulesJSON, err := marshalJSON(rules)
	if err != nil {
		return fmt.Errorf("marshal ignore_rules: %w", err)
	}

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin save pinned folder: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	const upsertFolder = `
INSERT INTO pinned_folders (
	id, label, local_path, drive_root, ignore_rules_json,
	watch_fs, schedule_cron, enabled, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	label = excluded.label,
	local_path = excluded.local_path,
	drive_root = excluded.drive_root,
	ignore_rules_json = excluded.ignore_rules_json,
	watch_fs = excluded.watch_fs,
	schedule_cron = excluded.schedule_cron,
	enabled = excluded.enabled,
	updated_at = excluded.updated_at`

	if _, err := tx.ExecContext(ctx, upsertFolder,
		pf.ID, pf.Label, pf.LocalPath, pf.DriveRoot, rulesJSON,
		boolToInt(pf.WatchFS), pf.ScheduleCron, boolToInt(pf.Enabled),
		timeToUnixNano(createdAt), timeToUnixNano(updatedAt),
	); err != nil {
		return fmt.Errorf("upsert pinned folder %s: %w", pf.ID, err)
	}

	if pf.Targets != nil {
		if _, err := tx.ExecContext(ctx, `DELETE FROM pinned_folder_targets WHERE pinned_folder_id = ?`, pf.ID); err != nil {
			return fmt.Errorf("clear targets for pinned folder %s: %w", pf.ID, err)
		}
		for _, t := range pf.Targets {
			t.PinnedFolderID = pf.ID
			if err := upsertFolderTargetExec(ctx, tx, t); err != nil {
				return err
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit pinned folder %s: %w", pf.ID, err)
	}
	return nil
}

// GetPinnedFolder retrieves a pinned folder along with hydrated target mappings.
func (s *Store) GetPinnedFolder(ctx context.Context, id string) (domain.PinnedFolder, error) {
	const q = `
SELECT id, label, local_path, drive_root, ignore_rules_json,
       watch_fs, schedule_cron, enabled, created_at, updated_at
FROM pinned_folders
WHERE id = ?`

	var (
		pf        domain.PinnedFolder
		rulesJSON string
		watchFS   int
		enabled   int
		createdAt int64
		updatedAt int64
	)

	err := s.readDB.QueryRowContext(ctx, q, id).Scan(
		&pf.ID, &pf.Label, &pf.LocalPath, &pf.DriveRoot, &rulesJSON,
		&watchFS, &pf.ScheduleCron, &enabled, &createdAt, &updatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.PinnedFolder{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.PinnedFolder{}, fmt.Errorf("get pinned folder %s: %w", id, err)
	}

	if err := hydratePinnedFolder(&pf, rulesJSON, watchFS, enabled, createdAt, updatedAt); err != nil {
		return domain.PinnedFolder{}, fmt.Errorf("decode pinned folder %s: %w", id, err)
	}

	targets, err := s.listTargetsForFolder(ctx, pf.ID)
	if err != nil {
		return domain.PinnedFolder{}, err
	}
	pf.Targets = targets
	return pf, nil
}

// ListPinnedFolders returns all pinned folders with targets hydrated including endpoint names.
func (s *Store) ListPinnedFolders(ctx context.Context) ([]domain.PinnedFolder, error) {
	const q = `
SELECT id, label, local_path, drive_root, ignore_rules_json,
       watch_fs, schedule_cron, enabled, created_at, updated_at
FROM pinned_folders
ORDER BY created_at ASC, id ASC`

	rows, err := s.readDB.QueryContext(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("list pinned folders: %w", err)
	}
	defer rows.Close()

	folders := make([]domain.PinnedFolder, 0)
	byID := make(map[string]int)
	for rows.Next() {
		var (
			pf        domain.PinnedFolder
			rulesJSON string
			watchFS   int
			enabled   int
			createdAt int64
			updatedAt int64
		)
		if err := rows.Scan(
			&pf.ID, &pf.Label, &pf.LocalPath, &pf.DriveRoot, &rulesJSON,
			&watchFS, &pf.ScheduleCron, &enabled, &createdAt, &updatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan pinned folder: %w", err)
		}
		if err := hydratePinnedFolder(&pf, rulesJSON, watchFS, enabled, createdAt, updatedAt); err != nil {
			return nil, fmt.Errorf("decode pinned folder %s: %w", pf.ID, err)
		}
		byID[pf.ID] = len(folders)
		folders = append(folders, pf)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate pinned folders: %w", err)
	}

	if len(folders) == 0 {
		return folders, nil
	}

	const tq = `
SELECT t.id, t.pinned_folder_id, t.endpoint_id, COALESCE(e.name, ''),
       t.remote_prefix, t.sync_mode, t.conflict_policy, t.delete_to_trash, t.enabled
FROM pinned_folder_targets t
LEFT JOIN endpoints e ON e.id = t.endpoint_id
ORDER BY t.pinned_folder_id ASC, t.id ASC`

	tRows, err := s.readDB.QueryContext(ctx, tq)
	if err != nil {
		return nil, fmt.Errorf("list folder targets: %w", err)
	}
	defer tRows.Close()

	for tRows.Next() {
		t, err := scanFolderTarget(tRows)
		if err != nil {
			return nil, fmt.Errorf("scan folder target: %w", err)
		}
		if idx, ok := byID[t.PinnedFolderID]; ok {
			folders[idx].Targets = append(folders[idx].Targets, t)
		}
	}
	if err := tRows.Err(); err != nil {
		return nil, fmt.Errorf("iterate folder targets: %w", err)
	}

	return folders, nil
}

// DeletePinnedFolder deletes a pinned folder and cascades to its targets.
func (s *Store) DeletePinnedFolder(ctx context.Context, id string) error {
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM pinned_folders WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete pinned folder %s: %w", id, err)
	}
	return checkRowsAffected(res)
}

// SaveFolderTarget inserts or updates a single target mapping for a pinned folder.
func (s *Store) SaveFolderTarget(ctx context.Context, t domain.FolderTarget) error {
	return upsertFolderTargetExec(ctx, s.writeDB, t)
}

// DeleteFolderTarget deletes a single folder target mapping by ID.
func (s *Store) DeleteFolderTarget(ctx context.Context, targetID string) error {
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM pinned_folder_targets WHERE id = ?`, targetID)
	if err != nil {
		return fmt.Errorf("delete folder target %s: %w", targetID, err)
	}
	return checkRowsAffected(res)
}

type sqlExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func upsertFolderTargetExec(ctx context.Context, ex sqlExecer, t domain.FolderTarget) error {
	if t.ID == "" || t.PinnedFolderID == "" || t.EndpointID == "" {
		return fmt.Errorf("save folder target: %w: id, pinned_folder_id, and endpoint_id are required", domain.ErrInvalidInput)
	}
	const q = `
INSERT INTO pinned_folder_targets (
	id, pinned_folder_id, endpoint_id, remote_prefix,
	sync_mode, conflict_policy, delete_to_trash, enabled
) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	pinned_folder_id = excluded.pinned_folder_id,
	endpoint_id = excluded.endpoint_id,
	remote_prefix = excluded.remote_prefix,
	sync_mode = excluded.sync_mode,
	conflict_policy = excluded.conflict_policy,
	delete_to_trash = excluded.delete_to_trash,
	enabled = excluded.enabled`

	_, err := ex.ExecContext(ctx, q,
		t.ID, t.PinnedFolderID, t.EndpointID, t.RemotePrefix,
		string(t.SyncMode), string(t.ConflictPolicy),
		boolToInt(t.DeleteToTrash), boolToInt(t.Enabled),
	)
	if err != nil {
		return fmt.Errorf("upsert folder target %s: %w", t.ID, err)
	}
	return nil
}

func (s *Store) listTargetsForFolder(ctx context.Context, folderID string) ([]domain.FolderTarget, error) {
	const q = `
SELECT t.id, t.pinned_folder_id, t.endpoint_id, COALESCE(e.name, ''),
       t.remote_prefix, t.sync_mode, t.conflict_policy, t.delete_to_trash, t.enabled
FROM pinned_folder_targets t
LEFT JOIN endpoints e ON e.id = t.endpoint_id
WHERE t.pinned_folder_id = ?
ORDER BY t.id ASC`

	rows, err := s.readDB.QueryContext(ctx, q, folderID)
	if err != nil {
		return nil, fmt.Errorf("list targets for folder %s: %w", folderID, err)
	}
	defer rows.Close()

	targets := make([]domain.FolderTarget, 0)
	for rows.Next() {
		t, err := scanFolderTarget(rows)
		if err != nil {
			return nil, fmt.Errorf("scan folder target: %w", err)
		}
		targets = append(targets, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate folder targets: %w", err)
	}
	return targets, nil
}

func scanFolderTarget(rows *sql.Rows) (domain.FolderTarget, error) {
	var (
		t              domain.FolderTarget
		syncMode       string
		conflictPolicy string
		deleteToTrash  int
		enabled        int
	)
	if err := rows.Scan(
		&t.ID, &t.PinnedFolderID, &t.EndpointID, &t.EndpointName,
		&t.RemotePrefix, &syncMode, &conflictPolicy, &deleteToTrash, &enabled,
	); err != nil {
		return domain.FolderTarget{}, err
	}
	t.SyncMode = domain.SyncMode(syncMode)
	t.ConflictPolicy = domain.ConflictPolicy(conflictPolicy)
	t.DeleteToTrash = intToBool(deleteToTrash)
	t.Enabled = intToBool(enabled)
	return t, nil
}

func hydratePinnedFolder(pf *domain.PinnedFolder, rulesJSON string, watchFS, enabled int, createdAt, updatedAt int64) error {
	pf.IgnoreRules = []string{}
	if err := unmarshalJSON(rulesJSON, &pf.IgnoreRules); err != nil {
		return fmt.Errorf("unmarshal ignore_rules: %w", err)
	}
	pf.Targets = []domain.FolderTarget{}
	pf.WatchFS = intToBool(watchFS)
	pf.Enabled = intToBool(enabled)
	pf.CreatedAt = unixNanoToTime(createdAt)
	pf.UpdatedAt = unixNanoToTime(updatedAt)
	return nil
}
