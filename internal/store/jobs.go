package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
)

// SaveJob inserts or updates a sync job definition.
func (s *Store) SaveJob(ctx context.Context, job domain.SyncJob) error {
	if job.ID == "" {
		return fmt.Errorf("save job: %w: empty id", domain.ErrInvalidInput)
	}

	now := time.Now().UTC()
	createdAt := job.CreatedAt
	if createdAt.IsZero() {
		createdAt = now
	}
	updatedAt := job.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = now
	}

	targets := job.Targets
	if targets == nil {
		targets = []domain.EndpointRef{}
	}
	targetsJSON, err := marshalJSON(targets)
	if err != nil {
		return fmt.Errorf("marshal job targets: %w", err)
	}

	rules := job.IgnoreRules
	if rules == nil {
		rules = []string{}
	}
	rulesJSON, err := marshalJSON(rules)
	if err != nil {
		return fmt.Errorf("marshal job ignore_rules: %w", err)
	}

	const q = `
INSERT INTO sync_jobs (
	id, name, type, pinned_folder_id, source_endpoint_id, source_prefix,
	targets_json, sync_mode, conflict_policy, ignore_rules_json,
	verify_sha256, preserve_deletes, schedule_cron, bandwidth_limit_kbps,
	concurrency, enabled, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	name = excluded.name,
	type = excluded.type,
	pinned_folder_id = excluded.pinned_folder_id,
	source_endpoint_id = excluded.source_endpoint_id,
	source_prefix = excluded.source_prefix,
	targets_json = excluded.targets_json,
	sync_mode = excluded.sync_mode,
	conflict_policy = excluded.conflict_policy,
	ignore_rules_json = excluded.ignore_rules_json,
	verify_sha256 = excluded.verify_sha256,
	preserve_deletes = excluded.preserve_deletes,
	schedule_cron = excluded.schedule_cron,
	bandwidth_limit_kbps = excluded.bandwidth_limit_kbps,
	concurrency = excluded.concurrency,
	enabled = excluded.enabled,
	updated_at = excluded.updated_at`

	_, err = s.writeDB.ExecContext(ctx, q,
		job.ID, job.Name, string(job.Type), job.PinnedFolderID, job.Source.EndpointID, job.Source.Prefix,
		targetsJSON, string(job.SyncMode), string(job.ConflictPolicy), rulesJSON,
		boolToInt(job.VerifySHA256), boolToInt(job.PreserveDeletes), job.ScheduleCron, job.BandwidthLimitKBps,
		job.Concurrency, boolToInt(job.Enabled), timeToUnixNano(createdAt), timeToUnixNano(updatedAt),
	)
	if err != nil {
		return fmt.Errorf("save job %s: %w", job.ID, err)
	}
	return nil
}

// GetJob retrieves a sync job by ID.
func (s *Store) GetJob(ctx context.Context, id string) (domain.SyncJob, error) {
	row := s.readDB.QueryRowContext(ctx, jobSelect+` WHERE id = ?`, id)
	job, err := scanJob(row)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.SyncJob{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.SyncJob{}, fmt.Errorf("get job %s: %w", id, err)
	}
	return job, nil
}

// ListJobs returns all sync jobs ordered by creation time.
func (s *Store) ListJobs(ctx context.Context) ([]domain.SyncJob, error) {
	rows, err := s.readDB.QueryContext(ctx, jobSelect+` ORDER BY created_at ASC, id ASC`)
	if err != nil {
		return nil, fmt.Errorf("list jobs: %w", err)
	}
	defer rows.Close()

	jobs := make([]domain.SyncJob, 0)
	for rows.Next() {
		job, err := scanJob(rows)
		if err != nil {
			return nil, fmt.Errorf("scan job: %w", err)
		}
		jobs = append(jobs, job)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate jobs: %w", err)
	}
	return jobs, nil
}

// DeleteJob removes a sync job by ID.
func (s *Store) DeleteJob(ctx context.Context, id string) error {
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM sync_jobs WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete job %s: %w", id, err)
	}
	return checkRowsAffected(res)
}

// CreateRun inserts a new job execution run record.
func (s *Store) CreateRun(ctx context.Context, run domain.JobRun) error {
	if run.ID == "" {
		return fmt.Errorf("create run: %w: empty id", domain.ErrInvalidInput)
	}
	startedAt := run.StartedAt
	if startedAt.IsZero() {
		startedAt = time.Now().UTC()
	}
	summaryJSON := run.SummaryJSON
	if summaryJSON == "" {
		summaryJSON = "{}"
	}

	const q = `
INSERT INTO job_runs (
	id, job_id, task_type, status, trigger_source, dry_run,
	files_done, files_total, bytes_done, bytes_total, errors_count,
	summary_json, error_message, started_at, finished_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	_, err := s.writeDB.ExecContext(ctx, q,
		run.ID, run.JobID, run.TaskType, run.Status, run.TriggerSource, boolToInt(run.DryRun),
		run.FilesDone, run.FilesTotal, run.BytesDone, run.BytesTotal, run.ErrorsCount,
		summaryJSON, run.ErrorMessage, timeToUnixNano(startedAt), timeToUnixNano(run.FinishedAt),
	)
	if err != nil {
		return fmt.Errorf("create run %s: %w", run.ID, err)
	}
	return nil
}

// UpdateRun updates progress, status, summary, and finish time for an existing run.
func (s *Store) UpdateRun(ctx context.Context, run domain.JobRun) error {
	summaryJSON := run.SummaryJSON
	if summaryJSON == "" {
		summaryJSON = "{}"
	}
	const q = `
UPDATE job_runs
SET status = ?, files_done = ?, files_total = ?,
    bytes_done = ?, bytes_total = ?, errors_count = ?,
    summary_json = ?, error_message = ?, finished_at = ?
WHERE id = ?`

	res, err := s.writeDB.ExecContext(ctx, q,
		run.Status, run.FilesDone, run.FilesTotal,
		run.BytesDone, run.BytesTotal, run.ErrorsCount,
		summaryJSON, run.ErrorMessage, timeToUnixNano(run.FinishedAt),
		run.ID,
	)
	if err != nil {
		return fmt.Errorf("update run %s: %w", run.ID, err)
	}
	return checkRowsAffected(res)
}

// GetRun retrieves a single job run by ID.
func (s *Store) GetRun(ctx context.Context, id string) (domain.JobRun, error) {
	row := s.readDB.QueryRowContext(ctx, jobRunSelect+` WHERE id = ?`, id)
	run, err := scanJobRun(row)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.JobRun{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.JobRun{}, fmt.Errorf("get run %s: %w", id, err)
	}
	return run, nil
}

// ListRuns returns runs ordered newest-first, optionally filtered by jobID and capped by limit.
func (s *Store) ListRuns(ctx context.Context, jobID string, limit int) ([]domain.JobRun, error) {
	q := jobRunSelect
	args := make([]any, 0, 2)
	if jobID != "" {
		q += ` WHERE job_id = ?`
		args = append(args, jobID)
	}
	q += ` ORDER BY started_at DESC, id DESC`
	if limit > 0 {
		q += ` LIMIT ?`
		args = append(args, limit)
	}

	rows, err := s.readDB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list runs: %w", err)
	}
	defer rows.Close()

	runs := make([]domain.JobRun, 0)
	for rows.Next() {
		run, err := scanJobRun(rows)
		if err != nil {
			return nil, fmt.Errorf("scan run: %w", err)
		}
		runs = append(runs, run)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate runs: %w", err)
	}
	return runs, nil
}

// AddRunItem appends a per-file transfer/action log entry for a job run.
func (s *Store) AddRunItem(ctx context.Context, item domain.JobRunItem) error {
	if item.RunID == "" {
		return fmt.Errorf("add run item: %w: empty run_id", domain.ErrInvalidInput)
	}
	createdAt := item.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}

	const q = `
INSERT INTO job_run_items (
	run_id, rel_path, action, target_endpoint_id, status,
	bytes, sha256, error_text, created_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`

	_, err := s.writeDB.ExecContext(ctx, q,
		item.RunID, item.RelPath, item.Action, item.TargetEndpointID, item.Status,
		item.Bytes, item.SHA256, item.ErrorText, timeToUnixNano(createdAt),
	)
	if err != nil {
		return fmt.Errorf("add run item for %s: %w", item.RunID, err)
	}
	return nil
}

// ListRunItems retrieves run items for runID, optionally filtered by status.
func (s *Store) ListRunItems(ctx context.Context, runID, statusFilter string) ([]domain.JobRunItem, error) {
	q := `
SELECT id, run_id, rel_path, action, target_endpoint_id, status,
       bytes, sha256, error_text, created_at
FROM job_run_items
WHERE run_id = ?`
	args := []any{runID}
	if statusFilter != "" {
		q += ` AND status = ?`
		args = append(args, statusFilter)
	}
	q += ` ORDER BY id ASC`

	rows, err := s.readDB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list run items %s: %w", runID, err)
	}
	defer rows.Close()

	items := make([]domain.JobRunItem, 0)
	for rows.Next() {
		var (
			it        domain.JobRunItem
			createdNs int64
		)
		if err := rows.Scan(
			&it.ID, &it.RunID, &it.RelPath, &it.Action, &it.TargetEndpointID, &it.Status,
			&it.Bytes, &it.SHA256, &it.ErrorText, &createdNs,
		); err != nil {
			return nil, fmt.Errorf("scan run item: %w", err)
		}
		it.CreatedAt = unixNanoToTime(createdNs)
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate run items: %w", err)
	}
	return items, nil
}

const jobSelect = `
SELECT id, name, type, pinned_folder_id, source_endpoint_id, source_prefix,
       targets_json, sync_mode, conflict_policy, ignore_rules_json,
       verify_sha256, preserve_deletes, schedule_cron, bandwidth_limit_kbps,
       concurrency, enabled, created_at, updated_at
FROM sync_jobs`

func scanJob(s rowScanner) (domain.SyncJob, error) {
	var (
		job             domain.SyncJob
		jobType         string
		targetsJSON     string
		syncMode        string
		conflictPolicy  string
		rulesJSON       string
		verifySHA256    int
		preserveDeletes int
		enabled         int
		createdNs       int64
		updatedNs       int64
	)
	if err := s.Scan(
		&job.ID, &job.Name, &jobType, &job.PinnedFolderID, &job.Source.EndpointID, &job.Source.Prefix,
		&targetsJSON, &syncMode, &conflictPolicy, &rulesJSON,
		&verifySHA256, &preserveDeletes, &job.ScheduleCron, &job.BandwidthLimitKBps,
		&job.Concurrency, &enabled, &createdNs, &updatedNs,
	); err != nil {
		return domain.SyncJob{}, err
	}
	job.Type = domain.JobType(jobType)
	job.SyncMode = domain.SyncMode(syncMode)
	job.ConflictPolicy = domain.ConflictPolicy(conflictPolicy)
	job.Targets = []domain.EndpointRef{}
	if err := unmarshalJSON(targetsJSON, &job.Targets); err != nil {
		return domain.SyncJob{}, fmt.Errorf("unmarshal job targets: %w", err)
	}
	job.IgnoreRules = []string{}
	if err := unmarshalJSON(rulesJSON, &job.IgnoreRules); err != nil {
		return domain.SyncJob{}, fmt.Errorf("unmarshal job ignore_rules: %w", err)
	}
	job.VerifySHA256 = intToBool(verifySHA256)
	job.PreserveDeletes = intToBool(preserveDeletes)
	job.Enabled = intToBool(enabled)
	job.CreatedAt = unixNanoToTime(createdNs)
	job.UpdatedAt = unixNanoToTime(updatedNs)
	return job, nil
}

const jobRunSelect = `
SELECT id, job_id, task_type, status, trigger_source, dry_run,
       files_done, files_total, bytes_done, bytes_total, errors_count,
       summary_json, error_message, started_at, finished_at
FROM job_runs`

func scanJobRun(s rowScanner) (domain.JobRun, error) {
	var (
		run        domain.JobRun
		dryRun     int
		startedNs  int64
		finishedNs int64
	)
	if err := s.Scan(
		&run.ID, &run.JobID, &run.TaskType, &run.Status, &run.TriggerSource, &dryRun,
		&run.FilesDone, &run.FilesTotal, &run.BytesDone, &run.BytesTotal, &run.ErrorsCount,
		&run.SummaryJSON, &run.ErrorMessage, &startedNs, &finishedNs,
	); err != nil {
		return domain.JobRun{}, err
	}
	run.DryRun = intToBool(dryRun)
	run.StartedAt = unixNanoToTime(startedNs)
	run.FinishedAt = unixNanoToTime(finishedNs)
	return run, nil
}
