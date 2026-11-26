CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS endpoints (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    config_json TEXT NOT NULL DEFAULT '{}',
    allowed_hosts_json TEXT NOT NULL DEFAULT '[]',
    creds_enc BLOB,
    quota_total_bytes INTEGER NOT NULL DEFAULT -1,
    quota_used_bytes INTEGER NOT NULL DEFAULT 0,
    quota_free_bytes INTEGER NOT NULL DEFAULT 0,
    quota_trash_bytes INTEGER NOT NULL DEFAULT 0,
    quota_updated_at INTEGER NOT NULL DEFAULT 0,
    last_scan_gen INTEGER NOT NULL DEFAULT 0,
    last_indexed_at INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT '',
    last_error TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS pinned_folders (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    local_path TEXT NOT NULL,
    drive_root TEXT NOT NULL DEFAULT '',
    ignore_rules_json TEXT NOT NULL DEFAULT '[]',
    watch_fs INTEGER NOT NULL DEFAULT 0,
    schedule_cron TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS pinned_folder_targets (
    id TEXT PRIMARY KEY,
    pinned_folder_id TEXT NOT NULL REFERENCES pinned_folders(id) ON DELETE CASCADE,
    endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    remote_prefix TEXT NOT NULL DEFAULT '',
    sync_mode TEXT NOT NULL,
    conflict_policy TEXT NOT NULL,
    delete_to_trash INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_pft_pinned ON pinned_folder_targets(pinned_folder_id);
CREATE INDEX IF NOT EXISTS idx_pft_endpoint ON pinned_folder_targets(endpoint_id);

CREATE TABLE IF NOT EXISTS file_index (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    parent_path TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    name_lower TEXT NOT NULL,
    is_dir INTEGER NOT NULL DEFAULT 0,
    size INTEGER NOT NULL DEFAULT 0,
    mod_time INTEGER NOT NULL DEFAULT 0,
    etag TEXT NOT NULL DEFAULT '',
    native_id TEXT NOT NULL DEFAULT '',
    sha256 TEXT NOT NULL DEFAULT '',
    md5 TEXT NOT NULL DEFAULT '',
    native_hash_algo TEXT NOT NULL DEFAULT '',
    native_hash TEXT NOT NULL DEFAULT '',
    hash_mod_time INTEGER NOT NULL DEFAULT 0,
    hash_etag TEXT NOT NULL DEFAULT '',
    scan_gen INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL,
    UNIQUE(endpoint_id, path)
);

CREATE INDEX IF NOT EXISTS idx_fi_parent ON file_index(endpoint_id, parent_path);
CREATE INDEX IF NOT EXISTS idx_fi_size ON file_index(size, endpoint_id) WHERE is_dir = 0 AND size > 0;
CREATE INDEX IF NOT EXISTS idx_fi_sha256 ON file_index(sha256) WHERE is_dir = 0 AND sha256 != '';
CREATE INDEX IF NOT EXISTS idx_fi_md5 ON file_index(md5) WHERE is_dir = 0 AND md5 != '';
CREATE INDEX IF NOT EXISTS idx_fi_name_size ON file_index(name_lower, size) WHERE is_dir = 0 AND size > 0;
CREATE INDEX IF NOT EXISTS idx_fi_scangen ON file_index(endpoint_id, scan_gen);

CREATE TABLE IF NOT EXISTS sync_jobs (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    type TEXT NOT NULL,
    pinned_folder_id TEXT NOT NULL DEFAULT '',
    source_endpoint_id TEXT NOT NULL DEFAULT '',
    source_prefix TEXT NOT NULL DEFAULT '',
    targets_json TEXT NOT NULL DEFAULT '[]',
    sync_mode TEXT NOT NULL DEFAULT '',
    conflict_policy TEXT NOT NULL DEFAULT '',
    ignore_rules_json TEXT NOT NULL DEFAULT '[]',
    verify_sha256 INTEGER NOT NULL DEFAULT 1,
    preserve_deletes INTEGER NOT NULL DEFAULT 0,
    schedule_cron TEXT NOT NULL DEFAULT '',
    bandwidth_limit_kbps INTEGER NOT NULL DEFAULT 0,
    concurrency INTEGER NOT NULL DEFAULT 4,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS job_runs (
    id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL DEFAULT '',
    task_type TEXT NOT NULL,
    status TEXT NOT NULL,
    trigger_source TEXT NOT NULL DEFAULT '',
    dry_run INTEGER NOT NULL DEFAULT 0,
    files_done INTEGER NOT NULL DEFAULT 0,
    files_total INTEGER NOT NULL DEFAULT 0,
    bytes_done INTEGER NOT NULL DEFAULT 0,
    bytes_total INTEGER NOT NULL DEFAULT 0,
    errors_count INTEGER NOT NULL DEFAULT 0,
    summary_json TEXT NOT NULL DEFAULT '{}',
    error_message TEXT NOT NULL DEFAULT '',
    started_at INTEGER NOT NULL,
    finished_at INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_job_runs_job_started ON job_runs(job_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_job_runs_started ON job_runs(started_at DESC);

CREATE TABLE IF NOT EXISTS job_run_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES job_runs(id) ON DELETE CASCADE,
    rel_path TEXT NOT NULL,
    action TEXT NOT NULL,
    target_endpoint_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    bytes INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT NOT NULL DEFAULT '',
    error_text TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_jri_run_status ON job_run_items(run_id, status, id);

CREATE TABLE IF NOT EXISTS sync_state (
    pair_key TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    is_dir INTEGER NOT NULL DEFAULT 0,
    local_size INTEGER NOT NULL DEFAULT 0,
    local_mod_time INTEGER NOT NULL DEFAULT 0,
    local_sha256 TEXT NOT NULL DEFAULT '',
    remote_size INTEGER NOT NULL DEFAULT 0,
    remote_mod_time INTEGER NOT NULL DEFAULT 0,
    remote_etag TEXT NOT NULL DEFAULT '',
    remote_native_id TEXT NOT NULL DEFAULT '',
    remote_sha256 TEXT NOT NULL DEFAULT '',
    remote_md5 TEXT NOT NULL DEFAULT '',
    last_synced_at INTEGER NOT NULL,
    PRIMARY KEY (pair_key, rel_path)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS action_plans (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    plan_hash TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    delete_count INTEGER NOT NULL DEFAULT 0,
    allow_zero_remaining INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_action_plans_expires ON action_plans(expires_at);

CREATE TABLE IF NOT EXISTS netguard_rules (
    id TEXT PRIMARY KEY,
    endpoint_id TEXT NOT NULL DEFAULT '',
    host_pattern TEXT NOT NULL,
    ports_json TEXT NOT NULL DEFAULT '[]',
    allow_lan_ip INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    reason TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ng_endpoint ON netguard_rules(endpoint_id);

CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    category TEXT NOT NULL,
    action TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_cat_created ON audit_log(category, created_at DESC);
