package api

import (
	"context"
	"encoding/json"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/store"
	"github.com/PXSYS13/clouddock/internal/versions"
)

// Service defines the application backend contract consumed by the HTTP API layer.
type Service interface {
	Health(ctx context.Context) HealthResponse
	Status(ctx context.Context) (DashboardStatus, error)

	ListEndpoints(ctx context.Context) ([]domain.Endpoint, error)
	CreateEndpoint(ctx context.Context, req EndpointUpsertRequest) (domain.Endpoint, error)
	UpdateEndpoint(ctx context.Context, id string, req EndpointUpsertRequest) (domain.Endpoint, error)
	DeleteEndpoint(ctx context.Context, id string) error
	TestEndpoint(ctx context.Context, id string) (TestEndpointResponse, error)
	IndexEndpoint(ctx context.Context, id string) (TaskStartResponse, error)
	BrowseEndpoint(ctx context.Context, id, path string) (BrowseResponse, error)
	ProbeSFTPHostKey(ctx context.Context, host string, port int, allowLAN bool) (ProbeHostKeyResponse, error)

	ListFSRoots(ctx context.Context) ([]provider.LocalRoot, error)
	BrowseFS(ctx context.Context, osPath string) (FSBrowseResponse, error)

	ListPinned(ctx context.Context) ([]domain.PinnedFolder, error)
	CreatePinned(ctx context.Context, pf domain.PinnedFolder) (domain.PinnedFolder, error)
	UpdatePinned(ctx context.Context, id string, pf domain.PinnedFolder) (domain.PinnedFolder, error)
	DeletePinned(ctx context.Context, id string) error
	PlanPinned(ctx context.Context, id string) (PinnedPlanResponse, error)
	SyncPinned(ctx context.Context, id string) (TaskStartResponse, error)

	ListJobs(ctx context.Context) ([]domain.SyncJob, error)
	CreateJob(ctx context.Context, job domain.SyncJob) (domain.SyncJob, error)
	UpdateJob(ctx context.Context, id string, job domain.SyncJob) (domain.SyncJob, error)
	DeleteJob(ctx context.Context, id string) error
	PlanJob(ctx context.Context, id string) (JobPlanResponse, error)
	RunJob(ctx context.Context, id string) (TaskStartResponse, error)

	ListRuns(ctx context.Context, limit int) ([]domain.JobRun, error)
	GetRun(ctx context.Context, id string) (RunDetailResponse, error)

	ListTasks(ctx context.Context) ([]domain.TaskProgress, error)
	CancelTask(ctx context.Context, id string) bool

	ArchivePull(ctx context.Context, req ArchivePullAPIRequest) (TaskStartResponse, error)
	FanOut(ctx context.Context, req FanOutAPIRequest) (TaskStartResponse, error)

	ComputeDiff(ctx context.Context, req DiffComputeRequest) (DiffComputeResponse, error)
	ApplyDiff(ctx context.Context, req DiffApplyRequest) (TaskStartResponse, error)

	ScanDedup(ctx context.Context, req DedupScanRequest) (DedupScanResponse, error)
	PlanDedupDelete(ctx context.Context, req DedupDeletePlanRequest) (DedupDeletePlanResponse, error)
	ExecuteDedupDelete(ctx context.Context, req DedupDeleteExecuteRequest) (DedupDeleteExecuteResponse, error)

	GetSecurityStatus(ctx context.Context) (SecurityStatusResponse, error)
	ListSecurityRules(ctx context.Context) ([]domain.NetGuardRule, error)
	CreateSecurityRule(ctx context.Context, rule domain.NetGuardRule) (domain.NetGuardRule, error)
	DeleteSecurityRule(ctx context.Context, id string) error
	ListSecurityLogs(ctx context.Context, decision string, limit int) ([]domain.NetAuditEntry, error)

	ListPresets(ctx context.Context) []provider.Preset
	GetSettings(ctx context.Context) (AppSettingsResponse, error)
	UpdateSettings(ctx context.Context, req AppSettingsUpdateRequest) (AppSettingsResponse, error)
	StartOAuth(ctx context.Context, kind domain.ProviderKind, req OAuthStartAPIRequest) (OAuthStartAPIResponse, error)
	CompleteOAuthCallback(ctx context.Context, state, code string) (OAuthCallbackResult, error)

	SearchFiles(ctx context.Context, q store.SearchQuery) (store.SearchResult, error)
	ListEndpointVersions(ctx context.Context, id, prefix string) ([]versions.VersionGroup, error)
	RestoreEndpointVersion(ctx context.Context, id string, req VersionRestoreRequest) (domain.Entry, error)
	PruneEndpointVersions(ctx context.Context, id string, req VersionPruneRequest) (versions.PruneResult, error)
	ExportConfig(ctx context.Context, passphrase string) (ConfigExportResponse, error)
	ImportConfig(ctx context.Context, req ConfigImportRequest) (ConfigImportResponse, error)
}

type VersionRestoreRequest struct {
	Prefix          string `json:"prefix,omitempty"`
	VersionPath     string `json:"version_path"`
	TargetPath      string `json:"target_path,omitempty"`
	PreserveCurrent *bool  `json:"preserve_current,omitempty"`
}

type VersionPruneRequest struct {
	Prefix   string `json:"prefix,omitempty"`
	KeepLast int    `json:"keep_last"`
	KeepDays int    `json:"keep_days"`
	DryRun   bool   `json:"dry_run"`
}

type ConfigExportRequest struct {
	Passphrase string `json:"passphrase"`
}

type ConfigExportResponse struct {
	Filename string          `json:"filename"`
	Bundle   json.RawMessage `json:"bundle"`
}

type ConfigImportRequest struct {
	Passphrase string          `json:"passphrase"`
	Bundle     json.RawMessage `json:"bundle"`
	Overwrite  bool            `json:"overwrite,omitempty"`
}

type ConfigImportResponse struct {
	EndpointsImported int `json:"endpoints_imported"`
	PinnedImported    int `json:"pinned_imported"`
	JobsImported      int `json:"jobs_imported"`
	RulesImported     int `json:"rules_imported"`
	SettingsImported  int `json:"settings_imported"`
}

type AppSettingsResponse struct {
	BandwidthLimitKBps      int  `json:"bandwidth_limit_kbps"`
	PreserveVersionsDefault bool `json:"preserve_versions_default"`
}

type AppSettingsUpdateRequest struct {
	BandwidthLimitKBps      *int  `json:"bandwidth_limit_kbps,omitempty"`
	PreserveVersionsDefault *bool `json:"preserve_versions_default,omitempty"`
}

type OAuthStartAPIRequest struct {
	EndpointID   string   `json:"endpoint_id,omitempty"`
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret,omitempty"`
	RedirectURI  string   `json:"redirect_uri,omitempty"`
	Scopes       []string `json:"scopes,omitempty"`
	Region       string   `json:"region,omitempty"`
}

type OAuthStartAPIResponse struct {
	AuthURL     string    `json:"auth_url"`
	State       string    `json:"state"`
	RedirectURI string    `json:"redirect_uri"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type OAuthCallbackResult struct {
	EndpointID      string              `json:"endpoint_id,omitempty"`
	Kind            domain.ProviderKind `json:"kind"`
	HasRefreshToken bool                `json:"has_refresh_token"`
}

type HealthResponse struct {
	Status    string    `json:"status"`
	Version   string    `json:"version"`
	UptimeSec int64     `json:"uptime_sec,omitempty"`
	Time      time.Time `json:"time"`
}

type DashboardStatus struct {
	Version            string `json:"version"`
	ProvidersCount     int    `json:"providers_count,omitempty"`
	PresetsCount       int    `json:"presets_count,omitempty"`
	BandwidthLimitKBps int    `json:"bandwidth_limit_kbps,omitempty"`
	EndpointsCount     int    `json:"endpoints_count"`
	PinnedCount        int    `json:"pinned_count"`
	JobsCount          int    `json:"jobs_count"`
	ActiveTasks        int    `json:"active_tasks"`
	IndexedFiles       int64  `json:"indexed_files"`
	IndexedBytes       int64  `json:"indexed_bytes"`
	VaultUnlocked      bool   `json:"vault_unlocked"`
	NetAllowedCount    int64  `json:"net_allowed_count"`
	NetBlockedCount    int64  `json:"net_blocked_count"`
	LANMode            bool   `json:"lan_mode"`
}

type EndpointUpsertRequest struct {
	Name         string                      `json:"name"`
	Kind         domain.ProviderKind         `json:"kind"`
	Config       map[string]string           `json:"config"`
	AllowedHosts []string                    `json:"allowed_hosts"`
	Credentials  *domain.EndpointCredentials `json:"credentials,omitempty"`
}

type TestEndpointResponse struct {
	OK        bool         `json:"ok"`
	LatencyMs int64        `json:"latency_ms"`
	Quota     domain.Quota `json:"quota,omitempty"`
	Message   string       `json:"message,omitempty"`
}

type TaskStartResponse struct {
	TaskID string `json:"task_id"`
	Status string `json:"status,omitempty"`
}

type BrowseResponse struct {
	EndpointID string         `json:"endpoint_id,omitempty"`
	Path       string         `json:"path"`
	Entries    []domain.Entry `json:"entries"`
}

type ProbeHostKeyRequest struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	AllowLAN bool   `json:"allow_lan,omitempty"`
}

type ProbeHostKeyResponse struct {
	Host        string `json:"host"`
	Port        int    `json:"port"`
	KeyType     string `json:"key_type"`
	Fingerprint string `json:"fingerprint"`
}

type FSBrowseResponse struct {
	Path    string         `json:"path"`
	Parent  string         `json:"parent,omitempty"`
	Entries []domain.Entry `json:"entries"`
}

type PinnedPlanResponse struct {
	PinnedFolderID string            `json:"pinned_folder_id"`
	Plans          []domain.SyncPlan `json:"plans"`
}

type JobPlanResponse struct {
	JobID string            `json:"job_id"`
	Plans []domain.SyncPlan `json:"plans"`
}

type RunDetailResponse struct {
	Run   domain.JobRun       `json:"run"`
	Items []domain.JobRunItem `json:"items"`
}

type ArchivePullAPIRequest struct {
	Sources      []domain.EndpointRef `json:"sources"`
	Target       domain.EndpointRef   `json:"target"`
	LocalPath    string               `json:"local_path,omitempty"`
	IgnoreRules  []string             `json:"ignore_rules,omitempty"`
	VerifySHA256 bool                 `json:"verify_sha256"`
	Concurrency  int                  `json:"concurrency,omitempty"`
}

type FanOutAPIRequest struct {
	Source       domain.EndpointRef   `json:"source"`
	Targets      []domain.EndpointRef `json:"targets"`
	IgnoreRules  []string             `json:"ignore_rules,omitempty"`
	VerifySHA256 bool                 `json:"verify_sha256"`
	Concurrency  int                  `json:"concurrency,omitempty"`
}

type DiffComputeRequest struct {
	Refs        []domain.EndpointRef `json:"refs"`
	UseIndex    bool                 `json:"use_index"`
	IgnoreRules []string             `json:"ignore_rules,omitempty"`
	VerifyHash  bool                 `json:"verify_hash,omitempty"`
}

type DiffComputeResponse struct {
	Refs        []domain.EndpointRef `json:"refs"`
	Items       []domain.DiffItem    `json:"items"`
	GeneratedAt time.Time            `json:"generated_at,omitempty"`
}

type DiffApplyOperation struct {
	Action           string `json:"action"`
	RelPath          string `json:"rel_path"`
	SourceEndpointID string `json:"source_endpoint_id,omitempty"`
	SourcePrefix     string `json:"source_prefix,omitempty"`
	TargetEndpointID string `json:"target_endpoint_id"`
	TargetPrefix     string `json:"target_prefix,omitempty"`
}

type DiffApplyRequest struct {
	Operations []DiffApplyOperation `json:"operations"`
}

type DedupScanRequest struct {
	EndpointIDs []string `json:"endpoint_ids"`
	Mode        string   `json:"mode"`
	MinSize     int64    `json:"min_size"`
	LazyHash    bool     `json:"lazy_hash"`
}

type DedupScanResponse struct {
	Groups           []domain.DuplicateGroup `json:"groups"`
	TotalWastedBytes int64                   `json:"total_wasted_bytes"`
	GroupsCount      int                     `json:"groups_count"`
	ScannedAt        time.Time               `json:"scanned_at,omitempty"`
}

type DedupDeletePlanRequest struct {
	CopyIDs            []string `json:"copy_ids,omitempty"`
	FileIndexIDs       []int64  `json:"file_index_ids,omitempty"`
	MinKeep            int      `json:"min_keep"`
	AllowZeroRemaining bool     `json:"allow_zero_remaining,omitempty"`
}

type DedupDeletePlanItem struct {
	CopyID       string `json:"copy_id,omitempty"`
	FileIndexID  int64  `json:"file_index_id,omitempty"`
	EndpointID   string `json:"endpoint_id"`
	EndpointName string `json:"endpoint_name,omitempty"`
	Path         string `json:"path"`
	Size         int64  `json:"size"`
}

type DedupDeletePlanResponse struct {
	PlanID             string                `json:"plan_id"`
	PlanHash           string                `json:"plan_hash"`
	ConfirmToken       string                `json:"confirm_token,omitempty"`
	DeleteCount        int                   `json:"delete_count"`
	ReclaimBytes       int64                 `json:"reclaim_bytes"`
	Items              []DedupDeletePlanItem `json:"items"`
	BlockedGroups      []string              `json:"blocked_groups,omitempty"`
	AllowZeroRemaining bool                  `json:"allow_zero_remaining"`
	ExpiresAt          time.Time             `json:"expires_at"`
}

type DedupDeleteExecuteRequest struct {
	PlanID               string `json:"plan_id"`
	PlanHash             string `json:"plan_hash"`
	ConfirmToken         string `json:"confirm_token,omitempty"`
	ConfirmDeleteCount   int    `json:"confirm_delete_count"`
	ExplicitConfirmation string `json:"explicit_confirmation,omitempty"`
}

type DedupDeleteError struct {
	EndpointID string `json:"endpoint_id"`
	Path       string `json:"path"`
	Error      string `json:"error"`
}

type DedupDeleteExecuteResponse struct {
	PlanID       string             `json:"plan_id"`
	DeletedCount int                `json:"deleted_count"`
	FreedBytes   int64              `json:"freed_bytes"`
	Errors       []DedupDeleteError `json:"errors,omitempty"`
}

type SecurityStatusResponse struct {
	VaultCipher   string `json:"vault_cipher"`
	VaultLocked   bool   `json:"vault_locked"`
	VaultKeyPath  string `json:"vault_key_path,omitempty"`
	NetGuardMode  string `json:"netguard_mode"`
	RulesCount    int    `json:"rules_count"`
	AllowedCount  int64  `json:"allowed_count"`
	BlockedCount  int64  `json:"blocked_count"`
	TelemetryZero bool   `json:"telemetry_zero"`
	LANMode       bool   `json:"lan_mode"`
	BindAddr      string `json:"bind_addr,omitempty"`
}
