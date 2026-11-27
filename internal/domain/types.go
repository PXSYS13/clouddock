package domain

import "time"

type ProviderKind string

const (
	ProviderLocal     ProviderKind = "local"
	ProviderWebDAV    ProviderKind = "webdav"
	ProviderFTP       ProviderKind = "ftp"
	ProviderFTPS      ProviderKind = "ftps"
	ProviderSFTP      ProviderKind = "sftp"
	ProviderSMB       ProviderKind = "smb"
	ProviderS3        ProviderKind = "s3"
	ProviderYaDisk    ProviderKind = "yadisk"
	ProviderGDrive    ProviderKind = "gdrive"
	ProviderDropbox   ProviderKind = "dropbox"
	ProviderOneDrive  ProviderKind = "onedrive"
	ProviderMega      ProviderKind = "mega"
	ProviderB2        ProviderKind = "b2"
	ProviderPCloud    ProviderKind = "pcloud"
	ProviderBox       ProviderKind = "box"
	ProviderAzureBlob ProviderKind = "azureblob"
	ProviderGCS       ProviderKind = "gcs"
	ProviderSeafile   ProviderKind = "seafile"
	ProviderKoofr     ProviderKind = "koofr"
	ProviderCrypt     ProviderKind = "crypt"
	ProviderSwift     ProviderKind = "swift"
	ProviderHiDrive   ProviderKind = "hidrive"
	ProviderOpenDrive ProviderKind = "opendrive"
	ProviderHTTP      ProviderKind = "http"
	ProviderUnion     ProviderKind = "union"
	ProviderCompress  ProviderKind = "compress"
)

func (k ProviderKind) Valid() bool {
	switch k {
	case ProviderLocal, ProviderWebDAV, ProviderFTP, ProviderFTPS,
		ProviderSFTP, ProviderSMB, ProviderS3, ProviderYaDisk,
		ProviderGDrive, ProviderDropbox, ProviderOneDrive, ProviderMega,
		ProviderB2, ProviderPCloud, ProviderBox, ProviderAzureBlob,
		ProviderGCS, ProviderSeafile, ProviderKoofr, ProviderCrypt,
		ProviderSwift, ProviderHiDrive, ProviderOpenDrive, ProviderHTTP,
		ProviderUnion, ProviderCompress:
		return true
	default:
		return false
	}
}

type HashAlgo string

const (
	HashNone     HashAlgo = ""
	HashSHA256   HashAlgo = "sha256"
	HashMD5      HashAlgo = "md5"
	HashSHA1     HashAlgo = "sha1"
	HashDropbox  HashAlgo = "dropbox_content_hash"
	HashQuickXor HashAlgo = "quickxor"
)

type SyncMode string

const (
	SyncTwoWay       SyncMode = "two_way"
	SyncMirrorUp     SyncMode = "mirror_up"
	SyncMirrorDown   SyncMode = "mirror_down"
	SyncBackupAppend SyncMode = "backup_append"
)

func (m SyncMode) Valid() bool {
	switch m {
	case SyncTwoWay, SyncMirrorUp, SyncMirrorDown, SyncBackupAppend:
		return true
	default:
		return false
	}
}

type ConflictPolicy string

const (
	ConflictKeepBoth   ConflictPolicy = "keep_both"
	ConflictNewestWins ConflictPolicy = "newest_wins"
	ConflictLocalWins  ConflictPolicy = "local_wins"
	ConflictRemoteWins ConflictPolicy = "remote_wins"
	ConflictManual     ConflictPolicy = "manual"
)

func (p ConflictPolicy) Valid() bool {
	switch p {
	case ConflictKeepBoth, ConflictNewestWins, ConflictLocalWins, ConflictRemoteWins, ConflictManual:
		return true
	default:
		return false
	}
}

type FileHashes struct {
	SHA256     string   `json:"sha256,omitempty"`
	MD5        string   `json:"md5,omitempty"`
	NativeAlgo HashAlgo `json:"native_algo,omitempty"`
	NativeHash string   `json:"native_hash,omitempty"`
}

// Entry represents a normalized file or directory on any storage provider.
// Path always uses POSIX forward slashes with no leading slash relative to root.
type Entry struct {
	Path     string     `json:"path"`
	Name     string     `json:"name"`
	IsDir    bool       `json:"is_dir"`
	Size     int64      `json:"size"`
	ModTime  time.Time  `json:"mod_time"`
	NativeID string     `json:"native_id,omitempty"`
	ETag     string     `json:"etag,omitempty"`
	Hashes   FileHashes `json:"hashes,omitempty"`
	MimeType string     `json:"mime_type,omitempty"`
}

type Quota struct {
	TotalBytes int64     `json:"total_bytes"` // -1 if unknown/unlimited
	UsedBytes  int64     `json:"used_bytes"`
	FreeBytes  int64     `json:"free_bytes"`
	TrashBytes int64     `json:"trash_bytes,omitempty"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type Endpoint struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Kind           ProviderKind      `json:"kind"`
	Config         map[string]string `json:"config"`
	AllowedHosts   []string          `json:"allowed_hosts"`
	HasCredentials bool              `json:"has_credentials"`
	Quota          Quota             `json:"quota"`
	LastScanGen    int64             `json:"last_scan_gen"`
	LastIndexedAt  time.Time         `json:"last_indexed_at,omitempty"`
	Status         string            `json:"status"`
	LastError      string            `json:"last_error,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
}

// EndpointCredentials holds secret fields encrypted via Vault. Never log directly.
type EndpointCredentials struct {
	Password     string `json:"password,omitempty"`
	AccessKey    string `json:"access_key,omitempty"`
	SecretKey    string `json:"secret_key,omitempty"`
	AccessToken  string `json:"access_token,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	PrivateKey   string `json:"private_key,omitempty"`
	Passphrase   string `json:"passphrase,omitempty"`
	ClientSecret string `json:"client_secret,omitempty"`
	TokenExpiry  int64  `json:"token_expiry,omitempty"`
}

func (EndpointCredentials) String() string { return "[REDACTED]" }

type EndpointRef struct {
	EndpointID string `json:"endpoint_id"`
	Prefix     string `json:"prefix"`
}

// PinnedFolder is a SugarSync-style selective local folder mapped to 1..N remote targets.
type PinnedFolder struct {
	ID           string         `json:"id"`
	Label        string         `json:"label"`
	LocalPath    string         `json:"local_path"`
	DriveRoot    string         `json:"drive_root"`
	IgnoreRules  []string       `json:"ignore_rules"`
	Targets      []FolderTarget `json:"targets"`
	WatchFS      bool           `json:"watch_fs"`
	ScheduleCron string         `json:"schedule_cron,omitempty"`
	Enabled      bool           `json:"enabled"`
	CreatedAt    time.Time      `json:"created_at"`
	UpdatedAt    time.Time      `json:"updated_at"`
}

type FolderTarget struct {
	ID             string         `json:"id"`
	PinnedFolderID string         `json:"pinned_folder_id"`
	EndpointID     string         `json:"endpoint_id"`
	EndpointName   string         `json:"endpoint_name,omitempty"`
	RemotePrefix   string         `json:"remote_prefix"`
	SyncMode       SyncMode       `json:"sync_mode"`
	ConflictPolicy ConflictPolicy `json:"conflict_policy"`
	DeleteToTrash  bool           `json:"delete_to_trash"`
	Enabled        bool           `json:"enabled"`
}

type JobType string

const (
	JobPinnedSync      JobType = "pinned_sync"
	JobCloudSync       JobType = "cloud_sync"
	JobArchivePull     JobType = "archive_pull"
	JobFanoutReplicate JobType = "fanout_replicate"
)

type SyncJob struct {
	ID                 string         `json:"id"`
	Name               string         `json:"name"`
	Type               JobType        `json:"type"`
	PinnedFolderID     string         `json:"pinned_folder_id,omitempty"`
	Source             EndpointRef    `json:"source"`
	Targets            []EndpointRef  `json:"targets"`
	SyncMode           SyncMode       `json:"sync_mode"`
	ConflictPolicy     ConflictPolicy `json:"conflict_policy"`
	IgnoreRules        []string       `json:"ignore_rules"`
	VerifySHA256       bool           `json:"verify_sha256"`
	PreserveDeletes    bool           `json:"preserve_deletes"`
	ScheduleCron       string         `json:"schedule_cron,omitempty"`
	BandwidthLimitKBps int            `json:"bandwidth_limit_kbps,omitempty"`
	Concurrency        int            `json:"concurrency"`
	Enabled            bool           `json:"enabled"`
	CreatedAt          time.Time      `json:"created_at"`
	UpdatedAt          time.Time      `json:"updated_at"`
}

type ActionKind string

const (
	ActionUpload       ActionKind = "upload"
	ActionDownload     ActionKind = "download"
	ActionDeleteLocal  ActionKind = "delete_local"
	ActionDeleteRemote ActionKind = "delete_remote"
	ActionMkdirLocal   ActionKind = "mkdir_local"
	ActionMkdirRemote  ActionKind = "mkdir_remote"
	ActionMoveLocal    ActionKind = "move_local"
	ActionMoveRemote   ActionKind = "move_remote"
	ActionConflict     ActionKind = "conflict"
	ActionNoop         ActionKind = "noop"
)

type SyncStateEntry struct {
	PairKey        string    `json:"pair_key"`
	RelPath        string    `json:"rel_path"`
	IsDir          bool      `json:"is_dir"`
	LocalSize      int64     `json:"local_size"`
	LocalModTime   time.Time `json:"local_mod_time"`
	LocalSHA256    string    `json:"local_sha256,omitempty"`
	RemoteSize     int64     `json:"remote_size"`
	RemoteModTime  time.Time `json:"remote_mod_time"`
	RemoteETag     string    `json:"remote_etag,omitempty"`
	RemoteNativeID string    `json:"remote_native_id,omitempty"`
	RemoteSHA256   string    `json:"remote_sha256,omitempty"`
	RemoteMD5      string    `json:"remote_md5,omitempty"`
	LastSyncedAt   time.Time `json:"last_synced_at"`
}

type SyncAction struct {
	ID          string          `json:"id"`
	RelPath     string          `json:"rel_path"`
	SrcRelPath  string          `json:"src_rel_path,omitempty"`
	Kind        ActionKind      `json:"kind"`
	Reason      string          `json:"reason"`
	Size        int64           `json:"size"`
	LocalEntry  *Entry          `json:"local_entry,omitempty"`
	RemoteEntry *Entry          `json:"remote_entry,omitempty"`
	BaseState   *SyncStateEntry `json:"-"`
	Resolution  ConflictPolicy  `json:"resolution,omitempty"`
}

type PlanSummary struct {
	Uploads       int   `json:"uploads"`
	Downloads     int   `json:"downloads"`
	Deletes       int   `json:"deletes"`
	Moves         int   `json:"moves"`
	Mkdirs        int   `json:"mkdirs"`
	Conflicts     int   `json:"conflicts"`
	Skipped       int   `json:"skipped"`
	TransferBytes int64 `json:"transfer_bytes"`
}

type SyncPlan struct {
	PlanID      string       `json:"plan_id"`
	PairKey     string       `json:"pair_key"`
	Source      EndpointRef  `json:"source"`
	Target      EndpointRef  `json:"target"`
	Mode        SyncMode     `json:"mode"`
	GeneratedAt time.Time    `json:"generated_at"`
	Actions     []SyncAction `json:"actions"`
	Summary     PlanSummary  `json:"summary"`
}

type DiffStatus string

const (
	DiffIdentical    DiffStatus = "identical"
	DiffModified     DiffStatus = "modified"
	DiffMissingSome  DiffStatus = "missing_some"
	DiffConflict     DiffStatus = "conflict"
	DiffTypeMismatch DiffStatus = "type_mismatch"
)

type DiffSide struct {
	Exists  bool       `json:"exists"`
	IsDir   bool       `json:"is_dir,omitempty"`
	Size    int64      `json:"size,omitempty"`
	ModTime time.Time  `json:"mod_time,omitempty"`
	ETag    string     `json:"etag,omitempty"`
	Hashes  FileHashes `json:"hashes,omitempty"`
}

type DiffItem struct {
	RelPath      string              `json:"rel_path"`
	IsDir        bool                `json:"is_dir"`
	Status       DiffStatus          `json:"status"`
	HashVerified bool                `json:"hash_verified"`
	Sides        map[string]DiffSide `json:"sides"`
}

type DupMatchType string

const (
	DupExactHash        DupMatchType = "exact_hash"
	DupProbableNameSize DupMatchType = "probable_name_size"
)

type DuplicateCopy struct {
	CopyID          string       `json:"copy_id"`
	FileIndexID     int64        `json:"file_index_id"`
	EndpointID      string       `json:"endpoint_id"`
	EndpointName    string       `json:"endpoint_name"`
	ProviderKind    ProviderKind `json:"provider_kind"`
	Path            string       `json:"path"`
	Size            int64        `json:"size"`
	ModTime         time.Time    `json:"mod_time"`
	Hashes          FileHashes   `json:"hashes,omitempty"`
	RecommendedKeep bool         `json:"recommended_keep"`
}

type DuplicateGroup struct {
	GroupID     string          `json:"group_id"`
	MatchType   DupMatchType    `json:"match_type"`
	HashAlgo    HashAlgo        `json:"hash_algo,omitempty"`
	HashValue   string          `json:"hash_value,omitempty"`
	FileSize    int64           `json:"file_size"`
	WastedBytes int64           `json:"wasted_bytes"`
	Copies      []DuplicateCopy `json:"copies"`
}

type TaskState string

const (
	TaskQueued    TaskState = "queued"
	TaskScanning  TaskState = "scanning"
	TaskPlanning  TaskState = "planning"
	TaskRunning   TaskState = "running"
	TaskVerifying TaskState = "verifying"
	TaskCompleted TaskState = "completed"
	TaskFailed    TaskState = "failed"
	TaskCanceled  TaskState = "canceled"
)

type TargetTransferState struct {
	EndpointID   string    `json:"endpoint_id"`
	EndpointName string    `json:"endpoint_name"`
	State        TaskState `json:"state"`
	FilesDone    int64     `json:"files_done"`
	FilesTotal   int64     `json:"files_total"`
	BytesDone    int64     `json:"bytes_done"`
	BytesTotal   int64     `json:"bytes_total"`
	Verified     bool      `json:"verified"`
	Error        string    `json:"error,omitempty"`
}

type TaskProgress struct {
	TaskID       string                         `json:"task_id"`
	RunID        string                         `json:"run_id,omitempty"`
	JobID        string                         `json:"job_id,omitempty"`
	Kind         string                         `json:"kind"`
	State        TaskState                      `json:"state"`
	Phase        string                         `json:"phase"`
	FilesDone    int64                          `json:"files_done"`
	FilesTotal   int64                          `json:"files_total"`
	BytesDone    int64                          `json:"bytes_done"`
	BytesTotal   int64                          `json:"bytes_total"`
	SpeedBps     int64                          `json:"speed_bps"`
	ETASeconds   int64                          `json:"eta_seconds"`
	CurrentItem  string                         `json:"current_item,omitempty"`
	TargetStates map[string]TargetTransferState `json:"target_states,omitempty"`
	ErrorsCount  int                            `json:"errors_count"`
	LastError    string                         `json:"last_error,omitempty"`
	StartedAt    time.Time                      `json:"started_at"`
	UpdatedAt    time.Time                      `json:"updated_at"`
}

type JobRun struct {
	ID            string    `json:"id"`
	JobID         string    `json:"job_id,omitempty"`
	TaskType      string    `json:"task_type"`
	Status        string    `json:"status"`
	TriggerSource string    `json:"trigger_source"`
	DryRun        bool      `json:"dry_run"`
	FilesDone     int64     `json:"files_done"`
	FilesTotal    int64     `json:"files_total"`
	BytesDone     int64     `json:"bytes_done"`
	BytesTotal    int64     `json:"bytes_total"`
	ErrorsCount   int       `json:"errors_count"`
	SummaryJSON   string    `json:"summary_json"`
	ErrorMessage  string    `json:"error_message,omitempty"`
	StartedAt     time.Time `json:"started_at"`
	FinishedAt    time.Time `json:"finished_at,omitempty"`
}

type JobRunItem struct {
	ID               int64     `json:"id"`
	RunID            string    `json:"run_id"`
	RelPath          string    `json:"rel_path"`
	Action           string    `json:"action"`
	TargetEndpointID string    `json:"target_endpoint_id,omitempty"`
	Status           string    `json:"status"`
	Bytes            int64     `json:"bytes"`
	SHA256           string    `json:"sha256,omitempty"`
	ErrorText        string    `json:"error_text,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
}

type IndexedFile struct {
	ID             int64     `json:"id"`
	EndpointID     string    `json:"endpoint_id"`
	Path           string    `json:"path"`
	ParentPath     string    `json:"parent_path"`
	Name           string    `json:"name"`
	IsDir          bool      `json:"is_dir"`
	Size           int64     `json:"size"`
	ModTime        time.Time `json:"mod_time"`
	ETag           string    `json:"etag,omitempty"`
	NativeID       string    `json:"native_id,omitempty"`
	SHA256         string    `json:"sha256,omitempty"`
	MD5            string    `json:"md5,omitempty"`
	NativeHashAlgo HashAlgo  `json:"native_hash_algo,omitempty"`
	NativeHash     string    `json:"native_hash,omitempty"`
	HashModTime    time.Time `json:"hash_mod_time,omitempty"`
	HashETag       string    `json:"hash_etag,omitempty"`
	ScanGen        int64     `json:"scan_gen"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type NetGuardRule struct {
	ID          string    `json:"id"`
	EndpointID  string    `json:"endpoint_id,omitempty"`
	HostPattern string    `json:"host_pattern"`
	Ports       []int     `json:"ports"`
	AllowLANIP  bool      `json:"allow_lan_ip"`
	Enabled     bool      `json:"enabled"`
	Reason      string    `json:"reason,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

type NetAuditEntry struct {
	Timestamp  time.Time `json:"ts"`
	EndpointID string    `json:"endpoint_id,omitempty"`
	Proto      string    `json:"proto"`
	Host       string    `json:"host"`
	IP         string    `json:"ip,omitempty"`
	Port       int       `json:"port"`
	Method     string    `json:"method,omitempty"`
	Path       string    `json:"path,omitempty"`
	Decision   string    `json:"decision"` // ALLOW | BLOCK
	Rule       string    `json:"rule,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	DurationMs int64     `json:"duration_ms,omitempty"`
}
