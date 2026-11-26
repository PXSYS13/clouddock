package syncer

import (
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/events"
	"github.com/PXSYS13/clouddock/internal/store"
)

const (
	// DefaultMaxDeletePercent is the mirror delete percentage threshold before the safety valve triggers.
	DefaultMaxDeletePercent = 25
	// DefaultConcurrency is the default number of concurrent transfer workers.
	DefaultConcurrency = 4
	// DefaultMaxRetries is the default retry count for transient transfer failures.
	DefaultMaxRetries = 3

	emptySourceMinRemoteFiles = 5
	percentRuleMinRemoteFiles = 10
)

// ErrSafetyValveTriggered is returned by Execute when a plan triggered the mirror mass-delete safety valve
// and ExecuteOptions.OverrideSafetyValve was not set.
var ErrSafetyValveTriggered = domain.ErrSafetyValveTriggered

// Engine plans and executes synchronizations between two StorageProviders.
type Engine struct {
	store     *store.Store
	bus       *events.Bus
	retryBase time.Duration
	retryMax  time.Duration
	nowFn     func() time.Time
}

// New creates a sync Engine backed by st and an optional event bus.
func New(st *store.Store, bus *events.Bus) *Engine {
	return &Engine{
		store:     st,
		bus:       bus,
		retryBase: 25 * time.Millisecond,
		retryMax:  2 * time.Second,
		nowFn:     func() time.Time { return time.Now().UTC() },
	}
}

// PlanRequest configures a read-only sync dry-run calculation.
// Use DefaultPlanRequest to start with safe defaults (MaxDeletePercent=25, AbortOnEmptySource=true).
type PlanRequest struct {
	PairKey             string                `json:"pair_key"`
	Source              domain.EndpointRef    `json:"source"`
	Target              domain.EndpointRef    `json:"target"`
	Mode                domain.SyncMode       `json:"mode"`
	ConflictPolicy      domain.ConflictPolicy `json:"conflict_policy"`
	IgnoreRules         []string              `json:"ignore_rules,omitempty"`
	PreserveDeletes     bool                  `json:"preserve_deletes"`
	MaxDeletePercent    int                   `json:"max_delete_percent"`
	AbortOnEmptySource  bool                  `json:"abort_on_empty_source"`
	OverrideSafetyValve bool                  `json:"override_safety_valve"`
}

// DefaultPlanRequest returns a PlanRequest pre-populated with safe defaults.
func DefaultPlanRequest() PlanRequest {
	return PlanRequest{
		Mode:               domain.SyncTwoWay,
		ConflictPolicy:     domain.ConflictKeepBoth,
		MaxDeletePercent:   DefaultMaxDeletePercent,
		AbortOnEmptySource: true,
	}
}

// PlanResult wraps a generated SyncPlan along with mass-delete safety valve diagnostics.
type PlanResult struct {
	Plan                 domain.SyncPlan `json:"plan"`
	SafetyValveTriggered bool            `json:"safety_valve_triggered"`
	SafetyValveReason    string          `json:"safety_valve_reason,omitempty"`

	// seedBaseline holds identical file pairs lacking a baseline row so Execute
	// can checkpoint their 3-way snapshot without Plan mutating SQLite.
	seedBaseline []domain.SyncStateEntry

	// pruneBaseline holds paths previously recorded in baseline that are now absent
	// on both sides so Execute can delete stale sync_state rows.
	pruneBaseline []string
}

// ExecuteOptions controls plan execution behavior.
type ExecuteOptions struct {
	RunID               string
	JobID               string
	Concurrency         int
	VerifySHA256        bool
	PreserveVersions    bool
	MaxRetries          int
	OverrideSafetyValve bool
	TempDir             string
	ProgressFn          func(domain.TaskProgress)
}

// ExecuteResult summarizes a completed, partial, or canceled sync execution.
type ExecuteResult struct {
	Run       domain.JobRun `json:"run"`
	Applied   int           `json:"applied"`
	Failed    int           `json:"failed"`
	Conflicts int           `json:"conflicts"`
}
