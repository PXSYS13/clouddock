package scheduler

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/events"
)

const (
	// EventTaskProgress is published for active task progress updates (throttled to <= 5 Hz).
	EventTaskProgress = "task.progress"
	// EventTaskDone is published unconditionally when a task reaches a terminal state.
	EventTaskDone = "task.done"

	defaultProgressThrottle = 200 * time.Millisecond // max 5 Hz
	defaultMaxRecentTasks   = 100
)

type activeTask struct {
	progress domain.TaskProgress
	cancel   context.CancelFunc
	canceled bool
	done     bool
	lastEmit time.Time
	pubMu    sync.Mutex
}

// TaskManager tracks active and recently completed background tasks, supports
// cancellation and graceful WaitAll shutdown, and publishes throttled SSE events.
type TaskManager struct {
	bus              *events.Bus
	throttleInterval time.Duration
	maxRecent        int

	mu      sync.RWMutex
	active  map[string]*activeTask
	recent  []domain.TaskProgress // newest-first
	running int
	idleCh  chan struct{}

	idSeq atomic.Uint64
}

// NewTaskManager creates a TaskManager publishing progress and completion events to bus.
func NewTaskManager(bus *events.Bus) *TaskManager {
	idleCh := make(chan struct{})
	close(idleCh)
	return &TaskManager{
		bus:              bus,
		throttleInterval: defaultProgressThrottle,
		maxRecent:        defaultMaxRecentTasks,
		active:           make(map[string]*activeTask),
		recent:           make([]domain.TaskProgress, 0, defaultMaxRecentTasks),
		idleCh:           idleCh,
	}
}

// Start registers a task, launches fn in a background goroutine with a cancellable
// child context, throttles task.progress events to at most 5 Hz, and always flushes
// the terminal task state via task.done.
func (m *TaskManager) Start(
	parent context.Context,
	kind, jobID, runID string,
	fn func(ctx context.Context, update func(domain.TaskProgress)) error,
) string {
	if parent == nil {
		parent = context.Background()
	}

	taskID := m.nextTaskID()
	ctx, cancel := context.WithCancel(parent)
	now := time.Now().UTC()

	entry := &activeTask{
		progress: domain.TaskProgress{
			TaskID:    taskID,
			RunID:     runID,
			JobID:     jobID,
			Kind:      kind,
			State:     domain.TaskRunning,
			StartedAt: now,
			UpdatedAt: now,
		},
		cancel: cancel,
	}

	m.mu.Lock()
	m.active[taskID] = entry
	if m.running == 0 {
		m.idleCh = make(chan struct{})
	}
	m.running++
	m.mu.Unlock()

	update := func(p domain.TaskProgress) {
		m.handleProgressUpdate(taskID, entry, p)
	}

	go m.runTask(ctx, taskID, entry, fn, update)
	return taskID
}

func (m *TaskManager) runTask(
	ctx context.Context,
	taskID string,
	entry *activeTask,
	fn func(ctx context.Context, update func(domain.TaskProgress)) error,
	update func(domain.TaskProgress),
) {
	defer func() {
		m.mu.Lock()
		m.running--
		if m.running == 0 && m.idleCh != nil {
			close(m.idleCh)
		}
		m.mu.Unlock()
	}()
	defer entry.cancel()

	var runErr error
	func() {
		defer func() {
			if r := recover(); r != nil {
				runErr = fmt.Errorf("task panic: %v", r)
			}
		}()
		if fn != nil {
			runErr = fn(ctx, update)
		}
	}()

	now := time.Now().UTC()

	m.mu.Lock()
	entry.done = true
	final := cloneTaskProgress(entry.progress)
	final.UpdatedAt = now

	switch {
	case runErr != nil && (errors.Is(runErr, context.Canceled) || (entry.canceled && ctx.Err() != nil)):
		final.State = domain.TaskCanceled
		final.LastError = runErr.Error()
	case runErr != nil:
		final.State = domain.TaskFailed
		final.LastError = runErr.Error()
		if final.ErrorsCount == 0 {
			final.ErrorsCount = 1
		}
	case entry.canceled:
		final.State = domain.TaskCanceled
	default:
		final.State = domain.TaskCompleted
	}

	entry.progress = final
	delete(m.active, taskID)
	m.recordRecentLocked(final)
	m.mu.Unlock()

	if m.bus != nil {
		entry.pubMu.Lock()
		m.bus.Publish(EventTaskDone, cloneTaskProgress(final))
		entry.pubMu.Unlock()
	}
}

func (m *TaskManager) handleProgressUpdate(taskID string, entry *activeTask, next domain.TaskProgress) {
	now := time.Now().UTC()

	m.mu.Lock()
	if entry.done {
		m.mu.Unlock()
		return
	}
	merged := mergeTaskProgress(entry.progress, next, now)
	entry.progress = merged

	shouldEmit := false
	if m.bus != nil && (entry.lastEmit.IsZero() || now.Sub(entry.lastEmit) >= m.throttleInterval) {
		entry.lastEmit = now
		shouldEmit = true
	}
	snapshot := cloneTaskProgress(merged)
	m.mu.Unlock()

	if shouldEmit {
		entry.pubMu.Lock()
		// Re-check done under lock so task.progress can never be published after task.done.
		m.mu.RLock()
		isDone := entry.done
		m.mu.RUnlock()
		if !isDone {
			m.bus.Publish(EventTaskProgress, snapshot)
		}
		entry.pubMu.Unlock()
	}
}

func (m *TaskManager) recordRecentLocked(p domain.TaskProgress) {
	cp := cloneTaskProgress(p)
	if len(m.recent) >= m.maxRecent {
		copy(m.recent[1:], m.recent[:m.maxRecent-1])
		m.recent[0] = cp
		return
	}
	m.recent = append(m.recent, domain.TaskProgress{})
	copy(m.recent[1:], m.recent[:len(m.recent)-1])
	m.recent[0] = cp
}

// Cancel requests cancellation of an active task. Returns true if the task was active.
func (m *TaskManager) Cancel(taskID string) bool {
	m.mu.Lock()
	entry, ok := m.active[taskID]
	if !ok || entry.done {
		m.mu.Unlock()
		return false
	}
	entry.canceled = true
	cancel := entry.cancel
	m.mu.Unlock()

	cancel()
	return true
}

// Get returns the latest snapshot for an active or recently finished task.
func (m *TaskManager) Get(taskID string) (domain.TaskProgress, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if entry, ok := m.active[taskID]; ok {
		return cloneTaskProgress(entry.progress), true
	}
	for i := range m.recent {
		if m.recent[i].TaskID == taskID {
			return cloneTaskProgress(m.recent[i]), true
		}
	}
	return domain.TaskProgress{}, false
}

// ListActive returns snapshots of all currently running tasks sorted by start time.
func (m *TaskManager) ListActive() []domain.TaskProgress {
	m.mu.RLock()
	out := make([]domain.TaskProgress, 0, len(m.active))
	for _, entry := range m.active {
		out = append(out, cloneTaskProgress(entry.progress))
	}
	m.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		if !out[i].StartedAt.Equal(out[j].StartedAt) {
			return out[i].StartedAt.Before(out[j].StartedAt)
		}
		return out[i].TaskID < out[j].TaskID
	})
	return out
}

// ListRecent returns up to limit recently completed tasks ordered newest-first.
// When limit <= 0, all retained recent tasks are returned.
func (m *TaskManager) ListRecent(limit int) []domain.TaskProgress {
	m.mu.RLock()
	defer m.mu.RUnlock()

	n := len(m.recent)
	if limit > 0 && limit < n {
		n = limit
	}
	out := make([]domain.TaskProgress, n)
	for i := 0; i < n; i++ {
		out[i] = cloneTaskProgress(m.recent[i])
	}
	return out
}

// WaitAll blocks until all active tasks finish or ctx is canceled.
func (m *TaskManager) WaitAll(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	for {
		m.mu.RLock()
		running := m.running
		ch := m.idleCh
		m.mu.RUnlock()

		if running == 0 {
			return nil
		}

		select {
		case <-ch:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (m *TaskManager) nextTaskID() string {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err == nil {
		return "task-" + hex.EncodeToString(buf[:])
	}
	return fmt.Sprintf("task-%d-%d", time.Now().UTC().UnixNano(), m.idSeq.Add(1))
}

func mergeTaskProgress(prev, next domain.TaskProgress, now time.Time) domain.TaskProgress {
	next.TaskID = prev.TaskID
	if next.RunID == "" {
		next.RunID = prev.RunID
	}
	if next.JobID == "" {
		next.JobID = prev.JobID
	}
	if next.Kind == "" {
		next.Kind = prev.Kind
	}
	if next.State == "" {
		next.State = prev.State
	}
	if next.Phase == "" {
		next.Phase = prev.Phase
	}
	if next.StartedAt.IsZero() {
		next.StartedAt = prev.StartedAt
	}
	next.UpdatedAt = now
	if next.TargetStates != nil {
		next.TargetStates = cloneTargetStates(next.TargetStates)
	} else if prev.TargetStates != nil {
		next.TargetStates = cloneTargetStates(prev.TargetStates)
	}
	return next
}

func cloneTaskProgress(p domain.TaskProgress) domain.TaskProgress {
	cp := p
	if p.TargetStates != nil {
		cp.TargetStates = cloneTargetStates(p.TargetStates)
	}
	return cp
}

func cloneTargetStates(src map[string]domain.TargetTransferState) map[string]domain.TargetTransferState {
	dst := make(map[string]domain.TargetTransferState, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}
