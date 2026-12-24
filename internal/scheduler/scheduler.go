package scheduler

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/events"
	"github.com/PXSYS13/clouddock/internal/store"
)

const (
	// EventSchedulerTriggered is published when a scheduled job or pinned folder fires.
	EventSchedulerTriggered = "scheduler.triggered"
	// EventSchedulerError is published when parsing a schedule or triggering a run fails.
	EventSchedulerError = "scheduler.error"
)

// TaskRunner executes scheduled sync jobs and pinned folder syncs.
type TaskRunner interface {
	TriggerJob(ctx context.Context, jobID, reason string) error
	TriggerPinnedFolder(ctx context.Context, pinnedID string, changedPaths []string) error
}

type scheduledItem struct {
	key      string
	id       string
	isPinned bool
	spec     string
	schedule *Schedule
	nextRun  time.Time
}

// Scheduler fires enabled SyncJobs and PinnedFolders according to their ScheduleCron
// expressions with a per-item single-flight guard so runs never overlap.
type Scheduler struct {
	store  *store.Store
	runner TaskRunner
	bus    *events.Bus
	nowFn  func() time.Time

	mu       sync.Mutex
	session  *session // current session, nil when stopped
	sessions map[*session]struct{}
	entries  map[string]*scheduledItem
	inFlight map[string]bool
}

// session is the time between one Start and the matching Stop. Each session owns its
// WaitGroup: sharing one would let a Start add to it while an earlier Stop is still
// returning from Wait, which panics.
type session struct {
	cancel context.CancelFunc
	wake   chan struct{}
	wg     sync.WaitGroup // the loop and the runs it triggered
}

// NewScheduler constructs a Scheduler backed by store st and TaskRunner runner.
func NewScheduler(st *store.Store, runner TaskRunner, bus *events.Bus) *Scheduler {
	return &Scheduler{
		store:    st,
		runner:   runner,
		bus:      bus,
		nowFn:    time.Now,
		sessions: make(map[*session]struct{}),
		entries:  make(map[string]*scheduledItem),
		inFlight: make(map[string]bool),
	}
}

// Start loads schedules from the store and starts the background scheduling loop.
func (s *Scheduler) Start(ctx context.Context) error {
	if s.store == nil {
		return fmt.Errorf("start scheduler: %w: store is nil", domain.ErrInvalidInput)
	}
	if s.runner == nil {
		return fmt.Errorf("start scheduler: %w: runner is nil", domain.ErrInvalidInput)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	s.mu.Lock()
	if s.session != nil {
		s.mu.Unlock()
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	cur := &session{cancel: cancel, wake: make(chan struct{}, 1)}
	s.session = cur
	s.mu.Unlock()

	if err := s.Reload(runCtx); err != nil {
		cancel()
		s.mu.Lock()
		if s.session == cur {
			s.session = nil
		}
		s.mu.Unlock()
		return err
	}

	s.mu.Lock()
	if s.session != cur || runCtx.Err() != nil {
		if s.session == cur {
			s.session = nil
		}
		s.mu.Unlock()
		cancel()
		return ctx.Err()
	}
	cur.wg.Add(1)
	s.sessions[cur] = struct{}{}
	s.mu.Unlock()

	go s.loop(runCtx, cur)
	return nil
}

// Reload refreshes all enabled SyncJobs and PinnedFolders with non-empty ScheduleCron
// from the store, preserving existing next-run times for unchanged expressions.
func (s *Scheduler) Reload(ctx context.Context) error {
	if s.store == nil {
		return fmt.Errorf("reload scheduler: %w: store is nil", domain.ErrInvalidInput)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	jobs, err := s.store.ListJobs(ctx)
	if err != nil {
		return fmt.Errorf("reload scheduler jobs: %w", err)
	}
	pinned, err := s.store.ListPinnedFolders(ctx)
	if err != nil {
		return fmt.Errorf("reload scheduler pinned folders: %w", err)
	}

	now := s.now()
	nextEntries := make(map[string]*scheduledItem)

	s.mu.Lock()
	prevEntries := s.entries

	for _, job := range jobs {
		spec := strings.TrimSpace(job.ScheduleCron)
		if !job.Enabled || spec == "" {
			continue
		}
		key := "job:" + job.ID
		item, ok := s.buildEntry(key, job.ID, false, spec, prevEntries[key], now)
		if ok {
			nextEntries[key] = item
		}
	}

	for _, pf := range pinned {
		spec := strings.TrimSpace(pf.ScheduleCron)
		if !pf.Enabled || spec == "" {
			continue
		}
		key := "pinned:" + pf.ID
		item, ok := s.buildEntry(key, pf.ID, true, spec, prevEntries[key], now)
		if ok {
			nextEntries[key] = item
		}
	}

	s.entries = nextEntries
	if s.session != nil {
		select {
		case s.session.wake <- struct{}{}:
		default:
		}
	}
	s.mu.Unlock()
	return nil
}

func (s *Scheduler) buildEntry(
	key, id string,
	isPinned bool,
	spec string,
	prev *scheduledItem,
	now time.Time,
) (*scheduledItem, bool) {
	if prev != nil && prev.spec == spec && !prev.nextRun.IsZero() {
		return &scheduledItem{
			key:      key,
			id:       id,
			isPinned: isPinned,
			spec:     spec,
			schedule: prev.schedule,
			nextRun:  prev.nextRun,
		}, true
	}

	sched, err := ParseSchedule(spec)
	if err != nil {
		s.publishError(key, err)
		return nil, false
	}
	nextRun := sched.Next(now)
	if nextRun.IsZero() {
		return nil, false
	}
	return &scheduledItem{
		key:      key,
		id:       id,
		isPinned: isPinned,
		spec:     spec,
		schedule: sched,
		nextRun:  nextRun,
	}, true
}

// Stop stops the scheduler loop and waits for all in-flight triggered runs to finish,
// including runs of earlier sessions that another Stop is still waiting for.
func (s *Scheduler) Stop() {
	s.mu.Lock()
	if s.session != nil {
		s.session.cancel()
		s.session = nil
	}
	ending := make([]*session, 0, len(s.sessions))
	for old := range s.sessions {
		ending = append(ending, old)
	}
	s.mu.Unlock()

	for _, old := range ending {
		old.wg.Wait()
	}

	s.mu.Lock()
	for _, old := range ending {
		delete(s.sessions, old)
	}
	s.mu.Unlock()
}

func (s *Scheduler) loop(ctx context.Context, cur *session) {
	defer cur.wg.Done()

	for {
		waitDur, hasNext := s.dispatchDueAndNextWait(ctx, cur)
		if !hasNext {
			select {
			case <-ctx.Done():
				return
			case <-cur.wake:
				continue
			}
		}

		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return
		case <-cur.wake:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		case <-timer.C:
		}
	}
}

// dispatchDueAndNextWait runs on the loop goroutine of cur. The loop holds a count in cur.wg,
// so adding runs here never races with a Wait that has already seen zero.
func (s *Scheduler) dispatchDueAndNextWait(ctx context.Context, cur *session) (time.Duration, bool) {
	now := s.now()

	s.mu.Lock()
	var (
		toRun    []scheduledItem
		earliest time.Time
	)

	for key, item := range s.entries {
		if !item.nextRun.After(now) {
			next := item.schedule.Next(now)
			if next.IsZero() {
				delete(s.entries, key)
			} else {
				item.nextRun = next
			}
			if !s.inFlight[key] {
				s.inFlight[key] = true
				cur.wg.Add(1)
				toRun = append(toRun, *item)
			}
		}
		if entry, ok := s.entries[key]; ok {
			if earliest.IsZero() || entry.nextRun.Before(earliest) {
				earliest = entry.nextRun
			}
		}
	}
	s.mu.Unlock()

	for _, item := range toRun {
		go s.executeItem(ctx, cur, item)
	}

	if earliest.IsZero() {
		return 0, false
	}
	waitDur := earliest.Sub(now)
	if waitDur < 0 {
		waitDur = 0
	}
	return waitDur, true
}

func (s *Scheduler) executeItem(ctx context.Context, cur *session, item scheduledItem) {
	defer func() {
		s.mu.Lock()
		delete(s.inFlight, item.key)
		s.mu.Unlock()
		cur.wg.Done()
	}()

	var err error
	if item.isPinned {
		err = s.runner.TriggerPinnedFolder(ctx, item.id, nil)
	} else {
		err = s.runner.TriggerJob(ctx, item.id, "schedule")
	}

	if err != nil {
		s.publishError(item.key, err)
		return
	}
	if s.bus != nil {
		s.bus.Publish(EventSchedulerTriggered, map[string]any{
			"key":          item.key,
			"id":           item.id,
			"is_pinned":    item.isPinned,
			"triggered_at": time.Now().UTC(),
		})
	}
}

func (s *Scheduler) publishError(key string, err error) {
	if s.bus == nil || err == nil {
		return
	}
	s.bus.Publish(EventSchedulerError, map[string]any{
		"key":   key,
		"error": err.Error(),
	})
}

func (s *Scheduler) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}
