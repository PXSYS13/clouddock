package scheduler

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/events"
	"github.com/PXSYS13/clouddock/internal/store"
)

type mockTaskRunner struct {
	mu          sync.Mutex
	jobCalls    map[string]int
	jobReasons  map[string][]string
	pinnedCalls map[string]int
	pinnedPaths map[string][][]string
	onJob       func(ctx context.Context, jobID, reason string) error
	onPinned    func(ctx context.Context, pinnedID string, changedPaths []string) error
}

func newMockTaskRunner() *mockTaskRunner {
	return &mockTaskRunner{
		jobCalls:    make(map[string]int),
		jobReasons:  make(map[string][]string),
		pinnedCalls: make(map[string]int),
		pinnedPaths: make(map[string][][]string),
	}
}

func (r *mockTaskRunner) TriggerJob(ctx context.Context, jobID, reason string) error {
	r.mu.Lock()
	r.jobCalls[jobID]++
	r.jobReasons[jobID] = append(r.jobReasons[jobID], reason)
	fn := r.onJob
	r.mu.Unlock()
	if fn != nil {
		return fn(ctx, jobID, reason)
	}
	return nil
}

func (r *mockTaskRunner) TriggerPinnedFolder(ctx context.Context, pinnedID string, changedPaths []string) error {
	r.mu.Lock()
	r.pinnedCalls[pinnedID]++
	cp := append([]string(nil), changedPaths...)
	r.pinnedPaths[pinnedID] = append(r.pinnedPaths[pinnedID], cp)
	fn := r.onPinned
	r.mu.Unlock()
	if fn != nil {
		return fn(ctx, pinnedID, changedPaths)
	}
	return nil
}

func (r *mockTaskRunner) getJobCalls(jobID string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.jobCalls[jobID]
}

func (r *mockTaskRunner) getPinnedCalls(pinnedID string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pinnedCalls[pinnedID]
}

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "clouddock-test.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open(%q) failed: %v", dbPath, err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})
	return st
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", desc)
}

func TestSchedulerValidationAndIdempotency(t *testing.T) {
	st := openTestStore(t)
	runner := newMockTaskRunner()

	sNilStore := NewScheduler(nil, runner, nil)
	if err := sNilStore.Start(context.Background()); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Start with nil store = %v, want ErrInvalidInput", err)
	}
	if err := sNilStore.Reload(context.Background()); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Reload with nil store = %v, want ErrInvalidInput", err)
	}

	sNilRunner := NewScheduler(st, nil, nil)
	if err := sNilRunner.Start(context.Background()); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Start with nil runner = %v, want ErrInvalidInput", err)
	}

	sched := NewScheduler(st, runner, nil)
	// Stop before Start must be safe.
	sched.Stop()

	if err := sched.Start(context.Background()); err != nil {
		t.Fatalf("Start() error: %v", err)
	}
	// Idempotent second Start.
	if err := sched.Start(context.Background()); err != nil {
		t.Fatalf("second Start() error: %v", err)
	}
	sched.Stop()
	// Idempotent second Stop.
	sched.Stop()
}

func TestSchedulerFiresEnabledJobsAndPinnedFolders(t *testing.T) {
	st := openTestStore(t)
	bus := events.NewBus(64)
	evCh, unsub := bus.Subscribe(64, 0)
	defer unsub()

	ctx := context.Background()

	// Enabled job with valid cron
	if err := st.SaveJob(ctx, domain.SyncJob{
		ID:           "job-enabled",
		Name:         "Frequent Job",
		Type:         domain.JobCloudSync,
		SyncMode:     domain.SyncMirrorUp,
		ScheduleCron: "@every 40ms",
		Enabled:      true,
	}); err != nil {
		t.Fatalf("SaveJob failed: %v", err)
	}

	// Disabled job (must not fire)
	if err := st.SaveJob(ctx, domain.SyncJob{
		ID:           "job-disabled",
		Name:         "Disabled Job",
		Type:         domain.JobCloudSync,
		SyncMode:     domain.SyncMirrorUp,
		ScheduleCron: "@every 30ms",
		Enabled:      false,
	}); err != nil {
		t.Fatalf("SaveJob failed: %v", err)
	}

	// Enabled job with invalid cron (must emit scheduler.error and not block others)
	if err := st.SaveJob(ctx, domain.SyncJob{
		ID:           "job-badcron",
		Name:         "Bad Cron",
		Type:         domain.JobCloudSync,
		SyncMode:     domain.SyncMirrorUp,
		ScheduleCron: "invalid cron",
		Enabled:      true,
	}); err != nil {
		t.Fatalf("SaveJob failed: %v", err)
	}

	// Enabled pinned folder with valid cron
	if err := st.SavePinnedFolder(ctx, domain.PinnedFolder{
		ID:           "pf-enabled",
		Label:        "Docs",
		LocalPath:    t.TempDir(),
		ScheduleCron: "@every 45ms",
		Enabled:      true,
	}); err != nil {
		t.Fatalf("SavePinnedFolder failed: %v", err)
	}

	// Disabled pinned folder (must not fire)
	if err := st.SavePinnedFolder(ctx, domain.PinnedFolder{
		ID:           "pf-disabled",
		Label:        "Disabled Docs",
		LocalPath:    t.TempDir(),
		ScheduleCron: "@every 30ms",
		Enabled:      false,
	}); err != nil {
		t.Fatalf("SavePinnedFolder failed: %v", err)
	}

	runner := newMockTaskRunner()
	sched := NewScheduler(st, runner, bus)
	if err := sched.Start(ctx); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}
	defer sched.Stop()

	waitUntil(t, 2*time.Second, func() bool {
		return runner.getJobCalls("job-enabled") >= 2 && runner.getPinnedCalls("pf-enabled") >= 2
	}, "enabled job and pinned folder to fire at least twice")

	if got := runner.getJobCalls("job-disabled"); got != 0 {
		t.Errorf("disabled job fired %d times, want 0", got)
	}
	if got := runner.getJobCalls("job-badcron"); got != 0 {
		t.Errorf("badcron job fired %d times, want 0", got)
	}
	if got := runner.getPinnedCalls("pf-disabled"); got != 0 {
		t.Errorf("disabled pinned folder fired %d times, want 0", got)
	}

	// Verify scheduler.error was emitted for the malformed cron expression.
	var sawError, sawTriggered bool
	for drain := true; drain; {
		select {
		case ev := <-evCh:
			if ev.Type == EventSchedulerError {
				sawError = true
			}
			if ev.Type == EventSchedulerTriggered {
				sawTriggered = true
			}
		default:
			drain = false
		}
	}
	if !sawError {
		t.Error("expected scheduler.error event for invalid cron")
	}
	if !sawTriggered {
		t.Error("expected scheduler.triggered event")
	}
}

func TestSchedulerSingleFlightPreventsOverlap(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	if err := st.SaveJob(ctx, domain.SyncJob{
		ID:           "job-slow",
		Name:         "Slow Job",
		Type:         domain.JobCloudSync,
		SyncMode:     domain.SyncTwoWay,
		ScheduleCron: "@every 20ms",
		Enabled:      true,
	}); err != nil {
		t.Fatalf("SaveJob failed: %v", err)
	}

	var (
		inFlight atomic.Int32
		maxSeen  atomic.Int32
		runs     atomic.Int32
	)
	runner := newMockTaskRunner()
	runner.onJob = func(ctx context.Context, jobID, reason string) error {
		cur := inFlight.Add(1)
		for {
			prev := maxSeen.Load()
			if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inFlight.Add(-1)

		// Hold longer than multiple 20ms schedule intervals.
		select {
		case <-time.After(110 * time.Millisecond):
		case <-ctx.Done():
			return ctx.Err()
		}
		runs.Add(1)
		return nil
	}

	sched := NewScheduler(st, runner, nil)
	if err := sched.Start(ctx); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}

	waitUntil(t, 2*time.Second, func() bool {
		return runs.Load() >= 2
	}, "slow job to complete at least 2 sequential runs")

	sched.Stop()

	if maxSeen.Load() != 1 {
		t.Fatalf("max concurrent executions = %d, want 1 (single-flight violated)", maxSeen.Load())
	}
}

func TestSchedulerReloadUpdatesSchedulesDynamically(t *testing.T) {
	st := openTestStore(t)
	bus := events.NewBus(32)
	ctx := context.Background()

	// Start with a daily job (won't fire during the test).
	if err := st.SaveJob(ctx, domain.SyncJob{
		ID:           "job-dyn",
		Name:         "Dynamic Job",
		Type:         domain.JobCloudSync,
		SyncMode:     domain.SyncMirrorUp,
		ScheduleCron: "@daily",
		Enabled:      true,
	}); err != nil {
		t.Fatalf("SaveJob failed: %v", err)
	}

	runner := newMockTaskRunner()
	runner.onJob = func(ctx context.Context, jobID, reason string) error {
		if jobID == "job-err" {
			return errors.New("boom")
		}
		return nil
	}

	sched := NewScheduler(st, runner, bus)
	if err := sched.Start(ctx); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}
	defer sched.Stop()

	// Update schedule to fast interval and add a failing job.
	if err := st.SaveJob(ctx, domain.SyncJob{
		ID:           "job-dyn",
		Name:         "Dynamic Job",
		Type:         domain.JobCloudSync,
		SyncMode:     domain.SyncMirrorUp,
		ScheduleCron: "@every 35ms",
		Enabled:      true,
	}); err != nil {
		t.Fatalf("SaveJob update failed: %v", err)
	}
	if err := st.SaveJob(ctx, domain.SyncJob{
		ID:           "job-err",
		Name:         "Error Job",
		Type:         domain.JobCloudSync,
		SyncMode:     domain.SyncMirrorUp,
		ScheduleCron: "@every 35ms",
		Enabled:      true,
	}); err != nil {
		t.Fatalf("SaveJob err job failed: %v", err)
	}

	if err := sched.Reload(ctx); err != nil {
		t.Fatalf("Reload() failed: %v", err)
	}

	waitUntil(t, 2*time.Second, func() bool {
		return runner.getJobCalls("job-dyn") >= 1 && runner.getJobCalls("job-err") >= 2
	}, "reloaded jobs to fire (including retrying after error)")

	// Disable job-dyn and verify it stops firing.
	if err := st.SaveJob(ctx, domain.SyncJob{
		ID:           "job-dyn",
		Name:         "Dynamic Job",
		Type:         domain.JobCloudSync,
		SyncMode:     domain.SyncMirrorUp,
		ScheduleCron: "@every 35ms",
		Enabled:      false,
	}); err != nil {
		t.Fatalf("SaveJob disable failed: %v", err)
	}
	if err := sched.Reload(ctx); err != nil {
		t.Fatalf("Reload() after disable failed: %v", err)
	}
	// Let any in-flight invocation settle, then confirm no new invocations happen.
	time.Sleep(50 * time.Millisecond)
	countAfterDisable := runner.getJobCalls("job-dyn")
	time.Sleep(120 * time.Millisecond)
	if got := runner.getJobCalls("job-dyn"); got != countAfterDisable {
		t.Fatalf("disabled job continued firing: before=%d after=%d", countAfterDisable, got)
	}
}

func TestSchedulerConcurrentStartStopNoRace(t *testing.T) {
	st := openTestStore(t)
	runner := newMockTaskRunner()
	sched := NewScheduler(st, runner, nil)

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 25 {
				_ = sched.Start(context.Background())
				sched.Stop()
			}
		}()
	}
	wg.Wait()
	sched.Stop()
}

// A new session may start while Stop still waits for a long run of the previous one. The new
// session must work, and any Stop must wait for every run that is still in flight.
func TestSchedulerStartWhileStopWaitsForLongRun(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	for _, id := range []string{"long", "short"} {
		if err := st.SaveJob(ctx, domain.SyncJob{
			ID: id, Name: id, Type: domain.JobCloudSync, SyncMode: domain.SyncMirrorUp,
			ScheduleCron: "@every 20ms", Enabled: true,
		}); err != nil {
			t.Fatalf("SaveJob: %v", err)
		}
	}
	runner := newMockTaskRunner()
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	runner.onJob = func(_ context.Context, id, _ string) error {
		if id == "long" {
			once.Do(func() { close(started) })
			<-release
		}
		return nil
	}
	sched := NewScheduler(st, runner, nil)
	if err := sched.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	<-started

	stopped := make(chan struct{}, 2)
	stop := func() {
		sched.Stop()
		stopped <- struct{}{}
	}
	go stop()
	waitUntil(t, 2*time.Second, func() bool {
		sched.mu.Lock()
		defer sched.mu.Unlock()
		return sched.session == nil
	}, "first Stop to end the session")

	before := runner.getJobCalls("short")
	if err := sched.Start(ctx); err != nil {
		t.Fatalf("second Start: %v", err)
	}
	waitUntil(t, 2*time.Second, func() bool {
		return runner.getJobCalls("short") > before+1
	}, "new session to fire jobs")

	go stop()
	select {
	case <-stopped:
		t.Fatal("Stop returned while a run was still in flight")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	for range 2 {
		select {
		case <-stopped:
		case <-time.After(2 * time.Second):
			t.Fatal("Stop did not return after the run finished")
		}
	}
}
