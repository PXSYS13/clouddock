package scheduler

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/events"
)

func TestTaskManagerLifecycleSuccess(t *testing.T) {
	bus := events.NewBus(64)
	evCh, unsub := bus.Subscribe(64, 0)
	defer unsub()

	tm := NewTaskManager(bus)
	started := make(chan struct{})
	release := make(chan struct{})

	taskID := tm.Start(context.Background(), "sync", "job-1", "run-1", func(ctx context.Context, update func(domain.TaskProgress)) error {
		update(domain.TaskProgress{
			State:      domain.TaskScanning,
			Phase:      "scan",
			FilesDone:  2,
			FilesTotal: 10,
			TargetStates: map[string]domain.TargetTransferState{
				"ep-1": {EndpointID: "ep-1", State: domain.TaskRunning, FilesDone: 2, FilesTotal: 10},
			},
		})
		close(started)
		<-release
		update(domain.TaskProgress{
			FilesDone:  10,
			FilesTotal: 10,
			BytesDone:  4096,
			BytesTotal: 4096,
		})
		return nil
	})

	if taskID == "" {
		t.Fatal("expected non-empty taskID")
	}

	<-started

	active := tm.ListActive()
	if len(active) != 1 || active[0].TaskID != taskID {
		t.Fatalf("ListActive() = %+v, want 1 active task %s", active, taskID)
	}

	got, ok := tm.Get(taskID)
	if !ok {
		t.Fatalf("Get(%s) returned false", taskID)
	}
	if got.State != domain.TaskScanning || got.Phase != "scan" || got.FilesDone != 2 {
		t.Fatalf("Get(%s) = %+v, unexpected active snapshot", taskID, got)
	}

	// Mutating returned TargetStates map must not affect internal state.
	got.TargetStates["ep-1"] = domain.TargetTransferState{EndpointID: "mutated"}
	got2, _ := tm.Get(taskID)
	if got2.TargetStates["ep-1"].EndpointID != "ep-1" {
		t.Fatalf("TargetStates was not isolated: %+v", got2.TargetStates)
	}

	close(release)

	waitCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := tm.WaitAll(waitCtx); err != nil {
		t.Fatalf("WaitAll() error: %v", err)
	}

	if active := tm.ListActive(); len(active) != 0 {
		t.Fatalf("expected 0 active tasks after completion, got %d", len(active))
	}

	final, ok := tm.Get(taskID)
	if !ok {
		t.Fatalf("Get(%s) after completion returned false", taskID)
	}
	if final.State != domain.TaskCompleted || final.FilesDone != 10 || final.BytesDone != 4096 || final.Phase != "scan" {
		t.Fatalf("final task snapshot = %+v", final)
	}

	recent := tm.ListRecent(10)
	if len(recent) != 1 || recent[0].TaskID != taskID {
		t.Fatalf("ListRecent() = %+v, want [%s]", recent, taskID)
	}

	// Verify task.done event was published with terminal completed state.
	var sawDone bool
	for drain := true; drain; {
		select {
		case ev := <-evCh:
			if ev.Type == EventTaskDone {
				p, ok := ev.Payload.(domain.TaskProgress)
				if !ok {
					t.Fatalf("task.done payload type = %T", ev.Payload)
				}
				if p.TaskID == taskID && p.State == domain.TaskCompleted && p.FilesDone == 10 {
					sawDone = true
				}
			}
		default:
			drain = false
		}
	}
	if !sawDone {
		t.Fatal("expected task.done event with TaskCompleted")
	}
}

func TestTaskManagerFailureAndPanic(t *testing.T) {
	bus := events.NewBus(64)
	evCh, unsub := bus.Subscribe(64, 0)
	defer unsub()

	tm := NewTaskManager(bus)
	wantErr := errors.New("network unreachable")

	failID := tm.Start(context.Background(), "backup", "job-2", "run-2", func(ctx context.Context, update func(domain.TaskProgress)) error {
		return wantErr
	})
	//lint:ignore SA1012 intentionally verify Start(nil, ...) defaults to context.Background()
	panicID := tm.Start(nil, "panic_test", "job-3", "run-3", func(ctx context.Context, update func(domain.TaskProgress)) error {
		panic("boom")
	})
	nilFnID := tm.Start(context.Background(), "noop", "", "", nil)

	if err := tm.WaitAll(context.Background()); err != nil {
		t.Fatalf("WaitAll() error: %v", err)
	}

	failed, ok := tm.Get(failID)
	if !ok || failed.State != domain.TaskFailed || failed.LastError != wantErr.Error() || failed.ErrorsCount != 1 {
		t.Fatalf("failed task = %+v, ok=%v", failed, ok)
	}

	panicked, ok := tm.Get(panicID)
	if !ok || panicked.State != domain.TaskFailed || panicked.LastError == "" {
		t.Fatalf("panicked task = %+v, ok=%v", panicked, ok)
	}

	noop, ok := tm.Get(nilFnID)
	if !ok || noop.State != domain.TaskCompleted {
		t.Fatalf("nil-fn task = %+v, ok=%v", noop, ok)
	}

	doneIDs := make(map[string]domain.TaskState)
	for drain := true; drain; {
		select {
		case ev := <-evCh:
			if ev.Type == EventTaskDone {
				p := ev.Payload.(domain.TaskProgress)
				doneIDs[p.TaskID] = p.State
			}
		default:
			drain = false
		}
	}
	if doneIDs[failID] != domain.TaskFailed || doneIDs[panicID] != domain.TaskFailed || doneIDs[nilFnID] != domain.TaskCompleted {
		t.Fatalf("unexpected task.done states: %+v", doneIDs)
	}
}

func TestTaskManagerCancel(t *testing.T) {
	bus := events.NewBus(64)
	evCh, unsub := bus.Subscribe(64, 0)
	defer unsub()

	tm := NewTaskManager(bus)
	if tm.Cancel("nonexistent") {
		t.Fatal("Cancel(nonexistent) should return false")
	}

	running := make(chan struct{})
	id1 := tm.Start(context.Background(), "sync", "job-c1", "run-c1", func(ctx context.Context, update func(domain.TaskProgress)) error {
		close(running)
		<-ctx.Done()
		return ctx.Err()
	})
	<-running

	if !tm.Cancel(id1) {
		t.Fatalf("Cancel(%s) = false, want true", id1)
	}

	// Second task ignores ctx.Err and returns nil after cancel.
	running2 := make(chan struct{})
	id2 := tm.Start(context.Background(), "sync", "job-c2", "run-c2", func(ctx context.Context, update func(domain.TaskProgress)) error {
		close(running2)
		<-ctx.Done()
		return nil
	})
	<-running2
	if !tm.Cancel(id2) {
		t.Fatalf("Cancel(%s) = false, want true", id2)
	}

	if err := tm.WaitAll(context.Background()); err != nil {
		t.Fatalf("WaitAll() error: %v", err)
	}

	if tm.Cancel(id1) {
		t.Fatal("Cancel on already finished task should return false")
	}

	for _, id := range []string{id1, id2} {
		got, ok := tm.Get(id)
		if !ok || got.State != domain.TaskCanceled {
			t.Fatalf("Get(%s) = %+v (ok=%v), want TaskCanceled", id, got, ok)
		}
	}

	canceledDone := 0
	for drain := true; drain; {
		select {
		case ev := <-evCh:
			if ev.Type == EventTaskDone {
				p := ev.Payload.(domain.TaskProgress)
				if p.State == domain.TaskCanceled {
					canceledDone++
				}
			}
		default:
			drain = false
		}
	}
	if canceledDone != 2 {
		t.Fatalf("got %d canceled task.done events, want 2", canceledDone)
	}
}

func TestTaskManagerProgressThrottle5HzAndTerminalFlush(t *testing.T) {
	bus := events.NewBus(256)
	evCh, unsub := bus.Subscribe(256, 0)
	defer unsub()

	tm := NewTaskManager(bus)

	// Burst 100 updates over ~500ms (every 5ms) -> should emit at most ~3-4 task.progress events (max 5 Hz)
	// and MUST flush final state via task.done with FilesDone=100.
	taskID := tm.Start(context.Background(), "fanout", "job-th", "run-th", func(ctx context.Context, update func(domain.TaskProgress)) error {
		for i := 1; i <= 100; i++ {
			update(domain.TaskProgress{
				State:      domain.TaskRunning,
				Phase:      "transfer",
				FilesDone:  int64(i),
				FilesTotal: 100,
			})
			time.Sleep(5 * time.Millisecond)
		}
		return nil
	})

	if err := tm.WaitAll(context.Background()); err != nil {
		t.Fatalf("WaitAll() error: %v", err)
	}

	var (
		progressCount int
		doneCount     int
		doneIndex     = -1
		lastProgIndex = -1
		finalDone     domain.TaskProgress
		idx           int
	)
	for drain := true; drain; {
		select {
		case ev := <-evCh:
			switch ev.Type {
			case EventTaskProgress:
				progressCount++
				lastProgIndex = idx
			case EventTaskDone:
				doneCount++
				doneIndex = idx
				finalDone = ev.Payload.(domain.TaskProgress)
			}
			idx++
		default:
			drain = false
		}
	}

	if progressCount == 0 {
		t.Fatal("expected at least 1 task.progress event")
	}
	// Over ~500ms at max 5 Hz (200ms interval), at most 4 progress events should fire (even with scheduler jitter <= 6).
	if progressCount > 6 {
		t.Fatalf("progress events were not throttled to <= 5 Hz: got %d events for 100 updates", progressCount)
	}
	if doneCount != 1 {
		t.Fatalf("expected exactly 1 task.done event, got %d", doneCount)
	}
	if doneIndex < lastProgIndex {
		t.Fatalf("task.progress (idx %d) arrived after task.done (idx %d)", lastProgIndex, doneIndex)
	}
	if finalDone.TaskID != taskID || finalDone.State != domain.TaskCompleted || finalDone.FilesDone != 100 {
		t.Fatalf("final task.done = %+v, want taskID=%s completed FilesDone=100", finalDone, taskID)
	}
}

func TestTaskManagerWaitAllTimeoutAndRecentOrderAndNilBus(t *testing.T) {
	tm := NewTaskManager(nil)
	tm.maxRecent = 3

	block := make(chan struct{})
	idBlock := tm.Start(context.Background(), "slow", "j-slow", "r-slow", func(ctx context.Context, update func(domain.TaskProgress)) error {
		<-block
		return nil
	})

	shortCtx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := tm.WaitAll(shortCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("WaitAll(shortCtx) = %v, want DeadlineExceeded", err)
	}

	close(block)
	if err := tm.WaitAll(context.Background()); err != nil {
		t.Fatalf("WaitAll() after release = %v", err)
	}

	// Run 4 sequential tasks to verify newest-first ordering and maxRecent cap of 3.
	var ids []string
	for i := 0; i < 4; i++ {
		var wg sync.WaitGroup
		wg.Add(1)
		id := tm.Start(context.Background(), "seq", "j", "r", func(ctx context.Context, update func(domain.TaskProgress)) error {
			defer wg.Done()
			return nil
		})
		ids = append(ids, id)
		wg.Wait()
		_ = tm.WaitAll(context.Background())
	}

	allRecent := tm.ListRecent(0)
	if len(allRecent) != 3 {
		t.Fatalf("len(ListRecent(0)) = %d, want capped at 3", len(allRecent))
	}
	if allRecent[0].TaskID != ids[3] || allRecent[1].TaskID != ids[2] || allRecent[2].TaskID != ids[1] {
		t.Fatalf("ListRecent order = [%s, %s, %s], want [%s, %s, %s]",
			allRecent[0].TaskID, allRecent[1].TaskID, allRecent[2].TaskID,
			ids[3], ids[2], ids[1])
	}

	top2 := tm.ListRecent(2)
	if len(top2) != 2 || top2[0].TaskID != ids[3] {
		t.Fatalf("ListRecent(2) = %+v", top2)
	}

	// Evicted oldest tasks should not be returned by Get.
	if _, ok := tm.Get(idBlock); ok {
		t.Fatalf("expected evicted task %s not to be found", idBlock)
	}
}
