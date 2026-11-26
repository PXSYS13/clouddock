package events

import (
	"sync"
	"testing"
	"time"
)

func TestBusPublishSubscribeReplayAndUnsubscribe(t *testing.T) {
	t.Parallel()

	bus := NewBus(8)
	e1 := bus.Publish("task.progress", map[string]any{"n": 1})
	e2 := bus.Publish("task.progress", map[string]any{"n": 2})

	ch, unsub := bus.Subscribe(8, e1.Seq)
	defer unsub()

	select {
	case got := <-ch:
		if got.Seq != e2.Seq {
			t.Fatalf("replay seq = %d; want %d", got.Seq, e2.Seq)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for replayed event")
	}

	e3 := bus.Publish("task.done", map[string]any{"ok": true})
	select {
	case got := <-ch:
		if got.Seq != e3.Seq || got.Type != "task.done" {
			t.Fatalf("live event = %+v; want seq %d", got, e3.Seq)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for live event")
	}

	unsub()
	bus.Publish("task.done", map[string]any{"after": true})
	select {
	case got := <-ch:
		t.Fatalf("received event after unsubscribe: %+v", got)
	default:
	}
}

func TestBusNonBlockingSlowConsumerAndConcurrency(t *testing.T) {
	t.Parallel()

	bus := NewBus(4)
	_, unsub := bus.Subscribe(1, 0)
	defer unsub()

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				bus.Publish("tick", map[string]int{"w": id, "j": j})
			}
		}(i)
	}
	wg.Wait()

	recent := bus.Recent(10)
	if len(recent) != 4 {
		t.Fatalf("len(Recent) = %d; want 4", len(recent))
	}
}
