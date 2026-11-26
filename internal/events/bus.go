package events

import (
	"fmt"
	"sync"
	"time"
)

type Event struct {
	Seq       int64     `json:"seq"`
	ID        string    `json:"id"`
	Type      string    `json:"type"`
	Timestamp time.Time `json:"ts"`
	Payload   any       `json:"payload"`
}

type subscriber struct {
	ch chan Event
}

// Bus is a thread-safe, non-blocking pub/sub event broker with a bounded replay ring buffer for SSE.
type Bus struct {
	mu        sync.RWMutex
	seq       int64
	replayCap int
	replay    []Event
	subs      map[uint64]*subscriber
	nextSubID uint64
}

func NewBus(replayCap int) *Bus {
	if replayCap <= 0 {
		replayCap = 256
	}
	return &Bus{
		replayCap: replayCap,
		replay:    make([]Event, 0, replayCap),
		subs:      make(map[uint64]*subscriber),
	}
}

func (b *Bus) Publish(eventType string, payload any) Event {
	b.mu.Lock()
	b.seq++
	ev := Event{
		Seq:       b.seq,
		ID:        fmt.Sprintf("%d", b.seq),
		Type:      eventType,
		Timestamp: time.Now().UTC(),
		Payload:   payload,
	}
	if len(b.replay) >= b.replayCap {
		copy(b.replay, b.replay[1:])
		b.replay[len(b.replay)-1] = ev
	} else {
		b.replay = append(b.replay, ev)
	}
	subs := make([]*subscriber, 0, len(b.subs))
	for _, s := range b.subs {
		subs = append(subs, s)
	}
	b.mu.Unlock()

	for _, s := range subs {
		select {
		case s.ch <- ev:
		default:
			// Slow consumer: drop newest event instead of blocking producers.
		}
	}
	return ev
}

// Subscribe registers a listener and replays missed events with Seq > lastSeq.
func (b *Bus) Subscribe(buffer int, lastSeq int64) (<-chan Event, func()) {
	if buffer <= 0 {
		buffer = 64
	}
	ch := make(chan Event, buffer)

	b.mu.Lock()
	b.nextSubID++
	id := b.nextSubID
	b.subs[id] = &subscriber{ch: ch}

	if lastSeq > 0 {
		for _, ev := range b.replay {
			if ev.Seq > lastSeq {
				select {
				case ch <- ev:
				default:
				}
			}
		}
	}
	b.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			b.mu.Lock()
			delete(b.subs, id)
			b.mu.Unlock()
		})
	}
	return ch, unsub
}

func (b *Bus) Recent(limit int) []Event {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if limit <= 0 || limit > len(b.replay) {
		limit = len(b.replay)
	}
	out := make([]Event, limit)
	copy(out, b.replay[len(b.replay)-limit:])
	return out
}
