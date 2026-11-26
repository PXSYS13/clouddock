package api

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/events"
)

type sseFrame struct {
	id    string
	event string
	data  string
}

func readSSEFrames(t *testing.T, r *bufio.Reader, count int) []sseFrame {
	t.Helper()
	frames := make([]sseFrame, 0, count)
	var cur sseFrame

	for len(frames) < count {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("read SSE stream after %d frames: %v", len(frames), err)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if cur.data != "" {
				frames = append(frames, cur)
				cur = sseFrame{}
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		switch {
		case strings.HasPrefix(line, "id: "):
			cur.id = strings.TrimPrefix(line, "id: ")
		case strings.HasPrefix(line, "event: "):
			cur.event = strings.TrimPrefix(line, "event: ")
		case strings.HasPrefix(line, "data: "):
			cur.data = strings.TrimPrefix(line, "data: ")
		}
	}
	return frames
}

func TestSSE_LiveStreamAndLastEventIDReplay(t *testing.T) {
	t.Parallel()

	bus := events.NewBus(32)
	cfg := ServerConfig{
		BootToken:         "sse-boot-token",
		HeartbeatInterval: 40 * time.Millisecond,
	}
	h := NewHandler(&fakeService{}, bus, nil, cfg)
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)

	// Publish two events before connecting; client asks to replay after seq 1.
	ev1 := bus.Publish("task.started", map[string]string{"task_id": "t1"})
	ev2 := bus.Publish("task.progress", map[string]any{"task_id": "t1", "files_done": 5})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/events", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("X-CloudDock-Token", cfg.BootToken)
	req.Header.Set("Last-Event-ID", ev1.ID)

	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("connect SSE: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("Content-Type = %q, want text/event-stream", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
		t.Fatalf("Cache-Control = %q, want no-cache", cc)
	}
	if xb := resp.Header.Get("X-Accel-Buffering"); xb != "no" {
		t.Fatalf("X-Accel-Buffering = %q, want no", xb)
	}

	reader := bufio.NewReader(resp.Body)

	// 1) Expect replayed ev2 immediately (and NOT ev1).
	replayed := readSSEFrames(t, reader, 1)
	if replayed[0].id != ev2.ID || replayed[0].event != "task.progress" {
		t.Fatalf("unexpected replayed frame: %+v", replayed[0])
	}
	var decoded events.Event
	if err := json.Unmarshal([]byte(replayed[0].data), &decoded); err != nil {
		t.Fatalf("decode replayed JSON: %v", err)
	}
	if decoded.Seq != ev2.Seq || decoded.Type != "task.progress" {
		t.Fatalf("unexpected decoded replayed event: %+v", decoded)
	}

	// 2) Publish a live event and verify immediate streaming delivery.
	ev3 := bus.Publish("netguard.entry", map[string]any{"host": "evil.test", "decision": "BLOCK"})
	live := readSSEFrames(t, reader, 1)
	if live[0].id != ev3.ID || live[0].event != "netguard.entry" {
		t.Fatalf("unexpected live frame: %+v", live[0])
	}
	if !strings.Contains(live[0].data, `"decision":"BLOCK"`) {
		t.Fatalf("live frame data missing expected payload: %s", live[0].data)
	}

	// 3) Verify heartbeat comment arrives on idle stream.
	gotHeartbeat := false
	for !gotHeartbeat {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("waiting for heartbeat: %v", err)
		}
		if strings.TrimSpace(line) == ": heartbeat" {
			gotHeartbeat = true
		}
	}

	// 4) Cancel client context and ensure clean disconnect.
	cancel()
}

func TestSSE_NilBusReturns503(t *testing.T) {
	t.Parallel()

	cfg := ServerConfig{
		AllowedHosts: []string{"127.0.0.1:8090"},
		BootToken:    "sse-boot-token",
	}
	h := NewHandler(&fakeService{}, nil, nil, cfg)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/events", nil)
	req.Host = "127.0.0.1:8090"
	req.Header.Set("X-CloudDock-Token", cfg.BootToken)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
}
