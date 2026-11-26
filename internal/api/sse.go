package api

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/PXSYS13/clouddock/internal/events"
)

const defaultSSEHeartbeat = 15 * time.Second

func (s *server) handleEventsSSE(w http.ResponseWriter, r *http.Request) {
	if s.bus == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "events_unavailable", "Поток событий недоступен")
		return
	}

	rc := http.NewResponseController(w)
	if err := rc.SetWriteDeadline(time.Time{}); err != nil {
		// ResponseWriter may not implement write deadline control (e.g. httptest.ResponseRecorder).
		_ = err
	}

	var lastSeq int64
	if raw := strings.TrimSpace(r.Header.Get("Last-Event-ID")); raw != "" {
		if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil && parsed > 0 {
			lastSeq = parsed
		}
	}

	ch, unsub := s.bus.Subscribe(64, lastSeq)
	defer unsub()

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if err := rc.Flush(); err != nil {
		return
	}

	interval := s.heartbeatInterval
	if interval <= 0 {
		interval = defaultSSEHeartbeat
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			if err := writeSSEFrame(w, ev); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
		case <-ticker.C:
			if _, err := w.Write([]byte(": heartbeat\n\n")); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
		}
	}
}

func writeSSEFrame(w http.ResponseWriter, ev events.Event) error {
	data, err := json.Marshal(ev)
	if err != nil {
		slog.Error("sse event marshal failed", "type", ev.Type, "seq", ev.Seq, "err", err)
		return nil
	}
	evType := sanitizeSSEHeaderValue(ev.Type)
	if evType == "" {
		evType = "message"
	}
	evID := sanitizeSSEHeaderValue(ev.ID)
	if evID == "" && ev.Seq > 0 {
		evID = strconv.FormatInt(ev.Seq, 10)
	}
	_, err = fmt.Fprintf(w, "id: %s\nevent: %s\ndata: %s\n\n", evID, evType, data)
	return err
}

func sanitizeSSEHeaderValue(v string) string {
	v = strings.TrimSpace(v)
	return strings.NewReplacer("\r", "", "\n", "").Replace(v)
}
