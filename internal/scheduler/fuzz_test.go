package scheduler

import (
	"testing"
	"time"
)

func FuzzParseSchedule(f *testing.F) {
	seeds := []string{
		"@every 5m",
		"@every 15s",
		"@hourly",
		"@daily",
		"@weekly",
		"0 3 * * *",
		"*/15 9-17 * * 1-5",
		"30 2 29 2 *",
		"",
		"* * * *",
		"99 99 99 99 99",
		"@every -5s",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	now := time.Date(2026, 11, 27, 2, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, spec string) {
		sched, err := ParseSchedule(spec)
		if err != nil {
			return
		}
		next := sched.Next(now)
		if !next.IsZero() && !next.After(now) {
			t.Fatalf("ParseSchedule(%q).Next(%v) = %v; must be after now", spec, now, next)
		}
	})
}
