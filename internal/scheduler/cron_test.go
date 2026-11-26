package scheduler

import (
	"errors"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
)

func TestParseScheduleDescriptors(t *testing.T) {
	base := time.Date(2026, time.March, 10, 14, 25, 30, 0, time.UTC) // Tuesday

	tests := []struct {
		name     string
		spec     string
		wantRaw  string
		wantNext time.Time
	}{
		{
			name:     "every 15m",
			spec:     "@every 15m",
			wantRaw:  "@every 15m",
			wantNext: base.Add(15 * time.Minute),
		},
		{
			name:     "every 30s with whitespace and uppercase",
			spec:     "  @EVERY   30s  ",
			wantRaw:  "@every 30s",
			wantNext: base.Add(30 * time.Second),
		},
		{
			name:     "every compound duration",
			spec:     "@every 1h30m",
			wantRaw:  "@every 1h30m",
			wantNext: base.Add(90 * time.Minute),
		},
		{
			name:     "hourly",
			spec:     "@hourly",
			wantRaw:  "@hourly",
			wantNext: time.Date(2026, time.March, 10, 15, 0, 0, 0, time.UTC),
		},
		{
			name:     "daily",
			spec:     "@daily",
			wantRaw:  "@daily",
			wantNext: time.Date(2026, time.March, 11, 0, 0, 0, 0, time.UTC),
		},
		{
			name:     "weekly",
			spec:     "@weekly",
			wantRaw:  "@weekly",
			wantNext: time.Date(2026, time.March, 15, 0, 0, 0, 0, time.UTC), // Sunday
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sched, err := ParseSchedule(tc.spec)
			if err != nil {
				t.Fatalf("ParseSchedule(%q) unexpected error: %v", tc.spec, err)
			}
			if got := sched.String(); got != tc.wantRaw {
				t.Errorf("String() = %q, want %q", got, tc.wantRaw)
			}
			got := sched.Next(base)
			if !got.Equal(tc.wantNext) {
				t.Errorf("Next(%v) = %v, want %v", base, got, tc.wantNext)
			}
		})
	}
}

func TestParseScheduleCronNext(t *testing.T) {
	loc := time.FixedZone("UTC+3", 3*3600)

	tests := []struct {
		name     string
		spec     string
		from     time.Time
		wantNext time.Time
	}{
		{
			name:     "every minute strictly after exact minute",
			spec:     "* * * * *",
			from:     time.Date(2026, time.May, 1, 10, 0, 0, 0, time.UTC),
			wantNext: time.Date(2026, time.May, 1, 10, 1, 0, 0, time.UTC),
		},
		{
			name:     "step minutes",
			spec:     "*/15 * * * *",
			from:     time.Date(2026, time.May, 1, 10, 15, 0, 0, time.UTC),
			wantNext: time.Date(2026, time.May, 1, 10, 30, 0, 0, time.UTC),
		},
		{
			name:     "range with step and list",
			spec:     "0-10/5,45 09 * * *",
			from:     time.Date(2026, time.May, 1, 9, 5, 1, 0, time.UTC),
			wantNext: time.Date(2026, time.May, 1, 9, 10, 0, 0, time.UTC),
		},
		{
			name:     "list jumps to next item in same hour",
			spec:     "0-10/5,45 09 * * *",
			from:     time.Date(2026, time.May, 1, 9, 10, 0, 0, time.UTC),
			wantNext: time.Date(2026, time.May, 1, 9, 45, 0, 0, time.UTC),
		},
		{
			name:     "day of week restricted with dom wildcard",
			spec:     "30 8 * * 1,3,5",
			from:     time.Date(2026, time.March, 10, 8, 30, 0, 0, time.UTC), // Tuesday
			wantNext: time.Date(2026, time.March, 11, 8, 30, 0, 0, time.UTC), // Wednesday
		},
		{
			name:     "day of month restricted with dow wildcard",
			spec:     "0 0 15 * *",
			from:     time.Date(2026, time.March, 15, 0, 0, 0, 0, time.UTC),
			wantNext: time.Date(2026, time.April, 15, 0, 0, 0, 0, time.UTC),
		},
		{
			name:     "both dom and dow restricted uses union semantics (dow earlier)",
			spec:     "0 0 20 * 3",                                           // 20th OR Wednesday
			from:     time.Date(2026, time.March, 10, 12, 0, 0, 0, time.UTC), // Tuesday
			wantNext: time.Date(2026, time.March, 11, 0, 0, 0, 0, time.UTC),  // Wednesday
		},
		{
			name:     "both dom and dow restricted uses union semantics (dom earlier)",
			spec:     "0 0 12 * 1",                                           // 12th OR Monday
			from:     time.Date(2026, time.March, 10, 12, 0, 0, 0, time.UTC), // Tuesday
			wantNext: time.Date(2026, time.March, 12, 0, 0, 0, 0, time.UTC),  // Thursday 12th
		},
		{
			name:     "month and year rollover",
			spec:     "5 4 1 1 *",
			from:     time.Date(2026, time.January, 1, 4, 5, 0, 0, time.UTC),
			wantNext: time.Date(2027, time.January, 1, 4, 5, 0, 0, time.UTC),
		},
		{
			name:     "leap day normal 4-year jump",
			spec:     "0 0 29 2 *",
			from:     time.Date(2024, time.February, 29, 0, 0, 0, 0, time.UTC),
			wantNext: time.Date(2028, time.February, 29, 0, 0, 0, 0, time.UTC),
		},
		{
			name:     "leap day across non-leap century year 2100",
			spec:     "0 0 29 2 *",
			from:     time.Date(2096, time.February, 29, 0, 0, 0, 0, time.UTC),
			wantNext: time.Date(2104, time.February, 29, 0, 0, 0, 0, time.UTC),
		},
		{
			name:     "preserves non-UTC timezone",
			spec:     "0 6 * * *",
			from:     time.Date(2026, time.June, 1, 5, 59, 0, 0, loc),
			wantNext: time.Date(2026, time.June, 1, 6, 0, 0, 0, loc),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sched, err := ParseSchedule(tc.spec)
			if err != nil {
				t.Fatalf("ParseSchedule(%q) unexpected error: %v", tc.spec, err)
			}
			got := sched.Next(tc.from)
			if !got.Equal(tc.wantNext) {
				t.Fatalf("Next(%v) = %v, want %v", tc.from, got, tc.wantNext)
			}
			if got.Location().String() != tc.from.Location().String() {
				t.Errorf("Location = %v, want %v", got.Location(), tc.from.Location())
			}
		})
	}
}

func TestParseScheduleRejectsMalformed(t *testing.T) {
	invalid := []string{
		"",
		"   ",
		"@unknown",
		"@hourly extra",
		"@daily 1",
		"@weekly now",
		"@every",
		"@every 1m 2m",
		"@every 0s",
		"@every -5m",
		"@every invalid",
		"* * * *",
		"* * * * * *",
		"60 * * * *",
		"-1 * * * *",
		"+1 * * * *",
		"* 24 * * *",
		"* * 0 * *",
		"* * 32 * *",
		"* * * 0 *",
		"* * * 13 *",
		"* * * * 7",
		"* * * * 8",
		"10-5 * * * *",
		"50-65 * * * *",
		"1-2-3 * * * *",
		"5- * * * *",
		"-5 * * * *",
		"*/0 * * * *",
		"*/-2 * * * *",
		"*/abc * * * *",
		"*/ * * * *",
		"1/2/3 * * * *",
		"5/10 * * * *",
		"1, * * * *",
		",1 * * * *",
		"1,,2 * * * *",
		"abc * * * *",
		"0 0 31 2 *",
		"0 0 31 4,6,9,11 *",
	}

	for _, spec := range invalid {
		t.Run("invalid_"+spec, func(t *testing.T) {
			sched, err := ParseSchedule(spec)
			if err == nil {
				t.Fatalf("ParseSchedule(%q) expected error, got schedule %v", spec, sched)
			}
			if !errors.Is(err, domain.ErrInvalidInput) {
				t.Errorf("ParseSchedule(%q) error = %v, want errors.Is(domain.ErrInvalidInput)", spec, err)
			}
		})
	}
}

func TestNilScheduleSafety(t *testing.T) {
	var s *Schedule
	if s.String() != "" {
		t.Errorf("nil Schedule.String() = %q, want empty", s.String())
	}
	if !s.Next(time.Now()).IsZero() {
		t.Errorf("nil Schedule.Next() should return zero time")
	}
}
