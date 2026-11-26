package scheduler

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
)

const (
	minMinute = 0
	maxMinute = 59
	minHour   = 0
	maxHour   = 23
	minDOM    = 1
	maxDOM    = 31
	minMonth  = 1
	maxMonth  = 12
	minDOW    = 0
	maxDOW    = 6

	maxSearchYears = 8
)

var maxDaysInMonth = [13]int{
	0, 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31,
}

// Schedule represents either a fixed-interval (@every) schedule or a 5-field cron schedule.
type Schedule struct {
	raw      string
	interval time.Duration

	minutes uint64
	hours   uint64
	dom     uint64
	months  uint64
	dow     uint64
	domWild bool
	dowWild bool
}

// String returns the normalized expression used to create the schedule.
func (s *Schedule) String() string {
	if s == nil {
		return ""
	}
	return s.raw
}

// ParseSchedule parses @every <duration>, @hourly, @daily, @weekly, or a standard
// 5-field cron expression (minute hour dom month dow).
func ParseSchedule(spec string) (*Schedule, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil, fmt.Errorf("parse schedule: %w: empty expression", domain.ErrInvalidInput)
	}

	if strings.HasPrefix(trimmed, "@") {
		return parseDescriptor(trimmed)
	}

	return parseCronFields(trimmed)
}

func parseDescriptor(spec string) (*Schedule, error) {
	fields := strings.Fields(spec)
	if len(fields) == 0 {
		return nil, fmt.Errorf("parse schedule %q: %w: empty descriptor", spec, domain.ErrInvalidInput)
	}

	kw := strings.ToLower(fields[0])
	switch kw {
	case "@hourly":
		if len(fields) != 1 {
			return nil, fmt.Errorf("parse schedule %q: %w: unexpected arguments for @hourly", spec, domain.ErrInvalidInput)
		}
		s, err := parseCronFields("0 * * * *")
		if err != nil {
			return nil, err
		}
		s.raw = "@hourly"
		return s, nil
	case "@daily":
		if len(fields) != 1 {
			return nil, fmt.Errorf("parse schedule %q: %w: unexpected arguments for @daily", spec, domain.ErrInvalidInput)
		}
		s, err := parseCronFields("0 0 * * *")
		if err != nil {
			return nil, err
		}
		s.raw = "@daily"
		return s, nil
	case "@weekly":
		if len(fields) != 1 {
			return nil, fmt.Errorf("parse schedule %q: %w: unexpected arguments for @weekly", spec, domain.ErrInvalidInput)
		}
		s, err := parseCronFields("0 0 * * 0")
		if err != nil {
			return nil, err
		}
		s.raw = "@weekly"
		return s, nil
	case "@every":
		if len(fields) != 2 {
			return nil, fmt.Errorf("parse schedule %q: %w: @every requires a single Go duration", spec, domain.ErrInvalidInput)
		}
		d, err := time.ParseDuration(fields[1])
		if err != nil {
			return nil, fmt.Errorf("parse schedule %q: %w: invalid duration: %v", spec, domain.ErrInvalidInput, err)
		}
		if d <= 0 {
			return nil, fmt.Errorf("parse schedule %q: %w: duration must be positive", spec, domain.ErrInvalidInput)
		}
		return &Schedule{
			raw:      "@every " + fields[1],
			interval: d,
		}, nil
	default:
		return nil, fmt.Errorf("parse schedule %q: %w: unknown descriptor %q", spec, domain.ErrInvalidInput, fields[0])
	}
}

func parseCronFields(spec string) (*Schedule, error) {
	fields := strings.Fields(spec)
	if len(fields) != 5 {
		return nil, fmt.Errorf("parse schedule %q: %w: expected 5 cron fields, got %d", spec, domain.ErrInvalidInput, len(fields))
	}

	minutes, err := parseField(fields[0], minMinute, maxMinute)
	if err != nil {
		return nil, fmt.Errorf("parse schedule %q: minute: %w", spec, err)
	}
	hours, err := parseField(fields[1], minHour, maxHour)
	if err != nil {
		return nil, fmt.Errorf("parse schedule %q: hour: %w", spec, err)
	}
	dom, err := parseField(fields[2], minDOM, maxDOM)
	if err != nil {
		return nil, fmt.Errorf("parse schedule %q: day-of-month: %w", spec, err)
	}
	months, err := parseField(fields[3], minMonth, maxMonth)
	if err != nil {
		return nil, fmt.Errorf("parse schedule %q: month: %w", spec, err)
	}
	dow, err := parseField(fields[4], minDOW, maxDOW)
	if err != nil {
		return nil, fmt.Errorf("parse schedule %q: day-of-week: %w", spec, err)
	}

	domWild := fields[2] == "*"
	dowWild := fields[4] == "*"

	// Reject calendar-impossible month/day combinations when day-of-week cannot rescue them.
	if dowWild && !hasValidMonthDay(months, dom) {
		return nil, fmt.Errorf("parse schedule %q: %w: impossible month/day combination", spec, domain.ErrInvalidInput)
	}

	return &Schedule{
		raw:     strings.Join(fields, " "),
		minutes: minutes,
		hours:   hours,
		dom:     dom,
		months:  months,
		dow:     dow,
		domWild: domWild,
		dowWild: dowWild,
	}, nil
}

func hasValidMonthDay(months, dom uint64) bool {
	for m := minMonth; m <= maxMonth; m++ {
		if months&(1<<uint(m)) == 0 {
			continue
		}
		maxD := maxDaysInMonth[m]
		for d := minDOM; d <= maxD; d++ {
			if dom&(1<<uint(d)) != 0 {
				return true
			}
		}
	}
	return false
}

func parseField(field string, minVal, maxVal int) (uint64, error) {
	if field == "" {
		return 0, fmt.Errorf("%w: empty field", domain.ErrInvalidInput)
	}
	var mask uint64
	parts := strings.Split(field, ",")
	for _, part := range parts {
		if part == "" {
			return 0, fmt.Errorf("%w: empty list item in %q", domain.ErrInvalidInput, field)
		}
		partMask, err := parseFieldPart(part, minVal, maxVal)
		if err != nil {
			return 0, err
		}
		mask |= partMask
	}
	if mask == 0 {
		return 0, fmt.Errorf("%w: no values matched in %q", domain.ErrInvalidInput, field)
	}
	return mask, nil
}

func parseFieldPart(part string, minVal, maxVal int) (uint64, error) {
	base := part
	step := 1
	hasStep := false

	if idx := strings.IndexByte(part, '/'); idx >= 0 {
		if strings.IndexByte(part[idx+1:], '/') >= 0 {
			return 0, fmt.Errorf("%w: multiple step separators in %q", domain.ErrInvalidInput, part)
		}
		base = part[:idx]
		stepStr := part[idx+1:]
		parsedStep, err := parseStrictUint(stepStr)
		if err != nil || parsedStep <= 0 {
			return 0, fmt.Errorf("%w: invalid step %q in %q", domain.ErrInvalidInput, stepStr, part)
		}
		step = parsedStep
		hasStep = true
	}

	var start, end int
	switch {
	case base == "*":
		start, end = minVal, maxVal
	case strings.Contains(base, "-"):
		bounds := strings.Split(base, "-")
		if len(bounds) != 2 {
			return 0, fmt.Errorf("%w: invalid range %q", domain.ErrInvalidInput, part)
		}
		lo, err := parseStrictUint(bounds[0])
		if err != nil {
			return 0, fmt.Errorf("%w: invalid range start %q", domain.ErrInvalidInput, part)
		}
		hi, err := parseStrictUint(bounds[1])
		if err != nil {
			return 0, fmt.Errorf("%w: invalid range end %q", domain.ErrInvalidInput, part)
		}
		if lo < minVal || hi > maxVal || lo > hi {
			return 0, fmt.Errorf("%w: range %d-%d out of bounds [%d,%d]", domain.ErrInvalidInput, lo, hi, minVal, maxVal)
		}
		start, end = lo, hi
	default:
		if hasStep {
			return 0, fmt.Errorf("%w: step requires * or a-b range in %q", domain.ErrInvalidInput, part)
		}
		val, err := parseStrictUint(base)
		if err != nil {
			return 0, fmt.Errorf("%w: invalid value %q", domain.ErrInvalidInput, part)
		}
		if val < minVal || val > maxVal {
			return 0, fmt.Errorf("%w: value %d out of bounds [%d,%d]", domain.ErrInvalidInput, val, minVal, maxVal)
		}
		start, end = val, val
	}

	var mask uint64
	for v := start; v <= end; v += step {
		mask |= 1 << uint(v)
	}
	return mask, nil
}

func parseStrictUint(s string) (int, error) {
	if s == "" {
		return 0, fmt.Errorf("%w: empty number", domain.ErrInvalidInput)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("%w: non-digit in %q", domain.ErrInvalidInput, s)
		}
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid integer %q", domain.ErrInvalidInput, s)
	}
	return v, nil
}

// Next returns the next activation time strictly after from.
// Returns the zero time if the schedule is nil or has no future match within 8 years.
func (s *Schedule) Next(from time.Time) time.Time {
	if s == nil {
		return time.Time{}
	}
	if s.interval > 0 {
		return from.Add(s.interval)
	}

	loc := from.Location()
	t := time.Date(from.Year(), from.Month(), from.Day(), from.Hour(), from.Minute(), 0, 0, loc).Add(time.Minute)
	maxYear := from.Year() + maxSearchYears

	for t.Year() <= maxYear {
		if s.months&(1<<uint(t.Month())) == 0 {
			t = time.Date(t.Year(), t.Month()+1, 1, 0, 0, 0, 0, loc)
			continue
		}
		if !s.dayMatches(t) {
			t = time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, loc)
			continue
		}
		if s.hours&(1<<uint(t.Hour())) == 0 {
			next := time.Date(t.Year(), t.Month(), t.Day(), t.Hour()+1, 0, 0, 0, loc)
			if !next.After(t) {
				next = t.Add(time.Hour)
			}
			t = next
			continue
		}
		if s.minutes&(1<<uint(t.Minute())) == 0 {
			t = t.Add(time.Minute)
			continue
		}
		return t
	}
	return time.Time{}
}

func (s *Schedule) dayMatches(t time.Time) bool {
	domMatch := s.dom&(1<<uint(t.Day())) != 0
	dowMatch := s.dow&(1<<uint(t.Weekday())) != 0

	if s.domWild && s.dowWild {
		return true
	}
	if s.domWild {
		return dowMatch
	}
	if s.dowWild {
		return domMatch
	}
	// Standard Vixie cron semantics: when both dom and dow are restricted, either matches.
	return domMatch || dowMatch
}
