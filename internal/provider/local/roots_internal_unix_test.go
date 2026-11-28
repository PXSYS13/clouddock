//go:build !windows

package local

import (
	"math"
	"testing"
)

func TestSafeMulBlocksInt64(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		blocks uint64
		unit   uint64
		want   int64
	}{
		{name: "zero blocks", blocks: 0, unit: 4096, want: 0},
		{name: "zero unit", blocks: 10, unit: 0, want: 0},
		{name: "normal", blocks: 10, unit: 4096, want: 40960},
		{name: "overflow clamps", blocks: math.MaxUint64 / 2, unit: 4096, want: math.MaxInt64},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := safeMulBlocksInt64(tc.blocks, tc.unit); got != tc.want {
				t.Fatalf("safeMulBlocksInt64(%d, %d) = %d, want %d", tc.blocks, tc.unit, got, tc.want)
			}
		})
	}
}
