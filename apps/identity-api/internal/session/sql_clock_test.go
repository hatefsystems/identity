package session

import (
	"testing"
	"time"
)

func TestPrimaryClockRejectsBackwardJumpAndOffset(t *testing.T) {
	var clock primaryClock
	start := time.Unix(2000000000, 0)
	for _, tc := range []struct {
		sample, host time.Duration
		want         bool
	}{
		{0, 0, true}, {time.Second, time.Second, true}, {0, 0, true},
		{-time.Microsecond, -time.Microsecond, false}, {time.Second, 3 * time.Second, false},
		{2 * time.Second, 2 * time.Second, true},
	} {
		if clock.healthy(start.Add(tc.sample), start.Add(tc.host)) != tc.want {
			t.Fatalf("clock result for sample %s, host %s, want %t", tc.sample, tc.host, tc.want)
		}
	}
}
