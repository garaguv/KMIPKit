package kmipkit

import (
	"errors"
	"testing"
	"time"
)

// A wait of a Retry under a millisecond is one millisecond: not none, and
// for MaxDelay not 0, which the library reads as its default of 30 s.
func TestRetryDelaysRoundUp(t *testing.T) {
	cases := []struct {
		delay time.Duration
		ms    uint64
	}{
		{0, 0}, {time.Nanosecond, 1}, {999 * time.Microsecond, 1}, {time.Millisecond, 1},
		{1500 * time.Microsecond, 1}, {2 * time.Second, 2000},
	}
	for _, c := range cases {
		ms, err := wholeMilliseconds("Retry.MaxDelay", c.delay)
		if err != nil || ms != c.ms {
			t.Errorf("%v: %d ms, %v; want %d ms", c.delay, ms, err, c.ms)
		}
	}
	if _, err := wholeMilliseconds("Retry.Delay", -time.Second); !errors.Is(err, StatusInvalidArgument) {
		t.Errorf("a negative delay: %v", err)
	}
}
