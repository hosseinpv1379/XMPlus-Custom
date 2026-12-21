package limiter

import "testing"

func TestEffectiveRate(t *testing.T) {
	for _, row := range [][3]uint64{{0, 0, 0}, {0, 10, 10}, {10, 0, 10}, {5, 10, 5}, {10, 5, 5}, {5, 5, 5}} {
		if got := determineRate(row[0], row[1]); got != row[2] {
			t.Errorf("node %d, user %d: got %d", row[0], row[1], got)
		}
	}
}
