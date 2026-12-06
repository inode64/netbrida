package uniform_test

import (
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/device/uniform"
)

func FuzzFindClock(f *testing.F) {
	for _, seed := range []string{
		"Current Time: 2026-12-05 10:22:33+01:00", "31/02/2026 25:99:99", "Sat Dec  5 10:22:33 CET 2026", "\x1b[2Jno clock",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, text string) {
		near := time.Date(2026, time.December, 5, 12, 0, 0, 0, time.UTC)

		answer, err := uniform.FindClock(text, near)
		if err != nil {
			return
		}

		if answer.Shown == "" {
			t.Fatal("accepted clock without evidence")
		}

		value := answer.Time

		rebuilt, valid := uniform.Date(
			value.Year(),
			int(value.Month()),
			value.Day(),
			value.Hour(),
			value.Minute(),
			value.Second(),
			value.Location(),
		)
		if !valid || !rebuilt.Equal(value) {
			t.Fatalf("invalid clock: %v", value)
		}
	})
}
