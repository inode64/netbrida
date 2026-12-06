package uniform

import (
	"testing"
	"time"
	_ "time/tzdata" // A zone with summer time on any host, whatever its own.
)

// Around the end and the start of summer time, a clock without UTC offset reads as it does next to this host's
// logs: in autumn the hour from 02:00 repeats, and in spring the one from 02:00 does not exist.
func TestClockDriftComparesWallClocksAcrossSummerTime(t *testing.T) {
	t.Parallel()

	madrid, err := time.LoadLocation("Europe/Madrid")
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		host  time.Time
		shown string
		want  time.Duration
	}{
		// A device on time at 02:30 CEST, the first pass of the repeated hour, and at 02:30 CET, the second.
		{host: time.Date(2026, 10, 25, 0, 30, 0, 0, time.UTC), shown: "2026-10-25 02:30:00", want: 0},
		{host: time.Date(2026, 10, 25, 1, 30, 0, 0, time.UTC), shown: "2026-10-25 02:30:00", want: 0},
		// A device without summer time at 03:30 CEST, the first hour of summer time.
		{host: time.Date(2027, 3, 28, 1, 30, 0, 0, time.UTC), shown: "2027-03-28 02:30:00", want: -time.Hour},
	} {
		host := test.host.In(madrid)

		answer, err := FindClock("Current Time : "+test.shown+"\n", host)
		if err != nil {
			t.Errorf("FindClock(%s) at %s error = %v", test.shown, host, err)

			continue
		}

		if drift := clockDrift(&answer, host); drift != test.want {
			t.Errorf("drift of %s at %s = %s; want %s", test.shown, host, drift, test.want)
		}
	}
}
