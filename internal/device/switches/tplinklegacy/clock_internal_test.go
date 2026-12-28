package tplinklegacy

import (
	"errors"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/uniform"
)

func TestPageClockReadsDateTimeInfo(t *testing.T) {
	t.Parallel()

	want := time.Date(2026, 12, 5, 10, 22, 33, 0, uniform.Unzoned())

	// Month first on the firmware of 2015, year first on the T2600G; shown in the page's order.
	for page, shown := range map[string]string{
		`<script>var dateTimeInfo = new Array(12, 5, 2026, 10, 22, 33, 0, 0);</script>`:   "12,5,2026,10,22,33",
		"<script>var dateTimeInfo = [2026,\n12,\n5,\n10,\n22,\n33,\n6,\n100,\n]</script>": "2026,12,5,10,22,33",
	} {
		reading, err := PageClock(page)
		if err != nil {
			t.Fatal(err)
		}

		if !reading.Time.Equal(want) || reading.Zoned || reading.Shown != "dateTimeInfo "+shown {
			t.Errorf("PageClock(%q) = %v zoned %t shown %q; want %v", page, reading.Time, reading.Zoned,
				reading.Shown, want)
		}
	}

	for _, broken := range []string{
		`<html>no clock</html>`,
		`dateTimeInfo = new Array(12, 5, 2026)`,
		`dateTimeInfo = new Array(13, 5, 2026, 10, 22, 33)`,
		`dateTimeInfo = [2026, 12, 5]`,
		`dateTimeInfo = [2026, 13, 5, 10, 22, 33]`,
	} {
		_, err := PageClock(broken)
		if !errors.Is(err, switches.ErrUnexpected) {
			t.Errorf("PageClock(%q) error = %v; want ErrUnexpected", broken, err)
		}
	}
}

func TestShownTimeTakesBothFormsOfThePage(t *testing.T) {
	t.Parallel()

	for page, want := range map[string]string{
		"var sIndex=1;var dateTimeInfo = new Array(12,6,2026,18,10,37,100)": "sIndex=1 12,6,2026,18,10,37,100",
		"var sIndex=1;var dateTimeInfo = [2026,12,6,18,10,37,0,100]":        "sIndex=1 2026,12,6,18,10,37,0,100",
	} {
		if shown := shownTime(page); shown != want {
			t.Errorf("shownTime(%s) = %q; want %q", page, shown, want)
		}
	}
}
