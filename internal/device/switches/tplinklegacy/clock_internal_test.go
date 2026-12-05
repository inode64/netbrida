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

	page := `<script>var dateTimeInfo = new Array(12, 5, 2026, 10, 22, 33, 0, 0);</script>`

	reading, err := PageClock(page)
	if err != nil {
		t.Fatal(err)
	}

	want := time.Date(2026, 12, 5, 10, 22, 33, 0, uniform.HostZone())
	if !reading.Time.Equal(want) || reading.Zoned || reading.Shown != "dateTimeInfo 12, 5, 2026, 10, 22, 33" {
		t.Fatalf("PageClock = %v zoned %t shown %q; want %v", reading.Time, reading.Zoned, reading.Shown, want)
	}

	for _, broken := range []string{
		`<html>no clock</html>`,
		`dateTimeInfo = new Array(12, 5, 2026)`,
		`dateTimeInfo = new Array(13, 5, 2026, 10, 22, 33)`,
	} {
		_, err = PageClock(broken)
		if !errors.Is(err, switches.ErrUnexpected) {
			t.Errorf("PageClock(%q) error = %v; want ErrUnexpected", broken, err)
		}
	}
}
