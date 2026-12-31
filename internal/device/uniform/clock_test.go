package uniform_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/web"
)

func TestFindClockReadsDeviceLayouts(t *testing.T) {
	t.Parallel()

	near := time.Date(2026, 12, 5, 10, 0, 0, 0, uniform.HostZone())
	local := func(month time.Month, day, hour, minute, second int) time.Time {
		return time.Date(2026, month, day, hour, minute, second, 0, uniform.Unzoned())
	}
	dateLine := "Current Time Source : SNTP\nCurrent Time : 10:22:33, 2026-12-05\nTime Zone : UTC +01:00\n"

	for _, test := range []struct {
		want        time.Time
		text        string
		zoned, note bool
	}{
		// FS IES3110 show clock.
		{
			text: "2026-12-01T09:32:24+01:00\n", want: time.Date(2026, 12, 1, 8, 32, 24, 0, time.UTC),
			zoned: true, note: false,
		},
		{text: dateLine, want: local(12, 5, 10, 22, 33), zoned: false, note: false},
		// Classic D-Link show time: the boot time is not the clock.
		{
			text:  "Boot Time : 1 Dec 2026  08:00:00\nCurrent Time : 5 Dec 2026  10:22:33\n",
			want:  local(12, 5, 10, 22, 33),
			zoned: false, note: false,
		},
		{text: "Sat Dec  5 10:22:33 CET 2026\n", want: local(12, 5, 10, 22, 33), zoned: false, note: false},
		{text: "Time: 2026/12/05 10:22:33 Saturday\n", want: local(12, 5, 10, 22, 33), zoned: false, note: false},
		// FS S3900 show version, with minutes and seconds unpadded.
		{
			text:  "sw1 uptime is 35:00:37:21, The current time: 2026-12-5 10:2:3\n",
			want:  local(12, 5, 10, 2, 3),
			zoned: false, note: false,
		},
		{text: "System Time : 12/25/2026 1:02:03\n", want: local(12, 25, 1, 2, 3), zoned: false, note: false},
		// Day and month in an order the line does not tell: the nearer date wins, with a note.
		{text: "System Time : 05/12/2026 10:22:33\n", want: local(12, 5, 10, 22, 33), zoned: false, note: true},
		{text: "System Time : 12/05/2026 10:22:33\n", want: local(12, 5, 10, 22, 33), zoned: false, note: true},
	} {
		answer, err := uniform.FindClock(test.text, near)
		if err != nil {
			t.Errorf("FindClock(%q) error = %v", test.text, err)

			continue
		}

		if !answer.Time.Equal(test.want) || answer.Zoned != test.zoned || (answer.Note != "") != test.note {
			t.Errorf("FindClock(%q) = %v zoned %t note %q; want %v zoned %t", test.text, answer.Time,
				answer.Zoned, answer.Note, test.want, test.zoned)
		}
	}
}

func TestFindClockAcceptsTheExtremeUTCOffsets(t *testing.T) {
	t.Parallel()

	for _, text := range []string{"2026-12-05T00:00:00-1200", "2026-12-06T02:00:00+14:00"} {
		answer, err := uniform.FindClock(text, time.Now())
		want := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

		if err != nil || !answer.Zoned || !answer.Time.Equal(want) {
			t.Errorf("FindClock(%q) = %v, %v, want %v", text, answer.Time, err, want)
		}
	}
}

func TestFindClockRefusesUnclearAnswers(t *testing.T) {
	t.Parallel()

	for _, text := range []string{
		"% Invalid input detected\n",
		"Last sync : 2026-12-05 09:00:00\nBoot : 2026-12-01 08:00:00\n",
		"Date : 2026-02-30 10:00:00\n",
		"2026-12-05T09:32:24-12:01",
		"2026-12-05T09:32:24-1300",
		"2026-12-05T09:32:24+14:01",
		"2026-12-05T09:32:24+01:60",
	} {
		_, err := uniform.FindClock(text, time.Now())
		if !errors.Is(err, uniform.ErrNoClock) {
			t.Errorf("FindClock(%q) error = %v; want ErrNoClock", text, err)
		}
	}
}

func printedClock(t *testing.T, reading *uniform.Reading) string {
	t.Helper()

	cfg, err := config.Parse([]byte("devices: {}\n"))
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer

	req := action.NewRequest(cfg, "d1", nil, action.NewArgs(), secret.NewMasker(&out))
	uniform.PrintClock(req, reading)

	err = req.Masker.Flush()
	if err != nil {
		t.Fatal(err)
	}

	return out.String()
}

func TestPrintClockShowsTheDrift(t *testing.T) {
	t.Parallel()

	before := time.Date(2026, 12, 5, 10, 0, 0, 0, uniform.HostZone())
	_, hostOffset := before.Zone()

	reading := func(device time.Time, after time.Duration, shown string, zoned bool) uniform.Reading {
		return uniform.Reading{
			Rule: nil, Before: before, After: before.Add(after),
			Answer: uniform.Answer{Time: device, Shown: shown, Note: "", Zoned: zoned},
		}
	}

	for _, test := range []struct {
		want    []string
		reading uniform.Reading
		drift   time.Duration
	}{
		{
			drift:   time.Minute,
			reading: reading(before.Add(time.Minute), 0, "10:01:00", false),
			want: []string{
				"(no UTC offset given", "shown:  10:01:00", "drift:  device 1m0s ahead of this host (±1s)",
			},
		},
		{
			drift:   -time.Hour - 2*time.Second,
			reading: reading(before.Add(-time.Hour), 4*time.Second, "", true),
			want:    []string{"drift:  device 1h0m2s behind this host (±3s)"},
		},
		{
			// A device an hour east of this host, on time: its wall clock reads an hour more.
			drift:   0,
			reading: reading(before.In(time.FixedZone("", hostOffset+3600)), 0, "", true),
			want: []string{
				"drift:  none beyond the margin (±1s)", "its local times differ from this host's by +1h0m0s",
			},
		},
	} {
		output := printedClock(t, &test.reading)

		for _, want := range test.want {
			if !strings.Contains(output, want) {
				t.Errorf("PrintClock output = %q; want %q", output, want)
			}
		}

		// Functions over several devices read the drift back from this output.
		drift, err := uniform.Drift(output)
		if err != nil || drift != test.drift {
			t.Errorf("Drift(%q) = %v, %v; want %v", output, drift, err, test.drift)
		}
	}

	_, err := uniform.Drift("device: 2026-12-05 10:00:00\n")
	if !errors.Is(err, uniform.ErrNoClock) {
		t.Errorf("Drift without a drift line error = %v; want ErrNoClock", err)
	}
}

var errNoAnswer = errors.New("no answer")

// The rule line tells what differs from the settings the time function gives, and functions over several
// devices read back whether it differs; a rule that could not be read, or none, tells nothing.
func TestPrintClockShowsTheRule(t *testing.T) {
	t.Parallel()

	const zone, dst, offset = "zone", "DST", "offset"

	want := web.Values(zone, "1", dst, "on", offset, "60")
	differs := uniform.CompareRule(want, map[string]string{zone: "1", dst: "off"})
	followed := uniform.CompareRule(want, map[string]string{zone: "1", dst: "on", offset: "60"})
	unread := uniform.Rule{Err: errNoAnswer, Differs: nil}

	for _, test := range []struct {
		rule           *uniform.Rule
		line           string
		differs, known bool
	}{
		{
			rule: &differs, differs: true, known: true,
			line: "rule:   not Central European time with its summer time: DST is off, not on; offset is missing, " +
				"not 60\n",
		},
		{rule: &followed, line: "rule:   Central European time with its summer time\n", differs: false, known: true},
		{rule: &unread, line: "rule:   not read: no answer\n", differs: false, known: false},
		{rule: nil, line: "", differs: false, known: false},
	} {
		now := time.Now()
		output := printedClock(t, &uniform.Reading{
			Rule: test.rule, Before: now, After: now,
			Answer: uniform.Answer{Time: now, Shown: "", Note: "", Zoned: true},
		})

		if test.line != "" && !strings.Contains(output, "\n"+test.line) ||
			test.line == "" && strings.Contains(output, "rule:") {
			t.Errorf("PrintClock output = %q; want the rule line %q", output, test.line)
		}

		if uniform.RuleUnread(output) != (test.rule == &unread) {
			t.Errorf("RuleUnread(%q) = %v", output, uniform.RuleUnread(output))
		}

		differs, known := uniform.RuleDiffers(output)
		if differs != test.differs || known != test.known {
			t.Errorf("RuleDiffers(%q) = %v, %v; want %v, %v", output, differs, known, test.differs, test.known)
		}
	}
}
