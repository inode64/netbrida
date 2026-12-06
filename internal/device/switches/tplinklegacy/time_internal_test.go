package tplinklegacy

import (
	"slices"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/switches/switchtest"
	"github.com/inode64/netbrida/internal/device/uniform"
)

func TestTimeFollowsTheEuropeanSummerTimeAndSaves(t *testing.T) {
	t.Parallel()

	fake, address := newFakeSwitch(t, flatUsers)
	req, out := switchtest.Request(t, switches.TPLinkLegacy, address, t.TempDir(), action.NewArgs())

	err := switchtest.Run(t, Specs(), req, "time")
	if err != nil {
		t.Fatalf("time error = %v; output %s", err, out)
	}

	want := "_tid_=" + testTID + "&sl_dst_status=1&dstmode=1&dst_pre_mode=3&t_submit=Apply"
	if got := fake.query(summerPage); !slices.Contains(got, want) {
		t.Fatalf("summer time queries = %q; want %q", got, want)
	}

	text := out.String()
	if !strings.Contains(text, ",800,") || !strings.Contains(text, "dstCfgInfo=0,0,0") ||
		!strings.Contains(text, ",100,") || !strings.Contains(text, "dstCfgInfo=1,1,3") ||
		!strings.Contains(text, "configuration saved") {
		t.Fatalf("time output %q; want the zone and summer time before and after, and the save", text)
	}
}

func TestClockComparesTheZoneAndSummerTime(t *testing.T) {
	t.Parallel()

	fake, address := newFakeSwitch(t, flatUsers)

	for _, test := range []struct {
		zone, summer string
		differs      bool
	}{
		{"800", "0,0,0", true},
		{"100", "1,1,1", true},
		{"100", "1,1,3", false},
	} {
		fake.mu.Lock()
		fake.zone, fake.summer = test.zone, test.summer
		fake.mu.Unlock()

		req, out := switchtest.Request(t, switches.TPLinkLegacy, address, t.TempDir(), action.NewArgs())

		err := switchtest.Run(t, Specs(), req, uniform.Clock)
		if err != nil {
			t.Fatalf("clock error = %v; output %s", err, out)
		}

		differs, known := uniform.RuleDiffers(out.String())
		if !known || differs != test.differs {
			t.Fatalf("zone %s, summer time %s: clock %q; want the rule differing %t",
				test.zone, test.summer, out.String(), test.differs)
		}
	}
}

func TestCompareRuleNamesWhatDiffers(t *testing.T) {
	t.Parallel()

	rule, err := compareRule("var dateTimeInfo = new Array(12,6,2026,18,10,37,800,0,0)",
		"var dstCfgInfo = new Array( 0, 0, 0, 60)")
	if err != nil {
		t.Fatal(err)
	}

	want := []string{
		"slct_time_zone is 800, not 100", "sl_dst_status is 0, not 1", "dstmode is 0, not 1",
		"dst_pre_mode is 0, not 3",
	}
	if !slices.Equal(rule.Differs, want) {
		t.Fatalf("differs %q; want %q", rule.Differs, want)
	}

	_, err = compareRule("var dateTimeInfo = new Array(12,6,2026)", "no summer time")
	if err == nil {
		t.Fatal("pages without zone or summer time were compared")
	}
}

func TestSummerTimeIsLeftAloneOnAnUnknownPage(t *testing.T) {
	t.Parallel()

	if europeanPage(`<select name="sl_dst_status"></select><span id="t_dst_pre_mode3">USA</span>` +
		`var dstCfgInfo = new Array(0,0,0)`) {
		t.Fatal("a page whose third rule is not Europe's was taken as the expected one")
	}
}
