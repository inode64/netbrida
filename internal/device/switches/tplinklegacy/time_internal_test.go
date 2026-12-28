package tplinklegacy

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/switches/switchtest"
	"github.com/inode64/netbrida/internal/device/uniform"
)

// timeName is the function most of these tests run.
const timeName = "time"

func TestTimeFollowsTheEuropeanSummerTimeAndSaves(t *testing.T) {
	t.Parallel()

	fake, address := newFakeSwitch(t, flatUsers)
	req, out := switchtest.Request(t, switches.TPLinkLegacy, address, t.TempDir(), action.NewArgs())

	err := switchtest.Run(t, Specs(), req, timeName)
	if err != nil {
		t.Fatalf("time error = %v; output %s", err, out)
	}

	want := "_tid_=" + testTID + "&sl_dst_status=1&dstmode=1&dst_pre_mode=3&t_submit=Apply"
	if got := fake.query(summerPage); !slices.Contains(got, want) {
		t.Fatalf("summer time queries = %q; want %q", got, want)
	}

	server := `"` + switchtest.Server + `"`
	if text := out.String(); !strings.Contains(text, "100,"+server+","+server+",1,") {
		t.Fatalf("time output %q; want NTP from %s every hour", text, switchtest.Server)
	}

	text := out.String()
	if !strings.Contains(text, ",800,") || !strings.Contains(text, "dstCfgInfo=0,0,0") ||
		!strings.Contains(text, ",100,") || !strings.Contains(text, "dstCfgInfo=1,1,3") ||
		!strings.Contains(text, "configuration saved") {
		t.Fatalf("time output %q; want the zone and summer time before and after, and the save", text)
	}
}

// The T2600G (rows) writes the arrays of its time pages in brackets, with the zone in another place.
func TestClockComparesTheZoneAndSummerTime(t *testing.T) {
	t.Parallel()

	fake, address := newFakeSwitch(t, flatUsers)

	for _, rows := range []bool{false, true} {
		for _, test := range []struct {
			zone, summer string
			differs      bool
		}{
			{"800", "0,0,0", true},
			{"100", "1,1,1", true},
			{"100", "1,1,3", false},
		} {
			fake.mu.Lock()
			fake.rows, fake.zone, fake.summer = rows, test.zone, test.summer
			fake.mu.Unlock()

			req, out := switchtest.Request(t, switches.TPLinkLegacy, address, t.TempDir(), action.NewArgs())

			err := switchtest.Run(t, Specs(), req, uniform.Clock)
			if err != nil {
				t.Fatalf("T2600G %t: clock error = %v; output %s", rows, err, out)
			}

			differs, known := uniform.RuleDiffers(out.String())
			if !known || differs != test.differs || !strings.Contains(out.String(), "device: 2026-12-06 18:10:37") {
				t.Fatalf("T2600G %t, zone %s, summer time %s: clock %q; want 2026-12-06 18:10:37 and the rule "+
					"differing %t", rows, test.zone, test.summer, out.String(), test.differs)
			}
		}
	}
}

func TestCompareRuleNamesWhatDiffers(t *testing.T) {
	t.Parallel()

	rule, err := compareRule(zoneRule(), "var dateTimeInfo = new Array(12,6,2026,18,10,37,800,0,0)",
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

	for page, summer := range map[string]string{
		"var dateTimeInfo = new Array(12,6,2026)":                     "no summer time",
		"var dateTimeInfo = new Array(12,6,2026,18,10,37)":            "var dstCfgInfo = new Array(1,1,3)",
		"var dateTimeInfo = [2026,12,6,18,10,37,0]":                   "var dstCfgInfo = [1,1,3,]",
		"var dateTimeInfo = [2026,12,6,18,10,37,0,100,\"192.0.2.1\"]": "var dstCfgInfo = [1,1]",
	} {
		_, err = compareRule(zoneRule(), page, summer)
		if err == nil {
			t.Errorf("pages without zone or summer time were compared: %q and %q", page, summer)
		}
	}
}

func TestNTPIntervalIsReadInBothLayouts(t *testing.T) {
	t.Parallel()

	for page, want := range map[string]string{
		`var dateTimeInfo = new Array(12,6,2026,18,10,37,100,"192.0.2.10","192.0.2.10",1,0,0,0 )`: "1",
		`var dateTimeInfo = [2026,12,6,18,10,37,0,100,"192.0.2.10","192.0.2.10",24,]`:             "24",
		`var dateTimeInfo = new Array(12,6,2026,18,10,37,100)`:                                    "",
		"<html>404</html>": "",
	} {
		if got := ntpInterval(page); got != want {
			t.Errorf("ntpInterval(%q) = %q; want %q", page, got, want)
		}
	}
}

func TestSummerTimeIsLeftAloneOnAnUnknownPage(t *testing.T) {
	t.Parallel()

	if europeanPage(`<select name="sl_dst_status"></select><span id="t_dst_pre_mode3">USA</span>` +
		`var dstCfgInfo = new Array(0,0,0)`) {
		t.Fatal("a page whose third rule is not Europe's was taken as the expected one")
	}
}

// The switch answers its pages with what it had: nothing is saved.
func TestNothingIsSavedWhenTheSwitchKeepsItsValues(t *testing.T) {
	t.Parallel()

	for _, test := range []struct{ function, page, zone, ntp, want string }{
		{"configure", descriptionPage, "800", otherServer, "did not take the name SW-NEW"},
		{"configure", syslogPage, "800", otherServer, "did not take the syslog server " + switchtest.Server},
		{timeName, descriptionPage, "800", otherServer, "did not take the name SW-NEW"},
		{timeName, timePage, "800", otherServer, "slct_time_zone is 800, not 100"},
		{timeName, timePage, "100", otherServer, "kept the NTP server " + otherServer},
		{timeName, timePage, "100", switchtest.Server, "kept asking NTP every " + otherInterval + " hours"},
	} {
		t.Run(test.function+" "+test.want, func(t *testing.T) {
			t.Parallel()

			fake, _ := newFakeSwitch(t, flatUsers)
			fake.zone, fake.ntp = test.zone, test.ntp
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.URL.Path == test.page {
					request.URL.RawQuery = "_tid_=" + testTID
				}

				fake.ServeHTTP(writer, request)
			}))
			t.Cleanup(server.Close)

			args := action.NewArgs()
			args.Set("name", "SW-NEW")
			req, out := switchtest.Request(t, switches.TPLinkLegacy, strings.TrimPrefix(server.URL, "http://"),
				t.TempDir(), args)

			err := switchtest.Run(t, Specs(), req, test.function)
			if err == nil || !errors.Is(err, switches.ErrUnexpected) || !strings.Contains(err.Error(), test.want) ||
				strings.Contains(out.String(), "configuration saved") {
				t.Fatalf("%s = %v; want %q and no save\n%s", test.function, err, test.want, out)
			}
		})
	}
}

// setSummerTime leaves alone a page that is not the expected one: the zone and the server are what the switch took.
func TestTimeSavesWithoutTheExpectedSummerPage(t *testing.T) {
	t.Parallel()

	for name, page := range map[string]string{
		"another rule": `<select name="sl_dst_status"></select><span id="t_dst_pre_mode3">USA</span>` +
			"<script>var dstCfgInfo = new Array(0, 0, 0, 60)</script>",
		"no page": "<html>404</html>",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fake, _ := newFakeSwitch(t, flatUsers)
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.URL.Path != summerPage {
					fake.ServeHTTP(writer, request)

					return
				}

				_, err := io.WriteString(writer, page)
				if err != nil {
					t.Error(err)
				}
			}))
			t.Cleanup(server.Close)

			req, out := switchtest.Request(t, switches.TPLinkLegacy, strings.TrimPrefix(server.URL, "http://"),
				t.TempDir(), action.NewArgs())

			err := switchtest.Run(t, Specs(), req, timeName)
			if err != nil || !strings.Contains(out.String(), "left as it is") ||
				!strings.Contains(out.String(), "configuration saved") {
				t.Fatalf("time = %v; want the summer time left as it is and a save\n%s", err, out)
			}
		})
	}
}
