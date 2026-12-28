package dgs1210

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/switches/switchtest"
	"github.com/inode64/netbrida/internal/transport/web"
)

// zoneScript is SNTPTimeZone.js as a DGS-1210-10P F1 6.33.004 gives it after time: the date table holds the
// values of a former annual rule, which the recurring one leaves aside.
const zoneScript = "var TimeZone_Setting= [2,60,1,1,0];\nvar TimeZone_Table_Setting= [1,1,0,0,1,1,0,0];\n" +
	"var TimeZoneRpt_Table_Setting= [ 3, 0, 0, 2, 0, 10, 0, 0, 3, 0];\n"

func TestCompareZoneTakesTheArraysByTheFormFields(t *testing.T) {
	t.Parallel()

	rule := compareZone(zoneScript)
	if rule.Err != nil || len(rule.Differs) != 0 {
		t.Fatalf("rule of the script time leaves = %+v; want none different", rule)
	}

	// Summer time off and starting on the first week of March: the fields say what differs.
	off := strings.NewReplacer("[2,60", "[0,60", "[ 3, 0,", "[ 3, 1,").Replace(zoneScript)

	rule = compareZone(off)
	if want := "DST_STATUS is 0, not 2|RPT_START_WEEK is 1, not 0"; strings.Join(rule.Differs, "|") != want {
		t.Fatalf("rule differs %q; want %q", rule.Differs, want)
	}

	rule = compareZone("")
	if len(rule.Differs) != len(zoneForm()) || !strings.Contains(rule.Differs[0], "missing") {
		t.Fatalf("rule of an empty script differs %q; want every field missing", rule.Differs)
	}
}

// Without the form of Reboot.htm the switch gets no order, so there is no reboot to wait for.
func TestRebootFailsWithoutItsForm(t *testing.T) {
	t.Parallel()

	var posts atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodPost {
			posts.Add(1)
		}
	}))
	t.Cleanup(server.Close)

	host := strings.TrimPrefix(server.URL, "http://")
	req, out := switchtest.Request(t, switches.DGS1210, host, t.TempDir(), action.NewArgs())
	session := &Session{web: web.New(host), gambit: "A1"}

	err := session.reboot(t.Context(), req)
	if !errors.Is(err, switches.ErrUnexpected) || posts.Load() != 0 {
		t.Fatalf("reboot() = %v with %d forms sent, output %q", err, posts.Load(), out)
	}
}
