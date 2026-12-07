package fss3900_test

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/switches/fss3900"
	"github.com/inode64/netbrida/internal/device/switches/switchtest"
)

func (f *fake) portConfigPage() string {
	f.mu.Lock()
	defer f.mu.Unlock()

	names := []string{"g0/1", "g0/2", "tg0/25"}

	rows := make([]string, 0, len(names))
	for index, name := range names {
		rows = append(rows, fmt.Sprintf(`intfname[%d]=%q;intfenable[%d]=%q;deviceid[%d]="%d";`, index, name,
			index, f.portStates[index], index, index+1))
	}

	return strings.Join(rows, "\n")
}

func (f *fake) changePortState() string {
	f.mu.Lock()
	defer f.mu.Unlock()

	form := f.forms["/goform/IntfConfig"]
	for index := range f.portStates {
		state := form.Get("status" + strconv.Itoa(index+1))
		if state != "" {
			f.portStates[index] = state
		}
	}

	return ""
}

func TestPortStatePostsOnlyTheSelectedStatus(t *testing.T) {
	t.Parallel()

	fake := newFake("0")
	host := fake.start(t)

	for _, state := range []string{"disable", "enable"} {
		args := action.NewArgs()
		args.Set("port", "g0/2")
		args.Set("state", state)
		req, out := switchtest.Request(t, switches.FSS3900, host, t.TempDir(), args)

		err := switchtest.Run(t, fss3900.Specs(), req, "port-state")
		if err != nil || !strings.Contains(out.String(), "verified; not saved") {
			t.Fatalf("%s: %v, %s", state, err, out)
		}

		form := fake.form("/goform/IntfConfig")
		if len(form) != 5 || form.Get("portnum") != "3" || form.Get("deviceid2") != "2" || !form.Has("status2") {
			t.Fatalf("unexpected form %v", form)
		}
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()

	if fake.portStates[0] != "up" || fake.portStates[2] != "down" || fake.saves != 0 {
		t.Fatalf("other ports or startup changed: %v", fake.portStates)
	}
}
