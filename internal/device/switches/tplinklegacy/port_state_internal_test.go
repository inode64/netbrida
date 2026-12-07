package tplinklegacy

import (
	"net/url"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/switches/switchtest"
)

const applyButton = "Apply"

func TestPortStatePreservesSettingsAndDoesNotSave(t *testing.T) {
	t.Parallel()
	fake, host := newFakeSwitch(t, "")
	fake.mu.Lock()
	fake.descriptions[0] = "Office printer"
	fake.mu.Unlock()

	for _, state := range []string{"disable", "enable"} {
		args := action.NewArgs()
		args.Set("port", "1")
		args.Set("state", state)
		req, out := switchtest.Request(t, switches.TPLinkLegacy, host, t.TempDir(), args)

		err := switchtest.Run(t, Specs(), req, "port-state")
		if err != nil || !strings.Contains(out.String(), "verified; not saved") {
			t.Fatalf("%s: %v, %s", state, err, out)
		}
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()

	count := 0

	for _, query := range fake.queries[portPage] {
		fields, err := url.ParseQuery(query)
		if err != nil {
			t.Fatal(err)
		}

		if fields.Get("submit") != applyButton {
			continue
		}

		count++

		if fields.Get("chk_1") != "1" || fields.Get("spd") != "6" || fields.Get("flowctrl") != "1" ||
			fields.Get(
				"t_port_name",
			) != "Office printer" || !strings.Contains(query, "Office%20printer") || fields.Has("chk_2") {
			t.Fatalf("wrong port settings: %v", fields)
		}
	}

	if count != 2 || len(fake.queries[saveRequest]) != 0 {
		t.Fatalf("writes=%d, saves=%v", count, fake.queries[saveRequest])
	}
}
