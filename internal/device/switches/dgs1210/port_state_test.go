package dgs1210_test

import (
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
)

const (
	fieldPortFrom = "port_f"
	fieldPortTo   = "port_t"
)

func TestPortStateChangesOnlySelectedPortAndKeepsCapabilities(t *testing.T) {
	t.Parallel()
	fake, server := newFakeSwitch(t, "Current1")
	cfg, catalog := setup(t, hostOf(server))

	for _, state := range []string{"disable", "enable"} {
		args := action.NewArgs()
		args.Set("port", "1")
		args.Set("state", state)

		output, err := run(t, cfg, catalog, "port-state", args)
		if err != nil || !strings.Contains(output, "verified; not saved") {
			t.Fatalf("%s: %v, %s", state, err, output)
		}
	}

	forms := fake.posted("/iss/specific/PortSetting.js")
	if len(forms) != 2 {
		t.Fatalf("forms=%v", forms)
	}

	fields(t, forms[0], map[string]string{
		fieldPortFrom: "00", fieldPortTo: "00", "speed": "6", "mdi": "0", "flow": "0",
		"autodingrade": "2", "FormName": "portset", "Gambit": formGambit,
	}, "chk10_full")
	fields(
		t,
		forms[1],
		map[string]string{"speed": "5", "chk10_full": "on", "chk100_full": "on"},
		"chk10_half",
		"chk1000_full",
	)

	_, saves, _ := fake.state()
	if saves != 0 {
		t.Fatalf("saved %d times", saves)
	}
}
