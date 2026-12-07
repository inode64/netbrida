package catalog_test

import (
	"os"
	"slices"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/catalog"
	"github.com/inode64/netbrida/internal/config"
)

// The example configuration names a family of every device type; each must exist in the catalog.
func TestExampleConfigurationFamiliesExist(t *testing.T) {
	t.Parallel()

	functions, err := catalog.New()
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile("../../examples/netbrida.yaml")
	if err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Parse(data)
	if err != nil {
		t.Fatal(err)
	}

	err = functions.CheckFamilies(cfg)
	if err != nil {
		t.Fatal(err)
	}
}

// netbrida monitor runs the LAN audits by name with these parameters, and monitor-events reads what it keeps.
func TestMonitorFindsTheLANAudits(t *testing.T) {
	t.Parallel()

	functions, err := catalog.New()
	if err != nil {
		t.Fatal(err)
	}

	// Every one prints JSON, and takes the parameter the monitor sets or reads.
	const listens, recent = "duration", "recent"

	want := map[string]string{
		"arp-watch": listens, "arp-audit": recent, "loop-audit": recent, "poison-audit": listens,
		"rogue-audit": listens, "monitor-events": "since",
	}

	for _, spec := range functions.Functions(config.KindNetwork) {
		param, found := want[spec.Name]
		if !found {
			continue
		}

		delete(want, spec.Name)

		if spec.Level != config.LevelRead {
			t.Errorf("%s needs %s; want read", spec.Name, spec.Level)
		}

		for _, name := range []string{"json", param} {
			if !slices.ContainsFunc(spec.Params, func(param action.Param) bool { return param.Name == name }) {
				t.Errorf("%s has no parameter %s", spec.Name, name)
			}
		}
	}

	if len(want) > 0 {
		t.Errorf("missing network functions: %v", want)
	}
}
