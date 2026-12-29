package catalog_test

import (
	"os"
	"slices"
	"strings"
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
		"rogue-audit": listens, "monitor-events": "since", "unifi-audit": "strict",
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

// functionLevels lists the functions of each device type by the access level they need, with the one a change
// needs after a slash. The MCP server lets a client run what its level allows: a function marked below what it
// does, such as a reboot at read, would give it to clients that may only look.
const functionLevels = `
switch read: check clock detect diagnose-port errors interfaces optics poe rpc-get uptime vlans
switch read/write: port-state
switch backup: backup
switch write: configure poe-cycle ports save time
switch admin: community console dialog firmware firmware-tftp json password reboot restore security snmp web
ups read: check clock files info status uptime
ups backup: backup download
ups write: self-test
ups admin: console firmware password reboot restore snmp upload
bmc read: check clock events info interfaces sensors uptime
bmc read/write: uid
bmc read/admin: boot intrusion power
bmc backup: backup
bmc write: name
bmc admin: firmware password reboot restore snmp web
radio read: check clock interfaces link uptime
radio backup: backup
radio write: configure
radio admin: exec password reboot restore snmp
camera read: check clock uptime
camera write: time
printer read: address-book address-book-fields check status uptime users
printer read/admin: remote-panel
printer write: address-book-add address-book-delete user-add user-delete user-edit
nas read: check status uptime
unifi admin: adopt firmware reboot
unifi write: locate name poe-cycle
unifi read: check clients interfaces neighbors poe port-profiles radio ssids statistics status uplink uptime
phone read: check sip-options status uptime
phone read/admin: dns
phone backup: backup
phone admin: firmware reboot restore
network read: arp-audit arp-watch canary-audit check clock fleet hardening-audit history inventory locate
network read: loop-audit management-audit monitor-events poison-audit resolve rogue-audit sadp sanitize
network read: snmp-gap snmp-gap-defs snmp-sweep snmp-walk snmprec unifi-audit
network read/write: arp-learn contain wake
network backup: backup
network admin: unifi-discover
network write: time-sync
`

func TestFunctionsNeedTheLevelOfWhatTheyDo(t *testing.T) {
	t.Parallel()

	functions, err := catalog.New()
	if err != nil {
		t.Fatal(err)
	}

	want := map[string]string{}

	for line := range strings.Lines(functionLevels) {
		kind, listed, _ := strings.Cut(line, " ")
		level, names, _ := strings.Cut(listed, ": ")

		for name := range strings.FieldsSeq(names) {
			want[kind+" "+name] = level
		}
	}

	found := map[string]bool{}

	for _, spec := range functions.Specs() {
		function, level := string(spec.Kind)+" "+spec.Name, spec.Level.String()
		if spec.Top() != spec.Level {
			level += "/" + spec.Top().String()
		}

		found[function] = true

		if want[function] != level {
			t.Errorf("%s needs %s; functionLevels lists %q", function, level, want[function])
		}
	}

	for function := range want {
		if !found[function] {
			t.Errorf("functionLevels lists %s, which the catalog does not have", function)
		}
	}
}
