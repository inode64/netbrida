package network

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

// testTableEntry is the entry of the ARP table of sw-b in locateAgents.
const testTableEntry = ipNetToPhysicalPhysAddress + ".2.1.4.192.0.2.51"

// The ARP table of sw-b gives 192.0.2.51 another MAC address, then the first one again: arp-audit reports the
// change and the flip-flop as alerts and keeps them for recent, but not in a run that does not ask sw-b.
func TestArpAuditFollowsTheARPTablesOfTheSwitches(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, locateConfig)
	audit.table()

	asked := map[string]any{paramDevices: []string{testSwitchA, resolveSwitchB}, paramJSON: true}
	changed := "changed|192.0.2.51|00:00:5e:00:53:02|00:00:5e:00:53:66"
	flipped := "flip-flop|192.0.2.51|00:00:5e:00:53:02|00:00:5e:00:53:66"

	for _, step := range []struct {
		args  map[string]any
		mac   string
		wants []string
	}{
		{args: asked, mac: "00005e005302", wants: nil},
		{args: asked, mac: "00005e005366", wants: []string{changed}},
		{args: asked, mac: "00005e005302", wants: []string{changed, flipped}},
		{args: map[string]any{paramDevices: []string{testSwitchA}, paramJSON: true}, mac: "", wants: nil},
	} {
		audit.clock = audit.clock.Add(5 * time.Minute)
		tableEntry(t, audit, step.mac)

		output, err := audit.run(step.args)
		if err != nil {
			t.Fatal(err)
		}

		got := slices.DeleteFunc(decodeReport(t, output).problems(), func(name string) bool {
			return !strings.HasPrefix(name, kindChanged) && !strings.HasPrefix(name, kindFlipFlop)
		})

		if !slices.Equal(got, step.wants) || len(step.wants) > 0 && !strings.Contains(output, "ARP table of sw-b") {
			t.Fatalf("after %s: problems = %q; want %q\n%s", step.mac, got, step.wants, output)
		}
	}
}

// tableEntry makes the ARP table of sw-b give 192.0.2.51 the MAC address mac, in hexadecimal; empty leaves it.
func tableEntry(t *testing.T, audit *audit, mac string) {
	t.Helper()

	switchB := audit.agents["192.0.2.25"]
	if switchB == nil {
		t.Fatal("locateAgents lost sw-b")
	}

	index := slices.IndexFunc(switchB.Variables, func(item snmpclient.Variable) bool {
		return item.OID == strings.TrimPrefix(testTableEntry, ".")
	})
	if index < 0 {
		t.Fatal("locateAgents lost the ARP table of sw-b")
	}

	if mac != "" {
		switchB.Variables[index] = variable(testTableEntry, snmpclient.TagHexString, mac)
	}
}

// A host of lan.hosts that names its switch port is an alert when the switches learn its MAC address on
// another, but not while a switch does not answer.
func TestArpAuditReportsAHostOnAnotherSwitchPort(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, locateConfig)
	audit.table()
	audit.cfg.Global.LAN.Hosts = []config.Host{{
		Description: "Camera", IP: "192.0.2.51", MAC: resolveMAC, Switch: resolveSwitchB, Port: "2",
		Watch: []string{config.WatchPort}, OfflineAfter: 0,
	}}
	asked := map[string]any{paramDevices: []string{testSwitchA, resolveSwitchB}, paramJSON: true}

	output, err := audit.run(asked)
	if err != nil || strings.Contains(output, kindHostPort) {
		t.Fatalf("host on its port = %v\n%s", err, output)
	}

	audit.cfg.Global.LAN.Hosts[0].Port = "gi1"

	output, err = audit.run(asked)
	if err != nil || !slices.Contains(decodeReport(t, output).problems(), "host-port|192.0.2.51|00:00:5e:00:53:02") ||
		!strings.Contains(output, "Camera (192.0.2.51) hangs from sw-b port gi1, not from sw-b gi2") {
		t.Fatalf("host on another port = %v\n%s", err, output)
	}

	output, err = audit.run(map[string]any{paramJSON: true})
	if err != nil || strings.Contains(output, kindHostPort) {
		t.Fatalf("host while sw-c does not answer = %v\n%s", err, output)
	}
}
