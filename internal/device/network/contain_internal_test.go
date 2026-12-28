package network

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
	"github.com/inode64/netbrida/internal/transport/snmpclient/snmpfake"
)

// The switches of locateAgents that answer: the printer hangs alone from port gi1 of sw-a, and two hosts from
// port gi2 of sw-b. Their web names the ports another way than SNMP: Gi1 and Gi24 on sw-a.
const (
	containGlobal   = "global:\n  user: a\n  snmp: {community: " + testCommunity + "}\n"
	containSwitches = "devices:\n  " + testSwitchA + ": {address: " + testSwitchAddress + ", type: switch}\n" +
		"  " + resolveSwitchB + ": {address: 192.0.2.25, type: switch}\n" +
		"  ups-a: {address: 192.0.2.21, type: ups}\n"
	containThird  = "00:00:5e:00:53:03"
	containPort   = "Gi1"
	containPlace  = testSwitchA + " " + containPort
	containOff    = testSwitchA + " " + containPort + " disable"
	containPortB  = "gi2"
	stateDisabled = "disabled"
)

// containment runs contain against switches whose port functions are fakes.
type containment struct {
	*audit

	// native are the port names the interfaces function of each switch lists, and access what the caller may
	// do on each device; calls are the changes port-state was asked for, and deafRoot a table no switch answers.
	native   map[string][]string
	access   map[string]config.Level
	deafRoot string
	calls    []string
}

func newContainment(t *testing.T, lan string) *containment {
	t.Helper()

	return newContainmentOf(t, lan, "")
}

// newContainmentOf adds devices to the configuration.
func newContainmentOf(t *testing.T, lan, devices string) *containment {
	t.Helper()

	test := &containment{
		audit:  newAudit(t, containGlobal+lan+containSwitches+devices),
		native: map[string][]string{testSwitchA: {containPort, "Gi24"}, resolveSwitchB: {"gi1", containPortB}},
		access: map[string]config.Level{}, deafRoot: "", calls: nil,
	}
	test.table()

	return test
}

func (c *containment) specs() []*action.Spec {
	return []*action.Spec{
		uniform.InterfacesSpec(
			config.KindSwitch,
			[]string{famX},
			"",
			func(_ context.Context, req *action.Request) error {
				ports := make([]uniform.Port, 0, len(c.native[req.Name]))
				for _, name := range c.native[req.Name] {
					ports = append(ports, uniform.Port{
						Name: name, Status: uniform.StatusUp, Speed: "1000 Mbit/s", Description: "", Connection: "",
					})
				}

				err := uniform.PrintPorts(req, ports)
				req.Printf("Counters are cumulative since reset; - means unavailable.")

				return err
			},
		),
		switches.PortStateSpec(famX, func(_ context.Context, req *action.Request) error {
			c.calls = append(
				c.calls,
				req.Name+" "+req.Args.String(switches.ParamPort)+" "+req.Args.String(uniform.ParamState),
			)
			req.Printf(
				"%s: %s: admin=%s (verified; not saved)",
				req.Name,
				req.Args.String(switches.ParamPort),
				stateDisabled,
			)

			return nil
		}),
	}
}

// contain runs the function as a caller allowed up to limit, and on each device what access says.
func (c *containment) contain(limit config.Level, args map[string]any) (string, error) {
	c.t.Helper()

	tested := c.functions()
	if c.deafRoot != "" {
		tested.connect = func(host string, options *snmpclient.Options) snmpclient.Agent {
			return deafAgent{Agent: c.agent(host, options), on: always, root: c.deafRoot, part: ""}
		}
	}

	return invoke(c.t, []action.Kind{
		{Resolve: fixedFamily(famX), Kind: config.KindSwitch, Families: []string{famX}},
	}, append(tested.specs(), c.specs()...), &action.Invocation{
		Config: c.cfg, Out: nil, Progress: nil, Args: testArgs(args), Device: "", Function: "contain", Limit: limit,
		Access: func(device *config.Device) config.Level {
			for name, level := range c.access {
				found, deviceErr := c.cfg.Device(name)
				if deviceErr == nil && found == device {
					return level
				}
			}

			return limit
		},
	})
}

func TestContainProposesThePortOfADeviceAndChangesNothing(t *testing.T) {
	t.Parallel()

	test := newContainment(t, "")
	test.table(testPrinter + " " + testPrinterMAC + " " + testInterface)

	output, err := test.contain(config.LevelRead, map[string]any{paramMAC: "0000.5E00.5301"})
	if err != nil {
		t.Fatalf("%v\n%s", err, output)
	}

	matchLines(t, output, []string{
		`^00:00:5e:00:53:01 \(192\.0\.2\.50\) hangs from sw-a port gi1, Gi1 for port-state, up, alone on the port$`,
		`^nothing changed\. Turning the port off cuts every host on it .* a restart of sw-a turns the port on again$`,
		`^to turn it off: contain with mac 00:00:5e:00:53:01 and confirm "sw-a Gi1", with write access to sw-a$`,
		`^to turn it on again: port-state of sw-a with port Gi1 and state enable$`,
	})

	// By its address, which the ARP table of this host gives one MAC address.
	output, err = test.contain(config.LevelRead, map[string]any{paramIP: testPrinter})
	if err != nil || !strings.HasPrefix(output, testPrinter+" is "+testPrinterMAC+" (ARP table of this host)\n") ||
		!strings.Contains(output, `confirm "`+containPlace+`"`) || len(test.calls) != 0 {
		t.Fatalf("by ip = %v, calls %q\n%s", err, test.calls, output)
	}

	// The hosts that share the port are named: they lose the network with it.
	output, err = test.contain(config.LevelRead, map[string]any{paramMAC: resolveMAC})
	if err != nil || !strings.Contains(output, "hangs from "+resolveSwitchB+" port "+containPortB+", "+containPortB+
		" for port-state, up, on a port that also holds "+containThird+", cut from the network with it\n") {
		t.Fatalf("shared = %v\n%s", err, output)
	}
}

func TestContainTurnsThePortOffOnlyWhenConfirmNamesItAndTheCallerMayWrite(t *testing.T) {
	t.Parallel()

	test := newContainment(t, "")
	confirmed := map[string]any{paramMAC: testPrinterMAC, paramConfirm: containPlace}

	// Read access does not reach confirm: contain is refused before it reads a switch, and port-state would
	// refuse it too.
	_, err := test.contain(config.LevelRead, confirmed)
	if !errors.Is(err, action.ErrDenied) || !strings.Contains(err.Error(), "contain with these arguments needs write") {
		t.Fatalf("read access = %v", err)
	}

	test.access[testSwitchA] = config.LevelRead

	_, err = test.contain(config.LevelWrite, confirmed)
	if !errors.Is(err, action.ErrDenied) || len(test.calls) != 0 {
		t.Fatalf("read access to the switch = %v, calls %q", err, test.calls)
	}

	delete(test.access, testSwitchA)

	// Another port than the one the device hangs from now, as after it moved.
	output, err := test.contain(config.LevelWrite, map[string]any{paramMAC: testPrinterMAC, paramConfirm: "sw-a Gi24"})
	if !errors.Is(err, errContain) || !strings.Contains(err.Error(), `hangs from "`+containPlace+`" now`) ||
		len(test.calls) != 0 {
		t.Fatalf("another port = %v, calls %q\n%s", err, test.calls, output)
	}

	output, err = test.contain(config.LevelWrite, confirmed)
	if err != nil || !slices.Equal(test.calls, []string{containOff}) {
		t.Fatalf("confirmed = %v, calls %q\n%s", err, test.calls, output)
	}

	matchLines(t, output, []string{
		`^00:00:5e:00:53:01 hangs from sw-a port gi1, Gi1 for port-state, up, alone on the port$`,
		`^sw-a: Gi1: admin=disabled \(verified; not saved\)$`,
		`^to turn it on again: port-state of sw-a with port Gi1 and state enable$`,
	})
}

// refusals are the ports and devices contain leaves alone, by what tells them apart.
func refusals() map[string]struct {
	lan, table, mac, why string
} {
	const printerLine = " " + testPrinterMAC + " " + testInterface

	return map[string]struct {
		lan, table, mac, why string
	}{
		"uplink": {
			lan: "  lan:\n    uplinks: [{switch: sw-b, port: gi2}]\n", mac: resolveMAC, table: "",
			why: "a port of global.lan.uplinks",
		},
		"shared port, by number": {
			lan: "  lan:\n    shared_ports: [{switch: sw-b, port: '2'}]\n", mac: resolveMAC, table: "",
			why: "a port of global.lan.shared_ports",
		},
		"crowded port": {
			lan: "  lan:\n    max_port_macs: 1\n", mac: resolveMAC, table: "",
			why: "holds 2 MAC addresses, more than global.lan.max_port_macs (1)",
		},
		"this host": {lan: "", mac: testOwnMAC, table: "", why: "is this host, its interface " + testInterface},
		"configured device": {
			lan:   "",
			mac:   testPrinterMAC,
			table: "192.0.2.21" + printerLine,
			why:   "is ups-a, a device of the configuration",
		},
		"dhcp server by MAC": {
			lan: "  lan:\n    dhcp_servers: ['" + testPrinterMAC + "']\n", mac: testPrinterMAC, table: "",
			why: "global.lan.dhcp_servers allows",
		},
		"gateway by address": {
			lan: "  lan:\n    gateways: [" + testPrinter + "]\n", mac: testPrinterMAC, table: testPrinter + printerLine,
			why: "global.lan.gateways allows",
		},
		"unknown": {lan: "", mac: testIntruderMAC, table: "", why: "no switch learned " + testIntruderMAC},
	}
}

func TestContainRefusesThePortsAndDevicesTheNetworkNeeds(t *testing.T) {
	t.Parallel()

	for name, refusal := range refusals() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			test := newContainment(t, refusal.lan)
			if refusal.table != "" {
				test.table(refusal.table)
			}

			// Refused the same with confirm, whatever it names.
			for _, args := range []map[string]any{
				{paramMAC: refusal.mac}, {paramMAC: refusal.mac, paramConfirm: resolveSwitchB + " " + containPortB},
			} {
				output, err := test.contain(config.LevelWrite, args)
				if !errors.Is(err, errContain) || !strings.Contains(err.Error(), refusal.why) || len(test.calls) != 0 {
					t.Fatalf("%v = %v, calls %q\n%s", args, err, test.calls, output)
				}
			}
		})
	}
}

// wantRefused fails unless contain refused, for a reason that holds why, without changing a port.
func (c *containment) wantRefused(err error, why string) {
	c.t.Helper()

	if !errors.Is(err, errContain) || !strings.Contains(err.Error(), why) || len(c.calls) != 0 {
		c.t.Fatalf("contain = %v, calls %q; want it refused: %s", err, c.calls, why)
	}
}

func TestContainRefusesWhenItCannotReadEverySwitch(t *testing.T) {
	t.Parallel()

	printer := map[string]any{paramMAC: testPrinterMAC}

	// sw-c does not answer: the nearest port may be behind it.
	silent := newContainmentOf(t, "", "  sw-c: {address: 192.0.2.26, type: switch}\n")
	_, err := silent.contain(config.LevelRead, printer)
	silent.wantRefused(err, "sw-c did not answer")

	// Without a switch to read, or without a community to read them with, there is no port to tell.
	alone := newContainment(t, "")
	alone.access[testSwitchA], alone.access[resolveSwitchB] = config.LevelNone, config.LevelNone
	_, err = alone.contain(config.LevelRead, printer)
	alone.wantRefused(err, "no switch you may read")

	alone = newContainment(t, "")
	alone.cfg.Global.SNMP.Community = ""
	_, err = alone.contain(config.LevelRead, printer)
	alone.wantRefused(err, "no switch was read")
}

// contain reads the switches as arp-audit does, whose name a cancelled contain gave.
func TestContainNamesItselfWhenItIsCancelled(t *testing.T) {
	t.Parallel()

	test := newContainment(t, "")

	req, _ := request(t, map[string]any{paramMAC: containThird})
	req.Config = test.cfg

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	err := test.functions().contain(ctx, req)
	if err == nil || !errors.Is(err, context.Canceled) || !strings.HasPrefix(err.Error(), "contain: ") {
		t.Fatalf("cancelled contain = %v", err)
	}
}

func TestContainGuessesNoPortName(t *testing.T) {
	t.Parallel()

	confirmed := map[string]any{paramMAC: testPrinterMAC, paramConfirm: testSwitchA + " 1"}

	// The web of the switch numbers its ports, which SNMP names another way.
	renamed := newContainment(t, "")
	renamed.native[testSwitchA] = []string{"1", "24"}
	_, err := renamed.contain(config.LevelWrite, confirmed)
	renamed.wantRefused(err, "is no single port")

	// SNMP gives the ports of the switch no name, and their numbers are not those of its web.
	unnamed := newContainment(t, "")
	unnamed.native[testSwitchA] = []string{"1", "24"}

	agent := unnamed.agents[testSwitchAddress]
	if agent == nil {
		t.Fatal("no agent of " + testSwitchA)
	}

	agent.Variables = slices.DeleteFunc(agent.Variables, func(found snmpclient.Variable) bool {
		return strings.HasPrefix("."+found.OID, ifName+".")
	})

	_, err = unnamed.contain(config.LevelWrite, confirmed)
	unnamed.wantRefused(err, "a port SNMP gives no name")
}

func TestContainTakesOneWholeMACAddressOrAnAddressOneHolds(t *testing.T) {
	t.Parallel()

	// An address two MAC addresses hold, as when one answers for the other.
	poisoned := newContainment(t, "")
	poisoned.table(resolveIP + " " + containThird + " " + testInterface)

	_, err := poisoned.contain(config.LevelRead, map[string]any{paramIP: resolveIP})
	poisoned.wantRefused(err, resolveIP+" has the MAC addresses "+resolveMAC+" (ARP table of "+resolveSwitchB+
		") and "+containThird+" (ARP table of this host)")

	_, err = poisoned.contain(config.LevelRead, map[string]any{paramIP: testMovedAddress})
	poisoned.wantRefused(err, "no ARP table of this host or of the switches holds "+testMovedAddress)

	for _, args := range []map[string]any{
		{}, {paramMAC: testPrinterMAC, paramIP: testPrinter}, {paramMAC: "00:00:5e"}, {paramMAC: "ff:ff:ff:ff:ff:ff"},
	} {
		_, err = poisoned.contain(config.LevelRead, args)
		if !errors.Is(err, action.ErrArguments) {
			t.Errorf("%v = %v; want ErrArguments", args, err)
		}
	}
}

// The configuration may give a device by a name, which its DHCP lease resolves here.
func TestContainRefusesADeviceConfiguredByName(t *testing.T) {
	t.Parallel()

	leases := filepath.Join(t.TempDir(), "dhcpd.leases")

	err := os.WriteFile(leases, []byte("lease "+testPrinter+" {\n  starts 1 2026/01/05 09:00:00;\n  ends never;\n"+
		"  cltt 1 2026/01/05 09:00:00;\n  binding state active;\n  hardware ethernet "+testPrinterMAC+";\n"+
		"  client-hostname \"rack-bmc\";\n}\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	names := "  dhcp: {type: isc-dhcpd, db: " + leases + "}\n  dns: {disabled: true}\n"
	test := newContainmentOf(t, names, "  bmc-a: {address: rack-bmc, type: bmc}\n")
	test.table(testPrinter + " " + testPrinterMAC + " " + testInterface)

	_, err = test.contain(config.LevelRead, map[string]any{paramMAC: testPrinterMAC})
	test.wantRefused(err, "is bmc-a, a device of the configuration, by its address "+testPrinter)

	// One whose name does not resolve may be any host, so the proposal tells it.
	test = newContainmentOf(t, names, "  bmc-b: {address: no-lease, type: bmc}\n")

	output, err := test.contain(config.LevelRead, map[string]any{paramMAC: testPrinterMAC})
	if err != nil || !strings.Contains(output, "the address of bmc-b is not known, so make sure that "+testPrinterMAC) {
		t.Fatalf("contain = %v\n%s", err, output)
	}
}

// A device the caller may not read is refused too, without its name.
func TestContainDoesNotNameADeviceTheCallerMayNotRead(t *testing.T) {
	t.Parallel()

	test := newContainmentOf(t, "  dns: {disabled: true}\n", "  bmc-a: {address: "+testPrinter+", type: bmc}\n"+
		"  bmc-b: {address: no-lease, type: bmc}\n")
	test.access["bmc-a"], test.access["bmc-b"] = config.LevelNone, config.LevelNone

	output, err := test.contain(config.LevelRead, map[string]any{paramMAC: resolveMAC})
	if err != nil || !strings.Contains(output, "so make sure that "+resolveMAC) || strings.Contains(output, "bmc-b") ||
		strings.Contains(output, "no-lease") {
		t.Fatalf("contain = %v\n%s", err, output)
	}

	test.table(testPrinter + " " + testPrinterMAC + " " + testInterface)

	output, err = test.contain(config.LevelRead, map[string]any{paramMAC: testPrinterMAC})
	test.wantRefused(err, "a device of the configuration, by its address "+testPrinter)

	if strings.Contains(err.Error()+output, "bmc-a") {
		t.Fatalf("contain names bmc-a: %v\n%s", err, output)
	}
}

// LLDP does not make a neighbor send its name, and an agent then may leave the object out: the port still leads to it.
func TestContainRefusesThePortOfANeighborWithoutAName(t *testing.T) {
	t.Parallel()

	test := newContainment(t, "")

	switchB, found := test.agents[testSwitchBAddress]
	if !found || switchB == nil {
		t.Fatal("newContainment lost sw-b")
	}

	switchB.Variables = append(switchB.Variables,
		variable(lldpRemChassisID+".0.2.5", snmpclient.TagHexString, "00005e0053b0"),
		variable(lldpRemPortID+".0.2.5", snmpclient.TagString, "gi9"))

	_, err := test.contain(config.LevelRead, map[string]any{paramMAC: resolveMAC})
	test.wantRefused(err, "no switch learned "+resolveMAC+" on a port without an LLDP neighbor")
}

// The ARP table of a switch tells the gateway as well as that of this host, and the refusal says who told it: a host
// that answers for the gateway holds its address too.
func TestContainRefusesTheGatewayASwitchTells(t *testing.T) {
	t.Parallel()

	test := newContainment(t, "  lan:\n    gateways: ["+resolveIP+"]\n")

	for _, args := range []map[string]any{{paramIP: resolveIP}, {paramMAC: resolveMAC}} {
		_, err := test.contain(config.LevelRead, args)
		test.wantRefused(err, "global.lan.gateways allows "+resolveIP+", which the ARP table of sw-b gives "+resolveMAC)
	}
}

// A switch without a forwarding table may hang from the port found, so the proposal tells it.
func TestContainTellsOfASwitchWithoutAForwardingTable(t *testing.T) {
	t.Parallel()

	test := newContainmentOf(t, "", "  sw-c: {address: 192.0.2.26, type: switch}\n")
	test.agents["192.0.2.26"] = snmpfake.With(
		map[string]string{dot1dBasePortIfIndex + ".1": "1", ifName + ".1": `"gi5"`},
	)

	output, err := test.contain(config.LevelRead, map[string]any{paramMAC: testPrinterMAC})
	if err != nil || !strings.Contains(output, "sw-c tells no port of any MAC address") {
		t.Fatalf("contain = %v\n%s", err, output)
	}
}

// No ARP table holds the device at that moment, but the lease that gives its address gives its MAC address too.
func TestContainRefusesTheMACAddressOfTheLeaseOfADevice(t *testing.T) {
	t.Parallel()

	leaseFile := filepath.Join(t.TempDir(), "dhcpd.leases")

	err := os.WriteFile(leaseFile, []byte("lease "+testPrinter+" {\n  starts 1 2026/01/05 09:00:00;\n  ends never;\n"+
		"  cltt 1 2026/01/05 09:00:00;\n  binding state active;\n  hardware ethernet "+testPrinterMAC+";\n"+
		"  client-hostname \"rack-bmc\";\n}\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	test := newContainmentOf(t, "  dhcp: {type: isc-dhcpd, db: "+leaseFile+"}\n  dns: {disabled: true}\n",
		"  bmc-a: {address: rack-bmc, type: bmc}\n")

	_, err = test.contain(config.LevelWrite, map[string]any{paramMAC: testPrinterMAC, paramConfirm: containPlace})
	test.wantRefused(err, "bmc-a, a device of the configuration, by its DHCP lease")
}

// A device configured by its address and silent in every ARP table is still known by its lease.
func TestContainRefusesTheLeaseOfADeviceConfiguredByAddress(t *testing.T) {
	t.Parallel()

	leases := filepath.Join(t.TempDir(), "leases")

	// 2026-01-05 11:00:00 UTC, an hour after the clock of the test.
	err := os.WriteFile(leases, []byte("1767610800 "+testPrinterMAC+" "+testCamera+" cam *\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	test := newContainmentOf(t, "  dhcp: {type: dnsmasq, db: "+leases+"}\n  dns: {disabled: true}\n",
		"  cam-1: {address: "+testCamera+", type: camera}\n")

	_, err = test.contain(config.LevelRead, map[string]any{paramMAC: testPrinterMAC})
	test.wantRefused(err, "is cam-1, a device of the configuration, by its DHCP lease")
}

// Two switches whose link LLDP does not tell, each with as many addresses on the port: one of them is the link.
func TestContainRefusesATieBetweenTwoSwitches(t *testing.T) {
	t.Parallel()

	tied := func(lan string) *containment {
		test := newContainment(t, lan)

		agent := test.agents[testSwitchAddress]
		if agent == nil {
			t.Fatal("no agent of " + testSwitchA)
		}

		agent.Variables = slices.DeleteFunc(agent.Variables, func(found snmpclient.Variable) bool {
			return strings.HasPrefix("."+found.OID, lldpRemEntry)
		})

		return test
	}

	test := tied("")
	_, err := test.contain(config.LevelRead, map[string]any{paramMAC: resolveMAC})
	test.wantRefused(err, "which hold as many MAC addresses")

	test = tied("  lan: {uplinks: [{switch: sw-a, port: gi24}]}\n")

	// The other address of the port is told, as turning it off cuts that one too.
	output, err := test.contain(config.LevelRead, map[string]any{paramMAC: resolveMAC})
	if err != nil || !strings.Contains(output, resolveSwitchB+" "+containPortB) ||
		!strings.Contains(output, containThird) {
		t.Fatalf("contain with the link in uplinks = %v\n%s", err, output)
	}
}
