package network

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
	"github.com/inode64/netbrida/internal/transport/snmpclient/snmpfake"
)

const (
	lldpRemChassisID = lldpRemEntry + "." + lldpChassisColumn
	lldpRemPortID    = lldpRemEntry + "." + lldpPortIDColumn
	lldpRemPortDesc  = lldpRemEntry + "." + lldpPortDescColumn
	lldpRemSysName   = lldpRemEntry + "." + lldpSysNameColumn
)

const locateConfig = `global:
  user: admin
  password: Secret123
  snmp:
    community: fixture-ro
devices:
  sw-a:
    address: 192.0.2.20
    type: switch
  sw-b:
    address: 192.0.2.25
    type: switch
  sw-c:
    address: 192.0.2.26
    type: switch
  sw-d:
    address: 192.0.2.27
    type: switch
    tags: [jetstream]
  ups-a:
    address: 192.0.2.21
    type: ups
`

// locateAgents are two switches linked by LLDP, sw-a port 24 to sw-b port 1, with documentation MAC
// addresses: sw-a keeps a Q-BRIDGE table in VLAN 10 and sw-b only the BRIDGE-MIB one; the device on port 1
// of sw-a speaks LLDP. Behind port 2 of sw-b
// hang two addresses, and sw-b knows the IP address of one by ARP; sw-c does not answer. sw-d is a
// JetStream switch, which names no interface of its bridge ports.
func locateAgents() map[string]*snmpfake.Agent {
	text := snmpclient.TagString

	return map[string]*snmpfake.Agent{
		testSwitchAddress: {Variables: []snmpclient.Variable{
			variable(dot1dBasePortIfIndex+".1", snmpclient.TagInteger, "1"),
			variable(dot1dBasePortIfIndex+".24", snmpclient.TagInteger, "24"),
			variable(ifName+".1", text, "gi1"),
			variable(ifName+".24", text, "gi24"),
			variable(
				ifOperStatus+".1",
				snmpclient.TagInteger,
				"1",
			),
			variable(ifHighSpeed+".1", snmpclient.TagGauge32, "1000"),
			// An agent sends text with an accent in hexadecimal.
			variable(ifAlias+".1", snmpclient.TagHexString, hex.EncodeToString([]byte("printer café"))),
			variable(dot1qTpFdbPort+".10.0.0.94.0.83.1", snmpclient.TagInteger, "1"),
			variable(dot1qTpFdbPort+".10.0.0.94.0.83.2", snmpclient.TagInteger, "24"),
			variable(dot1qTpFdbPort+".10.0.0.94.0.83.3", snmpclient.TagInteger, "24"),
			variable(dot1qTpFdbPort+".10.0.0.94.0.83.9", snmpclient.TagInteger, "0"),
			variable(lldpRemSysName+".0.24.1", text, "sw-b"),
			variable(lldpRemPortDesc+".0.24.1", text, "gi1"),
			// The device itself speaks LLDP on port 1.
			variable(lldpRemSysName+".0.1.2", snmpclient.TagHexString, hex.EncodeToString([]byte("printer-café"))),
			variable(lldpRemPortID+".0.1.2", text, "eth0"),
			variable(lldpRemChassisID+".0.1.2", snmpclient.TagHexString, "00005e005301"),
		}},
		testSwitchBAddress: {Variables: []snmpclient.Variable{
			variable(dot1dBasePortIfIndex+".1", snmpclient.TagInteger, "1"),
			variable(dot1dBasePortIfIndex+".2", snmpclient.TagInteger, "2"),
			variable(ifName+".1", text, "gi1"),
			variable(ifName+".2", text, "gi2"),
			variable(
				ifOperStatus+".2",
				snmpclient.TagInteger,
				"1",
			),
			variable(ifHighSpeed+".2", snmpclient.TagGauge32, "100"),
			variable(dot1dTpFdbPort+".0.0.94.0.83.1", snmpclient.TagInteger, "1"),
			variable(dot1dTpFdbPort+".0.0.94.0.83.2", snmpclient.TagInteger, "2"),
			variable(dot1dTpFdbPort+".0.0.94.0.83.3", snmpclient.TagInteger, "2"),
			variable(lldpRemSysName+".0.1.4", text, testSwitchA),
			variable(lldpRemPortID+".0.1.4", text, "gi24"),
			variable(ipNetToPhysicalPhysAddress+".2.1.4.192.0.2.51", snmpclient.TagHexString, "00005e005302"),
		}},
		"192.0.2.27": {Variables: []snmpclient.Variable{
			variable(ifName+".49153", text, "gigabitEthernet 1/0/1"),
			variable(dot1qTpFdbPort+".1.2.0.94.0.83.7", snmpclient.TagInteger, "1"),
		}},
	}
}

// locateFiles writes an OUI file of hwdata and an ARP table of this host that holds 192.0.2.50.
func locateFiles(t *testing.T) (string, string) {
	t.Helper()

	dir := t.TempDir()
	oui := filepath.Join(dir, "oui.txt")
	arp := filepath.Join(dir, "arp")

	for path, text := range map[string]string{
		oui: "OUI/MA-L\t\tOrganization\n00-00-5E   (hex)\t\tICANN, IANA Department\n" +
			"00005E     (base 16)\t\tICANN, IANA Department\n",
		arp: "IP address       HW type     Flags       HW address            Mask     Device\n" +
			"192.0.2.50       0x1         0x2         00:00:5E:00:53:01     *        eth0\n" +
			"192.0.2.52       0x1         0x0         00:00:00:00:00:00     *        eth0\n",
	} {
		err := os.WriteFile(path, []byte(text), 0o600)
		if err != nil {
			t.Fatal(err)
		}
	}

	return oui, arp
}

func runLocate(t *testing.T, args map[string]any) (string, error) {
	t.Helper()

	cfg, err := config.Parse([]byte(locateConfig))
	if err != nil {
		t.Fatal(err)
	}

	oui, arp := locateFiles(t)
	functions := &functions{
		knock:   nil,
		dhcp:    nil,
		dns:     nil,
		poison:  nil,
		ipv6:    nil,
		hostKey: nil, certificate: nil, redirects: nil, sip: nil,
		connect:     answering(locateAgents()),
		probe:       func(context.Context, string, string) bool { return false },
		arp:         arp,
		vendorFiles: []string{filepath.Join(t.TempDir(), "missing"), oui},
		own:         nil,
		now:         nil,
		wait:        nil,
		sys:         "",
		listen:      nil,
		leaseFiles:  nil,
	}

	return invoke(t, nil, functions.specs(), &action.Invocation{
		Config: cfg, Out: nil, Progress: nil, Access: nil, Args: testArgs(args), Device: "", Function: locateName,
		Limit: config.LevelRead,
	})
}

const locateHeader = "MAC                VENDOR                  SWITCH  PORT  STATE  VLAN  DESCRIPTION   NOTE\n"

func locateNeighbors() string {
	return "neighbors:\n  sw-a: gi1 -> printer-café eth0; gi24 -> sw-b gi1\n  sw-b: gi1 -> sw-a gi24\n" +
		"  sw-d: none by LLDP\n" +
		"no answer from sw-c: walk " + dot1dBasePortIfIndex + ": request timeout\n"
}

func TestLocateFindsTheEdgePortFirst(t *testing.T) {
	t.Parallel()

	for mac, want := range map[string]string{
		"00-00-5E-00-53-01": locateHeader +
			"00:00:5e:00:53:01  ICANN, IANA Department  sw-a    gi1   up 1G  10    printer café  LLDP: printer-café eth0\n" +
			"00:00:5e:00:53:01  ICANN, IANA Department  sw-b    gi1   -      -                   uplink to sw-a gi24\n" +
			locateNeighbors(),
		"53:02": "MAC                VENDOR                  SWITCH  PORT  STATE    VLAN  DESCRIPTION  NOTE\n" +
			"00:00:5e:00:53:02  ICANN, IANA Department  sw-b    gi2   up 100M  -                  " +
			"2 addresses on the port\n" +
			"00:00:5e:00:53:02  ICANN, IANA Department  sw-a    gi24  -        10                 uplink to sw-b gi1\n" +
			locateNeighbors(),
		"0000.5e00.53ff": "no switch has learned a MAC address matching \"0000.5e00.53ff\"\n" + locateNeighbors(),
		"": "neighbors:\n  sw-a (3 addresses): gi1 -> printer-café eth0; gi24 -> sw-b gi1\n" +
			"  sw-b (3 addresses): gi1 -> sw-a gi24\n" +
			"  sw-d (1 addresses): none by LLDP\n" +
			"no answer from sw-c: walk " + dot1dBasePortIfIndex + ": request timeout\n",
	} {
		args := map[string]any{}
		if mac != "" {
			args[paramMAC] = mac
		}

		output, err := runLocate(t, args)
		if err != nil || output != want {
			t.Errorf("locate %q = %v\n%s\nwant\n%s", mac, err, output, want)
		}
	}

	for _, mac := range []string{"zz:00", "0", strings.Repeat("ab", 7)} {
		_, err := runLocate(t, map[string]any{paramMAC: mac})
		if !errors.Is(err, action.ErrArguments) {
			t.Errorf("locate %q error = %v; want ErrArguments", mac, err)
		}
	}
}

func TestLocateResolvesAnIPAddressByARP(t *testing.T) {
	t.Parallel()

	for address, first := range map[string]string{
		"192.0.2.50": "192.0.2.50 is 00:00:5e:00:53:01 (ARP table of this host)\n",
		resolveIP:    "192.0.2.51 is 00:00:5e:00:53:02 (ARP table of sw-b)\n",
		"192.0.2.52": "no ARP table of this host or of the switches holds 192.0.2.52",
	} {
		output, err := runLocate(t, map[string]any{"ip": address})
		if err != nil || !strings.HasPrefix(output, first) || !strings.HasSuffix(output, locateNeighbors()) {
			t.Errorf("locate --ip %s = %v\n%s", address, err, output)
		}
	}

	for _, args := range []map[string]any{{"ip": "192.0.2"}, {"ip": "192.0.2.50", paramMAC: "53:01"}} {
		_, err := runLocate(t, args)
		if !errors.Is(err, action.ErrArguments) {
			t.Errorf("locate %v error = %v; want ErrArguments", args, err)
		}
	}
}

func TestLocateNamesTheBridgePortsOfJetStream(t *testing.T) {
	t.Parallel()

	output, err := runLocate(t, map[string]any{paramMAC: "53:07", paramTag: []string{"jetstream"}})
	if err != nil || !strings.Contains(output, "sw-d    gigabitEthernet 1/0/1") {
		t.Fatalf("locate on JetStream = %v\n%s", err, output)
	}

	if vendorOf(map[string]string{}, "02:00:5e:00:53:01") != "(local)" {
		t.Fatal("a locally administered address got a maker")
	}

	for line, want := range map[string]string{
		"00005E     (base 16)\t\tICANN, IANA Department": "ICANN, IANA Department",
		"00005E ICANN": "ICANN",
	} {
		if _, name := ouiLine(line); name != want {
			t.Errorf("ouiLine(%q) = %q; want %q", line, name, want)
		}
	}
}

// The kernel writes the flags of a permanent entry, such as one arp -s added, as ATF_PERM|ATF_COM: it is
// complete too. An incomplete one has no address yet, and a published one (arp -s ... pub) is this host
// answering for another address.
func TestLocalMACTakesEveryCompleteEntry(t *testing.T) {
	t.Parallel()

	arp := filepath.Join(t.TempDir(), "arp")

	err := os.WriteFile(arp, []byte("IP address       HW type     Flags       HW address            Mask     Device\n"+
		"192.0.2.60       0x1         0x2         00:00:5E:00:53:01     *        eth0\n"+
		"192.0.2.61       0x1         0x6         00:00:5E:00:53:02     *        eth0\n"+
		"192.0.2.62       0x1         0x0         00:00:00:00:00:00     *        eth0\n"+
		"192.0.2.63       0x1         0xc         00:00:5E:00:53:03     *        eth0\n"+
		"192.0.2.64       0x1         0x2         not-a-mac             *        eth0\n"+
		"192.0.2.65 0x1 0x2\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	for address, want := range map[string]string{
		"192.0.2.60": "00:00:5e:00:53:01", "192.0.2.61": "00:00:5e:00:53:02", "192.0.2.62": "",
		"192.0.2.63": "", "192.0.2.64": "", "192.0.2.65": "",
	} {
		if got := localMAC(arp, netip.MustParseAddr(address)); got != want {
			t.Errorf("localMAC(%s) = %q; want %q", address, got, want)
		}
	}
}

// A host in two VLANs, such as a hypervisor with tagged VLANs, is learned once in each: it is still one
// address, neither a sign of a switch behind the port nor two addresses of the switch.
func TestLocateCountsAddressesNotEntries(t *testing.T) {
	t.Parallel()

	found := &bridge{
		err:        nil,
		lldpErr:    nil,
		arpErr:     nil,
		ports:      map[int]string{3: "gi3"},
		interfaces: map[int]int{3: 3},
		members:    nil,
		arp:        "",
		aggregate:  "",
		neighbors:  nil,
		macs: []sighting{
			{mac: "00:00:5e:00:53:10", vlan: "10", port: 3}, {mac: "00:00:5e:00:53:10", vlan: "20", port: 3},
		},
	}

	for _, line := range sightingRows("", 0, testSwitchA, found) {
		if line.note != "" {
			t.Errorf("row %+v has a note; want none", line)
		}
	}

	var out bytes.Buffer

	cfg, err := config.Parse([]byte(locateConfig))
	if err != nil {
		t.Fatal(err)
	}

	req := action.NewRequest(cfg, "", nil, action.NewArgs(), secret.NewMasker(&out))
	printNeighbors(req, true, []member{{device: nil, name: testSwitchA}}, []bridge{*found})

	err = req.Masker.Flush()
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(out.String(), testSwitchA+" (1 addresses)") {
		t.Errorf("neighbors = %q; want 1 address on %s", out.String(), testSwitchA)
	}
}

// A TP-Link SG3428 gives its bridge ports by ifIndex and its Q-BRIDGE table by port; a switch whose port 3
// is a bridge port keeps the numbers it gives.
func TestForwardingTakesThePortsOfAnSG3428(t *testing.T) {
	t.Parallel()

	reader := &switchReader{state: t.TempDir(), host: testSwitchAddress, agent: snmpfake.With(map[string]string{
		dot1qTpFdbPort + ".1.0.0.94.0.83.1": "3", dot1qTpFdbPort + ".1.0.0.94.0.83.2": "32769",
		dot1qTpFdbPort + ".1.0.0.94.0.83.3": "7",
	})}

	for _, test := range []struct {
		interfaces map[int]int
		want       int
	}{
		{interfaces: map[int]int{49155: 49155, 32769: 32769, 3: 3}, want: 3},
		{interfaces: map[int]int{49155: 49155, 32769: 32769}, want: 49155},
	} {
		macs, err := forwarding(t.Context(), reader, test.interfaces)
		if err != nil {
			t.Fatal(err)
		}

		got := map[string]int{}
		for _, seen := range macs {
			got[seen.mac] = seen.port
		}

		want := map[string]int{"00:00:5e:00:53:01": test.want, "00:00:5e:00:53:02": 32769, "00:00:5e:00:53:03": 7}
		if !maps.Equal(got, want) {
			t.Errorf("ports with bridge ports %v = %v; want %v", test.interfaces, got, want)
		}
	}
}

// A switch whose forwarding table is not used tells why, whether an address was asked for or not.
func TestLocateTellsWhyATableIsNotUsed(t *testing.T) {
	t.Parallel()

	agents := locateAgents()

	agent, known := agents[testSwitchAddress]
	if !known {
		t.Fatal("no agent of the switch")
	}

	agent.Variables = append(agent.Variables,
		variable(dot1dBasePortIfIndex+".40", snmpclient.TagInteger, "40"),
		variable(ifName+".40", snmpclient.TagString, "port-channel 1"),
		variable(ifOperStatus+".40", snmpclient.TagInteger, "1"))

	cfg, err := config.Parse([]byte(locateConfig))
	if err != nil {
		t.Fatal(err)
	}

	tested := fake()
	tested.connect = answering(agents)
	_, tested.arp = locateFiles(t)

	for _, args := range []map[string]any{{paramMAC: resolveMAC}, {}} {
		output, err := invoke(t, nil, tested.specs(), &action.Invocation{
			Config: cfg, Out: nil, Progress: nil, Access: nil, Args: testArgs(args), Device: "", Function: locateName,
			Limit: config.LevelRead,
		})
		if err != nil {
			t.Fatal(err)
		}

		if strings.Count(output, "never names port-channel 1") != 1 || strings.Contains(output, "(0 addresses)") ||
			!strings.Contains(output, testSwitchA+": gi1 -> printer-café eth0") {
			t.Errorf("locate %v does not tell once why %s has no table:\n%s", args, testSwitchA, output)
		}
	}
}

// A NAS that speaks LLDP on both links of its aggregation is the neighbor, not something behind it.
func TestLocateFindsADeviceOnItsAggregation(t *testing.T) {
	t.Parallel()

	const own = "00:00:5e:00:53:77"

	values := aggregatedSwitch("nas-1")
	for _, port := range []string{"27", "28"} {
		values[lldpRemChassisID+".0."+port+".1"] = "0x00005e005377"
	}

	values[dot1qTpFdbPort+".1.0.0.94.0.83.119"] = "32769"
	audit := newAudit(t, loopConfig)
	audit.agents = map[string]*snmpfake.Agent{testSwitchAddress: snmpfake.With(values)}
	audit.table()

	output, err := audit.function("locate", map[string]any{paramMAC: own, paramDevices: []string{testSwitchA}})
	if err != nil || !strings.Contains(output, "LLDP: nas-1 gi27") {
		t.Fatalf("locate = %v\n%s", err, output)
	}
}
