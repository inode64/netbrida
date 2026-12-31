package snmpports

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
	"github.com/inode64/netbrida/internal/transport/snmpclient/snmpfake"
)

const testCommunity = "Comm7x9"

func run(t *testing.T, fake *snmpfake.Agent, community, name string) (string, error) {
	t.Helper()

	return runWith(t, fake, community, name, action.NewArgs(), nil)
}

// runWith runs name with args; wait stands for the pause between two readings.
func runWith(
	t *testing.T, fake snmpclient.Agent, community, name string, args action.Args,
	wait func(context.Context, time.Duration) error,
) (string, error) {
	t.Helper()

	text := "global:\n  user: admin\n  password: Secret123\n"
	if community != "" {
		text += "  snmp:\n    community: " + community + "\n"
	}

	cfg, err := config.Parse([]byte(text + "devices:\n  sw1:\n    address: 192.0.2.1\n    type: switch\n"))
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer

	req := action.NewRequest(cfg, "sw1", cfg.Devices["sw1"], args, secret.NewMasker(&out))
	functions := &functions{connect: func(host string, options *snmpclient.Options) snmpclient.Agent {
		if host != "192.0.2.1" || options.Community != community {
			t.Errorf("connect(%s, %q)", host, options.Community)
		}

		return fake
	}, wait: wait}

	for _, spec := range functions.specs() {
		if spec.Name == name {
			err = spec.Run(t.Context(), req)
		}
	}

	flushErr := req.Masker.Flush()
	if flushErr != nil {
		t.Fatal(flushErr)
	}

	return out.String(), err
}

func TestErrorsListsEthernetPortsOnly(t *testing.T) {
	t.Parallel()

	lines := []string{
		ifType + ".1 6", ifType + ".2 6", ifType + ".100 135",
		ifName + `.1 "Gi1/0/1"`, ifName + `.2 "Gi1/0/2"`, ifName + `.100 "vlan100"`, ifAlias + `.2 "Uplink"`,
		ifOperStatus + ".1 1", ifOperStatus + ".2 2",
		fcsErrors + ".1 0", fcsErrors + ".2 17", ifInErrors + ".1 0", ifInErrors + ".2 17",
		ifInDiscards + ".1 0", ifInDiscards + ".2 0", ifOutErrors + ".1 0", ifOutErrors + ".2 0",
		ifOutDiscard + ".1 0", ifOutDiscard + ".2 3",
	}
	agent := snmpfake.Lines(lines...)

	output, err := run(t, agent, testCommunity, "errors")
	if err != nil {
		t.Fatal(err)
	}

	want := "sw1: 1 of 2 Ethernet ports have errors or discards\n" +
		"PORT     STATUS  CRC  IN-ERRORS  IN-DISCARDS  OUT-ERRORS  OUT-DISCARDS  DESCRIPTION\n" +
		"Gi1/0/1  up      0    0          0            0           0\n" +
		"Gi1/0/2  down    17   17         0            0           3             Uplink\n"
	if output != want || agent.Largest() > getSize {
		t.Fatalf("errors output = %q, largest GET %d", output, agent.Largest())
	}
}

func TestErrorsOnlyCountsValidNonzeroCounters(t *testing.T) {
	t.Parallel()

	agent := snmpfake.Lines(
		ifType+".1 6", ifName+`.1 "Gi1"`, ifOperStatus+".1 1",
		ifType+".2 6", ifName+`.2 "Gi2"`, ifOperStatus+".2 1",
		fcsErrors+`.1 "N/A"`, ifInErrors+".1 -1", ifOutErrors+`.1 "000"`,
		ifInDiscards+".1 18446744073709551616", ifOutDiscard+".2 12",
	)

	output, err := run(t, agent, testCommunity, "errors")
	if err != nil {
		t.Fatal(err)
	}

	flat := strings.Join(strings.Fields(output), " ")
	if !strings.Contains(flat, "1 of 2 Ethernet ports have errors or discards") ||
		!strings.Contains(flat, "Gi1 up - - - 0 -") || !strings.Contains(flat, "Gi2 up - - - - 12") {
		t.Fatalf("invalid counters were reported as errors:\n%s", output)
	}
}

func TestPoEReadsTPLinkPortsAndBudget(t *testing.T) {
	t.Parallel()

	// TP-Link numbers ifIndex from 49153 and indexes its PoE table by port number.
	output, err := run(t, snmpfake.Lines(
		ifType+".49153 6", ifType+".49154 6",
		ifName+`.49153 "gigabitEthernet 1/0/1"`, ifName+`.49154 "gigabitEthernet 1/0/2"`,
		pethAdmin+".1.1 1", pethAdmin+".1.2 1", pethDetection+".1.1 3", pethDetection+".1.2 2",
		pethClass+".1.1 5", pethClass+".1.2 1",
		tplinkPortStatus+".1 1", tplinkPortStatus+".2 0", tplinkPortPower+".1 65", tplinkPortPower+".2 0",
		tplinkPortClass+".1 4", tplinkPortClass+".2 7", tplinkPowerStatus+".1 2", tplinkPowerStatus+".2 0",
		tplinkGlobal+".1.0 1250", tplinkGlobal+".3.0 65", tplinkGlobal+".4.0 1185",
	), testCommunity, "poe")
	if err != nil {
		t.Fatal(err)
	}

	want := "PoE budget: 6.5 W used of 125.0 W, 118.5 W left\n" +
		"PSE/PORT  NAME                   POE       STATUS      CLASS  WATTS\n" +
		"1/1       gigabitEthernet 1/0/1  enabled   delivering  4      6.5\n" +
		"1/2       gigabitEthernet 1/0/2  disabled  off         -      0.0\n"
	if output != want {
		t.Fatalf("poe output = %q", output)
	}
}

func TestPoEReadsDLinkWatts(t *testing.T) {
	t.Parallel()

	output, err := run(t, snmpfake.Lines(
		ifType+".1 6", ifName+`.1 "1/0/1"`,
		pethAdmin+".1.1 1", pethDetection+".1.1 3", pethClass+".1.1 3", dlinkPortPower+".1.1 4300",
		pethPower+".1 370", pethOperStatus+".1 1", pethConsumption+".1 4",
	), testCommunity, "poe")
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(output, "PSE 1: on, 4 W used of 370 W\n") ||
		!strings.Contains(output, "1/1       1/0/1  enabled  delivering  2      4.3\n") {
		t.Fatalf("poe output = %q", output)
	}

	output, err = run(t, snmpfake.Lines(ifType+".1 6"), testCommunity, "poe")
	if err != nil || !strings.Contains(output, "no PoE port reported") {
		t.Fatalf("poe without PoE = %q, %v", output, err)
	}
}

// DGS-1210 F switches report the ports that deliver power as searching in POWER-ETHERNET-MIB, with an
// operational state 0 of the supply; their own table has the state, the watts and the class as text.
func TestPoEPrefersTheDLinkFTable(t *testing.T) {
	t.Parallel()

	output, err := run(t, snmpfake.Lines(
		ifType+".1 6", ifType+".2 6", ifName+`.1 "Slot0/1"`, ifName+`.2 "Slot0/2"`,
		pethAdmin+".1.1 1", pethAdmin+".1.2 1", pethDetection+".1.1 2", pethDetection+".1.2 1",
		pethClass+".1.1 4", pethClass+".1.2 1",
		pethPower+".1 65", pethOperStatus+".1 0", pethConsumption+".1 5",
		dlinkFPortStatus+`.1.1 "POWER ON"`, dlinkFPortStatus+`.1.2 "POWER OFF"`,
		dlinkFPortWatts+`.1.1 "4.5"`, dlinkFPortWatts+`.1.2 "0.0"`,
		dlinkFPortClass+`.1.1 "Class 3"`, dlinkFPortClass+`.1.2 "N/A "`,
	), testCommunity, "poe")
	if err != nil {
		t.Fatal(err)
	}

	want := "PSE 1: state 0 unknown, 5 W used of 65 W\n" +
		"PSE/PORT  NAME     POE      STATUS      CLASS  WATTS\n" +
		"1/1       Slot0/1  enabled  delivering  3      4.5\n" +
		"1/2       Slot0/2  enabled  off         -      0.0\n"
	if output != want {
		t.Fatalf("poe output = %q", output)
	}
}

func TestOpticsConvertsEachTable(t *testing.T) {
	t.Parallel()

	tables := sources()
	tplinkDDM, dlinkDDM, bdcomDDM := tables[0].columns, tables[1].columns, tables[2].columns

	output, err := run(t, snmpfake.Lines(
		ifType+".25 6", ifType+".26 6", ifName+`.25 "Gi0/25"`, ifName+`.26 "Gi0/26"`,
		// FS (BDCOM): no received power reported.
		bdcomDDM[0]+".25 10240", bdcomDDM[1]+".25 33000", bdcomDDM[2]+".25 3000", bdcomDDM[3]+".25 -250",
		bdcomDDM[4]+".25 -65535",
		// D-Link: no light at all on the receiver.
		dlinkDDM[0]+".26 41500", dlinkDDM[1]+".26 330", dlinkDDM[2]+".26 6", dlinkDDM[3]+".26 5012",
		dlinkDDM[4]+".26 0",
		// TP-Link: the table names its port; "--" for a value it lacks.
		tplinkDDMPort+`.49177 "1/0/25"`, tplinkDDM[0]+`.49177 "35.5"`, tplinkDDM[3]+`.49177 "0.2512"`,
		tplinkDDM[4]+`.49177 "--"`,
	), testCommunity, "optics")
	if err != nil {
		t.Fatal(err)
	}

	want := "PORT    TEMPERATURE  VOLTAGE  BIAS    TX        RX\n" +
		"Gi0/25  40.0 C       3.30 V   6.0 mA  -2.5 dBm  -\n" +
		"Gi0/26  41.5 C       3.30 V   6.0 mA  -3.0 dBm  no light\n" +
		"1/0/25  35.5 C       -        -       -6.0 dBm  -\n"
	if output != want {
		t.Fatalf("optics output = %q", output)
	}
}

func TestFunctionsNeedACommunity(t *testing.T) {
	t.Parallel()

	_, err := run(t, snmpfake.Lines(), "", "errors")
	if !errors.Is(err, action.ErrNoCommunity) {
		t.Fatalf("errors without community error = %v; want action.ErrNoCommunity", err)
	}

	_, err = run(t, snmpfake.Lines(ifType+".7 135"), testCommunity, "errors")
	if !errors.Is(err, errNoPorts) {
		t.Fatalf("errors without Ethernet ports error = %v; want errNoPorts", err)
	}
}

func TestNamedMatchesTheIndexOrTheOnlyPortNumber(t *testing.T) {
	t.Parallel()

	const portFive = "Port 5"

	list := []port{
		{identified: true, name: gigabitPortOne, alias: "", status: "", index: 49153},
		{identified: true, name: "gigabitEthernet 1/0/11", alias: "", status: "", index: 49163},
		{identified: true, name: "gigabitEthernet 2/0/1", alias: "", status: "", index: 49205},
		{identified: true, name: portFive, alias: "", status: "", index: 5},
		// As a TP-Link SG2210MP, which reports its VLAN interface as Ethernet.
		{identified: true, name: "Vlan-interface1", alias: "", status: "", index: 1},
	}

	for _, test := range []struct {
		want          string
		group, number int
	}{
		{want: "gigabitEthernet 1/0/11", group: 0, number: 11},
		{want: portFive, group: 0, number: 5},
		{want: "Vlan-interface1", group: 0, number: 1},
		{want: "", group: 0, number: 3},
		{want: gigabitPortOne, group: 1, number: 1},
		{want: "gigabitEthernet 2/0/1", group: 2, number: 1},
		{want: portFive, group: 1, number: 5},
	} {
		if got := named(list, test.group, test.number); got != test.want {
			t.Errorf("named(%d, %d) = %q; want %q", test.group, test.number, got, test.want)
		}
	}
}

// The names are those of TestInterfacesJoinCountersByNameAndKeepNativeDetails: Vlan-interface1 ends in 1 too.
func TestPortNamesWithTheirMediumAreFound(t *testing.T) {
	t.Parallel()

	lines := []string{
		ifType + ".49153 6", ifType + ".49154 6", ifType + ".1 6",
		ifName + `.49153 "gigabitEthernet 1/0/1 : copper"`, ifName + `.49154 "gigabitEthernet 1/0/2 : copper"`,
		ifName + `.1 "Vlan-interface1"`, ifOperStatus + ".49153 1", ifAdminStatus + ".49153 1",
		pethAdmin + ".1.1 1", pethAdmin + ".1.2 1", pethDetection + ".1.1 3", pethDetection + ".1.2 2",
		tplinkPortStatus + ".1 1", tplinkPortStatus + ".2 0", tplinkPortPower + ".1 65", tplinkPortPower + ".2 0",
	}

	output, err := run(t, snmpfake.Lines(lines...), testCommunity, "poe")
	if err != nil || strings.Contains(output, "Vlan-interface1") || strings.Count(output, "gigabitEthernet") != 2 {
		t.Errorf("poe = %v\n%s", err, output)
	}

	args := action.NewArgs()
	args.Set("port", "gigabitEthernet 1/0/1 : copper")

	output, err = runWith(t, snmpfake.Lines(lines...), testCommunity, diagnoseName, args,
		func(context.Context, time.Duration) error { return nil })
	if err != nil || !strings.Contains(output, "watts=6.5") {
		t.Errorf("diagnose-port = %v\n%s", err, output)
	}
}
