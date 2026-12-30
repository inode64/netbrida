package snmpports

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
	"github.com/inode64/netbrida/internal/transport/snmpclient/snmpfake"
)

const gigabitPortOne = "gigabitEthernet 1/0/1"

func interfaceFixture() []uniform.Port {
	return []uniform.Port{
		{
			Name:        "Gi1/0/1",
			Status:      uniform.StatusUp,
			Speed:       "1000M Full",
			Description: "Native label",
			Connection:  "copper",
		},
		{Name: "Gi1/0/2", Status: uniform.StatusDown, Speed: "", Description: "", Connection: "fiber"},
		{Name: "7", Status: uniform.StatusUp, Speed: "", Description: "", Connection: ""},
	}
}

func runInterfaces(ctx context.Context, t *testing.T, client snmpclient.Agent, community string,
	list []uniform.Port,
) (string, error) {
	t.Helper()

	cfg, err := config.Parse(
		[]byte(
			"global:\n  user: admin\n  snmp:\n    community: " + community +
				"\ndevices:\n  sw1:\n    type: switch\n    address: 192.0.2.1\n",
		),
	)
	if err != nil {
		t.Fatal(err)
	}

	var output bytes.Buffer

	req := action.NewRequest(cfg, "sw1", cfg.Devices["sw1"], action.NewArgs(), secret.NewMasker(&output))
	functions := &functions{connect: func(string, *snmpclient.Options) snmpclient.Agent { return client }, wait: nil}
	err = functions.printPorts(ctx, req, list)

	flush := req.Masker.Flush()
	if flush != nil {
		t.Fatal(flush)
	}

	return output.String(), err
}

func TestInterfacesJoinCountersByNameAndKeepNativeDetails(t *testing.T) {
	t.Parallel()

	client := snmpfake.Lines(
		ifType+".49153 6", ifType+".49154 6", ifType+".107 6", ifType+".1 6",
		ifName+`.49153 "gigabitEthernet 1/0/1 : copper"`, ifName+`.49154 "gigabitEthernet 1/0/2"`,
		ifName+`.107 "Slot0/7"`, ifName+`.1 "Vlan-interface1"`,
		ifAlias+`.49153 "SNMP label"`, ifAlias+`.49154 "Spare"`, ifAlias+`.107 "Optical uplink"`,
		ifOperStatus+".49153 1", ifOperStatus+".49154 2", ifOperStatus+".107 1",
		fcsErrors+".49153 0", ifInErrors+".49153 17", ifInDiscards+".49153 3", ifOutErrors+".49153 2",
		ifOutDiscard+".49153 1", fcsErrors+".49154 9", ifHighSpeed+".49154 1000", ifHighSpeed+".107 10000",
		ifMauType+".107.1 .1.3.6.1.2.1.26.4.36", fcsErrors+".1 999",
	)

	output, err := runInterfaces(t.Context(), t, client, testCommunity, interfaceFixture())
	if err != nil {
		t.Fatal(err)
	}

	flat := strings.Join(strings.Fields(output), " ")
	for _, row := range []string{
		"Gi1/0/1 up 1000M Full copper 0 17 3 2 1 Native label",
		"Gi1/0/2 down - fiber 9 - - - - Spare",
		"7 up 10000 Mbit/s 10GBASE-SR - - - - - Optical uplink",
	} {
		if !strings.Contains(flat, row) {
			t.Fatalf("missing %q in %s", row, output)
		}
	}

	if client.Largest() > getSize || strings.Contains(output, "999") {
		t.Fatalf("wrong counter mapping or GET size: %s", output)
	}
}

func TestInterfacesKeepListingWhenSNMPIsUnavailable(t *testing.T) {
	t.Parallel()

	for _, community := range []string{"", testCommunity} {
		output, err := runInterfaces(t.Context(), t, snmpfake.Silent(), community, interfaceFixture())
		if err != nil || !strings.Contains(output, "SNMP details unavailable") ||
			!strings.Contains(strings.Join(strings.Fields(output), " "), "1000M Full copper - - - - - Native label") {
			t.Fatalf("unavailable SNMP: %v, %s", err, output)
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := runInterfaces(ctx, t, snmpfake.Silent(), testCommunity, interfaceFixture())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
}

func TestInterfacesRejectAmbiguousAndUnnamedSNMPMappings(t *testing.T) {
	t.Parallel()

	native := []uniform.Port{
		{Name: "25(C)", Status: uniform.StatusDown, Speed: "", Description: "", Connection: "copper"},
		{Name: "25(F)", Status: uniform.StatusUp, Speed: "1000M", Description: "", Connection: "fiber"},
		{Name: "1", Status: uniform.StatusUp, Speed: "100M", Description: "", Connection: ""},
		{Name: "g0/2", Status: uniform.StatusUp, Speed: "1000M", Description: "", Connection: ""},
	}
	client := snmpfake.Lines(ifType+".25 6", ifName+`.25 "Slot0/25"`, fcsErrors+".25 123",
		ifType+".1 6", fcsErrors+".1 456", ifType+".2 6", ifName+`.2 "GigaEthernet0/2"`, fcsErrors+".2 77")

	output, err := runInterfaces(t.Context(), t, client, testCommunity, native)
	if err != nil || !strings.Contains(output, "3 ports could not be matched") ||
		strings.Contains(output, "123") || strings.Contains(output, "456") || !strings.Contains(output, "77") {
		t.Fatalf("ambiguous matching: %v, %s", err, output)
	}

	observed := []port{
		{name: "Gi1/0/1", alias: "", status: "", index: 1, identified: true},
		{name: gigabitPortOne, alias: "", status: "", index: 2, identified: true},
	}
	if len(matchInterfaces(interfaceFixture(), observed)) != 0 {
		t.Fatal("matched duplicate normalized names")
	}
}

func TestInterfacesValidateCountersSpeedAndMedia(t *testing.T) {
	t.Parallel()

	for given, want := range map[string]string{
		"0": "0", "001": "1", "-1": missing, "bad": missing,
		"18446744073709551615": "18446744073709551615", "18446744073709551616": missing,
	} {
		if got := validCounter(given); got != want {
			t.Fatalf("counter %s = %s", given, got)
		}
	}

	for given, want := range map[string]string{"30": "1000BASE-T", "30.0": "1000BASE-T", "36": "10GBASE-SR", "999": ""} {
		if got := mauType(".1.3.6.1.2.1.26.4." + given); got != want {
			t.Fatalf("MAU %s = %s", given, got)
		}
	}

	client := snmpfake.Lines(ifMauType+".7.1 .1.3.6.1.2.1.26.4.30", ifMauType+".7.2 .1.3.6.1.2.1.26.4.36")

	media, err := interfaceMedia(t.Context(), client)
	if err != nil || len(media) != 0 {
		t.Fatalf("ambiguous MAU: %v %v", media, err)
	}
}

// A missing optional MIB must not discard the counters already read from IF-MIB.
type missingMAU struct{ snmpclient.Agent }

func (a missingMAU) Walk(ctx context.Context, root string, bulk bool, each func(snmpclient.Variable) error) error {
	if root == ifMauType {
		return snmpfake.ErrTimeout
	}

	return a.Agent.Walk(ctx, root, bulk, each)
}

func TestInterfacesKeepCountersWhenOptionalMediaReadFails(t *testing.T) {
	t.Parallel()

	client := missingMAU{Agent: snmpfake.Lines(ifType+".49153 6", ifName+`.49153 "Gi1/0/1"`, fcsErrors+".49153 91")}

	output, err := runInterfaces(t.Context(), t, client, testCommunity, interfaceFixture())
	if err != nil || !strings.Contains(output, "SNMP connection types unavailable") ||
		!strings.Contains(strings.Join(strings.Fields(output), " "), "1000M Full copper 91 - - - - Native label") {
		t.Fatalf("optional MAU failure: %v, %s", err, output)
	}
}

func TestInterfaceSpeedUsesHighSpeedAndRejectsSaturatedValues(t *testing.T) {
	t.Parallel()

	for _, sample := range []struct{ high, low, want string }{
		{high: "10000", low: "4294967295", want: "10000 Mbit/s"},
		{high: "", low: "100000000", want: "100 Mbit/s"},
		{high: "0", low: "4294967295", want: ""},
		{high: "bad", low: "-1", want: ""},
		{high: "0", low: "0", want: ""},
	} {
		client := snmpfake.Lines(ifHighSpeed+".7 "+sample.high, ifSpeed+".7 "+sample.low)

		values, err := get(t.Context(), client, []int{7}, append(errorColumns(), ifHighSpeed, ifSpeed)...)
		if err != nil {
			t.Fatal(err)
		}

		if got := interfaceSpeed(values, 7); got != sample.want {
			t.Fatalf("speed %v: %s", sample, got)
		}
	}
}

func TestInterfaceNamesKeepUnitsAndMediaDistinct(t *testing.T) {
	t.Parallel()

	for given, want := range map[string]string{
		"port 9: Gigabit Fiber": "9", "gigabitEthernet 2/0/9 : copper": "gi2/0/9",
		"ten-gigabitEthernet 1/0/1": "te1/0/1", "TGigaEthernet0/25": "tg0/25",
		"GigabitEthernet 1/1": "gi1/1", "Slot0/7": "7", "25(F)": "25(f)",
		"Port  1": "gi1/1", "PORT 12": "gi1/12",
	} {
		if got := interfaceKey(given); got != want {
			t.Fatalf("name %s: %s", given, got)
		}
	}

	if interfaceKey("Gi1/0/1") == interfaceKey("Gi2/0/1") {
		t.Fatal("stack units were conflated")
	}
}

// The names are those real switches of each family give by SNMP, and those their port functions take.
func TestNativePortNamesAnSNMPInterfaceAsThePortFunctionsDo(t *testing.T) {
	t.Parallel()

	const slot, ethernet = "Slot0/11", "eth1/0/7"

	for _, test := range []struct {
		observed, want     string
		native, interfaces []string
	}{
		{
			observed: "gigabitEthernet 1/0/19", want: "Gi1/0/19", native: []string{"Gi1/0/19", "Gi1/0/20"},
			interfaces: []string{"Vlan-interface9", "gigabitEthernet 1/0/19", "gigabitEthernet 1/0/20"},
		},
		{
			observed: "port 12: Gigabit Copper", want: "12", native: []string{"11", "12"},
			interfaces: []string{"port 11: Gigabit Copper", "port 12: Gigabit Copper"},
		},
		{observed: "Slot0/12", want: "12", native: []string{"11", "12"}, interfaces: []string{slot, "Slot0/12"}},
		{
			observed: "TGigaEthernet0/26", want: "tg0/26", native: []string{"g0/3", "tg0/26"},
			interfaces: []string{"GigaEthernet0/3", "TGigaEthernet0/26"},
		},
		{observed: ethernet, want: ethernet, native: []string{ethernet}, interfaces: []string{ethernet, "cpu0"}},
		{
			observed: "Port 10", want: "GigabitEthernet 1/10",
			native:     []string{"GigabitEthernet 1/1", "GigabitEthernet 1/10"},
			interfaces: []string{"VLAN    1", "Port  1", "Port 10"},
		},
		// Two SNMP interfaces fit one port, two ports fit one SNMP interface, or none does: no port is named.
		{
			observed: slot, want: "", native: []string{"11", "12"},
			interfaces: []string{slot, "port 11: Gigabit Copper"},
		},
		{observed: "Slot0/27", want: "", native: []string{"27(C)", "27(F)"}, interfaces: []string{"Slot0/27"}},
		{observed: "gigabitEthernet 1/0/3", want: "", native: []string{"Gi1/0/4"}, interfaces: []string{
			"gigabitEthernet 1/0/4", "gigabitEthernet 1/0/3",
		}},
		{observed: "gi5", want: "", native: []string{"gi5"}, interfaces: []string{"gi7"}},
	} {
		got, found := NativePort(test.native, test.interfaces, test.observed)
		if got != test.want || found != (test.want != "") {
			t.Errorf("NativePort(%q, %q, %q) = %q, %v; want %q", test.native, test.interfaces, test.observed, got,
				found, test.want)
		}
	}
}
