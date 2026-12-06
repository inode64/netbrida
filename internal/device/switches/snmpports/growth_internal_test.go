package snmpports

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
	"github.com/inode64/netbrida/internal/transport/snmpclient/snmpfake"
)

func matchOutput(t *testing.T, output string, want []string) {
	t.Helper()

	lines := strings.Split(strings.TrimSuffix(output, "\n"), "\n")
	if len(lines) != len(want) {
		t.Fatalf("output has %d lines; want %d:\n%s", len(lines), len(want), output)
	}

	for index, pattern := range want {
		if !regexp.MustCompile(pattern).MatchString(lines[index]) {
			t.Fatalf("line %d = %q; want %s\n%s", index, lines[index], pattern, output)
		}
	}
}

func TestErrorsWithIntervalShowsOnlyThePortsThatGrow(t *testing.T) {
	t.Parallel()

	lines := make([]string, 0, 34)

	for _, index := range []string{"1", "2", "3"} {
		lines = append(lines, ifType+"."+index+" 6", ifName+"."+index+` "Gi1/0/`+index+`"`, ifOperStatus+"."+index+" 1",
			fcsErrors+"."+index+" 5", ifInErrors+"."+index+" 0", ifInDiscards+"."+index+" 0",
			ifOutErrors+"."+index+" 0", ifOutDiscard+"."+index+" 0", ifHCInOctets+"."+index+" 1000",
			ifHCOutOctets+"."+index+" 1000", ifHighSpeed+"."+index+" 100")
	}

	agent := snmpfake.Lines(append(lines, ifAlias+`.2 "AP hall"`)...)

	args := action.NewArgs()
	args.Set("interval", "10")

	// Gi1/0/1 receives 90 Mbit/s of its 100, Gi1/0/2 grows 4 CRC errors and Gi1/0/3 stays as it was.
	output, err := runWith(t, agent, testCommunity, "errors", args, func(_ context.Context, wait time.Duration) error {
		if wait != 10*time.Second {
			t.Errorf("wait %s", wait)
		}

		agent.Set(ifHCInOctets+".1", "112501000")
		agent.Set(fcsErrors+".2", "9")
		agent.Set(ifInErrors+".2", "4")

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	matchOutput(t, output, []string{
		`^sw1: in 10s, 1 of 3 Ethernet ports grew errors or discards, 1 reached 80% of their speed$`,
		`^PORT +STATUS +CRC +IN-ERRORS +IN-DISCARDS +OUT-ERRORS +OUT-DISCARDS +IN +OUT +DESCRIPTION$`,
		`^Gi1/0/1 +up +\+0 +\+0 +\+0 +\+0 +\+0 +90% 90\.0 Mbit/s +0% 0\.0 Mbit/s *$`,
		`^Gi1/0/2 +up +\+4 +\+4 +\+0 +\+0 +\+0 +0% 0\.0 Mbit/s +0% 0\.0 Mbit/s +AP hall$`,
	})

	// Below a second the time the readings take outweighs the interval the rates are divided by.
	for _, refused := range []string{"1h", "0.5", "500ms"} {
		args.Set("interval", refused)

		_, err = runWith(t, agent, testCommunity, "errors", args, nil)
		if !errors.Is(err, action.ErrArguments) {
			t.Fatalf("interval %s error = %v; want ErrArguments", refused, err)
		}
	}
}

func TestIncreaseWrapsOnlyThirtyTwoBitCounters(t *testing.T) {
	t.Parallel()

	counter := func(kind, value string) snmpclient.Variable {
		return snmpclient.Variable{OID: "1", Type: kind, Value: value}
	}

	for _, test := range []struct {
		first, second snmpclient.Variable
		want          uint64
		known         bool
	}{
		{
			first: counter(snmpclient.TagCounter32, "4294967290"), second: counter(snmpclient.TagCounter32, "5"),
			want: 11, known: true,
		},
		{
			first: counter(snmpclient.TagCounter64, "900"), second: counter(snmpclient.TagCounter64, "5"),
			want: 0, known: false,
		},
		{
			first: counter(snmpclient.TagCounter64, "5"), second: counter(snmpclient.TagCounter64, "900"),
			want: 895, known: true,
		},
	} {
		got, known := increase(test.first, test.second)
		if got != test.want || known != test.known {
			t.Errorf("increase(%s, %s) = %d, %t", test.first.Value, test.second.Value, got, known)
		}
	}
}

// The headings of the two tables of vlans.
const (
	vlanHeading     = `^VLAN +NAME +UNTAGGED +TAGGED$`
	vlanPortHeading = `^PORT +PVID +UNTAGGED +TAGGED$`
)

func TestVlansReadQBridgeBitmaps(t *testing.T) {
	t.Parallel()

	agent := snmpfake.Lines(
		dot1dBasePortIfIndex+".1 1", dot1dBasePortIfIndex+".2 2", dot1dBasePortIfIndex+".3 3",
		ifName+`.1 "Gi1/0/1"`, ifName+`.2 "Gi1/0/2"`, ifName+`.3 "Gi1/0/3"`,
		vlanStaticName+`.1 "default"`, vlanStaticName+`.10 "cams"`, vlanStaticName+`.11 ""`,
		dot1qPvid+".1 1", dot1qPvid+".2 10", dot1qPvid+".3 1",
	)
	bitmap := func(column, vlan, kind, value string) snmpclient.Variable {
		return snmpclient.Variable{OID: strings.TrimPrefix(column, ".") + "." + vlan, Type: kind, Value: value}
	}
	// Bridge ports 1 and 3 in VLAN 1, 1 untagged; 2 and 3 in VLAN 10, 2 untagged as the printable byte @; 3 in
	// VLAN 11.
	agent.Variables = append(agent.Variables,
		bitmap(vlanStaticEgress, "1", snmpclient.TagHexString, "a000"),
		bitmap(vlanStaticUntagged, "1", snmpclient.TagHexString, "8000"),
		bitmap(vlanStaticEgress, "10", snmpclient.TagHexString, "6000"),
		bitmap(vlanStaticUntagged, "10", snmpclient.TagString, "@"),
		bitmap(vlanStaticEgress, "11", snmpclient.TagHexString, "2000"),
		bitmap(vlanStaticUntagged, "11", snmpclient.TagHexString, "0000"),
	)

	output, err := run(t, agent, testCommunity, "vlans")
	if err != nil {
		t.Fatal(err)
	}

	matchOutput(t, output, []string{
		vlanHeading,
		`^1 +default +1 +1$`,
		`^10 +cams +1 +1$`,
		`^11 +- +0 +1$`,
		`^$`,
		vlanPortHeading,
		`^Gi1/0/1 +1 +1 +-$`,
		`^Gi1/0/2 +10 +10 +-$`,
		`^Gi1/0/3 +1 +- +1,10-11$`,
	})
}

// DGS-1210 F switches publish their VLANs and PVIDs only in their own tables, with the columns of the static
// table of Q-BRIDGE-MIB, and the PVID by bridge port.
func TestVlansReadTheDLinkFTablesWithoutQBridge(t *testing.T) {
	t.Parallel()

	tables := dlinkFTables()
	agent := snmpfake.Lines(
		dot1dBasePortIfIndex+".1 1", dot1dBasePortIfIndex+".2 2", dot1dBasePortIfIndex+".3 3",
		ifName+`.1 "Slot0/1"`, ifName+`.2 "Slot0/2"`, ifName+`.3 "Slot0/3"`,
		tables.name+`.1 "default"`, tables.name+`.20 "cams"`,
		tables.pvid+".1 1", tables.pvid+".2 20", tables.pvid+".3 1",
	)
	// Ports 1 and 3 untagged in VLAN 1; port 2 untagged and port 3 tagged in VLAN 20.
	for oid, value := range map[string]string{
		tables.egress + ".1": "a0", tables.untagged + ".1": "a0",
		tables.egress + ".20": "60", tables.untagged + ".20": "40",
	} {
		agent.Variables = append(agent.Variables, snmpclient.Variable{
			OID: strings.TrimPrefix(oid, "."), Type: snmpclient.TagHexString, Value: value,
		})
	}

	output, err := run(t, agent, testCommunity, "vlans")
	if err != nil {
		t.Fatal(err)
	}

	matchOutput(t, output, []string{
		vlanHeading,
		`^1 +default +2 +0$`,
		`^20 +cams +1 +1$`,
		`^$`,
		vlanPortHeading,
		`^Slot0/1 +1 +1 +-$`,
		`^Slot0/2 +20 +20 +-$`,
		`^Slot0/3 +1 +1 +20$`,
	})
}

func TestVlansReadTheTPLinkTablesWithoutQBridge(t *testing.T) {
	t.Parallel()

	agent := snmpfake.Lines(
		tplinkVlanPortNumber+`.49153 "1/0/1"`, tplinkVlanPortNumber+`.49154 "1/0/2"`,
		tplinkVlanPortPvid+".49153 1", tplinkVlanPortPvid+".49154 20",
		tplinkVlanName+`.1 "System-VLAN"`, tplinkVlanName+`.20 "voice"`,
		tplinkVlanUntagged+`.1 "1/0/1"`, tplinkVlanTagged+`.20 "1/0/1"`, tplinkVlanUntagged+`.20 "1/0/2"`,
	)

	output, err := run(t, agent, testCommunity, "vlans")
	if err != nil {
		t.Fatal(err)
	}

	matchOutput(t, output, []string{
		vlanHeading,
		`^1 +System-VLAN +1 +0$`,
		`^20 +voice +1 +1$`,
		`^$`,
		vlanPortHeading,
		`^1/0/1 +1 +1 +20$`,
		`^1/0/2 +20 +20 +-$`,
	})

	if got := expandPorts("1/0/1-3,1/0/9,LAG1"); !slices.Equal(got, []string{
		"1/0/1", "1/0/2", "1/0/3", "1/0/9", "LAG1",
	}) {
		t.Fatalf("expandPorts = %q", got)
	}

	_, err = run(t, snmpfake.Lines(ifType+".1 6"), testCommunity, "vlans")
	if err == nil || !strings.Contains(err.Error(), "no VLANs") {
		t.Fatalf("vlans without VLANs error = %v", err)
	}
}
