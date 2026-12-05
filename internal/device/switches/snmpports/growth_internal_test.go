package snmpports

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

// set changes the value of oid in the agent, as a switch does between two readings.
func (a *fakeAgent) set(oid, value string) {
	for index := range a.variables {
		if "."+a.variables[index].OID == oid {
			a.variables[index].Value = value
		}
	}
}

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

	agent := agentOf(append(lines, ifAlias+`.2 "AP hall"`)...)

	args := action.NewArgs()
	args.Set("interval", "10")

	// Gi1/0/1 receives 90 Mbit/s of its 100, Gi1/0/2 grows 4 CRC errors and Gi1/0/3 stays as it was.
	output, err := runWith(t, agent, testCommunity, "errors", args, func(_ context.Context, wait time.Duration) error {
		if wait != 10*time.Second {
			t.Errorf("wait %s", wait)
		}

		agent.set(ifHCInOctets+".1", "112501000")
		agent.set(fcsErrors+".2", "9")
		agent.set(ifInErrors+".2", "4")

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

	args.Set("interval", "1h")

	_, err = runWith(t, agent, testCommunity, "errors", args, nil)
	if err == nil {
		t.Fatal("an interval of an hour was taken")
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

func TestVlansReadQBridgeBitmaps(t *testing.T) {
	t.Parallel()

	agent := agentOf(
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
	agent.variables = append(agent.variables,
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
		`^VLAN +NAME +UNTAGGED +TAGGED$`,
		`^1 +default +1 +1$`,
		`^10 +cams +1 +1$`,
		`^11 +- +0 +1$`,
		`^$`,
		`^PORT +PVID +UNTAGGED +TAGGED$`,
		`^Gi1/0/1 +1 +1 +-$`,
		`^Gi1/0/2 +10 +10 +-$`,
		`^Gi1/0/3 +1 +- +1,10-11$`,
	})
}

func TestVlansReadTheTPLinkTablesWithoutQBridge(t *testing.T) {
	t.Parallel()

	agent := agentOf(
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
		`^VLAN +NAME +UNTAGGED +TAGGED$`,
		`^1 +System-VLAN +1 +0$`,
		`^20 +voice +1 +1$`,
		`^$`,
		`^PORT +PVID +UNTAGGED +TAGGED$`,
		`^1/0/1 +1 +1 +20$`,
		`^1/0/2 +20 +20 +-$`,
	})

	if got := expandPorts("1/0/1-3,1/0/9,LAG1"); !slices.Equal(got, []string{
		"1/0/1", "1/0/2", "1/0/3", "1/0/9", "LAG1",
	}) {
		t.Fatalf("expandPorts = %q", got)
	}

	_, err = run(t, agentOf(ifType+".1 6"), testCommunity, "vlans")
	if err == nil || !strings.Contains(err.Error(), "no VLANs") {
		t.Fatalf("vlans without VLANs error = %v", err)
	}
}
