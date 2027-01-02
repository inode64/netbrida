package snmpports

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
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

func resetAgent() *snmpfake.Agent {
	agent := snmpfake.Lines(
		ifType+".1 6", ifType+".2 6", ifName+`.1 "Gi1"`, ifName+`.2 "Gi2"`,
		ifOperStatus+".1 1", ifOperStatus+".2 1",
		ifDiscontinuity+".1 0", ifDiscontinuity+".2 0", sysUpTime+" 10000",
		fcsErrors+".2 100", ifHCInOctets+".1 1000", ifHCOutOctets+".1 1000", ifHighSpeed+".1 100",
	)
	agent.Variables = append(agent.Variables, snmpclient.Variable{
		OID: strings.TrimPrefix(fcsErrors, ".") + ".1", Type: snmpclient.TagCounter32, Value: "10",
	})

	return agent
}

func TestErrorsWithIntervalRejectsResetSamples(t *testing.T) {
	t.Parallel()

	for _, test := range []struct{ marker, summary string }{
		{marker: ifDiscontinuity + ".1", summary: "1 of 2 Ethernet ports grew errors or discards, 0 reached"},
		{marker: sysUpTime, summary: "0 of 2 Ethernet ports grew errors or discards, 0 reached"},
	} {
		t.Run(test.marker, func(t *testing.T) {
			t.Parallel()

			agent := resetAgent()
			args := action.NewArgs()
			args.Set("interval", "10s")

			output, err := runWith(t, agent, testCommunity, "errors", args,
				func(context.Context, time.Duration) error {
					agent.Set(test.marker, "1")
					agent.Set(fcsErrors+".1", "5")
					agent.Set(fcsErrors+".2", "104")
					agent.Set(ifHCInOctets+".1", "125001000")

					return nil
				})
			if err != nil {
				t.Fatal(err)
			}

			if !strings.Contains(output, "Gi1: growth unknown") || !strings.Contains(output, test.summary) {
				t.Fatalf("reset sample reported as growth or saturation:\n%s", output)
			}
		})
	}
}

func TestErrorsWithIntervalKeepsValidCounterWraps(t *testing.T) {
	t.Parallel()

	agent := resetAgent()
	agent.Set(fcsErrors+".1", "4294967290")

	args := action.NewArgs()
	args.Set("interval", "10s")

	output, err := runWith(t, agent, testCommunity, "errors", args,
		func(context.Context, time.Duration) error {
			agent.Set(sysUpTime, "11000")
			agent.Set(fcsErrors+".1", "5")

			return nil
		})
	if err != nil || !strings.Contains(output, "+11") || strings.Contains(output, "growth unknown") {
		t.Fatalf("valid counter wrap = %v:\n%s", err, output)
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

	// Below a second the time the readings take would weigh on the rates.
	for _, refused := range []string{"1h", "0.5", "500ms"} {
		args.Set("interval", refused)

		_, err = runWith(t, agent, testCommunity, "errors", args, nil)
		if !errors.Is(err, action.ErrArguments) {
			t.Fatalf("interval %s error = %v; want ErrArguments", refused, err)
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
		// The link types, access and general, and the LAG of a T2600G-28TS 2.0.
		tplinkVlanPort+"2.49153 0", tplinkVlanPort+"2.49154 2",
		tplinkVlanPortPvid+".49153 1", tplinkVlanPortPvid+".49154 20",
		tplinkVlanPort+`4.49153 "N/A"`, tplinkVlanPort+`4.49154 "N/A"`,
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

	// A range no switch has must not fill the memory of this host.
	if got := len(expandPorts("1/0/1-2000000")); got > maxPorts {
		t.Fatalf("expandPorts of a range of two million ports gives %d", got)
	}

	_, err = run(t, snmpfake.Lines(ifType+".1 6"), testCommunity, "vlans")
	if err == nil || !strings.Contains(err.Error(), "no VLANs") {
		t.Fatalf("vlans without VLANs error = %v", err)
	}
}

// An SG2210P with firmware 6.4.2 and a T2600G-52TS 3.0 publish the PVID where the MIB has the link type, and
// the ingress check, 0 or 1, where the MIB has the PVID. Their fifth column is the LAG.
func TestVlansReadThePVIDOfTheNewerTPLinkTable(t *testing.T) {
	t.Parallel()

	values := map[string]string{
		tplinkVlanName + ".1": `"System-VLAN"`, tplinkVlanName + ".5": `"cams"`,
		tplinkVlanUntagged + ".1": `"1/0/1,1/0/3"`, tplinkVlanUntagged + ".5": `"1/0/2"`,
		tplinkVlanTagged + ".5": `"1/0/3"`,
	}
	// The PVID, the ingress check, the frames accepted and the LAG of each port.
	for index, row := range map[string][5]string{
		".49153": {`"1/0/1"`, "1", "0", "0", `"N/A"`},
		".49154": {`"1/0/2"`, "5", "1", "0", `"N/A"`},
		".49155": {`"1/0/3"`, "1", "1", "0", `"LAG1"`},
	} {
		for column, value := range row {
			values[tplinkVlanPort+strconv.Itoa(column+1)+index] = value
		}
	}

	agent := snmpfake.With(values)

	output, err := run(t, agent, testCommunity, "vlans")
	if err != nil {
		t.Fatal(err)
	}

	matchOutput(t, output, []string{
		vlanHeading,
		`^1 +System-VLAN +2 +0$`,
		`^5 +cams +1 +1$`,
		`^$`,
		vlanPortHeading,
		`^1/0/1 +1 +1 +-$`,
		`^1/0/2 +5 +5 +-$`,
		`^1/0/3 +1 +1 +5$`,
	})
}

// slowAgent takes a second for each answer, while its port receives 40 Mbit/s of its 100.
type slowAgent struct {
	*snmpfake.Agent

	start time.Time
}

func (a slowAgent) Get(ctx context.Context, oids ...string) ([]snmpclient.Variable, error) {
	time.Sleep(time.Second)
	a.Set(ifHCInOctets+".1", strconv.FormatInt(time.Since(a.start).Milliseconds()*5000, 10))

	return a.Agent.Get(ctx, oids...)
}

func TestErrorsRatesTakeTheTimeOfTheReadings(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		agent := slowAgent{start: time.Now(), Agent: snmpfake.Lines(
			ifType+".1 6", ifName+`.1 "Gi1"`, ifOperStatus+".1 1", sysUpTime+" 10000", ifHCInOctets+".1 0",
			ifHCOutOctets+".1 1", ifHighSpeed+".1 100",
		)}
		args := action.NewArgs()
		args.Set("interval", "1s")
		args.Set("saturation", 30)

		output, err := runWith(
			t,
			agent,
			testCommunity,
			"errors",
			args,
			func(_ context.Context, wait time.Duration) error {
				time.Sleep(wait)

				return nil
			},
		)
		if err != nil || !strings.Contains(output, " 40% 40.0 Mbit/s") {
			t.Errorf("errors of a port at 40 of 100 Mbit/s = %v:\n%s", err, output)
		}
	})
}

// Without the counters of ifXTable nothing tells how busy a port is.
func TestErrorsWithIntervalTellsTheTrafficItCouldNotRead(t *testing.T) {
	t.Parallel()

	agent := snmpfake.Lines(ifType+".1 6", ifName+`.1 "Gi1/0/1"`, ifOperStatus+".1 1", sysUpTime+" 10000",
		fcsErrors+".1 5", ifInErrors+".1 0", ifOutErrors+".1 0")
	args := action.NewArgs()
	args.Set("interval", "10s")

	output, err := runWith(t, agent, testCommunity, "errors", args,
		func(context.Context, time.Duration) error { return nil })
	if err != nil || !strings.Contains(output, "did not tell the traffic of 1 ports") {
		t.Fatalf("errors = %v\n%s", err, output)
	}
}

func TestErrorsChecksSaturationWithTheAvailableLinkSpeed(t *testing.T) {
	t.Parallel()

	const outbound = "90% 90.0 Mbit/s"

	for _, sample := range []struct {
		high, low, want string
	}{
		{"", "100000000", outbound},
		{"0", "100000000", outbound},
		{"NaN", "100000000", outbound},
		{"1000", "100000000", ""},
		{"0", "4294967295", ""},
		{"", "", ""},
	} {
		t.Run(sample.high+"_"+sample.low, func(t *testing.T) {
			t.Parallel()

			data := []string{ifType + ".1 6", ifName + `.1 "Gi1"`, ifHCInOctets + ".1 0", ifHCOutOctets + ".1 0"}

			if sample.high != "" {
				data = append(data, ifHighSpeed+".1 "+sample.high)
			}

			if sample.low != "" {
				data = append(data, ifSpeed+".1 "+sample.low)
			}

			agent := snmpfake.Lines(data...)
			args := action.NewArgs()
			args.Set(paramInterval, "10")

			output, err := runWith(t, agent, testCommunity, "errors", args, func(context.Context, time.Duration) error {
				agent.Set(ifHCOutOctets+".1", "112500000")

				return nil
			})

			full := sample.want != ""
			if err != nil || strings.Contains(output, "1 reached 80%") != full ||
				strings.Contains(output, "Gi1") != full || !strings.Contains(output, sample.want) {
				t.Fatalf("outbound traffic at 90 Mbit/s = %v:\n%s", err, output)
			}
		})
	}
}

func TestErrorsComparesRatesBeforeRounding(t *testing.T) {
	t.Parallel()

	for _, sample := range []struct {
		octets, speed, want string
		elapsed             time.Duration
		threshold           int
	}{
		{"10270000", "100", "", 1040 * time.Millisecond, 80}, // 79 Mbit/s over 1.04s.
		{"10732500", "100", "81% 81.0 Mbit/s", 1060 * time.Millisecond, 80},
		{"3625000", "100", "29% 29.0 Mbit/s", time.Second, 29},
		{"4405500", "100", "33% 33.0 Mbit/s", 1068 * time.Millisecond, 33},
		{"11000000", "100", "80% 80.0 Mbit/s", 1100 * time.Millisecond, 80},
		{"10999999", "100", "", 1100 * time.Millisecond, 80},
		// At 10 Gbit/s the low 64 bits alone put these samples on the wrong side of 80%.
		{"1062500000", "10000", "85% 8500.0 Mbit/s", time.Second, 80},
		{"987500000", "10000", "", time.Second, 80},
		{"18447412500", "10000", "99% 9900.0 Mbit/s", 14907 * time.Millisecond, 99},
		{"18447412499", "10000", "", 14907 * time.Millisecond, 99},
	} {
		t.Run(sample.octets, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				agent := snmpfake.Lines(ifType+".1 6", ifName+`.1 "Gi1"`, ifHCInOctets+".1 0",
					ifHCOutOctets+".1 0", ifHighSpeed+".1 "+sample.speed)
				args := action.NewArgs()
				args.Set(paramInterval, sample.elapsed.Truncate(time.Second).String())
				args.Set(paramSaturation, sample.threshold)

				wait := func(context.Context, time.Duration) error {
					time.Sleep(sample.elapsed)
					agent.Set(ifHCInOctets+".1", sample.octets)

					return nil
				}

				output, err := runWith(t, agent, testCommunity, "errors", args, wait)

				full := sample.want != ""
				if err != nil || strings.Contains(output, "1 reached") != full ||
					strings.Contains(output, "Gi1") != full || !strings.Contains(output, sample.want) {
					t.Fatalf("errors at %d%% saturation = %v:\n%s", sample.threshold, err, output)
				}
			})
		})
	}
}

func TestErrorsKeepsRatesWithoutAValidSpeed(t *testing.T) {
	t.Parallel()

	agent := snmpfake.Lines(ifType+".1 6", ifName+`.1 "Gi1"`, fcsErrors+".1 0", ifHCInOctets+".1 0",
		ifHCOutOctets+".1 0", ifHighSpeed+".1 NaN", ifSpeed+".1 4294967295")
	args := action.NewArgs()
	args.Set(paramInterval, "10")

	output, err := runWith(t, agent, testCommunity, "errors", args, func(context.Context, time.Duration) error {
		agent.Set(fcsErrors+".1", "1")
		agent.Set(ifHCOutOctets+".1", "112500000")

		return nil
	})
	if err != nil || !strings.Contains(strings.Join(strings.Fields(output), " "), "0.0 Mbit/s 90.0 Mbit/s") ||
		!strings.Contains(output, "0 reached 80%") {
		t.Fatalf("traffic without a usable link speed = %v:\n%s", err, output)
	}
}
