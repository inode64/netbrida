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

const (
	lldpRemotePort = lldpRemoteEntry + ".7"
	lldpRemoteName = lldpRemoteEntry + ".9"
)

func diagnosticAgent() *snmpfake.Agent {
	return snmpfake.Lines(
		ifType+".7 6",
		ifType+".8 6",
		ifName+`.7 "Gi7"`,
		ifName+`.8 "Gi8"`,
		ifOperStatus+".7 2",
		ifAdminStatus+".7 1",
		ifHighSpeed+".7 1000",
		ifAlias+`.7 "Camera"`,
		fcsErrors+".7 10",
		ifInErrors+".7 10",
		ifDiscontinuity+".7 0",
		sysUpTime+" 10000",
		dot1dBasePortIfIndex+".3 7",
		dot1dBasePortIfIndex+".4 8",
		vlanStaticName+`.20 "Cameras"`,
		vlanStaticEgress+".20 0x20",
		vlanStaticUntagged+".20 0x20",
		dot1qPvid+".3 20",
		dot1qFdbPort+".99.2.0.0.0.0.1 3",
		dot1qFdbPort+".99.2.0.0.0.0.2 4",
		lldpLocalID+`.3 "Gi7"`,
		lldpRemoteName+`.0.3.1 "camera-a"`,
		lldpRemotePort+`.0.3.1 "eth0"`,
		lldpRemoteName+`.0.4.1 "unrelated"`,
		pethAdmin+".1.7 1",
		pethDetection+".1.7 3",
		dlinkPortPower+".1.7 4300",
		tplinkDDM+`.2.7 "32 C"`,
		tplinkDDM+`.5.7 "0.5 mW"`,
		tplinkDDM+`.6.7 "0 mW"`,
	)
}

func TestDiagnosePortCollectsOnlyTheSelectedPort(t *testing.T) {
	t.Parallel()

	agent := diagnosticAgent()
	args := action.NewArgs()
	args.Set("port", "Gi7")

	output, err := runWith(
		t,
		agent,
		testCommunity,
		diagnoseName,
		args,
		func(_ context.Context, wait time.Duration) error {
			if wait != time.Second {
				t.Fatalf("default interval %s", wait)
			}

			for index := range agent.Variables {
				if agent.Variables[index].OID == strings.TrimPrefix(fcsErrors, ".")+".7" {
					agent.Variables[index].Value = "13"
				}
			}

			return nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{
		"Gi7 (ifIndex 7)", "admin=up link=down speed=1000 Mbit/s", "+3", "PVID=20 untagged=20",
		"camera-a", "02:00:00:00:00:01 FDB=99", "watts=4.3", "RX=no light",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("missing %q in %s", want, output)
		}
	}

	for _, absent := range []string{"Gi8", "unrelated", "02:00:00:00:00:02"} {
		if strings.Contains(output, absent) {
			t.Fatalf("other port leaked into diagnosis: %s", output)
		}
	}
}

func TestDiagnosePortTreatsInvalidCountersAsUnavailable(t *testing.T) {
	t.Parallel()

	agent := diagnosticAgent()
	agent.Set(fcsErrors+".7", "-1")

	args := action.NewArgs()
	args.Set(paramPort, "Gi7")

	output, err := runWith(t, agent, testCommunity, diagnoseName, args, func(context.Context, time.Duration) error {
		agent.Set(fcsErrors+".7", "12")

		return nil
	})
	if err != nil || !strings.Contains(strings.Join(strings.Fields(output), " "), "CRC - 12 -") {
		t.Fatalf("diagnose-port with invalid first sample = %v:\n%s", err, output)
	}
}

func TestDiagnosePortMissingDataAndInvalidArguments(t *testing.T) {
	t.Parallel()

	args := action.NewArgs()
	args.Set("port", "1")

	agent := snmpfake.Lines(ifType+".1 6", ifName+`.1 "Gi1"`)

	output, err := runWith(
		t,
		agent,
		testCommunity,
		diagnoseName,
		args,
		func(context.Context, time.Duration) error { return nil },
	)
	if err != nil {
		t.Fatal(err)
	}

	for _, section := range []string{"VLAN", "MAC", "PoE", "optics"} {
		if !strings.Contains(output, section+": unavailable") {
			t.Fatalf("missing unavailable section: %s", output)
		}
	}

	args.Set("port", "999")

	_, err = runWith(t, agent, testCommunity, diagnoseName, args, nil)
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("unknown port: %v", err)
	}

	args.Set("interval", "-1s")

	_, err = runWith(t, agent, testCommunity, diagnoseName, args, nil)
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("invalid interval: %v", err)
	}
}

// ifSpeed tells its top value for a port faster than it can tell, whose speed ifHighSpeed tells: alone it
// is no speed.
func TestDiagnoseTakesNoSaturatedSpeedForTheSpeedOfThePort(t *testing.T) {
	t.Parallel()

	args := action.NewArgs()
	args.Set(paramPort, "1")

	for low, want := range map[string]string{"4294967295": "speed=" + missing + " ", "100000000": "speed=100 Mbit/s "} {
		agent := snmpfake.Lines(ifType+".1 6", ifName+`.1 "Gi1"`, ifHighSpeed+".1 0", ifSpeed+".1 "+low)

		output, err := runWith(
			t,
			agent,
			testCommunity,
			diagnoseName,
			args,
			func(context.Context, time.Duration) error { return nil },
		)
		if err != nil || !strings.Contains(output, want) {
			t.Errorf("ifSpeed %s: want %q in %s (%v)", low, want, output, err)
		}
	}
}

func TestDiagnosePortDoesNotReportResetAsGrowth(t *testing.T) {
	t.Parallel()

	for _, reset := range []string{ifDiscontinuity + ".7", sysUpTime} {
		t.Run(reset, func(t *testing.T) {
			t.Parallel()

			agent := diagnosticAgent()
			args := action.NewArgs()
			args.Set("port", "7")

			output, err := runWith(
				t,
				agent,
				testCommunity,
				diagnoseName,
				args,
				func(context.Context, time.Duration) error {
					for index := range agent.Variables {
						if agent.Variables[index].OID == strings.TrimPrefix(reset, ".") {
							agent.Variables[index].Value = "1"
						}
					}

					return nil
				},
			)
			if err != nil || !strings.Contains(output, "growth unknown") {
				t.Fatalf("reset: %s, %v", output, err)
			}
		})
	}
}

func TestDiagnoseDoesNotAssociateAnUnnamedModule(t *testing.T) {
	t.Parallel()

	args := action.NewArgs()
	args.Set("port", "7")

	agent := snmpfake.Lines(ifType+".7 6", ifName+`.7 "uplink"`, tplinkDDM+`.2.99 "32 C"`)

	output, err := runWith(
		t,
		agent,
		testCommunity,
		diagnoseName,
		args,
		func(context.Context, time.Duration) error { return nil },
	)
	if err != nil || !strings.Contains(output, "optics: unavailable") {
		t.Fatalf("unmapped module: %s, %v", output, err)
	}
}

func TestDiagnoseStopsOnCancellation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	agent := diagnosticAgent()

	cfg, err := config.Parse([]byte("global:\n  user: admin\n  snmp:\n    community: public\ndevices:\n" +
		"  sw1:\n    address: 127.0.0.1\n    type: switch\n"))
	if err != nil {
		t.Fatal(err)
	}

	var output bytes.Buffer

	args := action.NewArgs()
	args.Set("port", "7")
	req := action.NewRequest(cfg, "sw1", cfg.Devices["sw1"], args, secret.NewMasker(&output))
	functions := &functions{
		connect: func(string, *snmpclient.Options) snmpclient.Agent { return agent },
		wait: func(context.Context, time.Duration) error {
			cancel()

			return ctx.Err()
		},
	}

	err = functions.diagnose(ctx, req)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled diagnosis: %v", err)
	}

	if strings.Contains(output.String(), "VLAN:") {
		t.Fatalf("continued after cancellation: %s", output.String())
	}
}

func TestDiagnosePreservesPVIDWithoutMembershipTables(t *testing.T) {
	t.Parallel()

	args := action.NewArgs()
	args.Set("port", "7")

	agent := snmpfake.Lines(ifType+".7 6", ifName+`.7 "Gi7"`, dot1dBasePortIfIndex+".3 7", dot1qPvid+".3 20")

	output, err := runWith(
		t,
		agent,
		testCommunity,
		diagnoseName,
		args,
		func(context.Context, time.Duration) error { return nil },
	)
	if err != nil || !strings.Contains(output, "VLAN: PVID=20 untagged=- tagged=-") {
		t.Fatalf("PVID lost: %s, %v", output, err)
	}
}

func TestDiagnoseDoesNotUseAnLLDPPortMappedToAnotherInterface(t *testing.T) {
	t.Parallel()

	args := action.NewArgs()
	args.Set("port", "7")

	agent := snmpfake.Lines(ifType+".7 6", ifType+".8 6", ifName+`.7 "Gi7"`, ifName+`.8 "Gi8"`,
		dot1dBasePortIfIndex+".3 7", lldpLocalID+`.3 "Gi8"`, lldpRemoteName+`.0.3.1 "other-camera"`)

	output, err := runWith(
		t,
		agent,
		testCommunity,
		diagnoseName,
		args,
		func(context.Context, time.Duration) error { return nil },
	)
	if err != nil {
		t.Fatal(err)
	}

	if strings.Contains(output, "other-camera") {
		t.Fatalf("neighbor belongs to another interface: %s", output)
	}
}

// A TP-Link SG3428 numbers its bridge ports by their ifIndex, and its Q-BRIDGE table by the port alone.
func TestDiagnosePortFindsTheMACAddressesOfAnSG3428(t *testing.T) {
	t.Parallel()

	agent := snmpfake.With(map[string]string{
		dot1dBasePortIfIndex + ".49155": "49155", dot1dBasePortIfIndex + ".49156": "49156",
		dot1qFdbPort + ".1.0.0.94.0.83.1": "3", dot1qFdbPort + ".1.0.0.94.0.83.2": "4",
	})

	var (
		out      bytes.Buffer
		selected port
	)

	selected.index, selected.name = 49155, "1/0/3"

	req := action.NewRequest(new(config.Config), "", nil, action.NewArgs(), secret.NewMasker(&out))
	err := errors.Join(diagnoseMACs(t.Context(), req, agent, selected), req.Masker.Flush())

	if err != nil || !strings.Contains(out.String(), "00:00:5e:00:53:01") ||
		!strings.Contains(out.String(), "MAC: 1 learned entries") {
		t.Fatalf("diagnoseMACs() = %v\n%s", err, out.String())
	}
}
