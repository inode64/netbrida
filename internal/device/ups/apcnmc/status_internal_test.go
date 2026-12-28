package apcnmc

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
	"github.com/inode64/netbrida/internal/transport/snmpclient/snmpfake"
)

func runStatus(t *testing.T, fake *snmpfake.Agent) (string, error) {
	t.Helper()

	cfg, err := config.Parse([]byte("global:\n  user: apc\n  password: Secret123\n  snmp:\n    community: " +
		testCommunity + "\ndevices:\n  ups1:\n    address: 192.0.2.10\n    type: ups\n"))
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer

	req := action.NewRequest(cfg, "ups1", cfg.Devices["ups1"], action.NewArgs(), secret.NewMasker(&out))
	monitor := &monitor{connect: func(host string, options *snmpclient.Options) snmpclient.Agent {
		if host != "192.0.2.10" || options.Community != testCommunity {
			t.Errorf("connect(%s, %q)", host, options.Community)
		}

		return fake
	}}

	err = monitor.status(t.Context(), req)

	return out.String(), err
}

func TestStatusReadsPowerNetFirst(t *testing.T) {
	t.Parallel()

	output, err := runStatus(t, snmpfake.With(map[string]string{
		apcModel: "'Smart-UPS RT 15000 XL'", apcSerial: "'XS0000000000'", apcFirmware: "'UPS 05.0'",
		apcBatteryStatus: "2", apcCapacity: "100", apcTemperature: "26", apcRuntime: "1620000", apcReplace: "2",
		apcInputVoltage: "231", apcOutputStatus: "2", apcOutputVoltage: "230", apcOutputLoad: "37",
		apcOutputWatts: "5400", apcTestResult: "1", apcTestDate: "'11/20/2026'",
		upsModel: "'ignored'", upsMinutes: "1", upsAlarms: "1",
	}))
	if err != nil {
		t.Fatal(err)
	}

	want := "ups1: Smart-UPS RT 15000 XL, serial XS0000000000, firmware UPS 05.0\n" +
		"  output:    on line, load 37% (5400 W), 230 V\n" +
		"  input:     231 V\n" +
		"  battery:   normal, charge 100%, 26 °C, runtime 4 h 30 min\n" +
		"  self-test: passed on 11/20/2026\n" +
		"  alarms:    battery needs replacing; 1 UPS-MIB alarms (see net fleet)\n"
	if output != want {
		t.Fatalf("status\n%s\nwant\n%s", output, want)
	}
}

func TestStatusFallsBackToUPSMIB(t *testing.T) {
	t.Parallel()

	output, err := runStatus(t, snmpfake.With(map[string]string{
		upsModel: "'Generic UPS'", upsBatteryStatus: "3", upsMinutes: "12", upsCharge: "40",
		upsOutputSource: "5", upsOutputLoad: "20", upsInputVoltage: "0", upsTestSummary: "6", upsAlarms: "0",
	}))
	if err != nil {
		t.Fatal(err)
	}

	want := "ups1: Generic UPS\n" +
		"  output:    on battery, load 20%\n" +
		"  input:     0 V\n" +
		"  battery:   low, charge 40%, runtime 12 min\n" +
		"  self-test: never run\n" +
		"  alarms:    output on battery; battery low\n"
	if output != want {
		t.Fatalf("status\n%s\nwant\n%s", output, want)
	}

	_, err = runStatus(t, snmpfake.With(nil))
	if !errors.Is(err, errUnexpected) {
		t.Fatalf("status of an agent without UPS MIBs error = %v", err)
	}
}

func TestSelfTestStartsFromTheConsole(t *testing.T) {
	t.Parallel()

	fake := newFakeNMC()
	card, _, out := testCard(t, fake, nil)

	err := card.selfTest(t.Context())
	if err != nil || out.String() != "ups1: self-test started (E000); status shows its result in a minute\n" ||
		!strings.Contains(strings.Join(fake.commands, "\n"), commandSelfTest) {
		t.Fatalf("self-test = %v, %q, commands %v", err, out.String(), fake.commands)
	}

	fake.setCode = "E102"

	err = card.selfTest(t.Context())
	if !errors.Is(err, errResult) {
		t.Fatalf("self-test refused error = %v; want errResult", err)
	}
}

// What feeds the load from the mains is no alarm, and a card that gives no state has not said that all is well.
func TestStatusAlarms(t *testing.T) {
	t.Parallel()

	const model = "'UPS'"

	for want, all := range map[string][]map[string]string{
		"none": {
			{apcModel: model, apcOutputStatus: "4", apcBatteryStatus: "2"},
			{apcModel: model, apcOutputStatus: "20", apcBatteryStatus: "2"},
			{upsModel: model, upsOutputSource: "6", upsBatteryStatus: "2"},
			{upsModel: model, upsOutputSource: "7", upsAlarms: "0"},
		},
		"output static bypass standby": {{apcModel: model, apcOutputStatus: "17", apcBatteryStatus: "2"}},
		"battery not present":          {{apcModel: model, apcOutputStatus: "2", apcBatteryStatus: "5"}},
		"output on battery":            {{upsModel: model, upsOutputSource: "5"}},
		"-":                            {{apcModel: model}},
	} {
		for _, values := range all {
			output, err := runStatus(t, snmpfake.With(values))
			if err != nil || !strings.HasSuffix(output, "alarms:    "+want+"\n") {
				t.Errorf("status of %v = %v; want the alarms %q\n%s", values, err, want, output)
			}
		}
	}
}
