package apcnmc

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

// fakeAgent answers the objects it holds and leaves the others out, as an SNMP agent does.
type fakeAgent struct {
	values map[string]snmpclient.Variable
}

func (a *fakeAgent) Get(_ context.Context, oids ...string) ([]snmpclient.Variable, error) {
	var found []snmpclient.Variable

	for _, oid := range oids {
		if variable, held := a.values[oid]; held {
			found = append(found, variable)
		}
	}

	return found, nil
}

// Walk walks nothing: status reads the card with GET only.
func (*fakeAgent) Walk(context.Context, string, bool, func(snmpclient.Variable) error) error {
	return nil
}

func agentWith(values map[string]string) *fakeAgent {
	agent := &fakeAgent{values: map[string]snmpclient.Variable{}}

	for oid, value := range values {
		kind := snmpclient.TagInteger
		if strings.HasPrefix(value, "'") {
			kind, value = snmpclient.TagString, strings.Trim(value, "'")
		}

		agent.values[oid] = snmpclient.Variable{OID: strings.TrimPrefix(oid, "."), Type: kind, Value: value}
	}

	return agent
}

func runStatus(t *testing.T, fake *fakeAgent) (string, error) {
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

	output, err := runStatus(t, agentWith(map[string]string{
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

	output, err := runStatus(t, agentWith(map[string]string{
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

	_, err = runStatus(t, agentWith(nil))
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
