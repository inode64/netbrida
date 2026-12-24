package network

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
	"github.com/inode64/netbrida/internal/transport/snmpclient/snmpfake"
)

var errFixture = errors.New("fixture error")

// checkSpecs stand for the check functions of the families: the switch has a web login and no console one,
// and the UPS card refuses its console login, naming the password the error must hide.
func checkSpecs() []*action.Spec {
	return []*action.Spec{
		uniform.CheckSpec(config.KindSwitch, []string{famX}, "", func(_ context.Context, req *action.Request) error {
			if req.Args.String(uniform.ParamVia) == uniform.ViaConsole {
				return uniform.NoCheck(req, uniform.ViaConsole)
			}

			return nil
		}),
		uniform.CheckSpec(config.KindUPS, []string{apcNMC}, "", func(_ context.Context, req *action.Request) error {
			if req.Args.String(uniform.ParamVia) == uniform.ViaWeb {
				return uniform.NoCheck(req, uniform.ViaWeb)
			}

			password, err := req.Password()
			if err != nil {
				return err
			}

			return fmt.Errorf("%w: %s refused", errFixture, password)
		}),
	}
}

// runCheck runs check over fleetConfig with the families of checkSpecs, with args; sw-hidden is not
// readable.
func runCheck(t *testing.T, args map[string]any) (string, error) {
	t.Helper()

	agents := fleetAgents()
	tested := &functions{
		knock: nil, dhcp: nil, dns: nil, poison: nil, ipv6: nil,
		hostKey: nil, certificate: nil, redirects: nil, sip: nil,
		connect: func(host string, _ *snmpclient.Options) snmpclient.Agent {
			if agents[host] == nil {
				return snmpfake.Silent()
			}

			return &snmpfake.Agent{
				Variables: slices.Concat(agents[host].Variables, []snmpclient.Variable{
					variable(sysName, snmpclient.TagString, host),
				}),
			}
		},
		probe: func(_ context.Context, host, port string) bool { return host == "192.0.2.22" && port == "443" },
		arp:   "", vendorFiles: nil, own: nil, now: nil, wait: nil, sys: "", listen: nil,
		leaseFiles: nil,
	}

	return runInFleet(t, tested, checkSpecs(), "check", config.LevelRead, args, nil)
}

func TestCheckLogsInWhereFamiliesCanAndAsksSNMP(t *testing.T) {
	t.Parallel()

	output, err := runCheck(t, nil)
	if err != nil {
		t.Fatalf("check: %v\n%s", err, output)
	}

	want := []string{
		`^DEVICE +TYPE +FAMILY +WEB +CONSOLE +SNMP$`,
		`^bmc-a +bmc +- +no answer +- +no answer$`,
		`^sw-a +switch +fam-x +ok +- +ok$`,
		`^ups-a +ups +apc-nmc +no answer +FAILED +ok$`,
		`^ups-b +ups +apc-nmc +tcp/443 open +FAILED +no answer$`,
		`^4 devices: 3 failures$`,
		`^  bmc-a family: .*needs a family$`,
		`^  ups-a console: fixture error: <PASSWORD> refused$`,
		`^  ups-b console: fixture error: <PASSWORD> refused$`,
	}

	lines := strings.Split(strings.TrimSuffix(output, "\n"), "\n")
	if len(lines) != len(want) {
		t.Fatalf("check output has %d lines; want %d:\n%s", len(lines), len(want), output)
	}

	for index, pattern := range want {
		if !regexp.MustCompile(pattern).MatchString(lines[index]) {
			t.Fatalf("line %d = %q; want %s", index, lines[index], pattern)
		}
	}
}

func TestCheckReportsJSONAndFailsWhenStrict(t *testing.T) {
	t.Parallel()

	output, err := runCheck(t, map[string]any{paramJSON: true, paramStrict: true})
	if !errors.Is(err, action.ErrFindings) {
		t.Fatalf("strict check error = %v", err)
	}

	var report checkReport

	err = json.Unmarshal([]byte(output), &report)
	if err != nil {
		t.Fatalf("check JSON: %v\n%s", err, output)
	}

	if report.Failures != 3 || len(report.Devices) != 4 || report.Devices[2].Console != "FAILED" ||
		report.Devices[2].Failures[0] != "console: fixture error: <PASSWORD> refused" {
		t.Fatalf("check report = %+v", report)
	}

	// Lists without items are empty, so that a reader can range over them.
	if !strings.Contains(output, `"notes": []`) || !strings.Contains(output, `"failures": []`) {
		t.Fatalf("check JSON without empty lists:\n%s", output)
	}
}

// A device without a login to check, or whose family has none by the web, still has to answer something; a phone
// may only do by SIP.
func TestCheckFailsWhenNothingAnswers(t *testing.T) {
	t.Parallel()

	const phones = "devices:\n  t42: {address: 192.0.2.70, type: phone, family: x}\n" +
		"  off: {address: 192.0.2.79, type: phone, family: x}\n  imp: {address: 192.0.2.78, type: printer, family: x}\n"

	cfg, err := config.Parse([]byte(phones))
	if err != nil {
		t.Fatal(err)
	}

	tested := phoneFunctions(t)

	output, err := invoke(t, nil, tested.specs(), &action.Invocation{
		Config:   cfg,
		Out:      nil,
		Progress: nil,
		Access:   nil,
		Args:     testArgs(map[string]any{paramJSON: true, paramStrict: true}),
		Device:   "",
		Function: "check",
		Limit:    config.LevelRead,
	})
	if !errors.Is(err, action.ErrFindings) {
		t.Fatalf("strict check of devices that are off = %v\n%s", err, output)
	}

	var report checkReport

	decode(t, output, &report)

	failures := map[string][]string{}
	for _, device := range report.Devices {
		failures[device.Name] = device.Failures
	}

	want := map[string][]string{
		"t42": {}, "off": {"no answer by web, SNMP or SIP"}, "imp": {"no answer by web or SNMP"},
	}
	if !maps.EqualFunc(failures, want, slices.Equal) {
		t.Fatalf("failures = %q; want %q", failures, want)
	}
}
