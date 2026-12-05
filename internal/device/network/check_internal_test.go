package network

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

	cfg, err := config.Parse([]byte(fleetConfig))
	if err != nil {
		t.Fatal(err)
	}

	agents := fleetAgents()
	functions := &functions{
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
		arp:   "", vendorFiles: nil,
	}

	catalog, err := action.NewCatalog([]action.Kind{
		{Resolve: fixedFamily(famX), Kind: config.KindSwitch, Families: []string{famX}},
		{Resolve: fixedFamily(apcNMC), Kind: config.KindUPS, Families: []string{apcNMC}},
		{Resolve: nil, Kind: config.KindBMC, Families: []string{testBMCFamily}},
	}, append(functions.specs(), checkSpecs()...))
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer

	values := action.NewArgs()
	for name, value := range args {
		values.Set(name, value)
	}

	err = catalog.Run(t.Context(), &action.Invocation{
		Config: cfg, Out: &out, Args: values, Device: "", Function: "check", Limit: config.LevelRead,
		Progress: nil,
		Access: func(device *config.Device) config.Level {
			if device.Address == testBMCAddress {
				return config.LevelNone
			}

			return config.LevelRead
		},
	})

	return out.String(), err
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

func fixedFamily(name string) action.Resolver {
	return func(context.Context, *config.Config, string, *config.Device) (string, error) { return name, nil }
}

func TestCheckReportsJSONAndFailsWhenStrict(t *testing.T) {
	t.Parallel()

	output, err := runCheck(t, map[string]any{paramJSON: true, "strict": true})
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
