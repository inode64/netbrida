package network

import (
	"os"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

const (
	locateName  = "locate"
	resolveName = "resolve"
	wakeName    = "wake"
)

// The name of a device the caller may not read is like one nobody knows: neither its address nor that it exists is
// told.
func TestNoFunctionTellsTheAddressOfADeviceTheCallerMayNotRead(t *testing.T) {
	t.Parallel()

	const hidden, unknown, address = "ups-hidden", "ups-nobody", "127.0.0.9"

	for function, args := range map[string]func(name string) map[string]any{
		locateName:   func(name string) map[string]any { return map[string]any{paramIP: name} },
		resolveName:  func(name string) map[string]any { return map[string]any{paramIP: name, paramJSON: true} },
		wakeName:     func(name string) map[string]any { return map[string]any{paramIP: name, paramDryRun: true} },
		"contain":    func(name string) map[string]any { return map[string]any{paramIP: name} },
		"snmp-sweep": func(name string) map[string]any { return map[string]any{paramNetworks: []string{name}} },
		"snmp-walk": func(name string) map[string]any {
			return map[string]any{paramHost: name, paramOIDs: []string{sysUpTime}, paramPrint: true}
		},
	} {
		tested, cfg := resolveFixture(t)
		tested.connect = snmpclient.Open

		err := os.WriteFile(tested.arp, []byte(arpHeading+address+"  0x1  0x2  "+resolveMAC+"  *  eth0\n"), 0o600)
		if err != nil {
			t.Fatal(err)
		}

		none := config.LevelNone
		device := new(config.Device)
		device.Address, device.Type, device.MCP.Access = address, config.KindUPS, &none
		cfg.Devices = map[string]*config.Device{hidden: device}

		run := func(name string) string {
			var (
				output string
				err    error
			)

			switch function {
			case resolveName:
				output, err = runResolve(t, tested, cfg, args(name))
			case wakeName:
				wake, _, _ := wakeFixture(t)
				output, err = runWake(t, wake, cfg, args(name), config.LevelWrite)
			default:
				output, err = invoke(t, nil, tested.specs(), &action.Invocation{
					Config: cfg, Out: nil, Progress: nil, Access: cfg.Access, Args: testArgs(args(name)), Device: "",
					Function: function, Limit: config.LevelAdmin,
				})
			}

			if err != nil {
				output += err.Error()
			}

			return strings.ReplaceAll(output, name, "NAME")
		}

		told, want := run(hidden), run(unknown)
		if told != want || strings.Contains(told, address) {
			t.Errorf("%s of a hidden device tells %q; of a name nobody knows, %q", function, told, want)
		}
	}
}
