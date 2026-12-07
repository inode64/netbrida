package tplinknew

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
)

const (
	portFaultMissing   = "missing"
	portFaultUnknown   = "unknown"
	portFaultIgnored   = "ignored"
	portFaultInjection = "injection"
)

const showPortConfig = "show interface configuration"

func TestPortStateUsesShutdownAndFreshReadback(t *testing.T) {
	t.Parallel()

	for _, enable := range []bool{false, true} {
		before := fixture(t, "omada-configuration.txt")
		after := strings.Replace(before, "Gi1/0/2   Enable", "Gi1/0/2   Disable", 1)
		state, command := "disable", "shutdown"

		if enable {
			before, after = after, before
			state, command = "enable", "no shutdown"
		}

		console := newFakeConsole(map[string]string{showPortConfig: before})
		console.changes[command] = [2]string{showPortConfig, after}
		args := action.NewArgs()
		args.Set("port", "Gi1/0/2")
		args.Set("state", state)
		cli, out, _ := consoleRequest(t, args, console)
		err := cli.PortState(t.Context())

		want := []string{
			consoleEnable, consolePaging, showPortConfig, commandConfigure,
			"interface gigabitEthernet 1/0/2", command, commandEnd, showPortConfig, commandExit, commandExit,
		}
		if err != nil || !slices.Equal(console.commands(), want) ||
			!strings.Contains(flushed(t, cli, out), "verified; not saved") {
			t.Fatalf("state %s: err=%v commands=%q output=%s", state, err, console.commands(), out)
		}
	}
}

func TestPortStateRefusesMissingAndUnknownPortsAndRejectedChanges(t *testing.T) {
	t.Parallel()

	for _, scenario := range []string{
		portFaultMissing, portFaultUnknown, "refused", portFaultIgnored, portFaultInjection,
	} {
		console := newFakeConsole(map[string]string{showPortConfig: fixture(t, "omada-configuration.txt")})
		args := action.NewArgs()
		args.Set("port", "Gi1/0/2")
		args.Set("state", "disable")

		switch scenario {
		case portFaultMissing:
			args.Set("port", "Gi1/0/999")
		case portFaultUnknown:
			console.outputs[showPortConfig] = strings.ReplaceAll(console.outputs[showPortConfig], "Enable", "Bogus")
		case "refused":
			console.refused["shutdown"] = true
		case portFaultInjection:
			args.Set("port", "Gi1/0/2\nshutdown")
		case portFaultIgnored:
		}

		cli, out, _ := consoleRequest(t, args, console)

		err := cli.PortState(t.Context())
		if err == nil || strings.Contains(flushed(t, cli, out), "verified;") {
			t.Fatalf("%s: %v, %s", scenario, err, out)
		}

		if (scenario == portFaultMissing || scenario == portFaultUnknown || scenario == portFaultInjection) &&
			slices.Contains(console.commands(), commandConfigure) {
			t.Fatalf("%s sent configuration commands: %q", scenario, console.commands())
		}

		if scenario == portFaultIgnored && !errors.Is(err, switches.ErrUnexpected) {
			t.Fatalf("ignored change: %v", err)
		}
	}
}
