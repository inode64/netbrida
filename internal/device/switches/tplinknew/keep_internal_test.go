package tplinknew

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/switches/switchtest"
)

// keptConsoles returns a catalog that keeps sessions and runs interfaces on consoles it records.
func keptConsoles(t *testing.T) (*action.Catalog, *[]*fakeConsole) {
	t.Helper()

	outputs := map[string]string{
		showStatus: fixture(t, "omada-status.txt"), showConfiguration: fixture(t, "omada-configuration.txt"),
	}
	consoles := new([]*fakeConsole)

	run := func(ctx context.Context, req *action.Request) error {
		return (&CLI{req: req, dial: func(context.Context) (line, error) {
			console := newFakeConsole(outputs)
			*consoles = append(*consoles, console)

			return console, nil
		}}).Interfaces(ctx)
	}

	catalog, err := action.NewCatalog(
		[]action.Kind{{Resolve: nil, Kind: config.KindSwitch, Families: []string{switches.TPLinkNew}}},
		[]*action.Spec{{
			Run: run, Change: nil, Kind: config.KindSwitch, Name: "interfaces", Summary: "Interfaces.",
			Families: nil, Params: nil, Level: config.LevelRead,
		}},
	)
	if err != nil {
		t.Fatal(err)
	}

	catalog.KeepSessions(time.Minute, time.Hour)

	return catalog, consoles
}

func runInterfaces(t *testing.T, catalog *action.Catalog, cfg *config.Config) {
	t.Helper()

	var out bytes.Buffer

	err := catalog.Run(t.Context(), &action.Invocation{
		Config: cfg, Out: &out, Progress: nil, Access: nil, Args: action.NewArgs(), Device: "sw1",
		Function: "interfaces", Limit: config.LevelRead,
	})
	if err != nil {
		t.Fatalf("interfaces: %v\n%s", err, out.String())
	}
}

// consoleConfig is the configuration the runs of a process share.
func consoleConfig(t *testing.T) *config.Config {
	t.Helper()

	cfg, err := config.Parse(fmt.Appendf(nil, "global:\n  user: admin\n  password: %s\ndevices:\n  sw1:\n"+
		"    address: 192.0.2.1\n    type: switch\n    family: %s\n", testPassword, switches.TPLinkNew))
	if err != nil {
		t.Fatal(err)
	}

	return cfg
}

func TestConsoleSessionServesTheNextRun(t *testing.T) {
	t.Parallel()

	catalog, consoles := keptConsoles(t)
	cfg := consoleConfig(t)

	runInterfaces(t, catalog, cfg)
	runInterfaces(t, catalog, cfg)

	// One login; the empty line checks that the console still answers in the privileged mode.
	first := (*consoles)[0]
	want := []string{consoleEnable, consolePaging, showStatus, showConfiguration, "", showStatus, showConfiguration}

	if len(*consoles) != 1 || fmt.Sprint(first.commands()) != fmt.Sprint(want) || first.closed {
		t.Fatalf("%d logins, commands %q, closed %t", len(*consoles), first.commands(), first.closed)
	}

	// A console left in another mode is logged out and the run logs in again.
	first.mode = configMode

	runInterfaces(t, catalog, cfg)

	if len(*consoles) != 2 || !first.closed {
		t.Fatalf("%d logins after a console left in config mode, first closed %t", len(*consoles), first.closed)
	}

	catalog.CloseSessions(t.Context())

	if !(*consoles)[1].closed {
		t.Fatal("the kept console was not logged out at the end")
	}
}

func TestCheckLogsInToTheConsoleAndOut(t *testing.T) {
	t.Parallel()

	for _, refused := range []bool{false, true} {
		console := newFakeConsole(nil)
		if refused {
			console.afterPassword = "\r\nUser:"
		}

		req, _ := switchtest.Request(t, switches.TPLinkNew, "192.0.2.1", t.TempDir(), action.NewArgs())

		err := (&CLI{req: req, dial: func(context.Context) (line, error) { return console, nil }}).check(t.Context())
		if refused != (err != nil) || !console.closed {
			t.Fatalf("refused %t: check error = %v, console closed %t", refused, err, console.closed)
		}

		// The two exits leave the privileged mode and the console.
		want := []string{consoleEnable, consolePaging, "exit", "exit"}
		if !refused && fmt.Sprint(console.commands()) != fmt.Sprint(want) {
			t.Fatalf("commands %q; want %q", console.commands(), want)
		}
	}
}
