package tplinknew

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
)

const (
	poeConfiguration = "show power inline configuration interface gigabitEthernet 1/0/5"
	poeInformation   = "show power inline information interface gigabitEthernet 1/0/5"
)

func poeConsole(status string) *fakeConsole {
	return newFakeConsole(map[string]string{
		poeConfiguration: "Interface  PoE-Status  PoE-Prior  Power-Limit(w)  Time-Range  PoE-Profile\r\n" +
			"---------  ----------  ---------  --------------  ----------  -----------\r\n" +
			"Gi1/0/5    " + status + "      Low        Class4          No Limit    No Profile\r\n",
		poeInformation: "Interface  Power(w)  Current(mA)  Voltage(v)  PD-Class  Power-Status\r\n" +
			"Gi1/0/5    4.9       93           53.1        Class3    ON\r\n",
	})
}

func poeArgs(port string, off int) action.Args {
	args := action.NewArgs()
	args.Set(switches.ParamPort, port)
	args.Set(paramOff, off)

	return args
}

func TestPoECycleTurnsThePortOffAndOnWithoutSaving(t *testing.T) {
	t.Parallel()

	console := poeConsole("Enable")
	cli, out, _ := consoleRequest(t, poeArgs("Gi1/0/5", 1), console)

	err := cli.PoECycle(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	want := []string{
		consoleEnable, consolePaging, poeConfiguration, commandConfigure, "interface gigabitEthernet 1/0/5",
		commandPoEOff, commandPoEOn, commandEnd, poeInformation, commandExit, commandExit,
	}
	if fmt.Sprint(console.commands()) != fmt.Sprint(want) {
		t.Fatalf("poe-cycle commands = %q; want %q", console.commands(), want)
	}

	text := flushed(t, cli, out)
	if !strings.Contains(text, "sw1: Gi1/0/5: PoE off for 1s\nsw1: Gi1/0/5: PoE on again (not saved)\n") ||
		!strings.Contains(text, "Gi1/0/5    4.9") {
		t.Fatalf("poe-cycle output = %q", text)
	}
}

func TestPoECycleRefusesPortsItCannotTellAreEnabled(t *testing.T) {
	t.Parallel()

	for status, want := range map[string]error{"Disable": action.ErrArguments, "Unknown": switches.ErrUnexpected} {
		console := poeConsole(status)
		cli, _, _ := consoleRequest(t, poeArgs("Gi1/0/5", 1), console)

		err := cli.PoECycle(t.Context())
		if !errors.Is(err, want) || slices.Contains(console.commands(), commandPoEOff) {
			t.Fatalf("poe-cycle of a %s port = %v after %q", status, err, console.commands())
		}
	}

	for _, args := range []action.Args{poeArgs("5", 1), poeArgs("Gi1/0/5", 0), poeArgs("Gi1/0/5", 61)} {
		cli, _, dials := consoleRequest(t, args, newFakeConsole(nil))

		err := cli.PoECycle(t.Context())
		if !errors.Is(err, action.ErrArguments) || *dials != 0 {
			t.Fatalf("poe-cycle %v error = %v after %d connections", args, err, *dials)
		}
	}
}

func TestPoECycleTurnsThePowerBackOnWhenCancelled(t *testing.T) {
	t.Parallel()

	console := poeConsole("Enable")
	cli, _, _ := consoleRequest(t, poeArgs("Gi1/0/5", 60), console)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	err := cli.PoECycle(ctx)
	if !errors.Is(err, context.Canceled) || !slices.Contains(console.commands(), commandPoEOn) {
		t.Fatalf("cancelled poe-cycle = %v after %q", err, console.commands())
	}
}

// lostAfter is a console whose answer to one command never comes: the command reaches the switch, but the wait
// for its prompt ends, as when the run is cancelled or the switch is slow.
type lostAfter struct {
	*fakeConsole

	command string
	lost    bool
}

func (c *lostAfter) Send(text string) error {
	c.lost = text == c.command

	return c.fakeConsole.Send(text)
}

func (c *lostAfter) Expect(ctx context.Context, pattern *regexp.Regexp, timeout time.Duration) (string, error) {
	if c.lost {
		c.lost = false

		return "", context.DeadlineExceeded
	}

	return c.fakeConsole.Expect(ctx, pattern, timeout)
}

// Once the command that turns the power off was sent, the power may be off whatever became of its answer, so it
// is turned back on; a command the console refused left it on.
func TestPoECycleTurnsThePowerBackOnWhenTheOffAnswerIsLost(t *testing.T) {
	t.Parallel()

	console := poeConsole("Enable")
	cli, _, _ := consoleRequest(t, poeArgs("Gi1/0/5", 1), console)
	cli.dial = func(context.Context) (line, error) {
		return &lostAfter{fakeConsole: console, command: commandPoEOff, lost: false}, nil
	}

	err := cli.PoECycle(t.Context())
	if !errors.Is(err, context.DeadlineExceeded) || !slices.Contains(console.commands(), commandPoEOn) {
		t.Fatalf("poe-cycle without the answer to PoE off = %v after %q", err, console.commands())
	}

	refusing := poeConsole("Enable")
	refusing.refused[commandPoEOff] = true
	cli, _, _ = consoleRequest(t, poeArgs("Gi1/0/5", 1), refusing)

	err = cli.PoECycle(t.Context())
	if !errors.Is(err, switches.ErrUnexpected) || slices.Contains(refusing.commands(), commandPoEOn) {
		t.Fatalf("poe-cycle refused by the console = %v after %q", err, refusing.commands())
	}
}
