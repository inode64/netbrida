package tplinknew

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
)

const (
	testCommunity = "fixture-ro"
	addCommunity  = "snmp-server community " + testCommunity + " read-only"
	noCommunity   = "\r\n NO community entry exists.\r\n"
)

// communityTable is show snmp-server community listing public read-write and, when access is given,
// testCommunity with it.
func communityTable(access string) string {
	table := "\r\n Index    Name                Type          MIB-View\r\n -----    ----                ----          " +
		"--------\r\n 1        public              read-write    viewDefault\r\n"
	if access != "" {
		table += " 2        " + testCommunity + "          " + access + "     viewDefault\r\n"
	}

	return table
}

func TestConsoleCommunityIsAddedReadOnlyAndSaved(t *testing.T) {
	t.Parallel()

	console := newFakeConsole(map[string]string{showCommunity: noCommunity})
	console.changes[addCommunity] = [2]string{showCommunity, communityTable("read-only")}
	cli, out, _ := consoleRequest(t, action.NewArgs(), console)
	cli.req.Config.Global.SNMP.Community = testCommunity

	err := cli.Community(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	want := []string{
		consoleEnable, consolePaging, showCommunity, commandConfigure, addCommunity, commandEnd, commandSave,
		showCommunity, commandExit, commandExit,
	}
	if fmt.Sprint(console.commands()) != fmt.Sprint(want) {
		t.Fatalf("community commands = %q; want %q", console.commands(), want)
	}

	text := flushed(t, cli, out)
	if !strings.Contains(text, "sw1: community added, read-only") || !strings.Contains(text, "configuration saved") ||
		strings.Contains(text, testCommunity) {
		t.Fatalf("community output = %q; want it added, saved and hidden", text)
	}
}

func TestConsoleCommunityThereIsLeftAlone(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		access string
		fails  bool
	}{
		{"read-only", false},
		{"read-write", true},
	} {
		console := newFakeConsole(map[string]string{showCommunity: communityTable(test.access)})
		cli, out, _ := consoleRequest(t, action.NewArgs(), console)
		cli.req.Config.Global.SNMP.Community = testCommunity

		err := cli.Community(t.Context())

		want := []string{consoleEnable, consolePaging, showCommunity, commandExit, commandExit}
		if (err != nil) != test.fails || fmt.Sprint(console.commands()) != fmt.Sprint(want) {
			t.Fatalf("community %s: error %v, commands %q, output %q; want no change", test.access, err,
				console.commands(), flushed(t, cli, out))
		}
	}
}

func TestConsoleCommunityMissingAfterAddingFails(t *testing.T) {
	t.Parallel()

	console := newFakeConsole(map[string]string{showCommunity: noCommunity})
	cli, _, _ := consoleRequest(t, action.NewArgs(), console)
	cli.req.Config.Global.SNMP.Community = testCommunity

	err := cli.Community(t.Context())
	if err == nil || !strings.Contains(err.Error(), "after adding it") {
		t.Fatalf("community that does not appear: %v; want an error", err)
	}
}

func TestConsoleCommunityNeedsOne(t *testing.T) {
	t.Parallel()

	cli, _, dials := consoleRequest(t, action.NewArgs(), newFakeConsole(nil))

	err := cli.Community(t.Context())
	if !errors.Is(err, action.ErrNoCommunity) || *dials != 0 {
		t.Fatalf("community without one: %v after %d connections; want ErrNoCommunity before connecting", err,
			*dials)
	}
}
