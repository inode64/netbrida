package tplinknew

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
)

const (
	testCommunity = "fixture-ro"
	addCommunity  = "snmp-server community " + testCommunity + " read-only"
	noCommunity   = "\r\n NO community entry exists.\r\n"
	// longCommunity does not fit in the 16 characters of the column of an SG2210P, which ends after cutCommunity.
	longCommunity = cutCommunity + "name"
	cutCommunity  = "fixture-ro-long-"
	readWrite     = "read-write"
)

// wrappedTable is show snmp-server community of an SG2210P 5.30 listing longCommunity with access: the rest of a name
// that does not fit in its column goes in the next line.
func wrappedTable(access string) string {
	return "\r\nIndex     Name             Type           MIB-View       \r\n" +
		"-----     ----             ----           --------       \r\n" +
		"1         public           read-only      viewDefault    \r\n" +
		"2         " + cutCommunity + " " + access + "      viewDefault    \r\n" +
		"          name                                           \r\n\r\n"
}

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
	console.changes[addCommunity] = [2]string{showCommunity, communityTable(switches.ReadOnly)}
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
		{switches.ReadOnly, false},
		{readWrite, true},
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

func TestConsoleCommunityWrappedByTheTableIsFound(t *testing.T) {
	t.Parallel()

	missing := newFakeConsole(map[string]string{showCommunity: noCommunity})
	missing.changes["snmp-server community "+longCommunity+" read-only"] = [2]string{
		showCommunity, wrappedTable(switches.ReadOnly),
	}

	for _, test := range []struct {
		console *fakeConsole
		want    string
	}{
		{missing, "sw1: community added, read-only"},
		{
			newFakeConsole(map[string]string{showCommunity: wrappedTable(switches.ReadOnly)}),
			"sw1: the community is already there, read-only",
		},
	} {
		cli, out, _ := consoleRequest(t, action.NewArgs(), test.console)
		cli.req.Config.Global.SNMP.Community = longCommunity

		err := cli.Community(t.Context())
		if text := flushed(t, cli, out); err != nil || !strings.Contains(text, test.want) {
			t.Errorf("community = %v, output %q; want %q", err, text, test.want)
		}
	}
}

func TestConsoleCommunityReadsTheWholeNameOfAWrappedOne(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		community, access, want string
	}{
		{longCommunity, switches.ReadOnly, switches.ReadOnly},
		{longCommunity, readWrite, readWrite},
		{cutCommunity, switches.ReadOnly, ""},
		{"name", switches.ReadOnly, ""},
		{"public", readWrite, switches.ReadOnly},
	} {
		output := strings.ReplaceAll(wrappedTable(test.access), "\r", "")
		if got := consoleCommunity(output, test.community); got != test.want {
			t.Errorf("access of %s with the wrapped one %s = %q; want %q", test.community, test.access, got, test.want)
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
