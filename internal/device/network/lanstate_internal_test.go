package network

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/config"
)

func TestUpdateStateRefusesTrailingDataWithoutOverwriting(t *testing.T) {
	t.Parallel()

	for _, tail := range []string{`{}`, `null`, `[]`, `broken`} {
		t.Run(tail, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			path := filepath.Join(dir, stateFile)
			original := `{"version":1}` + "\n" + tail

			err := os.WriteFile(path, []byte(original), 0o600)
			if err != nil {
				t.Fatal(err)
			}

			changed := false

			err = updateState(dir, func(*lanState) { changed = true })
			if !errors.Is(err, errState) || changed {
				t.Fatalf("updateState = %v, callback called = %t; want ErrState before any change", err, changed)
			}

			data, err := fs.ReadFile(os.DirFS(dir), stateFile)
			if err != nil || string(data) != original {
				t.Fatalf("state file = %q, %v; want unchanged %q", data, err, original)
			}
		})
	}
}

func testScope() *lanScope {
	return &lanScope{
		interfaces: map[string]bool{
			testInterface: true,
		},
		own:       map[netip.Addr]bool{netip.MustParseAddr(testOwnAddress): true},
		ownMACs:   map[string]bool{testOwnMAC: true},
		ifaceMACs: map[string]string{testInterface: testOwnMAC},
		expected:  nil,
		recent:    time.Hour,
		nets:      nil,
		exempt:    config.Allowed{MACs: nil, Prefixes: nil, Set: false},
		known:     func(string, string) bool { return false },
	}
}

func seen(addr, mac string) observation {
	return observation{ip: netip.MustParseAddr(addr), mac: mac, iface: testInterface, where: ""}
}

// Monitoring and an MCP client may audit at once: the lock keeps both updates.
func TestUpdateStateKeepsConcurrentUpdates(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	now := time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC)

	var group sync.WaitGroup

	for index := range 8 {
		group.Go(func() {
			err := updateState(dir, func(state *lanState) {
				state.merge(
					[]observation{seen("192.0.2."+strconv.Itoa(10+index), "00:00:5e:00:53:01")},
					testScope(),
					now,
				)
			})
			if err != nil {
				t.Error(err)
			}
		})
	}

	group.Wait()

	state, err := loadState(dir)
	if err != nil || len(state.Pairs) != 8 {
		t.Fatalf("state after 8 updates = %d pairs, %v", len(state.Pairs), err)
	}

	info, err := os.Stat(filepath.Join(dir, stateFile))
	if err != nil {
		t.Fatal(err)
	}

	if info.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode %v; want 0600", info.Mode().Perm())
	}
}

func TestMergeKeepsThisHostAndPrunesTheOld(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC)
	state := emptyState()

	// The address of this host from its own MAC address is no station and no finding; from another it is.
	found := state.merge([]observation{
		seen(testOwnAddress, testOwnMAC), seen("192.0.2.20", "00:00:5e:00:53:20"),
	}, testScope(), start)
	if len(found) != 0 || len(state.Pairs) != 1 {
		t.Fatalf("baseline = %v, %d pairs", found, len(state.Pairs))
	}

	found = state.merge([]observation{seen(testOwnAddress, "00:00:5e:00:53:66")}, testScope(), start.Add(time.Minute))
	if len(found) != 1 || found[0].Kind != kindGateway || len(state.Events) != 1 {
		t.Fatalf("claim = %v, events %v", found, state.Events)
	}

	// A month and a week later, the station and the event are gone.
	state.merge(nil, testScope(), start.Add(pairRetention+eventRetention))

	if len(state.Pairs) != 0 || len(state.Events) != 0 {
		t.Fatalf("after retention = %v, %v", state.Pairs, state.Events)
	}
}

func TestPruneKeepsTheNewestWithinTheCaps(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC)
	state := emptyState()
	state.Updated = start

	for index := range mostPairs + 2 {
		at := start.Add(time.Duration(index) * time.Second)
		addr := netip.AddrFrom4([4]byte{10, byte(index >> 16), byte(index >> 8), byte(index)})
		state.Pairs = append(state.Pairs, pair{
			FirstSeen: at, LastSeen: at, IP: addr.String(), MAC: testPrinterMAC, Interface: testInterface, Where: "",
		})
	}

	state.prune(start.Add(time.Hour))

	if len(state.Pairs) != mostPairs || state.Pairs[0].IP != "10.0.0.2" {
		t.Fatalf("after the cap = %d pairs from %s; want %d from 10.0.0.2", len(state.Pairs), state.Pairs[0].IP,
			mostPairs)
	}
}

// A long flood of made-up addresses fills every list, and the state still has to be read back.
func TestAFullStateIsReadBack(t *testing.T) {
	t.Parallel()

	const where, iface = "core-switch gigabitEthernet 1/0/24", "enp65s0f0np0"

	dir := t.TempDir()
	now := time.Date(2026, 1, 5, 10, 0, 0, 123456789, time.FixedZone("CET", 3600))
	mac := func(index int) string { return fmt.Sprintf("02:00:5e:00:%02x:%02x", index>>8, index&0xff) }
	addr := func(index int) string {
		return fmt.Sprintf("2001:db8:1:2:3:4:%x:%x", index>>8+0x1000, index&0xff+0x1000)
	}

	err := updateState(dir, func(state *lanState) {
		for index := range mostPairs {
			state.Pairs = append(state.Pairs, pair{
				FirstSeen: now, LastSeen: now, IP: addr(index), MAC: mac(index), Interface: iface, Where: where,
			})
			state.Tables = append(state.Tables, tablePair{
				FirstSeen: now, LastSeen: now, IP: addr(index), MAC: mac(index), Switch: "core-switch",
			})
			state.Devices = append(
				state.Devices,
				learnedMAC{FirstSeen: now, LastSeen: now, MAC: mac(index), Where: where},
			)
			state.Known = append(state.Known, knownStation{
				FirstSeen: now, LastSeen: now, MAC: mac(index), IP: addr(index), Interface: iface, Where: where,
				Learned: false,
			})
		}

		for index := range mostEvents {
			state.Events = append(state.Events, finding{
				At: now, Severity: severityAlert, Kind: kindChanged, IP: addr(index), MAC: mac(index),
				Previous: mac(index + 1), Interface: iface, Where: where, Detail: mac(index+1) + " was on " + where,
			})
		}

		state.KnownSince, state.Updated = now, now
	})
	if err != nil {
		t.Fatal(err)
	}

	state, err := loadState(dir)
	if err != nil || len(state.Known) != mostPairs || len(state.Events) != mostEvents {
		t.Fatalf("the full state is not read back: %v", err)
	}
}
