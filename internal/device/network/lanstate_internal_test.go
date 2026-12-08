package network

import (
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"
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
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode %v, %v; want 0600", info.Mode().Perm(), err)
	}
}

func TestMergeKeepsThisHostAndPrunesTheOld(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC)
	state := lanState{
		Updated:      time.Time{},
		DevicesSince: time.Time{},
		Pairs:        []pair{},
		Tables:       []tablePair{},
		Tallies:      []askedBy{},
		Events:       []finding{},
		OwnPorts:     []ownPort{},
		Devices:      []learnedMAC{},
		Version:      stateVersion,
	}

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
	state := lanState{
		Updated:      start,
		DevicesSince: time.Time{},
		Pairs:        []pair{},
		Tables:       []tablePair{},
		Tallies:      []askedBy{},
		Events:       []finding{},
		OwnPorts:     []ownPort{},
		Devices:      []learnedMAC{},
		Version:      stateVersion,
	}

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
