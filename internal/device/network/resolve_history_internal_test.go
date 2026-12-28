package network

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/leases"
)

func emptyLinux(context.Context) (*linuxReader, error) { return fixtureReader(), nil }
func fixtureReader() *linuxReader {
	var link, loopback net.Interface

	link.Name = testInterface
	link.HardwareAddr = net.HardwareAddr{0, 0, 94, 0, 83, 4}

	return &linuxReader{
		links:     map[int]net.Interface{1: link, 2: loopback},
		neighbors: func(int, int) ([]netlink.Neigh, error) { return nil, nil },
		addresses: func(netlink.Link, int) ([]netlink.Addr, error) { return nil, nil },
		route:     func(net.IP) ([]netlink.Route, error) { return nil, nil },
		close:     func() {}, timeout: func(time.Duration) error { return nil },
	}
}

func withNeighbors(context.Context) (*linuxReader, error) { return neighborReader(), nil }
func neighborReader() *linuxReader {
	reader := fixtureReader()
	reader.neighbors = func(int, int) ([]netlink.Neigh, error) {
		rows := neighborRows([2]string{resolveIP, stateStale}, [2]string{resolveIPv6, stateReachable},
			[2]string{testSecondAddress, stateFailed}, [2]string{"192.0.2.62", stateIncomplete},
			[2]string{"192.0.2.63", stateStale}, [2]string{"bad", stateStale})
		for i := range rows {
			rows[i].LinkIndex = 1
			rows[i].HardwareAddr = net.HardwareAddr{0, 0, 94, 0, 83, 2}
		}

		rows[4].HardwareAddr = nil

		return rows, nil
	}

	return reader
}

func TestLinuxAddressesNeighborsAndFailureStates(t *testing.T) {
	t.Parallel()

	reader := neighborReader()
	reader.addresses = func(netlink.Link, int) ([]netlink.Addr, error) {
		rows := make([]netlink.Addr, 3)
		for i, ip := range []string{testOwnAddress, "2001:db8::2", "127.0.0.1"} {
			rows[i].LinkIndex = 1
			rows[i].IPNet = &net.IPNet{IP: net.ParseIP(ip), Mask: nil}
		}

		rows[2].LinkIndex = 2

		return rows, nil
	}

	req, _ := request(t, map[string]any{paramJSON: true})
	notes := &noter{req: req, notes: nil}

	entries := reader.linuxAddresses(t.Context(), resolveTestTime(), notes)
	if len(notes.notes) != 0 {
		t.Fatalf("unexpected Linux address warnings: %v", notes.notes)
	}

	if len(entries) != 4 || entries[0].MAC != resolveMAC || entries[1].IP != resolveIPv6 ||
		entries[3].IP != "2001:db8::2" ||
		entries[3].Source != linuxAddress ||
		entries[0].Status != stateStale {
		t.Fatalf("Linux addresses: %+v", entries)
	}
}

func TestLinuxRejectsPartialOrOversizedDumps(t *testing.T) {
	t.Parallel()

	reader := fixtureReader()
	reader.neighbors = func(int, int) ([]netlink.Neigh, error) {
		return make([]netlink.Neigh, 1), netlink.ErrDumpInterrupted
	}

	rows, err := reader.readNeighbors(t.Context())
	if rows != nil || !errors.Is(err, netlink.ErrDumpInterrupted) {
		t.Fatalf("interrupted dump: %v, %v", rows, err)
	}

	reader.neighbors = func(int, int) ([]netlink.Neigh, error) { return make([]netlink.Neigh, maxLinuxRows+1), nil }

	rows, err = reader.readNeighbors(t.Context())
	if rows != nil || !errors.Is(err, errState) {
		t.Fatalf("oversized dump: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err = reader.routeTo(ctx, resolveIP)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled route: %v", err)
	}
}

func TestResolveRouteNeverAssignsGatewayMACToDestination(t *testing.T) {
	t.Parallel()

	resolver, cfg := resolverFixture(t)
	resolver.open = func(context.Context) (*linuxReader, error) {
		reader := neighborReader()
		reader.neighbors = func(int, int) ([]netlink.Neigh, error) {
			var item netlink.Neigh

			item.LinkIndex = 1
			item.IP = net.ParseIP(testOwnAddress)
			item.HardwareAddr = net.HardwareAddr{0, 0, 94, 0, 83, 2}

			return []netlink.Neigh{item}, nil
		}
		reader.route = func(dst net.IP) ([]netlink.Route, error) {
			if dst.String() != "198.51.100.80" {
				t.Errorf("route destination: %v", dst)
			}

			var route netlink.Route

			route.Gw = net.ParseIP(testOwnAddress)
			route.Src = net.ParseIP("192.0.2.2")
			route.LinkIndex = 1

			return []netlink.Route{route}, nil
		}

		return reader, nil
	}

	data, err := runResolver(t, resolver, cfg, map[string]any{
		"ip": "198.51.100.80", paramLocalOnly: true, paramJSON: true,
	})

	report := decodeResolved(t, data, err)
	if len(report.Matches) != 0 || len(report.Routes) != 1 || report.Routes[0].Gateway != testOwnAddress ||
		report.Routes[0].Source != "192.0.2.2" || report.Routes[0].Interface != testInterface {
		t.Fatalf("routed destination was confused with its gateway: %+v", report)
	}
}

func TestResolveOfflineHistoryKeepsOriginalDate(t *testing.T) {
	t.Parallel()

	resolver, cfg := resolverFixture(t)
	resolver.open = withNeighbors
	args := map[string]any{"ip": resolveIP, paramLocalOnly: true, paramJSON: true}
	data, err := runResolver(t, resolver, cfg, args)

	report := decodeResolved(t, data, err)
	if len(report.Matches) != 1 || report.Matches[0].Historical || !report.Matches[0].Latest {
		t.Fatalf("live cache lookup: %+v", report)
	}

	resolver.open = emptyLinux

	resolver.now = func() time.Time { return resolveTestTime().Add(24 * time.Hour) }
	for range 2 {
		data, err = runResolver(t, resolver, cfg, args)

		report = decodeResolved(t, data, err)
		if len(report.Matches) != 1 || !report.Matches[0].Historical || !report.Matches[0].Latest ||
			!report.Matches[0].LastSeen.Equal(resolveTestTime()) || report.Matches[0].Status != "history" {
			t.Fatalf("offline lookup lost or refreshed history: %+v", report)
		}
	}

	info, err := os.Stat(filepath.Join(cfg.Global.State, resolveHistoryFile))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("history permissions: %v, %v", info, err)
	}
}

func TestResolveReadsAuditHistoryWithoutChangingBaseline(t *testing.T) {
	t.Parallel()

	resolver, cfg := resolverFixture(t)

	err := updateState(cfg.Global.State, func(state *lanState) {
		state.Pairs = append(state.Pairs, pair{
			IP: resolveIP, MAC: resolveMAC, Interface: testInterface, Where: "",
			FirstSeen: resolveTestTime(), LastSeen: resolveTestTime(),
		})
	})
	if err != nil {
		t.Fatal(err)
	}

	data, err := runResolver(t, resolver, cfg, map[string]any{"ip": resolveIP, paramLocalOnly: true, paramJSON: true})

	report := decodeResolved(t, data, err)
	if len(report.Matches) != 1 || !report.Matches[0].Historical || report.Matches[0].Source != "lan-history" {
		t.Fatalf("LAN audit history: %+v", report)
	}

	state, err := loadState(cfg.Global.State)
	if err != nil || !state.Updated.IsZero() || len(state.Events) != 0 {
		t.Fatalf("resolve changed the audit baseline: %+v, %v", state, err)
	}
}

func TestAddressHistoryPreservesCorruptionAndBoundsInput(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, resolveHistoryFile)

	err := os.WriteFile(path, []byte("corrupt history"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	_, err = updateAddressHistory(dir, nil)
	if err == nil {
		t.Fatal("corrupt history was accepted")
	}

	data, err := os.ReadFile(path) //nolint:gosec // Test-owned temporary file.
	if err != nil || string(data) != "corrupt history" {
		t.Fatalf("history overwritten: %q, %v", data, err)
	}

	err = os.Truncate(path, stateLimit+1)
	if err != nil {
		t.Fatal(err)
	}

	_, err = leases.ReadFile(path)
	if err == nil {
		t.Fatal("oversized history was accepted")
	}
}

func TestAddressHistoryConcurrentWritersAndSourcePermissions(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	var group sync.WaitGroup

	const writers = 8
	for index := range writers {
		group.Go(func() {
			entry := linuxAssociation(
				fmt.Sprintf("192.0.2.%d", index+1),
				resolveMAC,
				testInterface,
				linuxNeighbor,
				stateStale,
			)
			entry.LastSeen, entry.ObservedAt = resolveTestTime(), resolveTestTime()

			_, err := updateAddressHistory(dir, []resolvedAddress{entry})
			if err != nil {
				t.Error(err)
			}
		})
	}

	group.Wait()

	history, err := readAddressHistory(filepath.Join(dir, resolveHistoryFile))
	if err != nil || len(history) != writers {
		t.Fatalf("concurrent history lost associations: %d, %v", len(history), err)
	}

	var entry resolvedAddress

	entry.Source = resolveSwitchB
	if rememberAddress(entry) || historySourceAllowed(entry, config.DHCP{Type: "", DB: ""}) {
		t.Fatal("SNMP history bypassed device access checks")
	}
}

func TestAddressHistoryRejectsNonCanonicalAddresses(t *testing.T) {
	t.Parallel()

	var entry resolvedAddress

	entry.IP, entry.MAC = "invalid-address", resolveMAC

	data, err := json.Marshal(addressHistory{Entries: []resolvedAddress{entry}, Version: stateVersion})
	if err != nil {
		t.Fatal(err)
	}

	path := writeLeaseFixture(t, resolveHistoryFile, string(data))

	_, err = readAddressHistory(path)
	if err == nil {
		t.Fatal("invalid history address reached route command arguments")
	}
}

func TestResolveHistoryCannotBypassSwitchSelectionWithLocalName(t *testing.T) {
	t.Parallel()

	resolver, cfg := resolverFixture(t)
	cfg.Devices[localARPSource] = cfg.Devices[resolveSwitchB]
	delete(cfg.Devices, resolveSwitchB)
	data, err := runResolver(t, resolver, cfg, map[string]any{
		"ip": resolveIP, paramDevices: []string{localARPSource}, paramJSON: true,
	})

	report := decodeResolved(t, data, err)
	if len(report.Matches) != 1 {
		t.Fatalf("initial switch observation missing: %+v", report)
	}

	data, err = runResolver(t, resolver, cfg, map[string]any{
		"ip": resolveIP, paramLocalOnly: true, paramJSON: true,
	})

	report = decodeResolved(t, data, err)
	if len(report.Matches) != 0 {
		t.Fatalf("switch observation leaked through local history: %+v", report)
	}
}

func TestResolveLatestGroupsByQueryDirectionAndPreservesTies(t *testing.T) {
	t.Parallel()

	first := linuxAssociation(resolveIP, resolveMAC, testInterface, linuxNeighbor, stateStale)
	first.LastSeen = resolveTestTime()
	second := first
	second.IP, second.LastSeen = "192.0.2.70", first.LastSeen.Add(time.Hour)
	third := second
	third.MAC = testPrinterMAC
	entries := []resolvedAddress{first, second, third}
	markLatest(entries, false)

	if entries[0].Latest || !entries[1].Latest || !entries[2].Latest {
		t.Fatalf("MAC lookup latest timestamps: %+v", entries)
	}

	markLatest(entries, true)

	if !entries[0].Latest || !entries[1].Latest || !entries[2].Latest {
		t.Fatalf("IP lookup lost a simultaneous conflicting MAC: %+v", entries)
	}
}

func TestLinuxAddressesKeepEvidenceAcrossLinkChanges(t *testing.T) {
	t.Parallel()

	reader := fixtureReader()
	reader.neighbors = func(int, int) ([]netlink.Neigh, error) {
		rows := make([]netlink.Neigh, 3)
		for i, state := range []int{netlink.NUD_DELAY, netlink.NUD_PROBE, netlink.NUD_REACHABLE} {
			rows[i].IP = net.ParseIP(resolveIP)
			rows[i].HardwareAddr = net.HardwareAddr{0, 0, 94, 0, 83, 2}
			rows[i].State = state
			rows[i].LinkIndex = 1
		}

		rows[2].LinkIndex = 3

		return rows, nil
	}
	reader.addresses = func(netlink.Link, int) ([]netlink.Addr, error) {
		var local netlink.Addr

		local.LinkIndex = 1
		local.IPNet = &net.IPNet{IP: net.ParseIP(testOwnAddress), Mask: nil}
		local.Peer = &net.IPNet{IP: net.ParseIP(testSecondAddress), Mask: nil}

		return []netlink.Addr{local}, nil
	}
	req, _ := request(t, map[string]any{paramJSON: true})
	notes := &noter{req: req, notes: nil}

	entries := reader.linuxAddresses(t.Context(), resolveTestTime(), notes)
	if len(entries) != 3 || entries[0].Status != stateDelay || entries[1].Status != stateProbe ||
		entries[2].IP != testOwnAddress || len(notes.notes) != 1 || notes.notes[0] != "Linux interface 3 disappeared" {
		t.Fatalf("addresses after a link vanished: %+v, %v", entries, notes.notes)
	}
}

func TestLinuxRouteResultsRequireKnownLinks(t *testing.T) {
	t.Parallel()

	reader := fixtureReader()
	reader.route = func(net.IP) ([]netlink.Route, error) {
		rows := make([]netlink.Route, 2)
		rows[0].LinkIndex = 1
		rows[1].LinkIndex = 2
		rows[1].Gw = net.ParseIP(testOwnAddress)

		return rows, nil
	}

	rows, err := reader.routeTo(t.Context(), resolveIP)
	if err != nil || len(rows) != 2 || rows[0].Interface != testInterface || rows[0].Gateway != "" ||
		rows[1].Gateway != testOwnAddress {
		t.Fatalf("multiple routes: %+v, %v", rows, err)
	}

	delete(reader.links, 2)

	rows, err = reader.routeTo(t.Context(), resolveIP)
	if rows != nil || !errors.Is(err, errState) {
		t.Fatalf("used a partial set of routes: %+v, %v", rows, err)
	}

	reader.route = func(net.IP) ([]netlink.Route, error) { return nil, nil }

	rows, err = reader.routeTo(t.Context(), resolveIP)
	if len(rows) != 0 || err != nil {
		t.Fatalf("absent route: %+v, %v", rows, err)
	}
}

// The history is bounded by what it reads back, so a run never writes one that stops the next ones.
func TestAddressHistoryWritesOnlyWhatItReadsBack(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	seen := time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC)
	entries := make([]resolvedAddress, 0, mostPairs)

	for index := range mostPairs {
		var entry resolvedAddress

		entry.IP = netip.AddrFrom4([4]byte{198, 18, byte(index >> 8), byte(index)}).String()
		entry.MAC = fmt.Sprintf("02:00:00:00:%02x:%02x", index>>8, index&0xff)
		entry.Source, entry.Interface = leases.SourcePrefix+config.DHCPISC, testInterface
		// JSON writes each < in six bytes.
		entry.Hostname = strings.Repeat("<", 255)
		entry.LastSeen, entry.ObservedAt = seen, seen
		entries = append(entries, entry)
	}

	_, err := updateAddressHistory(dir, entries)
	if !errors.Is(err, errState) {
		t.Fatalf("a history over the limit = %v; want %v", err, errState)
	}

	_, err = updateAddressHistory(dir, entries[:1])
	if err != nil {
		t.Fatalf("the update after it = %v", err)
	}
}
