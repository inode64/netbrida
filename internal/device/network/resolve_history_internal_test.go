package network

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/leases"
)

const linuxNeighborsFixture = `[
 {"dst":"192.0.2.51","dev":"eth0","lladdr":"00:00:5e:00:53:02","state":["STALE"]},
 {"dst":"2001:db8::1","dev":"eth0","lladdr":"00:00:5e:00:53:02","state":["REACHABLE"]},
 {"dst":"192.0.2.61","dev":"eth0","lladdr":"00:00:5e:00:53:03","state":["FAILED"]},
 {"dst":"192.0.2.62","dev":"eth0","state":["INCOMPLETE"]},
 {"dst":"192.0.2.63","dev":"eth0","lladdr":"bad","state":["STALE"]},
 {"dst":"bad","dev":"eth0","lladdr":"00:00:5e:00:53:04","state":["STALE"]}
]`

func TestLinuxAddressesNeighborsAndFailureStates(t *testing.T) {
	t.Parallel()

	entries, err := parseLinuxAddresses([]byte(linuxNeighborsFixture), linuxNeighCommand)
	if err != nil || len(entries) != 2 || entries[0].MAC != resolveMAC || entries[1].IP != resolveIPv6 {
		t.Fatalf("Linux neighbors: %+v, %v", entries, err)
	}

	data := `[{"ifname":"eth0","address":"00:00:5e:00:53:04",
 "addr_info":[{"local":"192.0.2.1"},{"local":"2001:db8::2"}]},
 {"ifname":"lo","address":"00:00:00:00:00:00","addr_info":[{"local":"127.0.0.1"}]}]`

	entries, err = parseLinuxAddresses([]byte(data), "address")
	if err != nil || len(entries) != 2 || entries[1].IP != "2001:db8::2" || entries[1].Source != linuxAddress {
		t.Fatalf("Linux local addresses: %+v, %v", entries, err)
	}

	for _, command := range []string{linuxNeighCommand, "address"} {
		_, err = parseLinuxAddresses([]byte("not JSON"), command)
		if err == nil {
			t.Errorf("accepted malformed %s output", command)
		}
	}
}

func TestResolveRouteNeverAssignsGatewayMACToDestination(t *testing.T) {
	t.Parallel()

	resolver, cfg := resolverFixture(t)
	resolver.run = func(_ context.Context, args ...string) ([]byte, error) {
		switch args[0] {
		case linuxNeighCommand:
			return []byte(`[{"dst":"192.0.2.1","dev":"eth0","lladdr":"00:00:5e:00:53:02",
 "state":["REACHABLE"]}]`), nil
		case "route":
			if strings.Join(args, " ") != "route get 198.51.100.80" {
				t.Errorf("route arguments: %v", args)
			}

			return []byte(`[{"dst":"198.51.100.80","gateway":"192.0.2.1","dev":"eth0",
 "prefsrc":"192.0.2.2"}]`), nil
		default:
			return []byte("[]"), nil
		}
	}

	data, err := runResolver(t, resolver, cfg, map[string]any{
		"ip": "198.51.100.80", paramLocalOnly: true, paramJSON: true,
	})

	report := decodeResolved(t, data, err)
	if len(report.Matches) != 0 || len(report.Routes) != 1 || report.Routes[0].Gateway != "192.0.2.1" ||
		report.Routes[0].Source != "192.0.2.2" || report.Routes[0].Interface != testInterface {
		t.Fatalf("routed destination was confused with its gateway: %+v", report)
	}
}

func TestResolveOfflineHistoryKeepsOriginalDate(t *testing.T) {
	t.Parallel()

	resolver, cfg := resolverFixture(t)
	resolver.run = func(_ context.Context, args ...string) ([]byte, error) {
		if args[0] == linuxNeighCommand {
			return []byte(linuxNeighborsFixture), nil
		}

		return []byte("[]"), nil
	}
	args := map[string]any{"ip": resolveIP, paramLocalOnly: true, paramJSON: true}
	data, err := runResolver(t, resolver, cfg, args)

	report := decodeResolved(t, data, err)
	if len(report.Matches) != 1 || report.Matches[0].Historical || !report.Matches[0].Latest {
		t.Fatalf("live cache lookup: %+v", report)
	}

	resolver.run = func(context.Context, ...string) ([]byte, error) { return []byte("[]"), nil }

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
				"STALE",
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

	first := linuxAssociation(resolveIP, resolveMAC, testInterface, linuxNeighbor, "STALE")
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

// ip warns of an interrupted dump by its error output and ends well, and tells there what failed.
func TestRunIPReadsWarningsApartFromTheJSON(t *testing.T) {
	fakes, err := filepath.Abs("testdata")
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", filepath.Join(fakes, "ip-warns"))

	data, err := runIP(t.Context(), linuxNeighCommand, "show")
	if err != nil || string(data) != "[]\n" {
		t.Errorf("runIP() = %q, %v; want the JSON alone", data, err)
	}

	t.Setenv("PATH", filepath.Join(fakes, "ip-fails"))

	_, err = runIP(t.Context(), linuxNeighCommand, "show")
	if err == nil || !strings.Contains(err.Error(), `Object "neigh" is unknown.`) {
		t.Errorf("runIP() = %v; want what ip said", err)
	}
}

func TestLimitIPCopy(t *testing.T) {
	t.Parallel()

	var output addressOutput

	_, err := io.Copy(&output, io.LimitReader(strings.NewReader(strings.Repeat("x", stateLimit+1)), stateLimit+1))
	if !errors.Is(err, errState) {
		t.Fatalf("oversize output: %v", err)
	}
}
