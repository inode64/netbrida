package canary

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

const (
	loopback    = "127.0.0.1"
	listeningIP = "192.0.2.250"
)

// connect connects to address and tells what the canary sent before it closed.
func connect(t *testing.T, address string) []byte {
	t.Helper()

	var dialer net.Dialer

	conn, err := dialer.DialContext(t.Context(), "tcp", address)
	if err != nil {
		t.Fatal(err)
	}

	defer conn.Close() //nolint:errcheck // The canary closes first.

	err = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err != nil {
		t.Fatal(err)
	}

	data, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}

	return data
}

func TestTrapCountsWhoConnectsAndServesNothing(t *testing.T) {
	t.Parallel()

	// Port 0 is one the kernel picks: no test may count on a free port.
	trap, err := Open(t.Context(), []string{loopback}, []int{0})
	if err != nil {
		t.Fatal(err)
	}

	address := trap.Listening()[0]
	if sent := append(connect(t, address), connect(t, address)...); len(sent) != 0 {
		t.Fatalf("the canary sent %q", sent)
	}

	// A connection is counted before it is closed, so both are in by now.
	hits, missed := trap.Take()
	_, port, _ := net.SplitHostPort(address) //nolint:errcheck // An address the listener gave.

	if len(hits) != 1 || hits[0].Count != 2 || hits[0].Source != loopback || hits[0].Local != loopback ||
		net.JoinHostPort(loopback, port) != address || hits[0].First.After(hits[0].Last) || missed != 0 {
		t.Fatalf("hits = %+v, missed %d", hits, missed)
	}

	if again, _ := trap.Take(); len(again) != 0 {
		t.Fatalf("taken twice = %+v", again)
	}

	trap.Close()

	var dialer net.Dialer

	conn, err := dialer.DialContext(t.Context(), "tcp", address)
	if err == nil {
		_ = conn.Close() //nolint:errcheck // Only that it connected matters.

		t.Fatal("the canary listens after Close")
	}
}

func TestOpenListensOnEveryPortOrOnNone(t *testing.T) {
	t.Parallel()

	var config net.ListenConfig

	taken, err := config.Listen(t.Context(), "tcp", net.JoinHostPort(loopback, "0"))
	if err != nil {
		t.Fatal(err)
	}

	defer taken.Close() //nolint:errcheck // Nothing was served.

	held, ok := taken.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("address = %v", taken.Addr())
	}

	trap, err := Open(t.Context(), []string{loopback}, []int{0, held.Port})
	if err == nil {
		trap.Close()
		t.Fatal("Open on a taken port = nil")
	}
}

func TestTrapKeepsABoundedNumberOfSources(t *testing.T) {
	t.Parallel()

	at := time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC)
	trap := &Trap{
		now: func() time.Time { return at }, hits: map[hitKey]*Hit{}, done: nil, listeners: nil,
		group: sync.WaitGroup{}, lock: sync.Mutex{}, missed: 0,
	}
	local := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 250), Port: 23, Zone: ""}

	for index := range mostSources + 3 {
		trap.record(&net.TCPAddr{IP: net.IPv4(198, 51, byte(index>>8), byte(index)), Port: 40000, Zone: ""}, local)
	}

	// A source already kept still counts.
	trap.record(&net.TCPAddr{IP: net.IPv4(198, 51, 0, 0), Port: 40001, Zone: ""}, local)

	hits, missed := trap.Take()
	if len(hits) != mostSources || missed != 3 || hits[0].Source != "198.51.0.0" || hits[0].Count != 2 ||
		hits[0].Port != 23 || hits[0].Local != listeningIP {
		t.Fatalf("hits = %d, missed %d, first %+v", len(hits), missed, hits[0])
	}
}

func TestUpdateKeepsTheHitsOfTheLastDaysAndRefusesAStrangeFile(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "state")
	now := time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC)
	hit := func(last time.Time) Hit {
		return Hit{First: last, Last: last, Source: "192.0.2.50", Local: listeningIP, Port: 23, Count: 1}
	}

	err := Update(dir, now, func(state *State) {
		state.Listening = []string{"192.0.2.250:23"}
		state.Hits = append(state.Hits, hit(now.Add(-8*24*time.Hour)), hit(now.Add(-time.Hour)))
	})
	if err != nil {
		t.Fatal(err)
	}

	state, err := Load(dir)
	if err != nil || len(state.Hits) != 1 || !state.Hits[0].Last.Equal(now.Add(-time.Hour)) ||
		!state.Updated.Equal(now) || state.Listening[0] != "192.0.2.250:23" {
		t.Fatalf("state = %+v, %v", state, err)
	}

	empty, err := Load(t.TempDir())
	if err != nil || empty.Hits == nil || empty.Listening == nil {
		t.Fatalf("no file = %+v, %v", empty, err)
	}

	err = os.WriteFile(filepath.Join(dir, File), []byte(`{"version": 99}`), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	_, err = Load(dir)
	if !errors.Is(err, ErrState) {
		t.Fatalf("strange file = %v", err)
	}
}

func TestTrapCountsConnectionsToEachLocalAddress(t *testing.T) {
	t.Parallel()

	trap := &Trap{
		now: func() time.Time { return time.Unix(1, 0) }, hits: map[hitKey]*Hit{}, done: nil, listeners: nil,
		group: sync.WaitGroup{}, lock: sync.Mutex{}, missed: 0,
	}
	source := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 50), Port: 40000, Zone: ""}

	for _, last := range []byte{251, 250, 250} {
		trap.record(source, &net.TCPAddr{IP: net.IPv4(192, 0, 2, last), Port: 23, Zone: ""})
	}

	hits, missed := trap.Take()
	if len(hits) != 2 || missed != 0 || hits[0].Local != listeningIP || hits[0].Count != 2 ||
		hits[1].Local != "192.0.2.251" || hits[1].Count != 1 {
		t.Fatalf("hits = %+v, missed %d", hits, missed)
	}
}
