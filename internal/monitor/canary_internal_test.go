package monitor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/canary"
	"github.com/inode64/netbrida/internal/config"
)

const canaryMonitor = monitorConfig + "  monitor:\n    canary: {addresses: [192.0.2.250], ports: [23]}\n"

var errPortTaken = errors.New("listen tcp 192.0.2.250:23: bind: address already in use")

// fakeTrap is a canary that took the hits a test gave it.
type fakeTrap struct {
	on     []string
	hits   []canary.Hit
	missed int
	closed bool
}

func (f *fakeTrap) Take() ([]canary.Hit, int) {
	hits, missed := f.hits, f.missed
	f.hits, f.missed = nil, 0

	return hits, missed
}

func (f *fakeTrap) Listening() []string { return f.on }

func (f *fakeTrap) Close() { f.closed = true }

// canaries are the fake canaries a daemon opened, in order; fail, when set, is what opening one fails with.
type canaries struct {
	fail   error
	opened []*fakeTrap
}

// listening makes the daemon open fake canaries.
func (m *monitorTest) listening(fail error) *canaries {
	fakes := &canaries{fail: fail, opened: nil}

	m.daemon.listen = func(_ context.Context, settings *config.Canary) (trap, error) {
		if fakes.fail != nil {
			return nil, fakes.fail
		}

		fake := &fakeTrap{on: []string{settings.Addresses[0] + ":23"}, hits: nil, missed: 0, closed: false}
		fakes.opened = append(fakes.opened, fake)

		return fake, nil
	}

	return fakes
}

func (m *monitorTest) canaryState() canary.State {
	m.t.Helper()

	state, err := canary.Load(m.daemon.dir)
	if err != nil {
		m.t.Fatal(err)
	}

	return state
}

func (m *monitorTest) canaryHits(count int) []canary.Hit {
	return []canary.Hit{{
		First: m.clock, Last: m.clock, Source: "192.0.2.50", Local: "192.0.2.250", Port: 23, Count: count,
	}}
}

func TestMonitorRecordsCanaryConnectionsBeforeItsAuditReadsThem(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, canaryMonitor)

	fakes := test.listening(nil)
	test.daemon.watch(t.Context())

	if len(fakes.opened) != 1 || !slices.Equal(test.canaryState().Listening, []string{"192.0.2.250:23"}) {
		t.Fatalf("opened %d, state %+v", len(fakes.opened), test.canaryState())
	}

	fakes.opened[0].hits = test.canaryHits(1)

	fakes.opened[0].missed = 2

	// What the state holds each time an audit runs: the hit is there from canary-audit on.
	var recorded []int

	test.audits.during = func() { recorded = append(recorded, len(test.canaryState().Hits)) }
	test.cycle()

	const connection = `msg="canary connection" source=192.0.2.50 port=23 count=1 local=192.0.2.250`

	if names := test.plan.names(); names != "arp-watch,arp-audit,canary-audit,loop-audit,poison-audit" ||
		!slices.Equal(recorded, []int{0, 0, 1, 1, 1}) ||
		!strings.Contains(test.log.String(), connection) {
		t.Fatalf("audits %s recorded %v\n%s", names, recorded, test.log)
	}

	if state := test.canaryState(); state.Missed != 2 || !state.MissedAt.Equal(test.clock) {
		t.Fatalf("missed = %d at %s", state.Missed, state.MissedAt)
	}

	// The same settings keep the canary; other ports open another and close this one.
	test.daemon.watch(t.Context())

	test.daemon.cfg.Global.Monitor.Canary.Ports = []int{23, 445}
	test.daemon.watch(t.Context())

	if len(fakes.opened) != 2 || !fakes.opened[0].closed || fakes.opened[1].closed {
		t.Fatalf("opened %d", len(fakes.opened))
	}

	// Without ports the canary closes, and the state tells nothing listens.
	test.daemon.cfg.Global.Monitor.Canary = config.Canary{Addresses: nil, Ports: nil}
	test.daemon.watch(t.Context())

	if !fakes.opened[1].closed || len(test.canaryState().Listening) != 0 || test.daemon.canary != nil {
		t.Fatalf("closed = %+v, state %+v", fakes.opened[1], test.canaryState())
	}
}

func TestMonitorTellsWhyItsCanaryDoesNotListenAndTriesAgain(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, canaryMonitor)
	fakes := test.listening(errPortTaken)

	test.daemon.watch(t.Context())
	test.daemon.watch(t.Context())

	// canary-audit fails with the reason, which the log tells once.
	if state := test.canaryState(); state.Error != errPortTaken.Error() || len(state.Listening) != 0 ||
		strings.Count(test.log.String(), "canary not listening") != 1 {
		t.Fatalf("state = %+v\n%s", state, test.log)
	}

	fakes.fail = nil

	test.daemon.watch(t.Context())

	if state := test.canaryState(); state.Error != "" || len(state.Listening) != 1 || len(fakes.opened) != 1 {
		t.Fatalf("state = %+v, opened %d", state, len(fakes.opened))
	}

	test.daemon.unwatch()

	if !fakes.opened[0].closed {
		t.Fatal("the canary stays open")
	}
}

// spoiled runs work while the state of the canary cannot be read, and puts it back.
func (m *monitorTest) spoiled(work func()) {
	m.t.Helper()

	path := filepath.Join(m.daemon.dir, canary.File)
	aside := path + ".aside"

	err := errors.Join(os.Rename(path, aside), os.Mkdir(path, 0o700))
	if err != nil {
		m.t.Fatal(err)
	}

	work()

	err = errors.Join(os.Remove(path), os.Rename(aside, path))
	if err != nil {
		m.t.Fatal(err)
	}
}

func TestMonitorKeepsWhatTheCanaryStateCouldNotTake(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, canaryMonitor)
	fakes := test.listening(nil)
	test.daemon.watch(t.Context())

	fakes.opened[0].hits = test.canaryHits(1)
	fakes.opened[0].missed = 2

	test.spoiled(test.daemon.collect)
	test.daemon.collect()
	test.daemon.collect()

	if state := test.canaryState(); len(state.Hits) != 1 || state.Missed != 2 {
		t.Fatalf("hits %+v, missed %d; want what came while the state could not be saved, once\n%s", state.Hits,
			state.Missed, test.log)
	}

	// Where it listens is written later too, without opening the ports again.
	test.daemon.cfg.Global.Monitor.Canary.Addresses = []string{"192.0.2.251"}

	test.spoiled(func() { test.daemon.watch(t.Context()) })
	test.daemon.watch(t.Context())

	if on := test.canaryState().Listening; !slices.Equal(on, []string{"192.0.2.251:23"}) || len(fakes.opened) != 2 {
		t.Fatalf("listening on %q after opening %d\n%s", on, len(fakes.opened), test.log)
	}
}

func TestMonitorSavesCanaryConnectionsOnStop(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, canaryMonitor)
	fakes := test.listening(nil)
	test.daemon.wait = func(context.Context, time.Duration) error {
		fakes.opened[0].hits = test.canaryHits(2)

		return context.Canceled
	}

	err := test.daemon.serve(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}

	state := test.canaryState()
	if !fakes.opened[0].closed || len(state.Listening) != 0 || len(state.Hits) != 1 || state.Hits[0].Count != 2 {
		t.Fatalf("state after stop = %+v", state)
	}
}

func TestMonitorKeepsCanaryConnectionsWhenPortsAreRemoved(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, canaryMonitor)
	fakes := test.listening(nil)
	test.daemon.watch(t.Context())
	fakes.opened[0].hits = test.canaryHits(1)
	fakes.opened[0].missed = 3

	test.daemon.cfg.Global.Monitor.Canary.Ports = nil
	test.spoiled(func() { test.daemon.watch(t.Context()) })
	test.daemon.watch(t.Context())
	test.daemon.watch(t.Context())

	state := test.canaryState()
	if len(state.Listening) != 0 || len(state.Hits) != 1 || state.Hits[0].Count != 1 || state.Missed != 3 {
		t.Fatalf("state after disabling the canary = %+v", state)
	}
}
