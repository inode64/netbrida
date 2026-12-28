package network

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/transport/arpcap/arpcaptest"
)

// testScanner is the address of the intruder that scans.
const testScanner = "192.0.2.200"

// The monitoring host may scan.
const scanConfig = `global:
  user: admin
  lan:
    scanners: [192.0.2.250]
`

// sweepFrames are the ARP requests of mac from sender for the addresses from 192.0.2.2 on, every step; the
// senders are above them.
func (a *audit) sweepFrames(mac, sender string, count int, step time.Duration) []played {
	return a.askFrames(mac, sender, "192.0.2.2", count, step)
}

// askFrames are the ARP requests of mac from sender for count addresses from first on, every step.
func (a *audit) askFrames(mac, sender, first string, count int, step time.Duration) []played {
	frames := make([]played, 0, count)
	target := netip.MustParseAddr(first)

	for index := range count {
		frames = append(frames, played{
			at:   a.clock.Add(time.Duration(index) * step),
			data: arpcaptest.Request(mac, sender, target.String()),
		})
		target = target.Next()
	}

	return frames
}

func TestArpWatchReportsAScanOfTheLAN(t *testing.T) {
	t.Parallel()

	// The intruder asks for 149 addresses in 30s; the prober for 150 too, but one a second, so never more
	// than 61 within a minute, a slow scan; the monitoring host, which may, for 150 in 15s; and a host
	// announcing itself asks for its own address only.
	audit := newAudit(t, scanConfig)
	frames := audit.sweepFrames(testIntruderMAC, testScanner, 149, 200*time.Millisecond)
	frames = append(frames, audit.sweepFrames(testProberMAC, "0.0.0.0", 150, time.Second)...)
	frames = append(frames, audit.sweepFrames(testRadioMAC, "192.0.2.250", 150, 100*time.Millisecond)...)
	frames = append(frames, audit.at(1, arpcaptest.Request(testBehindMAC, testWatched, testWatched)))
	audit.played[testInterface] = frames

	output, err := audit.watch(map[string]any{paramStrict: true})

	for _, want := range []string{
		"alert     arp-scan  " + testScanner + "  " + testIntruderMAC,
		"asked by ARP for 149 addresses within a minute, as a scan of the LAN does",
		"alert     arp-scan  -            " + testProberMAC,
		"asked by ARP for more than 100 addresses within 1h0m, as a slow scan of the LAN does",
		"2 alerts, 0 warnings",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("missing %q in\n%s", want, output)
		}
	}

	if !errors.Is(err, action.ErrFindings) {
		t.Errorf("strict error = %v", err)
	}

	// arp-audit reports them while they are recent, as one problem each by its MAC address.
	audit.table()

	report := audit.report()
	if problems := problemsOf(report.Findings); !slices.Equal(problems, []string{
		"alert arp-scan|" + testIntruderMAC, "alert arp-scan|" + testProberMAC,
	}) {
		t.Errorf("arp-audit after arp-watch = %q", problems)
	}

	// With scan 150 the intruder asked for too few.
	audit = newAudit(t, scanConfig)
	audit.played[testInterface] = audit.sweepFrames(testIntruderMAC, testScanner, 149, 200*time.Millisecond)

	output, err = audit.watch(map[string]any{paramStrict: true, paramScan: 150})
	if err != nil || strings.Contains(output, kindARPScan) {
		t.Errorf("scan 150 = %v\n%s", err, output)
	}
}

func TestSweepCountsEachAddressOnceWithinAMinute(t *testing.T) {
	t.Parallel()

	watch := newWatcher(testScope())
	start := time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC)
	ask := func(seconds int, mac, target string) {
		watch.see(captured{
			at:    start.Add(time.Duration(seconds) * time.Second),
			iface: testInterface, data: arpcaptest.Request(mac, testWatched, target), dropped: 0,
		})
	}

	// The same address asked for again within its minute counts once.
	ask(0, testIntruderMAC, "192.0.2.10")
	ask(30, testIntruderMAC, "192.0.2.11")
	ask(50, testIntruderMAC, "192.0.2.10")
	ask(55, testIntruderMAC, "192.0.2.12")

	current := watch.sweeps[testIntruderMAC]
	if current == nil || current.peak != 3 || len(current.asked) != 3 || len(current.queue) != 3 ||
		watch.asked != 3 {
		t.Fatalf("sweep = %+v, %d kept", current, watch.asked)
	}

	// More than a minute after they were first asked for, the first two no longer count.
	ask(100, testIntruderMAC, "192.0.2.13")

	if current.peak != 3 || len(current.asked) != 2 || len(current.queue) != 2 || watch.asked != 2 {
		t.Fatalf("a minute later = %+v, %d kept", current, watch.asked)
	}
}

// Senders past the cap are not counted, and a warning says so, until a minute later the quiet ones are
// forgotten. They probe, so that only the count of scans takes them.
func TestSweepForgetsQuietSendersWhenFull(t *testing.T) {
	t.Parallel()

	watch := newWatcher(testScope())
	start := time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC)
	ask := func(at time.Time, index int) {
		mac := fmt.Sprintf("02:00:00:00:%02x:%02x", index>>8, index&0xff)
		watch.see(captured{
			at: at, iface: testInterface, data: arpcaptest.Request(mac, "0.0.0.0", testPrinter), dropped: 0,
		})
	}

	for index := range mostWatched + 1 {
		ask(start, index)
	}

	found := watch.findings(mostRate)
	if len(watch.sweeps) != mostWatched || watch.asked != mostWatched || len(found) != 1 ||
		found[0].Kind != kindFlood {
		t.Fatalf("full: %d senders, %d kept, %d findings", len(watch.sweeps), watch.asked, len(found))
	}

	ask(start.Add(2*time.Minute), mostWatched+1)

	if len(watch.sweeps) != 1 || watch.asked != 1 {
		t.Fatalf("two minutes later: %d senders, %d kept", len(watch.sweeps), watch.asked)
	}
}

// A scan slower than a minute adds up across the runs of arp-watch, within recent: the intruder asks for 60
// addresses a run, one a second, and the monitoring host, which may, as many.
func TestArpWatchAddsUpASlowScanAcrossRuns(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, scanConfig)
	run := func(first string) string {
		t.Helper()

		audit.played[testInterface] = slices.Concat(
			audit.askFrames(testIntruderMAC, testScanner, first, 60, time.Second),
			audit.askFrames(testRadioMAC, "192.0.2.250", first, 60, time.Second),
		)

		output, err := audit.watch(map[string]any{paramJSON: true})
		if err != nil {
			t.Fatal(err)
		}

		return output
	}

	if got := kinds(t, run("192.0.2.2")); len(got) != 0 {
		t.Fatalf("first run = %q", got)
	}

	audit.clock = audit.clock.Add(10 * time.Minute)

	output := run("192.0.2.62")
	if got := kinds(t, output); !slices.Equal(got, []string{kindARPScan}) ||
		!strings.Contains(output, `"problem": "arp-scan|`+testIntruderMAC) ||
		!strings.Contains(output, "asked by ARP for more than 100 addresses within 1h0m, as a slow scan") {
		t.Fatalf("second run = %q\n%s", got, output)
	}

	// The state keeps one address past a scan, of the intruder only.
	state, err := loadState(audit.cfg.Global.State)
	if err != nil || len(state.Tallies) != 1 || len(state.Tallies[0].Asked) != 101 {
		t.Fatalf("state = %v, %+v", err, state.Tallies)
	}

	// After recent what it asked before no longer counts.
	audit.clock = audit.clock.Add(2 * time.Hour)

	if got := kinds(t, run("192.0.2.122")); len(got) != 0 {
		t.Fatalf("after recent = %q", got)
	}
}

// A slow scan has the switch port of the scanner too, and a threshold no capture reaches is refused.
func TestArpWatchLocatesASlowScan(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, scanConfig)

	err := updateState(audit.cfg.Global.State, func(state *lanState) {
		state.Updated = audit.clock.Add(-time.Minute)
		state.Pairs = []pair{
			{
				FirstSeen: audit.clock,
				LastSeen:  audit.clock,
				IP:        testScanner,
				MAC:       testIntruderMAC,
				Interface: testInterface,
				Where:     "sw-a gi7",
			},
		}
	})
	if err != nil {
		t.Fatal(err)
	}

	audit.played[testInterface] = audit.sweepFrames(testIntruderMAC, testScanner, 149, time.Second)

	scan := findingOf(audit.auditFindings("arp-watch"), kindARPScan, testScanner)
	if scan == nil || scan.Where != "sw-a gi7" {
		t.Fatalf("slow scan = %+v; want it on sw-a gi7", scan)
	}

	for name, most := range map[string]int{paramScan: mostTallied, paramStarvation: mostWatched} {
		output, err := audit.watch(map[string]any{name: most})
		if !errors.Is(err, action.ErrArguments) {
			t.Errorf("--%s %d = %v\n%s", name, most, err, output)
		}
	}
}

// 400 addresses in 27 minutes are 148 in the last ten: the first ones asked for make room for them.
func TestSlowScanIsFoundWhenRecentIsShorterThanTheRun(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, locateConfig)
	for index := range 400 {
		audit.played[testInterface] = append(audit.played[testInterface], audit.at(index*4, arpcaptest.Request(
			testIntruderMAC, "192.0.2.66", fmt.Sprintf("192.0.%d.%d", 3+index/200, 1+index%200),
		)))
	}

	audit.clock = audit.clock.Add(1600 * time.Second)

	output, err := audit.watch(map[string]any{paramDuration: "30m", paramRecent: "10m"})
	if err != nil || !strings.Contains(output, kindARPScan) {
		t.Errorf("arp-watch = %v\n%s", err, output)
	}
}
