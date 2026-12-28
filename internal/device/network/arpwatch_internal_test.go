package network

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/transport/arpcap/arpcaptest"
)

func TestArpWatchBoundsFindingsWithoutLosingRepeatCounts(t *testing.T) {
	t.Parallel()

	watch := newWatcher(testScope())
	observed := time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC)
	first := arpcaptest.Request(testProberMAC, "0.0.0.0", testOwnAddress)
	watch.see(captured{at: observed, iface: testInterface, data: first, dropped: 0})

	for index := range 2 * mostWatched {
		mac := fmt.Sprintf("02:00:00:%02x:%02x:%02x", byte(index>>16), byte(index>>8), byte(index))
		watch.see(captured{
			at: observed, iface: testInterface, data: arpcaptest.Request(mac, "0.0.0.0", testOwnAddress), dropped: 0,
		})
	}

	watch.see(captured{at: observed, iface: testInterface, data: first, dropped: 0})

	if len(watch.found) > mostWatched || len(watch.order) > mostWatched || len(watch.times) > mostWatched {
		t.Fatalf("unbounded findings: %d stored, %d ordered, %d counted", len(watch.found), len(watch.order),
			len(watch.times))
	}

	found := watch.findings(mostRate)
	if countKind(found, kindFlood) != 1 || !strings.Contains(found[0].Detail, "(2 times)") {
		t.Fatalf("missing truncation warning or repeated probe count: %d findings, first %v", len(found), found[0])
	}

	if len(watch.claims) != 0 {
		t.Fatalf("probes created %d station claims", len(watch.claims))
	}
}

// MAC addresses of the captures: a device that claims what is not its own, a radio with ARP NAT and the
// host behind it, and a device that probes.
const (
	testIntruderMAC = "00:00:5e:00:53:66"
	testRadioMAC    = "00:00:5e:00:53:21"
	testBehindMAC   = "00:00:5e:00:53:20"
	testProberMAC   = "00:00:5e:00:53:30"
	testWatched     = "192.0.2.60"
	testOtherMAC    = "00:00:5e:00:53:fd"
)

// at is a frame played seconds after the clock of audit.
func (a *audit) at(seconds int, data []byte) played {
	return played{at: a.clock.Add(time.Duration(seconds) * time.Second), data: data}
}

func TestArpWatchFindsClaimsConflictsAndLoops(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, locateConfig)
	audit.played[testInterface] = []played{
		audit.at(0, arpcaptest.Request(testPrinterMAC, testPrinter, testOwnAddress)),
		audit.at(1, arpcaptest.Reply(testIntruderMAC, testOwnAddress, testPrinterMAC, testPrinter)),
		audit.at(2, arpcaptest.Request(testIntruderMAC, testOwnAddress, testOwnAddress)),
		audit.at(3, arpcaptest.Request(testIntruderMAC, testPrinter, testOwnAddress)),
		audit.at(4, arpcaptest.Request(testPrinterMAC, testPrinter, testOwnAddress)),
		audit.at(5, arpcaptest.Request(testOwnMAC, testOwnAddress, testPrinter)),
		audit.at(6, arpcaptest.FromOther(arpcaptest.Request(testBehindMAC, testWatched, testOwnAddress), testRadioMAC)),
		audit.at(7, arpcaptest.Request(testProberMAC, "0.0.0.0", testOwnAddress)),
		audit.at(8, arpcaptest.Request(testProberMAC, "0.0.0.0", "192.0.2.70")),
		audit.at(9, []byte{1, 2, 3}),
	}

	output, err := audit.watch(map[string]any{paramStrict: true, paramDuration: "5s"})

	for _, want := range []string{
		"eth0: 10 ARP frames in 5s and 0 dropped by the kernel, 2 stations; 2 probes, 0 gratuitous, 1 malformed",
		"first run: baseline of 2 stations recorded",
		"alert     gateway-claimed  192.0.2.1   00:00:5e:00:53:66  -",
		"claims an address of this host by an ARP reply (2 times)",
		"alert     conflict         192.0.2.50  00:00:5e:00:53:66  00:00:5e:00:53:01",
		"00:00:5e:00:53:01 claimed it 3s before",
		"alert     flip-flop        192.0.2.50  00:00:5e:00:53:01  00:00:5e:00:53:66",
		"alert     own-frames       192.0.2.1   00:00:5e:00:53:fe",
		"warning   probe            192.0.2.1   00:00:5e:00:53:30",
		"info      mismatch         192.0.2.60  00:00:5e:00:53:20",
		"sent by 00:00:5e:00:53:21",
		"4 alerts, 1 warnings",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("missing %q in\n%s", want, output)
		}
	}

	if !errors.Is(err, action.ErrFindings) {
		t.Errorf("strict error = %v; want ErrFindings", err)
	}

	// arp-audit reports the alerts and the warning of the capture while they are recent.
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0")

	output, err = audit.run(nil)
	if err != nil || !strings.Contains(output, "4 alerts, 1 warnings") || !strings.Contains(output, "own-frames") {
		t.Errorf("arp-audit after arp-watch = %v\n%s", err, output)
	}
}

// A second capture sees a storm from a device with two addresses, the printer with another MAC address than
// the earlier run recorded, which takes another address too; frames of another interface of this host are no
// alert.
func TestArpWatchSeesAStormAndChangesSinceEarlierRuns(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, locateConfig)
	audit.extra = []ownInterface{{name: otherInterface, mac: testOtherMAC, addrs: nil, nets: nil}}
	audit.played[testInterface] = []played{audit.at(0, arpcaptest.Request(testPrinterMAC, testPrinter, testOwnAddress))}

	_, err := audit.watch(map[string]any{paramInterface: []string{testInterface}})
	if err != nil {
		t.Fatal(err)
	}

	audit.clock = audit.clock.Add(10 * time.Minute)
	frames := make([]played, 0, 63)
	frames = append(frames,
		audit.at(0, arpcaptest.Request(testIntruderMAC, testPrinter, testOwnAddress)),
		audit.at(1, arpcaptest.Request(testIntruderMAC, testWatched, testOwnAddress)),
		audit.at(2, arpcaptest.Request(testOtherMAC, "192.0.2.2", testPrinter)),
	)

	for index := range 60 {
		frames = append(frames, audit.at(3, arpcaptest.Request(testBehindMAC, "192.0.2."+strconv.Itoa(100+index%2),
			testOwnAddress)))
	}

	audit.played[testInterface] = frames

	output, err := audit.watch(map[string]any{
		paramStrict: true, paramWarnings: true,
		paramInterface: []string{testInterface},
	})

	for _, want := range []string{
		"alert     changed     192.0.2.50   00:00:5e:00:53:66  00:00:5e:00:53:01  eth0",
		"alert     storm       -            -                  -                  eth0",
		"60 ARP frames in one second",
		"warning   multi-ip    192.0.2.50   00:00:5e:00:53:66  -",
		"holds 192.0.2.50, 192.0.2.60",
		"info      shared-lan  192.0.2.2    00:00:5e:00:53:fd",
		"2 alerts, 2 warnings",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("missing %q in\n%s", want, output)
		}
	}

	if !errors.Is(err, action.ErrFindings) {
		t.Errorf("strict error = %v; want ErrFindings", err)
	}
}

func TestArpWatchRefusesWhatItCannotDo(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, locateConfig)

	_, err := audit.watch(nil)
	if !errors.Is(err, errNoCapture) {
		t.Errorf("capture without permission error = %v; want errNoCapture", err)
	}

	for _, args := range []map[string]any{{paramDuration: "1s"}, {paramDuration: "31m"}, {paramStorm: 0}} {
		_, err = audit.watch(args)
		if !errors.Is(err, action.ErrArguments) {
			t.Errorf("arp-watch %v error = %v; want ErrArguments", args, err)
		}
	}
}

func TestArpWatchJSONIncludesEmptyCaptures(t *testing.T) {
	t.Parallel()

	for _, count := range []int{0, 1} {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			t.Parallel()

			audit := newAudit(t, locateConfig)
			frames := []played{
				audit.at(0, arpcaptest.Request(testPrinterMAC, testPrinter, testOwnAddress)),
			}
			audit.played[testInterface] = frames[:count]

			output, err := audit.watch(map[string]any{paramJSON: true})
			if err != nil {
				t.Fatal(err)
			}

			var report map[string]json.RawMessage

			err = json.Unmarshal([]byte(output), &report)
			if err != nil {
				t.Fatalf("JSON = %v\n%s", err, output)
			}

			if string(report["frames"]) != strconv.Itoa(count) {
				t.Fatalf("capture count missing or wrong:\n%s", output)
			}

			var stations []station

			err = json.Unmarshal(report["stations"], &stations)
			if err != nil || len(stations) != count {
				t.Fatalf("stations = %v\n%s", err, output)
			}
		})
	}
}

// The ARP frames the kernel dropped as the capture fell behind count toward a storm.
func TestArpWatchCountsDroppedFramesInAStorm(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, locateConfig)

	frames := make([]played, 0, 20)
	for index := range 20 {
		frames = append(frames, audit.at(0, arpcaptest.Request(testPrinterMAC, testPrinter,
			fmt.Sprintf("192.0.2.%d", 100+index))))
	}

	audit.played[testInterface], audit.lost[testInterface] = frames, 400

	output, err := audit.watch(map[string]any{paramJSON: true})
	if err != nil || !strings.Contains(output, "420 ARP frames in one second, 400 of them dropped by the kernel") ||
		!strings.Contains(output, "20 ARP frames in 1m0s and 400 dropped by the kernel") {
		t.Fatalf("arp-watch = %v\n%s", err, output)
	}

	// A capture that cannot tell what the kernel dropped ends with a note.
	audit.played[testInterface], audit.lostErr = frames, errNoCapture

	output, err = audit.watch(map[string]any{paramJSON: true})
	if err != nil || !strings.Contains(output, testInterface+": "+errNoCapture.Error()) {
		t.Fatalf("arp-watch failing statistics = %v\n%s", err, output)
	}
}
