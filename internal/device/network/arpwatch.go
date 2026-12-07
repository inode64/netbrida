package network

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/transport/arpcap"
)

// Defaults and bounds of arp-watch. Both address/MAC pairs and distinct findings are capped at mostWatched:
// probes and claims of this host's addresses produce findings without adding a station.
const (
	paramDuration   = "duration"
	defaultWatch    = time.Minute
	leastWatch      = 5 * time.Second
	mostWatch       = 30 * time.Minute
	defaultARPStorm = 50
	mostCaptured    = 16
	mostWatched     = 4096
	captureQueue    = 256
	groupBit        = 0x01
	// conflictWindow is how soon a second MAC address claiming an address makes a conflict.
	conflictWindow = time.Minute
)

// Kinds of findings only a capture sees.
const (
	kindOwnFrames = "own-frames"
	kindSharedLAN = "shared-lan"
	kindFlood     = "flood"
	kindMismatch  = "mismatch"
	kindProbe     = "probe"
)

// frameSource gives the ARP frames that come in on one interface: a packet socket, or frames a test plays.
// Read ends with io.EOF when there are no more.
type frameSource interface {
	Read() ([]byte, time.Time, error)
	Close() error
}

//nolint:ireturn // frameSource lets tests play frames instead of a packet socket.
func listenARP(name string) (frameSource, error) {
	listener, err := arpcap.Listen(name)
	if err != nil {
		return nil, err
	}

	return listener, nil
}

func (f *functions) arpWatchSpec() *action.Spec {
	return spec("arp-watch", "Watch the ARP frames that reach this host for a while, as arpwatch does: a packet "+
		"socket on each interface listens and never sends, which needs root or CAP_NET_RAW. It reports as "+
		"alerts an address of this host claimed by another MAC address (gratuitous ARP too), two MAC addresses "+
		"claiming one address within a minute (conflict) or an address going back to a MAC address it had "+
		"(flip-flop), this host's own frames coming back (own-frames: a loop, or someone using its MAC "+
		"address) and an interface taking more than storm ARP frames a second; as warnings a MAC address "+
		"claiming several addresses, a device probing for an address of this host and more pairs, requests or "+
		"distinct findings than it keeps; and as info frames whose Ethernet source is not their ARP sender, such as "+
		"those of a radio with ARP NAT, and frames of another interface of this host. A MAC address asking for "+
		"more than scan addresses within a minute is an alert too (arp-scan), unless global.lan.scanners allows "+
		"it. What it saw then joins the state of arp-audit, which reports its alerts and warnings for recent. "+
		"Pairings global.lan.expected lists are no finding.",
		f.arpWatch,
		slices.Concat(lanParams(), []action.Param{
			param(paramDuration, action.String, false, "How long to listen (default 1m, 5s to 30m)."),
			param(paramStorm, action.Integer, false, "ARP frames a second an interface may take before it is a "+
				"storm (default 50)."),
			param(paramScan, action.Integer, false, "Addresses a MAC address may ask for by ARP within a minute "+
				"before it is a scan (default 100)."),
			param("stations", action.Boolean, false, "List every address seen: MAC address, maker, interface "+
				"and since when."),
		}, reportParams(), []action.Param{warningsParam()})...,
	)
}

func (f *functions) arpWatch(ctx context.Context, req *action.Request) error {
	window, err := duration(req, paramDuration, defaultWatch, leastWatch, mostWatch)
	if err != nil {
		return err
	}

	storm, err := bounded(req, paramStorm, defaultARPStorm, mostRate)
	if err != nil {
		return err
	}

	scan, err := bounded(req, paramScan, defaultScan, mostRate)
	if err != nil {
		return err
	}

	scanners, err := req.Config.Global.LAN.AllowedScanners()
	if err != nil {
		return err
	}

	scope, err := f.scope(req)
	if err != nil {
		return err
	}

	if len(scope.interfaces) > mostCaptured {
		return fmt.Errorf("%w: %d interfaces; name at most %d with interface", action.ErrArguments,
			len(scope.interfaces), mostCaptured)
	}

	notes := &noter{req: req, notes: []string{}}
	watch := newWatcher(scope)
	watch.scan, watch.scanners = scan, scanners

	err = f.capture(ctx, slices.Sorted(maps.Keys(scope.interfaces)), window, watch.see, notes)
	if err != nil {
		return err
	}

	notes.notef("%s: %d ARP frames in %s, %d stations; %d probes, %d gratuitous, %d malformed", scope.names(),
		watch.frames, window, len(watch.claims), watch.probes, watch.gratuitous, watch.malformed)

	report, err := f.watchReport(req, scope, watch, storm, notes)
	if err != nil {
		return err
	}

	report.Notes = notes.notes

	err = printArpReport(req, report)
	if err != nil {
		return err
	}

	return lanFindings(req, report.Alerts, report.Warnings)
}

// watchReport merges what the capture saw into the state, whose events keep its alerts and warnings.
func (f *functions) watchReport(req *action.Request, scope *lanScope, watch *watcher, storm int,
	notes *noter,
) (*arpReport, error) {
	now := f.now()
	batch := watch.batch()
	found := slices.Concat(watch.findings(storm), multiAddress(batch, scope, now))
	report := &arpReport{
		Notes: nil, Stations: []station{}, Findings: nil, Frames: &watch.frames, Unanswered: nil, Alerts: 0,
		Warnings: 0,
	}

	var seen []finding

	err := updateState(req.State(), func(state *lanState) {
		if state.Updated.IsZero() {
			notes.notef("first run: baseline of %d stations recorded; later runs report the changes", len(batch))
		}

		state.Events = append(state.Events, slices.DeleteFunc(slices.Clone(found), func(item finding) bool {
			return item.Severity == severityInfo
		})...)
		seen = slices.Concat(found, state.merge(batch, scope, now))
		report.Stations = f.stations(state, batch)
	})
	if err != nil {
		return nil, err
	}

	report.Findings, report.Alerts, report.Warnings = settled(seen)

	return report, nil
}

// captured is a frame as it came in on an interface.
type captured struct {
	at    time.Time
	iface string
	data  []byte
}

// capture listens on the interfaces names until window ends, or until every source ends, as the frames a
// test plays do, and hands each frame to see. A source that fails while it listens leaves a note.
func (f *functions) capture(ctx context.Context, names []string, window time.Duration, see func(captured),
	notes *noter,
) error {
	sources := make([]frameSource, 0, len(names))

	for _, name := range names {
		source, err := f.listen(name)
		if err != nil {
			for _, opened := range sources {
				_ = opened.Close() //nolint:errcheck // The listen error tells more.
			}

			return err
		}

		sources = append(sources, source)
	}

	watching, cancel := context.WithTimeout(ctx, window)
	defer cancel()

	frames := make(chan captured, captureQueue)
	failures := make(chan error, len(sources))

	var group sync.WaitGroup

	for index, source := range sources {
		group.Go(func() {
			defer func() { _ = source.Close() }() //nolint:errcheck // Only read.

			failures <- receive(watching, names[index], source, frames)
		})
	}

	go func() {
		group.Wait()
		close(frames)
		close(failures)
	}()

	for frame := range frames {
		see(frame)
	}

	for err := range failures {
		if err != nil {
			notes.notef("%v", err)
		}
	}

	if ctx.Err() != nil {
		return fmt.Errorf("arp-watch: %w", ctx.Err())
	}

	return nil
}

// receive passes the frames of one source on until watching ends or the source does.
func receive(watching context.Context, name string, source frameSource, frames chan<- captured) error {
	for watching.Err() == nil {
		data, came, err := source.Read()

		switch {
		case errors.Is(err, arpcap.ErrTimeout):
			continue
		case errors.Is(err, io.EOF):
			return nil
		case err != nil:
			return fmt.Errorf("%s: %w", name, err)
		}

		select {
		case frames <- captured{at: came, iface: name, data: data}:
		case <-watching.Done():
		}
	}

	return nil
}

// claim is the MAC address that last claimed an address in a capture, and those that did before.
type claim struct {
	at         time.Time
	mac, iface string
	macs       []string
}

// rate counts the frames of an interface in the current second, and the most in any second.
type rate struct {
	at            time.Time
	second        int64
	count, peaked int
}

// watcher is what a capture saw: the claims of each address and the findings, each kept once with how many
// times it happened.
type watcher struct {
	scope *lanScope
	// overflow stays outside found so reaching its cap cannot hide the truncation warning.
	overflow *finding
	claims   map[netip.Addr]*claim
	rates    map[string]rate
	found    map[string]finding
	times    map[string]int
	// sweeps counts the addresses each MAC address asks for, asked the addresses it keeps, forgot when it
	// last dropped the old ones, and scan how many addresses within a minute make a scan by a host scanners
	// does not allow.
	forgot   time.Time
	sweeps   map[string]*sweep
	order    []string
	scanners config.Allowed
	pairs    int
	frames   int
	asked    int
	scan     int
	flooded  bool
	// probes, gratuitous and malformed count frames that are no finding.
	probes, gratuitous, malformed int
}

func newWatcher(scope *lanScope) *watcher {
	return &watcher{
		scope:      scope,
		overflow:   nil,
		claims:     map[netip.Addr]*claim{},
		rates:      map[string]rate{},
		found:      map[string]finding{},
		times:      map[string]int{},
		forgot:     time.Time{},
		sweeps:     map[string]*sweep{},
		order:      nil,
		scanners:   config.Allowed{MACs: nil, Prefixes: nil, Set: false},
		pairs:      0,
		frames:     0,
		asked:      0,
		scan:       defaultScan,
		flooded:    false,
		probes:     0,
		gratuitous: 0,
		malformed:  0,
	}
}

// see takes one frame.
func (w *watcher) see(frame captured) {
	w.frames++
	w.count(frame)

	packet, err := arpcap.Parse(frame.data)
	if err != nil {
		w.malformed++

		return
	}

	if w.scope.ownMACs[packet.EtherSource] || w.scope.ownMACs[packet.SenderMAC] {
		w.own(frame, &packet)

		return
	}

	if packet.EtherSource != packet.SenderMAC {
		w.note(&finding{
			At: frame.at, Severity: severityInfo, Kind: kindMismatch, IP: packet.SenderIP.String(),
			MAC: packet.SenderMAC, Previous: "", Interface: frame.iface, Where: "",
			Detail: "sent by " + packet.EtherSource + ", as a radio with ARP NAT or a proxy does",
		}, packet.EtherSource)
	}

	if packet.Op == arpcap.OpRequest && packet.SenderIP != packet.TargetIP {
		w.ask(frame, &packet)
	}

	switch {
	case packet.SenderIP.IsUnspecified():
		w.probe(frame, &packet)
	case !usable(&packet):
		w.malformed++
	case w.scope.own[packet.SenderIP]:
		w.claimOwn(frame, &packet)
	default:
		if packet.SenderIP == packet.TargetIP {
			w.gratuitous++
		}

		w.claim(frame, &packet)
	}
}

// usable tells a sender that may hold an address: a unicast address and a unicast MAC address, which the
// group bit of its first octet tells.
func usable(packet *arpcap.Frame) bool {
	first, err := strconv.ParseUint(packet.SenderMAC[:2], 16, 8)

	return err == nil && first&groupBit == 0 && packet.SenderMAC != "00:00:00:00:00:00" &&
		!packet.SenderIP.IsMulticast() && !packet.SenderIP.IsLoopback() &&
		packet.SenderIP != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// count follows the frames a second of the interface of frame.
func (w *watcher) count(frame captured) {
	current := w.rates[frame.iface]

	if second := frame.at.Unix(); second != current.second {
		current.second, current.count = second, 0
	}

	current.count++
	if current.count > current.peaked {
		current.peaked, current.at = current.count, frame.at
	}

	w.rates[frame.iface] = current
}

// own takes a frame with a MAC address of this host: its own frame coming back on the interface that sent
// it, or one of another of its interfaces on the same LAN.
func (w *watcher) own(frame captured, packet *arpcap.Frame) {
	item := finding{
		At: frame.at, Severity: severityAlert, Kind: kindOwnFrames, IP: packet.SenderIP.String(),
		MAC: packet.SenderMAC, Previous: "", Interface: frame.iface, Where: "",
		Detail: "a frame of this interface came back: a loop, or someone using its MAC address",
	}

	if mac := w.scope.ifaceMACs[frame.iface]; mac != packet.EtherSource && mac != packet.SenderMAC {
		item.Severity, item.Kind = severityInfo, kindSharedLAN
		item.Detail = "a frame of another interface of this host: both are on one LAN"
	}

	w.note(&item, "")
}

// probe takes an ARP probe, which a device sends before it takes an address.
func (w *watcher) probe(frame captured, packet *arpcap.Frame) {
	w.probes++

	if w.scope.own[packet.TargetIP] && !w.scope.expects(packet.TargetIP, packet.SenderMAC) {
		w.note(&finding{
			At: frame.at, Severity: severityWarning, Kind: kindProbe, IP: packet.TargetIP.String(),
			MAC: packet.SenderMAC, Previous: "", Interface: frame.iface, Where: "",
			Detail: "probes for an address of this host: it may be about to take it",
		}, "")
	}
}

// claimOwn takes a frame of another device that claims an address of this host.
func (w *watcher) claimOwn(frame captured, packet *arpcap.Frame) {
	if w.scope.expects(packet.SenderIP, packet.SenderMAC) {
		return
	}

	how := "an ARP request"

	switch {
	case packet.SenderIP == packet.TargetIP:
		how = "gratuitous ARP"
	case packet.Op == arpcap.OpReply:
		how = "an ARP reply"
	}

	w.note(&finding{
		At: frame.at, Severity: severityAlert, Kind: kindGateway, IP: packet.SenderIP.String(),
		MAC: packet.SenderMAC, Previous: "", Interface: frame.iface, Where: "",
		Detail: "claims an address of this host by " + how,
	}, "")
}

// claim takes the address and MAC address a frame claims, and tells another MAC address that claimed the
// address within a minute.
func (w *watcher) claim(frame captured, packet *arpcap.Frame) {
	addr, mac := packet.SenderIP, packet.SenderMAC

	current := w.claims[addr]
	if current == nil {
		if w.full(frame) {
			return
		}

		w.claims[addr] = &claim{at: frame.at, mac: mac, iface: frame.iface, macs: []string{mac}}

		return
	}

	if current.mac != mac {
		if frame.at.Sub(current.at) <= conflictWindow && !w.scope.expects(addr, mac) {
			item := finding{
				At:        frame.at,
				Severity:  severityAlert,
				Kind:      kindConflict,
				IP:        addr.String(),
				MAC:       mac,
				Previous:  current.mac,
				Interface: frame.iface,
				Where:     "",
				Detail: fmt.Sprintf(
					"%s claimed it %s before",
					current.mac,
					frame.at.Sub(current.at).Round(time.Second),
				),
			}

			if slices.Contains(current.macs, mac) {
				item.Kind = kindFlipFlop
			}

			w.note(&item, "")
		}

		if !slices.Contains(current.macs, mac) && !w.full(frame) {
			current.macs = append(current.macs, mac)
		}
	}

	current.at, current.mac, current.iface = frame.at, mac, frame.iface
}

// full counts one more pair and tells, once, when there are more than a capture follows.
func (w *watcher) full(frame captured) bool {
	if w.pairs >= mostWatched {
		if !w.flooded {
			w.flooded = true
			w.note(&finding{
				At: frame.at, Severity: severityWarning, Kind: kindFlood, IP: "", MAC: "", Previous: "",
				Interface: frame.iface, Where: "",
				Detail: fmt.Sprintf("more than %d address and MAC address pairs: new ones are not followed",
					mostWatched),
			}, "")
		}

		return true
	}

	w.pairs++

	return false
}

// note keeps a finding once, by its kind, address, MAC address, interface and extra, and counts it.
func (w *watcher) note(item *finding, extra string) {
	key := strings.Join([]string{item.Kind, item.IP, item.MAC, item.Interface, extra}, "|")
	if _, known := w.found[key]; !known {
		if len(w.found) >= mostWatched {
			if w.overflow == nil {
				w.overflow = &finding{
					At:        item.At,
					Severity:  severityWarning,
					Kind:      kindFlood,
					IP:        "",
					MAC:       "",
					Previous:  "",
					Interface: item.Interface,
					Where:     "",
					Detail: fmt.Sprintf(
						"more than %d distinct findings: further new findings were not kept",
						mostWatched,
					),
				}
			}

			return
		}

		w.found[key] = *item
		w.order = append(w.order, key)
	}

	w.times[key]++
}

// findings are what the capture noticed, with the storms of storm ARP frames a second or more.
func (w *watcher) findings(storm int) []finding {
	found := make([]finding, 0, len(w.order)+len(w.rates)+1)

	for _, key := range w.order {
		item := w.found[key]
		if times := w.times[key]; times > 1 {
			item.Detail += fmt.Sprintf(" (%d times)", times)
		}

		found = append(found, item)
	}

	if w.overflow != nil {
		found = append(found, *w.overflow)
	}

	found = append(found, w.scans()...)

	for _, name := range slices.Sorted(maps.Keys(w.rates)) {
		if peak := w.rates[name]; peak.peaked >= storm {
			found = append(found, finding{
				At: peak.at, Severity: severityAlert, Kind: kindStorm, IP: "", MAC: "", Previous: "",
				Interface: name, Where: "", Detail: fmt.Sprintf("%d ARP frames in one second", peak.peaked),
			})
		}
	}

	return found
}

// batch is the last MAC address of each address the capture followed, as arp-audit observes them.
func (w *watcher) batch() []observation {
	batch := make([]observation, 0, len(w.claims))

	for addr, last := range w.claims {
		batch = append(batch, observation{ip: addr, mac: last.mac, iface: last.iface, where: ""})
	}

	slices.SortFunc(batch, func(left, right observation) int { return left.ip.Compare(right.ip) })

	return batch
}
