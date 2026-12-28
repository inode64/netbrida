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
	"github.com/inode64/netbrida/internal/transport/ipcap"
	"github.com/inode64/netbrida/internal/transport/packetsock"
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
	kindRedirect  = "redirect"
)

// frameSource gives the frames of one capture of an interface: a packet socket, or frames a test plays. Read
// ends with io.EOF when there are no more.
type frameSource interface {
	Read() ([]byte, time.Time, error)
	Close() error
}

// listenLAN opens the captures of the interface name: ARP, and the IPv6 neighbor discovery and ICMP and ICMPv6
// redirects, whose filters leave the rest of the IP traffic in the kernel.
func listenLAN(name string) ([]frameSource, error) {
	opens := []func(string) (*packetsock.Listener, error){ipcap.Listen6, ipcap.Listen4}
	sources := make([]frameSource, 0, 1+len(opens))

	arp, err := arpcap.Listen(name)
	if err != nil {
		return nil, err
	}

	sources = append(sources, arpSource{Listener: arp})

	for _, open := range opens {
		listener, err := open(name)
		if err != nil {
			closeSources(sources)

			return nil, err
		}

		sources = append(sources, listener)
	}

	return sources, nil
}

// droppingSource is a capture that tells how many frames the kernel dropped since it last asked, because the
// capture fell behind.
type droppingSource interface {
	dropped() (int, error)
}

// arpSource is the ARP capture, whose frames the kernel dropped count toward a storm: in one the capture falls
// behind, and the frames it reads alone would understate it. Those of the IP captures are no ARP.
type arpSource struct {
	*packetsock.Listener
}

func (s arpSource) dropped() (int, error) {
	return s.Dropped()
}

// closeSources closes captures that are no longer read.
func closeSources(sources []frameSource) {
	for _, source := range sources {
		_ = source.Close() //nolint:errcheck // Only read: closing loses nothing.
	}
}

func (f *functions) arpWatchSpec() *action.Spec {
	return spec("arp-watch", "Watch the ARP frames and the IPv6 neighbor discovery that reach this host for a "+
		"while, as arpwatch and ndpmon do: packet sockets on each interface listen and never send, which needs "+
		"root or CAP_NET_RAW. It reports as alerts an address of this host claimed by another MAC address "+
		"(gratuitous ARP and unsolicited neighbor advertisements too), two MAC addresses claiming one IPv4 or "+
		"IPv6 address within a minute (conflict) or an address going back to a MAC address it had (flip-flop), "+
		"this host's own frames coming back (own-frames: a loop, or someone using its MAC address), an "+
		"interface taking storm ARP frames a second or more, those the kernel dropped as the capture fell "+
		"behind included, and an ICMP or ICMPv6 redirect toward a router "+
		"global.lan.gateways or ipv6_routers does not list (redirect, a warning when the list is not set); as "+
		"warnings a MAC address claiming several IPv4 addresses, or another one than it had within recent "+
		"(readdressed), "+
		"an address of global.lan.dhcp_ranges used without a lease (no-lease), a device probing for an address "+
		"of this host "+
		"and more pairs, requests or distinct findings than it keeps; and as info frames whose Ethernet source "+
		"is not the MAC address they claim for, such as those of a radio with ARP NAT, and frames of another "+
		"interface of this host. A MAC address asking for more than scan addresses within a minute, or within "+
		"recent across runs, is an alert too (arp-scan), unless global.lan.scanners allows it, and more than "+
		"starvation DHCP clients asking "+
		"for an address on an interface within a minute (dhcp-starvation). The DHCP offers and "+
		"acknowledgements and the router advertisements it hears are checked as rogue-audit checks the "+
		"answers it gets. What it saw then joins the state of arp-audit, which reports its alerts and warnings "+
		"for recent, with the switch port earlier runs saw each MAC address on, but those of servers, which "+
		"rogue-audit reports. Pairings global.lan.expected lists, and changes of the hosts of "+
		"global.lan.change_exempt, are no finding.",
		f.arpWatch,
		slices.Concat(lanParams(), []action.Param{
			param(paramDuration, action.String, false, "How long to listen (default 1m, 5s to 30m)."),
			param(paramStorm, action.Integer, false, "ARP frames a second an interface may take before it is a "+
				"storm (default 50)."),
			param(paramScan, action.Integer, false, "Addresses a MAC address may ask for by ARP within a minute, "+
				"or within recent across runs, before it is a scan (default 100)."),
			param(paramStarvation, action.Integer, false, "DHCP clients that may ask for an address on an "+
				"interface within a minute before it is a starvation (default 100)."),
			param(paramStations, action.Boolean, false, "List every address seen: MAC address, maker, interface "+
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

	scope, err := f.scope(req)
	if err != nil {
		return err
	}

	if len(scope.interfaces) > mostCaptured {
		return fmt.Errorf("%w: %d interfaces; name at most %d with interface", action.ErrArguments,
			len(scope.interfaces), mostCaptured)
	}

	watch, err := configuredWatcher(req, scope)
	if err != nil {
		return err
	}

	notes := &noter{req: req, notes: []string{}}

	err = f.capture(ctx, slices.Sorted(maps.Keys(scope.interfaces)), window, watch.see, notes)
	if err != nil {
		return err
	}

	notes.notef("%s: %d ARP frames in %s and %d dropped by the kernel, %d stations; %d probes, %d gratuitous, "+
		"%d malformed; %d neighbor discovery messages, %d redirects, %d DHCP messages", scope.names(),
		watch.frames, window, watch.dropped, len(watch.claims), watch.probes, watch.gratuitous, watch.malformed,
		watch.discovery, watch.redirects, watch.heard.messages)

	report, err := f.watchReport(req, scope, watch, storm, notes)
	if err != nil {
		return err
	}

	return report.finish(ctx, req, notes)
}

// configuredWatcher is a watcher with the thresholds of the request and the lists of global.lan.
func configuredWatcher(req *action.Request, scope *lanScope) (*watcher, error) {
	// More than the captures count would never be reached.
	scan, err := bounded(req, paramScan, defaultScan, mostTallied-1)
	if err != nil {
		return nil, err
	}

	starvation, err := bounded(req, paramStarvation, defaultStarvation, mostWatched-1)
	if err != nil {
		return nil, err
	}

	scanners, err := req.Config.Global.LAN.AllowedScanners()
	if err != nil {
		return nil, err
	}

	lists, err := req.Config.Global.LAN.Servers()
	if err != nil {
		return nil, err
	}

	watch := newWatcher(scope)
	watch.scan, watch.scanners = scan, scanners
	watch.lists, watch.heard.starvation = lists, starvation

	return watch, nil
}

// watchReport merges what the capture saw into the state, whose events keep its alerts and warnings.
func (f *functions) watchReport(req *action.Request, scope *lanScope, watch *watcher, storm int,
	notes *noter,
) (*arpReport, error) {
	now := f.now()
	batch := watch.batch()

	held, err := watch.heard.heldIfOffered(f.arp)
	if err != nil {
		return nil, err
	}

	pools, err := f.leaseCheck(req, notes)
	if err != nil {
		return nil, err
	}

	found := slices.Concat(watch.findings(storm), multiAddress(batch, scope, now),
		watch.heard.serverFindings(watch.lists, scope, held, now), pools.findings(batch, scope, now))
	stations := []station{}

	var seen []finding

	err = updateState(req.State(), func(state *lanState) {
		if state.Updated.IsZero() {
			notes.notef("first run: baseline of %d stations recorded; later runs report the changes", len(batch))
		}

		found = append(found, state.slowScans(watch.tallies, scope, watch.scan, fastScans(found), now)...)

		// Capture findings use saved ports before merge expires the old observations.
		if len(found) > 0 {
			state.expireAddresses(now)
			locate(found, state.placeOf)
		}

		state.Events = append(state.Events, slices.DeleteFunc(slices.Clone(found), func(item finding) bool {
			return item.Severity == severityInfo
		})...)
		seen = slices.Concat(found, state.merge(batch, scope, now))
		stations = f.stations(state, batch)

		// arp-audit reports the new stations from the inventory, so they are not kept as events.
		seen = append(seen, f.stationFindings(state, &portAudit{
			now: now, lan: &req.Config.Global.LAN, view: nil, notes: notes, scope: scope, batch: batch,
		})...)
	})
	if err != nil {
		return nil, err
	}

	report := &arpReport{Frames: &watch.frames, Stations: stations, lanReport: f.settle("arp-watch", seen, nil)}
	report.Unchecked = pools.unchecked()

	return report, nil
}

// captured is a frame as it came in on an interface, or, with dropped, how many the kernel dropped there.
type captured struct {
	at      time.Time
	iface   string
	data    []byte
	dropped int
}

// namedSource is a capture of the interface name.
type namedSource struct {
	source frameSource
	name   string
}

// capture listens on the interfaces names until window ends, or until every source ends, as the frames a
// test plays do, and hands each frame to see. A source that fails while it listens leaves a note.
func (f *functions) capture(ctx context.Context, names []string, window time.Duration, see func(captured),
	notes *noter,
) error {
	var sources []namedSource

	for _, name := range names {
		opened, err := f.listen(name)
		if err != nil {
			for _, item := range sources {
				_ = item.source.Close() //nolint:errcheck // The listen error tells more.
			}

			return err
		}

		for _, source := range opened {
			sources = append(sources, namedSource{source: source, name: name})
		}
	}

	watching, cancel := context.WithTimeout(ctx, window)
	defer cancel()

	frames := make(chan captured, captureQueue)
	failures := make(chan error, len(sources))

	var group sync.WaitGroup

	for _, item := range sources {
		group.Go(func() {
			defer func() { _ = item.source.Close() }() //nolint:errcheck // Only read.

			failures <- receive(watching, item.name, item.source, frames)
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

// receive passes the frames of one source on until watching ends or the source does, and, about once a second
// while frames come, how many the kernel dropped, for a source that tells it.
func receive(watching context.Context, name string, source frameSource, frames chan<- captured) error {
	counter, counts := source.(droppingSource)
	polled := time.Time{}

	for watching.Err() == nil {
		data, came, err := source.Read()

		switch {
		case errors.Is(err, packetsock.ErrTimeout):
			continue
		case errors.Is(err, io.EOF):
			return nil
		case err != nil:
			return fmt.Errorf("%s: %w", name, err)
		}

		pass(watching, frames, captured{at: came, iface: name, data: data, dropped: 0})

		if !counts || came.Sub(polled) < time.Second {
			continue
		}

		polled = came

		lost, err := counter.dropped()
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}

		if lost > 0 {
			pass(watching, frames, captured{at: came, iface: name, data: nil, dropped: lost})
		}
	}

	return nil
}

// pass hands frame on, unless watching ends first.
func pass(watching context.Context, frames chan<- captured, frame captured) {
	select {
	case frames <- frame:
	case <-watching.Done():
	}
}

// claim is the MAC address that last claimed an address in a capture, and those that did before.
type claim struct {
	at         time.Time
	mac, iface string
	macs       []string
}

// rate counts the frames of an interface in the current second, and the most in any second; lost and
// peakLost are those of them the kernel dropped.
type rate struct {
	at             time.Time
	second         int64
	count, peaked  int
	lost, peakLost int
}

// watcher is what a capture saw: the claims of each address and the findings, each kept once with how many
// times it happened.
type watcher struct {
	scope *lanScope
	// overflow stays outside found so reaching its cap cannot hide the truncation warning.
	overflow *finding
	// claims are by address, and those of a link-local one by the interface too (onLink).
	claims map[netip.Addr]*claim
	rates  map[string]rate
	found  map[string]finding
	times  map[string]int
	// tallies are the addresses each MAC address asked for in the run, and tallied how many they hold.
	tallies map[string]*askedBy
	// sweeps counts the addresses each MAC address asks for, asked the addresses it keeps, forgot when it
	// last dropped the old ones, and scan how many addresses within a minute make a scan by a host scanners
	// does not allow.
	forgot time.Time
	sweeps map[string]*sweep
	order  []string
	// lists are those of global.lan: the routers toward which a redirect may send traffic, and the servers
	// rogue-audit allows, against which what the capture hears is checked.
	lists *config.ServerLists
	// heard is what the servers of each interface and the DHCP clients said.
	heard    heardServers
	scanners config.Allowed
	pairs    int
	frames   int
	asked    int
	scan     int
	flooded  bool
	tallied  int
	// probes, gratuitous and malformed count frames that are no finding, discovery and redirects the IPv6
	// neighbor discovery messages and the redirects, and dropped the ARP frames the kernel dropped.
	probes, gratuitous, malformed int
	discovery, redirects, dropped int
}

func newWatcher(scope *lanScope) *watcher {
	return &watcher{
		scope:    scope,
		overflow: nil,
		claims:   map[netip.Addr]*claim{},
		rates:    map[string]rate{},
		found:    map[string]finding{},
		times:    map[string]int{},
		forgot:   time.Time{},
		sweeps:   map[string]*sweep{},
		order:    nil,
		scanners: config.Allowed{MACs: nil, Prefixes: nil, Set: false},
		lists: &config.ServerLists{
			Unset: nil, DHCP: config.Allowed{MACs: nil, Prefixes: nil, Set: false}, DNS: config.Allowed{
				MACs: nil, Prefixes: nil, Set: false,
			},
			Routers:  config.Allowed{MACs: nil, Prefixes: nil, Set: false},
			DHCPv6:   config.Allowed{MACs: nil, Prefixes: nil, Set: false},
			Gateways: config.Allowed{MACs: nil, Prefixes: nil, Set: false},
			Prefixes: config.Allowed{MACs: nil, Prefixes: nil, Set: false},
		},
		heard:      newHeardServers(),
		pairs:      0,
		frames:     0,
		asked:      0,
		scan:       defaultScan,
		flooded:    false,
		probes:     0,
		gratuitous: 0,
		malformed:  0,
		tallies:    map[string]*askedBy{},
		tallied:    0,
		dropped:    0,
		discovery:  0,
		redirects:  0,
	}
}

// see takes one frame: an IPv6 neighbor discovery message or a redirect, or else an ARP frame; or the ARP
// frames the kernel dropped.
func (w *watcher) see(frame captured) {
	if frame.dropped > 0 {
		w.dropped += frame.dropped
		w.count(frame, frame.dropped, frame.dropped)

		return
	}

	control, err := ipcap.Parse(frame.data)

	switch {
	case err == nil:
		w.control(frame, &control)

		return
	case !errors.Is(err, ipcap.ErrNotIP):
		w.malformed++

		return
	}

	w.frames++
	w.count(frame, 1, 0)

	packet, err := arpcap.Parse(frame.data)
	if err != nil {
		w.malformed++

		return
	}

	if w.scope.ownMACs[packet.EtherSource] || w.scope.ownMACs[packet.SenderMAC] {
		w.own(frame, packet.SenderIP, packet.SenderMAC, packet.EtherSource)

		return
	}

	w.mismatch(frame, packet.SenderIP, packet.SenderMAC, packet.EtherSource)

	if packet.Op == arpcap.OpRequest && packet.SenderIP != packet.TargetIP {
		w.ask(frame, &packet)
	}

	switch {
	case packet.SenderIP.IsUnspecified():
		w.probe(frame, packet.TargetIP, packet.SenderMAC)
	case !usable(packet.SenderIP, packet.SenderMAC):
		w.malformed++
	case w.scope.owns(packet.SenderIP, frame.iface):
		w.claimOwn(frame, packet.SenderIP, packet.SenderMAC, arpHow(&packet))
	default:
		if packet.SenderIP == packet.TargetIP {
			w.gratuitous++
		}

		w.claim(frame, packet.SenderIP, packet.SenderMAC)
	}
}

// mismatch notes a frame whose Ethernet source is not the MAC address it claims addr for.
func (w *watcher) mismatch(frame captured, addr netip.Addr, mac, ether string) {
	if ether == mac {
		return
	}

	w.note(&finding{
		At: frame.at, Severity: severityInfo, Kind: kindMismatch, IP: addr.String(), MAC: mac, Previous: "",
		Interface: frame.iface, Where: "", Detail: "sent by " + ether + ", as a radio with ARP NAT or a proxy does",
	}, ether)
}

// usable tells a sender that may hold an address: a unicast address and a unicast MAC address, which the
// group bit of its first octet tells.
func usable(addr netip.Addr, mac string) bool {
	first, err := strconv.ParseUint(mac[:2], 16, 8)

	return err == nil && first&groupBit == 0 && mac != "00:00:00:00:00:00" && !addr.IsUnspecified() &&
		!addr.IsMulticast() && !addr.IsLoopback() && addr != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// count follows the ARP frames a second of the interface of frame: frames more, lost of them dropped by the
// kernel.
func (w *watcher) count(frame captured, frames, lost int) {
	current := w.rates[frame.iface]

	if second := frame.at.Unix(); second != current.second {
		current.second, current.count, current.lost = second, 0, 0
	}

	current.count += frames
	current.lost += lost

	if current.count > current.peaked {
		current.peaked, current.peakLost, current.at = current.count, current.lost, frame.at
	}

	w.rates[frame.iface] = current
}

// own takes a frame with a MAC address of this host, which claims addr for mac and came from ether: its own
// frame coming back on the interface that sent it, or one of another of its interfaces on the same LAN.
func (w *watcher) own(frame captured, addr netip.Addr, mac, ether string) {
	item := finding{
		At: frame.at, Severity: severityAlert, Kind: kindOwnFrames, IP: addr.String(), MAC: mac, Previous: "",
		Interface: frame.iface, Where: "",
		Detail: "a frame of this interface came back: a loop, or someone using its MAC address",
	}

	if local := w.scope.ifaceMACs[frame.iface]; local != ether && local != mac {
		item.Severity, item.Kind = severityInfo, kindSharedLAN
		item.Detail = "a frame of another interface of this host: both are on one LAN"
	}

	w.note(&item, "")
}

// probe takes an ARP probe or an IPv6 duplicate address detection from mac, which a device sends before it
// takes the address target.
func (w *watcher) probe(frame captured, target netip.Addr, mac string) {
	w.probes++

	if w.scope.owns(target, frame.iface) && !w.scope.expects(target, mac) {
		w.note(&finding{
			At: frame.at, Severity: severityWarning, Kind: kindProbe, IP: target.String(), MAC: mac, Previous: "",
			Interface: frame.iface, Where: "", Detail: "probes for an address of this host: it may be about to take it",
		}, "")
	}
}

// arpHow tells how an ARP frame claims its sender address.
func arpHow(packet *arpcap.Frame) string {
	switch {
	case packet.SenderIP == packet.TargetIP:
		return "gratuitous ARP"
	case packet.Op == arpcap.OpReply:
		return "an ARP reply"
	default:
		return "an ARP request"
	}
}

// claimOwn takes a frame of another device that claims addr, an address of this host, for mac by how.
func (w *watcher) claimOwn(frame captured, addr netip.Addr, mac, how string) {
	if w.scope.expects(addr, mac) {
		return
	}

	w.note(&finding{
		At: frame.at, Severity: severityAlert, Kind: kindGateway, IP: addr.String(), MAC: mac, Previous: "",
		Interface: frame.iface, Where: "", Detail: "claims an address of this host by " + how,
	}, "")
}

// claim takes the address and MAC address a frame claims, and tells another MAC address that claimed the
// address within a minute.
func (w *watcher) claim(frame captured, addr netip.Addr, mac string) {
	held := onLink(addr, frame.iface)

	current := w.claims[held]
	if current == nil {
		if w.full(frame) {
			return
		}

		w.claims[held] = &claim{at: frame.at, mac: mac, iface: frame.iface, macs: []string{mac}}

		return
	}

	if current.mac != mac {
		if frame.at.Sub(current.at) <= conflictWindow && !w.scope.expects(addr, mac) &&
			!w.scope.exempts(addr, mac, current.mac) {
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
			w.note(flood(frame.at, frame.iface, fmt.Sprintf("more than %d address and MAC address pairs: new "+
				"ones are not followed", mostWatched)), "")
		}

		return true
	}

	w.pairs++

	return false
}

// flood warns that an interface gave a capture more of something than it follows, as detail tells.
func flood(at time.Time, iface, detail string) *finding {
	return &finding{
		At: at, Severity: severityWarning, Kind: kindFlood, IP: "", MAC: "", Previous: "", Interface: iface,
		Where: "", Detail: detail,
	}
}

// note keeps a finding once, by its kind, address, MAC address, interface and extra, and counts it.
func (w *watcher) note(item *finding, extra string) {
	key := strings.Join([]string{item.Kind, item.IP, item.MAC, item.Interface, extra}, "|")
	if _, known := w.found[key]; !known {
		if len(w.found) >= mostWatched {
			if w.overflow == nil {
				w.overflow = flood(item.At, item.Interface, fmt.Sprintf("more than %d distinct findings: "+
					"further new findings were not kept", mostWatched))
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
	found = append(found, w.heard.starvations()...)

	for _, name := range slices.Sorted(maps.Keys(w.rates)) {
		if peak := w.rates[name]; peak.peaked >= storm {
			found = append(found, finding{
				At: peak.at, Severity: severityAlert, Kind: kindStorm, IP: "", MAC: "", Previous: "",
				Interface: name, Where: "", Detail: stormDetail(peak),
			})
		}
	}

	return found
}

// stormDetail tells the ARP frames of the busiest second, and how many of them the kernel dropped.
func stormDetail(peak rate) string {
	if peak.peakLost == 0 {
		return fmt.Sprintf("%d ARP frames in one second", peak.peaked)
	}

	return fmt.Sprintf("%d ARP frames in one second, %d of them dropped by the kernel as the capture fell behind",
		peak.peaked, peak.peakLost)
}

// batch is the last MAC address of each address the capture followed, as arp-audit observes them.
func (w *watcher) batch() []observation {
	batch := make([]observation, 0, len(w.claims))

	for addr, last := range w.claims {
		batch = append(batch, observation{ip: addr.WithZone(""), mac: last.mac, iface: last.iface, where: ""})
	}

	slices.SortFunc(batch, func(left, right observation) int { return left.ip.Compare(right.ip) })

	return batch
}
