package network

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/transport/arpcap"
)

const (
	// kindARPScan is a MAC address that asked by ARP for more addresses within a minute than a host does.
	kindARPScan = "arp-scan"
	paramScan   = "scan"
	defaultScan = 100
	// scanWindow is how long the addresses a MAC address asks for are counted together.
	scanWindow = time.Minute
	// mostAsked bounds the addresses the count keeps, those of the last minute of every sender.
	mostAsked = 1 << 16
	// mostTallied bounds the addresses the state keeps of what every sender asked for within recent.
	mostTallied = 16384
)

// askedBy is what one MAC address asked for by ARP within recent, in this run of arp-watch and those before:
// each address with when it was last asked for, so a scan slower than a minute adds up. It keeps no more than
// one address past a scan, the last ones asked for, which is all it takes to tell one.
type askedBy struct {
	Last      time.Time            `json:"last"`
	Asked     map[string]time.Time `json:"asked"`
	MAC       string               `json:"mac"`
	Sender    string               `json:"sender,omitempty"`
	Interface string               `json:"interface"`
}

// sweep is what one MAC address asked for by ARP: the addresses of the last minute, in the order it first
// asked for them, and the most it asked for within a minute.
type sweep struct {
	peakAt time.Time
	sender netip.Addr
	asked  map[netip.Addr]bool
	iface  string
	queue  []askedAt
	peak   int
}

// askedAt is one address asked for and when.
type askedAt struct {
	at   time.Time
	addr netip.Addr
}

// ask counts the addresses each MAC address asks for by ARP within a minute, but those global.lan.scanners
// allows. A host asks for the few it talks to; one that asks for many sweeps the LAN for hosts.
func (w *watcher) ask(frame captured, packet *arpcap.Frame) {
	if w.scanners.Allows(packet.SenderIP, packet.SenderMAC) {
		return
	}

	w.remember(frame, packet)

	if w.asked >= mostAsked || len(w.sweeps) >= mostWatched {
		w.forget(frame.at)
	}

	current := w.sweeps[packet.SenderMAC]
	if current == nil && len(w.sweeps) < mostWatched {
		current = &sweep{
			peakAt: time.Time{}, sender: netip.Addr{}, asked: map[netip.Addr]bool{}, iface: "", queue: nil,
			peak: 0,
		}
		w.sweeps[packet.SenderMAC] = current
	}

	if current != nil {
		w.asked -= current.expire(frame.at)

		if current.asked[packet.TargetIP] {
			return
		}

		if w.asked < mostAsked {
			current.add(frame, packet)

			w.asked++

			return
		}
	}

	w.note(&finding{
		At: frame.at, Severity: severityWarning, Kind: kindFlood, IP: "", MAC: "", Previous: "",
		Interface: frame.iface, Where: "",
		Detail: fmt.Sprintf("more than %d ARP requests or %d senders within a minute: requests past them are "+
			"not counted for scans", mostAsked, mostWatched),
	}, kindARPScan)
}

// forget drops, at most once a second, the addresses asked for more than a minute before now, and the
// senders that asked for none since and never for more than a scan.
func (w *watcher) forget(now time.Time) {
	if now.Sub(w.forgot) < time.Second {
		return
	}

	w.forgot = now

	for mac, current := range w.sweeps {
		w.asked -= current.expire(now)
		if len(current.queue) == 0 && current.peak <= w.scan {
			delete(w.sweeps, mac)
		}
	}
}

// expire drops the addresses first asked for more than a minute before now, and returns how many. An
// address asked for again within its minute counts once, from the first time, so the queue holds each
// address once.
func (s *sweep) expire(now time.Time) int {
	dropped := 0

	for len(s.queue) > dropped && now.Sub(s.queue[dropped].at) > scanWindow {
		delete(s.asked, s.queue[dropped].addr)
		dropped++
	}

	s.queue = s.queue[dropped:]

	// Go maps never shrink: a sender that asked for nothing for a minute lets go of what its peak took.
	if dropped > 0 && len(s.queue) == 0 {
		s.asked, s.queue = map[netip.Addr]bool{}, nil
	}

	return dropped
}

// add takes an address asked for the first time within the minute.
func (s *sweep) add(frame captured, packet *arpcap.Frame) {
	s.asked[packet.TargetIP] = true
	s.queue = append(s.queue, askedAt{at: frame.at, addr: packet.TargetIP})

	if len(s.queue) > s.peak {
		s.peak, s.peakAt, s.sender, s.iface = len(s.queue), frame.at, packet.SenderIP, frame.iface
	}
}

// scans are the MAC addresses that asked for more than w.scan addresses within a minute.
func (w *watcher) scans() []finding {
	found := []finding{}

	for _, mac := range slices.Sorted(maps.Keys(w.sweeps)) {
		current, known := w.sweeps[mac]
		if !known || current.peak <= w.scan {
			continue
		}

		// A scan by ARP probes has no sender address.
		sender := ""
		if !current.sender.IsUnspecified() {
			sender = current.sender.String()
		}

		found = append(found, finding{
			At: current.peakAt, Severity: severityAlert, Kind: kindARPScan, IP: sender, MAC: mac, Previous: "",
			Interface: current.iface, Where: "",
			Detail: fmt.Sprintf("asked by ARP for %d addresses within a minute, as a scan of the LAN does",
				current.peak),
		})
	}

	return found
}

// remember keeps the addresses each MAC address asks for in the run, for a scan slower than a minute.
func (w *watcher) remember(frame captured, packet *arpcap.Frame) {
	current := w.tallies[packet.SenderMAC]
	if current == nil {
		if len(w.tallies) >= mostWatched || w.tallied >= mostTallied {
			return
		}

		current = &askedBy{
			Last: time.Time{}, Asked: map[string]time.Time{}, MAC: packet.SenderMAC, Sender: "", Interface: "",
		}
		w.tallies[packet.SenderMAC] = current
	}

	target := packet.TargetIP.String()

	_, known := current.Asked[target]

	switch {
	case known:
	case len(current.Asked) > w.scan:
		// Those kept may be older than recent when the run ends, and the scan still go on.
		delete(current.Asked, current.oldest())
	case w.tallied >= mostTallied:
		return
	default:
		w.tallied++
	}

	current.Asked[target], current.Last, current.Interface = frame.at, frame.at, frame.iface
	if !packet.SenderIP.IsUnspecified() {
		current.Sender = packet.SenderIP.String()
	}
}

// oldest is the address asked for the longest ago.
func (a *askedBy) oldest() string {
	addr, first := "", time.Time{}

	for target, asked := range a.Asked {
		if addr == "" || asked.Before(first) {
			addr, first = target, asked
		}
	}

	return addr
}

// fastScans are the MAC addresses found scanning within a minute.
func fastScans(found []finding) map[string]bool {
	fast := map[string]bool{}

	for _, item := range found {
		if item.Kind == kindARPScan {
			fast[item.MAC] = true
		}
	}

	return fast
}

// slowScans adds what each MAC address asked for in this run to what it asked for in the runs before, within
// recent, and returns as arp-scan alerts those of this run that asked for more than scan addresses in all,
// but those fast already reports.
func (s *lanState) slowScans(run map[string]*askedBy, scope *lanScope, scan int, fast map[string]bool,
	now time.Time,
) []finding {
	known := make(map[string]int, len(s.Tallies))
	for index := range s.Tallies {
		known[s.Tallies[index].MAC] = index
	}

	for _, mac := range slices.Sorted(maps.Keys(run)) {
		current := run[mac]
		if current == nil {
			continue
		}

		index, kept := known[mac]
		if !kept {
			s.Tallies = append(s.Tallies, askedBy{
				Last: current.Last, Asked: maps.Clone(current.Asked), MAC: mac, Sender: current.Sender,
				Interface: current.Interface,
			})

			continue
		}

		s.Tallies[index].add(current)
	}

	s.pruneTallies(scope.recent, scan, now)

	found := []finding{}

	for _, item := range s.Tallies {
		if run[item.MAC] == nil || fast[item.MAC] || len(item.Asked) <= scan {
			continue
		}

		found = append(found, finding{
			At: item.Last, Severity: severityAlert, Kind: kindARPScan, IP: item.Sender, MAC: item.MAC, Previous: "",
			Interface: item.Interface, Where: "",
			Detail: fmt.Sprintf("asked by ARP for more than %d addresses within %s, as a slow scan of the LAN does",
				scan, compact(scope.recent)),
		})
	}

	return found
}

// add takes what the same MAC address asked for in a later run.
func (a *askedBy) add(later *askedBy) {
	if a.Asked == nil {
		a.Asked = map[string]time.Time{}
	}

	for addr, when := range later.Asked {
		if when.After(a.Asked[addr]) {
			a.Asked[addr] = when
		}
	}

	a.Last, a.Interface = later.Last, later.Interface
	if later.Sender != "" {
		a.Sender = later.Sender
	}
}

// pruneTallies drops the addresses asked for longer than recent ago, keeps of each sender the latest one past
// scan, and of all of them the latest senders up to mostTallied addresses in all.
func (s *lanState) pruneTallies(recent time.Duration, scan int, now time.Time) {
	for index := range s.Tallies {
		item := &s.Tallies[index]
		maps.DeleteFunc(item.Asked, func(_ string, when time.Time) bool { return now.Sub(when) > recent })

		if len(item.Asked) > scan+1 {
			latest := slices.SortedFunc(maps.Keys(item.Asked), func(left, right string) int {
				return item.Asked[right].Compare(item.Asked[left])
			})
			for _, addr := range latest[scan+1:] {
				delete(item.Asked, addr)
			}
		}
	}

	s.Tallies = slices.DeleteFunc(s.Tallies, func(item askedBy) bool { return len(item.Asked) == 0 })
	slices.SortStableFunc(s.Tallies, func(left, right askedBy) int { return right.Last.Compare(left.Last) })

	total := 0
	for index := range s.Tallies {
		total += len(s.Tallies[index].Asked)
		if total > mostTallied {
			s.Tallies = s.Tallies[:index]

			break
		}
	}

	slices.SortFunc(s.Tallies, func(left, right askedBy) int { return strings.Compare(left.MAC, right.MAC) })
}
