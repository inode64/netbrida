package network

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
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
)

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
