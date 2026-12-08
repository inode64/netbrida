package network

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"slices"
	"time"

	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/transport/dhcpprobe"
	"github.com/inode64/netbrida/internal/transport/ipcap"
)

const (
	// kindStarvation is an interface where many DHCP clients asked for an address within a minute.
	kindStarvation    = "dhcp-starvation"
	paramStarvation   = "starvation"
	defaultStarvation = 100
	starvationWindow  = time.Minute
	// mostHeard bounds the IPv6 routers and DHCP servers followed on an interface; a flood of made-up ones
	// makes a flood warning.
	mostHeard = 256
)

// heardServers is what a capture heard from the servers of each interface, and the DHCP clients that asked.
type heardServers struct {
	heard6  map[string]*dhcpprobe.Heard
	offers  map[string][]dhcpprobe.Offer
	clients map[string]distinct
	// starvation is how many clients asking within a minute make a starvation, and messages counts the DHCP
	// messages.
	starvation, messages int
}

func newHeardServers() heardServers {
	return heardServers{
		heard6: map[string]*dhcpprobe.Heard{}, offers: map[string][]dhcpprobe.Offer{}, clients: map[string]distinct{},
		starvation: defaultStarvation, messages: 0,
	}
}

// advertised keeps the router advertisement of frame, the last one of each address and MAC address.
func (w *watcher) advertised(frame captured, packet *ipcap.Packet) {
	router, isRouter := dhcpprobe.ParseRouter(ipcap.IPPacket(frame.data))
	if !isRouter {
		return
	}

	router.MAC = packet.EtherSource

	heard := w.heard.heard6[frame.iface]
	if heard == nil {
		heard = &dhcpprobe.Heard{Routers: nil, Servers: nil}
		w.heard.heard6[frame.iface] = heard
	}

	index := slices.IndexFunc(heard.Routers, func(known dhcpprobe.Router) bool {
		return known.Source == router.Source && known.MAC == router.MAC
	})

	switch {
	case index >= 0:
		heard.Routers[index] = router
	case len(heard.Routers) < mostHeard:
		heard.Routers = append(heard.Routers, router)
	default:
		w.tooManyServers(frame)
	}
}

// dhcp takes a DHCP message: the answer of a server joins what the interface heard, and the request of a client
// counts toward a starvation.
func (w *watcher) dhcp(frame captured, packet *ipcap.Packet) {
	message, isMessage := dhcpprobe.ParseMessage(ipcap.IPPacket(frame.data))
	if !isMessage {
		w.malformed++

		return
	}

	w.heard.messages++

	if w.scope.ownMACs[packet.EtherSource] {
		return
	}

	switch {
	case message.Reply && (message.Type == dhcpprobe.TypeOffer || message.Type == dhcpprobe.TypeAck):
		message.Offer.MAC = packet.EtherSource
		w.offered(frame, &message.Offer)
	case !message.Reply && (message.Type == dhcpprobe.TypeDiscover || message.Type == dhcpprobe.TypeRequest):
		clients, known := w.heard.clients[frame.iface]
		if !known {
			clients = distinct{peakAt: time.Time{}, counts: map[string]int{}, queue: nil, peak: 0}
		}

		clients.add(frame.at, message.Client, starvationWindow)
		w.heard.clients[frame.iface] = clients
	}
}

// offered keeps the last offer or acknowledgement of each server and MAC address.
func (w *watcher) offered(frame captured, offer *dhcpprobe.Offer) {
	offers := w.heard.offers[frame.iface]
	index := slices.IndexFunc(offers, func(known dhcpprobe.Offer) bool {
		return known.Server == offer.Server && known.MAC == offer.MAC
	})

	switch {
	case index >= 0 && index < len(offers):
		offers[index] = *offer
	case len(offers) < mostHeard:
		w.heard.offers[frame.iface] = append(offers, *offer)
	default:
		w.tooManyServers(frame)
	}
}

// tooManyServers warns of more servers on an interface than a capture follows.
func (w *watcher) tooManyServers(frame captured) {
	w.note(&finding{
		At:        frame.at,
		Severity:  severityWarning,
		Kind:      kindFlood,
		IP:        "",
		MAC:       "",
		Previous:  "",
		Interface: frame.iface,
		Where:     "",
		Detail:    fmt.Sprintf("more than %d IPv6 routers or DHCP servers: new ones are not followed", mostHeard),
	}, "servers")
}

// starvations are the interfaces where more DHCP clients than starvation asked for an address within a
// minute, as a tool that takes every address of the pool of a server does, each from a made-up MAC address.
func (h *heardServers) starvations() []finding {
	found := []finding{}

	for _, name := range slices.Sorted(maps.Keys(h.clients)) {
		if clients := h.clients[name]; clients.peak > h.starvation {
			found = append(found, finding{
				At: clients.peakAt, Severity: severityAlert, Kind: kindStarvation, IP: "", MAC: "", Previous: "",
				Interface: name, Where: "",
				Detail: fmt.Sprintf("%d DHCP clients asked for an address within a minute", clients.peak),
			})
		}
	}

	return found
}

// serverFindings checks what each interface heard from DHCP servers and IPv6 routers as rogue-audit checks
// what answers it, with the lists of global.lan: a server heard while it listens, between two runs of
// rogue-audit, is reported too. held is the ARP table of this host.
func (h *heardServers) serverFindings(lists *config.ServerLists, held map[netip.Addr]neighbour,
	now time.Time,
) []finding {
	var found []finding

	names := slices.Sorted(maps.Keys(h.heard6))
	names = slices.Compact(slices.Sorted(slices.Values(slices.Concat(names, slices.Collect(maps.Keys(h.offers))))))

	for _, name := range names {
		heard := &heardAnswers{offers: nil, ipv6: nil}

		for _, offer := range h.offers[name] {
			heard.offers = append(heard.offers, heardOffer{iface: name, offer: offer})
		}

		if h.heard6[name] != nil {
			heard.ipv6 = []heardIPv6{{heard: h.heard6[name], iface: name}}
		}

		_, dhcpFound := dhcpFindings(lists, heard.offers, held, now)
		_, dnsFound := dnsFindings(&lists.DNS, announcedDNS(heard), map[netip.Addr]int{}, held, now)
		_, gatewaysFound := gatewayFindings(&lists.Gateways, heard.offers, held, now)
		_, routersFound := routerFindings(lists, heard.ipv6, now)

		// A DNS server or gateway on another network has no entry in the ARP table: it was heard here.
		for _, item := range slices.Concat(dhcpFound, dnsFound, gatewaysFound, routersFound) {
			item.Interface = cmp.Or(item.Interface, name)
			item.Detail += "; heard by arp-watch"
			found = append(found, item)
		}
	}

	return found
}

// heldIfOffered is the ARP table of this host when a DHCP server was heard, which tells whether one takes the
// identifier of another; a host without one has none to read.
func (h *heardServers) heldIfOffered(path string) (map[netip.Addr]neighbour, error) {
	if len(h.offers) == 0 {
		return map[netip.Addr]neighbour{}, nil
	}

	held, err := heldBy(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[netip.Addr]neighbour{}, nil
	}

	return held, err
}

// distinct counts the distinct keys seen within a window of time, and the most there were at once.
type distinct struct {
	peakAt time.Time
	counts map[string]int
	queue  []keyAt
	peak   int
}

// keyAt is a key seen at a time.
type keyAt struct {
	at  time.Time
	key string
}

// add counts key seen when, forgetting what is older than window, and the oldest beyond mostWatched.
func (d *distinct) add(when time.Time, key string, window time.Duration) {
	for len(d.queue) > 0 && (when.Sub(d.queue[0].at) > window || len(d.queue) >= mostWatched) {
		old := d.queue[0]
		d.queue = d.queue[1:]

		d.counts[old.key]--
		if d.counts[old.key] <= 0 {
			delete(d.counts, old.key)
		}
	}

	d.queue = append(d.queue, keyAt{at: when, key: key})
	d.counts[key]++

	if len(d.counts) > d.peak {
		d.peak, d.peakAt = len(d.counts), when
	}
}

// rogueKind tells the findings of rogue-audit, which arp-watch also makes of what it hears: rogue-audit
// reports them, and arp-audit leaves them out.
func rogueKind(kind string) bool {
	return slices.Contains([]string{
		kindRogueDHCP, kindRogueDNS, kindRogueRouter, kindRogueDHCPv6, kindRogueGateway, kindRoguePrefix,
	}, kind)
}
