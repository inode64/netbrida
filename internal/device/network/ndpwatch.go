package network

import (
	"cmp"
	"net/netip"

	"github.com/inode64/netbrida/internal/transport/ipcap"
)

// control takes an IPv6 neighbor discovery message, which claims an address as ARP does, or a redirect.
func (w *watcher) control(frame captured, packet *ipcap.Packet) {
	switch packet.Kind {
	case ipcap.Redirect:
		w.redirects++
		w.redirect(frame, packet)

		return
	case ipcap.DHCP:
		w.dhcp(frame, packet)

		return
	}

	w.discovery++
	addr, mac, how := claimedBy(packet)

	if w.scope.ownMACs[packet.EtherSource] || w.scope.ownMACs[mac] {
		w.own(frame, addr, mac, packet.EtherSource)

		return
	}

	if packet.Kind == ipcap.RouterAdvertisement {
		w.advertised(frame, packet)
	}

	w.mismatch(frame, addr, mac, packet.EtherSource)

	switch {
	case packet.Kind == ipcap.NeighborSolicitation && addr.IsUnspecified():
		w.probe(frame, packet.Target, mac)
	case !usable(addr, mac):
		// A router solicitation from the unspecified address claims nothing.
	case w.scope.owns(addr, frame.iface):
		w.claimOwn(frame, addr, mac, how)
	default:
		w.claim(frame, addr, mac)
	}
}

// claimedBy is the address a neighbor discovery message claims, the MAC address it claims it for and how: an
// advertisement claims its target, the others their source, for the MAC address of their link-layer address
// option, else for the Ethernet source.
func claimedBy(packet *ipcap.Packet) (netip.Addr, string, string) {
	mac := cmp.Or(packet.LinkAddress, packet.EtherSource)

	switch packet.Kind {
	case ipcap.NeighborAdvertisement:
		return packet.Target, mac, "a neighbor advertisement"
	case ipcap.NeighborSolicitation:
		return packet.Source, mac, "a neighbor solicitation"
	case ipcap.RouterAdvertisement:
		return packet.Source, mac, "a router advertisement"
	default:
		return packet.Source, mac, "a router solicitation"
	}
}

// redirect takes an ICMP or ICMPv6 redirect, which tells this host to send the traffic for a destination
// through another router, as a host that poisons routes does: an alert toward a router global.lan.gateways,
// for IPv4, or ipv6_routers, for IPv6, does not list, a warning when the list is not set, and info toward a
// router it lists or when the destination is on the link.
func (w *watcher) redirect(frame captured, packet *ipcap.Packet) {
	list, name := &w.lists.Gateways, "lan.gateways"
	if packet.Gateway.Is6() {
		list, name = &w.lists.Routers, "lan.ipv6_routers"
	}

	item := finding{
		At: frame.at, Severity: severityWarning, Kind: kindRedirect, IP: packet.Gateway.String(),
		MAC: packet.LinkAddress, Previous: "", Interface: frame.iface, Where: "",
		Detail: packet.Source.String() + " (" + packet.EtherSource + ") sends the traffic for " +
			packet.Target.String() + " through it",
	}

	switch {
	case packet.Gateway == packet.Target:
		item.Severity = severityInfo
		item.Detail = packet.Source.String() + " (" + packet.EtherSource + ") tells that " + packet.Target.String() +
			" is on the link"
	case !list.Set:
		item.Detail += "; " + name + " is not set"
	case list.Allows(packet.Gateway, packet.LinkAddress):
		item.Severity = severityInfo
	default:
		item.Severity = severityAlert
		item.Detail += ", not in " + name
	}

	w.note(&item, packet.EtherSource)
}
