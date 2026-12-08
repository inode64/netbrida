// Package ipcaptest builds the neighbor discovery and redirect frames a host on the LAN sends, for tests.
package ipcaptest

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
)

const (
	etherIPv4      = 0x0800
	etherIPv6      = 0x86dd
	macLength      = 6
	protocolICMP   = 1
	protocolICMPv6 = 58
	protocolUDP    = 17
	ipv4Header     = 20
	ipv6Header     = 40
	neighborHops   = 255
	optionUnit     = 1
	sourceLink     = 1
	targetLink     = 2
	quotedData     = 8
	offsetHops     = 7
	etherHeader    = 14
	ipv4HeaderWord = 0x45
	defaultTTL     = 64
	ipv6VersionTag = 0x60
	flagOverride   = 0x20
)

// allNodes is the group of every IPv6 host, where unsolicited advertisements go.
const allNodes = "ff02::1"

// NeighborAdvertisement tells every host, from etherSource, that target is at link, unsolicited and overriding
// what they hold, as a host that changes its MAC address does and a spoofer does.
func NeighborAdvertisement(etherSource, source, target, link string) []byte {
	message := []byte{136, 0, 0, 0, flagOverride, 0, 0, 0}
	message = slices.Concat(message, addr16(target), linkOption(targetLink, link))

	return ipv6Frame(etherSource, source, allNodes, message)
}

// NeighborSolicitation asks, from etherSource and source, who holds target; with source :: it probes for target
// before taking it and carries no link-layer address.
func NeighborSolicitation(etherSource, source, target string) []byte {
	message := slices.Concat([]byte{135, 0, 0, 0, 0, 0, 0, 0}, addr16(target))
	if source != "::" {
		message = append(message, linkOption(sourceLink, etherSource)...)
	}

	return ipv6Frame(etherSource, source, allNodes, message)
}

// RouterAdvertisement is a router of link-local address source advertising itself from etherSource, with no
// prefix or DNS server.
func RouterAdvertisement(etherSource, source string) []byte {
	message := slices.Concat([]byte{134, 0, 0, 0, 64, 0, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 0, 0},
		linkOption(sourceLink, etherSource))

	return ipv6Frame(etherSource, source, allNodes, message)
}

// Redirect6 tells this host, from etherSource and source, to reach destination through gateway, whose MAC
// address is link.
func Redirect6(etherSource, source, gateway, destination, link string) []byte {
	message := slices.Concat([]byte{137, 0, 0, 0, 0, 0, 0, 0}, addr16(gateway), addr16(destination))
	message = append(message, linkOption(targetLink, link)...)

	return ipv6Frame(etherSource, source, "fe80::fe", message)
}

// Redirect4 tells this host, from etherSource and source, to reach destination through gateway: an ICMP host
// redirect quoting the header of a packet to destination.
func Redirect4(etherSource, source, gateway, destination string) []byte {
	quoted := ipv4Packet("192.0.2.254", destination, protocolUDP, make([]byte, quotedData))[:ipv4Header+quotedData]
	icmp := slices.Concat([]byte{5, 1, 0, 0}, addr4(gateway), quoted)

	return slices.Concat(mac("00:00:5e:00:53:fe"), mac(etherSource), binary.BigEndian.AppendUint16(nil, etherIPv4),
		ipv4Packet(source, "192.0.2.254", protocolICMP, icmp))
}

// WithHops is frame, of an IPv6 packet, with another hop limit, as a packet a router forwarded has.
func WithHops(frame []byte, hops byte) []byte {
	changed := slices.Clone(frame)
	changed[etherHeader+offsetHops] = hops

	return changed
}

// ipv4Packet puts payload in an IPv4 packet of protocol from source to dest; checksums are left at zero.
func ipv4Packet(source, dest string, protocol byte, payload []byte) []byte {
	header := []byte{ipv4HeaderWord, 0}
	header = binary.BigEndian.AppendUint16(header, uint16(ipv4Header+len(payload))) //nolint:gosec // Short.
	header = append(header, 0, 0, 0, 0, defaultTTL, protocol, 0, 0)

	return slices.Concat(header, addr4(source), addr4(dest), payload)
}

// ipv6Frame puts an ICMPv6 message in an IPv6 packet with the hop limit of neighbor discovery, in a frame from
// etherSource; the checksum is left at zero.
func ipv6Frame(etherSource, source, dest string, message []byte) []byte {
	header := []byte{ipv6VersionTag, 0, 0, 0}
	header = binary.BigEndian.AppendUint16(header, uint16(len(message))) //nolint:gosec // Short.
	header = append(header, protocolICMPv6, neighborHops)

	return slices.Concat(mac("33:33:00:00:00:01"), mac(etherSource), binary.BigEndian.AppendUint16(nil, etherIPv6),
		header, addr16(source), addr16(dest), message)
}

// linkOption is a link-layer address option of kind for the MAC address text.
func linkOption(kind byte, text string) []byte {
	return append([]byte{kind, optionUnit}, mac(text)...)
}

// mac is the octets of text, all zero when it is no MAC address.
func mac(text string) []byte {
	octets, err := net.ParseMAC(text)
	if err != nil || len(octets) != macLength {
		return make([]byte, macLength)
	}

	return octets
}

// addr4 is the octets of an IPv4 address, all zero when text is none.
func addr4(text string) []byte {
	parsed, err := netip.ParseAddr(text)
	if err != nil || !parsed.Is4() {
		return make([]byte, net.IPv4len)
	}

	return parsed.AsSlice()
}

// addr16 is the octets of an IPv6 address, all zero when text is none.
func addr16(text string) []byte {
	parsed, err := netip.ParseAddr(text)
	if err != nil || !parsed.Is6() {
		return make([]byte, net.IPv6len)
	}

	return parsed.AsSlice()
}
