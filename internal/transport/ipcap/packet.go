// Package ipcap reads the IPv4 and IPv6 control packets of a LAN off the wire, as arpcap reads ARP: the neighbor
// discovery of IPv6 and the ICMP and ICMPv6 redirects. Parse checks them strictly, and on Linux the listeners
// take them from packet sockets that never send, whose filters leave the rest of the traffic in the kernel.
package ipcap

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
)

// Kinds of the packets Parse reads.
const (
	// RouterSolicitation and RouterAdvertisement claim the source address for the link-layer address they carry.
	RouterSolicitation = iota + 1
	RouterAdvertisement
	// NeighborSolicitation asks for Target, and claims the source address unless it is unspecified, which
	// probes for Target before taking it (duplicate address detection).
	NeighborSolicitation
	// NeighborAdvertisement claims Target.
	NeighborAdvertisement
	// Redirect sends the traffic for Target through Gateway, over IPv4 or IPv6.
	Redirect
	// DHCP is a UDP datagram to the DHCP server port, or from it to the client port, which dhcpprobe reads.
	DHCP
)

var (
	// ErrNotIP is a frame that carries no IPv4 or IPv6 packet.
	ErrNotIP = errors.New("not an IPv4 or IPv6 frame")
	// ErrNotControl is an IPv4 or IPv6 packet that is no neighbor discovery message or redirect, or one a host
	// would not take.
	ErrNotControl = errors.New("not a neighbor discovery message or a redirect")
)

const (
	etherIPv4   = 0x0800
	etherIPv6   = 0x86dd
	etherVLAN   = 0x8100
	etherHeader = 14
	vlanTag     = 4
	macLength   = 6
	macOffset   = 6
	typeOffset  = 12
)

// The IPv4 header and the ICMP redirect, RFC 792.
const (
	ipv4Version    = 4
	ipv4Header     = 20
	ipv4Length     = 4
	versionShift   = 4
	ihlMask        = 0x0f
	offsetTotal    = 2
	offsetFragment = 6
	fragmentMask   = 0x1fff
	offsetProtocol = 9
	offsetSource4  = 12
	offsetDest4    = 16
	protocolICMP   = 1
	protocolUDP    = 17
	udpHeader      = 8
	offsetUDPDest  = 2
	dhcpServer     = 67
	dhcpClient     = 68
	dhcpv6Client   = 546
	icmpRedirect   = 5
	// redirectCodes are those of a network, a host, and either for a type of service.
	redirectCodes = 4
	offsetGateway = 4
	icmpHeader    = 8
)

// The IPv6 header and the neighbor discovery messages, RFC 4861. Hosts take them only with the hop limit 255,
// which no router forwards, and off the link no sender can set.
const (
	ipv6Version    = 6
	ipv6Header     = 40
	ipv6Length     = 16
	offsetPayload  = 4
	offsetNext     = 6
	offsetHops     = 7
	offsetSource6  = 8
	protocolICMPv6 = 58
	neighborHops   = 255
	typeSolicitRS  = 133
	typeAdvertRA   = 134
	typeSolicitNS  = 135
	typeAdvertNA   = 136
	typeRedirect6  = 137
	// The fixed part of each message, before its options.
	routerSolicitHead = 8
	routerAdvertHead  = 16
	neighborHead      = 24
	redirectHead      = 40
	offsetTarget      = 8
	offsetDestination = 24
	optionSourceLink  = 1
	optionTargetLink  = 2
	optionUnit        = 8
)

// Packet is a neighbor discovery message or a redirect.
type Packet struct {
	// Source is the IP address the packet came from.
	Source netip.Addr
	// Target is the address a neighbor solicitation asks for or an advertisement claims, or the destination a
	// redirect sends elsewhere; Gateway is the first hop a redirect sends it through.
	Target, Gateway netip.Addr
	// EtherSource is the MAC address of the frame, and LinkAddress that of the link-layer address option of a
	// neighbor discovery message, empty without one. MAC addresses are written in lower case with colons.
	EtherSource, LinkAddress string
	Kind                     int
}

// Parse reads an Ethernet II frame with at most one 802.1Q tag that carries a neighbor discovery message, an
// ICMP or ICMPv6 redirect or a DHCP message.
func Parse(frame []byte) (Packet, error) {
	packet := Packet{
		Source: netip.Addr{}, Target: netip.Addr{}, Gateway: netip.Addr{}, EtherSource: "", LinkAddress: "", Kind: 0,
	}

	if len(frame) < etherHeader {
		return packet, fmt.Errorf("%w: %d bytes", ErrNotIP, len(frame))
	}

	kind, data := split(frame)

	packet.EtherSource = net.HardwareAddr(frame[macOffset : macOffset+macLength]).String()

	var known bool

	switch kind {
	case etherIPv4:
		known = packet.read4(data)
	case etherIPv6:
		known = packet.read6(data)
	default:
		return packet, fmt.Errorf("%w: ethertype %#04x", ErrNotIP, kind)
	}

	if !known {
		return packet, ErrNotControl
	}

	return packet, nil
}

// IPPacket is the IPv4 or IPv6 packet an Ethernet frame carries, after its 802.1Q tag; empty for a frame too
// short to carry one.
func IPPacket(frame []byte) []byte {
	_, data := split(frame)

	return data
}

// split reads the EtherType of a frame and what it carries, after one 802.1Q tag; empty for a frame too short.
func split(frame []byte) (uint16, []byte) {
	if len(frame) < etherHeader {
		return 0, []byte{}
	}

	kind := binary.BigEndian.Uint16(frame[typeOffset:])
	if kind == etherVLAN && len(frame) >= etherHeader+vlanTag {
		return binary.BigEndian.Uint16(frame[etherHeader+2:]), frame[etherHeader+vlanTag:]
	}

	return kind, frame[etherHeader:]
}

// read4 reads an IPv4 packet that carries an ICMP redirect or a DHCP message.
func (p *Packet) read4(data []byte) bool {
	if len(data) < ipv4Header || data[0]>>versionShift != ipv4Version ||
		binary.BigEndian.Uint16(data[offsetFragment:])&fragmentMask != 0 {
		return false
	}

	header := int(data[0]&ihlMask) * ipv4Length
	total := int(binary.BigEndian.Uint16(data[offsetTotal:]))

	if header < ipv4Header || total > len(data) || total < header {
		return false
	}

	p.Source = netip.AddrFrom4([ipv4Length]byte(data[offsetSource4:]))

	switch data[offsetProtocol] {
	case protocolUDP:
		return p.readDHCP(data[header:total])
	case protocolICMP:
		return p.readRedirect(data[header:total])
	default:
		return false
	}
}

// readDHCP reads a UDP datagram as one of DHCP: clients and relays send to the server port, and servers answer
// to the client port.
func (p *Packet) readDHCP(udp []byte) bool {
	if len(udp) < udpHeader {
		return false
	}

	sourcePort, destPort := binary.BigEndian.Uint16(udp), binary.BigEndian.Uint16(udp[offsetUDPDest:])
	p.Kind = DHCP

	return destPort == dhcpServer || sourcePort == dhcpServer && destPort == dhcpClient
}

// readRedirect reads an ICMP message as a redirect, which quotes the IPv4 header of the packet it redirects,
// whose destination it reads.
func (p *Packet) readRedirect(icmp []byte) bool {
	if len(icmp) < icmpHeader+ipv4Header {
		return false
	}

	quoted := icmp[icmpHeader:]

	if icmp[0] != icmpRedirect || icmp[1] >= redirectCodes || quoted[0]>>versionShift != ipv4Version {
		return false
	}

	p.Kind = Redirect
	p.Gateway = netip.AddrFrom4([ipv4Length]byte(icmp[offsetGateway:]))
	p.Target = netip.AddrFrom4([ipv4Length]byte(quoted[offsetDest4:]))

	return true
}

// read6 reads an IPv6 packet that carries a neighbor discovery message or a redirect, without extension headers.
func (p *Packet) read6(data []byte) bool {
	if len(data) < ipv6Header || data[0]>>versionShift != ipv6Version || data[offsetNext] != protocolICMPv6 ||
		data[offsetHops] != neighborHops {
		return false
	}

	end := ipv6Header + int(binary.BigEndian.Uint16(data[offsetPayload:]))
	if end > len(data) || end < ipv6Header+routerSolicitHead || data[ipv6Header+1] != 0 {
		return false
	}

	p.Source = netip.AddrFrom16([ipv6Length]byte(data[offsetSource6:]))
	icmp := data[ipv6Header:end]

	head, option := message(icmp[0])
	if head == 0 || len(icmp) < head {
		return false
	}

	switch icmp[0] {
	case typeSolicitNS, typeAdvertNA:
		p.Target = netip.AddrFrom16([ipv6Length]byte(icmp[offsetTarget:]))
	case typeRedirect6:
		p.Gateway = netip.AddrFrom16([ipv6Length]byte(icmp[offsetTarget:]))
		p.Target = netip.AddrFrom16([ipv6Length]byte(icmp[offsetDestination:]))
	}

	p.Kind = map[byte]int{
		typeSolicitRS: RouterSolicitation, typeAdvertRA: RouterAdvertisement, typeSolicitNS: NeighborSolicitation,
		typeAdvertNA: NeighborAdvertisement, typeRedirect6: Redirect,
	}[icmp[0]]
	p.LinkAddress = linkAddress(icmp[head:], option)

	return true
}

// message is the length of the fixed part of an ICMPv6 message Parse reads and the link-layer address option it
// carries; 0 for any other.
func message(kind byte) (int, byte) {
	switch kind {
	case typeSolicitRS:
		return routerSolicitHead, optionSourceLink
	case typeAdvertRA:
		return routerAdvertHead, optionSourceLink
	case typeSolicitNS:
		return neighborHead, optionSourceLink
	case typeAdvertNA:
		return neighborHead, optionTargetLink
	case typeRedirect6:
		return redirectHead, optionTargetLink
	default:
		return 0, 0
	}
}

// linkAddress reads the MAC address of the link-layer address option of kind among options; empty without one,
// or when an option is malformed.
func linkAddress(options []byte, kind byte) string {
	for len(options) >= optionUnit {
		size := int(options[1]) * optionUnit
		if size == 0 || size > len(options) {
			return ""
		}

		if options[0] == kind && size == optionUnit {
			return net.HardwareAddr(options[2 : 2+macLength]).String()
		}

		options = options[size:]
	}

	return ""
}
