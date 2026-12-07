package dhcpprobe

import (
	"bytes"
	"encoding/binary"
	"errors"
	"iter"
	"net"
	"net/netip"
	"slices"
	"time"
)

// ErrNoIPv6 is an interface without an IPv6 link-local address, which IPv6 routers and DHCPv6 servers are
// asked from.
var ErrNoIPv6 = errors.New("no IPv6 link-local address")

// The IPv6 header the solicitations go out in, RFC 8200, and the pseudo header of their checksums.
const (
	ipv6Version     = 6
	ipv6Header      = 40
	ipv6AddrLength  = 16
	offsetPayload   = 4
	offsetNext      = 6
	offsetHops      = 7
	offsetSource    = 8
	offsetDest      = 24
	protocolICMPv6  = 58
	pseudoNextAfter = 3
)

// Router discovery, RFC 4861, with the DNS servers of RFC 8106. Hosts take an advertisement only with the hop
// limit 255 and from a link-local address.
const (
	typeSolicitation  = 133
	typeAdvertisement = 134
	neighborHops      = 255
	// solicitationLength is a solicitation with the option of its link-layer address.
	solicitationLength  = 16
	offsetSum6          = 2
	offsetFlags6        = 5
	offsetLifetime      = 6
	advertisementHead   = 16
	flagManaged         = 0x80
	flagOther           = 0x40
	optionSourceLink    = 1
	optionPrefix        = 3
	optionRDNSS         = 25
	optionUnit          = 8
	prefixOptionLength  = 32
	offsetPrefixBits    = 2
	offsetPrefixFlags   = 3
	offsetValid         = 4
	offsetPrefix        = 16
	flagAutonomous      = 0x40
	offsetRDNSSLifetime = 4
	offsetRDNSS         = 8
)

// DHCPv6, RFC 8415: a solicit from the client port to the servers, with an identifier of the MAC address of
// this host (DUID-LL), the elapsed time, an IA_NA without addresses and the options wanted.
const (
	dhcpv6Client      = 546
	dhcpv6Server      = 547
	dhcpv6Hops        = 1
	messageSolicit    = 1
	messageAdvertise  = 2
	xidLength         = 3
	optionHead6       = 4
	optionClientID    = 1
	optionIANA        = 3
	optionIAAddr      = 5
	optionORO         = 6
	optionElapsed     = 8
	optionDNS6        = 23
	optionDomains6    = 24
	duidLL            = 3
	clientIDLength    = 10
	elapsedLength     = 2
	ianaLength        = 12
	iaidLength        = 4
	oroLength         = 4
	offsetIAOptions   = 12
	solicitLength     = 1 + xidLength + optionHead6*4 + clientIDLength + elapsedLength + ianaLength + oroLength
	solicitUDPLength  = udpHeader + solicitLength
	offsetUDPChecksum = 6
)

// Heard is what answered on an interface: the routers that advertised and the DHCPv6 servers that answered
// the solicit.
type Heard struct {
	Routers []Router
	Servers []Advertise
}

// Router is a router that advertised itself.
type Router struct {
	// Source is the link-local address the advertisement came from, and MAC its Ethernet source.
	Source netip.Addr
	MAC    string
	// Prefixes are those hosts take addresses from on their own (SLAAC), and DNS the servers it announces.
	Prefixes []netip.Prefix
	DNS      []netip.Addr
	// Lifetime is how long hosts may route through it; 0 is not as their default router.
	Lifetime time.Duration
	// Managed tells hosts to take addresses from DHCPv6, and Other the rest of their configuration.
	Managed, Other bool
}

// Advertise is the answer of a DHCPv6 server to a solicit.
type Advertise struct {
	// Source is the address it came from, that of a relay when the server is on another network, and MAC its
	// Ethernet source.
	Source netip.Addr
	MAC    string
	// Offered are the addresses offered, and DNS the servers announced.
	Offered []netip.Addr
	DNS     []netip.Addr
}

// allRouters and allDHCPv6 are the multicast groups of the routers and of the DHCPv6 servers and relays.
func allRouters() netip.Addr { return netip.MustParseAddr("ff02::2") }
func allDHCPv6() netip.Addr  { return netip.MustParseAddr("ff02::1:2") }

// multicastMAC is the Ethernet address of an IPv6 multicast group, RFC 2464.
func multicastMAC(group netip.Addr) net.HardwareAddr {
	bytes16 := group.As16()

	return net.HardwareAddr{0x33, 0x33, bytes16[12], bytes16[13], bytes16[14], bytes16[15]}
}

// ipv6Packet puts payload, of length bytes, in an IPv6 packet, and writes its checksum at offsetSum.
func ipv6Packet(from, to netip.Addr, next, hops byte, length uint16, payload []byte, offsetSum int) []byte {
	source, dest := from.As16(), to.As16()

	pseudo := slices.Concat(source[:], dest[:])
	pseudo = binary.BigEndian.AppendUint32(pseudo, uint32(length))
	pseudo = append(pseudo, make([]byte, pseudoNextAfter)...)
	pseudo = append(pseudo, next)
	binary.BigEndian.PutUint16(payload[offsetSum:], checksum(append(pseudo, payload...)))

	packet := make([]byte, ipv6Header, ipv6Header+int(length))
	packet[0] = ipv6Version << versionShift
	binary.BigEndian.PutUint16(packet[offsetPayload:], length)
	packet[offsetNext], packet[offsetHops] = next, hops
	copy(packet[offsetSource:], source[:])
	copy(packet[offsetDest:], dest[:])

	return append(packet, payload...)
}

// routerSolicitation asks the routers from source, with the MAC address mac to answer to.
func routerSolicitation(source netip.Addr, mac net.HardwareAddr) []byte {
	message := make([]byte, 0, solicitationLength)
	message = append(message, typeSolicitation, 0, 0, 0, 0, 0, 0, 0, optionSourceLink, 1)
	message = append(message, mac...)

	return ipv6Packet(source, allRouters(), protocolICMPv6, neighborHops, solicitationLength, message, offsetSum6)
}

// dhcpv6Solicit asks the DHCPv6 servers from source, as the client of MAC address mac, with transaction xid.
func dhcpv6Solicit(source netip.Addr, mac net.HardwareAddr, xid [xidLength]byte) []byte {
	message := append([]byte{messageSolicit}, xid[:]...)
	message = option6(message, optionClientID, clientIDLength)
	message = binary.BigEndian.AppendUint16(message, duidLL)
	message = binary.BigEndian.AppendUint16(message, hardwareEthernet)
	message = append(message, mac...)
	message = option6(message, optionElapsed, elapsedLength)
	message = append(message, make([]byte, elapsedLength)...)
	// The first identity association of this client; T1 and T2 are left to the server.
	message = option6(message, optionIANA, ianaLength)
	message = binary.BigEndian.AppendUint32(message, 1)
	message = append(message, make([]byte, ianaLength-iaidLength)...)
	message = option6(message, optionORO, oroLength)
	message = binary.BigEndian.AppendUint16(message, optionDNS6)
	message = binary.BigEndian.AppendUint16(message, optionDomains6)

	segment := binary.BigEndian.AppendUint16(nil, dhcpv6Client)
	segment = binary.BigEndian.AppendUint16(segment, dhcpv6Server)
	segment = binary.BigEndian.AppendUint16(segment, solicitUDPLength)
	segment = binary.BigEndian.AppendUint16(segment, 0)
	segment = append(segment, message...)

	return ipv6Packet(source, allDHCPv6(), protocolUDP, dhcpv6Hops, solicitUDPLength, segment, offsetUDPChecksum)
}

// option6 starts a DHCPv6 option of code and length.
func option6(message []byte, code, length uint16) []byte {
	message = binary.BigEndian.AppendUint16(message, code)

	return binary.BigEndian.AppendUint16(message, length)
}

// add keeps packet when it is an advertisement of a router or an answer to transaction xid, once per address
// and MAC address.
func (h *Heard) add(packet []byte, mac string, xid [xidLength]byte) {
	router, isRouter := parseAdvertisement(packet)
	if isRouter && !slices.ContainsFunc(h.Routers, func(known Router) bool {
		return known.Source == router.Source && known.MAC == mac
	}) {
		router.MAC = mac
		h.Routers = append(h.Routers, router)
	}

	server, isServer := parseAdvertise(packet, xid)
	if isServer && !slices.ContainsFunc(h.Servers, func(known Advertise) bool {
		return known.Source == server.Source && known.MAC == mac
	}) {
		server.MAC = mac
		h.Servers = append(h.Servers, server)
	}
}

// payload6 is what an IPv6 packet carries for protocol next, read only without extension headers.
func payload6(packet []byte, next byte) (netip.Addr, []byte, bool) {
	if len(packet) < ipv6Header || packet[0]>>versionShift != ipv6Version || packet[offsetNext] != next {
		return netip.Addr{}, nil, false
	}

	end := ipv6Header + int(binary.BigEndian.Uint16(packet[offsetPayload:]))
	if end > len(packet) {
		return netip.Addr{}, nil, false
	}

	return netip.AddrFrom16([ipv6AddrLength]byte(packet[offsetSource:offsetDest])), packet[ipv6Header:end], true
}

// parseAdvertisement reads an IPv6 packet as a router advertisement hosts would take.
func parseAdvertisement(packet []byte) (Router, bool) {
	none := Router{
		Source: netip.Addr{}, MAC: "", Prefixes: nil, DNS: nil, Lifetime: 0, Managed: false, Other: false,
	}

	source, message, isICMP := payload6(packet, protocolICMPv6)
	if !isICMP || packet[offsetHops] != neighborHops || !source.IsLinkLocalUnicast() ||
		len(message) < advertisementHead || message[0] != typeAdvertisement {
		return none, false
	}

	router := none
	router.Source = source
	router.Lifetime = time.Duration(binary.BigEndian.Uint16(message[offsetLifetime:])) * time.Second
	router.Managed = message[offsetFlags6]&flagManaged != 0
	router.Other = message[offsetFlags6]&flagOther != 0

	for options := message[advertisementHead:]; len(options) >= optionUnit; {
		size := int(options[1]) * optionUnit
		if size == 0 || size > len(options) {
			break
		}

		router.read(options[0], options[:size])
		options = options[size:]
	}

	return router, true
}

// read takes what an option of an advertisement tells hosts: a prefix they take addresses from and DNS
// servers, unless their lifetime is over.
func (r *Router) read(kind byte, option []byte) {
	switch {
	case kind == optionPrefix && len(option) == prefixOptionLength:
		bits := int(option[offsetPrefixBits])
		prefix := netip.PrefixFrom(netip.AddrFrom16([ipv6AddrLength]byte(option[offsetPrefix:])), bits)

		if option[offsetPrefixFlags]&flagAutonomous != 0 && binary.BigEndian.Uint32(option[offsetValid:]) != 0 &&
			prefix.IsValid() {
			r.Prefixes = append(r.Prefixes, prefix.Masked())
		}
	case kind == optionRDNSS && binary.BigEndian.Uint32(option[offsetRDNSSLifetime:]) != 0:
		r.DNS = append(r.DNS, addresses6(option[offsetRDNSS:])...)
	}
}

// parseAdvertise reads an IPv6 packet as the answer of a DHCPv6 server to transaction xid.
func parseAdvertise(packet []byte, xid [xidLength]byte) (Advertise, bool) {
	none := Advertise{Source: netip.Addr{}, MAC: "", Offered: nil, DNS: nil}

	source, segment, isUDP := payload6(packet, protocolUDP)
	if !isUDP || len(segment) < udpHeader+1+xidLength || binary.BigEndian.Uint16(segment) != dhcpv6Server ||
		binary.BigEndian.Uint16(segment[2:]) != dhcpv6Client {
		return none, false
	}

	message := segment[udpHeader:]
	if message[0] != messageAdvertise || !bytes.Equal(message[1:1+xidLength], xid[:]) {
		return none, false
	}

	server := none
	server.Source = source

	for code, value := range options6(message[1+xidLength:]) {
		switch code {
		case optionIANA:
			server.Offered = append(server.Offered, offered(value)...)
		case optionDNS6:
			server.DNS = append(server.DNS, addresses6(value)...)
		}
	}

	return server, true
}

// offered are the addresses of an identity association.
func offered(association []byte) []netip.Addr {
	if len(association) < offsetIAOptions {
		return nil
	}

	var list []netip.Addr

	for code, value := range options6(association[offsetIAOptions:]) {
		if code == optionIAAddr && len(value) >= ipv6AddrLength {
			list = append(list, addresses6(value[:ipv6AddrLength])...)
		}
	}

	return list
}

// options6 yields the code and value of each DHCPv6 option of data, until one is truncated.
func options6(data []byte) iter.Seq2[uint16, []byte] {
	return func(yield func(uint16, []byte) bool) {
		for len(data) >= optionHead6 {
			end := optionHead6 + int(binary.BigEndian.Uint16(data[2:]))
			if end > len(data) || !yield(binary.BigEndian.Uint16(data), data[optionHead6:end]) {
				return
			}

			data = data[end:]
		}
	}
}

// addresses6 reads a list of IPv6 addresses.
func addresses6(data []byte) []netip.Addr {
	list := make([]netip.Addr, 0, len(data)/ipv6AddrLength)

	for index := 0; index+ipv6AddrLength <= len(data); index += ipv6AddrLength {
		list = append(list, netip.AddrFrom16([ipv6AddrLength]byte(data[index:index+ipv6AddrLength])))
	}

	return list
}
