// Package dhcpprobe asks the DHCP servers of a LAN for an offer, as a client looking for an address does, and
// its IPv6 routers and DHCPv6 servers, to tell which answer there. It never requests the address offered, so no
// lease is taken.
package dhcpprobe

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
)

// Errors of a discover.
var (
	ErrUnsupported = errors.New("packet sockets are Linux only")
	errNoEthernet  = errors.New("no Ethernet MAC address")
)

// The BOOTP message a DHCP discover and its offers travel in, RFC 2131.
const (
	opRequest        = 1
	opReply          = 2
	hardwareEthernet = 1
	macLength        = 6
	// flagBroadcast asks the servers to broadcast their offers, which then reach this host whatever address
	// they offer.
	flagBroadcast = 0x8000
	magicCookie   = 0x63825363
	offsetXID     = 4
	offsetFlags   = 10
	offsetYiaddr  = 16
	offsetChaddr  = 28
	// bootpLength is the fixed part of a message, before the cookie and the options.
	bootpLength = 236
	cookieSize  = 4
	// leastBOOTP is the shortest message some servers accept, to which a discover is padded.
	leastBOOTP = 300
)

// DHCP options, RFC 2132.
const (
	optionPad         = 0
	optionSubnet      = 1
	optionRouter      = 3
	optionDNS         = 6
	optionMessageType = 53
	optionServerID    = 54
	optionParameters  = 55
	optionEnd         = 255
	messageDiscover   = 1
	messageOffer      = 2
	// optionHead is the code and the length before the value of an option.
	optionHead = 2
	// parametersAsked are the subnet mask, the routers and the DNS servers.
	parametersAsked = 3
)

// The IPv4 and UDP headers a discover goes out in, from 0.0.0.0 to the broadcast address as a client without
// an address sends it.
const (
	clientPort  = 68
	serverPort  = 67
	ipv4Version = 4
	// versionShift puts the version in the high half of the first byte, ihlMask reads the length in the low.
	versionShift = 4
	ihlMask      = 0x0f
	ipv4Header   = 20
	ipv4Words    = ipv4Header / 4
	udpHeader    = 8
	protocolUDP  = 17
	ttl          = 64
	offsetTotal  = 2
	offsetTTL    = 8
	offsetProto  = 9
	offsetSum    = 10
	offsetFrom   = 12
	offsetTo     = 16
	ipv4Length   = 4
	// discoverLength is the length of the IPv4 packet of a discover, whose options fit in leastBOOTP.
	discoverLength = ipv4Header + udpHeader + leastBOOTP
)

// Offer is an offer a DHCP server made.
type Offer struct {
	// Server is the server identifier of the offer, or the address it came from when it has none.
	Server netip.Addr
	// Source is the address the offer came from: that of a relay when the server is on another network.
	Source netip.Addr
	// Offered is the address offered.
	Offered netip.Addr
	// MAC is the Ethernet source of the offer.
	MAC     string
	Routers []netip.Addr
	DNS     []netip.Addr
}

// discoverPacket is the IPv4 packet of a discover from mac with transaction xid, asking for the subnet mask,
// the routers and the DNS servers.
func discoverPacket(mac net.HardwareAddr, xid uint32) []byte {
	message := make([]byte, bootpLength, leastBOOTP)
	message[0], message[1], message[2] = opRequest, hardwareEthernet, macLength
	binary.BigEndian.PutUint32(message[offsetXID:], xid)
	binary.BigEndian.PutUint16(message[offsetFlags:], flagBroadcast)
	copy(message[offsetChaddr:], mac)

	message = binary.BigEndian.AppendUint32(message, magicCookie)
	message = append(message, optionMessageType, 1, messageDiscover,
		optionParameters, parametersAsked, optionSubnet, optionRouter, optionDNS, optionEnd)
	message = append(message, make([]byte, leastBOOTP-len(message))...)

	packet := make([]byte, ipv4Header, discoverLength)
	packet[0] = ipv4Version<<versionShift | ipv4Words
	binary.BigEndian.PutUint16(packet[offsetTotal:], discoverLength)
	packet[offsetTTL], packet[offsetProto] = ttl, protocolUDP
	copy(packet[offsetTo:], net.IPv4bcast.To4())
	binary.BigEndian.PutUint16(packet[offsetSum:], checksum(packet))

	segment := udpSegment(clientPort, serverPort, udpHeader+leastBOOTP, message)

	// The UDP checksum covers a pseudo header of the addresses, the protocol and the length.
	pseudo := append([]byte{}, packet[offsetFrom:ipv4Header]...)
	pseudo = append(pseudo, 0, protocolUDP)
	pseudo = binary.BigEndian.AppendUint16(pseudo, udpHeader+leastBOOTP)
	binary.BigEndian.PutUint16(segment[udpHeader-2:], checksum(append(pseudo, segment...)))

	return append(packet, segment...)
}

// checksum is the Internet checksum of data, RFC 1071: the ones' complement of the ones' complement sum of
// its 16-bit words, an odd last byte padded with zero.
func checksum(data []byte) uint16 {
	const (
		word  = 2
		half  = 16
		lower = 0xffff
	)

	var sum uint32

	for index := 0; index+1 < len(data); index += word {
		sum += uint32(binary.BigEndian.Uint16(data[index:]))
	}

	if len(data)%word == 1 {
		sum += uint32(binary.BigEndian.Uint16([]byte{data[len(data)-1], 0}))
	}

	for sum>>half != 0 {
		sum = sum&lower + sum>>half
	}

	return ^uint16(sum)
}

// Message is a DHCP message that went by on the LAN: one of a server, whose Offer tells what it gives the
// client, or one of a client, which asks for an address.
type Message struct {
	// Client is the MAC address of the client the message is from or for, and Offer what a server gives it.
	Client string
	Offer  Offer
	xid    uint32
	// Type is the DHCP message type, such as TypeDiscover or TypeOffer; Reply tells a message of a server, and
	// toServer one that goes to the server port, as a relay sends a reply on to another.
	Type     byte
	Reply    bool
	toServer bool
}

// DHCP message types, RFC 2132.
const (
	TypeDiscover = 1
	TypeOffer    = 2
	TypeRequest  = 3
	TypeAck      = 5
)

// parseOffer reads an IPv4 packet as an offer to transaction xid; anything else is no offer.
func parseOffer(packet []byte, xid uint32) (Offer, bool) {
	message, isMessage := ParseMessage(packet)
	if !isMessage || !message.Reply || message.toServer || message.Type != messageOffer || message.xid != xid {
		return Offer{
			Server: netip.Addr{}, Source: netip.Addr{}, Offered: netip.Addr{}, MAC: "", Routers: nil, DNS: nil,
		}, false
	}

	return message.Offer, true
}

// ParseMessage reads an IPv4 packet as a DHCP message between the client and server ports, from a client or a
// server or a relay; the MAC address of its Offer is left for the caller, which knows the Ethernet source.
func ParseMessage(packet []byte) (Message, bool) {
	none := Message{
		Client: "", Offer: Offer{
			Server: netip.Addr{}, Source: netip.Addr{}, Offered: netip.Addr{}, MAC: "", Routers: nil, DNS: nil,
		},
		xid: 0, Type: 0, Reply: false, toServer: false,
	}

	source, toServer, message := datagram(packet)
	if len(message) < bootpLength+cookieSize || message[0] != opRequest && message[0] != opReply ||
		message[1] != hardwareEthernet || message[2] != macLength ||
		binary.BigEndian.Uint32(message[bootpLength:]) != magicCookie {
		return none, false
	}

	options := parseOptions(message[bootpLength+cookieSize:])
	if len(options[optionMessageType]) != 1 {
		return none, false
	}

	read := Message{
		Client: net.HardwareAddr(message[offsetChaddr : offsetChaddr+macLength]).String(),
		Offer: Offer{
			Server: source, Source: source, MAC: "", Routers: addresses(options[optionRouter], ipv4Length),
			Offered: netip.AddrFrom4([ipv4Length]byte(message[offsetYiaddr : offsetYiaddr+ipv4Length])),
			DNS:     addresses(options[optionDNS], ipv4Length),
		},
		xid: binary.BigEndian.Uint32(message[offsetXID:]), Type: options[optionMessageType][0],
		Reply: message[0] == opReply, toServer: toServer,
	}

	if servers := addresses(options[optionServerID], ipv4Length); len(servers) > 0 {
		read.Offer.Server = servers[0]
	}

	return read, true
}

// datagram reads an IPv4 packet as a UDP datagram of DHCP: clients and relays send to the server port, and
// servers answer to the client port. It returns where the datagram came from, whether it goes to the server
// port, and what it carries; nil for any other packet.
func datagram(packet []byte) (netip.Addr, bool, []byte) {
	if len(packet) < ipv4Header || packet[0]>>versionShift != ipv4Version || packet[offsetProto] != protocolUDP {
		return netip.Addr{}, false, nil
	}

	header := int(packet[0]&ihlMask) * ipv4Length
	if header < ipv4Header || len(packet) < header+udpHeader {
		return netip.Addr{}, false, nil
	}

	segment := packet[header:]
	sourcePort, destPort := binary.BigEndian.Uint16(segment), binary.BigEndian.Uint16(segment[2:])

	if destPort != serverPort && (sourcePort != serverPort || destPort != clientPort) {
		return netip.Addr{}, false, nil
	}

	source := netip.AddrFrom4([ipv4Length]byte(packet[offsetFrom : offsetFrom+ipv4Length]))

	return source, destPort == serverPort, segment[udpHeader:]
}

// parseOptions reads the options of a message, joining the parts of a long one, RFC 3396. A truncated option
// ends them.
func parseOptions(data []byte) map[byte][]byte {
	options := map[byte][]byte{}

	for len(data) > 0 && data[0] == optionPad || len(data) >= optionHead && data[0] != optionEnd {
		if data[0] == optionPad {
			data = data[1:]

			continue
		}

		end := optionHead + int(data[1])
		if end > len(data) {
			break
		}

		options[data[0]] = append(options[data[0]], data[optionHead:end]...)
		data = data[end:]
	}

	return options
}

// udpSegment is a UDP segment of length bytes from port from to port to that carries payload, its checksum
// left at zero for the caller to fill.
func udpSegment(from, to, length uint16, payload []byte) []byte {
	segment := binary.BigEndian.AppendUint16(nil, from)
	segment = binary.BigEndian.AppendUint16(segment, to)
	segment = binary.BigEndian.AppendUint16(segment, length)
	segment = binary.BigEndian.AppendUint16(segment, 0)

	return append(segment, payload...)
}

// addresses reads a list of addresses of size bytes each, ipv4Length or ipv6AddrLength.
func addresses(data []byte, size int) []netip.Addr {
	list := make([]netip.Addr, 0, len(data)/size)

	for index := 0; index+size <= len(data); index += size {
		addr, _ := netip.AddrFromSlice(data[index : index+size])
		list = append(list, addr)
	}

	return list
}
