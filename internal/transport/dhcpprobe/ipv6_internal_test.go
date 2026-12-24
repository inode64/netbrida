package dhcpprobe

import (
	"encoding/binary"
	"maps"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"
)

const (
	testLinkLocal = "fe80::200:5eff:fe00:5301"
	testRouter6   = "fe80::1"
	testPrefix6   = "2001:db8:1::/64"
	testDNS6      = "2001:db8::53"
	testOffered6  = "2001:db8::100"
	testRouterMAC = "00:00:5e:00:53:02"
	// The parts of the test messages: the lifetimes they give, the subnet of their prefixes and the hop limit
	// routers put in their advertisements.
	routerLifetime  = 1800
	validLifetime   = 86400
	dnsLifetime     = 600
	subnetBits      = 64
	curHopLimit     = 64
	messageReply    = 7
	optionServerID6 = 2
)

func testMAC() net.HardwareAddr { return net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01} }

func testXID6() [xidLength]byte { return [xidLength]byte{0x12, 0x34, 0x56} }

func length16(data []byte) uint16 {
	return uint16(len(data)) //nolint:gosec // Test packets are far shorter than 64 KiB.
}

// verifies6 tells whether the checksum of the payload of an IPv6 packet, at the offset given, holds.
func verifies6(packet []byte) bool {
	pseudo := slices.Concat(packet[offsetSource:ipv6Header], []byte{0, 0}, packet[offsetPayload:offsetNext],
		[]byte{0, 0, 0, packet[offsetNext]})

	return checksum(slices.Concat(pseudo, packet[ipv6Header:])) == 0
}

func TestRouterSolicitationAsksFromTheLinkLocalAddress(t *testing.T) {
	t.Parallel()

	source := netip.MustParseAddr(testLinkLocal)

	solicitation := routerSolicitation(source, testMAC())
	message := solicitation[ipv6Header:]

	if len(solicitation) != ipv6Header+solicitationLength || !verifies6(solicitation) ||
		solicitation[offsetHops] != neighborHops || message[0] != typeSolicitation ||
		netip.AddrFrom16([ipv6AddrLength]byte(solicitation[offsetDest:ipv6Header])) != allRouters() ||
		!slices.Equal(message[solicitationLength-macLength:], testMAC()) {
		t.Errorf("router solicitation = % x", solicitation)
	}
}

func TestDHCPv6SolicitIsAClientAskingForDNS(t *testing.T) {
	t.Parallel()

	source := netip.MustParseAddr(testLinkLocal)
	solicit := dhcpv6Solicit(source, testMAC(), testXID6())
	segment := solicit[ipv6Header:]
	request := segment[udpHeader:]

	if len(solicit) != ipv6Header+solicitUDPLength || !verifies6(solicit) ||
		binary.BigEndian.Uint16(segment) != dhcpv6Client || binary.BigEndian.Uint16(segment[2:]) != dhcpv6Server ||
		request[0] != messageSolicit || [xidLength]byte(request[1:1+xidLength]) != testXID6() {
		t.Fatalf("DHCPv6 solicit = % x", solicit)
	}

	found := maps.Collect(options6(request[1+xidLength:]))

	if !slices.Equal(found[optionClientID][optionHead6:], testMAC()) || len(found[optionIANA]) != ianaLength ||
		!slices.Equal(found[optionORO], []byte{0, optionDNS6, 0, optionDomains6}) || len(found) != 4 {
		t.Errorf("DHCPv6 options = %x", found)
	}

	if got := multicastMAC(allDHCPv6()).String(); got != "33:33:00:01:00:02" {
		t.Errorf("MAC of ff02::1:2 = %s", got)
	}
}

// advertisement is the IPv6 packet of a router advertisement from source with hop limit hops.
func advertisement(source string, hops, flags byte, options ...[]byte) []byte {
	message := []byte{typeAdvertisement, 0, 0, 0, curHopLimit, flags}
	message = binary.BigEndian.AppendUint16(message, routerLifetime)
	message = append(message, make([]byte, advertisementHead-len(message))...)
	message = slices.Concat(append([][]byte{message}, options...)...)

	return ipv6Packet(netip.MustParseAddr(source), netip.MustParseAddr("ff02::1"), protocolICMPv6, hops,
		length16(message), message, offsetSum6)
}

func prefixOption(prefix string, flags byte) []byte {
	option := []byte{optionPrefix, prefixOptionLength / optionUnit, subnetBits, flags}
	option = binary.BigEndian.AppendUint32(option, validLifetime)
	option = binary.BigEndian.AppendUint32(option, validLifetime)
	option = binary.BigEndian.AppendUint32(option, 0)
	addr := netip.MustParsePrefix(prefix).Addr().As16()

	return append(option, addr[:]...)
}

func dnsOption(lifetime uint32, addr string) []byte {
	option := []byte{optionRDNSS, (offsetRDNSS + ipv6AddrLength) / optionUnit, 0, 0}
	option = binary.BigEndian.AppendUint32(option, lifetime)
	server := netip.MustParseAddr(addr).As16()

	return append(option, server[:]...)
}

func TestAdvertisementsTellTheRouterItsPrefixesAndDNS(t *testing.T) {
	t.Parallel()

	packet := advertisement(testRouter6, neighborHops, flagOther, prefixOption(testPrefix6, flagAutonomous),
		prefixOption("2001:db8:2::/64", 0), dnsOption(dnsLifetime, testDNS6), dnsOption(0, "2001:db8::54"))

	router, isRouter := ParseRouter(packet)
	if !isRouter || router.Source.String() != testRouter6 || router.Lifetime != routerLifetime*time.Second ||
		!slices.Equal(router.Prefixes, []netip.Prefix{netip.MustParsePrefix(testPrefix6)}) ||
		!slices.Equal(router.DNS, addrs(testDNS6)) || router.Managed || !router.Other {
		t.Fatalf("advertisement = %+v, %t", router, isRouter)
	}

	// Hosts take no advertisement that crossed a router or does not come from a link-local address.
	for name, ignored := range map[string][]byte{
		"routed":         advertisement(testRouter6, curHopLimit, 0),
		"global source":  advertisement("2001:db8::1", neighborHops, 0),
		"a solicitation": routerSolicitation(netip.MustParseAddr(testLinkLocal), testMAC()),
		"truncated":      packet[:ipv6Header+advertisementHead-1],
		"an IPv4 offer":  offerPacket(testXID, testServer, "192.0.2.100"),
	} {
		if found, isAdvertisement := ParseRouter(ignored); isAdvertisement {
			t.Errorf("%s = %+v", name, found)
		}
	}

	// An option of length 0 ends the options.
	zero := advertisement(testRouter6, neighborHops, 0, []byte{optionPrefix, 0, 0, 0, 0, 0, 0, 0},
		prefixOption(testPrefix6, flagAutonomous))
	if found, isAdvertisement := ParseRouter(zero); !isAdvertisement || found.Prefixes != nil {
		t.Errorf("zero-length option = %+v, %t", found, isAdvertisement)
	}
}

// The same router heard twice is listed once; another MAC address claiming its address is another.
func TestHeardKeepsEachRouterOnce(t *testing.T) {
	t.Parallel()

	packet := advertisement(testRouter6, neighborHops, flagOther, prefixOption(testPrefix6, flagAutonomous))
	heard := &Heard{Routers: nil, Servers: nil}
	routerMAC, err := net.ParseMAC(testRouterMAC)
	otherMAC, otherErr := net.ParseMAC("00:00:5e:00:53:66")

	if err != nil || otherErr != nil {
		t.Fatal(err, otherErr)
	}

	heard.add(packet, routerMAC, testXID6())
	heard.add(packet, routerMAC, testXID6())
	heard.add(packet, otherMAC, testXID6())

	if len(heard.Routers) != 2 || heard.Routers[0].MAC != testRouterMAC || heard.Servers != nil {
		t.Errorf("heard = %+v", heard)
	}
}

// advertise is the IPv6 packet of a DHCPv6 message of kind to transaction xid, from source port to port.
func advertise(from, port uint16, kind byte, xid [xidLength]byte, options ...[]byte) []byte {
	message := append([]byte{kind}, xid[:]...)
	message = slices.Concat(append([][]byte{message}, options...)...)

	segment := binary.BigEndian.AppendUint16(nil, from)
	segment = binary.BigEndian.AppendUint16(segment, port)
	segment = append(segment, 0, 0, 0, 0)
	segment = append(segment, message...)

	return ipv6Packet(netip.MustParseAddr(testRouter6), netip.MustParseAddr(testLinkLocal), protocolUDP, 1,
		length16(segment), segment, offsetUDPChecksum)
}

func option(code uint16, values ...[]byte) []byte {
	value := slices.Concat(values...)

	return append(option6(nil, code, length16(value)), value...)
}

func address16(text string) []byte {
	addr := netip.MustParseAddr(text).As16()

	return addr[:]
}

func TestAdvertiseTellsTheAddressAndDNSOffered(t *testing.T) {
	t.Parallel()

	association := option(optionIANA, []byte{0, 0, 0, 1}, make([]byte, ianaLength-iaidLength),
		option(optionIAAddr, address16(testOffered6), make([]byte, ianaLength-iaidLength)))
	options := [][]byte{
		option(optionServerID6, []byte{0, duidLL, 0, hardwareEthernet, 0, 0, 0x5e, 0, 0x53, 2}), association,
		option(optionDNS6, address16(testDNS6)),
	}

	server, isServer := parseAdvertise(advertise(dhcpv6Server, dhcpv6Client, messageAdvertise, testXID6(),
		options...), testXID6())
	if !isServer || server.Source.String() != testRouter6 || !slices.Equal(server.Offered, addrs(testOffered6)) ||
		!slices.Equal(server.DNS, addrs(testDNS6)) {
		t.Fatalf("advertise = %+v, %t", server, isServer)
	}

	for name, ignored := range map[string][]byte{
		"another transaction": advertise(dhcpv6Server, dhcpv6Client, messageAdvertise, [xidLength]byte{1}),
		"a reply":             advertise(dhcpv6Server, dhcpv6Client, messageReply, testXID6()),
		"to the server port":  advertise(dhcpv6Client, dhcpv6Server, messageAdvertise, testXID6()),
		"a solicit":           dhcpv6Solicit(netip.MustParseAddr(testLinkLocal), testMAC(), testXID6()),
	} {
		if found, isAdvertise := parseAdvertise(ignored, testXID6()); isAdvertise {
			t.Errorf("%s = %+v", name, found)
		}
	}

	// A truncated option ends the options.
	cut := advertise(dhcpv6Server, dhcpv6Client, messageAdvertise, testXID6(), option(optionDNS6,
		address16(testDNS6)), []byte{0, optionDNS6, 0, ipv6AddrLength, 0x20})
	if server, isServer = parseAdvertise(cut, testXID6()); !isServer || len(server.DNS) != 1 {
		t.Errorf("truncated = %+v, %t", server, isServer)
	}
}

// RFC 8200, section 8.1: receivers drop a UDP datagram whose checksum is 0, which one transaction in 65536 gets.
func TestSolicitNeverGoesOutWithoutAChecksum(t *testing.T) {
	t.Parallel()

	source := netip.MustParseAddr("fe80::200:5eff:fe00:5301")
	client := net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01}

	for number := range uint32(1 << 16) {
		packet := dhcpv6Solicit(source, client, [xidLength]byte{0, byte(number >> 8), byte(number)})
		if binary.BigEndian.Uint16(packet[ipv6Header+offsetUDPChecksum:]) == 0 {
			t.Fatalf("transaction %#x goes out with checksum 0", number)
		}
	}
}
