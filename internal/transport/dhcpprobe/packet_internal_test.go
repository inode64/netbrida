package dhcpprobe

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"testing"
)

const (
	testXID    = 0x1234abcd
	testServer = "192.0.2.1"
	testRelay  = "198.51.100.1"
	messageAck = 5
)

// offerPacket is the IPv4 packet of a reply from source with the options given, as a server sends it.
func offerPacket(xid uint32, source, offered string, options ...byte) []byte {
	message := make([]byte, bootpLength, leastBOOTP)
	message[0], message[1], message[2] = opReply, hardwareEthernet, macLength
	binary.BigEndian.PutUint32(message[offsetXID:], xid)
	copy(message[offsetYiaddr:], netip.MustParseAddr(offered).AsSlice())

	message = binary.BigEndian.AppendUint32(message, magicCookie)
	message = append(append(message, options...), optionEnd)

	packet := make([]byte, ipv4Header, discoverLength)
	packet[0] = ipv4Version<<versionShift | ipv4Words
	packet[offsetProto] = protocolUDP
	copy(packet[offsetFrom:], netip.MustParseAddr(source).AsSlice())
	copy(packet[offsetTo:], net.IPv4bcast.To4())

	packet = binary.BigEndian.AppendUint16(packet, serverPort)
	packet = binary.BigEndian.AppendUint16(packet, clientPort)
	packet = binary.BigEndian.AppendUint32(packet, 0)

	return append(packet, message...)
}

func addrs(texts ...string) []netip.Addr {
	list := make([]netip.Addr, 0, len(texts))
	for _, text := range texts {
		list = append(list, netip.MustParseAddr(text))
	}

	return list
}

func TestDiscoverIsAClientWithoutAddressAskingForAnOffer(t *testing.T) {
	t.Parallel()

	mac := net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01}
	packet := discoverPacket(mac, testXID)
	message := packet[ipv4Header+udpHeader:]

	pseudo := slices.Concat(packet[offsetFrom:ipv4Header], []byte{0, protocolUDP}, packet[ipv4Header+4:ipv4Header+6])
	if len(packet) != discoverLength || checksum(packet[:ipv4Header]) != 0 ||
		checksum(slices.Concat(pseudo, packet[ipv4Header:])) != 0 {
		t.Fatalf("headers of %d bytes: % x", len(packet), packet[:ipv4Header+udpHeader])
	}

	options := parseOptions(message[bootpLength+cookieSize:])
	if message[0] != opRequest || binary.BigEndian.Uint32(message[offsetXID:]) != testXID ||
		binary.BigEndian.Uint16(message[offsetFlags:]) != flagBroadcast ||
		!slices.Equal(message[offsetChaddr:offsetChaddr+macLength], mac) ||
		!slices.Equal(options[optionMessageType], []byte{messageDiscover}) ||
		!slices.Equal(options[optionParameters], []byte{optionSubnet, optionRouter, optionDNS}) {
		t.Fatalf("message = % x", message[:offsetChaddr+macLength])
	}
}

func TestParseOfferReadsTheServerAndWhatItAnnounces(t *testing.T) {
	t.Parallel()

	// The DNS option comes in two parts, as RFC 3396 lets a long one; a relay sent it on.
	packet := offerPacket(testXID, testRelay, "192.0.2.120",
		optionMessageType, 1, messageOffer, optionPad, optionServerID, 4, 192, 0, 2, 1,
		optionRouter, 4, 192, 0, 2, 254, optionDNS, 4, 192, 0, 2, 53, optionDNS, 4, 192, 0, 2, 54)

	offer, isOffer := parseOffer(packet, testXID)
	if !isOffer || offer.Server.String() != testServer || offer.Source.String() != testRelay ||
		offer.Offered.String() != "192.0.2.120" || !slices.Equal(offer.Routers, addrs("192.0.2.254")) ||
		!slices.Equal(offer.DNS, addrs("192.0.2.53", "192.0.2.54")) {
		t.Fatalf("offer = %+v, %v", offer, isOffer)
	}

	// Without a server identifier the server is where the offer came from.
	offer, isOffer = parseOffer(offerPacket(testXID, testServer, "192.0.2.121", optionMessageType, 1,
		messageOffer, optionDNS, 6, 192, 0, 2), testXID)
	if !isOffer || offer.Server.String() != testServer || len(offer.DNS) != 0 {
		t.Fatalf("offer without identifier = %+v, %v", offer, isOffer)
	}
}

func TestParseOfferIgnoresWhatIsNoOfferToThisDiscover(t *testing.T) {
	t.Parallel()

	offer := offerPacket(testXID, testServer, "192.0.2.120", optionMessageType, 1, messageOffer)
	tcp := slices.Clone(offer)
	tcp[offsetProto] = 6
	toServer, fromClient := slices.Clone(offer), slices.Clone(offer)
	binary.BigEndian.PutUint16(toServer[ipv4Header+2:], serverPort)
	binary.BigEndian.PutUint16(fromClient[ipv4Header:], clientPort)

	for name, packet := range map[string][]byte{
		"another transaction": offerPacket(testXID+1, testServer, "192.0.2.120", optionMessageType, 1, messageOffer),
		"an acknowledgement":  offerPacket(testXID, testServer, "192.0.2.120", optionMessageType, 1, messageAck),
		"no message type":     offerPacket(testXID, testServer, "192.0.2.120"),
		"TCP":                 tcp,
		"to a server":         toServer,
		"between clients":     fromClient,
		"truncated":           offer[:ipv4Header+udpHeader+bootpLength],
		"short":               offer[:ipv4Header-1],
	} {
		if _, isOffer := parseOffer(packet, testXID); isOffer {
			t.Errorf("%s is an offer", name)
		}
	}
}

func TestParseMessageReadsClientsAndServers(t *testing.T) {
	t.Parallel()

	client := net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x66}

	message, isMessage := ParseMessage(discoverPacket(client, testXID))
	if !isMessage || message.Reply || message.Type != TypeDiscover || message.Client != client.String() {
		t.Errorf("discover = %+v, %v", message, isMessage)
	}

	message, isMessage = ParseMessage(offerPacket(testXID, testServer, "192.0.2.120", optionMessageType, 1, TypeAck))
	if !isMessage || !message.Reply || message.Type != TypeAck || message.Offer.Offered.String() != "192.0.2.120" {
		t.Errorf("acknowledgement = %+v, %v", message, isMessage)
	}

	if _, isMessage = ParseMessage(offerPacket(testXID, testServer, "192.0.2.120")); isMessage {
		t.Error("a message without a type is a DHCP message")
	}
}
