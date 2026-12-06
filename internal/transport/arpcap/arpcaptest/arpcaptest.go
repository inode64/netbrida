// Package arpcaptest builds the ARP frames a host on the LAN sends, for tests.
package arpcaptest

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
)

const (
	etherARP    = 0x0806
	etherIPv4   = 0x0800
	etherVLAN   = 0x8100
	hardwareARP = 1
	macLength   = 6
	ipv4Length  = 4
	opRequest   = 1
	opReply     = 2
	// shortest is the length of an Ethernet frame without its checksum, to which short frames are padded.
	shortest = 60
)

// Request is a broadcast asking who has targetIP, from senderMAC holding senderIP; a probe has sender
// 0.0.0.0 and a gratuitous request targetIP equal to senderIP.
func Request(senderMAC, senderIP, targetIP string) []byte {
	return build(opRequest, "ff:ff:ff:ff:ff:ff", senderMAC, senderIP, "00:00:00:00:00:00", targetIP)
}

// Reply tells targetMAC that senderMAC holds senderIP.
func Reply(senderMAC, senderIP, targetMAC, targetIP string) []byte {
	return build(opReply, targetMAC, senderMAC, senderIP, targetMAC, targetIP)
}

// FromOther is frame with another Ethernet source than its ARP sender, as a radio with ARP NAT sends.
func FromOther(frame []byte, etherSource string) []byte {
	changed := slices.Clone(frame)
	copy(changed[macLength:], mac(etherSource))

	return changed
}

// Tagged is frame with an 802.1Q tag of vlan.
func Tagged(frame []byte, vlan uint16) []byte {
	tag := binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, etherVLAN), vlan)

	return slices.Concat(frame[:2*macLength], tag, frame[2*macLength:])
}

func build(operation uint16, etherTarget, senderMAC, senderIP, targetMAC, targetIP string) []byte {
	frame := slices.Concat(mac(etherTarget), mac(senderMAC))
	frame = binary.BigEndian.AppendUint16(frame, etherARP)
	frame = binary.BigEndian.AppendUint16(frame, hardwareARP)
	frame = binary.BigEndian.AppendUint16(frame, etherIPv4)
	frame = append(frame, macLength, ipv4Length)
	frame = binary.BigEndian.AppendUint16(frame, operation)
	frame = slices.Concat(frame, mac(senderMAC), addr(senderIP), mac(targetMAC), addr(targetIP))

	return append(frame, make([]byte, shortest-len(frame))...)
}

// mac is the octets of text, all zero when it is no MAC address.
func mac(text string) []byte {
	octets, err := net.ParseMAC(text)
	if err != nil || len(octets) != macLength {
		return make([]byte, macLength)
	}

	return octets
}

// addr is the octets of an IPv4 address, all zero when text is none.
func addr(text string) []byte {
	parsed, err := netip.ParseAddr(text)
	if err != nil || !parsed.Is4() {
		return make([]byte, ipv4Length)
	}

	return parsed.AsSlice()
}
