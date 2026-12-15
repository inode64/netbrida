// Package arpcap reads ARP frames off the wire: Parse checks them strictly, and on Linux Listen takes them
// from a packet socket that never sends.
package arpcap

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
)

// ARP operations.
const (
	OpRequest = 1
	OpReply   = 2
)

const (
	etherARP     = 0x0806
	etherIPv4    = 0x0800
	etherVLAN    = 0x8100
	etherHeader  = 14
	vlanTag      = 4
	hardwareARP  = 1
	macLength    = 6
	ipv4Length   = 4
	arpLength    = 8 + 2*macLength + 2*ipv4Length
	macOffset    = 6
	typeOffset   = 12
	hardwareType = 0
	protocolType = 2
	lengths      = 4
	operation    = 6
	sender       = 8
)

// ErrNotARP is a frame that is no ARP packet for IPv4 over Ethernet.
var ErrNotARP = errors.New("not an ARP frame for IPv4 over Ethernet")

// Frame is an ARP packet for IPv4 over Ethernet with its Ethernet source address. MAC addresses are
// written in lower case with colons.
type Frame struct {
	SenderIP, TargetIP     netip.Addr
	EtherSource, SenderMAC string
	Op                     int
}

// Parse reads an Ethernet II frame with at most one 802.1Q tag that carries an ARP request or reply for IPv4.
// Bytes after the ARP packet, the padding of short frames, are left out.
func Parse(data []byte) (Frame, error) {
	frame := Frame{
		SenderIP: netip.Addr{}, TargetIP: netip.Addr{}, EtherSource: "", SenderMAC: "", Op: 0,
	}

	if len(data) < etherHeader+arpLength {
		return frame, fmt.Errorf("%w: %d bytes", ErrNotARP, len(data))
	}

	offset := etherHeader
	kind := binary.BigEndian.Uint16(data[typeOffset:])

	if kind == etherVLAN {
		kind = binary.BigEndian.Uint16(data[etherHeader+2:])
		offset += vlanTag
	}

	packet := data[offset:]
	if kind != etherARP || len(packet) < arpLength ||
		binary.BigEndian.Uint16(packet[hardwareType:]) != hardwareARP ||
		binary.BigEndian.Uint16(packet[protocolType:]) != etherIPv4 ||
		packet[lengths] != macLength || packet[lengths+1] != ipv4Length {
		return frame, fmt.Errorf("%w: ethertype %#04x", ErrNotARP, kind)
	}

	frame.Op = int(binary.BigEndian.Uint16(packet[operation:]))
	if frame.Op != OpRequest && frame.Op != OpReply {
		return frame, fmt.Errorf("%w: operation %d", ErrNotARP, frame.Op)
	}

	target := sender + macLength + ipv4Length
	frame.EtherSource = net.HardwareAddr(data[macOffset : macOffset+macLength]).String()
	frame.SenderMAC = net.HardwareAddr(packet[sender : sender+macLength]).String()
	frame.SenderIP = netip.AddrFrom4([ipv4Length]byte(packet[sender+macLength : target]))
	frame.TargetIP = netip.AddrFrom4([ipv4Length]byte(packet[target+macLength : target+macLength+ipv4Length]))

	return frame, nil
}
