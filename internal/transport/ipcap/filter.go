package ipcap

import (
	"slices"

	"github.com/inode64/netbrida/internal/transport/packetsock"
)

// Opcodes of classic BPF (linux/bpf_common.h) the filters use.
const (
	loadByte      = 0x30 // BPF_LD | BPF_B | BPF_ABS
	loadHalf      = 0x28 // BPF_LD | BPF_H | BPF_ABS
	loadByteAfter = 0x50 // BPF_LD | BPF_B | BPF_IND
	loadHalfAfter = 0x48 // BPF_LD | BPF_H | BPF_IND
	loadHeader    = 0xb1 // BPF_LDX | BPF_B | BPF_MSH: four times the low half of a byte, the IPv4 header length
	jumpEqual     = 0x15 // BPF_JMP | BPF_JEQ | BPF_K
	jumpAbove     = 0x25 // BPF_JMP | BPF_JGT | BPF_K
	jumpFrom      = 0x35 // BPF_JMP | BPF_JGE | BPF_K
	jumpAnySet    = 0x45 // BPF_JMP | BPF_JSET | BPF_K
	accept        = 0x06 // BPF_RET | BPF_K
	// keepWhole is the length a filter keeps of a frame it accepts: all of it.
	keepWhole = 0xffff
	// takenTag is the offset at which the kernel gives the VLAN tag it took off a frame (SKF_AD_OFF +
	// SKF_AD_VLAN_TAG), 0 without one, and vlanNumber the bits of it that number the VLAN: a tag that only sets
	// a priority belongs to the untagged network.
	takenTag   = 0xfffff000 + 44
	vlanNumber = 0x0fff
)

// filter6 keeps the frames of an IPv6 packet that carries ICMPv6 with no extension header between and is a
// router or neighbor solicitation or advertisement, or a redirect. Offsets count the Ethernet header, which the
// kernel gives without its VLAN tag.
func filter6() []packetsock.Instruction {
	// A jump counts the instructions it skips: these skip to the last one, which drops the frame.
	const notICMPv6, belowSolicit, aboveRedirect = 4, 2, 1

	return []packetsock.Instruction{
		{Code: loadByte, True: 0, False: 0, K: etherHeader + offsetNext},
		{Code: jumpEqual, True: 0, False: notICMPv6, K: protocolICMPv6},
		{Code: loadByte, True: 0, False: 0, K: etherHeader + ipv6Header},
		{Code: jumpFrom, True: 0, False: belowSolicit, K: typeSolicitRS},
		{Code: jumpAbove, True: aboveRedirect, False: 0, K: typeRedirect6},
		{Code: accept, True: 0, False: 0, K: keepWhole},
		{Code: accept, True: 0, False: 0, K: 0},
	}
}

// filter4 keeps the IPv4 packets that are no later fragment and carry an ICMP redirect, or a UDP datagram to a
// DHCP port. header is where the packet starts: after the Ethernet header of a frame, or at 0 without it.
func filter4(header uint32) []packetsock.Instruction {
	// A jump counts the instructions it skips, toward the last two: one keeps the frame, the other drops it.
	const fragment, notICMP, redirectKept, notRedirect, notUDP, serverKept, notClient = 10, 2, 4, 5, 4, 1, 1

	return []packetsock.Instruction{
		{Code: loadHalf, True: 0, False: 0, K: header + offsetFragment},
		{Code: jumpAnySet, True: fragment, False: 0, K: fragmentMask},
		{Code: loadByte, True: 0, False: 0, K: header + offsetProtocol},
		{Code: loadHeader, True: 0, False: 0, K: header},
		{Code: jumpEqual, True: 0, False: notICMP, K: protocolICMP},
		{Code: loadByteAfter, True: 0, False: 0, K: header},
		{Code: jumpEqual, True: redirectKept, False: notRedirect, K: icmpRedirect},
		{Code: jumpEqual, True: 0, False: notUDP, K: protocolUDP},
		{Code: loadHalfAfter, True: 0, False: 0, K: header + offsetUDPDest},
		{Code: jumpEqual, True: serverKept, False: 0, K: dhcpServer},
		{Code: jumpEqual, True: 0, False: notClient, K: dhcpClient},
		{Code: accept, True: 0, False: 0, K: keepWhole},
		{Code: accept, True: 0, False: 0, K: 0},
	}
}

// Answers4 is the filter of a socket that takes what the frames of every EtherType carry, without their
// Ethernet header, as packetsock.OpenAll opens it: it keeps the IPv4 packets filter4 does, the offers of the DHCP
// servers among them.
func Answers4() []packetsock.Instruction { return slices.Concat(version(ipv4Version), filter4(0)) }

// Answers6 is the filter of such a socket for IPv6: it keeps the router advertisements and the answers of the
// DHCPv6 servers.
func Answers6() []packetsock.Instruction { return slices.Concat(version(ipv6Version), answers6()) }

// version drops what is no IP packet of version number, and leaves the others to the instructions after it. A
// socket that takes the frames of every EtherType needs it: one bound to an EtherType only gets its packets. Such a
// socket also gets, on a trunk, the frames of every VLAN with their tag: those belong to another network, not to the
// interface. packetsock.Listener leaves them out for a socket bound to an EtherType, whose filter sees no tag.
func version(number uint32) []packetsock.Instruction {
	// The version is the high half of the first byte. Each jump leads to the instruction that drops the packet or
	// skips it.
	const (
		lowHalf = 0x0f
		skip    = 1
		tagged  = 3
	)

	first := number << versionShift

	return []packetsock.Instruction{
		{Code: loadHalf, True: 0, False: 0, K: takenTag},
		{Code: jumpAnySet, True: tagged, False: 0, K: vlanNumber},
		{Code: loadByte, True: 0, False: 0, K: 0},
		{Code: jumpFrom, True: 0, False: skip, K: first},
		{Code: jumpAbove, True: 0, False: skip, K: first | lowHalf},
		{Code: accept, True: 0, False: 0, K: 0},
	}
}

// answers6 keeps the IPv6 packets, with no extension header and no Ethernet header before them, that carry a
// router advertisement or a UDP datagram to the DHCPv6 client port.
func answers6() []packetsock.Instruction {
	// A jump counts the instructions it skips, toward the last two: one keeps the packet, the other drops it.
	const notICMPv6, advertKept, notAdvert, notUDP, notClient = 2, 3, 4, 3, 1

	return []packetsock.Instruction{
		{Code: loadByte, True: 0, False: 0, K: offsetNext},
		{Code: jumpEqual, True: 0, False: notICMPv6, K: protocolICMPv6},
		{Code: loadByte, True: 0, False: 0, K: ipv6Header},
		{Code: jumpEqual, True: advertKept, False: notAdvert, K: typeAdvertRA},
		{Code: jumpEqual, True: 0, False: notUDP, K: protocolUDP},
		{Code: loadHalf, True: 0, False: 0, K: ipv6Header + offsetUDPDest},
		{Code: jumpEqual, True: 0, False: notClient, K: dhcpv6Client},
		{Code: accept, True: 0, False: 0, K: keepWhole},
		{Code: accept, True: 0, False: 0, K: 0},
	}
}
