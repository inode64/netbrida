package ipcap

import "github.com/inode64/netbrida/internal/transport/packetsock"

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

// filter4 keeps the frames of an IPv4 packet that is no later fragment and carries an ICMP redirect, or a UDP
// datagram to a DHCP port.
func filter4() []packetsock.Instruction {
	// A jump counts the instructions it skips, toward the last two: one keeps the frame, the other drops it.
	const fragment, notICMP, redirectKept, notRedirect, notUDP, serverKept, notClient = 10, 2, 4, 5, 4, 1, 1

	return []packetsock.Instruction{
		{Code: loadHalf, True: 0, False: 0, K: etherHeader + offsetFragment},
		{Code: jumpAnySet, True: fragment, False: 0, K: fragmentMask},
		{Code: loadByte, True: 0, False: 0, K: etherHeader + offsetProtocol},
		{Code: loadHeader, True: 0, False: 0, K: etherHeader},
		{Code: jumpEqual, True: 0, False: notICMP, K: protocolICMP},
		{Code: loadByteAfter, True: 0, False: 0, K: etherHeader},
		{Code: jumpEqual, True: redirectKept, False: notRedirect, K: icmpRedirect},
		{Code: jumpEqual, True: 0, False: notUDP, K: protocolUDP},
		{Code: loadHalfAfter, True: 0, False: 0, K: etherHeader + offsetUDPDest},
		{Code: jumpEqual, True: serverKept, False: 0, K: dhcpServer},
		{Code: jumpEqual, True: 0, False: notClient, K: dhcpClient},
		{Code: accept, True: 0, False: 0, K: keepWhole},
		{Code: accept, True: 0, False: 0, K: 0},
	}
}
