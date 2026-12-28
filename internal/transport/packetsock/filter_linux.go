package packetsock

import (
	"slices"
	"syscall"
)

// Opcodes of classic BPF (linux/bpf_common.h) ownNetwork uses.
const (
	loadByte   = 0x30 // BPF_LD | BPF_B | BPF_ABS
	jumpEqual  = 0x15 // BPF_JMP | BPF_JEQ | BPF_K
	jumpAnySet = 0x45 // BPF_JMP | BPF_JSET | BPF_K
	result     = 0x06 // BPF_RET | BPF_K
	// keepWhole is the length a program keeps of a frame it accepts: all of it.
	keepWhole = 0xffff
	// packetType is the offset at which the kernel gives how a frame came in (SKF_AD_OFF + SKF_AD_PKTTYPE).
	packetType = 0xfffff000 + 4
)

// ownNetwork puts before program what drops the group frames of a VLAN with no interface of its own, which ofVLAN
// knows by the same mark. In the socket they would take the place of those of the interface, and the ones that did
// not fit would count as Dropped: a storm of another network would be told as one of this.
func ownNetwork(program []Instruction) []Instruction {
	const group = 1

	// A jump counts the instructions it skips: these lead to program, after the one that drops the frame.
	const marked, forOne = 3, 1

	if len(program) == 0 {
		program = []Instruction{{Code: result, True: 0, False: 0, K: keepWhole}}
	}

	return slices.Concat([]Instruction{
		{Code: loadByte, True: 0, False: 0, K: packetType},
		{Code: jumpEqual, True: 0, False: marked, K: syscall.PACKET_OTHERHOST},
		{Code: loadByte, True: 0, False: 0, K: 0},
		{Code: jumpAnySet, True: 0, False: forOne, K: group},
		{Code: result, True: 0, False: 0, K: 0},
	}, program)
}
