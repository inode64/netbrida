// Package packetsock opens the Linux packet sockets of the ARP and IP captures and of the DHCP and IPv6 probes.
package packetsock

import (
	"errors"
	"time"
)

// ReadTimeout bounds each read, so that a reader notices the end of its wait.
const ReadTimeout = 250 * time.Millisecond

var (
	// ErrTimeout is a read that found no frame within ReadTimeout.
	ErrTimeout = errors.New("no frame")
	// ErrUnsupported is a capture on a system without packet sockets.
	ErrUnsupported = errors.New("packet capture needs Linux")
)

// Instruction is one instruction of a classic BPF program (linux/filter.h), which the kernel runs on every frame
// a capture would receive and which keeps only those it returns a length above zero for: a capture of a busy
// host then copies the few frames it wants, not all of its traffic.
type Instruction struct {
	Code        uint16
	True, False uint8
	K           uint32
}
