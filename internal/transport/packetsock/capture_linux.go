//go:build linux

package packetsock

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Listener receives the frames of one EtherType that come in on one interface, Ethernet header included. It
// only reads: the socket never sends.
type Listener struct {
	buffer []byte
	fd     int
}

// Listen opens a packet socket bound to the frames of etherType of the interface name, which needs root or
// CAP_NET_RAW. Frames longer than size are cut, and program, when given, keeps only the frames it accepts.
func Listen(name string, etherType uint16, size int, program []Instruction) (*Listener, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("find the interface: %w", err)
	}

	fd, err := Open(syscall.SOCK_RAW, iface.Index, etherType)
	if err != nil {
		return nil, err
	}

	if len(program) > 0 {
		err = attach(fd, program)
		if err != nil {
			_ = syscall.Close(fd) //nolint:errcheck // The filter error tells more.

			return nil, err
		}

		// Frames that came in before the filter was attached are of any kind: drain them.
		drain(fd, size)
	}

	return &Listener{buffer: make([]byte, size), fd: fd}, nil
}

// attach puts a classic BPF program on the socket.
func attach(fd int, program []Instruction) error {
	filters := make([]unix.SockFilter, 0, len(program))
	for _, step := range program {
		filters = append(filters, unix.SockFilter{Code: step.Code, Jt: step.True, Jf: step.False, K: step.K})
	}

	err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{
		Len: uint16(len(filters)), Filter: &filters[0], //nolint:gosec // A program holds a few instructions.
	})
	if err != nil {
		return fmt.Errorf("attach the packet filter: %w", err)
	}

	return nil
}

// drain reads what waits on the socket without waiting.
func drain(fd, size int) {
	buffer := make([]byte, size)

	for {
		_, _, err := syscall.Recvfrom(fd, buffer, syscall.MSG_DONTWAIT)
		if err != nil {
			return
		}
	}
}

// Read returns the next frame that came in, with when it came, or ErrTimeout when none came within
// ReadTimeout. The frames this host sends are left out.
func (l *Listener) Read() ([]byte, time.Time, error) {
	for {
		size, from, err := syscall.Recvfrom(l.fd, l.buffer, 0)

		switch {
		case errors.Is(err, syscall.EINTR):
			continue
		case errors.Is(err, syscall.EAGAIN):
			return nil, time.Time{}, ErrTimeout
		case err != nil:
			return nil, time.Time{}, fmt.Errorf("read frames: %w", err)
		}

		link, linked := from.(*syscall.SockaddrLinklayer)
		if !linked || link.Pkttype != syscall.PACKET_OUTGOING {
			return slices.Clone(l.buffer[:min(size, len(l.buffer))]), time.Now(), nil
		}
	}
}

// Dropped returns how many frames the kernel dropped since the last call, because the socket buffer was full:
// those a capture that falls behind, as in a storm, never reads.
func (l *Listener) Dropped() (int, error) {
	stats, err := unix.GetsockoptTpacketStats(l.fd, unix.SOL_PACKET, unix.PACKET_STATISTICS)
	if err != nil {
		return 0, fmt.Errorf("read the capture statistics: %w", err)
	}

	return int(stats.Drops), nil
}

// Close closes the socket; no Read may run at the same time.
func (l *Listener) Close() error {
	err := syscall.Close(l.fd)
	if err != nil {
		return fmt.Errorf("close the capture: %w", err)
	}

	return nil
}
