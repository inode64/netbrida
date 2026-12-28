//go:build linux

package packetsock

import (
	"bytes"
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
	mac    net.HardwareAddr
	buffer []byte
	fd     int
}

// Listen opens a packet socket bound to the frames of etherType of the interface name, which needs root or
// CAP_NET_RAW. Frames longer than size are cut, and program, when given, keeps only the frames it accepts. Those
// ownNetwork leaves out never reach the socket.
func Listen(name string, etherType uint16, size int, program []Instruction) (*Listener, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("find the interface: %w", err)
	}

	fd, err := bound(syscall.SOCK_RAW, iface.Index, etherType, ownNetwork(program))
	if err != nil {
		return nil, err
	}

	_ = syscall.SetsockoptInt(fd, syscall.SOL_PACKET, packetIgnoreOutgoing, 1) //nolint:errcheck // Optional.

	return &Listener{mac: iface.HardwareAddr, buffer: make([]byte, size), fd: fd}, nil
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

// Read returns the next frame that came in, with when it came, or ErrTimeout when none came within
// ReadTimeout. The frames this host sends and those of a VLAN are left out, however many come.
func (l *Listener) Read() ([]byte, time.Time, error) {
	for start := time.Now(); time.Since(start) < ReadTimeout; {
		size, from, err := syscall.Recvfrom(l.fd, l.buffer, 0)

		switch {
		case errors.Is(err, syscall.EINTR):
			continue
		case errors.Is(err, syscall.EAGAIN):
			return nil, time.Time{}, ErrTimeout
		case err != nil:
			return nil, time.Time{}, fmt.Errorf("read frames: %w", err)
		}

		frame := l.buffer[:min(size, len(l.buffer))]

		link, linked := from.(*syscall.SockaddrLinklayer)
		if !linked || link.Pkttype != syscall.PACKET_OUTGOING && !ofVLAN(frame, link.Pkttype, l.mac) {
			return slices.Clone(frame), time.Now(), nil
		}
	}

	return nil, time.Time{}, ErrTimeout
}

// ofVLAN tells whether a frame that came in as kind on the interface with mac belongs to a VLAN with no interface of
// its own, so to another network: on a trunk, a socket bound to an EtherType also gets those. By then the kernel
// took the tag off, and only left the frame as one for another host, though it is for all of them or for this one.
// A frame a promiscuous interface takes for another host stays: nothing tells its network.
func ofVLAN(frame []byte, kind uint8, mac net.HardwareAddr) bool {
	const group = 1

	return kind == syscall.PACKET_OTHERHOST && len(frame) > len(mac) &&
		(frame[0]&group != 0 || bytes.Equal(frame[:len(mac)], mac))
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
