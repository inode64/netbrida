//go:build linux

package packetsock

import (
	"encoding/binary"
	"fmt"
	"syscall"
)

// packetIgnoreOutgoing (PACKET_IGNORE_OUTGOING, Linux 4.20) keeps the packets this host sends off the socket,
// which syscall does not name; older kernels refuse it, so readers still skip them.
const packetIgnoreOutgoing = 23

// Protocol is etherType in network byte order, as the address of a packet socket wants it.
func Protocol(etherType uint16) uint16 {
	return binary.NativeEndian.Uint16(binary.BigEndian.AppendUint16(nil, etherType))
}

// Open opens a packet socket of kind, syscall.SOCK_RAW for whole frames or syscall.SOCK_DGRAM for what they
// carry, bound to the frames of etherType on the interface of index ifindex, whose reads time out after
// ReadTimeout. It needs root or CAP_NET_RAW.
func Open(kind, ifindex int, etherType uint16) (int, error) {
	// Protocol 0 receives nothing until the bind below picks the protocol on this interface.
	fd, err := syscall.Socket(syscall.AF_PACKET, kind|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, fmt.Errorf("open a packet socket: %w", err)
	}

	timeout := syscall.NsecToTimeval(ReadTimeout.Nanoseconds())

	err = syscall.Bind(fd, &syscall.SockaddrLinklayer{
		Protocol: Protocol(etherType), Ifindex: ifindex, Hatype: 0, Pkttype: 0, Halen: 0, Addr: [8]byte{},
	})
	if err == nil {
		err = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout)
	}

	if err != nil {
		_ = syscall.Close(fd) //nolint:errcheck // The bind error tells more.

		return 0, fmt.Errorf("bind the packet socket: %w", err)
	}

	_ = syscall.SetsockoptInt(fd, syscall.SOL_PACKET, packetIgnoreOutgoing, 1) //nolint:errcheck // Optional.

	return fd, nil
}
