//go:build linux

package arpcap

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"slices"
	"syscall"
	"time"
)

const (
	// receiveTimeout bounds each read, so a capture notices the end of its window.
	receiveTimeout = 250 * time.Millisecond
	// frameBuffer holds an ARP frame with a VLAN tag and padding; longer frames are no ARP.
	frameBuffer = 128
)

// Listener receives the ARP frames that come in on one interface. It only reads: the socket never sends.
type Listener struct {
	buffer []byte
	fd     int
}

// Listen opens a packet socket bound to the ARP frames of the interface name, which needs root or
// CAP_NET_RAW.
func Listen(name string) (*Listener, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("capture ARP on %s: %w", name, err)
	}

	// Protocol 0 receives nothing until the bind below picks ARP on this interface.
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("capture ARP on %s (it needs root or CAP_NET_RAW): %w", name, err)
	}

	// The socket address wants the protocol in network byte order.
	protocol := binary.NativeEndian.Uint16(binary.BigEndian.AppendUint16(nil, etherARP))
	timeout := syscall.NsecToTimeval(receiveTimeout.Nanoseconds())

	err = syscall.Bind(fd, &syscall.SockaddrLinklayer{
		Protocol: protocol, Ifindex: iface.Index, Hatype: 0, Pkttype: 0, Halen: 0, Addr: [8]byte{},
	})
	if err == nil {
		err = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout)
	}

	if err != nil {
		_ = syscall.Close(fd) //nolint:errcheck // The bind error tells more.

		return nil, fmt.Errorf("capture ARP on %s: %w", name, err)
	}

	return &Listener{buffer: make([]byte, frameBuffer), fd: fd}, nil
}

// Read returns the next frame that came in, with when it came, or ErrTimeout when none came within a quarter
// of a second. The frames this host sends are left out.
func (l *Listener) Read() ([]byte, time.Time, error) {
	for {
		size, from, err := syscall.Recvfrom(l.fd, l.buffer, 0)

		switch {
		case errors.Is(err, syscall.EINTR):
			continue
		case errors.Is(err, syscall.EAGAIN):
			return nil, time.Time{}, ErrTimeout
		case err != nil:
			return nil, time.Time{}, fmt.Errorf("read ARP frames: %w", err)
		}

		link, linked := from.(*syscall.SockaddrLinklayer)
		if !linked || link.Pkttype != syscall.PACKET_OUTGOING {
			return slices.Clone(l.buffer[:size]), time.Now(), nil
		}
	}
}

// Close closes the socket; no Read may run at the same time.
func (l *Listener) Close() error {
	err := syscall.Close(l.fd)
	if err != nil {
		return fmt.Errorf("close the ARP capture: %w", err)
	}

	return nil
}
