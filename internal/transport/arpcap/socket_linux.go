//go:build linux

package arpcap

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"syscall"
	"time"

	"github.com/inode64/netbrida/internal/transport/packetsock"
)

// frameBuffer holds an ARP frame with a VLAN tag and padding; longer frames are no ARP.
const frameBuffer = 128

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

	fd, err := packetsock.Open(syscall.SOCK_RAW, iface.Index, etherARP)
	if err != nil {
		return nil, fmt.Errorf("capture ARP on %s (it needs root or CAP_NET_RAW): %w", name, err)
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
