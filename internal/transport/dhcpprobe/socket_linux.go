//go:build linux

package dhcpprobe

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"
)

const (
	etherIPv4 = 0x0800
	// receiveTimeout bounds each read, so a discover notices the end of its wait.
	receiveTimeout = 250 * time.Millisecond
	// packetBuffer holds an IPv4 packet of an Ethernet frame; an offer is far shorter.
	packetBuffer = 1500
	// packetIgnoreOutgoing (PACKET_IGNORE_OUTGOING, Linux 4.20) keeps the packets this host sends off the
	// socket, which syscall does not name; older kernels refuse it and the read skips them.
	packetIgnoreOutgoing = 23
)

// Discover broadcasts a DHCP discover on the interface name from its MAC address and returns the offers that
// came in within wait, one per server and MAC address. A packet socket sends and reads it, which needs root or
// CAP_NET_RAW, sees the offers whatever address they go to and tells the MAC address they came from.
func Discover(ctx context.Context, name string, wait time.Duration) ([]Offer, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("DHCP discover on %s: %w", name, err)
	}

	if len(iface.HardwareAddr) != macLength {
		return nil, fmt.Errorf("DHCP discover on %s: %w", name, errNoEthernet)
	}

	var random [4]byte

	_, err = rand.Read(random[:])
	if err != nil {
		return nil, fmt.Errorf("DHCP discover on %s: %w", name, err)
	}

	socket, err := open(iface)
	if err != nil {
		return nil, fmt.Errorf("DHCP discover on %s (it needs root or CAP_NET_RAW): %w", name, err)
	}

	xid := binary.BigEndian.Uint32(random[:])
	offers, err := socket.exchange(ctx, discoverPacket(iface.HardwareAddr, xid), xid, wait)

	err = errors.Join(err, socket.close())
	if err != nil {
		return nil, fmt.Errorf("DHCP discover on %s: %w", name, err)
	}

	return offers, nil
}

// packetSocket is a packet socket bound to the IPv4 packets of one interface.
type packetSocket struct {
	to syscall.SockaddrLinklayer
	fd int
}

func open(iface *net.Interface) (*packetSocket, error) {
	// Protocol 0 receives nothing until the bind below picks IPv4 on this interface.
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open a packet socket: %w", err)
	}

	// The socket address wants the protocol in network byte order.
	protocol := binary.NativeEndian.Uint16(binary.BigEndian.AppendUint16(nil, etherIPv4))
	socket := &packetSocket{fd: fd, to: syscall.SockaddrLinklayer{
		Protocol: protocol, Ifindex: iface.Index, Hatype: 0, Pkttype: 0, Halen: macLength,
		Addr: [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	}}
	timeout := syscall.NsecToTimeval(receiveTimeout.Nanoseconds())

	err = syscall.Bind(fd, &syscall.SockaddrLinklayer{
		Protocol: protocol, Ifindex: iface.Index, Hatype: 0, Pkttype: 0, Halen: 0, Addr: [8]byte{},
	})
	if err == nil {
		err = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout)
	}

	if err != nil {
		_ = syscall.Close(fd) //nolint:errcheck // The bind error tells more.

		return nil, fmt.Errorf("bind the packet socket: %w", err)
	}

	_ = syscall.SetsockoptInt(fd, syscall.SOL_PACKET, packetIgnoreOutgoing, 1) //nolint:errcheck // Optional.

	return socket, nil
}

// exchange broadcasts packet and reads the offers to xid until wait ends.
func (s *packetSocket) exchange(ctx context.Context, packet []byte, xid uint32, wait time.Duration) ([]Offer,
	error,
) {
	err := syscall.Sendto(s.fd, packet, 0, &s.to)
	if err != nil {
		return nil, fmt.Errorf("send: %w", err)
	}

	deadline := time.Now().Add(wait)
	buffer := make([]byte, packetBuffer)
	seen := map[string]bool{}

	var offers []Offer

	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("read offers: %w", ctx.Err())
		}

		size, from, err := syscall.Recvfrom(s.fd, buffer, 0)

		switch {
		case errors.Is(err, syscall.EINTR), errors.Is(err, syscall.EAGAIN):
			continue
		case err != nil:
			return nil, fmt.Errorf("read offers: %w", err)
		}

		link, linked := from.(*syscall.SockaddrLinklayer)
		if !linked || link.Pkttype == syscall.PACKET_OUTGOING || int(link.Halen) != macLength {
			continue
		}

		offer, isOffer := parseOffer(buffer[:size], xid)
		offer.MAC = net.HardwareAddr(link.Addr[:macLength]).String()

		if key := offer.Server.String() + " " + offer.MAC; isOffer && !seen[key] {
			seen[key] = true

			offers = append(offers, offer)
		}
	}

	return offers, nil
}

func (s *packetSocket) close() error {
	err := syscall.Close(s.fd)
	if err != nil {
		return fmt.Errorf("close the packet socket: %w", err)
	}

	return nil
}
