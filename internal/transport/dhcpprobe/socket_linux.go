//go:build linux

package dhcpprobe

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

const (
	etherIPv4 = 0x0800
	etherIPv6 = 0x86dd
	// receiveTimeout bounds each read, so a discover notices the end of its wait.
	receiveTimeout = 250 * time.Millisecond
	// packetBuffer holds the IP packet of an Ethernet frame; an offer or an advertisement is far shorter.
	packetBuffer = 1500
	// packetIgnoreOutgoing (PACKET_IGNORE_OUTGOING, Linux 4.20) keeps the packets this host sends off the
	// socket, which syscall does not name; older kernels refuse it and the read skips them.
	packetIgnoreOutgoing = 23
)

// Discover broadcasts a DHCP discover on the interface name from its MAC address and returns the offers that
// came in within wait, one per server and MAC address. A packet socket sends and reads it, which needs root or
// CAP_NET_RAW, sees the offers whatever address they go to and tells the MAC address they came from.
func Discover(ctx context.Context, name string, wait time.Duration) ([]Offer, error) {
	iface, err := ethernet(name)
	if err != nil {
		return nil, fmt.Errorf("DHCP discover on %s: %w", name, err)
	}

	var random [4]byte

	_, err = rand.Read(random[:])
	if err != nil {
		return nil, fmt.Errorf("DHCP discover on %s: %w", name, err)
	}

	socket, err := open(iface, etherIPv4)
	if err != nil {
		return nil, fmt.Errorf("DHCP discover on %s (it needs root or CAP_NET_RAW): %w", name, err)
	}

	xid := binary.BigEndian.Uint32(random[:])
	seen := map[string]bool{}

	var offers []Offer

	err = socket.send(discoverPacket(iface.HardwareAddr, xid), net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	if err == nil {
		err = socket.receive(ctx, wait, func(packet []byte, mac string) {
			offer, isOffer := parseOffer(packet, xid)
			offer.MAC = mac

			if key := offer.Server.String() + " " + mac; isOffer && !seen[key] {
				seen[key] = true

				offers = append(offers, offer)
			}
		})
	}

	err = errors.Join(err, socket.close())
	if err != nil {
		return nil, fmt.Errorf("DHCP discover on %s: %w", name, err)
	}

	return offers, nil
}

// Solicit asks on the interface name for the IPv6 routers and the DHCPv6 servers, from its link-local address:
// a router solicitation and a DHCPv6 solicit, which requests no address. It returns what came in within wait,
// one per address and MAC address, and ErrNoIPv6 when the interface has no link-local address. A packet
// socket sends and reads them, which needs root or CAP_NET_RAW and leaves the DHCPv6 client port free.
func Solicit(ctx context.Context, name string, wait time.Duration) (*Heard, error) {
	iface, err := ethernet(name)
	if err != nil {
		return nil, fmt.Errorf("IPv6 solicit on %s: %w", name, err)
	}

	source, err := linkLocal(iface)
	if err != nil {
		return nil, fmt.Errorf("IPv6 solicit on %s: %w", name, err)
	}

	var xid [xidLength]byte

	_, err = rand.Read(xid[:])
	if err != nil {
		return nil, fmt.Errorf("IPv6 solicit on %s: %w", name, err)
	}

	socket, err := open(iface, etherIPv6)
	if err != nil {
		return nil, fmt.Errorf("IPv6 solicit on %s (it needs root or CAP_NET_RAW): %w", name, err)
	}

	heard := &Heard{Routers: nil, Servers: nil}

	err = socket.send(routerSolicitation(source, iface.HardwareAddr), multicastMAC(allRouters()))
	if err == nil {
		err = socket.send(dhcpv6Solicit(source, iface.HardwareAddr, xid), multicastMAC(allDHCPv6()))
	}

	if err == nil {
		err = socket.receive(ctx, wait, func(packet []byte, mac string) { heard.add(packet, mac, xid) })
	}

	err = errors.Join(err, socket.close())
	if err != nil {
		return nil, fmt.Errorf("IPv6 solicit on %s: %w", name, err)
	}

	return heard, nil
}

// ethernet is the interface name, which must have an Ethernet MAC address.
func ethernet(name string) (*net.Interface, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("find the interface: %w", err)
	}

	if len(iface.HardwareAddr) != macLength {
		return nil, errNoEthernet
	}

	return iface, nil
}

// linkLocal is the IPv6 link-local address of iface.
func linkLocal(iface *net.Interface) (netip.Addr, error) {
	addrs, err := iface.Addrs()
	if err != nil {
		return netip.Addr{}, fmt.Errorf("read the addresses: %w", err)
	}

	for _, addr := range addrs {
		network, isIP := addr.(*net.IPNet)
		if !isIP {
			continue
		}

		local, isAddr := netip.AddrFromSlice(network.IP)
		if isAddr && local.Is6() && !local.Is4In6() && local.IsLinkLocalUnicast() {
			return local, nil
		}
	}

	return netip.Addr{}, ErrNoIPv6
}

// packetSocket is a packet socket bound to the packets of one protocol on one interface.
type packetSocket struct {
	fd, ifindex int
	// protocol is in network byte order, as the socket address wants it.
	protocol uint16
}

func open(iface *net.Interface, etherType uint16) (*packetSocket, error) {
	// Protocol 0 receives nothing until the bind below picks the protocol on this interface.
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open a packet socket: %w", err)
	}

	socket := &packetSocket{
		fd: fd, ifindex: iface.Index,
		protocol: binary.NativeEndian.Uint16(binary.BigEndian.AppendUint16(nil, etherType)),
	}
	timeout := syscall.NsecToTimeval(receiveTimeout.Nanoseconds())

	err = syscall.Bind(fd, &syscall.SockaddrLinklayer{
		Protocol: socket.protocol, Ifindex: iface.Index, Hatype: 0, Pkttype: 0, Halen: 0, Addr: [8]byte{},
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

// send sends packet in a frame to the MAC address to.
func (s *packetSocket) send(packet []byte, to net.HardwareAddr) error {
	address := &syscall.SockaddrLinklayer{
		Protocol: s.protocol, Ifindex: s.ifindex, Hatype: 0, Pkttype: 0, Halen: macLength, Addr: [8]byte{},
	}
	copy(address.Addr[:], to)

	err := syscall.Sendto(s.fd, packet, 0, address)
	if err != nil {
		return fmt.Errorf("send: %w", err)
	}

	return nil
}

// receive reads the packets that come in until wait ends, and hands each to take with the MAC address it came
// from.
func (s *packetSocket) receive(ctx context.Context, wait time.Duration, take func(packet []byte, mac string)) error {
	deadline := time.Now().Add(wait)
	buffer := make([]byte, packetBuffer)

	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return fmt.Errorf("read: %w", ctx.Err())
		}

		size, from, err := syscall.Recvfrom(s.fd, buffer, 0)

		switch {
		case errors.Is(err, syscall.EINTR), errors.Is(err, syscall.EAGAIN):
			continue
		case err != nil:
			return fmt.Errorf("read: %w", err)
		}

		link, linked := from.(*syscall.SockaddrLinklayer)
		if linked && link.Pkttype != syscall.PACKET_OUTGOING && int(link.Halen) == macLength {
			take(buffer[:size], net.HardwareAddr(link.Addr[:macLength]).String())
		}
	}

	return nil
}

func (s *packetSocket) close() error {
	err := syscall.Close(s.fd)
	if err != nil {
		return fmt.Errorf("close the packet socket: %w", err)
	}

	return nil
}
