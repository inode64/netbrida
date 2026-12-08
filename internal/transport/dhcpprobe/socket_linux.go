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

	"github.com/inode64/netbrida/internal/transport/ipcap"
	"github.com/inode64/netbrida/internal/transport/packetsock"
)

const (
	etherIPv4 = 0x0800
	etherIPv6 = 0x86dd
	// packetBuffer holds the IP packet of an Ethernet frame; an offer or an advertisement is far shorter.
	packetBuffer = 1500
)

// Discover broadcasts a DHCP discover on the interface name from its MAC address and returns the offers made
// within wait, one per server and MAC address. A packet socket sends and reads it, which needs root or
// CAP_NET_RAW, sees the offers whatever address they go to, that of a server of this host too, and tells the
// MAC address they came from.
func Discover(ctx context.Context, name string, wait time.Duration) ([]Offer, error) {
	iface, err := ethernet(name)
	if err != nil {
		return nil, fmt.Errorf("DHCP discover on %s: %w", name, err)
	}

	socket, err := open(iface, etherIPv4, ipcap.Answers4())
	if err != nil {
		return nil, fmt.Errorf("DHCP discover on %s (it needs root or CAP_NET_RAW): %w", name, err)
	}

	var random [4]byte

	_, _ = rand.Read(random[:]) //nolint:errcheck // crypto/rand does not fail.
	xid := binary.BigEndian.Uint32(random[:])
	seen := map[string]bool{}

	var offers []Offer

	packet := discoverPacket(iface.HardwareAddr, xid)

	err = socket.send(packet, net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	if err == nil {
		// Best effort: when it fails only a server of this host that reads a UDP socket goes unasked.
		_ = announce(ctx, name, packet[ipv4Header+udpHeader:]) //nolint:errcheck // See above.

		err = socket.receive(ctx, wait, func(packet []byte, from net.HardwareAddr) {
			offer, isOffer := parseOffer(packet, xid)
			if !isOffer {
				return
			}

			offer.MAC = from.String()
			if key := offer.Server.String() + " " + offer.MAC; !seen[key] {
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

// announce broadcasts the DHCP message of a discover once more, from a UDP socket on the interface name. The
// frame of the packet socket reaches the servers of the LAN and a server of this host that reads the wire, as
// the ISC one does; one that reads a UDP socket, as dnsmasq does, never gets it. It gets this broadcast, which
// the kernel hands to the sockets of this host too.
func announce(ctx context.Context, name string, message []byte) error {
	var listen net.ListenConfig

	listen.Control = func(_, _ string, raw syscall.RawConn) error {
		var bindErr error

		err := raw.Control(func(fd uintptr) { bindErr = syscall.BindToDevice(int(fd), name) })

		return errors.Join(err, bindErr)
	}

	conn, err := listen.ListenPacket(ctx, "udp4", ":0")
	if err != nil {
		return fmt.Errorf("open a UDP socket on %s: %w", name, err)
	}

	_, err = conn.WriteTo(message, &net.UDPAddr{IP: net.IPv4bcast, Port: serverPort, Zone: ""})

	err = errors.Join(err, conn.Close())
	if err != nil {
		return fmt.Errorf("broadcast the discover on %s: %w", name, err)
	}

	return nil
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

	socket, err := open(iface, etherIPv6, ipcap.Answers6())
	if err != nil {
		return nil, fmt.Errorf("IPv6 solicit on %s (it needs root or CAP_NET_RAW): %w", name, err)
	}

	var xid [xidLength]byte

	_, _ = rand.Read(xid[:]) //nolint:errcheck // crypto/rand does not fail.

	heard := &Heard{Routers: nil, Servers: nil}

	err = socket.send(routerSolicitation(source, iface.HardwareAddr), multicastMAC(allRouters()))
	if err == nil {
		err = socket.send(dhcpv6Solicit(source, iface.HardwareAddr, xid), multicastMAC(allDHCPv6()))
	}

	if err == nil {
		err = socket.receive(ctx, wait, func(packet []byte, from net.HardwareAddr) { heard.add(packet, from, xid) })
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

// packetSocket is a packet socket that sends the packets of one protocol on one interface and reads the
// answers to them, those of this host too.
type packetSocket struct {
	fd, ifindex int
	// protocol is in network byte order, as the socket address wants it.
	protocol uint16
}

// open opens the socket that sends packets of etherType; answers is the filter of those it reads.
func open(iface *net.Interface, etherType uint16, answers []packetsock.Instruction) (*packetSocket, error) {
	fd, err := packetsock.OpenAll(iface.Index, answers)
	if err != nil {
		return nil, err
	}

	return &packetSocket{fd: fd, ifindex: iface.Index, protocol: packetsock.Protocol(etherType)}, nil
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

// receive reads the packets that come in or go out until wait ends, and hands each to take with the MAC
// address it came from. Those this host sends are read too: a DHCP server or a router of this host answers with
// frames that never come in, and take tells an answer from what the probe and the clients of this host send.
func (s *packetSocket) receive(
	ctx context.Context, wait time.Duration, take func(packet []byte, from net.HardwareAddr),
) error {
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
		// The kernel also hands a broadcast of this host back as a copy without its Ethernet header, which
		// tells no MAC address: the frame that goes out is the one to read.
		if linked && link.Pkttype != syscall.PACKET_LOOPBACK && int(link.Halen) == macLength {
			take(buffer[:size], net.HardwareAddr(link.Addr[:macLength]))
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
