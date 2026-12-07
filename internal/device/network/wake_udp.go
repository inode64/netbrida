package network

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/inode64/netbrida/internal/action"
)

// sendTimeout bounds sending one UDP datagram.
const sendTimeout = 3 * time.Second

func sendMagicPacket(ctx context.Context, destination netip.AddrPort, packet []byte) error {
	err := sendUDP(ctx, destination, packet)
	if err != nil {
		return fmt.Errorf("Wake-on-LAN: %w", err)
	}

	return nil
}

// sendUDP sends packet in one datagram to destination.
func sendUDP(ctx context.Context, destination netip.AddrPort, packet []byte) error {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()

	var dialer net.Dialer

	conn, err := dialer.DialContext(ctx, "udp4", destination.String())
	if err != nil {
		return fmt.Errorf("open a UDP socket: %w", err)
	}

	closeOnCancel := func() {
		_ = conn.Close() //nolint:errcheck // Cancellation closes the socket best effort.
	}

	stop := context.AfterFunc(ctx, closeOnCancel)
	defer stop()

	deadline, _ := ctx.Deadline()

	err = conn.SetWriteDeadline(deadline)
	if err == nil {
		var written int

		written, err = conn.Write(packet)
		if err == nil && written != len(packet) {
			err = io.ErrShortWrite
		}
	}

	err = errors.Join(err, conn.Close(), ctx.Err())
	if err != nil {
		return fmt.Errorf("send UDP: %w", err)
	}

	return nil
}

func wakeSubnets() ([]netip.Prefix, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("read local interfaces for Wake-on-LAN: %w", err)
	}

	prefixes := []netip.Prefix{}

	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagBroadcast == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}

		addresses, addrErr := iface.Addrs()
		if addrErr != nil {
			return nil, fmt.Errorf("read addresses of %s: %w", iface.Name, addrErr)
		}

		for _, address := range addresses {
			prefix, parseErr := netip.ParsePrefix(address.String())
			if parseErr == nil && prefix.Addr().Is4() {
				prefixes = append(prefixes, prefix)
			}
		}
	}

	return prefixes, nil
}

func (w *wakeFunctions) destination(target netip.Addr, explicit string) (netip.Addr, error) {
	if explicit != "" {
		addr, err := netip.ParseAddr(explicit)
		if err != nil || !addr.Is4() || addr.IsUnspecified() || addr.IsMulticast() {
			return netip.Addr{}, fmt.Errorf("%w: broadcast must be a nonzero IPv4 destination", action.ErrArguments)
		}

		return addr, nil
	}

	if !target.IsValid() {
		return netip.AddrFrom4([4]byte{255, 255, 255, 255}), nil
	}

	prefixes, err := w.subnets()
	if err != nil {
		return netip.Addr{}, err
	}

	var chosen netip.Prefix

	for _, prefix := range prefixes {
		// /31 and /32 have no subnet broadcast. Never guess a /24 from the host address.
		if prefix.Addr().Is4() && prefix.Bits() <= 30 && prefix.Contains(target) &&
			(!chosen.IsValid() || prefix.Bits() > chosen.Bits()) {
			chosen = prefix
		}
	}

	if !chosen.IsValid() {
		return netip.Addr{}, fmt.Errorf(
			"%w: IP is not on a local IPv4 broadcast subnet; specify broadcast",
			action.ErrArguments,
		)
	}

	return subnetBroadcast(chosen), nil
}

func subnetBroadcast(prefix netip.Prefix) netip.Addr {
	octets := prefix.Masked().Addr().As4()

	const bitsPerOctet = 8

	for bit := prefix.Bits(); bit < bitsPerOctet*len(octets); bit++ {
		octets[bit/bitsPerOctet] |= 1 << (bitsPerOctet - 1 - bit%bitsPerOctet)
	}

	return netip.AddrFrom4(octets)
}
