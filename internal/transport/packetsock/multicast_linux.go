//go:build linux

package packetsock

import (
	"errors"
	"fmt"
	"net"
	"net/netip"

	"golang.org/x/sys/unix"
)

// OwnGroupsOnly makes conn, a socket of IPv6 or else IPv4, hear a group only on the interface it joined it on: Linux
// hands a socket the datagrams of every group a socket of the host joined, on any interface.
func OwnGroupsOnly(conn *net.UDPConn, ipv6 bool) error {
	level, option := groupOption(ipv6)

	raw, err := conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("set the multicast groups: %w", err)
	}

	var setErr error

	err = errors.Join(raw.Control(func(fd uintptr) { setErr = unix.SetsockoptInt(int(fd), level, option, 0) }), setErr)
	if err != nil {
		return fmt.Errorf("set the multicast groups: %w", err)
	}

	return nil
}

func groupOption(ipv6 bool) (int, int) {
	if ipv6 {
		return unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_ALL
	}

	return unix.IPPROTO_IP, unix.IP_MULTICAST_ALL
}

// SendFrom sends data to target with the IPv4 address source of this host: a socket that listens on every address
// sends with the first one of the interface.
func SendFrom(conn *net.UDPConn, data []byte, target *net.UDPAddr, source netip.Addr) error {
	info := new(unix.Inet4Pktinfo)
	info.Spec_dst = source.As4()

	_, _, err := conn.WriteMsgUDP(data, unix.PktInfo4(info), target)
	if err != nil {
		return fmt.Errorf("send from %s: %w", source, err)
	}

	return nil
}
