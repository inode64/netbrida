//go:build linux

package packetsock

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// listen opens a UDP socket on a free port of address.
func listen(t *testing.T, address string) *net.UDPConn {
	t.Helper()

	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(address), 0)))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { conn.Close() }) //nolint:errcheck,gosec // Test cleanup.

	return conn
}

func TestOwnGroupsOnly(t *testing.T) {
	t.Parallel()

	for address, ipv6 := range map[string]bool{"127.0.0.1": false, "::1": true} {
		conn := listen(t, address)

		err := OwnGroupsOnly(conn, ipv6)
		if err != nil {
			t.Fatal(err)
		}

		raw, err := conn.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}

		var (
			value  int
			getErr error
		)

		level, option := groupOption(ipv6)

		err = raw.Control(func(fd uintptr) { value, getErr = unix.GetsockoptInt(int(fd), level, option) })
		if err != nil || getErr != nil || value != 0 {
			t.Errorf("%s hears the groups of other sockets: %d, %v, %v", address, value, err, getErr)
		}
	}
}

// Every address of 127.0.0.0/8 is one of this host.
func TestSendFromUsesTheAddressGiven(t *testing.T) {
	t.Parallel()

	receiver, sender := listen(t, "127.0.0.1"), listen(t, "0.0.0.0")
	source := netip.MustParseAddr("127.0.0.2")

	port, err := netip.ParseAddrPort(receiver.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}

	err = SendFrom(sender, []byte("probe"), net.UDPAddrFromAddrPort(port), source)
	if err != nil {
		t.Fatal(err)
	}

	err = receiver.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err != nil {
		t.Fatal(err)
	}

	buffer := make([]byte, 16)

	size, from, err := receiver.ReadFromUDPAddrPort(buffer)
	if err != nil || string(buffer[:size]) != "probe" || from.Addr() != source {
		t.Fatalf("received %q from %s, %v; want it from %s", buffer[:size], from, err, source)
	}
}
