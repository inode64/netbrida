package ipcap

import (
	"fmt"

	"github.com/inode64/netbrida/internal/transport/packetsock"
)

// frameBuffer holds a frame of the largest Ethernet payload with a VLAN tag.
const frameBuffer = 1522

// Listen4 opens a packet socket bound to the IPv4 frames of the interface name that carry an ICMP redirect or
// a DHCP message, which needs root or CAP_NET_RAW. It only reads: the socket never sends.
func Listen4(name string) (*packetsock.Listener, error) {
	return listen(name, "IPv4", etherIPv4, filter4(etherHeader))
}

// Listen6 opens a packet socket bound to the IPv6 frames of the interface name that carry neighbor discovery
// or a redirect, which needs root or CAP_NET_RAW. It only reads: the socket never sends.
func Listen6(name string) (*packetsock.Listener, error) {
	return listen(name, "IPv6", etherIPv6, filter6())
}

func listen(name, family string, etherType uint16, program []packetsock.Instruction) (*packetsock.Listener, error) {
	listener, err := packetsock.Listen(name, etherType, frameBuffer, program)
	if err != nil {
		return nil, fmt.Errorf("capture %s on %s (it needs root or CAP_NET_RAW): %w", family, name, err)
	}

	return listener, nil
}
