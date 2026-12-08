//go:build linux

package arpcap

import (
	"fmt"

	"github.com/inode64/netbrida/internal/transport/packetsock"
)

// frameBuffer holds an ARP frame with a VLAN tag and padding; longer frames are no ARP.
const frameBuffer = 128

// Listen opens a packet socket bound to the ARP frames of the interface name, which needs root or
// CAP_NET_RAW. It only reads: the socket never sends.
func Listen(name string) (*packetsock.Listener, error) {
	listener, err := packetsock.Listen(name, etherARP, frameBuffer, nil)
	if err != nil {
		return nil, fmt.Errorf("capture ARP on %s (it needs root or CAP_NET_RAW): %w", name, err)
	}

	return listener, nil
}
