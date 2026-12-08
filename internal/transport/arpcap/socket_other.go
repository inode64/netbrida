//go:build !linux

package arpcap

import (
	"fmt"

	"github.com/inode64/netbrida/internal/transport/packetsock"
)

// Listen fails: packet sockets are Linux only.
func Listen(name string) (*packetsock.Listener, error) {
	return nil, fmt.Errorf("capture ARP on %s: %w", name, packetsock.ErrUnsupported)
}
