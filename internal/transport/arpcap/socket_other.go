//go:build !linux

package arpcap

import (
	"fmt"
	"time"
)

// Listener stands for the packet socket of Linux, which other systems lack.
type Listener struct{}

// Listen fails: packet sockets are Linux only.
func Listen(name string) (*Listener, error) {
	return nil, fmt.Errorf("capture ARP on %s: %w", name, ErrUnsupported)
}

// Read never returns a frame.
func (*Listener) Read() ([]byte, time.Time, error) {
	return nil, time.Time{}, ErrUnsupported
}

// Close does nothing.
func (*Listener) Close() error {
	return nil
}
