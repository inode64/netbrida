//go:build !linux

package dhcpprobe

import (
	"context"
	"fmt"
	"time"
)

// Discover fails: packet sockets are Linux only.
func Discover(_ context.Context, name string, _ time.Duration) ([]Offer, error) {
	return nil, fmt.Errorf("DHCP discover on %s: %w", name, ErrUnsupported)
}

// Solicit fails: packet sockets are Linux only.
func Solicit(_ context.Context, name string, _ time.Duration) (*Heard, error) {
	return nil, fmt.Errorf("IPv6 solicit on %s: %w", name, ErrUnsupported)
}
