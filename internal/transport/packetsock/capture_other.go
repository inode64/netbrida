//go:build !linux

package packetsock

import "time"

// Listener stands for the packet socket of Linux, which other systems lack.
type Listener struct{}

// Listen fails: packet sockets are Linux only.
func Listen(string, uint16, int, []Instruction) (*Listener, error) {
	return nil, ErrUnsupported
}

// Read never returns a frame.
func (*Listener) Read() ([]byte, time.Time, error) {
	return nil, time.Time{}, ErrUnsupported
}

// Dropped tells nothing.
func (*Listener) Dropped() (int, error) {
	return 0, ErrUnsupported
}

// Close does nothing.
func (*Listener) Close() error {
	return nil
}
