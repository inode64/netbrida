package switchtest

import (
	"context"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"
)

const (
	headerTimeout = 5 * time.Second
	// answerDelay lets the answer that started the reboot reach the client.
	answerDelay = 200 * time.Millisecond
	// rebootDown outlasts one probe interval of reach, so the switch is seen leaving.
	rebootDown = 4 * time.Second
)

// Bouncer is a web server that goes away for a while and comes back on the same address, as a switch does
// when it reboots.
type Bouncer struct {
	handler http.Handler
	server  *http.Server
	// Address is host:port, the same after a reboot.
	Address string
	mu      sync.Mutex
	closed  bool
}

// NewBouncer starts a Bouncer that answers with handler until the test ends.
func NewBouncer(t *testing.T, handler http.Handler) *Bouncer {
	t.Helper()

	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	bounce := &Bouncer{
		handler: handler,
		server:  nil,
		Address: listener.Addr().String(),
		closed:  false,
		mu:      sync.Mutex{},
	}

	bounce.mu.Lock()
	bounce.start(listener)
	bounce.mu.Unlock()

	t.Cleanup(bounce.close)

	return bounce
}

// Reboot stops answering shortly and comes back after rebootDown, also when ctx, that of the request that asked
// for it, ends.
func (b *Bouncer) Reboot(ctx context.Context) {
	ctx = context.WithoutCancel(ctx)

	go func() {
		time.Sleep(answerDelay)

		b.mu.Lock()
		_ = b.server.Close() //nolint:errcheck // Going down is the point.
		b.mu.Unlock()

		time.Sleep(rebootDown)

		b.mu.Lock()
		defer b.mu.Unlock()

		if b.closed {
			return
		}

		listener, err := new(net.ListenConfig).Listen(ctx, "tcp", b.Address)
		if err == nil {
			b.start(listener)
		}
	}()
}

// start serves on listener; the caller holds the lock.
func (b *Bouncer) start(listener net.Listener) {
	server := new(http.Server)
	server.Handler, server.ReadHeaderTimeout = b.handler, headerTimeout
	b.server = server

	go func() { _ = server.Serve(listener) }() //nolint:errcheck // Serve ends with an error when closed.
}

func (b *Bouncer) close() {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.closed = true
	_ = b.server.Close() //nolint:errcheck // Test cleanup.
}
