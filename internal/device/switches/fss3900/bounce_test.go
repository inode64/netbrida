package fss3900_test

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

// bouncer is a web server that goes away for a while and comes back on the same address, as a switch does
// when it reboots.
type bouncer struct {
	handler http.Handler
	server  *http.Server
	address string
	closed  bool
	mu      sync.Mutex
}

func newBouncer(t *testing.T, handler http.Handler) *bouncer {
	t.Helper()

	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	bounce := &bouncer{
		handler: handler,
		server:  nil,
		address: listener.Addr().String(),
		closed:  false,
		mu:      sync.Mutex{},
	}

	bounce.mu.Lock()
	bounce.start(listener)
	bounce.mu.Unlock()

	t.Cleanup(bounce.close)

	return bounce
}

// start serves on listener; the caller holds the lock.
func (b *bouncer) start(listener net.Listener) {
	server := new(http.Server)
	server.Handler, server.ReadHeaderTimeout = b.handler, headerTimeout
	b.server = server

	go func() { _ = server.Serve(listener) }() //nolint:errcheck // Serve ends with an error when closed.
}

func (b *bouncer) close() {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.closed = true
	_ = b.server.Close() //nolint:errcheck // Test cleanup.
}

// reboot stops answering shortly and comes back after rebootDown.
func (b *bouncer) reboot() {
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

		listener, err := new(net.ListenConfig).Listen(context.Background(), "tcp", b.address)
		if err == nil {
			b.start(listener)
		}
	}()
}
