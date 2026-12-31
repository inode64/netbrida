// Package canary listens on TCP ports of this host that nothing should connect to, and keeps who did: a
// host that scans the network, a worm or a service looking for one that is not there. It serves nothing: a
// connection is counted and closed without reading a byte.
package canary

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"
)

const (
	// mostSources bounds the connections kept between calls of Take. Counting distinct sources and
	// destinations bounds memory even when many addresses connect.
	mostSources = 1024
	// acceptPause is how long a listener waits after it could not take a connection, as when this process
	// is out of descriptors, so it does not spin until it can.
	acceptPause = 100 * time.Millisecond
)

// Hit is the connections a source made to one local address and port.
type Hit struct {
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
	// Source is the address that connected and Local the address of this host it connected to.
	Source string `json:"source"`
	Local  string `json:"local"`
	Port   int    `json:"port"`
	Count  int    `json:"count"`
}

// Trap is a set of listening ports and the connections they took since the last Take.
type Trap struct {
	now  func() time.Time
	hits map[hitKey]*Hit
	// done is closed when the trap stops listening.
	done      chan struct{}
	listeners []net.Listener
	group     sync.WaitGroup
	lock      sync.Mutex
	missed    int
}

type hitKey struct {
	source, local netip.Addr
	port          int
}

// Open listens on every port at each address, or at every address of this host when addresses is empty. It
// listens on all of them or on none.
func Open(ctx context.Context, addresses []string, ports []int) (*Trap, error) {
	trap := &Trap{
		now:       time.Now,
		hits:      map[hitKey]*Hit{},
		done:      make(chan struct{}),
		listeners: nil,
		group:     sync.WaitGroup{},
		lock:      sync.Mutex{},
		missed:    0,
	}

	if len(addresses) == 0 {
		addresses = []string{""}
	}

	var config net.ListenConfig

	for _, address := range addresses {
		for _, port := range ports {
			listener, err := config.Listen(ctx, "tcp", net.JoinHostPort(address, strconv.Itoa(port)))
			if err != nil {
				trap.Close()

				return nil, fmt.Errorf("port %d: %w", port, err)
			}

			trap.listeners = append(trap.listeners, listener)
		}
	}

	for _, listener := range trap.listeners {
		trap.group.Go(func() { trap.accept(listener) })
	}

	return trap, nil
}

// Listening lists the addresses and ports the trap listens on.
func (t *Trap) Listening() []string {
	names := make([]string, 0, len(t.listeners))
	for _, listener := range t.listeners {
		names = append(names, listener.Addr().String())
	}

	return names
}

// Close stops listening. It is called once.
func (t *Trap) Close() {
	close(t.done)

	for _, listener := range t.listeners {
		_ = listener.Close() //nolint:errcheck // Nothing was served: there is nothing to lose.
	}

	t.group.Wait()
}

// Take returns the connections taken since the last call, by source and destination, and the number
// left out. It forgets both.
func (t *Trap) Take() ([]Hit, int) {
	t.lock.Lock()
	defer t.lock.Unlock()

	hits := make([]Hit, 0, len(t.hits))
	for _, hit := range t.hits {
		hits = append(hits, *hit)
	}

	slices.SortFunc(hits, func(left, right Hit) int {
		return cmp.Or(left.First.Compare(right.First), cmp.Compare(left.Source, right.Source),
			cmp.Compare(left.Port, right.Port), cmp.Compare(left.Local, right.Local))
	})

	missed := t.missed
	t.hits, t.missed = map[hitKey]*Hit{}, 0

	return hits, missed
}

// accept counts and closes the connections of one listener until it is closed.
func (t *Trap) accept(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}

		// Out of descriptors or a connection that ended before it was taken: the next one may work.
		if err != nil {
			select {
			case <-t.done:
				return
			case <-time.After(acceptPause):
				continue
			}
		}

		t.record(conn.RemoteAddr(), conn.LocalAddr())

		_ = conn.Close() //nolint:errcheck // Nothing was read or written.
	}
}

func (t *Trap) record(remote, local net.Addr) {
	source, sourceOK := remote.(*net.TCPAddr)
	target, targetOK := local.(*net.TCPAddr)

	if !sourceOK || !targetOK {
		return
	}

	key := hitKey{
		source: source.AddrPort().Addr().Unmap(), local: target.AddrPort().Addr().Unmap(), port: target.Port,
	}
	now := t.now()

	t.lock.Lock()
	defer t.lock.Unlock()

	hit := t.hits[key]
	if hit == nil {
		if len(t.hits) >= mostSources {
			t.missed++

			return
		}

		hit = &Hit{
			First: now, Last: now, Source: key.source.String(), Local: key.local.String(), Port: key.port, Count: 0,
		}
		t.hits[key] = hit
	}

	hit.Last = now
	hit.Count++
}
