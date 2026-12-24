//go:build unix

package network

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

// cursorAgent gives its forwarding table as several TP-Link switches do: one cursor moves whoever asks, so two
// walks at once share out the rows.
type cursorAgent struct {
	rows []snmpclient.Variable
	next int
	mu   sync.Mutex
}

func (*cursorAgent) Get(context.Context, ...string) ([]snmpclient.Variable, error) { return nil, nil }

func (a *cursorAgent) Walk(_ context.Context, _ string, _ bool, each func(snmpclient.Variable) error) error {
	a.mu.Lock()
	a.next = 0
	a.mu.Unlock()

	for {
		a.mu.Lock()

		if a.next == len(a.rows) {
			a.mu.Unlock()

			return nil
		}

		row := a.rows[a.next]
		a.next++
		a.mu.Unlock()

		// The other walk asks meanwhile.
		time.Sleep(time.Millisecond)

		err := each(row)
		if err != nil {
			return err
		}
	}
}

func TestReadersOfOneForwardingTableTakeTurns(t *testing.T) {
	t.Parallel()

	const addresses, readers = 40, 3

	state := t.TempDir()

	synctest.Test(t, func(t *testing.T) {
		agent := &cursorAgent{mu: sync.Mutex{}, rows: nil, next: 0}
		for last := range addresses {
			agent.rows = append(agent.rows, snmpclient.Variable{
				OID: fmt.Sprintf(
					"%s.1.0.0.94.0.83.%d",
					dot1qTpFdbPort[1:],
					last,
				),
				Type:  snmpclient.TagInteger,
				Value: "3",
			})
		}

		var all sync.WaitGroup

		for range readers {
			all.Go(func() {
				reader := &switchReader{agent: agent, state: state, host: testSwitchAddress}

				macs, err := forwarding(t.Context(), reader, nil)
				if err != nil || len(macs) != addresses {
					t.Errorf("a reader among %d got %d addresses, %v; want %d", readers, len(macs), err, addresses)
				}
			})
		}

		all.Wait()
	})
}

func TestForwardingIsReadWithoutAWritableState(t *testing.T) {
	t.Parallel()

	file := filepath.Join(t.TempDir(), "file")

	err := os.WriteFile(file, nil, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	agent := &cursorAgent{mu: sync.Mutex{}, next: 0, rows: []snmpclient.Variable{
		{OID: dot1qTpFdbPort[1:] + ".1.0.0.94.0.83.1", Type: snmpclient.TagInteger, Value: "3"},
	}}

	macs, err := forwarding(t.Context(), &switchReader{agent: agent, state: file, host: testSwitchAddress}, nil)
	if err != nil || len(macs) != 1 {
		t.Fatalf("forwarding with the state on a file = %v, %v; want one address", macs, err)
	}

	ended, cancel := context.WithCancel(t.Context())
	reader := &switchReader{agent: agent, state: t.TempDir(), host: testSwitchAddress}

	release, err := reader.turn(ended)
	if err != nil {
		t.Fatal(err)
	}

	defer release()

	cancel()

	_, err = forwarding(ended, reader, nil)
	if err == nil {
		t.Fatal("forwarding of a run that ended while it waited did not fail")
	}
}
