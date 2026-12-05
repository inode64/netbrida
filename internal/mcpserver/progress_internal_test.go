package mcpserver

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestHeartbeatCountsUpUntilStopped(t *testing.T) {
	t.Parallel()

	var (
		lock  sync.Mutex
		sent  []*mcp.ProgressNotificationParams
		ready = make(chan struct{})
	)

	progress := &reporter{
		notify: func(_ context.Context, params *mcp.ProgressNotificationParams) error {
			lock.Lock()
			defer lock.Unlock()

			sent = append(sent, params)
			if len(sent) == 3 {
				close(ready)
			}

			return nil
		},
		token: 7, mu: sync.Mutex{}, count: 0,
	}

	progress.send(t.Context(), "first line")
	stop := progress.beat(t.Context(), "switch_reboot", time.Millisecond)

	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("no heartbeat")
	}

	stop()

	lock.Lock()
	stopped := slices.Clone(sent)
	lock.Unlock()

	for index, params := range stopped {
		if params.Progress != float64(index+1) || params.ProgressToken != 7 {
			t.Fatalf("notification %d = %+v", index, params)
		}
	}

	if !strings.HasPrefix(stopped[1].Message, "switch_reboot: still running after ") {
		t.Fatalf("heartbeat message = %q", stopped[1].Message)
	}

	time.Sleep(5 * time.Millisecond)

	lock.Lock()
	defer lock.Unlock()

	if len(sent) != len(stopped) {
		t.Fatalf("%d notifications after stop", len(sent)-len(stopped))
	}
}

func TestNoReporterWithoutAProgressToken(t *testing.T) {
	t.Parallel()

	req := new(mcp.CallToolRequest)
	req.Params = new(mcp.CallToolParamsRaw)

	if progressOf(req) != nil {
		t.Fatal("a call without session or token got a reporter")
	}
}
