package mcpserver

import (
	"context"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestHeartbeatCountsUpUntilStopped(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var sent []*mcp.ProgressNotificationParams

		progress := &reporter{
			notify: func(_ context.Context, params *mcp.ProgressNotificationParams) error {
				sent = append(sent, params)

				return nil
			},
			token: 7, mu: sync.Mutex{}, count: 0,
		}
		progress.send(t.Context(), "first line")
		stop := progress.beat(t.Context(), "switch_reboot", 15*time.Second)

		synctest.Wait()

		for range 2 {
			time.Sleep(15 * time.Second)
			synctest.Wait()
		}

		stop()

		if len(sent) != 3 {
			t.Fatalf("got %d notifications, want 3", len(sent))
		}

		for index, params := range sent {
			if params.Progress != float64(index+1) || params.ProgressToken != 7 {
				t.Fatalf("notification %d = %+v", index, params)
			}
		}

		if !strings.HasSuffix(sent[2].Message, "after 30s") {
			t.Fatalf("heartbeat message = %q", sent[2].Message)
		}

		time.Sleep(time.Minute)
		synctest.Wait()

		if len(sent) != 3 {
			t.Fatalf("%d notifications after stop", len(sent)-3)
		}
	})
}

func TestNoReporterWithoutAProgressToken(t *testing.T) {
	t.Parallel()

	req := new(mcp.CallToolRequest)
	req.Params = new(mcp.CallToolParamsRaw)

	if progressOf(req) != nil {
		t.Fatal("a call without session or token got a reporter")
	}
}
