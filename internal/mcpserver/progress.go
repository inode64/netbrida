package mcpserver

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// reporter sends the progress of one call to a client that asked for it with a progress token: each line
// of output as the function writes it, and a heartbeat while the function waits, as in a reboot.
type reporter struct {
	notify func(ctx context.Context, params *mcp.ProgressNotificationParams) error
	token  any
	// mu keeps the notifications in order, with a count that grows by one with each.
	mu    sync.Mutex
	count float64
}

// progressOf returns the reporter of a call, or nil when the client sent no progress token.
func progressOf(req *mcp.CallToolRequest) *reporter {
	if req.Session == nil || req.Params == nil || req.Params.GetProgressToken() == nil {
		return nil
	}

	return &reporter{
		notify: req.Session.NotifyProgress,
		token:  req.Params.GetProgressToken(),
		mu:     sync.Mutex{},
		count:  0,
	}
}

func (r *reporter) send(ctx context.Context, message string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.count++

	params := &mcp.ProgressNotificationParams{
		Meta: nil, ProgressToken: r.token, Message: message, Progress: r.count, Total: 0,
	}

	// A client that stopped listening does not stop the run; the result still reaches it.
	_ = r.notify(ctx, params) //nolint:errcheck // See above.
}

// beat tells the client every interval that the call still runs, until the returned function is called.
func (r *reporter) beat(ctx context.Context, tool string, every time.Duration) func() {
	start := time.Now()
	done := make(chan struct{})

	var group sync.WaitGroup

	group.Go(func() {
		ticker := time.NewTicker(every)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				r.send(ctx, fmt.Sprintf("%s: still running after %s", tool, time.Since(start).Round(time.Second)))
			case <-done:
				return
			case <-ctx.Done():
				return
			}
		}
	})

	return func() {
		close(done)
		group.Wait()
	}
}
