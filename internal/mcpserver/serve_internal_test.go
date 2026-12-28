package mcpserver

import (
	"context"
	"testing"
	"testing/synctest"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
)

// The first signal ends the context of the server: a long call must end with it, for the server to log out.
func TestTheEndOfTheServerEndsTheCallInProgress(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ended := make(chan error, 1)

		catalog, err := action.NewCatalog(nil, []*action.Spec{{
			Kind: config.KindNetwork, Name: "slow", Summary: "Slow.", Families: nil, Change: nil, Params: nil,
			Level: config.LevelRead, Run: func(ctx context.Context, _ *action.Request) error {
				<-ctx.Done()

				ended <- ctx.Err()

				return ctx.Err()
			},
		}})
		if err != nil {
			t.Fatal(err)
		}

		cfg, err := config.Parse([]byte("global: {user: admin, mcp: {access: read}}\n" +
			"devices:\n  sw1: {address: 192.0.2.2, type: switch}\n"))
		if err != nil {
			t.Fatal(err)
		}

		here, there := mcp.NewInMemoryTransports()
		ctx, signal := context.WithCancel(t.Context())
		served := make(chan error, 1)

		go func() { served <- serve(ctx, cfg, catalog, "test", here) }()

		session, err := mcp.NewClient(new(mcp.Implementation), nil).Connect(t.Context(), there, nil)
		if err != nil {
			t.Fatal(err)
		}

		slow := new(mcp.CallToolParams)
		slow.Name = "network_slow"

		go func() { _, _ = session.CallTool(t.Context(), slow) }() //nolint:errcheck // Cut by the signal.

		synctest.Wait()
		signal()
		synctest.Wait()

		if len(ended) != 1 || len(served) != 1 {
			t.Errorf("after the signal: calls ended %d, servers ended %d; want both", len(ended), len(served))
		}

		_ = session.Close() //nolint:errcheck // The server is gone.
	})
}
