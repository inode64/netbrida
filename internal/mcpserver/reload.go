package mcpserver

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/inode64/netbrida/internal/config"
)

// reloading reads the configuration again before a request when its file changed since it was read.
func (t *toolset) reloading(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		if method != "initialize" && !strings.HasPrefix(method, "notifications/") {
			t.reload()
		}

		return next(ctx, method, req)
	}
}

// reload puts the configuration file in use again when it changed. A file that does not load, as one
// saved half way or with a mode that lets others read it, leaves the one in use and is tried again at the next
// request, since a new mode does not change the stamp; the call log notes both, a refusal once.
// Sessions kept for a device belong to its old definition, and the next run on it logs in anew.
func (t *toolset) reload() {
	t.mu.Lock()
	defer t.mu.Unlock()

	path := t.cfg().Path

	current := config.StampOf(path)
	if path == "" || current == t.stamp {
		return
	}

	started := time.Now()

	cfg, err := config.Load(path)
	if err == nil {
		err = t.catalog.CheckFamilies(cfg)
	}

	if err != nil {
		if refused := (refusal{reason: err.Error(), stamp: current}); refused != t.refused {
			t.refused = refused
			t.record("reload", "", nil, nil, "",
				fmt.Errorf("%s: %w; the previous configuration stays in use", path, err), started)
		}

		return
	}

	t.stamp = current

	// A file that loads without the client revokes it: Select leaves it no access. The note goes to the log
	// in use, which may be the client's own.
	if t.client != "" {
		err = cfg.Select(t.client)
		if err != nil {
			t.record("reload", "", nil, nil, "", fmt.Errorf("%s: %w; no access is left", path, err), started)
		}
	}

	t.install(cfg)
	t.record("reload", "", nil, nil, fmt.Sprintf("%s: %d devices", path, len(cfg.Devices)), nil, started)
}

// refusal is why the configuration file with stamp is not in use.
type refusal struct {
	reason string
	stamp  config.Stamp
}
