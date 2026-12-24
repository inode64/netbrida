package network

import (
	"context"
	"net/url"
	"os"
	"path/filepath"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/filelock"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

// locksDir is the directory, in that of the state, of the locks of the switches.
const locksDir = "locks"

// switchReader reads the tables of one switch.
type switchReader struct {
	agent       snmpclient.Agent
	state, host string
}

func (f *functions) openSwitch(req *action.Request, item member, options *snmpclient.Options) switchReader {
	host, _ := splitAddress(item.device.Address)

	return switchReader{agent: f.connect(host, options), state: req.State(), host: host}
}

// turn waits until no other netbrida reads the forwarding table of the switch, and keeps the others out until
// the returned function runs. The agents of several TP-Link switches have one cursor for that table whoever
// asks: of two walks at once each gets half of the rows, without an error. The other tables do not have it.
func (s *switchReader) turn(ctx context.Context) (func(), error) {
	dir := filepath.Join(s.state, locksDir)

	var release func()

	err := os.MkdirAll(dir, filelock.StateDirMode)
	if err == nil {
		release, err = filelock.Wait(ctx, filepath.Join(dir, url.PathEscape(s.host)+".lock"))
	}

	switch {
	case err == nil:
		return release, nil
	case ctx.Err() != nil:
		return nil, err
	default:
		// Whoever cannot write the state directory can still ask where a device is.
		return func() {}, nil
	}
}
