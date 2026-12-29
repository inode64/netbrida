package unifi

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/transport/unificlient"
)

const (
	paramFrom   = "from"
	waitUpgrade = 15 * time.Minute
)

func firmware(ctx context.Context, req *action.Request) error {
	version := req.Args.String(paramFrom)
	if version == "" || strings.ContainsAny(version, " \t\r\n") {
		return fmt.Errorf("%w: from must give the currently installed firmware version", action.ErrArguments)
	}

	err := localSession(req)
	if err != nil {
		return err
	}

	return with(upgrade)(ctx, req)
}

func upgrade(ctx context.Context, req *action.Request, client *unificlient.Client, dev *unificlient.Device) error {
	if dev.State != online || !dev.Upgrade {
		return fmt.Errorf("%w: need an online device with an available firmware update", action.ErrUnsupported)
	}

	if dev.Firmware != req.Args.String(paramFrom) {
		return fmt.Errorf("%w: installed firmware differs from the requested starting version", action.ErrArguments)
	}

	return verify(ctx, req, waitUpgrade, client.Upgrade(ctx, dev), func(ctx context.Context) (bool, error) {
		fresh, err := client.Device(ctx, dev.MAC)
		if err != nil {
			return false, err
		}

		return fresh.State == online && fresh.Firmware != "" && fresh.Firmware != dev.Firmware, nil
	})
}
