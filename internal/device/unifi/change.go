package unifi

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/sleep"
	"github.com/inode64/netbrida/internal/transport/unificlient"
)

const (
	paramPort  = "port"
	pollEvery  = 2 * time.Second
	waitReboot = 5 * time.Minute
	waitPoE    = time.Minute
	online     = "ONLINE"
)

func change(
	name, summary string,
	level config.Level,
	run func(context.Context, *action.Request) error,
	params ...action.Param,
) *action.Spec {
	return &action.Spec{
		Kind:     config.KindUniFi,
		Name:     name,
		Summary:  summary,
		Families: nil,
		Change:   nil,
		Level:    level,
		Params:   params,
		Run:      run,
	}
}

func adopt(ctx context.Context, req *action.Request) error {
	client, err := open(ctx, req)
	if err != nil {
		return err
	}

	mac := req.Device.UniFi.MAC

	err = client.Pending(ctx, mac)
	if err == nil {
		err = verify(ctx, req, waitReboot, client.Adopt(ctx, mac), func(ctx context.Context) (bool, error) {
			dev, readErr := client.Device(ctx, mac)
			if errors.Is(readErr, unificlient.ErrMissing) {
				return false, nil
			}

			return readErr == nil && dev.State == online, readErr
		})
	}

	return action.Logout(ctx, err, client.Close)
}

func reboot(ctx context.Context, req *action.Request, client *unificlient.Client, dev *unificlient.Device) error {
	err := client.Statistics(ctx, dev)
	if err != nil {
		return err
	}

	if dev.State != online || dev.Uptime == nil || *dev.Uptime <= 0 {
		return fmt.Errorf("%w: need an online device with known uptime", unificlient.ErrUnexpected)
	}

	return verify(ctx, req, waitReboot, client.Restart(ctx, dev), func(ctx context.Context) (bool, error) {
		fresh, readErr := client.Device(ctx, dev.MAC)
		if readErr != nil {
			return false, readErr
		}

		if fresh.State != online {
			return false, nil
		}

		readErr = client.Statistics(ctx, fresh)

		return fresh.Uptime != nil && *fresh.Uptime >= 0 && *fresh.Uptime < *dev.Uptime, readErr
	})
}

func poeCycle(ctx context.Context, req *action.Request) error {
	index := req.Args.Int(paramPort)
	if index < 1 || index > config.MaxPort {
		return fmt.Errorf("%w: port must be 1..%d", action.ErrArguments, config.MaxPort)
	}

	return with(cycle)(ctx, req)
}

func cycle(ctx context.Context, req *action.Request, client *unificlient.Client, dev *unificlient.Device) error {
	index := req.Args.Int(paramPort)

	err := client.Details(ctx, dev)
	if err != nil {
		return err
	}

	if dev.State != online || power(dev, index) != "UP" {
		return fmt.Errorf("%w: port %d must be supplying power", action.ErrArguments, index)
	}

	lost := false

	return verify(ctx, req, waitPoE, client.Cycle(ctx, dev, index), func(ctx context.Context) (bool, error) {
		fresh, readErr := client.Device(ctx, dev.MAC)
		if readErr != nil {
			return false, readErr
		}

		readErr = client.Details(ctx, fresh)
		if readErr != nil {
			return false, readErr
		}

		state := power(fresh, index)
		lost = lost || state == "DOWN"

		return lost && state == "UP", nil
	})
}

func power(dev *unificlient.Device, index int) string {
	for _, port := range dev.Ports {
		if port.Index == index {
			return port.PoE
		}
	}

	return ""
}

// verify never repeats a change, even if the request times out before a reply arrives.
func verify(
	ctx context.Context,
	req *action.Request,
	limit time.Duration,
	sent error,
	read func(context.Context) (bool, error),
) error {
	if sent != nil {
		return fmt.Errorf("UniFi change not verified: %w", sent)
	}

	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()

	req.Statusf("%s: sent, waiting for the controller to report the change", req.Name)

	for {
		done, err := read(ctx)
		if err == nil && done {
			req.Printf("%s: change verified", req.Name)

			return nil
		}

		if err == nil {
			err = sleep.For(ctx, pollEvery)
		}

		if err != nil {
			return fmt.Errorf("UniFi change not verified: %w", err)
		}
	}
}
