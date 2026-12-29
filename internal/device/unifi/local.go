package unifi

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/transport/unificlient"
)

const (
	paramName  = "name"
	paramState = "state"
	waitLED    = time.Minute
)

func localSession(req *action.Request) error {
	cfg := req.Config.UniFi[req.Device.UniFi.Controller]
	if cfg == nil || cfg.PasswordFile == "" {
		return fmt.Errorf("%w: requires a local UniFi session", action.ErrUnsupported)
	}

	return nil
}

func rename(ctx context.Context, req *action.Request) error {
	const maxName = 64

	name := req.Args.String(paramName)
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > maxName ||
		strings.Join(strings.Fields(name), " ") != name ||
		strings.IndexFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return fmt.Errorf(
			"%w: need 1 to %d printable characters separated by single spaces",
			action.ErrArguments,
			maxName,
		)
	}

	err := localSession(req)
	if err != nil {
		return err
	}

	return with(setName)(ctx, req)
}

func setName(ctx context.Context, req *action.Request, client *unificlient.Client, dev *unificlient.Device) error {
	name := req.Args.String(paramName)
	if dev.Name == name {
		req.Printf("%s: name unchanged", req.Name)

		return nil
	}

	err := client.Rename(ctx, dev, name)
	if err != nil {
		return fmt.Errorf("UniFi name not verified: %w", err)
	}

	fresh, err := client.Device(ctx, dev.MAC)
	if err != nil {
		return fmt.Errorf("UniFi name not verified: %w", err)
	}

	if fresh.Name != name {
		return fmt.Errorf("%w: UniFi name not verified", unificlient.ErrUnexpected)
	}

	req.Printf("%s: name verified", req.Name)

	return nil
}

func locate(ctx context.Context, req *action.Request) error {
	state := req.Args.String(paramState)
	if state != "on" && state != "off" {
		return fmt.Errorf("%w: state must be on or off", action.ErrArguments)
	}

	err := localSession(req)
	if err != nil {
		return err
	}

	return with(setLED)(ctx, req)
}

func setLED(ctx context.Context, req *action.Request, client *unificlient.Client, dev *unificlient.Device) error {
	if dev.State != online || dev.Locating == nil {
		return fmt.Errorf("%w: need an online device with locate state", action.ErrUnsupported)
	}

	enabled := req.Args.String(paramState) == "on"
	if *dev.Locating == enabled {
		req.Printf("%s: locate state unchanged", req.Name)

		return nil
	}

	return verify(ctx, req, waitLED, client.Locate(ctx, dev, enabled), func(ctx context.Context) (bool, error) {
		fresh, err := client.Device(ctx, dev.MAC)
		if err != nil {
			return false, err
		}

		if fresh.Locating == nil {
			return false, unificlient.ErrUnexpected
		}

		return *fresh.Locating == enabled, nil
	})
}
