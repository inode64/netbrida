package unificlient

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
)

// Rename sends only the display name. Returning the full device record could overwrite unrelated settings.
func (c *Client) Rename(ctx context.Context, dev *Device, name string) error {
	if c.api != nil {
		return errors.ErrUnsupported
	}

	const idLength = 24
	if len(dev.objectID) != idLength {
		return ErrUnexpected
	}

	_, err := hex.DecodeString(dev.objectID)
	if err != nil {
		return ErrUnexpected
	}

	return c.wire.request(
		ctx,
		http.MethodPut,
		c.path+"/rest/device/"+dev.objectID,
		map[string]string{"name": name},
		nil,
	)
}

// Locate controls the identification LED, leaving the permanent LED setting alone.
func (c *Client) Locate(ctx context.Context, dev *Device, enabled bool) error {
	if c.api != nil {
		return errors.ErrUnsupported
	}

	cmd := "unset-locate"
	if enabled {
		cmd = "set-locate"
	}

	return c.command(ctx, dev.MAC, cmd, 0)
}

// Upgrade requests the release offered by the controller for this device.
func (c *Client) Upgrade(ctx context.Context, dev *Device) error {
	if c.api != nil {
		return errors.ErrUnsupported
	}

	return c.command(ctx, dev.MAC, "upgrade", 0)
}
