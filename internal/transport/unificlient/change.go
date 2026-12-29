package unificlient

import (
	"context"
	"fmt"
	"slices"

	"github.com/filipowm/go-unifi/v2/unifi/official"

	"github.com/inode64/netbrida/internal/config"
)

// Restart requests one reboot. The caller must observe a fresh uptime.
func (c *Client) Restart(ctx context.Context, dev *Device) error {
	if c.api == nil {
		return c.command(ctx, dev.MAC, "restart", 0)
	}

	err := c.api.Devices().ExecuteAdoptedAction(ctx, c.site, dev.id, official.DeviceActionRequest{Action: "RESTART"})
	if err != nil {
		return fmt.Errorf("restart: %w", err)
	}

	return nil
}

// Cycle requests a single PoE interruption at the controller's physical port index.
func (c *Client) Cycle(ctx context.Context, dev *Device, index int) error {
	if c.api == nil {
		return c.command(ctx, dev.MAC, "power-cycle", index)
	}

	if index < 1 || index > config.MaxPort {
		return ErrUnexpected
	}

	err := c.api.Devices().
		ExecutePortAction(ctx, c.site, dev.id, int32(index), official.PortActionRequest{Action: "POWER_CYCLE"})
	if err != nil {
		return fmt.Errorf("PoE cycle: %w", err)
	}

	return nil
}

func (c *Client) command(ctx context.Context, mac, cmd string, index int) error {
	data := map[string]any{"cmd": cmd, "mac": mac}
	if index != 0 {
		data["port_idx"] = index
	}

	return c.wire.Post(ctx, c.path+"/cmd/devmgr", data, nil)
}

// Pending checks eligibility for this site, since the official pending list spans sites.
func (c *Client) Pending(ctx context.Context, mac string) error {
	if c.api == nil {
		return c.localPending(ctx, mac)
	}

	for item, err := range c.api.Devices().ListPendingAll(ctx, "") {
		if err != nil {
			return fmt.Errorf("pending: %w", err)
		}

		addr, ok := config.EthernetMAC(item.MacAddress)
		if ok && mac == addr && item.State == "PENDING_ADOPTION" && item.Supported &&
			slices.Contains(item.AdoptionTargetSiteIds, c.site) {
			return nil
		}
	}

	return ErrMissing
}

const pendingState = 2

// Adopt respects the controller's device limit.
func (c *Client) Adopt(ctx context.Context, mac string) error {
	if c.api == nil {
		return c.command(ctx, mac, "adopt", 0)
	}

	_, err := c.api.Devices().
		Adopt(ctx, c.site, official.DeviceAdoptionRequest{MacAddress: mac, IgnoreDeviceLimit: false})
	if err != nil {
		return fmt.Errorf("adopt: %w", err)
	}

	return nil
}

func (c *Client) localPending(ctx context.Context, mac string) error {
	rows, err := readRows[localDevice](ctx, c, "/stat/device")
	if err != nil {
		return err
	}

	for i := range rows {
		row := &rows[i]

		addr, ok := config.EthernetMAC(row.MAC)
		if ok && mac == addr && !row.Adopted && row.State != nil && *row.State == pendingState {
			return nil
		}
	}

	return ErrMissing
}
