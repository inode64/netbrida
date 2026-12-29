// Package unifi manages adopted access points, switches and gateways through UniFi Network.
package unifi

import (
	"context"
	"fmt"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/unificlient"
)

// Kind describes the families selected explicitly in the configuration.
func Kind() action.Kind {
	return action.Kind{Kind: config.KindUniFi, Families: []string{"ap", "switch", "gateway"}, Resolve: resolve}
}

func resolve(context.Context, *config.Config, string, *config.Device) (string, error) {
	return "", fmt.Errorf("%w: a UniFi device needs its family", config.ErrInvalid)
}

// Specs lists the UniFi functions offered through both the CLI and MCP.
func Specs() []*action.Spec {
	return []*action.Spec{
		uniform.CheckSpec(
			config.KindUniFi,
			nil,
			" UniFi: check the controller and find this device on its site via web.",
			check,
		),
		uniform.UptimeSpec(config.KindUniFi, nil, " UniFi: latest measurement at the controller.", with(uptime)),
		uniform.InterfacesSpec(config.KindUniFi, nil, " UniFi: physical ports where reported.", with(interfaces)),
		read("ssids", "List the SSIDs reported by this access point in a local session.", ssids, "ap"),
		read(
			"port-profiles",
			"Read explicit local port settings, profiles and native VLANs.",
			profiles,
			"switch",
			"gateway",
		),
		read("radio", "Read operating channels, bands and channel widths.", radio),
		read("poe", "Read PoE state and reported power per port.", poe),
		read("clients", "List clients directly attached to this device.", clients),
		read("statistics", "Read CPU, memory and uplink rates.", statistics),
		read("uplink", "Show the upstream device and link rates where known.", uplink),
		read("neighbors", "Show LLDP neighbors from a local controller session.", neighbors),
		change(
			"adopt",
			"Adopt the configured pending MAC into this site and wait until online.",
			config.LevelAdmin,
			adopt,
		),
		change(
			paramName,
			"Set the display name in the local controller and read it back.",
			config.LevelWrite,
			rename,
			requiredText(paramName, "New display name, 1 to 64 printable characters."),
		),
		change(
			"locate",
			"Turn the locate LED on or off through a local controller session.",
			config.LevelWrite,
			locate,
			requiredText(paramState, "Locate LED mode: on or off."),
		),
		change(
			"firmware",
			"Apply the update offered by the local controller and verify a different running version.",
			config.LevelAdmin,
			firmware,
			requiredText(paramFrom, "Exact current firmware version from status."),
		),
		change("reboot", "Restart once and wait for a shorter uptime.", config.LevelAdmin, with(reboot)),
		change("poe-cycle", "Interrupt power on one powered port and verify its return.", config.LevelWrite, poeCycle,
			action.Param{Name: paramPort, Description: "Physical port index.", Type: action.Integer, Required: true}),
		read("status", "Show adoption state, address, model, firmware and whether an update is available.", status),
	}
}

func requiredText(name, description string) action.Param {
	return action.Param{Name: name, Description: description, Type: action.String, Required: true}
}

type operation func(context.Context, *action.Request, *unificlient.Client, *unificlient.Device) error

func read(name, summary string, run operation, families ...string) *action.Spec {
	return &action.Spec{
		Kind:     config.KindUniFi,
		Name:     name,
		Summary:  summary,
		Families: families,
		Change:   nil,
		Level:    config.LevelRead,
		Params:   nil,
		Run:      with(run),
	}
}

func open(ctx context.Context, req *action.Request) (*unificlient.Client, error) {
	return unificlient.Open(ctx, req.Config.UniFi[req.Device.UniFi.Controller], req.Masker)
}

func with(run operation) uniform.Run {
	return func(ctx context.Context, req *action.Request) error {
		return action.Keep(
			ctx,
			req,
			"unifi",
			func(ctx context.Context) (*unificlient.Client, error) { return open(ctx, req) },
			func(client *unificlient.Client) error {
				dev, err := client.Device(ctx, req.Device.UniFi.MAC)
				if err != nil {
					return err
				}

				return run(ctx, req, client, dev)
			},
		)
	}
}

func check(ctx context.Context, req *action.Request) error {
	via, err := uniform.CheckVia(req, uniform.ViaWeb)
	if err != nil {
		return err
	}

	if via != uniform.ViaWeb {
		return uniform.NoCheck(req, via)
	}

	client, err := open(ctx, req)
	if err != nil {
		return err
	}

	version, err := client.Version(ctx)
	if err == nil {
		_, err = client.Device(ctx, req.Device.UniFi.MAC)
	}

	err = action.Logout(ctx, err, client.Close)
	if err == nil {
		req.Printf("%s: UniFi Network %s accepted access to the device", req.Name, version)
	}

	return err
}

func status(_ context.Context, req *action.Request, _ *unificlient.Client, dev *unificlient.Device) error {
	req.Printf("state: %s", dev.State)
	req.Printf("mac: %s", dev.MAC)
	req.Printf("ip: %s", dev.IP)
	uniform.PrintSystem(req, system(dev))
	req.Printf("firmware update available: %t", dev.Upgrade)

	if dev.Locating != nil {
		req.Printf("locating: %t", *dev.Locating)
	}

	return nil
}

func uptime(ctx context.Context, req *action.Request, client *unificlient.Client, dev *unificlient.Device) error {
	err := client.Statistics(ctx, dev)
	if err != nil {
		return err
	}

	uniform.PrintSystem(req, system(dev))

	return nil
}

func system(dev *unificlient.Device) uniform.System {
	result := uniform.System{Name: dev.Name, Model: dev.Model, Firmware: dev.Firmware, Serial: dev.Serial, Uptime: ""}
	if dev.Uptime != nil {
		result.Uptime = uniform.Duration(*dev.Uptime)
	}

	return result
}
