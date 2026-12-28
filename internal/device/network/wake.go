package network

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/hostlookup"
)

const (
	paramBroadcast = "broadcast"
	paramDryRun    = "dry_run"
	paramUDPPort   = "port"
	wakePort       = 9
	magicCopies    = 16
	magicHeader    = 6
)

type wakeFunctions struct {
	network *functions
	send    func(context.Context, netip.AddrPort, []byte) error
	subnets func() ([]netip.Prefix, error)
}

func (f *functions) wakeSpec() *action.Spec {
	return (&wakeFunctions{network: f, send: sendMagicPacket, subnets: wakeSubnets}).spec()
}

func (w *wakeFunctions) spec() *action.Spec {
	result := spec("wake", "Send one Wake-on-LAN magic packet to a full MAC, or resolve an IP from the same "+
		"neighbor tables as resolve. Unknown or conflicting IP-to-MAC mappings are refused. UDP port 9 by default. "+
		"The target must have Wake-on-LAN enabled. Sending does not confirm wake-up. dry_run sends no packet.", w.wake,
		slices.Concat([]action.Param{
			param(
				paramIP,
				action.String,
				false,
				"IP or unique DHCP/DNS name to resolve to one MAC; DHCP names supply their recorded MAC.",
			),
			param(paramMAC, action.String, false, "Full 48-bit unicast MAC, instead of ip; fragments are refused."),
			param(paramBroadcast, action.String, false, "IPv4 destination, normally the target LAN broadcast. "+
				"Default: local subnet broadcast for ip, or 255.255.255.255 for mac. Required for a nonlocal IP."),
			param(paramUDPPort, action.Integer, false, "Destination UDP port (default 9)."),
			param(paramDryRun, action.Boolean, false, "Resolve and show the packet destination without sending it."),
			param(paramLocalOnly, action.Boolean, false, "With ip, read only the local ARP cache, without SNMP."),
		}, switchSelection(), []action.Param{locateParallel().param("Switches asked for ip"), jsonParam()})...)
	result.Change = &action.Change{
		Asked: func(args action.Args) bool { return !args.Bool(paramDryRun) },
		Level: config.LevelWrite,
	}

	return result
}

type wakeReport struct {
	IP          string   `json:"ip,omitempty"`
	MAC         string   `json:"mac"`
	Destination string   `json:"destination"`
	Notes       []string `json:"notes"`
	Bytes       int      `json:"bytes"`
	Sent        bool     `json:"sent"`
}

func (w *wakeFunctions) wake(ctx context.Context, req *action.Request) error {
	addr, hardware, err := wakeTarget(ctx, req)
	if err != nil {
		return err
	}

	port, err := bounded(req, paramUDPPort, wakePort, config.MaxPort)
	if err != nil {
		return err
	}

	destination, err := w.destination(addr, req.Args.String(paramBroadcast))
	if err != nil {
		return err
	}

	notes := []string{}
	if addr.IsValid() && len(hardware) == 0 {
		hardware, notes, err = w.resolve(ctx, req, addr)
		if err != nil {
			return err
		}
	}

	if ctx.Err() != nil {
		return fmt.Errorf("wake: %w", ctx.Err())
	}

	packet := magicPacket(hardware)
	endpoint := netip.AddrPortFrom(destination, uint16(port)) //nolint:gosec // bounded validated 1..65535.

	report := wakeReport{
		IP: "", MAC: hardware.String(), Destination: endpoint.String(),
		Bytes: len(packet), Notes: notes, Sent: false,
	}
	if addr.IsValid() {
		report.IP = addr.String()
	}

	if !req.Args.Bool(paramDryRun) {
		err = w.send(ctx, endpoint, packet)
		if err != nil {
			return err
		}

		report.Sent = true
	}

	return printWake(req, report)
}

func wakeTarget(ctx context.Context, req *action.Request) (netip.Addr, net.HardwareAddr, error) {
	args := req.Args

	address, mac := args.String(paramIP), args.String(paramMAC)
	if (address == "") == (mac == "") {
		return netip.Addr{}, nil, fmt.Errorf("%w: give exactly one of ip or mac", action.ErrArguments)
	}

	if address != "" {
		target, err := hostlookup.Lookup(ctx, req.LookupConfig(address), address)
		addr := target.IP

		if err != nil {
			return netip.Addr{}, nil, fmt.Errorf("%w: %w", action.ErrArguments, err)
		}

		if addr.IsUnspecified() || addr.IsMulticast() || addr.Zone() != "" {
			return netip.Addr{}, nil, fmt.Errorf("%w: ip must identify one host", action.ErrArguments)
		}

		if target.MAC != "" {
			hardware, macErr := wakeMAC(target.MAC)

			return addr, hardware, macErr
		}

		return addr, nil, nil
	}

	for _, name := range []string{paramLocalOnly, paramDevices, paramTag, paramParallel} {
		if args.Has(name) {
			return netip.Addr{}, nil, fmt.Errorf("%w: %s is only used with ip", action.ErrArguments, name)
		}
	}

	hardware, err := wakeMAC(mac)

	return netip.Addr{}, hardware, err
}

func wakeMAC(value string) (net.HardwareAddr, error) {
	digits := macSeparators.ReplaceAllString(strings.ToLower(value), "")

	hardware, err := hex.DecodeString(digits)
	if err != nil || len(hardware) != macOctets || hardware[0]&1 != 0 ||
		slices.Equal(hardware, make([]byte, macOctets)) {
		return nil, fmt.Errorf("%w: Wake-on-LAN needs a full nonzero 48-bit unicast MAC", action.ErrArguments)
	}

	return net.HardwareAddr(hardware), nil
}

func (w *wakeFunctions) resolve(
	ctx context.Context,
	req *action.Request,
	addr netip.Addr,
) (net.HardwareAddr, []string, error) {
	report, err := w.network.lookupAddresses(ctx, req, "", addr)
	if err != nil {
		return nil, nil, err
	}

	macs := []string{}
	for _, match := range report.Matches {
		macs = append(macs, match.MAC)
	}

	slices.Sort(macs)

	macs = slices.Compact(macs)
	if len(macs) != 1 {
		return nil, report.Notes, fmt.Errorf(
			"%w: IP has %d distinct cached MAC addresses; supply the verified full mac",
			action.ErrArguments,
			len(macs),
		)
	}

	hardware, err := wakeMAC(macs[0])

	return hardware, report.Notes, err
}

func magicPacket(hardware net.HardwareAddr) []byte {
	packet := make([]byte, magicHeader+magicCopies*macOctets)
	for index := range magicHeader {
		packet[index] = 0xff
	}

	for index := range magicCopies {
		copy(packet[magicHeader+index*macOctets:], hardware)
	}

	return packet
}

func printWake(req *action.Request, report wakeReport) error {
	if req.Args.Bool(paramJSON) {
		return uniform.PrintJSON(req, report)
	}

	if report.Sent {
		req.Printf(
			"Sent %d-byte Wake-on-LAN packet for %s to %s; wake-up is not confirmed.",
			report.Bytes,
			report.MAC,
			report.Destination,
		)
	} else {
		req.Printf(
			"Dry run: would send %d-byte Wake-on-LAN packet for %s to %s.",
			report.Bytes,
			report.MAC,
			report.Destination,
		)
	}

	return req.Err()
}
