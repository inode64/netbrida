package network

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/inode64/netbrida/internal/action"
)

// SADP is the discovery protocol of Hikvision cameras and recorders: an XML inquiry sent to a multicast
// group, answered with a ProbeMatch per device.
const (
	sadpGroup    = "239.255.255.250"
	sadpPort     = 37020
	serialLength = 40
	readBuffer   = 65535
)

var sadpField = regexp.MustCompile(`<(\w+)>([^<]*)</\w+>`)

// probe is a SADP inquiry with a new random UUID, in capitals as the Hikvision tool sends it.
func probe() []byte {
	return []byte(`<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>` + strings.ToUpper(uuid.NewV4().String()) +
		`</Uuid><Types>inquiry</Types></Probe>`)
}

// sadpDevice is what one device tells about itself.
type sadpDevice struct {
	fields map[string]string
	local  string
	source string
}

// parseMatch reads a ProbeMatch; other messages, such as the inquiries of other hosts, are ignored.
func parseMatch(data []byte, local, source string) (sadpDevice, bool) {
	text := strings.ToValidUTF8(string(data), "�")
	if !strings.Contains(text, "<ProbeMatch>") {
		return sadpDevice{fields: nil, local: "", source: ""}, false
	}

	fields := map[string]string{}

	for _, match := range sadpField.FindAllStringSubmatch(text, -1) {
		if _, seen := fields[match[1]]; !seen {
			fields[match[1]] = match[2]
		}
	}

	return sadpDevice{fields: fields, local: local, source: source}, true
}

// key identifies a device by its MAC, or by the address it answered from.
func (d sadpDevice) key() string { return cmp.Or(d.fields["MAC"], d.source) }

func (d sadpDevice) line() string {
	serial := []rune(d.fields["DeviceSN"])

	return strings.Join([]string{
		d.local, d.fields["IPv4Address"], d.fields["MAC"], d.fields["DeviceDescription"], d.fields["DeviceType"],
		d.fields["SoftwareVersion"], d.fields["DSPVersion"], d.fields["Activated"],
		string(serial[:min(len(serial), serialLength)]),
	}, " | ")
}

func (f *functions) sadpSpec() *action.Spec {
	return spec("sadp", "Discover Hikvision cameras and recorders with SADP, read only: send the inquiry to "+
		"239.255.255.250:37020 from each local interface and show local address | IPv4 | MAC | model | "+
		"type | firmware | DSP | activated | serial of every device that answers.", f.sadp,
		param("local", action.Lines, false, "Local IPv4 addresses to ask from, one per line "+
			"(default: every interface with multicast)."),
		param("wait", action.Integer, false, "Seconds to wait for answers on each interface (default 4, at most 30)."))
}

func (*functions) sadp(ctx context.Context, req *action.Request) error {
	wait, err := bounded(req, "wait", 4, 30) //nolint:mnd // Seconds; see the parameter.
	if err != nil {
		return err
	}

	locals, err := interfaces(req.Args.Lines("local"))
	if err != nil {
		return err
	}

	devices := map[string]sadpDevice{}

	for _, local := range locals {
		err = discover(ctx, local, time.Duration(wait)*time.Second, devices)
		if err != nil {
			return err
		}
	}

	found := make([]sadpDevice, 0, len(devices))
	for _, device := range devices {
		found = append(found, device)
	}

	slices.SortFunc(found, func(left, right sadpDevice) int {
		return cmp.Or(compareAddress(left.fields["IPv4Address"], right.fields["IPv4Address"]),
			strings.Compare(left.key(), right.key()))
	})

	for _, device := range found {
		req.Printf("%s", device.line())
	}

	req.Printf("%d devices answered", len(found))

	return nil
}

func compareAddress(left, right string) int {
	leftAddress, leftErr := netip.ParseAddr(left)
	rightAddress, rightErr := netip.ParseAddr(right)

	if leftErr != nil || rightErr != nil {
		return strings.Compare(left, right)
	}

	return leftAddress.Compare(rightAddress)
}

// localInterface is an interface to ask from and its address, which labels the answers.
type localInterface struct {
	iface   *net.Interface
	address string
}

var errNoInterface = errors.New("no interface")

// interfaces finds the interfaces of the given local addresses, or every interface that is up, not a
// loopback and supports multicast.
func interfaces(addresses []string) ([]localInterface, error) {
	all, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}

	var locals []localInterface

	for index := range all {
		iface := &all[index]
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagMulticast == 0 {
			continue
		}

		address, found := pick(iface, addresses)
		if found {
			locals = append(locals, localInterface{iface: iface, address: address})
		}
	}

	for _, address := range addresses {
		if !slices.ContainsFunc(locals, func(local localInterface) bool { return local.address == address }) {
			return nil, fmt.Errorf("%w: %s is not a local address of an interface with multicast",
				action.ErrArguments, address)
		}
	}

	if len(locals) == 0 {
		return nil, fmt.Errorf("%w with IPv4 and multicast", errNoInterface)
	}

	return locals, nil
}

// pick returns the address of iface to ask from: one of wanted, or with none wanted its first IPv4
// address when it is not a loopback.
func pick(iface *net.Interface, wanted []string) (string, bool) {
	for _, address := range ipv4Addresses(iface) {
		if slices.Contains(wanted, address) || (len(wanted) == 0 && iface.Flags&net.FlagLoopback == 0) {
			return address, true
		}
	}

	return "", false
}

func ipv4Addresses(iface *net.Interface) []string {
	addresses, err := iface.Addrs()
	if err != nil {
		return nil
	}

	var list []string

	for _, address := range addresses {
		network, isIP := address.(*net.IPNet)
		if isIP && network.IP.To4() != nil {
			list = append(list, network.IP.String())
		}
	}

	return list
}

// discover sends the inquiry through one interface and collects the answers until wait passes. The socket
// listens on the SADP port of every address, so it gets the answers whether devices send them to the group
// or straight back; the multicast TTL of 1 keeps the inquiry in the local network, where SADP works.
func discover(ctx context.Context, local localInterface, wait time.Duration, devices map[string]sadpDevice) error {
	group := &net.UDPAddr{IP: net.ParseIP(sadpGroup), Port: sadpPort, Zone: ""}

	conn, err := net.ListenMulticastUDP("udp4", local.iface, group)
	if err != nil {
		return fmt.Errorf("sadp on %s: %w", local.address, err)
	}

	defer conn.Close() //nolint:errcheck // UDP; nothing is lost on close.

	_, err = conn.WriteToUDP(probe(), group)
	if err != nil {
		return fmt.Errorf("sadp on %s: %w", local.address, err)
	}

	deadline := time.Now().Add(wait)
	if limit, has := ctx.Deadline(); has && limit.Before(deadline) {
		deadline = limit
	}

	err = conn.SetReadDeadline(deadline)
	if err != nil {
		return fmt.Errorf("sadp on %s: %w", local.address, err)
	}

	buffer := make([]byte, readBuffer)

	for ctx.Err() == nil {
		size, source, readErr := conn.ReadFromUDP(buffer)
		if errors.Is(readErr, os.ErrDeadlineExceeded) {
			return nil
		}

		if readErr != nil {
			return fmt.Errorf("sadp on %s: %w", local.address, readErr)
		}

		if device, isMatch := parseMatch(buffer[:size], local.address, source.IP.String()); isMatch {
			devices[device.key()] = device
		}
	}

	return fmt.Errorf("sadp: %w", ctx.Err())
}
