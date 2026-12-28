package network

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/hostlookup"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

const (
	// smallestPrefix bounds each network to 1024 addresses and maxAddresses a whole sweep, so a typo such
	// as /8 does not flood the network.
	smallestPrefix = 22
	maxAddresses   = 4096
	// pointToPoint is the prefix from which every address is a host.
	pointToPoint = 31
	ipv4Bits     = 32
)

// The parameters of snmp-sweep.
const (
	paramNetworks    = "networks"
	paramTimeout     = "timeout"
	paramConcurrency = "concurrency"
)

// The objects a sweep reads: sysObjectID, sysName and sysDescr.
const (
	sysObjectID = ".1.3.6.1.2.1.1.2.0"
	sysName     = ".1.3.6.1.2.1.1.5.0"
	sysDescr    = ".1.3.6.1.2.1.1.1.0"
)

// addresses expands IPv4 networks in CIDR form, or single addresses, into their host addresses: without
// the network and broadcast addresses below /31. Host bits in a network are ignored.
func addresses(networks []string) ([]netip.Addr, error) {
	seen := map[netip.Addr]bool{}

	var list []netip.Addr

	for _, network := range networks {
		prefix, err := parseNetwork(strings.TrimSpace(network))
		if err != nil {
			return nil, err
		}

		first, size := prefix.Addr(), 1<<(ipv4Bits-prefix.Bits())
		address := first

		for index := range size {
			if prefix.Bits() < pointToPoint && (index == 0 || index == size-1) {
				address = address.Next()

				continue
			}

			if !seen[address] {
				seen[address] = true

				list = append(list, address)
			}

			address = address.Next()
		}

		if len(list) > maxAddresses {
			return nil, fmt.Errorf("%w: more than %d addresses in one sweep", action.ErrArguments, maxAddresses)
		}
	}

	return list, nil
}

func parseNetwork(network string) (netip.Prefix, error) {
	if !strings.Contains(network, "/") {
		address, err := netip.ParseAddr(network)
		if err != nil || !address.Is4() {
			return netip.Prefix{}, fmt.Errorf("%w: %q is not an IPv4 address or network", action.ErrArguments, network)
		}

		return netip.PrefixFrom(address, ipv4Bits), nil
	}

	prefix, err := netip.ParsePrefix(network)
	if err != nil || !prefix.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("%w: %q is not an IPv4 network such as 192.0.2.0/24",
			action.ErrArguments, network)
	}

	if prefix.Bits() < smallestPrefix {
		return netip.Prefix{}, fmt.Errorf("%w: %s is larger than /%d", action.ErrArguments, network, smallestPrefix)
	}

	return prefix.Masked(), nil
}

func (f *functions) sweepSpec() *action.Spec {
	return spec("snmp-sweep", "Sweep IPv4 networks with SNMP v2c, read only: a GET of sysObjectID, sysName and "+
		"sysDescr to every address, many at once, with the community of the configuration. Shows "+
		"address|sysObjectID|sysName|sysDescr for each agent that answers.", f.sweep,
		param(paramNetworks, action.Lines, true, "IPv4 networks, /22 or smaller, such as 192.0.2.0/24, or "+
			"single addresses or unique DHCP/DNS names; one per line."),
		param(paramTimeout, action.Integer, false, "Seconds to wait for each address (default 1, at most 10)."),
		param(paramConcurrency, action.Integer, false, "Addresses queried at once (default 64, at most 256)."))
}

func (f *functions) sweep(ctx context.Context, req *action.Request) error {
	timeout, err := bounded(req, paramTimeout, 1, 10) //nolint:mnd // Seconds; see the parameter.
	if err != nil {
		return err
	}

	workers, err := bounded(req, paramConcurrency, 64, 256) //nolint:mnd // See the parameter.
	if err != nil {
		return err
	}

	networks := slices.Clone(req.Args.Lines(paramNetworks))
	for index, value := range networks {
		if !strings.Contains(value, "/") {
			value = strings.TrimSpace(value)

			target, lookupErr := hostlookup.Lookup(ctx, req.LookupConfig(value), value)
			if lookupErr != nil {
				return lookupErr
			}

			networks[index] = target.IP.String()
		}
	}

	list, err := addresses(networks)
	if err != nil {
		return err
	}

	secret, err := req.SNMPCommunity()
	if err != nil {
		return err
	}

	options := &snmpclient.Options{
		Community: secret, Timeout: time.Duration(timeout) * time.Second, Retries: 0, Port: 0,
	}

	answers := f.query(ctx, req, list, options, workers)

	for _, answer := range answers {
		req.Printf("%s", answer)
	}

	req.Printf("%d of %d addresses answered", len(answers), len(list))

	return ctx.Err() //nolint:wrapcheck // A cancelled sweep reports the context error as is.
}

// query asks every address with workers goroutines and returns the answers in address order, telling how
// far it got about twenty times along the way.
func (f *functions) query(
	ctx context.Context, req *action.Request, list []netip.Addr, options *snmpclient.Options, workers int,
) []string {
	answers := make([]string, len(list))
	step := max(len(list)/statusSteps, 1)

	var asked, answered atomic.Int64

	forEach(ctx, len(list), workers, func(index int) {
		answers[index] = f.identify(ctx, list[index], options)
		if answers[index] != "" {
			answered.Add(1)
		}

		if done := asked.Add(1); done%int64(step) == 0 {
			req.Statusf("%d of %d addresses asked, %d answered", done, len(list), answered.Load())
		}
	})

	return slices.DeleteFunc(answers, func(answer string) bool { return answer == "" })
}

// identify returns address|sysObjectID|sysName|sysDescr, or nothing when the address does not answer.
func (f *functions) identify(ctx context.Context, address netip.Addr, options *snmpclient.Options) string {
	variables, err := f.connect(address.String(), options).Get(ctx, sysObjectID, sysName, sysDescr)
	if err != nil {
		return ""
	}

	values := map[string]string{}

	for _, variable := range variables {
		value := variable.Text()
		if variable.Type == snmpclient.TagOID {
			// With a leading dot, as snmpget -On prints it and LibreNMS definitions write sysObjectID.
			value = "." + value
		}

		values["."+variable.OID] = value
	}

	return strings.Join([]string{address.String(), values[sysObjectID], values[sysName], values[sysDescr]}, "|")
}
