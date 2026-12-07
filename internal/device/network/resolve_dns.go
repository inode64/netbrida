package network

import (
	"context"
	"errors"
	"net"
	"slices"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/hostlookup"
)

// Reverse lookups must not turn a broad regex over lease history into an unbounded DNS scan.
const (
	maxReverseAddresses = 64
	reverseTimeout      = 10 * time.Second
	reverseWorkers      = 4
)

func resolveDNS(ctx context.Context, req *action.Request, entries []resolvedAddress, query *resolveQuery,
	notes *noter,
) []resolvedAddress {
	query.ptr = map[string][]string{}
	query.responses = []hostlookup.DNSResponse{}

	if req.Config.Global.DNS.Disabled {
		return entries
	}

	ctx, cancel := context.WithTimeout(ctx, reverseTimeout)
	defer cancel()

	if query.name != "" {
		addresses, responses, err := hostlookup.Addresses(ctx, req.Config.Global.DNS, query.name)
		dnsNote(notes, query.name, err)
		query.responses = append(query.responses, responses...)

		query.forward = map[string]bool{}
		for _, addr := range addresses {
			query.forward[addr.String()] = true
			entries = append(entries, dnsAddress(addr.String()))
		}
	}

	candidates := entries
	if query.pattern == nil {
		candidates = filterResolved(entries, *query)
	}

	var addresses []string
	for _, entry := range candidates {
		addresses = append(addresses, entry.IP)
	}

	if query.addr.IsValid() {
		addresses = append(addresses, query.addr.String())
	}

	slices.Sort(addresses)

	addresses = slices.Compact(addresses)
	if len(addresses) > maxReverseAddresses {
		notes.notef("reverse DNS limited to %d of %d addresses; narrow the query", maxReverseAddresses, len(addresses))
		addresses = addresses[:maxReverseAddresses]
	}

	ptr, responses := reverseNames(ctx, req, addresses, notes)
	query.ptr = ptr
	query.responses = append(query.responses, responses...)

	if ctx.Err() != nil {
		notes.notef("reverse DNS incomplete: %v", ctx.Err())
	}

	if query.addr.IsValid() && len(candidates) == 0 && len(query.ptr[query.addr.String()]) > 0 {
		entries = append(entries, dnsAddress(query.addr.String()))
	}

	return entries
}

func dnsAddress(address string) resolvedAddress {
	var entry resolvedAddress

	entry.IP, entry.Source, entry.Status = address, "dns", "resolved"

	return entry
}

func dnsNote(notes *noter, name string, err error) {
	if err == nil || errors.Is(err, hostlookup.ErrNotFound) {
		return
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return
	}

	notes.notef("DNS %s: %v", name, err)
}

func reverseNames(ctx context.Context, req *action.Request, addresses []string, notes *noter) (
	map[string][]string, []hostlookup.DNSResponse,
) {
	found := map[string][]string{}
	names := make([][]string, len(addresses))
	responses := make([][]hostlookup.DNSResponse, len(addresses))
	failures := make([]error, len(addresses))
	forEach(ctx, len(addresses), reverseWorkers, func(index int) {
		names[index], responses[index], failures[index] = hostlookup.Names(ctx, req.Config.Global.DNS, addresses[index])
	})

	for index, address := range addresses {
		dnsNote(notes, address, failures[index])

		if len(names[index]) > 0 {
			found[address] = names[index]
		}
	}

	return found, slices.Concat(responses...)
}
