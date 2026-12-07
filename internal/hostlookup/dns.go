// Package hostlookup resolves operational destinations through configured devices, local DHCP and DNS.
package hostlookup

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/inode64/netbrida/internal/config"
)

// ErrNotFound marks a name with no usable address or a disabled DNS lookup.
var ErrNotFound = errors.New("name has no address")

func dnsResolvers(settings config.DNS) ([]*net.Resolver, error) {
	if settings.Disabled {
		return nil, nil
	}

	if len(settings.Servers) == 0 {
		return []*net.Resolver{net.DefaultResolver}, nil
	}

	resolvers := make([]*net.Resolver, 0, len(settings.Servers))
	for _, server := range settings.Servers {
		endpoint, err := config.DNSEndpoint(server)
		if err != nil {
			return nil, err
		}

		resolver := new(net.Resolver)
		resolver.PreferGo = true
		resolver.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			var dialer net.Dialer

			conn, err := dialer.DialContext(ctx, network, endpoint)
			if err != nil {
				return nil, fmt.Errorf("DNS server %s: %w", endpoint, err)
			}

			return conn, nil
		}
		resolvers = append(resolvers, resolver)
	}

	return resolvers, nil
}

// Addresses asks the configured DNS servers in order, without falling back to system DNS when servers are set.
func Addresses(ctx context.Context, settings config.DNS, name string) ([]netip.Addr, error) {
	return lookupDNS(ctx, settings, func(ctx context.Context, resolver *net.Resolver) ([]netip.Addr, error) {
		addresses, err := resolver.LookupNetIP(ctx, "ip", name)
		for i := range addresses {
			addresses[i] = addresses[i].Unmap()
		}

		slices.SortFunc(addresses, netip.Addr.Compare)

		return slices.Compact(addresses), err
	})
}

// Names returns PTR names without trailing dots; PTR records are labels, not proof of device identity.
func Names(ctx context.Context, settings config.DNS, address string) ([]string, error) {
	return lookupDNS(ctx, settings, func(ctx context.Context, resolver *net.Resolver) ([]string, error) {
		names, err := resolver.LookupAddr(ctx, address)
		for i := range names {
			names[i] = strings.TrimSuffix(names[i], ".")
		}

		slices.Sort(names)

		return slices.Compact(names), err
	})
}

func lookupDNS[T any](
	ctx context.Context, settings config.DNS, lookup func(context.Context, *net.Resolver) ([]T, error),
) ([]T, error) {
	resolvers, err := dnsResolvers(settings)
	if err != nil {
		return nil, err
	}

	var failures []error

	for _, resolver := range resolvers {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("DNS lookup: %w", ctx.Err())
		}

		limited, cancel := context.WithTimeout(ctx, settings.Deadline())
		found, lookupErr := lookup(limited, resolver)

		cancel()

		if lookupErr == nil && len(found) > 0 {
			return found, nil
		}

		var dnsErr *net.DNSError

		missing := errors.As(lookupErr, &dnsErr) && dnsErr.IsNotFound
		if lookupErr != nil && !missing {
			failures = append(failures, lookupErr)
		}
	}

	if len(failures) == 0 {
		return nil, ErrNotFound
	}

	return nil, errors.Join(failures...)
}
