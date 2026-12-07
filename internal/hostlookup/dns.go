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
	"sync"
	"sync/atomic"

	"github.com/inode64/netbrida/internal/config"
)

// ErrNotFound marks a name with no usable address or a disabled DNS lookup.
var ErrNotFound = errors.New("name has no address")

const systemResolver = "system"

// DNSResponse preserves one resolver's answers and failures, including answers shared by other resolvers.
// Server is the configured endpoint, or "system" when the system resolver chooses its own servers.
// Source is "local" and Server is empty when local data answered without contacting a DNS endpoint.
type DNSResponse struct {
	Server  string   `json:"server"`
	Source  string   `json:"source"`
	Query   string   `json:"query"`
	Type    string   `json:"type"`
	Error   string   `json:"error,omitempty"`
	Answers []string `json:"answers"`
}

type dnsResolver struct {
	resolver  *net.Resolver
	server    string
	contacted atomic.Bool
}

func dnsResolvers(settings config.DNS) ([]*dnsResolver, error) {
	if settings.Disabled {
		return nil, nil
	}

	if len(settings.Servers) == 0 {
		return []*dnsResolver{{resolver: net.DefaultResolver, server: systemResolver, contacted: atomic.Bool{}}}, nil
	}

	resolvers := make([]*dnsResolver, 0, len(settings.Servers))
	for _, server := range settings.Servers {
		endpoint, err := config.DNSEndpoint(server)
		if err != nil {
			return nil, err
		}

		entry := new(dnsResolver)
		entry.server, entry.resolver = endpoint, new(net.Resolver)
		entry.resolver.PreferGo = true
		entry.resolver.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			entry.contacted.Store(true)

			var dialer net.Dialer

			conn, err := dialer.DialContext(ctx, network, endpoint)
			if err != nil {
				return nil, fmt.Errorf("DNS server %s: %w", endpoint, err)
			}

			return conn, nil
		}
		resolvers = append(resolvers, entry)
	}

	return resolvers, nil
}

// Addresses returns the union of all configured resolvers' addresses and each resolver's separate response.
func Addresses(ctx context.Context, settings config.DNS, name string) ([]netip.Addr, []DNSResponse, error) {
	addresses, responses, err := lookupDNS(ctx, settings, name, "A/AAAA",
		func(ctx context.Context, resolver *net.Resolver) ([]netip.Addr, error) {
			found, lookupErr := resolver.LookupNetIP(ctx, "ip", name)
			for i := range found {
				found[i] = found[i].Unmap()
			}

			slices.SortFunc(found, netip.Addr.Compare)

			return slices.Compact(found), lookupErr
		})
	slices.SortFunc(addresses, netip.Addr.Compare)

	return slices.Compact(addresses), responses, err
}

// Names returns every resolver's PTR names without trailing dots; PTR records are descriptive labels only.
func Names(ctx context.Context, settings config.DNS, address string) ([]string, []DNSResponse, error) {
	names, responses, err := lookupDNS(ctx, settings, address, "PTR",
		func(ctx context.Context, resolver *net.Resolver) ([]string, error) {
			found, lookupErr := resolver.LookupAddr(ctx, address)
			for i := range found {
				found[i] = strings.TrimSuffix(found[i], ".")
			}

			slices.Sort(found)

			return slices.Compact(found), lookupErr
		})
	slices.Sort(names)

	return slices.Compact(names), responses, err
}

type dnsResult[T any] struct {
	err      error
	response DNSResponse
	values   []T
}

func lookupDNS[T any](
	ctx context.Context, settings config.DNS, query, kind string,
	lookup func(context.Context, *net.Resolver) ([]T, error),
) ([]T, []DNSResponse, error) {
	resolvers, err := dnsResolvers(settings)
	if err != nil {
		return nil, nil, err
	}

	results := make([]dnsResult[T], len(resolvers))

	var workers sync.WaitGroup
	for index, resolver := range resolvers {
		workers.Go(func() {
			limited, cancel := context.WithTimeout(ctx, settings.Deadline())
			defer cancel()

			results[index] = queryDNS(limited, resolver, query, kind, lookup)
		})
	}

	workers.Wait()

	values, responses, failures := []T{}, []DNSResponse{}, []error{}
	for _, result := range results {
		values = append(values, result.values...)

		responses = append(responses, result.response)
		if result.err != nil && !errors.Is(result.err, ErrNotFound) {
			failures = append(failures, fmt.Errorf("DNS %s: %w", result.response.Server, result.err))
		}
	}

	if ctx.Err() != nil {
		return values, responses, fmt.Errorf("DNS lookup: %w", ctx.Err())
	}

	if len(values) > 0 {
		return values, responses, nil
	}

	if len(failures) == 0 {
		return values, responses, ErrNotFound
	}

	return values, responses, errors.Join(failures...)
}

func queryDNS[T any](ctx context.Context, resolver *dnsResolver, query, kind string,
	lookup func(context.Context, *net.Resolver) ([]T, error),
) dnsResult[T] {
	found, err := lookup(ctx, resolver.resolver)

	response := DNSResponse{
		Server: resolver.server, Source: "dns", Query: query, Type: kind, Answers: []string{}, Error: "",
	}
	for _, value := range found {
		response.Answers = append(response.Answers, fmt.Sprint(value))
	}

	if resolver.server == systemResolver {
		response.Source = systemResolver
	} else if len(found) > 0 && !resolver.contacted.Load() {
		response.Source, response.Server = "local", ""
	}

	var dnsErr *net.DNSError
	if (errors.As(err, &dnsErr) && dnsErr.IsNotFound) || (err == nil && len(found) == 0) {
		err = ErrNotFound
	}

	if err != nil {
		response.Error = err.Error()
	}

	return dnsResult[T]{response: response, values: found, err: err}
}
