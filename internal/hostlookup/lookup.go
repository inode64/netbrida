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
	"time"

	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/leases"
)

// ErrAmbiguous prevents an operational command from choosing between different destinations.
var ErrAmbiguous = errors.New("ambiguous destination")

// Target is a unique destination; MAC is present only when a current DHCP assignment supplies it.
type Target struct {
	IP  netip.Addr
	MAC string
}

// Resolver keeps one DHCP snapshot and the chosen destinations for an invocation.
type Resolver struct {
	leaseErr    error
	cfg         *config.Config
	chosen      map[string]Target
	assignments []leases.Lease
	loaded      sync.Once
	mu          sync.Mutex
}

// New prepares a resolver without reading files or querying DNS.
func New(cfg *config.Config) *Resolver {
	resolver := new(Resolver)
	resolver.cfg, resolver.chosen = cfg, map[string]Target{}

	return resolver
}

// Lookup resolves a configured device name, DHCP hostname or DNS name to exactly one address.
func (r *Resolver) Lookup(ctx context.Context, name string) (Target, error) {
	if ctx.Err() != nil {
		return Target{}, fmt.Errorf("resolve %s: %w", name, ctx.Err())
	}

	host, err := ConfiguredHost(r.cfg, name)
	if err != nil {
		return Target{}, err
	}

	addr, parseErr := netip.ParseAddr(host)
	if parseErr == nil {
		return Target{IP: addr.Unmap(), MAC: ""}, nil
	}

	key := strings.ToLower(strings.TrimSuffix(host, "."))

	r.mu.Lock()
	previous, found := r.chosen[key]
	r.mu.Unlock()

	if found {
		return previous, nil
	}

	target, err := r.lookup(ctx, host)
	if err != nil {
		return Target{}, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if previous, found = r.chosen[key]; found {
		return previous, nil
	}

	r.chosen[key] = target

	return target, nil
}

// ConfiguredHost expands configured device aliases without performing a DHCP or DNS lookup.
func ConfiguredHost(cfg *config.Config, name string) (string, error) {
	seen := map[string]bool{}

	for {
		device := cfg.Devices[name]
		if device == nil {
			return validHost(name)
		}

		host := device.Address

		split, _, err := net.SplitHostPort(host)
		if err == nil {
			host = split
		}

		if host == name {
			return validHost(host)
		}

		if seen[name] {
			return "", fmt.Errorf("%w: configured address cycle at %s", config.ErrInvalid, name)
		}

		seen[name], name = true, host
	}
}

func (r *Resolver) lookup(ctx context.Context, host string) (Target, error) {
	r.loaded.Do(func() {
		r.assignments, _, r.leaseErr = leases.Read(r.cfg.Global.DHCP, leases.DefaultFiles(), time.Now().UTC())
	})

	if r.leaseErr != nil {
		return Target{}, fmt.Errorf("resolve %s: %w", host, r.leaseErr)
	}

	candidates := r.fromDHCP(host)

	if len(candidates) == 0 {
		addresses, _, err := Addresses(ctx, r.cfg.Global.DNS, host)
		if err != nil {
			return Target{}, fmt.Errorf("resolve %s: %w", host, err)
		}

		for _, addr := range addresses {
			candidates = append(candidates, Target{IP: addr, MAC: ""})
		}
	}

	slices.SortFunc(candidates, func(a, b Target) int {
		if order := a.IP.Compare(b.IP); order != 0 {
			return order
		}

		return strings.Compare(a.MAC, b.MAC)
	})

	candidates = slices.Compact(candidates)
	if len(candidates) != 1 {
		return Target{}, fmt.Errorf("%w: %s has %d address/MAC associations; use an explicit address",
			ErrAmbiguous, host, len(candidates))
	}

	return candidates[0], nil
}

// fromDHCP returns the destinations of the active leases of host, or of its expired ones when none is active: a
// host that changed its address leaves the old lease behind.
func (r *Resolver) fromDHCP(host string) []Target {
	var active, expired []Target

	for _, entry := range r.assignments {
		if entry.Status != leases.Active && entry.Status != leases.Expired {
			continue
		}

		if !strings.EqualFold(strings.TrimSuffix(entry.Hostname, "."), strings.TrimSuffix(host, ".")) {
			continue
		}

		addr, err := netip.ParseAddr(entry.IP)
		if err != nil {
			continue
		}

		if entry.Status == leases.Active {
			active = append(active, Target{IP: addr, MAC: entry.MAC})
		} else {
			expired = append(expired, Target{IP: addr, MAC: entry.MAC})
		}
	}

	if len(active) == 0 {
		return expired
	}

	return active
}

func validHost(host string) (string, error) {
	_, err := netip.ParseAddr(host)
	if err == nil {
		return host, nil
	}

	if host == "" || strings.ContainsAny(host, " \t\r\n/:\\%") || strings.Trim(host, "0123456789.") == "" {
		return "", fmt.Errorf("%w: %q is not an IP address or hostname", config.ErrInvalid, host)
	}

	return host, nil
}
