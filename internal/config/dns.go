package config

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// DNS chooses ordered resolvers for forward and reverse lookups; no servers uses the system resolver.
type DNS struct {
	Servers  []string      `yaml:"servers"`
	Timeout  time.Duration `yaml:"timeout"`
	Disabled bool          `yaml:"disabled"`
}

// Deadline is the time allowed for one DNS server, including its retries.
func (d DNS) Deadline() time.Duration {
	if d.Timeout == 0 {
		const defaultTimeout = 2 * time.Second

		return defaultTimeout
	}

	return d.Timeout
}

func (d DNS) validate() error {
	const maxServers = 8
	if len(d.Servers) > maxServers {
		return fmt.Errorf("%w: dns allows at most %d servers", ErrInvalid, maxServers)
	}

	if d.Timeout != 0 && (d.Timeout < 10*time.Millisecond || d.Timeout > 30*time.Second) {
		return fmt.Errorf("%w: dns timeout must be between 10ms and 30s", ErrInvalid)
	}

	seen := map[string]bool{}

	for _, value := range d.Servers {
		endpoint, err := DNSEndpoint(value)
		if err != nil {
			return err
		}

		if seen[endpoint] {
			return fmt.Errorf("%w: duplicate DNS server %q", ErrInvalid, value)
		}

		seen[endpoint] = true
	}

	return nil
}

// DNSEndpoint accepts a literal IP with an optional numeric port and supplies port 53 by default.
func DNSEndpoint(value string) (string, error) {
	addr, err := netip.ParseAddr(value)
	if err == nil && !addr.IsUnspecified() && !addr.IsMulticast() {
		return net.JoinHostPort(addr.String(), "53"), nil
	}

	host, port, err := net.SplitHostPort(value)
	addr, addrErr := netip.ParseAddr(host)

	number, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || addrErr != nil || portErr != nil || number == 0 || addr.IsUnspecified() || addr.IsMulticast() {
		return "", fmt.Errorf("%w: DNS server %q needs a literal IP and optional port", ErrInvalid, value)
	}

	return net.JoinHostPort(addr.String(), strconv.FormatUint(number, 10)), nil
}
