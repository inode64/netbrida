package hostlookup

import (
	"context"
	"fmt"
	"net"

	"github.com/inode64/netbrida/internal/config"
)

// Device maps an address or hostname to one configured device, retaining its credentials and access policy.
func Device(ctx context.Context, cfg *config.Config, name string) (string, *config.Device, error) {
	device, err := cfg.Device(name)
	if err == nil {
		return name, device, nil
	}

	ctx = WithConfig(ctx, cfg)

	target, err := Lookup(ctx, cfg, name)
	if err != nil {
		return "", nil, err
	}

	var found string

	for _, candidate := range cfg.Names() {
		entry, entryErr := cfg.Device(candidate)
		if entryErr != nil {
			return "", nil, entryErr
		}

		address := entry.Address

		host, _, splitErr := net.SplitHostPort(address)
		if splitErr == nil {
			address = host
		}

		resolved, lookupErr := Lookup(ctx, cfg, address)
		if lookupErr != nil || resolved.IP != target.IP {
			continue
		}

		if found != "" {
			return "", nil, fmt.Errorf("%w: more than one configured device matches %q; use its configured name",
				ErrAmbiguous, name)
		}

		found = candidate
	}

	if found == "" {
		return "", nil, fmt.Errorf("%w: no configured device matches %q", config.ErrInvalid, name)
	}

	device, err = cfg.Device(found)

	return found, device, err
}
