package config_test

import (
	"errors"
	"testing"

	"github.com/inode64/netbrida/internal/config"
)

func TestDHCPConfiguration(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		yaml  string
		valid bool
	}{
		{yaml: "{}", valid: true},
		{yaml: "{type: auto}", valid: true},
		{yaml: "{type: none}", valid: true},
		{yaml: "{type: isc-dhcpd, db: /var/lib/dhcp/dhcpd.leases}", valid: true},
		{yaml: "{type: dnsmasq, db: /var/lib/misc/dnsmasq.leases}", valid: true},
		{yaml: "{type: unknown}", valid: false},
		{yaml: "{type: auto, db: /tmp/leases}", valid: false},
		{yaml: "{type: none, db: /tmp/leases}", valid: false},
		{yaml: "{type: isc-dhcpd, db: relative.leases}", valid: false},
		{yaml: "{db: /tmp/leases}", valid: false},
	} {
		_, err := config.Parse([]byte("global:\n  dhcp: " + test.yaml + "\ndevices: {}\n"))
		if (err == nil) != test.valid || (err != nil && !errors.Is(err, config.ErrInvalid)) {
			t.Errorf("DHCP %s: %v", test.yaml, err)
		}
	}
}
