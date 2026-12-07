package config_test

import (
	"errors"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/config"
)

func TestDNSConfiguration(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		yaml  string
		valid bool
	}{
		{yaml: "{}", valid: true},
		{yaml: "{disabled: true}", valid: true},
		{yaml: "{servers: [192.0.2.53, '2001:db8::53', '192.0.2.54:5353'], timeout: 500ms}", valid: true},
		{yaml: "{servers: [dns.example.test]}", valid: false},
		{yaml: "{servers: [192.0.2.53, '192.0.2.53:53']}", valid: false},
		{yaml: "{servers: ['192.0.2.53:0']}", valid: false},
		{yaml: "{servers: ['192.0.2.53:65536']}", valid: false},
		{yaml: "{servers: [0.0.0.0]}", valid: false},
		{yaml: "{servers: ['ff02::1']}", valid: false},
		{yaml: "{timeout: -1s}", valid: false},
		{yaml: "{timeout: 31s}", valid: false},
		{yaml: "{timeout: 1ms}", valid: false},
	} {
		_, err := config.Parse([]byte("global:\n  dns: " + test.yaml + "\ndevices: {}\n"))
		if (err == nil) != test.valid || (err != nil && !errors.Is(err, config.ErrInvalid)) {
			t.Errorf("DNS %s: %v", test.yaml, err)
		}
	}

	cfg, err := config.Parse([]byte("global:\n  dns: {timeout: 500ms}\ndevices: {}\n"))
	if err != nil || cfg.Global.DNS.Deadline() != time.Second/2 {
		t.Fatalf("DNS duration: %v, %v", cfg, err)
	}
}
