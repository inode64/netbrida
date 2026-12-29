package config

import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
)

// Controller identifies a site. Credentials belong to the controller, never to an adopted device.
type Controller struct {
	Address      string `yaml:"address"`
	Site         string `yaml:"site"`
	APIKeyFile   string `yaml:"api_key_file"`
	User         string `yaml:"user"`
	PasswordFile string `yaml:"password_file"`
	TLS          TLS    `yaml:"tls"`
	Standalone   bool   `yaml:"standalone"`
}

// UniFiDevice binds a configured device to one MAC on one site.
type UniFiDevice struct {
	Controller string `yaml:"controller"`
	MAC        string `yaml:"mac"`
}

// Secret reads only the controller's own credential.
func (c *Controller) Secret() (string, error) {
	return SecretFile(cmp.Or(c.APIKeyFile, c.PasswordFile))
}

func (c *Controller) validate() error {
	if !validControllerAddress(c.Address) || !deviceName.MatchString(c.Site) {
		return fmt.Errorf("%w: expected a controller address and site reference", ErrInvalid)
	}

	if c.APIKeyFile != "" {
		if c.User != "" || c.PasswordFile != "" || !filepath.IsAbs(c.APIKeyFile) {
			return fmt.Errorf("%w: api_key_file must be absolute and excludes user and password_file", ErrInvalid)
		}
	} else if c.User == "" || !filepath.IsAbs(c.PasswordFile) {
		return fmt.Errorf("%w: need api_key_file or a local user and absolute password_file", ErrInvalid)
	}

	return c.TLS.validate()
}

func validControllerAddress(address string) bool {
	if address == "" || strings.ContainsAny(address, " \t\r\n/\\@?#%") {
		return false
	}

	_, addressErr := netip.ParseAddr(address)
	if addressErr == nil {
		return true
	}

	if !strings.Contains(address, ":") {
		return !strings.ContainsAny(address, "[]")
	}

	host, port, err := net.SplitHostPort(address)
	number, parseErr := strconv.ParseUint(port, 10, 16)

	return err == nil && host != "" && parseErr == nil && number != 0
}

func (c *Config) validateUniFi() error {
	for name, ctrl := range c.UniFi {
		if ctrl == nil || !deviceName.MatchString(name) {
			return fmt.Errorf("%w: invalid unifi controller %q", ErrInvalid, name)
		}

		err := ctrl.validate()
		if err != nil {
			return fmt.Errorf("unifi %s: %w", name, err)
		}
	}

	return c.validateAdopted()
}

func (c *Config) validateAdopted() error {
	seen := map[UniFiDevice]bool{}

	for _, name := range c.Names() {
		dev, err := c.Device(name)
		if err != nil {
			return err
		}

		link := dev.UniFi
		if dev.Type != KindUniFi {
			if link != nil {
				return fmt.Errorf("%w: device %s: unifi is for UniFi devices only", ErrInvalid, name)
			}

			continue
		}

		if link == nil || c.UniFi[link.Controller] == nil || dev.Family == "" {
			return fmt.Errorf("%w: device %s needs a family and a known unifi controller", ErrInvalid, name)
		}

		mac, ok := EthernetMAC(link.MAC)

		link.MAC = mac
		if !ok || seen[*link] {
			return fmt.Errorf("%w: device %s needs a unique Ethernet MAC on its controller", ErrInvalid, name)
		}

		seen[*link] = true
	}

	return nil
}
