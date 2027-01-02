package config

import (
	"io"

	"github.com/inode64/netbrida/internal/secret"
)

// Secret is a value of the configuration that output must hide, and the label shown in its place.
type Secret struct {
	Value, Label string
}

// Secrets lists the passwords of global and of every device, the communities, the Slack webhook and the
// password of the monitor's mail login, which arguments, outputs and errors may carry. A value that cannot
// be read is left out: whatever reads it fails on its own.
func (c *Config) Secrets() []Secret {
	var secrets []Secret

	add := func(value string, err error, label string) {
		if err == nil && value != "" {
			secrets = append(secrets, Secret{Value: value, Label: label})
		}
	}

	password, err := c.Password(nil)
	add(password, err, "<PASSWORD>")

	for _, name := range c.Names() {
		device, deviceErr := c.Device(name)
		if deviceErr == nil {
			password, err = c.Password(device)
			add(password, err, "<PASSWORD>")

			community, communityErr := c.Community(device)
			add(community, communityErr, "<COMMUNITY>")
		}
	}

	for _, controller := range c.UniFi {
		if controller == nil {
			continue
		}

		value, readErr := controller.Secret()
		add(value, readErr, "<UNIFI_SECRET>")
	}

	community, err := c.Community(nil)
	add(community, err, "<COMMUNITY>")

	webhook, err := c.Global.Monitor.SlackWebhook()
	add(webhook, err, "<WEBHOOK>")

	password, err = c.Global.Monitor.Email.Password()
	add(password, err, "<PASSWORD>")

	return secrets
}

// Masker hides the secrets of the configuration, which arguments may carry: the output of a run hides only
// the secrets the run read.
func (c *Config) Masker() *secret.Masker {
	masker := secret.NewMasker(io.Discard)

	for _, value := range c.Secrets() {
		masker.Add(value.Value, value.Label)
	}

	return masker
}
