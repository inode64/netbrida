package config

import (
	"cmp"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"slices"
	"time"
)

// Severities the monitor notifies from, and how its mail goes encrypted.
const (
	SeverityAlert    = "alert"
	SeverityWarning  = "warning"
	SecurityStartTLS = "starttls"
	SecurityTLS      = "tls"
	SecurityNone     = "none"
)

// SeverityRank orders the severities of findings: alert above warning, and anything else, such as info, below
// both at 0.
func SeverityRank(severity string) int {
	return slices.Index([]string{SeverityWarning, SeverityAlert}, severity) + 1
}

// Defaults and bounds of the monitor.
const (
	defaultEvery     = 5 * time.Minute
	leastEvery       = time.Minute
	mostEvery        = 24 * time.Hour
	leastRemind      = time.Hour
	defaultRetention = 30 * 24 * time.Hour
	leastRetention   = time.Hour
	mostRetention    = 365 * 24 * time.Hour
)

// Monitor sets up `netbrida monitor`: which LAN audits it runs and how often, which problems it notifies and
// where.
type Monitor struct {
	// Audits are the LAN audits to run, by function, with the parameters of each; empty runs all of them with
	// their defaults, but management-audit, and rogue-audit only with a list of servers. Values keep their YAML
	// type, as an MCP client gives them.
	Audits map[string]map[string]any `yaml:"audits"`
	// Canary are TCP ports of this host nothing should connect to, which the monitor listens on; with ports,
	// canary-audit runs whether Audits lists it or not.
	Canary Canary `yaml:"canary"`
	Slack  Slack  `yaml:"slack"`
	// Severity is the lowest severity notified, alert or warning; the history keeps both.
	Severity string `yaml:"severity"`
	Email    Email  `yaml:"email"`
	// Every is how often the audits run, 5 minutes by default.
	Every time.Duration `yaml:"every"`
	// Remind is how long a problem goes unnotified before it is notified again while it lasts; zero never.
	Remind time.Duration `yaml:"remind"`
	// Retention is how long the history keeps an event, 30 days by default.
	Retention time.Duration `yaml:"retention"`
}

// Canary are the ports the monitor listens on only to tell who connects to them.
type Canary struct {
	// Addresses are the addresses of this host to listen on; empty listens on every one.
	Addresses []string `yaml:"addresses"`
	Ports     []int    `yaml:"ports"`
}

// Slack is an incoming webhook, whose URL carries its token.
type Slack struct {
	Webhook     string `yaml:"webhook"`
	WebhookFile string `yaml:"webhook_file"`
}

// Email is an SMTP server the monitor sends its mail to, and who receives it.
type Email struct {
	Credentials Credentials `yaml:",inline"`
	// Server is host:port.
	Server string `yaml:"server"`
	// Security is starttls, the default, tls from the first byte, or none for a relay that takes no login.
	Security string   `yaml:"security"`
	From     string   `yaml:"from"`
	To       []string `yaml:"to"`
}

// Period is how often the audits run.
func (m *Monitor) Period() time.Duration { return cmp.Or(m.Every, defaultEvery) }

// Kept is how long the history keeps an event.
func (m *Monitor) Kept() time.Duration { return cmp.Or(m.Retention, defaultRetention) }

// Threshold is the lowest severity notified.
func (m *Monitor) Threshold() string { return cmp.Or(m.Severity, SeverityAlert) }

// SlackWebhook reads the webhook URL, empty when Slack is not configured.
func (m *Monitor) SlackWebhook() (string, error) {
	if m.Slack.Webhook == "" && m.Slack.WebhookFile == "" {
		return "", nil
	}

	webhook, err := secretValue(m.Slack.Webhook, m.Slack.WebhookFile)
	if err != nil {
		return "", err
	}

	// The URL is a secret: the error does not quote it.
	parsed, err := url.Parse(webhook)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return "", fmt.Errorf("%w: the slack webhook must be an https URL", ErrInvalid)
	}

	return webhook, nil
}

// Password reads the password of the SMTP login, empty when there is none.
func (e *Email) Password() (string, error) {
	return secretValue(e.Credentials.Password, e.Credentials.PasswordFile)
}

func (m *Monitor) validate() error {
	if m.Every != 0 && (m.Every < leastEvery || m.Every > mostEvery) {
		return fmt.Errorf("%w: monitor every must be from %s to %s", ErrInvalid, leastEvery, mostEvery)
	}

	if m.Remind != 0 && m.Remind < leastRemind {
		return fmt.Errorf("%w: monitor remind must be 0, which never reminds, or at least %s", ErrInvalid,
			leastRemind)
	}

	if m.Retention != 0 && (m.Retention < leastRetention || m.Retention > mostRetention) {
		return fmt.Errorf("%w: monitor retention must be from %s to %s", ErrInvalid, leastRetention, mostRetention)
	}

	if !slices.Contains([]string{"", SeverityAlert, SeverityWarning}, m.Severity) {
		return fmt.Errorf("%w: monitor severity must be alert or warning", ErrInvalid)
	}

	if m.Slack.Webhook != "" && m.Slack.WebhookFile != "" {
		return fmt.Errorf("%w: monitor slack sets both webhook and webhook_file", ErrInvalid)
	}

	err := m.Email.validate()
	if err != nil {
		return fmt.Errorf("monitor email: %w", err)
	}

	return m.Canary.validate()
}

func (c *Canary) validate() error {
	if len(c.Addresses) > 0 && len(c.Ports) == 0 {
		return fmt.Errorf("%w: monitor canary sets addresses and no ports", ErrInvalid)
	}

	for _, address := range c.Addresses {
		if net.ParseIP(address) == nil {
			return fmt.Errorf("%w: monitor canary address %q is not an IP address", ErrInvalid, address)
		}
	}

	for index, port := range c.Ports {
		if port < 1 || port > MaxPort || slices.Contains(c.Ports[:index], port) {
			return fmt.Errorf("%w: monitor canary port %d is not a TCP port from 1 to %d listed once", ErrInvalid,
				port, MaxPort)
		}
	}

	return nil
}

func (e *Email) validate() error {
	if e.Server == "" {
		if e.Credentials != (Credentials{User: "", Password: "", PasswordFile: ""}) || e.From != "" || len(e.To) > 0 ||
			e.Security != "" {
			return fmt.Errorf("%w: server is missing", ErrInvalid)
		}

		return nil
	}

	_, port, err := net.SplitHostPort(e.Server)
	if err != nil || port == "" {
		return fmt.Errorf("%w: server %q must be host:port", ErrInvalid, e.Server)
	}

	err = e.validateLogin()
	if err != nil {
		return err
	}

	_, err = mail.ParseAddress(e.From)
	if err != nil {
		return fmt.Errorf("%w: from %q is not a mail address", ErrInvalid, e.From)
	}

	if len(e.To) == 0 {
		return fmt.Errorf("%w: to names no recipient", ErrInvalid)
	}

	for _, recipient := range e.To {
		_, err = mail.ParseAddress(recipient)
		if err != nil {
			return fmt.Errorf("%w: to %q is not a mail address", ErrInvalid, recipient)
		}
	}

	return nil
}

// validateLogin refuses a login the mail would not carry safely or at all.
func (e *Email) validateLogin() error {
	if !slices.Contains([]string{"", SecurityStartTLS, SecurityTLS, SecurityNone}, e.Security) {
		return fmt.Errorf("%w: security must be starttls, tls or none", ErrInvalid)
	}

	err := e.Credentials.validate()
	if err != nil {
		return err
	}

	login := e.Credentials.Password != "" || e.Credentials.PasswordFile != ""
	if login != (e.Credentials.User != "") {
		return fmt.Errorf("%w: a login needs both user and a password", ErrInvalid)
	}

	if login && e.Security == SecurityNone {
		return fmt.Errorf("%w: security none would send the password in clear", ErrInvalid)
	}

	return nil
}
