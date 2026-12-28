package config_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/config"
)

func TestMonitorRejectsInvalidSettings(t *testing.T) {
	t.Parallel()

	const mail = "server: smtp.example.net:587, from: netbrida@example.net, to: [ops@example.net]"

	for name, monitor := range map[string]string{
		"short period":       "{every: 30s}",
		"short reminder":     "{remind: 10m}",
		"long retention":     "{retention: 9000h}",
		"info severity":      "{severity: info}",
		"two webhooks":       "{slack: {webhook: 'https://hooks.example.net/x', webhook_file: /x}}",
		"mail without host":  "{email: {from: netbrida@example.net, to: [ops@example.net]}}",
		"login without host": "{email: {password: Secret123}}",
		"file without host":  "{email: {password_file: /x}}",
		"mail without port":  "{email: {server: smtp.example.net, from: a@example.net, to: [b@example.net]}}",
		"bad sender":         "{email: {server: smtp.example.net:25, from: netbrida, to: [ops@example.net]}}",
		"no recipient":       "{email: {server: smtp.example.net:25, from: netbrida@example.net}}",
		"bad recipient":      "{email: {server: smtp.example.net:25, from: a@example.net, to: [ops]}}",
		"bad security":       "{email: {" + mail + ", security: ssl}}",
		"user, no password":  "{email: {" + mail + ", user: netbrida}}",
		"password, no user":  "{email: {" + mail + ", password: Secret123}}",
		"login in clear":     "{email: {" + mail + ", security: none, user: netbrida, password: Secret123}}",
		"two mail passwords": "{email: {" + mail + ", user: a, password: Secret123, password_file: /x}}",
		"canary port twice":  "{canary: {ports: [23, 23]}}",
		"canary port 0":      "{canary: {ports: [0]}}",
		"canary, no ports":   "{canary: {addresses: [192.0.2.250]}}",
		"canary host name":   "{canary: {addresses: [canary.example.net], ports: [23]}}",
	} {
		_, err := config.Parse([]byte("global:\n  monitor: " + monitor + "\n"))
		if !errors.Is(err, config.ErrInvalid) {
			t.Errorf("%s: Parse() = %v; want ErrInvalid", name, err)
		}
	}
}

func TestMonitorReadsTheCanary(t *testing.T) {
	t.Parallel()

	cfg, err := config.Parse([]byte("global:\n  monitor:\n" +
		"    canary: {addresses: [192.0.2.250, '2001:db8::250'], ports: [23, 445]}\n"))
	if err != nil {
		t.Fatal(err)
	}

	canary := cfg.Global.Monitor.Canary
	if len(canary.Addresses) != 2 || len(canary.Ports) != 2 || canary.Ports[1] != 445 {
		t.Errorf("canary = %+v", canary)
	}
}

func TestMonitorReadsDefaultsAndSecrets(t *testing.T) {
	t.Parallel()

	cfg, err := config.Parse([]byte("global:\n  monitor:\n    audits:\n      loop-audit: {interval: 10s, storm: 50}\n"))
	if err != nil {
		t.Fatal(err)
	}

	monitor := &cfg.Global.Monitor
	if monitor.Period() != 5*time.Minute || monitor.Kept() != 30*24*time.Hour ||
		monitor.Threshold() != config.SeverityAlert || monitor.Audits["loop-audit"]["storm"] != 50 {
		t.Errorf("defaults = %s, %s, %s, audits %v", monitor.Period(), monitor.Kept(), monitor.Threshold(),
			monitor.Audits)
	}

	webhook, err := monitor.SlackWebhook()
	if webhook != "" || err != nil {
		t.Errorf("no slack = %q, %v", webhook, err)
	}

	dir := t.TempDir()
	webhookFile := filepath.Join(dir, "slack.webhook")

	err = os.WriteFile(webhookFile, []byte("http://hooks.example.net/services/T000/B000/fixture\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	monitor.Slack.WebhookFile = webhookFile

	_, err = monitor.SlackWebhook()
	if !errors.Is(err, config.ErrInvalid) || strings.Contains(err.Error(), "fixture") {
		t.Errorf("plain HTTP webhook = %v; want refused without quoting it", err)
	}

	err = os.WriteFile(webhookFile, []byte("https://hooks.example.net/services/T000/B000/fixture\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	monitor.Email.Credentials.Password = "Secret123"

	labels := map[string]string{}
	for _, value := range cfg.Secrets() {
		labels[value.Value] = value.Label
	}

	if labels["https://hooks.example.net/services/T000/B000/fixture"] != "<WEBHOOK>" ||
		labels["Secret123"] != "<PASSWORD>" {
		t.Errorf("secrets = %v", labels)
	}
}
