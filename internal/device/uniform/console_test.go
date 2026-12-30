package uniform_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/secret"
)

const consoleConfig = `global:
  user: admin
  password: Secret123
  snmp: {community: fixture-ro-long-name}
devices:
  edge:
    address: 192.0.2.30
    type: switch
    ssh:
      known_hosts: /etc/netbrida/known_hosts
      host_key_algorithms: [ssh-rsa]
      key_exchanges: [diffie-hellman-group14-sha1]
      ciphers: [aes128-ctr]
`

func consoleRequest(t *testing.T) (*action.Request, *bytes.Buffer) {
	t.Helper()

	cfg, err := config.Parse([]byte(consoleConfig))
	if err != nil {
		t.Fatal(err)
	}

	device, err := cfg.Device("edge")
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer

	return action.NewRequest(cfg, "edge", device, action.NewArgs(), secret.NewMasker(&out)), &out
}

// The table of the communities has no keyword before each, and an SG2210P wraps the long ones.
func TestWriteTranscriptHidesTheCommunity(t *testing.T) {
	t.Parallel()

	req, out := consoleRequest(t)

	err := uniform.WriteTranscript(req, "SW1#show snmp-server community\n\nIndex     Name             Type\n"+
		"1         fixture-ro-long- read-only\n          name\n\nSW1#show log\n refused fixture-ro-long-name\nSW1#")
	if err == nil {
		err = req.Masker.Flush()
	}

	want := "SW1#show snmp-server community\n\nIndex     Name             Type\n" +
		"1         <COMMUNITY>      read-only\n              \n\nSW1#show log\n refused <COMMUNITY>\nSW1#"
	if err != nil || out.String() != want {
		t.Fatalf("transcript = %q, %v; want %q", out.String(), err, want)
	}
}

func TestConsoleRefusesAnUnknownWayIn(t *testing.T) {
	t.Parallel()

	req, _ := consoleRequest(t)

	_, err := uniform.Console(t.Context(), req, []string{"show version"}, &uniform.ConsoleOptions{
		Via: "rsh", EOL: "\n", LoginWait: 0, Pause: 0, Timeout: time.Second,
	})
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("console via rsh error = %v; want ErrArguments", err)
	}
}

func TestSSHOptionsCarryTheDeviceSettings(t *testing.T) {
	t.Parallel()

	req, _ := consoleRequest(t)

	options := uniform.SSHOptions(req, "operator", "next-password")
	if options.User != "operator" || options.Password != "next-password" ||
		options.KnownHosts != "/etc/netbrida/known_hosts" ||
		!slices.Equal(options.HostKeyAlgorithms, []string{"ssh-rsa"}) ||
		!slices.Equal(options.KeyExchanges, []string{"diffie-hellman-group14-sha1"}) ||
		!slices.Equal(options.Ciphers, []string{"aes128-ctr"}) {
		t.Fatalf("SSH options = %+v", options)
	}
}

func TestSecondsFallsBackWhenNotPositive(t *testing.T) {
	t.Parallel()

	for value, want := range map[int]time.Duration{-1: time.Minute, 0: time.Minute, 5: 5 * time.Second} {
		if got := uniform.Seconds(value, time.Minute); got != want {
			t.Fatalf("Seconds(%d) = %s; want %s", value, got, want)
		}
	}
}
