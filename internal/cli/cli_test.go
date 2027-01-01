package cli_test

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/cli"
)

const (
	functionsCommand = "functions"
	mcpCommand       = "mcp"
	devicesCommand   = "devices"
	metricsCommand   = "metrics"
	clientFlag       = "--client"
)

func run(t *testing.T, stdin string, args ...string) (string, string, error) {
	t.Helper()

	var stdout, stderr bytes.Buffer

	err := cli.Run(t.Context(), args, cli.IO{Stdin: strings.NewReader(stdin), Stdout: &stdout, Stderr: &stderr})

	return stdout.String(), stderr.String(), err
}

func TestVersionPrintsBuildIdentity(t *testing.T) {
	t.Parallel()

	for _, flag := range []string{"--version", "-version"} {
		t.Run(flag, func(t *testing.T) {
			t.Parallel()

			output, stderr, err := run(t, "", flag)
			if err != nil {
				t.Fatalf("Run(%q) error = %v; stderr %q", flag, err, stderr)
			}

			if !strings.HasPrefix(output, "netbrida ") || !strings.Contains(output, runtime.Version()) {
				t.Fatalf("Run(%q) output = %q; want program name and Go version", flag, output)
			}

			if strings.Count(output, "\n") != 1 || stderr != "" {
				t.Fatalf("Run(%q) output = %q, stderr = %q; want one stdout line", flag, output, stderr)
			}
		})
	}
}

func TestHelpSucceeds(t *testing.T) {
	t.Parallel()

	stdout, stderr, err := run(t, "", "-h")
	if err != nil {
		t.Fatalf("Run(-h) error = %v", err)
	}

	if stdout != "" || !strings.Contains(stderr, "-version") || !strings.Contains(stderr, "DEVICE FUNCTION") ||
		!strings.Contains(stderr, "monitor [--once | --test-notify]") {
		t.Fatalf("Run(-h) stdout = %q, stderr = %q; want usage on stderr only", stdout, stderr)
	}
}

func TestRejectsInvalidUsage(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{
		nil,
		{"--unknown"},
		{"--version", "extra"},
		{"version", "short"},
		{"help", "switch"},
		// A type no device has, such as net, the command of the network functions, would list nothing.
		{functionsCommand, "bogus"},
		{functionsCommand, "net"},
		{functionsCommand, "switch", "ups"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			t.Parallel()

			stdout, _, err := run(t, "", args...)
			if !errors.Is(err, cli.ErrUsage) {
				t.Fatalf("Run(%q) error = %v; want ErrUsage", args, err)
			}

			if stdout != "" {
				t.Fatalf("Run(%q) stdout = %q; want nothing", args, stdout)
			}
		})
	}
}

func TestFunctionsDescribesParameters(t *testing.T) {
	t.Parallel()

	output, _, err := run(t, "", functionsCommand, "switch")
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{
		"switch detect (read access", "switch password (admin access", "--new-password-file TEXT (required)",
		"dlink-dgs1210", "switch clock (read access", "switch optics (read access",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("functions output lacks %q:\n%s", want, output)
		}
	}

	// Functions that read unless their arguments change the device name both levels.
	output, _, err = run(t, "", functionsCommand, "bmc")
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{
		"bmc power (read access, admin to change; supermicro)", "bmc uid (read access, write to change; supermicro)",
		"bmc events (read access; supermicro)",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("functions output lacks %q:\n%s", want, output)
		}
	}

	// A password given directly is named as a secret.
	output, _, err = run(t, "", functionsCommand, "printer")
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{"printer user-add (write access; sharp)", "--password SECRET:", "printer user-edit"} {
		if !strings.Contains(output, want) {
			t.Fatalf("functions output lacks %q:\n%s", want, output)
		}
	}
}

// writeConfig stores an owner-only configuration with one switch at address.
func writeConfig(t *testing.T, address string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "netbrida.yaml")
	text := "global:\n  user: admin\n  password: Secret123\n  mcp:\n    access: read\n" +
		"devices:\n  sw1:\n    address: " + address + "\n    type: switch\n    description: Test switch\n"

	err := os.WriteFile(path, []byte(text), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	return path
}

func TestDevicesAndDetect(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`<form><input name="encryptedpw"></form>`)) //nolint:errcheck // Test server.
	}))
	defer server.Close()

	path := writeConfig(t, strings.TrimPrefix(server.URL, "http://"))

	output, _, err := run(t, "", "-c", path, devicesCommand)
	if err != nil || !strings.Contains(output, "sw1") || !strings.Contains(output, "(detected)") ||
		!strings.Contains(output, "read") {
		t.Fatalf("devices = %q, %v", output, err)
	}

	for _, filter := range [][]string{{"--type", "ups"}, {"--tag", "rack-1"}} {
		output, _, err = run(t, "", append([]string{"-c", path, devicesCommand}, filter...)...)
		if err != nil || strings.Contains(output, "sw1") {
			t.Fatalf("devices %q = %q, %v", filter, output, err)
		}
	}

	_, _, err = run(t, "", "-c", path, devicesCommand, "--type", "router")
	if !errors.Is(err, cli.ErrUsage) {
		t.Fatalf("devices --type router error = %v; want ErrUsage", err)
	}

	output, _, err = run(t, "", "-c", path, "sw1", "detect")
	if err != nil || !strings.Contains(output, "sw1: dlink-dgs1210 (http)") {
		t.Fatalf("detect = %q, %v", output, err)
	}

	_, _, err = run(t, "", "-c", path, "sw1", "detect", "--bogus", "1")
	if !errors.Is(err, cli.ErrUsage) {
		t.Fatalf("detect --bogus error = %v; want ErrUsage", err)
	}

	_, _, err = run(t, "", "-c", path, "sw1", "nothing")
	if !errors.Is(err, cli.ErrUsage) {
		t.Fatalf("unknown function error = %v; want ErrUsage", err)
	}
}

func TestRequiredListsComeFromStandardInput(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/Encrypt.js" {
			writer.WriteHeader(http.StatusNotFound)

			return
		}

		_, _ = writer.Write([]byte(`<input name="encryptedpw">`)) //nolint:errcheck // Test server.
	}))
	defer server.Close()

	path := writeConfig(t, strings.TrimPrefix(server.URL, "http://"))

	_, _, err := run(t, "", "-c", path, "sw1", "ports")
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("ports without descriptions error = %v; want ErrArguments", err)
	}

	// With the list read, the run gets as far as the login, which this server refuses.
	_, _, err = run(t, "9|Uplink\n", "-c", path, "sw1", "ports")
	if err == nil || errors.Is(err, action.ErrArguments) || errors.Is(err, cli.ErrUsage) {
		t.Fatalf("ports with descriptions error = %v; want a login failure", err)
	}
}

func TestClientOfTheConfiguration(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "netbrida.yaml")
	text := "global:\n  user: admin\n  password: Secret123\n  mcp:\n    access: read\n" +
		"clients:\n  helpdesk:\n    access: admin\n" +
		"devices:\n  sw1:\n    address: 192.0.2.1\n    type: switch\n    family: dlink-dgs1210\n"

	err := os.WriteFile(path, []byte(text), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	output, _, err := run(t, "", "-c", path, devicesCommand, clientFlag, "helpdesk")
	if err != nil || !strings.Contains(output, "admin") || strings.Contains(output, "read") {
		t.Fatalf("devices --client helpdesk = %q, %v; want admin", output, err)
	}

	// The MCP server does not start for a client the file does not have, or with other words.
	for _, args := range [][]string{
		{devicesCommand, clientFlag, "nobody"},
		{devicesCommand, clientFlag, ""},
		{mcpCommand, clientFlag, "nobody"},
		{mcpCommand, "extra"},
		{mcpCommand, "--bogus", "1"},
		{"monitor", "--once", "--test-notify"},
		{"monitor", "now"},
		{metricsCommand, "now"},
	} {
		stdout, _, err := run(t, "", append([]string{"-c", path}, args...)...)
		if !errors.Is(err, cli.ErrUsage) || stdout != "" {
			t.Errorf("Run(%q) = %q, %v; want ErrUsage and nothing", args, stdout, err)
		}
	}
}

func TestMonitorTestNeedsAChannel(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "netbrida.yaml")

	err := os.WriteFile(path, []byte("global:\n  user: admin\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	_, _, err = run(t, "", "-c", path, "monitor", "--test-notify")
	if err == nil || !strings.Contains(err.Error(), "no notification channel") {
		t.Fatalf("monitor --test-notify without channels = %v", err)
	}
}

// What a function needs is asked for before the device is contacted, as a mistake of the command line.
func TestAMissingParameterIsAUsageError(t *testing.T) {
	t.Parallel()

	path := writeConfig(t, "127.0.0.1:1")

	for _, args := range [][]string{{"net", "snmp-walk"}, {"sw1", "password"}} {
		_, _, err := run(t, "", append([]string{"-c", path}, args...)...)
		if !errors.Is(err, cli.ErrUsage) {
			t.Errorf("Run(%q) = %v; want ErrUsage", args, err)
		}
	}
}

func TestHelpAskedForGoesToTheOutput(t *testing.T) {
	t.Parallel()

	stdout, stderr, err := run(t, "", "help")
	if err != nil || stderr != "" || !strings.Contains(stdout, "DEVICE FUNCTION") {
		t.Fatalf("Run(help) = %v, stdout %q, stderr %q; want the usage on stdout", err, stdout, stderr)
	}
}

func TestDisabledDeviceStaysListedWithoutBeingContacted(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("contacted a disabled device")
	}))
	defer server.Close()

	address := strings.TrimPrefix(server.URL, "http://")
	path, _ := metricsConfig(t, "devices:\n  sw1: {type: switch, address: "+address+
		", disabled: true, description: Test switch}\n")

	out, _, err := run(t, "", "-c", path, devicesCommand)
	if err != nil || !strings.Contains(out, "[disabled] Test switch") {
		t.Fatalf("devices = %q, %v", out, err)
	}

	for _, device := range []string{"sw1", "127.0.0.1"} {
		_, _, err = run(t, "", "-c", path, device, "detect")
		if err == nil || !strings.Contains(err.Error(), "disabled") {
			t.Errorf("detect %s error = %v", device, err)
		}
	}
}
