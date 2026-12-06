package mcpserver_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestExecutableStdio(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	session := executableSession(ctx, t)
	defer func() {
		closeErr := session.Close()
		if closeErr != nil {
			t.Error(closeErr)
		}
	}()

	checkDiagnosticTool(ctx, t, session)

	text, failed := call(t, session, "list_devices", map[string]any{})
	if failed || !strings.Contains(text, "lab-switch") {
		t.Fatalf("list_devices: %s, error=%t", text, failed)
	}

	text, failed = call(
		t,
		session,
		"switch_diagnose_port",
		map[string]any{"device": "lab-switch", "port": "1", "interval": "-1s"},
	)
	if !failed || !strings.Contains(text, "interval") {
		t.Fatalf("invalid interval: %s, error=%t", text, failed)
	}
}

func checkDiagnosticTool(ctx context.Context, t *testing.T, session *mcp.ClientSession) {
	t.Helper()

	listed, err := session.ListTools(ctx, new(mcp.ListToolsParams))
	if err != nil {
		t.Fatal(err)
	}

	found := false

	for _, tool := range listed.Tools {
		if tool.Name == "switch_diagnose_port" {
			found = true

			if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
				t.Fatal("diagnosis is not annotated read only")
			}
		}
	}

	if !found {
		t.Fatal("diagnosis missing from stdio tools/list")
	}
}

func executableSession(ctx context.Context, t *testing.T) *mcp.ClientSession {
	t.Helper()
	dir := t.TempDir()
	binary := filepath.Join(dir, "netbrida")
	//nolint:gosec // Only the test-owned temporary output path varies.
	build := exec.CommandContext(
		ctx,
		"go",
		"build",
		"-o",
		binary,
		"../../cmd/netbrida",
	)

	output, err := build.CombinedOutput()
	if err != nil {
		t.Fatalf("build: %v: %s", err, output)
	}

	cfg := filepath.Join(dir, "config.yaml")

	err = os.WriteFile(cfg, []byte(`global:
  user: admin
  mcp:
    access: read
devices:
  lab-switch:
    type: switch
    family: dlink-dgs1210
    address: 192.0.2.1
`), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	implementation := new(mcp.Implementation)
	implementation.Name = "stdio-test"
	transport := new(mcp.CommandTransport)
	//nolint:gosec // Runs this checkout with a test-owned configuration.
	transport.Command = exec.CommandContext(
		ctx,
		binary,
		"-c",
		cfg,
		"mcp",
	)
	transport.Command.Stderr = os.Stderr

	session, err := mcp.NewClient(implementation, nil).Connect(ctx, transport, nil)
	if err != nil {
		t.Fatal(err)
	}

	return session
}
