package cli_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/cli"
)

func completionConfig(t *testing.T) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "netbrida.yaml")
	text := "global:\n  user: admin\n  password: Secret123\ndevices:\n" +
		"  sw-tp:\n    address: 192.0.2.1\n    type: switch\n    family: tplink-new\n    tags: [core, rack-1]\n" +
		"  sw-dl:\n    address: 192.0.2.2\n    type: switch\n    family: dlink-dgs1210\n" +
		"  ups1:\n    address: 192.0.2.3\n    type: ups\n    family: apc-nmc\n    tags: [rack-1]\n" +
		"clients:\n  helpdesk: {access: read}\n  auditor: {}\n"

	err := os.WriteFile(path, []byte(text), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	return path
}

func TestCompletionOffersWhatTheConfigurationAndCatalogHold(t *testing.T) {
	t.Parallel()

	path := completionConfig(t)

	for words, want := range map[string]string{
		"s":                     "sw-dl\nsw-tp\n",
		"sw-tp poe":             "poe\npoe-cycle\n",
		"sw-dl poe":             "poe\n",
		"ups1 self":             "self-test\n",
		"net inventory --t":     "--tag\n--type\n",
		"net inventory --tag ":  "core\nrack-1\n",
		"net locate --devices ": "sw-dl\nsw-tp\nups1\n",
		"devices --type u":      "ups\nunifi\n",
		"mcp --":                "--client\n",
		"mcp --client ":         "auditor\nhelpdesk\n",
		"m":                     "mcp\nmetrics\nmonitor\n",
		"monitor --":            "--once\n--test-notify\n",
		"completion ":           "bash\nfish\nzsh\n",
		"net clock --json ":     "--devices\n--tag\n--type\n--parallel\n--max-drift\n",
		"nobody ":               "",
	} {
		args := append([]string{"__complete", "-c", path}, strings.Split(words, " ")...)

		output, _, err := run(t, "", args...)
		if err != nil || output != want {
			t.Errorf("complete %q = %q, %v; want %q", words, output, err, want)
		}
	}

	output, _, err := run(t, "", "__complete", "-c")
	if err != nil || output != "" {
		t.Fatalf("complete after -c = %q, %v; want nothing, so the shell completes a file", output, err)
	}
}

func TestCompletionPrintsTheScriptOfEachShell(t *testing.T) {
	t.Parallel()

	for shell, want := range map[string]string{
		"bash": "complete -o default -F _netbrida netbrida", "zsh": "compdef _netbrida netbrida",
		"fish": "complete -c netbrida",
	} {
		output, _, err := run(t, "", "completion", shell)
		if err != nil || !strings.Contains(output, want) || !strings.Contains(output, "__complete") {
			t.Fatalf("completion %s = %q, %v", shell, output, err)
		}
	}

	_, _, err := run(t, "", "completion", "tcsh")
	if !errors.Is(err, cli.ErrUsage) {
		t.Fatalf("completion tcsh error = %v; want ErrUsage", err)
	}
}
