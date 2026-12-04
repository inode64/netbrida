package cli_test

import (
	"bytes"
	"errors"
	"runtime"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/cli"
)

func TestVersionPrintsBuildIdentity(t *testing.T) {
	t.Parallel()

	for _, flag := range []string{"--version", "-version"} {
		t.Run(flag, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			err := cli.Run([]string{flag}, &stdout, &stderr)
			if err != nil {
				t.Fatalf("Run(%q) error = %v; stderr %q", flag, err, stderr.String())
			}

			output := stdout.String()
			if !strings.HasPrefix(output, "netbrida ") || !strings.Contains(output, runtime.Version()) {
				t.Fatalf("Run(%q) output = %q; want program name and Go version", flag, output)
			}

			if strings.Count(output, "\n") != 1 || stderr.Len() != 0 {
				t.Fatalf("Run(%q) output = %q, stderr = %q; want one stdout line", flag, output, stderr.String())
			}
		})
	}
}

func TestHelpSucceeds(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer

	err := cli.Run([]string{"-h"}, &stdout, &stderr)
	if err != nil {
		t.Fatalf("Run(-h) error = %v", err)
	}

	if stdout.Len() != 0 || !strings.Contains(stderr.String(), "-version") {
		t.Fatalf("Run(-h) stdout = %q, stderr = %q; want usage on stderr only", stdout.String(), stderr.String())
	}
}

func TestRejectsInvalidUsage(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{
		nil,
		{"--unknown"},
		{"--version", "extra"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			err := cli.Run(args, &stdout, &stderr)
			if !errors.Is(err, cli.ErrUsage) {
				t.Fatalf("Run(%q) error = %v; want ErrUsage", args, err)
			}

			if stdout.Len() != 0 {
				t.Fatalf("Run(%q) stdout = %q; want nothing", args, stdout.String())
			}
		})
	}
}
