package buildinfo

import (
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
)

//nolint:paralleltest // The injected version is package state shared with every caller.
func TestLineFollowsInjectedVersion(t *testing.T) {
	injected := version

	t.Cleanup(func() { version = injected })

	version = ""

	if line := Line(); !strings.HasPrefix(line, "netbrida devel (") {
		t.Fatalf("Line() without injection = %q; want the devel release", line)
	}

	version = "release-test"

	line := Line()
	if !strings.HasPrefix(line, "netbrida release-test (") || !strings.Contains(line, runtime.Version()) {
		t.Fatalf("Line() = %q; want program, release and Go version", line)
	}
}

func TestVCSRevisionMarksModifiedTrees(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name     string
		want     string
		settings []debug.BuildSetting
	}{
		{name: "no revision", settings: nil, want: ""},
		{
			name:     "clean",
			settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "0123456789abcdef"}},
			want:     "0123456789ab",
		},
		{
			name: "modified",
			settings: []debug.BuildSetting{
				{Key: "vcs.revision", Value: "0123456789abcdef"},
				{Key: "vcs.modified", Value: "true"},
			},
			want: "0123456789ab-dirty",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := vcsRevision(test.settings); got != test.want {
				t.Fatalf("vcsRevision() = %q; want %q", got, test.want)
			}
		})
	}
}
