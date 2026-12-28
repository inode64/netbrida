package mcpserver

import (
	"io"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/secret"
)

// A backup that is not shown tells why: a long text is no binary file.
func TestBackupTextTellsWhyItIsNotShown(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct{ data, want string }{
		"text":      {data: "hostname sw1\n\x00", want: "hostname sw1\n"},
		"binary":    {data: "a\x00b", want: "f.cfg: 3 bytes, not text; restore takes it back by this name\n"},
		"not UTF-8": {data: "caf\xe9", want: "f.cfg: 4 bytes, not text; restore takes it back by this name\n"},
		"long": {
			data: strings.Repeat("a", maxOutput+1),
			want: "f.cfg: 1048577 bytes, too long to show; restore takes it back by this name\n",
		},
	} {
		got := backupText("f.cfg", []byte(test.data), secret.NewMasker(io.Discard))
		if got != test.want {
			t.Errorf("%s: %q; want %q", name, got, test.want)
		}
	}
}
