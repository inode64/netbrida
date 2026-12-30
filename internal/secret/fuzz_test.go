package secret_test

import (
	"bytes"
	"net/url"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/secret"
)

func FuzzMaskerWrites(f *testing.F) {
	f.Add("a pass&word/42", uint16(5))
	f.Add("áéí?#=token", uint16(1))
	f.Fuzz(func(t *testing.T, value string, split uint16) {
		value = strings.TrimSpace(value)
		// Passwords are single-line; the writer commits complete lines as they arrive.
		if len(value) < 3 || strings.ContainsAny(value, "\r\n") {
			t.Skip()
		}

		var output bytes.Buffer

		masker := secret.NewMasker(&output)
		masker.Add(value, "<SECRET>")
		// No word of the first line starts over the last one: a secret in both would be one that a table wraps, which
		// is hidden only when they come in the same write.
		text := "before " + value + " " + url.QueryEscape(value) + " " + url.PathEscape(value) + " after\n last"

		position := int(split) % (len(text) + 1)

		_, err := masker.Write([]byte(text[:position]))
		if err != nil {
			t.Fatal(err)
		}

		_, err = masker.Write([]byte(text[position:]))
		if err != nil {
			t.Fatal(err)
		}

		err = masker.Flush()
		if err != nil {
			t.Fatal(err)
		}

		if output.String() != masker.Mask(text) {
			t.Fatalf("split %d changed masking", position)
		}
		// Compare exact replacements only when the label and framing do not themselves contain the secret.
		framing := "before after last <SECRET>"
		if !strings.Contains(framing, value) && masker.Mask(value) == value {
			t.Fatal("registered secret was not hidden")
		}
	})
}
