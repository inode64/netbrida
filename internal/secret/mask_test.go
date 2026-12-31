package secret_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/secret"
)

func TestMaskerHidesSecretsSplitAcrossWrites(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer

	masker := secret.NewMasker(&out)
	masker.Add("S3cr3tPass", "<PASSWORD>")
	masker.Add("S3cr3tPassword", "<OTHER>")
	masker.Add("ab", "<SHORT>")

	for _, chunk := range []string{"user admin password S3cr", "3tPass\nnext S3cr3tPassword", " end"} {
		_, err := masker.Write([]byte(chunk))
		if err != nil {
			t.Fatal(err)
		}
	}

	err := masker.Flush()
	if err != nil {
		t.Fatal(err)
	}

	got := out.String()
	if strings.Contains(got, "S3cr3t") || got != "user admin password <PASSWORD>\nnext <OTHER> end" {
		t.Fatalf("masked output = %q", got)
	}

	if masker.Mask("cab") != "cab" {
		t.Fatal("a value shorter than three characters was masked")
	}
}

var errTest = errors.New("request failed")

func TestMaskerErrorKeepsTheChain(t *testing.T) {
	t.Parallel()

	masker := secret.NewMasker(io.Discard)
	masker.Add("p@ss word", "<PASSWORD>")

	err := masker.Error(fmt.Errorf("GET /x?pwd=p%%40ss+word: %w", errTest))
	if err.Error() != "GET /x?pwd=<PASSWORD>: request failed" || !errors.Is(err, errTest) {
		t.Fatalf("masked error = %q, chain kept %v", err, errors.Is(err, errTest))
	}

	if masker.Error(nil) != nil || !errors.Is(masker.Error(errTest), errTest) {
		t.Fatal("Error changes errors without secrets")
	}
}

// Devices echo a password as their format writes it: the masker knows those forms too.
func TestMaskerHidesTheEncodedFormsOfASecret(t *testing.T) {
	t.Parallel()

	const value = `Se"c<r>e\\t&1`

	masker := secret.NewMasker(new(bytes.Buffer))
	masker.Add(value, "<PASSWORD>")

	for _, text := range []string{
		`{"password":"Se\"c<r>e\\\\t&1"}`,
		`{"password":"Se\"c\u003cr\u003ee\\\\t\u00261"}`,
		`<input value="Se&#34;c&lt;r&gt;e\\t&amp;1">`,
	} {
		if got := masker.Mask(text); !strings.Contains(got, "<PASSWORD>") {
			t.Errorf("Mask(%s) = %s; want the password hidden", text, got)
		}
	}
}

// A TP-Link SG2210P lists its communities in a column of 16 characters: a longer one goes on in the next line.
func TestMaskerHidesASecretWrappedByATable(t *testing.T) {
	t.Parallel()

	const (
		community = "fixture-ro-long-name"

		header = "Index     Name             Type           MIB-View\n"
		other  = "1         public           read-only      viewDefault\n"
	)

	for _, test := range []struct {
		name, value, text, want string
	}{
		{
			"two lines", community,
			header + other + "2         fixture-ro-long- read-only      viewDefault\n          name                \n",
			header + other + "2         <COMMUNITY>      read-only      viewDefault\n                              \n",
		},
		{
			"three lines in a narrow column", "fixture-long",
			"Name  Type\nfixtu ro\nre-lo\nng\nSW1#", "Name  Type\n<COMM ro\n     \n  \nSW1#",
		},
		{
			"another that starts the same", community,
			"2         fixture-ro-long- read-only\n          names\n",
			"2         fixture-ro-long- read-only\n          names\n",
		},
		{
			"another column", community,
			"2         fixture-ro-long- read-only\n name\n", "2         fixture-ro-long- read-only\n name\n",
		},
		{
			"cut at the end", community,
			"2         fixture-ro-long- read-only\n", "2         fixture-ro-long- read-only\n",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer

			masker := secret.NewMasker(&out)
			masker.Add(test.value, "<COMMUNITY>")

			_, err := masker.Write([]byte(test.text))
			if err == nil {
				err = masker.Flush()
			}

			if err != nil || out.String() != test.want || masker.Mask(test.text) != test.want {
				t.Fatalf("written %q (%v), masked %q; want %q", out.String(), err, masker.Mask(test.text), test.want)
			}
		})
	}
}

func TestWriteJSONPreservesUnfinishedMaskedLines(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer

	masker := secret.NewMasker(&out)
	masker.Add("secret-value", "<TOKEN>")

	_, err := masker.Write([]byte("secret-"))
	if err != nil {
		t.Fatal(err)
	}

	err = masker.WriteJSON([]string{"example"}, "")
	if err == nil || out.Len() != 0 {
		t.Fatalf("JSON split a pending line: %q, %v", out.String(), err)
	}

	_, err = masker.Write([]byte("value\n"))
	if err != nil || out.String() != "<TOKEN>\n" {
		t.Fatalf("unfinished line after JSON = %q, %v", out.String(), err)
	}
}

func TestWriteJSONRejectsDuplicateKeysAfterMasking(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer

	masker := secret.NewMasker(&out)
	masker.Add("first-value", "<TOKEN>")
	masker.Add("second-value", "<TOKEN>")

	err := masker.WriteJSON(map[string]string{"first-value": "one", "second-value": "two"}, "")
	if err == nil || out.Len() != 0 {
		t.Fatalf("ambiguous object = %q, %v", out.String(), err)
	}
}
