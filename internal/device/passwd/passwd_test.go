package passwd_test

import (
	"strings"
	"testing"
	"unicode"

	"github.com/inode64/netbrida/internal/device/passwd"
)

func TestGeneratedPasswordsMixClasses(t *testing.T) {
	t.Parallel()

	for range 50 {
		password, err := passwd.Generate()
		if err != nil {
			t.Fatal(err)
		}

		if len(password) != 14 || strings.ContainsAny(password, "0O1lI") ||
			strings.IndexFunc(password, unicode.IsUpper) < 0 || strings.IndexFunc(password, unicode.IsLower) < 0 ||
			strings.IndexFunc(password, unicode.IsDigit) < 0 {
			t.Fatalf("Generate() = %q", password)
		}
	}
}
