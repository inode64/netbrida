package secret_test

import (
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/secret"
)

func TestHideValuesKnowsTheTypesOfAConsoleAndThePValues(t *testing.T) {
	t.Parallel()

	const value = "0123456789abcdef"

	for _, line := range []string{
		"username admin privilege 15 password encrypted " + value,
		"username admin password 7 " + value,
		"enable password level 15 7 " + value,
		`enable password level 15 "` + value + `"`,
		"snmp-server community " + value + " rw",
		"P34=" + value,
		`{"password":"a\"` + value + `"}`,
		"password=5 " + value,
		"enable secret a,b;" + value,
	} {
		if got := secret.HideValues(line); strings.Contains(got, value) {
			t.Errorf("HideValues(%s) = %s", line, got)
		}
	}
}
