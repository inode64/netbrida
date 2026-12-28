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
		"username admin password 15 " + value,
		"enable password level 15 15 " + value,
		"snmp-server host 192.0.2.1 version 2c " + value,
		"snmp-server host 192.0.2.1 " + value + " version 2c",
		"snmp-server host 2001:db8::1 version 1 " + value + " port 50001",
		"snmp-server user operator admins v3 auth md5 " + value + " priv plain",
		"snmp-server user operator admins v3 encrypted auth sha 01 priv des " + value,
		"snmp-server user operator admins v3 encrypted auth sha 01 priv " + value,
		"snmp-server user operator remote admins smode v3 slev authPriv cmode SHA cpwd " + value + " emode DES epwd 1",
		"snmp-server user operator remote admins smode v3 slev authPriv cmode SHA cpwd 1 emode DES epwd " + value,
	} {
		if got := secret.HideValues(line); strings.Contains(got, value) {
			t.Errorf("HideValues(%s) = %s", line, got)
		}
	}
}

func TestHideValuesKeepsTheRestOfTheSNMPCommands(t *testing.T) {
	t.Parallel()

	const text = "snmp-server host 192.0.2.1 version 2c public\r\nsnmp-server user operator admins v2c\r\n" +
		"snmp-server user operator admins v3 auth sha one priv two\r\nsnmp-server location rack\r\n"

	want := "snmp-server host 192.0.2.1 <HIDDEN>\r\nsnmp-server user operator admins v2c\r\n" +
		"snmp-server user operator admins v3 auth <HIDDEN>\r\nsnmp-server location rack\r\n"
	if got := secret.HideValues(text); got != want {
		t.Fatalf("HideValues() = %q, want %q", got, want)
	}
}
