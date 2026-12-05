package network

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

var numericOID = regexp.MustCompile(`^\.?\d+(\.\d+)+$`)

// checkOID returns a numeric OID with a leading dot, as net-snmp prints them and gosnmp expects them.
func checkOID(value string) (string, error) {
	value = strings.TrimSpace(value)
	if !numericOID.MatchString(value) {
		return "", fmt.Errorf("%w: %q is not a numeric OID such as .1.3.6.1.2.1.1", action.ErrArguments, value)
	}

	return "." + strings.TrimPrefix(value, "."), nil
}

// sortedLines returns the values of lines, keyed by OID, in OID order and ending in a newline.
func sortedLines(lines map[string]string) string {
	oids := make([]string, 0, len(lines))
	for oid := range lines {
		oids = append(oids, oid)
	}

	// snmpsim needs a snmprec in OID order.
	slices.SortFunc(oids, snmpclient.CompareOIDs)

	var text strings.Builder

	for _, oid := range oids {
		text.WriteString(lines[oid]) //nolint:errcheck // strings.Builder writes do not fail.
		text.WriteByte('\n')         //nolint:errcheck // strings.Builder writes do not fail.
	}

	return text.String()
}

// textLines splits a file into lines without line endings and without the empty last one.
func textLines(data []byte) []string {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	if text == "" {
		return nil
	}

	return strings.Split(strings.TrimSuffix(text, "\n"), "\n")
}
