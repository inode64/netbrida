package network

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/inode64/netbrida/internal/action"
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

// compareOID orders numeric OIDs arc by arc, as snmpsim needs a snmprec sorted.
func compareOID(left, right string) int {
	leftArcs, rightArcs := strings.Split(left, "."), strings.Split(right, ".")

	for index := range min(len(leftArcs), len(rightArcs)) {
		order := compareArc(leftArcs[index], rightArcs[index])
		if order != 0 {
			return order
		}
	}

	return cmp.Compare(len(leftArcs), len(rightArcs))
}

// compareArc compares two decimal arcs of any length without converting them.
func compareArc(left, right string) int {
	left, right = strings.TrimLeft(left, "0"), strings.TrimLeft(right, "0")
	if len(left) != len(right) {
		return cmp.Compare(len(left), len(right))
	}

	return strings.Compare(left, right)
}

// sortedLines returns the values of lines, keyed by OID, in OID order and ending in a newline.
func sortedLines(lines map[string]string) string {
	oids := make([]string, 0, len(lines))
	for oid := range lines {
		oids = append(oids, oid)
	}

	slices.SortFunc(oids, compareOID)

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
