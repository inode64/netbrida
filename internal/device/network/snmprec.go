package network

import (
	"context"
	"encoding/hex"
	"regexp"
	"strings"

	"github.com/inode64/netbrida/internal/backups"

	"github.com/inode64/netbrida/internal/action"
)

// netsnmpTypes maps the types net-snmp prints to snmprec tags; Unsigned32 is a Gauge32 for snmpsim. Opaque is left
// out, as in the walks of netbrida: net-snmp prints the number inside, not the bytes a snmprec needs.
func netsnmpTypes() map[string]string {
	return map[string]string{
		"STRING": "4", "INTEGER": "2", "Gauge32": "66", "Counter32": "65", "Counter64": "70",
		"Timeticks": "67", "OID": "6", "IpAddress": "64", "Hex-STRING": "4x", "Unsigned32": "66",
		"BITS": "4x",
	}
}

const (
	typeString    = "STRING"
	typeHexString = "Hex-STRING"
	// paramInput and paramOutput name the file snmprec and sanitize read and the one they create; paramRules,
	// what sanitize replaces.
	paramInput  = "input"
	paramOutput = "output"
	paramRules  = "rules"
)

var (
	walkLine = regexp.MustCompile(`^\.?(\d+(?:\.\d+)+) = (?:([A-Za-z0-9-]+): ?)?(.*)$`)
	notHex   = regexp.MustCompile(`[^0-9A-Fa-f]`)
	hexLine  = regexp.MustCompile(`^(?:[0-9A-Fa-f]{2}\s*)+$`)
	escaped  = regexp.MustCompile(`\\.`)
	digits   = regexp.MustCompile(`^\d+$`)
)

type walkEntry struct {
	oid, kind, value string
}

// fromNetSNMP converts the output of a net-snmp walk made with -m "" -On -Ot (numeric OIDs, no MIBs,
// timeticks as numbers) into a snmprec sorted by OID. Strings that span lines are joined again with a line
// break, and those holding a line break or a "|" go in hexadecimal; a bare number is a Timeticks. Lines
// such as "No more variables" and the last ones of a walk, such as "End of MIB", are left out.
func fromNetSNMP(lines []string) string {
	var entries []*walkEntry

	for _, line := range lines {
		match := walkLine.FindStringSubmatch(line)
		if match != nil {
			entries = append(entries, &walkEntry{oid: match[1], kind: match[2], value: match[3]})

			continue
		}

		if len(entries) == 0 {
			continue
		}

		last := entries[len(entries)-1]

		switch {
		case last.kind == typeString && unclosed(last.value):
			last.value += "\n" + line
		case last.kind == typeHexString && hexLine.MatchString(line):
			last.value += " " + line
		}
	}

	types := netsnmpTypes()
	output := map[string]string{}

	for _, entry := range entries {
		kind, value := normalize(entry.kind, entry.value)

		tag, known := types[kind]
		if !known {
			continue
		}

		output[entry.oid] = entry.oid + "|" + tag + "|" + value
	}

	return sortedLines(output)
}

// unclosed reports whether the quote that opens text is still open: the next line belongs to it.
func unclosed(text string) bool {
	return strings.Count(escaped.ReplaceAllString(text, ""), `"`) == 1
}

func normalize(kind, value string) (string, string) {
	switch {
	case kind == "" && strings.HasPrefix(value, `""`):
		kind, value = typeString, ""
	case kind == "" && digits.MatchString(value):
		// With -Ot, timeticks come as a bare number.
		kind = "Timeticks"
	}

	switch kind {
	case typeString:
		if len(value) >= 2 && strings.HasPrefix(value, `"`) && strings.HasSuffix(value, `"`) {
			value = strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(value[1 : len(value)-1])
		}

		if strings.ContainsAny(value, "\n|") {
			kind, value = typeHexString, hex.EncodeToString([]byte(value))
		}
	case typeHexString, "BITS":
		value = strings.ToLower(notHex.ReplaceAllString(value, ""))
	case "OID":
		value = strings.TrimLeft(value, ".")
	}

	return kind, value
}

func (f *functions) snmprecSpec() *action.Spec {
	return spec(
		"snmprec",
		"Convert a net-snmp walk made with snmpwalk -m \"\" -On -Ot (numeric OIDs, no MIBs) "+
			"into the snmprec format of snmpsim, sorted by OID, as a new file of the backups directory. "+
			"snmp-walk already saves snmprec; this is for walks made elsewhere.",
		f.snmprec,
		param(paramInput, action.String, true, "Walk file in the backups directory."),
		param(
			paramOutput,
			action.String,
			false,
			"snmprec file to create there (default: input with .txt replaced by .snmprec).",
		),
	)
}

func (*functions) snmprec(_ context.Context, req *action.Request) error {
	files, err := backups.Open(req)
	if err != nil {
		return err
	}

	defer files.Close() //nolint:errcheck // Nothing was written through the root itself.

	input := req.Args.String(paramInput)

	data, err := files.Read(input)
	if err != nil {
		return err
	}

	output := req.Args.String(paramOutput)
	if output == "" {
		output = strings.TrimSuffix(input, ".txt") + ".snmprec"
	}

	text := fromNetSNMP(textLines(data))

	path, err := files.Create(output, []byte(text))
	if err != nil {
		return err
	}

	req.Printf("%d lines -> %s", strings.Count(text, "\n"), path)

	return nil
}
