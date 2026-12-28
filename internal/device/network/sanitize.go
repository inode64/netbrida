package network

import (
	"context"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/backups"
)

// ErrPrivate reports a sanitized walk that still matches a forbidden expression.
var ErrPrivate = errors.New("private data left")

const hexPrefix = "hex:"

// rules turn a private walk into a public fixture.
type rules struct {
	// Set fixes values by OID, such as sysName, sysContact or serial numbers: text, or hex:aabbcc for the bytes of
	// a hexadecimal value.
	Set map[string]string `json:"set"`
	// Keep lists the OID prefixes kept; empty keeps everything.
	Keep []string `json:"keep"`
	// Drop lists prefixes dropped among the kept ones, such as ARP, routes or sessions.
	Drop []string `json:"drop"`
	// Replace holds [old, new] pairs for OIDs and values. In hexadecimal values the pair also applies
	// hex-encoded, and pairs written hex:aabbcc are searched as raw hexadecimal.
	Replace [][]string `json:"replace"`
	// Forbid holds expressions that must not match the result, case insensitively.
	Forbid []string `json:"forbid"`
}

func parseRules(data []byte) (*rules, error) {
	parsed := new(rules)

	err := jsonv2.Unmarshal(data, parsed, json.DefaultOptionsV1(), jsonv2.RejectUnknownMembers(true))
	if err != nil {
		return nil, fmt.Errorf("%w: rules: %w", action.ErrArguments, err)
	}

	for _, pair := range parsed.Replace {
		if len(pair) != 2 { //nolint:mnd // A pair.
			return nil, fmt.Errorf("%w: rules: each replace entry is [old, new]", action.ErrArguments)
		}

		if strings.TrimPrefix(pair[0], hexPrefix) == "" {
			return nil, fmt.Errorf("%w: rules: a replace entry has nothing to replace", action.ErrArguments)
		}
	}

	for _, value := range slices.Concat(slices.Collect(maps.Values(parsed.Set)), slices.Concat(parsed.Replace...)) {
		digits, raw := strings.CutPrefix(value, hexPrefix)

		_, hexErr := hex.DecodeString(digits)
		if raw && hexErr != nil {
			return nil, fmt.Errorf("%w: rules: %q is not hex: and pairs of digits without separators",
				action.ErrArguments, value)
		}
	}

	parsed.Keep = trimDots(parsed.Keep)
	parsed.Drop = trimDots(parsed.Drop)

	set := make(map[string]string, len(parsed.Set))
	for oid, value := range parsed.Set {
		set[strings.TrimPrefix(oid, ".")] = value
	}

	parsed.Set = set

	return parsed, nil
}

func trimDots(prefixes []string) []string {
	trimmed := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		trimmed = append(trimmed, strings.TrimPrefix(prefix, "."))
	}

	return trimmed
}

// under reports whether oid is prefix or below it; an empty prefix covers everything.
func under(oid string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if prefix == "" || oid == prefix || strings.HasPrefix(oid, prefix+".") {
			return true
		}
	}

	return false
}

func (r *rules) replace(text string, isHex bool) string {
	// Walks write hexadecimal in lower case, but not every tool does.
	if isHex {
		text = strings.ToLower(text)
	}

	for _, pair := range r.Replace {
		previous, next := pair[0], pair[1]

		switch {
		case isHex:
			text = replaceBytes(text, hexDigits(previous), hexDigits(next))
		case !strings.HasPrefix(previous, hexPrefix):
			text = strings.ReplaceAll(text, previous, next)
		}
	}

	return text
}

// replaceBytes replaces previous by next in hexadecimal digits, only where a byte starts: the digits of two bytes
// may hold those of another across them.
func replaceBytes(text, previous, next string) string {
	const digitsPerByte = 2

	replaced := make([]byte, 0, len(text))

	for text != "" {
		rest, found := strings.CutPrefix(text, previous)
		if found {
			replaced = append(replaced, next...)
		} else {
			size := min(digitsPerByte, len(text))
			replaced, rest = append(replaced, text[:size]...), text[size:]
		}

		text = rest
	}

	return string(replaced)
}

// hexDigits are the digits of a value of the rules for a hexadecimal value of the walk: those after hex:, else those
// of its text.
func hexDigits(value string) string {
	if digits, raw := strings.CutPrefix(value, hexPrefix); raw {
		return strings.ToLower(digits)
	}

	return hex.EncodeToString([]byte(value))
}

// sanitize applies the rules to the snmprec lines and refuses a result that still matches a forbidden
// expression, in the text or in what a hexadecimal value decodes to.
func sanitize(lines []string, rules *rules) (string, int, error) {
	output := map[string]string{}
	// decoded holds the text of the hexadecimal values by OID, where a forbidden expression is not visible as
	// such.
	decoded := map[string]string{}

	for number, line := range lines {
		fields := strings.SplitN(line, "|", 3) //nolint:mnd // OID, type and value.
		if len(fields) != 3 {                  //nolint:mnd // OID, type and value.
			return "", 0, fmt.Errorf("%w: line %d is not OID|type|value", action.ErrArguments, number+1)
		}

		oid, err := checkOID(fields[0])
		if err != nil {
			return "", 0, fmt.Errorf("line %d: %w", number+1, err)
		}

		oid = strings.TrimPrefix(oid, ".")
		tag, value := fields[1], fields[2]
		// 4x, and 68x for an opaque value.
		isHex := strings.HasSuffix(tag, "x")

		if (len(rules.Keep) > 0 && !under(oid, rules.Keep)) || under(oid, rules.Drop) {
			continue
		}

		oid = rules.replace(oid, false)

		fixed, isSet := rules.Set[oid]

		switch {
		case !isSet:
			fixed = rules.replace(value, isHex)
		case isHex:
			fixed = hexDigits(fixed)
		}

		output[oid] = oid + "|" + tag + "|" + fixed
		delete(decoded, oid)

		raw, err := hex.DecodeString(fixed)
		if isHex && err == nil {
			decoded[oid] = string(raw)
		}
	}

	text := sortedLines(output)

	err := rules.check(append([]string{text}, slices.Sorted(maps.Values(decoded))...))
	if err != nil {
		return "", 0, err
	}

	return text, len(output), nil
}

// check refuses texts that still match a forbidden expression.
func (r *rules) check(texts []string) error {
	checked := strings.Join(texts, "\n")

	var matched []string

	for _, expression := range r.Forbid {
		pattern, err := regexp.Compile("(?i)" + expression)
		if err != nil {
			return fmt.Errorf("%w: forbid %q: %w", action.ErrArguments, expression, err)
		}

		if pattern.MatchString(checked) {
			matched = append(matched, expression)
		}
	}

	if len(matched) > 0 {
		return fmt.Errorf("%w: %q still match; nothing written", ErrPrivate, matched)
	}

	return nil
}

func (f *functions) sanitizeSpec() *action.Spec {
	return spec("sanitize", "Make a public fixture from a private snmprec of the backups directory: keep and "+
		"drop OID prefixes, replace text in OIDs and values (also hex-encoded in hexadecimal values), fix "+
		"values by OID, and refuse to write when a forbidden expression still matches, also in what a hexadecimal "+
		"value decodes to.", f.sanitize,
		param(paramInput, action.String, true, "snmprec file in the backups directory."),
		param(paramOutput, action.String, true, "Fixture file to create there."),
		param(paramRules, action.String, true, `JSON rules, or the name of a .json file in the backups directory: `+
			`{"keep": [OID prefixes, default all], "drop": [prefixes], "replace": [[old, new]], `+
			`"set": {OID: value}, "forbid": [expressions]}. In replace and set, hex:aabbcc stands for those `+
			`bytes in the hexadecimal values.`))
}

func (*functions) sanitize(_ context.Context, req *action.Request) error {
	files, err := backups.Open(req)
	if err != nil {
		return err
	}

	defer files.Close() //nolint:errcheck // Nothing was written through the root itself.

	source := []byte(req.Args.String(paramRules))
	if !strings.HasPrefix(strings.TrimSpace(string(source)), "{") {
		source, err = files.Read(string(source))
		if err != nil {
			return err
		}
	}

	parsed, err := parseRules(source)
	if err != nil {
		return err
	}

	data, err := files.Read(req.Args.String(paramInput))
	if err != nil {
		return err
	}

	text, count, err := sanitize(textLines(data), parsed)
	if err != nil {
		return err
	}

	path, err := files.Create(req.Args.String(paramOutput), []byte(text))
	if err != nil {
		return err
	}

	req.Printf("%d lines -> %s", count, path)

	return nil
}
