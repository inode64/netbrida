package leases

import (
	"fmt"
	"strconv"
	"strings"
	"text/scanner"
	"time"
	"unicode"
)

// ISC journals may contain nested event blocks, quoted semicolons and several declarations per IP.
// Tokenize those boundaries instead of splitting lines or stopping at the first closing brace.
type iscReader struct {
	scan   scanner.Scanner
	failed bool
}

func (r *iscReader) next() string {
	for r.scan.Scan() != scanner.EOF {
		if r.scan.TokenText() == "#" {
			for {
				char := r.scan.Next()
				if char == '\n' || char == scanner.EOF {
					break
				}
			}

			continue
		}

		return r.scan.TokenText()
	}

	return ""
}

func parseISCLeases(data []byte) ([]Lease, error) {
	var reader iscReader
	reader.scan.Init(strings.NewReader(string(data)))
	reader.scan.Mode = scanner.ScanIdents | scanner.ScanStrings
	reader.scan.IsIdentRune = func(char rune, _ int) bool {
		return unicode.IsLetter(char) || unicode.IsDigit(char) || strings.ContainsRune("_-.:/", char)
	}
	reader.scan.Error = func(*scanner.Scanner, string) { reader.failed = true }
	entries, depth := []Lease{}, 0

	for token := reader.next(); token != ""; token = reader.next() {
		switch {
		case token == "lease" && depth == 0:
			entry, err := reader.lease()
			if err != nil {
				return nil, err
			}

			entries = append(entries, entry)
		case token == "{":
			depth++
		case token == "}":
			depth--
		}
	}

	if reader.failed || depth != 0 {
		return nil, fmt.Errorf("%w: malformed ISC lease database", ErrInvalid)
	}

	return entries, nil
}

func (r *iscReader) lease() (Lease, error) {
	var entry Lease

	entry.IP, _ = CanonicalPair(r.next(), "")

	entry.Status = "lease-unknown"
	if r.next() != "{" || entry.IP == "" {
		return entry, fmt.Errorf("%w: invalid ISC lease declaration", ErrInvalid)
	}

	depth, fields := 1, []string{}

	for depth > 0 {
		token := r.next()
		if token == "" {
			return entry, fmt.Errorf("%w: unfinished ISC lease declaration", ErrInvalid)
		}

		switch token {
		case "{":
			depth++
			fields = nil
		case "}":
			depth--
		case ";":
			err := iscField(&entry, fields)
			if err != nil {
				return entry, err
			}

			fields = nil
		default:
			if depth == 1 {
				fields = append(fields, token)
			}
		}
	}

	if len(fields) > 0 {
		return entry, fmt.Errorf("%w: unterminated ISC lease field", ErrInvalid)
	}

	if entry.LastSeen.IsZero() {
		entry.LastSeen = entry.Started
	}

	return entry, nil
}

func iscField(entry *Lease, fields []string) error {
	const minimumFields = 2
	if len(fields) < minimumFields {
		return nil
	}

	var err error

	switch fields[0] {
	case "hardware":
		if len(fields) == 3 && fields[1] == "ethernet" {
			_, entry.MAC = CanonicalPair(entry.IP, fields[2])
		}
	case "binding":
		if len(fields) == 3 && fields[1] == "state" {
			entry.Status = "lease-" + fields[2]
		}
	case "client-hostname":
		entry.Hostname, err = strconv.Unquote(fields[1])
	case "cltt":
		entry.LastSeen, err = iscDate(fields[1:])
	case "starts":
		entry.Started, err = iscDate(fields[1:])
	case "ends":
		entry.Expires, err = iscDate(fields[1:])
	}

	if err != nil {
		return fmt.Errorf("%w: invalid ISC %s field", ErrInvalid, fields[0])
	}

	return nil
}

func iscDate(fields []string) (time.Time, error) {
	if len(fields) == 1 && fields[0] == "never" {
		return time.Time{}, nil
	}

	if len(fields) == 2 && fields[0] == "epoch" {
		seconds, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			return time.Time{}, fmt.Errorf("lease epoch: %w", err)
		}

		return time.Unix(seconds, 0).UTC(), nil
	}

	const dateFields = 3
	if len(fields) != dateFields {
		return time.Time{}, fmt.Errorf("%w: invalid lease date", ErrInvalid)
	}

	date, err := time.Parse("2006/01/02 15:04:05", fields[1]+" "+fields[2])
	if err != nil {
		return time.Time{}, fmt.Errorf("lease date: %w", err)
	}

	return date, nil
}
