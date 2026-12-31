// Package secret hides passwords and session tokens in the output shown to operators and MCP clients.
package secret

import (
	"bytes"
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"html"
	"io"
	"net/url"
	"slices"
	"strings"
	"sync"
)

// minLength skips values so short that hiding them would garble unrelated text.
const minLength = 3

type entry struct {
	value, label string
}

// blanks are what separates the words of a line, its end included.
const blanks = " \t\r\n"

// Masker is a writer that replaces every registered secret by its label, one complete line at a time,
// so a secret split across two writes is still hidden. One that a table wraps into the next line is hidden when
// both lines come in the same write, as a transcript does.
type Masker struct {
	out     io.Writer
	secrets []entry
	pending []byte
	mu      sync.Mutex
}

// NewMasker writes the masked text to out.
func NewMasker(out io.Writer) *Masker {
	return &Masker{out: out, secrets: nil, pending: nil, mu: sync.Mutex{}}
}

// Add registers value, shown as label from now on, also in the encoded forms it takes in a URL, in JSON and in a
// web page.
func (m *Masker) Add(value, label string) {
	value = strings.TrimSpace(value)
	if len(value) < minLength {
		return
	}

	m.register(
		entry{value: value, label: label},
		entry{value: url.QueryEscape(value), label: label},
		entry{value: url.PathEscape(value), label: label},
		entry{value: jsonText(value, false), label: label},
		entry{value: jsonText(value, true), label: label},
		entry{value: html.EscapeString(value), label: label},
	)
}

// jsonText is value as a JSON string holds it, without its quotes. Many encoders also escape what HTML does.
func jsonText(value string, escapeHTML bool) string {
	quoted, err := json.Marshal(value, jsontext.EscapeForHTML(escapeHTML), jsontext.AllowInvalidUTF8(true))
	if err != nil {
		return value
	}

	return string(quoted[1 : len(quoted)-1])
}

// Error returns err with its message masked: errors reach the operator too, and an HTTP error quotes the
// URL, tokens included. errors.Is and errors.As still see err.
func (m *Masker) Error(err error) error {
	if err == nil {
		return nil
	}

	text := m.Mask(err.Error())
	if text == err.Error() {
		return err
	}

	return &maskedError{err: err, text: text}
}

type maskedError struct {
	err  error
	text string
}

func (e *maskedError) Error() string { return e.text }

func (e *maskedError) Unwrap() error { return e.err }

// Mask returns text with every registered secret replaced.
func (m *Masker) Mask(text string) string {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.mask(text)
}

// Write buffers p and writes its complete lines masked.
func (m *Masker) Write(data []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	// The pending fragment has no newline. Search only the new bytes even for long, fragmented lines.
	complete, tail, found := bytes.CutLast(data, []byte{'\n'})
	if !found {
		m.pending = append(m.pending, data...)

		return len(data), nil
	}

	lines := string(m.pending) + string(complete) + "\n"
	m.pending = slices.Clone(tail)

	_, err := io.WriteString(m.out, m.mask(lines))
	if err != nil {
		return 0, fmt.Errorf("write output: %w", err)
	}

	return len(data), nil
}

var errPartialLine = errors.New("cannot write a JSON report in the middle of a line")

// WriteJSON writes a typed report in one piece. Mask its string fields and map keys before encoding:
// replacing text afterwards can corrupt fixed field names, numbers, booleans and escape sequences.
func (m *Masker) WriteJSON(report any, indent string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.pending) != 0 {
		return errPartialLine
	}

	options := []json.Options{jsonv1.DefaultOptionsV1()}
	if indent != "" {
		options = append(options, jsontext.WithIndent(indent))
	}

	if len(m.secrets) > 0 {
		mask := json.MarshalToFunc(func(enc *jsontext.Encoder, value string) error {
			return enc.WriteToken(jsontext.String(m.mask(value)))
		})
		options = append(options, json.WithMarshalers(mask), jsontext.AllowDuplicateNames(false))
	}

	data, err := json.Marshal(report, options...)
	if err != nil {
		return fmt.Errorf("encode JSON: %w", err)
	}

	_, err = m.out.Write(append(data, '\n'))
	if err != nil {
		return fmt.Errorf("write output: %w", err)
	}

	return nil
}

// Flush writes the last, unterminated line.
func (m *Masker) Flush() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.pending) == 0 {
		return nil
	}

	text := m.mask(string(m.pending))
	m.pending = nil

	_, err := io.WriteString(m.out, text)
	if err != nil {
		return fmt.Errorf("write output: %w", err)
	}

	return nil
}

// Share registers in other every secret m hides, as when a session opened in one run serves the next.
func (m *Masker) Share(other *Masker) {
	m.mu.Lock()
	secrets := slices.Clone(m.secrets)
	m.mu.Unlock()

	other.register(secrets...)
}

// register merges ready-to-mask forms. Escaping them again on each session reuse would keep
// adding new encodings of the same secret.
func (m *Masker) register(forms ...entry) {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, form := range forms {
		if !slices.ContainsFunc(m.secrets, func(e entry) bool { return e.value == form.value }) {
			m.secrets = append(m.secrets, form)
		}
	}

	// Longer values first, so a secret containing another is not half replaced.
	slices.SortFunc(m.secrets, func(a, b entry) int { return len(b.value) - len(a.value) })
}

func (m *Masker) mask(text string) string {
	text = m.maskWrapped(text)

	for _, secret := range m.secrets {
		text = strings.ReplaceAll(text, secret.value, secret.label)
	}

	return text
}

// maskWrapped hides the secrets that a table of a console wraps: what does not fit in the column goes on in the next
// line, under its start, as a TP-Link SG2210P lists a community of more than 16 characters. One whole in its line is
// left to mask.
func (m *Masker) maskWrapped(text string) string {
	lines := strings.SplitAfter(text, "\n")

	for first := range lines[:len(lines)-1] {
		for column := range len(lines[first]) {
			if wordAt(lines[first], column) == "" {
				continue
			}

			for _, secret := range m.secrets {
				count := wrapped(lines[first:], column, secret.value)
				if count > 1 {
					hideColumn(lines[first:first+count], column, secret.label)
				}
			}
		}
	}

	return strings.Join(lines, "")
}

// wrapped is how many of lines hold value, in words that start at column, one under another; 0 when they do not hold
// it whole.
func wrapped(lines []string, column int, value string) int {
	for index, line := range lines {
		part := wordAt(line, column)

		rest, found := strings.CutPrefix(value, part)
		if part == "" || !found {
			return 0
		}

		if rest == "" {
			return index + 1
		}

		value = rest
	}

	return 0
}

// hideColumn puts label in place of the word at column of the first of lines, and blanks in the others. Each word
// keeps its length, so the other columns stay in their place.
func hideColumn(lines []string, column int, label string) {
	for index, line := range lines {
		size := len(wordAt(line, column))
		lines[index] = line[:column] + fmt.Sprintf("%-*.*s", size, size, label) + line[column+size:]
		label = ""
	}
}

// wordAt is the word of line that starts at column, empty when none does.
func wordAt(line string, column int) string {
	if column >= len(line) || column > 0 && strings.IndexByte(blanks, line[column-1]) < 0 {
		return ""
	}

	word := line[column:]
	if end := strings.IndexAny(word, blanks); end >= 0 {
		word = word[:end]
	}

	return word
}
