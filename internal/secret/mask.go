// Package secret hides passwords and session tokens in the output shown to operators and MCP clients.
package secret

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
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

// Masker is a writer that replaces every registered secret by its label, one complete line at a time,
// so a secret split across two writes is still hidden.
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
	for _, secret := range m.secrets {
		text = strings.ReplaceAll(text, secret.value, secret.label)
	}

	return text
}
