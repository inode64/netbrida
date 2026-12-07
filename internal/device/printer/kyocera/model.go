// Package kyocera manages contacts in the machine address book through Command Center RX.
package kyocera

import (
	"errors"
	"fmt"
	"html"
	"regexp"
	"strconv"
	"strings"
)

const pageSize = 10

var (
	errModel = errors.New("unrecognized Command Center RX response")
	// Only literal assignments are read; scripts supplied by a device are never executed.
	assignment = regexp.MustCompile(
		`(?:_pp\.([A-Za-z0-9_]+)(\[index\])?\s*=\s*(?:parseInt\(\s*)?'((?:\\.|[^'\\])*)'|index\s*=\s*parseInt\(\s*'(\d+)')`,
	)
)

type model struct {
	values map[string]string
	rows   []map[string]string
}

func parseModel(body string) (model, error) {
	result, err := parseAssignments(body)
	if err != nil {
		return result, err
	}

	if _, exists := result.values["hiddenvalue"]; !exists {
		return result, fmt.Errorf("%w: missing form token", errModel)
	}

	return result, nil
}

func parseAssignments(body string) (model, error) {
	result := model{values: map[string]string{}, rows: nil}
	index := -1

	for _, match := range assignment.FindAllStringSubmatch(body, -1) {
		if match[4] != "" {
			next, err := strconv.Atoi(match[4])
			if err != nil || next != len(result.rows) || next >= pageSize {
				return result, fmt.Errorf("%w: invalid row index", errModel)
			}

			index = next

			result.rows = append(result.rows, map[string]string{})

			continue
		}

		value, err := decodeString(match[3])
		if err != nil {
			return result, err
		}

		target := result.values

		if match[2] != "" {
			if index < 0 {
				return result, fmt.Errorf("%w: missing row index", errModel)
			}

			target = result.rows[index]
		}

		target[match[1]] = value
	}

	return result, nil
}

func decodeString(literal string) (string, error) {
	var result strings.Builder

	for literal != "" {
		// JavaScript also allows an escaped slash, which Go string literals do not.
		if strings.HasPrefix(literal, `\/`) {
			_ = result.WriteByte('/') //nolint:errcheck // strings.Builder never fails.

			literal = literal[2:]

			continue
		}

		value, _, rest, err := strconv.UnquoteChar(literal, '\'')
		if err != nil {
			return "", fmt.Errorf("%w: invalid string literal", errModel)
		}

		_, _ = result.WriteRune(value) //nolint:errcheck // strings.Builder never fails.

		literal = rest
	}

	return html.UnescapeString(result.String()), nil
}

func (m model) number(key string) (int, error) {
	value, err := strconv.Atoi(m.values[key])
	if err != nil || value < 0 {
		return 0, fmt.Errorf("%w: invalid %s", errModel, key)
	}

	return value, nil
}
