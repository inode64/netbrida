package action

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"maps"
	"math"
	"strconv"
	"strings"
)

// ParamType is the type of a function parameter.
type ParamType int

// Parameter types.
const (
	// String is free text, such as a name or a file path.
	String ParamType = iota
	// Integer is a whole number.
	Integer
	// Boolean is a switch; on the command line, a flag without a value.
	Boolean
	// Lines is a list of strings, such as console commands; the command line reads it from standard input.
	Lines
	// Secret is text such as a password given directly. It reads as String; the run hides it in its output and
	// errors, and the MCP call log in the arguments.
	Secret
)

// Param is one parameter of a function.
type Param struct {
	Name        string
	Description string
	Type        ParamType
	Required    bool
}

// Args holds the parameter values of one run.
type Args struct {
	values map[string]any
}

// NewArgs returns an empty set of values.
func NewArgs() Args { return Args{values: map[string]any{}} }

// Clone lets a request replace values without changing its caller's arguments.
func (a Args) Clone() Args { return Args{values: maps.Clone(a.values)} }

// Set stores a value.
func (a Args) Set(name string, value any) { a.values[name] = value }

// Has reports whether name was given.
func (a Args) Has(name string) bool {
	_, found := a.values[name]

	return found
}

// String returns a text value, empty when absent.
func (a Args) String(name string) string {
	value, _ := a.values[name].(string) //nolint:errcheck // A missing value reads as empty.

	return value
}

// Int returns a number, zero when absent.
func (a Args) Int(name string) int {
	value, _ := a.values[name].(int) //nolint:errcheck // A missing value reads as zero.

	return value
}

// Bool returns a switch, false when absent.
func (a Args) Bool(name string) bool {
	value, _ := a.values[name].(bool) //nolint:errcheck // A missing value reads as false.

	return value
}

// Lines returns a list, empty when absent.
func (a Args) Lines(name string) []string {
	value, _ := a.values[name].([]string) //nolint:errcheck // A missing value reads as empty.

	return value
}

// Check verifies that every required parameter was given and that no unknown one was.
func (s *Spec) Check(args Args) error {
	for _, param := range s.Params {
		if param.Required && !args.Has(param.Name) {
			return fmt.Errorf("%w: %s needs %s", ErrArguments, s.Name, param.Name)
		}
	}

	for name := range args.values {
		if !s.HasParam(name) {
			return fmt.Errorf("%w: %s has no parameter %s", ErrArguments, s.Name, name)
		}
	}

	return nil
}

// HasParam reports whether the function declares a parameter of this name.
func (s *Spec) HasParam(name string) bool {
	_, found := FindParam(s.Params, name)

	return found
}

// FindParam looks up a parameter by its declared name.
func FindParam(params []Param, name string) (Param, bool) {
	for _, param := range params {
		if param.Name == name {
			return param, true
		}
	}

	return Param{Name: "", Description: "", Type: String, Required: false}, false
}

// ArgumentFields splits a call by name so the caller can check any fields outside the function parameters.
func ArgumentFields(raw json.RawMessage) (map[string]json.RawMessage, error) {
	var object map[string]json.RawMessage

	if len(bytes.TrimSpace(raw)) > 0 {
		err := json.Unmarshal(raw, &object)
		if err != nil {
			return nil, fmt.Errorf("arguments must be a JSON object: %w", err)
		}
	}

	return object, nil
}

// DecodeJSON reads the arguments for params from a JSON object.
func DecodeJSON(params []Param, raw json.RawMessage) (Args, error) {
	object, err := ArgumentFields(raw)
	if err != nil {
		return NewArgs(), fmt.Errorf("%w: %w", ErrArguments, err)
	}

	return DecodeFields(params, object)
}

// DecodeFields reads only the declared parameters. The MCP server handles the device field separately.
func DecodeFields(params []Param, object map[string]json.RawMessage) (Args, error) {
	args := NewArgs()

	for _, param := range params {
		value, given := object[param.Name]
		if !given || value.Kind() == jsontext.KindNull {
			continue
		}

		decoded, err := decodeValue(param, value)
		if err != nil {
			return args, err
		}

		args.Set(param.Name, decoded)
	}

	return args, nil
}

func decodeValue(param Param, raw json.RawMessage) (any, error) {
	switch param.Type {
	case String, Secret:
		var text string

		err := decodeInto(param, raw, &text)

		return text, err
	case Integer:
		var number float64

		err := decodeInto(param, raw, &number)
		if err != nil {
			return 0, err
		}

		if !wholeNumber(raw, number) {
			return 0, fmt.Errorf("%w: %s must be a whole number", ErrArguments, param.Name)
		}

		return int(number), nil
	case Boolean:
		var flag bool

		err := decodeInto(param, raw, &flag)

		return flag, err
	case Lines:
		return decodeLines(param, raw)
	default:
		return nil, fmt.Errorf("%w: %s has an unknown type", ErrArguments, param.Name)
	}
}

func wholeNumber(raw json.RawMessage, number float64) bool {
	if number != math.Trunc(number) || math.Abs(number) > math.MaxInt32 {
		return false
	}

	// A fraction can round to an integer, even zero. Moving the decimal point for an
	// exponent preserves all digits between the first and last nonzero ones.
	mantissa := strings.TrimSpace(string(raw))
	if index := strings.IndexAny(mantissa, "eE"); index >= 0 {
		mantissa = mantissa[:index]
	}

	digits := strings.Replace(mantissa, ".", "", 1)

	return strings.Trim(digits, "-0") == strings.Trim(strconv.Itoa(int(number)), "-0")
}

func decodeLines(param Param, raw json.RawMessage) ([]string, error) {
	if raw.Kind() == jsontext.KindString {
		var text string

		err := decodeInto(param, raw, &text)
		if err != nil {
			return nil, err
		}

		return strings.Split(strings.TrimRight(text, "\n"), "\n"), nil
	}

	// Unmarshaling into []string silently turns a null command into an empty line.
	var items []*string

	err := decodeInto(param, raw, &items)
	if err != nil {
		return nil, err
	}

	lines := make([]string, len(items))
	for index, item := range items {
		if item == nil {
			return nil, fmt.Errorf("%w: %s[%d] must be a string", ErrArguments, param.Name, index)
		}

		lines[index] = *item
	}

	return lines, nil
}

func decodeInto(param Param, raw json.RawMessage, target any) error {
	err := json.Unmarshal(raw, target)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrArguments, param.Name, err)
	}

	return nil
}
