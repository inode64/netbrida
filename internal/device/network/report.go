package network

import (
	"encoding/json"
	"fmt"

	"github.com/inode64/netbrida/internal/action"
)

// reportParams let monitoring read a summary: as JSON, and failing when it finds problems.
func reportParams() []action.Param {
	return []action.Param{
		jsonParam(),
		param(paramStrict, action.Boolean, false, "Fail, after printing, when the summary finds a problem; the "+
			"command line exits with status 3."),
	}
}

func jsonParam() action.Param {
	return param(paramJSON, action.Boolean, false, "Print one JSON object instead of the table.")
}

func writeJSON(req *action.Request, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Errorf("encode JSON: %w", err)
	}

	_, err = req.Write(append(data, '\n'))

	return err
}

// findings is the error a strict run ends with when it found count problems.
func findings(req *action.Request, count int, what string) error {
	if count == 0 || !req.Args.Bool(paramStrict) {
		return nil
	}

	return fmt.Errorf("%w: %d %s", action.ErrFindings, count, what)
}

// noter keeps the notes of a run: printed before a table, or carried in the JSON object.
type noter struct {
	req   *action.Request
	notes []string
}

func (n *noter) notef(format string, args ...any) {
	if n.req.Args.Bool(paramJSON) {
		n.notes = append(n.notes, fmt.Sprintf(format, args...))

		return
	}

	n.req.Printf(format, args...)
}

// Names of the parameters several network functions share, and the headings of their tables.
const (
	paramJSON     = "json"
	paramType     = "type"
	paramTag      = "tag"
	paramDevices  = "devices"
	paramMAC      = "mac"
	paramStrict   = "strict"
	headInterface = "INTERFACE"
	headDevice    = "DEVICE"
	headMAC       = "MAC"
	headState     = "STATE"
	headType      = "TYPE"
)
