package mcpserver

import (
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/secret"
)

// logOutput is how much of the output of a call the log keeps: enough to see what it answered, not a walk.
const logOutput = 4 << 10

// callLog appends one JSON line per call to the file of the client, else of global.mcp.log. The server
// runs by SSH on the host that reaches the devices, so the log stays there, owner-only.
type callLog struct {
	mu sync.Mutex
}

// entry is one line of the call log.
type entry struct {
	Time      string  `json:"time"`
	Client    string  `json:"client,omitempty"`
	Tool      string  `json:"tool"`
	Device    string  `json:"device,omitempty"`
	Arguments any     `json:"arguments,omitempty"`
	Result    string  `json:"result"`
	Error     string  `json:"error,omitempty"`
	Output    string  `json:"output,omitempty"`
	Bytes     int     `json:"output_bytes"`
	Seconds   float64 `json:"seconds"`
}

// record logs a call when the configuration names a log. A log that cannot be written does not fail the
// call: the server says so on its standard error, which MCP clients keep in their own log.
func (t *toolset) record(tool, device string, arguments json.RawMessage, output string, err error, started time.Time) {
	path := t.cfg().CallLog()
	if path == "" {
		return
	}

	// The output and the error come masked from the run; every configured secret is hidden once more, in
	// the arguments too, which are the client's own, before JSON escapes any of them.
	secrets := t.secrets.Load()
	// Truncating first would leave a partial secret at the boundary that the masker cannot recognize.
	safeOutput := secrets.Mask(output)
	line := entry{
		Time: started.Format(time.RFC3339), Client: t.cfg().ClientName(), Tool: tool, Device: device, Arguments: nil,
		Result: "ok", Error: "", Output: safeOutput[:min(len(safeOutput), logOutput)], Bytes: len(output),
		Seconds: time.Since(started).Round(time.Millisecond).Seconds(),
	}

	var decoded any
	if json.Unmarshal(arguments, &decoded) == nil {
		line.Arguments = masked(secrets, decoded)
	}

	if err != nil {
		line.Result, line.Error = "error", secrets.Mask(err.Error())
	}

	writeErr := t.log.append(path, &line)
	if writeErr != nil {
		_, _ = fmt.Fprintf(os.Stderr, "netbrida: call log: %v\n", writeErr) //nolint:errcheck // Nowhere else to say it.
	}
}

// withoutSecrets returns the arguments of a call with the value of each secret parameter replaced, since the
// log keeps the arguments as the client sent them. Arguments that are not an object, which the call refuses,
// are left out when the function takes a secret.
func withoutSecrets(params []action.Param, raw json.RawMessage) json.RawMessage {
	if !slices.ContainsFunc(params, func(param action.Param) bool { return param.Type == action.Secret }) {
		return raw
	}

	var object map[string]json.RawMessage

	if json.Unmarshal(raw, &object) != nil {
		return nil
	}

	for _, param := range params {
		if _, given := object[param.Name]; given && param.Type == action.Secret {
			object[param.Name] = json.RawMessage(`"<SECRET>"`)
		}
	}

	hidden, err := json.Marshal(object)
	if err != nil {
		return nil
	}

	return hidden
}

// masked hides the secrets in every string of a decoded JSON value.
func masked(secrets *secret.Masker, value any) any {
	switch typed := value.(type) {
	case string:
		return secrets.Mask(typed)
	case []any:
		for index, item := range typed {
			typed[index] = masked(secrets, item)
		}
	case map[string]any:
		for key, item := range typed {
			typed[key] = masked(secrets, item)
		}
	}

	return value
}

func (l *callLog) append(path string, line *entry) error {
	// The labels of hidden secrets, such as <PASSWORD>, stay readable.
	data, err := jsonv2.Marshal(line, json.DefaultOptionsV1(), jsontext.EscapeForHTML(false))
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // The operator names it.
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}

	_, err = file.Write(append(data, '\n'))

	return errors.Join(err, file.Close())
}
