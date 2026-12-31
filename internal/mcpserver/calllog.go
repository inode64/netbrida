package mcpserver

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"os"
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
func (t *toolset) record(
	tool, device string, raw json.RawMessage, params []action.Param, output string, err error, started time.Time,
) {
	cfg := t.cfg()

	path := cfg.CallLog()
	if path == "" {
		return
	}

	// The output and the error come masked from the run; every configured secret is hidden once more, in
	// the arguments too, which are the client's own, before JSON escapes any of them.
	// They are read now: a password file may have changed since the server started.
	secrets := cfg.Masker()
	// Truncating first would leave a partial secret at the boundary that the masker cannot recognize.
	safeOutput := secrets.Mask(output)
	line := entry{
		Time: started.Format(time.RFC3339), Client: secrets.Mask(cfg.ClientName()),
		Tool: secrets.Mask(tool), Device: secrets.Mask(device),
		Arguments: logArguments(secrets, params, raw),
		Result:    "ok", Error: "", Output: safeOutput[:min(len(safeOutput), logOutput)], Bytes: len(output),
		Seconds: time.Since(started).Round(time.Millisecond).Seconds(),
	}

	if err != nil {
		line.Result, line.Error = "error", secrets.Mask(err.Error())
	}

	writeErr := t.log.append(path, &line)
	if writeErr != nil {
		_, _ = fmt.Fprintf(os.Stderr, "netbrida: call log: %v\n", writeErr) //nolint:errcheck // Nowhere else to say it.
	}
}

// logArguments hides secret parameters even when the call failed validation. If the tool takes a
// secret, only an object lets us identify which values to hide.
func logArguments(secrets *secret.Masker, params []action.Param, raw json.RawMessage) any {
	if raw == nil {
		return nil
	}

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()

	var decoded any
	if decoder.Decode(&decoded) != nil || len(bytes.TrimSpace(raw[decoder.InputOffset():])) != 0 {
		return nil
	}

	object, isObject := decoded.(map[string]any)

	for _, param := range params {
		if param.Type != action.Secret {
			continue
		}

		if !isObject {
			return nil
		}

		if _, given := object[param.Name]; given {
			object[param.Name] = "<SECRET>"
		}
	}

	return masked(secrets, decoded)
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
		fields := make(map[string]any, len(typed))
		for key, item := range typed {
			name := secrets.Mask(key)
			if _, duplicate := fields[name]; duplicate {
				// Neither value can be attributed to the masked name unambiguously.
				fields[name] = "<HIDDEN>"

				continue
			}

			fields[name] = masked(secrets, item)
		}

		return fields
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
