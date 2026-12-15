package filelock

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// ErrNotJSON tells that a file is larger than its limit or holds anything but one JSON object of the shape
// asked.
var ErrNotJSON = errors.New("not the JSON object expected")

// ReadJSON reads the file at path, which must not lead out of its directory, into value: one JSON object of at
// most limit bytes and nothing after it. Strict refuses fields value does not know. A missing file leaves value
// as it is and reports false.
func ReadJSON(path string, limit int, value any, strict bool) (bool, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}

	if err != nil {
		return false, fmt.Errorf("open the directory of %s: %w", path, err)
	}

	defer func() { _ = root.Close() }() //nolint:errcheck // Read only.

	file, err := root.Open(filepath.Base(path))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}

	if err != nil {
		return false, fmt.Errorf("open %s: %w", path, err)
	}

	defer func() { _ = file.Close() }() //nolint:errcheck // Read only.

	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil {
		return true, fmt.Errorf("read %s: %w", path, err)
	}

	if len(data) > limit {
		return true, ErrNotJSON
	}

	err = jsonv2.Unmarshal(data, value, json.DefaultOptionsV1(), jsonv2.RejectUnknownMembers(strict))
	if err != nil {
		return true, ErrNotJSON
	}

	return true, nil
}

// WriteJSON replaces the file at path with value as indented JSON, as Replace does.
func WriteJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}

	return Replace(path, append(data, '\n'))
}
