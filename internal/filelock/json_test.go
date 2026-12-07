package filelock_test

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/inode64/netbrida/internal/filelock"
)

type record struct {
	Name string `json:"name"`
}

func TestReadJSONTakesOneObjectOfTheShapeAsked(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "state.json")

	var read record

	found, err := filelock.ReadJSON(path, 64, &read, true)
	if found || err != nil {
		t.Fatalf("missing file = %t, %v", found, err)
	}

	err = filelock.WriteJSON(path, record{Name: "first"})
	if err != nil {
		t.Fatal(err)
	}

	found, err = filelock.ReadJSON(path, 64, &read, true)
	if !found || err != nil || read.Name != "first" {
		t.Fatalf("written file = %t, %v, %+v", found, err, read)
	}

	_, err = filelock.ReadJSON(path, 8, &read, true)
	if !errors.Is(err, filelock.ErrNotJSON) {
		t.Errorf("larger than its limit = %v", err)
	}

	for text, strict := range map[string]bool{`{"name":"a","more":1}`: true, `{"name":"a"} {}`: false, `[]`: false} {
		err = filelock.Replace(path, []byte(text))
		if err != nil {
			t.Fatal(err)
		}

		_, err = filelock.ReadJSON(path, 64, &read, strict)
		if !errors.Is(err, filelock.ErrNotJSON) {
			t.Errorf("%s = %v", text, err)
		}
	}

	// A reader that is not strict skips the fields it does not know.
	_ = filelock.Replace(path, []byte(`{"name":"b","more":1}`)) //nolint:errcheck // Read back below.

	found, err = filelock.ReadJSON(path, 64, &read, false)
	if !found || err != nil || read.Name != "b" {
		t.Errorf("lenient = %t, %v, %+v", found, err, read)
	}
}
