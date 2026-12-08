package filelock

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// StateDirMode is the mode of a directory of state files, which tell who is on the network: for its owner
// alone.
const StateDirMode = 0o700

// Foreign tells that a state file is not one of the version wanted, by what ReadJSON returned of it and the
// version it names: it holds something else, or another version wrote it.
func Foreign(found bool, err error, version, wanted int) bool {
	return errors.Is(err, ErrNotJSON) || found && err == nil && version != wanted
}

// Update reads a state file of dir with load, lets change update it and writes it back whole, under a lock of
// the file, so runs at the same time never lose each other's changes. It creates dir, for its owner alone.
func Update[T any](dir, file string, load func(dir string) (T, error), change func(*T)) error {
	err := os.MkdirAll(dir, StateDirMode)
	if err != nil {
		return fmt.Errorf("create the state directory: %w", err)
	}

	path := filepath.Join(dir, file)

	unlock, err := Dir(path)
	if err != nil {
		return err
	}

	defer unlock()

	state, err := load(dir)
	if err != nil {
		return err
	}

	change(&state)

	return WriteJSON(path, state)
}
