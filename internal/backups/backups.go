// Package backups gives functions their only access to files of this host: the backups directory. MCP
// clients reach these functions, and must not read or overwrite any other file; os.Root also refuses names
// that leave the directory through ".." or a symbolic link.
package backups

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/inode64/netbrida/internal/action"
)

// maxFile bounds a file read into memory; walks of large switches stay well below it.
const maxFile = 256 << 20

// Store is the backups directory.
type Store struct {
	root *os.Root
	dir  string
}

// Open opens the backups directory of the configuration, creating it owner-only.
func Open(req *action.Request) (*Store, error) {
	dir, err := filepath.Abs(req.Backups())
	if err != nil {
		return nil, fmt.Errorf("backups directory: %w", err)
	}

	err = os.MkdirAll(dir, 0o700)
	if err != nil {
		return nil, fmt.Errorf("backups directory: %w", err)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("backups directory: %w", err)
	}

	return &Store{root: root, dir: dir}, nil
}

// Close releases the directory.
func (s *Store) Close() error {
	err := s.root.Close()
	if err != nil {
		return fmt.Errorf("close backups directory: %w", err)
	}

	return nil
}

// Read returns the content of a file of the directory, named relative to it or by an absolute path inside it.
func (s *Store) Read(value string) ([]byte, error) {
	name, err := s.name(value)
	if err != nil {
		return nil, err
	}

	file, err := s.root.Open(name)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", value, err)
	}

	defer file.Close() //nolint:errcheck // Read-only; a close error cannot lose data.

	data, err := io.ReadAll(io.LimitReader(file, maxFile+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", value, err)
	}

	if len(data) > maxFile {
		return nil, fmt.Errorf("%w: %s is larger than %d bytes", action.ErrArguments, value, maxFile)
	}

	return data, nil
}

// Free fails when Create could not take value as the name of a new file, for work that is long to repeat.
func (s *Store) Free(value string) error {
	name, err := s.name(value)
	if err != nil {
		return err
	}

	_, err = s.root.Lstat(name)
	if err == nil {
		return taken(value)
	}

	if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("create %s: %w", value, err)
	}

	return nil
}

func taken(value string) error {
	return fmt.Errorf("%w: %s already exists; choose another name", action.ErrArguments, value)
}

// Create writes a new owner-only file and returns its path; an existing file is never replaced, since the
// directory also holds device backups.
func (s *Store) Create(value string, data []byte) (string, error) {
	name, err := s.name(value)
	if err != nil {
		return "", err
	}

	file, err := s.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return "", taken(value)
	}

	if err != nil {
		return "", fmt.Errorf("create %s: %w", value, err)
	}

	err = s.fill(name, file, data)
	if err != nil {
		return "", fmt.Errorf("write %s: %w", value, err)
	}

	return filepath.Join(s.dir, name), nil
}

// fill writes data to file, the new file name, and closes it. A disk without room for it leaves no file: half a
// configuration would pass for the latest backup.
func (s *Store) fill(name string, file io.WriteCloser, data []byte) error {
	_, err := file.Write(data)

	err = errors.Join(err, file.Close())
	if err != nil {
		return errors.Join(err, s.root.Remove(name))
	}

	return nil
}

// name turns a file parameter, a name relative to the directory or an absolute path inside it, into a name
// relative to it.
func (s *Store) name(value string) (string, error) {
	if filepath.IsAbs(value) {
		relative, err := filepath.Rel(s.dir, filepath.Clean(value))
		if err == nil {
			value = relative
		}
	}

	if value == "" || !filepath.IsLocal(value) {
		return "", fmt.Errorf("%w: %q: files live in the backups directory %s; give a name inside it",
			action.ErrArguments, value, s.dir)
	}

	return value, nil
}
