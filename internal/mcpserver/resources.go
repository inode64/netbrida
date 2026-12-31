package mcpserver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/backups"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/secret"
)

const (
	deviceScheme = "device://"
	backupScheme = "backup://"
	latestPath   = "/latest"
	textPlain    = "text/plain"
)

// addResources registers the entry of each device a client may read, and the latest backup of each one it
// may take backups of.
func (t *toolset) addResources(cfg *config.Config) []string {
	var uris []string

	for _, name := range cfg.Names() {
		device, err := cfg.Device(name)
		access := cfg.Access(device)

		if err != nil || access < config.LevelRead {
			continue
		}

		// The configuration takes only names that are valid URI hosts: AddResource panics with any other.
		entry, latest := deviceScheme+name, backupScheme+name+latestPath

		t.server.AddResource(resource(entry, name, "Type, family, address, access and functions of "+name+
			", and with backup access the name of its latest backup."), t.readDevice)
		uris = append(uris, entry)

		if access >= config.LevelBackup {
			t.server.AddResource(resource(latest, name+" backup", "Latest backup of "+name+" in the backups "+
				"directory, as text with secrets hidden; binary files are only named."), t.readBackup)
			uris = append(uris, latest)
		}
	}

	return uris
}

func resource(uri, name, description string) *mcp.Resource {
	definition := new(mcp.Resource)
	definition.URI, definition.Name, definition.Description, definition.MIMEType = uri, name, description, textPlain

	return definition
}

// readable returns the device a resource names, when the client still has level on it.
func (t *toolset) readable(uri, scheme, suffix string, level config.Level) (*config.Config, string, *config.Device,
	error,
) {
	cfg := t.cfg()
	name := strings.TrimSuffix(strings.TrimPrefix(uri, scheme), suffix)

	device, err := cfg.Device(name)
	if err != nil || cfg.Access(device) < level {
		return nil, "", nil, fmt.Errorf("no device %q with %s access: %w", name, level,
			mcp.ResourceNotFoundError(uri))
	}

	return cfg, name, device, nil
}

func (t *toolset) readDevice(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
	uri := req.Params.URI

	cfg, name, device, err := t.readable(uri, deviceScheme, "", config.LevelRead)
	if err != nil {
		return nil, err
	}

	entry := t.describe(cfg, name, device)

	text := entry.text()
	if cfg.Access(device) < config.LevelBackup {
		return contents(text, uri), nil
	}

	files, _, err := backups.Latest(action.BackupsDir(cfg), name)

	switch {
	case err != nil:
		text += "    latest backup: " + err.Error() + "\n"
	case len(files) == 0:
		text += "    latest backup: none\n"
	default:
		text += "    latest backup: " + strings.Join(files, ", ") + " (" + backupScheme + name + latestPath + ")\n"
	}

	return contents(text, uri), nil
}

// readBackup logs the read as a call: it gives a client the configuration that the backup tool saved.
func (t *toolset) readBackup(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
	started, uri := time.Now(), req.Params.URI

	var texts []string

	found, err := t.latestBackup(uri)
	if err == nil {
		for _, item := range found.Contents {
			texts = append(texts, item.Text)
		}
	}

	name := strings.TrimSuffix(strings.TrimPrefix(uri, backupScheme), latestPath)
	t.record(uri, name, nil, nil, strings.Join(texts, ""), err, started)

	return found, err
}

func (t *toolset) latestBackup(uri string) (*mcp.ReadResourceResult, error) {
	cfg, name, _, err := t.readable(uri, backupScheme, latestPath, config.LevelBackup)
	if err != nil {
		return nil, err
	}

	dir := action.BackupsDir(cfg)

	files, _, err := backups.Latest(dir, name)
	if err != nil {
		return nil, err
	}

	if len(files) == 0 {
		return nil, fmt.Errorf("no backup of %s in %s: %w", name, dir, mcp.ResourceNotFoundError(uri))
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("backups directory: %w", err)
	}

	defer root.Close() //nolint:errcheck // Read only.

	result := contents("", uri)
	result.Contents = result.Contents[:0]
	secrets := cfg.Masker()

	for _, file := range files {
		opened, readErr := root.Open(file)
		if readErr != nil {
			return nil, fmt.Errorf("open %s: %w", file, readErr)
		}

		text, readErr := readBackupText(opened, file, secrets)

		readErr = errors.Join(readErr, opened.Close())
		if readErr != nil {
			return nil, fmt.Errorf("read %s: %w", file, readErr)
		}

		result.Contents = append(result.Contents,
			contents(text, backupScheme+name+"/"+file).Contents...)
	}

	return result, nil
}

func readBackupText(src *os.File, name string, secrets *secret.Masker) (string, error) {
	info, err := src.Stat()
	if err != nil {
		return "", fmt.Errorf("stat: %w", err)
	}

	if info.Size() > maxOutput {
		return oversizedBackup(name, info.Size()), nil
	}

	// The file may still be growing after Stat.
	data, err := io.ReadAll(io.LimitReader(src, maxOutput+1))
	if err != nil {
		return "", fmt.Errorf("read backup: %w", err)
	}

	return backupText(name, data, secrets), nil
}

func oversizedBackup(file string, size int64) string {
	return fmt.Sprintf("%s: %d bytes, too long to show; restore takes it back by this name\n", file, size)
}

// backupText is a backup as text without its secrets, or why it is not shown.
func backupText(file string, data []byte, secrets *secret.Masker) string {
	if len(data) > maxOutput {
		return oversizedBackup(file, int64(len(data)))
	}

	// D-Link DGS-1510 configurations end with a NUL, as a C string; inside, a NUL means binary.
	plain := bytes.TrimRight(data, "\x00")
	if !utf8.Valid(plain) || bytes.ContainsRune(plain, 0) {
		return fmt.Sprintf("%s: %d bytes, not text; restore takes it back by this name\n", file, len(data))
	}

	return secret.HideValues(secrets.Mask(string(plain)))
}

func contents(text, uri string) *mcp.ReadResourceResult {
	item := new(mcp.ResourceContents)
	item.URI, item.MIMEType, item.Text = uri, textPlain, text

	result := new(mcp.ReadResourceResult)
	result.Contents = []*mcp.ResourceContents{item}

	return result
}
