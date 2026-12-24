package mcpserver

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/backups"
	"github.com/inode64/netbrida/internal/config"
)

const (
	deviceScheme = "device://"
	backupScheme = "backup://"
	latestPath   = "/latest"
	textPlain    = "text/plain"
)

// secretKey finds keys and keywords that name a secret in configuration files, as users.1.password=...,
// wpa.1.psk=..., snmp-server community NAME or "password":"...", up to where the value starts: a backup holds
// secrets the configuration of netbrida does not know, such as the key of a radio link. Before the value, a
// console command may tell the level it is for and how it is written, as in password level 15 7 or password
// encrypted. The settings of a Grandstream are P and a number, SIP passwords too: none of them tells which.
// Its groups are the separator when it is =, and the quote that opens the value.
var secretKey = regexp.MustCompile(
	`(?im)(?:^P\d+|[\w.-]*(?:password|passwd|secret|psk|passphrase|community|key)[\w.-]*)` +
		`["']?(?:[ \t]*(=)[ \t]*|(?:[ \t]*:[ \t]*|[ \t]+)(?:level[ \t]+\d+[ \t]+)?` +
		`(?:(?:\d|encrypted|unencrypted|md5)[ \t]+)*)(["']?)`,
)

// hideSecrets replaces the value of each secretKey with <HIDDEN>. A quoted value ends at its quote; one after =
// at the end of the line, as airOS writes a passphrase with spaces; another at a space or punctuation, as in a
// console command, where more may follow. The value is on the line of its key: a line ending in one, as
// authentication-method password, hides nothing of the next.
func hideSecrets(text string) string {
	var parts []string

	last := 0

	for _, match := range secretKey.FindAllStringSubmatchIndex(text, -1) {
		// A key inside a value already hidden is part of it.
		if match[0] < last {
			continue
		}

		rest := text[match[1]:]
		ends := " \t\r\n\"',;"

		switch {
		case match[5] > match[4]:
			ends = text[match[4]:match[5]] + "\r\n"
		case match[2] >= 0:
			ends = "\r\n"
		}

		end := valueEnd(rest, ends)

		if end > 0 {
			parts = append(parts, text[last:match[1]], "<HIDDEN>")
			last = match[1] + end
		}
	}

	return strings.Join(append(parts, text[last:]), "")
}

// valueEnd is where the first of ends is in text, or its length without any. A quote escaped with a backslash, as
// JSON writes one, is part of the value.
func valueEnd(text, ends string) int {
	for index := 0; index < len(text); index++ {
		if text[index] == '\\' && index+1 < len(text) && (text[index+1] == '"' || text[index+1] == '\\') {
			index++

			continue
		}

		if strings.IndexByte(ends, text[index]) >= 0 {
			return index
		}
	}

	return len(text)
}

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

	text := t.describe(cfg, name, device)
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

func (t *toolset) readBackup(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
	uri := req.Params.URI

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
		data, readErr := root.ReadFile(file)
		if readErr != nil {
			return nil, fmt.Errorf("read %s: %w", file, readErr)
		}

		text := fmt.Sprintf("%s: binary file of %d bytes, not shown; restore takes it back by this name\n",
			file, len(data))

		// D-Link DGS-1510 configurations end with a NUL, as a C string; inside, a NUL means binary.
		plain := bytes.TrimRight(data, "\x00")
		if utf8.Valid(plain) && !bytes.ContainsRune(plain, 0) && len(plain) <= maxOutput {
			text = hideSecrets(secrets.Mask(string(plain)))
		}

		result.Contents = append(result.Contents, contents(text, backupScheme+name+"/"+file).Contents...)
	}

	return result, nil
}

func contents(text, uri string) *mcp.ReadResourceResult {
	item := new(mcp.ResourceContents)
	item.URI, item.MIMEType, item.Text = uri, textPlain, text

	result := new(mcp.ReadResourceResult)
	result.Contents = []*mcp.ResourceContents{item}

	return result
}
