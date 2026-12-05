package config

import (
	"fmt"
	"slices"

	"go.yaml.in/yaml/v3"
)

// Level is how much an MCP client may do with a device, from nothing to firmware and reboots.
type Level int

// Access levels, each including the ones before it.
const (
	// LevelNone hides the device from MCP clients.
	LevelNone Level = iota
	// LevelRead allows functions that only read the device: detection, checks, state and information.
	LevelRead
	// LevelBackup also allows copying the configuration and files of the device into the backups directory,
	// and reading those copies: they hold secrets, such as passwords and keys, that read never shows.
	LevelBackup
	// LevelWrite also allows configuration changes: name, syslog, time, security, ports and passwords.
	LevelWrite
	// LevelAdmin also allows disruptive or unrestricted functions: firmware, reboots, consoles and raw web access.
	LevelAdmin
)

func levelNames() []string { return []string{"none", "read", "backup", "write", "admin"} }

// String is the name the configuration uses for the level.
func (l Level) String() string {
	if l < LevelNone || l > LevelAdmin {
		return fmt.Sprintf("level(%d)", int(l))
	}

	return levelNames()[l]
}

// ParseLevel converts a configuration name into a level.
func ParseLevel(name string) (Level, error) {
	index := slices.Index(levelNames(), name)
	if index < 0 {
		return LevelNone, fmt.Errorf("%w: access level %q is not one of %v", ErrInvalid, name, levelNames())
	}

	return Level(index), nil
}

// UnmarshalYAML reads a level from its name.
func (l *Level) UnmarshalYAML(node *yaml.Node) error {
	var name string

	err := node.Decode(&name)
	if err != nil {
		return fmt.Errorf("decode access level: %w", err)
	}

	*l, err = ParseLevel(name)

	return err
}
