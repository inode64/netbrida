package config

import (
	"fmt"
	"path/filepath"
	"time"

	"go.yaml.in/yaml/v4"

	"github.com/inode64/netbrida/internal/filelock"
)

const (
	yamlIndent = 2
	stringTag  = "!!str"

	passwordKey     = "password"
	passwordFileKey = "password_file"
)

// SetDevicePasswordFile points the device at file for its password, dropping any inline password, so a
// changed password is recorded as soon as the device accepts it. The rest of the document, comments
// included, is kept, and the previous file is copied next to it first. Updates of the same file come one
// after another: each rewrites the whole file, and would drop what another recorded meanwhile.
func SetDevicePasswordFile(path, device, file string) error {
	// Replacing a link would leave the file it names, which other tools may manage, with the old password.
	path, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("find the configuration: %w", err)
	}

	unlock, err := filelock.Dir(path)
	if err != nil {
		return err
	}

	defer unlock()

	data, err := readPrivate(path, maxSize)
	if err != nil {
		return err
	}

	var root yaml.Node

	err = yaml.Unmarshal(data, &root)
	if err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}

	if len(root.Content) != 1 {
		return fmt.Errorf("%w: %s must contain one YAML document", ErrInvalid, path)
	}

	err = usePasswordFile(&root, device, file)
	if err != nil {
		return fmt.Errorf("update %s: %w", path, err)
	}

	// Version 4 folds the long values of a file it rewrites unless told otherwise.
	updated, err := yaml.Dump(&root, yaml.WithV3Defaults(), yaml.WithIndent(yamlIndent), yaml.WithLineWidth(-1))
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}

	_, err = Parse(updated)
	if err != nil {
		return fmt.Errorf("updated %s would be invalid: %w", path, err)
	}

	err = filelock.Replace(path+"."+time.Now().Format("20060102-150405.000000000"), data)
	if err != nil {
		return err
	}

	return filelock.Replace(path, updated)
}

// usePasswordFile points the device at file in the document. The devices that share its password, by an alias or
// a merge key, keep the one they had.
func usePasswordFile(root *yaml.Node, device, file string) error {
	devices := mappingValue(root.Content[0], "devices")

	entry := mappingValue(devices, device)
	if devices == nil || entry == nil || entry.Kind != yaml.MappingNode {
		return fmt.Errorf("%w: no device %q", ErrInvalid, device)
	}

	logins, err := readLogins(devices)
	if err != nil {
		return err
	}

	for _, key := range []string{passwordKey, passwordFileKey} {
		detach(root, mappingValue(entry, key))
	}

	removeKey(entry, passwordKey)
	setScalar(entry, passwordFileKey, file)

	// In the order of the document, where a device comes before those that merge its settings.
	for _, login := range logins {
		if login.entry == entry {
			login.held.Password, login.held.PasswordFile = "", file
		}

		err = login.keep()
		if err != nil {
			return err
		}
	}

	return nil
}

// login is how a device logs in, with what its entry merges from another.
type login struct {
	entry *yaml.Node
	held  Credentials
}

func readLogins(devices *yaml.Node) ([]login, error) {
	logins := make([]login, 0, len(devices.Content))

	for _, entry := range devices.Content {
		// The names, and the entries that are an alias of another: those are that one.
		if entry.Kind != yaml.MappingNode {
			continue
		}

		var held Credentials

		err := entry.Decode(&held)
		if err != nil {
			return nil, fmt.Errorf("read the credentials: %w", err)
		}

		logins = append(logins, login{entry: entry, held: held})
	}

	return logins, nil
}

// keep writes the password of l in its entry when what it merges gives another.
func (l *login) keep() error {
	var current Credentials

	err := l.entry.Decode(&current)
	if err != nil {
		return fmt.Errorf("read the credentials: %w", err)
	}

	if current != l.held {
		setScalar(l.entry, passwordKey, l.held.Password)
		setScalar(l.entry, passwordFileKey, l.held.PasswordFile)
	}

	return nil
}

// detach gives each alias of value, a scalar, a copy of it: the other devices that share it keep it.
func detach(node, value *yaml.Node) {
	if value == nil || value.Anchor == "" {
		return
	}

	for index, child := range node.Content {
		if child.Kind == yaml.AliasNode && child.Alias == value {
			node.Content[index] = scalar(value.Value)
		} else {
			detach(child, value)
		}
	}
}

func mappingValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}

	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key {
			return node.Content[index+1]
		}
	}

	return nil
}

func removeKey(node *yaml.Node, key string) {
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key {
			node.Content = append(node.Content[:index], node.Content[index+2:]...)

			return
		}
	}
}

func setScalar(node *yaml.Node, key, value string) {
	if existing := mappingValue(node, key); existing != nil {
		existing.Kind, existing.Tag, existing.Value, existing.Style = yaml.ScalarNode, stringTag, value, 0
		existing.Anchor, existing.Alias = "", nil

		return
	}

	node.Content = append(node.Content, scalar(key), scalar(value))
}

func scalar(value string) *yaml.Node {
	node := new(yaml.Node)
	node.Kind, node.Tag, node.Value = yaml.ScalarNode, stringTag, value

	return node
}
