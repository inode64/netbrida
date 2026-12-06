package config

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/inode64/netbrida/internal/filelock"
)

const (
	yamlIndent = 2
	stringTag  = "!!str"
)

// SetDevicePasswordFile points the device at file for its password, dropping any inline password, so a
// changed password is recorded as soon as the device accepts it. The rest of the document, comments
// included, is kept, and the previous file is copied next to it first. Updates of the same file come one
// after another: each rewrites the whole file, and would drop what another recorded meanwhile.
func SetDevicePasswordFile(path, device, file string) error {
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

	entry := mappingValue(mappingValue(root.Content[0], "devices"), device)
	if entry == nil || entry.Kind != yaml.MappingNode {
		return fmt.Errorf("%w: %s has no device %q", ErrInvalid, path, device)
	}

	removeKey(entry, "password")
	setScalar(entry, "password_file", file)

	var out bytes.Buffer

	encoder := yaml.NewEncoder(&out)
	encoder.SetIndent(yamlIndent)

	err = encoder.Encode(&root)
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}

	err = encoder.Close()
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}

	_, err = Parse(out.Bytes())
	if err != nil {
		return fmt.Errorf("updated %s would be invalid: %w", path, err)
	}

	err = writePrivate(path+"."+time.Now().Format("20060102-150405.000000000"), data)
	if err != nil {
		return err
	}

	return writePrivate(path, out.Bytes())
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

		return
	}

	node.Content = append(node.Content, scalar(key), scalar(value))
}

func scalar(value string) *yaml.Node {
	node := new(yaml.Node)
	node.Kind, node.Tag, node.Value = yaml.ScalarNode, stringTag, value

	return node
}

// writePrivate replaces path atomically with an owner-only file.
func writePrivate(path string, data []byte) error {
	temp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return fmt.Errorf("create a file next to %s: %w", path, err)
	}

	name := temp.Name()

	_, err = temp.Write(data)
	if err == nil {
		err = temp.Sync()
	}

	closeErr := temp.Close()
	if err == nil {
		err = closeErr
	}

	if err == nil {
		err = os.Rename(name, path)
	}

	if err != nil {
		_ = os.Remove(name) //nolint:errcheck // Best-effort cleanup; err already reports the failure.

		return fmt.Errorf("write %s: %w", path, err)
	}

	return nil
}
