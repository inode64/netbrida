package dgs1510

import "github.com/inode64/netbrida/internal/device/uniform"

// Saved exposes the check of a transcript that ends in a save.
func Saved(output string, err error) error { return saved(output, err) }

// Listed exposes the ports of a console session that ended with err.
func Listed(output string, err error) ([]uniform.Port, error) { return listed(output, err) }

// Enabled exposes the administrative state of port name in such a session.
func Enabled(output string, err error, name string) (bool, error) { return enabled(output, err, name) }
