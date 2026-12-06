//go:build !unix

package config

// lockUpdates does not serialize updates on systems without flock, which netbrida is not deployed on.
func lockUpdates(string) (func(), error) { return func() {}, nil }
