//go:build !unix

// Package filelock orders updates of files that are read, changed and written whole, by goroutines and by
// processes alike.
package filelock

// Dir does not order updates on systems without flock, which netbrida is not deployed on.
func Dir(string) (func(), error) { return func() {}, nil }

// TryLock does not keep a second process out on systems without flock, which netbrida is not deployed on.
func TryLock(string) (func(), error) { return func() {}, nil }
