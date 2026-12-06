package dgs1510_test

import (
	"testing"

	"github.com/inode64/netbrida/internal/device/switches/dgs1510"
	"github.com/inode64/netbrida/internal/device/uniform"
)

func FuzzConsoleReaders(f *testing.F) {
	f.Add("Port State Speed Description\n1/0/1 Enabled Auto Camera\n")
	f.Add("\x1b[2J\r\nRuntime Version: 1.0\nUp Time: 3DT14H39M13S\n")
	f.Fuzz(func(t *testing.T, transcript string) {
		text := uniform.WithoutTerminalControl(transcript)
		for _, port := range dgs1510.Ports(text) {
			if port.Name == "" {
				t.Fatal("parsed a port without a name")
			}
		}

		_ = dgs1510.System(text)
		_ = dgs1510.SNMPState(text)
	})
}
