// Command netbrida is an MCP server for network switches, IP cameras, network printers and server BMCs.
package main

import (
	"errors"
	"log/slog"
	"os"

	"github.com/inode64/netbrida/internal/cli"
)

// exitUsage is the conventional status of a rejected command line.
const exitUsage = 2

func main() {
	err := cli.Run(os.Args[1:], os.Stdout, os.Stderr)
	if err == nil {
		return
	}

	slog.Error("netbrida failed", "error", err)

	if errors.Is(err, cli.ErrUsage) {
		os.Exit(exitUsage)
	}

	os.Exit(1)
}
