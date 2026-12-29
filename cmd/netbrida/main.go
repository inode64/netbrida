// D-Link DGS-2000 switches encrypt their web login with a 512-bit RSA key of their own, which Go refuses
// by default; the key only protects the login on the management network, and nothing else uses RSA keys
// that short.
//
//go:debug rsa1024min=0

// Command netbrida manages network switches, UPS network cards, server BMCs, radio links, IP cameras, printers,
// NAS, IP phones and UniFi devices from the command line or as an MCP server.
package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/cli"
)

const (
	// exitUsage is the conventional status of a rejected command line.
	exitUsage = 2
	// exitFindings tells monitoring that a strict run worked and found problems, apart from a failed run.
	exitFindings = 3
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)

	// The first signal ends the work in progress; the next one ends the process, also one that waits for
	// standard input, which no context interrupts.
	context.AfterFunc(ctx, stop)

	err := cli.Run(ctx, os.Args[1:], cli.IO{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr})

	stop()

	if err == nil {
		return
	}

	slog.Error("netbrida failed", "error", err)

	if errors.Is(err, cli.ErrUsage) {
		os.Exit(exitUsage)
	}

	if errors.Is(err, action.ErrFindings) {
		os.Exit(exitFindings)
	}

	os.Exit(1)
}
