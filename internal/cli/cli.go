// Package cli parses the netbrida command line.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/inode64/netbrida/internal/buildinfo"
)

// ErrUsage marks a command line netbrida does not accept.
var ErrUsage = errors.New("invalid usage")

// Run executes netbrida with args, which exclude the program name.
func Run(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("netbrida", flag.ContinueOnError)
	flags.SetOutput(stderr)
	showVersion := flags.Bool("version", false, "print the build identity and exit")

	err := flags.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("%w: %w", ErrUsage, err)
	}

	if flags.NArg() > 0 {
		return fmt.Errorf("%w: unexpected argument %q", ErrUsage, flags.Arg(0))
	}

	if !*showVersion {
		flags.Usage()

		return fmt.Errorf("%w: no action requested", ErrUsage)
	}

	return printVersion(stdout)
}

func printVersion(stdout io.Writer) error {
	_, err := fmt.Fprintln(stdout, buildinfo.Line())
	if err != nil {
		return fmt.Errorf("write version: %w", err)
	}

	return nil
}
