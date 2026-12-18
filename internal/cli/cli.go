// Package cli implements the lambda-sca command line: commands, flags and
// exit codes.
package cli

import (
	"fmt"
	"io"
)

// Version is the tool version, set at build time with
// -ldflags "-X github.com/tmatens/lambda-sca/internal/cli.Version=...".
var Version = "dev"

// Exit codes. The full table is decided in ADR-0016; these are the ones the
// bootstrap needs.
const (
	ExitOK    = 0
	ExitUsage = 2
)

const usage = `Usage: lambda-sca <command> [flags]

Commands:
  version   Print the version and exit
  help      Print this help and exit
`

// Run executes the command line in args and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return ExitUsage
	}
	switch args[0] {
	case "version", "--version":
		fmt.Fprintf(stdout, "lambda-sca %s\n", Version)
		return ExitOK
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return ExitOK
	default:
		fmt.Fprintf(stderr, "lambda-sca: unknown command %q\n\n%s", args[0], usage)
		return ExitUsage
	}
}
