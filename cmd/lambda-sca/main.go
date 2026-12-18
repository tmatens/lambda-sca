// Command lambda-sca scans AWS Lambda deployment artifacts for known
// vulnerabilities, offline.
package main

import (
	"os"

	"github.com/tmatens/lambda-sca/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
