// Command lambda-sca scans AWS Lambda deployment artifacts for known
// vulnerabilities, offline.
package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/tmatens/lambda-sca/internal/app"
	"github.com/tmatens/lambda-sca/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr, app.Backend{})
	stop()
	os.Exit(code)
}
