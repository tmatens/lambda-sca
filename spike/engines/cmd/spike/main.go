// Command spike links the engine adapter into a binary so its size and
// dependencies can be measured. Usage: spike <dir> <db-root>.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/tmatens/lambda-sca/spike/engines"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: spike <dir> <db-root>")
		os.Exit(2)
	}
	ctx := context.Background()
	_, gp, err := engines.Catalog(ctx, os.Args[1], true)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	findings, err := engines.Match(ctx, os.Args[2], 0, gp)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	_ = json.NewEncoder(os.Stdout).Encode(findings)
}
