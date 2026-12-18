package main

import (
	"os/exec"
	"strings"
	"testing"
)

// TestNoAWSImports enforces ADR-0020: no lambda-sca package imports an AWS
// SDK package. The engines link the AWS SDK through hashicorp/go-getter,
// which lambda-sca never calls; that is accepted, so the check is on our own
// imports, not the whole graph.
func TestNoAWSImports(t *testing.T) {
	out, err := exec.Command("go", "list", "-e", "-deps",
		"-f", `{{if not .Standard}}{{.ImportPath}}{{range .Imports}} {{.}}{{end}}{{end}}`, ".").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || !strings.HasPrefix(fields[0], "github.com/tmatens/lambda-sca/") {
			continue
		}
		for _, imp := range fields[1:] {
			if strings.HasPrefix(imp, "github.com/aws/") {
				t.Errorf("%s imports %s; ADR-0020 forbids AWS SDK imports in lambda-sca code", fields[0], imp)
			}
		}
	}
}
