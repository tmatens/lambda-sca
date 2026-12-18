package main

import (
	"os/exec"
	"strings"
	"testing"
)

// TestNoAWSSDK enforces ADR-0003: the default binary links no AWS SDK.
func TestNoAWSSDK(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	for _, pkg := range strings.Fields(string(out)) {
		if strings.HasPrefix(pkg, "github.com/aws/") {
			t.Errorf("default binary links %s; AWS connectivity is excluded by ADR-0003", pkg)
		}
	}
}
