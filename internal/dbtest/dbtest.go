// Package dbtest builds a small vulnerability database from the fixture
// advisories in internal/match/testdata/vulndb, for tests only. Package
// names are fixture-only (lsca-fixture-*) so no real advisory can match.
package dbtest

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/anchore/grype/grype/db/v6/testdb"
)

// Build writes a database under a new temporary root and returns the root.
// Grype stamps it with the wall-clock build time, whatever time is passed.
func Build(t *testing.T) string {
	t.Helper()
	_, here, _, _ := runtime.Caller(0)
	src := filepath.Join(filepath.Dir(here), "..", "match", "testdata", "vulndb")
	// The builder writes metadata into its input, so give it a copy.
	in := t.TempDir()
	if err := os.CopyFS(in, os.DirFS(src)); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	// Without an include filter the builder skips a new output directory
	// (spike A), so pass one that matches every advisory.
	testdb.BuildFromFlatFileDir(t, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), filepath.Join(root, "6"), in, "**/*.json")
	return root
}
