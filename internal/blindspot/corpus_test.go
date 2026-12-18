package blindspot

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/tmatens/lambda-sca/internal/archive"
)

// TestCorpus runs the detectors over a corpus built by
// eval/corpus/build.sh, through the real
// extraction path. It is skipped unless LAMBDA_SCA_CORPUS names the corpus
// directory; the scheduled corpus job sets it.
func TestCorpus(t *testing.T) {
	dir := os.Getenv("LAMBDA_SCA_CORPUS")
	if dir == "" {
		t.Skip("LAMBDA_SCA_CORPUS not set")
	}
	metas, _ := filepath.Glob(filepath.Join(dir, "*", "meta.json"))
	sort.Strings(metas)
	type tally struct{ n, ok int }
	byKind := map[string]*tally{}
	for _, mf := range metas {
		if strings.HasPrefix(filepath.Base(filepath.Dir(mf)), ".") {
			continue
		}
		var meta struct {
			Name, Kind string
		}
		b, err := os.ReadFile(mf)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &meta); err != nil {
			t.Fatal(err)
		}
		if meta.Kind == "layered" {
			continue // resolution cases, measured by eval/differential
		}
		findings := detectArtifact(t, filepath.Join(filepath.Dir(mf), "artifact.zip"))
		kinds := map[string]bool{}
		var high []string
		for _, f := range findings {
			if f.Confidence == High {
				kinds[string(f.Kind)] = true
				high = append(high, fmt.Sprintf("%s:%s", f.Kind, f.Path))
			}
		}
		correct := kinds[meta.Kind]
		if meta.Kind == "clean" {
			correct = len(high) == 0
		}
		tl := byKind[meta.Kind]
		if tl == nil {
			tl = &tally{}
			byKind[meta.Kind] = tl
		}
		tl.n++
		if correct {
			tl.ok++
		} else {
			t.Logf("WRONG %s (%s): high-confidence findings %v", meta.Name, meta.Kind, high)
		}
	}
	var kinds []string
	for k := range byKind {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		t.Logf("CORPUS %s: %d of %d correct", k, byKind[k].ok, byKind[k].n)
	}
}

func detectArtifact(t *testing.T, zipPath string) []Finding {
	t.Helper()
	dest := t.TempDir()
	root, err := os.OpenRoot(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	budget, err := archive.NewBudget(archive.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	m, err := archive.Extract(context.Background(), zipPath, root, budget)
	if err != nil {
		t.Fatalf("%s: extraction refused a real artifact: %v", zipPath, err)
	}
	findings, err := Detect(context.Background(), Input{FS: os.DirFS(dest), Manifest: m})
	if err != nil {
		t.Fatal(err)
	}
	return findings
}
