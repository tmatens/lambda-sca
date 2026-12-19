//go:build reallayers

// Package reallayers is a regression test over the public layers in
// layers.json. Each is scanned behind a minimal handler, as it is deployed,
// against the fixture vulnerability database, and what lambda-sca found is
// compared with testdata/<file>.golden.json: every package with its
// resolution, and every blind spot. Findings are left out, because they come
// from the database rather than from cataloging and resolution.
//
// The layers are downloaded by fetch.sh, so the test itself makes no
// network connection:
//
//	eval/real-layers/fetch.sh "$DIR"
//	go test -tags reallayers ./eval/real-layers -layers "$DIR"
//
// A change that moves a golden file changes what lambda-sca reports about a
// real layer: regenerate with -update-golden and review the diff as the
// change.
package reallayers

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/tmatens/lambda-sca/internal/app"
	"github.com/tmatens/lambda-sca/internal/archive"
	"github.com/tmatens/lambda-sca/internal/db"
	"github.com/tmatens/lambda-sca/internal/dbtest"
	"github.com/tmatens/lambda-sca/internal/fixturegen"
	"github.com/tmatens/lambda-sca/internal/input"
	"github.com/tmatens/lambda-sca/internal/nettest"
)

var (
	layersDir = flag.String("layers", "", "directory fetch.sh downloaded the layers into")
	update    = flag.Bool("update-golden", false, "rewrite golden files")
)

type layer struct {
	File    string `json:"file"`
	SHA256  string `json:"sha256"`
	Runtime string `json:"runtime"`
}

// summary is what the golden file holds.
type summary struct {
	Runtime    string   `json:"runtime"`
	Complete   bool     `json:"complete"`
	Packages   []string `json:"packages"`
	BlindSpots []string `json:"blindSpots"`
}

// handlers are minimal function archives, one per runtime family.
var handlers = map[string]fixturegen.Entry{
	"python": fixturegen.File("lambda_function.py", "def lambda_handler(event, context):\n    return {}\n"),
	"nodejs": fixturegen.File("index.js", "exports.handler = async () => ({});\n"),
	"ruby":   fixturegen.File("lambda_function.rb", "def lambda_handler(event:, context:)\n  {}\nend\n"),
	"java":   fixturegen.File("README.txt", "handler classes are compiled into the layer\n"),
}

func TestRealLayers(t *testing.T) {
	if *layersDir == "" {
		t.Skip("-layers not set: run fetch.sh first")
	}
	nettest.Deny(t)
	var list struct {
		Layers []layer `json:"layers"`
	}
	b, err := os.ReadFile("layers.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &list); err != nil {
		t.Fatal(err)
	}
	dbRoot := dbtest.Build(t)
	for _, l := range list.Layers {
		t.Run(l.File, func(t *testing.T) {
			got := scanLayer(t, l, dbRoot)
			golden := filepath.Join("testdata", strings.TrimSuffix(l.File, ".zip")+".golden.json")
			if *update {
				if err := os.MkdirAll("testdata", 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(golden, got, 0o600); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(golden) // #nosec G304 -- a golden file named from layers.json.
			if err != nil {
				t.Fatalf("%v (run with -update-golden)", err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("%s differs from what lambda-sca now reports:\n%s", golden, lineDiff(string(want), string(got)))
			}
		})
	}
}

func scanLayer(t *testing.T, l layer, dbRoot string) []byte {
	t.Helper()
	family := strings.TrimRight(strings.SplitN(l.Runtime, ".", 2)[0], "0123456789")
	h, ok := handlers[family]
	if !ok {
		t.Fatalf("no handler for runtime %s", l.Runtime)
	}
	fn := filepath.Join(t.TempDir(), "function.zip")
	if err := os.WriteFile(fn, fixturegen.ZIP(h), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := app.Scan(context.Background(), app.Options{
		Source: input.LocalSource{Function: fn, Layers: []string{l.File + "=" + filepath.Join(*layersDir, l.File)}, Runtime: l.Runtime},
		Limits: archive.DefaultLimits(),
		DB:     db.Config{Root: dbRoot},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := summary{Runtime: l.Runtime, Complete: r.Complete, Packages: []string{}, BlindSpots: []string{}}
	for _, p := range r.Packages {
		line := fmt.Sprintf("%s %s %s@%s %s", p.Origin.Name, p.Type, p.Name, p.Version, p.Resolution.Status)
		if p.Evidence != "installed" {
			line += " evidence=" + p.Evidence
		}
		s.Packages = append(s.Packages, line)
	}
	for _, b := range r.BlindSpots {
		kind := string(b.Kind)
		if b.SubKind != "" {
			kind += "/" + b.SubKind
		}
		s.BlindSpots = append(s.BlindSpots, fmt.Sprintf("%s %s %s %s", b.Origin.Name, kind, b.Confidence, b.Path))
	}
	sort.Strings(s.Packages)
	sort.Strings(s.BlindSpots)
	out, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(out, '\n')
}

// lineDiff lists the lines only in want (-) and only in got (+).
func lineDiff(want, got string) string {
	count := func(s string) map[string]int {
		m := map[string]int{}
		for _, l := range strings.Split(s, "\n") {
			m[l]++
		}
		return m
	}
	w, g := count(want), count(got)
	var out []string
	for l, n := range w {
		for i := g[l]; i < n; i++ {
			out = append(out, "- "+l)
		}
	}
	for l, n := range g {
		for i := w[l]; i < n; i++ {
			out = append(out, "+ "+l)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i][2:] < out[j][2:] })
	return strings.Join(out, "\n")
}
