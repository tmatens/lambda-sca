package scan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tmatens/lambda-sca/internal/archive"
	"github.com/tmatens/lambda-sca/internal/blindspot"
	"github.com/tmatens/lambda-sca/internal/catalog"
	"github.com/tmatens/lambda-sca/internal/fixturegen"
	"github.com/tmatens/lambda-sca/internal/input"
)

// fakeCataloger reports one package per file named "PKG-<name>-<version>".
type fakeCataloger struct{ err error }

func (fakeCataloger) Name() string    { return "fake" }
func (fakeCataloger) Version() string { return "0" }

func (f fakeCataloger) Catalog(_ context.Context, dir string) ([]catalog.Package, error) {
	if f.err != nil {
		return nil, f.err
	}
	var out []catalog.Package
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		name, ok := strings.CutPrefix(d.Name(), "PKG-")
		if !ok {
			return nil
		}
		n, v, _ := strings.Cut(name, "-")
		rel, _ := filepath.Rel(dir, p)
		out = append(out, catalog.Package{Name: n, Version: v, Type: "fake", Locations: []string{filepath.ToSlash(rel)}, Evidence: catalog.Installed})
		return nil
	})
	return out, err
}

func TestInventorize(t *testing.T) {
	in := t.TempDir()
	set := input.ArtifactSet{
		Function: input.Archive{Path: write(t, in, "fn.zip", fixturegen.ZIP(
			fixturegen.File("PKG-b-1.0", ""), fixturegen.File("PKG-a-2.0", ""), fixturegen.Symlink("link", "/etc"))), Name: "fn.zip"},
		Layers:  []input.Archive{{Path: write(t, in, "l.zip", fixturegen.ZIP(fixturegen.File("python/PKG-a-1.0", ""))), Name: "deps"}},
		Runtime: "python3.9",
	}
	inv, err := Inventorize(context.Background(), set, archive.DefaultLimits(), fakeCataloger{})
	if err != nil {
		t.Fatal(err)
	}
	if inv.Runtime.ID != "python3.9" || !inv.Runtime.Deprecated || !inv.Runtime.Modelled {
		t.Errorf("runtime = %+v", inv.Runtime)
	}
	if len(inv.Warnings) != 1 || !strings.Contains(inv.Warnings[0], "deprecated") {
		t.Errorf("warnings = %v", inv.Warnings)
	}
	if len(inv.Origins) != 2 {
		t.Fatalf("origins = %d", len(inv.Origins))
	}
	fn := inv.Origins[0]
	if got := fn.Packages[0].Name + fn.Packages[1].Name; got != "ab" {
		t.Errorf("function packages not sorted: %+v", fn.Packages)
	}
	if len(fn.Skipped) != 1 || fn.Skipped[0].Kind != archive.SkipSymlink {
		t.Errorf("skipped = %+v", fn.Skipped)
	}
	if len(fn.BlindSpots) != 1 || fn.BlindSpots[0].Kind != blindspot.SkippedLink || fn.BlindSpots[0].Path != "link" {
		t.Errorf("blind spots = %+v", fn.BlindSpots)
	}
	layer := inv.Origins[1]
	if layer.Origin.Kind != LayerOrigin || layer.Origin.Name != "deps" || layer.Packages[0].Locations[0] != "python/PKG-a-1.0" {
		t.Errorf("layer = %+v", layer)
	}
}

func TestInventorizeErrors(t *testing.T) {
	in := t.TempDir()
	fn := input.Archive{Path: write(t, in, "fn.zip", fixturegen.ZIP(fixturegen.File("x", ""))), Name: "fn.zip"}

	_, err := Inventorize(context.Background(), input.ArtifactSet{Function: fn, Runtime: "cobol1.x"}, archive.DefaultLimits(), fakeCataloger{})
	if err == nil || !strings.Contains(err.Error(), "unknown runtime") {
		t.Errorf("unknown runtime: err = %v", err)
	}

	boom := errors.New("boom")
	_, err = Inventorize(context.Background(), input.ArtifactSet{Function: fn, Runtime: "python3.12"}, archive.DefaultLimits(), fakeCataloger{err: boom})
	if !errors.Is(err, boom) || !strings.Contains(err.Error(), "function: cataloging") {
		t.Errorf("cataloger error: err = %v", err)
	}

	layers := make([]input.Archive, 6)
	for i := range layers {
		layers[i] = fn
	}
	inv, err := Inventorize(context.Background(), input.ArtifactSet{Function: fn, Layers: layers, Runtime: "dotnet10"}, archive.DefaultLimits(), fakeCataloger{})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(inv.Warnings, "\n")
	if !strings.Contains(joined, "6 layers") || !strings.Contains(joined, "not modelled") {
		t.Errorf("warnings = %v", inv.Warnings)
	}
}
