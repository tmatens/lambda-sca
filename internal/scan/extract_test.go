package scan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tmatens/lambda-sca/internal/archive"
	"github.com/tmatens/lambda-sca/internal/fixturegen"
	"github.com/tmatens/lambda-sca/internal/input"
)

func write(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExtractPerOrigin(t *testing.T) {
	in := t.TempDir()
	set := input.ArtifactSet{
		Function: input.Archive{Path: write(t, in, "fn.zip", fixturegen.ZIP(fixturegen.File("app.py", "x"))), Name: "fn.zip"},
		Layers: []input.Archive{
			{Path: write(t, in, "l1.zip", fixturegen.ZIP(fixturegen.File("python/a.py", "1"))), Name: "first"},
			{Path: write(t, in, "l2.zip", fixturegen.ZIP(fixturegen.File("python/a.py", "2"))), Name: "second"},
		},
		Runtime: "python3.12",
	}
	w, err := Extract(context.Background(), set, archive.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()

	if len(w.Origins) != 3 {
		t.Fatalf("origins = %d, want 3", len(w.Origins))
	}
	// The same path in two layers stays two files: nothing is merged.
	for i, want := range []string{"1", "2"} {
		o := w.Origins[i+1]
		if o.Origin.Kind != LayerOrigin || o.Origin.Layer != i {
			t.Errorf("origin %d = %+v", i+1, o.Origin)
		}
		got, err := os.ReadFile(filepath.Join(o.Dir, "python/a.py"))
		if err != nil || string(got) != want {
			t.Errorf("layer %d python/a.py = %q, %v", i, got, err)
		}
	}
	if got := w.Origins[2].Origin.String(); got != "layer 2 (second)" {
		t.Errorf("String() = %q", got)
	}
	root := w.root
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("workspace not removed: %v", err)
	}
}

func TestExtractSharesBudgetAndCleansUp(t *testing.T) {
	in := t.TempDir()
	body := strings.Repeat("x", 100)
	set := input.ArtifactSet{
		Function: input.Archive{Path: write(t, in, "fn.zip", fixturegen.ZIP(fixturegen.File("a", body))), Name: "fn.zip"},
		Layers:   []input.Archive{{Path: write(t, in, "l.zip", fixturegen.ZIP(fixturegen.File("b", body))), Name: "l"}},
	}
	limits := archive.DefaultLimits()
	limits.MaxTotalBytes = 150
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)

	_, err := Extract(context.Background(), set, limits)
	if !errors.Is(err, archive.ErrLimit) {
		t.Fatalf("err = %v, want ErrLimit", err)
	}
	if !strings.Contains(err.Error(), "layer 1 (l)") {
		t.Errorf("err = %q, want it to name the layer", err)
	}
	left, _ := os.ReadDir(tmp)
	if len(left) != 0 {
		t.Errorf("left behind after failure: %v", left)
	}
}
