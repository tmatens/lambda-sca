// Package scan runs a scan: it extracts the function and each layer into
// its own directory under one shared budget, catalogs each origin
// separately (ADR-0007), and hands the per-origin inventories on.
package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/tmatens/lambda-sca/internal/archive"
	"github.com/tmatens/lambda-sca/internal/input"
)

// OriginKind says whether content came from the function or a layer.
type OriginKind string

// Origin kinds.
const (
	FunctionOrigin OriginKind = "function"
	LayerOrigin    OriginKind = "layer"
)

// Origin identifies where content came from.
type Origin struct {
	Kind OriginKind `json:"kind"`
	// Layer is the layer's position in attach order, from 0. Only set for
	// layers.
	Layer int    `json:"layer,omitempty"`
	Name  string `json:"name"`
}

func (o Origin) String() string {
	if o.Kind == FunctionOrigin {
		return "function"
	}
	return fmt.Sprintf("layer %d (%s)", o.Layer+1, o.Name)
}

// Extracted is one origin unpacked to disk.
type Extracted struct {
	Origin   Origin
	Dir      string
	Manifest *archive.Manifest
}

// Workspace holds the extracted origins of one scan. Close removes them.
type Workspace struct {
	root    string
	Origins []Extracted
	Budget  *archive.Budget
}

// Close removes everything extracted.
func (w *Workspace) Close() error {
	if w == nil || w.root == "" {
		return nil
	}
	return os.RemoveAll(w.root)
}

// Extract unpacks the function and each layer of set into separate
// directories under a new temporary directory, charging all of them to one
// budget. On error nothing is left on disk.
func Extract(ctx context.Context, set input.ArtifactSet, limits archive.Limits) (*Workspace, error) {
	budget, err := archive.NewBudget(limits)
	if err != nil {
		return nil, err
	}
	root, err := os.MkdirTemp("", "lambda-sca-*")
	if err != nil {
		return nil, err
	}
	w := &Workspace{root: root, Budget: budget}
	ok := false
	defer func() {
		if !ok {
			_ = w.Close()
		}
	}()

	type job struct {
		origin Origin
		path   string
	}
	jobs := []job{{Origin{Kind: FunctionOrigin, Name: set.Function.Name}, set.Function.Path}}
	for i, l := range set.Layers {
		jobs = append(jobs, job{Origin{Kind: LayerOrigin, Layer: i, Name: l.Name}, l.Path})
	}
	for i, j := range jobs {
		dir := filepath.Join(root, fmt.Sprintf("%02d", i))
		if err := os.Mkdir(dir, 0o700); err != nil {
			return nil, err
		}
		m, err := extractOne(ctx, j.path, dir, budget)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", j.origin, err)
		}
		w.Origins = append(w.Origins, Extracted{Origin: j.origin, Dir: dir, Manifest: m})
	}
	ok = true
	return w, nil
}

func extractOne(ctx context.Context, path, dir string, budget *archive.Budget) (*archive.Manifest, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	return archive.Extract(ctx, path, r, budget)
}
