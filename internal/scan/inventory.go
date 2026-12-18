package scan

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/tmatens/lambda-sca/internal/archive"
	"github.com/tmatens/lambda-sca/internal/blindspot"
	"github.com/tmatens/lambda-sca/internal/catalog"
	"github.com/tmatens/lambda-sca/internal/input"
	"github.com/tmatens/lambda-sca/internal/runtime"
)

// Inventory is what a scan found, per origin, before resolution.
type Inventory struct {
	Runtime RuntimeInfo     `json:"runtime"`
	Engine  EngineInfo      `json:"engine"`
	Limits  archive.Limits  `json:"limits"`
	Origins []OriginContent `json:"origins"`
	// Warnings are conditions worth reporting that do not stop the scan.
	Warnings []string `json:"warnings,omitempty"`
}

// RuntimeInfo describes the runtime the scan modelled.
type RuntimeInfo struct {
	ID         string `json:"id"`
	Family     string `json:"family"`
	Deprecated bool   `json:"deprecated"`
	Modelled   bool   `json:"modelled"`
}

// EngineInfo names the cataloging engine.
type EngineInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// OriginContent is one origin's inventory and what extraction left out.
type OriginContent struct {
	Origin   Origin            `json:"origin"`
	Packages []catalog.Package `json:"packages"`
	Files    int               `json:"files"`
	Bytes    int64             `json:"bytes"`
	Skipped  []archive.Skipped `json:"skipped,omitempty"`
	Nested   []archive.Nested  `json:"nested,omitempty"`
	// CaseCollisions are paths that differ only in case.
	CaseCollisions [][]string `json:"caseCollisions,omitempty"`
	// BlindSpots are contents the cataloger cannot see into.
	BlindSpots []blindspot.Finding `json:"blindSpots,omitempty"`
}

// Inventorize extracts every origin of set and catalogs each one on its own.
func Inventorize(ctx context.Context, set input.ArtifactSet, limits archive.Limits, c catalog.Cataloger) (*Inventory, error) {
	rt, err := runtime.Lookup(set.Runtime)
	if err != nil {
		return nil, err
	}
	inv := &Inventory{
		Runtime: RuntimeInfo{ID: rt.ID, Family: string(rt.Family), Deprecated: rt.Deprecated(), Modelled: rt.Modelled()},
		Engine:  EngineInfo{Name: c.Name(), Version: c.Version()},
		Limits:  limits,
	}
	if rt.Deprecated() {
		inv.Warnings = append(inv.Warnings, fmt.Sprintf("runtime %s is deprecated (since %s)", rt.ID, rt.Deprecation))
	}
	if !rt.Modelled() {
		inv.Warnings = append(inv.Warnings, fmt.Sprintf("layer resolution is not modelled for %s runtimes; every copy of a package is reported", rt.Family))
	}
	if n := len(set.Layers); n > input.MaxLayers {
		inv.Warnings = append(inv.Warnings, fmt.Sprintf("%d layers given; Lambda allows at most %d", n, input.MaxLayers))
	}

	w, err := Extract(ctx, set, limits)
	if err != nil {
		return nil, err
	}
	defer func() { _ = w.Close() }()

	for _, o := range w.Origins {
		pkgs, err := c.Catalog(ctx, o.Dir)
		if err != nil {
			return nil, fmt.Errorf("%s: cataloging: %w", o.Origin, err)
		}
		catalog.Sort(pkgs)
		spots, err := blindspot.Detect(ctx, blindspot.Input{FS: os.DirFS(o.Dir), Manifest: o.Manifest, Identified: identified(pkgs)})
		if err != nil {
			return nil, fmt.Errorf("%s: blind-spot detection: %w", o.Origin, err)
		}
		inv.Origins = append(inv.Origins, OriginContent{
			BlindSpots:     spots,
			Origin:         o.Origin,
			Packages:       pkgs,
			Files:          len(o.Manifest.Files),
			Bytes:          o.Manifest.WrittenBytes,
			Skipped:        o.Manifest.Skipped,
			Nested:         o.Manifest.Nested,
			CaseCollisions: o.Manifest.CaseCollisions,
		})
	}
	return inv, nil
}

// identified lists the files of o that a cataloger attributed to a package
// with a known version, so blind-spot detection does not report them.
// Locations inside nested archives are left out: detection looks at the
// archive, not at its members.
func identified(pkgs []catalog.Package) []string {
	var out []string
	for _, p := range pkgs {
		if p.Version == "" || strings.EqualFold(p.Version, "unknown") {
			continue
		}
		for _, loc := range p.Locations {
			if !strings.Contains(loc, "!/") {
				out = append(out, loc)
			}
		}
	}
	return out
}
