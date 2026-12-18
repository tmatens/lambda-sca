// Package catalog turns an extracted directory into a package inventory.
// The Cataloger interface is lambda-sca's own: no Syft type crosses it, so
// whether Syft is linked or run as a binary (ADR-0004) stays a decision
// confined to the implementation.
package catalog

import (
	"context"
	"sort"
)

// Evidence says how a package was found.
type Evidence string

// Kinds of evidence.
const (
	// Installed means installed-package metadata was found: a dist-info
	// directory, a package.json in node_modules, a pom.properties in a jar.
	Installed Evidence = "installed"
	// Declared means only a manifest or lockfile names it, so it may not be
	// present.
	Declared Evidence = "declared"
	// Inferred means it was recovered from a blind spot by a heuristic, and
	// findings for it are labelled so (ADR-0010).
	Inferred Evidence = "inferred"
)

// Package is one cataloged package.
type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// Type is the ecosystem: "python", "npm", "java-archive", "go-module"...
	Type string `json:"type"`
	PURL string `json:"purl,omitempty"`
	// Locations are slash-separated paths relative to the origin's root
	// where the package's metadata was found. A path inside a nested archive
	// is written "lib/a.jar!/META-INF/...".
	Locations []string `json:"locations"`
	Evidence  Evidence `json:"evidence"`
	// Opaque carries what the matcher needs and the report does not show.
	// Only the implementation that produced it reads it.
	Opaque any `json:"-"`
}

// Cataloger inventories one extracted origin.
type Cataloger interface {
	Catalog(ctx context.Context, dir string) ([]Package, error)
	// Name and Version identify the engine for the report header.
	Name() string
	Version() string
}

// Sort orders packages deterministically.
func Sort(pkgs []Package) {
	for i := range pkgs {
		sort.Strings(pkgs[i].Locations)
	}
	sort.SliceStable(pkgs, func(i, j int) bool {
		a, b := pkgs[i], pkgs[j]
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		return first(a.Locations) < first(b.Locations)
	})
}

func first(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}
