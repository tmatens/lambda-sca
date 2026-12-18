// Package engines is spike A part 1 (PLAN.md section 9): the smallest program
// that catalogs a directory with Syft and matches it with Grype against a
// local database, with updates disabled. Throwaway code; it exists to be
// measured.
package engines

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/anchore/clio"
	"github.com/anchore/grype/grype"
	v6dist "github.com/anchore/grype/grype/db/v6/distribution"
	v6inst "github.com/anchore/grype/grype/db/v6/installation"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/matcher"
	"github.com/anchore/grype/grype/matcher/java"
	gpkg "github.com/anchore/grype/grype/pkg"
	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/source/directorysource"
)

// Package is our own view of a cataloged package; no Syft type escapes.
type Package struct {
	Name, Version, Type string
	Locations           []string
}

// Finding is our own view of a match; no Grype type escapes.
type Finding struct {
	ID, Package, Version, Severity string
	Fix                            []string
}

// Catalog runs Syft over a directory that is already extracted and trusted
// to be bounded.
//
// installed adds the catalogers Syft reserves for installed trees (images):
// without it, a directory scan does not read node_modules/*/package.json.
func Catalog(ctx context.Context, dir string, installed bool) ([]Package, []gpkg.Package, error) {
	src, err := directorysource.NewFromPath(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("source: %w", err)
	}
	cfg := syft.DefaultCreateSBOMConfig()
	if installed {
		cfg = cfg.WithCatalogerSelection(cataloging.NewSelectionRequest().
			WithDefaults("directory").
			WithAdditions("javascript-package-cataloger"))
	}
	s, err := syft.CreateSBOM(ctx, src, cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("catalog: %w", err)
	}
	var out []Package
	for _, p := range s.Artifacts.Packages.Sorted() {
		var locs []string
		for _, l := range p.Locations.ToSlice() {
			locs = append(locs, l.RealPath)
		}
		out = append(out, Package{Name: p.Name, Version: p.Version, Type: string(p.Type), Locations: locs})
	}
	gp := gpkg.FromCollection(s.Artifacts.Packages, s.Relationships, gpkg.SynthesisConfig{GenerateMissingCPEs: false})
	pkgs := make([]gpkg.Package, 0, len(gp))
	for _, p := range gp {
		pkgs = append(pkgs, *p)
	}
	return out, pkgs, nil
}

// Match loads the database in dbRoot with updates disabled and matches pkgs.
func Match(ctx context.Context, dbRoot string, maxAge time.Duration, pkgs []gpkg.Package) ([]Finding, error) {
	id := clio.Identification{Name: "lambda-sca-spike", Version: "0"}
	dist := v6dist.DefaultConfig()
	dist.ID = id
	dist.LatestURL = "http://127.0.0.1:1/never-used"
	inst := v6inst.DefaultConfig(id)
	inst.DBRootDir = dbRoot
	inst.ValidateAge = maxAge > 0
	inst.MaxAllowedBuiltAge = maxAge

	provider, _, err := grype.LoadVulnerabilityDB(dist, inst, false)
	if err != nil {
		return nil, fmt.Errorf("load db: %w", err)
	}
	defer func() { _ = provider.Close() }()

	m := grype.VulnerabilityMatcher{
		VulnerabilityProvider: provider,
		Matchers: matcher.NewDefaultMatchers(matcher.Config{
			Java: java.MatcherConfig{UseCPEs: false},
		}),
	}
	matches, _, err := m.FindMatchesContext(ctx, pkgs, gpkg.Context{})
	if err != nil {
		return nil, fmt.Errorf("match: %w", err)
	}
	var out []Finding
	for _, mt := range matches.Sorted() {
		out = append(out, toFinding(mt))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID+out[i].Package < out[j].ID+out[j].Package })
	return out, nil
}

func toFinding(m match.Match) Finding {
	sev := ""
	if m.Vulnerability.Metadata != nil {
		sev = m.Vulnerability.Metadata.Severity
	}
	return Finding{
		ID:       m.Vulnerability.ID,
		Package:  m.Package.Name,
		Version:  m.Package.Version,
		Severity: sev,
		Fix:      m.Vulnerability.Fix.Versions,
	}
}
