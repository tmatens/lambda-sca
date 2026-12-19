// Package match matches packages against the local vulnerability database
// with Grype linked as a library (ADR-0004). It is the only package that
// imports Grype's matching types.
package match

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/anchore/grype/grype"
	grypematch "github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/matcher"
	"github.com/anchore/grype/grype/matcher/java"
	"github.com/anchore/grype/grype/matcher/javascript"
	"github.com/anchore/grype/grype/matcher/python"
	"github.com/anchore/grype/grype/matcher/rust"
	"github.com/anchore/grype/grype/matcher/stock"
	gpkg "github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/packageurl-go"
	syftpkg "github.com/anchore/syft/syft/pkg"

	"github.com/tmatens/lambda-sca/internal/catalog"
)

// Finding is one vulnerability in one package.
type Finding struct {
	ID        string   `json:"id"`
	Aliases   []string `json:"aliases,omitempty"`
	Namespace string   `json:"namespace"`
	Severity  string   `json:"severity"`
	// CVSS is the highest base score the database gives, or 0.
	CVSS           float64  `json:"cvss,omitempty"`
	URLs           []string `json:"urls,omitempty"`
	FixVersions    []string `json:"fixVersions,omitempty"`
	FixState       string   `json:"fixState"`
	KnownExploited bool     `json:"knownExploited,omitempty"`
	// Package is the index into the slice given to Match.
	Package int `json:"-"`
}

// Matcher matches packages against one database.
type Matcher struct {
	provider vulnerability.Provider
}

// New returns a Matcher over provider.
func New(provider vulnerability.Provider) *Matcher { return &Matcher{provider: provider} }

// Match returns every finding for pkgs, sorted by package then ID.
func (m *Matcher) Match(ctx context.Context, pkgs []catalog.Package) ([]Finding, error) {
	var syftPkgs []syftpkg.Package
	// Syft derives a package's ID from its fields, location included, so
	// the same package at the same relative path in two origins (a layer
	// attached twice, or a layer that repeats the function's node_modules)
	// has one ID. Match each ID once and give the findings to every copy.
	index := map[string][]int{}
	for i, p := range pkgs {
		sp, ok := p.Opaque.(syftpkg.Package)
		if !ok {
			continue // not matchable: no engine package and no recovered version
		}
		id := string(sp.ID())
		if _, seen := index[id]; !seen {
			syftPkgs = append(syftPkgs, sp)
		}
		index[id] = append(index[id], i)
	}
	gp := gpkg.FromPackages(syftPkgs, nil, gpkg.SynthesisConfig{GenerateMissingCPEs: false})
	in := make([]gpkg.Package, 0, len(gp))
	for _, p := range gp {
		in = append(in, *p)
	}
	vm := grype.VulnerabilityMatcher{
		VulnerabilityProvider: m.provider,
		Matchers: matcher.NewDefaultMatchers(matcher.Config{
			// CPE matching is off: it is the main source of false positives
			// for language packages, and every package here has a PURL.
			Java:       java.MatcherConfig{UseCPEs: false, ExternalSearchConfig: java.ExternalSearchConfig{SearchMavenUpstream: false}},
			Javascript: javascript.MatcherConfig{UseCPEs: false},
			Python:     python.MatcherConfig{UseCPEs: false},
			Rust:       rust.MatcherConfig{UseCPEs: false},
			Stock:      stock.MatcherConfig{UseCPEs: false},
		}),
	}
	matches, _, err := vm.FindMatchesContext(ctx, in, gpkg.Context{})
	if err != nil {
		return nil, fmt.Errorf("matching: %w", err)
	}
	var out []Finding
	for _, mt := range matches.Sorted() {
		for _, i := range index[string(mt.Package.ID)] {
			out = append(out, convert(mt, i))
		}
	}
	sort.SliceStable(out, func(a, b int) bool {
		if out[a].Package != out[b].Package {
			return out[a].Package < out[b].Package
		}
		return out[a].ID < out[b].ID
	})
	return out, nil
}

func convert(m grypematch.Match, pkgIndex int) Finding {
	v := m.Vulnerability
	f := Finding{
		ID:          v.ID,
		Namespace:   v.Namespace,
		FixVersions: append([]string(nil), v.Fix.Versions...),
		FixState:    string(v.Fix.State),
		Package:     pkgIndex,
	}
	for _, r := range v.RelatedVulnerabilities {
		if r.ID != v.ID {
			f.Aliases = append(f.Aliases, r.ID)
		}
	}
	sort.Strings(f.Aliases)
	if md := v.Metadata; md != nil {
		f.Severity = md.Severity
		f.URLs = append(f.URLs, md.URLs...)
		f.KnownExploited = len(md.KnownExploited) > 0
		for _, c := range md.Cvss {
			if c.Metrics.BaseScore > f.CVSS {
				f.CVSS = c.Metrics.BaseScore
			}
		}
	}
	if f.Severity == "" {
		f.Severity = "Unknown"
	}
	return f
}

// Recovered turns a package recovered from a blind spot into a matchable
// catalog package. It returns false when there is nothing to match: no
// version, or an ecosystem the database does not cover.
func Recovered(name, version, ecosystem string) (catalog.Package, bool) {
	if version == "" {
		return catalog.Package{}, false
	}
	var (
		typ  syftpkg.Type
		lang syftpkg.Language
		ptyp string
	)
	switch ecosystem {
	case "npm":
		typ, lang, ptyp = syftpkg.NpmPkg, syftpkg.JavaScript, packageurl.TypeNPM
	case "pypi":
		typ, lang, ptyp = syftpkg.PythonPkg, syftpkg.Python, packageurl.TypePyPi
	case "cargo":
		typ, lang, ptyp = syftpkg.RustPkg, syftpkg.Rust, packageurl.TypeCargo
	default:
		return catalog.Package{}, false
	}
	ns, short := "", name
	if ptyp == packageurl.TypeNPM && strings.HasPrefix(name, "@") {
		if scope, rest, ok := strings.Cut(name, "/"); ok {
			ns, short = scope, rest
		}
	}
	purl := packageurl.NewPackageURL(ptyp, ns, short, version, nil, "").ToString()
	sp := syftpkg.Package{Name: name, Version: version, Type: typ, Language: lang, PURL: purl, FoundBy: "lambda-sca-blindspot"}
	sp.SetID()
	return catalog.Package{Name: name, Version: version, Type: string(typ), PURL: purl, Evidence: catalog.Inferred, Opaque: sp}, true
}
