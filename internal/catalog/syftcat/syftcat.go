// Package syftcat implements catalog.Cataloger with Syft linked as a
// library (ADR-0004). It is the only package that imports Syft's package
// model. Syft is only ever given a directory that internal/archive has
// extracted and checked.
package syftcat

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"

	"github.com/anchore/packageurl-go"
	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/cataloging/pkgcataloging"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/golang"
	"github.com/anchore/syft/syft/pkg/cataloger/java"
	"github.com/anchore/syft/syft/pkg/cataloger/javascript"
	"github.com/anchore/syft/syft/pkg/cataloger/python"
	"github.com/anchore/syft/syft/source/directorysource"

	"github.com/tmatens/lambda-sca/internal/archive"
	"github.com/tmatens/lambda-sca/internal/catalog"
)

// installedCatalogers are the catalogers that read what is installed, as
// opposed to what a manifest or lockfile declares.
var installedCatalogers = map[string]bool{
	"python-installed-package-cataloger": true,
	"javascript-package-cataloger":       true,
	"php-composer-installed-cataloger":   true,
	"perl-cpan-installed-cataloger":      true,
	"java-archive-cataloger":             true,
	"go-module-binary-cataloger":         true,
	"cargo-auditable-binary-cataloger":   true,
	"graalvm-native-image-cataloger":     true,
	"dotnet-deps-binary-cataloger":       true,
	"binary-classifier-cataloger":        true,
}

// installedOnlyInImages are the catalogers of installed trees that Syft's
// directory selection leaves out: it assumes a directory is a source
// checkout. A Lambda artifact is what was deployed, so they are added.
var installedOnlyInImages = []string{
	"javascript-package-cataloger",     // node_modules/*/package.json
	"php-composer-installed-cataloger", // vendor/composer/installed.json
}

// peCataloger is Syft's cataloger for native Windows PE files (ADR-0021).
const peCataloger = "pe-binary-package-cataloger"

// githubActionsTag selects Syft's catalogers of GitHub Actions referenced
// in workflow and action files (ADR-0021). Lambda never runs a workflow;
// they reach an artifact only as files a package happens to ship.
const githubActionsTag = "github-actions"

// Cataloger runs Syft over an extracted origin.
type Cataloger struct {
	limits archive.Limits
}

// New returns a Cataloger whose nested-archive handling matches limits, so
// Syft opens nothing internal/archive did not check.
func New(limits archive.Limits) *Cataloger { return &Cataloger{limits: limits} }

// Name implements catalog.Cataloger.
func (*Cataloger) Name() string { return "syft" }

// Version implements catalog.Cataloger.
func (*Cataloger) Version() string { return moduleVersion("github.com/anchore/syft") }

// Catalog implements catalog.Cataloger.
func (c *Cataloger) Catalog(ctx context.Context, dir string) ([]catalog.Package, error) {
	src, err := directorysource.NewFromPath(dir)
	if err != nil {
		return nil, fmt.Errorf("syft source: %w", err)
	}
	s, err := syft.CreateSBOM(ctx, src, c.config())
	if err != nil {
		return nil, fmt.Errorf("syft: %w", err)
	}

	var out []catalog.Package
	installed := map[string]bool{}
	for _, p := range s.Artifacts.Packages.Sorted() {
		cp := convert(p)
		if cp.Evidence == catalog.Installed {
			installed[cp.Type+"/"+cp.Name+"@"+cp.Version] = true
		}
		out = append(out, cp)
	}
	loose, err := loosePomProperties(dir)
	if err != nil {
		return nil, err
	}
	for _, cp := range loose {
		installed[cp.Type+"/"+cp.Name+"@"+cp.Version] = true
		out = append(out, cp)
	}
	// RubyGems records an installed gem twice: specifications/<gem>.gemspec,
	// and the gem's own gemspec inside gems/<gem>/. The second is the source
	// declaration, often with a version computed in code that Syft reads as
	// UNKNOWN.
	gemRecords := map[string]bool{}
	for _, cp := range out {
		if cp.Type == string(pkg.GemPkg) && cp.Evidence == catalog.Installed {
			for _, l := range cp.Locations {
				gemRecords[l] = true
			}
		}
	}
	// A declared package that is also installed adds nothing.
	kept := out[:0]
	for _, cp := range out {
		if cp.Evidence == catalog.Declared && installed[cp.Type+"/"+cp.Name+"@"+cp.Version] {
			continue
		}
		if cp.Evidence == catalog.Declared && cp.Type == string(pkg.GemPkg) && insideInstalledGem(cp.Locations, gemRecords) {
			continue
		}
		kept = append(kept, cp)
	}
	return kept, nil
}

func (c *Cataloger) config() *syft.CreateSBOMConfig {
	pc := pkgcataloging.DefaultConfig()
	// Every option that reaches the network or runs local tooling is off,
	// whatever Syft's defaults are.
	pc.JavaScript = javascript.DefaultCatalogerConfig().WithSearchRemoteLicenses(false)
	pc.Python = python.DefaultCatalogerConfig().WithSearchRemoteLicenses(false)
	pc.JavaArchive = java.DefaultArchiveCatalogerConfig().
		WithUseNetwork(false).
		WithUseMavenLocalRepository(false)
	g := golang.DefaultCatalogerConfig()
	g.UsePackagesLib = false
	g.SearchRemoteLicenses = false
	g.SearchLocalModCacheLicenses = false
	g.SearchLocalVendorLicenses = false
	pc.Golang = g

	return syft.DefaultCreateSBOMConfig().
		WithTool("lambda-sca", "").
		// An extracted Lambda artifact is an installed tree, so the
		// installed-package catalogers Syft runs only on images are added.
		// It is not an OS image, so OS package-database catalogers are left out (the
		// RPM one also needs a SQLite driver lambda-sca does not register).
		// Lambda runs Linux, so a native Windows executable or DLL is never
		// loaded; the PE cataloger only turns files such as setuptools'
		// cli.exe launchers into nameless, versionless packages. .NET
		// assemblies are PE files too, but the dotnet catalogers read them.
		// GitHub Actions named in workflow files a package ships are not
		// code Lambda runs either.
		WithCatalogerSelection(cataloging.NewSelectionRequest().
			WithDefaults("directory").
			WithAdditions(installedOnlyInImages...).
			WithRemovals("os", peCataloger, githubActionsTag)).
		WithPackagesConfig(pc).
		WithArchiveConfig(cataloging.ArchiveSearchConfig{
			IncludeIndexedArchives:   true,
			IncludeUnindexedArchives: false,
			MaxDepth:                 c.limits.MaxDepth,
			MaxMemoryBytes:           64 << 20,
			MaxDiskBytes:             c.limits.MaxInspectedBytes,
		}).
		WithLicenseConfig(cataloging.DefaultLicenseConfig()).
		WithoutFiles()
}

func convert(p pkg.Package) catalog.Package {
	p = normalizeGoStdlib(p)
	cp := catalog.Package{
		Name:     p.Name,
		Version:  p.Version,
		Type:     string(p.Type),
		PURL:     p.PURL,
		Evidence: catalog.Declared,
		Opaque:   p,
	}
	if installedCatalogers[p.FoundBy] || installedGemspec(p) {
		cp.Evidence = catalog.Installed
	}
	// Files read inside an archive Syft does not index (a wheel, an egg, a
	// tarball) each render as the archive's path, so drop repeats.
	for _, l := range p.Locations.ToSlice() {
		if lp := locationPath(l); !slices.Contains(cp.Locations, lp) {
			cp.Locations = append(cp.Locations, lp)
		}
	}
	return cp
}

// locationPath renders a Syft location relative to the origin root, with
// "!/" between nesting levels.
func locationPath(l file.Location) string {
	p := strings.TrimPrefix(l.RealPath, "/")
	if l.AccessPath != "" && strings.Contains(l.AccessPath, ":") {
		p = strings.ReplaceAll(strings.TrimPrefix(l.AccessPath, "/"), ":", "!/")
	}
	return p
}

// loosePomProperties reads Maven descriptors that sit loose in the tree
// rather than inside a jar. That happens when the function archive is
// itself an uber-jar: extraction leaves classes and META-INF/maven/** on
// disk, and Syft's directory catalogers do not read pom.properties outside
// an archive.
func loosePomProperties(dir string) ([]catalog.Package, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	if _, err := root.Stat("META-INF/maven"); err != nil {
		return nil, nil
	}
	var out []catalog.Package
	err = fs.WalkDir(root.FS(), "META-INF/maven", func(rel string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != "pom.properties" {
			return err
		}
		data, err := root.ReadFile(rel)
		if err != nil {
			return err
		}
		props := parseProperties(data)
		g, a, v := props["groupId"], props["artifactId"], props["version"]
		if g == "" || a == "" || v == "" {
			return nil
		}
		purl := packageurl.NewPackageURL(packageurl.TypeMaven, g, a, v, nil, "").ToString()
		sp := pkg.Package{
			Name:      a,
			Version:   v,
			Type:      pkg.JavaPkg,
			Language:  pkg.Java,
			PURL:      purl,
			FoundBy:   "lambda-sca-loose-pom-properties",
			Locations: file.NewLocationSet(file.NewLocation("/" + rel)),
			Metadata: pkg.JavaArchive{
				VirtualPath:   path.Dir(rel),
				PomProperties: &pkg.JavaPomProperties{Path: rel, GroupID: g, ArtifactID: a, Version: v},
			},
		}
		sp.SetID()
		out = append(out, catalog.Package{
			Name: a, Version: v, Type: string(pkg.JavaPkg), PURL: purl,
			Locations: []string{rel}, Evidence: catalog.Installed, Opaque: sp,
		})
		return nil
	})
	return out, err
}

func parseProperties(data []byte) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out
}

func moduleVersion(mod string) string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	for _, d := range bi.Deps {
		if d.Path == mod {
			if d.Replace != nil {
				return d.Replace.Version
			}
			return d.Version
		}
	}
	return "unknown"
}

// reGoExperiment matches a Go toolchain version built with GOEXPERIMENT
// set: the toolchain reports "go1.26.1 X:nodwarf5", which Syft records as
// "go1.26.1-X:nodwarf5". FIPS builds ("X:boringcrypto") and distribution
// toolchains (Arch sets nodwarf5) produce it.
var reGoExperiment = regexp.MustCompile(`^(go\d+(?:\.\d+)*)[ -]X:.*$`)

// normalizeGoStdlib drops a GOEXPERIMENT suffix from the Go standard
// library's version. The suffix does not change which release the standard
// library is, but no version range parses past it, so every stdlib advisory
// was missed: a binary from go1.26.1 matched 48, the same binary with
// X:nodwarf5 matched none.
func normalizeGoStdlib(p pkg.Package) pkg.Package {
	if p.Type != pkg.GoModulePkg || p.Name != "stdlib" {
		return p
	}
	m := reGoExperiment.FindStringSubmatch(p.Version)
	if m == nil {
		return p
	}
	p.Version = m[1]
	if strings.HasPrefix(p.PURL, "pkg:golang/stdlib@") {
		p.PURL = "pkg:golang/stdlib@" + strings.TrimPrefix(m[1], "go")
	}
	return p
}

// installedGemspec reports whether p was read from the gemspec RubyGems
// writes into <gem dir>/specifications when it installs a gem. Syft's
// generic gemspec cataloger matches that file too, and since Syft merges
// identical packages keeping the first cataloger's name, the cataloger
// cannot tell installed from declared; the location can. A .gemspec in a
// gem's own source tree is a declaration.
func installedGemspec(p pkg.Package) bool {
	if p.Type != pkg.GemPkg {
		return false
	}
	for _, l := range p.Locations.ToSlice() {
		lp := "/" + locationPath(l)
		if strings.HasSuffix(lp, ".gemspec") && (path.Base(path.Dir(lp)) == "specifications" || strings.HasSuffix(path.Dir(lp), "/specifications/default")) {
			return true
		}
	}
	return false
}

// insideInstalledGem reports whether a gemspec sits in <root>/gems/<gem>/
// while RubyGems' record of installing it, <root>/specifications/<gem>.gemspec,
// is among records.
func insideInstalledGem(locs []string, records map[string]bool) bool {
	for _, l := range locs {
		dir := path.Dir(l)
		if path.Base(path.Dir(dir)) != "gems" {
			continue
		}
		root := path.Dir(path.Dir(dir))
		if records[path.Join(root, "specifications", path.Base(dir)+".gemspec")] {
			return true
		}
	}
	return false
}
