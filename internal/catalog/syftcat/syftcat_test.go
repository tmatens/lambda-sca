package syftcat

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/anchore/syft/syft/pkg"

	"github.com/tmatens/lambda-sca/internal/archive"
	"github.com/tmatens/lambda-sca/internal/catalog"
	"github.com/tmatens/lambda-sca/internal/fixturegen"
	"github.com/tmatens/lambda-sca/internal/input"
	"github.com/tmatens/lambda-sca/internal/nettest"
	"github.com/tmatens/lambda-sca/internal/scan"
)

func pom(group, artifact, version string) fixturegen.Entry {
	return fixturegen.File("META-INF/maven/"+group+"/"+artifact+"/pom.properties",
		"groupId="+group+"\nartifactId="+artifact+"\nversion="+version+"\n")
}

func jar(entries ...fixturegen.Entry) []byte {
	return fixturegen.ZIP(append([]fixturegen.Entry{fixturegen.File("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")}, entries...)...)
}

// TestCatalogSkipsWindowsExecutables checks that a native Windows
// executable, such as the cli-64.exe launcher setuptools ships, is not
// reported as a package: Lambda never runs it, and Syft can only name it
// after the file, with no version.
func TestCatalogSkipsWindowsExecutables(t *testing.T) {
	nettest.Deny(t)
	dir := t.TempDir()
	exe := filepath.Join(dir, "python", "setuptools", "cli-64.exe")
	if err := os.MkdirAll(filepath.Dir(exe), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, fixturegen.WindowsPE(), 0o600); err != nil {
		t.Fatal(err)
	}
	pkgs, err := New(archive.DefaultLimits()).Catalog(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pkgs {
		t.Errorf("unexpected package %s %s@%s at %v", p.Type, p.Name, p.Version, p.Locations)
	}
}

// TestCatalogSkipsGitHubActions checks that GitHub Actions named in a
// workflow a package ships are not reported: the OpenTelemetry Ruby layer's
// cached gems carry .github/workflows files, and Lambda runs none of them.
func TestCatalogSkipsGitHubActions(t *testing.T) {
	nettest.Deny(t)
	dir := t.TempDir()
	files := map[string]string{
		"ruby/gems/3.3.0/gems/x-1.0.0/.github/workflows/ci.yml": "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: step-security/harden-runner@v2.10.1\n      - uses: actions/checkout@v4.1.0\n",
		"ruby/gems/3.3.0/gems/x-1.0.0/action.yml":               "runs:\n  using: composite\n  steps:\n    - uses: actions/setup-ruby@v1.0.0\n",
	}
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pkgs, err := New(archive.DefaultLimits()).Catalog(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pkgs {
		t.Errorf("unexpected package %s %s@%s at %v", p.Type, p.Name, p.Version, p.Locations)
	}
}

func TestCatalog(t *testing.T) {
	nettest.Deny(t)
	inner := jar(pom("org.example.inner", "inner-lib", "2.0.0"), fixturegen.File("org/example/inner/I.class", "x"))
	fn := fixturegen.ZIP(
		fixturegen.File("lsca_fixture_py-1.0.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: lsca-fixture-py\nVersion: 1.0.0\n"),
		fixturegen.File("lsca_fixture_py-1.0.0.dist-info/RECORD", ""),
		fixturegen.File("requirements.txt", "lsca-fixture-py==1.0.0\nonly-declared==3.1.0\n"),
		fixturegen.File("node_modules/lsca-fixture-npm/package.json", `{"name":"lsca-fixture-npm","version":"1.1.0"}`),
		// Bundler's vendor/bundle tree, with the Gemfile.lock it came from.
		fixturegen.File("vendor/bundle/ruby/3.3.0/specifications/lsca-fixture-gem-1.2.0.gemspec",
			"Gem::Specification.new do |s|\n  s.name = \"lsca-fixture-gem\"\n  s.version = \"1.2.0\"\nend\n"),
		fixturegen.File("Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    lsca-fixture-gem (1.2.0)\n    only-declared-gem (0.9.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  lsca-fixture-gem\n  only-declared-gem\n"),
		// The installed gem's own gemspec, with a version computed in code.
		fixturegen.File("vendor/bundle/ruby/3.3.0/gems/lsca-fixture-gem-1.2.0/lsca-fixture-gem.gemspec",
			"Gem::Specification.new do |s|\n  s.name = \"lsca-fixture-gem\"\n  s.version = LscaFixture::VERSION\nend\n"),
		// A gem's own source tree declares it; it is not installed.
		fixturegen.File("vendored/src-gem/src-gem.gemspec",
			"Gem::Specification.new do |s|\n  s.name = \"src-gem\"\n  s.version = \"0.3.0\"\nend\n"),
		// Composer's vendor tree, with its lockfile.
		fixturegen.File("vendor/composer/installed.json", `{"packages":[{"name":"lsca/fixture-php","version":"2.0.0","version_normalized":"2.0.0.0","type":"library"}],"dev":false}`),
		fixturegen.File("composer.lock", `{"packages":[{"name":"lsca/fixture-php","version":"2.0.0","type":"library"}],"packages-dev":[]}`),
		fixturegen.Entry{Name: "lib/lsca-fixture-java-1.0.0.jar", Body: jar(pom("org.example.lsca", "lsca-fixture-java", "1.0.0"))},
		fixturegen.Entry{Name: "lib/fat.jar", Body: jar(pom("org.example.fat", "fat", "1.0.0"), fixturegen.Entry{Name: "BOOT-INF/lib/inner-lib-2.0.0.jar", Body: inner})},
		// The function archive is itself an uber-jar: loose descriptors.
		pom("org.example.uber", "uber-dep", "4.5.6"),
		fixturegen.File("org/example/uber/U.class", "x"),
	)
	dir := t.TempDir()
	p := filepath.Join(dir, "fn.zip")
	if err := os.WriteFile(p, fn, 0o600); err != nil {
		t.Fatal(err)
	}
	limits := archive.DefaultLimits()
	c := New(limits)
	inv, err := scan.Inventorize(context.Background(), input.ArtifactSet{
		Function: input.Archive{Path: p, Name: "fn.zip"}, Runtime: "java21",
	}, limits, c)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]catalog.Package{}
	var keys []string
	for _, p := range inv.Origins[0].Packages {
		k := p.Type + " " + p.Name + "@" + p.Version
		got[k] = p
		keys = append(keys, k+" "+string(p.Evidence)+" "+strings.Join(p.Locations, ","))
	}
	sort.Strings(keys)
	t.Logf("packages:\n%s", strings.Join(keys, "\n"))

	for _, want := range []struct {
		key      string
		evidence catalog.Evidence
		loc      string
	}{
		{"python lsca-fixture-py@1.0.0", catalog.Installed, "lsca_fixture_py-1.0.0.dist-info/METADATA"},
		{"npm lsca-fixture-npm@1.1.0", catalog.Installed, "node_modules/lsca-fixture-npm/package.json"},
		{"java-archive lsca-fixture-java@1.0.0", catalog.Installed, "lib/lsca-fixture-java-1.0.0.jar"},
		{"java-archive inner-lib@2.0.0", catalog.Installed, "lib/fat.jar"},
		{"java-archive uber-dep@4.5.6", catalog.Installed, "META-INF/maven/org.example.uber/uber-dep/pom.properties"},
		{"python only-declared@3.1.0", catalog.Declared, "requirements.txt"},
		{"gem lsca-fixture-gem@1.2.0", catalog.Installed, "vendor/bundle/ruby/3.3.0/specifications/lsca-fixture-gem-1.2.0.gemspec"},
		{"gem only-declared-gem@0.9.0", catalog.Declared, "Gemfile.lock"},
		{"gem src-gem@0.3.0", catalog.Declared, "vendored/src-gem/src-gem.gemspec"},
		{"php-composer lsca/fixture-php@2.0.0", catalog.Installed, "vendor/composer/installed.json"},
	} {
		p, ok := got[want.key]
		if !ok {
			t.Errorf("missing %s", want.key)
			continue
		}
		if p.Evidence != want.evidence {
			t.Errorf("%s: evidence %s, want %s", want.key, p.Evidence, want.evidence)
		}
		if !strings.HasPrefix(strings.Join(p.Locations, ","), want.loc) {
			t.Errorf("%s: locations %v, want prefix %s", want.key, p.Locations, want.loc)
		}
		if p.Opaque == nil {
			t.Errorf("%s: no engine package for the matcher", want.key)
		}
	}
	// The declared copy of an installed package is dropped.
	n := 0
	for _, p := range inv.Origins[0].Packages {
		if p.Name == "lsca-fixture-py" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("lsca-fixture-py reported %d times, want 1", n)
	}
	for _, name := range []string{"lsca-fixture-gem", "lsca/fixture-php"} {
		n := 0
		for _, p := range inv.Origins[0].Packages {
			if p.Name == name {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s reported %d times, want 1", name, n)
		}
	}
	if v := c.Version(); v == "" {
		t.Error("empty engine version")
	}
}

// TestCatalogLocationsAreUnique: each file Syft reads inside a wheel renders
// as the wheel's own path, which listed it once per file read.
func TestCatalogLocationsAreUnique(t *testing.T) {
	nettest.Deny(t)
	whl := fixturegen.ZIP(
		fixturegen.File("lsca_fixture_py-1.0.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: lsca-fixture-py\nVersion: 1.0.0\n"),
		fixturegen.File("lsca_fixture_py-1.0.0.dist-info/RECORD", "lsca_fixture_py/__init__.py,,\n"),
		fixturegen.File("lsca_fixture_py-1.0.0.dist-info/top_level.txt", "lsca_fixture_py\n"),
		fixturegen.File("lsca_fixture_py/__init__.py", ""),
	)
	layer := fixturegen.ZIP(fixturegen.Entry{Name: "python/lsca_fixture_py-1.0.0-py3-none-any.whl", Body: whl})
	dir := t.TempDir()
	p := filepath.Join(dir, "layer.zip")
	if err := os.WriteFile(p, layer, 0o600); err != nil {
		t.Fatal(err)
	}
	fn := filepath.Join(dir, "fn.zip")
	if err := os.WriteFile(fn, fixturegen.ZIP(fixturegen.File("lambda_function.py", "")), 0o600); err != nil {
		t.Fatal(err)
	}
	limits := archive.DefaultLimits()
	inv, err := scan.Inventorize(context.Background(), input.ArtifactSet{
		Function: input.Archive{Path: fn, Name: "fn.zip"}, Layers: []input.Archive{{Path: p, Name: "layer.zip"}}, Runtime: "python3.12",
	}, limits, New(limits))
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, o := range inv.Origins {
		for _, pk := range o.Packages {
			if pk.Name != "lsca-fixture-py" {
				continue
			}
			found = true
			seen := map[string]bool{}
			for _, l := range pk.Locations {
				if seen[l] {
					t.Errorf("location %s listed twice: %v", l, pk.Locations)
				}
				seen[l] = true
			}
		}
	}
	if !found {
		t.Fatal("the wheel's package was not cataloged")
	}
}

func TestNormalizeGoStdlib(t *testing.T) {
	for _, tt := range []struct {
		name, version, purl, wantVersion, wantPURL string
	}{
		{"stdlib", "go1.26.1-X:nodwarf5", "pkg:golang/stdlib@1.26.1-X%3Anodwarf5", "go1.26.1", "pkg:golang/stdlib@1.26.1"},
		{"stdlib", "go1.22.5 X:boringcrypto", "pkg:golang/stdlib@1.22.5%20X%3Aboringcrypto", "go1.22.5", "pkg:golang/stdlib@1.22.5"},
		{"stdlib", "go1.26.1", "pkg:golang/stdlib@1.26.1", "go1.26.1", "pkg:golang/stdlib@1.26.1"},
		{"golang.org/x/net", "v0.1.0-X:odd", "pkg:golang/golang.org/x/net@v0.1.0-X%3Aodd", "v0.1.0-X:odd", "pkg:golang/golang.org/x/net@v0.1.0-X%3Aodd"},
	} {
		got := normalizeGoStdlib(pkg.Package{Name: tt.name, Version: tt.version, PURL: tt.purl, Type: pkg.GoModulePkg})
		if got.Version != tt.wantVersion || got.PURL != tt.wantPURL {
			t.Errorf("%s %s: got %s %s, want %s %s", tt.name, tt.version, got.Version, got.PURL, tt.wantVersion, tt.wantPURL)
		}
	}
}
