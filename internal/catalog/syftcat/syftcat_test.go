package syftcat

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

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

func TestCatalog(t *testing.T) {
	nettest.Deny(t)
	inner := jar(pom("org.example.inner", "inner-lib", "2.0.0"), fixturegen.File("org/example/inner/I.class", "x"))
	fn := fixturegen.ZIP(
		fixturegen.File("lsca_fixture_py-1.0.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: lsca-fixture-py\nVersion: 1.0.0\n"),
		fixturegen.File("lsca_fixture_py-1.0.0.dist-info/RECORD", ""),
		fixturegen.File("requirements.txt", "lsca-fixture-py==1.0.0\nonly-declared==3.1.0\n"),
		fixturegen.File("node_modules/lsca-fixture-npm/package.json", `{"name":"lsca-fixture-npm","version":"1.1.0"}`),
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
	if v := c.Version(); v == "" {
		t.Error("empty engine version")
	}
}
