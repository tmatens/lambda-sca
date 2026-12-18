package match

import (
	"context"
	"fmt"
	"strings"
	"testing"

	syftpkg "github.com/anchore/syft/syft/pkg"

	"github.com/tmatens/lambda-sca/internal/catalog"
	"github.com/tmatens/lambda-sca/internal/db"
	"github.com/tmatens/lambda-sca/internal/dbtest"
	"github.com/tmatens/lambda-sca/internal/nettest"
)

func javaPkg(group, artifact, version string) catalog.Package {
	purl := fmt.Sprintf("pkg:maven/%s/%s@%s", group, artifact, version)
	sp := syftpkg.Package{
		Name: artifact, Version: version, Type: syftpkg.JavaPkg, Language: syftpkg.Java, PURL: purl,
		Metadata: syftpkg.JavaArchive{PomProperties: &syftpkg.JavaPomProperties{GroupID: group, ArtifactID: artifact, Version: version}},
	}
	sp.SetID()
	return catalog.Package{Name: artifact, Version: version, Type: string(syftpkg.JavaPkg), PURL: purl, Evidence: catalog.Installed, Opaque: sp}
}

func TestMatch(t *testing.T) {
	nettest.Deny(t)
	provider, _, err := db.Config{Root: dbtest.Build(t)}.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = provider.Close() }()

	var pkgs []catalog.Package
	add := func(name, version, eco string) {
		p, ok := Recovered(name, version, eco)
		if !ok {
			t.Fatalf("Recovered(%s, %s, %s) refused", name, version, eco)
		}
		pkgs = append(pkgs, p)
	}
	add("lsca-fixture-npm", "1.1.0", "npm") // vulnerable
	add("lsca-fixture-npm", "1.2.0", "npm") // fixed
	add("lsca-fixture-py", "1.0.0", "pypi") // vulnerable
	add("lsca_fixture.py", "1.0.0", "pypi") // same package, unnormalised name
	pkgs = append(pkgs, javaPkg("org.example.lsca", "lsca-fixture-java", "1.0.0"))
	pkgs = append(pkgs, catalog.Package{Name: "no-engine-package", Version: "1"}) // skipped

	findings, err := New(provider).Match(context.Background(), pkgs)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range findings {
		got = append(got, fmt.Sprintf("%d:%s:%s:%v", f.Package, f.ID, f.Severity, f.FixVersions))
	}
	want := "0:GHSA-fxtr-npm1-0001:High:[1.2.0] 2:GHSA-fxtr-pyp1-0001:Critical:[1.2.0] 3:GHSA-fxtr-pyp1-0001:Critical:[1.2.0] 4:GHSA-fxtr-mvn1-0001:Medium:[1.2.0]"
	if strings.Join(got, " ") != want {
		t.Errorf("\ngot  %s\nwant %s", strings.Join(got, " "), want)
	}
}

func TestRecovered(t *testing.T) {
	if _, ok := Recovered("x", "", "npm"); ok {
		t.Error("versionless package accepted")
	}
	if _, ok := Recovered("x", "1.0", "java-package-prefix"); ok {
		t.Error("unmatchable ecosystem accepted")
	}
	p, ok := Recovered("@aws-sdk/client-s3", "3.0.0", "npm")
	if !ok || p.PURL != "pkg:npm/%40aws-sdk/client-s3@3.0.0" || p.Evidence != catalog.Inferred {
		t.Errorf("scoped: %+v", p)
	}
}
