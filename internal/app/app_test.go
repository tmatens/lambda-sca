package app

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tmatens/lambda-sca/internal/archive"
	"github.com/tmatens/lambda-sca/internal/cli"
	"github.com/tmatens/lambda-sca/internal/db"
	"github.com/tmatens/lambda-sca/internal/dbtest"
	"github.com/tmatens/lambda-sca/internal/fixturegen"
	"github.com/tmatens/lambda-sca/internal/input"
	"github.com/tmatens/lambda-sca/internal/nettest"
	"github.com/tmatens/lambda-sca/internal/report"
)

var update = flag.Bool("update-golden", false, "rewrite golden files")

func pyMeta(name, version string) []fixturegen.Entry {
	dir := strings.ReplaceAll(name, "-", "_") + "-" + version + ".dist-info/"
	return []fixturegen.Entry{
		fixturegen.File(dir+"METADATA", "Metadata-Version: 2.1\nName: "+name+"\nVersion: "+version+"\n"),
		fixturegen.File(dir+"RECORD", ""),
	}
}

func prefixed(prefix string, es []fixturegen.Entry) []fixturegen.Entry {
	out := make([]fixturegen.Entry, len(es))
	for i, e := range es {
		e.Name = prefix + e.Name
		out[i] = e
	}
	return out
}

// minified is a bundle with an inlined package.json for a fixture package.
func minified() string {
	var b strings.Builder
	b.WriteString(`var p={name:"lsca-fixture-npm",version:"1.1.0"};`)
	for i := 0; b.Len() < 30<<10; i++ {
		b.WriteString("var a=function(e){return e};")
	}
	return b.String()
}

func write(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestScanGolden runs a full scan over fixture artifacts against the test
// database, with the network denied, and compares the JSON report with a
// golden file.
func TestScanGolden(t *testing.T) {
	nettest.Deny(t)
	in := t.TempDir()
	fn := write(t, in, "function.zip", fixturegen.ZIP(append(append(
		pyMeta("lsca-fixture-py", "1.0.0"), // vulnerable, in the function: loaded
		fixturegen.File("lambda_function.py", "import lsca_fixture_py\n"),
		fixturegen.File("lib/handler.js", minified())), // bundle: inferred npm finding
		fixturegen.Symlink("config", "/etc/passwd"))...))
	layer := write(t, in, "layer.zip", fixturegen.ZIP(
		prefixed("python/", pyMeta("lsca-fixture-py", "1.2.0"))..., // fixed, shadowed by the function's copy
	))

	r, err := Scan(context.Background(), Options{
		Source:      input.LocalSource{Function: fn, Layers: []string{"deps-layer=" + layer}, Runtime: "python3.12"},
		Limits:      archive.DefaultLimits(),
		DB:          db.Config{Root: dbtest.Build(t)},
		ToolVersion: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if r.Complete {
		t.Error("a scan with blind spots reported complete")
	}
	r.Database.Built = time.Time{} // Grype stamps the wall clock
	// Engine versions come from the test binary's build information, which
	// some Go releases leave empty for test binaries.
	for i := range r.Engines {
		r.Engines[i].Version = "test"
	}
	var got bytes.Buffer
	if err := report.WriteJSON(&got, r); err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", "scan.golden.json")
	if *update {
		if err := os.WriteFile(golden, got.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run with -update-golden to create it); got:\n%s", err, got.String())
	}
	if !bytes.Equal(got.Bytes(), want) {
		t.Errorf("report differs from %s; got:\n%s", golden, got.String())
	}
}

func TestScanRefusesWithoutDatabase(t *testing.T) {
	in := t.TempDir()
	fn := write(t, in, "function.zip", fixturegen.ZIP(fixturegen.File("a.py", "")))
	_, err := Scan(context.Background(), Options{
		Source: input.LocalSource{Function: fn, Runtime: "python3.12"},
		Limits: archive.DefaultLimits(),
		DB:     db.Config{Root: t.TempDir()},
	})
	if err == nil || !strings.Contains(err.Error(), "no vulnerability database") {
		t.Fatalf("err = %v", err)
	}
}

// TestScanWithLockfile: a supplied lockfile is matched as declared and
// covers the function's bundle, so the scan is complete.
func TestScanWithLockfile(t *testing.T) {
	nettest.Deny(t)
	in := t.TempDir()
	var bundle strings.Builder
	for bundle.Len() < 30<<10 {
		bundle.WriteString("var a=function(e){return e};")
	}
	fn := write(t, in, "function.zip", fixturegen.ZIP(fixturegen.File("index.js", bundle.String())))
	lock := write(t, in, "package-lock.json", []byte(`{
  "name": "app", "version": "1.0.0", "lockfileVersion": 3, "requires": true,
  "packages": {
    "": {"name": "app", "version": "1.0.0", "dependencies": {"lsca-fixture-npm": "1.1.0"}},
    "node_modules/lsca-fixture-npm": {"version": "1.1.0"}
  }
}`))
	r, err := Scan(context.Background(), Options{
		Source:    input.LocalSource{Function: fn, Runtime: "nodejs22.x"},
		Limits:    archive.DefaultLimits(),
		DB:        db.Config{Root: dbtest.Build(t)},
		Lockfiles: []string{lock},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Complete {
		t.Errorf("bundle covered by a lockfile, but scan incomplete: %+v", r.BlindSpots)
	}
	if len(r.BlindSpots) != 1 || r.BlindSpots[0].CoveredBy != "lockfile:package-lock.json" {
		t.Errorf("blind spots = %+v", r.BlindSpots)
	}
	if len(r.Findings) != 1 || r.Findings[0].ID != "GHSA-fxtr-npm1-0001" || r.Findings[0].Evidence != "declared" || r.Findings[0].Resolution != "ambiguous" {
		t.Errorf("findings = %+v", r.Findings)
	}

	_, err = Scan(context.Background(), Options{
		Source:    input.LocalSource{Function: fn, Runtime: "nodejs22.x"},
		Limits:    archive.DefaultLimits(),
		DB:        db.Config{Root: dbtest.Build(t)},
		Lockfiles: []string{write(t, in, "deps.json", []byte("{}"))},
	})
	if err == nil || !strings.Contains(err.Error(), "must be named") {
		t.Errorf("badly named lockfile: err = %v", err)
	}
}

// TestScanNativeLibraries reproduces the AWS SDK for pandas layer: a layer
// lib/ with one library whose ELF package note names its RPM and one with no
// metadata. Only the unidentified one is a blind spot, and the identified
// one is ambiguous with a reason that names LD_LIBRARY_PATH.
func TestScanNativeLibraries(t *testing.T) {
	nettest.Deny(t)
	in := t.TempDir()
	fn := write(t, in, "function.zip", fixturegen.ZIP(fixturegen.File("lambda_function.py", "")))
	note := `{"type":"rpm","name":"libxslt","version":"1.1.43-1.amzn2023.0.3","architecture":"x86_64","osCpe":"cpe:/o:amazon:amazon_linux:2023"}`
	layer := write(t, in, "layer.zip", fixturegen.ZIP(
		fixturegen.Entry{Name: "lib/libxslt.so.1", Body: fixturegen.ELFWithPackageNote(note)},
		fixturegen.Entry{Name: "lib/libatomic.so.1", Body: []byte("\x7fELF\x02\x01\x01")},
	))
	r, err := Scan(context.Background(), Options{
		Source: input.LocalSource{Function: fn, Layers: []string{layer}, Runtime: "python3.12"},
		Limits: archive.DefaultLimits(),
		DB:     db.Config{Root: dbtest.Build(t)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.BlindSpots) != 1 || r.BlindSpots[0].Path != "lib/libatomic.so.1" {
		t.Errorf("blind spots = %+v, want only lib/libatomic.so.1", r.BlindSpots)
	}
	var found bool
	for _, p := range r.Packages {
		if p.Name != "libxslt" {
			continue
		}
		found = true
		if p.Resolution.Status != "ambiguous" || !strings.Contains(p.Resolution.Reason, "LD_LIBRARY_PATH") {
			t.Errorf("libxslt resolution = %+v", p.Resolution)
		}
	}
	if !found {
		t.Errorf("libxslt not inventoried: %+v", r.Packages)
	}
}

// TestScanAcceptBlindSpot checks that an accepted blind spot is still
// reported but no longer makes the scan incomplete, and that a pattern that
// matches nothing is reported as a warning.
func TestScanAcceptBlindSpot(t *testing.T) {
	nettest.Deny(t)
	in := t.TempDir()
	fn := write(t, in, "function.zip", fixturegen.ZIP(fixturegen.File("lambda_function.py", "")))
	layer := write(t, in, "layer.zip", fixturegen.ZIP(fixturegen.Entry{Name: "lib/libatomic.so.1", Body: []byte("\x7fELF\x02\x01\x01")}))
	scanWith := func(accept ...string) *report.Report {
		t.Helper()
		r, err := Backend{}.Scan(context.Background(), cli.ScanRequest{
			Function: fn, Layers: []string{"deps=" + layer}, Runtime: "python3.12",
			Limits: archive.DefaultLimits(), DBDir: dbtest.Build(t), AcceptBlindSpots: accept,
		})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := scanWith(); r.Complete {
		t.Fatal("unaccepted opaque binary left the scan complete")
	}
	r := scanWith("deps:lib/*.so.*", "lib/gone.so")
	if !r.Complete || len(r.BlindSpots) != 1 || r.BlindSpots[0].CoveredBy != "accepted:deps:lib/*.so.*" {
		t.Errorf("complete %v, blind spots %+v", r.Complete, r.BlindSpots)
	}
	if len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "lib/gone.so matched no blind spot") {
		t.Errorf("warnings = %q", r.Warnings)
	}
	if _, err := (Backend{}).Scan(context.Background(), cli.ScanRequest{
		Function: fn, Runtime: "python3.12", Limits: archive.DefaultLimits(), DBDir: t.TempDir(), AcceptBlindSpots: []string{"lib/["},
	}); err == nil || !strings.Contains(err.Error(), "--accept-blind-spot") {
		t.Errorf("bad pattern: err = %v", err)
	}
}

// TestScanRubyGemExtensions reproduces the OpenTelemetry Ruby layer: native
// extensions of gems the gem cataloger identified, in the gem's directory and
// in the extensions tree, are owned through the gem's specification, while a
// library under a gem directory with no specification is still a blind spot.
func TestScanRubyGemExtensions(t *testing.T) {
	nettest.Deny(t)
	in := t.TempDir()
	fn := write(t, in, "function.zip", fixturegen.ZIP(fixturegen.File("lambda_function.rb", "")))
	const gems = "ruby/gems/3.3.0/"
	spec := func(name, version string) string {
		return "Gem::Specification.new do |s|\n  s.name = \"" + name + "\".freeze\n  s.version = \"" + version + "\".freeze\nend\n"
	}
	elf := []byte("\x7fELF\x02\x01\x01")
	layer := write(t, in, "layer.zip", fixturegen.ZIP(
		fixturegen.File(gems+"specifications/google-protobuf-4.36.2-x86_64-linux-gnu.gemspec", spec("google-protobuf", "4.36.2")),
		fixturegen.Entry{Name: gems + "gems/google-protobuf-4.36.2-x86_64-linux-gnu/lib/google/3.3/protobuf_c.so", Body: elf},
		fixturegen.File(gems+"specifications/bigdecimal-4.1.3.gemspec", spec("bigdecimal", "4.1.3")),
		fixturegen.Entry{Name: gems + "extensions/x86_64-linux/3.3.0/bigdecimal-4.1.3/bigdecimal.so", Body: elf},
		fixturegen.Entry{Name: gems + "gems/unlisted-1.0.0/lib/unlisted.so", Body: elf},
	))
	r, err := Scan(context.Background(), Options{
		Source: input.LocalSource{Function: fn, Layers: []string{layer}, Runtime: "ruby3.3"},
		Limits: archive.DefaultLimits(),
		DB:     db.Config{Root: dbtest.Build(t)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.BlindSpots) != 1 || r.BlindSpots[0].Path != gems+"gems/unlisted-1.0.0/lib/unlisted.so" {
		t.Errorf("blind spots = %+v, want only the unlisted gem's library", r.BlindSpots)
	}
	names := map[string]bool{}
	for _, p := range r.Packages {
		names[p.Name] = true
	}
	if !names["google-protobuf"] || !names["bigdecimal"] {
		t.Errorf("gems not inventoried: %+v", r.Packages)
	}
}

// TestBackendPassesEveryRequestField goes through Backend, as the CLI does,
// so a request field that is accepted but never forwarded fails here.
func TestBackendPassesEveryRequestField(t *testing.T) {
	nettest.Deny(t)
	in := t.TempDir()
	var bundle strings.Builder
	for bundle.Len() < 30<<10 {
		bundle.WriteString("var a=function(e){return e};")
	}
	fn := write(t, in, "function.zip", fixturegen.ZIP(fixturegen.File("index.js", bundle.String())))
	lock := write(t, in, "package-lock.json", []byte(`{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lsca-fixture-npm":{"version":"1.1.0"}}}`))
	limits := archive.DefaultLimits()
	r, err := Backend{}.Scan(context.Background(), cli.ScanRequest{
		Function: fn, Runtime: "nodejs22.x", Limits: limits, DBDir: dbtest.Build(t), Lockfiles: []string{lock},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.BlindSpots) != 1 || r.BlindSpots[0].CoveredBy == "" || !r.Complete {
		t.Errorf("--lockfile was not forwarded: blind spots %+v, complete %v", r.BlindSpots, r.Complete)
	}
	if len(r.Findings) != 1 {
		t.Errorf("findings = %+v", r.Findings)
	}

	// --strict-blind-spots: a large hand-written file is a "possible" bundle,
	// which makes the scan incomplete only when asked.
	var big strings.Builder
	for i := 0; big.Len() < 200<<10; i++ {
		fmt.Fprintf(&big, "function rule%d(o) {\n  return o.total > %d;\n}\n", i, i)
	}
	fn2 := write(t, in, "big.zip", fixturegen.ZIP(fixturegen.File("index.js", big.String())))
	r, err = Backend{}.Scan(context.Background(), cli.ScanRequest{
		Function: fn2, Runtime: "nodejs22.x", Limits: limits, DBDir: dbtest.Build(t), PossibleIsIncomplete: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if r.Complete {
		t.Error("--strict-blind-spots was not forwarded")
	}
}

// TestScanReportsCaseCollisions checks that names differing only in case
// reach the report, where a reviewer can see them.
func TestScanReportsCaseCollisions(t *testing.T) {
	nettest.Deny(t)
	in := t.TempDir()
	fn := write(t, in, "function.zip", fixturegen.ZIP(
		fixturegen.File("lambda_function.py", "import mod\n"),
		fixturegen.File("Mod.py", "x = 1\n"),
		fixturegen.File("mod.py", "x = 2\n"),
	))
	r, err := Scan(context.Background(), Options{
		Source: input.LocalSource{Function: fn, Runtime: "python3.12"},
		Limits: archive.DefaultLimits(),
		DB:     db.Config{Root: dbtest.Build(t)},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"Mod.py", "mod.py"}}
	if len(r.Origins) != 1 || !reflect.DeepEqual(r.Origins[0].CaseCollisions, want) {
		t.Errorf("origins = %+v, want case collisions %v", r.Origins, want)
	}
}

// TestScanIdenticalCopiesKeepTheirFindings attaches the same layer twice.
// Syft gives both copies one package ID, and every copy must still carry
// its findings.
func TestScanIdenticalCopiesKeepTheirFindings(t *testing.T) {
	nettest.Deny(t)
	in := t.TempDir()
	fn := write(t, in, "function.zip", fixturegen.ZIP(fixturegen.File("lambda_function.py", "x = 1\n")))
	layer := write(t, in, "layer.zip", fixturegen.ZIP(prefixed("python/", pyMeta("lsca-fixture-py", "1.0.0"))...))
	r, err := Scan(context.Background(), Options{
		Source: input.LocalSource{Function: fn, Layers: []string{"a=" + layer, "b=" + layer}, Runtime: "python3.12"},
		Limits: archive.DefaultLimits(),
		DB:     db.Config{Root: dbtest.Build(t)},
	})
	if err != nil {
		t.Fatal(err)
	}
	perOrigin := map[string]int{}
	for _, f := range r.Findings {
		perOrigin[r.Packages[f.Package].Origin.Name]++
	}
	if perOrigin["a"] == 0 || perOrigin["a"] != perOrigin["b"] {
		t.Errorf("findings per origin = %v, want the same non-zero count for a and b", perOrigin)
	}
}
