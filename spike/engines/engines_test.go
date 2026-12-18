package engines

import (
	"archive/zip"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/anchore/grype/grype/db/v6/testdb"
)

// netRecorder fails the test on any network attempt made through the
// standard library's default transport or resolver. CI also runs this test
// in a network namespace with no interfaces, which catches dials that
// bypass both.
type netRecorder struct {
	mu       sync.Mutex
	attempts []string
}

func (n *netRecorder) record(what string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.attempts = append(n.attempts, what)
}

func installNetRecorder(t *testing.T) *netRecorder {
	t.Helper()
	n := &netRecorder{}
	deny := func(_ context.Context, network, addr string) (net.Conn, error) {
		n.record(network + " " + addr)
		return nil, fmt.Errorf("network denied in test: %s %s", network, addr)
	}
	oldTransport := http.DefaultTransport
	oldResolver := net.DefaultResolver
	http.DefaultTransport = &http.Transport{DialContext: deny, Proxy: nil}
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: deny}
	t.Cleanup(func() {
		http.DefaultTransport = oldTransport
		net.DefaultResolver = oldResolver
	})
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy"} {
		t.Setenv(k, "")
	}
	return n
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeJar(t *testing.T, path, group, artifact, version string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := zip.NewWriter(f)
	add := func(name, body string) {
		fw, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	add("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
	add(fmt.Sprintf("META-INF/maven/%s/%s/pom.properties", group, artifact),
		fmt.Sprintf("groupId=%s\nartifactId=%s\nversion=%s\n", group, artifact, version))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// fixtureTree lays out what an extracted function and layers would hold:
// one vulnerable package per ecosystem, one fixed one each.
func fixtureTree(t *testing.T) string {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "lsca_fixture_py-1.0.0.dist-info/METADATA"),
		"Metadata-Version: 2.1\nName: lsca-fixture-py\nVersion: 1.0.0\n")
	writeFile(t, filepath.Join(dir, "lsca_fixture_py-1.0.0.dist-info/RECORD"), "")
	writeFile(t, filepath.Join(dir, "python/lsca_fixture_py-1.2.0.dist-info/METADATA"),
		"Metadata-Version: 2.1\nName: lsca-fixture-py\nVersion: 1.2.0\n")
	writeFile(t, filepath.Join(dir, "node_modules/lsca-fixture-npm/package.json"),
		`{"name":"lsca-fixture-npm","version":"1.1.0"}`)
	writeJar(t, filepath.Join(dir, "lib/lsca-fixture-java-1.0.0.jar"), "org.example.lsca", "lsca-fixture-java", "1.0.0")
	return dir
}

func buildDB(t *testing.T) string {
	t.Helper()
	// BuildFromFlatFileDir writes metadata.json into its input, so give it a
	// copy rather than the committed testdata.
	in := t.TempDir()
	if err := os.CopyFS(in, os.DirFS("testdata/vulndb")); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	out := filepath.Join(root, "6")
	// With no include filter, BuildFromFlatFileDir skips the build when the
	// output directory does not exist yet (its freshness check compares
	// against a zero time), so pass a filter that matches every advisory.
	testdb.BuildFromFlatFileDir(t, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), out, in, "**/*.json")
	return root
}

func TestCatalogAndMatchOffline(t *testing.T) {
	rec := installNetRecorder(t)
	ctx := context.Background()
	dbRoot := buildDB(t)
	tree := fixtureTree(t)

	for _, installed := range []bool{false, true} {
		t.Run(fmt.Sprintf("installed=%v", installed), func(t *testing.T) {
			pkgs, gp, err := Catalog(ctx, tree, installed)
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, p := range pkgs {
				names = append(names, fmt.Sprintf("%s@%s(%s)%v", p.Name, p.Version, p.Type, p.Locations))
			}
			sort.Strings(names)
			t.Logf("SPIKE packages installed=%v: %s", installed, strings.Join(names, " "))

			findings, err := Match(ctx, dbRoot, 0, gp)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range findings {
				t.Logf("SPIKE finding installed=%v: %+v", installed, f)
			}
			got := map[string]bool{}
			for _, f := range findings {
				got[f.Package+"@"+f.Version] = true
			}
			if !got["lsca-fixture-py@1.0.0"] || got["lsca-fixture-py@1.2.0"] {
				t.Errorf("python: findings %v", got)
			}
			if !got["lsca-fixture-java@1.0.0"] && !got["org.example.lsca:lsca-fixture-java@1.0.0"] {
				t.Errorf("java: findings %v", got)
			}
			npm := got["lsca-fixture-npm@1.1.0"]
			t.Logf("SPIKE npm-found installed=%v: %v", installed, npm)
			if installed && !npm {
				t.Errorf("npm: not found with installed catalogers: %v", got)
			}
		})
	}
	if len(rec.attempts) > 0 {
		t.Errorf("network attempts during scan: %v", rec.attempts)
	}
}

// TestBuiltTimeIsWallClock records a finding: Grype's v6 writer stamps the
// database with time.Now() at build time and ignores the timestamp given to
// the test builder, so a generated database is always fresh. Staleness must
// be checked by lambda-sca with an injectable clock.
func TestBuiltTimeIsWallClock(t *testing.T) {
	installNetRecorder(t)
	dbRoot := buildDB(t)
	_, gp, err := Catalog(context.Background(), fixtureTree(t), true)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Match(context.Background(), dbRoot, 24*time.Hour, gp)
	t.Logf("SPIKE db built 2026-12-01 requested, 24h max age, load error: %v", err)
	if err != nil {
		t.Errorf("a database built moments ago was refused: %v", err)
	}
}
