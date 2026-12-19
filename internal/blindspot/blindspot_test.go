package blindspot

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/tmatens/lambda-sca/internal/archive"
)

func detect(t *testing.T, files fstest.MapFS, m *archive.Manifest) []Finding {
	t.Helper()
	if m != nil {
		for p, f := range files {
			m.Files = append(m.Files, archive.File{Path: p, Size: int64(len(f.Data))})
		}
	}
	out, err := Detect(context.Background(), Input{FS: files, Manifest: m})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func file(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }

func summary(fs []Finding) string {
	var parts []string
	for _, f := range fs {
		s := fmt.Sprintf("%s:%s:%s", f.Kind, f.Path, f.Confidence)
		for _, r := range f.Recovered {
			s += fmt.Sprintf(" %s@%s", r.Name, r.Version)
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, " | ")
}

// minifiedBundle is a single long line, as minifiers emit.
func minifiedBundle(extra string) string {
	var b strings.Builder
	b.WriteString(extra)
	for i := 0; b.Len() < 30<<10; i++ {
		fmt.Fprintf(&b, "var a%d=function(e){return e+%d};", i, i)
	}
	return b.String()
}

func TestJavaScript(t *testing.T) {
	tests := []struct {
		name  string
		files fstest.MapFS
		want  string
	}{
		{"handler only", fstest.MapFS{"index.mjs": file("export const handler = async () => 1;\n")}, ""},
		{"installed node_modules, including a package's own minified dist", fstest.MapFS{
			"index.js":                             file(`const axios = require("axios");`),
			"node_modules/axios/package.json":      file(`{"name":"axios","version":"1.6.0"}`),
			"node_modules/axios/dist/axios.min.js": file(minifiedBundle("")),
		}, ""},
		{"esbuild unminified with paths", fstest.MapFS{
			"index.js": file("var require_x = __commonJS({\n  // node_modules/lodash/lodash.js\n});\n// node_modules/axios/lib/axios.js\n"),
		}, "bundled-js:index.js:high axios@ lodash@"},
		{"pnpm paths carry versions", fstest.MapFS{
			"index.js": file("// node_modules/.pnpm/axios@1.6.0/node_modules/axios/lib/axios.js\n__commonJS(\n"),
		}, "bundled-js:index.js:high axios@1.6.0"},
		{"minified with no markers", fstest.MapFS{"index.mjs": file(minifiedBundle(""))}, "bundled-js:index.mjs:high"},
		{"rollup renamed identifiers", fstest.MapFS{"index.mjs": file(strings.Repeat("const toDate$1 = (d) => d;\nconst format$2 = toDate$1;\n", 6))}, "bundled-js:index.mjs:high"},
		{"ncc bootstrap", fstest.MapFS{"index.js": file("/******/ (() => { // webpackBootstrap\nvar __webpack_modules__ = ({});\n")}, "bundled-js:index.js:high"},
		{"conflicting banner versions keep none", fstest.MapFS{
			"index.js": file("/*! lodash 3.0.3 */\n/*! lodash 4.0.1 */\n__commonJS(\n"),
		}, "bundled-js:index.js:high lodash@"},
		{"inlined package.json", fstest.MapFS{
			"index.js": file(minifiedBundle(`var p={name:"zod",version:"3.22.2"};`)),
		}, "bundled-js:index.js:high zod@3.22.2"},
		{"source map next to the bundle", fstest.MapFS{
			"index.js":     file(minifiedBundle("") + "\n//# sourceMappingURL=index.js.map\n"),
			"index.js.map": file(`{"version":3,"sources":["../node_modules/semver/index.js","../src/handler.js"]}`),
		}, "bundled-js:index.js:high semver@"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := summary(detect(t, tt.files, nil)); got != tt.want {
				t.Errorf("\ngot  %s\nwant %s", got, tt.want)
			}
		})
	}
}

func TestLargeHandWrittenFileIsOnlyPossible(t *testing.T) {
	var b strings.Builder
	var names []string
	for i := 0; b.Len() < 200<<10; i++ {
		fmt.Fprintf(&b, "function rule%d(o) {\n  return o.total > %d;\n}\n", i, i)
		names = append(names, fmt.Sprintf("rule%d", i))
	}
	// One long line, as a hand-written dispatch table might have.
	fmt.Fprintf(&b, "exports.handler = async (o) => [%s].map((f) => f(o));\n", strings.Join(names, ","))
	got := detect(t, fstest.MapFS{"index.js": file(b.String())}, nil)
	if len(got) != 1 || got[0].Confidence != Possible {
		t.Errorf("got %s, want one possible bundle", summary(got))
	}
}

func TestPython(t *testing.T) {
	tests := []struct {
		name  string
		files fstest.MapFS
		want  string
	}{
		{"installed with metadata", fstest.MapFS{
			"lambda_function.py":                 file("import requests\n"),
			"requests/__init__.py":               file(""),
			"requests/__version__.py":            file(`__version__ = "2.31.0"`),
			"requests-2.31.0.dist-info/METADATA": file("Name: requests\n"),
			"requests-2.31.0.dist-info/RECORD":   file("requests/__init__.py,,\nrequests/__version__.py,,\n"),
		}, ""},
		{"stripped, known name, version file", fstest.MapFS{
			"lambda_function.py":      file("import requests\n"),
			"requests/__init__.py":    file(""),
			"requests/__version__.py": file(`__version__ = "2.31.0"`),
		}, "stripped-python:requests/:high requests@2.31.0"},
		{"stripped single-file module", fstest.MapFS{"six.py": file(`__version__ = "1.16.0"`)}, "stripped-python:six.py:high six@1.16.0"},
		{"import name maps to distribution", fstest.MapFS{
			"python/yaml/__init__.py": file(`__version__ = '6.0.1'`),
		}, "stripped-python:python/yaml/:high PyYAML@6.0.1"},
		{"unknown name with an extension module", fstest.MapFS{
			"python/lib/python3.12/site-packages/fastthing/__init__.py":                           file(""),
			"python/lib/python3.12/site-packages/fastthing/_core.cpython-312-x86_64-linux-gnu.so": file("\x7fELF"),
		}, "stripped-python:python/lib/python3.12/site-packages/fastthing/:high fastthing@"},
		{"first-party package with __version__ and a LICENSE", fstest.MapFS{
			"lambda_function.py": file("from app import x\n"),
			"app/__init__.py":    file(`__version__ = "2.3.1"`),
			"app/models.py":      file("class Order: pass\n"),
			"LICENSE":            file("Proprietary.\n"),
		}, ""},
		{"metadata without RECORD owns matching packages (Datadog layer layout)", fstest.MapFS{
			"python/wrapt-1.17.2.dist-info/METADATA":                        file("Name: wrapt\n"),
			"python/wrapt/__init__.pyc":                                     file("x"),
			"python/wrapt/_wrappers.cpython-312-x86_64-linux-gnu.so":        file("\x7fELF"),
			"python/ddtrace_internal-0.2.0.dist-info/METADATA":              file("Name: ddtrace-internal\n"),
			"python/_ddtrace_internal/core.cpython-312-x86_64-linux-gnu.so": file("\x7fELF"),
			"python/opentelemetry_api-1.30.0.dist-info/METADATA":            file("Name: opentelemetry-api\n"),
			"python/opentelemetry/trace/__init__.pyc":                       file("x"),
		}, ""},
		{"legacy egg-info with installed-files.txt (paths relative to the egg-info)", fstest.MapFS{
			"python/PyYAML-5.3-py3.12.egg-info/PKG-INFO":            file("Name: PyYAML\nVersion: 5.3\n"),
			"python/PyYAML-5.3-py3.12.egg-info/installed-files.txt": file("../yaml/__init__.py\n../yaml/loader.py\n"),
			"python/yaml/__init__.py":                               file(`__version__ = '5.3'`),
			"python/yaml/loader.py":                                 file(""),
		}, ""},
		{"egg-info without a file list owns its top_level.txt names", fstest.MapFS{
			"python/PyYAML-5.3-py3.12.egg-info/PKG-INFO":      file("Name: PyYAML\nVersion: 5.3\n"),
			"python/PyYAML-5.3-py3.12.egg-info/top_level.txt": file("_yaml\nyaml\n"),
			"python/yaml/__init__.py":                         file(`__version__ = '5.3'`),
		}, ""},
		{"distutils egg-info file", fstest.MapFS{
			"PyYAML-5.3-py3.12.egg-info": file("Metadata-Version: 1.1\nName: PyYAML\nVersion: 5.3\n"),
			"yaml/__init__.py":           file(`__version__ = '5.3'`),
		}, ""},
		{"egg-info for another distribution does not own yaml", fstest.MapFS{
			"python/six-1.16.0-py3.12.egg-info/PKG-INFO":      file("Name: six\n"),
			"python/six-1.16.0-py3.12.egg-info/top_level.txt": file("six\n"),
			"python/yaml/__init__.py":                         file(`__version__ = '5.3'`),
		}, "stripped-python:python/yaml/:high PyYAML@5.3"},
		{"bytecode-only package without metadata", fstest.MapFS{
			"python/requests/__init__.pyc": file("x"),
			"python/requests/api.pyc":      file("x"),
		}, "stripped-python:python/requests/:high requests@"},
		{"first-party shared code in a layer", fstest.MapFS{
			"python/acme_common/__init__.py":     file(`__version__ = "1.4.0"`),
			"python/acme_common/aws/__init__.py": file(""),
			"python/acme_common/retry.py":        file("def retry(): pass\n"),
		}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := summary(detect(t, tt.files, nil)); got != tt.want {
				t.Errorf("\ngot  %s\nwant %s", got, tt.want)
			}
		})
	}
}

func TestJars(t *testing.T) {
	nested := func(names ...string) *archive.Manifest {
		return &archive.Manifest{Nested: []archive.Nested{{Path: "lib/x.jar", Format: "zip", Depth: 1, Entries: len(names), Names: names}}}
	}
	tests := []struct {
		name string
		m    *archive.Manifest
		want bool
	}{
		{"guava with its own thirdparty package", nested(
			"META-INF/maven/com.google.guava/guava/pom.properties",
			"com/google/common/base/A.class", "com/google/thirdparty/publicsuffix/C.class"), false},
		{"merged with descriptors kept", nested(
			"META-INF/maven/a/a/pom.properties", "META-INF/maven/b/b/pom.properties", "META-INF/maven/c/c/pom.properties",
			"com/a/x/A.class", "org/b/x/B.class", "net/c/x/C.class"), false},
		{"merged without descriptors", nested("com/a/x/A.class", "org/b/x/B.class", "net/c/x/C.class"), true},
		{"relocated", nested("org/example/app/H.class", "org/example/app/shaded/guava/I.class"), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := detect(t, fstest.MapFS{}, tt.m)
			if (len(got) > 0) != tt.want {
				t.Errorf("got %s, want shaded=%v", summary(got), tt.want)
			}
		})
	}

	// A function that is itself an uber-jar, extracted.
	got := detect(t, fstest.MapFS{
		"com/a/x/A.class": file("\xca\xfe\xba\xbe\x00\x00\x00\x41"),
		"org/b/x/B.class": file("\xca\xfe\xba\xbe\x00\x00\x00\x41"),
		"net/c/x/C.class": file("\xca\xfe\xba\xbe\x00\x00\x00\x41"),
	}, &archive.Manifest{})
	if s := summary(got); !strings.HasPrefix(s, "shaded-jar:./:high") || strings.Contains(s, "opaque-binary") {
		t.Errorf("uber-jar function: %s", s)
	}

	// Loose classes in a function jar: two roots with no descriptor at all
	// are flagged, as when log4j-core is shaded in with its META-INF
	// stripped; one root, or descriptors kept, are not.
	class := file("\xca\xfe\xba\xbe\x00\x00\x00\x41")
	pom := file("version=1\n")
	for _, tt := range []struct {
		name  string
		files fstest.MapFS
		want  string
	}{
		{"two roots, no descriptors", fstest.MapFS{"com/example/H.class": class, "org/apache/logging/log4j/core/Logger.class": class}, "shaded-jar:./:high com.example@ org.apache@"},
		{"own code only", fstest.MapFS{"com/example/H.class": class, "com/example/model/M.class": class}, ""},
		{"two roots, descriptors kept", fstest.MapFS{
			"com/example/H.class": class, "org/apache/logging/log4j/core/Logger.class": class,
			"META-INF/maven/com.example/app/pom.properties":                     pom,
			"META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties": pom,
		}, ""},
	} {
		if got := summary(detect(t, tt.files, &archive.Manifest{})); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
	// Real library shapes in lib/ (OpenTelemetry Java agent layer 0.23.0):
	// kotlin-stdlib is one project, not one per kotlin.* package; jackson-core
	// vendors FastDoubleParser under its own internal/shaded package.
	for _, tt := range []struct {
		name string
		m    *archive.Manifest
		want string
	}{
		{"kotlin-stdlib", nested("kotlin/collections/A.class", "kotlin/io/B.class", "kotlin/text/C.class", "kotlin/coroutines/D.class"), ""},
		{"jackson-core", nested(
			"META-INF/maven/com.fasterxml.jackson.core/jackson-core/pom.properties",
			"com/fasterxml/jackson/core/JsonParser.class",
			"com/fasterxml/jackson/core/internal/shaded/fdp/v2_23_0/FastDoubleParser.class"), "shaded-jar:lib/x.jar:possible com.fasterxml@"},
		{"merged and relocated", nested(
			"org/example/app/H.class", "org/example/app/shaded/guava/I.class", "com/other/x/J.class"), "shaded-jar:lib/x.jar:high com.other@ org.example@"},
	} {
		if got := summary(detect(t, fstest.MapFS{}, tt.m)); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
	// A function jar that relocates its dependencies under its own package
	// (the corpus shade-relocate profile) stays high.
	if got := summary(detect(t, fstest.MapFS{"org/example/lsca/H.class": class, "org/example/lsca/shaded/guava/I.class": class}, &archive.Manifest{})); got != "shaded-jar:./:high org.example@" {
		t.Errorf("relocating function jar: %s", got)
	}

	// The same two roots inside lib/x.jar are left to the cataloger.
	if got := detect(t, fstest.MapFS{}, nested("com/example/H.class", "org/apache/logging/log4j/core/Logger.class")); len(got) != 0 {
		t.Errorf("two-root library jar flagged: %s", summary(got))
	}
}

func TestBinaries(t *testing.T) {
	tests := []struct {
		name  string
		files fstest.MapFS
		want  string
	}{
		{"go with build info", fstest.MapFS{"bootstrap": file("\x7fELF....\xff Go buildinf:....")}, ""},
		{"rust with panic paths", fstest.MapFS{"bootstrap": file("\x7fELF....registry/src/index.crates.io-6f17d22bba15001f/serde_json-1.0.108/src/de.rs")},
			"opaque-binary:bootstrap:high serde_json@1.0.108"},
		{"pyinstaller", fstest.MapFS{"bootstrap": file("\x7fELF....MEI\x0c\x0b\x0a\x0b\x0e")}, "opaque-binary:bootstrap:high"},
		{"java class is not mach-o", fstest.MapFS{"A.class": file("\xca\xfe\xba\xbe\x00\x00\x00\x41")}, ""},
		{"native library in a layer", fstest.MapFS{"lib/libpq.so.5": file("\x7fELF")}, "opaque-binary:lib/libpq.so.5:high"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := summary(detect(t, tt.files, nil)); got != tt.want {
				t.Errorf("\ngot  %s\nwant %s", got, tt.want)
			}
		})
	}
}

// TestIdentifiedFilesAreNotBlindSpots checks that a native library a
// cataloger identified, for example from its ELF package note, is not
// reported, while an unidentified one next to it still is.
func TestIdentifiedFilesAreNotBlindSpots(t *testing.T) {
	files := fstest.MapFS{"lib/libxslt.so.1": file("\x7fELF"), "lib/libatomic.so.1": file("\x7fELF")}
	got, err := Detect(context.Background(), Input{FS: files, Identified: []string{"lib/libxslt.so.1"}})
	if err != nil {
		t.Fatal(err)
	}
	if s := summary(got); s != "opaque-binary:lib/libatomic.so.1:high" {
		t.Errorf("got %s", s)
	}
}

// TestIdentifiedGemsOwnTheirFiles reproduces the OpenTelemetry Ruby layer:
// the gem cataloger records only a gem's specification, so the native
// extension of an identified gem must be owned through it, in both the gem's
// own directory and the extensions tree. A gem with no identified
// specification, or one installed under another prefix, still has its
// libraries reported.
func TestIdentifiedGemsOwnTheirFiles(t *testing.T) {
	const gems = "ruby/gems/3.3.0/"
	elf := file("\x7fELF")
	files := fstest.MapFS{
		gems + "specifications/google-protobuf-4.36.2-x86_64-linux-gnu.gemspec":            file(""),
		gems + "gems/google-protobuf-4.36.2-x86_64-linux-gnu/lib/google/3.3/protobuf_c.so": elf,
		gems + "specifications/bigdecimal-4.1.3.gemspec":                                   file(""),
		gems + "gems/bigdecimal-4.1.3/lib/bigdecimal.so":                                   elf,
		gems + "extensions/x86_64-linux/3.3.0/bigdecimal-4.1.3/bigdecimal.so":              elf,
		gems + "gems/unlisted-1.0.0/lib/unlisted.so":                                       elf,
		gems + "extensions/x86_64-linux/3.3.0/unlisted-1.0.0/unlisted.so":                  elf,
		"other/gems/bigdecimal-4.1.3/lib/bigdecimal.so":                                    elf,
		"gems/bigdecimal-4.1.3/lib/bigdecimal.so":                                          elf,
		"specifications/root-1.0.gemspec":                                                  file(""),
		"gems/root-1.0/root.so":                                                            elf,
	}
	got, err := Detect(context.Background(), Input{FS: files, Identified: []string{
		gems + "specifications/google-protobuf-4.36.2-x86_64-linux-gnu.gemspec",
		gems + "specifications/bigdecimal-4.1.3.gemspec",
		"specifications/root-1.0.gemspec",
	}})
	if err != nil {
		t.Fatal(err)
	}
	want := "opaque-binary:gems/bigdecimal-4.1.3/lib/bigdecimal.so:high" +
		" | opaque-binary:other/gems/bigdecimal-4.1.3/lib/bigdecimal.so:high" +
		" | opaque-binary:" + gems + "extensions/x86_64-linux/3.3.0/unlisted-1.0.0/unlisted.so:high" +
		" | opaque-binary:" + gems + "gems/unlisted-1.0.0/lib/unlisted.so:high"
	if s := summary(got); s != want {
		t.Errorf("\ngot  %s\nwant %s", s, want)
	}
}

func TestExtractionFindings(t *testing.T) {
	m := &archive.Manifest{
		Skipped: []archive.Skipped{
			{Path: "python/link", Kind: archive.SkipSymlink},
			{Path: "tz.tar.gz!/a", Kind: archive.SkipHardlink},
			{Path: "tz.tar.gz!/b", Kind: archive.SkipHardlink},
			{Path: "mod.py", Kind: archive.SkipNameCollision},
		},
		Nested: []archive.Nested{{Path: "lib/bad.jar", Format: "zip", Problem: "not a readable ZIP archive"}},
	}
	got := summary(detect(t, fstest.MapFS{}, m))
	want := "unreadable-archive:lib/bad.jar:high | name-collision:mod.py:high | skipped-link:python/link:high | skipped-link:tz.tar.gz:possible"
	if got != want {
		t.Errorf("\ngot  %s\nwant %s", got, want)
	}
}

func TestPyPINamesLoad(t *testing.T) {
	if len(pypiNames) < 100 || pypiNames["yaml"] != "PyYAML" || pypiNames["dateutil"] != "python-dateutil" {
		t.Errorf("name list looks wrong: %d entries", len(pypiNames))
	}
}

func TestPackageRoot(t *testing.T) {
	for in, want := range map[string]string{
		"com/fasterxml/jackson/core/A.class":  "com.fasterxml",
		"javax/servlet/http/B.class":          "javax.servlet",
		"kotlin/collections/C.class":          "kotlin",
		"software/amazon/awssdk/core/D.class": "software",
		"okhttp3/internal/E.class":            "okhttp3",
		"Top.class":                           "",
		"one/Two.class":                       "",
	} {
		if got := packageRoot(in); got != want {
			t.Errorf("packageRoot(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPackedArchives(t *testing.T) {
	files := fstest.MapFS{
		"python/PyYAML-5.3.tar.gz":    file("\x1f\x8b"),
		"vendor/lodash-4.17.4.tgz":    file("\x1f\x8b"),
		"vendor/notes.txt":            file("x"),
		"lib/app.jar":                 file("PK"),
		"node_modules/x/package.json": file("{}"),
	}
	out, err := Detect(context.Background(), Input{FS: files, Identified: []string{"vendor/lodash-4.17.4.tgz"}})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range out {
		if f.Kind == PackedArchive {
			got = append(got, fmt.Sprintf("%s:%s:%s", f.Path, f.SubKind, f.Confidence))
		}
	}
	if want := "python/PyYAML-5.3.tar.gz:tar.gz:possible"; len(got) != 1 || got[0] != want {
		t.Errorf("got %v, want only %s (an identified tarball is not a blind spot)", got, want)
	}
}
