// Package detect is the spike A part 2 prototype (PLAN.md section 9) of the
// blind-spot detectors: content in a Lambda artifact that a package
// cataloger cannot see into. Throwaway code that exists to be measured; the
// production detectors are written in M6 from what this measures.
package detect

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Kinds of blind spot.
const (
	BundledJS      = "bundled-js"
	StrippedPython = "stripped-python"
	ShadedJar      = "shaded-jar"
	OpaqueBinary   = "opaque-binary"
)

// Recovered is a package recovered from inside a blind spot.
type Recovered struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Method  string `json:"method"`
}

// Finding is one blind spot.
type Finding struct {
	Kind      string      `json:"kind"`
	Path      string      `json:"path"`
	SubKind   string      `json:"subKind,omitempty"`
	Signals   []string    `json:"signals"`
	Recovered []Recovered `json:"recovered,omitempty"`
}

// Files is an artifact's content, keyed by slash-separated path.
type Files map[string][]byte

// Signature recovers a package name and version from file content, in the
// style of retire.js "filecontent" extractors.
type Signature struct {
	Name    string
	Pattern *regexp.Regexp // first capture group is the version
}

// Options tunes detection.
type Options struct {
	Signatures []Signature
}

// Detect returns every blind spot in files.
func Detect(files Files, opt Options) []Finding {
	own := ownership(files)
	var out []Finding
	out = append(out, detectJS(files, own, opt)...)
	out = append(out, detectPython(files, own)...)
	out = append(out, detectJars(files)...)
	out = append(out, detectBinaries(files, own, opt)...)
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// owned is the set of files a cataloger attributes to a package: anything
// under a node_modules package directory with a package.json, and anything a
// Python dist-info RECORD lists.
type owned map[string]bool

func ownership(files Files) owned {
	o := owned{}
	npmRoots := map[string]bool{}
	for p := range files {
		if path.Base(p) != "package.json" {
			continue
		}
		dir := path.Dir(p)
		parent := path.Dir(dir)
		if path.Base(parent) == "node_modules" || (strings.HasPrefix(path.Base(parent), "@") && path.Base(path.Dir(parent)) == "node_modules") {
			npmRoots[dir+"/"] = true
		}
	}
	for p, body := range files {
		if !strings.HasSuffix(p, ".dist-info/RECORD") {
			continue
		}
		site := path.Dir(path.Dir(p))
		for _, line := range strings.Split(string(body), "\n") {
			rel, _, _ := strings.Cut(line, ",")
			if rel != "" {
				o[path.Join(site, rel)] = true
			}
		}
	}
	for p := range files {
		for root := range npmRoots {
			if strings.HasPrefix(p, root) {
				o[p] = true
				break
			}
		}
	}
	return o
}

// --- JavaScript bundles ---

var (
	reNodeModulesPath = regexp.MustCompile(`node_modules/((?:@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*)/`)
	rePnpmPath        = regexp.MustCompile(`\.pnpm/((?:@[a-z0-9][\w.-]*\+)?[a-z0-9][\w.-]*)@(\d+\.\d+\.\d+[\w.+-]*?)(?:_[^/]*)?/node_modules/`)
	reInlinedPkg      = regexp.MustCompile(`"?name"?\s*:\s*"((?:@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*)"\s*,\s*"?version"?\s*:\s*"(\d+\.\d+\.\d+[\w.+-]*)"`)
	reBanner          = regexp.MustCompile(`(?m)/\*[!*]\s*\n?\s*\*?\s*([A-Za-z][\w.-]+)\s+v?(\d+\.\d+\.\d+[\w.+-]*)\b`)
	reLegalHeader     = regexp.MustCompile(`(?m)^((?:@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*)/[^\s:]+:\s*$`)
	reSourceMapURL    = regexp.MustCompile(`//[#@] sourceMappingURL=(\S+)`)
	reWebpackModules  = regexp.MustCompile(`[{,]\d{1,6}\(\w{1,2}(?:,\w{1,2}){0,2}\)\{`)
	reLongVersion     = regexp.MustCompile(`"\d+\.\d+\.\d+"`)
)

// Bundler runtime markers that survive minification.
var bundleMarkers = []struct{ name, text string }{
	{"esbuild-cjs-wrapper", "exports:{}}).exports"},
	{"esbuild-cjs-wrapper", "__commonJS("},
	{"webpack-require", "__webpack_require__"},
	{"webpack-chunk", "webpackChunk"},
	{"webpack-license-banner", "For license information please see"},
	{"rollup-commonjs-global", `typeof globalThis?globalThis:`},
	{"rollup-commonjs-global", `typeof globalThis !== 'undefined' ? globalThis :`},
	{"parcel-require", "parcelRequire"},
	{"esbuild-legal-block", "/*! Bundled license information:"},
}

func isJS(p string) bool {
	switch path.Ext(p) {
	case ".js", ".mjs", ".cjs":
		return true
	}
	return false
}

func detectJS(files Files, own owned, opt Options) []Finding {
	var out []Finding
	for p, body := range files {
		if !isJS(p) || own[p] || strings.Contains(p, "node_modules/") {
			continue
		}
		f, ok := analyseJS(files, p, body, opt)
		if ok {
			out = append(out, f)
		}
	}
	return out
}

func analyseJS(files Files, p string, body []byte, opt Options) (Finding, bool) {
	f := Finding{Kind: BundledJS, Path: p}
	text := string(body)
	for _, m := range bundleMarkers {
		if strings.Contains(text, m.text) {
			f.Signals = appendUnique(f.Signals, m.name)
		}
	}
	if len(reWebpackModules.FindAllStringIndex(text, 20)) >= 20 {
		f.Signals = appendUnique(f.Signals, "webpack-module-map")
	}
	paths := reNodeModulesPath.FindAllStringSubmatch(text, -1)
	if len(paths) > 0 {
		f.Signals = appendUnique(f.Signals, "node_modules-paths")
	}
	// A minified file outside node_modules was produced by a build tool, so
	// what it contains cannot be read off the file system.
	minified := len(body) >= 20<<10 && longestLine(body) >= 5000
	if minified {
		f.Signals = appendUnique(f.Signals, "minified")
	}
	// A very large file that is mostly code, not data, is rarely written by
	// hand as one file.
	if len(body) >= 150<<10 && strings.Count(text, "function")+strings.Count(text, "=>") >= 300 {
		f.Signals = appendUnique(f.Signals, "large-code-file")
	}
	if len(reLongVersion.FindAllStringIndex(text, 5)) >= 5 && len(body) >= 100<<10 {
		f.Signals = appendUnique(f.Signals, "many-version-literals")
	}

	rec := map[string]Recovered{}
	add := func(name, version, method string) {
		key := name + "@" + version
		if _, ok := rec[key]; ok {
			return
		}
		// A name without a version is dropped once a versioned one exists.
		if version != "" {
			delete(rec, name+"@")
		} else {
			for k := range rec {
				if strings.HasPrefix(k, name+"@") {
					return
				}
			}
		}
		rec[key] = Recovered{Name: name, Version: version, Method: method}
	}
	recoverFromText := func(t, via string) {
		for _, m := range rePnpmPath.FindAllStringSubmatch(t, -1) {
			add(strings.Replace(m[1], "+", "/", 1), m[2], via+"pnpm-path")
		}
		for _, m := range reNodeModulesPath.FindAllStringSubmatch(t, -1) {
			if m[1] != ".pnpm" {
				add(m[1], "", via+"path")
			}
		}
	}
	recoverFromText(text, "")
	for _, m := range reInlinedPkg.FindAllStringSubmatch(text, -1) {
		add(m[1], m[2], "inlined-package-json")
	}
	for _, m := range reBanner.FindAllStringSubmatch(text, -1) {
		add(strings.ToLower(m[1]), m[2], "banner")
	}
	if i := strings.Index(text, "/*! Bundled license information:"); i >= 0 {
		for _, m := range reLegalHeader.FindAllStringSubmatch(text[i:], -1) {
			add(m[1], "", "legal-comments")
		}
	}
	if lic, ok := files[p+".LICENSE.txt"]; ok {
		f.Signals = appendUnique(f.Signals, "webpack-license-file")
		for _, m := range reBanner.FindAllStringSubmatch(string(lic), -1) {
			add(strings.ToLower(m[1]), m[2], "license-file-banner")
		}
		for _, line := range strings.Split(string(lic), "\n") {
			line = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(line), "/*!"))
			if name, ok := strings.CutPrefix(line, "* "); ok {
				line = name
			}
			if w := strings.Fields(line); len(w) == 1 && regexp.MustCompile(`^[a-z0-9][\w.-]*$`).MatchString(w[0]) {
				add(w[0], "", "license-file")
			}
		}
	}
	if sources := sourceMapSources(files, p, text); len(sources) > 0 {
		f.Signals = appendUnique(f.Signals, "source-map")
		recoverFromText(strings.Join(sources, "\n")+"\n", "source-map-")
	}
	for _, s := range opt.Signatures {
		if m := s.Pattern.FindStringSubmatch(text); m != nil {
			add(s.Name, m[1], "signature")
		}
	}
	for _, r := range rec {
		f.Recovered = append(f.Recovered, r)
	}
	sort.Slice(f.Recovered, func(i, j int) bool {
		return f.Recovered[i].Name+f.Recovered[i].Version < f.Recovered[j].Name+f.Recovered[j].Version
	})

	// Any signal except a bare count of version literals is enough.
	for _, s := range f.Signals {
		if s != "many-version-literals" {
			return f, true
		}
	}
	return f, false
}

func sourceMapSources(files Files, p, text string) []string {
	m := reSourceMapURL.FindStringSubmatch(text)
	var data []byte
	switch {
	case m != nil && strings.HasPrefix(m[1], "data:"):
		_, b64, ok := strings.Cut(m[1], "base64,")
		if !ok {
			return nil
		}
		d, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil
		}
		data = d
	case m != nil:
		data = files[path.Join(path.Dir(p), m[1])]
	default:
		data = files[p+".map"]
	}
	if data == nil {
		return nil
	}
	var sm struct {
		Sources []string `json:"sources"`
	}
	if json.Unmarshal(data, &sm) != nil {
		return nil
	}
	return sm.Sources
}

func longestLine(b []byte) int {
	best := 0
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			i = len(b)
		}
		best = max(best, i)
		if i == len(b) {
			break
		}
		b = b[i+1:]
	}
	return best
}

// --- Python without metadata ---

var (
	reExtABI   = regexp.MustCompile(`\.(cpython-\d+[\w-]*|abi3)\.so$`)
	rePyVer    = regexp.MustCompile(`(?m)^\s*(?:__version__|VERSION|version)\s*[:=]\s*(?:str\s*=\s*)?['"](\d+\.\d+(?:\.\d+)?[\w.+-]*)['"]`)
	pyVerFiles = []string{"__init__.py", "__version__.py", "_version.py", "version.py", "__about__.py", "package_data.py"}
)

// pythonRoots returns directories Python would import from: the function
// root, the two documented layer paths, and vendoring directories.
func pythonRoots(files Files) []string {
	roots := map[string]bool{"": true}
	for p := range files {
		parts := strings.Split(p, "/")
		if parts[0] == "python" {
			roots["python"] = true
			if len(parts) > 4 && parts[1] == "lib" && strings.HasPrefix(parts[2], "python3") && parts[3] == "site-packages" {
				roots[strings.Join(parts[:4], "/")] = true
			}
		}
		for i, part := range parts[:len(parts)-1] {
			switch part {
			case "vendor", "vendored", "_vendor", "libs", "lib", "site-packages":
				roots[strings.Join(parts[:i+1], "/")] = true
			}
		}
	}
	out := make([]string, 0, len(roots))
	for r := range roots {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

func detectPython(files Files, own owned) []Finding {
	var out []Finding
	seen := map[string]bool{}
	for _, root := range pythonRoots(files) {
		prefix := root
		if prefix != "" {
			prefix += "/"
		}
		// Top-level importable packages under this root: directories holding
		// .py files or extension modules, directly.
		pkgs := map[string][]string{}
		for p := range files {
			rest, ok := strings.CutPrefix(p, prefix)
			if !ok || !strings.Contains(rest, "/") {
				continue
			}
			top, _, _ := strings.Cut(rest, "/")
			if strings.Contains(top, ".") || top == "bin" || top == "node_modules" {
				continue // dist-info, *.libs, data dirs
			}
			if strings.HasSuffix(p, ".py") || reExtABI.MatchString(p) {
				pkgs[top] = append(pkgs[top], p)
			}
		}
		for top, members := range pkgs {
			dir := prefix + top
			if seen[dir] {
				continue
			}
			ownedCount := 0
			for _, m := range members {
				if own[m] {
					ownedCount++
				}
			}
			if ownedCount > 0 {
				continue
			}
			f, third := classifyPython(files, dir, members)
			if !third {
				continue
			}
			seen[dir] = true
			out = append(out, f)
		}
	}
	return out
}

// classifyPython decides whether an unowned package looks third-party. Only
// structural signals are used; a name list would need maintaining. First-
// party code rarely ships compiled extensions, type markers or vendored
// shared libraries.
func classifyPython(files Files, dir string, members []string) (Finding, bool) {
	f := Finding{Kind: StrippedPython, Path: dir + "/"}
	for _, m := range members {
		if reExtABI.MatchString(m) {
			f.Signals = appendUnique(f.Signals, "extension-module")
		}
	}
	if _, ok := files[dir+"/py.typed"]; ok {
		f.Signals = appendUnique(f.Signals, "py.typed")
	}
	for p := range files {
		if strings.HasPrefix(p, dir+"/") && (path.Base(p) == "cacert.pem" || strings.HasSuffix(p, ".pyi")) {
			f.Signals = appendUnique(f.Signals, "package-data")
		}
	}
	if _, ok := files[dir+"/__version__.py"]; ok {
		f.Signals = appendUnique(f.Signals, "__version__.py")
	}
	if len(members) >= 15 {
		f.Signals = appendUnique(f.Signals, "large-package")
	}
	name := path.Base(dir)
	version := ""
	for _, vf := range pyVerFiles {
		if m := rePyVer.FindSubmatch(files[dir+"/"+vf]); m != nil {
			version = string(m[1])
			break
		}
	}
	f.Recovered = []Recovered{{Name: name, Version: version, Method: "import-name"}}
	return f, len(f.Signals) > 0
}

// --- Java jars ---

// Package segments shading tools and conventions use for relocated code.
// "thirdparty" is not one: Guava ships its own com.google.thirdparty.
var reRelocated = regexp.MustCompile(`/(shaded|repackaged|relocated)/`)

func detectJars(files Files) []Finding {
	var out []Finding
	for p, body := range files {
		if path.Ext(p) != ".jar" {
			continue
		}
		entries, err := zipEntries(body)
		if err != nil {
			continue
		}
		if f, ok := analyseJar(p, entries); ok {
			out = append(out, f)
		}
	}
	// Loose classes at the function root are first-party by construction.
	return out
}

func analyseJar(p string, entries map[string][]byte) (Finding, bool) {
	f := Finding{Kind: ShadedJar, Path: p}
	descriptors := 0
	for e := range entries {
		if strings.HasPrefix(e, "META-INF/maven/") && strings.HasSuffix(e, "/pom.properties") {
			descriptors++
		}
	}
	roots := map[string]int{}
	for e := range entries {
		if !strings.HasSuffix(e, ".class") || strings.HasPrefix(e, "META-INF/") || path.Base(e) == "module-info.class" {
			continue
		}
		if reRelocated.MatchString("/" + e) {
			f.Signals = appendUnique(f.Signals, "relocated-packages")
		}
		parts := strings.Split(e, "/")
		if len(parts) >= 3 {
			roots[parts[0]+"."+parts[1]]++
		}
	}
	var names []string
	for r := range roots {
		names = append(names, r)
	}
	sort.Strings(names)
	// A library jar has one or two top-level package roots. Several roots
	// with fewer Maven descriptors than roots means classes were merged in
	// without the metadata a cataloger needs.
	if len(names) >= 3 && descriptors < len(names) {
		f.Signals = appendUnique(f.Signals, "merged-without-descriptors")
	}
	if len(f.Signals) > 0 {
		for _, n := range names {
			f.Recovered = append(f.Recovered, Recovered{Name: n, Method: "package-prefix"})
		}
	}
	return f, len(f.Signals) > 0
}

// --- opaque binaries ---

var (
	goBuildInfo    = []byte("\xff Go buildinf:")
	cargoAuditable = []byte(".dep-v0")
	pyinstaller    = []byte("MEI\x0c\x0b\x0a\x0b\x0e")
	nodeSEA        = []byte("NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:1")
	reCargoPath    = regexp.MustCompile(`registry/src/[^/]+/([a-z0-9_-]+)-(\d+\.\d+\.\d+[\w.+-]*?)/src/`)
)

func detectBinaries(files Files, own owned, opt Options) []Finding {
	var out []Finding
	for p, body := range files {
		if own[p] || !isNative(body) {
			continue
		}
		f := Finding{Kind: OpaqueBinary, Path: p}
		switch {
		case bytes.Contains(body, goBuildInfo):
			continue // Syft reads Go build info
		case bytes.Contains(body, cargoAuditable):
			continue // Syft reads cargo-auditable data
		case bytes.Contains(body, nodeSEA):
			f.SubKind = "node-sea"
			if js, ok := analyseJS(files, p, body, opt); ok {
				f.Recovered = js.Recovered
			}
		case bytes.Contains(body, pyinstaller):
			f.SubKind = "pyinstaller"
		case strings.Contains(p, ".so"):
			f.SubKind = "shared-library"
			if insideUnownedPython(p, files, own) {
				continue // reported with its stripped package
			}
		default:
			f.SubKind = "executable"
			// Rust keeps source paths for panic messages even when
			// stripped; they name the crate and version.
			seen := map[string]bool{}
			for _, m := range reCargoPath.FindAllSubmatch(body, -1) {
				key := string(m[1]) + "@" + string(m[2])
				if !seen[key] {
					seen[key] = true
					f.Recovered = append(f.Recovered, Recovered{Name: string(m[1]), Version: string(m[2]), Method: "cargo-registry-path"})
				}
			}
		}
		f.Signals = []string{"native-code"}
		out = append(out, f)
	}
	return out
}

func insideUnownedPython(p string, files Files, own owned) bool {
	_ = files
	_ = own
	return reExtABI.MatchString(p)
}

func isNative(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	switch {
	case bytes.HasPrefix(b, []byte("\x7fELF")):
		return true
	case bytes.HasPrefix(b, []byte{0xcf, 0xfa, 0xed, 0xfe}):
		return true
	case bytes.HasPrefix(b, []byte{0xca, 0xfe, 0xba, 0xbe}) && len(b) >= 8:
		// Mach-O fat binaries and Java class files share this magic. A fat
		// binary follows it with a small architecture count; a class file
		// with its version, whose major number is at least 45.
		return binary.BigEndian.Uint32(b[4:8]) < 45
	}
	return false
}

func appendUnique(s []string, v string) []string {
	if contains(s, v) {
		return s
	}
	return append(s, v)
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
