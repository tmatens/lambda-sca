package blindspot

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"path"
	"regexp"
	"sort"
	"strings"
)

const maxJSBytes = 256 << 20

var (
	reNodeModulesPath = regexp.MustCompile(`node_modules/((?:@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*)/`)
	rePnpmPath        = regexp.MustCompile(`\.pnpm/((?:@[a-z0-9][\w.-]*\+)?[a-z0-9][\w.-]*)@(\d+\.\d+\.\d+[\w.+-]*?)(?:_[^/]*)?/node_modules/`)
	reInlinedPkg      = regexp.MustCompile(`"?name"?\s*:\s*"((?:@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*)"\s*,\s*"?version"?\s*:\s*"(\d+\.\d+\.\d+[\w.+-]*)"`)
	reBanner          = regexp.MustCompile(`(?m)/\*[!*]\s*\n?\s*\*?\s*([A-Za-z][\w.-]+)\s+v?(\d+\.\d+\.\d+[\w.+-]*)\b`)
	reLegalHeader     = regexp.MustCompile(`(?m)^((?:@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*)/[^\s:]+:\s*$`)
	reSourceMapURL    = regexp.MustCompile(`//[#@] sourceMappingURL=(\S+)`)
	reWebpackModules  = regexp.MustCompile(`[{,]\d{1,6}\(\w{1,2}(?:,\w{1,2}){0,2}\)\{`)
	// Rollup renames clashing top-level names to name$1, name$2.
	reRollupRenamed = regexp.MustCompile(`\b[A-Za-z_]\w*\$\d+\b`)
)

// Bundler runtime markers that survive minification (spike A).
var bundleMarkers = []struct{ name, text string }{
	{"esbuild-cjs-wrapper", "exports:{}}).exports"},
	{"esbuild-cjs-wrapper", "__commonJS("},
	{"webpack-require", "__webpack_require__"},
	{"webpack-bootstrap", "webpackBootstrap"},
	{"webpack-modules", "__webpack_modules__"},
	{"ncc-require", "__nccwpck_require__"},
	{"webpack-chunk", "webpackChunk"},
	{"webpack-license-banner", "For license information please see"},
	{"rollup-commonjs-global", `typeof globalThis?globalThis:`},
	{"rollup-commonjs-global", `typeof globalThis !== 'undefined' ? globalThis :`},
	{"parcel-require", "parcelRequire"},
	{"esbuild-legal-block", "/*! Bundled license information:"},
}

const bundleRemediation = "Bundled code hides which packages it contains. Ship the source map, scan the lockfile the bundle was built from, or mark the packages external so they are deployed in node_modules."

func isJS(p string) bool {
	switch path.Ext(p) {
	case ".js", ".mjs", ".cjs":
		return true
	}
	return false
}

func detectJS(idx *fileIndex) ([]Finding, error) {
	var out []Finding
	for p := range idx.files {
		if !isJS(p) || idx.owned[p] || strings.Contains("/"+p, "/node_modules/") {
			continue
		}
		body, err := idx.read(p, maxJSBytes)
		if err != nil {
			return nil, err
		}
		if f, ok := analyseJS(idx, p, body); ok {
			out = append(out, f)
		}
	}
	return out, nil
}

// analyseJS decides whether a file is bundled output and recovers what it
// can about the packages inside.
func analyseJS(idx *fileIndex, p string, body []byte) (Finding, bool) {
	f := Finding{Kind: BundledJS, Path: p, Remediation: bundleRemediation}
	text := string(body)
	for _, m := range bundleMarkers {
		if strings.Contains(text, m.text) {
			f.Signals = appendUnique(f.Signals, m.name)
		}
	}
	if len(reWebpackModules.FindAllStringIndex(text, 20)) >= 20 {
		f.Signals = appendUnique(f.Signals, "webpack-module-map")
	}
	if reNodeModulesPath.MatchString(text) {
		f.Signals = appendUnique(f.Signals, "node_modules-paths")
	}
	if len(reRollupRenamed.FindAllStringIndex(text, 10)) >= 10 {
		f.Signals = appendUnique(f.Signals, "rollup-renamed-identifiers")
	}
	// A minified file outside node_modules was produced by a build tool, so
	// what it contains cannot be read off the file system. Minified code
	// keeps most of its bytes in long lines; one long line in hand-written
	// code does not count.
	if len(body) >= 20<<10 && longLineShare(body, 1000) >= 0.5 {
		f.Signals = appendUnique(f.Signals, "minified")
	}
	large := len(body) >= 150<<10 && strings.Count(text, "function")+strings.Count(text, "=>") >= 300

	rec := newRecovery("npm")
	recoverPaths := func(t, via string) {
		for _, m := range rePnpmPath.FindAllStringSubmatch(t, -1) {
			rec.add(strings.Replace(m[1], "+", "/", 1), m[2], via+"pnpm-path")
		}
		for _, m := range reNodeModulesPath.FindAllStringSubmatch(t, -1) {
			if m[1] != ".pnpm" {
				rec.add(m[1], "", via+"path")
			}
		}
	}
	recoverPaths(text, "")
	for _, m := range reInlinedPkg.FindAllStringSubmatch(text, -1) {
		rec.add(m[1], m[2], "inlined-package-json")
	}
	for _, m := range reBanner.FindAllStringSubmatch(text, -1) {
		rec.add(strings.ToLower(m[1]), m[2], "banner")
	}
	if i := strings.Index(text, "/*! Bundled license information:"); i >= 0 {
		for _, m := range reLegalHeader.FindAllStringSubmatch(text[i:], -1) {
			rec.add(m[1], "", "legal-comments")
		}
	}
	if lic, err := idx.read(p+".LICENSE.txt", 16<<20); err == nil && len(lic) > 0 {
		f.Signals = appendUnique(f.Signals, "webpack-license-file")
		for _, m := range reBanner.FindAllStringSubmatch(string(lic), -1) {
			rec.add(strings.ToLower(m[1]), m[2], "license-file-banner")
		}
	}
	if sources := sourceMapSources(idx, p, text); len(sources) > 0 {
		f.Signals = appendUnique(f.Signals, "source-map")
		recoverPaths(strings.Join(sources, "\n")+"\n", "source-map-")
	}
	f.Recovered = rec.result()

	switch {
	case len(f.Signals) > 0:
		f.Confidence = High
		return f, true
	case large:
		// The only signal that flags hand-written code too (spike A): a
		// large file that is mostly code.
		f.Confidence = Possible
		f.Signals = []string{"large-code-file"}
		return f, true
	}
	return f, false
}

func sourceMapSources(idx *fileIndex, p, text string) []string {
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
	case m != nil && !strings.Contains(m[1], "://"):
		data, _ = idx.read(path.Join(path.Dir(p), m[1]), maxJSBytes)
	default:
		data, _ = idx.read(p+".map", maxJSBytes)
	}
	if len(data) == 0 {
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

// longLineShare returns the fraction of b's bytes that sit in lines longer
// than n bytes.
func longLineShare(b []byte, n int) float64 {
	if len(b) == 0 {
		return 0
	}
	long := 0
	for rest := b; len(rest) > 0; {
		i := bytes.IndexByte(rest, '\n')
		if i < 0 {
			i = len(rest)
		}
		if i > n {
			long += i
		}
		if i == len(rest) {
			break
		}
		rest = rest[i+1:]
	}
	return float64(long) / float64(len(b))
}

// recovery collects recovered packages. A name recovered with conflicting
// versions keeps no version: banners in particular name the wrong package
// (lodash.isboolean ships a "lodash 3.0.3" banner), and a wrong version is
// worse than none.
type recovery struct {
	ecosystem string
	versions  map[string]map[string]bool
	method    map[string]string
}

func newRecovery(ecosystem string) *recovery {
	return &recovery{ecosystem: ecosystem, versions: map[string]map[string]bool{}, method: map[string]string{}}
}

func (r *recovery) add(name, version, method string) {
	if r.versions[name] == nil {
		r.versions[name] = map[string]bool{}
		r.method[name] = method
	}
	if version != "" {
		if len(r.versions[name]) == 0 {
			r.method[name] = method
		}
		r.versions[name][version] = true
	}
}

func (r *recovery) result() []Recovered {
	var out []Recovered
	for name, vs := range r.versions {
		rec := Recovered{Name: name, Ecosystem: r.ecosystem, Method: r.method[name]}
		if len(vs) == 1 {
			for v := range vs {
				rec.Version = v
			}
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func appendUnique(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}
