// Package resolve applies the runtime model to per-origin inventories: for
// every package that appears in the function and its layers, it decides
// which copy the runtime would load. It never guesses. When the model does
// not decide an order, every copy is labelled ambiguous and the candidates
// are listed (ADR-0008).
package resolve

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/tmatens/lambda-sca/internal/catalog"
	"github.com/tmatens/lambda-sca/internal/runtime"
	"github.com/tmatens/lambda-sca/internal/scan"
)

// Status is a resolution outcome.
type Status string

// Statuses.
const (
	Loaded      Status = "loaded"
	Shadowed    Status = "shadowed"
	Ambiguous   Status = "ambiguous"
	NotModelled Status = "not-modelled"
)

// Copy is one occurrence of a package in one origin.
type Copy struct {
	Origin  scan.Origin     `json:"origin"`
	Package catalog.Package `json:"package"`
	// Root is the runtime search root the copy sits under, or "" when it is
	// under none.
	Root string `json:"root,omitempty"`
	// Nested names the top-level package a nested node_modules copy belongs
	// to; such a copy is loaded only through that package.
	Nested string `json:"nested,omitempty"`
}

// Resolution is the outcome for one copy.
type Resolution struct {
	Copy   Copy   `json:"copy"`
	Status Status `json:"status"`
	// By is the copy that shadows this one.
	By *Copy `json:"shadowedBy,omitempty"`
	// Candidates lists the other copies of an ambiguous package.
	Candidates []Copy `json:"candidates,omitempty"`
	// MergeCollision is set on a layer copy when another layer installs the
	// package into the same /opt directory, so the merged tree may mix
	// files from both.
	MergeCollision bool `json:"mergeCollision,omitempty"`
	// Reason explains an ambiguous or not-modelled status; Cite names the
	// rule behind a loaded or shadowed status.
	Reason string `json:"reason,omitempty"`
	Cite   string `json:"cite,omitempty"`
}

// Resolve labels every package copy in inv.
func Resolve(rt runtime.Runtime, inv *scan.Inventory) []Resolution {
	var copies []Copy
	for _, o := range inv.Origins {
		for _, p := range o.Packages {
			c := Copy{Origin: o.Origin, Package: p}
			c.Root, c.Nested = place(rt, o.Origin, p)
			copies = append(copies, c)
		}
	}
	if !rt.Modelled() {
		out := make([]Resolution, len(copies))
		for i, c := range copies {
			out[i] = Resolution{Copy: c, Status: NotModelled, Reason: fmt.Sprintf("layer resolution is not modelled for %s runtimes", rt.Family)}
		}
		return out
	}

	res := make([]Resolution, len(copies))
	// An extension runs as its own process, so what is linked into it is
	// loaded whatever the function or other layers hold, and shadows
	// nothing.
	extension := map[int]bool{}
	for i, c := range copies {
		if r, ok := rootByID(rt, c.Root); ok && r.Kind == extensionKind {
			extension[i] = true
			res[i] = Resolution{Copy: c, Status: Loaded, Reason: "runs as an external extension in its own process", Cite: r.Cite}
		}
	}

	groups := map[string][]int{}
	var keys []string
	for i, c := range copies {
		if c.Nested != "" || extension[i] {
			continue // resolved with its parent below, or above
		}
		k := identity(c.Package)
		if _, ok := groups[k]; !ok {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], i)
	}
	sort.Strings(keys)

	// layerNames are the top-level packages the layers hold. Layers merge
	// into one /opt, and Node looks in node_modules of every ancestor of the
	// requiring file, so any layer package can reach any other's directory.
	// What is linked into an extension binary requires nothing from there.
	layerNames := map[string]bool{}
	for i, c := range copies {
		if c.Nested == "" && c.Origin.Kind == scan.LayerOrigin && !extension[i] {
			layerNames[identity(c.Package)] = true
		}
	}

	for _, k := range keys {
		// Another package in the layers may require this one.
		crowded := len(layerNames) > 1 || len(layerNames) == 1 && !layerNames[k]
		resolveGroup(rt, copies, groups[k], res, crowded)
	}
	// A nested copy follows its parent: loaded through it if the parent is
	// loaded, otherwise the parent's status.
	parent := map[string]Resolution{}
	for i, c := range copies {
		if c.Nested == "" {
			parent[originKey(c.Origin)+"|"+topDir(c)] = res[i]
		}
	}
	for i, c := range copies {
		if c.Nested == "" {
			continue
		}
		p, ok := parent[originKey(c.Origin)+"|"+c.Nested]
		switch {
		case !ok:
			res[i] = Resolution{Copy: c, Status: Ambiguous, Reason: "nested under a package that was not cataloged"}
		case p.Status == Loaded:
			res[i] = Resolution{Copy: c, Status: Loaded, Reason: "nested dependency of " + c.Nested, Cite: p.Cite}
		default:
			res[i] = Resolution{Copy: c, Status: p.Status, By: p.By, Reason: "nested dependency of " + c.Nested + ", which is " + string(p.Status), Cite: p.Cite}
		}
	}
	return res
}

func resolveGroup(rt runtime.Runtime, copies []Copy, idx []int, res []Resolution, crowded bool) {
	if len(idx) == 1 {
		c := copies[idx[0]]
		if c.Root == "" {
			res[idx[0]] = Resolution{Copy: c, Status: Ambiguous, Reason: offPathReason(rt, c.Package)}
			return
		}
		res[idx[0]] = Resolution{Copy: c, Status: Loaded, Reason: "only copy"}
		return
	}

	// A copy outside every search root is not shadowed by one inside a
	// root: nothing documented says it is not loaded (vendored packages,
	// for example, are imported through a path the package adds itself).
	// It is ambiguous on its own terms, and the others are decided without
	// it.
	var onPath []int
	for _, i := range idx {
		if copies[i].Root == "" {
			res[i] = Resolution{Copy: copies[i], Status: Ambiguous, Reason: offPathReason(rt, copies[i].Package)}
			continue
		}
		onPath = append(onPath, i)
	}
	switch len(onPath) {
	case 0:
		return
	case 1:
		res[onPath[0]] = Resolution{Copy: copies[onPath[0]], Status: Loaded, Reason: "only copy on a search path"}
		return
	}
	idx = onPath

	collided := mergeCollisions(copies, idx)
	collision := len(collided) > 0
	// Find a copy that every documented rule places before all others.
	for _, i := range idx {
		ci := copies[i]
		if ci.Root == "" {
			continue
		}
		cite, ok := firstOverAll(rt, copies, i, idx)
		if !ok {
			continue
		}
		res[i] = Resolution{Copy: ci, Status: Loaded, Cite: cite, MergeCollision: collided[i]}
		winner := ci
		for _, j := range idx {
			if j == i {
				continue
			}
			cj := copies[j]
			// Node resolves require() from the requiring file's directory
			// upward, through every ancestor's node_modules, before
			// NODE_PATH. The function's copy wins only for the function's
			// own code; another layer package can load cj, so cj is
			// shadowed only when no other package in the layers exists.
			if rt.Family == runtime.NodeJS && ci.Origin.Kind == scan.FunctionOrigin && cj.Origin.Kind == scan.LayerOrigin && crowded {
				res[j] = Resolution{Copy: cj, Status: Ambiguous, Candidates: []Copy{winner}, MergeCollision: collided[j],
					Reason: "the function's copy wins for the function's own code, but other layer packages resolve require() through /opt first and may load this copy"}
				continue
			}
			res[j] = Resolution{Copy: cj, Status: Shadowed, By: &winner, Cite: cite, MergeCollision: collided[j]}
		}
		return
	}
	reason := "no documented rule decides which copy loads"
	if rt.Family == runtime.Ruby {
		reason = "RubyGems chooses among installed copies by version and platform, from any GEM_PATH directory, unless Bundler or a gem call pins one; no documented rule decides which copy loads"
	}
	if collision {
		reason = "two layers install this package into the same directory; the documentation does not say which layer's files survive"
	}
	for _, i := range idx {
		var others []Copy
		for _, j := range idx {
			if j != i {
				others = append(others, copies[j])
			}
		}
		res[i] = Resolution{Copy: copies[i], Status: Ambiguous, Candidates: others, Reason: reason, MergeCollision: collided[i]}
	}
}

// nativeTypes are package types found in native code rather than through a
// language runtime's module search path.
var nativeTypes = map[string]bool{"rpm": true, "deb": true, "apk": true, "binary": true}

// offPathReason explains why a copy outside every modelled search root is
// ambiguous. Native libraries get their own reason: the dynamic loader finds
// them through LD_LIBRARY_PATH, where the runtime image's own directories
// come before the function's and the layers' lib directories, and the image's
// contents are not modelled, so a copy may or may not be the one loaded.
func offPathReason(rt runtime.Runtime, p catalog.Package) string {
	if nativeTypes[p.Type] {
		return "native code is found through LD_LIBRARY_PATH, which searches the runtime image's own libraries first; lambda-sca does not model the image, so it cannot tell whether this copy is loaded"
	}
	if isTarball(first(p.Locations)) {
		return "inside a tar archive, which no runtime loads from; it is used only if the function unpacks it at run time"
	}
	return "outside every documented search path for " + rt.ID
}

// isTarball reports whether loc, or the outermost archive it is inside, is
// a tar archive: an npm package tarball, a Python sdist or any other.
func isTarball(loc string) bool {
	outer, _, _ := strings.Cut(loc, "!/")
	l := strings.ToLower(outer)
	for _, ext := range []string{".tgz", ".tar", ".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tbz2", ".txz"} {
		if strings.HasSuffix(l, ext) {
			return true
		}
	}
	return false
}

// firstOverAll reports whether copy i is found before every other copy in
// idx by a documented rule, and the citation for it.
func firstOverAll(rt runtime.Runtime, copies []Copy, i int, idx []int) (string, bool) {
	cite := ""
	for _, j := range idx {
		if j == i {
			continue
		}
		a, b := copies[i], copies[j]
		la := runtime.Location{Root: a.Root, Layer: a.Origin.Layer}
		lb := runtime.Location{Root: b.Root, Layer: b.Origin.Layer}
		if la == lb && a.Origin == b.Origin {
			// Same directory: only an ordering within it can decide, for
			// example jars in the function's lib directory.
			w, ok := rt.OrderedWithin(a.Root)
			if !ok || path.Base(first(a.Package.Locations)) >= path.Base(first(b.Package.Locations)) {
				return "", false
			}
			cite = w.Cite
			continue
		}
		o := rt.Order(la, lb)
		if o.Verdict != runtime.AFirst {
			return "", false
		}
		cite = o.Cite
	}
	return cite, true
}

// mergeCollisions returns the layer copies that share a root with a copy in
// another layer: those are the copies whose files the merged /opt tree may
// mix. A function copy, a layer copy alone under its root, and copies that
// one layer holds side by side (a gem built for two platforms) are not.
func mergeCollisions(copies []Copy, idx []int) map[int]bool {
	byRoot := map[string][]int{}
	for _, i := range idx {
		c := copies[i]
		if c.Origin.Kind != scan.LayerOrigin || c.Root == "" {
			continue
		}
		byRoot[c.Root] = append(byRoot[c.Root], i)
	}
	out := map[int]bool{}
	for _, same := range byRoot {
		layers := map[int]bool{}
		for _, i := range same {
			layers[copies[i].Origin.Layer] = true
		}
		if len(layers) > 1 {
			for _, i := range same {
				out[i] = true
			}
		}
	}
	return out
}

// place finds the search root a package's metadata sits under and, for a
// nested node_modules copy, its top-level parent.
func place(rt runtime.Runtime, o scan.Origin, p catalog.Package) (root, nested string) {
	loc := first(p.Locations)
	if loc == "" {
		return "", ""
	}
	// A package inside a nested archive is placed by the archive.
	if outer, _, ok := strings.Cut(loc, "!/"); ok {
		loc = outer
	}
	// No runtime imports from a tar archive: a package in one is on no
	// search path, wherever the archive sits.
	if isTarball(loc) {
		return "", ""
	}
	var best string
	bestLen := -1
	for _, r := range rt.Roots() {
		if string(r.Origin) != string(o.Kind) {
			continue
		}
		if ok, n := under(rt.Family, r, loc); ok {
			if n > bestLen {
				best, bestLen = r.ID, n
			}
			if rt.Family == runtime.NodeJS && r.Kind != extensionKind {
				nested = nestedParent(r.Path, loc)
			}
		}
	}
	if best == "" {
		nested = ""
	}
	return best, nested
}

// extensionKind is the root kind of /opt/extensions.
const extensionKind = "extension"

// rubyGemsKind is the root kind of a RubyGems directory on GEM_PATH.
const rubyGemsKind = "ruby-gems"

func rootByID(rt runtime.Runtime, id string) (runtime.Root, bool) {
	for _, r := range rt.Roots() {
		if r.ID == id {
			return r, true
		}
	}
	return runtime.Root{}, false
}

// under reports whether loc sits directly in root r and how specific the
// match is, so the longest root wins.
func under(fam runtime.Family, r runtime.Root, loc string) (bool, int) {
	dir := path.Dir(loc)
	if r.Kind == extensionKind {
		// Each file in /opt/extensions is an executable Lambda starts.
		return dir == r.Path, len(r.Path)
	}
	switch fam {
	case runtime.Python:
		// METADATA in <root>/<name>-<version>.dist-info/ (or .egg-info).
		pkgDir := path.Dir(dir)
		if r.Path == "" {
			return pkgDir == ".", 0
		}
		return pkgDir == r.Path, len(r.Path)
	case runtime.NodeJS:
		// package.json in <root>/<name>/ or <root>/@scope/<name>/, possibly
		// nested deeper under further node_modules.
		return strings.HasPrefix(loc, r.Path+"/"), len(r.Path)
	case runtime.Ruby:
		// The gemspec RubyGems writes on install, in <root>/specifications/
		// (default gems in specifications/default/).
		if r.Kind == rubyGemsKind {
			return dir == r.Path+"/specifications" || dir == r.Path+"/specifications/default", len(r.Path)
		}
	case runtime.Java:
		switch r.Kind {
		case "java-lib":
			return dir == r.Path && strings.HasSuffix(loc, ".jar"), len(r.Path)
		case "java-classes":
			return !strings.HasSuffix(loc, ".jar") || dir == ".", 0
		}
	}
	return false, 0
}

var reNodeModules = regexp.MustCompile(`/node_modules/`)

// nestedParent returns the top-level package directory a nested copy hangs
// off, or "" for a top-level copy.
func nestedParent(rootPath, loc string) string {
	rest := strings.TrimPrefix(loc, rootPath+"/")
	if !reNodeModules.MatchString("/" + rest) {
		return ""
	}
	parts := strings.Split(rest, "/")
	if strings.HasPrefix(parts[0], "@") && len(parts) > 1 {
		return parts[0] + "/" + parts[1]
	}
	return parts[0]
}

// topDir is the package directory of a top-level node_modules copy.
func topDir(c Copy) string {
	loc := first(c.Package.Locations)
	for _, prefix := range []string{"node_modules/", "nodejs/node_modules/"} {
		if rest, ok := strings.CutPrefix(loc, prefix); ok {
			return nestedTop(rest)
		}
	}
	if strings.HasPrefix(loc, "nodejs/node") {
		parts := strings.SplitN(loc, "/", 4)
		if len(parts) == 4 && parts[2] == "node_modules" {
			return nestedTop(parts[3])
		}
	}
	return ""
}

func nestedTop(rest string) string {
	parts := strings.Split(rest, "/")
	if strings.HasPrefix(parts[0], "@") && len(parts) > 1 {
		return parts[0] + "/" + parts[1]
	}
	return parts[0]
}

var rePyNorm = regexp.MustCompile(`[-_.]+`)

// identity is what makes two copies "the same package".
func identity(p catalog.Package) string {
	if p.PURL != "" {
		if base, _, ok := strings.Cut(p.PURL, "@"); ok {
			return strings.ToLower(base)
		}
		return strings.ToLower(p.PURL)
	}
	name := p.Name
	if p.Type == "python" {
		name = rePyNorm.ReplaceAllString(strings.ToLower(name), "-")
	}
	return p.Type + "/" + name
}

func originKey(o scan.Origin) string { return fmt.Sprintf("%s/%d", o.Kind, o.Layer) }

func first(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}
