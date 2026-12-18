package blindspot

import (
	"context"
	"io"
	"io/fs"
	"path"
	"regexp"
	"strings"

	"github.com/tmatens/lambda-sca/internal/archive"
)

// fileIndex is what every detector needs to know about an origin: its files,
// which of them a cataloger attributes to a package, and the layouts of the
// nested archives extraction checked.
type fileIndex struct {
	fsys   fs.FS
	files  map[string]int64 // path -> size
	owned  map[string]bool
	nested map[string]archive.Nested
}

func index(ctx context.Context, in Input) (*fileIndex, error) {
	idx := &fileIndex{fsys: in.FS, files: map[string]int64{}, owned: map[string]bool{}, nested: map[string]archive.Nested{}}
	if in.Manifest != nil {
		for _, f := range in.Manifest.Files {
			idx.files[f.Path] = f.Size
		}
		for _, n := range in.Manifest.Nested {
			idx.nested[n.Path] = n
		}
	} else {
		err := fs.WalkDir(in.FS, ".", func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return err
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			idx.files[p] = info.Size()
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, p := range in.Identified {
		idx.owned[path.Clean(p)] = true
	}
	idx.ownIdentifiedGems(in.Identified)
	return idx, idx.computeOwnership()
}

// ownIdentifiedGems extends ownership from an identified gem's specification
// to the gem's installed files. The gem cataloger records only
// <prefix>/specifications/<full-name>.gemspec, but RubyGems installs that gem
// into <prefix>/gems/<full-name>/ and builds its native extensions into
// <prefix>/extensions/<arch>/<abi>/<full-name>/, so a compiled extension of
// an identified gem would otherwise be reported as an opaque binary. Gems
// with no identified specification own nothing.
func (idx *fileIndex) ownIdentifiedGems(identified []string) {
	gems := map[string]bool{} // prefix + "\x00" + full name
	for _, p := range identified {
		p = path.Clean(p)
		full, ok := strings.CutSuffix(path.Base(p), ".gemspec")
		if !ok || full == "" || path.Base(path.Dir(p)) != "specifications" {
			continue
		}
		gems[gemPrefix(path.Dir(path.Dir(p)))+"\x00"+full] = true
	}
	if len(gems) == 0 {
		return
	}
	for p := range idx.files {
		seg := strings.Split(p, "/")
		for i, s := range seg {
			// The gem's own directory is one level below gems/, its
			// extension directory three below extensions/; either must hold
			// the file, not be it.
			var full string
			switch {
			case s == "gems" && i+2 < len(seg):
				full = seg[i+1]
			case s == "extensions" && i+4 < len(seg):
				full = seg[i+3]
			default:
				continue
			}
			if gems[gemPrefix(strings.Join(seg[:i], "/"))+"\x00"+full] {
				idx.owned[p] = true
				break
			}
		}
	}
}

// gemPrefix normalises a gem installation prefix, so the origin's root
// compares equal however it was written.
func gemPrefix(dir string) string {
	if dir == "." {
		return ""
	}
	return dir
}

// computeOwnership marks files a cataloger attributes to an installed
// package: anything under a node_modules package directory that has a
// package.json, and anything a Python dist-info RECORD lists.
func (idx *fileIndex) computeOwnership() error {
	npmRoots := map[string]bool{}
	for p := range idx.files {
		if path.Base(p) != "package.json" {
			continue
		}
		dir := path.Dir(p)
		parent := path.Dir(dir)
		if path.Base(parent) == "node_modules" ||
			(strings.HasPrefix(path.Base(parent), "@") && path.Base(path.Dir(parent)) == "node_modules") {
			npmRoots[dir+"/"] = true
		}
	}
	idx.ownByDistName()
	for p := range idx.files {
		for dir := path.Dir(p); dir != "." && dir != "/"; dir = path.Dir(dir) {
			if npmRoots[dir+"/"] {
				idx.owned[p] = true
				break
			}
		}
		if !strings.HasSuffix(p, ".dist-info/RECORD") && !strings.HasSuffix(p, ".egg-info/installed-files.txt") {
			continue
		}
		body, err := idx.read(p, 32<<20)
		if err != nil {
			return err
		}
		site := path.Dir(path.Dir(p))
		for _, line := range strings.Split(string(body), "\n") {
			rel, _, _ := strings.Cut(line, ",")
			rel = strings.TrimSpace(rel)
			if rel != "" {
				idx.owned[path.Clean(path.Join(site, rel))] = true
			}
		}
	}
	return nil
}

// read returns up to limit bytes of a file.
func (idx *fileIndex) read(p string, limit int64) ([]byte, error) {
	f, err := idx.fsys.Open(p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, limit))
}

var reDistInfo = regexp.MustCompile(`^(.+)-[^-]+\.(dist-info|egg-info)$`)

// normName folds a Python distribution or import name for comparison.
func normName(s string) string {
	return strings.Trim(reNameSep.ReplaceAllString(strings.ToLower(s), "_"), "_")
}

var reNameSep = regexp.MustCompile(`[-_.]+`)

// ownByDistName covers metadata directories without a RECORD, which some
// published layers strip (the Datadog Python layer removes every one). A
// distribution then owns the top-level entries beside it whose names match
// its own: "wrapt" for wrapt, "_ddtrace_internal" for ddtrace_internal, and
// "opentelemetry" (a namespace package) for opentelemetry-api.
func (idx *fileIndex) ownByDistName() {
	dists := map[string][]string{} // site directory -> normalised distribution names
	for p := range idx.files {
		dir := path.Dir(p)
		m := reDistInfo.FindStringSubmatch(path.Base(dir))
		if m == nil {
			continue
		}
		if _, hasRecord := idx.files[dir+"/RECORD"]; hasRecord {
			continue
		}
		site := path.Dir(dir)
		dists[site] = append(dists[site], normName(m[1]))
	}
	if len(dists) == 0 {
		return
	}
	for p := range idx.files {
		for site, names := range dists {
			prefix := site + "/"
			if site == "." {
				prefix = ""
			}
			rest, ok := strings.CutPrefix(p, prefix)
			if !ok {
				continue
			}
			top, _, _ := strings.Cut(rest, "/")
			top = strings.TrimSuffix(strings.TrimSuffix(top, ".py"), ".pyc")
			t := normName(top)
			for _, d := range names {
				if t == d || strings.HasPrefix(d, t+"_") {
					idx.owned[p] = true
					break
				}
			}
		}
	}
}
