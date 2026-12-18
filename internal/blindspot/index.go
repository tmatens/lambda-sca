package blindspot

import (
	"context"
	"io"
	"io/fs"
	"path"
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
	return idx, idx.computeOwnership()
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
