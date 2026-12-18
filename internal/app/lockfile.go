package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/tmatens/lambda-sca/internal/catalog"
	"github.com/tmatens/lambda-sca/internal/errs"
)

// maxLockfileBytes bounds a supplied lockfile; real ones are a few MB.
const maxLockfileBytes = 64 << 20

// lockfileNames are the files a supplied lockfile may be named, so the
// cataloger knows how to read it. Syft reads all of them.
var lockfileNames = map[string]bool{
	"package-lock.json":   true,
	"npm-shrinkwrap.json": true,
	"yarn.lock":           true,
	"pnpm-lock.yaml":      true,
	"bun.lock":            true,
	"deno.lock":           true,
}

// catalogLockfiles reads lockfiles the user supplied to describe bundled
// code. Each is copied into its own directory, bounded in size, and
// cataloged there, so nothing else on disk is read.
func catalogLockfiles(ctx context.Context, paths []string, c catalog.Cataloger) ([]catalog.Package, []string, error) {
	var out []catalog.Package
	var names []string
	for _, p := range paths {
		name := filepath.Base(p)
		if !lockfileNames[name] {
			return nil, nil, fmt.Errorf("%w: --lockfile %s: the file must be named one of package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml, bun.lock or deno.lock", errs.ErrInput, p)
		}
		pkgs, err := catalogOne(ctx, p, name, c)
		if err != nil {
			return nil, nil, err
		}
		for i := range pkgs {
			pkgs[i].Evidence = catalog.Declared
			pkgs[i].Locations = []string{name + " (supplied with --lockfile)"}
		}
		out = append(out, pkgs...)
		names = append(names, name)
	}
	return out, names, nil
}

func catalogOne(ctx context.Context, p, name string, c catalog.Cataloger) ([]catalog.Package, error) {
	src, err := os.Open(p) // #nosec G304 -- a file the user named.
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: --lockfile %s: file not found", errs.ErrInput, p)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: --lockfile: %w", errs.ErrInput, err)
	}
	defer func() { _ = src.Close() }()
	st, err := src.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: --lockfile %s is not a regular file", errs.ErrInput, p)
	}
	if st.Size() > maxLockfileBytes {
		return nil, fmt.Errorf("%w: --lockfile %s is larger than %d bytes", errs.ErrInput, p, maxLockfileBytes)
	}
	dir, err := os.MkdirTemp("", "lambda-sca-lockfile-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	dst, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- a fixed name in our temporary directory.
	if err != nil {
		return nil, err
	}
	if _, err := io.Copy(dst, io.LimitReader(src, maxLockfileBytes)); err != nil {
		_ = dst.Close()
		return nil, err
	}
	if err := dst.Close(); err != nil {
		return nil, err
	}
	pkgs, err := c.Catalog(ctx, dir)
	if err != nil {
		return nil, fmt.Errorf("--lockfile %s: %w", p, err)
	}
	return pkgs, nil
}
