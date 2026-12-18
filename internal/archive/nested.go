package archive

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// Formats of nested archive.
const (
	formatZip   = "zip"
	formatTar   = "tar"
	formatTarGz = "tar.gz"
)

// nestedFormat returns the archive format implied by name, or "" for a file
// that is not checked as an archive. Only names are used: the cataloger
// decides what to open by name too, so this matches what it will open.
func nestedFormat(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.HasSuffix(lower, ".jar"), strings.HasSuffix(lower, ".war"),
		strings.HasSuffix(lower, ".ear"), strings.HasSuffix(lower, ".zip"),
		strings.HasSuffix(lower, ".whl"), strings.HasSuffix(lower, ".egg"):
		return formatZip
	case strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"):
		return formatTarGz
	case strings.HasSuffix(lower, ".tar"):
		return formatTar
	}
	return ""
}

// checkNestedFile checks an archive that was just extracted to name.
func (e *extractor) checkNestedFile(name, format string) error {
	f, err := e.dest.Open(name)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	return e.checkNested(f, st.Size(), name, format, 1)
}

// checkNested reads a nested archive end to end without extracting it,
// recursing into archives inside it. Unsafe names and exceeded limits fail
// the scan, because the cataloger will open this archive next. An archive
// that cannot be read at all is recorded as a problem and the scan goes on:
// the cataloger cannot read it either.
func (e *extractor) checkNested(r io.ReaderAt, size int64, name, format string, depth int) error {
	if depth > e.limits.MaxDepth {
		return &LimitError{Limit: "nesting depth", Max: int64(e.limits.MaxDepth), Entry: name}
	}
	n := Nested{Path: name, Format: format, Depth: depth}
	var err error
	switch format {
	case formatZip:
		err = e.checkNestedZip(r, size, name, depth, &n)
	case formatTar, formatTarGz:
		err = e.checkNestedTar(io.NewSectionReader(r, 0, size), size, name, format, depth, &n)
	}
	var fe *FormatError
	if errors.As(err, &fe) {
		n.Problem = fe.Error()
		err = nil
	}
	e.m.Nested = append(e.m.Nested, n)
	return err
}

func (e *extractor) checkNestedZip(r io.ReaderAt, size int64, name string, depth int, n *Nested) error {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return &FormatError{Entry: name, Reason: "not a readable ZIP archive", Err: err}
	}
	prefix := name + "!/"
	plan, err := e.check(zr, size, prefix)
	if err != nil {
		return err
	}
	for _, p := range plan {
		full := prefix + p.name
		switch p.kind {
		case kindDir:
			continue
		case kindSymlink:
			e.m.Skipped = append(e.m.Skipped, Skipped{Path: full, Kind: SkipSymlink})
			continue
		case kindSpecial:
			e.m.Skipped = append(e.m.Skipped, Skipped{Path: full, Kind: SkipSpecial})
			continue
		}
		n.Entries++
		n.Names = append(n.Names, p.name)
		if err := e.readEntry(p.f, full, depth, n); err != nil {
			return err
		}
	}
	return nil
}

// readEntry reads one entry of a nested ZIP, spilling it to a temporary file
// when it is itself an archive so that it can be checked in turn.
func (e *extractor) readEntry(zf *zip.File, full string, depth int, n *Nested) error {
	format := nestedFormat(full)
	w := io.Writer(io.Discard)
	var spill *os.File
	if format != "" {
		var err error
		spill, err = os.CreateTemp("", "lambda-sca-nested-*")
		if err != nil {
			return err
		}
		defer func() {
			_ = spill.Close()
			_ = os.Remove(spill.Name())
		}()
		w = spill
	}
	read, err := e.copyEntry(w, zf, full, true, nil)
	n.Bytes += read
	if err != nil {
		return err
	}
	if spill != nil {
		return e.checkNested(spill, read, full, format, depth+1)
	}
	return nil
}

func (e *extractor) checkNestedTar(r io.Reader, size int64, name, format string, depth int, n *Nested) error {
	if format == formatTarGz {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return &FormatError{Entry: name, Reason: "not a readable gzip stream", Err: err}
		}
		defer func() { _ = gz.Close() }()
		gz.Multistream(false)
		r = gz
	}
	prefix := name + "!/"
	seen := map[string]bool{}
	tr := tar.NewReader(r)
	for {
		if err := e.ctx.Err(); err != nil {
			return err
		}
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return &FormatError{Entry: name, Reason: "corrupt tar stream", Err: err}
		}
		if err := e.budget.addEntry(); err != nil {
			return withEntry(err, prefix+h.Name)
		}
		// Tarballs commonly prefix entries with "./" (npm's do not, but
		// GNU tar's do); that alone is not unsafe.
		clean, err := cleanName(strings.TrimPrefix(h.Name, "./"), e.limits)
		if err != nil {
			var ue *UnsafeEntryError
			if errors.As(err, &ue) {
				ue.Entry = prefix + h.Name
			}
			return err
		}
		full := prefix + clean
		if seen[clean] && h.Typeflag != tar.TypeDir {
			return &UnsafeEntryError{Entry: full, Reason: "duplicate name"}
		}
		seen[clean] = true
		switch h.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeSymlink:
			e.m.Skipped = append(e.m.Skipped, Skipped{Path: full, Kind: SkipSymlink})
			continue
		case tar.TypeLink:
			e.m.Skipped = append(e.m.Skipped, Skipped{Path: full, Kind: SkipHardlink})
			continue
		case tar.TypeReg:
		case tar.TypeXGlobalHeader:
			continue
		default:
			e.m.Skipped = append(e.m.Skipped, Skipped{Path: full, Kind: SkipSpecial})
			continue
		}
		n.Entries++
		n.Names = append(n.Names, clean)
		inner := nestedFormat(clean)
		w := io.Writer(io.Discard)
		var spill *os.File
		if inner != "" {
			spill, err = os.CreateTemp("", "lambda-sca-nested-*")
			if err != nil {
				return err
			}
			w = spill
		}
		// A tar member has no compressed size of its own; the ratio is
		// checked against the whole nested archive instead.
		read, err := e.copyBounded(w, tr, full, max(size, 1), true, nil)
		n.Bytes += read
		if err == nil && spill != nil {
			err = e.checkNested(spill, read, full, inner, depth+1)
		}
		if spill != nil {
			_ = spill.Close()
			_ = os.Remove(spill.Name())
		}
		if err != nil {
			return err
		}
	}
}

// String is used in error messages and the report header.
func (n Nested) String() string {
	if n.Problem != "" {
		return fmt.Sprintf("%s (%s, depth %d): %s", n.Path, n.Format, n.Depth, n.Problem)
	}
	return fmt.Sprintf("%s (%s, depth %d, %d entries)", n.Path, n.Format, n.Depth, n.Entries)
}
