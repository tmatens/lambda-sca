package archive

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
	"syscall"
)

// Manifest records what Extract wrote and what it chose not to.
type Manifest struct {
	// Files are the regular files written, sorted by path.
	Files []File
	// Dirs are the directories created, explicitly or as parents, sorted.
	Dirs []string
	// Skipped are entries that were not written: symlinks and special files.
	// They are blind spots, never silently dropped.
	Skipped []Skipped
	// Nested are archives found inside the archive and fully checked, but
	// not extracted. Sorted by path.
	Nested []Nested
	// CaseCollisions are groups of paths that differ only in case. They
	// extract correctly on Lambda's case-sensitive file system but not on
	// every developer machine, and they are a common way to hide a file.
	// Where the local file system folds them together, every file after
	// the first is in Skipped as a name collision.
	CaseCollisions [][]string
	// WrittenBytes is the total size of Files.
	WrittenBytes int64
}

// File is one extracted regular file.
type File struct {
	Path string
	Size int64
	// Executable records whether the archive marked the file executable. On
	// disk no file is executable: files are
	// created 0644, less the umask.
	Executable bool
}

// SkipKind says why an entry was not written.
type SkipKind string

// Kinds of skipped entry.
const (
	SkipSymlink  SkipKind = "symlink"
	SkipHardlink SkipKind = "hardlink"
	SkipSpecial  SkipKind = "special-file"
	// SkipNameCollision is a regular file the local file system could not
	// hold beside another one: their names differ only in case or Unicode
	// normalisation, which macOS file systems fold by default and Lambda's
	// does not.
	SkipNameCollision SkipKind = "name-collision"
)

// Skipped is an entry that was recorded but not written.
type Skipped struct {
	// Path is the entry path. Inside a nested archive it is written
	// "outer.jar!/inner/path".
	Path string
	Kind SkipKind
}

// Nested is an archive found inside another one.
type Nested struct {
	// Path is the archive's path, with "!/" separating nesting levels.
	Path   string
	Format string
	Depth  int
	// Entries and Bytes count what was read when checking it.
	Entries int
	Bytes   int64
	// Problem is set when the archive could not be read, for example a
	// corrupt jar. It is then a blind spot; nothing in it was checked.
	Problem string
	// Names are the archive's regular-file entry names, so later stages can
	// inspect a nested archive's layout without opening it again.
	Names []string `json:"-"`
}

const (
	minLocalHeader = 30
	copyChunk      = 32 << 10
)

// Extract checks the ZIP archive at archivePath and writes its regular files
// under dest. Nothing is written until every entry's name, type and position
// has been checked. On error, dest may hold a partial extraction and the
// caller must discard it.
func Extract(ctx context.Context, archivePath string, dest *os.Root, budget *Budget) (*Manifest, error) {
	f, err := os.Open(archivePath) // #nosec G304 -- the path is the user's input file, opened read-only.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, &FormatError{Reason: fmt.Sprintf("%s is not a regular file", archivePath)}
	}
	zr, err := zip.NewReader(f, st.Size())
	if err != nil {
		return nil, &FormatError{Reason: "not a readable ZIP archive", Err: err}
	}

	e := &extractor{ctx: ctx, dest: dest, budget: budget, limits: budget.Limits(), m: &Manifest{}}
	plan, err := e.check(zr, st.Size(), "")
	if err != nil {
		return nil, err
	}
	if err := e.write(plan, st.Size()); err != nil {
		return nil, err
	}
	e.m.sort()
	return e.m, nil
}

type extractor struct {
	ctx    context.Context
	dest   *os.Root
	budget *Budget
	limits Limits
	m      *Manifest
}

// planned is one checked entry.
type planned struct {
	f    *zip.File
	name string
	kind entryKind
}

type entryKind int

const (
	kindFile entryKind = iota
	kindDir
	kindSymlink
	kindSpecial
)

// check validates every entry of zr without writing anything. prefix is the
// nesting path ("" at the top level, "a.jar!/" inside a.jar).
func (e *extractor) check(zr *zip.Reader, size int64, prefix string) ([]planned, error) {
	type span struct {
		start, end int64
		name       string
	}
	var (
		plan     []planned
		spans    []span
		files    = map[string]bool{} // regular files, symlinks, special files
		dirs     = map[string]bool{} // directories, explicit or implied by a path
		explicit = map[string]bool{} // directories with their own entry
		folded   = map[string][]string{}
	)
	fold := func(name string) {
		lower := strings.ToLower(name)
		folded[lower] = append(folded[lower], prefix+name)
	}
	for _, zf := range zr.File {
		if err := e.ctx.Err(); err != nil {
			return nil, err
		}
		if err := e.budget.addEntry(); err != nil {
			return nil, withEntry(err, prefix+zf.Name)
		}
		name, err := cleanName(zf.Name, e.limits)
		if err != nil {
			var ue *UnsafeEntryError
			if errors.As(err, &ue) {
				ue.Entry = prefix + zf.Name
			}
			return nil, err
		}
		full := prefix + name
		if zf.Flags&0x1 != 0 {
			return nil, &FormatError{Entry: full, Reason: "encrypted entries are not supported"}
		}
		if zf.Method != zip.Store && zf.Method != zip.Deflate {
			return nil, &FormatError{Entry: full, Reason: fmt.Sprintf("unsupported compression method %d", zf.Method)}
		}

		mode := zf.Mode()
		kind := kindFile
		switch {
		case mode.IsDir():
			kind = kindDir
		case mode&fs.ModeSymlink != 0:
			kind = kindSymlink
		case !mode.IsRegular():
			kind = kindSpecial
		}

		switch {
		case files[name], kind == kindDir && explicit[name]:
			return nil, &UnsafeEntryError{Entry: full, Reason: "duplicate name"}
		case kind != kindDir && dirs[name]:
			return nil, &UnsafeEntryError{Entry: full, Reason: "name is both a file and a directory"}
		}
		if kind == kindDir {
			explicit[name] = true
			if !dirs[name] {
				dirs[name] = true
				fold(name)
			}
		} else {
			files[name] = true
			fold(name)
		}
		for p := path.Dir(name); p != "."; p = path.Dir(p) {
			if files[p] {
				return nil, &UnsafeEntryError{Entry: full, Reason: fmt.Sprintf("parent %q is not a directory", prefix+p)}
			}
			if dirs[p] {
				break // its ancestors were checked when it was added
			}
			dirs[p] = true
			fold(p)
		}

		start, err := zf.DataOffset()
		if err != nil {
			return nil, &FormatError{Entry: full, Reason: "unreadable local header", Err: err}
		}
		end := start + int64(zf.CompressedSize64) // #nosec G115 -- checked against size below.
		if start < minLocalHeader || end < start || end > size {
			return nil, &FormatError{Entry: full, Reason: "entry data lies outside the archive"}
		}
		spans = append(spans, span{start - minLocalHeader, end, full})
		plan = append(plan, planned{f: zf, name: name, kind: kind})
	}

	// Entries whose local headers or data overlap are the basis of
	// non-recursive zip bombs and of archives that read differently in
	// different tools.
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	for i := 1; i < len(spans); i++ {
		if spans[i].start < spans[i-1].end {
			return nil, &UnsafeEntryError{Entry: spans[i].name, Reason: fmt.Sprintf("overlaps entry %q", spans[i-1].name)}
		}
	}

	for _, group := range folded {
		if len(group) > 1 {
			sort.Strings(group)
			e.m.CaseCollisions = append(e.m.CaseCollisions, group)
		}
	}
	return plan, nil
}

// write extracts the checked plan. archiveSize is the top-level archive's
// size on disk, for the whole-archive ratio.
func (e *extractor) write(plan []planned, archiveSize int64) error {
	var archiveWritten int64
	made := map[string]bool{}
	mkdir := func(dir string) error {
		if dir == "." || made[dir] {
			return nil
		}
		if err := e.dest.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		for p := dir; p != "." && !made[p]; p = path.Dir(p) {
			made[p] = true
		}
		return nil
	}

	for _, p := range plan {
		if err := e.ctx.Err(); err != nil {
			return err
		}
		switch p.kind {
		case kindDir:
			// A directory folded onto an existing file holds nothing yet;
			// the files under it are recorded as they fail.
			if err := mkdir(p.name); err != nil && !folded(err) {
				return err
			}
			continue
		case kindSymlink:
			e.m.Skipped = append(e.m.Skipped, Skipped{Path: p.name, Kind: SkipSymlink})
			continue
		case kindSpecial:
			e.m.Skipped = append(e.m.Skipped, Skipped{Path: p.name, Kind: SkipSpecial})
			continue
		}
		err := mkdir(path.Dir(p.name))
		var out *os.File
		if err == nil {
			out, err = e.dest.OpenFile(p.name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		}
		if folded(err) {
			e.m.Skipped = append(e.m.Skipped, Skipped{Path: p.name, Kind: SkipNameCollision})
			continue
		}
		if err != nil {
			return err
		}
		n, err := e.copyEntry(out, p.f, p.name, false, func(chunk int64) error {
			archiveWritten += chunk
			if archiveWritten > e.limits.RatioFloorBytes && archiveWritten > e.limits.MaxArchiveRatio*max(archiveSize, 1) {
				return &LimitError{Limit: "archive compression ratio", Max: e.limits.MaxArchiveRatio, Entry: p.name}
			}
			return nil
		})
		if cerr := out.Close(); err == nil && cerr != nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		e.m.Files = append(e.m.Files, File{Path: p.name, Size: n, Executable: p.f.Mode()&0o111 != 0})
		e.m.WrittenBytes += n

		if format := nestedFormat(p.name); format != "" {
			if err := e.checkNestedFile(p.name, format); err != nil {
				return err
			}
		}
	}
	for d := range made {
		e.m.Dirs = append(e.m.Dirs, d)
	}
	return nil
}

// folded reports whether err means the file system mapped a name onto one
// already written. check refused exact duplicates and file/directory
// clashes, so the only way left for a path to exist already, or for a
// parent to be a file, is a file system that folds case or normalises
// Unicode.
func folded(err error) bool {
	return errors.Is(err, fs.ErrExist) || errors.Is(err, syscall.ENOTDIR)
}

// copyEntry copies one entry's content to w, charging every byte to the
// budget and enforcing the per-entry ratio. onChunk adds caller checks.
func (e *extractor) copyEntry(w io.Writer, zf *zip.File, name string, inspected bool, onChunk func(int64) error) (int64, error) {
	rc, err := zf.Open()
	if err != nil {
		return 0, &FormatError{Entry: name, Reason: "cannot open entry", Err: err}
	}
	defer func() { _ = rc.Close() }()
	compressed := max(int64(zf.CompressedSize64), 1) // #nosec G115 -- bounded by the archive size in check.
	return e.copyBounded(w, rc, name, compressed, inspected, onChunk)
}

// copyBounded copies r to w in chunks, charging the budget. compressed is
// the entry's compressed size for the ratio check, or 0 to skip it.
func (e *extractor) copyBounded(w io.Writer, r io.Reader, name string, compressed int64, inspected bool, onChunk func(int64) error) (int64, error) {
	buf := make([]byte, copyChunk)
	var written int64
	for {
		if err := e.ctx.Err(); err != nil {
			return written, err
		}
		n, rerr := r.Read(buf)
		if n > 0 {
			if err := e.budget.take(int64(n), inspected); err != nil {
				return written, withEntry(err, name)
			}
			written += int64(n)
			if compressed > 0 && written > e.limits.RatioFloorBytes && written > e.limits.MaxEntryRatio*compressed {
				return written, &LimitError{Limit: "entry compression ratio", Max: e.limits.MaxEntryRatio, Entry: name}
			}
			if onChunk != nil {
				if err := onChunk(int64(n)); err != nil {
					return written, err
				}
			}
			if _, err := w.Write(buf[:n]); err != nil {
				return written, err
			}
		}
		if errors.Is(rerr, io.EOF) {
			return written, nil
		}
		if rerr != nil {
			// archive/zip reports a size or checksum mismatch here, which is
			// how an entry that lies about its size shows up.
			return written, &FormatError{Entry: name, Reason: "corrupt entry data", Err: rerr}
		}
	}
}

func (m *Manifest) sort() {
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
	sort.Strings(m.Dirs)
	sort.Slice(m.Skipped, func(i, j int) bool { return m.Skipped[i].Path < m.Skipped[j].Path })
	sort.Slice(m.Nested, func(i, j int) bool { return m.Nested[i].Path < m.Nested[j].Path })
	sort.Slice(m.CaseCollisions, func(i, j int) bool { return m.CaseCollisions[i][0] < m.CaseCollisions[j][0] })
}
