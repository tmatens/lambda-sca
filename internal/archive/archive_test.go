package archive

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/tmatens/lambda-sca/internal/fixturegen"
)

// sandbox is a parent directory holding the archive and the destination,
// so a test can prove nothing was written beside the destination.
type sandbox struct {
	t      *testing.T
	parent string
	dest   string
	root   *os.Root
}

func newSandbox(t *testing.T) *sandbox {
	t.Helper()
	parent := t.TempDir()
	dest := filepath.Join(parent, "dest")
	if err := os.Mkdir(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dest)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return &sandbox{t: t, parent: parent, dest: dest, root: root}
}

func (s *sandbox) extract(data []byte, budget *Budget) (*Manifest, error) {
	s.t.Helper()
	in := filepath.Join(s.parent, "in.zip")
	if err := os.WriteFile(in, data, 0o600); err != nil {
		s.t.Fatal(err)
	}
	m, err := Extract(context.Background(), in, s.root, budget)
	s.assertContained()
	return m, err
}

// assertContained fails if anything other than the input and the destination
// exists in the parent directory.
func (s *sandbox) assertContained() {
	s.t.Helper()
	entries, err := os.ReadDir(s.parent)
	if err != nil {
		s.t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != "dest" && e.Name() != "in.zip" {
			s.t.Errorf("extraction wrote %q outside the destination", e.Name())
		}
	}
	_ = filepath.WalkDir(s.dest, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type()&fs.ModeSymlink != 0 {
			s.t.Errorf("extraction created symlink %s", p)
		}
		return nil
	})
}

func budget(t *testing.T, mutate func(*Limits)) *Budget {
	t.Helper()
	l := DefaultLimits()
	if mutate != nil {
		mutate(&l)
	}
	b, err := NewBudget(l)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestExtractClean(t *testing.T) {
	jar := fixturegen.ZIP(
		fixturegen.Dir("META-INF/"),
		fixturegen.File("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n"),
		fixturegen.File("com/example/A.class", "cafebabe"),
	)
	data := fixturegen.ZIP(
		fixturegen.Dir("python/"),
		fixturegen.File("python/pkg/__init__.py", "print('hi')\n"),
		fixturegen.File("python/pkg/empty.txt", ""),
		fixturegen.Entry{Name: "bin/tool", Body: []byte("\x7fELF"), Mode: 0o755},
		fixturegen.Entry{Name: "java/lib/a.jar", Body: jar},
		fixturegen.Symlink("python/link", "../../etc/passwd"),
		fixturegen.File("Readme.md", "a"),
		fixturegen.File("README.md", "b"),
	)
	s := newSandbox(t)
	m, err := s.extract(data, budget(t, nil))
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}

	wantFiles := []File{
		{Path: "README.md", Size: 1},
		{Path: "Readme.md", Size: 1},
		{Path: "bin/tool", Size: 4, Executable: true},
		{Path: "java/lib/a.jar", Size: int64(len(jar))},
		{Path: "python/pkg/__init__.py", Size: 12},
		{Path: "python/pkg/empty.txt", Size: 0},
	}
	if !reflect.DeepEqual(m.Files, wantFiles) {
		t.Errorf("Files =\n%+v\nwant\n%+v", m.Files, wantFiles)
	}
	if want := []string{"bin", "java", "java/lib", "python", "python/pkg"}; !reflect.DeepEqual(m.Dirs, want) {
		t.Errorf("Dirs = %v, want %v", m.Dirs, want)
	}
	if want := []Skipped{{Path: "python/link", Kind: SkipSymlink}}; !reflect.DeepEqual(m.Skipped, want) {
		t.Errorf("Skipped = %+v, want %+v", m.Skipped, want)
	}
	if want := [][]string{{"README.md", "Readme.md"}}; !reflect.DeepEqual(m.CaseCollisions, want) {
		t.Errorf("CaseCollisions = %v, want %v", m.CaseCollisions, want)
	}
	if len(m.Nested) != 1 || m.Nested[0].Path != "java/lib/a.jar" || m.Nested[0].Entries != 2 || m.Nested[0].Problem != "" {
		t.Errorf("Nested = %+v, want one clean entry for java/lib/a.jar with 2 entries", m.Nested)
	} else if got := strings.Join(m.Nested[0].Names, ","); got != "META-INF/MANIFEST.MF,com/example/A.class" {
		t.Errorf("Nested names = %s", got)
	}
	got, err := os.ReadFile(filepath.Join(s.dest, "python/pkg/__init__.py"))
	if err != nil || string(got) != "print('hi')\n" {
		t.Errorf("content = %q, %v", got, err)
	}
	st, err := os.Stat(filepath.Join(s.dest, "bin/tool"))
	if err != nil || st.Mode().Perm()&0o111 != 0 {
		t.Errorf("bin/tool mode = %v, %v; want no execute bits on disk", st.Mode(), err)
	}
}

func TestExtractRejects(t *testing.T) {
	zeros := bytes.Repeat([]byte{0}, 8<<20)
	nest := func(depth int, inner []byte) []byte {
		for range depth {
			inner = fixturegen.ZIP(fixturegen.Entry{Name: "lib/inner.jar", Body: inner})
		}
		return inner
	}
	tests := []struct {
		name   string
		data   []byte
		limits func(*Limits)
		want   error
		reason string
	}{
		{name: "parent traversal", data: fixturegen.ZIP(fixturegen.File("../evil", "x")), want: ErrUnsafe, reason: "relative path component"},
		{name: "inner traversal", data: fixturegen.ZIP(fixturegen.File("a/../../evil", "x")), want: ErrUnsafe, reason: "relative path component"},
		{name: "dot component", data: fixturegen.ZIP(fixturegen.File("a/./b", "x")), want: ErrUnsafe, reason: "relative path component"},
		{name: "absolute path", data: fixturegen.ZIP(fixturegen.File("/etc/passwd", "x")), want: ErrUnsafe, reason: "absolute path"},
		{name: "drive letter", data: fixturegen.ZIP(fixturegen.File("C:/evil", "x")), want: ErrUnsafe, reason: "drive letter"},
		{name: "backslash", data: fixturegen.ZIP(fixturegen.File(`..\evil`, "x")), want: ErrUnsafe, reason: "backslash"},
		{name: "empty component", data: fixturegen.ZIP(fixturegen.File("a//b", "x")), want: ErrUnsafe, reason: "empty path component"},
		{name: "control character", data: fixturegen.ZIP(fixturegen.File("a\nb", "x")), want: ErrUnsafe, reason: "control character"},
		{name: "duplicate file", data: fixturegen.ZIP(fixturegen.File("a", "1"), fixturegen.File("a", "2")), want: ErrUnsafe, reason: "duplicate name"},
		{name: "file then dir", data: fixturegen.ZIP(fixturegen.File("a", "1"), fixturegen.File("a/b", "2")), want: ErrUnsafe, reason: "not a directory"},
		{name: "dir then file", data: fixturegen.ZIP(fixturegen.File("a/b", "1"), fixturegen.File("a", "2")), want: ErrUnsafe, reason: "both a file and a directory"},
		{name: "overlapping entries", data: fixturegen.OverlappingZIP([]byte("payload"), "a", "b"), want: ErrUnsafe, reason: "overlaps"},
		{name: "encrypted", data: fixturegen.ZIP(fixturegen.Entry{Name: "a", Body: []byte("x"), Flags: 0x1}), want: ErrFormat, reason: "encrypted"},
		{name: "unknown method", data: fixturegen.ZIP(fixturegen.Entry{Name: "a", Body: []byte("x"), Method: 99, Raw: &fixturegen.RawHeader{UncompressedSize: 1}}), want: ErrFormat, reason: "compression method 99"},
		{name: "lying size", data: fixturegen.ZIP(fixturegen.Entry{Name: "a", Body: bytes.Repeat([]byte("a"), 4096), Raw: &fixturegen.RawHeader{UncompressedSize: 10, UseRealCompression: true}}), want: ErrFormat, reason: "corrupt entry data"},
		{name: "not a zip", data: []byte("not an archive"), want: ErrFormat},
		{name: "entry ratio", data: fixturegen.ZIP(fixturegen.Entry{Name: "zeros", Body: zeros}), limits: func(l *Limits) { l.MaxArchiveRatio = 1 << 20 }, want: ErrLimit, reason: "entry compression ratio"},
		{name: "archive ratio", data: fixturegen.ZIP(fixturegen.Entry{Name: "zeros", Body: zeros}), limits: func(l *Limits) { l.MaxEntryRatio = 1 << 20; l.MaxArchiveRatio = 50 }, want: ErrLimit, reason: "archive compression ratio"},
		{name: "entry flood", data: fixturegen.ZIP(fixturegen.File("a", ""), fixturegen.File("b", ""), fixturegen.File("c", "")), limits: func(l *Limits) { l.MaxEntries = 2 }, want: ErrLimit, reason: "entries limit"},
		{name: "total bytes", data: fixturegen.ZIP(fixturegen.File("a", strings.Repeat("x", 100))), limits: func(l *Limits) { l.MaxTotalBytes = 99 }, want: ErrLimit, reason: "total bytes"},
		{name: "path too long", data: fixturegen.ZIP(fixturegen.File(strings.Repeat("a", 300), "")), limits: func(l *Limits) { l.MaxPathBytes = 255 }, want: ErrUnsafe, reason: "name too long"},
		{name: "too many components", data: fixturegen.ZIP(fixturegen.File(strings.Repeat("a/", 10)+"f", "")), limits: func(l *Limits) { l.MaxPathComponents = 5 }, want: ErrUnsafe, reason: "too many path components"},
		{name: "nesting too deep", data: nest(4, fixturegen.ZIP(fixturegen.File("x", "y"))), limits: func(l *Limits) { l.MaxDepth = 2 }, want: ErrLimit, reason: "nesting depth"},
		{name: "traversal in nested jar", data: fixturegen.ZIP(fixturegen.Entry{Name: "lib/a.jar", Body: fixturegen.ZIP(fixturegen.File("../../evil", "x"))}), want: ErrUnsafe, reason: `lib/a.jar!/../../evil`},
		{name: "traversal in nested tarball", data: fixturegen.ZIP(fixturegen.Entry{Name: "x.tgz", Body: fixturegen.Tar(true, fixturegen.File("../evil", "x"))}), want: ErrUnsafe, reason: "relative path component"},
		{name: "bomb in nested jar", data: fixturegen.ZIP(fixturegen.Entry{Name: "lib/a.jar", Body: fixturegen.ZIP(fixturegen.Entry{Name: "zeros", Body: zeros})}), want: ErrLimit, reason: "entry compression ratio"},
		{name: "inspected bytes", data: fixturegen.ZIP(fixturegen.Entry{Name: "lib/a.jar", Body: fixturegen.ZIP(fixturegen.File("big", strings.Repeat("x", 1000)))}), limits: func(l *Limits) { l.MaxInspectedBytes = 999 }, want: ErrLimit, reason: "inspected bytes"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSandbox(t)
			_, err := s.extract(tt.data, budget(t, tt.limits))
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want class %v", err, tt.want)
			}
			if !strings.Contains(err.Error(), tt.reason) {
				t.Errorf("err = %q, want it to mention %q", err, tt.reason)
			}
			for _, class := range []error{ErrLimit, ErrUnsafe, ErrFormat} {
				if !errors.Is(class, tt.want) && errors.Is(err, class) {
					t.Errorf("err %v is also in class %v", err, class)
				}
			}
		})
	}
}

func TestExtractNestedProblemsAreRecorded(t *testing.T) {
	data := fixturegen.ZIP(
		fixturegen.Entry{Name: "lib/corrupt.jar", Body: []byte("not a jar")},
		fixturegen.Entry{Name: "vendor/pkg.tgz", Body: fixturegen.Tar(true,
			fixturegen.Dir("./package/"),
			fixturegen.File("./package/index.js", "module.exports = 1"),
			fixturegen.Symlink("./package/link", "/etc/passwd"),
		)},
	)
	s := newSandbox(t)
	m, err := s.extract(data, budget(t, nil))
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if len(m.Nested) != 2 {
		t.Fatalf("Nested = %+v, want 2", m.Nested)
	}
	if m.Nested[0].Path != "lib/corrupt.jar" || m.Nested[0].Problem == "" {
		t.Errorf("corrupt jar not recorded as a problem: %+v", m.Nested[0])
	}
	if n := m.Nested[1]; n.Path != "vendor/pkg.tgz" || n.Format != "tar.gz" || n.Entries != 1 || n.Problem != "" {
		t.Errorf("tarball = %+v", n)
	}
	if want := []Skipped{{Path: "vendor/pkg.tgz!/package/link", Kind: SkipSymlink}}; !reflect.DeepEqual(m.Skipped, want) {
		t.Errorf("Skipped = %+v, want %+v", m.Skipped, want)
	}
}

func TestBudgetIsShared(t *testing.T) {
	b := budget(t, func(l *Limits) { l.MaxTotalBytes = 150 })
	data := fixturegen.ZIP(fixturegen.File("a", strings.Repeat("x", 100)))
	if _, err := newSandbox(t).extract(data, b); err != nil {
		t.Fatalf("first archive: %v", err)
	}
	_, err := newSandbox(t).extract(data, b)
	if !errors.Is(err, ErrLimit) {
		t.Fatalf("second archive err = %v, want ErrLimit", err)
	}
	if w, _, _ := b.Used(); w > 150 {
		t.Errorf("budget overspent: %d", w)
	}
}

func TestExtractCancelled(t *testing.T) {
	s := newSandbox(t)
	in := filepath.Join(s.parent, "in.zip")
	if err := os.WriteFile(in, fixturegen.ZIP(fixturegen.File("a", "x")), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Extract(ctx, in, s.root, budget(t, nil)); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestFixturesAreDeterministic(t *testing.T) {
	build := func() []byte {
		return fixturegen.ZIP(fixturegen.File("a", "x"), fixturegen.Entry{Name: "b.tgz", Body: fixturegen.Tar(true, fixturegen.File("c", "y"))})
	}
	if !bytes.Equal(build(), build()) {
		t.Fatal("fixturegen output differs between runs")
	}
}

func TestInvalidLimits(t *testing.T) {
	if _, err := NewBudget(Limits{}); err == nil {
		t.Fatal("zero limits accepted")
	}
	l := DefaultLimits()
	l.MaxDepth = -1
	_, err := NewBudget(l)
	if err == nil || err.Error() != "archive: invalid limits: MaxDepth is -1, must be at least 0" {
		t.Errorf("err = %v", err)
	}
	l.MaxDepth = 0
	if _, err := NewBudget(l); err != nil {
		t.Errorf("MaxDepth 0 refused: %v", err)
	}
}

// TestExtractFoldedNames simulates a file system that folds case: a name
// the archive holds once already exists on disk, as "mod.py" does after
// "Mod.py" is written on macOS. The entry is recorded, not fatal.
func TestExtractFoldedNames(t *testing.T) {
	data := fixturegen.ZIP(
		fixturegen.Entry{Name: "lambda_function.py", Body: []byte("x")},
		fixturegen.Entry{Name: "mod.py", Body: []byte("x")},
		fixturegen.Dir("pkg/"),
		fixturegen.Entry{Name: "pkg/a.py", Body: []byte("x")},
	)
	s := newSandbox(t)
	for _, planted := range []string{"mod.py", "pkg"} {
		if err := os.WriteFile(filepath.Join(s.dest, planted), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m, err := s.extract(data, budget(t, nil))
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	want := []Skipped{{Path: "mod.py", Kind: SkipNameCollision}, {Path: "pkg/a.py", Kind: SkipNameCollision}}
	if !reflect.DeepEqual(m.Skipped, want) {
		t.Errorf("Skipped = %+v, want %+v", m.Skipped, want)
	}
	if len(m.Files) != 1 || m.Files[0].Path != "lambda_function.py" {
		t.Errorf("Files = %+v, want only lambda_function.py", m.Files)
	}
}
