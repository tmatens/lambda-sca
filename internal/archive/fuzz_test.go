package archive

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/tmatens/lambda-sca/internal/fixturegen"
)

// FuzzExtract feeds arbitrary bytes to Extract with small limits. It must not
// panic, must not write outside the destination, and must not spend more
// than its budget.
func FuzzExtract(f *testing.F) {
	f.Add(fixturegen.ZIP(fixturegen.File("a/b.txt", "hello"), fixturegen.Dir("c/")))
	f.Add(fixturegen.ZIP(fixturegen.Entry{Name: "lib/x.jar", Body: fixturegen.ZIP(fixturegen.File("META-INF/MANIFEST.MF", "x"))}))
	f.Add(fixturegen.ZIP(fixturegen.Entry{Name: "p.tgz", Body: fixturegen.Tar(true, fixturegen.File("package/index.js", "x"))}))
	f.Add(fixturegen.ZIP(fixturegen.Symlink("l", "/etc/passwd")))
	f.Add(fixturegen.OverlappingZIP([]byte("x"), "a", "b"))
	f.Add([]byte("PK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"))

	limits := DefaultLimits()
	limits.MaxTotalBytes = 1 << 20
	limits.MaxInspectedBytes = 1 << 20
	limits.MaxEntries = 1000
	limits.RatioFloorBytes = 64 << 10

	f.Fuzz(func(t *testing.T, data []byte) {
		s := newSandbox(t)
		in := filepath.Join(s.parent, "in.zip")
		if err := os.WriteFile(in, data, 0o600); err != nil {
			t.Fatal(err)
		}
		b, err := NewBudget(limits)
		if err != nil {
			t.Fatal(err)
		}
		m, _ := Extract(context.Background(), in, s.root, b)
		s.assertContained()
		written, inspected, entries := b.Used()
		if written > limits.MaxTotalBytes || inspected > limits.MaxInspectedBytes || entries > limits.MaxEntries {
			t.Fatalf("budget overspent: written %d, inspected %d, entries %d", written, inspected, entries)
		}
		if m != nil {
			var sum int64
			for _, f := range m.Files {
				sum += f.Size
			}
			if sum != m.WrittenBytes || sum > written {
				t.Fatalf("manifest bytes %d disagree with WrittenBytes %d / budget %d", sum, m.WrittenBytes, written)
			}
		}
	})
}

// FuzzCleanName checks the properties every accepted name must have.
func FuzzCleanName(f *testing.F) {
	for _, s := range []string{"a/b", "../a", "/a", "a/./b", `a\b`, "C:/a", "a/", "a//b", "é/ü"} {
		f.Add(s)
	}
	l := DefaultLimits()
	f.Fuzz(func(t *testing.T, name string) {
		got, err := cleanName(name, l)
		if err != nil {
			return
		}
		if got == "" || filepath.IsAbs(got) || got != filepath.ToSlash(filepath.Clean(got)) {
			t.Fatalf("cleanName(%q) = %q, which is not a clean relative path", name, got)
		}
		if !filepath.IsLocal(got) {
			t.Fatalf("cleanName(%q) = %q, which is not local", name, got)
		}
	})
}
