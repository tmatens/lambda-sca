package db

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tmatens/lambda-sca/internal/dbtest"
	"github.com/tmatens/lambda-sca/internal/errs"
	"github.com/tmatens/lambda-sca/internal/nettest"
)

func TestStatusAndOpen(t *testing.T) {
	nettest.Deny(t)
	root := dbtest.Build(t)

	fresh := Config{Root: root}
	st, err := fresh.Status()
	if err != nil {
		t.Fatal(err)
	}
	if !st.Installed || st.Stale || st.Schema == "" || st.Built.IsZero() {
		t.Fatalf("status = %+v", st)
	}
	p, _, err := fresh.Open()
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	_ = p.Close()

	later := Config{Root: root, Now: func() time.Time { return time.Now().Add(6 * 24 * time.Hour) }}
	st, err = later.Status()
	if err != nil || !st.Stale {
		t.Fatalf("six days later: status %+v, %v; want stale", st, err)
	}
	if _, _, err := later.Open(); !errors.Is(err, ErrStale) {
		t.Fatalf("Open stale: err = %v, want ErrStale", err)
	}

	noLimit := Config{Root: root, MaxAge: -1, Now: later.Now}
	if _, _, err := noLimit.Open(); err != nil {
		t.Fatalf("age check disabled: %v", err)
	}
}

func TestMissingDatabase(t *testing.T) {
	c := Config{Root: t.TempDir()}
	st, err := c.Status()
	if err != nil || st.Installed {
		t.Fatalf("status = %+v, %v", st, err)
	}
	_, _, err = c.Open()
	if !errors.Is(err, ErrNoDatabase) {
		t.Fatalf("err = %v, want ErrNoDatabase", err)
	}
	// The suggested commands must act on the directory that was searched,
	// or following them leaves this scan failing the same way.
	if want := "db update --db-dir " + c.Root; !strings.Contains(err.Error(), want) {
		t.Errorf("err = %q, want it to suggest %q", err, want)
	}
	if !strings.Contains(err.Error(), st.Path) {
		t.Errorf("err = %q, want it to name %s", err, st.Path)
	}
}

func TestDirFlagQuotes(t *testing.T) {
	if got := (Config{Root: "/tmp/my db"}).dirFlag(); got != " --db-dir '/tmp/my db'" {
		t.Errorf("dirFlag = %q", got)
	}
	if def, err := DefaultRoot(); err == nil {
		if got := (Config{Root: def}).dirFlag(); got != "" {
			t.Errorf("default root: dirFlag = %q, want empty", got)
		}
	}
}

func TestImportRefusesURLs(t *testing.T) {
	nettest.Deny(t)
	err := Config{Root: t.TempDir()}.Import("https://example.com/db.tar.zst")
	if !errors.Is(err, errs.ErrUsage) || !strings.Contains(err.Error(), "not a URL") {
		t.Fatalf("err = %v", err)
	}
}

func TestImportRejectsWhatIsNotADatabase(t *testing.T) {
	nettest.Deny(t)
	dir := t.TempDir()
	write := func(name string, body []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, body, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, tt := range []struct {
		name, path, want string
	}{
		{"missing", filepath.Join(dir, "nope.tar.zst"), "file not found"},
		{"directory", dir, "not a regular file"},
		{"not an archive", write("junk.tar.gz", []byte("junk\n")), "not a Grype database archive"},
		{"corrupt archive", write("bad.tar.zst", []byte("\x28\xb5\x2f\xfdjunk")), "could not be read as a Grype database"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "db")
			err := Config{Root: root}.Import(tt.path)
			if !errors.Is(err, errs.ErrInput) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want ErrInput containing %q", err, tt.want)
			}
			if left, _ := filepath.Glob(filepath.Join(root, "tmp-v6-import*")); len(left) > 0 {
				t.Errorf("staging directories left behind: %v", left)
			}
		})
	}
}
