package db

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tmatens/lambda-sca/internal/dbtest"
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
	if _, _, err := c.Open(); !errors.Is(err, ErrNoDatabase) {
		t.Fatalf("err = %v, want ErrNoDatabase", err)
	}
}

func TestImportRefusesURLs(t *testing.T) {
	nettest.Deny(t)
	err := Config{Root: t.TempDir()}.Import("https://example.com/db.tar.zst")
	if err == nil || !strings.Contains(err.Error(), "not a URL") {
		t.Fatalf("err = %v", err)
	}
}
