package input

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func touch(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLocalSource(t *testing.T) {
	dir := t.TempDir()
	fn := touch(t, dir, "function.zip")
	l1 := touch(t, dir, "layer1.zip")
	l2 := touch(t, dir, "a=b.zip")

	set, err := LocalSource{
		Function: fn,
		Layers:   []string{"shared-utils:3=" + l1, l2},
		Runtime:  "python3.12",
	}.Artifacts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := ArtifactSet{
		Function: Archive{Path: fn, Name: "function.zip"},
		Layers:   []Archive{{Path: l1, Name: "shared-utils:3"}, {Path: l2, Name: "a=b.zip"}},
		Runtime:  "python3.12",
	}
	if !reflect.DeepEqual(set, want) {
		t.Errorf("got %+v\nwant %+v", set, want)
	}
}

func TestLocalSourceErrors(t *testing.T) {
	dir := t.TempDir()
	fn := touch(t, dir, "function.zip")
	tests := []struct {
		name string
		src  LocalSource
		want string
	}{
		{"no function", LocalSource{Runtime: "python3.12"}, "no function archive"},
		{"no runtime", LocalSource{Function: fn}, "no runtime"},
		{"missing function", LocalSource{Function: filepath.Join(dir, "nope.zip"), Runtime: "x"}, "function archive " + filepath.Join(dir, "nope.zip") + ": file not found"},
		{"missing layer", LocalSource{Function: fn, Layers: []string{"name=" + filepath.Join(dir, "gone.zip")}, Runtime: "x"}, "layer archive " + filepath.Join(dir, "gone.zip") + ": file not found"},
		{"directory", LocalSource{Function: dir, Runtime: "x"}, "not a regular file"},
		{"same layer twice", LocalSource{Function: fn, Layers: []string{fn2(t, dir), fn2(t, dir)}, Runtime: "x"}, `same name, "layer.zip", as layer`},
		{"layer named like the function", LocalSource{Function: fn, Layers: []string{"function.zip=" + fn2(t, dir)}, Runtime: "x"}, "as the function archive"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tt.src.Artifacts(context.Background())
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want it to mention %q", err, tt.want)
			}
		})
	}
}

// fn2 returns a layer archive path.
func fn2(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "layer.zip")
	if _, err := os.Stat(p); err != nil {
		return touch(t, dir, "layer.zip")
	}
	return p
}
