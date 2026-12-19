package runtime

import (
	"strings"
	"testing"
)

func TestLookup(t *testing.T) {
	tests := []struct {
		id         string
		family     Family
		version    string
		deprecated bool
		modelled   bool
	}{
		{"python3.13", Python, "3.13", false, true},
		{"python3.9", Python, "3.9", true, true},
		{"nodejs22.x", NodeJS, "22", false, true},
		{"nodejs20.x", NodeJS, "20", true, true},
		{"nodejs", NodeJS, "0.10", true, true},
		{"java21", Java, "21", false, true},
		{"java17.al2023", Java, "17", false, true},
		{"java8.al2", Java, "8", false, true},
		{"java8", Java, "8", true, true},
		{"ruby3.4", Ruby, "3.4", false, true},
		{"provided.al2023", Provided, "", false, false},
		{"go1.x", Go, "1", true, false},
		{"dotnet10", DotNet, "10", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			r, err := Lookup(tt.id)
			if err != nil {
				t.Fatal(err)
			}
			if r.Family != tt.family || r.Version != tt.version || r.Deprecated() != tt.deprecated || r.Modelled() != tt.modelled {
				t.Errorf("got family=%s version=%s deprecated=%v modelled=%v", r.Family, r.Version, r.Deprecated(), r.Modelled())
			}
		})
	}
	if _, err := Lookup("python4.0"); err == nil {
		t.Error("unknown runtime accepted")
	}
}

func TestEveryDocumentedRuntimeIsListed(t *testing.T) {
	// The two tables in the research note have 21 supported and 33
	// deprecated rows.
	var supported, deprecated int
	for _, r := range All() {
		if r.Deprecated() {
			deprecated++
		} else {
			supported++
		}
	}
	if supported != 21 || deprecated != 33 {
		t.Errorf("supported=%d deprecated=%d, want 21 and 33", supported, deprecated)
	}
}

func TestRoots(t *testing.T) {
	py, _ := Lookup("python3.12")
	var paths []string
	for _, r := range py.Roots() {
		paths = append(paths, string(r.Origin)+":"+r.Path)
	}
	if got, want := strings.Join(paths, " "), "function: layer:python layer:python/lib/python3.12/site-packages layer:extensions"; got != want {
		t.Errorf("python roots = %q, want %q", got, want)
	}
	node, _ := Lookup("nodejs24.x")
	if got := node.Roots()[1].Path; got != "nodejs/node24/node_modules" {
		t.Errorf("node versioned root = %q", got)
	}
	ruby, _ := Lookup("ruby3.4")
	if got := ruby.Roots()[0].Path; got != "vendor/bundle/ruby/3.4.0" {
		t.Errorf("ruby function root = %q", got)
	}
	if got := ruby.Roots()[1].Path; got != "ruby/gems/3.4.0" {
		t.Errorf("ruby layer root = %q", got)
	}
	dotnet, _ := Lookup("dotnet10")
	if dotnet.Roots() != nil {
		t.Error(".NET is not modelled but returned roots")
	}
}

func TestOrder(t *testing.T) {
	fn := func(root string) Location { return Location{Root: root} }
	layer := func(root string, i int) Location { return Location{Root: root, Layer: i} }
	tests := []struct {
		runtime string
		a, b    Location
		want    Verdict
		cite    string
	}{
		// Documented: the function package beats layers for Python and Node.js.
		{"python3.12", fn("function"), layer("layer-python", 0), AFirst, "python-package"},
		{"python3.12", layer("layer-site-packages", 2), fn("function"), BFirst, "python-package"},
		{"nodejs22.x", fn("function"), layer("layer-versioned", 0), AFirst, "nodejs-package"},
		{"nodejs22.x", layer("layer-unversioned", 1), fn("function"), BFirst, "nodejs-package"},
		// Not documented: everything else is ambiguous.
		{"python3.12", layer("layer-python", 0), layer("layer-python", 1), Ambiguous, ""},
		{"python3.12", layer("layer-python", 0), layer("layer-site-packages", 0), Ambiguous, ""},
		{"nodejs22.x", layer("layer-versioned", 0), layer("layer-unversioned", 0), Ambiguous, ""},
		{"java21", fn("function-lib"), layer("layer-lib", 0), Ambiguous, ""},
		{"java21", fn("function-classes"), fn("function-lib"), Ambiguous, ""},
		// RubyGems picks by version across GEM_PATH: no order rule.
		{"ruby3.4", fn("function"), layer("layer-gems", 0), Ambiguous, ""},
		{"ruby3.4", layer("layer-gems", 0), layer("layer-gems", 1), Ambiguous, ""},
		{"dotnet10", fn("function"), layer("x", 0), Ambiguous, ""},
	}
	for _, tt := range tests {
		r, err := Lookup(tt.runtime)
		if err != nil {
			t.Fatal(err)
		}
		got := r.Order(tt.a, tt.b)
		if got.Verdict != tt.want || got.Cite != tt.cite {
			t.Errorf("%s: Order(%+v, %+v) = %+v, want %v citing %q", tt.runtime, tt.a, tt.b, got, tt.want, tt.cite)
		}
		if got.Verdict == Ambiguous && got.Reason == "" {
			t.Errorf("%s: ambiguous verdict without a reason", tt.runtime)
		}
		if got.Cite != "" {
			if _, ok := CitationFor(got.Cite); !ok {
				t.Errorf("verdict cites unknown source %q", got.Cite)
			}
		}
	}
}

func TestOrderedWithin(t *testing.T) {
	j, _ := Lookup("java21")
	if w, ok := j.OrderedWithin("function-lib"); !ok || w.Order != "unicode" || w.Cite != "java-package" {
		t.Errorf("function-lib ordering = %+v, %v", w, ok)
	}
	if _, ok := j.OrderedWithin("layer-lib"); ok {
		t.Error("layer jar order is not documented but was reported")
	}
}

func TestValidateRejectsBadModels(t *testing.T) {
	bad := map[string]string{
		"unknown field":  `{"citations":{},"families":{},"runtimes":[],"extra":1}`,
		"missing cite":   `{"citations":{},"families":{},"runtimes":[{"id":"x","family":"python","status":"supported","cite":"nope"}]}`,
		"guessed rule":   `{"citations":{"c":{"url":"u","says":"s","source":"x"}},"families":{"python":{"roots":[{"id":"a","origin":"function","confidence":"documented","cite":"c"},{"id":"b","origin":"layer","confidence":"documented","cite":"c"}],"rules":[{"first":"a","then":"b","confidence":"guess","cite":"c"}]}},"runtimes":[]}`,
		"unknown root":   `{"citations":{"c":{"url":"u","says":"s","source":"x"}},"families":{"python":{"roots":[],"rules":[{"first":"a","then":"b","confidence":"documented","cite":"c"}]}},"runtimes":[]}`,
		"duplicate id":   `{"citations":{"c":{"url":"u","says":"s","source":"x"}},"families":{},"runtimes":[{"id":"x","status":"supported","cite":"c"},{"id":"x","status":"supported","cite":"c"}]}`,
		"bad status":     `{"citations":{"c":{"url":"u","says":"s","source":"x"}},"families":{},"runtimes":[{"id":"x","status":"retired","cite":"c"}]}`,
		"empty citation": `{"citations":{"c":{"url":"","says":"s","source":"x"}},"families":{},"runtimes":[]}`,
	}
	for name, data := range bad {
		if _, err := load([]byte(data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
