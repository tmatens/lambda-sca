package app

import (
	"testing"

	"github.com/tmatens/lambda-sca/internal/scan"
)

func TestAcceptRules(t *testing.T) {
	fn := scan.Origin{Kind: scan.FunctionOrigin, Name: "function.zip"}
	deps := scan.Origin{Kind: scan.LayerOrigin, Layer: 0, Name: "deps"}
	other := scan.Origin{Kind: scan.LayerOrigin, Layer: 1, Name: "other.zip"}
	tests := []struct {
		pattern string
		origin  scan.Origin
		path    string
		want    bool
	}{
		{"lib/libatomic.so.1", deps, "lib/libatomic.so.1", true},
		{"lib/libatomic.so.1", fn, "lib/libatomic.so.1", true},
		{"./lib/libatomic.so.1", deps, "lib/libatomic.so.1", true},
		{"lib/*.so.*", deps, "lib/libatomic.so.1", true},
		{"lib/*", deps, "lib/sub/libx.so", false}, // * does not cross /
		{"deps:lib/libatomic.so.1", deps, "lib/libatomic.so.1", true},
		{"deps:lib/libatomic.so.1", other, "lib/libatomic.so.1", false},
		{"other.zip:lib/*", other, "lib/libatomic.so.1", true},
		{"function:index.js", fn, "index.js", true},
		{"function:index.js", deps, "index.js", false},
		{"function.zip:index.js", fn, "index.js", true},
	}
	for _, tt := range tests {
		rules, err := parseAccept([]string{tt.pattern})
		if err != nil {
			t.Fatalf("%s: %v", tt.pattern, err)
		}
		if got := accepted(rules, tt.origin, tt.path) != nil; got != tt.want {
			t.Errorf("%s against %s %s: %v, want %v", tt.pattern, tt.origin, tt.path, got, tt.want)
		}
	}
	for _, bad := range []string{"", "deps:", "lib/[", "deps:lib/["} {
		if _, err := parseAccept([]string{bad}); err == nil {
			t.Errorf("parseAccept(%q) accepted a bad pattern", bad)
		}
	}
}
