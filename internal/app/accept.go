package app

import (
	"fmt"
	"path"
	"strings"

	"github.com/tmatens/lambda-sca/internal/errs"
	"github.com/tmatens/lambda-sca/internal/scan"
)

// acceptRule is one --accept-blind-spot pattern: a path glob, optionally
// limited to one origin (ADR-0009).
type acceptRule struct {
	pattern string // as the user wrote it
	origin  string // "function", a layer's display name, or "" for any
	glob    string // path.Match pattern against the blind spot's path
	used    bool
}

// parseAccept validates the patterns before any scanning work. A pattern
// is PATH or ORIGIN:PATH, where ORIGIN is "function" or a layer's display
// name (its NAME= or its file name) and PATH is a path.Match glob, in which
// '*' does not cross '/'.
func parseAccept(patterns []string) ([]*acceptRule, error) {
	var out []*acceptRule
	for _, p := range patterns {
		r := &acceptRule{pattern: p, glob: p}
		if o, g, ok := strings.Cut(p, ":"); ok && !strings.Contains(o, "/") {
			r.origin, r.glob = o, g
		}
		r.glob = strings.TrimPrefix(r.glob, "./")
		if r.glob == "" {
			return nil, fmt.Errorf("%w: --accept-blind-spot %q: no path", errs.ErrInput, p)
		}
		if _, err := path.Match(r.glob, ""); err != nil {
			return nil, fmt.Errorf("%w: --accept-blind-spot %q: %w", errs.ErrInput, p, err)
		}
		out = append(out, r)
	}
	return out, nil
}

// accepted returns the first rule that matches a blind spot at p in o.
func accepted(rules []*acceptRule, o scan.Origin, p string) *acceptRule {
	for _, r := range rules {
		if r.origin != "" && !originMatches(r.origin, o) {
			continue
		}
		if ok, _ := path.Match(r.glob, p); ok {
			r.used = true
			return r
		}
	}
	return nil
}

// originMatches reports whether name selects o: "function" selects the
// function, and any origin is selected by its display name.
func originMatches(name string, o scan.Origin) bool {
	if name == string(scan.FunctionOrigin) && o.Kind == scan.FunctionOrigin {
		return true
	}
	return name == o.Name
}
