// Package input describes what a scan reads: the function archive, its
// layer archives in attach order, and the runtime identifier. Source is the
// seam where a future AWS fetcher attaches (ADR-0003); MVP1 has only
// LocalSource, which reads files the user names.
package input

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/tmatens/lambda-sca/internal/errs"
)

// MaxLayers is Lambda's limit on layers per function. More is accepted and
// reported, since the tool may be pointed at an artifact set that would not
// deploy.
const MaxLayers = 5

// Archive is one input ZIP.
type Archive struct {
	// Path is the archive on the local file system.
	Path string
	// Name is how the report refers to it: the file name by default, or a
	// layer ARN or name the user supplied.
	Name string
}

// ArtifactSet is everything one scan reads.
type ArtifactSet struct {
	Function Archive
	// Layers are in attach order: the order Lambda merges them into /opt.
	Layers  []Archive
	Runtime string
}

// Source yields an ArtifactSet.
type Source interface {
	Artifacts(ctx context.Context) (ArtifactSet, error)
}

// LocalSource reads archives from the local file system.
type LocalSource struct {
	Function string
	// Layers are paths in attach order. A path may carry a display name as
	// "name=path".
	Layers  []string
	Runtime string
}

// Artifacts validates the local paths and returns the set.
func (s LocalSource) Artifacts(_ context.Context) (ArtifactSet, error) {
	if s.Function == "" {
		return ArtifactSet{}, fmt.Errorf("%w: no function archive given", errs.ErrInput)
	}
	if s.Runtime == "" {
		return ArtifactSet{}, fmt.Errorf("%w: no runtime given", errs.ErrInput)
	}
	fn, err := local("function", s.Function, "")
	if err != nil {
		return ArtifactSet{}, err
	}
	set := ArtifactSet{Function: fn, Runtime: s.Runtime}
	// The report, SARIF locations and fingerprints tell origins apart by
	// name, so two with one name would be merged in every output.
	named := map[string]string{fn.Name: "the function archive"}
	for _, l := range s.Layers {
		name, path := "", l
		if n, p, ok := cutName(l); ok {
			name, path = n, p
		}
		a, err := local("layer", path, name)
		if err != nil {
			return ArtifactSet{}, err
		}
		if prev, dup := named[a.Name]; dup {
			return ArtifactSet{}, fmt.Errorf("%w: layer %s has the same name, %q, as %s; give each layer its own name with --layer NAME=PATH",
				errs.ErrUsage, path, a.Name, prev)
		}
		named[a.Name] = "layer " + path
		set.Layers = append(set.Layers, a)
	}
	return set, nil
}

// cutName splits "name=path". A path that itself exists is never split, so
// a file whose name contains "=" still works.
func cutName(s string) (string, string, bool) {
	if _, err := os.Stat(s); err == nil {
		return "", "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] == '=' {
			if i == 0 || i == len(s)-1 {
				return "", "", false
			}
			return s[:i], s[i+1:], true
		}
	}
	return "", "", false
}

func local(role, path, name string) (Archive, error) {
	st, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Archive{}, fmt.Errorf("%w: %s archive %s: file not found", errs.ErrInput, role, path)
	}
	if err != nil {
		return Archive{}, fmt.Errorf("%w: %s archive: %w", errs.ErrInput, role, err)
	}
	if !st.Mode().IsRegular() {
		return Archive{}, fmt.Errorf("%w: %s archive %s: not a regular file", errs.ErrInput, role, path)
	}
	if name == "" {
		name = filepath.Base(path)
	}
	return Archive{Path: path, Name: name}, nil
}
