// Package blindspot finds content in a Lambda artifact that a package
// cataloger cannot see into: bundled JavaScript, Python installed without
// metadata, shaded jars, opaque binaries, and entries extraction refused to
// create. A scan with blind spots is never reported as clean (ADR-0009).
//
// The detectors were measured in spike A (docs/spikes/2026-12-18-spike-a.md)
// against a corpus built by real toolchains; the signals and thresholds here
// are the ones that survived that measurement.
package blindspot

import (
	"context"
	"io/fs"
	"sort"

	"github.com/tmatens/lambda-sca/internal/archive"
)

// Kind is a class of blind spot.
type Kind string

// Kinds of blind spot.
const (
	BundledJS          Kind = "bundled-js"
	StrippedPython     Kind = "stripped-python"
	ShadedJar          Kind = "shaded-jar"
	OpaqueBinary       Kind = "opaque-binary"
	SkippedLink        Kind = "skipped-link"
	UnreadableArchive  Kind = "unreadable-archive"
	UnsupportedRuntime Kind = "unsupported-runtime"
)

// Confidence says how sure a detector is.
type Confidence string

// Confidence levels. Only High findings make a scan incomplete by default;
// Possible findings are reported and can be promoted by flag.
const (
	High     Confidence = "high"
	Possible Confidence = "possible"
)

// Recovered is a package identified inside a blind spot.
type Recovered struct {
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	Ecosystem string `json:"ecosystem"`
	// Method says how it was recovered; every finding matched from it is
	// labelled inferred (ADR-0010).
	Method string `json:"method"`
}

// Finding is one blind spot.
type Finding struct {
	Kind       Kind        `json:"kind"`
	SubKind    string      `json:"subKind,omitempty"`
	Path       string      `json:"path"`
	Confidence Confidence  `json:"confidence"`
	Signals    []string    `json:"signals"`
	Recovered  []Recovered `json:"recovered,omitempty"`
	// Remediation tells the user how to make the content visible.
	Remediation string `json:"remediation"`
}

// Input is one extracted origin.
type Input struct {
	// FS is the origin's extracted tree.
	FS fs.FS
	// Manifest is what extraction wrote and skipped.
	Manifest *archive.Manifest
}

// Detect returns every blind spot in one origin, sorted by path.
func Detect(ctx context.Context, in Input) ([]Finding, error) {
	idx, err := index(ctx, in)
	if err != nil {
		return nil, err
	}
	var out []Finding
	out = append(out, extractionFindings(in.Manifest)...)
	for _, d := range []func(*fileIndex) ([]Finding, error){detectJS, detectPython, detectJars, detectBinaries} {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		found, err := d(idx)
		if err != nil {
			return nil, err
		}
		out = append(out, found...)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Kind < out[j].Kind
	})
	return out, nil
}

func extractionFindings(m *archive.Manifest) []Finding {
	if m == nil {
		return nil
	}
	var out []Finding
	for _, s := range m.Skipped {
		out = append(out, Finding{
			Kind: SkippedLink, SubKind: string(s.Kind), Path: s.Path, Confidence: High,
			Signals:     []string{"not-extracted"},
			Remediation: "Links and special files are never created, so what they point to is not scanned. Package the target as a regular file.",
		})
	}
	for _, n := range m.Nested {
		if n.Problem == "" {
			continue
		}
		out = append(out, Finding{
			Kind: UnreadableArchive, SubKind: n.Format, Path: n.Path, Confidence: High,
			Signals:     []string{n.Problem},
			Remediation: "The archive could not be read, so nothing inside it was scanned. Rebuild it, or remove it if it is not used.",
		})
	}
	return out
}
