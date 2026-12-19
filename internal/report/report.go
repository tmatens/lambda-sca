// Package report holds the findings model: what a scan found, attributed to
// origins and labelled with resolution and evidence (PLAN.md section 2,
// ADR-0013). It imports no engine, so every presenter can be tested
// without one. The JSON form is the stable, versioned output.
package report

import (
	"encoding/json"
	"io"
	"time"

	"github.com/tmatens/lambda-sca/internal/archive"
	"github.com/tmatens/lambda-sca/internal/blindspot"
	"github.com/tmatens/lambda-sca/internal/scan"
)

// SchemaVersion is the JSON schema's version. Additive changes keep the
// major; anything else bumps it (ADR-0013).
const SchemaVersion = "1.0"

// Report is the result of one scan.
type Report struct {
	SchemaVersion string           `json:"schemaVersion"`
	Tool          Component        `json:"tool"`
	Engines       []Component      `json:"engines"`
	Database      Database         `json:"database"`
	Runtime       scan.RuntimeInfo `json:"runtime"`
	Limits        archive.Limits   `json:"limits"`
	// Complete is false when a blind spot at the gating confidence was
	// found (ADR-0009): the scan could not see everything.
	Complete   bool        `json:"complete"`
	Origins    []Origin    `json:"origins"`
	Packages   []Package   `json:"packages"`
	Findings   []Finding   `json:"findings"`
	BlindSpots []BlindSpot `json:"blindSpots"`
	Warnings   []string    `json:"warnings,omitempty"`
}

// Component names a piece of software and its version.
type Component struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Database describes the vulnerability database used.
type Database struct {
	Schema string    `json:"schema"`
	Built  time.Time `json:"built"`
	Source string    `json:"source,omitempty"`
}

// Origin summarises one input archive.
type Origin struct {
	scan.Origin
	Files int   `json:"files"`
	Bytes int64 `json:"bytes"`
	// CaseCollisions are groups of paths in this archive that differ only
	// in case. Lambda's file system keeps them apart, but they are a common
	// way to hide one file behind another on a developer's machine.
	CaseCollisions [][]string `json:"caseCollisions,omitempty"`
}

// Resolution says whether the runtime loads a package copy.
type Resolution struct {
	Status         string     `json:"status"`
	ShadowedBy     *Reference `json:"shadowedBy,omitempty"`
	Candidates     []int      `json:"candidates,omitempty"`
	MergeCollision bool       `json:"mergeCollision,omitempty"`
	Reason         string     `json:"reason,omitempty"`
	Cite           string     `json:"cite,omitempty"`
}

// Reference points at another package copy by its index in Packages.
type Reference struct {
	Package int    `json:"package"`
	Origin  string `json:"origin"`
	Version string `json:"version"`
}

// Package is one copy of a package in one origin.
type Package struct {
	Index      int         `json:"index"`
	Origin     scan.Origin `json:"origin"`
	Name       string      `json:"name"`
	Version    string      `json:"version"`
	Type       string      `json:"type"`
	PURL       string      `json:"purl,omitempty"`
	Locations  []string    `json:"locations"`
	Evidence   string      `json:"evidence"`
	Method     string      `json:"method,omitempty"`
	Resolution Resolution  `json:"resolution"`
}

// Finding is one vulnerability in one package copy.
type Finding struct {
	ID             string      `json:"id"`
	Aliases        []string    `json:"aliases,omitempty"`
	Severity       string      `json:"severity"`
	CVSS           float64     `json:"cvss,omitempty"`
	KnownExploited bool        `json:"knownExploited,omitempty"`
	FixVersions    []string    `json:"fixVersions,omitempty"`
	FixState       string      `json:"fixState"`
	URLs           []string    `json:"urls,omitempty"`
	Package        int         `json:"package"`
	PackageName    string      `json:"packageName"`
	Version        string      `json:"version"`
	Origin         scan.Origin `json:"origin"`
	Resolution     string      `json:"resolution"`
	Evidence       string      `json:"evidence"`
	// VEX is set when an OpenVEX statement applies (M8).
	VEX *VEXStatus `json:"vex,omitempty"`
}

// VEXStatus is the applied OpenVEX statement.
type VEXStatus struct {
	Status        string `json:"status"`
	Justification string `json:"justification,omitempty"`
	Document      string `json:"document"`
}

// BlindSpot is a blind spot in one origin.
type BlindSpot struct {
	Origin scan.Origin `json:"origin"`
	blindspot.Finding
	// CoveredBy names what the user supplied to describe the content, such
	// as a lockfile; a covered blind spot does not make the scan incomplete.
	CoveredBy string `json:"coveredBy,omitempty"`
}

// WriteJSON writes r as indented JSON.
func WriteJSON(w io.Writer, r *Report) error {
	// The schema's arrays are always arrays: an empty one is [], not null.
	c := *r
	c.Engines = nonNil(c.Engines)
	c.Origins = nonNil(c.Origins)
	c.Packages = nonNil(c.Packages)
	c.Findings = nonNil(c.Findings)
	c.BlindSpots = nonNil(c.BlindSpots)
	r = &c
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
