// Package vex reads OpenVEX documents and applies their statements to
// findings (ADR-0015). Statements are package-level: a product is a PURL,
// with or without a version. A statement names a vulnerability by ID or
// alias, and is matched against a finding's ID and aliases in both
// directions, so a statement about a CVE applies to the GHSA finding that
// aliases it.
package vex

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/tmatens/lambda-sca/internal/errs"
	"github.com/tmatens/lambda-sca/internal/report"
)

// Statuses OpenVEX defines.
const (
	NotAffected        = "not_affected"
	Affected           = "affected"
	Fixed              = "fixed"
	UnderInvestigation = "under_investigation"
)

// Statement is one parsed statement.
type Statement struct {
	Vulnerabilities []string // name and aliases
	Products        []string // PURLs, including subcomponents
	Status          string
	Justification   string
	Timestamp       time.Time
	Document        string
}

// Load reads OpenVEX documents from files.
func Load(paths ...string) ([]Statement, error) {
	var out []Statement
	for _, p := range paths {
		data, err := os.ReadFile(p) // #nosec G304 -- a file the user named.
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: --vex %s: file not found", errs.ErrInput, p)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: --vex: %w", errs.ErrInput, err)
		}
		st, err := Parse(data, p)
		if err != nil {
			return nil, fmt.Errorf("%w: --vex %s: %w", errs.ErrInput, p, err)
		}
		out = append(out, st...)
	}
	return out, nil
}

// Parse reads one OpenVEX document. It accepts the current object forms and
// the earlier string forms of "vulnerability" and "products".
func Parse(data []byte, name string) ([]Statement, error) {
	var doc struct {
		Context    string            `json:"@context"`
		Timestamp  string            `json:"timestamp"`
		Statements []json.RawMessage `json:"statements"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("not valid JSON: %w", err)
	}
	if !strings.HasPrefix(doc.Context, "https://openvex.dev/ns") {
		return nil, fmt.Errorf("not an OpenVEX document (@context %q)", doc.Context)
	}
	docTime, _ := time.Parse(time.RFC3339, doc.Timestamp)
	var out []Statement
	for i, raw := range doc.Statements {
		var s struct {
			Vulnerability json.RawMessage   `json:"vulnerability"`
			Products      []json.RawMessage `json:"products"`
			Status        string            `json:"status"`
			Justification string            `json:"justification"`
			Timestamp     string            `json:"timestamp"`
		}
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, fmt.Errorf("statement %d: %w", i, err)
		}
		st := Statement{Status: s.Status, Justification: s.Justification, Timestamp: docTime, Document: name}
		if t, err := time.Parse(time.RFC3339, s.Timestamp); err == nil {
			st.Timestamp = t
		}
		var vname string
		if json.Unmarshal(s.Vulnerability, &vname) == nil {
			st.Vulnerabilities = []string{vname}
		} else {
			var v struct {
				Name    string   `json:"name"`
				ID      string   `json:"@id"`
				Aliases []string `json:"aliases"`
			}
			if err := json.Unmarshal(s.Vulnerability, &v); err != nil {
				return nil, fmt.Errorf("statement %d: vulnerability: %w", i, err)
			}
			for _, n := range append([]string{v.Name, v.ID}, v.Aliases...) {
				if n != "" {
					st.Vulnerabilities = append(st.Vulnerabilities, n)
				}
			}
		}
		for _, p := range s.Products {
			var id string
			if json.Unmarshal(p, &id) == nil {
				st.Products = append(st.Products, id)
				continue
			}
			var prod struct {
				ID            string `json:"@id"`
				Subcomponents []struct {
					ID string `json:"@id"`
				} `json:"subcomponents"`
			}
			if err := json.Unmarshal(p, &prod); err != nil {
				return nil, fmt.Errorf("statement %d: product: %w", i, err)
			}
			if prod.ID != "" {
				st.Products = append(st.Products, prod.ID)
			}
			for _, sc := range prod.Subcomponents {
				st.Products = append(st.Products, sc.ID)
			}
		}
		switch st.Status {
		case NotAffected, Affected, Fixed, UnderInvestigation:
		default:
			return nil, fmt.Errorf("statement %d: unknown status %q", i, st.Status)
		}
		if st.Status == NotAffected && st.Justification == "" {
			return nil, fmt.Errorf("statement %d: not_affected needs a justification", i)
		}
		out = append(out, st)
	}
	return out, nil
}

// Apply annotates findings in r with the latest applicable statement.
func Apply(r *report.Report, statements []Statement) {
	sorted := append([]Statement(nil), statements...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Timestamp.Before(sorted[j].Timestamp) })
	for i := range r.Findings {
		f := &r.Findings[i]
		if f.Package < 0 || f.Package >= len(r.Packages) {
			continue
		}
		purl := r.Packages[f.Package].PURL
		ids := append([]string{f.ID}, f.Aliases...)
		for _, s := range sorted {
			if !overlaps(ids, s.Vulnerabilities) || !productMatches(purl, s.Products) {
				continue
			}
			f.VEX = &report.VEXStatus{Status: s.Status, Justification: s.Justification, Document: s.Document}
		}
	}
}

func overlaps(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if strings.EqualFold(x, y) {
				return true
			}
		}
	}
	return false
}

// productMatches compares PURLs without qualifiers or subpath. A product
// without a version matches every version.
func productMatches(purl string, products []string) bool {
	if purl == "" {
		return false
	}
	base, version := splitPURL(purl)
	for _, p := range products {
		pb, pv := splitPURL(p)
		if strings.EqualFold(pb, base) && (pv == "" || pv == version) {
			return true
		}
	}
	return false
}

func splitPURL(p string) (base, version string) {
	p, _, _ = strings.Cut(p, "?")
	p, _, _ = strings.Cut(p, "#")
	if i := strings.LastIndex(p, "@"); i > strings.Index(p, "/") {
		return p[:i], p[i+1:]
	}
	return p, ""
}
