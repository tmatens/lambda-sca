package vex

import (
	"strings"
	"testing"

	"github.com/tmatens/lambda-sca/internal/report"
)

const doc = `{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://example.com/vex/1",
  "author": "Example",
  "timestamp": "2026-12-01T00:00:00Z",
  "version": 1,
  "statements": [
    {
      "vulnerability": {"name": "CVE-2023-0001", "aliases": ["GHSA-aaaa-bbbb-cccc"]},
      "products": [{"@id": "pkg:npm/axios@1.6.0"}],
      "status": "not_affected",
      "justification": "vulnerable_code_not_in_execute_path"
    },
    {
      "vulnerability": {"name": "CVE-2023-0002"},
      "products": [{"@id": "pkg:pypi/requests"}],
      "status": "under_investigation"
    }
  ]
}`

const legacy = `{
  "@context": "https://openvex.dev/ns",
  "timestamp": "2026-12-02T00:00:00Z",
  "statements": [
    {"vulnerability": "GHSA-dddd-eeee-ffff", "products": ["pkg:pypi/requests@2.31.0?arch=any"], "status": "fixed"}
  ]
}`

func TestApply(t *testing.T) {
	st, err := Parse([]byte(doc), "a.vex.json")
	if err != nil {
		t.Fatal(err)
	}
	st2, err := Parse([]byte(legacy), "b.vex.json")
	if err != nil {
		t.Fatal(err)
	}
	r := &report.Report{
		Packages: []report.Package{
			{PURL: "pkg:npm/axios@1.6.0"},
			{PURL: "pkg:npm/axios@1.7.0"},
			{PURL: "pkg:pypi/requests@2.31.0"},
		},
		Findings: []report.Finding{
			// The statement names the CVE; the finding is the GHSA aliasing it.
			{ID: "GHSA-aaaa-bbbb-cccc", Aliases: []string{"CVE-2023-0001"}, Package: 0},
			// Same vulnerability, different version: not covered.
			{ID: "GHSA-aaaa-bbbb-cccc", Aliases: []string{"CVE-2023-0001"}, Package: 1},
			// Versionless product covers every version.
			{ID: "CVE-2023-0002", Package: 2},
			// Legacy string form, qualifiers ignored.
			{ID: "GHSA-dddd-eeee-ffff", Package: 2},
			// The alias gap: the finding carries no alias for the statement's
			// CVE, so nothing can connect them.
			{ID: "GHSA-zzzz-zzzz-zzzz", Package: 0},
		},
	}
	Apply(r, append(st, st2...))
	var got []string
	for _, f := range r.Findings {
		s := "-"
		if f.VEX != nil {
			s = f.VEX.Status
		}
		got = append(got, s)
	}
	if want := "not_affected - under_investigation fixed -"; strings.Join(got, " ") != want {
		t.Errorf("got %v, want %s", got, want)
	}
}

func TestParseErrors(t *testing.T) {
	for name, data := range map[string]string{
		"not json":       `{`,
		"not openvex":    `{"@context":"https://example.com","statements":[]}`,
		"bad status":     `{"@context":"https://openvex.dev/ns/v0.2.0","statements":[{"vulnerability":"X","products":["pkg:npm/a"],"status":"ignored"}]}`,
		"unjustified na": `{"@context":"https://openvex.dev/ns/v0.2.0","statements":[{"vulnerability":"X","products":["pkg:npm/a"],"status":"not_affected"}]}`,
	} {
		if _, err := Parse([]byte(data), name); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLatestStatementWins(t *testing.T) {
	older := `{"@context":"https://openvex.dev/ns/v0.2.0","timestamp":"2026-01-01T00:00:00Z","statements":[{"vulnerability":"X","products":["pkg:npm/a"],"status":"affected"}]}`
	newer := `{"@context":"https://openvex.dev/ns/v0.2.0","timestamp":"2026-06-01T00:00:00Z","statements":[{"vulnerability":"X","products":["pkg:npm/a"],"status":"fixed"}]}`
	a, _ := Parse([]byte(newer), "new")
	b, _ := Parse([]byte(older), "old")
	r := &report.Report{Packages: []report.Package{{PURL: "pkg:npm/a@1"}}, Findings: []report.Finding{{ID: "X"}}}
	Apply(r, append(a, b...))
	if r.Findings[0].VEX == nil || r.Findings[0].VEX.Status != Fixed {
		t.Errorf("got %+v", r.Findings[0].VEX)
	}
}
