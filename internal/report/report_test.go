package report

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tmatens/lambda-sca/internal/blindspot"
	"github.com/tmatens/lambda-sca/internal/scan"
)

var update = flag.Bool("update-golden", false, "rewrite golden files")

func sample() *Report {
	fn := scan.Origin{Kind: scan.FunctionOrigin, Name: "function.zip"}
	layer := scan.Origin{Kind: scan.LayerOrigin, Layer: 0, Name: "deps"}
	return &Report{
		SchemaVersion: SchemaVersion,
		Tool:          Component{Name: "lambda-sca", Version: "test"},
		Database:      Database{Schema: "v6.1.4", Built: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)},
		Runtime:       scan.RuntimeInfo{ID: "python3.12", Family: "python", Modelled: true},
		Complete:      false,
		Origins:       []Origin{{Origin: fn, Files: 3, Bytes: 100}, {Origin: layer, Files: 2, Bytes: 50}},
		Packages: []Package{
			{Index: 0, Origin: fn, Name: "requests", Version: "2.31.0", Type: "python", PURL: "pkg:pypi/requests@2.31.0", Locations: []string{"requests-2.31.0.dist-info/METADATA"}, Evidence: "installed", Resolution: Resolution{Status: "loaded"}},
			{Index: 1, Origin: layer, Name: "requests", Version: "2.30.0", Type: "python", PURL: "pkg:pypi/requests@2.30.0", Locations: []string{"python/requests-2.30.0.dist-info/METADATA"}, Evidence: "installed", Resolution: Resolution{Status: "shadowed", ShadowedBy: &Reference{Package: 0, Origin: "function", Version: "2.31.0"}}},
		},
		Findings: []Finding{
			{ID: "GHSA-9wx4-h78v-vm56", Aliases: []string{"CVE-2024-35195"}, Severity: "Medium", CVSS: 5.6, FixVersions: []string{"2.32.0"}, FixState: "fixed", Package: 0, PackageName: "requests", Version: "2.31.0", Origin: fn, Resolution: "loaded", Evidence: "installed"},
			{ID: "GHSA-9wx4-h78v-vm56", Severity: "Medium", Package: 1, PackageName: "requests", Version: "2.30.0", Origin: layer, Resolution: "shadowed", Evidence: "installed",
				VEX: &VEXStatus{Status: "not_affected", Justification: "vulnerable_code_not_present", Document: "a.vex.json"}},
		},
		BlindSpots: []BlindSpot{{Origin: fn, Finding: blindspot.Finding{Kind: blindspot.BundledJS, Path: "lib/handler.js", Confidence: blindspot.High, Signals: []string{"minified"}, Remediation: "Ship the source map.",
			Recovered: []blindspot.Recovered{{Name: "lodash", Ecosystem: "npm", Method: "legal-comments"}, {Name: "axios", Version: "1.6.0", Ecosystem: "npm", Method: "inlined-package-json"}}}}},
	}
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("%v (run with -update-golden)", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs; got:\n%s", name, got)
	}
}

// empty is a complete scan that found nothing: the most common CI result.
func empty() *Report {
	return &Report{
		SchemaVersion: SchemaVersion,
		Tool:          Component{Name: "lambda-sca", Version: "test"},
		Database:      Database{Schema: "v6.1.4", Built: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)},
		Runtime:       scan.RuntimeInfo{ID: "python3.12", Family: "python", Modelled: true},
		Complete:      true,
		Findings:      []Finding{},
		BlindSpots:    []BlindSpot{},
	}
}

func TestPresenters(t *testing.T) {
	for _, tc := range []struct {
		name   string
		report func() *Report
		write  func(*bytes.Buffer, *Report) error
	}{
		{"report.golden.json", sample, func(b *bytes.Buffer, r *Report) error { return WriteJSON(b, r) }},
		{"report.golden.txt", sample, func(b *bytes.Buffer, r *Report) error { return WriteTable(b, r) }},
		{"report.golden.sarif", sample, func(b *bytes.Buffer, r *Report) error { return WriteSARIF(b, r) }},
		{"report.empty.golden.sarif", empty, func(b *bytes.Buffer, r *Report) error { return WriteSARIF(b, r) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b bytes.Buffer
			if err := tc.write(&b, tc.report()); err != nil {
				t.Fatal(err)
			}
			golden(t, tc.name, b.Bytes())
		})
	}
}

// TestSARIFEmptyRun checks that a scan with no results still writes the
// arrays SARIF 2.1.0 requires, rather than null.
func TestSARIFEmptyRun(t *testing.T) {
	var b bytes.Buffer
	if err := WriteSARIF(&b, empty()); err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules json.RawMessage `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results json.RawMessage `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	if string(run.Tool.Driver.Rules) != "[]" || string(run.Results) != "[]" {
		t.Errorf("rules = %s, results = %s; want [] and []", run.Tool.Driver.Rules, run.Results)
	}
}

func TestSARIFSuppressesCoveredBlindSpots(t *testing.T) {
	r := sample()
	r.BlindSpots[0].CoveredBy = "accepted:lib/handler.js"
	var b bytes.Buffer
	if err := WriteSARIF(&b, r); err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Results []struct {
				RuleID       string `json:"ruleId"`
				Suppressions []struct {
					Status string `json:"status"`
				} `json:"suppressions"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	for _, res := range log.Runs[0].Results {
		if res.RuleID == "lambda-sca/blind-spot/bundled-js" && (len(res.Suppressions) != 1 || res.Suppressions[0].Status != "accepted") {
			t.Errorf("covered blind spot not suppressed: %+v", res)
		}
	}
}

func TestWrap(t *testing.T) {
	got := wrap("bundled-js: Bundled code hides which packages it contains. Ship the source map.", "  ", "    ", 30)
	want := "  bundled-js: Bundled code\n    hides which packages it\n    contains. Ship the source\n    map."
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if got := wrap("averyveryverylongwordthatdoesnotfit", "  ", "    ", 10); got != "  averyveryverylongwordthatdoesnotfit" {
		t.Errorf("long word: %q", got)
	}
}

func TestSARIFShape(t *testing.T) {
	var b bytes.Buffer
	if err := WriteSARIF(&b, sample()); err != nil {
		t.Fatal(err)
	}
	var log map[string]any
	if err := json.Unmarshal(b.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	runs := log["runs"].([]any)
	results := runs[0].(map[string]any)["results"].([]any)
	if log["version"] != "2.1.0" || len(results) != 3 {
		t.Fatalf("version %v, %d results", log["version"], len(results))
	}
	loaded := results[0].(map[string]any)
	shadowed := results[1].(map[string]any)
	if loaded["level"] != "warning" || shadowed["level"] != "note" || shadowed["suppressions"] == nil {
		t.Errorf("levels/suppressions wrong: %v / %v %v", loaded["level"], shadowed["level"], shadowed["suppressions"])
	}
	uri := loaded["locations"].([]any)[0].(map[string]any)["physicalLocation"].(map[string]any)["artifactLocation"].(map[string]any)["uri"]
	if uri != "function.zip/requests-2.31.0.dist-info/METADATA" {
		t.Errorf("uri = %v", uri)
	}
}

func TestWriteJSONEmptyArrays(t *testing.T) {
	var b bytes.Buffer
	if err := WriteJSON(&b, &Report{SchemaVersion: "1.0"}); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"engines", "origins", "packages", "findings", "blindSpots"} {
		if !strings.Contains(b.String(), `"`+k+`": []`) {
			t.Errorf("%s is not an empty array:\n%s", k, b.String())
		}
	}
}

func TestArtifactURIEncoding(t *testing.T) {
	got := artifactURI(Origin{Origin: scan.Origin{Name: "my layer.zip"}}, "./nodejs/a b/c#d%e?.js")
	if want := "my%20layer.zip/nodejs/a%20b/c%23d%25e%3F.js"; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	if got := artifactURI(Origin{Origin: scan.Origin{Name: "function.zip"}}, "lib/handler.js"); got != "function.zip/lib/handler.js" {
		t.Errorf("plain path changed: %s", got)
	}
}
