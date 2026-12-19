package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
)

// SARIF 2.1.0 output (ADR-0014). Only the fields lambda-sca fills are
// modelled.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool      `json:"tool"`
	Results    []sarifResult  `json:"results"`
	Properties map[string]any `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	ShortDescription sarifText      `json:"shortDescription"`
	HelpURI          string         `json:"helpUri,omitempty"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string             `json:"ruleId"`
	Level               string             `json:"level"`
	Message             sarifText          `json:"message"`
	Locations           []sarifLocation    `json:"locations"`
	PartialFingerprints map[string]string  `json:"partialFingerprints"`
	Suppressions        []sarifSuppression `json:"suppressions,omitempty"`
	Properties          map[string]any     `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifSuppression struct {
	Kind          string `json:"kind"`
	Status        string `json:"status"`
	Justification string `json:"justification,omitempty"`
}

// securitySeverity maps a severity name to the score GitHub code scanning
// sorts by, when no CVSS score is known.
var securitySeverity = map[string]float64{"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.0, "negligible": 0.5}

func level(severity string) string {
	switch strings.ToLower(severity) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	}
	return "note"
}

// artifactURI is a relative URI reference, so every segment is
// percent-encoded: archive paths may hold spaces, "#", "%" or "?".
func artifactURI(o Origin, path string) string {
	segs := append([]string{o.Name}, strings.Split(strings.TrimPrefix(path, "./"), "/")...)
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}

func fingerprint(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:16])
}

// WriteSARIF writes r as SARIF 2.1.0.
func WriteSARIF(w io.Writer, r *Report) error {
	rules := map[string]sarifRule{}
	var results []sarifResult
	for _, f := range r.Findings {
		sev := strings.ToLower(f.Severity)
		score := f.CVSS
		if score == 0 {
			score = securitySeverity[sev]
		}
		if _, ok := rules[f.ID]; !ok {
			help := ""
			if len(f.URLs) > 0 {
				help = f.URLs[0]
			}
			rules[f.ID] = sarifRule{
				ID:               f.ID,
				ShortDescription: sarifText{Text: f.ID},
				HelpURI:          help,
				Properties:       map[string]any{"security-severity": fmt.Sprintf("%.1f", score), "tags": []string{"security", "vulnerability"}},
			}
		}
		p := r.Packages[f.Package]
		loc := ""
		if len(p.Locations) > 0 {
			loc = p.Locations[0]
		}
		fix := "No fix is known."
		if len(f.FixVersions) > 0 {
			fix = "Fixed in " + strings.Join(f.FixVersions, ", ") + "."
		}
		lvl := level(f.Severity)
		if f.Resolution == "shadowed" {
			lvl = "note" // shipped, but the runtime does not load it
		}
		res := sarifResult{
			RuleID: f.ID,
			Level:  lvl,
			Message: sarifText{Text: fmt.Sprintf("%s %s in %s is affected by %s (%s, %s). %s",
				f.PackageName, f.Version, f.Origin.String(), f.ID, f.Resolution, f.Evidence, fix)},
			Locations: []sarifLocation{{PhysicalLocation: sarifPhysical{ArtifactLocation: sarifArtifact{URI: artifactURI(Origin{Origin: f.Origin}, loc)}}}},
			PartialFingerprints: map[string]string{
				"lambdaScaFinding/v1": fingerprint(f.ID, f.Origin.Name, loc, f.PackageName, f.Version),
			},
			Properties: map[string]any{"origin": f.Origin.String(), "resolution": f.Resolution, "evidence": f.Evidence},
		}
		if f.VEX != nil && (f.VEX.Status == "not_affected" || f.VEX.Status == "fixed") {
			res.Suppressions = []sarifSuppression{{Kind: "external", Status: "accepted", Justification: f.VEX.Status + ": " + f.VEX.Justification}}
		}
		results = append(results, res)
	}
	for _, b := range r.BlindSpots {
		id := "lambda-sca/blind-spot/" + string(b.Kind)
		if _, ok := rules[id]; !ok {
			rules[id] = sarifRule{
				ID:               id,
				ShortDescription: sarifText{Text: "Content the scan could not see into: " + string(b.Kind)},
				Properties:       map[string]any{"tags": []string{"security", "blind-spot"}},
			}
		}
		lvl := "warning"
		if b.Confidence != "high" {
			lvl = "note"
		}
		res := sarifResult{
			RuleID:    id,
			Level:     lvl,
			Message:   sarifText{Text: fmt.Sprintf("%s in %s (%s confidence). %s", b.Kind, b.Origin.String(), b.Confidence, b.Remediation)},
			Locations: []sarifLocation{{PhysicalLocation: sarifPhysical{ArtifactLocation: sarifArtifact{URI: artifactURI(Origin{Origin: b.Origin}, b.Path)}}}},
			PartialFingerprints: map[string]string{
				"lambdaScaBlindSpot/v1": fingerprint(string(b.Kind), b.Origin.Name, b.Path),
			},
			Properties: map[string]any{"origin": b.Origin.String(), "signals": b.Signals},
		}
		// Covered by a lockfile or accepted by the user: reported, but it
		// does not make the scan incomplete, so code scanning should not
		// raise it as open.
		if b.CoveredBy != "" {
			res.Suppressions = []sarifSuppression{{Kind: "external", Status: "accepted", Justification: "covered by " + b.CoveredBy}}
			res.Properties["coveredBy"] = b.CoveredBy
		}
		results = append(results, res)
	}

	// SARIF requires rules to be an array when present: a scan with no
	// results must still write [] rather than null.
	ruleList := []sarifRule{}
	for _, rule := range rules {
		ruleList = append(ruleList, rule)
	}
	sort.Slice(ruleList, func(i, j int) bool { return ruleList[i].ID < ruleList[j].ID })
	if results == nil {
		results = []sarifResult{}
	}
	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name: "lambda-sca", Version: r.Tool.Version,
				InformationURI: "https://github.com/tmatens/lambda-sca", Rules: ruleList,
			}},
			Results:    results,
			Properties: map[string]any{"complete": r.Complete, "runtime": r.Runtime.ID},
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}
