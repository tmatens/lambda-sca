// Command measure runs the prototype detectors over a corpus built by
// corpus/build.sh and reports the spike A part 2 metrics: detection recall
// per blind-spot kind, false positives on clean artifacts, and the share of
// package names and versions recovered.
//
// Usage: measure [-signatures file.json] [-v] <corpus-dir>
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/tmatens/lambda-sca/spike/blindspots/detect"
)

type meta struct {
	Name  string `json:"name"`
	Kind  string `json:"kind"`
	Truth []struct {
		Name, Version, Ecosystem string
	} `json:"truth"`
	Note string `json:"note"`
}

type caseResult struct {
	Name         string           `json:"name"`
	Kind         string           `json:"kind"`
	Flagged      []string         `json:"flagged"`
	Correct      bool             `json:"correct"`
	Truth        int              `json:"truth"`
	Names        int              `json:"namesRecovered"`
	Versions     int              `json:"versionsRecovered"`
	WrongVersion int              `json:"wrongVersions"`
	Findings     []detect.Finding `json:"findings,omitempty"`
}

func main() {
	sigFile := flag.String("signatures", "", "retire.js jsrepository JSON to use for signature recovery")
	verbose := flag.Bool("v", false, "print every finding")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: measure [-signatures file] [-v] <corpus-dir>")
		os.Exit(2)
	}
	var opt detect.Options
	if *sigFile != "" {
		sigs, err := loadRetire(*sigFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		opt.Signatures = sigs
		fmt.Printf("signatures: %d from %s\n", len(sigs), *sigFile)
	}

	dirs, _ := filepath.Glob(filepath.Join(flag.Arg(0), "*", "meta.json"))
	sort.Strings(dirs)
	var results []caseResult
	for _, mf := range dirs {
		if strings.HasPrefix(filepath.Base(filepath.Dir(mf)), ".") {
			continue // the builder's work directory
		}
		var m meta
		b, err := os.ReadFile(mf)
		if err != nil {
			panic(err)
		}
		if err := json.Unmarshal(b, &m); err != nil {
			panic(err)
		}
		zb, err := os.ReadFile(filepath.Join(filepath.Dir(mf), "artifact.zip"))
		if err != nil {
			panic(err)
		}
		files, err := detect.ReadZip(zb)
		if err != nil {
			panic(err)
		}
		findings := detect.Detect(files, opt)
		results = append(results, score(m, findings, *verbose))
	}
	report(results)
}

func norm(s string) string {
	return strings.ToLower(strings.NewReplacer("_", "-", ".", "-").Replace(s))
}

func score(m meta, findings []detect.Finding, verbose bool) caseResult {
	r := caseResult{Name: m.Name, Kind: m.Kind, Truth: len(m.Truth)}
	kinds := map[string]bool{}
	recovered := map[string]map[string]bool{} // name -> versions
	for _, f := range findings {
		kinds[f.Kind] = true
		for _, rec := range f.Recovered {
			n := norm(rec.Name)
			if recovered[n] == nil {
				recovered[n] = map[string]bool{}
			}
			if rec.Version != "" {
				recovered[n][rec.Version] = true
			}
		}
	}
	for k := range kinds {
		r.Flagged = append(r.Flagged, k)
	}
	sort.Strings(r.Flagged)
	if m.Kind == "clean" {
		r.Correct = len(findings) == 0
	} else {
		r.Correct = kinds[m.Kind]
	}
	for _, t := range m.Truth {
		vs, ok := recovered[norm(t.Name)]
		if !ok {
			continue
		}
		r.Names++
		if vs[t.Version] {
			r.Versions++
		} else if len(vs) > 0 {
			r.WrongVersion++
		}
	}
	if verbose || !r.Correct {
		r.Findings = findings
	}
	return r
}

func report(results []caseResult) {
	type agg struct{ n, ok, truth, names, versions, wrong int }
	by := map[string]*agg{}
	fmt.Printf("%-40s %-16s %-7s %-28s %s\n", "CASE", "KIND", "RESULT", "FLAGGED", "NAMES/VERSIONS (of truth)")
	for _, r := range results {
		a := by[r.Kind]
		if a == nil {
			a = &agg{}
			by[r.Kind] = a
		}
		a.n++
		if r.Correct {
			a.ok++
		}
		a.truth += r.Truth
		a.names += r.Names
		a.versions += r.Versions
		a.wrong += r.WrongVersion
		res := "ok"
		if !r.Correct {
			res = "MISS"
			if r.Kind == "clean" {
				res = "FALSE+"
			}
		}
		fmt.Printf("%-40s %-16s %-7s %-28s %d/%d of %d (wrong versions %d)\n", r.Name, r.Kind, res,
			strings.Join(r.Flagged, ","), r.Names, r.Versions, r.Truth, r.WrongVersion)
		if len(r.Findings) > 0 {
			for _, f := range r.Findings {
				fmt.Printf("    %s %s %s signals=%v recovered=%d\n", f.Kind, f.SubKind, f.Path, f.Signals, len(f.Recovered))
			}
		}
	}
	fmt.Println()
	kinds := make([]string, 0, len(by))
	for k := range by {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		a := by[k]
		if k == "clean" {
			fmt.Printf("SPIKE clean: %d artifacts, %d flagged (false-positive rate %.1f%%)\n", a.n, a.n-a.ok, pct(a.n-a.ok, a.n))
			continue
		}
		fmt.Printf("SPIKE %s: recall %d/%d (%.1f%%); names %.1f%%, versions %.1f%% of %d truth packages; %d wrong versions\n",
			k, a.ok, a.n, pct(a.ok, a.n), pct(a.names, a.truth), pct(a.versions, a.truth), a.truth, a.wrong)
	}
	out, _ := json.MarshalIndent(results, "", "  ")
	_ = os.WriteFile("measure-results.json", out, 0o600)
}

func pct(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return 100 * float64(a) / float64(b)
}

// loadRetire reads retire.js's jsrepository JSON and keeps its
// "filecontent" extractors, whose §§version§§ placeholder becomes a capture
// group.
func loadRetire(file string) ([]detect.Signature, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var repo map[string]struct {
		Extractors struct {
			Filecontent []string `json:"filecontent"`
		} `json:"extractors"`
	}
	if err := json.Unmarshal(b, &repo); err != nil {
		return nil, err
	}
	var out []detect.Signature
	for name, e := range repo {
		for _, pat := range e.Extractors.Filecontent {
			re, err := regexp.Compile(strings.ReplaceAll(pat, "§§version§§", `([0-9][0-9.a-z_\-]+)`))
			if err != nil {
				continue // retire.js patterns are JavaScript regular expressions; skip what Go cannot compile
			}
			out = append(out, detect.Signature{Name: name, Pattern: re})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
