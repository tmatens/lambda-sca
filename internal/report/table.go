package report

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/tmatens/lambda-sca/internal/scan"
)

var severityRank = map[string]int{"critical": 5, "high": 4, "medium": 3, "low": 2, "negligible": 1}

// hintWidth is the column remediation hints wrap at, so they read on an
// 80-column terminal.
const hintWidth = 78

// maxRecoveredNames is how many recovered package names a blind-spot row
// lists before summarising the rest.
const maxRecoveredNames = 3

// gates reports whether a finding can fail the scan: shadowed copies and
// findings with a VEX not_affected or fixed statement never do (ADR-0016).
func gates(f Finding) bool {
	if f.Resolution == "shadowed" {
		return false
	}
	return f.VEX == nil || (f.VEX.Status != "not_affected" && f.VEX.Status != "fixed")
}

// shortOrigin is the origin as a table cell: "function" or "layer N". The
// layer names are listed once in the header, so long file names do not
// widen every row.
func shortOrigin(o scan.Origin) string {
	if o.Kind == scan.FunctionOrigin {
		return "function"
	}
	return fmt.Sprintf("layer %d", o.Layer+1)
}

// WriteTable writes a human-readable summary: findings that can fail the
// scan first, by severity, then the rest, then blind spots with how to make
// them visible, then a verdict line.
func WriteTable(w io.Writer, r *Report) error {
	fmt.Fprintf(w, "lambda-sca %s  runtime %s  database built %s\n", r.Tool.Version, r.Runtime.ID, r.Database.Built.Format("2006-01-02"))
	var layers []string
	for _, o := range r.Origins {
		if o.Kind == scan.LayerOrigin {
			layers = append(layers, fmt.Sprintf("%d = %s", o.Layer+1, o.Name))
		}
	}
	if len(layers) > 0 {
		fmt.Fprintf(w, "layers: %s\n", strings.Join(layers, ", "))
	}
	fmt.Fprintln(w)

	findings := append([]Finding(nil), r.Findings...)
	sort.SliceStable(findings, func(i, j int) bool {
		if gi, gj := gates(findings[i]), gates(findings[j]); gi != gj {
			return gi
		}
		a, b := severityRank[strings.ToLower(findings[i].Severity)], severityRank[strings.ToLower(findings[j].Severity)]
		if a != b {
			return a > b
		}
		return findings[i].ID < findings[j].ID
	})
	if len(findings) == 0 {
		fmt.Fprintln(w, "No known vulnerabilities in cataloged packages.")
	} else {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "SEVERITY\tID\tPACKAGE\tVERSION\tFIXED IN\tORIGIN\tLOADED\tEVIDENCE")
		other := 0
		for _, f := range findings {
			loaded := f.Resolution
			if f.VEX != nil {
				loaded += " (vex: " + f.VEX.Status + ")"
			}
			if !gates(f) {
				other++
			}
			fix := strings.Join(f.FixVersions, ", ")
			if fix == "" {
				fix = "-"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				f.Severity, f.ID, f.PackageName, f.Version, fix, shortOrigin(f.Origin), loaded, f.Evidence)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		summary := plural(len(findings)-other, "finding") + " in loaded or ambiguous copies"
		if other > 0 {
			summary += fmt.Sprintf("; %d more in shadowed copies or covered by VEX, which never fail the scan", other)
		}
		fmt.Fprintf(w, "\n%s.\n", wrap(summary, "", "", hintWidth))
	}

	if len(r.BlindSpots) > 0 {
		fmt.Fprintf(w, "\nBlind spots: content the scan could not see into\n")
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "KIND\tCONFIDENCE\tORIGIN\tPATH\tRECOVERED\tCOVERED BY")
		var hints []string
		seen := map[string]bool{}
		for _, b := range r.BlindSpots {
			covered := b.CoveredBy
			if covered == "" {
				covered = "-"
				if !seen[b.Remediation] && b.Remediation != "" {
					seen[b.Remediation] = true
					hints = append(hints, wrap(fmt.Sprintf("%s: %s", b.Kind, b.Remediation), "  ", "    ", hintWidth))
				}
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", b.Kind, b.Confidence, shortOrigin(b.Origin), b.Path, recovered(b), covered)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		if len(hints) > 0 {
			fmt.Fprintf(w, "\nTo make them visible:\n%s\n", strings.Join(hints, "\n"))
		}
	}
	for _, warn := range r.Warnings {
		fmt.Fprintf(w, "\nWarning: %s\n", warn)
	}

	fmt.Fprintln(w)
	if r.Complete {
		fmt.Fprintln(w, "Scan complete.")
	} else {
		fmt.Fprintln(w, "Scan INCOMPLETE: blind spots hide content from the scan.")
	}
	return nil
}

// recovered lists the package names recovered from a blind spot.
func recovered(b BlindSpot) string {
	if len(b.Recovered) == 0 {
		return "-"
	}
	var names []string
	for i, p := range b.Recovered {
		if i == maxRecoveredNames {
			names = append(names, fmt.Sprintf("+%d more", len(b.Recovered)-i))
			break
		}
		n := p.Name
		if p.Version != "" {
			n += "@" + p.Version
		}
		names = append(names, n)
	}
	return strings.Join(names, ", ")
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// wrap breaks s into lines of at most width columns at spaces, starting the
// first line with first and the rest with rest. A word longer than the line
// is kept whole.
func wrap(s, first, rest string, width int) string {
	var b strings.Builder
	line := first
	empty := true
	for _, word := range strings.Fields(s) {
		if !empty && len(line)+1+len(word) > width {
			b.WriteString(line + "\n")
			line, empty = rest, true
		}
		if !empty {
			line += " "
		}
		line += word
		empty = false
	}
	b.WriteString(line)
	return b.String()
}
