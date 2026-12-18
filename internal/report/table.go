package report

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
)

var severityRank = map[string]int{"critical": 5, "high": 4, "medium": 3, "low": 2, "negligible": 1}

// WriteTable writes a human-readable summary: findings by severity, then
// blind spots, then a verdict line.
func WriteTable(w io.Writer, r *Report) error {
	fmt.Fprintf(w, "lambda-sca %s  runtime %s  database built %s\n\n", r.Tool.Version, r.Runtime.ID, r.Database.Built.Format("2006-01-02"))

	findings := append([]Finding(nil), r.Findings...)
	sort.SliceStable(findings, func(i, j int) bool {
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
		for _, f := range findings {
			loaded := f.Resolution
			if f.VEX != nil {
				loaded += " (vex: " + f.VEX.Status + ")"
			}
			fix := strings.Join(f.FixVersions, ", ")
			if fix == "" {
				fix = "-"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				f.Severity, f.ID, f.PackageName, f.Version, fix, f.Origin.String(), loaded, f.Evidence)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}

	if len(r.BlindSpots) > 0 {
		fmt.Fprintf(w, "\nBlind spots: content the scan could not see into\n")
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "KIND\tCONFIDENCE\tORIGIN\tPATH\tRECOVERED\tCOVERED BY")
		for _, b := range r.BlindSpots {
			covered := b.CoveredBy
			if covered == "" {
				covered = "-"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d package(s)\t%s\n", b.Kind, b.Confidence, b.Origin.String(), b.Path, len(b.Recovered), covered)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	for _, warn := range r.Warnings {
		fmt.Fprintf(w, "\nWarning: %s\n", warn)
	}

	fmt.Fprintln(w)
	if r.Complete {
		fmt.Fprintln(w, "Scan complete.")
	} else {
		fmt.Fprintln(w, "Scan INCOMPLETE: blind spots hide content from the scan. See the JSON output for remediation hints.")
	}
	return nil
}
