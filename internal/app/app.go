// Package app runs a scan end to end: open the database, inventory each
// origin, resolve, add what blind-spot detection recovered, match, and
// build the report. It is where the engine-bound packages meet; the CLI
// reaches it through an interface so the CLI can be tested without them.
package app

import (
	"context"
	"fmt"
	"runtime/debug"
	"strings"
	"time"

	"github.com/tmatens/lambda-sca/internal/archive"
	"github.com/tmatens/lambda-sca/internal/blindspot"
	"github.com/tmatens/lambda-sca/internal/catalog"
	"github.com/tmatens/lambda-sca/internal/catalog/syftcat"
	"github.com/tmatens/lambda-sca/internal/cli"
	"github.com/tmatens/lambda-sca/internal/db"
	"github.com/tmatens/lambda-sca/internal/input"
	"github.com/tmatens/lambda-sca/internal/match"
	"github.com/tmatens/lambda-sca/internal/report"
	"github.com/tmatens/lambda-sca/internal/resolve"
	"github.com/tmatens/lambda-sca/internal/runtime"
	"github.com/tmatens/lambda-sca/internal/scan"
)

// Options configures a scan.
type Options struct {
	Source input.Source
	Limits archive.Limits
	DB     db.Config
	// PossibleIsIncomplete makes "possible" blind spots mark the scan
	// incomplete too (ADR-0009).
	PossibleIsIncomplete bool
	// ToolVersion is lambda-sca's own version, for the report.
	ToolVersion string
	// Lockfiles describe bundled code in the function. Their packages are
	// matched as declared, and they cover the function's bundled-JavaScript
	// blind spots.
	Lockfiles []string
	// AcceptBlindSpots are reviewed blind spots, as PATH or ORIGIN:PATH
	// globs. A matching blind spot stays in the report but does not make
	// the scan incomplete (ADR-0009).
	AcceptBlindSpots []string
}

// Scan runs one scan.
func Scan(ctx context.Context, opt Options) (*report.Report, error) {
	set, err := opt.Source.Artifacts(ctx)
	if err != nil {
		return nil, err
	}
	rt, err := runtime.Lookup(set.Runtime)
	if err != nil {
		return nil, err
	}
	accept, err := parseAccept(opt.AcceptBlindSpots)
	if err != nil {
		return nil, err
	}
	// Open the database first: a scan without one must fail before any
	// work is done.
	provider, dbStatus, err := opt.DB.Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = provider.Close() }()

	cat := syftcat.New(opt.Limits)
	inv, err := scan.Inventorize(ctx, set, opt.Limits, cat)
	if err != nil {
		return nil, err
	}

	r := &report.Report{
		SchemaVersion: report.SchemaVersion,
		Tool:          report.Component{Name: "lambda-sca", Version: opt.ToolVersion},
		Engines: []report.Component{
			{Name: "syft", Version: moduleVersion("github.com/anchore/syft")},
			{Name: "grype", Version: moduleVersion("github.com/anchore/grype")},
		},
		Database: report.Database{Schema: dbStatus.Schema, Built: dbStatus.Built, Source: dbStatus.Source},
		Runtime:  inv.Runtime,
		Limits:   inv.Limits,
		Warnings: inv.Warnings,
		Complete: true,
	}

	// Cataloged packages, in the order resolve.Resolve reports them.
	var pkgs []catalog.Package
	resolutions := resolve.Resolve(rt, inv)
	key := func(o scan.Origin, p catalog.Package) string {
		return fmt.Sprintf("%s/%d|%s|%s@%s", o.Kind, o.Layer, strings.Join(p.Locations, ","), p.Name, p.Version)
	}
	indexOf := map[string]int{}
	for i, res := range resolutions {
		indexOf[key(res.Copy.Origin, res.Copy.Package)] = i
	}
	for i, res := range resolutions {
		p := res.Copy.Package
		rp := report.Package{
			Index: i, Origin: res.Copy.Origin, Name: p.Name, Version: p.Version, Type: p.Type, PURL: p.PURL,
			Locations: p.Locations, Evidence: string(p.Evidence),
			Resolution: report.Resolution{
				Status: string(res.Status), MergeCollision: res.MergeCollision, Reason: res.Reason, Cite: res.Cite,
			},
		}
		if res.By != nil {
			if j, ok := indexOf[key(res.By.Origin, res.By.Package)]; ok {
				rp.Resolution.ShadowedBy = &report.Reference{Package: j, Origin: res.By.Origin.String(), Version: res.By.Package.Version}
			}
		}
		for _, c := range res.Candidates {
			if j, ok := indexOf[key(c.Origin, c.Package)]; ok {
				rp.Resolution.Candidates = append(rp.Resolution.Candidates, j)
			}
		}
		r.Packages = append(r.Packages, rp)
		pkgs = append(pkgs, p)
	}

	// Lockfiles the user supplied for bundled code in the function.
	locked, lockNames, err := catalogLockfiles(ctx, opt.Lockfiles, cat)
	if err != nil {
		return nil, err
	}
	declared := map[string]bool{}
	fnOrigin := inv.Origins[0].Origin
	for _, p := range locked {
		declared[p.Type+"/"+p.Name+"@"+p.Version] = true
		r.Packages = append(r.Packages, report.Package{
			Index: len(r.Packages), Origin: fnOrigin, Name: p.Name, Version: p.Version, Type: p.Type, PURL: p.PURL,
			Locations: p.Locations, Evidence: string(catalog.Declared), Method: "lockfile",
			Resolution: report.Resolution{
				Status: string(resolve.Ambiguous),
				Reason: "declared in a supplied lockfile; the bundle may not include it",
			},
		})
		pkgs = append(pkgs, p)
	}
	coveredBy := ""
	if len(lockNames) > 0 {
		coveredBy = "lockfile:" + strings.Join(lockNames, ",")
	}

	// Origins, blind spots, and packages recovered from blind spots.
	for _, o := range inv.Origins {
		r.Origins = append(r.Origins, report.Origin{Origin: o.Origin, Files: o.Files, Bytes: o.Bytes, CaseCollisions: o.CaseCollisions})
		for _, b := range o.BlindSpots {
			bs := report.BlindSpot{Origin: o.Origin, Finding: b}
			// A supplied lockfile describes the function's bundles.
			if coveredBy != "" && b.Kind == blindspot.BundledJS && o.Origin.Kind == scan.FunctionOrigin {
				bs.CoveredBy = coveredBy
			}
			// A blind spot the user reviewed and accepted.
			if bs.CoveredBy == "" {
				if a := accepted(accept, o.Origin, b.Path); a != nil {
					bs.CoveredBy = "accepted:" + a.pattern
				}
			}
			r.BlindSpots = append(r.BlindSpots, bs)
			if bs.CoveredBy == "" && (b.Confidence == blindspot.High || opt.PossibleIsIncomplete) {
				r.Complete = false
			}
			for _, rec := range b.Recovered {
				p, ok := match.Recovered(rec.Name, rec.Version, rec.Ecosystem)
				if !ok || declared[p.Type+"/"+p.Name+"@"+p.Version] {
					continue
				}
				p.Locations = []string{b.Path}
				r.Packages = append(r.Packages, report.Package{
					Index: len(r.Packages), Origin: o.Origin, Name: p.Name, Version: p.Version, Type: p.Type, PURL: p.PURL,
					Locations: p.Locations, Evidence: string(catalog.Inferred), Method: rec.Method,
					Resolution: report.Resolution{
						Status: string(resolve.Ambiguous),
						Reason: "recovered from the " + string(b.Kind) + " blind spot at " + b.Path + "; load order inside it is not modelled",
					},
				})
				pkgs = append(pkgs, p)
			}
		}
	}

	for _, a := range accept {
		if !a.used {
			r.Warnings = append(r.Warnings, fmt.Sprintf("--accept-blind-spot %s matched no blind spot; remove it if the content is gone", a.pattern))
		}
	}

	findings, err := match.New(provider).Match(ctx, pkgs)
	if err != nil {
		return nil, err
	}
	for _, f := range findings {
		p := r.Packages[f.Package]
		r.Findings = append(r.Findings, report.Finding{
			ID: f.ID, Aliases: f.Aliases, Severity: f.Severity, CVSS: f.CVSS, KnownExploited: f.KnownExploited,
			FixVersions: f.FixVersions, FixState: f.FixState, URLs: f.URLs,
			Package: f.Package, PackageName: p.Name, Version: p.Version, Origin: p.Origin,
			Resolution: p.Resolution.Status, Evidence: p.Evidence,
		})
	}
	if r.Findings == nil {
		r.Findings = []report.Finding{}
	}
	if r.BlindSpots == nil {
		r.BlindSpots = []report.BlindSpot{}
	}
	return r, nil
}

func moduleVersion(mod string) string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	for _, d := range bi.Deps {
		if d.Path == mod {
			if d.Replace != nil {
				return d.Replace.Version
			}
			return d.Version
		}
	}
	return "unknown"
}

// Backend implements cli.Backend with the real engines.
type Backend struct{}

func dbConfig(dir string, maxAge time.Duration) (db.Config, error) {
	if dir == "" {
		d, err := db.DefaultRoot()
		if err != nil {
			return db.Config{}, err
		}
		dir = d
	}
	return db.Config{Root: dir, MaxAge: maxAge}, nil
}

// Scan implements cli.Backend.
func (Backend) Scan(ctx context.Context, req cli.ScanRequest) (*report.Report, error) {
	cfg, err := dbConfig(req.DBDir, req.MaxDBAge)
	if err != nil {
		return nil, err
	}
	return Scan(ctx, Options{
		Source:               input.LocalSource{Function: req.Function, Layers: req.Layers, Runtime: req.Runtime},
		Lockfiles:            req.Lockfiles,
		AcceptBlindSpots:     req.AcceptBlindSpots,
		Limits:               req.Limits,
		DB:                   cfg,
		PossibleIsIncomplete: req.PossibleIsIncomplete,
		ToolVersion:          cli.ToolVersion(),
	})
}

// DBStatus implements cli.Backend.
func (Backend) DBStatus(dir string, maxAge time.Duration) (cli.DBStatus, error) {
	cfg, err := dbConfig(dir, maxAge)
	if err != nil {
		return cli.DBStatus{}, err
	}
	st, err := cfg.Status()
	return cli.DBStatus{Path: st.Path, Installed: st.Installed, Schema: st.Schema, Built: st.Built, Age: st.Age, MaxAge: st.MaxAge, Stale: st.Stale}, err
}

// DBUpdate implements cli.Backend.
func (Backend) DBUpdate(dir string) (bool, error) {
	cfg, err := dbConfig(dir, 0)
	if err != nil {
		return false, err
	}
	return cfg.Update()
}

// DBImport implements cli.Backend.
func (Backend) DBImport(dir, path string) error {
	cfg, err := dbConfig(dir, 0)
	if err != nil {
		return err
	}
	return cfg.Import(path)
}
