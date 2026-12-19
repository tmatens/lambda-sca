// Package cli implements the lambda-sca command line: commands, flags and
// exit codes (ADR-0016). It reaches the scanning engines through Backend, so
// it can be tested without them.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"runtime/debug"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/tmatens/lambda-sca/internal/archive"
	"github.com/tmatens/lambda-sca/internal/errs"
	"github.com/tmatens/lambda-sca/internal/report"
	"github.com/tmatens/lambda-sca/internal/runtime"
	"github.com/tmatens/lambda-sca/internal/vex"
)

// Version is the tool version, set at build time with
// -ldflags "-X github.com/tmatens/lambda-sca/internal/cli.Version=...".
// Use ToolVersion to read it.
var Version = "dev"

// ToolVersion is Version when the build set it. Otherwise it is what the Go
// toolchain recorded: the module version for 'go install ...@vX.Y.Z', or
// "dev+" and the commit for a build from a checkout, with "-dirty" when the
// checkout had uncommitted changes. A report then says which source
// produced it.
func ToolVersion() string {
	if Version != "dev" {
		return Version
	}
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return Version
	}
	return versionFrom(bi)
}

func versionFrom(bi *debug.BuildInfo) string {
	if v := bi.Main.Version; v != "" && v != "(devel)" {
		return v
	}
	var rev, dirty string
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			if s.Value == "true" {
				dirty = "-dirty"
			}
		}
	}
	if rev == "" {
		return "dev"
	}
	return "dev+" + rev[:min(12, len(rev))] + dirty
}

// Exit codes (ADR-0016). When several apply, the lowest non-zero one wins.
const (
	ExitOK            = 0
	ExitVulnerable    = 1
	ExitUsage         = 2
	ExitIncomplete    = 3
	ExitInputRejected = 4
	ExitDatabase      = 5
	ExitInternal      = 10
)

// ScanRequest is what the scan command asks the backend for.
type ScanRequest struct {
	Function             string
	Layers               []string
	Runtime              string
	Limits               archive.Limits
	DBDir                string
	MaxDBAge             time.Duration
	PossibleIsIncomplete bool
	// Lockfiles describe bundled code in the function.
	Lockfiles []string
	// AcceptBlindSpots are reviewed blind spots, as PATH or ORIGIN:PATH.
	AcceptBlindSpots []string
}

// DBStatus describes the installed database.
type DBStatus struct {
	Path      string
	Installed bool
	Schema    string
	Built     time.Time
	Age       time.Duration
	MaxAge    time.Duration
	Stale     bool
}

// Backend does the work. The real one lives in internal/app.
type Backend interface {
	Scan(ctx context.Context, req ScanRequest) (*report.Report, error)
	DBStatus(dir string, maxAge time.Duration) (DBStatus, error)
	DBUpdate(dir string) (bool, error)
	DBImport(dir, path string) error
}

const usage = `Usage: lambda-sca <command> [flags]

Commands:
  scan      Scan a Lambda function and its layers
  db        Manage the vulnerability database (status, update, import)
  runtimes  List the Lambda runtime identifiers lambda-sca accepts
  version   Print the version and exit
  help      Print this help and exit

Run 'lambda-sca <command> -h' for a command's flags.
`

// Run executes the command line in args and returns the process exit code.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer, be Backend) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return ExitUsage
	}
	switch args[0] {
	case "version", "--version":
		fmt.Fprintf(stdout, "lambda-sca %s\n", ToolVersion())
		return ExitOK
	case "runtimes":
		printRuntimes(stdout)
		return ExitOK
	case "scan":
		return runScan(ctx, args[1:], stdout, stderr, be)
	case "db":
		return runDB(args[1:], stdout, stderr, be)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return ExitOK
	default:
		fmt.Fprintf(stderr, "lambda-sca: unknown command %q\n\n%s", args[0], usage)
		return ExitUsage
	}
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

var writers = map[string]func(io.Writer, *report.Report) error{
	"json":  report.WriteJSON,
	"table": report.WriteTable,
	"sarif": report.WriteSARIF,
}

var severities = map[string]int{"negligible": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

func runScan(ctx context.Context, args []string, stdout, stderr io.Writer, be Backend) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		req       ScanRequest
		layers    multiFlag
		output    = fs.String("output", "table", "output format: table, json or sarif")
		vexFiles  multiFlag
		lockfiles multiFlag
		accept    multiFlag
		failOn    = fs.String("fail-on", "high", "exit 1 if a loaded or ambiguous finding has at least this severity: negligible, low, medium, high, critical, or none")
		allowInc  = fs.Bool("allow-incomplete", false, "do not fail when blind spots make the scan incomplete")
		limits    = archive.DefaultLimits()
	)
	fs.StringVar(&req.Function, "function", "", "function deployment package (.zip or .jar)")
	fs.Var(&layers, "layer", "layer archive, repeatable, in attach order; NAME=PATH sets a display name")
	fs.StringVar(&req.Runtime, "runtime", "", "Lambda runtime identifier, for example python3.12 (see 'lambda-sca runtimes')")
	fs.StringVar(&req.DBDir, "db-dir", "", "vulnerability database directory (default: the user cache directory)")
	fs.DurationVar(&req.MaxDBAge, "max-db-age", 0, "refuse a database older than this (0 means 120h; negative disables the check)")
	fs.Var(&vexFiles, "vex", "OpenVEX document to apply, repeatable")
	fs.Var(&lockfiles, "lockfile", "lockfile the function's bundled JavaScript was built from (package-lock.json, yarn.lock, pnpm-lock.yaml, ...), repeatable")
	fs.Var(&accept, "accept-blind-spot", "reviewed blind spot that should not make the scan incomplete, as PATH or ORIGIN:PATH (ORIGIN is 'function' or a layer name; PATH is a glob where * does not cross /), repeatable")
	fs.BoolVar(&req.PossibleIsIncomplete, "strict-blind-spots", false, "treat 'possible' blind spots as making the scan incomplete")
	fs.Int64Var(&limits.MaxTotalBytes, "max-total-bytes", limits.MaxTotalBytes, "limit on bytes extracted across function and layers")
	fs.IntVar(&limits.MaxEntries, "max-entries", limits.MaxEntries, "limit on archive entries")
	fs.IntVar(&limits.MaxDepth, "max-nesting", limits.MaxDepth, "limit on nested archive depth")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "lambda-sca scan: unexpected argument %q\n", fs.Arg(0))
		return ExitUsage
	}
	threshold, ok := severities[strings.ToLower(*failOn)]
	if !ok && *failOn != "none" {
		fmt.Fprintf(stderr, "lambda-sca scan: unknown --fail-on %q; use negligible, low, medium, high, critical or none\n", *failOn)
		return ExitUsage
	}
	write, ok := writers[*output]
	if !ok {
		fmt.Fprintf(stderr, "lambda-sca scan: unknown --output %q; use table, json or sarif\n", *output)
		return ExitUsage
	}
	statements, err := vex.Load(vexFiles...)
	if err != nil {
		fmt.Fprintf(stderr, "lambda-sca: %v\n", err)
		return errorCode(err)
	}
	if req.Function == "" || req.Runtime == "" {
		fmt.Fprintln(stderr, "lambda-sca scan: --function and --runtime are required")
		return ExitUsage
	}
	if msg := checkLimits(limits); msg != "" {
		fmt.Fprintf(stderr, "lambda-sca scan: %s\n", msg)
		return ExitUsage
	}
	req.Layers = layers
	req.Limits = limits
	req.Lockfiles = lockfiles
	req.AcceptBlindSpots = accept

	r, err := be.Scan(ctx, req)
	if err != nil {
		fmt.Fprintf(stderr, "lambda-sca: %v%s\n", err, limitHint(err))
		return errorCode(err)
	}
	vex.Apply(r, statements)
	if err := write(stdout, r); err != nil {
		fmt.Fprintf(stderr, "lambda-sca: writing report: %v\n", err)
		return ExitInternal
	}
	return scanCode(r, threshold, *allowInc)
}

// limitFlags maps the archive limits a flag can change to that flag. The
// ratio and inspected-bytes limits have no flag: they stop decompression
// bombs, which no real artifact needs to exceed.
var limitFlags = map[string]string{
	"total bytes":   "--max-total-bytes",
	"entries":       "--max-entries",
	"nesting depth": "--max-nesting",
}

// checkLimits rejects limit flags that no archive could pass.
func checkLimits(l archive.Limits) string {
	switch {
	case l.MaxTotalBytes <= 0:
		return fmt.Sprintf("--max-total-bytes must be positive, got %d", l.MaxTotalBytes)
	case l.MaxEntries <= 0:
		return fmt.Sprintf("--max-entries must be positive, got %d", l.MaxEntries)
	case l.MaxDepth < 0:
		return fmt.Sprintf("--max-nesting must be 0 or more, got %d", l.MaxDepth)
	}
	return ""
}

// limitHint names the flag that raises an exceeded limit.
func limitHint(err error) string {
	var le *archive.LimitError
	if !errors.As(err, &le) {
		return ""
	}
	if f, ok := limitFlags[le.Limit]; ok {
		return fmt.Sprintf("; if the archive is trusted, %s raises the limit", f)
	}
	return ""
}

// scanCode decides the exit code of a finished scan. Shadowed copies do not
// gate: the runtime does not load them, though the report lists them.
func scanCode(r *report.Report, threshold int, allowIncomplete bool) int {
	if threshold > 0 {
		for _, f := range r.Findings {
			if f.Resolution == "shadowed" || (f.VEX != nil && (f.VEX.Status == vex.NotAffected || f.VEX.Status == vex.Fixed)) {
				continue
			}
			if severities[strings.ToLower(f.Severity)] >= threshold {
				return ExitVulnerable
			}
		}
	}
	if !r.Complete && !allowIncomplete {
		return ExitIncomplete
	}
	return ExitOK
}

func errorCode(err error) int {
	switch {
	case errors.Is(err, archive.ErrLimit), errors.Is(err, archive.ErrUnsafe), errors.Is(err, archive.ErrFormat):
		return ExitInputRejected
	case errors.Is(err, errs.ErrNoDatabase), errors.Is(err, errs.ErrStale):
		return ExitDatabase
	case errors.Is(err, errs.ErrInput):
		return ExitInputRejected
	case errors.Is(err, errs.ErrUsage):
		return ExitUsage
	}
	return ExitInternal
}

const dbUsage = `Usage: lambda-sca db <subcommand> [--db-dir DIR]

Subcommands:
  status         Show the installed database, its build time and whether it is stale
  update         Download the latest database (the only command that uses the network)
  import <file>  Install a database archive or vulnerability.db copied from another machine

Flags:
  --db-dir DIR       database directory (default: the user cache directory)
  --max-db-age DUR   age above which status reports the database stale
                     (0 means 120h; negative disables the check)
`

func runDB(args []string, stdout, stderr io.Writer, be Backend) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, dbUsage)
		return ExitUsage
	}
	switch args[0] {
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, dbUsage)
		return ExitOK
	}
	fs := flag.NewFlagSet("db "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("db-dir", "", "vulnerability database directory (default: the user cache directory)")
	maxAge := fs.Duration("max-db-age", 0, "age above which status reports the database stale (0 means 120h; negative disables the check)")
	pos, err := parseInterspersed(fs, args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if len(pos) > 0 && args[0] != "import" {
		fmt.Fprintf(stderr, "lambda-sca db %s: unexpected argument %q\n", args[0], pos[0])
		return ExitUsage
	}
	switch args[0] {
	case "status":
		st, err := be.DBStatus(*dir, *maxAge)
		if err != nil {
			fmt.Fprintf(stderr, "lambda-sca: %v\n", err)
			return ExitDatabase
		}
		if !st.Installed {
			fmt.Fprintf(stdout, "No database installed at %s\n", st.Path)
			return ExitDatabase
		}
		state := "fresh"
		if st.MaxAge < 0 {
			state = "not checked (--max-db-age is negative)"
		}
		if st.Stale {
			state = fmt.Sprintf("stale (older than %s)", st.MaxAge)
		}
		fmt.Fprintf(stdout, "Path:    %s\nSchema:  %s\nBuilt:   %s (%s ago)\nState:   %s\n",
			st.Path, st.Schema, st.Built.Format(time.RFC3339), st.Age.Round(time.Minute), state)
		if st.Stale {
			return ExitDatabase
		}
		return ExitOK
	case "update":
		updated, err := be.DBUpdate(*dir)
		if err != nil {
			fmt.Fprintf(stderr, "lambda-sca: %v\n", err)
			return ExitDatabase
		}
		if updated {
			fmt.Fprintln(stdout, "Database updated.")
		} else {
			fmt.Fprintln(stdout, "Database already up to date.")
		}
		return ExitOK
	case "import":
		if len(pos) != 1 {
			fmt.Fprintln(stderr, "Usage: lambda-sca db import <file> [--db-dir DIR]")
			return ExitUsage
		}
		if err := be.DBImport(*dir, pos[0]); err != nil {
			fmt.Fprintf(stderr, "lambda-sca: %v\n", err)
			if code := errorCode(err); code != ExitInternal {
				return code
			}
			return ExitDatabase
		}
		fmt.Fprintln(stdout, "Database imported.")
		return ExitOK
	}
	fmt.Fprintf(stderr, "lambda-sca db: unknown subcommand %q\n\n%s", args[0], dbUsage)
	return ExitUsage
}

// parseInterspersed parses flags that may come before or after positional
// arguments, as in "db import FILE --db-dir DIR", and returns the
// positional ones. The flag package alone stops at the first positional.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// printRuntimes lists every runtime identifier with whether lambda-sca
// models its search paths and whether AWS lists it as deprecated.
func printRuntimes(w io.Writer) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "RUNTIME\tFAMILY\tOS\tDEPRECATION\tSTATUS\tLAYER RESOLUTION")
	for _, r := range runtime.All() {
		res := "modelled"
		if !r.Modelled() {
			res = "not modelled"
		}
		status := r.Status
		if r.ContainerOnly {
			status += " (container only)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", r.ID, r.Family, r.OS, r.Deprecation, status, res)
	}
	_ = tw.Flush()
}
