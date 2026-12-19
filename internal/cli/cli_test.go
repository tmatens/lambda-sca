package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/tmatens/lambda-sca/internal/archive"
	"github.com/tmatens/lambda-sca/internal/errs"
	"github.com/tmatens/lambda-sca/internal/report"
)

type fakeBackend struct {
	report *report.Report
	err    error
	got    ScanRequest
	status DBStatus
	dbErr  error  // returned by DBImport
	dbPath string // the path DBImport was given
}

func (f *fakeBackend) Scan(_ context.Context, req ScanRequest) (*report.Report, error) {
	f.got = req
	return f.report, f.err
}
func (f *fakeBackend) DBStatus(string, time.Duration) (DBStatus, error) { return f.status, nil }
func (f *fakeBackend) DBUpdate(string) (bool, error)                    { return true, nil }
func (f *fakeBackend) DBImport(_, path string) error {
	f.dbPath = path
	return f.dbErr
}

func run(be Backend, args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), args, &stdout, &stderr, be)
	return code, stdout.String(), stderr.String()
}

func TestBasics(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{"no args", nil, ExitUsage, "", "Usage:"},
		{"version", []string{"version"}, ExitOK, "lambda-sca dev\n", ""},
		{"help", []string{"help"}, ExitOK, "Usage:", ""},
		{"runtimes", []string{"runtimes"}, ExitOK, "python3.13 ", ""},
		{"unknown", []string{"frobnicate"}, ExitUsage, "", `unknown command "frobnicate"`},
		{"scan without inputs", []string{"scan"}, ExitUsage, "", "--function and --runtime are required"},
		{"bad fail-on", []string{"scan", "--function", "f", "--runtime", "r", "--fail-on", "severe"}, ExitUsage, "", "unknown --fail-on"},
		{"db without subcommand", []string{"db"}, ExitUsage, "", "Usage: lambda-sca db"},
		{"bad output", []string{"scan", "--function", "f", "--runtime", "r", "--output", "xml"}, ExitUsage, "", "unknown --output"},
		{"missing vex file", []string{"scan", "--function", "f", "--runtime", "r", "--vex", "/nonexistent.json"}, ExitInputRejected, "", "--vex /nonexistent.json: file not found"},
		{"bad fail-on lists values", []string{"scan", "--function", "f", "--runtime", "r", "--fail-on", "severe"}, ExitUsage, "", "use negligible, low, medium, high, critical or none"},
		{"db help", []string{"db", "help"}, ExitOK, "Subcommands:", ""},
		{"db -h", []string{"db", "-h"}, ExitOK, "Subcommands:", ""},
		{"db --help", []string{"db", "--help"}, ExitOK, "Subcommands:", ""},
		{"db status -h", []string{"db", "status", "-h"}, ExitOK, "", "-db-dir"},
		{"db unknown", []string{"db", "frob"}, ExitUsage, "", `unknown subcommand "frob"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr := run(&fakeBackend{}, tt.args...)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", code, tt.wantCode)
			}
			if !strings.Contains(stdout, tt.wantStdout) {
				t.Errorf("stdout = %q, want it to contain %q", stdout, tt.wantStdout)
			}
			if !strings.Contains(stderr, tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr, tt.wantStderr)
			}
		})
	}
}

func TestScanRequest(t *testing.T) {
	be := &fakeBackend{report: &report.Report{Complete: true}}
	code, stdout, _ := run(be, "scan", "--function", "fn.zip", "--layer", "a.zip", "--layer", "deps=b.zip",
		"--runtime", "python3.12", "--max-entries", "10", "--strict-blind-spots", "--output", "json",
		"--accept-blind-spot", "lib/libatomic.so.1", "--accept-blind-spot", "deps:bin/*")
	if code != ExitOK {
		t.Fatalf("code = %d", code)
	}
	if be.got.Function != "fn.zip" || strings.Join(be.got.Layers, ",") != "a.zip,deps=b.zip" || be.got.Runtime != "python3.12" ||
		be.got.Limits.MaxEntries != 10 || be.got.Limits.MaxTotalBytes != archive.DefaultLimits().MaxTotalBytes || !be.got.PossibleIsIncomplete ||
		strings.Join(be.got.AcceptBlindSpots, ",") != "lib/libatomic.so.1,deps:bin/*" {
		t.Errorf("request = %+v", be.got)
	}
	if !strings.Contains(stdout, `"complete": true`) {
		t.Errorf("stdout = %s", stdout)
	}
}

func TestScanExitCodes(t *testing.T) {
	finding := func(sev, res string) report.Finding { return report.Finding{ID: "X", Severity: sev, Resolution: res} }
	tests := []struct {
		name  string
		r     *report.Report
		err   error
		flags []string
		want  int
	}{
		{"clean", &report.Report{Complete: true}, nil, nil, ExitOK},
		{"high finding", &report.Report{Complete: true, Findings: []report.Finding{finding("High", "loaded")}}, nil, nil, ExitVulnerable},
		{"medium below default threshold", &report.Report{Complete: true, Findings: []report.Finding{finding("Medium", "loaded")}}, nil, nil, ExitOK},
		{"medium with --fail-on medium", &report.Report{Complete: true, Findings: []report.Finding{finding("Medium", "ambiguous")}}, nil, []string{"--fail-on", "medium"}, ExitVulnerable},
		{"shadowed critical does not gate", &report.Report{Complete: true, Findings: []report.Finding{finding("Critical", "shadowed")}}, nil, nil, ExitOK},
		{"vex not_affected does not gate", &report.Report{Complete: true, Findings: []report.Finding{{ID: "X", Severity: "Critical", Resolution: "loaded", VEX: &report.VEXStatus{Status: "not_affected"}}}}, nil, nil, ExitOK},
		{"fail-on none", &report.Report{Complete: true, Findings: []report.Finding{finding("Critical", "loaded")}}, nil, []string{"--fail-on", "none"}, ExitOK},
		{"incomplete", &report.Report{Complete: false}, nil, nil, ExitIncomplete},
		{"incomplete allowed", &report.Report{Complete: false}, nil, []string{"--allow-incomplete"}, ExitOK},
		{"vulnerable beats incomplete", &report.Report{Complete: false, Findings: []report.Finding{finding("High", "loaded")}}, nil, nil, ExitVulnerable},
		{"archive rejected", nil, fmt.Errorf("function: %w", &archive.UnsafeEntryError{Entry: "../x", Reason: "r"}), nil, ExitInputRejected},
		{"archive limit", nil, &archive.LimitError{Limit: "entries", Max: 1}, nil, ExitInputRejected},
		{"bad input", nil, fmt.Errorf("%w: missing", errs.ErrInput), nil, ExitInputRejected},
		{"no database", nil, errs.ErrNoDatabase, nil, ExitDatabase},
		{"stale database", nil, fmt.Errorf("%w: old", errs.ErrStale), nil, ExitDatabase},
		{"other error", nil, errors.New("boom"), nil, ExitInternal},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := append([]string{"scan", "--function", "f.zip", "--runtime", "python3.12"}, tt.flags...)
			code, _, _ := run(&fakeBackend{report: tt.r, err: tt.err}, args...)
			if code != tt.want {
				t.Errorf("code = %d, want %d", code, tt.want)
			}
		})
	}
}

func TestDB(t *testing.T) {
	built := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	fresh := &fakeBackend{status: DBStatus{Path: "/db", Installed: true, Schema: "v6.1.0", Built: built, Age: time.Hour, MaxAge: 120 * time.Hour}}
	if code, out, _ := run(fresh, "db", "status"); code != ExitOK || !strings.Contains(out, "fresh") {
		t.Errorf("fresh: %d %q", code, out)
	}
	stale := &fakeBackend{status: DBStatus{Path: "/db", Installed: true, Stale: true, MaxAge: 120 * time.Hour}}
	if code, out, _ := run(stale, "db", "status"); code != ExitDatabase || !strings.Contains(out, "stale") {
		t.Errorf("stale: %d %q", code, out)
	}
	if code, out, _ := run(&fakeBackend{status: DBStatus{Path: "/db"}}, "db", "status"); code != ExitDatabase || !strings.Contains(out, "No database") {
		t.Errorf("missing: %d %q", code, out)
	}
	if code, _, _ := run(&fakeBackend{}, "db", "update"); code != ExitOK {
		t.Errorf("update: %d", code)
	}
	if code, _, _ := run(&fakeBackend{}, "db", "import"); code != ExitUsage {
		t.Errorf("import without file: %d", code)
	}
	notChecked := &fakeBackend{status: DBStatus{Path: "/db", Installed: true, Built: built, MaxAge: -time.Hour}}
	if code, out, _ := run(notChecked, "db", "status", "--max-db-age", "-1h"); code != ExitOK || !strings.Contains(out, "not checked") {
		t.Errorf("negative max age: %d %q", code, out)
	}
	if code, _, stderr := run(fresh, "db", "status", "extra"); code != ExitUsage || !strings.Contains(stderr, `unexpected argument "extra"`) {
		t.Errorf("status with an argument: %d %q", code, stderr)
	}
	// Flags may follow the file.
	f := &fakeBackend{}
	if code, _, stderr := run(f, "db", "import", "db.tar.zst", "--db-dir", "/d"); code != ExitOK || f.dbPath != "db.tar.zst" {
		t.Errorf("import FILE --db-dir: %d %q, path %q", code, stderr, f.dbPath)
	}
	for _, tt := range []struct {
		err  error
		want int
	}{
		{fmt.Errorf("%w: a URL", errs.ErrUsage), ExitUsage},
		{fmt.Errorf("%w: not a database", errs.ErrInput), ExitInputRejected},
		{errors.New("installing the database: disk full"), ExitDatabase},
	} {
		if code, _, _ := run(&fakeBackend{dbErr: tt.err}, "db", "import", "f"); code != tt.want {
			t.Errorf("import error %q: exit %d, want %d", tt.err, code, tt.want)
		}
	}
}

func TestVEXSuppressesGating(t *testing.T) {
	dir := t.TempDir()
	p := dir + "/a.vex.json"
	doc := `{"@context":"https://openvex.dev/ns/v0.2.0","timestamp":"2026-12-01T00:00:00Z","statements":[{"vulnerability":{"name":"CVE-1"},"products":[{"@id":"pkg:npm/a"}],"status":"not_affected","justification":"component_not_present"}]}`
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	r := func() *report.Report {
		return &report.Report{Complete: true,
			Packages: []report.Package{{PURL: "pkg:npm/a@1.0.0"}},
			Findings: []report.Finding{{ID: "GHSA-1", Aliases: []string{"CVE-1"}, Severity: "Critical", Resolution: "loaded"}}}
	}
	if code, _, _ := run(&fakeBackend{report: r()}, "scan", "--function", "f", "--runtime", "python3.12"); code != ExitVulnerable {
		t.Errorf("without VEX: %d", code)
	}
	if code, out, _ := run(&fakeBackend{report: r()}, "scan", "--function", "f", "--runtime", "python3.12", "--vex", p, "--output", "table"); code != ExitOK || !strings.Contains(out, "vex: not_affected") {
		t.Errorf("with VEX: %d %q", code, out)
	}
}

func TestVEXRejectsMalformedDocuments(t *testing.T) {
	dir := t.TempDir()
	for name, doc := range map[string]string{
		"garbage.json": "not json at all\n",
		"notvex.json":  `{"hello": "world"}`,
	} {
		p := dir + "/" + name
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		code, _, stderr := run(&fakeBackend{report: &report.Report{Complete: true}}, "scan", "--function", "f", "--runtime", "python3.12", "--vex", p)
		if code != ExitInputRejected || !strings.Contains(stderr, "--vex "+p) {
			t.Errorf("%s: exit %d, stderr %q", name, code, stderr)
		}
	}
	_, _, stderr := run(&fakeBackend{}, "scan", "--function", "f", "--runtime", "python3.12", "--vex", dir+"/garbage.json")
	if !strings.Contains(stderr, "not valid JSON") {
		t.Errorf("stderr = %q, want it to say the file is not valid JSON", stderr)
	}
}

func TestOutputs(t *testing.T) {
	for _, format := range []string{"json", "table", "sarif"} {
		code, out, _ := run(&fakeBackend{report: &report.Report{Complete: true}}, "scan", "--function", "f", "--runtime", "python3.12", "--output", format)
		if code != ExitOK || out == "" {
			t.Errorf("%s: %d %q", format, code, out)
		}
	}
}

func TestScanLimitFlags(t *testing.T) {
	base := []string{"scan", "--function", "f", "--runtime", "python3.12"}
	for _, tt := range []struct {
		flags []string
		want  string
	}{
		{[]string{"--max-total-bytes", "0"}, "--max-total-bytes must be positive, got 0"},
		{[]string{"--max-total-bytes", "-5"}, "--max-total-bytes must be positive, got -5"},
		{[]string{"--max-entries", "0"}, "--max-entries must be positive, got 0"},
		{[]string{"--max-nesting", "-1"}, "--max-nesting must be 0 or more, got -1"},
	} {
		be := &fakeBackend{report: &report.Report{Complete: true}}
		code, _, stderr := run(be, append(base, tt.flags...)...)
		if code != ExitUsage || !strings.Contains(stderr, tt.want) {
			t.Errorf("%v: exit %d, stderr %q; want %d and %q", tt.flags, code, stderr, ExitUsage, tt.want)
		}
	}
	// --max-nesting 0 is valid: no nested archive is accepted.
	if code, _, stderr := run(&fakeBackend{report: &report.Report{Complete: true}}, append(base, "--max-nesting", "0")...); code != ExitOK {
		t.Errorf("--max-nesting 0: exit %d, %s", code, stderr)
	}
}

func TestScanLimitHint(t *testing.T) {
	for _, tt := range []struct {
		err  error
		want string
	}{
		{&archive.LimitError{Limit: "total bytes", Max: 10, Entry: "a"}, `total bytes limit (10) exceeded at "a"; if the archive is trusted, --max-total-bytes raises the limit`},
		{&archive.LimitError{Limit: "nesting depth", Max: 3}, "--max-nesting raises the limit"},
		{&archive.LimitError{Limit: "entry compression ratio", Max: 200, Entry: "a"}, `entry compression ratio limit (200) exceeded at "a"` + "\n"},
	} {
		code, _, stderr := run(&fakeBackend{err: tt.err}, "scan", "--function", "f", "--runtime", "python3.12")
		if code != ExitInputRejected || !strings.Contains(stderr, tt.want) {
			t.Errorf("exit %d, stderr %q; want %d and %q", code, stderr, ExitInputRejected, tt.want)
		}
	}
}
func TestVersionFrom(t *testing.T) {
	setting := func(kv ...string) []debug.BuildSetting {
		var s []debug.BuildSetting
		for i := 0; i < len(kv); i += 2 {
			s = append(s, debug.BuildSetting{Key: kv[i], Value: kv[i+1]})
		}
		return s
	}
	for _, tt := range []struct {
		bi   debug.BuildInfo
		want string
	}{
		{debug.BuildInfo{Main: debug.Module{Version: "v1.2.3"}}, "v1.2.3"},
		{debug.BuildInfo{Main: debug.Module{Version: "v0.0.0-20261218230622-46550d517d39+dirty"}}, "v0.0.0-20261218230622-46550d517d39+dirty"},
		{debug.BuildInfo{Main: debug.Module{Version: "(devel)"}, Settings: setting("vcs.revision", "46550d517d39aa00", "vcs.modified", "false")}, "dev+46550d517d39"},
		{debug.BuildInfo{Main: debug.Module{Version: "(devel)"}, Settings: setting("vcs.revision", "46550d5", "vcs.modified", "true")}, "dev+46550d5-dirty"},
		{debug.BuildInfo{Main: debug.Module{Version: "(devel)"}}, "dev"},
	} {
		if got := versionFrom(&tt.bi); got != tt.want {
			t.Errorf("versionFrom(%+v) = %q, want %q", tt.bi.Main, got, tt.want)
		}
	}
}

func TestToolVersionPrefersLinkedVersion(t *testing.T) {
	old := Version
	t.Cleanup(func() { Version = old })
	Version = "v9.9.9"
	if got := ToolVersion(); got != "v9.9.9" {
		t.Errorf("ToolVersion() = %q", got)
	}
	if _, out, _ := run(&fakeBackend{}, "version"); out != "lambda-sca v9.9.9\n" {
		t.Errorf("version printed %q", out)
	}
}
