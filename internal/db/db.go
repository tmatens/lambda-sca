// Package db manages the local vulnerability database: where it lives,
// whether it is fresh enough to scan with, and how it is updated or
// imported (ADR-0011). Grype opens and validates the files; the staleness
// decision is lambda-sca's, with an injectable clock, because Grype's own
// age check reads the wall clock and cannot be tested.
//
// Update is the only network operation in lambda-sca (ADR-0020).
package db

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/anchore/clio"
	v6 "github.com/anchore/grype/grype/db/v6"
	v6dist "github.com/anchore/grype/grype/db/v6/distribution"
	v6inst "github.com/anchore/grype/grype/db/v6/installation"
	"github.com/anchore/grype/grype/vulnerability"

	"github.com/tmatens/lambda-sca/internal/errs"
)

// DefaultMaxAge is how old a database may be before a scan refuses it.
// Grype's own default is five days; lambda-sca matches it.
const DefaultMaxAge = 5 * 24 * time.Hour

// Error classes, shared with the CLI through internal/errs.
var (
	ErrNoDatabase = errs.ErrNoDatabase
	ErrStale      = errs.ErrStale
)

// Config locates and judges the database.
type Config struct {
	// Root is the directory holding the database. Grype keeps each schema
	// in a numbered subdirectory.
	Root string
	// MaxAge is the oldest a database may be. Zero means DefaultMaxAge;
	// negative disables the check.
	MaxAge time.Duration
	// Now returns the current time. Nil means time.Now.
	Now func() time.Time
	// UpdateURL overrides where Update looks for the latest database.
	UpdateURL string
}

// DefaultRoot is the per-user cache directory.
func DefaultRoot() (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "lambda-sca", "db"), nil
}

// Status describes the installed database.
type Status struct {
	Path      string        `json:"path"`
	Schema    string        `json:"schema"`
	Built     time.Time     `json:"built"`
	Age       time.Duration `json:"age"`
	MaxAge    time.Duration `json:"maxAge"`
	Stale     bool          `json:"stale"`
	Source    string        `json:"source,omitempty"`
	Installed bool          `json:"installed"`
}

func (c Config) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// dirFlag is the --db-dir flag that reproduces c.Root in a suggested
// command, or "" when c.Root is the default directory.
func (c Config) dirFlag() string {
	if def, err := DefaultRoot(); err == nil && filepath.Clean(def) == filepath.Clean(c.Root) {
		return ""
	}
	if strings.ContainsAny(c.Root, " \t'\"$`\\") {
		return " --db-dir '" + strings.ReplaceAll(c.Root, "'", `'\''`) + "'"
	}
	return " --db-dir " + c.Root
}

func (c Config) maxAge() time.Duration {
	if c.MaxAge == 0 {
		return DefaultMaxAge
	}
	return c.MaxAge
}

var id = clio.Identification{Name: "lambda-sca", Version: "unknown"}

func (c Config) install() v6inst.Config {
	cfg := v6inst.DefaultConfig(id)
	cfg.DBRootDir = c.Root
	cfg.ValidateAge = false // decided here, with an injectable clock
	cfg.ValidateChecksum = true
	return cfg
}

func (c Config) curator(network bool) (v6.Curator, error) {
	var client v6dist.Client
	if network {
		dist := v6dist.DefaultConfig()
		dist.ID = id
		if c.UpdateURL != "" {
			dist.LatestURL = c.UpdateURL
		}
		cl, err := v6dist.NewClient(dist)
		if err != nil {
			return nil, err
		}
		client = cl
	}
	return v6inst.NewCurator(c.install(), client)
}

// Status reports on the installed database without opening it for queries.
func (c Config) Status() (Status, error) {
	cur, err := c.curator(false)
	if err != nil {
		return Status{}, err
	}
	s := cur.Status()
	st := Status{Path: s.Path, MaxAge: c.maxAge(), Source: s.From}
	if s.Error != nil {
		if _, statErr := os.Stat(s.Path); errors.Is(statErr, os.ErrNotExist) {
			return st, nil
		}
		return st, fmt.Errorf("vulnerability database at %s: %w", s.Path, s.Error)
	}
	st.Installed = true
	st.Schema = s.SchemaVersion
	st.Built = s.Built.UTC()
	st.Age = c.now().Sub(s.Built)
	st.Stale = c.maxAge() > 0 && st.Age > c.maxAge()
	return st, nil
}

// Open returns a vulnerability provider for scanning. It refuses a missing
// or stale database; it never updates.
func (c Config) Open() (vulnerability.Provider, Status, error) {
	st, err := c.Status()
	if err != nil {
		return nil, st, err
	}
	flag := c.dirFlag()
	if !st.Installed {
		return nil, st, fmt.Errorf("%w at %s; run 'lambda-sca db update%s', or 'lambda-sca db import <file>%s' on a machine without network access",
			ErrNoDatabase, st.Path, flag, flag)
	}
	if st.Stale {
		return nil, st, fmt.Errorf("%w: built %s, %s ago (maximum %s); run 'lambda-sca db update%s', or raise --max-db-age",
			ErrStale, st.Built.Format(time.RFC3339), st.Age.Round(time.Hour), st.MaxAge, flag)
	}
	cur, err := c.curator(false)
	if err != nil {
		return nil, st, err
	}
	rdr, err := cur.Reader()
	if err != nil {
		return nil, st, fmt.Errorf("opening vulnerability database: %w", err)
	}
	return v6.NewVulnerabilityProvider(rdr), st, nil
}

// Update downloads the latest database if a newer one exists. It is the
// only network operation in lambda-sca.
func (c Config) Update() (bool, error) {
	cur, err := c.curator(true)
	if err != nil {
		return false, err
	}
	return cur.Update()
}

var reURL = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://`)

// Import installs a database from a local file: a Grype database archive or
// a vulnerability.db file. URLs are refused, so import never touches the
// network.
func (c Config) Import(path string) error {
	if reURL.MatchString(path) {
		return fmt.Errorf("%w: db import takes a local file, not a URL; use 'lambda-sca db update' to download", errs.ErrUsage)
	}
	st, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: %s: file not found", errs.ErrInput, path)
	}
	if err != nil {
		return fmt.Errorf("%w: %w", errs.ErrInput, err)
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", errs.ErrInput, path)
	}
	if err := checkImportFormat(path); err != nil {
		return err
	}
	cur, err := c.curator(false)
	if err != nil {
		return err
	}
	// Grype stages the import in a tmp-v6-import* directory under the root
	// and leaves it behind when the import fails.
	before := importDirs(c.Root)
	if err := cur.Import(path); err != nil {
		for _, d := range importDirs(c.Root) {
			if !slices.Contains(before, d) {
				_ = os.RemoveAll(d)
			}
		}
		// A failure to write the database directory is the installation's
		// problem; anything else means the file did not hold a database.
		if errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EROFS) {
			return fmt.Errorf("installing the database into %s: %w", c.Root, err)
		}
		return fmt.Errorf("%w: %s could not be read as a Grype database (%w); download it again", errs.ErrInput, path, err)
	}
	return nil
}

// importDirs lists Grype's import staging directories under root.
func importDirs(root string) []string {
	m, _ := filepath.Glob(filepath.Join(root, "tmp-v6-import*"))
	return m
}

// importMagic are the leading bytes of the files db import accepts: the
// compressed tar archives Grype publishes and a bare vulnerability.db.
var importMagic = [][]byte{
	{0x1f, 0x8b},                     // gzip
	{0x28, 0xb5, 0x2f, 0xfd},         // zstd
	{0xfd, '7', 'z', 'X', 'Z', 0x00}, // xz
	[]byte("SQLite format 3\x00"),    // vulnerability.db
}

// checkImportFormat refuses a file that cannot be a database before Grype
// sees it, because Grype's own error for one ("matching zip: unexpected
// EOF") does not say what was wrong.
func checkImportFormat(path string) error {
	f, err := os.Open(path) // #nosec G304 -- the file the user named, opened read-only.
	if err != nil {
		return fmt.Errorf("%w: %w", errs.ErrInput, err)
	}
	defer func() { _ = f.Close() }()
	head := make([]byte, 16)
	n, _ := io.ReadFull(f, head)
	for _, m := range importMagic {
		if bytes.HasPrefix(head[:n], m) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s is not a Grype database archive (.tar.zst, .tar.gz or .tar.xz) or a vulnerability.db file", errs.ErrInput, path)
}
