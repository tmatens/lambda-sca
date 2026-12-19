// Package errs holds error classes that both engine-bound and engine-free
// packages need, so the CLI can map them to exit codes without importing an
// engine.
package errs

import "errors"

var (
	// ErrNoDatabase means no vulnerability database is installed.
	ErrNoDatabase = errors.New("no vulnerability database installed")
	// ErrStale means the installed database is older than the maximum age.
	ErrStale = errors.New("vulnerability database is too old")
	// ErrInput means the inputs named on the command line are unusable: a
	// missing file, an unknown runtime.
	ErrInput = errors.New("invalid input")
	// ErrUsage means the command line asks for something the command does
	// not do, such as a URL where a local file is required.
	ErrUsage = errors.New("usage error")
)
