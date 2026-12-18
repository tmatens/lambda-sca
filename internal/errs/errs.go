// Package errs holds error classes that both engine-bound and engine-free
// packages need, so the CLI can map them to exit codes without importing an
// engine.
package errs

import "errors"

var (
	// ErrNoDatabase means no vulnerability database is installed.
	ErrNoDatabase = errors.New("no vulnerability database installed; run 'lambda-sca db update' or 'lambda-sca db import <file>'")
	// ErrStale means the installed database is older than the maximum age.
	ErrStale = errors.New("vulnerability database is too old")
	// ErrInput means the inputs named on the command line are unusable: a
	// missing file, an unknown runtime.
	ErrInput = errors.New("invalid input")
)
