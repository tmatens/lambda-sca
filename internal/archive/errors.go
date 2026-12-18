package archive

import (
	"errors"
	"fmt"
)

// Error classes. Every error Extract returns wraps exactly one of these, so
// the CLI can map it to an exit code with errors.Is.
var (
	// ErrLimit means a limit in Limits was exceeded.
	ErrLimit = errors.New("archive limit exceeded")
	// ErrUnsafe means an entry is malicious or cannot be represented safely:
	// a traversal name, duplicate names, overlapping data.
	ErrUnsafe = errors.New("unsafe archive entry")
	// ErrFormat means the archive is malformed or uses a feature we do not
	// read, such as encryption or an unknown compression method.
	ErrFormat = errors.New("unsupported or malformed archive")
)

// LimitError names the limit that was exceeded.
type LimitError struct {
	Limit string
	Max   int64
	// Entry is the entry being processed, if any.
	Entry string
}

func (e *LimitError) Error() string {
	if e.Entry != "" {
		return fmt.Sprintf("%s limit (%d) exceeded at %q", e.Limit, e.Max, e.Entry)
	}
	return fmt.Sprintf("%s limit (%d) exceeded", e.Limit, e.Max)
}

func (e *LimitError) Unwrap() error { return ErrLimit }

// UnsafeEntryError names a rejected entry and why.
type UnsafeEntryError struct {
	Entry  string
	Reason string
}

func (e *UnsafeEntryError) Error() string {
	return fmt.Sprintf("unsafe entry %q: %s", e.Entry, e.Reason)
}

func (e *UnsafeEntryError) Unwrap() error { return ErrUnsafe }

// FormatError describes a malformed or unsupported archive.
type FormatError struct {
	Entry  string
	Reason string
	Err    error
}

func (e *FormatError) Error() string {
	msg := e.Reason
	if e.Entry != "" {
		msg = fmt.Sprintf("entry %q: %s", e.Entry, e.Reason)
	}
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e *FormatError) Unwrap() []error { return []error{ErrFormat, e.Err} }

// withEntry records the entry on a LimitError that lacks one.
func withEntry(err error, name string) error {
	var le *LimitError
	if errors.As(err, &le) && le.Entry == "" {
		le.Entry = name
	}
	return err
}
