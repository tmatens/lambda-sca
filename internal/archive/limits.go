// Package archive opens untrusted ZIP archives safely. It enforces the limits
// in PLAN.md section 7 and ADR-0006, extracts through a directory-rooted API
// so no entry can be written outside its destination, and records what it
// did not extract. It knows nothing about Lambda.
//
// No other package opens archive content. Nested archives (jars, wheels,
// tarballs) are not extracted, but they are fully read and checked against
// the same limits, because the cataloger opens them afterwards.
package archive

import (
	"fmt"
	"sync"
)

// Limits bounds the work done on untrusted input. The zero value is not
// useful; start from DefaultLimits.
type Limits struct {
	// MaxTotalBytes caps the bytes written to disk across every archive that
	// shares a Budget.
	MaxTotalBytes int64 `json:"maxTotalBytes"`
	// MaxInspectedBytes caps the bytes decompressed while checking nested
	// archives, across every archive and nesting level that shares a Budget.
	MaxInspectedBytes int64 `json:"maxInspectedBytes"`
	// MaxEntries caps the number of entries across every archive and nesting
	// level that shares a Budget.
	MaxEntries int `json:"maxEntries"`
	// MaxEntryRatio caps uncompressed/compressed size for a single entry,
	// enforced once the entry exceeds RatioFloorBytes.
	MaxEntryRatio int64 `json:"maxEntryRatio"`
	// MaxArchiveRatio caps total uncompressed bytes over the archive's size
	// on disk, enforced once the archive exceeds RatioFloorBytes.
	MaxArchiveRatio int64 `json:"maxArchiveRatio"`
	// RatioFloorBytes is the output size below which ratios are not checked:
	// small, highly compressible files are normal.
	RatioFloorBytes int64 `json:"ratioFloorBytes"`
	// MaxDepth is the deepest nesting checked (--max-nesting). The top-level archive is depth
	// 0, a jar inside it depth 1. An archive nested deeper is an error,
	// because the cataloger would open what we had not checked.
	MaxDepth int `json:"maxNesting"`
	// MaxPathBytes and MaxPathComponents bound entry names.
	MaxPathBytes      int `json:"maxPathBytes"`
	MaxPathComponents int `json:"maxPathComponents"`
}

// DefaultLimits returns the defaults recorded in ADR-0006. Lambda's own quota
// is 250 MB unzipped for a function and its layers together; the defaults
// leave headroom above it.
func DefaultLimits() Limits {
	return Limits{
		MaxTotalBytes:     512 << 20,
		MaxInspectedBytes: 1 << 30,
		MaxEntries:        200_000,
		MaxEntryRatio:     200,
		MaxArchiveRatio:   100,
		RatioFloorBytes:   1 << 20,
		MaxDepth:          3,
		MaxPathBytes:      4096,
		MaxPathComponents: 128,
	}
}

// Validate reports a configuration that cannot work.
func (l Limits) Validate() error {
	for _, c := range []struct {
		name string
		v    int64
		min  int64
	}{
		{"MaxTotalBytes", l.MaxTotalBytes, 1},
		{"MaxInspectedBytes", l.MaxInspectedBytes, 1},
		{"MaxEntries", int64(l.MaxEntries), 1},
		{"MaxEntryRatio", l.MaxEntryRatio, 1},
		{"MaxArchiveRatio", l.MaxArchiveRatio, 1},
		{"RatioFloorBytes", l.RatioFloorBytes, 0},
		{"MaxDepth", int64(l.MaxDepth), 0},
		{"MaxPathBytes", int64(l.MaxPathBytes), 1},
		{"MaxPathComponents", int64(l.MaxPathComponents), 1},
	} {
		if c.v < c.min {
			return fmt.Errorf("archive: invalid limits: %s is %d, must be at least %d", c.name, c.v, c.min)
		}
	}
	return nil
}

// Budget is shared by every archive in one scan, so the function and all its
// layers draw on the same totals. It is safe for concurrent use.
type Budget struct {
	limits Limits

	mu        sync.Mutex
	written   int64
	inspected int64
	entries   int
}

// NewBudget returns a budget for limits.
func NewBudget(limits Limits) (*Budget, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	return &Budget{limits: limits}, nil
}

// Limits returns the limits the budget enforces.
func (b *Budget) Limits() Limits { return b.limits }

// Used reports what has been consumed so far.
func (b *Budget) Used() (written, inspected int64, entries int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.written, b.inspected, b.entries
}

func (b *Budget) addEntry() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.entries >= b.limits.MaxEntries {
		return &LimitError{Limit: "entries", Max: int64(b.limits.MaxEntries)}
	}
	b.entries++
	return nil
}

// take reserves n bytes from the written or inspected counter.
func (b *Budget) take(n int64, inspected bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if inspected {
		if b.inspected+n > b.limits.MaxInspectedBytes {
			return &LimitError{Limit: "inspected bytes", Max: b.limits.MaxInspectedBytes}
		}
		b.inspected += n
		return nil
	}
	if b.written+n > b.limits.MaxTotalBytes {
		return &LimitError{Limit: "total bytes", Max: b.limits.MaxTotalBytes}
	}
	b.written += n
	return nil
}
