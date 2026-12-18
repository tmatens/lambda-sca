# 0006. Untrusted archive limits

- Status: accepted
- Date: 2026-12-18

## Context

Every input archive is untrusted. Function and layer ZIPs come from build
pipelines and third-party layer publishers, and a scanner that runs in CI must
not be a way to fill a disk, exhaust memory or write outside its work
directory. The maintainer required hard limits from the first commit that opens
an archive. Syft's own archive handling is not bounded enough to rely on
(PLAN.md section 4), so Syft is only ever given a directory.

## Decision

`internal/archive` is the only code that opens archive content. It checks
every entry before writing anything, then extracts through `os.Root`, so a
check that misses a case still cannot write outside the destination.

| Threat | Control | Default |
|---|---|---|
| Path traversal, absolute paths, drive letters, backslashes, `.` and empty components, control characters | Entry rejected (`ErrUnsafe`) | always |
| Symlinks, hard links, devices, pipes | Not created; recorded in the manifest as skipped, which becomes a blind spot | always |
| Duplicate names; a name used as both file and directory | Rejected (`ErrUnsafe`) | always |
| Names differing only in case | Extracted; listed under the origin's `caseCollisions` in the JSON report | always |
| Names differing only in case | Extracted; recorded as a collision. Where the local file system folds them together, every file after the first is a `name-collision` blind spot | always |
| Overlapping entries (non-recursive zip bombs) | Rejected (`ErrUnsafe`) when local header and data ranges overlap | always |
| Encryption, compression other than store and deflate | Rejected (`ErrFormat`) | always |
| Sizes that lie | Bytes are counted as written, never taken from headers; a mismatch is `ErrFormat` | always |
| Bytes written to disk | Shared across the function and all layers | 512 MiB |
| Bytes read while checking nested archives | Shared across all archives and nesting levels | 1 GiB |
| Entries | Shared across all archives and nesting levels | 200,000 |
| Compression ratio per entry | Checked once the entry passes 1 MiB | 200:1 |
| Compression ratio per archive | Checked once output passes 1 MiB | 100:1 |
| Nesting depth | Jars, wheels, eggs, ZIPs and tarballs inside the input | 3 |
| Entry name | Length and component count | 4096 bytes, 128 components |

Every limit is configurable and reported in the output header. Exceeding one
fails the scan with its own exit code; there is never a partial result.

Defaults: Lambda allows 250 MB unzipped for a function and its layers together
[R], so 512 MiB leaves headroom without inviting abuse. Entry count is sized
for large `node_modules` trees. The ratios are well above what text and
bytecode compress to, and the 1 MiB floor keeps small, highly compressible
files (empty `__init__.py`, padding) from tripping them.

### Nested archives are checked, not extracted

The cataloger opens jars, wheels and similar files by itself. So every nested
archive is read end to end, with names, entry types, overlaps and ratios
checked exactly as at the top level, and every byte charged to the inspected
budget.

**This departs from PLAN.md section 7**, which said an archive beyond the depth
cap is "flagged, not opened". The cataloger would still open it, so leaving it
unchecked is not safe; an archive nested deeper than the cap fails the scan
instead. Real Lambda artifacts rarely exceed depth 2 (a Spring Boot jar inside
the function ZIP, with its library jars inside it).

A nested archive that cannot be read at all (a corrupt jar) is recorded as a
problem and the scan continues, since the cataloger cannot read it either.
Unsafe names or exceeded limits inside a nested archive fail the scan.

## Consequences

- A malicious archive costs at most the limits above, and the error names the
  limit and the entry.
- A legitimate artifact larger than the defaults needs a flag, and the report
  says which limits were raised.
- The local header's file name is not compared with the central directory's.
  Overlap and size checks make the mismatch harmless to us, but another tool
  might read the archive differently. This is recorded as a known gap.
- Fixture output depends on Go's deflate implementation, so byte-identical
  fixtures are guaranteed per Go version, not across versions.
