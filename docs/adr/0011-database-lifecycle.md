# 0011. Database lifecycle

- Status: accepted
- Date: 2026-12-18

## Context

Matching needs Grype's vulnerability database (schema v6, a SQLite file of
about 4 GB on disk in December 2026). Scans must make no network connection
(ADR-0003, ADR-0020), some users have no network at all, and a database that
is too old produces a clean report for a vulnerable artifact.

Standalone Grype checks for a newer database on every scan, at most every
two hours, continues with the cached copy if the check fails, and refuses a
database built more than five days ago (Grype v0.124.0 defaults).

## Decision

- `lambda-sca db update` is the only command that uses the network. It
  downloads the current database from Grype's distribution service into the
  database directory (`--db-dir`, default the user cache directory).
- `lambda-sca db import <file>` installs a database archive or a
  `vulnerability.db` copied from a connected machine. URLs are refused, so
  import never touches the network. Grype validates what it installs.
- `lambda-sca db status` prints the path, schema, build time, age and
  whether the database is stale, and exits 5 when it is missing or stale.
- `scan` opens the database with updates disabled and never updates it. A
  missing database, or one older than `--max-db-age` (default 120h, Grype's
  own default), fails the scan with exit 5 and names the directory searched.
  Age is measured from the database's build time, not from when it was
  downloaded. Grype's own age check is turned off so lambda-sca decides with
  an injectable clock.
- The database build time is in every report.
- lambda-sca does not redistribute the database.

## Consequences

- Unlike standalone Grype, a pipeline must refresh the database itself:
  `db update` before scanning, or a cached directory refreshed at least
  every few days. The README says so.
- A database is typically already several hours old when downloaded, so the
  usable window after a download is a little under five days.
