# 0005. Engine update cadence

- Status: accepted
- Date: 2026-12-18

## Context

lambda-sca links Syft and Grype as libraries (ADR-0004), so it inherits
their dependency advisories. Over the twelve months to December 2026 each
project published about eleven releases, every two to three weeks, each
listing one to eight remediated vulnerabilities; security fixes go only to
the latest release (PLAN.md section 4). Grype pins an exact Syft version, so
the two cannot move independently.

## Options

1. Follow upstream releases as they appear, through Renovate.
2. Update on a fixed schedule (monthly). Leaves known advisories in the
   shipped binary for weeks.
3. Update only when an advisory affects lambda-sca's use. Needs a triage
   step that nobody owns.

## Decision

Option 1. Renovate opens one grouped "anchore engines" pull request for each
Syft and Grype release (`renovate.json`). It is never merged automatically:
an engine update can change what is cataloged and matched, so the golden
files and the weekly differential evaluation (`evaluate.yml`) are reviewed
before merging. A release of lambda-sca follows an engine update that
remediates an advisory reachable from lambda-sca.

## Consequences

- lambda-sca must release at roughly the engines' cadence. That is an
  operating commitment, recorded in `docs/MAINTAINING.md`.
- The Grype version the evaluation compares against (`GRYPE_VERSION` in
  `evaluate.yml`) carries a Renovate annotation with the same dependency
  name, so it moves in the same grouped pull request as the library pin.
