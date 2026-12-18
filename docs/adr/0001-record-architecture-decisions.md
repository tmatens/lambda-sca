# 0001. Record architecture decisions

- Status: accepted
- Date: 2026-12-18

## Context

The design in PLAN.md rests on several decisions that are easy to reverse
silently: libraries versus binaries for Syft and Grype, the archive limits, the
runtime precedence rules, what counts as a blind spot. Each needs its reasoning
to survive the people who made it.

## Options

1. Keep decisions in PLAN.md only. It is one place, but the plan is rewritten as
   the project moves, which loses the history.
2. Lightweight ADRs in the repository, one file per decision.
3. Decisions in issues or the wiki. They are not versioned with the code.

## Decision

Option 2. ADRs live in `docs/adr`, are numbered `NNNN-title.md`, follow
[template.md](template.md) and are written in the pull request that makes the
decision. An ADR is never edited to change its decision; a new ADR supersedes
it and both are updated to point at each other. PLAN.md section 11 lists the
ADRs planned so far.

## Consequences

Reviewers can ask "which ADR?" for any decision a pull request relies on. The
cost is a short document per decision.
