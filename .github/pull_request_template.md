## Summary

<!-- What does this change, in one or two sentences? -->

## Why

<!-- The PLAN.md milestone, ADR or issue this serves. -->

## Checklist

- [ ] Commits are signed and carry a DCO `Signed-off-by` trailer
- [ ] `gofmt`, `go vet`, `go test -race`, `golangci-lint` and (for workflow changes) `actionlint` pass locally
- [ ] New behaviour has tests, including the failure cases
- [ ] Any new dependency is pinned and visible to Renovate (see CONTRIBUTING.md)
- [ ] Code that reads archive content goes through `internal/archive`
- [ ] Decisions are recorded as ADRs; `CHANGELOG.md` updated for user-visible changes

## Breaking changes

<!-- CLI, JSON schema, SARIF mapping or exit codes. "None" if none. -->

None
