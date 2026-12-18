# Contributing

## Before you start

Read [PLAN.md](PLAN.md) for the design and the milestone you are working in,
and [docs/adr](docs/adr) for decisions already made. A change that reverses an
ADR comes with a new ADR that supersedes it.

## Commits

- Sign every commit (SSH or GPG), so GitHub shows it as verified.
- Add a DCO sign-off (`git commit -s`), certifying the
  [Developer Certificate of Origin](https://developercertificate.org/).
- One logical change per commit.

## Checks to run before pushing

```sh
gofmt -l .                 # must print nothing
go mod tidy -diff
go vet ./...
go test -race ./...
golangci-lint run ./...    # same version as .github/workflows/ci.yml
actionlint                 # when you touch .github/workflows
```

The required checks need no network beyond Go module download. A test that
needs a real database, a real toolchain or AWS does not belong in them.

## Untrusted input

Every archive `lambda-sca` reads is untrusted. Code that opens an archive goes
through `internal/archive`, which enforces the limits in
[PLAN.md section 7](PLAN.md#7-untrusted-input). No other package opens
archives, and Syft is only ever given a directory that `internal/archive` has
already extracted.

## Dependencies

Every dependency is pinned, and Renovate must be able to see every pin:

- Go modules through `go.mod` and `go.sum`.
- GitHub Actions by commit SHA, with the tag in a trailing comment.
- Tool versions inside workflows with a `# renovate: datasource=... depName=...`
  comment on the line above, read by the custom manager in `renovate.json`.

Check a new pin with Renovate's local extract:

```sh
npx renovate --platform=local --dry-run=extract
```

The new dependency must appear with no `skipReason` other than
`github-token-required` (expected without a GitHub token).

Update policy:

| Update | Merges |
|---|---|
| GitHub Actions: minor, patch, digest | Automatically, after CI passes |
| GitHub Actions: major | After review |
| Syft and Grype | Together, after review. Grype pins Syft exactly, and an engine update can change findings, so golden files need a look |
| Other Go modules | After review |
| Go directive | After review; it raises the minimum Go for everyone |
| Workflow tool versions (golangci-lint, actionlint) | After review |

Adding a runtime dependency outside the Go standard library, Syft and Grype
needs a reason in the pull request.

Maintainer procedures (merging, dependency updates, releases) are in
[docs/MAINTAINING.md](docs/MAINTAINING.md); [AGENTS.md](AGENTS.md) is the
orientation for coding agents.
